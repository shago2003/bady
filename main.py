from fastapi import FastAPI, Request, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, StreamingResponse, HTMLResponse
from starlette.middleware.sessions import SessionMiddleware
from pydantic import BaseModel
import sqlite3
import os
import json
import hashlib
import secrets
import time
import httpx
import asyncio
from datetime import datetime
from io import BytesIO
from urllib.parse import quote
import pandas as pd
import base64
import re

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "finance.db")
TEMPLATES_DIR = os.path.join(APP_DIR, "templates")

try:
    from pywebpush import webpush, WebPushException
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    WEBPUSH_AVAILABLE = True
except ImportError:
    WEBPUSH_AVAILABLE = False

def get_vapid_keys():
    if not WEBPUSH_AVAILABLE: return None, None
    priv_path = os.getenv("VAPID_KEY_PATH", os.path.join(APP_DIR, "private_key.pem"))
    pub_path = os.getenv("VAPID_PUB_PATH", os.path.join(APP_DIR, "vapid_pub.txt"))
    
    if os.path.exists(priv_path) and os.path.exists(pub_path):
        with open(pub_path, "r") as f:
            return priv_path, f.read().strip()
            
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    
    priv_pem = private_key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption())
    pub_bytes = public_key.public_bytes(encoding=serialization.Encoding.X962, format=serialization.PublicFormat.UncompressedPoint)
    pub_b64 = base64.urlsafe_b64encode(pub_bytes).decode('ascii').rstrip('=')
    
    with open(priv_path, "wb") as f: f.write(priv_pem)
    with open(pub_path, "w") as f: f.write(pub_b64)
    return priv_path, pub_b64

VAPID_PRIVATE, VAPID_PUBLIC = get_vapid_keys()

app = FastAPI()
from fastapi.middleware.cors import CORSMiddleware
_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)
SESSION_SECRET = os.getenv("SESSION_SECRET") or secrets.token_urlsafe(48)
_https_only = os.getenv("HTTPS_ONLY", "false").lower() == "true"
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, same_site="lax", https_only=_https_only, max_age=7*24*60*60)

RATES_CACHE = {"timestamp": 0, "rates": {}}

async def get_rates():
    now = time.time()
    if now - RATES_CACHE["timestamp"] > 3600:
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get("https://open.er-api.com/v6/latest/USD")
                RATES_CACHE["rates"] = resp.json().get("rates", {})
                RATES_CACHE["timestamp"] = now
        except Exception: pass
    return RATES_CACHE["rates"]

@app.get("/manifest.webmanifest")
async def manifest(): return FileResponse(os.path.join(TEMPLATES_DIR, "manifest.webmanifest"), media_type="application/manifest+json")
@app.get("/sw.js")
async def sw(): return FileResponse(os.path.join(TEMPLATES_DIR, "sw.js"), media_type="application/javascript")
@app.get("/chart.min.js")
async def chart_js(): return FileResponse(os.path.join(TEMPLATES_DIR, "chart.min.js"), media_type="application/javascript")
@app.get("/favicon.png")
async def favicon_png(): return FileResponse(os.path.join(TEMPLATES_DIR, "favicon.png"), media_type="image/png")

# SEEDED_USERS удалены из соображений безопасности — пользователи создаются через админ-панель

import bcrypt

try:
    import pyotp
    import qrcode
    from io import BytesIO as QRBytesIO
    TOTP_AVAILABLE = True
except ImportError:
    TOTP_AVAILABLE = False

def db_conn():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn

def hash_password_legacy(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()

def hash_password_bcrypt(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(password: str, pass_hash: str, pass_salt: str) -> bool:
    if pass_hash.startswith("$2b$") or pass_hash.startswith("$2a$"):
        return bcrypt.checkpw(password.encode("utf-8"), pass_hash.encode("utf-8"))
    return hash_password_legacy(password, pass_salt) == pass_hash

def upgrade_to_bcrypt(user_id: int, password: str):
    new_hash = hash_password_bcrypt(password)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("UPDATE users SET pass_hash = ?, pass_salt = ? WHERE id = ?", (new_hash, "bcrypt", user_id))
    conn.commit(); conn.close()

def init_db():
    conn = db_conn(); cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, pass_salt TEXT NOT NULL, pass_hash TEXT NOT NULL, display_name TEXT NOT NULL)""")
    cur.execute("""CREATE TABLE IF NOT EXISTS transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT NOT NULL, type TEXT NOT NULL, amount REAL NOT NULL, category TEXT NOT NULL, comment TEXT NOT NULL, kassa TEXT NOT NULL, who TEXT NOT NULL, to_kassa TEXT, src TEXT, dst TEXT)""")
    cur.execute("""CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, text TEXT NOT NULL, remind_at TEXT, is_done INTEGER NOT NULL DEFAULT 0)""")
    cur.execute("""CREATE TABLE IF NOT EXISTS push_subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, sub_json TEXT NOT NULL)""")
    cur.execute("""CREATE TABLE IF NOT EXISTS categories (id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, name TEXT NOT NULL, cat_type TEXT NOT NULL DEFAULT 'expense', keywords TEXT NOT NULL DEFAULT '', UNIQUE(project, name, cat_type))""")

    cols_k = [r["name"] for r in cur.execute("PRAGMA table_info(kassas)").fetchall()]
    if "project" not in cols_k:
        cur.execute("DROP TABLE IF EXISTS kassas")
        cur.execute("""CREATE TABLE IF NOT EXISTS kassas (id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, name TEXT NOT NULL, currency TEXT NOT NULL DEFAULT 'AZN', UNIQUE(project, name))""")
    else:
        cur.execute("""CREATE TABLE IF NOT EXISTS kassas (id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, name TEXT NOT NULL, currency TEXT NOT NULL DEFAULT 'AZN', UNIQUE(project, name))""")
    
    cols_k2 = [r["name"] for r in cur.execute("PRAGMA table_info(kassas)").fetchall()]
    if "is_shared" not in cols_k2: cur.execute("ALTER TABLE kassas ADD COLUMN is_shared INTEGER NOT NULL DEFAULT 0")
    if "deleted" not in cols_k2: cur.execute("ALTER TABLE kassas ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0")
    conn.commit()

    cols_u = [r["name"] for r in cur.execute("PRAGMA table_info(users)").fetchall()]
    if "is_admin" not in cols_u: cur.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
    if "project" not in cols_u: cur.execute("ALTER TABLE users ADD COLUMN project TEXT NOT NULL DEFAULT 'main'")
    if "project_title" not in cols_u: cur.execute("ALTER TABLE users ADD COLUMN project_title TEXT NOT NULL DEFAULT 'Cleo Finance'")
    if "last_active" not in cols_u: cur.execute("ALTER TABLE users ADD COLUMN last_active TEXT")
    if "default_kassa" not in cols_u: cur.execute("ALTER TABLE users ADD COLUMN default_kassa TEXT")
    if "totp_secret" not in cols_u: cur.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
    if "can_adjust_balance" not in cols_u: cur.execute("ALTER TABLE users ADD COLUMN can_adjust_balance INTEGER NOT NULL DEFAULT 0")
    if "is_developer" not in cols_u: cur.execute("ALTER TABLE users ADD COLUMN is_developer INTEGER NOT NULL DEFAULT 0")

    cols_t = [r["name"] for r in cur.execute("PRAGMA table_info(transactions)").fetchall()]
    if "src" not in cols_t: cur.execute("ALTER TABLE transactions ADD COLUMN src TEXT")
    if "dst" not in cols_t: cur.execute("ALTER TABLE transactions ADD COLUMN dst TEXT")
    if "project" not in cols_t: cur.execute("ALTER TABLE transactions ADD COLUMN project TEXT NOT NULL DEFAULT 'main'")
    if "currency" not in cols_t: cur.execute("ALTER TABLE transactions ADD COLUMN currency TEXT NOT NULL DEFAULT 'AZN'")
    if "paid" not in cols_t: cur.execute("ALTER TABLE transactions ADD COLUMN paid INTEGER NOT NULL DEFAULT 0")
    if "deleted" not in cols_t: cur.execute("ALTER TABLE transactions ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0")
    if "deleted_at" not in cols_t: cur.execute("ALTER TABLE transactions ADD COLUMN deleted_at TEXT")
    if "is_adjustment" not in cols_t: cur.execute("ALTER TABLE transactions ADD COLUMN is_adjustment INTEGER NOT NULL DEFAULT 0")

    cols_n = [r["name"] for r in cur.execute("PRAGMA table_info(notes)").fetchall()]
    if "is_notified" not in cols_n: cur.execute("ALTER TABLE notes ADD COLUMN is_notified INTEGER NOT NULL DEFAULT 0")

    cur.execute("""CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        user_name TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id INTEGER,
        details TEXT,
        project TEXT,
        created_at TEXT NOT NULL
    )""")

    conn.commit()
    conn.close()

def migrate_kassas_from_json():
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM kassas")
    if cur.fetchone()[0] > 0:
        conn.close(); return
    
    import glob
    for filepath in glob.glob(os.path.join(APP_DIR, "kassas_*.json")):
        filename = os.path.basename(filepath)
        project = filename.replace("kassas_", "").replace(".json", "")
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            for item in data:
                if isinstance(item, str):
                    name, currency = item, "AZN"
                else:
                    name = item.get("name", "")
                    currency = item.get("currency", "AZN")
                if name:
                    cur.execute("INSERT OR IGNORE INTO kassas (project, name, currency) VALUES (?, ?, ?)", (project, name, currency))
        except Exception:
            pass
    
    if cur.execute("SELECT COUNT(*) FROM kassas").fetchone()[0] == 0:
        cur.execute("INSERT INTO kassas (project, name, currency) VALUES ('main', 'Основная', 'AZN')")
    
    conn.commit(); conn.close()

# ensure_seed_users удалена — пользователи управляются через админ-панель

def ensure_kassas(project: str):
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT name, currency FROM kassas WHERE project = ? AND deleted = 0 ORDER BY id", (project,))
    rows = cur.fetchall(); conn.close()
    if not rows:
        conn = db_conn(); cur = conn.cursor()
        cur.execute("INSERT INTO kassas (project, name, currency, is_shared) VALUES (?, ?, ?, ?)", (project, "Основная", "AZN", 0))
        conn.commit(); conn.close()
        return ["Основная"], {"Основная": {"currency": "AZN", "is_shared": 0}}
    kassas = [r["name"] for r in rows]
    meta = {r["name"]: {"currency": r["currency"], "is_shared": 0} for r in rows}
    return kassas, meta

def log_audit(action: str, user: dict, target_type: str, target_id: int = None, details: str = None, project: str = None):
    conn = db_conn(); cur = conn.cursor()
    try:
        cur.execute("INSERT INTO audit_log (action, user_id, user_name, target_type, target_id, details, project, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (action, user["id"], user["display_name"], target_type, target_id, details, project or user.get("project", ""), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
    except sqlite3.OperationalError:
        # Audit should not break the main user action if SQLite is temporarily locked.
        pass
    finally:
        conn.close()

def get_user_from_session(request: Request):
    uid = request.session.get("uid")
    if not uid: return None
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, username, display_name, is_admin, project, project_title, default_kassa, can_adjust_balance, is_developer FROM users WHERE id = ?", (uid,))
    row = cur.fetchone()
    if row:
        try:
            cur.execute("UPDATE users SET last_active = ? WHERE id = ?", (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), uid))
            conn.commit()
        except sqlite3.OperationalError:
            # last_active is best-effort and must not break the whole request if SQLite is temporarily locked
            pass
        conn.close()
        return dict(row)
    conn.close(); return None

def require_user(request: Request):
    me = get_user_from_session(request)
    if not me: raise HTTPException(status_code=401, detail="Unauthorized")
    return me

def require_admin(request: Request):
    me = require_user(request)
    if not int(me.get("is_admin", 0)): raise HTTPException(status_code=403, detail="Только админ")
    return me

def require_developer(request: Request):
    me = require_user(request)
    if not int(me.get("is_developer", 0)): raise HTTPException(status_code=403, detail="Только разработчик")
    return me

from collections import defaultdict
login_attempts = defaultdict(list)

def check_rate_limit(request: Request, max_attempts=5, window=300):
    ip = request.headers.get("X-Real-IP", request.client.host)
    now = time.time()
    login_attempts[ip] = [t for t in login_attempts[ip] if now - t < window]
    if len(login_attempts[ip]) >= max_attempts:
        raise HTTPException(429, "Слишком много попыток. Подождите 5 минут.")
    login_attempts[ip].append(now)

class LoginIn(BaseModel): username: str; password: str
class TxIn(BaseModel): kassa: str; type: str; amount: float; currency: str; category: str = ""; comment: str = ""; to_kassa: str | None = None; to_currency: str | None = None; rate: float | None = None; result_amount: float | None = None; src: str | None = None; dst: str | None = None
class ParseRequest(BaseModel): text: str; current_kassa: str; kassas: list[str]
class ChangeNameIn(BaseModel): display_name: str; current_password: str
class ChangePassIn(BaseModel): new_password: str; current_password: str
class NewKassaIn(BaseModel): name: str; currency: str = "AZN"; is_shared: int = 0
class NoteIn(BaseModel): text: str; remind_at: str | None = None
class DefaultKassaIn(BaseModel): default_kassa: str

# === БЫСТРЫЙ ЛОКАЛЬНЫЙ ПАРСЕР ===

CAT_MAP_MAIN = {
    "аренд": "Аренда", "офис": "Аренда", "склад": "Аренда", "помещени": "Аренда", "место": "Аренда",
    "зп": "Зарплата", "аванс": "Зарплата", "бонус": "Зарплата", "преми": "Зарплата", "зарплат": "Зарплата",
    "еда": "Еда", "кофе": "Еда", "чай": "Еда", "пицц": "Еда", "донер": "Еда", "шаурм": "Еда", "бургер": "Еда", "kfc": "Еда", "макдак": "Еда", "супермаркет": "Еда", "браво": "Еда", "araz": "Еда", "обед": "Еда", "ужин": "Еда", "завтрак": "Еда", "кафе": "Еда", "ресторан": "Еда", "продукт": "Еда",
    "комунал": "Комунал", "свет": "Комунал", "интернет": "Комунал", "газ": "Комунал", "вод": "Комунал", "телефон": "Комунал", "связь": "Комунал", "баланс": "Комунал", "azercell": "Комунал", "bakcell": "Комунал", "nar": "Комунал", "мусор": "Комунал", "уборка": "Комунал", "клининг": "Комунал", "подписк": "Комунал", "уборщиц": "Комунал",
    "логистик": "Логистика", "такси": "Логистика", "доставк": "Логистика", "бензин": "Логистика", "топливо": "Логистика", "транспорт": "Логистика", "метро": "Логистика", "парковк": "Логистика", "билет": "Логистика", "yandex": "Логистика", "яндекс": "Логистика", "bolt": "Логистика", "uber": "Логистика", "убер": "Логистика", "курьер": "Логистика", "почта": "Логистика", "сдэк": "Логистика", "карго": "Логистика", "растаможк": "Логистика", "перевес": "Логистика",
    "мышк": "Офис", "клавиатур": "Офис", "экран": "Офис", "монитор": "Офис", "ноутбук": "Офис", "комп": "Офис", "компьютер": "Офис",
    "закуп": "Закупка", "товар": "Закупка", "материал": "Закупка", "сырье": "Закупка", "поставщик": "Закупка", "упаковк": "Закупка", "коробк": "Закупка", "пакет": "Закупка", "канцтовар": "Закупка", "скотч": "Закупка", "бумаг": "Закупка", "дух": "Закупка", "парфюм": "Закупка", "байер": "Закупка", "инвойс": "Закупка", "атомайзер": "Закупка", "флакон": "Закупка", "тестер": "Закупка", "эссенци": "Закупка", "масл": "Закупка", "распив": "Закупка", "шприц": "Закупка", "пупырк": "Закупка", "диффузор": "Закупка",
    "комисс": "Комиссии", "налог": "Комиссии", "штраф": "Комиссии", "процент": "Комиссии", "пошлин": "Комиссии", "эквайринг": "Комиссии", "нотариус": "Комиссии"
}

CAT_MAP_MOSCOW = {
    # Выбытия товаров в прошлых периодах
    "выбыти": "Выбытия товаров в прошлых периодах", "списани": "Выбытия товаров в прошлых периодах",
    # Газель
    "газел": "Газель",
    # ЕДА
    "еда": "ЕДА", "обед": "ЕДА", "ужин": "ЕДА", "завтрак": "ЕДА", "кофе": "ЕДА", "кафе": "ЕДА", "ресторан": "ЕДА", "продукт": "ЕДА", "перекус": "ЕДА",
    # ИНТЕРНЕТ
    "интернет": "ИНТЕРНЕТ", "wifi": "ИНТЕРНЕТ", "вайфай": "ИНТЕРНЕТ",
    # КАНЦЕЛЯРИЯ
    "канцеляр": "КАНЦЕЛЯРИЯ", "канцтовар": "КАНЦЕЛЯРИЯ", "ручк": "КАНЦЕЛЯРИЯ", "скрепк": "КАНЦЕЛЯРИЯ", "бумаг": "КАНЦЕЛЯРИЯ", "тетрад": "КАНЦЕЛЯРИЯ", "степлер": "КАНЦЕЛЯРИЯ", "папк": "КАНЦЕЛЯРИЯ",
    # Карго
    "карго": "Карго", "чингиз карго": "Чингиз карго",
    # КОМАНДИРОВКА
    "командиров": "КОМАНДИРОВКА",
    # Курсовые разницы
    "курсов": "Курсовые разницы",
    # КУРЬЕР
    "курьер": "КУРЬЕР", "доставк": "КУРЬЕР", "сдэк": "КУРЬЕР",
    # Лифт на складе
    "лифт": "Лифт на складе",
    # МЕБЕЛЬ
    "мебел": "МЕБЕЛЬ", "стол": "МЕБЕЛЬ", "стул": "МЕБЕЛЬ", "шкаф": "МЕБЕЛЬ", "полк": "МЕБЕЛЬ", "стеллаж": "МЕБЕЛЬ", "диван": "МЕБЕЛЬ",
    # Мойка
    "мойк": "Мойка", "автомойк": "Мойка",
    # МУРАД
    "мурад": "МУРАД",
    # НАЗИМ
    "назим": "НАЗИМ",
    # Налог за ИП
    "налог": "Налог за ИП", "ндс": "НДС Налогового агента", "налогов": "Налог за ИП",
    # НАУМ
    "наум": "НАУМ",
    # Начисленный НДС при выкупе многооборотной тары
    "тар": "Начисленный НДС при выкупе многооборотной тары",
    # нехватка
    "нехватк": "нехватка", "недостач": "нехватка",
    # Обмен долларов/рублей
    "обмен долл": "Обмен долларов в рубли", "обмен рубл": "Обмен рублей в доллары",
    # Отдали Нариману
    "нариман": "Отдали Нариману",
    # ОТЕЛЬ
    "отел": "ОТЕЛЬ", "гостиниц": "ОТЕЛЬ", "хостел": "ОТЕЛЬ", "hotel": "ОТЕЛЬ",
    # Отклонение в стоимости товаров
    "отклонени": "Отклонение в стоимости товаров",
    # ОХРАНА
    "охран": "ОХРАНА", "секьюрити": "ОХРАНА", "чоп": "ОХРАНА",
    # парковка
    "парковк": "парковка", "парковоч": "парковка",
    # ПАТЕНТ / ПОТЕНТ
    "патент": "ПАТЕНТ", "потент": "ПОТЕНТ",
    # ПЕРЕВОЗКА
    "перевозк": "ПЕРЕВОЗКА", "транспорт": "ПЕРЕВОЗКА", "фур": "ПЕРЕВОЗКА",
    # Переупаковка
    "переупаков": "Переупаковка",
    # Погрешность расчета себестоимости
    "погрешност": "Погрешность расчета себестоимости", "себестоимост": "Погрешность расчета себестоимости",
    # Покупка автомобиля
    "автомобил": "Покупка автомобиля", "машин": "Покупка автомобиля", "авто": "Покупка автомобиля",
    # Прибыль (убыток) прошлых лет
    "убыт": "Прибыль (убыток) прошлых лет", "прибыл": "Прибыль (убыток) прошлых лет",
    # программист
    "программист": "программист", "разработчик": "программист", "девелопер": "программист",
    # Процент за перевод
    "процент": "Процент за перевод", "комисс": "Процент за перевод",
    # Прочее
    "прочее": "Прочее", "прочие": "Прочее",
    # РАБОЧИЕ
    "рабочи": "РАБОЧИЕ", "грузчик": "РАБОЧИЕ", "разнорабоч": "РАБОЧИЕ",
    # Разницы стоимости возврата
    "возврат": "Разницы стоимости возврата и фактической стоимости товаров",
    # Расходы Кусары Офис
    "кусар": "Расходы Кусары Офис",
    # Расходы на "Платон"
    "платон": "Расходы на Платон",
    # Расходы по лизинговым платежам
    "лизинг": "Расходы по лизинговым платежам за вычетом сумм амортизации", "амортизац": "Расходы по лизинговым платежам за вычетом сумм амортизации",
    # Расходы при конвертации валюты
    "конвертац": "Расходы при конвертации валюты",
    # САДУЛЛА
    "садулл": "САДУЛЛА",
    # САМИРА ЗП
    "самир": "САМИРА ЗП",
    # Сим карты
    "сим карт": "Сим карты", "симк": "Сим карты",
    # Списание на подарок
    "подарок": "Списание на подарок", "подар": "Списание на подарок",
    # Списание с долга родителей
    "долг родител": "Списание с долга родителей",
    # строй материалы
    "стройматериал": "строй материалы", "строй": "строй материалы", "цемент": "строй материалы", "кирпич": "строй материалы",
    # Такси
    "такси": "Такси", "яндекс": "Такси", "bolt": "Такси", "uber": "Такси",
    # ТЕХ РАБОТА
    "тех работ": "ТЕХ РАБОТА", "ремонт": "ТЕХ РАБОТА", "техник": "ТЕХ РАБОТА", "починк": "ТЕХ РАБОТА",
    # Торговый сбор
    "торговый сбор": "Торговый сбор", "торгсбор": "Торговый сбор",
    # УТЕРЯ
    "утер": "УТЕРЯ", "потер": "УТЕРЯ",
    # Формирование резервов по сомнительным долгам
    "сомнительн": "Формирование резервов по сомнительным долгам", "резерв": "Формирование резервов по сомнительным долгам",
    # ШАМИЛЬ
    "шамил": "ШАМИЛЬ",
    # Электроника
    "электроник": "Электроника", "компьютер": "Электроника", "ноутбук": "Электроника", "монитор": "Электроника", "принтер": "Электроника", "мышк": "Электроника", "клавиатур": "Электроника",
    # ЭРИК
    "эрик": "ЭРИК",
    # Зарплаты
    "зп": "САМИРА ЗП", "зарплат": "САМИРА ЗП", "аванс": "САМИРА ЗП",
    # Аренда / Офис
    "аренд": "Расходы Кусары Офис", "офис": "Расходы Кусары Офис", "помещени": "Расходы Кусары Офис",
    # Газ/свет
    "свет": "ИНТЕРНЕТ", "электричеств": "ИНТЕРНЕТ",
    # Бензин/топливо
    "бензин": "Газель", "топлив": "Газель", "заправк": "Газель",
    # Билет
    "билет": "ПЕРЕВОЗКА", "метро": "ПЕРЕВОЗКА",
    # Штраф/пошлина
    "штраф": "Налог за ИП", "пошлин": "Налог за ИП",
}

CATEGORIES_MAIN = ["Прочее", "Еда", "Аренда", "Зарплата", "Комунал", "Логистика", "Закупка", "Реклама", "Комиссии", "Офис"]

CATEGORIES_MOSCOW = [
    "Прочее", "Выбытия товаров в прошлых периодах", "Газель", "ЕДА", "ИНТЕРНЕТ",
    "КАНЦЕЛЯРИЯ", "Карго", "КОМАНДИРОВКА", "Курсовые разницы", "КУРЬЕР",
    "Лифт на складе", "МЕБЕЛЬ", "Мойка", "МУРАД", "НАЗИМ", "Налог за ИП", "НАУМ",
    "Начисленный НДС при выкупе многооборотной тары", "НДС Налогового агента",
    "нехватка", "Обмен долларов в рубли", "Обмен рублей в доллары", "Отдали Нариману",
    "ОТЕЛЬ", "Отклонение в стоимости товаров", "ОХРАНА", "парковка", "ПАТЕНТ",
    "ПЕРЕВОЗКА", "Переупаковка", "Погрешность расчета себестоимости",
    "Покупка автомобиля", "ПОТЕНТ", "Прибыль (убыток) прошлых лет", "программист",
    "Процент за перевод", "РАБОЧИЕ",
    "Разницы стоимости возврата и фактической стоимости товаров",
    "Расходы Кусары Офис", "Расходы на Платон",
    "Расходы по лизинговым платежам за вычетом сумм амортизации",
    "Расходы при конвертации валюты", "САДУЛЛА", "САМИРА ЗП", "Сим карты",
    "Списание на подарок", "Списание с долга родителей", "строй материалы",
    "Такси", "ТЕХ РАБОТА", "Торговый сбор", "УТЕРЯ",
    "Формирование резервов по сомнительным долгам", "Чингиз карго",
    "ШАМИЛЬ", "Электроника", "ЭРИК"
]

INCOME_CATEGORIES_MOSCOW = [
    "Прочее", "Реализация ОС", "Выручка от продаж",
    "Закрытие резервов по сомнительным долгам", "Курсовые разницы",
    "Доходы при конвертации валюты", "Прибыль (убыток) прошлых лет",
    "Разницы стоимости возврата и фактической стоимости товаров",
    "Отклонение в стоимости товаров", "ОПРИХОДОВАНИЕ", "ТЕХ РАБОТЫ",
    "Вложения", "Обмен долларов в рубли", "Прибыль от Обмена валют",
    "Обмен рублей в доллары", "ПАТЕНТ"
]

INCOME_CAT_MAP_MOSCOW = {
    "реализац": "Реализация ОС", "основн средств": "Реализация ОС",
    "выручк": "Выручка от продаж", "продаж": "Выручка от продаж", "продал": "Выручка от продаж", "реализ товар": "Выручка от продаж",
    "закрыти резерв": "Закрытие резервов по сомнительным долгам", "сомнительн": "Закрытие резервов по сомнительным долгам",
    "курсов": "Курсовые разницы",
    "конвертац": "Доходы при конвертации валюты",
    "прибыл": "Прибыль (убыток) прошлых лет", "убыт": "Прибыль (убыток) прошлых лет",
    "возврат": "Разницы стоимости возврата и фактической стоимости товаров",
    "отклонени": "Отклонение в стоимости товаров",
    "оприходован": "ОПРИХОДОВАНИЕ", "оприход": "ОПРИХОДОВАНИЕ",
    "тех работ": "ТЕХ РАБОТЫ", "ремонт": "ТЕХ РАБОТЫ",
    "вложени": "Вложения", "инвестиц": "Вложения",
    "обмен долл": "Обмен долларов в рубли",
    "обмен рубл": "Обмен рублей в доллары",
    "обмен валют": "Прибыль от Обмена валют",
    "патент": "ПАТЕНТ",
    "прочее": "Прочее", "прочие": "Прочее",
}

def get_cat_map(project):
    return _build_cat_map(project, "expense")

def get_income_cat_map(project):
    return _build_cat_map(project, "income")

def get_categories(project):
    return _get_cat_names(project, "expense")

def get_income_categories(project):
    return _get_cat_names(project, "income")

def _build_cat_map(project, cat_type):
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT name, keywords FROM categories WHERE project = ? AND cat_type = ?", (project, cat_type))
    rows = cur.fetchall(); conn.close()
    if not rows:
        # fallback to hardcoded
        if cat_type == "income":
            return {**INCOME_CAT_MAP_MOSCOW}
        return {**CAT_MAP_MAIN, **CAT_MAP_MOSCOW}
    result = {}
    for r in rows:
        kws = [k.strip() for k in r["keywords"].split(",") if k.strip()]
        for kw in kws:
            result[kw] = r["name"]
    return result

def _get_cat_names(project, cat_type):
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT name FROM categories WHERE project = ? AND cat_type = ? ORDER BY id", (project, cat_type))
    rows = cur.fetchall(); conn.close()
    if not rows:
        if cat_type == "income":
            return list(INCOME_CATEGORIES_MOSCOW)
        return list(set(CATEGORIES_MAIN + CATEGORIES_MOSCOW))
    return [r["name"] for r in rows]

async def fast_parse(text: str, kassas_list: list, current: str, default_curr: str, project: str = "main"):
    t_orig = text.strip()
    t = t_orig.lower()

    nums = re.findall(r'\b\d+(?:[.,]\d+)?\b', t)
    if not nums: return {"error": "Не найдена сумма. Напишите любую цифру. Пример: такси 15"}

    tx_type = "расход"
    is_obmen = False
    is_transfer = False
    is_income = False
    to_kassa = None
    
    income_words = ["доход", "приход", "получил", "выручк", "продал"]
    obmen_words = ["обмен", "размен", "поменя", "разменя", "конверт"]
    perevod_words = ["перевод", "переведи", "перекинь", "перекинул", "закинул", "скинул", "отправил"]
    
    if any(w in t for w in income_words):
        tx_type = "приход"
        is_income = True
    elif any(w in t for w in obmen_words):
        tx_type = "обмен"
        is_obmen = True
    else:
        if any(w in t for w in perevod_words):
            is_transfer = True
        
        t_clean_for_kassa = t.replace(current.lower(), "", 1)
        for k in kassas_list:
            if k.lower() in t_clean_for_kassa:
                is_transfer = True
                to_kassa = k
                break
        
        if not to_kassa and is_transfer:
            for k in kassas_list:
                if k.lower() in t:
                    to_kassa = k
                    break
                    
        if is_transfer:
            tx_type = "перевод"

    cat = "Прочее"
    found_cat_word = ""
    if is_income:
        cat_map = get_income_cat_map(project)
    else:
        cat_map = get_cat_map(project)
    
    words = t_orig.split()
    words_lower = t.split()
    
    def _kw_match(word, key):
        if word == key:
            return True
        if word.startswith(key) and len(key) >= 2:
            return True
        if key.startswith(word) and len(word) >= 3:
            return True
        mn = min(len(word), len(key))
        if mn >= 4 and word[:mn-1] == key[:mn-1]:
            return True
        return False

    for i, w in enumerate(words_lower):
        if len(w) < 2:
            continue
        for k, v in cat_map.items():
            if ' ' in k:
                if k in t:
                    cat = v
                    found_cat_word = words[i]
                    break
            elif _kw_match(w, k):
                cat = v
                found_cat_word = words[i]
                break
        if found_cat_word: break

    if tx_type == "перевод" and found_cat_word:
        tx_type = "расход"

    currency = default_curr
    cur_map = {"usd": "USD", "долл": "USD", "баксы": "USD", "баксов": "USD", "$": "USD", "rub": "RUB", "рубл": "RUB", "руб": "RUB", "₽": "RUB", "azn": "AZN", "азн": "AZN", "манат": "AZN", "₼": "AZN", "aed": "AED", "дирхам": "AED"}
    found_cur_word = ""
    for k, v in cur_map.items():
        if k in t.split() or k in t:
            currency = v
            found_cur_word = k
            break

    res = {"type": tx_type, "currency": currency, "kassa": current}

    if tx_type == "приход":
        amount_str = nums[0]
        if len(nums) > 1:
            best_num = max(nums, key=lambda x: float(x.replace(',', '.')))
            amount_str = best_num
        amount = float(amount_str.replace(',', '.'))
        if amount <= 0: return {"error": "ОШИБКА: Сумма должна быть больше 0"}
        res["amount"] = amount
        res["category"] = cat
        t_comment = t_orig
        t_comment = re.sub(r'(?i)\b' + re.escape(amount_str) + r'\b', '', t_comment, count=1)
        t_comment = re.sub(r'(?i)\b(?:доход|приход|получил)\b', '', t_comment)
        if found_cur_word:
            if not found_cur_word.isalnum():
                t_comment = t_comment.replace(found_cur_word, "", 1)
            else:
                t_comment = re.sub(r'(?i)\b' + re.escape(found_cur_word) + r'[а-яa-z]*\b', '', t_comment, count=1)
        t_comment = " ".join(t_comment.split())
        t_comment = re.sub(r'(?i)\b(?:за|на|по|в|к|с|от|до)\s*$', '', t_comment).strip()
        res["comment"] = t_comment

    elif tx_type == "обмен":
        if len(nums) < 1: return {"error": "Для обмена укажите сумму. Пример: разменял 100 на доллары"}
        amount_str = nums[0]
        amount = float(amount_str.replace(',', '.'))
        if amount <= 0: return {"error": "ОШИБКА: Сумма должна быть больше 0"}
        
        to_cur = None
        t_after_amount = t[t.find(amount_str)+len(amount_str):]
        for k, v in cur_map.items():
            if (k in t_after_amount.split() or k in t_after_amount) and v != currency:
                to_cur = v
                break
        
        if not to_cur:
            to_cur = "AZN" if currency != "AZN" else "USD"
        
        if len(nums) >= 2:
            rate = float(nums[1].replace(',', '.'))
            if rate <= 0: return {"error": "ОШИБКА: Курс должен быть больше 0"}
        else:
            rates = await get_rates()
            if not rates or currency not in rates or to_cur not in rates:
                return {"error": "Не удалось получить курс валют. Укажите курс вручную. Пример: обмен 100 на доллары по 1.7"}
            rate = round(rates[to_cur] / rates[currency], 6)
        
        res["amount"] = amount
        res["to_currency"] = to_cur
        res["rate"] = rate
        res["result_amount"] = round(amount * rate, 2)
        res["comment"] = t_orig

    elif tx_type == "перевод":
        amount_str = nums[0]
        amount = float(amount_str.replace(',', '.'))
        if amount <= 0: return {"error": "ОШИБКА: Сумма должна быть больше 0"}
        if not to_kassa: return {"error": "Не найдена касса-получатель. Укажите название кассы."}
        if to_kassa == current: return {"error": "Отправитель и получатель совпадают"}
        
        res["amount"] = amount
        res["to_kassa"] = to_kassa
        res["comment"] = t_orig

    elif tx_type == "расход":
        amount_str = nums[0]
        if len(nums) > 1:
            best_num = max(nums, key=lambda x: float(x.replace(',', '.')))
            amount_str = best_num
        
        amount = float(amount_str.replace(',', '.'))
        if amount <= 0: return {"error": "ОШИБКА: Сумма должна быть больше 0"}
        
        res["amount"] = amount
        res["category"] = cat
        
        t_comment = t_orig
        t_comment = re.sub(r'(?i)\b' + re.escape(amount_str) + r'\b', '', t_comment, count=1)
        t_comment = re.sub(r'(?i)\b(?:расход|трата)\b', '', t_comment)
        
        if found_cur_word:
            if not found_cur_word.isalnum():
                t_comment = t_comment.replace(found_cur_word, "", 1)
            else:
                t_comment = re.sub(r'(?i)\b' + re.escape(found_cur_word) + r'[а-яa-z]*\b', '', t_comment, count=1)
        
        t_comment = " ".join(t_comment.split())
        t_comment = re.sub(r'(?i)\b(?:за|на|по|в|к|с|от|до)\s*$', '', t_comment).strip()
        
        res["comment"] = t_comment

    return {"transactions": [res]}

def compute_balances(project):
    kassas, meta = ensure_kassas(project)
    conn = db_conn(); cur = conn.cursor()
    if kassas:
        placeholders = ",".join(["?"] * len(kassas))
        cur.execute(f"SELECT type, amount, currency, kassa, to_kassa, paid FROM transactions WHERE deleted = 0 AND (project = ? OR (kassa IN ({placeholders})) OR (to_kassa IN ({placeholders}))) ORDER BY id ASC", [project] + kassas + kassas)
    else:
        cur.execute("SELECT type, amount, currency, kassa, to_kassa, paid FROM transactions WHERE project = ? AND deleted = 0 ORDER BY id ASC", (project,))
    rows = cur.fetchall(); conn.close()
    balances = {k: {meta.get(k, {}).get("currency", "AZN"): 0.0} for k in kassas}
    for r in rows:
        if not r["paid"]: continue
        t_cur = r["currency"] or "AZN"; t_kassa = r["kassa"]; to_kassa = r["to_kassa"]
        if t_kassa not in balances: balances[t_kassa] = {}
        if t_cur not in balances[t_kassa]: balances[t_kassa][t_cur] = 0.0
        if r["type"] == "приход": balances[t_kassa][t_cur] += float(r["amount"])
        elif r["type"] == "расход": balances[t_kassa][t_cur] -= float(r["amount"])
        elif r["type"] == "перевод":
            balances[t_kassa][t_cur] -= float(r["amount"])
            if to_kassa:
                if to_kassa not in balances: balances[to_kassa] = {}
                if t_cur not in balances[to_kassa]: balances[to_kassa][t_cur] = 0.0
                balances[to_kassa][t_cur] += float(r["amount"])
    return {k: {c: round(v, 2) for c, v in curs.items()} for k, curs in balances.items()}, meta

# === ФОНОВЫЕ ЗАДАЧИ ===
async def check_reminders_loop():
    if not WEBPUSH_AVAILABLE: return
    while True:
        try:
            now = datetime.now()
            conn = db_conn()
            cur = conn.cursor()
            cur.execute("SELECT id, project, text, remind_at FROM notes WHERE is_done=0 AND is_notified=0 AND remind_at IS NOT NULL AND remind_at != ''")
            active_notes = cur.fetchall()
            
            for note in active_notes:
                remind_str = note["remind_at"]
                try:
                    remind_time = datetime.strptime(remind_str, "%Y-%m-%dT%H:%M")
                    if remind_time <= now:
                        cur.execute("UPDATE notes SET is_notified=1 WHERE id=?", (note["id"],))
                        cur.execute("SELECT id, sub_json FROM push_subscriptions WHERE project=?", (note["project"],))
                        subs = cur.fetchall()
                        for s in subs:
                            try:
                                await asyncio.to_thread(webpush,
                                    subscription_info=json.loads(s["sub_json"]),
                                    data=json.dumps({"title": "Cleo: Напоминание", "body": note["text"]}),
                                    vapid_private_key=VAPID_PRIVATE,
                                    vapid_claims={"sub": "mailto:cleo.parfum@mail.ru"}
                                )
                            except WebPushException as ex:
                                if ex.response and ex.response.status_code in (404, 410):
                                    cur.execute("DELETE FROM push_subscriptions WHERE id=?", (s["id"],))
                except Exception:
                    pass
            conn.commit()
            conn.close()
        except Exception: pass
        await asyncio.sleep(20)

@app.on_event("startup")
async def startup_event(): asyncio.create_task(check_reminders_loop())

# === МАРШРУТЫ ===
@app.get("/")
async def index(): return HTMLResponse(open(os.path.join(TEMPLATES_DIR, "index.html"), encoding="utf-8").read())

@app.post("/login")
async def login(request: Request, payload: LoginIn):
    check_rate_limit(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, pass_salt, pass_hash, totp_secret FROM users WHERE LOWER(username) = ?", (payload.username.strip().lower(),))
    row = cur.fetchone(); conn.close()
    pwd = payload.password.strip()
    if not row or not verify_password(pwd, row["pass_hash"], row["pass_salt"]): raise HTTPException(status_code=401, detail="Bad credentials")
    if not row["pass_hash"].startswith("$2b$"): upgrade_to_bcrypt(row["id"], pwd)
    if row["totp_secret"] and TOTP_AVAILABLE:
        request.session["pending_2fa_uid"] = int(row["id"])
        return {"status": "2fa_required"}
    request.session["uid"] = int(row["id"]); return {"status": "ok"}

class Verify2FAIn(BaseModel): code: str

@app.post("/login/2fa")
async def login_2fa(request: Request, payload: Verify2FAIn):
    check_rate_limit(request)
    uid = request.session.get("pending_2fa_uid")
    if not uid: raise HTTPException(status_code=401, detail="Сначала введите логин и пароль")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT totp_secret FROM users WHERE id = ?", (uid,))
    row = cur.fetchone(); conn.close()
    if not row or not row["totp_secret"]: raise HTTPException(status_code=400, detail="2FA не настроена")
    totp = pyotp.TOTP(row["totp_secret"])
    if not totp.verify(payload.code.strip(), valid_window=1):
        raise HTTPException(status_code=401, detail="Неверный код")
    request.session.pop("pending_2fa_uid", None)
    request.session["uid"] = int(uid)
    return {"status": "ok"}

@app.get("/api/2fa/setup")
async def setup_2fa(request: Request):
    if not TOTP_AVAILABLE: raise HTTPException(500, "pyotp не установлен")
    me = require_user(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT totp_secret FROM users WHERE id = ?", (me["id"],))
    row = cur.fetchone(); conn.close()
    if row and row["totp_secret"]:
        return {"enabled": True, "message": "2FA уже включена"}
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=me["username"], issuer_name="Cleo Finance")
    img = qrcode.make(uri)
    buf = QRBytesIO()
    img.save(buf, format="PNG")
    qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    request.session["pending_totp_secret"] = secret
    return {"enabled": False, "qr": f"data:image/png;base64,{qr_b64}", "secret": secret}

class Enable2FAIn(BaseModel): code: str

@app.post("/api/2fa/enable")
async def enable_2fa(request: Request, payload: Enable2FAIn):
    if not TOTP_AVAILABLE: raise HTTPException(500, "pyotp не установлен")
    me = require_user(request)
    secret = request.session.get("pending_totp_secret")
    if not secret: raise HTTPException(400, "Сначала вызовите /api/2fa/setup")
    totp = pyotp.TOTP(secret)
    if not totp.verify(payload.code.strip(), valid_window=1):
        raise HTTPException(400, "Неверный код. Попробуйте ещё раз.")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, me["id"]))
    conn.commit(); conn.close()
    request.session.pop("pending_totp_secret", None)
    return {"status": "ok", "message": "2FA включена"}

@app.post("/api/2fa/disable")
async def disable_2fa(request: Request):
    me = require_user(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("UPDATE users SET totp_secret = NULL WHERE id = ?", (me["id"],))
    conn.commit(); conn.close()
    return {"status": "ok", "message": "2FA отключена"}

@app.post("/logout")
async def logout(request: Request): request.session.clear(); return {"status": "ok"}

@app.get("/api/me")
async def me(request: Request): 
    user = require_user(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT totp_secret FROM users WHERE id = ?", (user["id"],))
    row = cur.fetchone(); conn.close()
    has_2fa = bool(row and row["totp_secret"]) if row else False
    return {
        "username": user["username"], 
        "display_name": user["display_name"], 
        "is_admin": int(user.get("is_admin", 0)), 
        "project_title": user.get("project_title", "Cleo Finance"),
        "default_kassa": user.get("default_kassa"),
        "has_2fa": has_2fa,
        "can_adjust_balance": int(user.get("can_adjust_balance", 0)),
        "is_developer": int(user.get("is_developer", 0))
    }

@app.get("/api/rates")
async def api_rates(request: Request): require_user(request); return await get_rates()

@app.get("/api/categories")
async def api_categories(request: Request):
    me = require_user(request)
    return {
        "categories": get_categories(me["project"]),
        "income_categories": get_income_categories(me["project"])
    }

@app.get("/api/data")
async def get_data(request: Request, kassa: str = None):
    me = require_user(request)
    kassas, meta = ensure_kassas(me["project"])
    target_kassa = kassa if (kassa in kassas) else (kassas[0] if kassas else "Основная")
    conn = db_conn(); cur = conn.cursor()
    if kassas:
        placeholders = ",".join(["?"] * len(kassas))
        cur.execute(f"SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, src, dst, paid, is_adjustment FROM transactions WHERE deleted = 0 AND (project = ? OR (kassa IN ({placeholders})) OR (to_kassa IN ({placeholders}))) ORDER BY id ASC", [me["project"]] + kassas + kassas)
    else:
        cur.execute("SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, src, dst, paid, is_adjustment FROM transactions WHERE project = ? AND deleted = 0 ORDER BY id ASC", (me["project"],))
    rows = cur.fetchall(); conn.close()
    balances = {k: {meta.get(k, {}).get("currency", "AZN"): 0.0} for k in kassas}
    history = []
    for r in rows:
        t_cur = r["currency"] or "AZN"; t_kassa = r["kassa"]; to_kassa = r["to_kassa"]
        if r["paid"]:
            if t_kassa not in balances: balances[t_kassa] = {}
            if t_cur not in balances[t_kassa]: balances[t_kassa][t_cur] = 0.0
            if r["type"] == "приход": balances[t_kassa][t_cur] += r["amount"]
            elif r["type"] == "расход": balances[t_kassa][t_cur] -= r["amount"]
            elif r["type"] == "перевод":
                balances[t_kassa][t_cur] -= r["amount"]
                if to_kassa:
                    if to_kassa not in balances: balances[to_kassa] = {}
                    if t_cur not in balances[to_kassa]: balances[to_kassa][t_cur] = 0.0
                    balances[to_kassa][t_cur] += r["amount"]
        if r["is_adjustment"]: continue
        if t_kassa == target_kassa or (r["type"] == "перевод" and to_kassa == target_kassa):
            ost_snapshot = {c: round(v, 2) for c, v in balances.get(target_kassa, {}).items() if round(v, 2) != 0 or c == t_cur}
            history.append([r["id"], r["date"], r["type"], r["amount"], r["category"], r["comment"], t_kassa, r["who"], to_kassa, ost_snapshot, t_cur, r["paid"], None])
    # Filter history to current month only, return total count
    current_month = datetime.now().strftime("%Y-%m")
    filtered = [h for h in history if h[1][:7] == current_month]
    total_history = len(history)
    # Calculate unpaid total per currency for target kassa
    unpaid_totals = {}
    for h in history:
        if not h[11]:  # paid == 0
            h_type, h_amount, h_cur = h[2], h[3], h[10]
            if h_type == "расход":
                unpaid_totals[h_cur] = unpaid_totals.get(h_cur, 0.0) + h_amount
            elif h_type == "приход":
                unpaid_totals[h_cur] = unpaid_totals.get(h_cur, 0.0) + h_amount
            elif h_type == "перевод":
                unpaid_totals[h_cur] = unpaid_totals.get(h_cur, 0.0) + h_amount
    unpaid_totals = {c: round(v, 2) for c, v in unpaid_totals.items() if round(v, 2) != 0}
    return {"kassas": kassas, "kassa_meta": meta, "balances": {k: {c: round(v, 2) for c, v in cur.items()} for k, cur in balances.items()}, "history": filtered, "total_history": total_history, "unpaid_totals": unpaid_totals}

@app.get("/api/sparkline")
async def get_sparkline(request: Request, kassa: str = None, days: int = 14):
    me = require_user(request)
    kassas, meta = ensure_kassas(me["project"])
    target = kassa if (kassa in kassas) else (kassas[0] if kassas else None)
    if not target:
        return {"points": []}
    def_cur = meta.get(target, {}).get("currency", "AZN")
    conn = db_conn(); cur = conn.cursor()
    if kassas:
        placeholders = ",".join(["?"] * len(kassas))
        cur.execute(f"SELECT date, type, amount, currency, kassa, to_kassa FROM transactions WHERE deleted = 0 AND (project = ? OR (kassa IN ({placeholders})) OR (to_kassa IN ({placeholders}))) ORDER BY id ASC", [me["project"]] + kassas + kassas)
    else:
        cur.execute("SELECT date, type, amount, currency, kassa, to_kassa FROM transactions WHERE project = ? AND deleted = 0 ORDER BY id ASC", (me["project"],))
    rows = cur.fetchall(); conn.close()
    from collections import defaultdict
    daily = defaultdict(float)
    bal = 0.0
    for r in rows:
        t_cur = r["currency"] or "AZN"
        if t_cur != def_cur:
            continue
        day = r["date"][:10]
        if r["kassa"] == target:
            if r["type"] == "приход":
                bal += r["amount"]
            elif r["type"] == "расход":
                bal -= r["amount"]
            elif r["type"] == "перевод":
                bal -= r["amount"]
        if r["to_kassa"] == target and r["type"] == "перевод":
            if t_cur == def_cur:
                bal += r["amount"]
        daily[day] = round(bal, 2)
    if not daily:
        return {"points": []}
    from datetime import timedelta
    end = datetime.now().date()
    start = end - timedelta(days=days - 1)
    points = []
    last_val = 0.0
    all_days = sorted(daily.keys())
    for d in all_days:
        if d < start.isoformat():
            last_val = daily[d]
    for i in range(days):
        d = (start + timedelta(days=i)).isoformat()
        if d in daily:
            last_val = daily[d]
        points.append(last_val)
    return {"points": points}

@app.get("/api/chart_data")
async def get_chart_data(request: Request, kassa: str = None, period: str = "7d"):
    me = require_user(request)
    kassas, meta = ensure_kassas(me["project"])
    if not kassa or kassa == "null":
        kassa = me.get("default_kassa") or (kassas[0] if kassas else None)
    target = kassa if (kassa in kassas) else (kassas[0] if kassas else None)
    if not target:
        return {"labels": [], "values": [], "incomes": [], "expenses": []}
    def_cur = meta.get(target, {}).get("currency", "AZN")
    conn = db_conn(); cur = conn.cursor()
    if kassas:
        placeholders = ",".join(["?"] * len(kassas))
        cur.execute(f"SELECT date, type, amount, currency, kassa, to_kassa FROM transactions WHERE deleted = 0 AND (project = ? OR (kassa IN ({placeholders})) OR (to_kassa IN ({placeholders}))) ORDER BY id ASC", [me["project"]] + kassas + kassas)
    else:
        cur.execute("SELECT date, type, amount, currency, kassa, to_kassa FROM transactions WHERE project = ? AND deleted = 0 ORDER BY id ASC", (me["project"],))
    rows = cur.fetchall(); conn.close()
    from collections import defaultdict
    from datetime import timedelta

    daily_bal = defaultdict(float)
    daily_inc = defaultdict(float)
    daily_exp = defaultdict(float)
    bal = 0.0
    for r in rows:
        t_cur = r["currency"] or "AZN"
        if t_cur != def_cur:
            continue
        day = r["date"][:10]
        if r["kassa"] == target:
            if r["type"] == "приход":
                bal += r["amount"]
                daily_inc[day] += r["amount"]
            elif r["type"] == "расход":
                bal -= r["amount"]
                daily_exp[day] += r["amount"]
            elif r["type"] == "перевод":
                bal -= r["amount"]
                daily_exp[day] += r["amount"]
        if r["to_kassa"] == target and r["type"] == "перевод":
            if t_cur == def_cur:
                bal += r["amount"]
                daily_inc[day] += r["amount"]
        daily_bal[day] = round(bal, 2)

    end = datetime.now().date()
    if period == "24h":
        days = 1
    elif period == "30d":
        days = 30
    else:
        days = 7

    start = end - timedelta(days=days - 1)
    labels = []
    values = []
    incomes = []
    expenses = []
    last_val = 0.0
    all_days = sorted(daily_bal.keys())
    for d in all_days:
        if d < start.isoformat():
            last_val = daily_bal[d]
    for i in range(days):
        d = (start + timedelta(days=i)).isoformat()
        if d in daily_bal:
            last_val = daily_bal[d]
        labels.append(d[5:])  # MM-DD
        values.append(last_val)
        incomes.append(round(daily_inc.get(d, 0), 2))
        expenses.append(round(daily_exp.get(d, 0), 2))
    return {"labels": labels, "values": values, "incomes": incomes, "expenses": expenses, "currency": def_cur}

@app.post("/api/transaction")
async def add_transaction(request: Request, tx: TxIn):
    me = require_user(request); kassas, _ = ensure_kassas(me["project"])
    if tx.kassa not in kassas: raise HTTPException(400, "Unknown kassa")
    conn = db_conn(); cur = conn.cursor()
    date = datetime.now().strftime("%Y-%m-%d %H:%M:%S"); who = me["display_name"]
    created_tx_id = None
    if tx.type == "обмен":
        cur.execute("INSERT INTO transactions (date, type, amount, currency, category, comment, kassa, who, project) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (date, "расход", tx.amount, tx.currency, "Обмен", f"Конвертация в {tx.to_currency} по курсу {tx.rate}", tx.kassa, who, me["project"]))
        cur.execute("INSERT INTO transactions (date, type, amount, currency, category, comment, kassa, who, project) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (date, "приход", round(tx.amount * tx.rate, 2), tx.to_currency, "Обмен", f"Получено из {tx.currency} по курсу {tx.rate}", tx.kassa, who, me["project"]))
    elif tx.type == "перевод" and tx.to_currency and tx.rate and tx.to_kassa:
        result_amt = tx.result_amount or round(tx.amount * tx.rate, 2)
        comment = tx.comment or f"Перевод с обменом {tx.currency}→{tx.to_currency} курс {tx.rate}"
        cur.execute("INSERT INTO transactions (date, type, amount, currency, category, comment, kassa, who, to_kassa, project) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (date, "расход", tx.amount, tx.currency, "Перевод с обменом", comment, tx.kassa, who, tx.to_kassa, me["project"]))
        cur.execute("INSERT INTO transactions (date, type, amount, currency, category, comment, kassa, who, to_kassa, project) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (date, "приход", result_amt, tx.to_currency, "Перевод с обменом", comment, tx.to_kassa, who, tx.kassa, me["project"]))
    else:
        cur.execute("INSERT INTO transactions (date, type, amount, currency, category, comment, kassa, who, to_kassa, src, dst, project) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (date, tx.type, tx.amount, (tx.currency or "AZN").upper(), tx.category or "", tx.comment or "", tx.kassa, who, tx.to_kassa, tx.src or None, tx.dst or None, me["project"]))
        created_tx_id = cur.lastrowid
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.delete("/api/transaction/{tx_id}")
async def delete_specific_tx(request: Request, tx_id: int):
    me = require_admin(request); conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa FROM transactions WHERE id = ? AND project = ? AND deleted = 0", (tx_id, me["project"]))
    old = cur.fetchone()
    if old:
        log_audit("delete_transaction", me, "transaction", tx_id, json.dumps(dict(old), ensure_ascii=False), me["project"])
    cur.execute("UPDATE transactions SET deleted = 1, deleted_at = ? WHERE id = ? AND project = ?", (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), tx_id, me["project"]))
    conn.commit(); conn.close(); return {"status": "ok"}

@app.get("/api/transactions/deleted")
async def get_deleted_transactions(request: Request):
    me = require_admin(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, deleted_at FROM transactions WHERE project = ? AND deleted = 1 ORDER BY deleted_at DESC", (me["project"],))
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

@app.put("/api/transaction/{tx_id}/restore")
async def restore_transaction(request: Request, tx_id: int):
    me = require_admin(request); conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id FROM transactions WHERE id = ? AND project = ? AND deleted = 1", (tx_id, me["project"]))
    if not cur.fetchone():
        conn.close(); raise HTTPException(404, "Удалённая транзакция не найдена")
    cur.execute("UPDATE transactions SET deleted = 0, deleted_at = NULL WHERE id = ?", (tx_id,))
    log_audit("restore_transaction", me, "transaction", tx_id, None, me["project"])
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.put("/api/transaction/{tx_id}/paid")
async def toggle_paid(request: Request, tx_id: int):
    me = require_admin(request); conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, paid FROM transactions WHERE id = ? AND project = ? AND deleted = 0", (tx_id, me["project"]))
    row = cur.fetchone()
    if not row: conn.close(); raise HTTPException(404, "Транзакция не найдена")
    new_val = 0 if row["paid"] else 1
    cur.execute("UPDATE transactions SET paid = ? WHERE id = ? AND project = ?", (new_val, tx_id, me["project"]))
    conn.commit(); conn.close()
    return {"status": "ok", "paid": new_val, "sent_1c_status": None}

@app.post("/api/admin/migrate-bank-obsh")
async def migrate_bank_obsh(request: Request):
    me = require_admin(request); conn = db_conn(); cur = conn.cursor()
    # 1. Переводы "Банк общ" → "Кусары Азн" превращаем в расход из "Банк"
    cur.execute("UPDATE transactions SET kassa = 'Банк', type = 'расход', to_kassa = NULL WHERE kassa = 'Банк общ' AND type = 'перевод' AND to_kassa = 'Кусары Азн'")
    r1 = cur.rowcount
    # 2. Остальные транзакции из "Банк общ" → "Банк"
    cur.execute("UPDATE transactions SET kassa = 'Банк' WHERE kassa = 'Банк общ'")
    r2 = cur.rowcount
    # 3. Если "Банк общ" был получателем — меняем на "Банк"
    cur.execute("UPDATE transactions SET to_kassa = 'Банк' WHERE to_kassa = 'Банк общ'")
    r3 = cur.rowcount
    # 4. Удалить кассу
    cur.execute("UPDATE kassas SET deleted = 1 WHERE name = 'Банк общ'")
    r4 = cur.rowcount
    conn.commit(); conn.close()
    return {"status": "ok", "transfers_to_expense": r1, "moved_to_bank": r2, "to_kassa_fixed": r3, "kassa_deleted": r4}

@app.get("/api/notes")
async def get_notes(request: Request):
    me = require_user(request); conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, text, remind_at, is_done FROM notes WHERE project = ? ORDER BY is_done ASC, remind_at ASC, id DESC", (me["project"],))
    notes = [dict(r) for r in cur.fetchall()]; conn.close(); return {"notes": notes}

@app.post("/api/notes")
async def add_note(request: Request, payload: NoteIn):
    me = require_user(request); conn = db_conn(); cur = conn.cursor()
    cur.execute("INSERT INTO notes (project, text, remind_at) VALUES (?, ?, ?)", (me["project"], payload.text.strip(), payload.remind_at))
    conn.commit(); conn.close(); return {"status": "ok"}

@app.delete("/api/notes/{note_id}")
async def delete_note(request: Request, note_id: int):
    me = require_user(request); conn = db_conn(); cur = conn.cursor()
    cur.execute("DELETE FROM notes WHERE id = ? AND project = ?", (note_id, me["project"])); conn.commit(); conn.close(); return {"status": "ok"}

@app.put("/api/notes/{note_id}/done")
async def toggle_note_done(request: Request, note_id: int):
    me = require_user(request); conn = db_conn(); cur = conn.cursor()
    cur.execute("UPDATE notes SET is_done = 1 - is_done WHERE id = ? AND project = ?", (note_id, me["project"])); conn.commit(); conn.close(); return {"status": "ok"}

@app.get("/api/push/key")
async def get_push_key():
    if not VAPID_PUBLIC: raise HTTPException(500, "Push is not configured")
    return {"publicKey": VAPID_PUBLIC}

@app.post("/api/push/subscribe")
async def subscribe_push(request: Request):
    me = require_user(request)
    data = await request.json()
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id FROM push_subscriptions WHERE project=? AND sub_json=?", (me["project"], json.dumps(data)))
    if not cur.fetchone():
        cur.execute("INSERT INTO push_subscriptions (project, sub_json) VALUES (?, ?)", (me["project"], json.dumps(data)))
        conn.commit()
    conn.close()
    return {"status": "ok"}

@app.post("/api/push/unsubscribe")
async def unsubscribe_push(request: Request):
    me = require_user(request)
    data = await request.json()
    conn = db_conn(); cur = conn.cursor()
    cur.execute("DELETE FROM push_subscriptions WHERE project=? AND sub_json=?", (me["project"], json.dumps(data)))
    conn.commit()
    conn.close()
    return {"status": "ok"}

@app.post("/api/parse_text")
async def parse_text(request: Request, req: ParseRequest):
    me = require_user(request)
    text = (req.text or "").strip()
    if not text: return {"error": "Пустой ввод"}
    kassas, meta = ensure_kassas(me["project"])
    kassas_list = req.kassas or kassas
    current = req.current_kassa if req.current_kassa in kassas_list else (kassas_list[0] if kassas_list else "Основная")
    default_curr = meta.get(current, {}).get("currency", "AZN")
    try: return await fast_parse(text, kassas_list, current, default_curr, me["project"])
    except Exception as e: return {"error": f"Ошибка: {str(e)}"}

# === НАСТРОЙКИ (ПРОФИЛЬ И КАССЫ) ===

@app.post("/api/settings/name")
async def change_name(request: Request, payload: ChangeNameIn):
    me = require_user(request)
    if not payload.display_name.strip(): raise HTTPException(status_code=400, detail="Имя не может быть пустым")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT pass_salt, pass_hash FROM users WHERE id = ?", (me["id"],))
    row = cur.fetchone()
    if not row or not verify_password(payload.current_password, row["pass_hash"], row["pass_salt"]):
        conn.close(); raise HTTPException(status_code=400, detail="Неверный текущий пароль")
    cur.execute("UPDATE users SET display_name = ? WHERE id = ?", (payload.display_name.strip(), me["id"]))
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.post("/api/settings/password")
async def change_password(request: Request, payload: ChangePassIn):
    me = require_user(request)
    if not payload.new_password or len(payload.new_password) < 4: raise HTTPException(status_code=400, detail="Новый пароль должен быть от 4 символов")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT pass_salt, pass_hash FROM users WHERE id = ?", (me["id"],))
    row = cur.fetchone()
    if not row or not verify_password(payload.current_password, row["pass_hash"], row["pass_salt"]):
        conn.close(); raise HTTPException(status_code=400, detail="Неверный текущий пароль")
    new_hash = hash_password_bcrypt(payload.new_password)
    cur.execute("UPDATE users SET pass_salt = ?, pass_hash = ? WHERE id = ?", ("bcrypt", new_hash, me["id"]))
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.post("/api/settings/default_kassa")
async def set_default_kassa(request: Request, payload: DefaultKassaIn):
    me = require_user(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("UPDATE users SET default_kassa = ? WHERE id = ?", (payload.default_kassa, me["id"]))
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.post("/api/kassa")
async def add_kassa(request: Request, payload: NewKassaIn):
    me = require_admin(request); project = me["project"]
    new_name = payload.name.strip()
    if not new_name: raise HTTPException(status_code=400, detail="Имя кассы не может быть пустым")
    curcode = (payload.currency or "AZN").upper()
    if curcode not in ("AZN", "RUB", "AED", "USD"): raise HTTPException(status_code=400, detail="Валюта только AZN/RUB/AED/USD")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id FROM kassas WHERE name = ? AND project = ?", (new_name, project))
    if cur.fetchone():
        conn.close(); raise HTTPException(status_code=400, detail="Касса с таким именем уже существует")
    cur.execute("INSERT INTO kassas (project, name, currency, is_shared) VALUES (?, ?, ?, 0)", (project, new_name, curcode))
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.post("/api/kassa/{name}/share")
async def share_kassa(request: Request, name: str):
    me = require_admin(request); project = me["project"]
    name = name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Имя кассы не может быть пустым")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, is_shared FROM kassas WHERE project = ? AND name = ?", (project, name))
    row = cur.fetchone()
    if not row:
        conn.close(); raise HTTPException(status_code=400, detail="Касса не найдена в текущем проекте")
    if int(row["is_shared"] or 0) == 1:
        conn.close(); raise HTTPException(status_code=400, detail="Эта касса уже общая")
    cur.execute("UPDATE kassas SET is_shared = 1 WHERE id = ?", (row["id"],))
    log_audit("share_kassa", me, "kassa", row["id"], json.dumps({"name": name, "is_shared": 1}, ensure_ascii=False), project)
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.get("/api/admin/kassas")
async def admin_kassas(request: Request, project: str = "main"):
    require_admin(request)
    kassas, meta = ensure_kassas(project)
    return {"kassas": [{"name": k, "currency": meta[k]["currency"], "is_shared": meta[k]["is_shared"]} for k in kassas]}

class RenameKassaIn(BaseModel): new_name: str
class DeleteKassaIn(BaseModel): password: str

@app.put("/api/kassa/{name}/rename")
async def rename_kassa(request: Request, name: str, payload: RenameKassaIn):
    me = require_admin(request); project = me["project"]
    old_name = name.strip(); new_name = payload.new_name.strip()
    if not new_name: raise HTTPException(status_code=400, detail="Новое имя кассы не может быть пустым")
    if old_name == new_name: raise HTTPException(status_code=400, detail="Новое имя совпадает со старым")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id FROM kassas WHERE name = ? AND project = ?", (old_name, project))
    if not cur.fetchone():
        conn.close(); raise HTTPException(status_code=400, detail="Касса не найдена")
    cur.execute("SELECT id FROM kassas WHERE name = ? AND project = ?", (new_name, project))
    if cur.fetchone():
        conn.close(); raise HTTPException(status_code=400, detail="Касса с таким именем уже существует")
    cur.execute("UPDATE kassas SET name = ? WHERE name = ? AND project = ?", (new_name, old_name, project))
    cur.execute("UPDATE transactions SET kassa = ? WHERE kassa = ? AND project = ?", (new_name, old_name, project))
    cur.execute("UPDATE transactions SET to_kassa = ? WHERE to_kassa = ? AND project = ?", (new_name, old_name, project))
    cur.execute("UPDATE users SET default_kassa = ? WHERE default_kassa = ? AND project = ?", (new_name, old_name, project))
    log_audit("rename_kassa", me, "kassa", None, json.dumps({"old_name": old_name, "new_name": new_name}, ensure_ascii=False), project)
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.delete("/api/kassa/{name}")
async def delete_kassa(request: Request, name: str, payload: DeleteKassaIn):
    me = require_admin(request); project = me["project"]
    name = name.strip()
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT pass_salt, pass_hash FROM users WHERE id = ?", (me["id"],))
    row = cur.fetchone()
    if not row or not verify_password(payload.password, row["pass_hash"], row["pass_salt"]):
        conn.close(); raise HTTPException(status_code=400, detail="Неверный пароль")
    cur.execute("SELECT COUNT(*) FROM kassas WHERE project = ? AND deleted = 0", (project,))
    if cur.fetchone()[0] <= 1:
        conn.close(); raise HTTPException(status_code=400, detail="Нельзя удалить единственную кассу")
    cur.execute("UPDATE kassas SET deleted = 1 WHERE project = ? AND name = ? AND deleted = 0", (project, name))
    if cur.rowcount == 0:
        conn.close(); raise HTTPException(status_code=400, detail="Касса не найдена")
    log_audit("delete_kassa", me, "kassa", None, json.dumps({"name": name}, ensure_ascii=False), project)
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.get("/api/admin/deleted_kassas")
async def admin_deleted_kassas(request: Request, project: str = "main"):
    require_admin(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, name, currency, project, is_shared FROM kassas WHERE deleted = 1 AND project = ? ORDER BY id", (project,))
    rows = [dict(r) for r in cur.fetchall()]; conn.close()
    return {"kassas": rows}

@app.post("/api/admin/restore_kassa/{kassa_id}")
async def admin_restore_kassa(request: Request, kassa_id: int):
    me = require_admin(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, name FROM kassas WHERE id = ? AND deleted = 1", (kassa_id,))
    row = cur.fetchone()
    if not row: conn.close(); raise HTTPException(404, "Удалённая касса не найдена")
    cur.execute("UPDATE kassas SET deleted = 0 WHERE id = ?", (kassa_id,))
    log_audit("restore_kassa", me, "kassa", kassa_id, json.dumps({"name": row["name"]}, ensure_ascii=False), me["project"])
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.get("/api/excel")
async def get_excel(request: Request, kassa: str):
    me = require_user(request); project = me["project"]
    kassas, _meta = ensure_kassas(project)
    if kassa != "all" and kassa not in kassas: raise HTTPException(status_code=400, detail="Касса не найдена")
    
    conn = db_conn(); cur = conn.cursor()
    if kassas:
        placeholders = ",".join(["?"] * len(kassas))
        cur.execute(f"SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, src, dst, paid FROM transactions WHERE deleted = 0 AND (project = ? OR (kassa IN ({placeholders})) OR (to_kassa IN ({placeholders}))) ORDER BY id ASC", [project] + kassas + kassas)
    else:
        cur.execute("SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, src, dst, paid FROM transactions WHERE project = ? AND deleted = 0 ORDER BY id ASC", (project,))
    rows = cur.fetchall(); conn.close()
    
    export_data = []; balances = {k: {} for k in kassas}
    cur_sym_map = {"USD": "$", "RUB": "₽", "AZN": "₼", "AED": "AED"}

    for r in rows:
        date = r["date"]; t_type = r["type"]; amount = float(r["amount"]); t_cur = r["currency"] or "AZN"
        cat = r["category"]; comment = r["comment"]; t_kassa = r["kassa"]; who = r["who"]; to_kassa = r["to_kassa"]
        src = r["src"]; dst = r["dst"]

        if not r["paid"]:
            continue  # В Excel только оплаченные транзакции

        if t_kassa not in balances: balances[t_kassa] = {}
        if t_cur not in balances[t_kassa]: balances[t_kassa][t_cur] = 0.0

        if t_type == "приход": balances[t_kassa][t_cur] += amount
        elif t_type == "расход": balances[t_kassa][t_cur] -= amount
        elif t_type == "перевод":
            balances[t_kassa][t_cur] -= amount
            if to_kassa:
                if to_kassa not in balances: balances[to_kassa] = {}
                if t_cur not in balances[to_kassa]: balances[to_kassa][t_cur] = 0.0
                balances[to_kassa][t_cur] += amount

        if kassa == "all" or (t_kassa == kassa) or (t_type == "перевод" and to_kassa == kassa):
            deb, cred, move = "", "", ""
            target_kassa_for_balance = t_kassa if kassa == "all" else kassa

            if t_type == "приход" and (kassa == "all" or t_kassa == kassa):
                deb = amount
                if src or dst: move = f"{(src or '').strip()}→{(dst or '').strip()}".strip("→")
            elif t_type == "расход" and (kassa == "all" or t_kassa == kassa):
                cred = amount
            elif t_type == "перевод":
                move = f"{t_kassa}-{to_kassa}"
                if kassa == "all":
                    cred = amount
                else:
                    if t_kassa == kassa: cred = amount
                    elif to_kassa == kassa: deb = amount

            ost_snapshot = {c: round(v, 2) for c, v in balances.get(target_kassa_for_balance, {}).items() if round(v, 2) != 0 or c == t_cur}
            ost_str = " | ".join([f"{v} {cur_sym_map.get(c, c)}" for c, v in ost_snapshot.items()])

            export_data.append({"Дата": date, "Касса": t_kassa, "Дебет": deb, "Кредит": cred, "Валюта": t_cur, "Категория": cat, "Комментарий": comment, "Перемещение": move, "Остаток": ost_str, "Кто": who})

            if kassa == "all" and t_type == "перевод" and to_kassa:
                ost_snapshot_to = {c: round(v, 2) for c, v in balances.get(to_kassa, {}).items() if round(v, 2) != 0 or c == t_cur}
                ost_str_to = " | ".join([f"{v} {cur_sym_map.get(c, c)}" for c, v in ost_snapshot_to.items()])
                export_data.append({"Дата": date, "Касса": to_kassa, "Дебет": amount, "Кредит": "", "Валюта": t_cur, "Категория": cat, "Комментарий": comment, "Перемещение": move, "Остаток": ost_str_to, "Кто": who})

    df = pd.DataFrame(export_data)
    out = BytesIO()
    with pd.ExcelWriter(out, engine="openpyxl") as writer:
        df.to_excel(writer, sheet_name="Transactions", index=False)
        ws = writer.sheets["Transactions"]
        for col in ws.columns:
            max_len = 0
            col_letter = col[0].column_letter
            for cell in col:
                val = str(cell.value) if cell.value is not None else ""
                # Кириллица шире латиницы в Excel — считаем её как 1.5 символа
                cell_len = sum(1.5 if ord(c) > 127 else 1 for c in val)
                if cell_len > max_len:
                    max_len = cell_len
            ws.column_dimensions[col_letter].width = min(max_len + 3, 60)
    
    real_filename = "all_kassas.xlsx" if kassa == "all" else f"kassa_{kassa}.xlsx"
    safe_filename = "all_kassas.xlsx" if kassa == "all" else "kassa.xlsx"
    
    headers = {"Content-Disposition": f"attachment; filename=\"{safe_filename}\"; filename*=utf-8''{quote(real_filename)}"}
    return StreamingResponse(BytesIO(out.getvalue()), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers=headers)




# === ГОЛОСОВОЙ ВВОД (VOSK) ===

import sys as _sys
import glob as _glob

_vosk_candidates = _glob.glob("/opt/vosk-env/lib/python3*/site-packages")
for _p in _vosk_candidates:
    if _p not in _sys.path:
        _sys.path.insert(0, _p)

VOSK_MODEL_PATH = "/opt/vosk-models/vosk-model-small-ru-0.22"
_vosk_model = None
_KaldiRecognizer = None

def get_vosk_model():
    global _vosk_model, _KaldiRecognizer
    if _vosk_model is None:
        try:
            import vosk
            vosk.SetLogLevel(-1)
            _vosk_model = vosk.Model(VOSK_MODEL_PATH)
            _KaldiRecognizer = vosk.KaldiRecognizer
        except Exception as e:
            raise RuntimeError(f"Vosk не загружен: {e}")
    return _vosk_model

# Конвертер числительных в цифры (русский)
_ONES = {
    "ноль": 0, "нуль": 0,
    "один": 1, "одна": 1, "одну": 1,
    "два": 2, "две": 2,
    "три": 3, "четыре": 4, "пять": 5, "шесть": 6,
    "семь": 7, "восемь": 8, "девять": 9, "десять": 10,
    "одиннадцать": 11, "двенадцать": 12, "тринадцать": 13,
    "четырнадцать": 14, "пятнадцать": 15, "шестнадцать": 16,
    "семнадцать": 17, "восемнадцать": 18, "девятнадцать": 19,
    "двадцать": 20, "тридцать": 30, "сорок": 40,
    "пятьдесят": 50, "шестьдесят": 60, "семьдесят": 70,
    "восемьдесят": 80, "девяносто": 90,
    "сто": 100, "двести": 200, "триста": 300, "четыреста": 400,
    "пятьсот": 500, "шестьсот": 600, "семьсот": 700,
    "восемьсот": 800, "девятьсот": 900,
}
_MULTIPLIERS = {
    "тысяча": 1000, "тысячи": 1000, "тысяч": 1000,
    "миллион": 1_000_000, "миллиона": 1_000_000, "миллионов": 1_000_000,
}

def words_to_numbers(text: str) -> str:
    words = text.split()
    result = []
    i = 0
    while i < len(words):
        w = words[i].lower()
        if w in _ONES:
            # Собираем группу числительных
            acc = _ONES[w]
            i += 1
            while i < len(words):
                nw = words[i].lower()
                if nw in _MULTIPLIERS:
                    acc *= _MULTIPLIERS[nw]
                    i += 1
                elif nw in _ONES:
                    acc += _ONES[nw]
                    i += 1
                else:
                    break
            result.append(str(acc))
        elif w in _MULTIPLIERS:
            result.append(str(_MULTIPLIERS[w]))
            i += 1
        else:
            result.append(words[i])
            i += 1
    return " ".join(result)

_voice_tokens = {}  # token -> (uid, expires)

@app.get("/api/voice-token")
async def voice_token(request: Request):
    me = get_user_from_session(request)
    if not me:
        raise HTTPException(401, "Unauthorized")
    token = secrets.token_hex(16)
    _voice_tokens[token] = (me["id"], time.time() + 60)
    return {"token": token}

@app.websocket("/ws/voice")
async def voice_websocket(websocket: WebSocket):
    await websocket.accept()

    # Авторизация: сначала пробуем query-параметр token, потом session
    uid = None
    token = websocket.query_params.get("token")
    if token and token in _voice_tokens:
        stored_uid, expires = _voice_tokens.pop(token)
        if time.time() < expires:
            uid = stored_uid
    if not uid:
        try:
            uid = websocket.session.get("uid")
        except Exception:
            pass
    if not uid:
        await websocket.send_json({"type": "error", "text": "Unauthorized"})
        await websocket.close(code=1008)
        return
    # Чистим просроченные токены
    now = time.time()
    _voice_tokens.update({k: v for k, v in _voice_tokens.items() if v[1] > now})

    import json as _json
    print("WS: загружаю модель Vosk...", flush=True)
    try:
        model = get_vosk_model()
        print("WS: модель загружена OK", flush=True)
    except Exception as e:
        print(f"WS: ошибка загрузки модели: {e}", flush=True)
        await websocket.send_json({"type": "error", "text": str(e)})
        return

    rec = _KaldiRecognizer(model, 16000)
    rec.SetWords(False)
    chunk_count = 0
    accumulated_text = []

    try:
        while True:
            msg = await websocket.receive()
            if msg["type"] == "websocket.disconnect":
                break
            if msg["type"] == "websocket.receive":
                # Текстовый фрейм — проверяем EOF
                if "text" in msg and msg["text"]:
                    if msg["text"].strip() == "EOF":
                        break
                    continue
                # Бинарный фрейм — аудио данные
                message = msg.get("bytes", b"")
                if not message:
                    break
                chunk_count += 1
                print(f"WS: chunk #{chunk_count}, {len(message)} байт", flush=True)

                if rec.AcceptWaveform(message):
                    r = _json.loads(rec.Result())
                    txt = r.get("text", "").strip()
                    print(f"WS: result = {repr(txt)}", flush=True)
                    if txt:
                        txt = words_to_numbers(txt)
                        accumulated_text.append(txt)
                        await websocket.send_json({"type": "partial", "text": " ".join(accumulated_text)})
                else:
                    r = _json.loads(rec.PartialResult())
                    txt = r.get("partial", "").strip()
                    if txt:
                        print(f"WS: partial = {repr(txt)}", flush=True)
                        txt = words_to_numbers(txt)
                        await websocket.send_json({"type": "partial", "text": " ".join(accumulated_text + [txt])})

        print(f"WS: цикл завершён, всего chunks: {chunk_count}", flush=True)
        final = _json.loads(rec.FinalResult())
        tail = final.get("text", "").strip()
        print(f"WS: final tail = {repr(tail)}", flush=True)
        if tail:
            tail = words_to_numbers(tail)
            accumulated_text.append(tail)
        full_text = " ".join(accumulated_text).strip()
        print(f"WS: full_text = {repr(full_text)}", flush=True)
        try:
            await websocket.send_json({"type": "final", "text": full_text})
        except Exception:
            pass  # клиент уже закрыл соединение

    except WebSocketDisconnect:
        print(f"WS: клиент отключился, chunks было: {chunk_count}", flush=True)
        try:
            final = _json.loads(rec.FinalResult())
            tail = final.get("text", "").strip()
            if tail:
                tail = words_to_numbers(tail)
                accumulated_text.append(tail)
            full_text = " ".join(accumulated_text).strip()
            await websocket.send_json({"type": "final", "text": full_text})
        except Exception:
            pass
    except RuntimeError as e:
        print(f"WS: RuntimeError: {e}", flush=True)
        try:
            await websocket.send_json({"type": "error", "text": str(e)})
        except Exception:
            pass
    except Exception as e:
        print(f"WS: Exception: {e}", flush=True)
        try:
            await websocket.send_json({"type": "error", "text": f"Ошибка: {e}"})
        except Exception:
            pass


# === АДМИН-ПАНЕЛЬ ===

class CreateUserIn(BaseModel):
    username: str
    password: str
    display_name: str
    project: str = "main"
    project_title: str = ""
    is_admin: int = 0

PROJECTS = {
    "main": "Cleo Finance"
}

@app.get("/admin")
async def admin_page(request: Request):
    me = get_user_from_session(request)
    if not me or not int(me.get("is_admin", 0)):
        return HTMLResponse("<script>alert('Нет доступа');window.location.href='/';</script>")
    return HTMLResponse(open(os.path.join(TEMPLATES_DIR, "admin.html"), encoding="utf-8").read())

@app.get("/api/admin/users")
async def admin_get_users(request: Request):
    me = require_admin(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, username, display_name, is_admin, project, project_title, last_active, can_adjust_balance, is_developer FROM users ORDER BY id ASC")
    rows = cur.fetchall(); conn.close()
    now = datetime.now()
    result = []
    for r in rows:
        last = r["last_active"]
        is_online = False
        if last:
            try:
                diff = (now - datetime.strptime(last, "%Y-%m-%d %H:%M:%S")).total_seconds()
                is_online = diff < 300
            except: pass
        result.append({
            "id": r["id"],
            "username": r["username"],
            "display_name": r["display_name"],
            "is_admin": int(r["is_admin"]),
            "project": r["project"],
            "project_title": r["project_title"] or "",
            "last_active": last or "—",
            "is_online": is_online,
            "can_adjust_balance": int(r["can_adjust_balance"] or 0),
            "is_developer": int(r["is_developer"] or 0)
        })
    return {"users": result}

@app.post("/api/admin/users")
async def admin_create_user(request: Request, payload: CreateUserIn):
    require_admin(request)
    username = payload.username.strip()
    if not username or not payload.password or not payload.display_name.strip():
        raise HTTPException(400, "Заполните все обязательные поля")
    if len(payload.password) < 4:
        raise HTTPException(400, "Пароль минимум 4 символа")
    project_title = payload.project_title.strip() or "Cleo Finance"
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE LOWER(username) = ?", (username.lower(),))
    if cur.fetchone():
        conn.close(); raise HTTPException(400, "Пользователь с таким логином уже существует")
    ph = hash_password_bcrypt(payload.password.strip())
    cur.execute(
        "INSERT INTO users (username, pass_salt, pass_hash, display_name, is_admin, project, project_title) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (username, "bcrypt", ph, payload.display_name.strip(), int(payload.is_admin), "main", project_title)
    )
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.delete("/api/admin/users/{user_id}")
async def admin_delete_user(request: Request, user_id: int):
    me = require_admin(request)
    if me["id"] == user_id:
        raise HTTPException(400, "Нельзя удалить самого себя")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, username, display_name, project FROM users WHERE id = ?", (user_id,))
    old = cur.fetchone()
    if old:
        log_audit("delete_user", me, "user", user_id, json.dumps(dict(old), ensure_ascii=False), me["project"])
    cur.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit(); conn.close()
    return {"status": "ok"}

class AdminToggleIn(BaseModel):
    is_admin: int

@app.put("/api/admin/users/{user_id}/admin")
async def admin_toggle_admin(request: Request, user_id: int, payload: AdminToggleIn):
    me = require_developer(request)
    if me["id"] == user_id:
        raise HTTPException(400, "Нельзя изменить права самому себе")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT username, display_name FROM users WHERE id = ?", (user_id,))
    u = cur.fetchone()
    log_audit("toggle_admin", me, "user", user_id, json.dumps({"username": u["username"] if u else "?", "new_is_admin": payload.is_admin}, ensure_ascii=False), me["project"])
    cur.execute("UPDATE users SET is_admin = ? WHERE id = ?", (payload.is_admin, user_id))
    conn.commit(); conn.close()
    return {"status": "ok"}

class ToggleAdjustBalanceIn(BaseModel):
    can_adjust_balance: int

@app.put("/api/admin/users/{user_id}/adjust-balance")
async def admin_toggle_adjust_balance(request: Request, user_id: int, payload: ToggleAdjustBalanceIn):
    me = require_developer(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT username, display_name FROM users WHERE id = ?", (user_id,))
    u = cur.fetchone()
    if not u: conn.close(); raise HTTPException(404, "Пользователь не найден")
    log_audit("toggle_adjust_balance", me, "user", user_id, json.dumps({"username": u["username"], "can_adjust_balance": payload.can_adjust_balance}, ensure_ascii=False), me["project"])
    cur.execute("UPDATE users SET can_adjust_balance = ? WHERE id = ?", (payload.can_adjust_balance, user_id))
    conn.commit(); conn.close()
    return {"status": "ok"}

class AdjustBalanceIn(BaseModel):
    kassa: str
    currency: str
    new_balance: float
    comment: str = ""

@app.post("/api/adjust-balance")
async def adjust_balance(request: Request, payload: AdjustBalanceIn):
    me = require_user(request)
    if not int(me.get("is_developer", 0)) and not int(me.get("can_adjust_balance", 0)):
        raise HTTPException(403, "Нет прав на корректировку остатка")
    kassas, meta = ensure_kassas(me["project"])
    if payload.kassa not in kassas:
        raise HTTPException(400, "Неизвестная касса")
    balances, _ = compute_balances(me["project"])
    current = balances.get(payload.kassa, {}).get(payload.currency.upper(), 0.0)
    diff = round(payload.new_balance - current, 2)
    if diff == 0:
        return {"status": "ok", "message": "Остаток уже совпадает"}
    conn = db_conn(); cur = conn.cursor()
    date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    tx_type = "приход" if diff > 0 else "расход"
    amount = abs(diff)
    comment = payload.comment or "Ручная корректировка остатка"
    cur.execute("INSERT INTO transactions (date, type, amount, currency, category, comment, kassa, who, project, paid, is_adjustment) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1)",
        (date, tx_type, amount, payload.currency.upper(), "Корректировка", comment, payload.kassa, me["display_name"], me["project"]))
    log_audit("adjust_balance", me, "kassa", None, json.dumps({"who": me["display_name"], "kassa": payload.kassa, "currency": payload.currency, "old_balance": current, "new_balance": payload.new_balance, "diff": diff, "comment": comment}, ensure_ascii=False), me["project"])
    conn.commit(); conn.close()
    return {"status": "ok", "diff": diff}

class ResetPassIn(BaseModel): new_password: str

@app.put("/api/admin/users/{user_id}/password")
async def admin_reset_password(request: Request, user_id: int, payload: ResetPassIn):
    me = require_admin(request)
    pwd = payload.new_password.strip()
    if len(pwd) < 4:
        raise HTTPException(400, "Пароль минимум 4 символа")
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
    u = cur.fetchone()
    if not u:
        conn.close(); raise HTTPException(404, "Пользователь не найден")
    ph = hash_password_bcrypt(pwd)
    cur.execute("UPDATE users SET pass_hash = ?, pass_salt = ? WHERE id = ?", (ph, "bcrypt", user_id))
    log_audit("reset_password", me, "user", user_id, json.dumps({"username": u["username"]}, ensure_ascii=False), me["project"])
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.get("/api/admin/transactions")
async def admin_get_transactions(request: Request, project: str = None):
    require_admin(request)
    conn = db_conn(); cur = conn.cursor()
    if project:
        cur.execute("SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, project, paid FROM transactions WHERE project = ? AND deleted = 0 AND is_adjustment = 0 ORDER BY id DESC", (project,))
    else:
        cur.execute("SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, project, paid FROM transactions WHERE deleted = 0 AND is_adjustment = 0 ORDER BY id DESC")
    rows = cur.fetchall(); conn.close()
    return {"transactions": [dict(r) for r in rows]}

# === ADMIN CATEGORIES ===

class CategoryIn(BaseModel):
    project: str
    name: str
    cat_type: str = "expense"  # expense | income
    keywords: str = ""

@app.get("/api/admin/categories")
async def admin_get_categories(request: Request, project: str = "main"):
    require_admin(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, project, name, cat_type, keywords FROM categories WHERE project = ? ORDER BY cat_type, id", (project,))
    rows = cur.fetchall(); conn.close()
    return {"categories": [dict(r) for r in rows]}

@app.post("/api/admin/categories")
async def admin_create_category(request: Request, payload: CategoryIn):
    require_admin(request)
    name = payload.name.strip()
    if not name:
        raise HTTPException(400, "Название категории обязательно")
    if payload.cat_type not in ("expense", "income"):
        raise HTTPException(400, "Тип должен быть expense или income")
    keywords = payload.keywords.strip()
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id FROM categories WHERE project = ? AND name = ? AND cat_type = ?", (payload.project, name, payload.cat_type))
    if cur.fetchone():
        conn.close(); raise HTTPException(400, "Такая категория уже существует")
    cur.execute("INSERT INTO categories (project, name, cat_type, keywords) VALUES (?, ?, ?, ?)", (payload.project, name, payload.cat_type, keywords))
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.put("/api/admin/categories/{cat_id}")
async def admin_update_category(request: Request, cat_id: int, payload: CategoryIn):
    require_admin(request)
    name = payload.name.strip()
    if not name:
        raise HTTPException(400, "Название категории обязательно")
    keywords = payload.keywords.strip()
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id FROM categories WHERE id = ?", (cat_id,))
    if not cur.fetchone():
        conn.close(); raise HTTPException(404, "Категория не найдена")
    cur.execute("UPDATE categories SET name = ?, keywords = ? WHERE id = ?", (name, keywords, cat_id))
    conn.commit(); conn.close()
    return {"status": "ok"}

@app.delete("/api/admin/categories/{cat_id}")
async def admin_delete_category(request: Request, cat_id: int):
    me = require_admin(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, project, name, cat_type FROM categories WHERE id = ?", (cat_id,))
    old = cur.fetchone()
    if old:
        log_audit("delete_category", me, "category", cat_id, json.dumps(dict(old), ensure_ascii=False), old["project"])
    cur.execute("DELETE FROM categories WHERE id = ?", (cat_id,))
    conn.commit(); conn.close()
    return {"status": "ok"}


# === AUDIT LOG API ===

@app.get("/api/admin/audit_log")
async def admin_get_audit_log(request: Request, limit: int = 50, offset: int = 0):
    require_admin(request)
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT id, action, user_name, target_type, target_id, details, project, created_at FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset))
    rows = cur.fetchall()
    cur.execute("SELECT COUNT(*) FROM audit_log")
    total = cur.fetchone()[0]
    conn.close()
    return {"logs": [dict(r) for r in rows], "total": total}

# === HISTORY PAGINATION ===

@app.get("/api/history")
async def get_history(request: Request, kassa: str = None, offset: int = 0, limit: int = 50):
    me = require_user(request)
    kassas, meta = ensure_kassas(me["project"])
    target_kassa = kassa if (kassa in kassas) else (kassas[0] if kassas else "Основная")
    conn = db_conn(); cur = conn.cursor()
    if kassas:
        placeholders = ",".join(["?"] * len(kassas))
        cur.execute(f"SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, src, dst, paid, is_adjustment FROM transactions WHERE deleted = 0 AND (project = ? OR (kassa IN ({placeholders})) OR (to_kassa IN ({placeholders}))) ORDER BY id ASC", [me["project"]] + kassas + kassas)
    else:
        cur.execute("SELECT id, date, type, amount, currency, category, comment, kassa, who, to_kassa, src, dst, paid, is_adjustment FROM transactions WHERE project = ? AND deleted = 0 ORDER BY id ASC", (me["project"],))
    rows = cur.fetchall(); conn.close()
    balances = {k: {meta.get(k, {}).get("currency", "AZN"): 0.0} for k in kassas}
    all_history = []
    for r in rows:
        t_cur = r["currency"] or "AZN"; t_kassa = r["kassa"]; to_kassa = r["to_kassa"]
        if r["paid"]:
            if t_kassa not in balances: balances[t_kassa] = {}
            if t_cur not in balances[t_kassa]: balances[t_kassa][t_cur] = 0.0
            if r["type"] == "приход": balances[t_kassa][t_cur] += r["amount"]
            elif r["type"] == "расход": balances[t_kassa][t_cur] -= r["amount"]
            elif r["type"] == "перевод":
                balances[t_kassa][t_cur] -= r["amount"]
                if to_kassa:
                    if to_kassa not in balances: balances[to_kassa] = {}
                    if t_cur not in balances[to_kassa]: balances[to_kassa][t_cur] = 0.0
                    balances[to_kassa][t_cur] += r["amount"]
        if r["is_adjustment"]: continue
        if t_kassa == target_kassa or (r["type"] == "перевод" and to_kassa == target_kassa):
            ost_snapshot = {c: round(v, 2) for c, v in balances.get(target_kassa, {}).items() if round(v, 2) != 0 or c == t_cur}
            all_history.append([r["id"], r["date"], r["type"], r["amount"], r["category"], r["comment"], t_kassa, r["who"], to_kassa, ost_snapshot, t_cur, r["paid"], None])
    total = len(all_history)
    # all_history is oldest-first; we want newest-first for pagination
    all_history.reverse()
    page = all_history[offset:offset+limit]
    return {"history": page, "total": total, "has_more": (offset + limit) < total}

# === PERIODIC REPORTS ===

@app.get("/api/reports")
async def get_reports(request: Request, kassa: str = None, period: str = "monthly"):
    me = require_user(request)
    kassas, meta = ensure_kassas(me["project"])
    target = kassa if (kassa in kassas) else (kassas[0] if kassas else None)
    if not target:
        return {"periods": []}
    def_cur = meta.get(target, {}).get("currency", "AZN")
    conn = db_conn(); cur = conn.cursor()
    if kassas:
        placeholders = ",".join(["?"] * len(kassas))
        cur.execute(f"SELECT date, type, amount, currency, category, kassa, to_kassa FROM transactions WHERE deleted = 0 AND (project = ? OR (kassa IN ({placeholders})) OR (to_kassa IN ({placeholders}))) ORDER BY id ASC", [me["project"]] + kassas + kassas)
    else:
        cur.execute("SELECT date, type, amount, currency, category, kassa, to_kassa FROM transactions WHERE project = ? AND deleted = 0 ORDER BY id ASC", (me["project"],))
    rows = cur.fetchall(); conn.close()

    from collections import defaultdict
    periods_data = defaultdict(lambda: {"income": 0.0, "expense": 0.0, "tx_count": 0, "categories": defaultdict(float)})

    for r in rows:
        t_cur = r["currency"] or "AZN"
        if t_cur != def_cur:
            continue
        t_kassa = r["kassa"]; to_kassa = r["to_kassa"]
        date_str = r["date"][:10]
        if period == "weekly":
            from datetime import timedelta
            d = datetime.strptime(date_str, "%Y-%m-%d").date()
            week_start = d - timedelta(days=d.weekday())
            key = week_start.isoformat()
            label = f"{week_start.strftime('%d.%m')} — {(week_start + timedelta(days=6)).strftime('%d.%m.%Y')}"
        else:
            key = date_str[:7]
            try:
                d = datetime.strptime(key + "-01", "%Y-%m-%d")
                months_ru = ["Январь","Февраль","Март","Апрель","Май","Июнь","Июль","Август","Сентябрь","Октябрь","Ноябрь","Декабрь"]
                label = f"{months_ru[d.month-1]} {d.year}"
            except: label = key

        if t_kassa == target:
            if r["type"] == "приход":
                periods_data[key]["income"] += r["amount"]
                periods_data[key]["tx_count"] += 1
            elif r["type"] == "расход":
                periods_data[key]["expense"] += r["amount"]
                periods_data[key]["tx_count"] += 1
                cat = r["category"] or "Прочее"
                periods_data[key]["categories"][cat] += r["amount"]
            elif r["type"] == "перевод":
                periods_data[key]["expense"] += r["amount"]
                periods_data[key]["tx_count"] += 1
        if to_kassa == target and r["type"] == "перевод":
            periods_data[key]["income"] += r["amount"]
            periods_data[key]["tx_count"] += 1

        periods_data[key]["_label"] = label

    result = []
    for key in sorted(periods_data.keys(), reverse=True):
        pd = periods_data[key]
        top_cats = sorted(pd["categories"].items(), key=lambda x: -x[1])[:5]
        result.append({
            "key": key,
            "label": pd.get("_label", key),
            "income": round(pd["income"], 2),
            "expense": round(pd["expense"], 2),
            "net": round(pd["income"] - pd["expense"], 2),
            "tx_count": pd["tx_count"],
            "top_categories": [{"name": n, "total": round(t, 2)} for n, t in top_cats]
        })
    return {"periods": result, "currency": def_cur}


init_db()
migrate_kassas_from_json()

def seed_default_admin():
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] > 0:
        conn.close(); return
    cur.execute(
        "INSERT INTO users (username, pass_salt, pass_hash, display_name, is_admin, project, project_title) VALUES (?, ?, ?, ?, 1, 'main', 'Cleo Finance')",
        ("admin", "bcrypt", hash_password_bcrypt("admin"), "Администратор"),
    )
    conn.commit(); conn.close()
    print("[seed] Создан дефолтный пользователь admin / admin — смените пароль после первого входа.")

seed_default_admin()

def seed_categories():
    """Seed categories from hardcoded maps if table is empty."""
    conn = db_conn(); cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM categories")
    if cur.fetchone()[0] > 0:
        conn.close(); return
    # Main expense
    cat_kw_main = {}
    for kw, cat in CAT_MAP_MAIN.items():
        cat_kw_main.setdefault(cat, []).append(kw)
    for cat in CATEGORIES_MAIN:
        kws = ",".join(cat_kw_main.get(cat, []))
        cur.execute("INSERT OR IGNORE INTO categories (project, name, cat_type, keywords) VALUES (?, ?, 'expense', ?)", ("main", cat, kws))
    # Moscow expense
    cat_kw_msk = {}
    for kw, cat in CAT_MAP_MOSCOW.items():
        cat_kw_msk.setdefault(cat, []).append(kw)
    for cat in CATEGORIES_MOSCOW:
        kws = ",".join(cat_kw_msk.get(cat, []))
        cur.execute("INSERT OR IGNORE INTO categories (project, name, cat_type, keywords) VALUES (?, ?, 'expense', ?)", ("moscow", cat, kws))
    # Moscow income
    cat_kw_inc = {}
    for kw, cat in INCOME_CAT_MAP_MOSCOW.items():
        cat_kw_inc.setdefault(cat, []).append(kw)
    for cat in INCOME_CATEGORIES_MOSCOW:
        kws = ",".join(cat_kw_inc.get(cat, []))
        cur.execute("INSERT OR IGNORE INTO categories (project, name, cat_type, keywords) VALUES (?, ?, 'income', ?)", ("moscow", cat, kws))
    conn.commit(); conn.close()

seed_categories()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
