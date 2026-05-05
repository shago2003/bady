# Bady Finance — учёт по кассам

Веб-приложение на FastAPI + SQLite для учёта расходов / доходов / переводов
по нескольким кассам, с админ-панелью и push-уведомлениями.

> Это публичная демо-сборка. Вырезаны: реальная база с транзакциями,
> интеграция с 1С, ИИ-чат на OpenAI, аккаунты пользователей.
> При первом запуске создаётся пустая БД и единственный админ `admin / admin` —
> **смените пароль сразу после входа**.

## Запуск локально

Нужен Python 3.10+.

```bash
git clone <url-репозитория> bady
cd bady
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

pip install -r requirements.txt
python main.py
```

Откроется на http://localhost:8000

При первом запуске:
- создастся `finance.db` (SQLite)
- сгенерируются VAPID-ключи `private_key.pem` и `vapid_pub.txt`
- засеется админ `admin / admin`

## Конфигурация

Все настройки опциональны. Чтобы переопределить — создайте `.env` (см. `.env.example`):

| Переменная        | По умолчанию | Описание                                            |
|-------------------|--------------|------------------------------------------------------|
| `SESSION_SECRET`  | случайный    | Секрет для cookie-сессий                             |
| `HTTPS_ONLY`      | `false`      | Разрешить cookie только по HTTPS (для прода)         |
| `CORS_ORIGINS`    | `*`          | Список разрешённых Origin'ов через запятую           |
| `VAPID_KEY_PATH`  | `./private_key.pem` | Путь к приватному ключу Web Push           |
| `VAPID_PUB_PATH`  | `./vapid_pub.txt`   | Путь к публичному ключу Web Push           |

## Запуск в продакшне

```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 2
```

За реверс-прокси (nginx / Caddy) рекомендуется выставить:
- `HTTPS_ONLY=true`
- `SESSION_SECRET=<длинный случайный секрет>`
- `CORS_ORIGINS=https://ваш-домен`

## Стек

- **Backend:** FastAPI, SQLite (через `sqlite3` stdlib + WAL-режим)
- **Auth:** session-cookie + bcrypt + опциональный TOTP
- **Push:** Web Push (VAPID)
- **Frontend:** статичные шаблоны на `templates/` + Chart.js

## Структура

```
main.py            — весь backend
save_progress.py   — служебный скрипт
sw.js              — service worker (push)
templates/
  index.html       — основная страница
  admin.html       — админ-панель
  manifest.webmanifest
  sw.js
  chart.min.js
  favicon.png
```

## Лицензия

Передаётся как есть, без гарантий.
