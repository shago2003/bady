import os
import zipfile
from datetime import datetime

# Папка для "слотов сохранения"
SAVE_DIR = "saves"
os.makedirs(SAVE_DIR, exist_ok=True)

# Генерируем имя файла с датой и временем
timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
save_filename = os.path.join(SAVE_DIR, f"save_{timestamp}.zip")

print("💾 Сохранение прогресса...")

with zipfile.ZipFile(save_filename, 'w', zipfile.ZIP_DEFLATED) as zipf:
    # Сохраняем все питоновские файлы, базы данных и json-настройки
    for file in os.listdir("."):
        if file.endswith(".py") or file.endswith(".db") or file.endswith(".json"):
            zipf.write(file)
            print(f"  + {file}")
    
    # Сохраняем HTML-шаблоны
    if os.path.exists("templates"):
        for root, _, files in os.walk("templates"):
            for file in files:
                filepath = os.path.join(root, file)
                zipf.write(filepath)
                print(f"  + {filepath}")

print(f"✅ Прогресс успешно сохранен в файл: {save_filename}")