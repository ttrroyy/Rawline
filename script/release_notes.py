import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
version = json.loads((root / "version.json").read_text(encoding="utf-8"))
print(f"# Rawline {version['version']}")
print("""
Вступайте в [Telegram-сообщество Rawline](https://t.me/raw_comm) — там общение и поддержка по нашим проектам.

## Подключение и протоколы

- Исправлен выбор сервиса при добавлении конфигов MRTT с привязанным на сервере аккаунтом MAX.
- В ссылках MRTT v2 сохраняется выбор между аккаунтом клиента и серверной привязкой.

## Деплой

- В ручных настройках портов MRTT можно указать отдельный UDP-порт для RAW.
- В разделе конфигов MRTT добавлено управление трафиком через локальный SOCKS5 на сервере.
""", end="")
