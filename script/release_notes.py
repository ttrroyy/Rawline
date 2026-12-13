import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
version = json.loads((root / "version.json").read_text(encoding="utf-8"))
print(f"# Rawline {version['version']}")
print("""
Вступайте в [Telegram-сообщество Rawline](https://t.me/raw_comm) — там общение и поддержка по нашим проектам.

## Подключение и протоколы

- Исправлено подключение к MRTT с серверным аккаунтом VK или MAX без домена MDTT. Клиент получает TURN через HTTPS с проверкой отпечатка сертификата сервера.
- В импортированных профилях MRTT поддерживаются пароли до 256 байт.

## Деплой

- Сервер MRTT обновлён до 2.5.2. Исправлено сохранение правил серверной маршрутизации с доменными зонами GeoSite.
""", end="")
