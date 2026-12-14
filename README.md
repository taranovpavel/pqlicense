# pqlicense: лицензирование и контроль целостности на постквантовой подписи

Модуль защиты ПО от несанкционированного копирования. Подписи: **ML-DSA-65 (FIPS 204, ранее CRYSTALS-Dilithium)**.

## Что реализовано
| Механизм | Модуль |
|---|---|
| Подписанная лицензия (срок, продукт, функции, привязка к машине) | `license.py` |
| Подписанный манифест целостности файлов (SHA3-256) | `manifest.py` |
| Защищённое хранение закрытого ключа (scrypt + AES-256-GCM, пароль из `.env`) | `keystore.py` |
| Разделение доменов подписи (контексты для лицензии и манифеста) | `crypto.py` |
| Защита от downgrade алгоритма (алгоритм берётся из политики, не из файла) | `license.py`, `manifest.py` |
| Отказ запуска при любом нарушении | `guard.py` |
| CLI | `cli.py` |

## Установка и запуск (Windows / Linux)
```
python -m venv .venv
.venv\Scripts\activate        # Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env        # Linux: cp; затем задайте PQL_PRIVATE_KEY_PASSPHRASE
```
## Использование
```
python -m pqlicense keygen
python -m pqlicense fingerprint
python -m pqlicense issue --product DemoApp --customer "ООО Тест" --days 365 --feature basic --bind-this-machine
python -m pqlicense verify --product DemoApp --require-feature basic
python -m pqlicense sign-manifest --root ./app --out ./app/manifest.json
python -m pqlicense verify-manifest --root ./app --manifest ./app/manifest.json
```
Встраивание в приложение:
```python
from pqlicense.guard import enforce
enforce(product="DemoApp", public_key_path="keys/public.json", license_path="license.json",
        app_root=".", manifest_path="manifest.json", required_feature="basic")
```
## Тесты
`python -m pytest -v`: 23 теста (TC-00..TC-22), из них более 15 сценариев атак.
## Безопасность
Секреты только в `.env` и `keys/` (в `.gitignore`). Открытый ключ (`keys/public.json`) публичный: его нужно вшивать в приложение.
## Ограничения
Используется библиотека `dilithium-py` (чистый Python): подходит для учебного прототипа, не защищена от атак по побочным каналам. Для production заменить на `liboqs` (интерфейс `crypto.py` изолирован). Хранение открытого ключа рядом с приложением не защищает от его подмены на машине злоумышленника без аппаратной опоры/обфускации.
