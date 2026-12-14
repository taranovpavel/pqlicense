"""Демо-приложение: перед запуском проверяет целостность файлов и лицензию."""
import logging
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

from pqlicense.guard import enforce  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

lic = enforce(product="DemoApp",
              public_key_path=str(ROOT / "keys" / "public.json"),
              license_path=str(ROOT / "license.json"),
              app_root=str(HERE),
              manifest_path=str(HERE / "manifest.json"),
              required_feature="basic")

print(f"Приложение запущено. Клиент: {lic['customer']}, лицензия до {lic['expires_at']}")
