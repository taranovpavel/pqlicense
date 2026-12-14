"""Точка встраивания в приложение: единая проверка при запуске. Политика — отказ запуска."""
import logging
import sys
from datetime import datetime

from . import keystore
from .errors import PQLError
from .license import load_license_file, verify_license
from .manifest import load_manifest_file, rel_exclude, verify_manifest

log = logging.getLogger("pqlicense")


def enforce(*, product: str, public_key_path: str, license_path: str,
            app_root: str | None = None, manifest_path: str | None = None,
            required_feature: str | None = None, now: datetime | None = None,
            exit_on_fail: bool = True) -> dict:
    """Проверяет целостность (если задан манифест) и лицензию. При нарушении завершает процесс."""
    try:
        pk, alg = keystore.load_public_key(public_key_path)
        if manifest_path:
            root = app_root or "."
            verify_manifest(root, load_manifest_file(manifest_path), pk,
                            expected_alg=alg, exclude=rel_exclude(root, manifest_path))
        payload = verify_license(load_license_file(license_path), pk, product=product,
                                 required_feature=required_feature, now=now, expected_alg=alg)
        log.info("Проверка пройдена: лицензия %s", payload["license_id"])
        return payload
    except PQLError as e:
        log.error("ОТКАЗ ЗАПУСКА: %s: %s", type(e).__name__, e)
        if exit_on_fail:
            print(f"Запуск запрещён: {e}", file=sys.stderr)
            sys.exit(2)
        raise
