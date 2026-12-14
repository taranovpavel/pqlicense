"""Выпуск и проверка лицензий. Формат файла: {"payload": {...}, "alg": "...", "signature": "<base64>"}."""
import base64
import json
import secrets
from datetime import datetime, timezone
from pathlib import Path

from . import crypto
from .canonical import canonical_bytes
from .errors import (FeatureNotLicensed, InvalidSignature, LicenseExpired,
                     LicenseNotYetValid, MachineMismatch, MalformedData)
from .fingerprint import machine_fingerprint

MAX_LICENSE_SIZE = 64 * 1024  # защита от разбора огромных файлов
_REQUIRED = {"license_id", "product", "customer", "issued_at", "expires_at", "features"}


def _parse_dt(s: str) -> datetime:
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        raise MalformedData(f"Некорректная дата: {s!r}")
    if dt.tzinfo is None:
        raise MalformedData("Дата должна содержать часовой пояс")
    return dt.astimezone(timezone.utc)


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def issue_license(sk: bytes, *, product: str, customer: str, expires_at: datetime,
                  features: list[str], machine_id: str | None = None,
                  alg: str = crypto.DEFAULT_ALG, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    if expires_at.tzinfo is None:
        raise ValueError("expires_at должен быть с часовым поясом")
    if expires_at <= now:
        raise ValueError("Срок действия должен быть в будущем")
    payload = {"license_id": secrets.token_hex(8), "product": product, "customer": customer,
               "issued_at": _fmt(now), "expires_at": _fmt(expires_at),
               "features": sorted(set(features)), "machine_id": machine_id}
    sig = crypto.sign(sk, canonical_bytes(payload), crypto.CTX_LICENSE, alg)
    return {"payload": payload, "alg": alg, "signature": base64.b64encode(sig).decode()}


def load_license_file(path: str) -> dict:
    p = Path(path)
    if not p.is_file():
        raise MalformedData(f"Файл лицензии не найден: {path}")
    if p.stat().st_size > MAX_LICENSE_SIZE:
        raise MalformedData("Файл лицензии слишком большой")
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        raise MalformedData("Файл лицензии не является корректным JSON")


def verify_license(lic: dict, pk: bytes, *, product: str, required_feature: str | None = None,
                   now: datetime | None = None, expected_alg: str = crypto.DEFAULT_ALG) -> dict:
    """Возвращает payload при успехе, иначе бросает исключение (политика: отказ запуска)."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(lic, dict) or not isinstance(lic.get("payload"), dict):
        raise MalformedData("Неверная структура лицензии")
    payload = lic["payload"]
    # Алгоритм берём из конфигурации приложения, а не из файла: защита от downgrade.
    if lic.get("alg") != expected_alg:
        raise InvalidSignature("Алгоритм подписи не соответствует политике")
    try:
        sig = base64.b64decode(lic["signature"], validate=True)
    except Exception:
        raise MalformedData("Подпись не в формате base64")
    try:
        data = canonical_bytes(payload)
    except (TypeError, ValueError):
        raise MalformedData("Payload не сериализуется")
    # 1) подпись проверяется ДО любого доверия к содержимому
    if not crypto.verify(pk, data, sig, crypto.CTX_LICENSE, expected_alg):
        raise InvalidSignature("Подпись лицензии недействительна")
    # 2) структура и семантика
    if not _REQUIRED <= payload.keys() or not isinstance(payload["features"], list):
        raise MalformedData("Не хватает обязательных полей")
    if payload["product"] != product:
        raise MalformedData("Лицензия выдана на другой продукт")
    if now < _parse_dt(payload["issued_at"]):
        raise LicenseNotYetValid("Лицензия ещё не действует")
    if now >= _parse_dt(payload["expires_at"]):
        raise LicenseExpired("Срок действия лицензии истёк")
    mid = payload.get("machine_id")
    if mid is not None and mid != machine_fingerprint():
        raise MachineMismatch("Лицензия привязана к другой машине")
    if required_feature is not None and required_feature not in payload["features"]:
        raise FeatureNotLicensed(f"Функция не лицензирована: {required_feature}")
    return payload
