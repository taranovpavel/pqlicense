"""Каноническая сериализация: одинаковые данные дают одинаковые байты для подписи."""
import json


def canonical_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")
