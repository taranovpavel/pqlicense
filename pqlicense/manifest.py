"""Подписанный манифест целостности: SHA3-256 хэши файлов + подпись ML-DSA."""
import base64
import hashlib
import json
from pathlib import Path

from . import crypto
from .canonical import canonical_bytes
from .errors import IntegrityError, InvalidSignature, MalformedData

_SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv"}


def rel_exclude(root: str, path: str) -> set[str]:
    """Путь манифеста относительно корня приложения (для исключения из хэширования)."""
    try:
        return {Path(path).resolve().relative_to(Path(root).resolve()).as_posix()}
    except ValueError:
        return set()  # манифест лежит вне корня: исключать нечего


def _hash_file(path: Path) -> str:
    h = hashlib.sha3_256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect(root: Path, exclude: set[str]) -> dict[str, str]:
    files = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink() or not p.is_file() or rel in exclude:
            continue
        if any(part in _SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        files[rel] = _hash_file(p)
    return files


def build_manifest(root: str, sk: bytes, *, alg: str = crypto.DEFAULT_ALG,
                   exclude: set[str] | None = None) -> dict:
    files = _collect(Path(root), exclude or set())
    payload = {"hash_alg": "SHA3-256", "files": files}
    sig = crypto.sign(sk, canonical_bytes(payload), crypto.CTX_MANIFEST, alg)
    return {"payload": payload, "alg": alg, "signature": base64.b64encode(sig).decode()}


def verify_manifest(root: str, manifest: dict, pk: bytes, *,
                    expected_alg: str = crypto.DEFAULT_ALG,
                    exclude: set[str] | None = None) -> None:
    """Бросает IntegrityError / InvalidSignature при любом отклонении."""
    if not isinstance(manifest, dict) or not isinstance(manifest.get("payload"), dict):
        raise MalformedData("Неверная структура манифеста")
    if manifest.get("alg") != expected_alg:
        raise InvalidSignature("Алгоритм подписи не соответствует политике")
    try:
        sig = base64.b64decode(manifest["signature"], validate=True)
        data = canonical_bytes(manifest["payload"])
    except Exception:
        raise MalformedData("Манифест повреждён")
    if not crypto.verify(pk, data, sig, crypto.CTX_MANIFEST, expected_alg):
        raise InvalidSignature("Подпись манифеста недействительна")
    expected = manifest["payload"].get("files")
    if not isinstance(expected, dict):
        raise MalformedData("В манифесте нет списка файлов")
    actual = _collect(Path(root), exclude or set())
    changed = sorted(f for f in expected if f in actual and actual[f] != expected[f])
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    if changed or missing or extra:
        raise IntegrityError(f"Нарушена целостность: изменены={changed}, "
                             f"удалены={missing}, добавлены={extra}")


def load_manifest_file(path: str) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        raise MalformedData("Не удалось прочитать манифест")
