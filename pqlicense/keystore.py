"""Хранение закрытого ключа вендора: scrypt + AES-256-GCM, пароль из .env."""
import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import KeyStoreError

_AAD = b"pqlicense-key-v1"


def load_env(path: str = ".env") -> None:
    """Минимальный разбор .env (без внешних зависимостей). Не перезаписывает окружение."""
    p = Path(path)
    if not p.is_file():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _kdf(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())


def save_private_key(path: str, sk: bytes, passphrase: str, alg: str) -> None:
    if len(passphrase) < 12:
        raise KeyStoreError("Пароль закрытого ключа должен быть не короче 12 символов")
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_kdf(passphrase, salt)).encrypt(nonce, sk, _AAD)
    blob = {"v": 1, "alg": alg,
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ct": base64.b64encode(ct).decode()}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(blob, f)


def load_private_key(path: str, passphrase: str) -> tuple[bytes, str]:
    try:
        blob = json.loads(Path(path).read_text(encoding="utf-8"))
        salt = base64.b64decode(blob["salt"])
        nonce = base64.b64decode(blob["nonce"])
        ct = base64.b64decode(blob["ct"])
        sk = AESGCM(_kdf(passphrase, salt)).decrypt(nonce, ct, _AAD)
        return sk, blob["alg"]
    except FileNotFoundError:
        raise KeyStoreError(f"Файл ключа не найден: {path}")
    except Exception:
        raise KeyStoreError("Не удалось расшифровать ключ (неверный пароль или файл повреждён)")


def save_public_key(path: str, pk: bytes, alg: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({"v": 1, "alg": alg,
                                      "pk": base64.b64encode(pk).decode()}), encoding="utf-8")


def load_public_key(path: str) -> tuple[bytes, str]:
    try:
        blob = json.loads(Path(path).read_text(encoding="utf-8"))
        return base64.b64decode(blob["pk"]), blob["alg"]
    except Exception:
        raise KeyStoreError(f"Некорректный файл открытого ключа: {path}")
