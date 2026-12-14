"""Обёртка над ML-DSA-65 (FIPS 204) с поддержкой смены алгоритма через поле alg."""
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

DEFAULT_ALG = "ML-DSA-65"
_ALGS = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
# Контекст разделяет домены: подпись лицензии нельзя выдать за подпись манифеста.
CTX_LICENSE = b"pqlicense/license/v1"
CTX_MANIFEST = b"pqlicense/manifest/v1"


def _get(alg: str):
    try:
        return _ALGS[alg]
    except KeyError:
        raise ValueError(f"Неподдерживаемый алгоритм: {alg!r}")


def keygen(alg: str = DEFAULT_ALG) -> tuple[bytes, bytes]:
    """Возвращает (public_key, secret_key)."""
    return _get(alg).keygen()


def sign(sk: bytes, message: bytes, ctx: bytes, alg: str = DEFAULT_ALG) -> bytes:
    return _get(alg).sign(sk, message, ctx=ctx)


def verify(pk: bytes, message: bytes, signature: bytes, ctx: bytes,
           alg: str = DEFAULT_ALG) -> bool:
    try:
        return bool(_get(alg).verify(pk, message, signature, ctx=ctx))
    except Exception:
        # любая ошибка разбора подписи/ключа = подпись недействительна
        return False
