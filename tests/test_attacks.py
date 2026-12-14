"""Тест-кейсы безопасности. ID (TC-xx) используются в таблице тестов в главе 3."""
import base64
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from pqlicense import crypto, keystore
from pqlicense.errors import *
from pqlicense.fingerprint import machine_fingerprint
from pqlicense.license import issue_license, verify_license
from pqlicense.manifest import build_manifest, verify_manifest

PRODUCT = "DemoApp"


@pytest.fixture(scope="module")
def keys():
    return crypto.keygen()


@pytest.fixture(scope="module")
def other_keys():
    return crypto.keygen()


def _issue(sk, **kw):
    args = dict(product=PRODUCT, customer="Test LLC", features=["basic", "export"],
                expires_at=datetime.now(timezone.utc) + timedelta(days=30))
    args.update(kw)
    return issue_license(sk, **args)


def test_tc00_valid_license(keys):
    pk, sk = keys
    p = verify_license(_issue(sk), pk, product=PRODUCT, required_feature="export")
    assert p["customer"] == "Test LLC"


def test_tc01_tampered_expiry(keys):
    pk, sk = keys
    lic = _issue(sk)
    lic["payload"]["expires_at"] = "2099-01-01T00:00:00Z"
    with pytest.raises(InvalidSignature):
        verify_license(lic, pk, product=PRODUCT)


def test_tc02_added_feature(keys):
    pk, sk = keys
    lic = _issue(sk)
    lic["payload"]["features"].append("enterprise")
    with pytest.raises(InvalidSignature):
        verify_license(lic, pk, product=PRODUCT, required_feature="enterprise")


def test_tc03_forged_with_foreign_key(keys, other_keys):
    pk, _ = keys
    _, evil_sk = other_keys
    with pytest.raises(InvalidSignature):
        verify_license(_issue(evil_sk), pk, product=PRODUCT)


def test_tc04_expired(keys):
    pk, sk = keys
    lic = _issue(sk)
    future = datetime.now(timezone.utc) + timedelta(days=31)
    with pytest.raises(LicenseExpired):
        verify_license(lic, pk, product=PRODUCT, now=future)


def test_tc05_not_yet_valid(keys):
    pk, sk = keys
    lic = _issue(sk)
    with pytest.raises(LicenseNotYetValid):
        verify_license(lic, pk, product=PRODUCT, now=datetime.now(timezone.utc) - timedelta(days=1))


def test_tc06_copied_to_other_machine(keys):
    pk, sk = keys
    lic = _issue(sk, machine_id="0" * 64)
    with pytest.raises(MachineMismatch):
        verify_license(lic, pk, product=PRODUCT)


def test_tc07_bound_to_this_machine_ok(keys):
    pk, sk = keys
    lic = _issue(sk, machine_id=machine_fingerprint())
    assert verify_license(lic, pk, product=PRODUCT)["machine_id"] == machine_fingerprint()


def test_tc08_feature_not_licensed(keys):
    pk, sk = keys
    with pytest.raises(FeatureNotLicensed):
        verify_license(_issue(sk), pk, product=PRODUCT, required_feature="enterprise")


def test_tc09_wrong_product(keys):
    pk, sk = keys
    with pytest.raises(MalformedData):
        verify_license(_issue(sk, product="OtherApp"), pk, product=PRODUCT)


def test_tc10_algorithm_downgrade(keys):
    pk, sk = keys
    lic = _issue(sk)
    lic["alg"] = "none"
    with pytest.raises(InvalidSignature):
        verify_license(lic, pk, product=PRODUCT)


def test_tc11_garbage_signature(keys):
    pk, sk = keys
    lic = _issue(sk)
    lic["signature"] = base64.b64encode(b"A" * 3309).decode()
    with pytest.raises(InvalidSignature):
        verify_license(lic, pk, product=PRODUCT)
    lic["signature"] = "!!!не-base64!!!"
    with pytest.raises(MalformedData):
        verify_license(lic, pk, product=PRODUCT)


def test_tc12_malformed_structure(keys):
    pk, _ = keys
    for bad in (None, [], {}, {"payload": "x"}, {"payload": {}, "alg": crypto.DEFAULT_ALG}):
        with pytest.raises((MalformedData, InvalidSignature)):
            verify_license(bad, pk, product=PRODUCT)


def test_tc13_cross_domain_signature(keys):
    """Подпись манифеста нельзя выдать за подпись лицензии (разделение контекстов)."""
    pk, sk = keys
    lic = _issue(sk)
    from pqlicense.canonical import canonical_bytes
    lic["signature"] = base64.b64encode(
        crypto.sign(sk, canonical_bytes(lic["payload"]), crypto.CTX_MANIFEST)).decode()
    with pytest.raises(InvalidSignature):
        verify_license(lic, pk, product=PRODUCT)


# ---------- целостность ----------
@pytest.fixture
def app(tmp_path, keys):
    (tmp_path / "main.py").write_text("print('hello')")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "core.py").write_text("X = 1")
    _, sk = keys
    return tmp_path, build_manifest(str(tmp_path), sk)


def test_tc14_integrity_ok(app, keys):
    root, m = app
    verify_manifest(str(root), m, keys[0])


def test_tc15_modified_file(app, keys):
    root, m = app
    (root / "lib" / "core.py").write_text("X = 2  # patched")
    with pytest.raises(IntegrityError, match="lib/core.py"):
        verify_manifest(str(root), m, keys[0])


def test_tc16_deleted_file(app, keys):
    root, m = app
    (root / "main.py").unlink()
    with pytest.raises(IntegrityError):
        verify_manifest(str(root), m, keys[0])


def test_tc17_injected_file(app, keys):
    root, m = app
    (root / "backdoor.py").write_text("import os")
    with pytest.raises(IntegrityError, match="backdoor.py"):
        verify_manifest(str(root), m, keys[0])


def test_tc18_manifest_hash_replaced(app, keys):
    """Атакующий правит файл и подменяет хэш в манифесте -> подпись не сходится."""
    root, m = app
    (root / "main.py").write_text("print('pwned')")
    import hashlib
    m2 = copy.deepcopy(m)
    m2["payload"]["files"]["main.py"] = hashlib.sha3_256(b"print('pwned')").hexdigest()
    with pytest.raises(InvalidSignature):
        verify_manifest(str(root), m2, keys[0])


def test_tc19_manifest_signed_by_foreign_key(app, other_keys, keys):
    root, _ = app
    m = build_manifest(str(root), other_keys[1])
    with pytest.raises(InvalidSignature):
        verify_manifest(str(root), m, keys[0])


# ---------- хранилище ключей ----------
def test_tc20_keystore_wrong_password(tmp_path, keys):
    _, sk = keys
    p = str(tmp_path / "k.key")
    keystore.save_private_key(p, sk, "correct-horse-battery", crypto.DEFAULT_ALG)
    assert keystore.load_private_key(p, "correct-horse-battery")[0] == sk
    with pytest.raises(KeyStoreError):
        keystore.load_private_key(p, "wrong-password-123")


def test_tc21_keystore_tampered_file(tmp_path, keys):
    _, sk = keys
    p = tmp_path / "k.key"
    keystore.save_private_key(str(p), sk, "correct-horse-battery", crypto.DEFAULT_ALG)
    blob = json.loads(p.read_text())
    ct = bytearray(base64.b64decode(blob["ct"])); ct[0] ^= 1
    blob["ct"] = base64.b64encode(bytes(ct)).decode()
    p.write_text(json.dumps(blob))
    with pytest.raises(KeyStoreError):
        keystore.load_private_key(str(p), "correct-horse-battery")


def test_tc22_weak_passphrase_rejected(tmp_path, keys):
    with pytest.raises(KeyStoreError):
        keystore.save_private_key(str(tmp_path / "k"), keys[1], "123", crypto.DEFAULT_ALG)


# ---------- встраивание (guard) ----------
def test_tc23_guard_manifest_inside_app_root(tmp_path, keys):
    """Регрессия: manifest.json внутри папки приложения не считается постороннним файлом."""
    from pqlicense import keystore as ks
    from pqlicense.guard import enforce
    pk, sk = keys
    app_dir = tmp_path / "app"; app_dir.mkdir()
    (app_dir / "app.py").write_text("print(1)")
    ks.save_public_key(str(tmp_path / "pub.json"), pk, crypto.DEFAULT_ALG)
    import json as j
    m = build_manifest(str(app_dir), sk)
    (app_dir / "manifest.json").write_text(j.dumps(m))
    (tmp_path / "lic.json").write_text(j.dumps(_issue(sk)))
    kw = dict(product=PRODUCT, public_key_path=str(tmp_path / "pub.json"),
              license_path=str(tmp_path / "lic.json"), app_root=str(app_dir),
              manifest_path=str(app_dir / "manifest.json"), exit_on_fail=False)
    assert enforce(**kw)["customer"] == "Test LLC"
    (app_dir / "app.py").write_text("print('patched')")
    with pytest.raises(IntegrityError):
        enforce(**kw)
