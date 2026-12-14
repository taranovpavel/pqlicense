"""CLI: keygen / fingerprint / issue / verify / sign-manifest / verify-manifest."""
import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import crypto, keystore
from .errors import PQLError
from .fingerprint import machine_fingerprint
from .license import issue_license, load_license_file, verify_license
from .manifest import build_manifest, load_manifest_file, rel_exclude, verify_manifest


def _priv() -> tuple[bytes, str]:
    path = os.environ.get("PQL_PRIVATE_KEY_PATH", "keys/vendor_private.key")
    pw = os.environ.get("PQL_PRIVATE_KEY_PASSPHRASE")
    if not pw:
        raise PQLError("Не задан PQL_PRIVATE_KEY_PASSPHRASE (см. .env.example)")
    return keystore.load_private_key(path, pw)


def cmd_keygen(a):
    pw = os.environ.get("PQL_PRIVATE_KEY_PASSPHRASE")
    if not pw:
        raise PQLError("Не задан PQL_PRIVATE_KEY_PASSPHRASE (см. .env.example)")
    path = os.environ.get("PQL_PRIVATE_KEY_PATH", "keys/vendor_private.key")
    if Path(path).exists() and not a.force:
        raise PQLError(f"{path} уже существует (используйте --force)")
    pk, sk = crypto.keygen(a.alg)
    keystore.save_private_key(path, sk, pw, a.alg)
    keystore.save_public_key(a.public_out, pk, a.alg)
    print(f"Закрытый ключ: {path}\nОткрытый ключ: {a.public_out} ({a.alg})")


def cmd_fingerprint(a):
    print(machine_fingerprint())


def cmd_issue(a):
    sk, alg = _priv()
    exp = datetime.now(timezone.utc) + timedelta(days=a.days)
    mid = machine_fingerprint() if a.bind_this_machine else a.machine_id
    lic = issue_license(sk, product=a.product, customer=a.customer, expires_at=exp,
                        features=a.feature or [], machine_id=mid, alg=alg)
    Path(a.out).write_text(json.dumps(lic, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Лицензия {lic['payload']['license_id']} записана в {a.out}")


def cmd_verify(a):
    pk, alg = keystore.load_public_key(a.public_key)
    p = verify_license(load_license_file(a.license), pk, product=a.product,
                       required_feature=a.require_feature, expected_alg=alg)
    print("ЛИЦЕНЗИЯ ДЕЙСТВИТЕЛЬНА:", json.dumps(p, ensure_ascii=False))


def cmd_sign_manifest(a):
    sk, alg = _priv()
    m = build_manifest(a.root, sk, alg=alg, exclude=rel_exclude(a.root, a.out) | set(a.exclude or []))
    Path(a.out).write_text(json.dumps(m, indent=2), encoding="utf-8")
    print(f"Манифест: {len(m['payload']['files'])} файлов -> {a.out}")


def cmd_verify_manifest(a):
    pk, alg = keystore.load_public_key(a.public_key)
    verify_manifest(a.root, load_manifest_file(a.manifest), pk, expected_alg=alg,
                    exclude=rel_exclude(a.root, a.manifest) | set(a.exclude or []))
    print("ЦЕЛОСТНОСТЬ ПОДТВЕРЖДЕНА")


def main(argv=None) -> int:
    keystore.load_env()
    ap = argparse.ArgumentParser(prog="pqlicense")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keygen"); s.add_argument("--alg", default=crypto.DEFAULT_ALG)
    s.add_argument("--public-out", default="keys/public.json"); s.add_argument("--force", action="store_true")
    s.set_defaults(f=cmd_keygen)

    sub.add_parser("fingerprint").set_defaults(f=cmd_fingerprint)

    s = sub.add_parser("issue")
    s.add_argument("--product", required=True); s.add_argument("--customer", required=True)
    s.add_argument("--days", type=int, required=True); s.add_argument("--feature", action="append")
    s.add_argument("--machine-id"); s.add_argument("--bind-this-machine", action="store_true")
    s.add_argument("--out", default="license.json"); s.set_defaults(f=cmd_issue)

    s = sub.add_parser("verify")
    s.add_argument("--license", default="license.json"); s.add_argument("--public-key", default="keys/public.json")
    s.add_argument("--product", required=True); s.add_argument("--require-feature")
    s.set_defaults(f=cmd_verify)

    s = sub.add_parser("sign-manifest")
    s.add_argument("--root", required=True); s.add_argument("--out", default="manifest.json")
    s.add_argument("--exclude", action="append"); s.set_defaults(f=cmd_sign_manifest)

    s = sub.add_parser("verify-manifest")
    s.add_argument("--root", required=True); s.add_argument("--manifest", default="manifest.json")
    s.add_argument("--public-key", default="keys/public.json"); s.add_argument("--exclude", action="append")
    s.set_defaults(f=cmd_verify_manifest)

    a = ap.parse_args(argv)
    try:
        a.f(a)
        return 0
    except PQLError as e:
        print(f"ОШИБКА [{type(e).__name__}]: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"ОШИБКА [файл или папка]: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
