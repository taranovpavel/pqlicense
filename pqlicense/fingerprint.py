"""Отпечаток машины: хэш идентификатора ОС, чтобы не хранить его в открытом виде."""
import hashlib
import platform
import sys
import uuid


def _raw_machine_id() -> str:
    if sys.platform == "win32":
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, "MachineGuid")[0]
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(p) as f:
                return f.read().strip()
        except OSError:
            continue
    return f"{uuid.getnode():x}-{platform.node()}"  # запасной вариант


def machine_fingerprint() -> str:
    data = ("pqlicense-fp-v1|" + _raw_machine_id()).encode()
    return hashlib.sha3_256(data).hexdigest()
