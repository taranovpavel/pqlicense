class PQLError(Exception):
    """Базовая ошибка модуля."""

class InvalidSignature(PQLError):
    pass

class LicenseExpired(PQLError):
    pass

class LicenseNotYetValid(PQLError):
    pass

class MachineMismatch(PQLError):
    pass

class FeatureNotLicensed(PQLError):
    pass

class IntegrityError(PQLError):
    pass

class MalformedData(PQLError):
    pass

class KeyStoreError(PQLError):
    pass
