from __future__ import annotations

import math


class SPMError(Exception):
    pass


class DecryptionError(SPMError):
    pass


class WrongMasterPasswordError(SPMError):
    def __init__(self, message: str = "wrong master password") -> None:
        super().__init__(message)


class TamperedVaultError(SPMError):
    def __init__(self, message: str = "vault file is corrupted or has been tampered with") -> None:
        super().__init__(message)


class EntryNotFoundError(SPMError):
    def __init__(self, site: str) -> None:
        super().__init__(f"no entry for site {site!r}")
        self.site = site


class EntryExistsError(SPMError):
    def __init__(self, site: str) -> None:
        super().__init__(f"an entry for site {site!r} already exists")
        self.site = site


class VaultNotFoundError(SPMError):
    def __init__(self, path: str) -> None:
        super().__init__(f"no vault at {path}")
        self.path = path


class VaultExistsError(SPMError):
    def __init__(self, path: str) -> None:
        super().__init__(f"a vault already exists at {path}")
        self.path = path


class VaultLockedOutError(SPMError):
    def __init__(self, retry_after: float) -> None:
        seconds = max(1, math.ceil(retry_after))
        unit = "second" if seconds == 1 else "seconds"
        super().__init__(f"too many failed master password attempts; try again in {seconds} {unit}")
        self.retry_after = retry_after


class VaultChangedError(SPMError):
    def __init__(self, path: str) -> None:
        super().__init__(f"the vault at {path} changed on disk since it was unlocked; run the command again")
        self.path = path


class ClipboardUnavailableError(SPMError):
    def __init__(self, message: str = "no clipboard tool found (install wl-clipboard, xclip or xsel)") -> None:
        super().__init__(message)
