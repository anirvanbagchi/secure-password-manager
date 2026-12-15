from __future__ import annotations

import base64
import binascii
import json
import os
import re
import secrets
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from spm import crypto
from spm.errors import (
    DecryptionError,
    EntryExistsError,
    EntryNotFoundError,
    TamperedVaultError,
    VaultExistsError,
    VaultLockedOutError,
    VaultNotFoundError,
    WrongMasterPasswordError,
)

FORMAT_NAME: str = "spm-vault"
FORMAT_VERSION: int = 1
VERIFIER_PLAINTEXT: bytes = b"spm-vault-verifier-v1"
MAX_FAILED_ATTEMPTS: int = 5
LOCKOUT_SECONDS: int = 30

KDF_NAME = "pbkdf2-hmac-sha256"
CIPHER_NAME = "aes-256-gcm"
VERIFIER_AAD = b"spm:v1:verifier"
SECRET_FIELDS = ("username", "password", "notes")
ENTRY_KEYS = {"id", "site", "created_at", "updated_at", *SECRET_FIELDS}
TOP_LEVEL_KEYS = {"format", "version", "kdf", "cipher", "verifier", "entries", "mac"}
KDF_KEYS = {"name", "salt", "iterations"}
ID_PATTERN = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class Entry:
    site: str
    username: str
    password: str
    notes: str
    created_at: str
    updated_at: str


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: Any) -> bytes:
    if not isinstance(value, str):
        raise TamperedVaultError()
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise TamperedVaultError() from None


def _aad(entry_id: str, field: str) -> bytes:
    return f"spm:v1:{entry_id}:{field}".encode("ascii")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_site(site: str) -> str:
    cleaned = site.strip()
    if not cleaned:
        raise ValueError("site must not be empty")
    return cleaned


def _atomic_write(path: Path, data: bytes) -> None:
    parent = path.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix="." + path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass
        raise
    try:
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _attempts_path(path: Path) -> Path:
    return Path(str(path) + ".attempts")


def _read_attempts(path: Path) -> tuple[int, float]:
    try:
        data = json.loads(_attempts_path(path).read_text(encoding="utf-8"))
        failures = data["failures"]
        locked_until = data["locked_until"]
        if isinstance(failures, bool) or not isinstance(failures, int):
            return 0, 0.0
        if isinstance(locked_until, bool) or not isinstance(locked_until, (int, float)):
            return 0, 0.0
        return failures, float(locked_until)
    except (OSError, ValueError, KeyError, TypeError):
        return 0, 0.0


def _write_attempts(path: Path, failures: int, locked_until: float) -> None:
    payload = json.dumps({"failures": failures, "locked_until": locked_until}).encode("utf-8")
    _atomic_write(_attempts_path(path), payload)


def _validate_document(doc: Any) -> tuple[bytes, int]:
    if not isinstance(doc, dict) or set(doc) != TOP_LEVEL_KEYS:
        raise TamperedVaultError()
    if doc["format"] != FORMAT_NAME:
        raise TamperedVaultError()
    version = doc["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != FORMAT_VERSION:
        raise TamperedVaultError()
    if doc["cipher"] != CIPHER_NAME:
        raise TamperedVaultError()
    kdf = doc["kdf"]
    if not isinstance(kdf, dict) or set(kdf) != KDF_KEYS or kdf["name"] != KDF_NAME:
        raise TamperedVaultError()
    salt = _b64d(kdf["salt"])
    if len(salt) != crypto.SALT_SIZE:
        raise TamperedVaultError()
    iterations = kdf["iterations"]
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise TamperedVaultError()
    if iterations < crypto.MIN_ITERATIONS:
        raise TamperedVaultError()
    _b64d(doc["verifier"])
    _b64d(doc["mac"])
    entries = doc["entries"]
    if not isinstance(entries, list):
        raise TamperedVaultError()
    seen_ids: set[str] = set()
    seen_sites: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != ENTRY_KEYS:
            raise TamperedVaultError()
        for key in ("id", "site", "created_at", "updated_at"):
            if not isinstance(entry[key], str):
                raise TamperedVaultError()
        if not ID_PATTERN.fullmatch(entry["id"]):
            raise TamperedVaultError()
        if not entry["site"].strip():
            raise TamperedVaultError()
        for field in SECRET_FIELDS:
            _b64d(entry[field])
        folded = entry["site"].casefold()
        if entry["id"] in seen_ids or folded in seen_sites:
            raise TamperedVaultError()
        seen_ids.add(entry["id"])
        seen_sites.add(folded)
    return salt, iterations


class Vault:
    def __init__(
        self,
        path: Path,
        enc_key: bytes,
        mac_key: bytes,
        salt: bytes,
        iterations: int,
        verifier: str,
        entries: list[dict[str, str]],
    ) -> None:
        self._path = path
        self._enc_key = enc_key
        self._mac_key = mac_key
        self._salt = salt
        self._iterations = iterations
        self._verifier = verifier
        self._entries = entries

    @property
    def path(self) -> Path:
        return self._path

    @classmethod
    def create(cls, path: str | os.PathLike[str], master_password: str) -> Vault:
        if master_password == "":
            raise ValueError("master password must not be empty")
        vault_path = Path(path)
        if vault_path.exists():
            raise VaultExistsError(str(vault_path))
        salt = crypto.generate_salt()
        iterations = crypto.DEFAULT_ITERATIONS
        master_key = crypto.derive_key(master_password, salt, iterations)
        enc_key, mac_key = crypto.derive_subkeys(master_key)
        verifier = _b64e(crypto.encrypt(enc_key, VERIFIER_PLAINTEXT, VERIFIER_AAD))
        vault = cls(vault_path, enc_key, mac_key, salt, iterations, verifier, [])
        vault._persist([])
        return vault

    @classmethod
    def unlock(cls, path: str | os.PathLike[str], master_password: str) -> Vault:
        vault_path = Path(path)
        failures, locked_until = _read_attempts(vault_path)
        now = time.time()
        if locked_until > now:
            raise VaultLockedOutError(locked_until - now)
        try:
            raw = vault_path.read_bytes()
        except FileNotFoundError:
            raise VaultNotFoundError(str(vault_path)) from None
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise TamperedVaultError() from None
        salt, iterations = _validate_document(doc)
        master_key = crypto.derive_key(master_password, salt, iterations)
        enc_key, mac_key = crypto.derive_subkeys(master_key)
        try:
            verified = crypto.decrypt(enc_key, _b64d(doc["verifier"]), VERIFIER_AAD) == VERIFIER_PLAINTEXT
        except DecryptionError:
            verified = False
        if not verified:
            failures += 1
            new_locked_until = 0.0
            if failures >= MAX_FAILED_ATTEMPTS:
                new_locked_until = time.time() + LOCKOUT_SECONDS
                failures = 0
            _write_attempts(vault_path, failures, new_locked_until)
            raise WrongMasterPasswordError()
        body = {key: value for key, value in doc.items() if key != "mac"}
        if not crypto.verify_mac(mac_key, canonical_bytes(body), _b64d(doc["mac"])):
            raise TamperedVaultError()
        try:
            _attempts_path(vault_path).unlink()
        except FileNotFoundError:
            pass
        return cls(vault_path, enc_key, mac_key, salt, iterations, doc["verifier"], doc["entries"])

    def _document(self, entries: list[dict[str, str]]) -> dict[str, Any]:
        body: dict[str, Any] = {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "kdf": {"name": KDF_NAME, "salt": _b64e(self._salt), "iterations": self._iterations},
            "cipher": CIPHER_NAME,
            "verifier": self._verifier,
            "entries": entries,
        }
        body["mac"] = _b64e(crypto.compute_mac(self._mac_key, canonical_bytes(body)))
        return body

    def _persist(self, entries: list[dict[str, str]]) -> None:
        text = json.dumps(self._document(entries), indent=2) + "\n"
        _atomic_write(self._path, text.encode("utf-8"))

    def _commit(self, entries: list[dict[str, str]]) -> None:
        self._persist(entries)
        self._entries = entries

    def _find(self, site: str) -> int:
        folded = _clean_site(site).casefold()
        for index, entry in enumerate(self._entries):
            if entry["site"].casefold() == folded:
                return index
        raise EntryNotFoundError(site)

    def _encrypt_field(self, entry_id: str, field: str, value: str) -> str:
        return _b64e(crypto.encrypt(self._enc_key, value.encode("utf-8"), _aad(entry_id, field)))

    def _decrypt_field(self, entry: dict[str, str], field: str) -> str:
        try:
            plaintext = crypto.decrypt(
                self._enc_key, _b64d(entry[field]), _aad(entry["id"], field)
            )
            return plaintext.decode("utf-8")
        except (DecryptionError, UnicodeDecodeError):
            raise TamperedVaultError() from None

    def _to_entry(self, raw: dict[str, str]) -> Entry:
        return Entry(
            site=raw["site"],
            username=self._decrypt_field(raw, "username"),
            password=self._decrypt_field(raw, "password"),
            notes=self._decrypt_field(raw, "notes"),
            created_at=raw["created_at"],
            updated_at=raw["updated_at"],
        )

    def add(self, site: str, username: str, password: str, notes: str = "") -> Entry:
        cleaned = _clean_site(site)
        if password == "":
            raise ValueError("password must not be empty")
        folded = cleaned.casefold()
        if any(entry["site"].casefold() == folded for entry in self._entries):
            raise EntryExistsError(cleaned)
        entry_id = secrets.token_hex(16)
        timestamp = _now()
        raw = {
            "id": entry_id,
            "site": cleaned,
            "created_at": timestamp,
            "updated_at": timestamp,
            "username": self._encrypt_field(entry_id, "username", username),
            "password": self._encrypt_field(entry_id, "password", password),
            "notes": self._encrypt_field(entry_id, "notes", notes),
        }
        self._commit([*self._entries, raw])
        return Entry(cleaned, username, password, notes, timestamp, timestamp)

    def get(self, site: str) -> Entry:
        return self._to_entry(self._entries[self._find(site)])

    def search(self, query: str) -> list[str]:
        needle = query.strip().casefold()
        matches = [e["site"] for e in self._entries if needle in e["site"].casefold()]
        return sorted(matches, key=str.casefold)

    def list_sites(self) -> list[str]:
        return sorted((e["site"] for e in self._entries), key=str.casefold)

    def update(
        self,
        site: str,
        *,
        username: str | None = None,
        password: str | None = None,
        notes: str | None = None,
        new_site: str | None = None,
    ) -> Entry:
        index = self._find(site)
        current = self._entries[index]
        if password == "":
            raise ValueError("password must not be empty")
        cleaned_new = _clean_site(new_site) if new_site is not None else None
        if username is None and password is None and notes is None and cleaned_new is None:
            return self._to_entry(current)
        if cleaned_new is not None:
            folded = cleaned_new.casefold()
            for other_index, other in enumerate(self._entries):
                if other_index != index and other["site"].casefold() == folded:
                    raise EntryExistsError(cleaned_new)
        entry = self._to_entry(current)
        final_username = entry.username if username is None else username
        final_password = entry.password if password is None else password
        final_notes = entry.notes if notes is None else notes
        final_site = current["site"] if cleaned_new is None else cleaned_new
        timestamp = _now()
        entry_id = current["id"]
        updated = {
            "id": entry_id,
            "site": final_site,
            "created_at": current["created_at"],
            "updated_at": timestamp,
            "username": self._encrypt_field(entry_id, "username", final_username),
            "password": self._encrypt_field(entry_id, "password", final_password),
            "notes": self._encrypt_field(entry_id, "notes", final_notes),
        }
        entries = [*self._entries]
        entries[index] = updated
        self._commit(entries)
        return Entry(
            final_site, final_username, final_password, final_notes, current["created_at"], timestamp
        )

    def delete(self, site: str) -> None:
        index = self._find(site)
        entries = [e for i, e in enumerate(self._entries) if i != index]
        self._commit(entries)
