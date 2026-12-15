from __future__ import annotations

import hashlib
import hmac
import os
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from spm.errors import DecryptionError

SALT_SIZE: int = 16
IV_SIZE: int = 12
KEY_SIZE: int = 32
TAG_SIZE: int = 16
MAC_SIZE: int = 32
MIN_ITERATIONS: int = 600_000
DEFAULT_ITERATIONS: int = 600_000

_ENC_INFO = b"spm-v1-encryption"
_MAC_INFO = b"spm-v1-mac"


def _require_key(key: bytes) -> None:
    if len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes")


def generate_salt() -> bytes:
    return os.urandom(SALT_SIZE)


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    if password == "":
        raise ValueError("password must not be empty")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"salt must be {SALT_SIZE} bytes")
    if iterations < MIN_ITERATIONS:
        raise ValueError(f"iterations must be at least {MIN_ITERATIONS}")
    normalized = unicodedata.normalize("NFC", password).encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(normalized)


def derive_subkeys(master_key: bytes) -> tuple[bytes, bytes]:
    _require_key(master_key)
    enc_key = HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=None, info=_ENC_INFO).derive(master_key)
    mac_key = HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=None, info=_MAC_INFO).derive(master_key)
    return enc_key, mac_key


def encrypt(key: bytes, plaintext: bytes, associated_data: bytes | None = None) -> bytes:
    _require_key(key)
    iv = os.urandom(IV_SIZE)
    return iv + AESGCM(key).encrypt(iv, plaintext, associated_data)


def decrypt(key: bytes, blob: bytes, associated_data: bytes | None = None) -> bytes:
    _require_key(key)
    if len(blob) < IV_SIZE + TAG_SIZE:
        raise DecryptionError("ciphertext is too short") from None
    iv, body = blob[:IV_SIZE], blob[IV_SIZE:]
    try:
        return AESGCM(key).decrypt(iv, body, associated_data)
    except InvalidTag:
        raise DecryptionError("authentication failed") from None


def compute_mac(key: bytes, data: bytes) -> bytes:
    _require_key(key)
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_mac(key: bytes, data: bytes, mac: bytes) -> bool:
    _require_key(key)
    return hmac.compare_digest(hmac.new(key, data, hashlib.sha256).digest(), mac)
