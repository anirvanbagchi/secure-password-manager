from __future__ import annotations

import pytest

from spm import crypto
from spm.errors import DecryptionError

SALT = bytes(range(16))


@pytest.fixture(scope="module")
def master_key() -> bytes:
    return crypto.derive_key("correct horse", SALT)


@pytest.fixture(scope="module")
def key() -> bytes:
    return bytes(range(32))


def flip(blob: bytes, index: int) -> bytes:
    data = bytearray(blob)
    data[index] ^= 0x01
    return bytes(data)


def test_generate_salt():
    a, b = crypto.generate_salt(), crypto.generate_salt()
    assert len(a) == 16 and len(b) == 16
    assert a != b


def test_derive_key_deterministic(master_key):
    assert crypto.derive_key("correct horse", SALT) == master_key
    assert len(master_key) == 32


def test_derive_key_changes_with_salt_and_password(master_key):
    assert crypto.derive_key("correct horse", bytes(16)) != master_key
    assert crypto.derive_key("correct horsf", SALT) != master_key


def test_derive_key_nfc_normalization():
    assert crypto.derive_key("é", SALT) == crypto.derive_key("é", SALT)


def test_derive_key_validation():
    with pytest.raises(ValueError):
        crypto.derive_key("pw", SALT, 599_999)
    with pytest.raises(ValueError):
        crypto.derive_key("pw", b"short")
    with pytest.raises(ValueError):
        crypto.derive_key("", SALT)


def test_derive_subkeys(master_key):
    enc, mac = crypto.derive_subkeys(master_key)
    assert len(enc) == 32 and len(mac) == 32
    assert enc != mac and enc != master_key
    assert crypto.derive_subkeys(master_key) == (enc, mac)
    with pytest.raises(ValueError):
        crypto.derive_subkeys(b"short")


@pytest.mark.parametrize("plaintext", [b"", b"hello", "pässwörd 🔐".encode(), bytes(range(256))])
def test_round_trip(key, plaintext):
    blob = crypto.encrypt(key, plaintext)
    assert len(blob) == 12 + len(plaintext) + 16
    assert crypto.decrypt(key, blob) == plaintext


def test_fresh_iv_each_call(key):
    a, b = crypto.encrypt(key, b"same"), crypto.encrypt(key, b"same")
    assert a[:12] != b[:12]
    assert a != b


def test_any_bit_flip_detected(key):
    blob = crypto.encrypt(key, b"secret data")
    for index in range(len(blob)):
        with pytest.raises(DecryptionError):
            crypto.decrypt(key, flip(blob, index))


def test_wrong_key(key):
    blob = crypto.encrypt(key, b"secret")
    with pytest.raises(DecryptionError):
        crypto.decrypt(bytes(32), blob)


def test_associated_data(key):
    blob = crypto.encrypt(key, b"secret", b"ad")
    assert crypto.decrypt(key, blob, b"ad") == b"secret"
    with pytest.raises(DecryptionError):
        crypto.decrypt(key, blob, b"other")
    with pytest.raises(DecryptionError):
        crypto.decrypt(key, blob)


def test_truncated_blob(key):
    blob = crypto.encrypt(key, b"secret")
    for length in (0, 10, 27, len(blob) - 1):
        with pytest.raises(DecryptionError):
            crypto.decrypt(key, blob[:length])


def test_key_size_validation(key):
    with pytest.raises(ValueError):
        crypto.encrypt(b"short", b"x")
    with pytest.raises(ValueError):
        crypto.decrypt(b"short", bytes(40))
    with pytest.raises(ValueError):
        crypto.compute_mac(b"short", b"x")
    with pytest.raises(ValueError):
        crypto.verify_mac(b"short", b"x", bytes(32))


def test_mac(key):
    mac = crypto.compute_mac(key, b"data")
    assert len(mac) == 32
    assert crypto.verify_mac(key, b"data", mac) is True
    assert crypto.verify_mac(key, b"datb", mac) is False
    assert crypto.verify_mac(key, b"data", mac[:-1]) is False
    assert crypto.verify_mac(key, b"data", b"") is False
    assert crypto.verify_mac(bytes(32), b"data", mac) is False


def test_decryption_error_hides_cause(key):
    blob = crypto.encrypt(key, b"secret")
    with pytest.raises(DecryptionError) as info:
        crypto.decrypt(key, flip(blob, 20))
    assert info.value.__cause__ is None and info.value.__suppress_context__
