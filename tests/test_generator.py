from __future__ import annotations

import string

import pytest

from spm import generator
from spm.generator import (
    DEFAULT_LENGTH,
    MAX_LENGTH,
    MIN_LENGTH,
    SYMBOLS,
    generate_password,
)


def test_default_length() -> None:
    assert len(generate_password()) == DEFAULT_LENGTH


@pytest.mark.parametrize("length", [MIN_LENGTH, 12, 64, MAX_LENGTH])
def test_length_is_honored(length: int) -> None:
    assert len(generate_password(length)) == length


def test_all_character_classes_present() -> None:
    for _ in range(200):
        password = generate_password(MIN_LENGTH)
        assert any(c in string.ascii_lowercase for c in password)
        assert any(c in string.ascii_uppercase for c in password)
        assert any(c in string.digits for c in password)
        assert any(c in SYMBOLS for c in password)


def test_no_symbols_excludes_symbols() -> None:
    for _ in range(200):
        password = generate_password(MIN_LENGTH, use_symbols=False)
        assert all(c in string.ascii_letters + string.digits for c in password)
        assert any(c in string.ascii_lowercase for c in password)
        assert any(c in string.ascii_uppercase for c in password)
        assert any(c in string.digits for c in password)


def test_only_allowed_characters_with_symbols() -> None:
    allowed = set(string.ascii_letters + string.digits + SYMBOLS)
    for _ in range(100):
        assert set(generate_password(40)) <= allowed


@pytest.mark.parametrize("length", [MIN_LENGTH - 1, 0, -5, MAX_LENGTH + 1])
def test_out_of_bounds_length_raises(length: int) -> None:
    with pytest.raises(ValueError):
        generate_password(length)


def test_many_calls_are_distinct() -> None:
    assert len({generate_password() for _ in range(500)}) == 500


def test_module_does_not_import_random() -> None:
    assert "random" not in generator.__dict__
    assert "secrets" in generator.__dict__
