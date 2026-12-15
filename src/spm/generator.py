from __future__ import annotations

import secrets
import string

DEFAULT_LENGTH: int = 20
MIN_LENGTH: int = 8
MAX_LENGTH: int = 128
SYMBOLS: str = "!@#$%^&*()-_=+[]{};:,.<>?/~"


def generate_password(length: int = DEFAULT_LENGTH, use_symbols: bool = True) -> str:
    if length < MIN_LENGTH or length > MAX_LENGTH:
        raise ValueError(f"length must be between {MIN_LENGTH} and {MAX_LENGTH}")
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits
    if use_symbols:
        alphabet += SYMBOLS
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if _has_required_classes(candidate, use_symbols):
            return candidate


def _has_required_classes(candidate: str, use_symbols: bool) -> bool:
    has_lower = any(c in string.ascii_lowercase for c in candidate)
    has_upper = any(c in string.ascii_uppercase for c in candidate)
    has_digit = any(c in string.digits for c in candidate)
    has_symbol = any(c in SYMBOLS for c in candidate) if use_symbols else True
    return has_lower and has_upper and has_digit and has_symbol
