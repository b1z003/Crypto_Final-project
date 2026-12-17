"""Cryptographically secure password generation and a simple strength meter."""

from __future__ import annotations

import math
import secrets
import string
from typing import Tuple

from config import MAX_GENERATED_PASSWORD_LENGTH, MIN_GENERATED_PASSWORD_LENGTH

_ALPHABET = string.ascii_letters + string.digits + string.punctuation


def generate_strong_password(length: int = 16) -> str:
    """Generate a password guaranteed to contain all four character classes."""
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("Password length must be an integer.")
    if not MIN_GENERATED_PASSWORD_LENGTH <= length <= MAX_GENERATED_PASSWORD_LENGTH:
        raise ValueError(
            f"Password length must be between {MIN_GENERATED_PASSWORD_LENGTH} "
            f"and {MAX_GENERATED_PASSWORD_LENGTH}."
        )

    # Rejection sampling is simple and unbiased enough for this alphabet size;
    # the loop terminates quickly because the class requirements are easy to
    # satisfy at the supported minimum length of 8.
    while True:
        candidate = "".join(secrets.choice(_ALPHABET) for _ in range(length))
        if (
            any(char.islower() for char in candidate)
            and any(char.isupper() for char in candidate)
            and any(char.isdigit() for char in candidate)
            and any(char in string.punctuation for char in candidate)
        ):
            return candidate


def _charset_size(password: str) -> int:
    size = 0
    if any(char.islower() for char in password):
        size += 26
    if any(char.isupper() for char in password):
        size += 26
    if any(char.isdigit() for char in password):
        size += 10
    if any(char in string.punctuation for char in password):
        size += len(string.punctuation)
    if any(char.isspace() for char in password):
        size += 1
    if any(not char.isalnum() and not char.isspace() and char not in string.punctuation for char in password):
        size += 32  # non-ASCII / other symbols
    return max(size, 1)


def assess_password_strength(password: str) -> Tuple[str, int]:
    """Return ``(label, score 0..5)`` using a conservative entropy estimate.

    This is intentionally not a full zxcvbn-style dictionary check.  It fixes
    the original meter's worst behaviour (``Aa1!`` was rated "Strong") and is
    suitable for feedback, while the master-password policy enforces length.
    """
    if not isinstance(password, str) or not password:
        return "Empty", 0

    charset = _charset_size(password)
    entropy = len(password) * math.log2(charset)

    unique_ratio = len(set(password)) / len(password)
    if unique_ratio < 0.5:
        entropy *= 0.7
    if len(set(password)) == 1:
        entropy = 0.0
    # Common sequential patterns are weak regardless of length.
    lowered = password.casefold()
    for sequence in ("012345", "123456", "abcdef", "qwerty", "password"):
        if sequence in lowered:
            entropy -= 20
            break
    entropy = max(entropy, 0.0)

    if entropy < 28:
        return "Very Weak", 1
    if entropy < 40:
        return "Weak", 2
    if entropy < 60:
        return "Medium", 3
    if entropy < 80:
        return "Strong", 4
    return "Very Strong", 5
