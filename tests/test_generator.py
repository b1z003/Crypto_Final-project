from __future__ import annotations

import string

import pytest

from core.password_generator import assess_password_strength, generate_strong_password


@pytest.mark.parametrize("length", [-1, 0, 7, 129, 10000, True, 16.5, "16"])
def test_generator_rejects_invalid_lengths(length) -> None:
    with pytest.raises(ValueError):
        generate_strong_password(length)  # type: ignore[arg-type]


@pytest.mark.parametrize("length", [8, 16, 32, 64, 128])
def test_generator_respects_bounds_and_character_classes(length: int) -> None:
    password = generate_strong_password(length)
    assert len(password) == length
    assert any(char.islower() for char in password)
    assert any(char.isupper() for char in password)
    assert any(char.isdigit() for char in password)
    assert any(char in string.punctuation for char in password)


def test_generator_varies_output() -> None:
    generated = {generate_strong_password(16) for _ in range(10)}
    assert len(generated) == 10


def test_strength_meter_does_not_overrate_short_passwords() -> None:
    assert assess_password_strength("") == ("Empty", 0)
    assert assess_password_strength("Aa1!")[0] == "Very Weak"
    assert assess_password_strength("password")[0] in {"Very Weak", "Weak"}
    assert assess_password_strength("correct horse battery staple!")[0] in {"Strong", "Very Strong"}
