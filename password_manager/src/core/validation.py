"""Validation helpers shared by the CLI, key manager, and vault manager."""

from __future__ import annotations

import re

from config import (
    MAX_ENTRY_PASSWORD_LENGTH,
    MAX_MASTER_PASSWORD_LENGTH,
    MAX_NOTES_LENGTH,
    MAX_SITE_LENGTH,
    MAX_USERNAME_LENGTH,
    MIN_MASTER_PASSWORD_LENGTH,
)
from core.errors import ValidationError

# A tiny deny-list catches the most common catastrophic choices.  The length
# requirement and Argon2id are the primary defences; this is not a replacement
# for a real breached-password corpus.
_COMMON_PASSWORDS = {
    "123456789012",
    "password1234",
    "passwordpassword",
    "qwertyuiop12",
    "letmein123456",
    "adminadmin12",
    "welcome12345",
    "iloveyou1234",
    "monkey123456",
    "dragon123456",
}


def validate_master_password(password: str) -> None:
    """Raise ValidationError if a new master password is unacceptable.

    Passwords are deliberately *not* stripped: spaces are valid passphrase
    characters.  Only a password made entirely of whitespace is rejected.
    """
    if not isinstance(password, str):
        raise ValidationError("Master password must be text.")
    if not password.strip():
        raise ValidationError("Master password cannot be empty.")
    if len(password) < MIN_MASTER_PASSWORD_LENGTH:
        raise ValidationError(
            f"Master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters."
        )
    if len(password) > MAX_MASTER_PASSWORD_LENGTH:
        raise ValidationError(
            f"Master password must be at most {MAX_MASTER_PASSWORD_LENGTH} characters."
        )
    if len(set(password)) < 4:
        raise ValidationError("Master password uses too few distinct characters.")
    if password.casefold() in _COMMON_PASSWORDS:
        raise ValidationError("That master password is too common.")


def _validate_text(value: str, label: str, max_length: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be text.")
    if not allow_empty and not value.strip():
        raise ValidationError(f"{label} cannot be empty.")
    if len(value) > max_length:
        raise ValidationError(f"{label} must be at most {max_length} characters.")
    if "\x00" in value:
        raise ValidationError(f"{label} cannot contain NUL bytes.")
    return value


def validate_site(site: str) -> str:
    return _validate_text(site, "Website/app name", MAX_SITE_LENGTH)


def validate_username(username: str) -> str:
    return _validate_text(username, "Username/email", MAX_USERNAME_LENGTH)


def validate_entry_password(password: str) -> str:
    return _validate_text(password, "Password", MAX_ENTRY_PASSWORD_LENGTH)


def validate_notes(notes: str) -> str:
    return _validate_text(notes, "Notes", MAX_NOTES_LENGTH, allow_empty=True)


def validate_entry_id(entry_id: str) -> str:
    if not isinstance(entry_id, str) or not re.fullmatch(r"[0-9a-f]{32}", entry_id):
        raise ValidationError("Entry ID must be a 32-character lowercase hex string.")
    return entry_id
