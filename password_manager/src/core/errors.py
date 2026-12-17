"""Typed application errors.

Keeping these separate from UI code makes fail-closed behaviour testable and
prevents accidental ``except Exception: pass`` handling.
"""

from __future__ import annotations


class PasswordManagerError(Exception):
    """Base class for expected, user-facing failures."""


class ValidationError(PasswordManagerError):
    """User input failed validation."""


class WrongPasswordError(PasswordManagerError):
    """The supplied master password could not unwrap the vault key."""


class LockedOutError(PasswordManagerError):
    """Too many failed attempts; the UI is temporarily locked."""

    def __init__(self, remaining_seconds: int):
        self.remaining_seconds = max(0, int(remaining_seconds))
        super().__init__(f"Vault locked. Try again in {self.remaining_seconds} seconds.")


class MasterFileError(PasswordManagerError):
    """master.json is missing, malformed, or has an unsupported format."""


class VaultError(PasswordManagerError):
    """Base class for vault storage failures."""


class VaultCorruptedError(VaultError):
    """Authentication failed or the vault structure is invalid.

    The vault is never silently skipped or partially accepted: callers must
    treat this as a hard failure.
    """


class EntryNotFoundError(VaultError):
    """No entry exists with the requested stable ID."""


class AmbiguousEntryError(VaultError):
    """A site name matches more than one entry."""

    def __init__(self, matches: list[dict]):
        self.matches = matches
        super().__init__(
            f"{len(matches)} entries match that site; select one by ID or list number."
        )


class StorageError(PasswordManagerError):
    """Atomic write, lock, or backup/restore failure."""


class LockTimeoutError(StorageError):
    """Another process held the data lock for too long."""
