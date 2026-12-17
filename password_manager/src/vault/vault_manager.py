"""Vault entry operations with fail-closed decryption and stable IDs.

The manager never silently skips an entry that fails authentication.  A wrong
key, tampered ciphertext, or malformed document raises
:class:`VaultCorruptedError`; the caller must stop and restore a backup rather
than continue with a partial view.
"""

from __future__ import annotations

import copy
import json
import secrets
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from config import (
    AES_GCM_NONCE_LEN,
    AES_GCM_TAG_LEN,
    LOCK_TIMEOUT_SECONDS,
    MAX_ENTRIES,
    MAX_ENTRY_PASSWORD_LENGTH,
    MAX_NOTES_LENGTH,
    MAX_SITE_LENGTH,
    MAX_USERNAME_LENGTH,
    VAULT_FORMAT_VERSION,
)
from core.crypto_engine import CryptoEngine, InvalidTag
from core.errors import (
    AmbiguousEntryError,
    EntryNotFoundError,
    StorageError,
    ValidationError,
    VaultCorruptedError,
)
from core import password_generator
from core.storage import (
    b64d,
    b64e,
    create_backup,
    file_lock,
    restore_backup,
    utc_now_iso,
)
from core.validation import (
    validate_entry_id,
    validate_entry_password,
    validate_notes,
    validate_site,
    validate_username,
)
from vault.vault_storage import detect_vault_format, save_vault_document


def _normalise_entry(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise VaultCorruptedError("Vault entry is not a JSON object.")
    site = raw.get("site")
    username = raw.get("username")
    password = raw.get("password")
    notes = raw.get("notes", "")
    if not isinstance(site, str) or not site:
        raise VaultCorruptedError("Vault entry is missing a site.")
    if not isinstance(username, str) or not username:
        raise VaultCorruptedError("Vault entry is missing a username.")
    if not isinstance(password, str):
        raise VaultCorruptedError("Vault entry is missing a password.")
    if not isinstance(notes, str):
        notes = str(notes)
    if len(site) > MAX_SITE_LENGTH or len(username) > MAX_USERNAME_LENGTH:
        raise VaultCorruptedError("Vault entry field is too long.")
    if len(password) > MAX_ENTRY_PASSWORD_LENGTH or len(notes) > MAX_NOTES_LENGTH:
        raise VaultCorruptedError("Vault entry field is too long.")

    entry_id = raw.get("id")
    if not isinstance(entry_id, str) or not _is_entry_id(entry_id):
        entry_id = secrets.token_hex(16)

    now = utc_now_iso()
    created_at = raw.get("created_at")
    if not isinstance(created_at, str) or not created_at:
        legacy_created = raw.get("created")
        if isinstance(legacy_created, str) and legacy_created:
            created_at = f"{legacy_created}T00:00:00+00:00"
        else:
            created_at = now
    updated_at = raw.get("updated_at")
    if not isinstance(updated_at, str) or not updated_at:
        updated_at = created_at

    return {
        "id": entry_id,
        "site": site,
        "username": username,
        "password": password,
        "notes": notes,
        "created_at": created_at,
        "updated_at": updated_at,
    }


def _is_entry_id(value: str) -> bool:
    return len(value) == 32 and all(char in "0123456789abcdef" for char in value)


def _vault_header_aad(version: int, updated_at: str) -> bytes:
    return json.dumps(
        {"version": version, "updated_at": updated_at},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


class VaultManager:
    def __init__(
        self,
        crypto: CryptoEngine,
        *,
        vault_file: Path | None = None,
        master_file: Path | None = None,
        backup_dir: Path | None = None,
        lock_timeout: float = LOCK_TIMEOUT_SECONDS,
    ):
        self.crypto = crypto
        self.vault_file = Path(vault_file) if vault_file is not None else VAULT_FILE
        self.master_file = (
            Path(master_file)
            if master_file is not None
            else self.vault_file.parent / "master.json"
        )
        self.backup_dir = (
            Path(backup_dir)
            if backup_dir is not None
            else self.vault_file.parent / "backups"
        )
        self.lock_timeout = lock_timeout
        self._lock_path = self.vault_file.parent / ".lock"

    # ------------------------------------------------------------------ reads
    def vault_exists(self) -> bool:
        return self.vault_file.exists()

    def list_entries(self) -> list[dict]:
        with self._locked():
            entries = self._load_locked()
            entries.sort(key=lambda e: (e["site"].casefold(), e["username"].casefold(), e["id"]))
            return copy.deepcopy(entries)

    def get_entry(self, entry_id: str) -> dict:
        validate_entry_id(entry_id)
        with self._locked():
            for entry in self._load_locked():
                if entry["id"] == entry_id:
                    return copy.deepcopy(entry)
        raise EntryNotFoundError("No entry exists with that ID.")

    def find_entries(self, site: str) -> list[dict]:
        needle = site.casefold()
        with self._locked():
            entries = [e for e in self._load_locked() if e["site"].casefold() == needle]
            entries.sort(key=lambda e: (e["username"].casefold(), e["id"]))
            return copy.deepcopy(entries)

    def resolve_entry(self, identifier: str) -> dict:
        """Resolve an exact ID, unique ID prefix, or unique site name."""
        value = identifier.strip()
        if not value:
            raise EntryNotFoundError("Enter an entry ID, ID prefix, or site name.")
        with self._locked():
            entries = self._load_locked()
            exact = [e for e in entries if e["id"] == value]
            if exact:
                return copy.deepcopy(exact[0])
            if len(value) >= 4:
                prefix = [e for e in entries if e["id"].startswith(value)]
                if len(prefix) == 1:
                    return copy.deepcopy(prefix[0])
                if len(prefix) > 1:
                    raise AmbiguousEntryError(copy.deepcopy(prefix))
            matches = [e for e in entries if e["site"].casefold() == value.casefold()]
            if len(matches) == 1:
                return copy.deepcopy(matches[0])
            if len(matches) > 1:
                raise AmbiguousEntryError(copy.deepcopy(matches))
        raise EntryNotFoundError("No matching entry found.")

    # ------------------------------------------------------------------ writes
    def create_empty(self) -> None:
        with self._locked():
            if (
                not self.vault_file.exists()
                or self.vault_file.stat().st_size == 0
            ):
                self._save_locked([])

    def add_entry(self, site: str, username: str, password: str, notes: str = "") -> dict:
        site = validate_site(site)
        username = validate_username(username)
        password = validate_entry_password(password)
        notes = validate_notes(notes)
        now = utc_now_iso()
        entry = {
            "id": secrets.token_hex(16),
            "site": site,
            "username": username,
            "password": password,
            "notes": notes,
            "created_at": now,
            "updated_at": now,
        }
        with self._locked():
            entries = self._load_locked()
            if len(entries) >= MAX_ENTRIES:
                raise ValidationError(f"Vault cannot contain more than {MAX_ENTRIES} entries.")
            entries.append(entry)
            self._save_locked(entries)
        return copy.deepcopy(entry)

    def update_entry(
        self,
        entry_id: str,
        *,
        site: str | None = None,
        username: str | None = None,
        password: str | None = None,
        notes: str | None = None,
    ) -> dict:
        validate_entry_id(entry_id)
        updates: dict[str, str] = {}
        if site is not None:
            updates["site"] = validate_site(site)
        if username is not None:
            updates["username"] = validate_username(username)
        if password is not None:
            updates["password"] = validate_entry_password(password)
        if notes is not None:
            updates["notes"] = validate_notes(notes)
        with self._locked():
            entries = self._load_locked()
            for entry in entries:
                if entry["id"] == entry_id:
                    entry.update(updates)
                    entry["updated_at"] = utc_now_iso()
                    self._save_locked(entries)
                    return copy.deepcopy(entry)
        raise EntryNotFoundError("No entry exists with that ID.")

    def delete_entry(self, entry_id: str) -> dict:
        validate_entry_id(entry_id)
        with self._locked():
            entries = self._load_locked()
            for index, entry in enumerate(entries):
                if entry["id"] == entry_id:
                    removed = entries.pop(index)
                    self._save_locked(entries)
                    return copy.deepcopy(removed)
        raise EntryNotFoundError("No entry exists with that ID.")

    def generate_and_add(
        self,
        site: str,
        username: str,
        length: int = 16,
        notes: str = "",
    ) -> tuple[dict, str]:
        password = password_generator.generate_strong_password(length)
        entry = self.add_entry(site, username, password, notes)
        return entry, password

    # ------------------------------------------------------------------ backup
    def export_backup(self) -> Path:
        with self._locked():
            # Materialise an empty encrypted vault if this is a brand-new vault,
            # so a backup always contains a restorable pair.  create_backup
            # parses both files as JSON, so a zero-byte vault must be fixed too.
            entries = self._load_locked()
            if (
                not self.vault_file.exists()
                or self.vault_file.stat().st_size == 0
            ):
                self._save_locked(entries)
            return create_backup(self.master_file, self.vault_file, self.backup_dir)

    def restore_backup_archive(self, backup_path: Path) -> None:
        """Restore encrypted artifacts.  The caller must exit and unlock again."""
        with self._locked():
            restore_backup(Path(backup_path), self.master_file, self.vault_file)

    # ------------------------------------------------------------------ internals
    @contextmanager
    def _locked(self) -> Iterator[None]:
        with file_lock(self._lock_path, timeout=self.lock_timeout):
            yield

    def _load_locked(self) -> list[dict]:
        kind, payload = detect_vault_format(self.vault_file)
        if kind == "empty":
            return []
        if kind == "legacy":
            entries = self._decrypt_legacy(payload)
            # Migration is a write; it happens under the same lock.
            self._save_locked(entries)
            return entries
        if kind == "v2":
            return self._decrypt_v2(payload)
        raise VaultCorruptedError("Unknown vault format.")

    def _decrypt_v2(self, document: dict) -> list[dict]:
        updated_at = document.get("updated_at")
        if not isinstance(updated_at, str) or not updated_at:
            raise VaultCorruptedError("Vault document is missing its authenticated header.")
        try:
            nonce = b64d(
                document.get("nonce"), expected_len=AES_GCM_NONCE_LEN, label="vault nonce"
            )
            ciphertext = b64d(document.get("ciphertext"), label="vault ciphertext")
        except StorageError as exc:
            raise VaultCorruptedError(f"Vault document is malformed: {exc}") from exc
        try:
            plaintext = self.crypto.decrypt(
                nonce,
                ciphertext,
                aad=_vault_header_aad(VAULT_FORMAT_VERSION, updated_at),
            )
        except InvalidTag:
            raise VaultCorruptedError(
                "Vault authentication failed (wrong key or tampered file). "
                "No entries were loaded; restore a backup if this persists."
            ) from None
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultCorruptedError("Vault plaintext is not valid JSON.") from exc
        if not isinstance(payload, dict) or payload.get("version") != VAULT_FORMAT_VERSION:
            raise VaultCorruptedError("Vault plaintext has an unsupported format.")
        raw_entries = payload.get("entries")
        if not isinstance(raw_entries, list):
            raise VaultCorruptedError("Vault plaintext is missing its entry list.")
        if len(raw_entries) > MAX_ENTRIES:
            raise VaultCorruptedError("Vault contains too many entries.")
        entries = [_normalise_entry(entry) for entry in raw_entries]
        self._ensure_unique_ids(entries)
        return entries

    def _decrypt_legacy(self, blobs: list[dict]) -> list[dict]:
        entries: list[dict] = []
        for index, blob in enumerate(blobs, start=1):
            try:
                nonce = b64d(
                    blob.get("nonce"), expected_len=AES_GCM_NONCE_LEN, label="legacy nonce"
                )
                ciphertext = b64d(blob.get("ciphertext"), label="legacy ciphertext")
                tag = b64d(blob.get("tag"), expected_len=AES_GCM_TAG_LEN, label="legacy tag")
            except StorageError as exc:
                raise VaultCorruptedError(
                    f"Legacy vault entry {index} is malformed: {exc}"
                ) from exc
            try:
                plaintext = self.crypto.decrypt(nonce, ciphertext + tag)
            except InvalidTag:
                raise VaultCorruptedError(
                    f"Legacy vault entry {index} failed authentication. "
                    "Refusing to skip it; restore a backup or the matching master.json."
                ) from None
            try:
                raw = json.loads(plaintext.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise VaultCorruptedError(
                    f"Legacy vault entry {index} is not valid JSON."
                ) from exc
            entries.append(_normalise_entry(raw))
        self._ensure_unique_ids(entries)
        return entries

    def _ensure_unique_ids(self, entries: list[dict]) -> None:
        seen: set[str] = set()
        for entry in entries:
            if entry["id"] in seen:
                entry["id"] = secrets.token_hex(16)
            seen.add(entry["id"])

    def _save_locked(self, entries: list[dict]) -> None:
        if len(entries) > MAX_ENTRIES:
            raise ValidationError(f"Vault cannot contain more than {MAX_ENTRIES} entries.")
        payload = {
            "version": VAULT_FORMAT_VERSION,
            "entries": entries,
        }
        plaintext = json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        updated_at = utc_now_iso()
        nonce, ciphertext = self.crypto.encrypt(
            plaintext,
            aad=_vault_header_aad(VAULT_FORMAT_VERSION, updated_at),
        )
        document = {
            "version": VAULT_FORMAT_VERSION,
            "nonce": b64e(nonce),
            "ciphertext": b64e(ciphertext),
            "updated_at": updated_at,
        }
        save_vault_document(document, self.vault_file)


__all__ = ["VaultManager"]
