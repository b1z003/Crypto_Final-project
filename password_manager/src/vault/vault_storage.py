"""Vault file format and atomic storage.

Current format (version 2) is a single AEAD-encrypted JSON document::

    {
      "version": 2,
      "nonce": "...",
      "ciphertext": "...",   # AES-256-GCM of the JSON entry list
      "updated_at": "..."
    }

Encrypting the whole document gives confidentiality *and* integrity for the
entry set: deleting, reordering, replaying, or swapping individual entries is
detected by the AEAD tag.  The legacy format (one encrypted JSON blob per line)
is still readable so existing vaults can be migrated.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from config import (
    MAX_VAULT_FILE_BYTES,
    VAULT_FILE,
    VAULT_FORMAT_VERSION,
)
from core.errors import StorageError, VaultCorruptedError
from core.storage import atomic_write_json, read_bytes, secure_mkdir

_LEGACY_FIELDS = ("nonce", "ciphertext", "tag")


def vault_exists(vault_file: Path | None = None) -> bool:
    return (Path(vault_file) if vault_file is not None else VAULT_FILE).exists()


def detect_vault_format(vault_file: Path | None = None) -> tuple[str, Any]:
    """Return ``("empty" | "v2" | "legacy", payload)``.

    Raises VaultCorruptedError for any malformed or ambiguous content; the
    caller must never treat a corrupt vault as empty.
    """
    path = Path(vault_file) if vault_file is not None else VAULT_FILE
    if not path.exists():
        return "empty", None
    try:
        raw = read_bytes(path, max_bytes=MAX_VAULT_FILE_BYTES)
    except StorageError as exc:
        raise VaultCorruptedError(f"Could not read vault: {exc}") from exc
    if not raw.strip():
        return "empty", None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultCorruptedError("Vault file is not UTF-8 text.") from exc

    # Current format is a single JSON object.
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict) and parsed.get("version") == VAULT_FORMAT_VERSION:
        _validate_v2_document(parsed)
        return "v2", parsed

    # Legacy format: one JSON object per line, each with nonce/ciphertext/tag.
    blobs: list[dict] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            blob = json.loads(line)
        except json.JSONDecodeError as exc:
            raise VaultCorruptedError(
                f"Vault line {line_number} is not valid JSON."
            ) from exc
        if not isinstance(blob, dict) or not all(key in blob for key in _LEGACY_FIELDS):
            raise VaultCorruptedError(
                f"Vault line {line_number} is not a recognised encrypted blob."
            )
        blobs.append(blob)
    if not blobs:
        return "empty", None
    return "legacy", blobs


def _validate_v2_document(document: dict) -> None:
    if document.get("version") != VAULT_FORMAT_VERSION:
        raise VaultCorruptedError("Unsupported vault format version.")
    for field in ("nonce", "ciphertext", "updated_at"):
        if not isinstance(document.get(field), str) or not document[field]:
            raise VaultCorruptedError(f"Vault document is missing {field}.")
    if "tag" in document:
        raise VaultCorruptedError("Vault document mixes legacy and current fields.")


def save_vault_document(document: dict, vault_file: Path | None = None) -> None:
    path = Path(vault_file) if vault_file is not None else VAULT_FILE
    _validate_v2_document(document)
    secure_mkdir(path.parent)
    # Keep the previous vault as vault.data.bak.  It is encrypted with the same
    # vault key and is useful for crash/corruption recovery.
    atomic_write_json(path, document, backup=True)


def load_legacy_blobs(vault_file: Path | None = None) -> list[dict]:
    kind, payload = detect_vault_format(vault_file)
    if kind != "legacy":
        raise VaultCorruptedError("Vault is not in the legacy format.")
    return payload
