from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path

import pytest

from core.crypto_engine import CryptoEngine
from core.errors import (
    AmbiguousEntryError,
    EntryNotFoundError,
    StorageError,
    ValidationError,
    VaultCorruptedError,
)
from core.storage import atomic_write_json
from tests.helpers import MASTER_PASSWORD, make_key_manager, make_vault


def test_add_list_get_update_delete_by_id(tmp_path: Path) -> None:
    key = secrets.token_bytes(32)
    vault = make_vault(tmp_path, key)

    first = vault.add_entry("example.com", "alice", "first-secret", "note 1")
    second = vault.add_entry("example.com", "bob", "second-secret", "")
    assert first["id"] != second["id"]
    assert len(first["id"]) == 32

    entries = vault.list_entries()
    assert len(entries) == 2
    assert {e["username"] for e in entries} == {"alice", "bob"}

    updated = vault.update_entry(first["id"], password="changed-secret", notes="new note")
    assert updated["password"] == "changed-secret"
    assert vault.get_entry(first["id"])["notes"] == "new note"

    removed = vault.delete_entry(second["id"])
    assert removed["id"] == second["id"]
    assert [e["id"] for e in vault.list_entries()] == [first["id"]]

    raw = (tmp_path / "vault.data").read_bytes()
    for cleartext in (b"example.com", b"alice", b"changed-secret", b"secret"):
        assert cleartext not in raw
    assert json.loads(raw)["version"] == 2


def test_duplicate_sites_are_never_deleted_together(tmp_path: Path) -> None:
    vault = make_vault(tmp_path, secrets.token_bytes(32))
    first = vault.add_entry("mail.example", "alice", "secret-a")
    second = vault.add_entry("mail.example", "alice", "secret-b")

    with pytest.raises(AmbiguousEntryError):
        vault.resolve_entry("mail.example")
    assert vault.resolve_entry(first["id"])["id"] == first["id"]
    assert vault.resolve_entry(first["id"][:8])["id"] == first["id"]

    vault.delete_entry(first["id"])
    remaining = vault.list_entries()
    assert len(remaining) == 1
    assert remaining[0]["id"] == second["id"]


def test_vault_tampering_and_wrong_key_fail_closed(tmp_path: Path) -> None:
    key = secrets.token_bytes(32)
    vault = make_vault(tmp_path, key)
    vault.add_entry("example.com", "alice", "secret")

    with pytest.raises(VaultCorruptedError):
        make_vault(tmp_path, secrets.token_bytes(32)).list_entries()

    vault_file = tmp_path / "vault.data"
    original = vault_file.read_text()
    document = json.loads(original)
    ciphertext = bytearray(base64.b64decode(document["ciphertext"]))
    ciphertext[0] ^= 0x01
    document["ciphertext"] = base64.b64encode(bytes(ciphertext)).decode()
    vault_file.write_text(json.dumps(document))
    with pytest.raises(VaultCorruptedError):
        vault.list_entries()

    # The authenticated header (including updated_at) cannot be altered.
    header_tampered = json.loads(original)
    header_tampered["updated_at"] = "2000-01-01T00:00:00+00:00"
    vault_file.write_text(json.dumps(header_tampered))
    with pytest.raises(VaultCorruptedError):
        vault.list_entries()

    # A truncated/malformed file is also an error, never an empty vault.
    vault_file.write_text("{not json")
    with pytest.raises(VaultCorruptedError):
        vault.list_entries()


def test_legacy_vault_migrates_all_entries_and_fails_closed(tmp_path: Path) -> None:
    key = secrets.token_bytes(32)
    vault_file = tmp_path / "vault.data"
    legacy_entries = [
        {"site": "example.com", "username": "alice", "password": "pw1", "notes": "", "created": "2025-01-01"},
        {"site": "example.com", "username": "bob", "password": "pw2", "notes": "n", "created": "2025-01-02"},
        {"site": "other.example", "username": "carol", "password": "pw3", "notes": "", "created": "2025-01-03"},
    ]
    lines = []
    for entry in legacy_entries:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = secrets.token_bytes(12)
        ct_tag = AESGCM(key).encrypt(nonce, json.dumps(entry).encode("utf-8"), None)
        lines.append(
            json.dumps(
                {
                    "nonce": base64.b64encode(nonce).decode(),
                    "ciphertext": base64.b64encode(ct_tag[:-16]).decode(),
                    "tag": base64.b64encode(ct_tag[-16:]).decode(),
                }
            )
        )
    vault_file.write_text("\n".join(lines) + "\n")

    vault = make_vault(tmp_path, key)
    entries = vault.list_entries()
    assert len(entries) == 3
    assert len({e["id"] for e in entries}) == 3
    assert sorted(e["password"] for e in entries) == ["pw1", "pw2", "pw3"]
    assert json.loads(vault_file.read_text())["version"] == 2

    # Tampered legacy entry: fail closed and do not overwrite the original file.
    bad_file = tmp_path / "bad" / "vault.data"
    bad_file.parent.mkdir()
    blob = json.loads(lines[0])
    bad_ct = bytearray(base64.b64decode(blob["ciphertext"]))
    bad_ct[0] ^= 1
    blob["ciphertext"] = base64.b64encode(bytes(bad_ct)).decode()
    bad_file.write_text(json.dumps(blob) + "\n" + lines[1] + "\n")
    before = bad_file.read_text()
    bad_vault = make_vault(bad_file.parent, key)
    with pytest.raises(VaultCorruptedError):
        bad_vault.list_entries()
    assert bad_file.read_text() == before


def test_backup_is_encrypted_and_restore_recovers(tmp_path: Path) -> None:
    key = make_key_manager(tmp_path / "master.json").create_new_master(MASTER_PASSWORD)
    vault = make_vault(tmp_path, key)
    entry = vault.add_entry("example.com", "alice", "super-secret-value", "private note")
    backup = vault.export_backup()

    backup_bytes = backup.read_bytes()
    assert b"super-secret-value" not in backup_bytes
    assert b"private note" not in backup_bytes
    assert oct(os.stat(backup).st_mode & 0o777) == "0o600"

    vault.delete_entry(entry["id"])
    assert vault.list_entries() == []
    vault.restore_backup_archive(backup)
    restored = vault.list_entries()
    assert len(restored) == 1
    assert restored[0]["password"] == "super-secret-value"
    assert not (tmp_path / "master.json.bak").exists()


def test_backup_empty_vault_and_bad_backup(tmp_path: Path) -> None:
    key = make_key_manager(tmp_path / "master.json").create_new_master(MASTER_PASSWORD)
    vault = make_vault(tmp_path, key)
    vault.create_empty()
    backup = vault.export_backup()
    payload = json.loads(backup.read_text())
    assert payload["format"] == "password-manager-backup"
    assert payload["version"] == 1

    bad = tmp_path / "bad.json"
    bad.write_text('{"format": "nope"}')
    with pytest.raises(StorageError):
        vault.restore_backup_archive(bad)

    # A backup archive must not be readable as plaintext.
    vault.add_entry("example.com", "alice", "another-secret")
    backup2 = vault.export_backup()
    assert b"another-secret" not in backup2.read_bytes()


def test_file_permissions_are_private(tmp_path: Path) -> None:
    key = make_key_manager(tmp_path / "master.json").create_new_master(MASTER_PASSWORD)
    vault = make_vault(tmp_path, key)
    assert oct(os.stat(tmp_path / "master.json").st_mode & 0o777) == "0o600"
    vault.add_entry("example.com", "alice", "secret")
    vault.add_entry("example.org", "bob", "second-secret")
    assert oct(os.stat(tmp_path / "vault.data").st_mode & 0o777) == "0o600"
    assert oct(os.stat(tmp_path / "vault.data.bak").st_mode & 0o777) == "0o600"
    vault.export_backup()
    assert oct(os.stat(tmp_path / "backups").st_mode & 0o777) == "0o700"


def test_restore_rolls_back_if_second_file_write_fails(
    tmp_path: Path, monkeypatch
) -> None:
    import core.storage as storage_module

    key = make_key_manager(tmp_path / "master.json").create_new_master(MASTER_PASSWORD)
    vault = make_vault(tmp_path, key)
    vault.add_entry("example.com", "alice", "lived-secret")
    backup = vault.export_backup()

    vault.add_entry("example.org", "bob", "newer-secret")
    master_before = (tmp_path / "master.json").read_bytes()
    vault_before = (tmp_path / "vault.data").read_bytes()

    real_write = storage_module.atomic_write_json

    def failing_write(path, payload, **kwargs):
        if Path(path) == tmp_path / "vault.data":
            raise StorageError("simulated disk failure")
        return real_write(path, payload, **kwargs)

    monkeypatch.setattr(storage_module, "atomic_write_json", failing_write)
    with pytest.raises(StorageError):
        vault.restore_backup_archive(backup)

    assert (tmp_path / "master.json").read_bytes() == master_before
    assert (tmp_path / "vault.data").read_bytes() == vault_before
    assert len(vault.list_entries()) == 2


def test_entry_validation_and_ids(tmp_path: Path) -> None:
    vault = make_vault(tmp_path, secrets.token_bytes(32))
    with pytest.raises(ValidationError):
        vault.add_entry("", "alice", "pw")
    with pytest.raises(ValidationError):
        vault.add_entry("site", "", "pw")
    with pytest.raises(ValidationError):
        vault.add_entry("site", "alice", "")
    with pytest.raises(ValidationError):
        vault.add_entry("site", "alice", "pw", "x" * 5000)
    with pytest.raises(EntryNotFoundError):
        vault.get_entry("0" * 32)
    with pytest.raises(ValidationError):
        vault.delete_entry("not-an-id")
    with pytest.raises(EntryNotFoundError):
        vault.resolve_entry("missing.example")
