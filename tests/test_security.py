from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path

import pytest

from core.errors import (
    LockedOutError,
    MasterFileError,
    PasswordManagerError,
    WrongPasswordError,
)
from core.key_manager import KeyManager
from core.validation import validate_master_password
from tests.helpers import (
    FAST_KDF,
    MASTER_PASSWORD,
    make_key_manager,
    make_legacy_master,
    make_legacy_vault,
    make_vault,
)


def test_master_file_never_stores_raw_key_or_hash_field(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    km = make_key_manager(master_file)
    key = km.create_new_master(MASTER_PASSWORD)

    raw = master_file.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert data["version"] == 2
    assert "master_hash" not in data
    assert "vault_key" not in data
    assert "key" not in data
    assert key.hex() not in raw
    assert base64.b64encode(key).decode("ascii") not in raw
    assert len(key) == 32
    assert set(data["wrap"]) == {"nonce", "ciphertext"}
    # Wrapped key + 16-byte GCM tag.
    assert len(base64.b64decode(data["wrap"]["ciphertext"])) == 32 + 16


def test_correct_password_unlocks_and_wrong_password_fails(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    key = make_key_manager(master_file).create_new_master(MASTER_PASSWORD)

    assert KeyManager(master_file).unlock(MASTER_PASSWORD) == key
    with pytest.raises(WrongPasswordError):
        KeyManager(master_file).unlock("not the master password")
    assert KeyManager(master_file).unlock(MASTER_PASSWORD) == key


def test_tampering_master_wrap_or_kdf_is_rejected(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    make_key_manager(master_file).create_new_master(MASTER_PASSWORD)
    original = json.loads(master_file.read_text())

    tampered = json.loads(json.dumps(original))
    ciphertext = bytearray(base64.b64decode(tampered["wrap"]["ciphertext"]))
    ciphertext[0] ^= 0x01
    tampered["wrap"]["ciphertext"] = base64.b64encode(bytes(ciphertext)).decode()
    master_file.write_text(json.dumps(tampered))
    with pytest.raises(WrongPasswordError):
        KeyManager(master_file).unlock(MASTER_PASSWORD)

    tampered_kdf = json.loads(json.dumps(original))
    tampered_kdf["kdf"]["memory_cost"] = 16384
    master_file.write_text(json.dumps(tampered_kdf))
    with pytest.raises(PasswordManagerError):
        KeyManager(master_file).unlock(MASTER_PASSWORD)

    malformed = json.loads(json.dumps(original))
    malformed["kdf"]["memory_cost"] = 10**12
    master_file.write_text(json.dumps(malformed))
    with pytest.raises(MasterFileError):
        KeyManager(master_file).unlock(MASTER_PASSWORD)

    wrong_version = json.loads(json.dumps(original))
    wrong_version["version"] = 99
    master_file.write_text(json.dumps(wrong_version))
    with pytest.raises(MasterFileError):
        KeyManager(master_file).unlock(MASTER_PASSWORD)


def test_lockout_is_persisted_and_recovers(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    key = make_key_manager(master_file).create_new_master(MASTER_PASSWORD)
    km = KeyManager(master_file)

    for _ in range(5):
        with pytest.raises(WrongPasswordError):
            km.unlock("wrong password")
    with pytest.raises(LockedOutError):
        km.unlock("wrong password")
    # Even the correct password is throttled while locked out.
    with pytest.raises(LockedOutError):
        km.unlock(MASTER_PASSWORD)

    data = json.loads(master_file.read_text())
    assert data["failed_attempts"] >= 5
    assert data["lockout_until"] > 0

    data["lockout_until"] = 0
    master_file.write_text(json.dumps(data))
    assert km.unlock(MASTER_PASSWORD) == key
    after = json.loads(master_file.read_text())
    assert after["failed_attempts"] == 0
    assert after["lockout_until"] == 0


def test_change_master_password_re_wraps_same_key(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    km = make_key_manager(master_file)
    key = km.create_new_master(MASTER_PASSWORD)
    before = json.loads(master_file.read_text())
    vault = make_vault(tmp_path, key)
    entry = vault.add_entry("example.com", "alice", "secret-entry-password")

    new_password = "another long master passphrase!"
    assert km.change_master_password(MASTER_PASSWORD, new_password) == key
    after = json.loads(master_file.read_text())
    assert after["wrap"]["ciphertext"] != before["wrap"]["ciphertext"]
    assert "master_hash" not in after
    assert not master_file.with_name("master.json.bak").exists()

    with pytest.raises(WrongPasswordError):
        KeyManager(master_file).unlock(MASTER_PASSWORD)
    assert KeyManager(master_file).unlock(new_password) == key
    assert vault.get_entry(entry["id"])["password"] == "secret-entry-password"


def test_change_master_password_rejects_weak_new_password(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    km = make_key_manager(master_file)
    key = km.create_new_master(MASTER_PASSWORD)
    with pytest.raises(PasswordManagerError):
        km.change_master_password(MASTER_PASSWORD, "short")
    assert KeyManager(master_file).unlock(MASTER_PASSWORD) == key


def test_master_password_policy() -> None:
    for bad in ["short", "", "            ", "a" * 12, "password1234", "passwordpassword"]:
        with pytest.raises(PasswordManagerError):
            validate_master_password(bad)
    validate_master_password("correct horse battery staple!")
    validate_master_password("correct horse battery staple!")  # spaces are valid
    validate_master_password("Tr0ub4dor & 3 correct horse")
    with pytest.raises(PasswordManagerError):
        validate_master_password("x" * 1025)


def test_legacy_master_and_vault_migrate_without_data_loss(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    vault_file = tmp_path / "vault.data"
    legacy_password = "old weak password"
    key = make_legacy_master(master_file, legacy_password)
    legacy_entries = [
        {
            "site": "example.com",
            "username": "alice",
            "password": "legacy-secret-1",
            "notes": "first",
            "created": "2025-01-02",
        },
        {
            "site": "example.com",
            "username": "bob",
            "password": "legacy-secret-2",
            "notes": "",
            "created": "2025-01-03",
        },
        {
            "site": "bank.example",
            "username": "alice",
            "password": "legacy-secret-3",
            "notes": "money",
            "created": "2025-01-04",
        },
    ]
    make_legacy_vault(vault_file, key, legacy_entries)

    km = KeyManager(master_file)
    assert km.unlock(legacy_password) == key
    assert km.last_unlock_migrated is True

    migrated = json.loads(master_file.read_text())
    assert migrated["version"] == 2
    assert "master_hash" not in migrated
    assert "wrap" in migrated
    assert "legacy-secret" not in master_file.read_text()

    vault = make_vault(tmp_path, key, master_file=master_file)
    entries = vault.list_entries()
    assert len(entries) == 3
    assert sorted(e["password"] for e in entries) == [
        "legacy-secret-1",
        "legacy-secret-2",
        "legacy-secret-3",
    ]
    assert len({e["id"] for e in entries}) == 3
    assert all(len(e["id"]) == 32 for e in entries)
    migrated_vault = json.loads(vault_file.read_text())
    assert migrated_vault["version"] == 2
    assert vault_file.with_name("vault.data.bak").exists()

    # The migrated v2 files still unlock with the same password.
    assert KeyManager(master_file).unlock(legacy_password) == key


def test_legacy_wrong_password_does_not_destroy_legacy_file(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    password = "legacy password 123"
    key = make_legacy_master(master_file, password)
    km = KeyManager(master_file)
    with pytest.raises(WrongPasswordError):
        km.unlock("incorrect")
    data = json.loads(master_file.read_text())
    assert data["master_hash"]
    assert data["failed_attempts"] == 1
    assert km.unlock(password) == key
    migrated = json.loads(master_file.read_text())
    assert "master_hash" not in migrated


def test_no_recovery_style_shortcuts(tmp_path: Path) -> None:
    """create_new_master must refuse to overwrite an existing master file."""
    master_file = tmp_path / "master.json"
    km = make_key_manager(master_file)
    key = km.create_new_master(MASTER_PASSWORD)
    with pytest.raises(MasterFileError):
        km.create_new_master("another long master password")
    assert KeyManager(master_file).unlock(MASTER_PASSWORD) == key


def test_unlock_rejects_oversized_password(tmp_path: Path) -> None:
    master_file = tmp_path / "master.json"
    make_key_manager(master_file).create_new_master(MASTER_PASSWORD)
    with pytest.raises(WrongPasswordError):
        KeyManager(master_file).unlock("x" * 2000)
