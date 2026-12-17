from __future__ import annotations

import builtins
from pathlib import Path

import pytest

import main as main_module
import core.key_manager as key_manager_module
from tests.helpers import MASTER_PASSWORD


def test_main_create_vault_and_exit(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    master_file = data_dir / "master.json"
    vault_file = data_dir / "vault.data"
    backup_dir = data_dir / "backups"

    monkeypatch.setattr(main_module, "DATA_DIR", data_dir)
    monkeypatch.setattr(main_module, "MASTER_FILE", master_file)
    monkeypatch.setattr(main_module, "VAULT_FILE", vault_file)
    monkeypatch.setattr(main_module, "BACKUP_DIR", backup_dir)
    monkeypatch.setattr(key_manager_module, "MASTER_FILE", master_file)

    passwords = iter([MASTER_PASSWORD, MASTER_PASSWORD])
    monkeypatch.setattr(main_module, "getpass", lambda _prompt: next(passwords))
    # Menu choice 10 (exit), then confirm y.
    inputs = iter(["10", "y"])
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(inputs))

    assert main_module.main() == 0
    assert master_file.exists()
    assert vault_file.exists()
    assert oct(master_file.stat().st_mode & 0o777) == "0o600"
    assert oct(vault_file.stat().st_mode & 0o777) == "0o600"
    assert "master_hash" not in master_file.read_text()


def test_main_refuses_missing_master_with_existing_vault(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir(mode=0o700)
    vault_file = data_dir / "vault.data"
    vault_file.write_bytes(b"non-empty encrypted vault data")
    master_file = data_dir / "master.json"

    monkeypatch.setattr(main_module, "DATA_DIR", data_dir)
    monkeypatch.setattr(main_module, "MASTER_FILE", master_file)
    monkeypatch.setattr(main_module, "VAULT_FILE", vault_file)
    monkeypatch.setattr(main_module, "BACKUP_DIR", data_dir / "backups")
    monkeypatch.setattr(key_manager_module, "MASTER_FILE", master_file)

    assert main_module.main() == 1
    assert not master_file.exists()
    captured = capsys.readouterr()
    assert "Refusing" in captured.out
