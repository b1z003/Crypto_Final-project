from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from config import LEGACY_KDF_ITERATIONS
from core.crypto_engine import CryptoEngine
from core.key_manager import KeyManager
from vault.vault_manager import VaultManager

MASTER_PASSWORD = "correct horse battery staple!"
FAST_KDF = {"time_cost": 1, "memory_cost": 8192, "parallelism": 1}


def make_key_manager(master_file: Path) -> KeyManager:
    return KeyManager(master_file, kdf_params=FAST_KDF)


def make_vault(
    tmp_path: Path,
    key: bytes,
    *,
    master_file: Path | None = None,
    backup_dir: Path | None = None,
) -> VaultManager:
    return VaultManager(
        CryptoEngine(key),
        vault_file=tmp_path / "vault.data",
        master_file=master_file or tmp_path / "master.json",
        backup_dir=backup_dir or tmp_path / "backups",
    )


def make_legacy_master(
    master_file: Path,
    password: str,
    *,
    iterations: int = LEGACY_KDF_ITERATIONS,
) -> bytes:
    salt = secrets.token_bytes(16)
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    ).derive(password.encode("utf-8"))
    master_file.write_text(
        json.dumps(
            {
                "salt": base64.b64encode(salt).decode("ascii"),
                "master_hash": base64.b64encode(key).decode("ascii"),
                "lockout_until": 0,
            }
        ),
        encoding="utf-8",
    )
    return key


def make_legacy_vault(vault_file: Path, key: bytes, entries: list[dict]) -> None:
    lines = []
    for entry in entries:
        nonce = secrets.token_bytes(12)
        ciphertext_and_tag = AESGCM(key).encrypt(
            nonce, json.dumps(entry).encode("utf-8"), None
        )
        blob = {
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext_and_tag[:-16]).decode("ascii"),
            "tag": base64.b64encode(ciphertext_and_tag[-16:]).decode("ascii"),
        }
        lines.append(json.dumps(blob))
    vault_file.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture
def initialized(tmp_path: Path):
    km = make_key_manager(tmp_path / "master.json")
    key = km.create_new_master(MASTER_PASSWORD)
    vault = make_vault(tmp_path, key)
    return tmp_path, km, vault, key
