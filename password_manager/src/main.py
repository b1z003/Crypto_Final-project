#!/usr/bin/env python3
"""Password manager entry point."""

from __future__ import annotations

import os
import sys
from getpass import getpass

from config import (
    BACKUP_DIR,
    DATA_DIR,
    MASTER_FILE,
    VAULT_FILE,
)
from core.crypto_engine import CryptoEngine
from core.errors import PasswordManagerError, StorageError, ValidationError
from core.key_manager import KeyManager
from core.password_generator import assess_password_strength
from core.storage import create_backup, ensure_private_file, secure_mkdir
from core.validation import validate_master_password
from ui.menu import Menu
from vault.vault_manager import VaultManager


def print_header() -> None:
    print("========================================")
    print("🔐 SECURE PASSWORD MANAGER 🔐")
    print("========================================")
    print()


def create_new_vault_flow(km: KeyManager) -> bytes:
    print("========================================")
    print("          CREATE NEW VAULT")
    print("========================================")
    print("ℹ️  Set up your master password")
    print("⚠️  There is no recovery if you forget it. Keep an encrypted backup.")
    print()

    while True:
        password = getpass("Enter Master Password: ")
        try:
            validate_master_password(password)
        except ValidationError as exc:
            print(f"❌ {exc}")
            continue
        label, _ = assess_password_strength(password)
        print(f"\nℹ️  Password strength: {label}")
        confirm = getpass("Confirm Master Password: ")
        if password != confirm:
            print("\n❌ Passwords do not match. Please try again.")
            continue
        try:
            key = km.create_new_master(password)
        except PasswordManagerError as exc:
            print(f"\n❌ Could not create master file: {exc}")
            continue
        print("\n✅ New vault created successfully!\n")
        return key


def reset_vault_files() -> bool:
    if MASTER_FILE.exists() and VAULT_FILE.exists():
        backup_now = input(
            "Create an encrypted backup before reset? (y/N): "
        ).strip().lower()
        if backup_now == "y":
            try:
                path = create_backup(MASTER_FILE, VAULT_FILE, BACKUP_DIR)
                print(f"✅ Backup created: {path}")
            except PasswordManagerError as exc:
                print(f"❌ Backup failed: {exc}")
                if input("Continue without a backup? (y/N): ").strip().lower() != "y":
                    return False
    confirm = input("\nType 'RESET' to permanently delete master.json and vault.data: ").strip()
    if confirm != "RESET":
        print("ℹ️  Reset cancelled.\n")
        return False
    for path in (
        MASTER_FILE,
        VAULT_FILE,
        MASTER_FILE.with_name(MASTER_FILE.name + ".bak"),
        VAULT_FILE.with_name(VAULT_FILE.name + ".bak"),
    ):
        if path.exists():
            try:
                path.unlink()
            except OSError as exc:
                print(f"❌ Could not remove {path}: {exc}")
                return False
    print("✅ Local vault files deleted. Backups were left untouched.")
    print("⚠️  Secure deletion is not guaranteed on SSDs/COW filesystems.\n")
    return True


def unlock_menu(km: KeyManager) -> bytes | None:
    while True:
        print("========================================")
        print("           UNLOCK VAULT")
        print("========================================")
        print()
        print("Options:")
        print("1. Enter password")
        print("2. Forgot password (Reset vault)")
        print("3. Exit")
        print()
        choice = input("Choose option (1-3): ").strip()
        if choice == "1":
            key = km.unlock_interactive()
            if key is not None:
                if km.last_unlock_migrated:
                    print("\nℹ️  Legacy master.json migrated to wrapped-key Argon2id format.")
                    print("ℹ️  Legacy vault entries will be migrated to the authenticated v2 vault.")
                return key
        elif choice == "2":
            print()
            print("========================================")
            print("        ⚠️  RESET VAULT")
            print("========================================")
            print("⚠️  This will DELETE local saved passwords!")
            print("⚠️  This action CANNOT be undone without a backup!")
            if reset_vault_files():
                return create_new_vault_flow(km)
        elif choice == "3":
            print("\nℹ️  Exiting...")
            return None
        else:
            print("❌ Invalid choice. Please choose 1-3.\n")


def main() -> int:
    try:
        os.umask(0o077)
    except OSError:
        pass

    print_header()
    secure_mkdir(DATA_DIR)
    ensure_private_file(MASTER_FILE)
    ensure_private_file(VAULT_FILE)

    km = KeyManager()

    if not MASTER_FILE.exists():
        if VAULT_FILE.exists() and VAULT_FILE.stat().st_size > 0:
            print("❌ vault.data exists but master.json is missing.")
            print("   Refusing to create a new master and strand the existing vault.")
            print("   Restore master.json from a backup, or reset explicitly after backing up.")
            return 1
        key = create_new_vault_flow(km)
    else:
        if not VAULT_FILE.exists() or VAULT_FILE.stat().st_size == 0:
            print("⚠️  master.json exists but vault.data is missing/empty; starting an empty vault.")
        key = unlock_menu(km)
        if key is None:
            return 0

    crypto = CryptoEngine(key)
    vault = VaultManager(
        crypto,
        vault_file=VAULT_FILE,
        master_file=MASTER_FILE,
        backup_dir=BACKUP_DIR,
    )

    try:
        if not VAULT_FILE.exists() or VAULT_FILE.stat().st_size == 0:
            vault.create_empty()
        else:
            # Validate authentication and migrate legacy entries before the
            # menu is allowed to list or modify anything.
            vault.list_entries()
    except PasswordManagerError as exc:
        print(f"❌ Failed to load vault (wrong key, corruption, or tampering):\n   {exc}")
        print("   No entries were modified. Restore a backup if this persists.")
        return 1

    try:
        Menu(vault, km).run()
    except KeyboardInterrupt:
        print("\n\nℹ️  Interrupted. Locking vault and exiting.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nℹ️  Exiting.")
        sys.exit(130)
    except StorageError as exc:
        print(f"❌ Storage error: {exc}")
        sys.exit(1)
