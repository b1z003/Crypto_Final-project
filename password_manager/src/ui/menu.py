"""Interactive CLI menu."""

from __future__ import annotations

import shutil
from getpass import getpass
from pathlib import Path

from core import password_generator
from core.errors import (
    AmbiguousEntryError,
    EntryNotFoundError,
    PasswordManagerError,
)
from core.key_manager import KeyManager
from core.storage import list_backups
from core.validation import validate_master_password
from vault.vault_manager import VaultManager


class Menu:
    def __init__(self, vault: VaultManager, key_manager: KeyManager):
        self.vault = vault
        self.key_manager = key_manager

    # ------------------------------------------------------------------ shell
    def run(self) -> None:
        while True:
            self.print_main_menu()
            choice = input("Choose an option (1-10): ").strip()
            try:
                if choice == "1":
                    self.add_password_flow()
                elif choice == "2":
                    self.list_saved_passwords()
                elif choice == "3":
                    self.show_password_flow()
                elif choice == "4":
                    self.update_password_flow()
                elif choice == "5":
                    self.delete_password_flow()
                elif choice == "6":
                    self.generate_password_flow()
                elif choice == "7":
                    self.backup_vault_flow()
                elif choice == "8":
                    if self.restore_backup_flow():
                        return
                elif choice == "9":
                    self.change_master_password_flow()
                elif choice == "10":
                    if self.confirm_exit():
                        print("✅ Locking vault and exiting...\n")
                        print("Stay Secure! 🔒")
                        return
                else:
                    print("❌ Invalid option. Please choose 1-10.")
            except PasswordManagerError as exc:
                print(f"❌ {exc}")
                input("\nPress Enter to continue...")

    def print_main_menu(self) -> None:
        print("\n========================================")
        print("             MAIN MENU")
        print("========================================")
        print("1. Add new password")
        print("2. List saved passwords")
        print("3. Show password")
        print("4. Update password")
        print("5. Delete password")
        print("6. Generate random password")
        print("7. Backup vault")
        print("8. Restore backup")
        print("9. Change master password")
        print("10. Exit")
        print("----------------------------------------")

    # ------------------------------------------------------------------ helpers
    def prompt_nonempty(self, prompt_text: str, label: str = "Value") -> str:
        while True:
            value = input(prompt_text).strip()
            if value:
                return value
            print(f"❌ {label} cannot be empty")

    def prompt_generated_length(self) -> int:
        while True:
            raw = input(
                f"Password length ({password_generator.MIN_GENERATED_PASSWORD_LENGTH}-"
                f"{password_generator.MAX_GENERATED_PASSWORD_LENGTH}, default 16): "
            ).strip()
            if not raw:
                return 16
            try:
                length = int(raw)
                password_generator.generate_strong_password(length)
                return length
            except ValueError as exc:
                print(f"❌ {exc}")

    def prompt_new_password(self) -> str:
        while True:
            password = getpass("Password (input hidden): ")
            if not password:
                print("❌ Password cannot be empty")
                continue
            confirm = getpass("Confirm password: ")
            if password != confirm:
                print("❌ Passwords do not match. Try again.")
                continue
            return password

    def print_entries(self, entries: list[dict]) -> None:
        width = shutil.get_terminal_size((100, 24)).columns
        print(f"{'#':>3}  {'ID':<10} {'Website/App':<28} {'Username/Email':<30} Created")
        print("-" * min(max(width, 60), 110))
        for index, entry in enumerate(entries, start=1):
            site = entry["site"][:28]
            username = entry["username"][:30]
            created = entry.get("created_at", "")[:10]
            print(f"{index:>3}  {entry['id'][:8]:<10} {site:<28} {username:<30} {created}")

    def select_entry(self, action: str) -> dict | None:
        entries = self.vault.list_entries()
        if not entries:
            print("ℹ️  No passwords stored yet")
            input("\nPress Enter to continue...")
            return None
        print(f"\nTotal entries: {len(entries)}\n")
        self.print_entries(entries)
        choice = input(f"\nSelect #, ID, or site to {action} (or 'c' to cancel): ").strip()
        if choice.lower() == "c" or not choice:
            return None
        if choice.isdigit():
            index = int(choice)
            if 1 <= index <= len(entries):
                return entries[index - 1]
            print("❌ Invalid list number.")
            return None
        try:
            return self.vault.resolve_entry(choice)
        except AmbiguousEntryError as exc:
            print(f"\n❌ {exc}")
            for index, entry in enumerate(exc.matches, start=1):
                print(f"  {index}. [{entry['id'][:8]}] {entry['site']} — {entry['username']}")
            pick = input("Select match # (or Enter to cancel): ").strip()
            if pick.isdigit() and 1 <= int(pick) <= len(exc.matches):
                return exc.matches[int(pick) - 1]
            return None
        except EntryNotFoundError as exc:
            print(f"❌ {exc}")
            return None

    # ------------------------------------------------------------------ flows
    def add_password_flow(self) -> None:
        print("\n========================================")
        print("        ➕ ADD NEW PASSWORD")
        print("========================================")
        site = self.prompt_nonempty("Website/App name: ", "Website/app name")
        username = self.prompt_nonempty("Username/Email: ", "Username/email")

        print("\n1. Enter password manually\n2. Generate strong password")
        choice = input("Choose (1/2): ").strip()
        notes = input("Notes (optional): ").strip()
        if choice == "1":
            password = self.prompt_new_password()
            entry = self.vault.add_entry(site, username, password, notes)
            print(f"\n✅ Password for '{site}' saved successfully (ID {entry['id'][:8]}).")
        else:
            length = self.prompt_generated_length()
            entry, generated = self.vault.generate_and_add(site, username, length, notes)
            print("\nGenerated password:", generated)
            print("⚠️  It is printed here and may remain in terminal scrollback; store it securely.")
            print(f"\n✅ Password for '{site}' saved successfully (ID {entry['id'][:8]}).")
        input("\nPress Enter to continue...")

    def list_saved_passwords(self) -> None:
        print("\n========================================")
        print("       📋 LIST SAVED PASSWORDS")
        print("========================================")
        entries = self.vault.list_entries()
        print(f"\nTotal entries: {len(entries)}\n")
        if not entries:
            print("ℹ️  No passwords stored yet")
        else:
            self.print_entries(entries)
            print("\nPasswords are never printed in the list view.")
        input("\nPress Enter to continue...")

    def show_password_flow(self) -> None:
        print("\n========================================")
        print("         🔍 SHOW PASSWORD")
        print("========================================")
        entry = self.select_entry("show")
        if not entry:
            return
        print(f"\nWebsite: {entry['site']}")
        print("Username:", entry["username"])
        print("Notes:", entry.get("notes", ""))
        print("Created:", entry.get("created_at", ""))
        print("Updated:", entry.get("updated_at", ""))
        reveal = input("\nShow password? (y/N): ").strip().lower()
        if reveal == "y":
            print("\nPassword:", entry["password"])
            print("⚠️  The password is now in terminal scrollback.")
            input("\nPress Enter to clear the screen...")
            self.clear_screen()
        else:
            input("\nPress Enter to continue...")

    def update_password_flow(self) -> None:
        print("\n========================================")
        print("        ✏️  UPDATE PASSWORD")
        print("========================================")
        entry = self.select_entry("update")
        if not entry:
            return
        print(f"\nEditing [{entry['id'][:8]}] {entry['site']} — {entry['username']}")
        print("Leave a field blank to keep its current value (notes: '-' clears).\n")

        site = input(f"Website/App name [{entry['site']}]: ").strip() or entry["site"]
        username = input(f"Username/Email [{entry['username']}]: ").strip() or entry["username"]

        password: str | None = None
        change_password = input("Change password? (y/N): ").strip().lower()
        if change_password == "y":
            password = self.prompt_new_password()

        notes_input = input(
            f"Notes [{'leave blank to keep' if entry.get('notes') else 'optional'}; '-' clears]: "
        ).strip()
        if notes_input == "-":
            notes = ""
        elif notes_input:
            notes = notes_input
        else:
            notes = entry.get("notes", "")

        updated = self.vault.update_entry(
            entry["id"],
            site=site,
            username=username,
            password=password,
            notes=notes,
        )
        print(f"\n✅ Entry {updated['id'][:8]} updated.")
        input("\nPress Enter to continue...")

    def delete_password_flow(self) -> None:
        print("\n========================================")
        print("        🗑️  DELETE PASSWORD")
        print("========================================")
        entry = self.select_entry("delete")
        if not entry:
            return
        print(f"\nWebsite: {entry['site']}")
        print("Username:", entry["username"])
        print("Notes:", entry.get("notes", ""))
        print("Created:", entry.get("created_at", ""))
        confirm = input(
            f"\nDelete entry {entry['id'][:8]}? This cannot be undone. (y/n): "
        ).strip().lower()
        if confirm == "y":
            self.vault.delete_entry(entry["id"])
            print("✅ Password deleted successfully!")
        else:
            print("Deletion cancelled.")
        input("\nPress Enter to continue...")

    def generate_password_flow(self) -> None:
        print("\n========================================")
        print("        🎲 GENERATE PASSWORD")
        print("========================================")
        length = self.prompt_generated_length()
        password = password_generator.generate_strong_password(length)
        strength, _ = password_generator.assess_password_strength(password)
        print(f"\nGenerated password: {password}")
        print("Strength:", strength)
        print(f"Length: {len(password)} characters")
        print("⚠️  The password is now in terminal scrollback.")
        input("\nPress Enter to continue...")

    def backup_vault_flow(self) -> None:
        print("\n========================================")
        print("          💾 BACKUP VAULT")
        print("========================================")
        path = self.vault.export_backup()
        print(f"\n✅ Encrypted backup created:\n   {path}")
        print("\nThe backup contains master.json (wrapped key) and the encrypted vault.")
        print("It never contains plaintext passwords, but protect it like the originals.")
        input("\nPress Enter to continue...")

    def restore_backup_flow(self) -> bool:
        print("\n========================================")
        print("         ♻️  RESTORE BACKUP")
        print("========================================")
        backups = list_backups(self.vault.backup_dir)
        if not backups:
            print("\nℹ️  No backups found in", self.vault.backup_dir)
            input("\nPress Enter to continue...")
            return False
        for index, path in enumerate(backups, start=1):
            print(f"{index}. {path.name}")
        selection = input(
            "\nSelect backup # or enter a backup path (or 'c' to cancel): "
        ).strip()
        if not selection or selection.lower() == "c":
            return False
        if selection.isdigit():
            index = int(selection)
            if not 1 <= index <= len(backups):
                print("❌ Invalid backup number.")
                input("\nPress Enter to continue...")
                return False
            backup_path = backups[index - 1]
        else:
            backup_path = Path(selection).expanduser()

        print(f"\nRestoring {backup_path} will replace master.json and vault.data.")
        print("Current files are kept as .bak (except the old master wrap, which is removed).")
        confirm = input("Type 'RESTORE' to continue: ").strip()
        if confirm != "RESTORE":
            print("ℹ️  Restore cancelled.")
            input("\nPress Enter to continue...")
            return False
        self.vault.restore_backup_archive(backup_path)
        print("\n✅ Backup restored. The vault will now lock; restart and unlock with")
        print("   the master password that belongs to this backup.")
        input("\nPress Enter to continue...")
        return True

    def change_master_password_flow(self) -> None:
        print("\n========================================")
        print("      🔑 CHANGE MASTER PASSWORD")
        print("========================================")
        current = getpass("Current master password: ")
        new = getpass("New master password: ")
        confirm = getpass("Confirm new master password: ")
        if new != confirm:
            print("❌ New passwords do not match.")
            input("\nPress Enter to continue...")
            return
        validate_master_password(new)
        self.key_manager.change_master_password(current, new)
        print("\n✅ Master password changed. The vault key was re-wrapped; entries were not re-encrypted.")
        print("⚠️  Existing backup files are still protected by the old master password.")
        print("    Remove or re-create them if the old password may be compromised.")
        input("\nPress Enter to continue...")

    def confirm_exit(self) -> bool:
        confirm = input("\nAre you sure you want to exit? (y/n): ").strip().lower()
        return confirm == "y"

    @staticmethod
    def clear_screen() -> None:
        # ANSI clear; does not remove terminal scrollback (warned above).
        print("\033[2J\033[H", end="", flush=True)
