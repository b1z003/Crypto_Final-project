# 🔐 Secure Password Manager (CLI)

A local, offline command-line password manager built with **Python** and modern
cryptography. One master password unlocks a local vault; individual site
passwords are encrypted with AES-256-GCM and never stored in plaintext.

> This README documents the security-hardened implementation. The PDF in
> `Report/` is the original course report and describes the earlier design;
> the code and this README are authoritative.

---

## Features

* Master password protected vault with **wrapped-key envelope encryption**
* **AES-256-GCM** for vault encryption and key wrapping (authenticated)
* **Argon2id** key derivation (memory-hard, parameters stored with the file)
* Single encrypted vault document → whole-set integrity, not just per-entry
* Fail-closed decryption: corruption, tampering, or a wrong key is an error,
  never a partial or silently empty vault
* Atomic writes with `fsync`, private file permissions (`0600`/`0700`), and
  advisory file locking
* Stable entry IDs; add, list, show, update, delete by ID (duplicate sites no
  longer delete each other)
* Encrypted backup and restore (no plaintext passwords in the archive)
* Master-password rotation by re-wrapping the vault key (entries are not
  re-encrypted)
* Automatic migration of the original `master_hash`/PBKDF2 vault format
* Cryptographically secure password generator with verified bounds
  (`8–128` characters, all four character classes)
* Strict input validation, bounded file sizes, symlink rejection, and a
  persisted exponential UI lockout

---

## Requirements

* Python **3.10+**
* Dependencies are pinned in `requirements.txt`:
  * `cryptography` (AES-256-GCM, PBKDF2 for legacy migration only)
  * `argon2-cffi` (Argon2id)

### Install and run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python password_manager/src/main.py
```

Data is stored under `password_manager/data/` by default. To use another
directory (for example, an encrypted disk image):

```bash
PV_DATA_DIR=/path/to/private/dir python password_manager/src/main.py
```

---

## Usage

The main menu provides:

1. Add new password (manual hidden input or generated)
2. List saved passwords (metadata only — never passwords)
3. Show password (explicit confirmation, then screen clear)
4. Update password (by list number, ID, ID prefix, or unique site)
5. Delete password (by entry ID; confirmation required)
6. Generate random password
7. Backup vault
8. Restore backup
9. Change master password
10. Exit

There is **no recovery** if you forget the master password and have no backup.
Create encrypted backups and store them somewhere safe.

### Master password policy

New or changed master passwords must:

* be at least **12 characters** (up to 1024);
* contain at least 4 distinct characters;
* not be all whitespace or a small common-password deny-list entry.

Spaces are preserved and allowed in passphrases. The strength meter is only
feedback; the policy and Argon2id are the actual controls.

---

## Files and format

```
password_manager/
├── data/                  # created at runtime with mode 0700 (gitignored)
│   ├── master.json        # wrapped vault key + KDF parameters (0600)
│   ├── vault.data         # AEAD-encrypted vault document (0600)
│   ├── vault.data.bak     # previous encrypted vault, if any (0600)
│   └── backups/           # encrypted backup archives (0700)
└── src/
    ├── config.py
    ├── main.py
    ├── core/
    │   ├── crypto_engine.py
    │   ├── key_manager.py
    │   ├── password_generator.py
    │   ├── storage.py
    │   ├── validation.py
    │   └── errors.py
    ├── ui/menu.py
    └── vault/
        ├── vault_manager.py
        └── vault_storage.py
```

### `master.json` (version 2)

```json
{
  "version": 2,
  "kdf": {
    "name": "argon2id",
    "salt": "<base64>",
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "hash_len": 32
  },
  "wrap": {
    "nonce": "<base64>",
    "ciphertext": "<base64 AES-256-GCM ciphertext + tag>"
  },
  "failed_attempts": 0,
  "lockout_until": 0,
  "updated_at": "<UTC ISO-8601>"
}
```

* A random 32-byte **vault key** is generated once when the vault is created.
* The master password derives a 32-byte **KEK** with Argon2id.
* The KEK wraps (encrypts) the vault key with AES-256-GCM.
* The KDF header is authenticated as AAD, so changing KDF parameters makes
  unwrapping fail.
* Neither the vault key nor the KEK is stored. The old raw-key field
  `master_hash` no longer exists in version 2.

### `vault.data` (version 2)

```json
{
  "version": 2,
  "nonce": "<base64>",
  "ciphertext": "<base64 AES-256-GCM ciphertext + tag>",
  "updated_at": "<UTC ISO-8601>"
}
```

The ciphertext is the authenticated encryption of the complete entry list
(JSON with `version` and `entries`), with the header (`version`, `updated_at`)
as AAD. Deleting, reordering, replaying, or swapping individual entries is
therefore detected, unlike the original per-line format. Entries carry a
stable random 32-hex ID, site, username, password, notes, and UTC timestamps.

### Backups

A backup (`backups/backup-<UTC timestamp>.json`) is a single JSON archive
containing `master.json` and `vault.data`. It contains **only encrypted
artifacts**, never plaintext entries or passwords. Restore validates the
archive, writes both files atomically, keeps the previous vault as `.bak`,
and rolls back if a write fails. Protect backups like the original files:
they remain openable with the master password that was current when the
backup was created (including after a later password change).

---

## Security model and guarantees

### What is protected

* **Vault key at rest:** stored only wrapped by an Argon2id-derived KEK.
  Reading `master.json` alone does not reveal the vault key or allow
  decrypting `vault.data`.
* **Vault contents:** AES-256-GCM provides confidentiality and integrity for
  the whole entry set. Any ciphertext/tag/header tampering or a wrong key
  causes an authentication failure and a hard error.
* **Master password:** never stored, logged, or written to disk. Argon2id
  parameters are stored in `master.json` so future upgrades can migrate.
* **Local file handling:** atomic replace after `fsync`; private modes
  `0600` for files and `0700` for directories; advisory exclusive lock around
  read-modify-write; symlink targets rejected; file-size limits enforced.
* **Offline operation:** the application makes no network connections.

### What the lockout does and does not do

The attempt counter and exponential lockout (`5` attempts, starting at `30`
seconds, capped at `15` minutes) are persisted, but they are only a **local UI
throttle**. Anyone who copies `master.json` can brute-force the master
password offline without running this program or respecting the counter. The
real defence is a strong, unique master password and the memory-hard Argon2id
KDF. (The original README overstated the lockout as brute-force protection.)

### Limitations / non-goals

* Python strings and key bytes cannot be reliably zeroized; swap, hibernation,
  core dumps, debuggers, or a compromised OS may capture secrets.
* Showing or generating a password prints it to the terminal (with warnings);
  terminal scrollback is not erased reliably.
* Deleting files (including a vault reset) is not a secure erase on SSDs or
  copy-on-write filesystems. Old encrypted `.bak`/backup files may persist.
* The application does not use an OS keychain, hardware token, or secure
  enclave.
* Backups and `.bak` files are encrypted but remain decryptable with the
  corresponding master password. Remove old backups if a password is
  compromised, or re-create them after changing the password.
* The strength meter is a heuristic, not a breached-password oracle.

See [`SECURITY.md`](SECURITY.md) for the threat model and reporting guidance.

---

## Legacy migration

The original code stored the PBKDF2-derived key directly as `master_hash` and
wrote one encrypted blob per line. On first successful unlock:

1. The legacy master password is verified against the old PBKDF2 value.
2. The old key is re-wrapped under a fresh Argon2id KEK in the version-2
   `master.json`; the raw `master_hash` field is not carried over.
3. Legacy vault lines are decrypted, every entry must authenticate (otherwise
   migration fails closed), stable IDs/timestamps are assigned, and the vault
   is rewritten as one authenticated version-2 document (the old file is kept
   as `vault.data.bak`).

A wrong legacy password does not migrate or destroy the file. A failed
decryption never silently skips entries.

---

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The test suite covers:

* no raw vault key or `master_hash` in `master.json`;
* correct/wrong master password and tampered wrap/KDF header;
* persisted lockout and recovery;
* master-password rotation re-wraps the same vault key;
* legacy master/vault migration without data loss, including duplicate sites;
* whole-vault tamper/wrong-key detection and fail-closed behaviour;
* duplicate sites and delete/update by stable ID;
* encrypted backup, restore, and rollback on a mid-restore failure;
* file permissions, symlink rejection, size limits, lock timeout;
* generator bounds/classes and strength-meter regressions;
* CLI smoke test for create/exit and missing-master refusal.

---

## Dependencies

Pinned in `requirements.txt` and `requirements-dev.txt`. For higher-assurance
installs, review and pin hashes with `pip install --require-hashes` in your
environment.

## Security reporting

Please do not open a public issue for a suspected vulnerability. Follow the
private reporting guidance in [`SECURITY.md`](SECURITY.md).
