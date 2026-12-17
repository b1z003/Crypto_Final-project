"""Application configuration.

All sensitive paths are private by default.  The data directory can be moved
with the ``PV_DATA_DIR`` environment variable, which is also useful for tests.
"""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("PV_DATA_DIR", PROJECT_ROOT / "data")).expanduser()

MASTER_FILE = DATA_DIR / "master.json"
VAULT_FILE = DATA_DIR / "vault.data"
BACKUP_DIR = DATA_DIR / "backups"
LOCK_FILE = DATA_DIR / ".lock"

# On-disk format versions.  Bump these whenever the authenticated header
# changes, and keep a migration path for every version that has existed.
MASTER_FORMAT_VERSION = 2
VAULT_FORMAT_VERSION = 2
BACKUP_FORMAT_VERSION = 1

# Key material / AEAD
KEY_LENGTH = 32  # bytes, AES-256
KDF_SALT_LEN = 16
AES_GCM_NONCE_LEN = 12
AES_GCM_TAG_LEN = 16

# Argon2id parameters (OWASP-style interactive setting: 64 MiB, 3 passes).
# They are stored in master.json so future versions can change them without
# breaking existing vaults.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 64 * 1024  # KiB == 64 MiB
ARGON2_PARALLELISM = 4

# Legacy PBKDF2 parameters, used only to migrate the original format.
LEGACY_KDF_ITERATIONS = 200_000

# Master-password policy
MIN_MASTER_PASSWORD_LENGTH = 12
MAX_MASTER_PASSWORD_LENGTH = 1024

# Password generator bounds
MIN_GENERATED_PASSWORD_LENGTH = 8
MAX_GENERATED_PASSWORD_LENGTH = 128

# Entry field bounds
MAX_SITE_LENGTH = 256
MAX_USERNAME_LENGTH = 512
MAX_ENTRY_PASSWORD_LENGTH = 1024
MAX_NOTES_LENGTH = 4096
MAX_ENTRIES = 10_000

# File-size guards (defence against memory exhaustion from a corrupted file)
MAX_MASTER_FILE_BYTES = 64 * 1024
MAX_VAULT_FILE_BYTES = 32 * 1024 * 1024
MAX_BACKUP_FILE_BYTES = 64 * 1024 * 1024

# UI lockout.  This is only a local throttle; the real protection is the
# memory-hard KDF and a strong master password.  It cannot stop an attacker
# who copies master.json and brute-forces it offline.
MAX_ATTEMPTS = 5
LOCKOUT_BASE_SECONDS = 30
LOCKOUT_MAX_SECONDS = 15 * 60

# File locking
LOCK_TIMEOUT_SECONDS = 10.0
