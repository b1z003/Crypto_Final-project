# Security Policy and Threat Model

## Reporting a vulnerability

Please **do not** open a public GitHub issue for a suspected vulnerability.
Use GitHub's private vulnerability reporting feature for this repository
("Security" → "Report a vulnerability"). Include reproduction steps, affected
files/versions, and impact if you can. If private reporting is unavailable,
contact the repository owner directly before public disclosure.

## Assets

* Master password (never stored)
* Random 32-byte vault key (stored only wrapped in `master.json`)
* Derived key-encryption key (KEK; derived in memory, never stored)
* Plaintext vault entries (site, username, password, notes)
* Encrypted backups (`backups/backup-*.json`) and `.bak` copies

## Assumed adversary

The design is intended to protect against:

* someone who obtains a copy of `master.json` and/or `vault.data` (or a
  backup archive) at rest, without the master password;
* accidental corruption or truncation of vault files;
* quiet tampering, deletion, reordering, replay, or swapping of stored entries;
* casual local snooping (files are created `0600` in a `0700` directory);
* offline brute force that is realistically expensive because of Argon2id and
  a strong master password.

The design does **not** protect against:

* a compromised OS, malware, keyloggers, a debugger, or an attacker with your
  running-process memory;
* an attacker who knows or guesses your master password;
* an offline attacker who can run a GPU/ASIC brute-force campaign against
  `master.json` — the lockout counter is only a UI throttle and can be ignored;
* cold-boot, DMA, swap/hibernation, core-dump, or terminal-scrollback capture;
* coercion or physical access to an unlocked session;
* forensic recovery of deleted files on SSDs or copy-on-write filesystems;
* old backups or `.bak` files that were created before a password change
  (they remain openable with the old master password);
* supply-chain compromise of Python, `cryptography`, or `argon2-cffi`.

## Cryptographic design

### Master envelope (`master.json`, version 2)

1. Generate a random 32-byte vault key (`secrets.token_bytes`).
2. Generate a random 16-byte salt.
3. Derive a 32-byte KEK with Argon2id (`time_cost=3`, `memory_cost=64 MiB`,
   `parallelism=4`, `hash_len=32`) using the master password.
4. Wrap the vault key with AES-256-GCM. The KDF header (`version` + full
   normalized `kdf` object including salt and parameters) is the AEAD
   associated data, so tampering with the KDF header invalidates the wrap.
5. Store only the salt/parameters and wrapped key. Never store the vault key
   or KEK.

Wrong password, wrong KDF parameters, or a tampered wrapped key yields an
AES-GCM authentication failure (`InvalidTag`) and `WrongPasswordError`.

On password change, only the wrap is replaced: the same vault key is re-wrapped
under a new Argon2id KEK, so vault entries are not re-encrypted. `master.json`
has no `.bak` copy (a previous wrap could still be opened with the old
password); change and restore paths remove any stale `master.json.bak`.

### Vault (`vault.data`, version 2)

* The complete entry list is JSON-encoded and encrypted with AES-256-GCM under
  the vault key using a fresh random 96-bit nonce.
* The authenticated header `{"version": 2, "updated_at": ...}` is AEAD
  associated data. The document stores only version, nonce, ciphertext (with
  tag), and timestamp.
* Authentication failure raises `VaultCorruptedError`; the application exits
  or refuses the operation and never treats a corrupt/wrong-key vault as empty
  or partially valid.
* Each entry has a random 32-hex ID. Operations target IDs (or unique ID
  prefixes/list selections), so duplicate site names are preserved and never
  deleted together.

### Legacy format (`master_hash` + one blob per line)

The original format stored the raw PBKDF2-derived key as `master_hash`, which
allowed anyone with `master.json` to decrypt the vault without the password.
On first successful unlock, the application migrates:

* verifies the password against the legacy PBKDF2 value using constant-time
  comparison;
* re-wraps that same vault key under a new Argon2id KEK and writes version 2
  without `master_hash`;
* decrypts every legacy blob; any authentication failure aborts the migration
  without rewriting the vault;
* assigns stable IDs and rewrites one authenticated version-2 vault document,
  keeping the legacy file as `vault.data.bak`.

The legacy verifier still exists until the first successful migration; after
migration it does not.

### Password generation and policy

* Generated passwords: 8–128 characters, guaranteed lower/upper/digit/
  punctuation, using `secrets.choice`.
* Master passwords: for new/changed passwords, at least 12 characters, at
  least 4 distinct characters, not whitespace-only, not in a small common
  deny-list, max 1024 characters. Spaces are preserved (passphrases).
* Legacy passwords are accepted for migration even if weaker than the new
  policy; only new/rotated master passwords must meet it.

### Storage hardening

* Data directories are mode `0700`; sensitive files are `0600` (POSIX; best
  effort on Windows).
* Writes use a same-directory temporary file, `flush` + `fsync`, atomic
  `os.replace`, and a directory `fsync`.
* An advisory lock (`flock`, or `msvcrt.locking` on Windows) serialises
  read-modify-write operations with a bounded wait.
* Final-component symlinks are rejected (`O_NOFOLLOW` where available) and
  non-regular files are rejected for reads/locks.
* File-size limits (`MAX_MASTER_FILE_BYTES`, `MAX_VAULT_FILE_BYTES`,
  `MAX_BACKUP_FILE_BYTES`) and entry-count/field limits bound malformed input.
* `umask(0o077)` is set at startup.
* Backup archives contain only encrypted artifacts; restore validates the
  archive structure and rolls back on a mid-restore failure.

### UI lockout

Failed unlock attempts are persisted (`failed_attempts`, `lockout_until`).
After 5 failures, lockout starts at 30 seconds and doubles up to 15 minutes;
a successful unlock resets counters. This is **not** an offline brute-force
control: an attacker can copy `master.json` and ignore it. It is documented as
a local UI throttle only.

## Known limitations / future work

* Python strings/keys cannot be reliably zeroized.
* No protection against a compromised host, keyloggers, memory scraping, swap
  or core dumps. Consider disabling core dumps and using full-disk encryption.
* No OS keychain, hardware-backed key, or second factor.
* Terminal output of shown/generated passwords can remain in scrollback.
* Deleting files is not secure erasure on SSDs/COW filesystems; old encrypted
  backups and `.bak` files may remain until removed.
* Backups created before a master-password change still use the old wrap;
  remove or re-create them if the old password is compromised.
* The strength meter is a heuristic, not a breached-password corpus check.
* Dependency pinning is exact, but hashes are not embedded; use
  `pip install --require-hashes` with your own reviewed lockfile if needed.
