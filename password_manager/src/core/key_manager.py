"""Master-key management with wrapped-key envelope encryption.

On-disk model (master.json, version 2)::

    {
      "version": 2,
      "kdf": {"name": "argon2id", "salt": ..., "time_cost": 3,
              "memory_cost": 65536, "parallelism": 4, "hash_len": 32},
      "wrap": {"nonce": ..., "ciphertext": ...},
      "failed_attempts": 0,
      "lockout_until": 0,
      "updated_at": "..."
    }

A random 32-byte vault key is generated once.  The master password is only
used to derive a key-encryption key (KEK) with Argon2id; the KEK wraps the
vault key with AES-256-GCM.  Neither the vault key nor the KEK is stored in
plaintext.  The KDF header is authenticated as AES-GCM associated data, so
changing KDF parameters also invalidates the wrap.

The original format stored the raw derived key as ``master_hash``.  That is
detected and migrated on first successful unlock; the legacy raw key is never
written to the new file.
"""

from __future__ import annotations

import hmac
import json
import math
import secrets
import time
from getpass import getpass
from pathlib import Path
from typing import Any

import argon2.low_level as argon2_low
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from config import (
    AES_GCM_NONCE_LEN,
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    KDF_SALT_LEN,
    KEY_LENGTH,
    LEGACY_KDF_ITERATIONS,
    LOCKOUT_BASE_SECONDS,
    LOCKOUT_MAX_SECONDS,
    MASTER_FILE,
    MASTER_FORMAT_VERSION,
    MAX_ATTEMPTS,
    MAX_MASTER_FILE_BYTES,
    MAX_MASTER_PASSWORD_LENGTH,
)
from core.crypto_engine import CryptoEngine
from core.errors import (
    LockedOutError,
    MasterFileError,
    PasswordManagerError,
    StorageError,
    WrongPasswordError,
)
from core.storage import (
    atomic_write_json,
    b64d,
    b64e,
    file_lock,
    read_json,
    utc_now_iso,
)
from core.validation import validate_master_password

_ARGON2_MIN_MEMORY = 8 * 1024
_ARGON2_MAX_MEMORY = 256 * 1024
_ARGON2_MAX_TIME = 10
_ARGON2_MAX_PARALLELISM = 16


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


class KeyManager:
    """Create, unlock, rotate, and migrate the master key envelope."""

    def __init__(
        self,
        master_file: Path | None = None,
        *,
        kdf_params: dict[str, int] | None = None,
    ):
        self.master_file = Path(master_file) if master_file is not None else MASTER_FILE
        self._lock_path = self.master_file.parent / ".lock"
        self._default_kdf = {
            "time_cost": ARGON2_TIME_COST,
            "memory_cost": ARGON2_MEMORY_COST,
            "parallelism": ARGON2_PARALLELISM,
        }
        if kdf_params:
            self._default_kdf.update(kdf_params)
        self.last_unlock_migrated = False

    # ------------------------------------------------------------------ paths
    def exists(self) -> bool:
        return self.master_file.exists()

    # ------------------------------------------------------------------ create
    def create_new_master(self, master_password: str) -> bytes:
        """Create a fresh master file and return the random vault key."""
        validate_master_password(master_password)
        if self.master_file.exists():
            raise MasterFileError(
                "master.json already exists; refusing to overwrite it. "
                "Use change_master_password() or restore a backup."
            )
        vault_key = secrets.token_bytes(KEY_LENGTH)
        self._write_master_v2(
            vault_key, master_password, backup=False, require_absent=True
        )
        self.last_unlock_migrated = False
        return vault_key

    # ------------------------------------------------------------------ unlock
    def unlock(self, master_password: str) -> bytes:
        """Return the vault key, or raise WrongPasswordError/LockedOutError."""
        if not self.master_file.exists():
            raise MasterFileError("master.json does not exist.")
        if (
            not isinstance(master_password, str)
            or not master_password.strip()
            or len(master_password) > MAX_MASTER_PASSWORD_LENGTH
        ):
            raise WrongPasswordError("Incorrect master password.")
        try:
            data = read_json(self.master_file, max_bytes=MAX_MASTER_FILE_BYTES)
        except StorageError as exc:
            raise MasterFileError(f"master.json could not be read: {exc}") from exc
        if not isinstance(data, dict):
            raise MasterFileError("master.json must contain a JSON object.")
        version = data.get("version")
        if version == MASTER_FORMAT_VERSION:
            return self._unlock_v2(data, master_password)
        if "master_hash" in data:
            return self._unlock_legacy(data, master_password)
        raise MasterFileError("Unsupported or unrecognised master.json format.")

    def unlock_interactive(self) -> bytes | None:
        """Prompt once and return the vault key, or ``None`` on failure."""
        try:
            password = getpass("Enter Master Password: ")
            return self.unlock(password)
        except LockedOutError as exc:
            print(f"❌ {exc}")
        except WrongPasswordError:
            print("❌ Incorrect master password.")
        except PasswordManagerError as exc:
            print(f"❌ {exc}")
        return None

    def _unlock_v2(self, data: dict, master_password: str) -> bytes:
        kdf = self._validated_kdf(data.get("kdf"))
        wrap = data.get("wrap")
        if not isinstance(wrap, dict):
            raise MasterFileError("master.json is missing its wrapped key.")
        try:
            nonce = b64d(wrap.get("nonce"), expected_len=AES_GCM_NONCE_LEN, label="wrap nonce")
            wrapped = b64d(wrap.get("ciphertext"), label="wrapped key")
        except StorageError as exc:
            raise MasterFileError(f"master.json wrapped key is malformed: {exc}") from exc
        if len(wrapped) != KEY_LENGTH + 16:
            raise MasterFileError("Wrapped key has an unexpected length.")

        self._enforce_lockout(data)
        header = {"version": MASTER_FORMAT_VERSION, "kdf": kdf}
        try:
            kek = self._derive_kek(master_password, kdf)
            vault_key = CryptoEngine(kek).decrypt(
                nonce, wrapped, aad=_canonical_json(header)
            )
        except InvalidTag:
            self._record_failure(data)
            raise WrongPasswordError("Incorrect master password.") from None
        except (ValueError, TypeError, KeyError) as exc:
            raise MasterFileError(f"master.json is malformed: {exc}") from exc
        if len(vault_key) != KEY_LENGTH:
            raise MasterFileError("Unwrapped vault key has an unexpected length.")
        self._clear_failures()
        self.last_unlock_migrated = False
        return vault_key

    def _unlock_legacy(self, data: dict, master_password: str) -> bytes:
        """Unlock the original raw-key format, then migrate it to v2."""
        try:
            salt = b64d(data.get("salt"), expected_len=KDF_SALT_LEN, label="legacy salt")
            stored_key = b64d(
                data.get("master_hash"), expected_len=KEY_LENGTH, label="legacy master_hash"
            )
        except StorageError as exc:
            raise MasterFileError(f"Legacy master.json is malformed: {exc}") from exc

        iterations = data.get("iterations", LEGACY_KDF_ITERATIONS)
        if not isinstance(iterations, int) or not 100_000 <= iterations <= 10_000_000:
            raise MasterFileError("Legacy master.json has invalid PBKDF2 parameters.")

        self._enforce_lockout(data)
        derived = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_LENGTH,
            salt=salt,
            iterations=iterations,
        ).derive(master_password.encode("utf-8"))

        if not hmac.compare_digest(derived, stored_key):
            self._record_failure(data)
            raise WrongPasswordError("Incorrect master password.")

        # The legacy "master_hash" is the actual vault key.  Re-wrap it under a
        # fresh Argon2id KEK and discard the raw-key file.  No .bak is kept for
        # the master file because it would contain the raw key.
        self._write_master_v2(derived, master_password, backup=False)
        self.last_unlock_migrated = True
        return derived

    # ------------------------------------------------------------------ rotate
    def change_master_password(self, old_password: str, new_password: str) -> bytes:
        """Re-wrap the same vault key under a new master password."""
        validate_master_password(new_password)
        vault_key = self.unlock(old_password)
        self._write_master_v2(vault_key, new_password, backup=False)
        # Remove any old wrapped-key backup, which would still be openable with
        # the previous password.
        backup = self.master_file.with_name(self.master_file.name + ".bak")
        if backup.exists():
            try:
                backup.unlink()
            except OSError:
                pass
        self.last_unlock_migrated = False
        return vault_key

    # ------------------------------------------------------------------ internals
    def _validated_kdf(self, kdf: Any) -> dict:
        if not isinstance(kdf, dict):
            raise MasterFileError("master.json is missing KDF parameters.")
        if kdf.get("name") != "argon2id":
            raise MasterFileError("Unsupported KDF (expected argon2id).")
        try:
            salt = b64d(kdf.get("salt"), label="KDF salt")
            time_cost = int(kdf["time_cost"])
            memory_cost = int(kdf["memory_cost"])
            parallelism = int(kdf["parallelism"])
            hash_len = int(kdf["hash_len"])
        except (KeyError, TypeError, ValueError, StorageError) as exc:
            raise MasterFileError(f"master.json KDF parameters are malformed: {exc}") from exc
        if not KDF_SALT_LEN <= len(salt) <= 64:
            raise MasterFileError("KDF salt has an unexpected length.")
        if not 1 <= time_cost <= _ARGON2_MAX_TIME:
            raise MasterFileError("KDF time_cost is outside the allowed range.")
        if not _ARGON2_MIN_MEMORY <= memory_cost <= _ARGON2_MAX_MEMORY:
            raise MasterFileError("KDF memory_cost is outside the allowed range.")
        if not 1 <= parallelism <= _ARGON2_MAX_PARALLELISM:
            raise MasterFileError("KDF parallelism is outside the allowed range.")
        if hash_len != KEY_LENGTH:
            raise MasterFileError("KDF hash length is not supported.")
        # Return a normalised copy.  Its canonical JSON is the AEAD associated
        # data, so any field change invalidates the wrapped key.
        return {
            "name": "argon2id",
            "salt": b64e(salt),
            "time_cost": time_cost,
            "memory_cost": memory_cost,
            "parallelism": parallelism,
            "hash_len": hash_len,
        }

    def _derive_kek(self, master_password: str, kdf: dict) -> bytes:
        salt = b64d(kdf["salt"], label="KDF salt")
        return argon2_low.hash_secret_raw(
            secret=master_password.encode("utf-8"),
            salt=salt,
            time_cost=int(kdf["time_cost"]),
            memory_cost=int(kdf["memory_cost"]),
            parallelism=int(kdf["parallelism"]),
            hash_len=int(kdf["hash_len"]),
            type=argon2_low.Type.ID,
        )

    def _write_master_v2(
        self,
        vault_key: bytes,
        master_password: str,
        *,
        backup: bool,
        require_absent: bool = False,
    ) -> None:
        if len(vault_key) != KEY_LENGTH:
            raise ValueError("vault key must be 32 bytes")
        salt = secrets.token_bytes(KDF_SALT_LEN)
        kdf = {
            "name": "argon2id",
            "salt": b64e(salt),
            "time_cost": int(self._default_kdf["time_cost"]),
            "memory_cost": int(self._default_kdf["memory_cost"]),
            "parallelism": int(self._default_kdf["parallelism"]),
            "hash_len": KEY_LENGTH,
        }
        # Validate our own defaults through the same path used on read.
        kdf = self._validated_kdf(kdf)
        header = {"version": MASTER_FORMAT_VERSION, "kdf": kdf}
        kek = self._derive_kek(master_password, kdf)
        nonce, wrapped = CryptoEngine(kek).encrypt(
            vault_key, aad=_canonical_json(header)
        )
        payload = {
            **header,
            "wrap": {"nonce": b64e(nonce), "ciphertext": b64e(wrapped)},
            "failed_attempts": 0,
            "lockout_until": 0,
            "updated_at": utc_now_iso(),
        }
        with file_lock(self._lock_path):
            if require_absent and self.master_file.exists():
                raise MasterFileError(
                    "master.json already exists; refusing to overwrite it."
                )
            atomic_write_json(self.master_file, payload, backup=backup)

    def _enforce_lockout(self, data: dict) -> None:
        try:
            lockout_until = float(data.get("lockout_until", 0) or 0)
        except (TypeError, ValueError):
            lockout_until = 0
        remaining = lockout_until - time.time()
        if remaining > 0:
            raise LockedOutError(math.ceil(remaining))

    def _record_failure(self, data: dict) -> None:
        """Persist a failed attempt and exponential lockout.

        Failure to write the counter must not turn a wrong-password response
        into a crash, so storage errors are swallowed here.  The lockout is a
        local UI throttle, not an offline brute-force defence.
        """
        try:
            with file_lock(self._lock_path):
                # Re-read under the lock so concurrent failures are not lost.
                try:
                    current = read_json(self.master_file, max_bytes=MAX_MASTER_FILE_BYTES)
                except StorageError:
                    current = data
                if not isinstance(current, dict):
                    return
                failed = int(current.get("failed_attempts", 0) or 0) + 1
                lockout_until = 0.0
                if failed >= MAX_ATTEMPTS:
                    exponent = min(failed - MAX_ATTEMPTS, 10)
                    lockout_until = time.time() + min(
                        LOCKOUT_BASE_SECONDS * (2**exponent), LOCKOUT_MAX_SECONDS
                    )
                current["failed_attempts"] = failed
                current["lockout_until"] = lockout_until
                current["updated_at"] = utc_now_iso()
                atomic_write_json(self.master_file, current, backup=False)
        except (OSError, StorageError, ValueError, TypeError):
            pass

    def _clear_failures(self) -> None:
        try:
            with file_lock(self._lock_path):
                try:
                    current = read_json(self.master_file, max_bytes=MAX_MASTER_FILE_BYTES)
                except StorageError:
                    return
                if not isinstance(current, dict):
                    return
                if current.get("failed_attempts") or current.get("lockout_until"):
                    current["failed_attempts"] = 0
                    current["lockout_until"] = 0
                    current["updated_at"] = utc_now_iso()
                    atomic_write_json(self.master_file, current, backup=False)
        except (OSError, StorageError, ValueError, TypeError):
            pass


__all__ = ["KeyManager"]
