"""Private, atomic file storage primitives.

Security properties:
* data directories are created ``0700`` and sensitive files ``0600``;
* writes go to a same-directory temporary file, are fsynced, then atomically
  replaced, so a crash cannot leave a truncated vault;
* an optional ``.bak`` copy of the previous version is kept for the vault;
* symlink targets are rejected for sensitive paths;
* a cross-process advisory lock serialises read-modify-write operations;
* backups contain only encrypted artifacts (never plaintext entries).
"""

from __future__ import annotations

import base64
import json
import os
import stat as stat_module
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from config import (
    BACKUP_FORMAT_VERSION,
    LOCK_TIMEOUT_SECONDS,
    MAX_BACKUP_FILE_BYTES,
)
from core.errors import LockTimeoutError, StorageError

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value: Any, *, expected_len: int | None = None, label: str = "value") -> bytes:
    if not isinstance(value, str):
        raise StorageError(f"{label} is not base64 text.")
    try:
        data = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise StorageError(f"{label} is not valid base64.") from exc
    if expected_len is not None and len(data) != expected_len:
        raise StorageError(f"{label} has the wrong length.")
    return data


def secure_mkdir(path: Path) -> None:
    try:
        path.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIR_MODE)
    except OSError as exc:
        raise StorageError(f"Could not create directory {path}: {exc}") from exc
    if path.is_symlink():
        raise StorageError(f"Refusing to use symlinked directory: {path}")
    try:
        os.chmod(path, PRIVATE_DIR_MODE)
    except OSError:
        # chmod is best-effort on platforms without POSIX permissions.
        pass


def ensure_private_file(path: Path) -> None:
    if not path.exists():
        return
    if path.is_symlink():
        raise StorageError(f"Refusing to use symlinked file: {path}")
    try:
        os.chmod(path, PRIVATE_FILE_MODE)
    except OSError:
        pass


def _reject_symlink(path: Path) -> None:
    if path.is_symlink():
        raise StorageError(f"Refusing to follow symlink: {path}")


def _open_no_follow(path: Path, flags: int, mode: int = PRIVATE_FILE_MODE) -> int:
    """Open a path without following a final-component symlink where supported."""
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return os.open(path, flags, mode)


def _fsync_dir(path: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_replace(path: Path, data: bytes, mode: int = PRIVATE_FILE_MODE) -> None:
    """Write ``data`` to ``path`` atomically using a same-directory temp file."""
    secure_mkdir(path.parent)
    _reject_symlink(path)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        os.chmod(tmp_name, mode)
        with os.fdopen(fd, "wb") as handle:
            fd = -1  # ownership transferred to the file object
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        _fsync_dir(path.parent)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _backup_existing(path: Path, mode: int = PRIVATE_FILE_MODE) -> None:
    if not path.exists():
        return
    _reject_symlink(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise StorageError(f"Could not read {path} for backup: {exc}") from exc
    _atomic_replace(path.with_name(path.name + ".bak"), data, mode)


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    mode: int = PRIVATE_FILE_MODE,
    backup: bool = False,
) -> None:
    try:
        if backup:
            _backup_existing(path, mode)
        _atomic_replace(path, data, mode)
    except StorageError:
        raise
    except OSError as exc:
        raise StorageError(f"Could not write {path}: {exc}") from exc


def atomic_write_json(
    path: Path,
    payload: Any,
    *,
    mode: int = PRIVATE_FILE_MODE,
    backup: bool = False,
) -> None:
    try:
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise StorageError(f"Could not serialise data for {path}: {exc}") from exc
    atomic_write_bytes(path, data, mode=mode, backup=backup)


def read_bytes(path: Path, *, max_bytes: int) -> bytes:
    _reject_symlink(path)
    try:
        fd = _open_no_follow(path, os.O_RDONLY)
    except OSError as exc:
        raise StorageError(f"Could not read {path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat_module.S_ISREG(info.st_mode):
            raise StorageError(f"{path} is not a regular file.")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(max_bytes + 1)
    except StorageError:
        raise
    except OSError as exc:
        raise StorageError(f"Could not read {path}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(data) > max_bytes:
        raise StorageError(f"{path} is larger than the allowed {max_bytes} bytes.")
    return data


def read_json(path: Path, *, max_bytes: int) -> Any:
    data = read_bytes(path, max_bytes=max_bytes)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StorageError(f"{path} is not valid JSON.") from exc


@contextmanager
def file_lock(lock_path: Path, timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Advisory exclusive lock, with a bounded wait.

    POSIX uses ``flock``; Windows uses ``msvcrt.locking``.  The lock file itself
    is created private.  This protects against two local processes racing a
    read-modify-write; it is not a defence against an attacker who can already
    read your files.
    """
    secure_mkdir(lock_path.parent)
    try:
        fd = _open_no_follow(lock_path, os.O_CREAT | os.O_RDWR, PRIVATE_FILE_MODE)
        if not stat_module.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise StorageError(f"Lock path is not a regular file: {lock_path}")
    except StorageError:
        raise
    except OSError as exc:
        raise StorageError(f"Could not open lock file {lock_path}: {exc}") from exc
    try:
        try:
            os.chmod(lock_path, PRIVATE_FILE_MODE)
        except OSError:
            pass
        deadline = time.monotonic() + max(0.1, float(timeout))
        if os.name == "posix":
            import fcntl

            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise LockTimeoutError("Another process is using the vault.")
                    time.sleep(0.05)
        else:  # pragma: no cover - Windows fallback
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise LockTimeoutError("Another process is using the vault.")
                    time.sleep(0.05)
        try:
            yield
        finally:
            if os.name == "posix":
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            else:  # pragma: no cover - Windows fallback
                import msvcrt

                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
    finally:
        os.close(fd)


def create_backup(master_path: Path, vault_path: Path, backup_dir: Path) -> Path:
    """Create a single encrypted backup archive and return its path.

    The archive contains master.json (wrapped vault key + KDF parameters) and
    vault.data (AEAD-encrypted entries).  Neither contains plaintext passwords,
    but the archive should still be protected like the originals.
    """
    if not master_path.exists():
        raise StorageError("Cannot back up: master.json is missing.")
    if not vault_path.exists():
        raise StorageError("Cannot back up: vault.data is missing.")
    secure_mkdir(backup_dir)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = backup_dir / f"backup-{timestamp}.json"
    payload = {
        "format": "password-manager-backup",
        "version": BACKUP_FORMAT_VERSION,
        "created_at": utc_now_iso(),
        "master": read_json(master_path, max_bytes=MAX_BACKUP_FILE_BYTES),
        "vault": read_json(vault_path, max_bytes=MAX_BACKUP_FILE_BYTES),
    }
    atomic_write_json(target, payload, backup=False)
    return target


def list_backups(backup_dir: Path) -> list[Path]:
    if not backup_dir.exists():
        return []
    return sorted(backup_dir.glob("backup-*.json"), reverse=True)


def restore_backup(backup_path: Path, master_path: Path, vault_path: Path) -> None:
    """Restore a backup archive, rolling back on a mid-restore failure.

    The backup is validated before either live file is touched.  Current files
    are kept as ``.bak`` by the atomic writer.
    """
    payload = read_json(backup_path, max_bytes=MAX_BACKUP_FILE_BYTES)
    if not isinstance(payload, dict):
        raise StorageError("Backup file is not a JSON object.")
    if payload.get("format") != "password-manager-backup":
        raise StorageError("Unrecognised backup format.")
    if payload.get("version") != BACKUP_FORMAT_VERSION:
        raise StorageError("Unsupported backup version.")
    master = payload.get("master")
    vault = payload.get("vault")
    if not isinstance(master, dict) or not isinstance(vault, dict):
        raise StorageError("Backup is missing master or vault data.")
    if master.get("version") != 2 or vault.get("version") != 2:
        raise StorageError("Backup contains an unsupported file format.")

    try:
        old_master = (
            read_bytes(master_path, max_bytes=MAX_BACKUP_FILE_BYTES)
            if master_path.exists()
            else None
        )
        old_vault = (
            read_bytes(vault_path, max_bytes=MAX_BACKUP_FILE_BYTES)
            if vault_path.exists()
            else None
        )
    except StorageError:
        old_master = None
        old_vault = None
    try:
        atomic_write_json(master_path, master, backup=True)
        atomic_write_json(vault_path, vault, backup=True)
    except BaseException:
        # Best-effort rollback so a failed restore does not leave mismatched
        # master/vault files.
        try:
            if old_master is not None:
                atomic_write_bytes(master_path, old_master, backup=False)
            elif master_path.exists():
                master_path.unlink()
            if old_vault is not None:
                atomic_write_bytes(vault_path, old_vault, backup=False)
            elif vault_path.exists():
                vault_path.unlink()
        except Exception:
            pass
        raise
    # A restored backup should not leave a master.json.bak containing an old
    # wrapped key that could still be opened with a previous password.
    master_bak = master_path.with_name(master_path.name + ".bak")
    if master_bak.exists():
        try:
            master_bak.unlink()
        except OSError:
            pass
