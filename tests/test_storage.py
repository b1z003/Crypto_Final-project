from __future__ import annotations

import os
import secrets
import threading
import time
from pathlib import Path

import pytest

from core.errors import LockTimeoutError, StorageError
from core.storage import (
    atomic_write_bytes,
    file_lock,
    read_bytes,
)


def test_atomic_write_sets_mode_and_keeps_backup(tmp_path: Path) -> None:
    target = tmp_path / "secret.bin"
    atomic_write_bytes(target, b"first", backup=True)
    assert target.read_bytes() == b"first"
    assert oct(os.stat(target).st_mode & 0o777) == "0o600"

    atomic_write_bytes(target, b"second", backup=True)
    assert target.read_bytes() == b"second"
    backup = tmp_path / "secret.bin.bak"
    assert backup.read_bytes() == b"first"
    assert oct(os.stat(backup).st_mode & 0o777) == "0o600"


def test_symlink_targets_are_rejected(tmp_path: Path) -> None:
    real = tmp_path / "real.bin"
    real.write_bytes(b"data")
    link = tmp_path / "link.bin"
    link.symlink_to(real)
    with pytest.raises(StorageError):
        atomic_write_bytes(link, b"x")
    with pytest.raises(StorageError):
        read_bytes(link, max_bytes=100)
    assert real.read_bytes() == b"data"


def test_read_bytes_enforces_size_limit(tmp_path: Path) -> None:
    target = tmp_path / "big.bin"
    target.write_bytes(b"x" * 101)
    with pytest.raises(StorageError):
        read_bytes(target, max_bytes=100)


def test_file_lock_times_out_when_held(tmp_path: Path) -> None:
    lock_path = tmp_path / "lock"
    held = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with file_lock(lock_path, timeout=1):
            held.set()
            release.wait(2)

    thread = threading.Thread(target=holder)
    thread.start()
    assert held.wait(1)
    try:
        with pytest.raises(LockTimeoutError):
            with file_lock(lock_path, timeout=0.1):
                pass
    finally:
        release.set()
        thread.join(timeout=2)
    # Lock is usable after release.
    with file_lock(lock_path, timeout=0.5):
        pass
