"""Bounded no-follow reads for local JSON stores."""
from __future__ import annotations

import os
import stat
from pathlib import Path


def read_regular_file(path: str | Path, limit: int, *, unsafe_message: str, oversized_message: str) -> bytes:
    """Read a bounded regular file from one descriptor and reject path/file races."""
    source = Path(path)
    if source.is_symlink():
        raise OSError(unsafe_message)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("file read limit must be a non-negative integer")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(source, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise OSError(unsafe_message) from exc
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise OSError(unsafe_message)
        if before.st_size > limit:
            raise ValueError(oversized_message)
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(oversized_message)
        after = os.fstat(stream.fileno())
        before_state = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        after_state = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if before_state != after_state or len(data) != after.st_size:
            raise OSError(unsafe_message)
        return data
