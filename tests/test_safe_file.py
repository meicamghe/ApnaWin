from __future__ import annotations

import os
from pathlib import Path

import pytest

from apnawin.storage._safe_file import read_regular_file


def test_read_regular_file_returns_bounded_regular_contents(tmp_path):
    path = tmp_path / "store.json"
    path.write_bytes(b'{"ok":true}')
    assert read_regular_file(
        path, 32, unsafe_message="unsafe", oversized_message="large"
    ) == b'{"ok":true}'


def test_read_regular_file_preserves_missing_file_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_regular_file(
            tmp_path / "missing.json", 32,
            unsafe_message="unsafe", oversized_message="large",
        )


def test_read_regular_file_rejects_oversized_input(tmp_path):
    path = tmp_path / "large.json"
    path.write_bytes(b"x" * 9)
    with pytest.raises(ValueError, match="large"):
        read_regular_file(path, 8, unsafe_message="unsafe", oversized_message="large")


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="host lacks O_NOFOLLOW")
def test_read_regular_file_blocks_symlink_swap_after_preflight(tmp_path, monkeypatch):
    target = tmp_path / "target.json"
    target.write_bytes(b"secret")
    link = tmp_path / "store.json"
    link.symlink_to(target)
    original = Path.is_symlink

    def hide_link(path):
        if path == link:
            return False
        return original(path)

    monkeypatch.setattr(Path, "is_symlink", hide_link)
    with pytest.raises(OSError, match="unsafe"):
        read_regular_file(link, 32, unsafe_message="unsafe", oversized_message="large")


@pytest.mark.skipif(
    not hasattr(os, "mkfifo") or not hasattr(os, "O_NONBLOCK"),
    reason="host lacks nonblocking FIFO support",
)
def test_read_regular_file_rejects_fifo_without_blocking(tmp_path):
    fifo = tmp_path / "store.fifo"
    os.mkfifo(fifo)
    with pytest.raises(OSError, match="unsafe"):
        read_regular_file(fifo, 32, unsafe_message="unsafe", oversized_message="large")
