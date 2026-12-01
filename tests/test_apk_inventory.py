import hashlib
import json
import stat
import zipfile
from pathlib import Path

import pytest

from apnawin.services import apk_inventory
from apnawin.services.apk_inventory import inspect_apk


def test_inventory_reports_only_safe_static_metadata(tmp_path):
    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"not decoded")
        archive.writestr("classes.dex", b"dex")
        archive.writestr("classes2.dex", b"dex")
        archive.writestr("classes0.dex", b"ignored")
        archive.writestr("classes1.dex", b"ignored")
        archive.writestr("classes01.dex", b"ignored")
        archive.writestr("lib/arm64-v8a/libengine.so", b"native")
        archive.writestr("lib/armeabi-v7a/libengine.so", b"native")
        archive.writestr("META-INF/CERT.RSA", b"signature")
        archive.writestr("assets/private-token.txt", b"must never be read")

    result = inspect_apk(apk)

    assert result["manifest_present"] is True
    assert result["dex_file_count"] == 2
    assert result["dex_members"] == [
        {
            "apk_member": "classes.dex",
            "file_size_bytes": 3,
            "sha256": hashlib.sha256(b"dex").hexdigest(),
        },
        {
            "apk_member": "classes2.dex",
            "file_size_bytes": 3,
            "sha256": hashlib.sha256(b"dex").hexdigest(),
        },
    ]
    assert result["format"] == "apnawin-apk-inventory-v2"
    assert result["native_abis"] == ["arm64-v8a", "armeabi-v7a"]
    assert result["native_libraries"] == [
        {"abi": "arm64-v8a", "library_name": "libengine.so", "file_size_bytes": 6},
        {"abi": "armeabi-v7a", "library_name": "libengine.so", "file_size_bytes": 6},
    ]
    assert result["signature_file_count"] == 1
    assert result["content_extracted"] is False
    assert result["executed"] is False
    assert "private-token" not in json.dumps(result)
    assert len(result["sha256"]) == 64


def test_inventory_rejects_missing_path(tmp_path):
    with pytest.raises(ValueError, match="existing regular file"):
        inspect_apk(tmp_path / "missing.apk")


def test_inventory_rejects_non_regular_path(tmp_path):
    with pytest.raises(ValueError, match="existing regular file"):
        inspect_apk(tmp_path)


def test_inventory_rejects_oversized_apk_file(tmp_path, monkeypatch):
    apk = tmp_path / "oversized.apk"
    apk.write_bytes(b"12345678")
    monkeypatch.setattr(apk_inventory, "_MAX_APK_FILE_BYTES", 7)
    with pytest.raises(ValueError, match="file exceeds the allowed size"):
        inspect_apk(apk)


def test_inventory_uses_one_open_file_for_hash_and_zip(tmp_path, monkeypatch):
    apk = tmp_path / "single-open.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"dex")

    original_open = apk_inventory.os.open
    opened_paths = []

    def tracked_open(path, flags, *args, **kwargs):
        opened_paths.append(Path(path))
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(apk_inventory.os, "open", tracked_open)
    result = inspect_apk(apk)

    assert result["dex_file_count"] == 1
    assert result["dex_members"][0]["sha256"] == hashlib.sha256(b"dex").hexdigest()
    assert opened_paths == [apk]


def test_inventory_rejects_non_zip_file(tmp_path):
    apk = tmp_path / "broken.apk"
    apk.write_bytes(b"not an apk")
    with pytest.raises(ValueError, match="readable ZIP archive"):
        inspect_apk(apk)


def test_inventory_rejects_duplicate_zip_entry_names(tmp_path):
    apk = tmp_path / "duplicate.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"one")
        archive.writestr("classes.dex", b"two")
    with pytest.raises(ValueError, match="duplicate ZIP entry"):
        inspect_apk(apk)


@pytest.mark.parametrize("name", ["../escape", "/absolute", "C:/drive"])
def test_inventory_rejects_unsafe_member_paths(tmp_path, name):
    apk = tmp_path / "unsafe.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr(name, b"data")
    with pytest.raises(ValueError, match="unsafe ZIP entry path"):
        inspect_apk(apk)


def test_inventory_rejects_backslash_member_path():
    info = zipfile.ZipInfo("safe")
    info.filename = "assets" + chr(92) + "escape"
    with pytest.raises(ValueError, match="unsafe ZIP entry path"):
        apk_inventory._validate_entry(info)


def test_inventory_rejects_symbolic_link_entries(tmp_path):
    apk = tmp_path / "symlink.apk"
    info = zipfile.ZipInfo("assets/link")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr(info, b"target")
    with pytest.raises(ValueError, match="symbolic-link"):
        inspect_apk(apk)


def test_inventory_enforces_aggregate_uncompressed_size(tmp_path, monkeypatch):
    apk = tmp_path / "large.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("one.bin", b"1234")
        archive.writestr("two.bin", b"5678")
    monkeypatch.setattr(apk_inventory, "_MAX_TOTAL_UNCOMPRESSED_BYTES", 7)
    with pytest.raises(ValueError, match="aggregate size"):
        inspect_apk(apk)


def test_inventory_enforces_per_entry_uncompressed_size(tmp_path, monkeypatch):
    apk = tmp_path / "entry-large.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("large.bin", b"12345678")
    monkeypatch.setattr(apk_inventory, "_MAX_ENTRY_UNCOMPRESSED_BYTES", 7)
    with pytest.raises(ValueError, match="oversized ZIP entry"):
        inspect_apk(apk)


def test_inventory_rejects_encrypted_entry_metadata():
    info = zipfile.ZipInfo("encrypted.bin")
    info.flag_bits |= 0x1
    with pytest.raises(ValueError, match="encrypted ZIP entry"):
        apk_inventory._validate_entry(info)


def test_inventory_ignores_non_allowlisted_native_library_names(tmp_path):
    apk = tmp_path / "native-names.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("lib/arm64-v8a/libvalid.so", b"ok")
        archive.writestr("lib/arm64-v8a/not-a-library.txt", b"ignored")
    result = inspect_apk(apk)
    assert result["native_libraries"] == [
        {"abi": "arm64-v8a", "library_name": "libvalid.so", "file_size_bytes": 2}
    ]


def test_inventory_caps_number_of_dex_members(tmp_path, monkeypatch):
    apk = tmp_path / "too-many-dex.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("classes.dex", b"one")
        archive.writestr("classes2.dex", b"two")
    monkeypatch.setattr(apk_inventory, "_MAX_DEX_MEMBERS", 1)
    with pytest.raises(ValueError, match="too many DEX members"):
        inspect_apk(apk)


def test_inventory_sanitizes_corrupt_deflate_stream_errors(tmp_path, monkeypatch):
    apk = tmp_path / "corrupt-deflate.apk"
    with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("classes.dex", b"dex payload")

    def broken_read(self, size=-1):
        raise __import__("zlib").error("corrupt deflate stream")

    monkeypatch.setattr(zipfile.ZipExtFile, "read", broken_read)
    with pytest.raises(ValueError, match="readable ZIP archive"):
        inspect_apk(apk)


def test_inventory_rejects_symlink_input_before_reading_target(tmp_path):
    target = tmp_path / "real.apk"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("classes.dex", b"dex")
    link = tmp_path / "linked.apk"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="symbolic links are not accepted"):
        inspect_apk(link)


@pytest.mark.skipif(
    not hasattr(__import__("os"), "mkfifo") or not hasattr(__import__("os"), "O_NONBLOCK"),
    reason="host lacks nonblocking FIFO support",
)
def test_inventory_rejects_fifo_without_blocking(tmp_path):
    import os

    fifo = tmp_path / "not-an-apk.fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        inspect_apk(fifo)



def test_inventory_rejects_fifo_special_file_entries(tmp_path):
    apk = tmp_path / "fifo-member.apk"
    info = zipfile.ZipInfo("assets/fifo")
    info.create_system = 3
    info.external_attr = (stat.S_IFIFO | 0o600) << 16
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr(info, b"not-a-regular-file")
    with pytest.raises(ValueError, match="non-regular special-file"):
        inspect_apk(apk)
