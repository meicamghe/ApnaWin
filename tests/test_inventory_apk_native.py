import hashlib
import struct
import zipfile

import pytest

from tools import inventory_apk_native


def _elf64_pie_candidate():
    interpreter = b"/system/bin/linker64\0"
    data = bytearray(120 + len(interpreter))
    ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + bytes(8)
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        data, 0, ident, 3, 183, 1, 0x1000, 64, 0, 0,
        64, 56, 1, 64, 0, 0,
    )
    struct.pack_into(
        "<IIQQQQQQ", data, 64, 3, 4, 120, 0, 0,
        len(interpreter), len(interpreter), 1,
    )
    data[120:] = interpreter
    return bytes(data)


def test_inventory_hashes_and_classifies_native_members_across_splits(tmp_path):
    base = tmp_path / "base.apk"
    split = tmp_path / "split_config.arm64_v8a.apk"
    pie = _elf64_pie_candidate()
    with zipfile.ZipFile(base, "w") as archive:
        archive.writestr("lib/arm64-v8a/libengine.so", pie)
        archive.writestr("assets/not-native.bin", b"ignored")
    with zipfile.ZipFile(split, "w") as archive:
        archive.writestr("lib/x86/libbroken.so", b"not an ELF")
    report = inventory_apk_native.inventory_native_libraries([split, base])
    assert report["format"] == "apnawin-native-elf-inventory-v1"
    assert report["apk_count"] == 2
    assert report["native_library_count"] == 2
    assert report["executed"] is False
    engine = next(row for row in report["libraries"] if row["library"] == "libengine.so")
    assert engine["sha256"] == hashlib.sha256(pie).hexdigest()
    assert engine["elf"]["execution_model"] == "pie_executable_candidate"
    assert engine["elf"]["interpreter_present"] is True
    broken = next(row for row in report["libraries"] if row["library"] == "libbroken.so")
    assert broken["elf"] is None
    assert broken["elf_error"] == "native library is not an ELF file"


def test_inventory_rejects_duplicate_archive_names(tmp_path):
    apk = tmp_path / "duplicate.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("lib/arm64-v8a/libone.so", b"one")
        with pytest.warns(UserWarning, match="Duplicate name"):
            archive.writestr("lib/arm64-v8a/libone.so", b"two")
    with pytest.raises(ValueError, match="duplicate ZIP entry"):
        inventory_apk_native.inventory_native_libraries([apk])


def test_inventory_enforces_aggregate_native_size(tmp_path, monkeypatch):
    apk = tmp_path / "two-libs.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("lib/arm64-v8a/libone.so", b"1234")
        archive.writestr("lib/arm64-v8a/libtwo.so", b"5678")
    monkeypatch.setattr(inventory_apk_native, "_MAX_TOTAL_NATIVE_BYTES", 7)
    with pytest.raises(ValueError, match="aggregate analysis limit"):
        inventory_apk_native.inventory_native_libraries([apk])


def test_inventory_requires_at_least_one_apk():
    with pytest.raises(ValueError, match="input count"):
        inventory_apk_native.inventory_native_libraries([])


def test_inventory_rejects_symlink_apk_input(tmp_path):
    apk = tmp_path / "real.apk"
    apk.write_bytes(b"not important")
    link = tmp_path / "link.apk"
    link.symlink_to(apk)
    with pytest.raises(ValueError, match="non-symlink"):
        inventory_apk_native.inventory_native_libraries([link])


def test_inventory_rejects_duplicate_apk_basenames(tmp_path):
    one, two = tmp_path / "one", tmp_path / "two"
    one.mkdir()
    two.mkdir()
    a, b = one / "base.apk", two / "base.apk"
    a.write_bytes(b"a")
    b.write_bytes(b"b")
    with pytest.raises(ValueError, match="unique basenames"):
        inventory_apk_native.inventory_native_libraries([a, b])


def test_inventory_output_does_not_overwrite_existing_file(tmp_path):
    apk = tmp_path / "base.apk"
    with zipfile.ZipFile(apk, "w"):
        pass
    output = tmp_path / "report.json"
    output.write_text("keep", encoding="utf-8")
    assert inventory_apk_native.main([str(apk), "--output", str(output)]) == 2
    assert output.read_text(encoding="utf-8") == "keep"


def test_inventory_rejects_symlink_native_zip_member(tmp_path):
    import stat

    apk = tmp_path / "symlink.apk"
    info = zipfile.ZipInfo("lib/arm64-v8a/liblink.so")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr(info, b"target.so")
    with pytest.raises(ValueError, match="symlinked"):
        inventory_apk_native.inventory_native_libraries([apk])


@pytest.mark.parametrize("abi", [".", ".."])
def test_inventory_rejects_dot_native_abi_components(tmp_path, abi):
    apk = tmp_path / "unsafe.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr(f"lib/{abi}/libengine.so", b"native")
    with pytest.raises(ValueError, match="symlinked|size limit"):
        inventory_apk_native.inventory_native_libraries([apk])


@pytest.mark.skipif(not hasattr(__import__("os"), "O_NOFOLLOW"), reason="host lacks O_NOFOLLOW")
def test_inventory_open_blocks_symlink_swap_after_preflight(tmp_path, monkeypatch):
    from pathlib import Path

    target = tmp_path / "target.apk"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("lib/arm64-v8a/libone.so", b"one")
    link = tmp_path / "link.apk"
    link.symlink_to(target)
    original = Path.is_symlink

    def hide_leaf_link(path):
        if path == link:
            return False
        return original(path)

    monkeypatch.setattr(Path, "is_symlink", hide_leaf_link)
    with pytest.raises(ValueError, match="non-symlink regular file"):
        inventory_apk_native.inventory_native_libraries([link])


@pytest.mark.skipif(
    not hasattr(__import__("os"), "mkfifo") or not hasattr(__import__("os"), "O_NONBLOCK"),
    reason="host lacks nonblocking FIFO support",
)
def test_inventory_rejects_fifo_apk_without_blocking(tmp_path):
    import os

    fifo = tmp_path / "not-an-apk.fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="non-symlink regular file"):
        inventory_apk_native.inventory_native_libraries([fifo])



def test_inventory_rejects_fifo_native_zip_member(tmp_path):
    import stat

    apk = tmp_path / "fifo-native.apk"
    member = zipfile.ZipInfo("lib/arm64-v8a/libfifo.so")
    member.create_system = 3
    member.external_attr = (stat.S_IFIFO | 0o600) << 16
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr(member, b"not-an-elf")

    with pytest.raises(ValueError, match="non-regular"):
        inventory_apk_native.inventory_native_libraries([apk])
