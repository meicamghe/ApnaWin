"""Read-only inventory of native ELF members across APK splits."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))

from apnawin.services.apk_elf import inspect_elf_bytes  # noqa: E402

_MAX_APKS = 64
_MAX_ENTRIES_PER_APK = 100_000
_MAX_NATIVE_MEMBER_BYTES = 64 * 1024 * 1024
_MAX_TOTAL_NATIVE_BYTES = 256 * 1024 * 1024
_MAX_APK_FILE_BYTES = 2 * 1024 * 1024 * 1024
_NATIVE_PATH = re.compile(r"^lib/([A-Za-z0-9_.+-]{1,64})/(lib[A-Za-z0-9_.+-]{1,120}\.so)$")



@contextmanager
def _open_apk_stream(path: Path):
    """Open one regular APK without following a leaf symlink and verify stability."""
    if path.is_symlink():
        raise ValueError("APK symbolic links are not accepted")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError("APK path must refer to an existing non-symlink regular file") from exc
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("APK path must refer to an existing non-symlink regular file")
        if before.st_size > _MAX_APK_FILE_BYTES:
            raise ValueError("APK file exceeds the native inventory size limit")
        yield stream
        after = os.fstat(stream.fileno())
        snapshot_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        snapshot_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if snapshot_before != snapshot_after:
            raise ValueError("APK file changed while native libraries were being inventoried")


def inventory_native_libraries(apk_paths: list[str | Path]) -> dict[str, Any]:
    """Hash and inspect embedded .so members without writing or executing them."""
    if not apk_paths or len(apk_paths) > _MAX_APKS:
        raise ValueError("APK input count is outside the allowed range")
    input_paths = [Path(p) for p in apk_paths]
    resolved_inputs: set[Path] = set()
    basenames: set[str] = set()
    for path in input_paths:
        if path.is_symlink() or not path.is_file():
            raise ValueError("every APK input must be an existing non-symlink regular file")
        resolved = path.resolve(strict=True)
        if resolved in resolved_inputs:
            raise ValueError("APK inputs must not contain the same file more than once")
        if path.name in basenames:
            raise ValueError("APK inputs must have unique basenames")
        resolved_inputs.add(resolved)
        basenames.add(path.name)

    rows: list[dict[str, Any]] = []
    total_bytes = 0
    for raw_path in sorted(input_paths, key=lambda p: p.as_posix()):
        with _open_apk_stream(raw_path) as stream, zipfile.ZipFile(stream) as archive:
            entries = archive.infolist()
            if len(entries) > _MAX_ENTRIES_PER_APK:
                raise ValueError("APK contains too many ZIP entries")
            names = [item.filename for item in entries]
            if len(names) != len(set(names)):
                raise ValueError("APK contains duplicate ZIP entry names")
            for info in entries:
                match = _NATIVE_PATH.fullmatch(info.filename)
                if not match:
                    continue
                if (
                    match.group(1) in {".", ".."}
                    or info.flag_bits & 1
                    or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)
                    or info.file_size > _MAX_NATIVE_MEMBER_BYTES
                ):
                    raise ValueError("native member is encrypted, symlinked or non-regular, or exceeds the size limit")
                total_bytes += info.file_size
                if total_bytes > _MAX_TOTAL_NATIVE_BYTES:
                    raise ValueError("native members exceed the aggregate analysis limit")
                digest = hashlib.sha256()
                chunks = bytearray()
                with archive.open(info, "r") as member:
                    while True:
                        chunk = member.read(1024 * 1024)
                        if not chunk:
                            break
                        chunks.extend(chunk)
                        digest.update(chunk)
                        if len(chunks) > _MAX_NATIVE_MEMBER_BYTES:
                            raise ValueError("native member expanded beyond the size limit")
                if len(chunks) != info.file_size:
                    raise ValueError("native member size does not match ZIP metadata")
                try:
                    elf = inspect_elf_bytes(bytes(chunks))
                    elf_error = None
                except ValueError as exc:
                    elf = None
                    elf_error = str(exc)
                rows.append({
                    "apk": raw_path.name,
                    "entry": info.filename,
                    "abi": match.group(1),
                    "library": match.group(2),
                    "size_bytes": len(chunks),
                    "sha256": digest.hexdigest(),
                    "elf": elf,
                    "elf_error": elf_error,
                    "executed": False,
                })
    rows.sort(key=lambda row: (row["apk"], row["abi"], row["library"], row["entry"]))
    return {
        "format": "apnawin-native-elf-inventory-v1",
        "apk_count": len(apk_paths),
        "native_library_count": len(rows),
        "total_native_bytes_analyzed": total_bytes,
        "libraries": rows,
        "executed": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apks", nargs="+", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = inventory_native_libraries(args.apks)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"native inventory failed: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        output_path = args.output
        if output_path.is_symlink() or output_path.exists():
            print(
                "native inventory failed: output path must be a new regular-file path",
                file=sys.stderr,
            )
            return 2
        try:
            if any(output_path.resolve() == Path(apk).resolve(strict=True) for apk in args.apks):
                print(
                    "native inventory failed: output path must not overwrite an APK input",
                    file=sys.stderr,
                )
                return 2
            with output_path.open("x", encoding="utf-8") as stream:
                stream.write(rendered)
        except OSError as exc:
            print(f"native inventory failed: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
