"""Decrypt and summarize ApnaWin / APNA Tunnel Lite updater catalogs.

The recovered key is embedded in the APK and is obfuscation, not a security
boundary. Decrypted catalogs may contain server credentials. By default this
tool prints only a redacted structural summary; use --output to write the
full JSON with owner-only permissions.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

# Recovered from the primary DEX static initializer of class LAn.
KEY = b"...|..."
# This is the exact non-standard delta constant used by the app (not the
# canonical XXTEA delta 0x9E3779B9).
DELTA = 0x9E5729B1
MASK32 = 0xFFFFFFFF

# Structural summaries expose only labels already observed in the app's catalog.
# Unknown values collapse to a constant so malformed records cannot smuggle
# hosts, credentials, or arbitrary payload text into summary output.
_SAFE_CATEGORIES = frozenset({
    "ocsnormal", "ocsws", "ocscf", "ocszafar", "ocsudp", "ocsshadow",
    "ocsxray", "ocsv2ray", "ocstrojanworker", "ocslatin", "ocsfb",
    "ocshttp", "ocsfbgcp", "ocsv2gcp",
})
_SAFE_METHODS = frozenset({"ssl", "http", "direct", "udp"})
_VERSION = re.compile(r"[0-9]{1,16}\Z")
_MAX_ENVELOPE_BYTES = 16 * 1024 * 1024
_MAX_CIPHERTEXT_BYTES = 12 * 1024 * 1024
_MAX_PLAINTEXT_BYTES = 12 * 1024 * 1024
_MAX_JSON_NESTING_DEPTH = 64


def _to_words(data: bytes) -> list[int]:
    padded = data + b"\0" * ((-len(data)) % 4)
    return [
        int.from_bytes(padded[offset : offset + 4], "little")
        for offset in range(0, len(padded), 4)
    ]


def _from_words(words: list[int]) -> bytes:
    return b"".join((word & MASK32).to_bytes(4, "little") for word in words)


def _key_words(key: bytes) -> list[int]:
    # LAn.b pads short keys to 16 bytes; longer keys are truncated to 16.
    normalized = (key[:16] + b"\0" * 16)[:16]
    return _to_words(normalized)


def _mx(z: int, y: int, total: int, position: int, e: int, key: list[int]) -> int:
    mix = (
        ((z >> 5) ^ ((y << 2) & MASK32))
        + ((y >> 3) ^ ((z << 4) & MASK32))
    ) & MASK32
    keyed = ((total ^ y) + (key[(position & 3) ^ e] ^ z)) & MASK32
    return (mix ^ keyed) & MASK32


def decrypt_bytes(ciphertext: bytes, *, key: bytes = KEY) -> bytes:
    """Decrypt raw little-endian XXTEA-like ciphertext and validate its trailer."""
    if not isinstance(ciphertext, bytes):
        raise TypeError("ciphertext must be bytes")
    if len(ciphertext) > _MAX_CIPHERTEXT_BYTES:
        raise ValueError("ciphertext exceeds the catalog size limit")
    if not ciphertext or len(ciphertext) % 4:
        raise ValueError("ciphertext must be a non-empty multiple of four bytes")

    words = _to_words(ciphertext)
    count = len(words) - 1
    if count < 1:
        raise ValueError("ciphertext is too short")

    key_words = _key_words(key)
    total = ((6 + 52 // (count + 1)) * DELTA) & MASK32
    y = words[0]

    while total:
        e = (total >> 2) & 3
        for position in range(count, 0, -1):
            z = words[position - 1]
            y = words[position] = (
                words[position] - _mx(z, y, total, position, e, key_words)
            ) & MASK32
        z = words[count]
        y = words[0] = (words[0] - _mx(z, y, total, 0, e, key_words)) & MASK32
        total = (total - DELTA) & MASK32

    # LAn.f(..., true) checks the final plaintext word as the original byte
    # length and strips the four-byte trailer plus word padding.
    length = words[-1]
    max_length = count * 4
    if not max_length - 3 <= length <= max_length:
        raise ValueError("decrypted length trailer is invalid (wrong key or damaged payload)")
    return _from_words(words[:-1])[:length]


def decrypt_catalog(encoded: str | bytes, *, key: bytes = KEY) -> bytes:
    """Decode the app's Base64 envelope and decrypt its JSON bytes."""
    if isinstance(encoded, str):
        try:
            encoded = encoded.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("input is not ASCII Base64") from exc
    if len(encoded) > _MAX_ENVELOPE_BYTES:
        raise ValueError("Base64 catalog envelope exceeds the size limit")
    compact = b"".join(encoded.split())
    try:
        ciphertext = base64.b64decode(compact, validate=True)
    except binascii.Error as exc:
        raise ValueError("input is not valid standard Base64") from exc
    return decrypt_bytes(ciphertext, key=key)


def _read_bounded_input(path: Path) -> bytes:
    """Read a catalog envelope with a hard cap that also handles file growth."""
    with path.open("rb") as stream:
        raw = stream.read(_MAX_ENVELOPE_BYTES + 1)
    if len(raw) > _MAX_ENVELOPE_BYTES:
        raise ValueError("Base64 catalog envelope exceeds the size limit")
    return raw


def _write_private_output(path: Path, raw: bytes) -> None:
    """Atomically replace the destination; POSIX temp files use mode 0600.

    On Windows, the temporary file inherits the destination directory ACL.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary_path = Path(temporary_name)
    try:
        # mkstemp creates the temporary file with owner-only permissions.
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        # Replaces a destination symlink itself; it never follows the link.
        os.replace(temporary_path, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            temporary_path.unlink()
        except OSError:
            pass
        raise


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("decrypted catalog contains duplicate JSON keys")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError("decrypted catalog contains a non-standard JSON constant")


def _check_json_nesting_depth(text: str) -> None:
    """Bound nesting before json.loads allocates recursive containers."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == chr(92):
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > _MAX_JSON_NESTING_DEPTH:
                raise ValueError("decrypted catalog JSON nesting exceeds the analysis limit")
        elif char in "]}":
            depth -= 1


def catalog_summary(raw: bytes) -> dict[str, Any]:
    """Return structural metadata only; never include credentials or host values."""
    if not isinstance(raw, bytes):
        raise TypeError("decrypted catalog must be bytes")
    if len(raw) > _MAX_PLAINTEXT_BYTES:
        raise ValueError("decrypted catalog exceeds the size limit")
    try:
        decoded = raw.decode("utf-8")
        _check_json_nesting_depth(decoded)
        catalog = json.loads(
            decoded,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError("decrypted payload is not valid bounded UTF-8 JSON") from exc
    if not isinstance(catalog, dict):
        raise ValueError("catalog root must be a JSON object")

    version = catalog.get("Version")
    safe_version = (
        version
        if isinstance(version, str) and _VERSION.fullmatch(version)
        else None
    )
    summary: dict[str, Any] = {
        "version": safe_version,
        "server_counts": {},
        "payload_count": 0,
        "payload_category_counts": {},
        "payload_category_method_counts": {},
    }
    for field in ("Free_servers", "Premium_servers", "Vip_servers", "Private_servers"):
        value = catalog.get(field)
        summary["server_counts"][field] = len(value) if isinstance(value, list) else 0

    payloads = catalog.get("Payloads")
    if isinstance(payloads, list):
        summary["payload_count"] = len(payloads)
        categories: Counter[str] = Counter()
        methods: dict[str, Counter[str]] = {}
        for payload in payloads:
            if not isinstance(payload, dict):
                continue
            raw_category = payload.get("category")
            raw_method = payload.get("method")
            category = (
                raw_category
                if isinstance(raw_category, str) and raw_category in _SAFE_CATEGORIES
                else "unknown"
            )
            method = (
                raw_method
                if isinstance(raw_method, str) and raw_method in _SAFE_METHODS
                else "unknown"
            )
            categories[category] += 1
            methods.setdefault(category, Counter())[method] += 1
        summary["payload_category_counts"] = dict(sorted(categories.items()))
        summary["payload_category_method_counts"] = {
            category: dict(sorted(counts.items()))
            for category, counts in sorted(methods.items())
        }
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="file containing the Base64 updater response")
    parser.add_argument(
        "--output",
        type=Path,
        help="optional destination for decrypted JSON (contains server credentials)",
    )
    args = parser.parse_args()

    try:
        raw = decrypt_catalog(_read_bounded_input(args.input))
        summary = catalog_summary(raw)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    summary["plaintext_bytes"] = len(raw)
    summary["plaintext_sha256"] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(summary, ensure_ascii=False, indent=2))

    if args.output:
        _write_private_output(args.output, raw)
        if os.name == "nt":
            print(f"Decrypted JSON written; Windows directory ACL applies: {args.output}")
        else:
            print(f"Decrypted JSON written with owner-only POSIX permissions: {args.output}")
    else:
        print("No JSON file written; decrypted catalogs may contain credentials and server details.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
