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
    compact = b"".join(encoded.split())
    try:
        ciphertext = base64.b64decode(compact, validate=True)
    except binascii.Error as exc:
        raise ValueError("input is not valid standard Base64") from exc
    return decrypt_bytes(ciphertext, key=key)


def catalog_summary(raw: bytes) -> dict[str, Any]:
    """Return structural metadata only; never include credentials or host values."""
    try:
        catalog = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("decrypted payload is not valid UTF-8 JSON") from exc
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
        raw = decrypt_catalog(args.input.read_bytes())
        summary = catalog_summary(raw)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    summary["plaintext_bytes"] = len(raw)
    summary["plaintext_sha256"] = hashlib.sha256(raw).hexdigest()
    print(json.dumps(summary, ensure_ascii=False, indent=2))

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.chmod(args.output, 0o600)
        print(f"Decrypted JSON written with owner-only permissions: {args.output}")
    else:
        print("No JSON file written; decrypted catalogs may contain credentials and server details.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
