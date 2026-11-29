"""Bounded SSH identification and KEXINIT parsing primitives.

This module parses protocol metadata only. It does not negotiate algorithms,
authenticate peers, or implement an SSH transport.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

_MAX_IDENTIFICATION_LINE = 255
_MAX_NAME_LIST = 64 * 1024
_IDENTIFICATION = re.compile(rb"SSH-([0-9]+\.[0-9]+)-([^\s]+)(?:\s(.*))?\Z")


@dataclass(frozen=True, slots=True)
class SSHIdentification:
    protocol_version: str
    software_version: str
    comments: str | None
    raw_line: bytes


@dataclass(frozen=True, slots=True)
class SSHKexInit:
    cookie: bytes
    kex_algorithms: tuple[str, ...]
    server_host_key_algorithms: tuple[str, ...]
    encryption_client_to_server: tuple[str, ...]
    encryption_server_to_client: tuple[str, ...]
    mac_client_to_server: tuple[str, ...]
    mac_server_to_client: tuple[str, ...]
    compression_client_to_server: tuple[str, ...]
    compression_server_to_client: tuple[str, ...]
    languages_client_to_server: tuple[str, ...]
    languages_server_to_client: tuple[str, ...]
    first_kex_packet_follows: bool
    reserved: int


def parse_identification_line(line: bytes) -> SSHIdentification:
    """Parse one SSH identification line without accepting truncation or controls."""
    if not isinstance(line, bytes):
        raise TypeError("SSH identification line must be bytes")
    raw = line[:-2] if line.endswith(b"\r\n") else line[:-1] if line.endswith(b"\n") else line
    if not raw or len(raw) > _MAX_IDENTIFICATION_LINE:
        raise ValueError("SSH identification line is empty or exceeds 255 bytes")
    if any(byte < 0x20 or byte > 0x7E for byte in raw):
        raise ValueError("SSH identification line contains non-printable ASCII")
    match = _IDENTIFICATION.fullmatch(raw)
    if match is None:
        raise ValueError("Invalid SSH identification string")
    protocol = match.group(1).decode("ascii")
    software = match.group(2).decode("ascii")
    comments = match.group(3).decode("ascii") if match.group(3) else None
    if protocol not in {"1.99", "2.0"}:
        raise ValueError(f"Unsupported SSH protocol version: {protocol}")
    return SSHIdentification(protocol, software, comments, raw)


def _read_string(payload: bytes, offset: int, field: str) -> tuple[bytes, int]:
    if offset + 4 > len(payload):
        raise ValueError(f"Truncated SSH KEXINIT {field} length")
    length = struct.unpack_from(">I", payload, offset)[0]
    offset += 4
    if length > _MAX_NAME_LIST:
        raise ValueError(f"SSH KEXINIT {field} exceeds size limit")
    end = offset + length
    if end > len(payload):
        raise ValueError(f"Truncated SSH KEXINIT {field}")
    return payload[offset:end], end


def _parse_name_list(value: bytes, field: str) -> tuple[str, ...]:
    if not value:
        return ()
    if any(byte < 0x21 or byte > 0x7E for byte in value):
        raise ValueError(f"SSH KEXINIT {field} contains invalid bytes")
    try:
        decoded = value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"SSH KEXINIT {field} is not ASCII") from exc
    names = tuple(decoded.split(","))
    if any(not name or any(char in name for char in ", \t") for name in names):
        raise ValueError(f"SSH KEXINIT {field} contains an invalid algorithm name")
    return names


def parse_kexinit_payload(payload: bytes) -> SSHKexInit:
    """Parse an SSH_MSG_KEXINIT payload (starting with message number 20).

    Input is the SSH message payload after packet decryption/decompression and
    padding removal. The packet framing/MAC/cipher layer is intentionally out
    of scope. Algorithm names are preserved exactly and never aliased.
    """
    if not isinstance(payload, bytes):
        raise TypeError("SSH KEXINIT payload must be bytes")
    if len(payload) < 1 + 16 or payload[0] != 20:
        raise ValueError("Payload is not a complete SSH_MSG_KEXINIT")
    cookie = payload[1:17]
    offset = 17
    fields = (
        "kex_algorithms",
        "server_host_key_algorithms",
        "encryption_client_to_server",
        "encryption_server_to_client",
        "mac_client_to_server",
        "mac_server_to_client",
        "compression_client_to_server",
        "compression_server_to_client",
        "languages_client_to_server",
        "languages_server_to_client",
    )
    parsed: list[tuple[str, ...]] = []
    for field in fields:
        raw, offset = _read_string(payload, offset, field)
        parsed.append(_parse_name_list(raw, field))
    if offset + 5 != len(payload):
        raise ValueError("SSH KEXINIT has a truncated or unexpected trailing section")
    follows = payload[offset]
    if follows not in (0, 1):
        raise ValueError("SSH KEXINIT first_kex_packet_follows must be boolean")
    reserved = struct.unpack_from(">I", payload, offset + 1)[0]
    if reserved != 0:
        raise ValueError("SSH KEXINIT reserved field must be zero")
    return SSHKexInit(cookie, *parsed, bool(follows), reserved)
