import struct

import pytest

from apnawin.services.ssh_protocol import (
    parse_identification_line,
    parse_kexinit_payload,
)


def _ssh_string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _kexinit(*name_lists: bytes, follows: int = 0, reserved: int = 0) -> bytes:
    assert len(name_lists) == 10
    return (
        b"\x14"
        + bytes(range(16))
        + b"".join(_ssh_string(value) for value in name_lists)
        + bytes([follows])
        + struct.pack(">I", reserved)
    )


def test_parse_ssh_identification_with_comments():
    result = parse_identification_line(b"SSH-2.0-OpenSSH_9.8 comment\r\n")
    assert result.protocol_version == "2.0"
    assert result.software_version == "OpenSSH_9.8"
    assert result.comments == "comment"


@pytest.mark.parametrize(
    "line",
    [b"", b"SSH-1.5-legacy\n", b"SSH-2.0- bad\n", b"SSH-2.0-x\x01\n"],
)
def test_reject_invalid_identification(line):
    with pytest.raises(ValueError):
        parse_identification_line(line)


def test_parse_kexinit_preserves_directional_algorithm_lists():
    names = [
        b"curve25519-sha256",
        b"ssh-ed25519",
        b"chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        b"aes256-gcm@openssh.com",
        b"hmac-sha2-256",
        b"hmac-sha2-512",
        b"none",
        b"none",
        b"",
        b"",
    ]
    result = parse_kexinit_payload(_kexinit(*names, follows=1))
    assert result.kex_algorithms == ("curve25519-sha256",)
    assert result.encryption_client_to_server == (
        "chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
    )
    assert result.encryption_server_to_client == ("aes256-gcm@openssh.com",)
    assert result.first_kex_packet_follows is True


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x13" + bytes(16),
        b"\x14" + bytes(16),
        _kexinit(*([b"valid"] * 10), reserved=1),
        _kexinit(*([b"valid"] * 10), follows=2),
        _kexinit(*([b"bad name"] + [b"valid"] * 9)),
    ],
)
def test_reject_malformed_kexinit(payload):
    with pytest.raises(ValueError):
        parse_kexinit_payload(payload)


def test_reject_truncated_name_list():
    payload = b"\x14" + bytes(16) + struct.pack(">I", 5) + b"ab"
    with pytest.raises(ValueError):
        parse_kexinit_payload(payload)
