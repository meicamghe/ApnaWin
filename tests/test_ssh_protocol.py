import struct

import pytest

from apnawin.services.ssh_protocol import (
    parse_identification_line,
    parse_kexinit_payload,
    parse_unencrypted_transport_packet,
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



def _transport_packet(payload: bytes, padding: bytes = bytes(5)) -> bytes:
    packet_length = 1 + len(payload) + len(padding)
    return struct.pack(">I", packet_length) + bytes([len(padding)]) + payload + padding


def test_parse_unencrypted_transport_packet():
    packet = _transport_packet(b"\x14hello", bytes(range(5, 10)))
    result = parse_unencrypted_transport_packet(packet)
    assert result.packet_length == len(packet) - 4
    assert result.padding_length == 5
    assert result.payload == b"\x14hello"
    assert result.padding == bytes(range(5, 10))


@pytest.mark.parametrize(
    "packet",
    [
        b"",
        b"\x00\x00\x00\x06",
        struct.pack(">I", 5) + b"\x04abcde",
        struct.pack(">I", 300_000) + b"\x04",
        struct.pack(">I", 10) + b"\x03" + bytes(9),
        struct.pack(">I", 10) + b"\x09" + bytes(9),
        struct.pack(">I", 7) + b"\x04abc",
        _transport_packet(b"\x14hello") + b"extra",
    ],
)
def test_reject_malformed_unencrypted_transport_packet(packet):
    with pytest.raises(ValueError):
        parse_unencrypted_transport_packet(packet)


def test_transport_packet_requires_valid_block_alignment():
    packet = struct.pack(">I", 7) + b"\x04abc" + bytes(3)
    with pytest.raises(ValueError, match="aligned"):
        parse_unencrypted_transport_packet(packet)


def test_transport_packet_rejects_invalid_block_size():
    with pytest.raises(ValueError):
        parse_unencrypted_transport_packet(_transport_packet(b"\x14hello"), block_size=4)


def test_transport_packet_rejects_non_bytes():
    with pytest.raises(TypeError):
        parse_unencrypted_transport_packet(bytearray(_transport_packet(b"\x14hello")))



def test_ssh_identification_limit_includes_line_ending():
    prefix = b"SSH-2.0-"
    valid = prefix + b"A" * (255 - len(prefix) - 2) + b"\r\n"
    assert len(valid) == 255
    assert parse_identification_line(valid).protocol_version == "2.0"
    with pytest.raises(ValueError, match="exceeds 255 bytes"):
        parse_identification_line(valid + b"X")


def test_kexinit_preserves_unregistered_cipher_name_without_aliasing():
    names = [
        b"curve25519-sha256",
        b"ssh-ed25519",
        b"strawberry",
        b"aes256-ctr",
        b"hmac-sha2-256",
        b"hmac-sha2-256",
        b"none",
        b"none",
        b"",
        b"",
    ]
    result = parse_kexinit_payload(_kexinit(*names))
    assert result.encryption_client_to_server == ("strawberry",)
    assert result.encryption_server_to_client == ("aes256-ctr",)


def test_reject_identification_with_hyphen_in_software_version():
    with pytest.raises(ValueError, match="Invalid SSH identification"):
        parse_identification_line(b"SSH-2.0-OpenSSH-custom\r\n")
