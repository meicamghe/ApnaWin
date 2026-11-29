import base64
import json

import pytest

from tools.decrypt_apnawin_catalog import (
    DELTA,
    KEY,
    MASK32,
    _from_words,
    _key_words,
    _mx,
    _to_words,
    catalog_summary,
    decrypt_bytes,
    decrypt_catalog,
)


def _encrypt_fixture(plaintext: bytes, key: bytes = KEY) -> bytes:
    """Small inverse implementation used only to generate deterministic test vectors."""
    words = _to_words(plaintext) + [len(plaintext)]
    count = len(words) - 1
    if count < 1:
        return _from_words(words)
    key_words = _key_words(key)
    total = 0
    z = words[count]
    for _ in range(6 + 52 // (count + 1)):
        total = (total + DELTA) & MASK32
        e = (total >> 2) & 3
        for position in range(count):
            y = words[position + 1]
            words[position] = (
                words[position] + _mx(z, y, total, position, e, key_words)
            ) & MASK32
            z = words[position]
        y = words[0]
        words[count] = (
            words[count] + _mx(z, y, total, count, e, key_words)
        ) & MASK32
        z = words[count]
    return _from_words(words)


def test_decrypt_round_trip_and_base64_envelope():
    plaintext = json.dumps(
        {
            "Version": "test",
            "Free_servers": [],
            "Payloads": [{"category": "ocsudp", "method": "udp"}],
        },
        separators=(",", ":"),
    ).encode()
    ciphertext = _encrypt_fixture(plaintext)
    assert decrypt_bytes(ciphertext) == plaintext
    assert decrypt_catalog(base64.b64encode(ciphertext)) == plaintext
    assert decrypt_catalog(b"\n" + base64.b64encode(ciphertext) + b"\n") == plaintext


def test_catalog_summary_reports_categories_without_credentials():
    plaintext = json.dumps(
        {
            "Version": "870",
            "Free_servers": [{"username": "not-for-output", "password": "not-for-output"}],
            "Payloads": [
                {"category": "ocstrojanworker", "method": "ssl"},
                {"category": "ocsudp", "method": "udp"},
            ],
        }
    ).encode()
    summary = catalog_summary(plaintext)
    assert summary["version"] == "870"
    assert summary["server_counts"]["Free_servers"] == 1
    assert summary["payload_category_counts"] == {"ocstrojanworker": 1, "ocsudp": 1}
    assert "not-for-output" not in json.dumps(summary)


def test_wrong_key_fails_length_trailer_validation():
    plaintext = b'{"Version":"test"}'
    ciphertext = _encrypt_fixture(plaintext)
    with pytest.raises(ValueError, match="length trailer"):
        decrypt_bytes(ciphertext, key=b"incorrect-key-123")


@pytest.mark.parametrize("ciphertext", [b"", b"abc", b"12345"])
def test_rejects_invalid_ciphertext_length(ciphertext):
    with pytest.raises(ValueError, match="multiple of four"):
        decrypt_bytes(ciphertext)


def test_rejects_invalid_base64():
    with pytest.raises(ValueError, match="Base64"):
        decrypt_catalog("not base64 !")



def test_catalog_summary_does_not_echo_untrusted_labels_or_version():
    plaintext = json.dumps(
        {
            "Version": "private-token.example",
            "Payloads": [
                {"category": "secret.example.com", "method": "hunter2"},
                {"category": "ocsudp", "method": "udp"},
            ],
        }
    ).encode()
    summary = catalog_summary(plaintext)
    encoded = json.dumps(summary)
    assert summary["version"] is None
    assert summary["payload_category_counts"] == {"ocsudp": 1, "unknown": 1}
    assert summary["payload_category_method_counts"] == {
        "ocsudp": {"udp": 1},
        "unknown": {"unknown": 1},
    }
    assert "private-token" not in encoded
    assert "secret.example.com" not in encoded
    assert "hunter2" not in encoded



def test_catalog_summary_handles_non_string_untrusted_labels():
    plaintext = json.dumps(
        {
            "Version": "870",
            "Payloads": [{"category": ["not", "a", "label"], "method": {"secret": "x"}}],
        }
    ).encode()
    summary = catalog_summary(plaintext)
    assert summary["payload_category_counts"] == {"unknown": 1}
    assert summary["payload_category_method_counts"] == {"unknown": {"unknown": 1}}
