import base64
import json
import os
import stat
from pathlib import Path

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
    _read_bounded_input,
    _write_private_output,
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


def test_catalog_envelope_and_plaintext_limits(monkeypatch):
    from tools import decrypt_apnawin_catalog as catalog_tool

    monkeypatch.setattr(catalog_tool, "_MAX_ENVELOPE_BYTES", 4)
    with pytest.raises(ValueError, match="envelope exceeds the size limit"):
        decrypt_catalog(b"AAAAA")

    monkeypatch.setattr(catalog_tool, "_MAX_ENVELOPE_BYTES", 16)
    monkeypatch.setattr(catalog_tool, "_MAX_CIPHERTEXT_BYTES", 4)
    with pytest.raises(ValueError, match="ciphertext exceeds the catalog size limit"):
        decrypt_catalog(base64.b64encode(b"12345678"))

    monkeypatch.setattr(catalog_tool, "_MAX_PLAINTEXT_BYTES", 4)
    with pytest.raises(ValueError, match="decrypted catalog exceeds the size limit"):
        catalog_summary(b'{"a":1}')


def test_bounded_catalog_file_read_rejects_oversized_file(tmp_path, monkeypatch):
    from tools import decrypt_apnawin_catalog as catalog_tool

    source = tmp_path / "catalog.b64"
    source.write_bytes(b"12345")
    monkeypatch.setattr(catalog_tool, "_MAX_ENVELOPE_BYTES", 4)
    with pytest.raises(ValueError, match="envelope exceeds the size limit"):
        _read_bounded_input(source)


def test_private_output_is_atomic_and_owner_only(tmp_path):
    destination = tmp_path / "private" / "catalog.json"
    _write_private_output(destination, b'{"secret":"value"}')

    assert destination.read_bytes() == b'{"secret":"value"}'
    if os.name != "nt":
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert not list(destination.parent.glob(".catalog.json.*.tmp"))


def test_private_output_replaces_symlink_without_following_it(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("do not overwrite")
    destination = tmp_path / "catalog.json"
    try:
        destination.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this platform")

    _write_private_output(destination, b"private catalog")

    assert destination.read_bytes() == b"private catalog"
    assert not destination.is_symlink()
    assert target.read_text() == "do not overwrite"


def test_catalog_summary_rejects_excessively_nested_json():
    nested = b'{"Payloads":' + b"[" * 1200 + b"0" + b"]" * 1200 + b"}"
    with pytest.raises(ValueError, match="bounded UTF-8 JSON"):
        catalog_summary(nested)


def test_catalog_summary_rejects_non_utf8_json_encodings():
    utf16_json = '{"Version":"870","Payloads":[]}'.encode("utf-16")
    with pytest.raises(ValueError, match="bounded UTF-8 JSON"):
        catalog_summary(utf16_json)


def test_catalog_summary_rejects_duplicate_json_keys():
    with pytest.raises(ValueError, match="bounded UTF-8 JSON"):
        catalog_summary(b'{"Version":"870","Version":"871","Payloads":[]}')


@pytest.mark.parametrize("constant", [b"NaN", b"Infinity", b"-Infinity"])
def test_catalog_summary_rejects_nonstandard_json_constants(constant):
    with pytest.raises(ValueError, match="bounded UTF-8 JSON"):
        catalog_summary(b'{"Version":"870","Payloads":[],"extra":' + constant + b"}")


def test_catalog_summary_enforces_configured_json_depth(monkeypatch):
    from tools import decrypt_apnawin_catalog as catalog_tool

    monkeypatch.setattr(catalog_tool, "_MAX_JSON_NESTING_DEPTH", 2)
    with pytest.raises(ValueError, match="bounded UTF-8 JSON"):
        catalog_summary(b'{"Payloads":[[[]]]}')
