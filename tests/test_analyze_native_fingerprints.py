import hashlib
import json

import pytest

from tools.analyze_native_fingerprints import analyze_native_fingerprints


def _fixture(root, payload=b"\x7fELF quic quic runtime.main secret-token"):
    apk, abi, library = "base.apk", "arm64-v8a", "libengine.so"
    target = root / apk / abi
    target.mkdir(parents=True)
    (target / library).write_bytes(payload)
    manifest = {
        "format": "apnawin-native-extraction-v1",
        "extracted_library_count": 1,
        "libraries": [{
            "apk": apk, "abi": abi, "library": library,
            "relative_path": f"{apk}/{abi}/{library}",
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }],
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return target / library


def test_reports_only_allowlisted_markers_and_never_arbitrary_strings(tmp_path):
    _fixture(tmp_path)
    report = analyze_native_fingerprints(tmp_path)
    row = report["libraries"][0]
    assert report["library_count"] == 1
    assert row["elf_magic"] is True
    assert row["marker_groups"]["protocol_family"]["quic"] == 2
    assert row["marker_groups"]["go_runtime"]["go_runtime_main"] == 1
    assert "secret-token" not in json.dumps(report)
    assert report["arbitrary_strings_included"] is False
    assert report["native_code_executed"] is False


def test_rejects_hash_mismatch_before_fingerprinting(tmp_path):
    target = _fixture(tmp_path)
    target.write_bytes(target.read_bytes() + b"tampered")
    with pytest.raises(ValueError, match="failed manifest verification"):
        analyze_native_fingerprints(tmp_path)


def test_rejects_symlinked_library_parent(tmp_path):
    target = tmp_path / "real" / "arm64-v8a"
    target.mkdir(parents=True)
    payload = b"\x7fELF quic"
    lib = target / "libengine.so"
    lib.write_bytes(payload)
    (tmp_path / "base.apk").symlink_to(tmp_path / "real", target_is_directory=True)
    manifest = {
        "format": "apnawin-native-extraction-v1",
        "libraries": [{
            "apk": "base.apk", "abi": "arm64-v8a", "library": "libengine.so",
            "relative_path": "base.apk/arm64-v8a/libengine.so",
            "size_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
        }],
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="missing or unsafe"):
        analyze_native_fingerprints(tmp_path)


def test_rejects_duplicate_manifest_json_keys(tmp_path):
    _fixture(tmp_path)
    (tmp_path / "manifest.json").write_text(
        '{"format":"apnawin-native-extraction-v1","format":"bad","libraries":[]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON keys"):
        analyze_native_fingerprints(tmp_path)


def test_rejects_excessive_manifest_nesting(tmp_path, monkeypatch):
    _fixture(tmp_path)
    monkeypatch.setattr("tools.analyze_native_fingerprints._MAX_JSON_DEPTH", 4)
    (tmp_path / "manifest.json").write_text(
        '{"format":"apnawin-native-extraction-v1","libraries":[[[[[0]]]]]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="nesting limit"):
        analyze_native_fingerprints(tmp_path)


def test_rejects_nonstandard_json_constants(tmp_path):
    _fixture(tmp_path)
    (tmp_path / "manifest.json").write_text(
        '{"format":"apnawin-native-extraction-v1","libraries":[],"value":NaN}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid JSON constant"):
        analyze_native_fingerprints(tmp_path)


def test_reports_starudp_wire_types_config_and_dependencies(tmp_path):
    payload = (
        b"clientHello serverHello clientRequest serverResponse udpMessage "
        b"sizeof=Auth sizeof=Host sizeof=Message sizeof=Data "
        b"server protocol auth alpn server_name insecure socks5 tun up down "
        b"obfs fast_open lazy_start quic-go github.com/pion/dtls "
        b"github.com/txthinking/socks5 goproxy routedns tproxy "
        b"provider-secret.example:443"
    )
    _fixture(tmp_path, payload)
    groups = analyze_native_fingerprints(tmp_path)["libraries"][0]["marker_groups"]
    assert groups["starudp_wire_types"]["client_hello"] == 1
    assert groups["starudp_wire_types"]["server_hello"] == 1
    assert groups["starudp_config_keys"]["server_name"] == 1
    assert groups["starudp_config_keys"]["upload_rate"] == 1
    assert groups["starudp_config_keys"]["download_rate"] == 1
    assert groups["transport_dependencies"]["quic_go"] == 1
    assert groups["transport_dependencies"]["pion_dtls"] == 1
    assert groups["transport_dependencies"]["txthinking_socks5"] == 1
    assert "provider-secret.example" not in json.dumps(groups)


@pytest.mark.parametrize(("field", "value"), [
    ("abi", ".."), ("abi", "."),
    ("library", ".."), ("library", "manifest.json"),
    ("library", "libengine.so/../../outside"),
])
def test_rejects_unsafe_manifest_path_components(tmp_path, field, value):
    _fixture(tmp_path)
    path = tmp_path / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["libraries"][0][field] = value
    row = manifest["libraries"][0]
    row["relative_path"] = f'{row["apk"]}/{row["abi"]}/{row["library"]}'
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe row"):
        analyze_native_fingerprints(tmp_path)


def test_rejects_oversized_manifest_before_json_parsing(tmp_path, monkeypatch):
    _fixture(tmp_path)
    monkeypatch.setattr("tools.analyze_native_fingerprints._MAX_MANIFEST_BYTES", 16)
    with pytest.raises(ValueError, match="manifest exceeds"):
        analyze_native_fingerprints(tmp_path)


@pytest.mark.parametrize("payload", [b"not-json", b"[]", b"null"])
def test_rejects_malformed_or_non_object_manifest(tmp_path, payload):
    _fixture(tmp_path)
    (tmp_path / "manifest.json").write_bytes(payload)
    with pytest.raises(ValueError, match="manifest"):
        analyze_native_fingerprints(tmp_path)


def test_rejects_boolean_manifest_size(tmp_path):
    _fixture(tmp_path)
    path = tmp_path / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest["libraries"][0]["size_bytes"] = True
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="unsafe row"):
        analyze_native_fingerprints(tmp_path)


def test_rejects_symlinked_manifest(tmp_path):
    _fixture(tmp_path)
    real_manifest = tmp_path / "real-manifest.json"
    (tmp_path / "manifest.json").rename(real_manifest)
    (tmp_path / "manifest.json").symlink_to(real_manifest)
    with pytest.raises(ValueError, match="manifest is missing or unsafe"):
        analyze_native_fingerprints(tmp_path)


def test_rejects_symlinked_library_file(tmp_path):
    _fixture(tmp_path)
    real_library = tmp_path / "base.apk/arm64-v8a/libengine-real.so"
    library = tmp_path / "base.apk/arm64-v8a/libengine.so"
    library.rename(real_library)
    library.symlink_to(real_library)
    with pytest.raises(ValueError, match="missing or unsafe"):
        analyze_native_fingerprints(tmp_path)


@pytest.mark.skipif(
    not hasattr(__import__("os"), "mkfifo") or not hasattr(__import__("os"), "O_NONBLOCK"),
    reason="host lacks nonblocking FIFO support",
)
def test_rejects_fifo_library_without_blocking(tmp_path):
    import os

    _fixture(tmp_path)
    library = tmp_path / "base.apk/arm64-v8a/libengine.so"
    library.unlink()
    os.mkfifo(library)
    with pytest.raises(ValueError, match="missing or unsafe"):
        analyze_native_fingerprints(tmp_path)


@pytest.mark.skipif(not hasattr(__import__("os"), "O_NOFOLLOW"), reason="host lacks O_NOFOLLOW")
def test_manifest_open_blocks_symlink_swap_after_preflight(tmp_path, monkeypatch):
    from pathlib import Path

    _fixture(tmp_path)
    real_manifest = tmp_path / "real-manifest.json"
    manifest = tmp_path / "manifest.json"
    manifest.rename(real_manifest)
    manifest.symlink_to(real_manifest)
    original = Path.is_symlink

    def hide_leaf_link(path):
        if path == manifest:
            return False
        return original(path)

    monkeypatch.setattr(Path, "is_symlink", hide_leaf_link)
    with pytest.raises(ValueError, match="manifest is missing or unsafe"):
        analyze_native_fingerprints(tmp_path)


@pytest.mark.skipif(not hasattr(__import__("os"), "O_NOFOLLOW"), reason="host lacks O_NOFOLLOW")
def test_library_open_blocks_symlink_swap_after_preflight(tmp_path, monkeypatch):
    from pathlib import Path

    _fixture(tmp_path)
    library = tmp_path / "base.apk/arm64-v8a/libengine.so"
    real_library = library.with_name("libengine-real.so")
    library.rename(real_library)
    library.symlink_to(real_library)
    original = Path.is_symlink

    def hide_leaf_link(path):
        if path == library:
            return False
        return original(path)

    monkeypatch.setattr(Path, "is_symlink", hide_leaf_link)
    with pytest.raises(ValueError, match="missing or unsafe"):
        analyze_native_fingerprints(tmp_path)
