from pathlib import Path

import pytest

from apnawin.services import apk_dex_set


def _manifest(services=None, package="com.example"):
    return {
        "package_name": package,
        "version_code": 51,
        "min_sdk": 23,
        "target_sdk": 35,
        "vpn_services": services or [],
    }


def _dex(service, defined):
    return {
        "dex_files": ["classes.dex"],
        "dex_file_count": 1,
        "defined_class_count": 3,
        "candidate_classes": ["com.example.vpn.TunnelService"],
        "method_references": {"classes.dex": 100},
        "manifest_service_classes": [{
            "manifest_name": service,
            "resolved_class_name": "com.example.vpn.TunnelService",
            "defined_in_dex": defined,
            "native_method_count": 1 if defined else None,
            "native_method_inspection_completed": defined,
        }],
        "native_linkage_evidence": [{
            "class_name": "com.example.vpn.TunnelService",
            "methods_with_evidence": [{
                "method_ordinal": 4,
                "invocation_kinds": ["dynamic_dex_loader", "runtime_exec", "system_load_library"],
                "invocation_counts": {"dynamic_dex_loader": 1, "runtime_exec": 1, "system_load_library": 1},
                "native_library_literals": ["libtun2socks.so"],
                "system_load_library_names": ["pdnsd"],
                "system_load_path_basenames": ["libudpqtwo.so"],
                "runtime_exec_library_basenames": ["libtun2socks.so"],
                "process_builder_library_basenames": ["libpdnsd.so"],
                "dynamic_dex_loader_path_extensions": ["dex"],
                "dynamic_dex_loader_types": ["DexClassLoader"],
            }],
        }] if defined else [],
        "linkage_scan_classes_inspected": 1,
        "linkage_scan_truncated": False,
    }


def test_split_set_finds_service_class_defined_in_non_base_split(tmp_path, monkeypatch):
    base = tmp_path / "base.apk"
    split = tmp_path / "split_feature.apk"
    base.write_bytes(b"placeholder")
    split.write_bytes(b"placeholder")
    manifests = {
        "base.apk": _manifest([".vpn.TunnelService"]),
        "split_feature.apk": _manifest(),
    }

    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_manifest",
        lambda path, **kwargs: manifests[Path(path).name],
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_inventory",
        lambda path: {
            "sha256": "a" * 64,
            "file_size_bytes": 10,
            "dex_members": [
                {"apk_member": "classes.dex", "file_size_bytes": 3, "sha256": "d" * 64}
            ],
            "native_libraries": [],
        },
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_native_libraries",
        lambda path, libraries: {"libraries": [], "native_code_executed": False},
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_dex",
        lambda path, manifest_services, package_name, **kwargs: _dex(
            manifest_services[0], Path(path).name == "split_feature.apk"
        ),
    )

    report = apk_dex_set.inspect_apk_dex_set([split, base])

    assert report["apk_count"] == 2
    assert report["format"] == "apnawin-apk-dex-split-set-v3"
    assert report["per_apk"][0]["apk_sha256"] == "a" * 64
    assert report["per_apk"][0]["dex_members"] == [
        {"apk_member": "classes.dex", "file_size_bytes": 3, "sha256": "d" * 64}
    ]
    assert report["per_apk"][0]["dex_member_inventory_verified"] is True
    assert report["per_apk"][0]["native_library_inspection"]["native_code_executed"] is False
    assert report["package_name"] == "com.example"
    assert report["manifest_services"] == [".vpn.TunnelService"]
    assert report["dex_file_count_total"] == 2
    assert report["defined_class_count_total"] == 6
    assert report["service_class_locations"] == [{
        "manifest_name": ".vpn.TunnelService",
        "resolved_class_name": "com.example.vpn.TunnelService",
        "defined_in_apks": ["split_feature.apk"],
        "native_method_counts_by_apk": {"split_feature.apk": 1},
    }]
    assert report["native_library_literal_references"] == [{
        "apk": "split_feature.apk",
        "class_name": "com.example.vpn.TunnelService",
        "method_ordinal": 4,
        "library_literal": "libtun2socks.so",
        "invocation_kinds": ["dynamic_dex_loader", "runtime_exec", "system_load_library"],
        "invocation_counts": {"dynamic_dex_loader": 1, "runtime_exec": 1, "system_load_library": 1},
    }]
    assert report["system_load_path_references"] == [{
        "apk": "split_feature.apk",
        "class_name": "com.example.vpn.TunnelService",
        "method_ordinal": 4,
        "library_basename": "libudpqtwo.so",
        "loading_basis": "exact System.load path argument register",
    }]
    assert report["runtime_exec_library_references"] == [{
        "apk": "split_feature.apk",
        "class_name": "com.example.vpn.TunnelService",
        "method_ordinal": 4,
        "library_basename": "libtun2socks.so",
        "launch_basis": "exact Runtime.exec command argument register",
    }]
    assert report["process_builder_library_references"] == [{
        "apk": "split_feature.apk",
        "class_name": "com.example.vpn.TunnelService",
        "method_ordinal": 4,
        "library_basename": "libpdnsd.so",
        "launch_basis": "exact ProcessBuilder constructor argument register",
    }]
    assert report["system_load_library_references"] == [{
        "apk": "split_feature.apk",
        "class_name": "com.example.vpn.TunnelService",
        "method_ordinal": 4,
        "library_name_argument": "pdnsd",
        "mapped_library_basename": "libpdnsd.so",
        "mapping_basis": "Android System.loadLibrary naming convention",
    }]
    assert report["dynamic_dex_loader_references"] == [{
        "apk": "split_feature.apk",
        "class_name": "com.example.vpn.TunnelService",
        "method_ordinal": 4,
        "loader_types": ["DexClassLoader"],
        "path_extensions": ["dex"],
        "path_basis": "exact DexClassLoader/PathClassLoader constructor path argument; allowlisted archive extensions only",
    }]
    assert report["static_analysis_only"] is True
    assert report["android_device_required"] is False



def test_split_set_aggregates_process_builder_start_without_instance_claim(tmp_path, monkeypatch):
    base = tmp_path / "base.apk"
    base.write_bytes(b"placeholder")
    manifest = _manifest([".vpn.TunnelService"])
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_manifest",
        lambda path, **kwargs: manifest,
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_inventory",
        lambda path: {
            "sha256": "b" * 64,
            "file_size_bytes": 10,
            "dex_members": [
                {"apk_member": "classes.dex", "file_size_bytes": 1, "sha256": "d" * 64}
            ],
            "native_libraries": [],
        },
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_native_libraries",
        lambda path, libraries: {"libraries": [], "native_code_executed": False},
    )

    def inspect(path, manifest_services, **kwargs):
        result = _dex(manifest_services[0], True)
        method = result["native_linkage_evidence"][0]["methods_with_evidence"][0]
        method["invocation_kinds"].append("process_builder_start")
        method["invocation_counts"]["process_builder_start"] = 2
        return result

    monkeypatch.setattr(apk_dex_set, "inspect_apk_dex", inspect)
    report = apk_dex_set.inspect_apk_dex_set([base])
    assert report["process_builder_start_references"] == [{
        "apk": "base.apk",
        "class_name": "com.example.vpn.TunnelService",
        "method_ordinal": 4,
        "call_count": 2,
        "evidence_basis": (
            "ProcessBuilder.start() invocation count; not correlated "
            "to a specific constructor instance"
        ),
    }]

def test_split_set_rejects_inconsistent_package_names(tmp_path, monkeypatch):
    first = tmp_path / "base.apk"
    second = tmp_path / "split.apk"
    first.write_bytes(b"x")
    second.write_bytes(b"y")
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_inventory",
        lambda _path: {
            "sha256": "a" * 64,
            "file_size_bytes": 1,
            "dex_members": [],
            "native_libraries": [],
        },
    )
    manifests = {
        "base.apk": _manifest(package="com.example"),
        "split.apk": _manifest(package="com.other"),
    }
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_manifest",
        lambda path, **kwargs: manifests[Path(path).name],
    )

    with pytest.raises(ValueError, match="inconsistent package"):
        apk_dex_set.inspect_apk_dex_set([first, second])


def test_split_set_rejects_duplicate_basenames(tmp_path):
    first_dir = tmp_path / "one"
    second_dir = tmp_path / "two"
    first_dir.mkdir()
    second_dir.mkdir()
    first = first_dir / "base.apk"
    second = second_dir / "base.apk"
    first.write_bytes(b"x")
    second.write_bytes(b"y")

    with pytest.raises(ValueError, match="basenames must be unique"):
        apk_dex_set.inspect_apk_dex_set([first, second])


def test_split_set_requires_existing_inputs():
    with pytest.raises(ValueError, match="split count"):
        apk_dex_set.inspect_apk_dex_set([])


def test_split_set_rejects_conflicting_service_class_resolution(tmp_path, monkeypatch):
    base = tmp_path / "base.apk"
    split = tmp_path / "split.apk"
    base.write_bytes(b"x")
    split.write_bytes(b"y")
    manifests = {
        "base.apk": _manifest([".vpn.TunnelService"]),
        "split.apk": _manifest(),
    }
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_manifest",
        lambda path, **kwargs: manifests[Path(path).name],
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_inventory",
        lambda path: {
            "sha256": "c" * 64,
            "file_size_bytes": 10,
            "dex_members": [
                {"apk_member": "classes.dex", "file_size_bytes": 1, "sha256": "d" * 64}
            ],
            "native_libraries": [],
        },
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_native_libraries",
        lambda path, libraries: {"libraries": [], "native_code_executed": False},
    )

    def inspect(path, manifest_services, **kwargs):
        result = _dex(manifest_services[0], True)
        result["manifest_service_classes"][0]["resolved_class_name"] = (
            "com.example.vpn.TunnelService"
            if Path(path).name == "base.apk"
            else "com.example.other.TunnelService"
        )
        return result

    monkeypatch.setattr(apk_dex_set, "inspect_apk_dex", inspect)
    with pytest.raises(ValueError, match="resolve the same manifest service inconsistently"):
        apk_dex_set.inspect_apk_dex_set([base, split])


def test_split_set_rejects_inventory_and_apkanalyzer_dex_disagreement(tmp_path, monkeypatch):
    base = tmp_path / "base.apk"
    base.write_bytes(b"placeholder")
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_manifest",
        lambda path, **kwargs: _manifest([".vpn.TunnelService"]),
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_inventory",
        lambda path: {
            "sha256": "e" * 64,
            "file_size_bytes": 10,
            "dex_members": [
                {"apk_member": "classes.dex", "file_size_bytes": 3, "sha256": "d" * 64}
            ],
            "native_libraries": [],
        },
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_native_libraries",
        lambda path, libraries: {"libraries": [], "native_code_executed": False},
    )
    def inspect_mismatch(path, manifest_services, **kwargs):
        result = _dex(manifest_services[0], False)
        result["dex_files"] = ["classes2.dex"]
        return result
    monkeypatch.setattr(apk_dex_set, "inspect_apk_dex", inspect_mismatch)
    with pytest.raises(ValueError, match="disagree on DEX members"):
        apk_dex_set.inspect_apk_dex_set([base])



@pytest.mark.parametrize(
    ("limit_name", "apk_size", "dex_size", "native_size", "message"),
    [
        ("_MAX_TOTAL_SPLIT_APK_BYTES", 10, 1, 1, "aggregate APK size limit"),
        ("_MAX_TOTAL_SPLIT_DEX_BYTES", 10, 8, 1, "aggregate DEX size limit"),
        ("_MAX_TOTAL_SPLIT_NATIVE_BYTES", 10, 1, 8, "aggregate native library size limit"),
    ],
)
def test_split_set_enforces_aggregate_resource_limits_before_elf_inspection(
    tmp_path, monkeypatch, limit_name, apk_size, dex_size, native_size, message
):
    base = tmp_path / "base.apk"
    split = tmp_path / "split_feature.apk"
    base.write_bytes(b"placeholder")
    split.write_bytes(b"placeholder")
    manifests = {
        "base.apk": _manifest([".vpn.TunnelService"]),
        "split_feature.apk": _manifest(),
    }
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_manifest",
        lambda path, **kwargs: manifests[Path(path).name],
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_inventory",
        lambda path: {
            "sha256": "f" * 64,
            "file_size_bytes": apk_size,
            "dex_members": [
                {"apk_member": "classes.dex", "file_size_bytes": dex_size, "sha256": "d" * 64}
            ],
            "native_libraries": [
                {"abi": "arm64-v8a", "library_name": "libengine.so", "file_size_bytes": native_size}
            ],
        },
    )
    monkeypatch.setattr(
        apk_dex_set,
        "_MAX_TOTAL_SPLIT_APK_BYTES",
        15 if limit_name == "_MAX_TOTAL_SPLIT_APK_BYTES" else 1_000,
    )
    monkeypatch.setattr(apk_dex_set, limit_name, 15)
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_manifest",
        lambda *args, **kwargs: pytest.fail(
            "manifest tooling must not start before aggregate size preflight"
        ),
    )
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_native_libraries",
        lambda *args, **kwargs: pytest.fail(
            "native inspection must not start before aggregate preflight"
        ),
    )
    with pytest.raises(ValueError, match=message):
        apk_dex_set.inspect_apk_dex_set([base, split])


@pytest.mark.parametrize(
    ("inventory_field", "size_field", "expected_error"),
    [
        ("apk_file_size", "file_size_bytes", "invalid APK file size"),
        ("dex_members", "file_size_bytes", "invalid DEX member size"),
        ("native_libraries", "file_size_bytes", "invalid native library size"),
    ],
)
def test_split_set_rejects_invalid_member_size_metadata(
    tmp_path, monkeypatch, inventory_field, size_field, expected_error
):
    base = tmp_path / "base.apk"
    base.write_bytes(b"placeholder")
    monkeypatch.setattr(
        apk_dex_set,
        "inspect_apk_manifest",
        lambda path, **kwargs: _manifest([".vpn.TunnelService"]),
    )
    inventory = {
        "sha256": "g" * 64,
        "file_size_bytes": 1,
        "dex_members": [{"apk_member": "classes.dex", "file_size_bytes": 1, "sha256": "d" * 64}],
        "native_libraries": [],
    }
    if inventory_field == "apk_file_size":
        inventory["file_size_bytes"] = "bad"
    elif inventory_field == "native_libraries":
        inventory["native_libraries"] = [
            {"abi": "arm64-v8a", "library_name": "libengine.so", "file_size_bytes": "bad"}
        ]
    else:
        inventory["dex_members"][0][size_field] = "bad"
    monkeypatch.setattr(apk_dex_set, "inspect_apk_inventory", lambda path: inventory)
    with pytest.raises(ValueError, match=expected_error):
        apk_dex_set.inspect_apk_dex_set([base])


def test_split_set_rejects_aggregate_vpn_service_count_before_native_or_dex_inspection(
    tmp_path, monkeypatch
):
    base = tmp_path / "base.apk"
    split = tmp_path / "split_feature.apk"
    base.write_bytes(b"x")
    split.write_bytes(b"y")
    manifests = {
        "base.apk": _manifest([f".vpn.Service{index}" for index in range(300)]),
        "split_feature.apk": _manifest([f".vpn.Service{index}" for index in range(300, 600)]),
    }
    monkeypatch.setattr(
        apk_dex_set, "inspect_apk_manifest",
        lambda path, **kwargs: manifests[Path(path).name],
    )
    monkeypatch.setattr(
        apk_dex_set, "inspect_apk_inventory",
        lambda path: {
            "sha256": "a" * 64, "file_size_bytes": 1,
            "dex_members": [], "native_libraries": [],
        },
    )
    monkeypatch.setattr(
        apk_dex_set, "inspect_apk_native_libraries",
        lambda *args, **kwargs: pytest.fail("native inspection must not start"),
    )
    monkeypatch.setattr(
        apk_dex_set, "inspect_apk_dex",
        lambda *args, **kwargs: pytest.fail("DEX inspection must not start"),
    )
    with pytest.raises(ValueError, match="too many VPN services"):
        apk_dex_set.inspect_apk_dex_set([base, split])


@pytest.mark.parametrize("timeout", [True, False, 0, -1, 31, float("nan"), float("inf"), "30"])
def test_split_set_rejects_invalid_timeout_before_inventory(tmp_path, monkeypatch, timeout):
    base = tmp_path / "base.apk"
    base.write_bytes(b"x")
    monkeypatch.setattr(
        apk_dex_set, "inspect_apk_inventory",
        lambda *args, **kwargs: pytest.fail("inventory must not start"),
    )
    with pytest.raises(ValueError, match="timeout is outside"):
        apk_dex_set.inspect_apk_dex_set([base], timeout=timeout)


def test_split_set_propagates_remaining_aggregate_deadline_to_manifest_and_dex(
    tmp_path, monkeypatch
):
    base = tmp_path / "base.apk"
    split = tmp_path / "split_feature.apk"
    base.write_bytes(b"x")
    split.write_bytes(b"y")
    clock = {"now": 100.0}
    manifest_timeouts = []
    captured_deadlines = []
    monkeypatch.setattr(apk_dex_set, "_MAX_SPLIT_SET_TOOL_TIMEOUT_SECONDS", 10.0)
    monkeypatch.setattr(apk_dex_set.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(
        apk_dex_set, "inspect_apk_inventory",
        lambda path: {
            "sha256": "a" * 64, "file_size_bytes": 1,
            "dex_members": [{"apk_member": "classes.dex", "file_size_bytes": 1, "sha256": "d" * 64}],
            "native_libraries": [],
        },
    )

    def inspect_manifest(path, **kwargs):
        manifest_timeouts.append(kwargs["timeout"])
        clock["now"] += 3.0
        return _manifest()

    def inspect_dex(path, **kwargs):
        captured_deadlines.append(kwargs["deadline"])
        return _dex("unused", False)

    monkeypatch.setattr(apk_dex_set, "inspect_apk_manifest", inspect_manifest)
    monkeypatch.setattr(
        apk_dex_set, "inspect_apk_native_libraries",
        lambda *args, **kwargs: {"libraries": [], "native_code_executed": False},
    )
    monkeypatch.setattr(apk_dex_set, "inspect_apk_dex", inspect_dex)

    apk_dex_set.inspect_apk_dex_set([base, split])

    assert manifest_timeouts == [10.0, 7.0]
    assert captured_deadlines == [110.0, 110.0]


def test_split_set_deadline_stops_before_starting_next_manifest(tmp_path, monkeypatch):
    base = tmp_path / "base.apk"
    split = tmp_path / "split_feature.apk"
    base.write_bytes(b"x")
    split.write_bytes(b"y")
    clock = {"now": 50.0}
    calls = []
    monkeypatch.setattr(apk_dex_set, "_MAX_SPLIT_SET_TOOL_TIMEOUT_SECONDS", 5.0)
    monkeypatch.setattr(apk_dex_set.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(
        apk_dex_set, "inspect_apk_inventory",
        lambda path: {
            "sha256": "a" * 64, "file_size_bytes": 1,
            "dex_members": [], "native_libraries": [],
        },
    )

    def inspect_manifest(path, **kwargs):
        calls.append(Path(path).name)
        clock["now"] += 6.0
        return _manifest()

    monkeypatch.setattr(apk_dex_set, "inspect_apk_manifest", inspect_manifest)
    with pytest.raises(RuntimeError, match="split-set analyzer deadline exceeded"):
        apk_dex_set.inspect_apk_dex_set([base, split])
    assert calls == ["base.apk"]


def test_split_set_rejects_symlink_apk_input(tmp_path):
    target = tmp_path / "real.apk"
    target.write_bytes(b"placeholder")
    link = tmp_path / "split.apk"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="non-symlink regular file"):
        apk_dex_set.inspect_apk_dex_set([link])
