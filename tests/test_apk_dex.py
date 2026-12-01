import pytest

from apnawin.services import apk_dex


def test_parse_dex_file_list():
    assert apk_dex.parse_dex_file_list("classes.dex\nclasses2.dex\nclasses10.dex\n") == [
        "classes.dex", "classes2.dex", "classes10.dex"
    ]


@pytest.mark.parametrize("output", [
    "../classes.dex\n",
    "classes.dex\nclasses.dex\n",
    "classes1.dex\n",
    "classes2.dex/evil\n",
])
def test_rejects_unsafe_or_duplicate_dex_names(output):
    with pytest.raises(ValueError):
        apk_dex.parse_dex_file_list(output)


def test_parse_defined_classes_selects_network_candidates_only():
    output = (
        "P d 1 1 10 com.example\n"
        "C d 3 2 80 com.example.TunnelVpnService\n"
        "C d 2 1 60 com.example.ui.HomeActivity\n"
        "C r 0 1 30 android.net.VpnService\n"
    )
    count, candidates = apk_dex.parse_defined_classes(output)
    assert count == 2
    assert candidates == ["com.example.TunnelVpnService"]


def test_parse_defined_classes_rejects_malformed_defined_class():
    with pytest.raises(ValueError):
        apk_dex.parse_defined_classes("C d 1 1 20 ../BadName\n")


def test_parse_reference_counts():
    assert apk_dex.parse_reference_counts(
        "classes.dex 59598\nclasses2.dex 8042\n"
    ) == {"classes.dex": 59598, "classes2.dex": 8042}


def test_inspector_invokes_documented_commands(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"placeholder")
    commands = []

    def fake_run(executable, args, timeout, limit, failure, timed_out, overflow):
        commands.append(args[:-1])
        if args[:2] == ["dex", "list"]:
            return b"classes.dex\nclasses2.dex\n"
        if args[:2] == ["dex", "packages"]:
            return b"C d 1 1 20 com.example.TunnelService\n"
        if args[:2] == ["dex", "code"]:
            return b".class public Lcom/example/TunnelService;\n"
        return b"classes.dex 100\nclasses2.dex 200\n"

    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", fake_run)
    report = apk_dex.inspect_apk_dex(apk)

    assert report["dex_file_count"] == 2
    assert report["defined_class_count"] == 1
    assert report["candidate_classes"] == ["com.example.TunnelService"]
    assert commands == [
        ["dex", "list"],
        ["dex", "packages", "--defined-only"],
        ["dex", "code", "--class", "com.example.TunnelService"],
        ["dex", "references"],
    ]


def test_dex_tool_failure_is_sanitized(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"placeholder")

    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", lambda *a: (_ for _ in ()).throw(RuntimeError("apkanalyzer failed during DEX inspection")))
    with pytest.raises(RuntimeError, match="failed during DEX"):
        apk_dex.inspect_apk_dex(apk)


def test_manifest_vpn_service_is_joined_to_defined_dex_class():
    output = (
        "C d 1 1 20 com.example.TunnelService\n"
        "C d 1 1 20 com.example.Other\n"
    )
    count, candidates, defined = apk_dex._parse_defined_class_details(output)
    assert count == 2
    assert "com.example.TunnelService" in defined
    assert candidates == ["com.example.TunnelService"]
    assert apk_dex._resolve_manifest_class(".TunnelService", "com.example") == (
        "com.example.TunnelService"
    )
    assert apk_dex._resolve_manifest_class("TunnelService", "com.example") == (
        "com.example.TunnelService"
    )


def test_manifest_service_join_does_not_claim_missing_class():
    output = "C d 1 1 20 com.example.Other\n"
    _, _, defined = apk_dex._parse_defined_class_details(output)
    assert "com.example.TunnelService" not in defined


def test_no_dex_report_still_includes_manifest_service_join(tmp_path, monkeypatch):
    apk = tmp_path / "empty-dex.apk"
    apk.write_bytes(b"placeholder")
    outputs = iter([b""])
    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")

    def fake_run(*args):
        return next(outputs)

    monkeypatch.setattr(apk_dex, "run_apkanalyzer", fake_run)
    report = apk_dex.inspect_apk_dex(
        apk, manifest_services=[".TunnelService"], package_name="com.example"
    )
    assert report["dex_file_count"] == 0
    assert report["manifest_service_classes"] == [{
        "manifest_name": ".TunnelService",
        "resolved_class_name": "com.example.TunnelService",
        "defined_in_dex": False,
        "defined_method_count": None,
        "referenced_method_count": None,
        "byte_count": None,
        "native_method_count": None,
        "native_method_inspection_completed": False,
    }]



@pytest.mark.parametrize(
    "row",
    [
        "C d nope 1 20 com.example.TunnelService",
        "C d 1 1 20 com/example/TunnelService",
        "C x 1 1 20 com.example.TunnelService",
        "C d 1 1 20 com.example.TunnelService extra",
    ],
)
def test_parse_defined_classes_rejects_malformed_class_rows(row):
    with pytest.raises(ValueError, match="unexpected|invalid"):
        apk_dex.parse_defined_classes(row)


def test_parse_defined_classes_rejects_duplicate_defined_class_names():
    output = (
        "C d 1 1 20 com.example.TunnelService\n"
        "C d 2 1 30 com.example.TunnelService\n"
    )
    with pytest.raises(ValueError, match="duplicate defined class"):
        apk_dex.parse_defined_classes(output)


def test_parse_defined_classes_ignores_valid_referenced_class_rows():
    output = "C r 0 1 30 android.net.VpnService\n"
    assert apk_dex.parse_defined_classes(output) == (0, [])



def test_manifest_class_resolution_supports_nested_classes():
    assert apk_dex._resolve_manifest_class(
        ".vpn.Outer$TunnelService", "com.example"
    ) == "com.example.vpn.Outer$TunnelService"
    assert apk_dex._resolve_manifest_class(
        "com.example.vpn.Outer$TunnelService", "com.example"
    ) == "com.example.vpn.Outer$TunnelService"


@pytest.mark.parametrize("name", ["", ".", "bad/name", "bad name", "bad\\Name"])
def test_manifest_class_resolution_rejects_invalid_names(name):
    with pytest.raises(ValueError, match="invalid"):
        apk_dex._resolve_manifest_class(name, "com.example")


@pytest.mark.parametrize("name", [".TunnelService", "TunnelService"])
def test_relative_manifest_class_without_package_is_not_guessed(name):
    assert apk_dex._resolve_manifest_class(name, None) is None


def test_manifest_service_join_without_package_reports_unresolved_class(tmp_path, monkeypatch):
    apk = tmp_path / "missing-package.apk"
    apk.write_bytes(b"placeholder")
    outputs = iter([
        b"classes.dex\n",
        b"C d 1 1 20 com.example.TunnelService\n",
        b".class public Lcom/example/TunnelService;\n",
        b"classes.dex 10\n",
    ])
    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", lambda *args: next(outputs))
    report = apk_dex.inspect_apk_dex(
        apk, manifest_services=[".TunnelService"], package_name=None
    )
    assert report["manifest_service_classes"] == [{
        "manifest_name": ".TunnelService",
        "resolved_class_name": None,
        "defined_in_dex": False,
        "defined_method_count": None,
        "referenced_method_count": None,
        "byte_count": None,
        "native_method_count": None,
        "native_method_inspection_completed": False,
    }]

def test_manifest_service_join_includes_only_numeric_class_metadata(tmp_path, monkeypatch):
    apk = tmp_path / "service-evidence.apk"
    apk.write_bytes(b"placeholder")
    outputs = iter([
        b"classes.dex\n",
        b"C d 7 3 256 com.example.TunnelService\nC d 1 0 40 com.example.Other\n",
        b".class public Lcom/example/TunnelService;\n.method private static native start()V\n.end method\n",
        b"classes.dex 100\n",
    ])
    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", lambda *args: next(outputs))
    report = apk_dex.inspect_apk_dex(
        apk, manifest_services=[".TunnelService", ".Missing"], package_name="com.example"
    )
    assert report["manifest_service_classes"] == [
        {
            "manifest_name": ".TunnelService",
            "resolved_class_name": "com.example.TunnelService",
            "defined_in_dex": True,
            "defined_method_count": 7,
            "referenced_method_count": 3,
            "byte_count": 256,
            "native_method_count": 1,
            "native_method_inspection_completed": True,
        },
        {
            "manifest_name": ".Missing",
            "resolved_class_name": "com.example.Missing",
            "defined_in_dex": False,
            "defined_method_count": None,
            "referenced_method_count": None,
            "byte_count": None,
            "native_method_count": None,
            "native_method_inspection_completed": False,
        },
    ]


def test_defined_class_metadata_keeps_referenced_rows_out_of_join():
    output = (
        "C d 4 2 128 com.example.TunnelService\n"
        "C r 99 99 999 com.example.ReferencedOnly\n"
    )
    count, candidates, metadata = apk_dex._parse_defined_class_metadata(output)
    assert count == 1
    assert candidates == ["com.example.TunnelService"]
    assert metadata == {
        "com.example.TunnelService": {
            "defined_method_count": 4,
            "referenced_method_count": 2,
            "byte_count": 128,
        }
    }




def test_parse_native_method_count_counts_only_native_declarations():
    output = (
        ".class public Lcom/example/TunnelService;\n"
        ".method public onStartCommand()I\n"
        "    .locals 1\n"
        ".end method\n"
        ".method private static native startTunnel([B)I\n"
        ".end method\n"
        ".method public native stopTunnel()V\n"
        ".end method\n"
    )
    assert apk_dex._parse_native_method_count(output) == 2


def test_parse_native_method_count_does_not_count_native_in_method_body():
    output = (
        ".method public run()V\n"
        '    const-string v0, "native method"\n'
        ".end method\n"
    )
    assert apk_dex._parse_native_method_count(output) == 0


def test_inspector_records_native_method_counts_for_exact_service_class(tmp_path, monkeypatch):
    apk = tmp_path / "native-service.apk"
    apk.write_bytes(b"placeholder")
    commands = []
    outputs = iter([
        b"classes.dex\n",
        b"C d 3 2 80 com.example.TunnelService\n",
        b".class public Lcom/example/TunnelService;\n.method private static native start([B)I\n.end method\n",
        b"classes.dex 100\n",
    ])

    def fake_run(executable, args, timeout, limit, failure, timed_out, overflow):
        commands.append(args[:-1])
        return next(outputs)

    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", fake_run)
    report = apk_dex.inspect_apk_dex(
        apk, manifest_services=[".TunnelService"], package_name="com.example"
    )
    assert report["manifest_service_classes"][0]["native_method_count"] == 1
    assert report["manifest_service_classes"][0]["native_method_inspection_completed"] is True
    assert commands == [
        ["dex", "list"],
        ["dex", "packages", "--defined-only"],
        ["dex", "code", "--class", "com.example.TunnelService"],
        ["dex", "references"],
    ]


def test_missing_service_class_has_no_native_method_claim(tmp_path, monkeypatch):
    apk = tmp_path / "missing-service.apk"
    apk.write_bytes(b"placeholder")
    outputs = iter([
        b"classes.dex\n",
        b"C d 1 1 20 com.example.Other\n",
        b"classes.dex 10\n",
    ])
    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", lambda *args: next(outputs))
    report = apk_dex.inspect_apk_dex(
        apk, manifest_services=[".TunnelService"], package_name="com.example"
    )
    item = report["manifest_service_classes"][0]
    assert item["native_method_count"] is None
    assert item["native_method_inspection_completed"] is False




def test_parse_dex_linkage_evidence_correlates_calls_and_library_literals():
    output = (
        ".class public Lcom/example/Launcher;\n"
        ".method public start()V\n"
        '    const-string v0, "libudpqtwo.so"\n'
        "    invoke-virtual {v1, v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n"
        ".end method\n"
        ".method private load()V\n"
        '    const-string v0, "libpdnsd.so"\n'
        '    const-string v1, "pdnsd"\n'
        "    invoke-static {v1}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n"
        "    invoke-direct {v1, v2}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    assert report["runtime_exec_calls"] == 1
    assert report["system_load_library_calls"] == 1
    assert report["dynamic_dex_loader_calls"] == 1
    assert report["methods_with_evidence"] == [
        {
            "method_ordinal": 1,
            "invocation_kinds": ["runtime_exec"],
            "invocation_counts": {"runtime_exec": 1},
            "native_library_literals": ["libudpqtwo.so"],
            "system_load_library_names": [],
            "system_load_path_basenames": [],
            "runtime_exec_library_basenames": ["libudpqtwo.so"],
            "process_builder_library_basenames": [],
            "dynamic_dex_loader_path_extensions": [],
            "dynamic_dex_loader_types": [],
        },
        {
            "method_ordinal": 2,
            "invocation_kinds": ["dynamic_dex_loader", "system_load_library"],
            "invocation_counts": {"dynamic_dex_loader": 1, "system_load_library": 1},
            "native_library_literals": ["libpdnsd.so"],
            "system_load_library_names": ["pdnsd"],
            "system_load_path_basenames": [],
            "runtime_exec_library_basenames": [],
            "process_builder_library_basenames": [],
            "dynamic_dex_loader_path_extensions": [],
            "dynamic_dex_loader_types": ["DexClassLoader"],
        },
    ]
    assert "start()" not in str(report)
    assert report["raw_smali_included"] is False


def test_parse_dex_linkage_evidence_ignores_unrelated_strings_and_calls():
    output = (
        ".method public run()V\n"
        '    const-string v0, "not a native library"\n'
        '    const-string v1, "password=do-not-report"\n'
        "    invoke-virtual {v0}, Ljava/lang/String;->length()I\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    assert report["methods_with_evidence"] == []
    assert report["runtime_exec_calls"] == 0


def test_linkage_scan_prioritizes_exact_manifest_service_classes():
    candidates = [f"com.example.Candidate{i:03d}" for i in range(80)]
    service = "org.example.vpn.TunnelService"
    targets, truncated = apk_dex._select_linkage_scan_targets(
        candidates,
        [{
            "resolved_class_name": service,
            "defined_in_dex": True,
        }],
    )
    assert targets[0] == service
    assert len(targets) == apk_dex._MAX_LINKAGE_CLASSES
    assert truncated is True


def test_linkage_scan_ignores_unresolved_or_missing_manifest_classes():
    targets, truncated = apk_dex._select_linkage_scan_targets(
        ["com.example.TunnelService"],
        [
            {"resolved_class_name": None, "defined_in_dex": False},
            {"resolved_class_name": "com.example.Missing", "defined_in_dex": False},
        ],
    )
    assert targets == ["com.example.TunnelService"]
    assert truncated is False


def test_dex_linkage_counts_each_invocation_not_just_methods():
    output = (
        ".method public launch()V\n"
        "    invoke-virtual {v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n"
        "    invoke-virtual {v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n"
        "    invoke-static {v2}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    assert report["runtime_exec_calls"] == 2
    assert report["system_load_library_calls"] == 1
    assert report["methods_with_evidence"][0]["invocation_counts"] == {
        "runtime_exec": 2,
        "system_load_library": 1,
    }



def test_move_result_object_invalidates_stale_string_register():
    output = (
        ".method private loadDynamicPath()V\n"
        '    const-string v0, "/tmp/libdecoy.so"\n'
        "    invoke-static {}, Lcom/example/PathFactory;->make()Ljava/lang/String;\n"
        "    move-result-object v0\n"
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"system_load": 1}
    assert row["system_load_path_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


def test_move_object_alias_preserves_exact_string_load_linkage():
    output = (
        ".method private loadAliasedNative()V\n"
        '    const-string v0, "/data/app/lib/libudpqtwo.so"\n'
        "    move-object v1, v0\n"
        "    invoke-static {v1}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["system_load_path_basenames"] == ["libudpqtwo.so"]


def test_move_object_overwrite_does_not_preserve_stale_string_alias():
    output = (
        ".method private loadOverwrittenAlias()V\n"
        '    const-string v0, "/tmp/libdecoy.so"\n'
        '    const-string v2, "not-a-path"\n'
        "    move-object/from16 v1, v0\n"
        "    move-object/16 v1, v2\n"
        "    invoke-static {v1}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["system_load_path_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]

def test_system_load_correlates_only_the_exact_path_argument_register():
    output = (
        ".method private loadNative()V\n"
        '    const-string v0, "/data/user/0/com.example/lib/libudpqtwo.so"\n'
        '    const-string v1, "/data/user/0/com.example/lib/libdecoy.so"\n'
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["system_load_path_basenames"] == ["libudpqtwo.so"]
    assert "com.example" not in str(report)
    assert "libdecoy.so" in row["native_library_literals"]


def test_process_launch_links_only_exact_command_argument_registers():
    output = (
        ".method private launchNative()V\n"
        '    const-string v0, "libudpqtwo.so"\n'
        '    const-string v1, "libdecoy.so"\n'
        '    const-string v2, "libbuilder.so"\n'
        "    invoke-virtual {v3, v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n"
        "    filled-new-array {v2}, [Ljava/lang/String;\n"
        "    move-result-object v5\n"
        "    invoke-direct {v4, v5}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["runtime_exec_library_basenames"] == ["libudpqtwo.so"]
    assert row["process_builder_library_basenames"] == ["libbuilder.so"]
    assert row["native_library_literals"] == [
        "libbuilder.so", "libdecoy.so", "libudpqtwo.so"
    ]



def test_process_builder_constructor_is_distinguished_from_start_call():
    output = (
        ".method private buildAndStart()V\n"
        '    const-string v1, "libengine.so"\n'
        "    filled-new-array {v1}, [Ljava/lang/String;\n"
        "    move-result-object v2\n"
        "    invoke-direct {v3, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        "    invoke-virtual {v3}, Ljava/lang/ProcessBuilder;->start()Ljava/lang/Process;\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {
        "process_builder": 1,
        "process_builder_start": 1,
    }
    assert report["process_builder_calls"] == 1
    assert report["process_builder_start_calls"] == 1
    assert row["process_builder_library_basenames"] == ["libengine.so"]

def test_new_string_array_tracks_direct_aput_object_native_arguments():
    output = (
        ".method private launchNative()V\n"
        "    const/4 v0, 0x2\n"
        "    new-array v2, v0, [Ljava/lang/String;\n"
        '    const-string v1, "libudpqtwo.so"\n'
        '    const-string v5, "libdecoy.so"\n'
        "    aput-object v1, v2, v0\n"
        "    invoke-direct {v3, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == ["libudpqtwo.so"]
    assert row["native_library_literals"] == ["libdecoy.so", "libudpqtwo.so"]



def test_new_string_array_allocation_invalidates_stale_string_fact():
    output = (
        ".method private launchOverwrittenRegister()V\n"
        '    const-string v2, "libstale.so"\n'
        "    const/4 v0, 0x1\n"
        "    new-array v2, v0, [Ljava/lang/String;\n"
        "    invoke-virtual {v3, v2}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["runtime_exec_library_basenames"] == []
    assert row["native_library_literals"] == ["libstale.so"]


def test_filled_string_array_result_invalidates_stale_string_fact():
    output = (
        ".method private launchOverwrittenResult()V\n"
        '    const-string v2, "libstale.so"\n'
        '    const-string v1, "not-a-library"\n'
        "    filled-new-array {v1}, [Ljava/lang/String;\n"
        "    move-result-object v2\n"
        "    invoke-virtual {v3, v2}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["runtime_exec_library_basenames"] == []
    assert row["native_library_literals"] == ["libstale.so"]


def test_move_object_alias_preserves_string_array_launch_linkage():
    output = (
        ".method private launchAliasedArray()V\n"
        "    const/4 v0, 0x1\n"
        "    new-array v2, v0, [Ljava/lang/String;\n"
        '    const-string v1, "libudpqtwo.so"\n'
        "    aput-object v1, v2, v0\n"
        "    move-object v5, v2\n"
        "    invoke-direct {v3, v5}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == ["libudpqtwo.so"]


def test_string_array_aliases_share_write_limit_and_invalidate_together():
    lines = [
        ".method private launchAliasedArrayLimit()V",
        "    const/4 v0, 0x1",
        "    new-array v2, v0, [Ljava/lang/String;",
        "    move-object v5, v2",
        '    const-string v1, "libnative.so"',
    ]
    lines.extend("    aput-object v1, v2, v0" for _ in range(128))
    lines.extend("    aput-object v1, v5, v0" for _ in range(129))
    lines.extend([
        "    invoke-direct {v3, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V",
        "    invoke-direct {v3, v5}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V",
        ".end method",
    ])
    report = apk_dex._parse_dex_linkage_evidence("\n".join(lines))
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == []

def test_new_string_array_register_overwrite_invalidates_array_evidence():
    output = (
        ".method private launchNative()V\n"
        "    const/4 v0, 0x1\n"
        "    new-array v2, v0, [Ljava/lang/String;\n"
        '    const-string v1, "libactual.so"\n'
        '    const-string v2, "libdecoy.so"\n'
        "    aput-object v1, v2, v0\n"
        "    invoke-direct {v3, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == []
    assert row["native_library_literals"] == ["libactual.so", "libdecoy.so"]


def test_new_string_array_ignores_non_string_array_and_unresolved_values():
    output = (
        ".method private launchNative()V\n"
        "    const/4 v0, 0x1\n"
        "    new-array v2, v0, [I\n"
        '    const-string v1, "libactual.so"\n'
        "    aput-object v1, v2, v0\n"
        "    invoke-direct {v3, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"process_builder": 1}
    assert row["process_builder_library_basenames"] == []



def test_new_string_array_write_limit_counts_duplicate_writes():
    lines = [
        ".method private launchNative()V",
        "    const/4 v0, 0x1",
        "    new-array v2, v0, [Ljava/lang/String;",
        '    const-string v1, "libnative.so"',
    ]
    lines.extend("    aput-object v1, v2, v0" for _ in range(257))
    lines.extend([
        "    invoke-direct {v3, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V",
        ".end method",
    ])
    report = apk_dex._parse_dex_linkage_evidence("\n".join(lines))
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == []



def test_new_string_array_tracking_is_bounded_to_256_writes():
    lines = [
        ".method private launchNative()V",
        "    const/4 v0, 0x1",
        "    new-array v2, v0, [Ljava/lang/String;",
    ]
    for index in range(257):
        value_register = f"v{index + 3}"
        lines.extend([
            f'    const-string {value_register}, "libnative{index}.so"',
            f"    aput-object {value_register}, v2, v0",
        ])
    lines.extend([
        "    invoke-direct {v1, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V",
        ".end method",
    ])
    report = apk_dex._parse_dex_linkage_evidence("\n".join(lines))
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == []


def test_runtime_exec_string_array_links_new_array_and_filled_array_arguments():
    output = (
        ".method private launchRuntimeArrays()V\n"
        "    const/4 v0, 0x1\n"
        "    new-array v2, v0, [Ljava/lang/String;\n"
        '    const-string v1, "libudpqtwo.so"\n'
        "    aput-object v1, v2, v0\n"
        "    invoke-virtual {v3, v2}, Ljava/lang/Runtime;->exec([Ljava/lang/String;)Ljava/lang/Process;\n"
        '    const-string v4, "libdecoy.so"\n'
        "    filled-new-array {v4}, [Ljava/lang/String;\n"
        "    move-result-object v5\n"
        "    invoke-virtual {v3, v5}, Ljava/lang/Runtime;->exec([Ljava/lang/String;)Ljava/lang/Process;\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert report["runtime_exec_calls"] == 2
    assert row["runtime_exec_library_basenames"] == ["libdecoy.so", "libudpqtwo.so"]

def test_invoke_range_calls_are_counted_but_not_mislinked():
    output = (
        ".method private launchRange()V\n"
        '    const-string v4, "libactual.so"\n'
        "    filled-new-array {v4}, [Ljava/lang/String;\n"
        "    move-result-object v1\n"
        '    const-string v5, "libdecoy.so"\n'
        "    filled-new-array {v5}, [Ljava/lang/String;\n"
        "    move-result-object v3\n"
        "    invoke-virtual/range {v0 .. v3}, Ljava/lang/Runtime;->exec([Ljava/lang/String;[Ljava/lang/String;Ljava/io/File;)Ljava/lang/Process;\n"
        '    const-string v6, "udpqtwo"\n'
        "    invoke-static/range {v6 .. v6}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {
        "runtime_exec": 1,
        "system_load_library": 1,
    }
    assert row["runtime_exec_library_basenames"] == []
    assert row["system_load_library_names"] == []
    assert row["native_library_literals"] == ["libactual.so", "libdecoy.so"]

def test_parse_defined_classes_includes_liapp_protector_class():
    count, candidates = apk_dex.parse_defined_classes(
        "C d 1 1 20 com.liapp.x\n"
    )
    assert count == 1
    assert candidates == ["com.liapp.x"]


def test_linkage_scan_prioritizes_liapp_protector_class():
    candidates = [f"com.example.Candidate{i:03d}" for i in range(80)]
    candidates.append("com.liapp.x")
    targets, truncated = apk_dex._select_linkage_scan_targets(candidates, [])
    assert targets[0] == "com.liapp.x"
    assert len(targets) == apk_dex._MAX_LINKAGE_CLASSES
    assert truncated is True


def test_filled_string_array_is_not_linked_after_intervening_instruction():
    output = (
        ".method private launchNative()V\n"
        '    const-string v0, "libdecoy.so"\n'
        "    filled-new-array {v0}, [Ljava/lang/String;\n"
        "    invoke-static {}, Lcom/example/Other;->run()V\n"
        "    move-result-object v5\n"
        "    invoke-direct {v4, v5}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


@pytest.mark.parametrize(
    ("loader", "descriptor", "path", "expected"),
    [
        ("DexClassLoader", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V", "/data/user/0/app/secondary.dex", ["dex"]),
        ("PathClassLoader", "(Ljava/lang/String;Ljava/lang/ClassLoader;)V", "/data/app/base.apk", ["apk"]),
        ("DexClassLoader", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V", "/data/user/0/app/cache.jar", ["jar"]),
        ("DexClassLoader", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V", "/data/user/0/app/secondary.bin", []),
        ("DexClassLoader", "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V", "/data/user/0/app/classes.dex:/data/user/0/app/feature.apk", ["apk", "dex"]),
    ],
)
def test_dynamic_dex_loader_links_only_exact_path_argument_and_reports_extension(
    loader, descriptor, path, expected
):
    registers = (
        "v0, v1, v2"
        if loader == "PathClassLoader"
        else "v0, v1, v2, v3, v4"
    )
    output = (
        ".method private loadSecondary()V\n"
        f'    const-string v1, "{path}"\n'
        f"    invoke-direct {{{registers}}}, Ldalvik/system/{loader};-><init>{descriptor}\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["dynamic_dex_loader_path_extensions"] == expected
    assert row["dynamic_dex_loader_types"] == [loader]
    assert path not in str(report)


def test_in_memory_dex_loader_is_counted_without_inspecting_buffer_contents():
    output = (
        ".method private loadMemory()V\n"
        "    invoke-direct {v0, v1, v2}, Ldalvik/system/InMemoryDexClassLoader;-><init>(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"dynamic_dex_loader": 1}
    assert row["dynamic_dex_loader_path_extensions"] == []
    assert row["dynamic_dex_loader_types"] == ["InMemoryDexClassLoader"]


def test_dex_loader_does_not_link_a_path_literal_from_an_unrelated_register():
    output = (
        ".method private loadSecondary()V\n"
        '    const-string v7, "/data/user/0/app/decoy.dex"\n'
        "    invoke-direct {v0, v1, v2, v3, v4}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"dynamic_dex_loader": 1}
    assert row["dynamic_dex_loader_path_extensions"] == []
    assert row["dynamic_dex_loader_types"] == ["DexClassLoader"]
    assert "decoy.dex" not in str(report)


def test_linkage_candidate_filter_includes_udp_quic_and_loader_classes():
    output = (
        "C d 2 1 40 com.example.udp.NativeBridge\n"
        "C d 2 1 40 com.example.quic.Transport\n"
        "C d 2 1 40 com.example.hysteria.Client\n"
        "C d 2 1 40 com.example.DynamicLoader\n"
        "C d 2 1 40 com.example.UnrelatedScreen\n"
    )
    _count, candidates = apk_dex.parse_defined_classes(output)
    assert candidates == [
        "com.example.DynamicLoader",
        "com.example.hysteria.Client",
        "com.example.quic.Transport",
        "com.example.udp.NativeBridge",
    ]


def test_linkage_class_scans_share_one_total_time_budget(tmp_path, monkeypatch):
    apk = tmp_path / "many-services.apk"
    apk.write_bytes(b"placeholder")
    services = [f".TunnelService{i}" for i in range(6)]
    class_rows = "".join(
        f"C d 1 1 20 com.example.TunnelService{i}\n" for i in range(6)
    )
    clock = {"now": 0.0}
    code_calls = []
    code_timeouts = []

    def fake_monotonic():
        return clock["now"]

    def fake_run(executable, args, timeout, limit, failure, timed_out, overflow):
        if args[:2] == ["dex", "list"]:
            return b"classes.dex\n"
        if args[:2] == ["dex", "packages"]:
            return class_rows.encode()
        if args[:2] == ["dex", "code"]:
            code_calls.append(args[3])
            code_timeouts.append(timeout)
            clock["now"] += timeout
            return b".method public test()V\n.end method\n"
        return b"classes.dex 10\n"

    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", fake_run)
    monkeypatch.setattr(apk_dex.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(apk_dex, "_MAX_LINKAGE_SCAN_TOTAL_TIMEOUT_SECONDS", 5.0)

    report = apk_dex.inspect_apk_dex(
        apk, manifest_services=services, package_name="com.example"
    )

    assert len(code_calls) == 2
    assert code_timeouts == [4.0, 1.0]
    assert report["linkage_scan_classes_inspected"] == 2
    assert report["linkage_scan_truncated"] is True
    assert sum(
        item["native_method_inspection_completed"]
        for item in report["manifest_service_classes"]
    ) == 2


@pytest.mark.parametrize("timeout", [True, False, 0, -1, float("nan"), float("inf"), 31, 10**1000, "5"])
def test_inspector_rejects_invalid_timeout_before_tool_lookup(tmp_path, monkeypatch, timeout):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"placeholder")
    monkeypatch.setattr(
        apk_dex.shutil,
        "which",
        lambda _: pytest.fail("invalid timeout must be rejected before tool lookup"),
    )
    with pytest.raises(ValueError, match="timeout is outside"):
        apk_dex.inspect_apk_dex(apk, timeout=timeout)


def test_linkage_service_scan_timeout_returns_incomplete_partial_report(tmp_path, monkeypatch):
    apk = tmp_path / "service-timeout.apk"
    apk.write_bytes(b"placeholder")
    services = [".TunnelService", ".OtherService"]
    class_rows = (
        "C d 1 1 20 com.example.TunnelService\n"
        "C d 1 1 20 com.example.OtherService\n"
    )

    def fake_run(executable, args, timeout, limit, failure, timed_out, overflow):
        if args[:2] == ["dex", "list"]:
            return b"classes.dex\n"
        if args[:2] == ["dex", "packages"]:
            return class_rows.encode()
        if args[:2] == ["dex", "code"]:
            raise RuntimeError("apkanalyzer timed out during DEX inspection")
        return b"classes.dex 10\n"

    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", fake_run)
    report = apk_dex.inspect_apk_dex(
        apk, manifest_services=services, package_name="com.example"
    )

    assert report["linkage_scan_classes_inspected"] == 0
    assert report["linkage_scan_truncated"] is True
    assert len(report["manifest_service_classes"]) == 2
    assert all(
        item["native_method_inspection_completed"] is False
        for item in report["manifest_service_classes"]
    )


def test_linkage_candidate_scan_timeout_returns_incomplete_partial_report(tmp_path, monkeypatch):
    apk = tmp_path / "candidate-timeout.apk"
    apk.write_bytes(b"placeholder")

    def fake_run(executable, args, timeout, limit, failure, timed_out, overflow):
        if args[:2] == ["dex", "list"]:
            return b"classes.dex\n"
        if args[:2] == ["dex", "packages"]:
            return b"C d 1 1 20 com.example.NativeBridge\n"
        if args[:2] == ["dex", "code"]:
            raise RuntimeError("apkanalyzer timed out during DEX inspection")
        return b"classes.dex 10\n"

    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex, "run_apkanalyzer", fake_run)
    report = apk_dex.inspect_apk_dex(apk)

    assert report["linkage_scan_classes_inspected"] == 0
    assert report["linkage_scan_truncated"] is True
    assert report["native_linkage_evidence"] == []


def test_dex_commands_share_caller_aggregate_deadline(tmp_path, monkeypatch):
    apk = tmp_path / "deadline.apk"
    apk.write_bytes(b"placeholder")
    clock = {"now": 0.0}
    timeouts = []

    def fake_run(executable, args, timeout):
        timeouts.append(timeout)
        clock["now"] += 2.0
        if args[:2] == ["dex", "list"]:
            return "classes.dex\n"
        if args[:2] == ["dex", "packages"]:
            return ""
        if args[:2] == ["dex", "references"]:
            return ""
        raise AssertionError(f"unexpected command: {args}")

    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(apk_dex, "_run", fake_run)
    report = apk_dex.inspect_apk_dex(apk, deadline=5.0)

    assert report["dex_files"] == ["classes.dex"]
    assert timeouts == [5.0, 3.0, 1.0]


def test_dex_inspection_refuses_to_start_after_aggregate_deadline(tmp_path, monkeypatch):
    apk = tmp_path / "expired.apk"
    apk.write_bytes(b"placeholder")
    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_dex.time, "monotonic", lambda: 10.0)
    monkeypatch.setattr(
        apk_dex, "_run",
        lambda *args, **kwargs: pytest.fail("apkanalyzer must not start after deadline"),
    )
    with pytest.raises(RuntimeError, match="timed out during DEX inspection"):
        apk_dex.inspect_apk_dex(apk, deadline=9.0)


def test_dex_inspection_rejects_unrepresentable_aggregate_deadline(tmp_path, monkeypatch):
    apk = tmp_path / "huge-deadline.apk"
    apk.write_bytes(b"placeholder")
    monkeypatch.setattr(apk_dex.shutil, "which", lambda _: pytest.fail("tool lookup must not run"))
    with pytest.raises(ValueError, match="finite monotonic timestamp"):
        apk_dex.inspect_apk_dex(apk, deadline=10**10000)


def test_dex_inspection_rejects_symlink_apk_before_tool_lookup(tmp_path, monkeypatch):
    target = tmp_path / "real.apk"
    target.write_bytes(b"placeholder")
    link = tmp_path / "linked.apk"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    monkeypatch.setattr(
        apk_dex.shutil, "which",
        lambda _: pytest.fail("symlink APK must be rejected before tool lookup"),
    )
    with pytest.raises(ValueError, match="symbolic links are not accepted"):
        apk_dex.inspect_apk_dex(link)

def test_linkage_scanner_drops_register_facts_at_control_flow_boundaries():
    output = (
        ".method private branchLoad()V\n"
        '    const-string v0, "/data/app/lib/libdecoy.so"\n'
        "    if-eqz v1, :cond_0\n"
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        "    :cond_0\n"
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"system_load": 2}
    assert row["system_load_path_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


def test_linkage_scanner_drops_string_array_facts_at_branch_boundaries():
    output = (
        ".method private branchLaunch()V\n"
        "    const/4 v0, 0x1\n"
        "    new-array v2, v0, [Ljava/lang/String;\n"
        '    const-string v1, "libdecoy.so"\n'
        "    aput-object v1, v2, v0\n"
        "    goto :goto_0\n"
        "    :goto_0\n"
        "    invoke-direct {v3, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"process_builder": 1}
    assert row["process_builder_library_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]

def test_linkage_scanner_drops_register_facts_after_terminators_and_switches():
    output = (
        ".method private branchTerminator()V\n"
        '    const-string v0, "/data/app/lib/libdecoy.so"\n'
        "    return-void\n"
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        "    packed-switch v1, :pswitch_data_0\n"
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        "    :pswitch_data_0\n"
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"system_load": 3}
    assert row["system_load_path_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


def test_linkage_scanner_invalidates_string_fact_when_register_is_overwritten():
    output = (
        ".method private overwrittenRegister()V\n"
        '    const-string v0, "/data/app/lib/libdecoy.so"\n'
        "    const/4 v0, 0x0\n"
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"system_load": 1}
    assert row["system_load_path_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


def test_linkage_scanner_invalidates_string_fact_on_move_result_overwrite():
    output = (
        ".method private overwrittenByResult()V\n"
        '    const-string v0, "/data/app/lib/libdecoy.so"\n'
        "    invoke-static {}, Lexample/Factory;->value()Ljava/lang/String;\n"
        "    move-result-object v0\n"
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"] == {"system_load": 1}
    assert row["system_load_path_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


def test_linkage_scanner_does_not_follow_object_alias_after_destination_overwrite():
    output = (
        ".method private overwrittenAlias()V\n"
        '    const-string v0, "/data/app/lib/libdecoy.so"\n'
        "    move-object v1, v0\n"
        "    const/4 v1, 0x0\n"
        "    invoke-static {v1}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["system_load_path_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


def test_linkage_scanner_does_not_keep_string_array_after_register_reuse():
    output = (
        ".method private overwrittenArray()V\n"
        "    new-array v2, v0, [Ljava/lang/String;\n"
        '    const-string v1, "libdecoy.so"\n'
        "    aput-object v1, v2, v0\n"
        "    const/4 v2, 0x0\n"
        "    invoke-direct {v3, v2}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


@pytest.mark.parametrize(
    "wide_write",
    [
        "    const-wide v0, 0x0000000000000001",
        "    const-wide/16 v0, 0x1",
        "    const-wide/32 v0, 0x1",
        "    const-wide/high16 v0, 0x1",
        "    move-wide v0, v2",
        "    move-wide/from16 v0, v2",
        "    move-wide/16 v0, v2",
        "    invoke-static {}, Lcom/example/Value;->get()J\n    move-result-wide v0",
        "    aget-wide v0, v2, v3",
        "    iget-wide v0, v2, Lcom/example/State;->value:J",
        "    sget-wide v0, Lcom/example/State;->value:J",
        "    add-long v0, v2, v4",
        "    sub-long/2addr v0, v2",
        "    mul-double v0, v2, v4",
        "    div-double/2addr v0, v2",
        "    rem-long v0, v2, v4",
        "    and-long/2addr v0, v2",
        "    or-long v0, v2, v4",
        "    xor-long/2addr v0, v2",
        "    shl-long v0, v2, v4",
        "    shr-long/2addr v0, v2",
        "    ushr-long/2addr v0, v2",
        "    neg-long v0, v2",
        "    neg-double v0, v2",
        "    not-long v0, v2",
        "    int-to-long v0, v2",
        "    double-to-long v0, v2",
        "    float-to-double v0, v2",
    ],
)
def test_wide_register_writes_invalidate_both_halves_of_stale_string_facts(wide_write):
    output = (
        ".method private loadAfterWideWrite()V\n"
        '    const-string v1, "/tmp/libdecoy.so"\n'
        f"{wide_write}\n"
        "    invoke-static {v1}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["system_load_path_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


def test_wide_register_write_invalidates_string_array_alias_in_second_half():
    output = (
        ".method private launchAfterWideWrite()V\n"
        "    const/4 v0, 0x1\n"
        "    new-array v2, v0, [Ljava/lang/String;\n"
        '    const-string v3, "libdecoy.so"\n'
        "    aput-object v3, v2, v0\n"
        "    move-object v1, v2\n"
        "    const-wide v0, 0x0000000000000001\n"
        "    invoke-direct {v4, v1}, Ljava/lang/ProcessBuilder;-><init>([Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["process_builder_library_basenames"] == []
    assert row["native_library_literals"] == ["libdecoy.so"]


def test_linkage_scanner_ignores_full_and_inline_smali_comments_but_preserves_hash_in_literals():
    output = (
        ".method private loadRealLibrary()V\n"
        '    const-string v0, "prefix#libreal.so"\n'
        "    invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        '    # const-string v1, "libfake.so"\n'
        "    # invoke-static {v1}, Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        "    invoke-virtual {v2}, Ljava/lang/Object;->toString()Ljava/lang/String; "
        "# Ljava/lang/System;->load(Ljava/lang/String;)V\n"
        ".end method\n"
    )
    report = apk_dex._parse_dex_linkage_evidence(output)
    row = report["methods_with_evidence"][0]
    assert row["invocation_counts"]["system_load"] == 1
    assert row["system_load_path_basenames"] == ["libreal.so"]
    assert row["native_library_literals"] == ["libreal.so"]


def test_smali_comment_stripping_respects_escaped_quotes():
    line = r'    const-string v0, "prefix\"#libreal.so" # trailing comment'
    assert apk_dex._strip_smali_comment(line) == line.rsplit(" #", 1)[0]
