import pytest

from apnawin.services import apk_manifest


MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="org.example.client" android:versionCode="51" android:versionName="1.2.3">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="36" />
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
  <application>
    <service android:name=".TunnelService"
      android:permission="android.permission.BIND_VPN_SERVICE"
      android:exported="true" />
    <activity android:name=".MainActivity" android:exported="false" />
  </application>
</manifest>
"""


def test_parse_manifest_returns_allowlisted_metadata():
    report = apk_manifest.parse_manifest_xml(MANIFEST)

    assert report["package_name"] == "org.example.client"
    assert report["version_code"] == 51
    assert report["version_name_present"] is True
    assert report["min_sdk"] == 24
    assert report["target_sdk"] == 36
    assert report["permissions"] == [
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.INTERNET",
    ]
    assert report["vpn_services"] == [".TunnelService"]
    assert report["components"][0]["exported"] is True
    assert report["raw_manifest_included"] is False
    assert "1.2.3" not in str(report)


@pytest.mark.parametrize("xml", [
    "<not-manifest />",
    "<manifest",
    '<!DOCTYPE manifest [<!ENTITY x "bad">]><manifest />',
])
def test_parser_rejects_invalid_or_unsafe_xml(xml):
    with pytest.raises(ValueError):
        apk_manifest.parse_manifest_xml(xml)


def test_parser_rejects_excessive_components():
    components = "".join(
        f'<service xmlns:android="http://schemas.android.com/apk/res/android" android:name=".S{i}" />'
        for i in range(apk_manifest._MAX_REPORTED_ITEMS + 1)
    )
    xml = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        f"<application>{components}</application></manifest>"
    )
    with pytest.raises(ValueError, match="too many components"):
        apk_manifest.parse_manifest_xml(xml)


def test_inspector_uses_argv_without_shell_and_parses_output(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"placeholder apk")
    calls = {}

    def fake_run(executable, args, timeout, limit, failure, timed_out, overflow):
        calls["args"] = [executable, *args]
        calls["timeout"] = timeout
        calls["limit"] = limit
        return MANIFEST.encode()

    monkeypatch.setattr(apk_manifest.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_manifest, "run_apkanalyzer", fake_run)

    report = apk_manifest.inspect_apk_manifest(apk)

    assert report["package_name"] == "org.example.client"
    assert calls["args"][:3] == ["/sdk/apkanalyzer", "manifest", "print"]
    assert calls["timeout"] == 30
    assert calls["limit"] == apk_manifest._MAX_APKANALYZER_OUTPUT


def test_inspector_reports_missing_sdk_tool(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"placeholder")
    monkeypatch.setattr(apk_manifest.shutil, "which", lambda _: None)
    with pytest.raises(RuntimeError, match="not found"):
        apk_manifest.inspect_apk_manifest(apk)


def test_inspector_redacts_tool_errors(tmp_path, monkeypatch):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"placeholder")

    monkeypatch.setattr(apk_manifest.shutil, "which", lambda _: "/sdk/apkanalyzer")
    monkeypatch.setattr(apk_manifest, "run_apkanalyzer", lambda *a: (_ for _ in ()).throw(RuntimeError("apkanalyzer failed to inspect the APK")))

    with pytest.raises(RuntimeError, match="failed to inspect"):
        apk_manifest.inspect_apk_manifest(apk)


def test_parser_deduplicates_permissions_and_requires_exact_vpn_binding_permission():
    xml = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="org.example">
      <uses-permission android:name="android.permission.INTERNET" />
      <uses-permission android:name="android.permission.INTERNET" />
      <application>
        <service android:name=".Vpn" android:permission="android.permission.BIND_VPN_SERVICE" />
        <service android:name=".Other" android:permission="android.permission.INTERNET" />
      </application>
    </manifest>"""
    report = apk_manifest.parse_manifest_xml(xml)

    assert report["permissions"] == ["android.permission.INTERNET"]
    assert report["vpn_services"] == [".Vpn"]
    assert [item["name"] for item in report["components"]] == [".Vpn", ".Other"]


def test_parser_rejects_oversized_xml_before_parsing():
    with pytest.raises(ValueError, match="allowed size"):
        apk_manifest.parse_manifest_xml(
            "<manifest />" + (" " * apk_manifest._MAX_APKANALYZER_OUTPUT)
        )


def test_parser_rejects_excessive_permission_names():
    permissions = "".join(
        f'<uses-permission xmlns:android="http://schemas.android.com/apk/res/android" android:name="permission.{i}" />'
        for i in range(apk_manifest._MAX_REPORTED_ITEMS + 1)
    )
    xml = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        f"{permissions}</manifest>"
    )
    with pytest.raises(ValueError, match="too many permissions"):
        apk_manifest.parse_manifest_xml(xml)


def test_parser_does_not_infer_boolean_for_invalid_exported_value():
    xml = """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
      <application>
        <activity android:name=".Main" android:exported="yes" />
      </application>
    </manifest>"""
    report = apk_manifest.parse_manifest_xml(xml)
    assert report["components"][0]["exported"] is None


@pytest.mark.parametrize(
    "name",
    ["", "   ", "Bad/Service", "Bad\\Service", "bad name", ".",
     ".Bad/Service", "com.example.Bad/Service"],
)
def test_parser_ignores_invalid_component_class_names(name):
    xml = f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="org.example">
      <application>
        <service android:name="{name}" android:permission="android.permission.BIND_VPN_SERVICE" />
      </application>
    </manifest>"""
    report = apk_manifest.parse_manifest_xml(xml)
    assert report["components"] == []
    assert report["vpn_services"] == []


def test_parser_rejects_invalid_package_for_relative_service_resolution():
    xml = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="org.example/invalid">
      <application>
        <service android:name=".TunnelService"
          android:permission="android.permission.BIND_VPN_SERVICE" />
      </application>
    </manifest>"""
    report = apk_manifest.parse_manifest_xml(xml)
    assert report["package_name"] is None
    assert report["vpn_services"] == [".TunnelService"]


def test_parser_deduplicates_duplicate_vpn_service_names():
    xml = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="org.example">
      <application>
        <service android:name=".TunnelService"
          android:permission="android.permission.BIND_VPN_SERVICE" />
        <service android:name=".TunnelService"
          android:permission="android.permission.BIND_VPN_SERVICE" />
      </application>
    </manifest>"""
    report = apk_manifest.parse_manifest_xml(xml)
    assert report["vpn_services"] == [".TunnelService"]
    assert len(report["components"]) == 2


@pytest.mark.parametrize("timeout", [True, False, 0, -1, float("nan"), float("inf"), 31, 10**1000, "5"])
def test_manifest_inspector_rejects_invalid_timeout_before_tool_lookup(
    tmp_path, monkeypatch, timeout
):
    apk = tmp_path / "sample.apk"
    apk.write_bytes(b"placeholder")
    monkeypatch.setattr(
        apk_manifest.shutil,
        "which",
        lambda _: pytest.fail("invalid timeout must be rejected before tool lookup"),
    )
    with pytest.raises(ValueError, match="timeout is outside"):
        apk_manifest.inspect_apk_manifest(apk, timeout=timeout)


def test_manifest_inspection_rejects_symlink_apk_before_tool_lookup(tmp_path, monkeypatch):
    target = tmp_path / "real.apk"
    target.write_bytes(b"placeholder")
    link = tmp_path / "linked.apk"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    monkeypatch.setattr(
        apk_manifest.shutil, "which",
        lambda _: pytest.fail("symlink APK must be rejected before tool lookup"),
    )
    with pytest.raises(ValueError, match="symbolic links are not accepted"):
        apk_manifest.inspect_apk_manifest(link)


def test_parser_rejects_excessive_xml_nesting():
    nested = "<node>" * (apk_manifest._MAX_XML_DEPTH + 1)
    xml = "<manifest>" + nested + "</node>" * (apk_manifest._MAX_XML_DEPTH + 1) + "</manifest>"
    with pytest.raises(ValueError, match="nesting"):
        apk_manifest.parse_manifest_xml(xml)


def test_parser_rejects_excessive_xml_element_count():
    children = "<permission />" * (apk_manifest._MAX_XML_ELEMENTS + 1)
    xml = "<manifest>" + children + "</manifest>"
    with pytest.raises(ValueError, match="too many elements"):
        apk_manifest.parse_manifest_xml(xml)
