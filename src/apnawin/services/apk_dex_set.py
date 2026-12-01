"""Aggregate static DEX linkage evidence across APK base/split packages."""
from __future__ import annotations

import math
import time
from pathlib import Path
from typing import Any

from apnawin.services.apk_dex import inspect_apk_dex
from apnawin.services.apk_elf import inspect_apk_native_libraries
from apnawin.services.apk_inventory import inspect_apk as inspect_apk_inventory
from apnawin.services.apk_manifest import inspect_apk_manifest

_MAX_APK_SPLITS = 64
_MAX_SPLIT_SET_VPN_SERVICES = 512
_MAX_SPLIT_SET_TOOL_TIMEOUT_SECONDS = 120.0
_MAX_TOTAL_SPLIT_APK_BYTES = 8 * 1024 * 1024 * 1024
_MAX_TOTAL_SPLIT_DEX_BYTES = 4 * 1024 * 1024 * 1024
_MAX_TOTAL_SPLIT_NATIVE_BYTES = 512 * 1024 * 1024


def inspect_apk_dex_set(
    apk_paths: list[str | Path],
    executable: str = "apkanalyzer",
    timeout: float = 30,
) -> dict[str, Any]:
    """Inspect every APK split and join manifest services to classes across splits."""
    if not apk_paths or len(apk_paths) > _MAX_APK_SPLITS:
        raise ValueError("APK split count is outside the allowed range")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
        or timeout > 30
        or not math.isfinite(timeout)
    ):
        raise ValueError("apkanalyzer timeout is outside the allowed range")
    paths = sorted((Path(path) for path in apk_paths), key=lambda path: path.name)
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise ValueError("every APK split must be an existing non-symlink regular file")
    names = [path.name for path in paths]
    if len(names) != len(set(names)):
        raise ValueError("APK split basenames must be unique")

    # Cheap filesystem-size preflight must precede ZIP hashing and external
    # Android tooling. This prevents an oversized split set from triggering
    # expensive inventory or manifest subprocess work.
    total_path_bytes = sum(path.stat().st_size for path in paths)
    if total_path_bytes > _MAX_TOTAL_SPLIT_APK_BYTES:
        raise ValueError("APK split set exceeds the aggregate APK size limit")

    # Inventory every split before invoking apkanalyzer or parsing native ELF.
    # Per-APK limits alone would let a large split set multiply memory and I/O.
    inventories: list[dict[str, Any]] = []
    total_apk_bytes = 0
    total_dex_bytes = 0
    total_native_bytes = 0
    for path in paths:
        inventory = inspect_apk_inventory(path)
        apk_size = inventory.get("file_size_bytes")
        if type(apk_size) is not int or apk_size < 0:
            raise ValueError("APK inventory returned an invalid APK file size")
        total_apk_bytes += apk_size
        for member in inventory["dex_members"]:
            member_size = member.get("file_size_bytes")
            if type(member_size) is not int or member_size < 0:
                raise ValueError("APK inventory returned an invalid DEX member size")
            total_dex_bytes += member_size
        for library in inventory["native_libraries"]:
            library_size = library.get("file_size_bytes")
            if type(library_size) is not int or library_size < 0:
                raise ValueError("APK inventory returned an invalid native library size")
            total_native_bytes += library_size
        if total_apk_bytes > _MAX_TOTAL_SPLIT_APK_BYTES:
            raise ValueError("APK split set exceeds the aggregate APK size limit")
        if total_dex_bytes > _MAX_TOTAL_SPLIT_DEX_BYTES:
            raise ValueError("APK split set exceeds the aggregate DEX size limit")
        if total_native_bytes > _MAX_TOTAL_SPLIT_NATIVE_BYTES:
            raise ValueError("APK split set exceeds the aggregate native library size limit")
        inventories.append(inventory)

    # Run manifest tooling only after the complete APK/DEX/native size
    # preflight has succeeded for every split.
    # One aggregate wall-clock budget covers every manifest and DEX tool call
    # across the complete split set, not merely each individual APK.
    deadline = time.monotonic() + _MAX_SPLIT_SET_TOOL_TIMEOUT_SECONDS
    manifests: list[tuple[Path, dict[str, Any]]] = []
    for path in paths:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("APK split-set analyzer deadline exceeded")
        manifests.append((
            path,
            inspect_apk_manifest(
                path,
                executable=executable,
                timeout=min(timeout, remaining),
            ),
        ))
    package_names = sorted({
        manifest["package_name"]
        for _, manifest in manifests
        if manifest["package_name"] is not None
    })
    if len(package_names) > 1:
        raise ValueError("APK splits declare inconsistent package names")
    package_name = package_names[0] if package_names else None
    services = sorted({
        service
        for _, manifest in manifests
        for service in manifest["vpn_services"]
    })
    if len(services) > _MAX_SPLIT_SET_VPN_SERVICES:
        raise ValueError("APK split set contains too many VPN services")

    per_apk: list[dict[str, Any]] = []
    for (path, manifest), inventory in zip(manifests, inventories, strict=True):
        native = inspect_apk_native_libraries(path, inventory["native_libraries"])
        dex = inspect_apk_dex(
            path,
            executable=executable,
            timeout=timeout,
            manifest_services=services,
            package_name=package_name,
            deadline=deadline,
        )
        inventory_dex_names = sorted(
            member["apk_member"] for member in inventory["dex_members"]
        )
        analyzer_dex_names = sorted(dex["dex_files"])
        if inventory_dex_names != analyzer_dex_names:
            raise ValueError(
                "APK inventory and apkanalyzer disagree on DEX members"
            )
        per_apk.append({
            "apk": path.name,
            "apk_sha256": inventory["sha256"],
            "dex_members": inventory["dex_members"],
            "dex_member_inventory_verified": True,
            "native_library_inspection": native,
            "manifest": {
                "package_name": manifest["package_name"],
                "version_code": manifest["version_code"],
                "min_sdk": manifest["min_sdk"],
                "target_sdk": manifest["target_sdk"],
                "vpn_services": manifest["vpn_services"],
            },
            "dex": dex,
        })

    native_library_literal_references: list[dict[str, Any]] = []
    system_load_library_references: list[dict[str, Any]] = []
    system_load_path_references: list[dict[str, Any]] = []
    runtime_exec_library_references: list[dict[str, Any]] = []
    process_builder_library_references: list[dict[str, Any]] = []
    process_builder_start_references: list[dict[str, Any]] = []
    dynamic_dex_loader_references: list[dict[str, Any]] = []
    for apk in per_apk:
        for class_row in apk["dex"]["native_linkage_evidence"]:
            for method in class_row["methods_with_evidence"]:
                for library in method["native_library_literals"]:
                    native_library_literal_references.append({
                        "apk": apk["apk"],
                        "class_name": class_row["class_name"],
                        "method_ordinal": method["method_ordinal"],
                        "library_literal": library,
                        "invocation_kinds": method["invocation_kinds"],
                        "invocation_counts": method["invocation_counts"],
                    })
                for library in method["system_load_path_basenames"]:
                    system_load_path_references.append({
                        "apk": apk["apk"],
                        "class_name": class_row["class_name"],
                        "method_ordinal": method["method_ordinal"],
                        "library_basename": library,
                        "loading_basis": "exact System.load path argument register",
                    })
                for library in method["runtime_exec_library_basenames"]:
                    runtime_exec_library_references.append({
                        "apk": apk["apk"],
                        "class_name": class_row["class_name"],
                        "method_ordinal": method["method_ordinal"],
                        "library_basename": library,
                        "launch_basis": "exact Runtime.exec command argument register",
                    })
                for library in method["process_builder_library_basenames"]:
                    process_builder_library_references.append({
                        "apk": apk["apk"],
                        "class_name": class_row["class_name"],
                        "method_ordinal": method["method_ordinal"],
                        "library_basename": library,
                        "launch_basis": "exact ProcessBuilder constructor argument register",
                    })
                start_count = method["invocation_counts"].get("process_builder_start", 0)
                if start_count:
                    process_builder_start_references.append({
                        "apk": apk["apk"],
                        "class_name": class_row["class_name"],
                        "method_ordinal": method["method_ordinal"],
                        "call_count": start_count,
                        "evidence_basis": (
                            "ProcessBuilder.start() invocation count; not correlated "
                            "to a specific constructor instance"
                        ),
                    })
                if "dynamic_dex_loader" in method["invocation_kinds"]:
                    dynamic_dex_loader_references.append({
                        "apk": apk["apk"],
                        "class_name": class_row["class_name"],
                        "method_ordinal": method["method_ordinal"],
                        "loader_types": method["dynamic_dex_loader_types"],
                        "path_extensions": method["dynamic_dex_loader_path_extensions"],
                        "path_basis": (
                            "exact DexClassLoader/PathClassLoader constructor path argument; allowlisted archive extensions only"
                            if method["dynamic_dex_loader_path_extensions"]
                            else (
                                "InMemoryDexClassLoader ByteBuffer constructor; no file path argument"
                                if method["dynamic_dex_loader_types"] == ["InMemoryDexClassLoader"]
                                else "loader constructor observed; direct literal archive extension unresolved"
                            )
                        ),
                    })
                for library_name in method["system_load_library_names"]:
                    system_load_library_references.append({
                        "apk": apk["apk"],
                        "class_name": class_row["class_name"],
                        "method_ordinal": method["method_ordinal"],
                        "library_name_argument": library_name,
                        "mapped_library_basename": f"lib{library_name}.so",
                        "mapping_basis": "Android System.loadLibrary naming convention",
                    })

    service_locations = []
    for service in services:
        resolved_names = {
            item["resolved_class_name"]
            for apk in per_apk
            for item in apk["dex"]["manifest_service_classes"]
            if item["manifest_name"] == service and item["resolved_class_name"]
        }
        if len(resolved_names) > 1:
            raise ValueError("APK splits resolve the same manifest service inconsistently")
        resolved_name = next(iter(resolved_names), None)
        matching_rows = [
            (apk["apk"], item)
            for apk in per_apk
            for item in apk["dex"]["manifest_service_classes"]
            if item["manifest_name"] == service
        ]
        service_locations.append({
            "manifest_name": service,
            "resolved_class_name": resolved_name,
            "defined_in_apks": sorted(
                apk_name for apk_name, item in matching_rows if item["defined_in_dex"]
            ),
            "native_method_counts_by_apk": {
                apk_name: item["native_method_count"]
                for apk_name, item in matching_rows
                if item["native_method_inspection_completed"]
            },
        })

    return {
        "format": "apnawin-apk-dex-split-set-v3",
        "apk_count": len(paths),
        "package_name": package_name,
        "manifest_services": services,
        "dex_file_count_total": sum(
            apk["dex"]["dex_file_count"] for apk in per_apk
        ),
        "defined_class_count_total": sum(
            apk["dex"]["defined_class_count"] for apk in per_apk
        ),
        "service_class_locations": service_locations,
        "native_library_literal_references": native_library_literal_references,
        "system_load_library_references": system_load_library_references,
        "system_load_path_references": system_load_path_references,
        "runtime_exec_library_references": runtime_exec_library_references,
        "process_builder_library_references": process_builder_library_references,
        "process_builder_start_references": process_builder_start_references,
        "dynamic_dex_loader_references": dynamic_dex_loader_references,
        "per_apk": per_apk,
        "static_analysis_only": True,
        "android_device_required": False,
        "raw_dex_output_included": False,
    }
