# Parallel reverse-engineering execution matrix — 2026-11-29

## Scope and operating constraints

This matrix consolidates the current evidence and defines work that can proceed from repository artifacts and already recovered analysis, without requiring Ubuntu or Codespaces. It is not a claim that external reverse-engineering tools have been run in this session.

- Research branch: `research/parallel-re-audit-20261128`.
- Keep `main` unchanged; do not merge or open a PR unless requested.
- Do not run GitHub Actions or create a Windows build during reverse engineering.
- Do not execute APK/native payloads or attempt live connections to third-party endpoints.
- Never commit decrypted catalogs, credentials, raw server records, payload host/path values, or private keys.
- Keep facts, bounded negative findings, hypotheses, and unknowns separate.

## Current evidence matrix

| Track | Directly established | Still unknown / next evidence |
|---|---|---|
| APK identity and split layout | Base APK package `com.apnatunnel.lite`, versionCode 51; primary DEX identity and SHA-256 recorded. Repository tree contains `base.apk`, `split_config.arm64_v8a.apk` (22,193,156 bytes), language splits (`de`, `en`, `fa`), and `xxhdpi` density split. | Exact installed split set, manifest details, and class definitions supplied by each split; the binary contents of the ABI split have not yet been scanned in this pass. |
| LIAPP / dynamic DEX | `com.liapp.x` application bootstrap, obfuscated string decoder, reflection-based DEX element patching helpers, and a native bootstrap library are statically identified. | Actual encrypted/downloaded payload bytes, derivation/decryption path, source split, and loaded class provenance. |
| Android VPN/TUN | `VpnService.Builder.establish()`, TUN descriptor, Java tun2socks launcher, LocalSocket descriptor-send path, and pdnsd helper launch are traced in DEX. | Native-side descriptor receive semantics, exact socket/config values, and runtime lifecycle. |
| Xray | Java worker writes `xray.json` and launches `libxray.so run -c`; primary-DEX templates show VLESS TCP REALITY/TLS, VLESS WS TLS, VLESS XHTTP TLS/non-TLS, VMess WS TLS/non-TLS, and Shadowsocks TCP. | Exact APK ZIP-member hash match for the analyzed standalone binary; actual runtime configuration mapping and TUN handoff. |
| UDPQ | `LU10` launches `libudpqtwo.so client --config .../config.json`; config shape includes server/validate/confuse/rx/tx/retry/window/report and SOCKS5 listener. | Wire protocol, crypto/handshake, framing, meaning of config fields, and exact ABI-split provenance. REA static strings alone do not resolve these. |
| Salamander | Worker cleanup/lifecycle references, process destruction, receiver/callback cleanup, and service references are visible. | Main worker behavior, protocol, binary-to-service linkage, and exact loaded payload. Do not infer from filename. |
| Catalog crypto | Custom Base64 + XXTEA-shaped transform with delta `0x9E5729B1` recovered; bundled v580 and live v870 structural summaries recorded. | Full catalog consumer dispatch remains hidden behind missing `OpenVPNClient`; no raw credentials/payload values belong in Git. |
| Trojan worker | Live catalog v870 has three `ocstrojanworker` records; bundled v580 has six. | Whether records activate Xray Trojan, a dedicated worker, TLS wrapper, or a custom injection sequence. Category name is not implementation proof. |
| Shadowsocks | Six `ocsshadow` catalog records and six visible custom-tweak mappings to `ocsshadow/direct`; Xray templates separately include Shadowsocks TCP. | Whether catalog selection reaches Xray or a separate native/worker path; exact config conversion. |
| VLESS / VMess | Direct primary-DEX Xray config-template evidence for listed modes; catalog has separate `ocsxray` and `ocsv2ray` categories. | Complete record-to-config mapping, defaults, unsupported-field behavior, and runtime acceptance. |
| HTTP / SSL / payload families | UI custom-tweak editor explicitly maps Direct/HTTP/SSL/SSL Proxy to `ocsws` method values; live catalog has additional `ocsnormal`, `ocscf`, `ocszafar`, `ocslatin`, `ocsfb`, and `ocshttp` groups. | Consumer semantics for each family, payload composition, proxy/TLS layering, and exact runtime transport. |
| SSH | Profile enum exists; parser handles identification, KEXINIT name-lists and one complete unencrypted pre-NEWKEYS packet. Codespaces reported 13 synthetic tests passing. | APNA SSH mode, real packet capture, supported KEX/cipher/MAC algorithms, host-key/authentication behavior, forwarding, and engine interoperability. |
| OpenVPN | Tunnel manager references `startSsh` and other service methods; app has an OpenVPNClient type reference but no definition in primary DEX. | Whether OpenVPN is an actual selected mode in this build, payload implementation, config generation, and executable provenance. |
| Other native libraries | Static audits identify pdnsd, BadVPN tun2socks, RootBeer JNI, LIAPP bootstrap and AndroidX DataStore counter roles. | Exact APK member/hash match for all supplied standalone native files and deeper call graph/runtime linkage. |

## Parallel work lanes

### Lane A — DEX and hidden payload provenance
1. Build a complete class-definition inventory across every APK split and embedded DEX asset.
2. Resolve every app-owned referenced-but-undefined class, prioritizing `OpenVPNClient`, `XRayDNSService`, `SocksDNSService`, `SalamanderService`, and `TunnelVpnService`.
3. Trace the LIAPP payload path from bootstrap through file/network access, decryption, DEX loading, and class-definition origin.
4. Preserve class descriptor, DEX member path, method/code-item offset, and hash provenance for every conclusion.

### Lane B — Native executable provenance and ABI
1. Match each analyzed ELF to an exact APK ZIP member by SHA-256; filename similarity is insufficient.
2. For Go binaries, recover pclntab/build metadata, function ranges, imports, and bounded call relationships.
3. For UDPQ and Salamander, identify entry points and config parsing before assigning protocol labels.
4. Keep ARM64, ARMv7, x86, and x86_64 artifacts separate; do not extrapolate across ABI splits.

### Lane C — Protocol dispatch and catalog mapping
1. Trace `LJK.onItemClick` into the missing `OpenVPNClient.P/X` implementation.
2. Build a category-to-worker-to-config-to-executable graph for `ocsxray`, `ocsv2ray`, `ocstrojanworker`, `ocsshadow`, `ocsudp`, and payload families.
3. Trace the exact field transformations; do not infer protocol from catalog category or `method` labels.
4. Use redacted structural fixtures only; never add live credentials, hosts, or payload values to tests.

### Lane D — SSH
1. Keep the current parser explicitly pre-NEWKEYS and metadata-only.
2. Recover the exact SSH path from the missing dispatch implementation and APK assets/splits.
3. Obtain authorized, redacted real packet evidence before implementing algorithm selection.
4. Use a maintained SSH implementation for the transport baseline only after the APNA mode/config contract is known; preserve strict host-key validation and fail-closed negotiation.
5. Expand tests only for evidenced protocol requirements; synthetic tests are not interoperability proof.

### Lane E — Reproducible repository tooling
1. Review the existing bounded DEX/ELF parsers for parser edge cases and ensure every limit is tested.
2. Keep catalog decryption summary-only by default and add no secret-bearing fixtures.
3. Record exact tool/version/hash/provenance for future REA/JADX/Ghidra runs.
4. Distinguish tests that were executed from tests merely authored; do not start CI as a substitute for local evidence.

## Execution order and dependency graph

The highest-leverage dependency is the missing payload/dispatch layer. Lanes A and B feed Lane C; Lane C determines which protocol work is real and which is only a catalog label. SSH can progress independently at the parser/evidence level but cannot be declared compatible until the missing dispatch path and authorized packet evidence are recovered.

Priority:
1. Recover split and embedded DEX class definitions and payload provenance.
2. Resolve `OpenVPNClient` dispatch and map every catalog category to a worker.
3. Hash-match native binaries to exact APK members, then analyze UDPQ and Salamander.
4. Complete Xray/VMess/VLESS/Shadowsocks config mapping and Trojan worker classification.
5. Continue SSH standards baseline without claiming APNA compatibility.
6. Update acceptance criteria and product integration only after protocol behavior is evidenced.

## Verification ledger

- REA Codespaces APK inspection: **not performed**; the JADX provider JAR was not configured.
- REA Go inspection of `libudpqtwo.so` and `libsalamander.so`: summary/static-string extraction performed by the user; results and limitations recorded in `rea-codespaces-results-2026-11-29.md`.
- SSH parser: user-reported `13 passed` for `tests/test_ssh_protocol.py`; synthetic parser tests only.
- Full repository test suite: not run in this work pass.
- Windows build / GitHub Actions: intentionally not run.
- Ubuntu / Codespaces: not required for the repository/documentation work in this pass.
- Main branch: unchanged; no merge or PR.

## Exit criteria for reverse-engineering phase

Reverse engineering is not complete until:
- all required APK splits and embedded DEX payloads have recorded hashes and class provenance;
- all connection modes in the UI/catalog are mapped to exact worker, config schema, executable/library, and protocol;
- each protocol's handshake, authentication, transport wrapping, and local forwarding behavior is supported by code-level evidence;
- unknowns and unsupported modes are explicitly listed;
- no endpoint, credential, SNI, path, port, cipher, or security behavior is guessed.

A successful process launch, catalog record, compiled library symbol, or passing synthetic parser test alone is not an end-to-end protocol acceptance result.


## Native APK-member hash matching improvement — 2026-11-29

- Extended `inspect_apk_native_libraries` to report the exact archive member path, uncompressed member size, and SHA-256 for every native member successfully read within the existing bounds.
- This makes it possible to prove whether a separately supplied ELF (for example a Go engine analyzed outside the APK) is byte-for-byte identical to a particular ABI member. Filename similarity and ELF identity alone are insufficient provenance.
- Hashes are computed from the in-memory bytes already read for ELF inspection; no member is written to disk and no native code is executed. Invalid/non-ELF members remain marked unreadable and do not receive a content hash.
- Added a deterministic unit assertion for the exact SHA-256 and member path. These changes were committed through GitHub file operations; tests were not executed in this environment.


## Split-set provenance integration — 2026-11-29

- Initially upgraded `inspect_apk_dex_set` to `apnawin-apk-dex-split-set-v2`; this was superseded on 2026-11-29 by v3, which also carries exact DEX member hashes.
- Each split report now includes the full APK SHA-256 and bounded native-library inspection results, including exact member path and SHA-256 for every successfully parsed ELF.
- This links DEX/service findings to the exact APK bytes and ABI-specific native members in one report, reducing the risk of attributing a separately analyzed binary to the wrong split or ABI.
- Added deterministic tests for the new report fields and patched test seams for inventory/native inspection. The tests were authored but not executed in this environment.


## DEX-member provenance — 2026-11-29

- `inspect_apk` now reports a bounded SHA-256 and uncompressed byte size for each exact `classes*.dex` ZIP member, alongside the APK-wide hash. DEX members are streamed in 1 MiB chunks; no member is written to disk or returned as raw content.
- DEX member count is capped at 128 and each member remains subject to the existing per-entry uncompressed-size ceiling. ZIP CRC/stream errors fail the inventory rather than yielding a partial digest.
- `inspect_apk_dex_set` carries this list into each split's provenance record. Its schema is now `apnawin-apk-dex-split-set-v3`; the underlying APK inventory schema is `apnawin-apk-inventory-v2`.
- This identifies the exact DEX bytes for future cross-split class-origin and LIAPP payload investigations. It does not itself recover missing classes or prove that a DEX was loaded at runtime.
- Tests were updated for deterministic DEX hashes and split propagation; they have not been executed in this environment.


## DEX provenance cross-check and repository artifact inventory — 2026-11-29

- `inspect_apk_dex_set` now independently compares the exact root `classes*.dex` member-name list from the ZIP inventory with Android SDK `apkanalyzer dex list` output for each APK. A mismatch fails closed instead of emitting a potentially misleading split report.
- A successful split row records `dex_member_inventory_verified: true` alongside the per-member SHA-256, exact ZIP path and uncompressed size. This confirms name-set agreement between two independent readers; it does not independently validate DEX bytecode semantics.
- Added a deterministic mismatch test and updated synthetic split fixtures. Tests have not been executed here.
- Rechecked the branch's recursive Git tree. It contains `APNA-APKs/split_config.arm64_v8a.apk` (22,193,156 bytes; Git blob SHA-1 `a0ebce9d509dd5e1371705e729037abff8a097ba`), `libsalamander.so` (8,352,128 bytes; blob `b5110da8931109c8da5811d77f87b63cfec5e560`), and `libudpqtwo.so` (17,924,504 bytes; blob `32d48b1e31571102603a1a5128d40e85ac7c77aa`). These are Git object SHA-1 identifiers, **not** file SHA-256 digests; they must not be used as ELF/APK member identity proofs.
- Binary contents could not be read through the available GitHub text-file interface during this pass. Therefore no claim is made that the ABI split was parsed, that its native member hashes match standalone binaries, or that it contains a particular class/payload.


## Catalog summary redaction hardening — 2026-11-29

- `catalog_summary` now emits only a numeric version label and allowlisted catalog category/method labels. Unknown, malformed, non-string, or arbitrary labels collapse to `unknown`; they are not echoed into the structural summary.
- Added regression tests for host-like labels, credential-like labels, and non-string JSON values. Tests are authored but not executed in this environment.
- This is output redaction hardening only; it does not change the recovered decryption transform or interpret any payload as a live protocol.


## Remaining native artifact coverage — 2026-11-29

- The branch tree also contains `APNA-APKs/libputils.so` (3,193,912 bytes; Git blob SHA-1 `d4e127eeb924b0b84bb70e0bae7d953f54ac3a61`). It was not among the five small/medium ELFs in the existing native static-audit report and remains unclassified here. Do not infer its role from the `PUtils` Java type reference.
- `libudpqtwo.so` and `libsalamander.so` are present in the repository tree and have user-supplied REA static summaries, but the exact APK-member SHA-256 match and function-level call analysis remain open.
- The binary file contents are not available through the current GitHub text fetch route. The repository tree supplies only file size and Git blob SHA-1, which are provenance hints and not a substitute for SHA-256.


## Aggregate split-set resource bounds — 2026-11-29

- `inspect_apk_dex_set` now performs a complete inventory preflight across all supplied APK splits before starting any native ELF parsing.
- Aggregate limits for one split set: 8 GiB total APK file bytes, 4 GiB total uncompressed DEX member bytes, and 512 MiB total native library bytes. Existing per-file, per-entry, per-ELF, and per-APK native parser bounds remain in force.
- Invalid/missing member-size metadata fails closed. Native inspection does not begin until the full set passes all aggregate checks.
- Added parameterized tests for all three aggregate limits and malformed DEX/native member sizes. Tests are authored but not executed in this environment.


## SSH identification boundary correction — 2026-11-29

- `parse_identification_line` now applies the 255-byte ceiling to the complete input line, including its line terminator. Added an exact-boundary regression test; not executed here.


## Additional preflight ordering review — 2026-11-29

- The split-set inspector now checks the combined on-disk APK sizes before hashing ZIP contents or invoking Android manifest tooling.
- It inventories all APKs and enforces aggregate APK/DEX/native-member budgets before invoking `apkanalyzer` or parsing ELF members. This avoids spending subprocess or native-parser resources on a split set already known to exceed a configured aggregate bound.
- Regression coverage now asserts that manifest tooling and native ELF inspection are not invoked when aggregate preflight rejects the set.
- The tests are authored only; no pytest execution is claimed. This is still static source-level validation, not a run against the real APNA APKs.


## Native ELF aggregate-read accounting review — 2026-11-29

- Corrected native-member accounting so every byte read from a ZIP member consumes the aggregate ELF I/O budget, even when the member is malformed and ELF parsing fails.
- Before this correction, the aggregate counter advanced only after successful parsing; repeated malformed members could therefore trigger repeated bounded reads without consuming the intended total-read budget.
- Added a regression test with two malformed ELF members and a small aggregate cap; the second member must be skipped after the first member consumes the budget.
- The regression is authored but not executed. No real APK/native binary was inspected in this change.


## Catalog decryptor hardening — 2026-11-29

- Added a 16 MiB cap for Base64 envelope input and 12 MiB caps for decoded ciphertext and decrypted JSON.
- Replaced unbounded input reads with a bounded limit-plus-one read to detect oversized files and concurrent growth.
- Converted JSON recursion exhaustion into a controlled validation error.
- Replaced direct truncate-and-write of credential-bearing JSON with a same-directory temporary file, owner-only creation mode, flush/fsync, and atomic replacement. A destination symlink is replaced rather than followed. POSIX mode 0600 is used; Windows ACLs are inherited from the destination directory and require appropriate directory permissions.
- Added regression tests for limits, nested JSON, private output permissions, cleanup, and symlink behavior. Tests are not executed.


## Aggregate DEX class-scan deadline — 2026-11-29

- Review found that the existing 4-second linkage scan timeout was per class, not per APK. With up to 64 heuristic classes plus manifest service classes, worst-case subprocess time could multiply into several minutes.
- DEX inspection now shares one 30-second monotonic wall-clock budget across manifest-service class inspection and heuristic linkage scanning. Each individual class call remains capped at 4 seconds and the caller's timeout.
- Classes not inspected after the deadline remain explicitly incomplete; the report marks linkage scanning truncated and reports the number actually inspected rather than the number merely selected.
- Added a deterministic fake-clock regression test. It is authored, not executed.


## APK and ABI artifact inventory from the current branch tree — 2026-11-29

The current repository tree contains the following APK package files:

- base.apk
- split_config.arm64_v8a.apk
- split_config.de.apk
- split_config.en.apk
- split_config.fa.apk
- split_config.xxhdpi.apk

No x86, x86_64, or armeabi-v7a ABI split is present in this checked-in tree. This describes only the artifacts currently committed to this branch; it does not prove the complete Play Store delivery matrix, the splits installed on a particular device, or whether other builds exist.

Standalone native artifacts also present beside the APKs include libbxdtcxfzx.so, libdatastore_shared_counter.so, libpdnsd.so, libputils.so, libsalamander.so, libtoolChecker.so, libtun2socks.so, and libudpqtwo.so. GitHub's tree API supplies file sizes and Git blob SHA-1 values, not the files' SHA-256 digests. Do not compare Git blob IDs with standalone SHA-256 values or claim an exact APK-member match from filenames alone.

The newly noted libputils.so is 3,193,912 bytes and remains unclassified. It is now explicitly tracked as a separate native-analysis item; the PUtils Java reference is not enough to assign its purpose.


## APK tooling timeout and output-limit validation — 2026-11-29

- DEX, manifest, and the shared apkanalyzer subprocess runner now reject booleans, non-numeric values, NaN, infinities, zero, and negative timeouts before tool lookup/process creation.
- The subprocess runner also requires a positive integer output-byte cap rather than accepting booleans or fractional values.
- Added parameterized regression tests for invalid timeout and output-limit inputs across all three boundaries. Tests are authored but not executed.


## Follow-up static review — 2026-11-29

- Shared Android Analyzer output capture now applies one aggregate byte budget across stdout and stderr. A synthetic test covers the case where neither stream individually exceeds the cap but their combined output does.
- DEX class-code timeout now produces an explicitly incomplete report with `linkage_scan_truncated=true`; remaining manifest service rows are retained and marked as not inspected. Non-timeout failures remain fatal.
- Catalog summary parsing now enforces UTF-8 before JSON decoding, avoiding Python's implicit UTF-16/UTF-32 byte decoding under a UTF-8-only evidence contract.
- Corrected an APK split metadata validation message to align with its regression expectation.
- SSH identification parsing now excludes hyphens from the software-version token while allowing them in optional comments, consistent with RFC 4253 section 4.2.
- All newly added tests are authored but unexecuted. No CI, local pytest/Ruff, APK binary inspection, REA binary analysis, Windows build, PR, merge, or main-branch modification was performed.


### ZIP corruption handling — 2026-11-29

- APK inventory and native ELF inspection now normalize corrupt DEFLATE/LZMA streams and truncated member reads into controlled invalid/unreadable results.
- Added synthetic tests for corrupt DEX and native-library compressed members. Tests are authored, not executed.
- This improves malformed-input handling only; it does not analyze or identify the currently unclassified `libputils.so` binary.


## Execution environment decision — 2026-11-29

Codespaces is no longer part of the active workflow by explicit user direction. Historical test/tool observations in this matrix remain provenance records only. Continue repository-source analysis and documentation without requesting Codespaces access; do not claim local execution where none occurred.




## Split-set resource follow-up — 2026-11-29

- Implemented an aggregate cap of 512 unique VPN services across the complete split set, checked before native/DEX processing.
- Added early validation of the public split-set analyzer timeout (finite, positive, <=30 seconds).
- Regression tests cover cross-split union overflow and invalid timeout inputs; not executed.
- Still open: a true aggregate wall-clock deadline propagated through each manifest and all DEX subprocess calls. A check only between APKs would not adequately bound a single APK's multiple analyzer invocations.

## Runtime engine coverage audit — 2026-11-29

A repository tree review of `src/apnawin/engines/` and `src/apnawin/domain/profile.py` gives this exact implementation boundary:

| Layer | Current repository evidence | Status |
|---|---|---|
| Profile model | `Transport.XRAY`, `OPENVPN`, `SOCKS`, `SSH` enum values | Metadata/model support only |
| Engine contract | Generic `TunnelEngine` protocol | Interface only |
| Real process adapter | `XrayProcessRunner` | Implemented; validates and supervises Xray config/process |
| Test adapter | `MockTunnelEngine` | Test-only; not a real network engine |
| SSH | Identification/KEXINIT/pre-NEWKEYS packet parser | No SSH engine adapter |
| OpenVPN | Profile enum only in reviewed engine tree | No OpenVPN engine adapter identified |
| SOCKS | Xray can expose a validated loopback SOCKS inbound | Not a standalone SOCKS tunnel engine |
| VLESS / VMess / Trojan / Shadowsocks | No separate ApnaWin engine adapters identified | Must be traced as Xray outbound/config variants, not assumed to be independently implemented |

This is a repository-tree finding, not proof that the APK's original implementation used the same architecture. The immediate implementation priority is to recover the missing APNA catalog dispatch and config conversion, then map each evidenced record family to an Xray outbound/config schema. Do not add profile enum values or claim protocol support before a complete, validated config import and engine acceptance path exists.

The Xray runner's own contract is intentionally conservative: a running process or open local SOCKS listener is not sufficient evidence of a working remote tunnel. Preserve that acceptance boundary.


## Split-set aggregate analyzer deadline — 2026-11-29

- A 120-second monotonic deadline now spans manifest and DEX analyzer subprocesses for the complete split set.
- The remaining budget is propagated to each manifest call and through all DEX tool invocations.
- Exhaustion fails closed; it does not emit a success-shaped partial split-set report.
- Fake-clock regression tests are authored but unexecuted. Inventory and native ELF parsing remain byte/count bounded, not wall-clock cancellable.


## Go pclntab parser resource limits — 2026-11-29

The offline Go pclntab parser now applies explicit limits to PT_LOAD segment count (128), symbol tables (16), aggregate symbol entries (1,000,000), retained function symbols (250,000), and recovered function count (250,000), in addition to the 64 MiB ELF input cap and 4 KiB per function name. Regression tests were added but not executed. The observed APNA Xray function table (~39,856 entries) remains below the configured function cap; this is headroom assessment from prior static evidence, not a new binary run.


## Additional static-analysis hardening — 2026-11-29

- Catalog summary parser: duplicate-key and non-standard-constant rejection plus a 64-level lexical nesting limit before JSON decoding.
- Go ELF parser: linearized symbol-name string-table scanning and enforced the retained-function-symbol cap across all symbol tables.
- DEX aggregate deadline: oversized integer timestamps now fail validation before analyzer lookup.
- Tests are authored but unexecuted. These are parser/resource-hardening changes only; they do not add any APNA protocol implementation or establish native runtime behavior.


## New evidence and tooling lane — 2026-12-01

The external-branch review and safe static-tool port are recorded in docs/reverse-engineering/external-branch-audit-and-native-tools-2026-12-01.md.

- Native APK inventory/extraction/fingerprint tools are now present in tools/ with regression tests. They have not yet been executed against the committed APK split set.
- The fingerprint report is intentionally allowlisted and redacted; it is not a substitute for function recovery, DEX call-path evidence or exact binary provenance.
- The StarUDP/Hysteria-v1-derived QUIC family match for libudpqtwo.so is high-confidence source correlation, not an APNA live-session proof.
- The proposed GoReSym moduledata scanner patch is un-applied and untested; guarded stomped-pclntab fallback remains proposed.
- Next: run the bounded inventory offline against base.apk and every committed split, confirm exact SHA-256 identity of libudpqtwo.so, then continue Go function-table recovery and DEX-to-process ownership analysis.
