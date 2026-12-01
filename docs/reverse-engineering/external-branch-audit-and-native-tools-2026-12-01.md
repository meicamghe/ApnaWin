# External research branch audit and safe native tooling port — 2026-12-01

## Scope and guardrails

Reviewed the repository's current branch list, recent commits, branch comparisons, and selected source files from the native-extraction, UDPQ, catalog, pclntab, and VPN branches. Work was limited to static GitHub source inspection and isolated additions to this research branch.

- main remains unchanged.
- No branches were merged and no PR was created.
- No GitHub Actions workflow, Codespaces, Windows build, native APK binary, or APNA endpoint was run.
- No protected LIAPP payload was decrypted or bypassed.
- No credentials, decrypted catalog rows, or raw provider values were copied into the repository.

## Branch comparison

The following counts are GitHub compare results against main at the time of this review:

| Branch | Ahead | Behind | Assessment |
|---|---:|---:|---|
| research/parallel-re-audit-20261128 | 302+ | 0 | Current research base; retained |
| re/apk-native-extract | 335 | 3 | Useful static tools, PCLNTAB notes, parser and substantial unrelated Windows/product changes |
| research/udpqtwo-native-analysis | 1 | 4 | One documentation-only UDPQ analysis commit; superseded by newer native-engine evidence |
| research/pclntab-parser-hardening-main | 4 | 0 | Isolated Go pclntab recovery tool and bounds tests; current research branch already contains a later parser line |
| research/apna-lite-catalog-protocol | 66 | 21 | Older catalog and Windows integration branch; do not transplant wholesale |
| vpn/dual-stack-egress-readiness | 788 | 20 | Older, broad product branch with UDPQ sidecar and Windows workflows; use as source evidence only |

The branch re/apk-native-extract includes workflow files and Windows tunnel/product code in addition to the static analysis work. Only the standalone static APK-native tools and their tests were ported here. The workflow, desktop integration, Windows traffic probe, Xray lifecycle, and unrelated application changes were not copied.

The open draft PR #10 requests a Windows test-package workflow for the SSH branch. It was not run, changed, or merged. It remains outside the current reverse-engineering scope.

## New static tools added to this branch

1. tools/inventory_apk_native.py
   - inventories lib/<abi>/*.so across a bounded APK/split set;
   - records each member's exact SHA-256 and size;
   - calls the existing apk_elf.inspect_elf_bytes metadata parser;
   - reports malformed ELF members without executing them;
   - rejects duplicate ZIP names, symlink APK inputs and symlink native ZIP entries.

2. tools/extract_apk_native.py
   - extracts only inventoried native members;
   - verifies extracted size and SHA-256 against the inventory;
   - requires an empty, non-symlink output directory;
   - constrains member names and resolved output paths;
   - removes partial output on extraction failure;
   - records native_code_executed: false.

3. tools/analyze_native_fingerprints.py
   - verifies the extraction manifest and each binary hash before scanning;
   - reports only allowlisted marker names and occurrence counts, never arbitrary strings;
   - caps file count, per-file bytes, aggregate bytes and manifest size;
   - rejects duplicate JSON keys, non-finite constants, excessive JSON nesting and unsafe paths;
   - counts regex matches with finditer rather than findall, avoiding allocation of a potentially huge list of match objects for common byte markers such as udp.

The tool limits are explicit: at most 64 APK inputs, 100,000 ZIP entries per APK, 64 MiB per native member, 256 MiB aggregate native data, 4,096 extracted files, 64 MiB per fingerprinted file, 256 MiB aggregate fingerprint data, and a 4 MiB / 32-level JSON manifest.

The tools are implemented and their regression tests are authored. A follow-up static hardening pass also rejects dot and dot-dot ABI path components before extraction and reads the JSON manifest with a bounded sentinel read to close a stat/read growth gap. These changes and their regression fixtures have not been executed in this session. The APK split set has not been passed through these newly added tools here, so no fresh all-splits inventory or extracted-binary hash result is claimed.

## UDPQ / StarUDP findings retained as evidence, not product mapping

The newer native-engine report in re/apk-native-extract identifies libudpqtwo.so as an Android ARM64 Go PIE executable packaged with a .so suffix, not an ordinary JNI library. Its wire-type, serialization-tag and config-key fingerprints strongly match the public StarUDP / Hysteria-v1-derived QUIC family.

The public StarUDP reference implementation is pinned in the separate UDPQ branch at commit 23fa29bb4fad600330b30e2b703b8029ef091446. That branch's loopback tests cover the reference client's QUIC/TLS and SOCKS5 TCP/UDP relay behavior. These are reference-client tests, not APNA provider acceptance.

Still unknown for APNA:
- actual ALPN and SNI;
- server/port and any port-hopping list;
- authentication bytes and whether the app supplies auth or auth_str;
- rate values, packet mode and obfuscation parameters;
- exact protected launcher, argv and effective config handoff;
- live provider handshake and TCP/UDP/DNS forwarding.

Do not infer any of those values from the public client's defaults. Do not map catalog labels to this engine without direct call-path/config evidence.

## GoReSym / pclntab patch review

The external branch contains a proposed patch for a separate GoReSym v3.4.1 ELF moduledata-scanner limitation: when the first occurrence of the pclntab pointer in a section is in the ignore list, the scanner skips the entire section rather than searching for a later occurrence in that same section.

The patch adds a bounded in-section search helper, a virtual-address overflow guard, and six Go regression tests, including multiple ignored matches, cross-section rejection and address overflow. The patch artifact and a static patch-integrity test are now stored in this research branch, but the patch is not applied to GoReSym source in this repository, GoReSym was not built, and the patch was not executed against libudpqtwo.so. Therefore it is a useful candidate fix, not a recovered-symbol result.

The other proposed recovery path—passing exact stomped-magic candidate metadata into moduledata validation and using the header-derived functab only when the normal moduledata pointer is unreadable—remains unimplemented. It must preserve the existing Minpc validation and strict file-backed PT_LOAD bounds; no generic validation bypass is acceptable.

## Verification and next actions

- GitHub file contents and blob SHAs were fetched after the additions and the follow-up path/manifest hardening.
- The native inventory/extraction/fingerprint tools and tests, plus the GoReSym patch artifact and its static integrity test, are present on the research branch.
- No pytest, Ruff, Go test, CI, binary extraction, native execution or provider connection was performed.
- Next offline step: run the inventory against the exact committed base.apk plus every committed split, record per-APK and per-member hashes, then compare the fresh libudpqtwo.so hash with the previously analyzed standalone artifact. Only after exact hash identity is established should the full PCLNTAB recovery and StarUDP source correlation be repeated against that extracted file.
- Continue DEX ownership analysis independently; a standalone executable fingerprint does not reveal which protected service launches it.
- Keep APNA catalog dispatch, Salamander, SSH, Xray and UDPQ as separate evidence lanes. Do not enable Connect or start product builds from static fingerprint results.
