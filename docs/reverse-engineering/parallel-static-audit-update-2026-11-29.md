# Parallel static audit update — 2026-11-29

## Scope

Read-only review of the current research branch after the Revula assessment. This pass used GitHub repository content only. It did not use Codespaces, execute Python tests, install tools, download/materialize APK or ELF bytes, execute native binaries, run CI, or contact APNA endpoints.

Reviewed source snapshots (Git blob SHA):
- `src/apnawin/services/apk_inventory.py` — `6e4029d829400a9d7e022a502996132348c402ac`
- `src/apnawin/services/apk_elf.py` — `426aafc6e6b9c56f7723669913dc4e9a7b0226bd`
- `src/apnawin/services/apk_dex.py` — `1610bc9a791e6bfb7e2cd0641da05638134ac99d`
- `src/apnawin/services/apk_tool.py` — `94ec75fd2c3e7e6674039db6425066f5cdca7ab6`
- `src/apnawin/services/ssh_protocol.py` — `c09b2bfc0ee263c42bde1e69a3b19073c9a2280e`
- `tests/test_apk_tool.py` — read-only inspection
- `tests/test_apk_elf.py` — read-only inspection
- `tests/test_ssh_protocol.py` — read-only inspection

## Findings by lane

### A. APK inventory and ZIP bounds

Confirmed in `apk_inventory.py`:
- Rejects encrypted and symbolic-link ZIP entries.
- Validates non-negative compressed/uncompressed sizes, per-entry uncompressed size and compression ratio.
- Applies archive-entry count and aggregate uncompressed-size limits.
- Hashes the APK from a single opened file descriptor, then inventories ZIP members and hashes DEX members in bounded chunks.
- Checks the opened file snapshot before/after inspection to detect ordinary concurrent mutation/replacement.

Assessment: this is a suitable first-stage inventory boundary for the current static workflow. It does not establish that every later parser is equally bounded; downstream components must keep their own limits.

### B. ELF and native-library analysis

Confirmed in `apk_elf.py`:
- ELF byte parser has explicit section/program header, symbol count/table and aggregate input limits.
- Android ABI compatibility checks ELF class, machine and endianness; it reports identity compatibility, not actual Android loader success.
- APK member reads are capped at 64 MiB per library and 256 MiB aggregate, and the returned report includes the exact member SHA-256.
- Malformed or unreadable entries are reported as skipped rather than being treated as valid native libraries.

Assessment: retain this parser as ApnaWin's primary ELF metadata boundary. Exact provenance still requires comparing the returned member hash to the separately supplied standalone ELF hash; filenames and ABI directory labels alone are insufficient.

Follow-up: add adversarial tests for malformed caller-supplied `libraries` rows and duplicate member requests if this function becomes callable outside the inventory pipeline. No such externally reachable path was established in this review.

### C. DEX analysis and linkage evidence

Confirmed in `apk_dex.py`:
- `apkanalyzer` output is capped at 8 MiB per invocation; DEX file count, class count, candidate count and linkage rows are bounded.
- The DEX linkage scan uses both a per-class timeout and a shared 30-second wall-clock budget across manifest-service and heuristic scans.
- Manifest component names are resolved only when package context is available; unresolved relative names are not guessed.
- The parser exports bounded structural metadata and allowlisted linkage evidence rather than arbitrary smali output.

Assessment: the design is materially more constrained than Revula's reviewed fallback ZIP/DEX path. It still depends on the external Android SDK tool being present and trustworthy; tool output limits do not constitute a complete OS sandbox.

### D. External tool process lifecycle

Confirmed in `apk_tool.py`:
- Uses argument arrays with `shell=False`, disables stdin, drains stdout/stderr concurrently, applies a shared output cap, and enforces a timeout.
- On timeout/output overflow it calls `process.kill()` and waits for the direct child; the tests cover bounded stdout/stderr, aggregate output overflow, timeout, and sanitized failures.

Hardening candidate (not a demonstrated exploit): the runner does not create a dedicated process group/session or explicitly terminate descendants. If a future configured analyzer launches helper processes that outlive its direct process, direct-child termination may not clean them up. Before broadening supported analyzers, add a platform-aware process-tree cleanup design and a regression test with a spawned child. Do not claim a leak exists for the current `apkanalyzer` path without observing it.

### E. SSH parser boundary

Confirmed in `ssh_protocol.py`:
- Identification lines are bounded to 255 bytes including line ending.
- KEXINIT parsing bounds each name-list and preserves directional algorithm names without aliasing.
- Binary transport parsing is capped at 256 KiB and validates framing, padding and block alignment.
- The transport parser explicitly handles only unencrypted packets before NEWKEYS; it does not decrypt, verify MACs, decompress, authenticate peers or negotiate a live session.

The existing SSH tests are synthetic parser tests. They do not establish APNA SSH mode, authentication, post-NEWKEYS transport, forwarding or interoperability. Keep SSH marked as parser-only until the dispatch path and authorized packet evidence are recovered.

### F. Protocol dispatch and native provenance

No new direct evidence was obtained for:
- the missing `OpenVPNClient.P/X` dispatch implementation;
- the origin of dynamically loaded service classes;
- UDPQ or Salamander wire format/handshake;
- the exact APK ZIP-member hashes of the standalone UDPQ/Salamander binaries;
- the record-to-worker mapping for Trojan, VLESS, VMess and Shadowsocks catalog entries.

These remain the highest-value evidence gaps. Do not infer runtime protocol from catalog labels, library names or compiled Go package presence.

### G. Revula adoption

No runtime adoption was performed. The prior controlled-adoption decision remains unchanged: do not connect the unmodified Revula MCP server to an agent because its stock registry publishes and dispatches a broad tool surface without an enforced allowlist. A future integration must enforce the same allowlist in both tool discovery and call dispatch, and must use a dedicated staging root. No GPL source was copied into ApnaWin.

## Current repository and execution state

- Branch: `research/parallel-re-audit-20261128`
- Latest compare at this pass: 241 commits ahead of `main`, 0 behind; merge base equals `main`.
- `main` unchanged.
- No Codespaces use in this pass; Codespaces is no longer an execution dependency for the active workflow.
- No local test execution, tool installation, APK/ELF materialization, binary execution, live network test, CI, Windows build, PR or merge.
- Existing user-reported SSH result remains 13 synthetic tests passed; it was not rerun here.

## Next parallel actions

1. Recover class definitions and payload provenance across all APK splits once binary bytes are available through a supported local attachment/download route.
2. Hash-match each standalone native binary against exact ZIP members before deeper ELF/Go analysis.
3. Resolve the missing dispatch layer before assigning Trojan/VMess/VLESS/Shadowsocks/UDPQ worker semantics.
4. Keep improving bounded parsers and process lifecycle tests without claiming runtime behavior.
5. Continue SSH standards-level parser work only where the APNA contract or authorized capture supplies evidence.
6. Revisit Revula only after a separately reviewed dual-gate MCP allowlist/proxy exists.



### H. Split-set aggregate resource amplification — follow-up review

Additional files reviewed:
- `src/apnawin/services/apk_dex_set.py` — `2569f63bf2443b34aebf5d7a3e86a15dd555638d`
- `src/apnawin/services/apk_manifest.py` — `0b3c6de2781031cfbecf9fab368917fd45689237`
- `tests/test_apk_dex_set.py` — `19e59e696c7e329825d66ea3bb8e027883342e84`
- `tests/test_apk_manifest.py` — `4b5f28b3ec5c0c6c51178dae5db583a9f443e5f3`

Confirmed:
- Each manifest limits reported components and permissions to 512 and manifest tool output to 4 MiB.
- Each DEX invocation validates its own timeout (up to 30 seconds); its linkage scan has a 30-second per-APK shared deadline.
- The split-set accepts up to 64 APKs and enforces aggregate compressed APK, DEX and native-library byte limits before invoking Android tooling.

Follow-up implementation status:
1. **Aggregate split-set wall-clock deadline — implemented:** a 120-second monotonic deadline now spans all manifest and DEX analyzer subprocess calls. The remaining budget is propagated to each manifest and all DEX commands; exhaustion fails closed. See sections K and M below.
2. **Aggregate VPN-service cardinality — implemented:** a 512-unique-service cap is checked before native ELF or DEX inspection. See section K.
3. **Public timeout validation — implemented:** invalid values are rejected before filesystem inventory work.

These were code-derived resource-amplification findings, not observed crashes or proof of an exploitable denial of service. Regression tests have been authored but not executed. The aggregate deadline does not cancel APK inventory or native ELF parsing; those phases remain constrained by byte/count bounds.



### K. Split-set service-cardinality guard — 2026-11-29

- Added a public-boundary timeout validator to inspect_apk_dex_set; invalid, non-finite, boolean, non-positive, and over-30-second values now fail before filesystem inventory work.
- Added a 512-entry aggregate VPN-service cap after all manifests are read and before native ELF or DEX inspection. This prevents the union across multiple individually bounded manifests from being multiplied into every split's DEX result rows.
- Added regression tests using two manifests with 300 services each, asserting rejection before native/DEX inspection, plus invalid timeout parameter cases.
- Tests are authored but not executed. This closes the service-cardinality candidate only; the aggregate split-set wall-clock deadline remains open. The cap is a defensive analysis limit, not a claim about Android's maximum valid service count.

### I. Manifest XML boundary

The manifest parser caps UTF-8 input at 4 MiB, rejects DTD/entity declarations, validates package/component names, and limits permissions/components to 512 per APK. No direct XML parser bypass was established from the reviewed source. The new aggregate issue above arises only when individually bounded manifests are combined across many splits.


### J. Go pclntab CLI input-read correction

A concrete resource-boundary issue was found in `tools/recover_go_pclntab.py`: the parser rejected inputs larger than 64 MiB, but the CLI used `Path.read_bytes()` before reaching that check, so the entire file was allocated first.

Correction committed on the research branch:
- Added `read_elf_file()`, which reads at most `_MAX_ELF_BYTES + 1` bytes and rejects the sentinel overflow.
- Routed the CLI through the bounded reader before calling the existing in-memory parser.
- Added boundary tests for exactly-at-limit acceptance and over-limit rejection, with a reduced test limit.

Verification status: source and tests were written through GitHub; tests were **not executed** in this session. The in-memory `recover_go_pclntab(bytes, ...)` API retains its existing size validation. No ELF was materialized or executed.


### L. Go pclntab ELF parser resource bounds — 2026-11-29

A follow-up source audit found that the 64 MiB ELF input cap and one-million function cap did not bound all CPU amplification paths in the zero-textStart symbol-anchor fallback. An ELF can contain many PT_LOAD segments or many symbol-table sections, and the parser previously revisited every declared symbol entry without an aggregate counter.

Hardening added:
- Maximum 128 file-backed PT_LOAD segments.
- Maximum 16 symbol tables and 1,000,000 aggregate symbol entries across all tables.
- Maximum 250,000 retained defined function symbols and 4 KiB per ELF function-symbol name.
- Reduced recovered Go function count from 1,000,000 to 250,000. The observed APNA Xray binary has approximately 39,856 function names, so this retains substantial headroom for the known target while bounding report construction.
- Added regression tests for function count, PT_LOAD count, symbol-table count, and aggregate symbol-entry count.

These are parser resource bounds, not a change to Go format interpretation. Tests are authored but not executed; no ELF bytes were loaded or executed in this session.


### M. Split-set aggregate tool deadline — 2026-11-29

- Added a 120-second monotonic deadline for the complete external-tool phase of one APK split-set inspection.
- Each manifest call receives the remaining budget (still capped by the caller's per-invocation timeout). The same absolute deadline is passed into every DEX inspection.
- DEX inspection now applies the remaining aggregate budget to dex-list, class-list, linkage-class and reference commands. If the aggregate deadline expires, the split-set fails closed rather than returning a success-shaped partial result.
- Added fake-clock regression tests for remaining-budget propagation, stopping before the next manifest, and DEX command budgets. Tests are authored but not executed.
- The deadline covers Android analyzer subprocess work, not the preceding bounded APK inventory or native ELF parsing; those remain constrained by their byte/count limits rather than a wall-clock cancellation mechanism.


### N. Xray share-link implementation claim correction — 2026-11-29

A source-tree audit found a documentation/source mismatch:
- The current branch contains a JSON Xray TUN config import action in app.py and a DPAPI-backed XrayConfigStore.
- The UI test exercises importing a complete JSON config and verifies encryption/Connect gating.
- The repository's Python source tree contains no VLESS/VMess/Trojan/Shadowsocks/Hysteria2 share-link parser, URI-to-outbound converter, or corresponding protocol URI tests. The reviewed Xray process module supervises Xray; it does not parse share links.
- Therefore the earlier docs/xray-share-link-import.md claim that those URI schemes were implemented was incorrect. The document has been corrected to describe the actual JSON-config import and list share-link conversion as unimplemented.
- This is a repository-source finding, not a claim about code outside this branch or the upstream Android APK. No protocol implementation was added in this pass.


### O. Decrypted catalog summary JSON hardening — 2026-11-29

- The summary-only catalog path now rejects duplicate object keys and non-standard JSON constants (NaN, Infinity, -Infinity) rather than accepting Python json decoder extensions or silently keeping the last duplicate value.
- Added a lexical nesting-depth guard (default maximum 64) before json.loads, complementing the existing 12 MiB plaintext cap and RecursionError handling.
- Added regression tests for duplicate keys, non-standard constants, and the configured depth limit. Tests are authored but not executed.
- The optional private JSON output mode still preserves the original decrypted bytes; this strict parsing applies to the summary/validation path before any output is written.


### P. Go ELF symbol-name scan complexity — 2026-11-29

- A second-order review of the 4 KiB symbol-name limit found that calling bytes.find independently for every function symbol could still rescan the same suffix many times.
- Symbol candidates are now collected under the 250,000 cap, sorted by string-table offset, and resolved while advancing the previous NUL boundary. This bounds aggregate string-table scanning instead of multiplying a 4 KiB search by every symbol.
- Invalid UTF-8 symbol names are skipped; overlong or unterminated names fail closed. The existing 4 KiB per-name limit remains.
- No dedicated runtime benchmark or test execution was performed; existing symbol-anchor fixtures plus the new size-limit regression test are intended to cover correctness.


### Q. Follow-up correctness review — 2026-11-29

- Corrected the Go ELF symbol-name terminator search: the zero-textStart symbol-anchor path now searches for an actual NUL byte rather than the two literal characters backslash and zero. This defect prevented valid ELF function names from being resolved in that fallback path.
- Strengthened the zero-textStart fixture to assert that `main.main` is actually recovered from the ELF function-symbol table before the pclntab anchor is accepted.
- Corrected DEX deadline validation order: malformed/unrepresentable aggregate deadlines are rejected before Android Analyzer executable lookup. The existing regression explicitly asserts that tool lookup is not attempted.
- Static source verification confirms both corrections are present. **Tests remain unexecuted**; no ELF/APK binary was analyzed or executed in this pass.
- The split-set deadline still intentionally covers manifest and DEX analyzer subprocess calls only; bounded ZIP inventory and native ELF parsing remain outside that wall-clock deadline. No claim of full-operation wall-clock cancellation is made.


### R. APK input symlink hardening — 2026-12-01

- A follow-up audit found that `Path.is_file()` and the APK inventory's post-open `fstat()` could accept a symlink whose target was a regular file. This meant a caller could supply an APK path that resolved outside the intended input set.
- `apk_inventory.inspect_apk` now rejects leaf symlinks before opening and uses `os.open` with `O_NOFOLLOW` where the host provides it. It continues to hash and parse the same opened file descriptor.
- `apk_dex_set.inspect_apk_dex_set` now rejects symlinked split inputs during its preflight.
- `apk_elf.inspect_apk_native_libraries` independently applies the same leaf-symlink check and no-follow open, so direct callers do not bypass the guard.
- Regression tests were added for inventory, split-set, and native ELF entry points. The existing single-open inventory test was adapted to observe `os.open`.
- Tests remain unexecuted in this environment. On platforms without `O_NOFOLLOW`, the explicit leaf-symlink precheck remains, but cannot provide the same atomic no-follow guarantee against a concurrent path swap.


### S. APK Analyzer symlink input hardening — 2026-12-01

- The earlier symlink pass covered inventory, split-set and native ELF entry points, but a second direct-entry review found apk_dex.inspect_apk_dex and apk_manifest.inspect_apk_manifest still relied on Path.is_file(), which follows leaf symlinks.
- Both public entry points now reject a leaf symlink before resolving the APK path or starting apkanalyzer.
- Added regression tests asserting rejection occurs before executable lookup.
- This is a preflight path check for external apkanalyzer invocation. Unlike the in-process ZIP readers that use O_NOFOLLOW where available, it does not eliminate a concurrent symlink-swap race between preflight and subprocess open. A future stronger design would need descriptor-based handoff supported by the subprocess runner and target platforms.
- Tests remain unexecuted.


### T. Manifest XML structural bounds — 2026-12-01

- Static parser review found that manifest output was byte-capped and rejected DTD/entity declarations, but did not bound XML nesting depth or total element count before constructing the ElementTree.
- Added a streaming preflight pass capped at 64 nested elements and 10,000 total elements. Completed nodes are cleared during this pass; the allowlisted metadata parser then builds its bounded tree.
- Parser errors and recursion failures are normalized to a safe ValueError. Regression tests cover depth and element-count limits.
- Tests remain unexecuted.


### U. APK Analyzer descendant-process timeout hardening — 2026-12-01

- The bounded output runner previously waited indefinitely for reader threads after the direct process exited. A spawned descendant could inherit stdout/stderr and keep the pipe open, bypassing the nominal timeout.
- The runner now creates a separate POSIX session / process group and kills that group on timeout, output overflow, or a reader that exceeds the shared deadline. Windows launches use a new process group and attempt CTRL_BREAK_EVENT before falling back to killing the direct process.
- The pipe-drain phase now shares the original invocation deadline instead of using an unbounded join.
- Added POSIX regression tests for a child holding inherited pipes after its parent exits and for a parent/child tree that exceeds timeout.
- Tests remain unexecuted. Windows process-tree termination remains best-effort because console control events depend on process attachment and target behavior.

- Windows follow-up: the CTRL_BREAK_EVENT path now waits at most 0.5 seconds before falling back to direct-process termination, and stuck pipe-reader joins are capped. Descendant termination remains best-effort on Windows; POSIX process-group termination is the fully covered path.


### V. Native APK inventory/extraction no-follow opens — 2026-12-01

- A second input-path review found that the standalone native inventory and extraction tools rejected symlinks during preflight but reopened APKs by pathname with ZipFile. A leaf symlink swap between validation and archive open could therefore redirect the read.
- Added a shared descriptor-based APK opener: reject leaf symlinks, use O_NOFOLLOW where available, require a regular file, cap APK size at 2 GiB, and compare device/inode/size/mtime/ctime before and after archive processing.
- Both native inventory and extraction now pass the same opened descriptor to ZipFile rather than reopening the path directly. Extraction still re-verifies every member's size and SHA-256 against the inventory.
- Added a regression test that hides the initial symlink preflight and verifies O_NOFOLLOW still blocks the subsequent open. Test not run.
- On hosts without O_NOFOLLOW, the explicit pre-open check remains but cannot eliminate a concurrent leaf-symlink swap race.


### W. Special-file APK input handling — 2026-12-01

- Direct APK inventory and native ELF inspection used O_NOFOLLOW but could still block while opening a FIFO supplied as an APK path, because the open was blocking and regular-file validation happened only after open.
- Added O_NONBLOCK where supported, followed by fstat regular-file checks. Native ELF inspection also caps APK file size at 2 GiB and verifies the opened file's device/inode/size/mtime/ctime snapshot after archive processing. The shared standalone native-tool opener now also uses O_NONBLOCK.
- Added FIFO rejection tests for APK inventory and native ELF inspection. Tests not run.


- Timeout-path follow-up: the direct-process timeout handler also used unbounded reader-thread joins after killing the analyzer process group. Those joins are now capped at one second; daemonized readers cannot keep the caller blocked if a descendant deliberately created a new session and retained the pipes. Added a POSIX regression test that cleans up an escaped child after verifying the timeout returns within a bound. Test not run.


### X. Native fingerprint input descriptor hardening — 2026-12-01

- The fingerprint analyzer checked manifest/library paths for symlinks and regular-file status, but later reopened them by pathname. A symlink swap or FIFO substitution between those checks and open could redirect the read or block the analyzer.
- Both manifest and extracted library reads now use a bounded descriptor helper with O_NOFOLLOW and O_NONBLOCK where available, fstat regular-file checks, a sentinel read, and before/after device/inode/size/mtime/ctime consistency checks.
- Added tests for symlinked manifests, symlinked library members, and FIFO library members. Tests not run.
- On platforms without O_NOFOLLOW, the pre-open symlink check remains but cannot provide the same atomic race protection.


- Further timeout audit: the post-parent-exit pipe-drain branch still used an unbounded POSIX reader join after attempting to kill the original process group. A deliberately escaped child can survive that group kill while retaining the pipe. All reader joins in this branch are now capped at one second, and a regression test covers the parent-exited/escaped-child case. Test not run.

- Regression coverage follow-up: added tests that hide the initial Path.is_symlink() result and verify O_NOFOLLOW still rejects symlinked fingerprint manifests and library files; also covered FIFO APK input in the standalone native inventory and symlink output-directory rejection in extraction. Tests not run.

### Y. Go pclntab function-record ordering validation — 2026-12-01

- A parser review found that functab PC-entry offsets were required to increase, but the associated _func record offsets were only checked against the start of the record area. Duplicate or backward function-record offsets could therefore cause two PC entries to reuse the same metadata record.
- The parser now requires function-record offsets to increase strictly alongside PC-entry offsets. Added a fixture regression that redirects the second entry to the first record and expects rejection.
- This is a structural consistency check, not new evidence about the target APK's Go runtime. Test not run.

### Z. Shared local-store read hardening — 2026-12-01

- A cross-module audit found three local JSON stores that performed bounded reads but opened their path directly: profile metadata, the normalized remote-catalog cache, and the encrypted Xray configuration store.
- Added storage/_safe_file.py with one bounded descriptor reader: preflight leaf-symlink rejection, O_NOFOLLOW/O_NONBLOCK where supported, fstat regular-file enforcement, limit-plus-one reads, and before/after device/inode/size/mtime/ctime checks.
- Routed all three stores through the helper. Missing-file semantics are preserved: profile loading still raises FileNotFoundError, remote-catalog loading still returns None, and Xray config lookup still treats a missing store as empty.
- Added integrated symlink/FIFO tests for all three stores and helper tests for bounded reads, oversize rejection, missing-file semantics, symlink-swap resistance, and nonblocking FIFO rejection.
- Tests are authored but not executed. On platforms without O_NOFOLLOW, pre-open symlink checks remain but cannot guarantee atomic no-follow behavior against a concurrent leaf-path swap.

### AA. Xray JSON parser depth and config-file hardening — 2026-12-01

- The Xray runner and encrypted config importer both parsed up to 16 MiB of JSON without a lexical nesting-depth limit. Deeply nested input could escape normal validation through RecursionError.
- Added a quote/escape-aware lexical nesting preflight with a 64-container limit. Both direct runner config reads and imported Xray config validation apply it before json.loads; RecursionError is also normalized to a controlled validation error.
- The runner now reads its config through the shared bounded no-follow/nonblocking regular-file helper rather than reopening the path directly.
- Added tests for excessive nesting in both entry points and symlink/FIFO config-file inputs. Tests not run.

- Follow-up to AA: the same deep-nesting review found unbounded JSON recursion in profile metadata and the encrypted Xray store index. Both now apply a quote/escape-aware 32-level lexical preflight and normalize RecursionError. Added regression tests for deeply nested profile documents and encrypted-store indexes; not run.


### AB. Repository artifact inventory clarification — 2026-12-01

A fresh GitHub directory listing of `APNA-APKs/` confirms that the branch contains these APK containers: `base.apk` (20,419,648 bytes), `split_config.arm64_v8a.apk` (22,193,156 bytes), `split_config.de.apk` (33,177 bytes), `split_config.en.apk` (57,753 bytes), `split_config.fa.apk` (37,273 bytes), and `split_config.xxhdpi.apk` (162,872 bytes). The same directory also contains loose native artifacts including `libudpqtwo.so`, `libsalamander.so`, `libputils.so`, `libpdnsd.so`, `libtun2socks.so`, `libbxdtcxfzx.so`, and `libtoolChecker.so`.

This is repository metadata only. The GitHub listing does **not** establish that the loose native artifacts are byte-identical to members inside any APK/split, nor that the ARM64 split defines the previously missing DEX service classes. The binary file-content fetch returned empty content in this environment, so no fresh ZIP-member inventory, SHA-256 comparison, or DEX extraction was performed in this pass. The existing bounded local inventory/extraction tools remain the correct next step when the actual APK bytes are available to a local runtime.


### AC. DEX wide-register overwrite invalidation — 2026-12-01

Static review found a stale-fact edge case not covered by the earlier single-register overwrite handling: DEX wide values occupy a register pair. A write to the low register can also overwrite a previously tracked String or String[] fact in the adjacent high register. The linkage scanner now recognizes the bounded set of wide-result/write forms it can safely identify (wide moves/results/constants, wide array/field gets, long/double arithmetic and conversions) and invalidates both destination registers. This prevents a later `System.load` or process-launch call from inheriting stale evidence from the upper half of a wide pair.

Regression tests were added for `const-wide`, `move-wide`, `add-long/2addr`, `move-result-wide`, and an aliased String[] stored in the upper half. Tests are authored but have **not** been executed. The scanner remains a conservative linear smali analyzer, not a complete DEX verifier or control-flow/data-flow engine.


### AD. Native ELF archive-member identity hardening — 2026-12-01

- A direct-entry-point review found that native ELF inspection trusted the caller-supplied ABI/library path and reopened ZIP members by name without independently rejecting duplicate archive names. Although the normal APK inventory path rejects duplicates, callers could invoke ELF inspection with a separate or changed APK and an externally supplied inventory, making member selection ambiguous.
- Native inspection now caps ZIP directory entries, rejects duplicate member names, validates ABI/library path components, checks that the exact member is a regular non-symlink file with the expected uncompressed size, and opens the resolved ZipInfo object rather than performing a second name lookup.
- Added regression coverage for duplicate ZIP members and unsafe inventory path components. Tests are authored but not executed.


### AE. Standalone native inventory special-file parity — 2026-12-01

- Cross-tool review found that apk_elf.inspect_apk_native_libraries rejected ZIP entries whose Unix mode represented a FIFO/device/socket, while the standalone inventory tool rejected symlinks but could still inventory those non-regular member types as if they were ordinary libraries.
- The standalone inventory now accepts only unspecified ZIP file type or regular-file type, matching the ELF inspection boundary. Added a FIFO ZIP-member regression test.
- Test is authored but has not been executed.


### AF. APK-wide ZIP special-file metadata rejection — 2026-12-01

- The general APK inventory validator already rejected symbolic links but did not reject ZIP entries marked as FIFO/device/socket in Unix external attributes. Such entries are not valid ordinary APK files and could be inconsistently classified by downstream tools.
- The validator now permits only unspecified, regular-file, or directory ZIP member types; symbolic links retain their specific error. Added a FIFO metadata regression test.
- Test is authored but has not been executed.


### AG. DEX wide-write matcher regression expansion — 2026-12-01

- Expanded the existing stale-register-fact regression parameterization to cover supported wide destination families: const-wide encodings, move-wide encodings, move-result-wide, wide array/instance/static loads, long/double arithmetic including /2addr forms, unary long/double operations, and conversions producing long/double values.
- These are authored regression cases only; the project test suite has not been run.


### AH. Smali comment-safe linkage parsing — 2026-12-01

- The DEX linkage scanner now removes `#` comments before interpreting instructions, while preserving `#` characters inside quoted string literals and honoring escaped quotes.
- Added a regression covering full-line and inline comment decoys alongside a real `System.load` path containing a literal hash character. The regression is authored but has not been run with pytest.


### AI. Native extraction rollback ownership — 2026-12-01

- Static review found that extraction failure cleanup recursively removed every child of the caller-provided output directory. Although the directory had to be empty at startup, another process could create an unrelated file during extraction and have it deleted by rollback.
- Rollback now tracks only files and directories created by the current invocation, unlinks those files, and removes only its own directories when empty. It no longer recursively deletes unowned output content.
- Rollback records the device/inode identity of each created file and directory and removes a path only if that identity still matches, avoiding deletion of a replacement file or directory at the same path.
- Added a regression that injects a second-member extraction failure while creating an unrelated output file; both the unrelated file and a replacement object at the first member's path must survive. Test authored, not executed.


### AJ. Go ELF virtual-address range overflow — 2026-12-01

- The Go pclntab ELF reader validated PT_LOAD file offsets and file sizes but did not reject a virtual-address range whose p_vaddr + p_memsz exceeded the 64-bit ELF address space. Python integer arithmetic would not wrap, but such a segment is structurally invalid and could create non-representable mapping bounds.
- Added an explicit address-space bound before retaining PT_LOAD mappings, with a regression using a near-maximum virtual address. Test authored, not run.


### AK. Go ELF CLI input descriptor hardening — 2026-12-01

- The Go pclntab CLI bounded the number of bytes read but used `Path.open`, which followed leaf symlinks and could block indefinitely when given a FIFO or other special file.
- The CLI now opens with no-follow/nonblocking flags where available, requires a regular file, enforces the size cap before reading, and verifies the opened file's device/inode/size/timestamps before and after the bounded read.
- Added symlink and FIFO regression tests. Tests authored, not run; platforms without `O_NOFOLLOW` retain the documented pre-open symlink-check race limitation.


### AL. Standard proxy share-link import — 2026-12-01

- Added parsers for VLESS, AEAD-era VMess, Trojan and Shadowsocks URIs, including VLESS REALITY, TLS, WebSocket, gRPC and XHTTP fields, VMess Base64 JSON, SIP002/legacy Shadowsocks forms, and duplicate-query/unsupported transport rejection.
- Added Xray-core v26.11.9 outbound generation using its simplified address/port/id/password/method schema, and wrapped each imported node in the project's dual-stack Wintun TUN configuration with a proxy routing rule.
- The UI can import one share URI, create a corresponding XRAY profile, and save the complete config through the existing DPAPI-encrypted Xray config store. Profile metadata contains only name, protocol, host and port.
- Added parser/conversion tests for all four protocols and UI import coverage. Tests and Xray runtime validation have not been executed in this session; no endpoint success is claimed.
