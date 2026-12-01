# Session handoff

## Current repository state

The native Windows application shell, profile management, Xray process runner, Windows Job Object supervision, remote catalog schema/cache, refresh coordinator, bounded HTTPS transport and privacy-conscious APK inventory are implemented. Android APK inspection is static metadata analysis only; native Android `.so` files are not treated as Windows DLLs.

The Connect button remains intentionally disabled because a verified Windows tunnel/TUN integration and authorized end-to-end server configuration are not available.

## Latest CI verification

Workflow [43714910902](https://github.com/meicamghe/ApnaWin/actions/runs/43714910902) passed on commit `b1012d9d7725247f2409fff6fe6cf6b7c39ac756`: 619 tests passed (one warning from a duplicate ZIP-entry fixture); Windows x64 PyInstaller folder build, packaged executable smoke test and portable artifact upload all succeeded. Artifact ID: `14161764950`.

CI validates configured tests and packaging, not live VPN connectivity.

## Windows network transaction

- Wintun is the leading Layer-3 adapter candidate, pending pinned-binary architecture/hash/signature/license verification and clean-machine testing.
- The privileged helper, packet-forwarding integration and production route/DNS adapter do not exist yet.
- `windows_network_plan.py` validates immutable route/DNS intent without OS changes.
- `windows_network_journal.py` provides a bounded versioned journal model and atomic snapshot persistence.
- `windows_network_transaction.py` provides injected-adapter orchestration, before-snapshot preconditions, reverse compare-before-restore compensation and startup reconciliation of persisted journal phases. It does not call Windows APIs.
- `windows-privileged-helper-security.md` specifies the unprivileged desktop / narrow local helper boundary and Windows API mapping.
- The journal directory still needs a restrictive Windows ACL before privileged integration; process-wide single-writer ownership is also required.

## Remote configuration

Available evidence has not established a verified APNA endpoint, authentication scheme, signature format or upstream response schema. Do not invent any of these. No credentials or endpoints are hard-coded.

## Latest engineering changes

- Connection lifecycle cleanup and validation semantics are hardened; a failed cleanup retains the active profile for retry.
- Windows route/DNS intent is validated as an immutable model.
- Journal persistence and conservative recovery orchestration are implemented behind a fakeable adapter interface.
- Connect remains disabled until a production Windows tunnel passes end-to-end route, DNS, leak, disconnect and crash-recovery acceptance tests.


## Latest engineering update

- Added a bounded FIFO packet handoff queue with packet-count, total-byte and per-packet limits; it copies packet data to immutable bytes, provides explicit backpressure/timeouts and supports graceful drain or discard on close. This remains disconnected from native Wintun.
- Hardened queue inputs to require contiguous one-dimensional buffers and finite non-negative timeout values.
- Network transaction executors in one process now share a re-entrant lock keyed by canonical journal path. Cross-process serialization still requires an OS-level mutex in the privileged helper.

- Normalized Wintun receive lease views to byte format (`B`) and added coverage for non-byte buffer exporters and invalid views.
- Documented the required service-owned Windows named mutex contract for cross-process serialization, including abandoned-mutex recovery and fail-closed timeout behavior. No named mutex implementation exists yet.

- Added `handoff_received_packet` to make receive-buffer copy-and-release ordering explicit: it never waits for queue capacity while holding a native lease and preserves both enqueue and release failures.

- Clarified receive handoff error semantics: a release failure after successful enqueue reports `enqueued=True`; callers retry only native release, avoiding duplicate queue insertion.

- Split non-blocking queue errors into `PacketQueueFull` for producer backpressure and `PacketQueueEmpty` for an empty consumer read.


## Connection-critical update — 2026-11-15

- Added explicit SDDL builders for the service-owned mutex and local named pipe. The client SID validator now requires a full account SID with a terminal RID; the SYSTEM SID is rejected through the distinct-identity rule.
- CI run 43721142816 passed: 756 tests, Windows x64 PyInstaller build, packaged-app smoke test and portable artifact upload. CI run 43721386311 also passed the experimental native Wintun FFI branch; that duplicate FFI was subsequently removed after the Xray-native TUN path was verified.
- A standalone Python Wintun ctypes adapter was prototyped, then identified as redundant and removed from the product path: Xray-core already owns Wintun, packet I/O, interface setup, routes, DNS and WFP for its native Windows TUN inbound. Do not maintain a second Wintun adapter.
- The critical path is now: pin and package compatible Xray/Wintun binaries; implement the Windows elevation strategy; obtain a real authorized APNA/Xray outbound configuration; run Xray's native TUN inbound with strict dual-stack routes, DNS and WFP filters; verify actual traffic, disconnect and crash recovery. Do not build a second Wintun packet engine or duplicate route/DNS stack.
- CI run 43721855278 passed: 782 tests, Windows x64 application build, packaged-app smoke test and portable artifact upload. No test or build in CI establishes a live VPN tunnel. Keep Connect disabled.


## Architecture correction — native Xray TUN

The upstream Xray-core TUN inbound has native Windows support. Its Windows implementation creates/reuses the Wintun adapter, owns packet I/O, configures interface addresses/MTU/routes/DNS, binds Xray's own outbound sockets to the physical interface, and can install WFP leak filters. Its graceful Close path flushes routes, IP addresses and DNS, closes WFP state, ends the Wintun session and closes the adapter. The standalone Python Wintun FFI experiment was removed as duplicate work.

The runner now accepts a strict TUN inbound and requires both IPv4/IPv6 default routes, one gateway prefix per family, DNS servers, `autoOutboundsInterface: "auto"`, and `autoSystemWfpBlockLeak: ["allexceptlan", "dns"]`. The additional `dns` filter is intentional: Xray's WFP implementation leaves LAN destinations open under `allexceptlan`; the explicit DNS filter also blocks DNS queries to local-LAN resolvers.

On Windows, Xray requires `wintun.dll` beside `xray.exe`. The build pipeline now pins Xray v26.11.9 and Wintun 0.14.1 archives and verifies their hashes/signature/version; the runtime manifest is not yet enforced at launch. Protected installation, elevation and startup recovery remain incomplete. Xray's dynamic WFP session is removed when the process dies, but route/address/DNS cleanup after forced termination must be verified rather than assumed.

Primary upstream references:
- https://xtls.github.io/en/config/inbounds/tun.html
- https://github.com/XTLS/Xray-core/blob/main/proxy/tun/tun_windows.go
- https://github.com/XTLS/Xray-core/blob/main/proxy/tun/tun_windows_wfp.go
- https://github.com/XTLS/Xray-core/blob/main/proxy/tun/handler.go


## Engine runtime package — verified

CI run 43722164563 passed the Windows runtime installation step: Xray-core v26.11.9 and Wintun 0.14.1 archives passed SHA-256 checks, PE x64 checks, Wintun Authenticode signer validation and Xray version validation. The portable artifact includes both runtime binaries, licenses and a generated runtime manifest. Artifact ID 14165260184 is 67,672,626 bytes and is not expired.


## Encrypted Xray configuration import

The profile UI now has an Xray JSON import action for XRAY profiles. Configs are structurally validated as strict full-tunnel TUN JSON and encrypted at rest using current-user Windows DPAPI with application-specific entropy. Profile rename/remove updates the encrypted config record; metadata export deliberately excludes secrets. The Connect button remains disabled because the UI still lacks the elevation supervisor, Xray config-test/start integration, real authorized APNA config source and live traffic acceptance tests. A Windows DPAPI round-trip integration test is included in CI.


## Encrypted Xray config import

The profile UI supports importing a complete Xray TUN JSON config for an XRAY profile. The config is validated and stored encrypted with current-user DPAPI; profile metadata exports omit credentials. Renames move the encrypted record, and profile deletion removes it. The UI deliberately leaves Connect disabled. The Windows elevation supervisor and end-to-end connection workflow remain outstanding.


## Windows UAC helper — implementation in progress

Added a fixed-path UAC helper design: parent-side ElevatedXrayProcess uses ShellExecuteExW(runas), ready/stop events, and a parent-process handle; the helper validates its Program Files location, decrypts the selected profile with current-user DPAPI, writes a temporary runtime config, starts the fixed Xray binary through XrayProcessRunner, and supervises it. The Windows build is being extended to package the helper with a requireAdministrator manifest and an installer that applies Program Files ACLs.

Important: the helper now requests graceful Xray shutdown through CTRL_BREAK_EVENT in a dedicated hidden console process group, with Job Object termination as fallback. A Windows native test covers signal delivery. It is not yet wired into the main window; route/DNS restoration, WFP leak tests and end-to-end Windows acceptance are still required. Keep Connect disabled.


## Desktop Xray supervisor wrapper

Added XrayTunnelSupervisor as the desktop-side lifecycle abstraction: XRAY-only, requires an encrypted profile config, blocks concurrent starts, delegates UAC launch to ElevatedXrayProcess, polls helper exit and signals the stop event on disconnect. Unit tests cover its start/poll/stop state. The main window is not wired to it yet; no Connected state is permitted until route, DNS, WFP leak and external connectivity checks pass.


## Latest verified Windows build (2026-11-15)

CI run 43724914682 completed successfully: 848 tests passed, one skipped, and the Windows build, elevated helper build, pinned Xray/Wintun runtime installation, packaged-app smoke test and artifact upload all succeeded. Artifact ApnaWin-Windows-x64: ID 14165469958, 75,925,661 bytes, not expired. Commit 6410a2cf5b0b651dd48519bcdca299f246e64143 includes the desktop-side XrayTunnelSupervisor wrapper. The latest commit adds read-only adapter/route/DNS diagnostics. Connect remains disabled; no APNA endpoint/auth format has been established, and live route/DNS/WFP/e2e acceptance is still pending.




### Independent revalidation — current `libxray.so` attachment

- Recomputed SHA-256 from the locally mounted file: `e796e24eece84ab28ab9e20710a8581fbcb1044c6720db5f9cfecc839f68b5`; it matches the dedicated Xray report and the parallel-audit report.
- Re-read Go build metadata with `go version -m`: Go 1.26.2, `github.com/xtls/xray-core/main`, `-buildmode=exe`, Android/ARM64, and module version `(devel)`.
- A second independent offline pclntab pass again recovered 39,856 function records and 2,574 file entries; 39,823 names are unique. The PIE header has `textStart=0`; ELF `.text` begins at VA `0x3860a0`, while the symbol-anchored Go text base is `0x386120`.
- The earlier checksum discrepancy was a reading/summary error, not a different binary. Do not retain any claim that two distinct Xray attachments were observed.
- Fixed the synthetic Go parser fixture so writing the 27-byte function-name string no longer replaces a 32-byte slice and shifts all later ELF offsets. The regression tests remain unexecuted; no CI was run.

### APK/native binary availability

- GitHub inventory confirms `APNA-APKs/base.apk`, `split_config.arm64_v8a.apk`, language/density splits, and root-level `libudpqtwo.so` and `libsalamander.so` are present in the repository.
- The GitHub text connector can enumerate these binary files and their sizes, but cannot materialize their bytes into this runtime. `apkanalyzer`, `jadx`, and `apktool` are not installed in the current runtime. The DEX split-set CLI therefore has not been run against the real APKs.
- The next binary-analysis path is to materialize the repository binaries through a supported binary download/attachment route, then hash-match native libraries to exact APK members before assigning provenance.

## Reverse-engineering handoff — 2026-11-28 (current)

### Active research branch

- Branch: `research/parallel-re-audit-20261128`
- Based on `main`; check the GitHub compare view for the live ahead/behind count.
- Research-only. Do not merge wholesale from `re/apk-native-extract`; only selectively ported DEX files were added.
- No new Windows build, CI dispatch, SSH work, or PR merge.

### Uploaded `libxray.so`

- SHA-256: `e796e24eece84ab28ab9e20710a8581fbcb1044c6720db5f9cfecc839f68b5`
- 32,740,552 bytes; Android ARM64; Go 1.26.2; `-buildmode=exe`; ELF ET_DYN with Android interpreter and entry point.
- 39,856 Go function names recovered offline from `.gopclntab`.
- CLI entry points recovered: `main.main`, `main.executeRun`, `main.getConfigFilePath`, `main.startXray`, `main.readConfDir`, `main/confloader.LoadConfig`.
- CLI help includes `run [-c config.json] [-confdir dir]`; config may come from flags, environment or STDIN.
- Xray code includes VLESS, VMess, Trojan, Shadowsocks, Hysteria, WireGuard and Android TUN paths. Compiled code is not proof of UI activation or live connectivity.
- No JNI exports were found in the dynamic symbol table. A new base-DEX trace confirms the Android Xray worker launches nativeLibraryDir/libxray.so run -c filesDir/xray.json; this does not yet hash-match the uploaded standalone binary to an APK member or prove Xray's own TUN-FD handoff. The Java tun2socks FD transfer is separately confirmed below.
- The uploaded file is not yet hash-matched to a specific member path inside `base.apk` or a split. Do not claim exact APK provenance until matched.

### DEX inspection implementation

- Ported `src/apnawin/services/apk_dex.py` with bounded process/native-loader callsite scanning.
- Added `src/apnawin/services/apk_dex_set.py` and `tools/inspect_apk_dex_set.py` to inspect a supplied base/split APK set, aggregate evidence, and join manifest VPN services to the APK where the class is defined.
- Tests added/ported: `tests/test_apk_dex.py`, `tests/test_apk_dex_set.py`. They have not been executed.
- The scanner remains bounded to 64 selected classes per APK. It is not an exhaustive class-name-independent DEX index.
- Example on a machine with Android SDK tools installed:
  `python tools/inspect_apk_dex_set.py APNA-APKs/base.apk APNA-APKs/split_config.arm64_v8a.apk APNA-APKs/split_config.de.apk APNA-APKs/split_config.en.apk APNA-APKs/split_config.fa.apk APNA-APKs/split_config.xxhdpi.apk`



### Go PIE text-base correction — 2026-11-28

- The previous parser's `textStart=0` fallback to the ELF `.text` section start was incorrect for this binary: `.text` begins at `0x3860a0` with the native `_start` stub, while Go text begins at `0x386120`.
- The Go ELF function symbol `main.main` at VA `0xeb86f0`, size 416, matches the pclntab PC range for `main.main` (PC offset `0xb325d0`, size 416), providing a symbol-anchored Go text base of `0x386120`.
- Updated the parser to derive zero-`textStart` bases only from a unique defined ELF function symbol whose name and size match a pclntab function record. If no unique anchor exists, it fails closed rather than guessing from `.text`.
- Updated synthetic tests to cover the non-Go entry stub, matching symbol anchor and missing-anchor failure. Tests have not been run.

### Xray startup/config call chain

Static AArch64 callsites confirm `main.executeRun` → `main.startXray` → `main.getConfigFilePath` → `main.readConfDir`. The Android-side base-DEX worker is now also traced: it writes filesDir/xray.json and starts nativeLibraryDir/libxray.so run -c <config>. This confirms the Java process/config handoff, but not binary hash provenance or successful runtime execution. Strings `xray.location.config` and `xray.location.confdir` are present, but their exact lookup precedence is not yet established.

### Go pclntab parser

- `tools/recover_go_pclntab.py` was corrected for Go functab offsets relative to `pcln` and PIE images whose `textStart=0`.
- The parser recovered all 39,856 function names from the uploaded Xray binary using an independent offline extraction pass.
- Synthetic regression tests were expanded but not run. No CI was dispatched.
- Do not assume parser compatibility with `libudpqtwo.so` until tested against that exact binary.

### Remaining priority order

1. Run the new Go parser and DEX split-set tests locally (no CI dispatch unless explicitly requested).
2. Obtain `base.apk` and all relevant split APKs in a locally accessible form, then run the DEX split-set inspector and trace `libxray.so` process/config/TUN handoff.
3. Match uploaded `libxray.so` SHA-256 to its exact APK member path/ABI, or record that it is an external extracted artifact.
4. Obtain direct copies of `libudpqtwo.so` and `libsalamander.so`; analyze each independently.
5. Implement the class-name-independent DEX callsite index; current 64-class candidate scan is only triage.

Keep static evidence, source integration, and runtime proof as separate statuses. Do not claim the VPN is operational from symbol recovery alone.


## Native library static audit — 2026-11-28 (additional pass)

A separate report was added at `docs/reverse-engineering/native-library-static-audit-2026-11-28.md`. It records direct static inspection of the repository's `libbxdtcxfzx.so`, `libpdnsd.so`, `libtun2socks.so`, `libtoolChecker.so` and `libdatastore_shared_counter.so` bytes returned by GitHub. Confirmed observations: BadVPN tun2socks 1.999.127 command surface; pdnsd DNS/cache/EDNS/TCP-UDP code; RootBeer JNI exports; AndroidX DataStore shared counter exports; and LIAPP-associated loader indicators in `libbxdtcxfzx.so`. Git blob SHA-1 values are recorded as object IDs, not SHA-256 hashes.

The current GitHub connector still does not return binary bytes for `base.apk`, `split_config.arm64_v8a.apk`, `libudpqtwo.so` or `libsalamander.so`. No fresh DEX run or Go pclntab analysis of those unavailable binaries is claimed. The bounded 64-class DEX scan and unexecuted tests remain as previously documented. No native binary was executed; no CI, Windows build, SSH change or merge was performed.


### Dynamic-symbol verification refinement

A later ELF `.dynsym`/dynamic-section cross-check refined the LIAPP note: `libbxdtcxfzx.so` exports `JNI_OnLoad`, imports `dlopen`/`dlsym`, and contains the printable name `libliapp.so`, but `libliapp.so` is not a `DT_NEEDED` dependency. The strings `prctl` and `waitpid` are not imports in the parsed dynamic symbol table. Treat this as evidence for a possible dynamic JNI loader, not proof of a loaded LIAPP module or anti-tamper behavior. The same symbol pass confirmed `main` and DNS worker exports in `libpdnsd.so`, and `main` plus SOCKS/UDP/DNS state symbols in `libtun2socks.so`.


### tun2socks command interface refinement

The static binary usage text confirms that `libtun2socks.so` accepts `--tunfd`/`--tunmtu`, requires local netif address/netmask and a SOCKS server address, and supports optional DNS/UDP gateway and SOCKS authentication arguments. This is the strongest current candidate interface for a VPNService TUN-FD handoff, but actual invocation by the APK is still unproven without DEX callsites/runtime evidence.


## Library-backed base.apk analysis — 2026-11-28

- Located and materialized the user's existing Library file `/base.apk`; no re-upload was needed. Size 20,419,648 bytes; SHA-256 `b1f650b168665b0728b1be0e25a0c722cd77ec873e1a1c7e2711a78aa1012a6d`.
- Package `com.apnatunnel.lite`, versionName `APNA`, versionCode 51. Manifest requires `base__abi` and `base__density` splits. The base APK itself contains no `.so` entries.
- Direct DEX parsing found 10,683 primary-DEX class definitions and confirmed `TunnelManagerHelper`, `Tunnel`, `TunnelVpnManager`, `Tun2Socks`, `Pdnsd`, and `org.uproxy.tun2socks.Tun2SocksJni`. The JNI wrapper declares `runTun2Socks` and `terminateTun2Socks`; Java `Tun2Socks.sendFd` is a concrete TUN descriptor handoff lead.
- Disassembled `TunnelManagerHelper.startXRay`: it constructs an Intent for `prince.open.vpn.service.XRayDNSService`, calls `TunnelUtils.restartRotate()`, an obfuscated static helper `Kw.r(Context,Intent)`, and `Context.startService`. This establishes a Java-side start path, not successful runtime startup.
- Decoded manifest declares `SalamanderService`, `XRayDNSService`, `SocksDNSService`, `PInjectorService`, `TunnelVpnService` (with `BIND_VPN_SERVICE`), and tethering `ProxyService`. Several service implementation class definitions are absent from base DEX and must be sought in the required ABI/density splits.
- `assets/janur.json` is 366,636 bytes of Base64 text; decoded payload is 274,976 bytes with ~7.9993 bits/byte entropy. It is not plaintext JSON; cipher/schema/purpose remain unknown.
- Full findings and exact caveats: `docs/reverse-engineering/base-apk-library-analysis-2026-11-28.md`. No APK execution, CI, Windows build, SSH work, merge, or main-branch change.


### Base APK DEX call-path refinement — 2026-11-28

- A second local DEX instruction pass traced Tunnel.startVpn through VpnService.Builder.addRoute/setSession/setConfigureIntent/establish; the method obtains a ParcelFileDescriptor and has configure-intent references for XRayDNSService, SalamanderService, and SocksDNSService.
- Tunnel.routeThroughTunnel starts Pdnsd and Tun2Socks workers. Tun2Socks.run constructs a libtun2socks.so command using the TUN FD, MTU/network arguments, a local socket path and --udpgw-transparent-dns, then executes it.
- Tun2Socks.sendFd passes the ParcelFileDescriptor through Android LocalSocket.setFileDescriptorsForSend, writes a byte and closes the socket. This establishes the Java-side FD handoff mechanism statically; native receive-side semantics and runtime success remain unverified.
- Pdnsd.run creates its config/cache and invokes libpdnsd.so. TunnelVpnManager.onStartCommand reads VPN settings, SOCKS endpoint and DNS resolver values; runTunnel invokes Tunnel.startTunneling.
- Library root inventory has base.apk but no exact-title ABI/density split or large native Go libraries. Native split inspection remains blocked on those missing Library entries; no user re-upload requested yet.
- Detailed report updated at docs/reverse-engineering/base-apk-library-analysis-2026-11-28.md.


### Base APK source identity verified

- Computed the Git blob SHA-1 locally over the Library-materialized base.apk bytes: 329a7f7482c54d008e31cc9b7a4858d68d4a719c.
- GitHub reports the same blob SHA-1 for main:APNA-APKs/base.apk. The Library APK analyzed in this pass is byte-for-byte identical to the repository's committed base.apk.


### DEX-wide loader/process callsite refinement — 2026-11-28

- A separate primary-classes.dex pass found manifest Application class com.liapp.x; attachBaseContext invokes an obfuscated initializer before Application.attachBaseContext. The same LIAPP namespace contains reflection over ClassLoader internals, fields/methods, lists and ZIP files, supporting a custom loading/runtime-patching layer; exact payload and policy remain unresolved.
- Five direct System.loadLibrary callsites exist in primary DEX: two explicitly load AndroidX datastore_shared_counter; three are inside obfuscated com.liapp.x methods and use the obfuscated com.liapp.k string helper. Two System.load callsites also occur in com.liapp.x. Native library names/paths are not plaintext and are not attributed yet.
- Direct Runtime.exec paths are confirmed in Pdnsd.run and Tun2Socks.run; the latter launches libtun2socks.so, reads child stdout/stderr, sends the ParcelFileDescriptor over LocalSocket, then waits for the child. VpnUtils has separate process find/kill helpers.
- The two ProcessBuilder.start callsites are now attributed by constructor/service linkage and recovered LSParanoid strings: Lz70 is the XRayDNSService worker launching libxray.so; LU10 is a SocksDNSService-related worker launching libudpqtwo.so. The latter's wire protocol remains unknown.
- Manifest-referenced XRayDNSService, SalamanderService and TunnelVpnService class definitions are still absent from the base DEX class-def table. Required splits/dynamic DEX loading remain the next dependency.
- Detailed appendix added to docs/reverse-engineering/base-apk-library-analysis-2026-11-28.md. Local lightweight DEX decoder is a targeted triage script, not yet committed or opcode-corpus validated; official scanner tests remain unexecuted.


### Library data inventory side track

- Rechecked the full recursive Library listing. /ApnaWin contains base.apk and Apna server list.txt but no exact-title ABI split or libudpqtwo.so/libsalamander.so. A 405,128-byte opaque Library item exists under a hash-like title but raw-byte materialization is denied; its format/content are unknown.
- Apna server list.txt is 32,750 Base64 characters and decodes to 24,561 bytes. Decoded Shannon entropy is 7.9928 bits/byte; printable ratio 0.3824; initial bytes 14a2cec160e8805b1a781d6ede7f07ed. Treat as opaque high-entropy data (cipher/compression/custom envelope unresolved); do not claim encryption or store the payload in Git.


### Exact LIAPP bootstrap native linkage — 2026-11-28

- Confirmed exact DEX-to-native mapping: in manifest Application class com.liapp.x, method ۲۬٬֭ة(Context) loads string "bxdtcxfzx" at code-unit offset 0x316 and immediately calls System.loadLibrary at 0x318. attachBaseContext calls this initializer before Application.attachBaseContext. This directly links the app startup path to libbxdtcxfzx.so by Android naming convention; its JNI_OnLoad export is consistent with this.
- This does not prove that the separate embedded filename libliapp.so is loaded; it is not a DT_NEEDED dependency in libbxdtcxfzx.so.
- assets/.bxdtcxfzx.dex contains only one malformed/obfuscated Activity subclass and a one-instruction return-void method; it is a stub/placeholder, not evidence of a full second LIAPP implementation.
- Detailed exact offsets and caveats added to docs/reverse-engineering/base-apk-library-analysis-2026-11-28.md.

### DEX literal-table cross-check — 2026-11-28

- Scanned string-ID tables in all four DEX containers embedded in the Library-backed base APK. No literal `janur.json`/`janur` reference was found; the asset consumer is still unknown. It may be accessed through constructed paths or generic asset enumeration, so do not conclude it is unused.
- DEX string/type tables contain descriptors for `SalamanderService`, `XRayDNSService`, and `TunnelVpnService`, but their class definitions remain absent from the primary DEX.
- The raw DEX string-ID table contains no plaintext libudpqtwo, libsalamander, or libxray literal. After recovering the app's LSParanoid string table, direct DEX dataflow now confirms libxray.so and libudpqtwo.so launch paths; libsalamander.so remains unresolved.
- LIAPP asset/ZIP/ClassLoader callsite mapping and a validated disassembly of `com.liapp.k` remain active. The current lightweight decoder cannot support a precise decoder-algorithm claim.
- The required ABI split and `libudpqtwo.so`/`libsalamander.so` are still not present as materialized Library files; native service mapping remains blocked. No CI, Windows build, SSH changes, or merge.
### LIAPP string decoder and DEX patcher recovery — 2026-11-29

- Reconstructed `com.liapp.k`'s first string decoder at code-item `0xaf39ac`: reverse UTF-16 traversal, initial key `0x7c`, `out[i] = input[i] XOR key`, then `key = (key XOR i) AND 0x3f`. Verified against multiple plaintext constants including `pathList`, `dexElements`, `makeDexElements`, `makePathElements`, and `dexElementsSuppressedExceptions`.
- Confirmed ART-style DEX patching: `com.liapp.a`, `com.liapp.i`, and `com.liapp.n` reflect `pathList`/`dexElements`, call `makeDexElements` or `makePathElements`, merge suppressed exceptions and replace the element array.
- Confirmed legacy Dalvik patching in `com.liapp.v`: `path`, `mDexs`, `mZips`, `mFiles`, `mPaths`, ZIP input, `DexFile.loadDex`, `.dex` output and reflected field updates.
- `com.liapp.x` provides `getDeclaredField`/`getDeclaredMethod` and accessibility helpers, and orchestrates the `n`, `i`, `a`, and `v` patchers. Dynamic delivery of missing manifest services is now plausible but not proven until the actual payload/split is examined.
- `com.liapp.l` performs custom X509 trust validation, SAN/DN processing and SHA-256/MD5-based pin-related checks; exact pin source/policy unresolved. LIAPP also inspects `adb_enabled`, runs `getprop`, reads process UID and checks native loader/runtime strings; do not overstate as confirmed root detection.
- Full details and ciphertext/plaintext samples: `docs/reverse-engineering/liapp-string-decryption-classloader-trace-2026-11-29.md`.
- This was targeted static DEX decoding, not runtime execution or a fully validated general disassembler. The second caller-bound LIAPP string transform is now reconstructed: it derives a key from stackTrace[1] className+methodName, then applies a reverse XOR transform with rolling state 0x7c. No direct primary-DEX invoke callsite to that method was found, so active use remains unproven. The actual dynamically loaded service payload remains unresolved; XRayDNSService and SocksDNSService class definitions are absent from the base DEX class-def table even though their worker/service references are now mapped. See docs/reverse-engineering/liapp-string-decryption-classloader-trace-2026-11-29.md. No CI, Windows build, SSH changes, or merge.
### LIAPP startup-gate refinement — 2026-11-29

- In `com.liapp.x.۲۬٬֭ة(Context)`, direct DEX calls check `INTERNET` and `ACCESS_NETWORK_STATE`, call `Debug.isDebuggerConnected()`, and inspect app/package/runtime metadata before/around native bootstrap.
- A separate LIAPP method reads `Settings.Global` key `adb_enabled`; another builds and executes `getprop` via `Runtime.exec`.
- Five independent decoder fixtures pass locally for `pathList`, `dexElements`, `makeDexElements`, `makePathElements`, and `dexElementsSuppressedExceptions`.
- Treat these as confirmed debugger/ADB/environment inspection indicators, not proof of a complete root-detection policy. See `docs/reverse-engineering/liapp-string-decryption-classloader-trace-2026-11-29.md`.

### Xray / UDP process-launch trace — 2026-11-29

- Recovered the app's LSParanoid string table using the exact DeobfuscatorHelper/RandomHelper algorithm: 6 chunks (five 8191-character chunks plus one 6261-character chunk), 695 decoder callsites and 287 unique plaintext strings.
- Whole-primary-DEX static scan traversed 49,498 defined methods (46,106 with code items) with zero instruction-walk errors. This was a focused local parser, not a committed general DEX disassembler; production scanner tests remain unexecuted.
- Lz70 is a Thread worker whose constructor accepts XRayDNSService. Its run() reads ApplicationInfo.nativeLibraryDir, creates libxray.so, writes filesDir/xray.json with PrintWriter, and starts ProcessBuilder([libxray.so, run, -c, xray.json]). A caller in Lk8.b() invokes its constructor. Decoded config templates prove VLESS (TCP+REALITY, TCP+TLS, WS+TLS, XHTTP with/without TLS), VMess (WS with/without TLS), and Shadowsocks (TCP) families in this worker. No Trojan/Hysteria template was found in the recovered primary-DEX strings; this bounded negative result does not exclude other payloads/splits/native code.
- LU10 is a Thread worker launched by a SocksDNSService-related setup path. It creates nativeLibraryDir/libudpqtwo.so, writes filesDir/config.json, and starts ProcessBuilder([libudpqtwo.so, client, --config, config.json]). Its JSON contains server, validate, confuse, rx, tx, retry, retry_interval, socks5.listen, recv_window_conn, recv_window, and report. The wire protocol is unresolved until libudpqtwo.so is available.
- Both worker config writers use PrintWriter(File), println, flush, and close. Exact paths, commands, worker code-item offsets, and limitations are in docs/reverse-engineering/xray-and-udp-engine-launch-trace-2026-11-29.md.
- The app's XRayDNSService and SocksDNSService class definitions remain absent from the primary DEX class-def table; LIAPP dynamic loading is a plausible delivery mechanism, not proof of the actual payload location.
- No native binary was executed; no CI, Windows build, SSH changes, merge, or main-branch modification.


### Live updater catalog decryption and protocol taxonomy — 2026-11-29

- Recovered the app's updater crypto from primary DEX class LAn: Base64 decode via LvC0.J, UTF-8 key string stored in LAn.a, key zero-padded to 16 bytes, little-endian 32-bit words, XXTEA-shaped MX, and non-standard delta 0x9E5729B1. The standard XXTEA delta 0x9E3779B9 does not work. LAn.f validates the final plaintext length trailer.
- Independently decrypted the bundled assets/janur.json (catalog version 580, 44 free server records, 623 payload records, including six ocstrojanworker records and 11 ocsudp records) and the live updater resource /updater/6aa1acd5d8b2b25e6884eae4483e57 (405,600 Base64 characters -> 304,200 ciphertext bytes -> 304,196 plaintext JSON bytes; plaintext SHA-256 6b40e4ee1a70489e4d6b52d019a9976deb680ab59158103fe6fdf278c44d87e0).
- Live catalog version 870 contains 50 free servers, zero premium/VIP/private servers, and 646 payload records. Categories: ocsnormal 289, ocsws 180, ocscf 114, ocszafar 25, ocsudp 16, ocsshadow 6, ocsxray 5, ocsv2ray 4, ocstrojanworker 3, ocslatin 2, ocsfb 1, ocshttp 1. Full method breakdown and schema are in docs/reverse-engineering/updater-catalog-crypto-and-protocol-taxonomy-2026-11-29.md.
- Important correction: the earlier statement “no Trojan template in the primary DEX” remains true only for the recovered DEX string templates; it does not imply no Trojan-related support in the live catalog. The current catalog has three records categorized ocstrojanworker. This is category evidence, not yet proof of wire protocol or runtime worker behavior.
- The current catalog has 16 ocsudp records, six ocsshadow records, five ocsxray records, and four ocsv2ray records. These categories align with the separate app selectors and worker traces but still require callsite-to-runtime confirmation.
- Added tools/decrypt_apnawin_catalog.py (summary-only by default; optional decrypted JSON output is owner-only mode 0600) and tests/test_catalog_crypto.py. Tests cover round-trip, Base64 whitespace, credential-redacted summary, wrong-key rejection and malformed input. The local prototype passed the same cases; repository pytest has not yet been run.
- No decrypted catalog, server host, credential, certificate or raw payload was committed. No SSH changes, Windows build, CI run, merge, or main-branch modification.


### Hidden app classes and Salamander lifecycle — 2026-11-29

- Primary DEX class-def cross-check found referenced but undefined app-owned types: OpenVPNClient (29 method IDs), SalamanderService (7), SocksDNSService (4), XRayDNSService (4), TunnelVpnService (2), PUtils (4), plus IPHunterActivity, VPNShareActivity, tethering ProxyService and an activity helper. OpenVPNClient has many direct callsites from primary-DEX UI/worker classes but no class definition in the inspected primary DEX.
- Tunnel.startVpn (code item 0xc14c0c) contains separate VpnService.Builder.setConfigureIntent paths using PendingIntents from XRayDNSService.b(Context), SalamanderService.c(Context), and SocksDNSService.b(Context). A setConfigureIntent call is a notification/configuration hook, not proof of service start. Builder.establish is also present in the Xray-associated region.
- LwS.run performs SalamanderService.f/a/i lifecycle calls, destroys a Process, invokes VpnUtils.killProcess(File), unregisters receiver/network callbacks, removes status listeners, updates status, and stops foreground/self. LxS is a BroadcastReceiver that calls SalamanderService.i on matching actions. LJv.onLine also calls SalamanderService.h/i/a and updates app status/preferences.
- These are direct static lifecycle/process-cleanup references, not proof of Salamander's exact worker binary or protocol. The LIAPP dynamic loader is a plausible source for the missing class definitions, but the exact payload archive/location is unresolved.
- Full evidence and offsets: docs/reverse-engineering/base-apk-library-analysis-2026-11-28.md. No SSH changes, Windows build, CI, merge, or main-branch modification.


### Catalog consumer and visible selector mapping — 2026-11-29

- Lbh.run handles updater JSON and persists janur.json; LY1.onClick deletes Payloads entries and re-encrypts the file; LcL.onClick appends custom tweak records.
- Explicit custom-tweak mappings in LcL.onClick: Direct/HTTP/SSL/SSL Proxy -> ocsws with methods direct/http/ssl/http; UDPQ -> ocsudp/udp; ShadowSocks -> ocsshadow/direct.
- LJK.onItemClick reads a selected catalog object and Networks_Mode, then delegates to missing OpenVPNClient.P(JSONArray,String) and OpenVPNClient.X(). This class has no primary-DEX class definition despite 29 method-ID references. Thus dispatch for ocsxray/ocsv2ray/ocstrojanworker remains inside missing code/payload.
- Details: docs/reverse-engineering/updater-catalog-crypto-and-protocol-taxonomy-2026-11-29.md.


## Parallel protocol work (2026-11-29)

- SSH reactivated; plan: [SSH reactivation](reverse-engineering/ssh-reactivation-plan-2026-11-29.md).
- Added `src/apnawin/services/ssh_protocol.py`: bounded SSH identification and SSH_MSG_KEXINIT payload parsers. Directional algorithm lists are preserved; no algorithm aliasing, negotiation, authentication, or live transport.
- Added `tests/test_ssh_protocol.py`. Tests are authored but were **not executed** in this session.
- Extended `ssh_protocol.py` with bounded parsing of one complete **unencrypted** SSH binary packet (pre-NEWKEYS): length, minimum padding, payload, exact framing, block alignment, and 256 KiB cap. This is not encrypted transport support and does not validate a MAC.
- Added synthetic tests for valid framing, truncation/trailing bytes, malformed lengths/padding, block alignment, and type checks. They have **not** been executed.
- The SSH plan now reflects the actual parser/profile state; the previous plan's claim that no SSH module or SSH profile enum existed was stale.
- SSH still requires authorized real packet-level KEXINIT evidence, recovery of APNA's exact SSH mode, and a verified engine contract. No downgrade or verification bypass.
- REA 6.10.1 was installed in the user's Codespaces workspace (not in this ChatGPT runtime). The user was asked to run `rea doctor --json`, `rea capabilities --json`, and command-specific help checks; those outputs are still pending. No REA result is claimed for the APK yet.
- No Windows build, CI run, or merge to `main`.


### Parallel execution matrix — 2026-11-29

- Added [parallel reverse-engineering execution matrix](reverse-engineering/parallel-execution-matrix-2026-11-29.md), consolidating confirmed evidence, bounded negative findings, unknowns, dependencies, and exit criteria across APK/DEX, LIAPP, TUN, Xray, UDPQ, Salamander, catalog dispatch, Trojan, Shadowsocks, VLESS/VMess, HTTP/SSL payload families, SSH, OpenVPN, and native libraries.
- The matrix explicitly distinguishes catalog categories from runtime protocol proof and static native strings from function behavior.
- Current highest-leverage dependency is recovery of the missing payload/dispatch layer, especially `OpenVPNClient` and service classes absent from the primary DEX. DEX/payload provenance and native ABI/hash matching proceed in parallel; protocol mapping follows those results.
- Environment-free work completed using existing repository evidence and GitHub file operations. No Ubuntu or Codespaces session was used for this pass.
- Verification ledger: REA APK inspection remains blocked pending verified JADX provider JAR configuration; REA UDPQ/Salamander summary results are recorded but do not prove their wire protocols; SSH parser has 13 user-reported synthetic tests passing; full suite not run.
- No Windows build, GitHub Actions run, merge, PR, or main-branch change.


### Split APK and native-member provenance tooling — 2026-11-29

- Extended `inspect_apk_native_libraries` to include exact APK member path, uncompressed size, and SHA-256 for each successfully parsed native ELF. This supports byte-for-byte comparison with standalone native binaries such as the separately analyzed Xray/UDPQ/Salamander artifacts.
- Extended `inspect_apk_dex_set` to bind every split's APK SHA-256 and bounded native inspection report to its manifest and DEX evidence; the initial report schema was `apnawin-apk-dex-split-set-v2` and was subsequently superseded by v3 with exact DEX member provenance.
- Added/updated tests for native member hashing and split-set provenance fields, including deterministic stubs for the inventory and ELF inspection seams. Tests have not been executed here; no passing result is claimed.
- This is static, bounded inspection only: no APK member is written to disk, no native code is executed, and no live endpoint or credential is accessed.
- No Windows build, GitHub Actions, PR, merge, or main-branch modification.


### DEX member hashing and split provenance — 2026-11-29

- `src/apnawin/services/apk_inventory.py` now streams every allowlisted `classes*.dex` ZIP member through SHA-256 and reports its exact member path, uncompressed size, and digest. The APK inventory schema is `apnawin-apk-inventory-v2`.
- DEX hashing is bounded by a 128-member cap and the existing 512 MiB per-entry uncompressed-size limit; reads use 1 MiB chunks. No DEX member is extracted or included as raw bytes.
- `inspect_apk_dex_set` now includes each split's `dex_members` provenance and uses schema `apnawin-apk-dex-split-set-v3`.
- Added/updated deterministic tests in `tests/test_apk_inventory.py` and `tests/test_apk_dex_set.py`. These tests are authored but **not executed** here.
- This improves exact DEX source attribution but does not recover missing `OpenVPNClient` or service definitions. The APK/split files must still be supplied to run the inventory and DEX scanner.


### DEX inventory / Android analyzer agreement and split artifact recheck — 2026-11-29

- `inspect_apk_dex_set` now compares sorted `dex_members[].apk_member` values from the bounded ZIP inventory with `dex_files` returned by Android SDK `apkanalyzer` for every split. It raises `ValueError` on disagreement and records `dex_member_inventory_verified: true` only after the lists match.
- Added a deterministic mismatch test and updated the split test fixtures to provide matching DEX member lists. Static review confirms the new test and cross-check are present; pytest has not been run.
- Rechecked the research branch Git tree: `APNA-APKs/split_config.arm64_v8a.apk` is present (22,193,156 bytes; Git blob SHA-1 `a0ebce9d509dd5e1371705e729037abff8a097ba`). `libsalamander.so` and `libudpqtwo.so` are also present in the repository tree (blob SHA-1s `b5110da8931109c8da5811d77f87b63cfec5e560` and `32d48b1e31571102603a1a5128d40e85ac7c77aa` respectively). These are Git blob SHA-1 values, not file SHA-256; binary member matching remains pending.
- The GitHub text-file interface did not expose binary contents, so no ABI split scan or ELF hash comparison was performed. Do not infer class or library membership from filenames/tree presence.


### Catalog summary output redaction — 2026-11-29

- Hardened `tools/decrypt_apnawin_catalog.py` so the structural summary returns only numeric catalog version strings and allowlisted category/method labels. Arbitrary strings, host-like values, credential-like values, and non-string JSON values map to `unknown` (version maps to null).
- Added regression tests covering arbitrary labels and malformed label types. Tests have not been executed here.


### Unclassified native artifact inventory — 2026-11-29

- Confirmed `APNA-APKs/libputils.so` exists in the research branch tree (3,193,912 bytes; Git blob SHA-1 `d4e127eeb924b0b84bb70e0bae7d953f54ac3a61`). It was not covered by the existing five-library static-audit pass. Its purpose remains unclassified; do not infer from the similarly named Java `PUtils` reference.
- UDPQ and Salamander binaries are present in the tree and their user-supplied REA summary results are recorded, but APK-member SHA-256 matching and function-level analysis remain pending.


### Aggregate APK split resource preflight — 2026-11-29

- `src/apnawin/services/apk_dex_set.py` now inventories every split first, validates all reported sizes, and enforces aggregate caps before invoking native ELF inspection: 8 GiB total APK bytes, 4 GiB total DEX bytes, and 512 MiB total native-library bytes.
- The previous per-APK ELF bound alone could multiply across up to 64 splits. The new preflight prevents native parsing from starting when the combined split set exceeds the aggregate budgets.
- Added parameterized regression coverage for APK, DEX, and native aggregate limits, plus invalid DEX/native member-size metadata. Tests are authored but not executed here.
- Python compatibility remains Python 3.10 or newer, matching the project's declared minimum.


### SSH identification line bound — 2026-11-29

- Corrected `parse_identification_line` to count line-ending bytes toward the SSH 255-byte identification-line limit.
- Added a 255-byte CRLF acceptance / 256-byte rejection test. It has not been executed.


### Split-set preflight ordering hardening — 2026-11-29

- Moved aggregate filesystem-size preflight ahead of ZIP hashing and external manifest tooling.
- Moved all `apkanalyzer` manifest inspection until after every split inventory has passed aggregate APK, DEX, and native-member size checks. Native ELF inspection remains after the same preflight.
- Expanded the aggregate-limit regression test to fail if manifest tooling or ELF inspection starts before rejection.
- This reduces avoidable work for oversized split sets; it does not establish real APK analysis or runtime protocol behavior. Tests remain unexecuted.
- No CI, Windows build, PR, merge, or `main` modification.


### Native ELF aggregate-read budget correction — 2026-11-29

- \`inspect_apk_native_libraries\` now charges all bytes read from each native ZIP member against \`_MAX_TOTAL_ELF_BYTES\` before ELF parsing, including members that fail parsing or metadata validation.
- This closes a resource-accounting gap where malformed ELF files did not consume the aggregate read budget.
- Added a regression fixture verifying a second malformed native member is skipped once the first read consumes the budget. The test is authored, not executed.
- No APK/native binary execution, CI, Windows build, PR, merge, or \`main\` change.


### SSH raw algorithm-name preservation — 2026-11-29

- Added a synthetic regression that preserves an unknown SSH cipher name (\`strawberry\`) verbatim in the client-to-server list while keeping the server-to-client list separate.
- This prevents accidental aliasing or normalization of unsupported names. It is not evidence of live peer behavior or SSH interoperability.
- The test is authored but not executed; parser remains metadata-only and pre-NEWKEYS.


### Catalog decryptor hardening — 2026-11-29

- Bounded updater input and decrypted catalog size (16 MiB Base64 envelope; 12 MiB ciphertext/plaintext).
- The input reader uses a bounded read rather than unbounded file reads.
- Deeply nested JSON is rejected as a controlled validation failure.
- Credential-bearing output now uses a same-directory temporary file, owner-only creation permissions, fsync, and atomic replacement; a destination symlink is replaced rather than followed. POSIX uses mode 0600; Windows inherits the destination directory ACL, so that directory must be appropriately restricted.
- Added regression tests for all of these behaviors. They are authored, not executed.
- No raw catalog, credentials, payload data, or endpoint values were added to the repository.


### DEX analysis wall-clock budget — 2026-11-29

- Added a shared 30-second monotonic deadline across manifest-service and heuristic class-code scans; per-class timeout is capped at 4 seconds.
- When the budget expires, remaining classes are left uninspected, service metadata reports incomplete native-method inspection, and linkage_scan_truncated is true. The inspected-class count now reflects actual completed scans.
- Added a deterministic fake-clock regression test. Not executed in this environment.


### APK split and ABI inventory — 2026-11-29

- Current branch tree contains base.apk plus arm64-v8a, de, en, fa, and xxhdpi configuration splits. No x86, x86_64, or armeabi-v7a ABI split is checked in.
- This is only the checked-in artifact set; it does not establish the full store delivery matrix or device-installed split set.
- Standalone native artifacts include libputils.so (3,193,912 bytes), which remains unclassified.
- GitHub tree SHA values are Git blob SHA-1 identifiers, not SHA-256. They cannot be compared directly with standalone binary SHA-256 values and do not prove an APK-member hash match.


### APK tooling argument validation — 2026-11-29

- Added finite-positive timeout validation to DEX inspection, manifest inspection, and the shared apkanalyzer subprocess runner. Rejects booleans, strings, NaN, infinity, zero, and negative values before tool lookup or process creation.
- Shared runner now requires a positive integer output limit.
- Added parameterized tests; not executed in this environment.


## Parallel reverse-engineering continuation — 2026-11-29

Current working branch: research/parallel-re-audit-20261128.

This continuation added:
- A shared 30-second wall-clock deadline across per-class DEX linkage scans, including manifest VPN service classes; per-class subprocess timeout is capped at four seconds. Reports now distinguish selected classes from classes actually inspected and mark truncation.
- Finite timeout validation in DEX, manifest, and the shared apkanalyzer runner. Invalid booleans, strings, NaN, infinities, zero, negative, and over-limit values are rejected before tool lookup or process creation. Output limits must be positive integers.
- Catalog decryptor bounds: 16 MiB Base64 envelope; 12 MiB decoded ciphertext and plaintext; bounded file reads; controlled deep-JSON rejection; atomic output replacement. POSIX output uses mode 0600. On Windows, the temporary file inherits the destination directory ACL; secure directory ACLs remain the user's responsibility.
- Regression tests for DEX scan deadlines, timeout argument validation, catalog bounds, symlink-safe output replacement, and nested JSON.
- Inventory of checked-in APK splits and ABI coverage, with libputils.so tracked as unclassified.

Validation status: source and test files were re-fetched from the branch and key edits were statically checked. No pytest, Ruff, APK/DEX binary analysis, REA run, CI workflow, Windows build, PR, or merge was executed in this continuation. A local clone attempt could not resolve GitHub from the execution container; the GitHub connector's binary fetch route returns empty content for ELF files. Therefore the remaining binary provenance and runtime questions are unchanged.


### Follow-up static review — 2026-11-29

- Corrected an error-message/test mismatch in the aggregate split-set metadata validator: invalid APK file-size metadata now reports the exact validation category expected by the regression test.
- Tightened `run_apkanalyzer` output accounting so the configured byte ceiling applies to combined stdout and stderr, not independently to each pipe. The concurrent drain threads share a lock-protected aggregate counter; overflow terminates the child process.
- Added a regression test where stdout and stderr are each below the configured limit but exceed it in aggregate.
- These changes were committed through the research branch only. Tests remain authored, not executed; no CI, Windows build, binary analysis, PR, merge, or main-branch modification.


### Partial DEX scan timeout and strict catalog encoding — 2026-11-29

- DEX linkage scanning now treats the configured per-class subprocess timeout as an incomplete scan rather than aborting the entire report. Remaining manifest-service rows are retained with native-method inspection marked incomplete; heuristic scans stop and set `linkage_scan_truncated=true`. Non-timeout tool failures still propagate.
- Added synthetic regressions for timeout during both manifest-service and heuristic class scans. They are authored, not executed.
- Catalog summary parsing now explicitly decodes UTF-8 before JSON parsing; Python's automatic UTF-16/UTF-32 byte decoding is no longer accepted under the UTF-8-only contract. Added a UTF-16 rejection test; not executed.
- No real APK analysis, native binary execution, CI, Windows build, PR, merge, or `main` modification.


### SSH identification token validation — 2026-11-29

- Tightened the SSH identification parser to reject a hyphen inside the software-version token, while leaving hyphens available in the optional comments field. This follows RFC 4253 section 4.2's printable-token restrictions.
- Added a synthetic regression for a hyphenated software-version token. Test authored, not executed; no APNA endpoint behavior is inferred.


### ZIP decompression error containment — 2026-11-29

- APK inventory now converts corrupt DEFLATE/LZMA stream errors and truncated member reads into a controlled invalid-archive result instead of leaking low-level decompressor exceptions.
- Native ELF inventory marks corrupt compressed library members as `invalid_or_unreadable` while preserving the bounded byte accounting.
- Added synthetic monkeypatched regressions for both paths. Tests are authored, not executed.


## Parallel reverse-engineering checkpoint — 2026-11-29 (latest)

- Research branch: `research/parallel-re-audit-20261128`.
- Verified branch head: `b9df2257aa8265091cb4669d9b3b90d32acccf68`.
- Verified `main` base: `5ff3b9f7bbd139cc65c7e5023c6949130547962c`; branch is **231 commits ahead, 0 behind**. `main` remains unchanged.
- Follow-up changes in this pass:
  - Android Analyzer stdout/stderr now share one aggregate output-byte ceiling; an overflow kills the analyzer process.
  - DEX linkage-scan subprocess timeouts now return a partial report with explicit truncation/incomplete service flags. Non-timeout failures remain errors.
  - Catalog JSON parsing explicitly enforces UTF-8.
  - SSH software-version tokens reject embedded hyphens while optional comments remain unrestricted by that token rule.
  - APK inventory and native ELF inspection normalize corrupt DEFLATE/LZMA streams and truncated ZIP member reads.
  - Fixed one aggregate split metadata error-message/test mismatch.
  - Added regression tests for the above behaviors and updated the reverse-engineering matrix, SSH plan, REA setup notes, and this handoff.
- Static review only: **pytest and Ruff were not run**. New/modified tests are authored but unexecuted. No actual APK/DEX scan, ELF binary read, REA run, or runtime protocol test was performed in this pass.
- The Codespaces REA/JADX blocker is documented in `docs/reverse-engineering/rea-codespaces-results-2026-11-29.md`, including the release URL, expected SHA-256, and environment variable. APK inspection remains blocked until the user configures and verifies that JAR in Codespaces.
- No GitHub Actions workflow, Windows build, PR, merge, or change to `main` was performed.


## Third-party MCP candidate review — 2026-11-29

- Reviewed https://github.com/ronilowtoned410/mcp_reverse_engineering and its apparent upstream fork https://github.com/imakealol/mcp_reverse_engineering.
- The inspected tree contains only README.md and a 462,603-byte ZIP. The README is Windows-first and does not document an MCP transport/tool contract, Linux/Codespaces setup, source code, tests, or sandbox implementation.
- The repository description claims filesystem isolation, timeouts, and input checks, but these controls could not be audited. The ZIP could not be unpacked in this environment; no binary was executed.
- Assessment and reconsideration gates: `docs/reverse-engineering/third-party-mcp-reverse-engineering-tool-review-2026-11-29.md`.
- Decision: do not install/run this candidate yet. Continue with the existing REA setup; its JADX provider JAR remains the actionable blocker. No APK, credentials, decrypted catalog, or user data should be sent to a third-party hosted service.

## Revula controlled adoption review — 2026-11-29

- Reviewed `president-xd/revula` on its `main` branch. It is a GPL-3.0-or-later Alpha MCP server with Python >=3.11, stdio transport, Android DEX/decompile/Smali tools, native static-analysis integrations and PCAP/protocol tooling.
- Decision: Revula is approved as a **separate, isolated supplementary research tool**, not as a trusted sandbox, not as a replacement for REA/JADX, and not as an ApnaWin runtime dependency. Keep it out of the Windows product bundle. Do not copy/vendor its source without a GPL compatibility review.
- Read-only source review found useful DEX fallback/Androguard analysis, Android decompilation, ELF/ARM64 tooling, and protocol/PCAP handlers.
- Security caveats: RLIMIT/timeouts are not OS isolation; subprocess output and streaming stderr lack demonstrated hard memory caps; DEX ZIP members are read wholly in fallback; ULEB128 prefix and regex execution need stronger bounds; PCAP extract-files has no demonstrated output quota/cleanup or allowlist placement; fuzz input/corpus bounds need further validation.
- Full assessment and controlled use sequence: [Revula controlled adoption review](reverse-engineering/revula-controlled-adoption-review-2026-11-29.md).
- No installation, MCP client connection, upstream test run, or Revula analysis of ApnaWin artifacts has occurred. The first practical use should be read-only DEX cross-check in a disposable unprivileged Codespaces environment, after pinning the exact upstream commit and narrowing the input/output allowlist.
- No APKs, native binaries, PCAPs, credentials, decrypted catalog data, or payloads were sent to a hosted third party. No Windows build, CI, PR, merge, or `main` modification.

### Revula MCP integration gate — additional audit 2026-11-29

- The stock Revula MCP server has **no enforced tool allowlist/denylist**: `list_tools()` publishes all registered tools and `call_tool()` dispatches any registered tool. The imported surface includes device control, Frida, repacking, dynamic debugging, exploit/shellcode, anti-analysis bypass, malware and admin tools. Tool annotations are metadata only. Do not connect the unmodified server to a general-purpose agent.
- Revula defaults its allowed filesystem roots to the whole home directory plus `/tmp`; narrow with `REVULA_ALLOWED_DIRS` to a dedicated staging directory only. Its sample VS Code config has empty env/args and is not acceptable as-is.
- For any later disposable install, use only `python -m pip install .` in a dedicated venv from pinned upstream commit `6c7ceb9267dd2a75da1865cc21c70b273679b30e`; do not install flat `requirements.txt` or the `full` extra. Core dependency resolution still needs review.
- Additional blockers: DEX ZIP entries are read wholly; fallback ULEB128 loop has no explicit encoded-byte/shift cap; regex has no execution timeout; APK parser rereads whole APK and its component-selection schema is not applied in the reviewed handler; PCAP max_packets lacks explicit upper bound and extract_files has no demonstrated disk quota/cleanup.
- Revised decision: continue source-level use and prepare a strict MCP allowlist patch/proxy before runtime connection. Minimum candidates are read-only DEX analysis, selected static ELF analysis and protocol dissection; explicitly exclude device, Frida, repack, patch, exploit, shellcode, bypass, malware API and admin tools.
- Branch compare was rechecked after the Revula audit updates: `research/parallel-re-audit-20261128` is more than 200 commits ahead of `main` and 0 behind. The exact ahead count changes with each documentation commit; re-run compare before any merge planning. No merge/PR/CI/Windows build was performed.
- No Revula installation, MCP connection or execution of APK/native artifacts has occurred; this environment exposes GitHub repository operations but no Codespaces terminal execution tool.


## Parallel static audit update — 2026-11-29

- Continued the APK/DEX/ELF/SSH/Revula work from GitHub repository sources only; Codespaces was not used and is no longer an active execution dependency.
- Revalidated the bounded APK inventory, ELF member reader, DEX linkage scan and SSH parser boundaries. Exact source blob SHAs and limitations are recorded in [parallel static audit update](reverse-engineering/parallel-static-audit-update-2026-11-29.md).
- `apk_tool.py` bounds analyzer output and direct-child runtime, but does not explicitly manage a process group/descendants. This is a hardening candidate requiring a child-process regression test, not a demonstrated current vulnerability.
- ApnaWin's SSH support remains a synthetic, pre-NEWKEYS parser only; no live SSH interoperability claim.
- The branch compare is currently 241 ahead / 0 behind `main`; merge base is `main`. `main` remains unchanged.
- No tests were executed, no tools installed, no APK/native binary materialized or executed, and no CI/Windows build/PR/merge was run in this pass.
- Next evidence bottleneck remains the missing DEX/payload dispatch layer and exact standalone-native-to-APK-member hash matching. Do not infer protocol behavior from catalog labels or native filenames.


## Split-set aggregate resource review — 2026-11-29

- Follow-up review of `apk_dex_set.py`, `apk_manifest.py` and their tests identified two additional resource-hardening candidates: the split-set has no aggregate wall-clock deadline across up to 64 APKs, and its union of up to 512 VPN service components per manifest has no aggregate cardinality cap before that union is passed to every APK's DEX inspector.
- These are code-derived amplification risks, not observed failures or demonstrated exploits. Recommended fixes/tests are documented in [parallel static audit update](reverse-engineering/parallel-static-audit-update-2026-11-29.md).
- No source code was changed for these candidates in this pass because the behavior needs a carefully designed aggregate deadline and a regression test; no local execution environment is being used.


## Go pclntab CLI bounded-read fix — 2026-11-29

- Fixed a concrete pre-validation allocation issue in `tools/recover_go_pclntab.py`: CLI input previously used unbounded `Path.read_bytes()` before the parser's 64 MiB check. The CLI now reads at most the configured limit plus one sentinel byte and rejects oversized files before passing bytes to the parser.
- Added tests for exact-limit acceptance and over-limit rejection. Tests were authored but not run.
- Split-set service cardinality and analyzer wall-clock amplification have since been addressed; see the dedicated hardening entries below. Tests remain unexecuted.




## Split-set service-cardinality hardening — 2026-11-29

- inspect_apk_dex_set now rejects more than 512 unique VPN services across all manifests before native ELF or DEX inspection; previously the per-manifest cap could be multiplied across up to 64 splits.
- The public split-set API now validates its analyzer timeout before inventory work (finite numeric value, greater than zero, at most 30 seconds).
- Regression tests were added for cross-split service amplification and invalid timeout inputs. They have not been executed.
- The aggregate split-set wall-clock deadline was subsequently implemented across manifest and DEX analyzer subprocess calls; see the later deadline entry below. Tests remain unexecuted.

## User execution-environment preference — 2026-11-29

- User explicitly said to drop Codespaces. Do not use it, ask the user to open it, or base next steps on Codespaces commands.
- Historical REA/Codespaces notes and previously reported synthetic test results remain historical provenance only. Execution-dependent work must wait for local evidence/artifacts or another explicitly available non-Codespaces environment.


## Runtime engine coverage — 2026-11-29

- Audited the engine package and profile enum. The only real process adapter identified is `XrayProcessRunner`; `MockTunnelEngine` is test-only. `OPENVPN`, `SOCKS`, and `SSH` enum values do not establish corresponding real adapters. SSH remains parser-only.
- VLESS, VMess, Trojan and Shadowsocks should first be traced as possible Xray outbound/config variants through the missing APNA dispatch layer; no standalone ApnaWin adapters were identified in the current engine package.
- Coverage matrix and implementation boundary are recorded in [parallel execution matrix](reverse-engineering/parallel-execution-matrix-2026-11-29.md). Do not claim a protocol is supported from enum values or compiled libraries alone.


## Go pclntab parser resource hardening — 2026-11-29

- Bounded the Go ELF parser's PT_LOAD segment count (128), symbol-table count (16), aggregate symbol entries (1,000,000), retained function symbols (250,000), and recovered function count (250,000).
- Added regression cases for function-count, PT_LOAD, symbol-table and aggregate-symbol-entry limits.
- These changes complement the earlier bounded 64 MiB CLI read. Tests remain unexecuted; no ELF was materialized or executed.


## Split-set aggregate analyzer deadline — 2026-11-29

- Added a 120-second monotonic budget across all manifest and DEX analyzer subprocess calls in one split-set inspection.
- Remaining time is passed to each manifest operation and as an absolute deadline to DEX inspection; each DEX subprocess receives only the remaining time.
- Deadline exhaustion fails closed instead of returning a successful-looking partial report.
- Fake-clock tests cover propagation and stop behavior, but have not been run. The deadline covers Android analyzer subprocesses, not APK inventory or native ELF parsing.


## Xray share-link implementation status correction — 2026-11-29

- Corrected docs/xray-share-link-import.md: the current branch has a complete JSON Xray TUN config import and DPAPI store, but no VLESS/VMess/Trojan/Shadowsocks/Hysteria2 share-link URI parser or URI-to-outbound converter in the Python source tree.
- Existing UI tests cover JSON config import/encryption and Connect gating, not share-link parsing.
- The prior documentation's claim that share-link schemes were implemented was incorrect. Do not claim generic URI support or APNA protocol support until source code and tests exist.
- APNA's missing OpenVPNClient dispatch/payload still blocks category-to-worker mapping. XHTTP appears in recovered APNA VLESS templates and must be represented explicitly if conversion is implemented.


## Updater catalog summary parser hardening — 2026-11-29

- tools/decrypt_apnawin_catalog.py summary parsing now enforces a 64-level lexical JSON nesting limit, rejects duplicate keys, and rejects non-standard constants (NaN, infinities).
- Regression tests were added for duplicate keys, constants and depth. They have not been executed.
- Summary output remains redacted; optional decrypted JSON output is still explicitly credential-bearing and owner-only on POSIX.


## Follow-up parser hardening — 2026-11-29

- Go ELF symbol-name extraction now sorts function-symbol string offsets and advances the NUL boundary to avoid repeated suffix scans; it also enforces the 250,000 retained-function-symbol cap across all symbol tables, not just within each table.
- DEX inspection rejects unrepresentable aggregate deadline integers before tool lookup.
- The APNA updater catalog summary parser now rejects duplicate JSON keys and non-standard constants, and enforces a 64-level JSON nesting limit before decoding.
- Regression tests were added for the catalog parser and unrepresentable DEX deadline. None of the newly authored tests have been executed in this session.


## Follow-up correctness review — 2026-11-29

- Fixed the Go pclntab zero-textStart fallback to search ELF symbol strings for a real NUL byte; the previous escaped literal searched for the characters `\\` and `0`, which could not delimit normal ELF symbol names.
- Added a direct regression assertion that the fixture's `main.main` symbol is recovered before its address is used as the pclntab text anchor.
- Moved DEX aggregate-deadline validation before `apkanalyzer` lookup, matching the existing test contract and avoiding unnecessary tool discovery for invalid input.
- Re-fetched and statically verified the updated source and test files. **No tests were executed**. No APK/ELF binaries, CI, Windows build, PR, merge, Codespaces, or `main` branch changes.
- The 120-second split-set deadline remains scoped to manifest/DEX analyzer subprocesses; bounded APK inventory and native ELF parsing are not wall-clock-cancelled.


## External research branch audit and native tooling — 2026-12-01

- Reviewed the native extraction, UDPQ, catalog, pclntab and VPN research branches. The branch-by-branch disposition and evidence boundaries are recorded in docs/reverse-engineering/external-branch-audit-and-native-tools-2026-12-01.md.
- Ported only the static APK-native inventory, verified extraction and redacted fingerprint tools from re/apk-native-extract. No Windows application/runtime code or workflow files were copied.
- Added regression tests for multi-split inventory, SHA-256-verified extraction, symlink/duplicate-entry rejection, redacted marker output and strict manifest parsing.
- Fingerprint scanning uses regex finditer counting rather than findall list allocation. Its input manifest now rejects duplicate keys, non-finite constants and excessive nesting.
- The new tools and tests are authored but have not been executed. No fresh native inventory, extraction, or hash match is claimed.
- The external GoReSym moduledata scanner patch is a candidate fix only; it has not been applied to GoReSym, built, or tested against libudpqtwo.so.
- Current APNA UDPQ evidence strongly indicates StarUDP/Hysteria-v1-derived QUIC family lineage, but APNA's actual ALPN, SNI, authentication, rate/packet settings, process owner and live provider acceptance remain unresolved.
- No Codespaces, CI, Windows build, native binary execution, protected-DEX bypass, PR, merge or main-branch change was performed.

- Added the proposed GoReSym v3.4.1 same-section moduledata-scan patch artifact and a static integrity test. The patch now includes a virtual-address overflow guard and six Go regression fixtures. It remains unapplied to upstream GoReSym and unexecuted.

- Follow-up audit found that the APK-native ZIP path pattern could syntactically admit dot or dot-dot as an ABI component. Inventory now rejects those components and extraction repeats the guard. Fingerprint manifest parsing now uses a bounded read with a sentinel byte instead of a stat-then-unbounded-read sequence. Regression coverage was added for dot components; tests remain unexecuted.

- 2026-12-01 follow-up: APK input paths were not consistently rejecting leaf symlinks. `apk_inventory.inspect_apk` now checks symlink status before open and uses `O_NOFOLLOW` when available; `apk_dex_set.inspect_apk_dex_set` rejects symlinked split paths; `apk_elf.inspect_apk_native_libraries` independently applies the no-follow open. Regression tests were added to all three entry points and the one-open test was updated. No tests were run. Platforms lacking `O_NOFOLLOW` retain the pre-open leaf-symlink check but not atomic protection against a concurrent path swap.

- 2026-12-01 follow-up: direct apk_dex.inspect_apk_dex and apk_manifest.inspect_apk_manifest entry points also followed leaf symlinks via Path.is_file(). They now reject leaf symlinks before tool lookup/path resolution; regression tests cover both. This is a preflight check only: external apkanalyzer invocation still has a possible concurrent path-swap race because it receives a pathname, not a protected inherited file descriptor. Tests remain unexecuted.

- 2026-12-01 follow-up: APK manifest XML parsing now performs a streaming structural preflight capped at 64 nesting levels and 10,000 total elements, clearing completed nodes before the normal metadata parse. Tests cover both caps. No tests were run.

- 2026-12-01 follow-up: apk_tool.run_apkanalyzer previously could wait indefinitely in reader-thread joins if a descendant inherited stdout/stderr after the direct analyzer exited. It now creates a POSIX process group and bounds pipe draining by the same invocation deadline, terminating the group on timeout/overflow/stuck readers. Windows uses a new process group and best-effort CTRL_BREAK_EVENT before direct-process kill. POSIX regression tests were added; none were run. Windows tree termination remains best-effort.

- 2026-12-01 follow-up: tools/inventory_apk_native.py and tools/extract_apk_native.py now open APKs through a shared descriptor-based helper with O_NOFOLLOW where available, regular-file and 2 GiB checks, and before/after file snapshot verification. Extraction uses the descriptor directly and retains per-member size/SHA-256 verification. A symlink-swap regression test was added; not run. Platforms without O_NOFOLLOW retain a pre-open-only race limitation.

- 2026-12-01 follow-up: APK inventory, native ELF inspection, and standalone native inventory now include O_NONBLOCK where available so FIFO/special-file inputs cannot hang before fstat. ELF inspection additionally requires a regular file, caps APK size at 2 GiB, and verifies its file snapshot after archive processing. FIFO regression tests were added; not run.

- 2026-12-01 follow-up: apk_tool.run_apkanalyzer now caps reader-thread joins after the direct-process timeout path too. A descendant that deliberately escapes the analyzer process group and retains stdout/stderr can no longer block the caller indefinitely; a POSIX regression test cleans up its escaped child. Test not run.

- 2026-12-01 follow-up: tools/analyze_native_fingerprints.py now reads manifest and extracted native members through bounded no-follow/nonblocking descriptors where supported, requires regular files, and checks file snapshots before/after reads. Symlink and FIFO regression tests were added; not run. Platforms without O_NOFOLLOW retain a pre-open symlink-swap limitation.

- 2026-12-01 follow-up: a final process-runner review found the post-parent-exit drain branch still joined POSIX reader threads without a timeout. It now caps those joins at one second even if a descendant escaped the process group. Added a parent-exited/escaped-child regression test; not run.

- 2026-12-01 regression coverage follow-up: fingerprint tests now exercise symlink-swap resistance for both manifest and library descriptors on O_NOFOLLOW hosts. Standalone native inventory has a FIFO nonblocking regression test, and extraction has an output-directory symlink rejection test. Tests not run.

- 2026-12-01 follow-up: tools/recover_go_pclntab.py now requires Go functab function-record offsets to be strictly increasing as well as PC-entry offsets. This rejects duplicate/backward _func record reuse; a regression test was added. Test not run.

- 2026-12-01 follow-up: added src/apnawin/storage/_safe_file.py and routed profile_store, remote_catalog_store, and xray_config_store reads through bounded no-follow/nonblocking descriptor reads with regular-file and snapshot checks. Missing-file behavior is preserved for each store. Added tests/test_safe_file.py plus symlink/FIFO integration tests for all three stores. Tests not run; O_NOFOLLOW portability caveat applies.

- 2026-12-01 follow-up: Xray config parsing now enforces a 64-level lexical JSON nesting cap in both XrayProcessRunner._read_config and XrayConfigStore._validate_config; RecursionError is normalized. The runner config file is read through the shared bounded no-follow/nonblocking descriptor helper. Added deep-nesting, symlink, and FIFO tests; not run.

- 2026-12-01 follow-up: profile_store now rejects JSON nesting deeper than 32 before json.loads; XrayConfigStore applies the same 32-level cap to its encrypted index metadata. Regression tests added for both; not run.

- 2026-12-01 follow-up: DEX linkage evidence scanning now clears tracked string and String[] register facts at smali branch instructions and labels. The scanner remains intentionally linear and does not build a control-flow graph; discarding facts at block boundaries prevents a literal observed in one basic block from being correlated with a loader/process invocation in another. Added regression fixtures for System.load and ProcessBuilder cross-branch false correlations. Tests not run.

- 2026-12-01 repository-asset cross-check: the GitHub branch contains `APNA-APKs/split_config.arm64_v8a.apk` (22,193,156 bytes; Git blob SHA-1 `a0ebce9d509dd5e1371705e729037abff8a097ba`) plus `split_config.de.apk`, `split_config.en.apk`, `split_config.fa.apk`, and `split_config.xxhdpi.apk`. This corrects the earlier operational assumption that the ABI split was unavailable: it was absent from the Library root inventory, but is present in the repository. The folder also contains standalone `libudpqtwo.so`, `libsalamander.so`, `libputils.so`, `libxray.so` is not listed as a standalone file, and other native helpers. GitHub directory metadata alone does not establish APK-member identity or fresh byte-level analysis; the next step remains hash-matching the standalone binaries to the APK ZIP members using the bounded local tools.

- 2026-12-01 DEX linear-scan follow-up: control-flow fact invalidation now also covers return instructions, throw, move-exception, and packed/sparse switch dispatch, in addition to conditional branches, goto and labels. Regression fixtures cover branch fallthrough, String[]/ProcessBuilder linkage, terminators and switches. A review of the newly added fixtures also caught and corrected escaped-newline literals so the fixtures provide actual multi-line smali input. Tests have still not been executed.


- 2026-12-01 DEX linkage regression follow-up: added two focused fixtures proving that a previously observed native-library string is not attributed to a later `System.load` after the same register is overwritten by `const/4` or `move-result-object`. This protects the linear register tracker against stale-value correlations without claiming full CFG/data-flow analysis. Tests are authored but not executed.

- 2026-12-01 DEX register-reuse follow-up: added regression fixtures for an object alias whose destination is subsequently overwritten, and a tracked String[] register reused for a primitive before ProcessBuilder construction. These assert that stale alias/array facts are not attributed to later loader or process calls. Fixtures were re-read from GitHub and their multiline smali literals verified; tests remain unexecuted.

- 2026-12-01 repository artifact inventory clarification: GitHub directory metadata confirms base.apk plus ARM64, German, English, Persian and xxhdpi APK splits, and separately tracked loose native .so artifacts. This metadata does not prove loose .so files match APK ZIP members or that split DEX defines the missing service classes. Binary content retrieval returned empty payloads in this pass; no ZIP-member hash match or split DEX extraction was claimed. See the AB section in the parallel static audit update.

- 2026-12-01 DEX wide-register overwrite hardening: linkage scanning now invalidates both halves of recognized wide DEX destinations (wide move/result/constant, wide array/field get, long/double arithmetic and conversions). Added regression coverage for const-wide, move-wide, add-long/2addr, move-result-wide and a String[] alias in the upper register. Tests authored, not executed; scanner remains linear/conservative rather than a full DEX data-flow engine.


## Native ELF archive-member identity follow-up — 2026-12-01

- `apk_elf.inspect_apk_native_libraries` now independently rejects duplicate ZIP member names, caps archive-directory entries, validates inventory ABI/library components, verifies the exact member is a regular non-symlink file with the expected size, and opens its `ZipInfo` object directly. This closes an ambiguity at the public inspection boundary even when the caller did not obtain its inventory from `inspect_apk`.
- Regression tests cover duplicate archive names and traversal-like/invalid inventory components. Tests have not been executed.


## Standalone native inventory special-file parity — 2026-12-01

- tools/inventory_apk_native.py now rejects ZIP native entries with Unix file types other than unspecified or regular file, aligning it with the ELF inspection tool. Added FIFO member regression coverage; tests have not been executed.


## APK-wide ZIP special-file metadata rejection — 2026-12-01

- `apk_inventory._validate_entry` now rejects ZIP entries marked as FIFO/device/socket while allowing regular files, directories, and entries without Unix type metadata. Added FIFO regression coverage; tests have not been executed.


## DEX wide-write regression expansion — 2026-12-01

- `tests/test_apk_dex.py` now exercises the wide-register invalidation matcher across const/move/result, aget/iget/sget, arithmetic, unary, and conversion instruction families. Test suite not run.


## Smali comment-safe DEX parsing — 2026-12-01

- `apk_dex.py` strips Smali `#` comments before linkage analysis without truncating hashes inside quoted literals; escaped quotes are handled.
- Added regression coverage for full-line/inline comment decoys and a real library path containing `#`. Pytest has not been run.


- 2026-12-01 native extraction rollback follow-up: failure cleanup now removes only files/directories created by the current extraction and verifies their device/inode identity before unlink/rmdir. This avoids recursively deleting unrelated files that appear in the caller's output directory and avoids unlinking a replacement object at a tracked path. A regression injects a second-member failure while replacing the first extracted file and creating an unrelated file; both replacements must survive. Authored, not run.


- 2026-12-01 Go ELF parser follow-up: recover_go_pclntab.py now rejects PT_LOAD virtual ranges whose p_vaddr + p_memsz exceeds the 64-bit ELF address space; a regression covers a near-maximum virtual address. Test authored, not run.


- 2026-12-01 Go pclntab CLI input follow-up: `read_elf_file` now uses a bounded no-follow/nonblocking descriptor read, requires a regular file, and checks the file snapshot before/after reading. Added symlink and FIFO regressions; not run. Hosts without `O_NOFOLLOW` retain a pre-open symlink-swap limitation.


## SSH connection implementation resumed — 2026-12-01

- User reprioritized the project: stop spending the primary effort on generic hardening and resume SSH while continuing other protocol work in parallel. The immediate deliverable is a connectable desktop build.
- Added SSHForwardEngine in src/apnawin/engines/ssh_forward.py. It establishes a Paramiko authenticated SSH session and exposes TCP dynamic forwarding through a loopback SOCKS5 listener.
- Added UI credentials for username/password, private-key path and key passphrase; credentials are session-only. SSH profiles enable Connect, connection startup runs in a QThread, and Disconnect/close tears down the engine.
- Added Paramiko runtime dependency, PyInstaller collection flags, README/engine-contract/SSH-plan updates, and tests for connection lifecycle, SOCKS5 relay, authentication failure, key passphrase loading and UI gating.
- This is a general SSH dynamic proxy, not yet APNA's proprietary SSH+payload behavior and not a system-wide VPN. A working APNA connection still depends on matching the APK's actual connection mode and testing against an authorized server profile.
- Tests and Windows packaging have not been run in this session. No workflow was dispatched, no executable was produced, and no main merge was made.

- SSH test expansion: added a local real-Paramiko server integration test covering password authentication, TOFU host-key persistence, SOCKS5 CONNECT and TCP echo data relay. Added retry coverage for disconnect cleanup failure and kept SOCKS relays alive while idle. Tests remain unexecuted.

- Follow-up: SSH transport keepalive is set to 30 seconds; SOCKS relay uses blocking readiness waits instead of closing idle streams after a fixed timeout. The fake transport test asserts keepalive configuration. Tests not run.

- Follow-up: Xray profiles with an imported TUN config now enable Connect. The UI launches the existing elevated helper asynchronously, waits for its readiness result (TUN plus stable IPv4/IPv6 routes and configured DNS), and supports Disconnect/close cleanup. Profiles without an imported Xray config remain non-connectable. UI gating regression added; tests and Windows acceptance have not been run.


- Parallel protocol work: added standard VLESS, VMess-AEAD, Trojan and Shadowsocks share-link parsing and conversion to Xray-core v26.11.9 outbound JSON; generated strict dual-stack Wintun TUN configs; added a UI import action that stores configs via the existing DPAPI store and keeps secrets out of profile metadata. Tests authored, not run; live provider compatibility remains unverified.

- Windows relay compatibility: replaced `select()` over Paramiko channels with two directional copy threads and TCP half-close handling; this is required because Windows `select()` cannot wait on non-socket channel descriptors. The local real-SSH integration fixture uses the same cross-platform relay pattern.
