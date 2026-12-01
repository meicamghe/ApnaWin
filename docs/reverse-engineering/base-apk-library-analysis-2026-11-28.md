# Base APK static analysis from ChatGPT Library — 2026-11-28

## Provenance and integrity

- Source: the user's existing ChatGPT Library file `/base.apk` (no re-upload requested).
- Materialized locally as `/mnt/data/apnawin-library/base.apk`.
- Size: 20,419,648 bytes.
- SHA-256: `b1f650b168665b0728b1be0e25a0c722cd77ec873e1a1c7e2711a78aa1012a6d`.
- ZIP inventory: 1,479 entries; 24,155,576 uncompressed bytes.
- Package: `com.apnatunnel.lite`; versionName `APNA`; versionCode 51.
- Manifest declares `requiredSplitTypes="base__abi,base__density"`. This is not a complete install set: ABI and density splits are required.
- Application class: `com.liapp.x`; `debuggable=false`; `allowBackup=false`; `extractNativeLibs=true`.

## DEX inventory

- `classes.dex`: 13,774,224 bytes; 53,056 string IDs and 10,683 class definitions.
- `assets/.bxdtcxfzx.dex`: 99,335 bytes; one class definition under an obfuscated `com.liapp` descriptor.
- `assets/audience_network/classes.dex`: 57,076 bytes; 38 classes.
- `assets/audience_network/classes2.dex`: 5,237,600 bytes; 3,292 classes, primarily Facebook Audience Network SDK code.
- No `.so` member is present anywhere in this base APK. This does not contradict the repository's separate ABI split/native-library inventory; it means native payload provenance cannot be attributed to base.apk alone.

## Confirmed VPN/tunnel Java-side structure in base DEX

The primary DEX defines the following application classes and methods:

- `prince.open.vpn.service.vpn.TunnelManagerHelper`: `startXRay`, `stopXRay`, `startSsh`, `startSocksHttp`, and corresponding stop/restart methods.
- `Tunnel`: `startVpn`, `startTun2Socks`, `routeThroughTunnel`, `stopVpn`, `stopTun2Socks`, `startTunneling`, and `stopTunneling`.
- `TunnelVpnManager`: `startTunnel`, `runTunnel`, `newVpnServiceBuilder`, `onVpnEstablished`, `onTunnelConnected`, `onStartCommand`, and lifecycle/stop methods.
- `Tun2Socks`: `sendFd`, `run`, `interrupt`, and listener registration.
- `Pdnsd`: `makePdnsdConf`, `run`, `readFromRaw`, and file/config helpers.
- `org.uproxy.tun2socks.Tun2SocksJni`: declares native `runTun2Socks` and `terminateTun2Socks`.

The `TunnelManagerHelper.startXRay` DEX code was inspected at code-item offset `0xc157e4`. It constructs an Android `Intent` whose class literal is `prince.open.vpn.service.XRayDNSService`, calls `TunnelUtils.restartRotate()`, calls an obfuscated static helper `Kw.r(Context, Intent)`, and then invokes `Context.startService(Intent)`. A later DEX/LSParanoid pass also traced the XRayDNSService-associated `Lz70` worker through config creation and `ProcessBuilder` launch of `nativeLibraryDir/libxray.so run -c filesDir/xray.json`; see the 2026-11-29 launch-trace section below. This is static launch evidence, not successful runtime startup.

The `sendFd` method on the Java `Tun2Socks` wrapper is a concrete descriptor-handoff lead. The DEX also references `libtun2socks.so` and `libpdnsd.so`, and contains the JNI class/method declarations above. Actual native invocation arguments, FD ownership, and lifecycle still require the ABI split's code and runtime corroboration.

## Manifest components

The binary Android manifest was decoded directly. It declares, among others:

- `prince.open.vpn.service.SalamanderService` (exported foreground service)
- `prince.open.vpn.service.XRayDNSService` (exported foreground service)
- `prince.open.vpn.service.SocksDNSService` (exported foreground service)
- `prince.open.vpn.service.PInjectorService`
- `prince.open.vpn.service.vpn.TunnelVpnService`, protected by `android.permission.BIND_VPN_SERVICE`
- `prince.open.vpn.tethering.ProxyService`

The application also requests Internet, network-state, foreground-service, notification, wake-lock, and boot-receiver permissions. Manifest declaration alone is not proof that a component is started or that its tunnel is functional.

The service descriptors for `XRayDNSService`, `SalamanderService`, and `TunnelVpnService` are referenced by the manifest/type table but their class definitions were not found in the base DEX class-def list. The required ABI/density splits must be inspected before concluding where those implementations live.

## Opaque asset

- `assets/janur.json`: 366,636 bytes.
- It is not plaintext JSON despite its extension.
- Its contents are valid Base64 text; decoding yields 274,976 bytes with measured byte entropy about 7.9993 bits/byte.
- This is consistent with opaque/high-entropy binary data, but does not identify a cipher, compression format, schema, or purpose. No decryption algorithm is claimed.

## Limitations and next parallel lanes

1. Obtain the user's existing `split_config.arm64_v8a.apk` from Library if present, then hash and inspect its DEX/native members; do not ask the user to re-upload until Library inventory is exhausted.
2. Inspect `XRayDNSService`, `SalamanderService`, and `TunnelVpnService` implementation definitions and connect service startup to native process/config loading.
3. Trace `Tunnel.sendFd` and the native `Tun2SocksJni` calls, including FD transfer direction, close semantics, and SOCKS/DNS endpoint configuration.
4. Analyze `assets/janur.json` only after identifying its consuming code and key/nonce derivation.
5. Match `libxray.so`, `libudpqtwo.so`, and `libsalamander.so` by SHA-256 to exact APK member paths before assigning provenance.

## Verification status

- Direct offline ZIP, DEX-table, class-definition, string-table, and binary-manifest inspection completed on the Library-backed `base.apk`.
- No APK code was executed; no device/runtime behavior is claimed.
- No CI, Windows build, SSH change, PR merge, or main-branch modification was performed.
- Existing DEX scanner/parser tests remain unexecuted; the observations above came from a separate bounded local parser and direct byte inspection.


## Deeper VPN/TUN execution path recovered from DEX — 2026-11-28

A second pass decoded method references and DEX instruction operands for the tunnel classes:

- Tunnel.startVpn calls Android VpnService.Builder.addRoute (and app allow/disallow filters), setSession, setConfigureIntent, and establish(), which returns a ParcelFileDescriptor. It contains configure-intent references for XRayDNSService, SalamanderService, and SocksDNSService. This is direct static evidence that the app's Java VPN engine establishes Android's VPN interface and supports multiple service/configuration modes.
- Tunnel.routeThroughTunnel creates and starts both Pdnsd and Tun2Socks worker threads. The Tun2Socks constructor receives a ParcelFileDescriptor, MTU and several network/SOCKS parameters.
- Tun2Socks.run resolves the libtun2socks.so executable path, creates a sock_path under the app data directory, builds a command line containing the TUN FD (ParcelFileDescriptor.getFd()), socket path, MTU/network arguments and --udpgw-transparent-dns, then invokes Runtime.exec(String). It subsequently calls sendFd(ParcelFileDescriptor, File).
- Tun2Socks.sendFd connects an Android LocalSocket to the generated socket path, obtains the descriptor with ParcelFileDescriptor.getFileDescriptor(), calls LocalSocket.setFileDescriptorsForSend(FileDescriptor[]), writes a byte, shuts down the socket output and closes the socket. This is concrete static evidence of SCM_RIGHTS-style FD passing to the native tun2socks process; it closes the previously open question of whether the Java wrapper contains an FD handoff path. Exact native receive-side behavior still needs the ABI binary.
- Pdnsd.run resolves libpdnsd.so, generates pdnsd.conf and pdnsd.cache, and invokes the DNS helper using Runtime.exec(String).
- TunnelVpnManager.runTunnel calls Tunnel.startTunneling, waits on a CountDownLatch, then stops tunneling/foreground service on termination. onStartCommand extracts VPN settings, SOCKS server address and DNS resolvers from the incoming Intent and calls Tunnel.startRouting.

These findings establish a concrete Android VPNService → Builder.establish → ParcelFileDescriptor → Java tun2socks launcher → LocalSocket FD transfer → native process design in static code. They do not establish successful execution on a device or native split behavior. The Xray core process/config launch path is now statically confirmed separately: Lz70 launches nativeLibraryDir/libxray.so with run -c and a generated xray.json. The uploaded standalone Go binary has not yet been hash-matched to the exact APK member.

## Library inventory limitation

The Library root inventory currently exposes base.apk but no exact-title split_config.arm64_v8a.apk, libudpqtwo.so, or libsalamander.so entries. The required ABI/density splits are therefore still missing from the accessible Library inventory; the base APK is sufficient for the Java-side TUN path above but not for native payload analysis.


## GitHub object identity cross-check

The Library-backed base.apk was independently matched to the repository's main-branch Git object. GitHub reports blob SHA-1 329a7f7482c54d008e31cc9b7a4858d68d4a719c for APNA-APKs/base.apk; computing the Git blob SHA-1 locally over the materialized Library bytes produces the exact same value. Therefore the Library file analyzed above is byte-for-byte identical to the committed repository base.apk, not merely a same-named APK.


## DEX-wide native-loader and process-launch callsite audit — 2026-11-28

A separate pass walked method definitions and direct invoke references across the primary classes.dex, rather than relying only on the bounded candidate-class scanner. The pass is static and class-name independent for direct method-reference matches; it does not resolve reflection, dynamically computed strings, or invoke-custom call graphs.

### Application bootstrap / LIAPP boundary

- The manifest Application class is `com.liapp.x`. Its DEX constructor invokes `android.app.Application.<init>`.
- `com.liapp.x.attachBaseContext(Context)` invokes an obfuscated static initializer on `com.liapp.x` before delegating to `Application.attachBaseContext`. This places LIAPP-related initialization on the application bootstrap path.
- Direct references to `System.loadLibrary` in the primary DEX resolve to five callsites. Two load the explicit AndroidX DataStore library `datastore_shared_counter` (in unrelated framework/helper classes). Three are inside obfuscated `com.liapp.x` methods; their library-name strings are passed through an obfuscated `com.liapp.k` string decoder and are not plaintext in the DEX.
- Direct references to `System.load` occur in two obfuscated `com.liapp.x` methods. Their paths are likewise derived through the obfuscated string helper.
- LIAPP classes `com.liapp.x`, `com.liapp.n`, `com.liapp.i`, `com.liapp.a`, and `com.liapp.v` contain reflective access to ClassLoader internals, fields/methods, lists and ZIP files. This supports a custom class/native loading or runtime-patching layer. It does not establish which native payloads are loaded, nor prove anti-tamper behavior without decoding the string/branch logic and correlating with the split/native files.

### Direct process-launch callsites

The primary DEX contains direct `Runtime.exec` callsites in:

- `Pdnsd.run`: builds and executes a command for `libpdnsd.so` after writing the pdnsd config/cache.
- `Tun2Socks.run`: builds and executes a command for `libtun2socks.so`, starts stdout/stderr reader threads, calls `sendFd`, then waits for the process. The code references `libtun2socks.so` and a data-directory `sock_path`; exact full command strings include obfuscated string-helper results and are not fully recoverable from plaintext constants alone.
- `VpnUtils.findProcessId` and `VpnUtils.killProcess`: use shell/process commands for process discovery/termination; these are lifecycle helpers, not evidence of Xray launch.
- Additional obfuscated/support callsites exist in unrelated classes and require per-callsite review before attribution.

There are two direct `ProcessBuilder.start()` callsites in the primary DEX. They are now attributed through recovered LSParanoid strings and surrounding dataflow: `Lz70` launches `libxray.so` for the XRayDNSService path; `LU10` launches `libudpqtwo.so` for a SocksDNSService-related path. The `libudpqtwo.so` wire protocol remains unresolved.

### Service class resolution status

The primary DEX class-def table contains the Java tunnel manager and helper classes documented above. It does not define the manifest-referenced `XRayDNSService`, `SalamanderService`, or `TunnelVpnService` class descriptors found in the manifest/type references. The required ABI/density split(s), any additional DEX containers, and dynamic class-loader paths must be inspected to locate their implementations. This is consistent with (but does not prove) split or dynamically loaded service implementations.

### Reproducibility and caveats

- Direct invoke-reference inventory was generated from the actual primary DEX bytes in the Library-backed base APK.
- The lightweight local decoder used for this pass is not yet committed as a general-purpose tool and has not been validated against the full DEX opcode corpus. Treat the callsite counts as a targeted static triage, not a complete verifier.
- The existing production DEX scanner's tests remain unexecuted. No APK code was run and no Android runtime behavior is claimed.


## Library encrypted-data side track — 2026-11-28

The recursive Library inventory was rechecked. Within /ApnaWin it exposes base.apk, Apna server list.txt, an opaque 405,128-byte item named 6aa1acd5d8b2b25e6884eae4483e57, the Windows package archives, and the previously saved project notes. It does not expose split_config.arm64_v8a.apk, libudpqtwo.so, or libsalamander.so by those names.

The text content of Apna server list.txt was inspected without copying its contents into the repository:
- 32,750 characters, all in the Base64 alphabet.
- Decodes to 24,561 bytes.
- Shannon entropy of decoded bytes: 7.9928 bits/byte.
- Printable-byte ratio: 0.3824.
- Initial bytes: 14 a2 ce c1 60 e8 80 5b 1a 78 1d 6e de 7f 07 ed.
- No common ZIP/GZIP/JSON header is apparent at offset zero. This is high-entropy opaque data; it may be encrypted, compressed, or a custom binary envelope. No cipher, key, or format is identified.

The opaque 405,128-byte Library item could not be materialized through the available Files interface and was not analyzed. Do not assume it is an APK or native library based on its size or hash-like title.


## Exact LIAPP native bootstrap linkage — 2026-11-28 (newly confirmed)

The DEX instruction at method `com.liapp.x.۲۬٬֭ة(Context)`, code-item offset `0xaf59e0`, establishes an exact native-library load:

- At code-unit offset `0x316`, the DEX executes `const-string v0, "bxdtcxfzx"`.
- At offset `0x318`, it immediately invokes `System.loadLibrary(v0)`.
- The same `com.liapp.x` class is the manifest Application class. Its `attachBaseContext(Context)` method calls this initialization method before delegating to `Application.attachBaseContext`.

Therefore the app's startup path explicitly loads the library named `bxdtcxfzx`, which maps by Android naming convention to `libbxdtcxfzx.so`. This is now a direct DEX-to-library-name linkage, not merely an inference from the native file's embedded strings. The native binary's JNI_OnLoad export is consistent with this load path. The embedded `libliapp.so` string inside the native file is still not a DT_NEEDED dependency; loading or execution of that separate library is not proven.

### Hidden DEX asset refinement

`assets/.bxdtcxfzx.dex` is not a substantive second LIAPP implementation in the inspected bytes:
- It contains exactly one class definition, whose descriptor is malformed/obfuscated under `com.liapp` and whose superclass is `android.app.Activity`.
- It has one instance method with a one-instruction code item containing only `return-void`.
- Its string/type/method tables contain only the Activity/class/method metadata.
This looks like a placeholder/stub DEX in this artifact. It does not explain the LIAPP native loader or service behavior.

## DEX-wide literal asset/service-name cross-check — 2026-11-28

A direct scan of the string-ID tables across all four DEX containers physically present in the Library-backed base APK (classes.dex, assets/.bxdtcxfzx.dex, and both Audience Network DEX files) produced these bounded results:

- No DEX string-ID contains the literal asset name `janur.json` or the substring `janur`. The asset exists in the ZIP, but its consuming code has not been identified. Its name may be constructed dynamically or consumed through a generic asset enumeration/path; absence of a literal is not proof that it is unused.
- The primary DEX string/type tables do contain the manifest service descriptors `SalamanderService`, `XRayDNSService`, and `TunnelVpnService`, but the primary DEX class-def table still has no definitions for those service classes. This reinforces the distinction between a referenced descriptor and an implementation.
- The raw DEX string-ID table contains no plaintext `libudpqtwo`, `libsalamander`, or `libxray` literal. After recovering the LSParanoid chunk table and decoding its callsites, the base DEX directly constructs paths for `libxray.so` and `libudpqtwo.so`; `libsalamander.so` remains unresolved.
- This was a literal string-table check, not a full data-flow proof. Dynamically assembled names, encrypted strings, reflection and native-side asset access remain possible.

The LIAPP ClassLoader patching mechanism and its first reverse-XOR string decoder are documented separately. The primary DEX's LSParanoid string table is now also recovered, enabling direct Xray/UDP process attribution. Remaining binary dependencies are the ABI split and direct copies of `libudpqtwo.so`/`libsalamander.so`; `libudpqtwo.so` protocol identification and Salamander mapping remain blocked until those binaries are available.
## LIAPP string-decoder and ClassLoader injection trace — 2026-11-29

A focused instruction-level pass reconstructed the first `com.liapp.k` string decoder at code-item offset `0xaf39ac`. It walks UTF-16 chars from right to left, with `key=0x7c`, writes `out[i]=in[i]^key`, then updates `key=(key^i)&0x3f`. Multiple DEX constants decode to recognizable Android runtime names: `pathList`, `dexElements`, `makeDexElements`, `makePathElements`, `dexElementsSuppressedExceptions`, plus legacy fields `path`, `mDexs`, `mZips`, `mFiles`, and `mPaths`. The independent focused report contains the exact ciphertext/plaintext examples and method offsets at `docs/reverse-engineering/liapp-string-decryption-classloader-trace-2026-11-29.md`.

Direct invoke and field-operation references show that LIAPP has both ART-style and legacy Dalvik DEX patchers:
- `com.liapp.a` reflects `pathList`/`dexElements` and invokes the decoded `makeDexElements` method.
- `com.liapp.i` and `com.liapp.n` read and rebuild `dexElements`, merge `dexElementsSuppressedExceptions`, use `System.arraycopy`, and write the new array back through `Field.set`; their reflected factories are `makeDexElements` and `makePathElements` respectively.
- `com.liapp.v` handles legacy `path`, `mDexs`, `mZips`, `mFiles`, `mPaths`; it opens ZIP files and invokes `DexFile.loadDex` to produce `.dex` artifacts before updating loader fields.
- `com.liapp.x` provides declared-field/method reflection helpers and orchestrates attempts through the `n`, `i`, `a`, and `v` patchers.

This establishes a static LIAPP DEX/classpath injection mechanism. It makes dynamically supplied service classes plausible, but does not prove that `XRayDNSService`, `SalamanderService`, or `TunnelVpnService` is contained in any particular hidden payload.

Additional decoded behavior: `com.liapp.l` wraps `X509TrustManagerExtensions`, checks server certificates and SANs, parses RFC2253 names, computes SHA-256/MD5 digests, and emits explicit pin-verification/certificate-validation failures. This is evidence of custom certificate validation/pinning; pin source and comparison policy are unresolved. LIAPP also contains environment/process inspection strings and calls including `ADB_ENABLED`, `getprop`, `Process.myUid`, `JNI_onLoad`, `libmain`, and `System.load`/`loadLibrary`; do not label all of these as root/anti-tamper checks without branch-level proof.

Important decoder caveat: the first reverse-XOR decoder applies only where code calls it. The plaintext startup literal `bxdtcxfzx` is not passed through it. The second caller-bound `com.liapp.k` transform is now reconstructed: it derives a key from `stackTrace[1]` className+methodName and applies a reverse XOR with rolling state `0x7c`. No direct primary-DEX invoke callsite to that second method was found, so active use remains unproven. The temporary parser is targeted and not a general verified DEX disassembler; production scanner tests remain unexecuted. Full algorithm and caveats: `docs/reverse-engineering/liapp-string-decryption-classloader-trace-2026-11-29.md`.

## Xray and UDP client process/config handoff — 2026-11-29

### LSParanoid string-table recovery

The primary DEX contains the LSParanoid runtime classes `Deobfuscator$APNATunnelLite$app`, `DeobfuscatorHelper`, and `RandomHelper`. The helper matches the published LSParanoid implementation (upstream: https://github.com/LSPosed/LSParanoid/blob/master/core/src/main/java/org/lsposed/lsparanoid/DeobfuscatorHelper.java and https://raw.githubusercontent.com/LSPosed/LSParanoid/master/core/src/main/java/org/lsposed/lsparanoid/RandomHelper.java). The static initializer assembles six string chunks: five of 8191 UTF-16 characters and one of 6261. A whole-primary-DEX pass decoded 695 callsites and 287 unique plaintext strings. This transform is separate from LIAPP's reverse-XOR decoder.

### XrayDNSService worker

- `Lz70` is a `Thread` worker whose constructor takes `prince.open.vpn.service.XRayDNSService`; its `run()` code item is `0xca0b8c`.
- `run()` reads `ApplicationInfo.nativeLibraryDir`, appends the recovered filename `libxray.so`, and separately creates `xray.json` under `Context.getFilesDir()`.
- `Lz70.b(File,String)` writes the generated JSON using `PrintWriter(File)`, `println`, `flush`, and `close`.
- The `ProcessBuilder` argument array is equivalent to `[<nativeLibraryDir>/libxray.so, "run", "-c", <filesDir>/xray.json]`; `ProcessBuilder.start()` is invoked in the same worker.
- A caller in `Lk8.b()` invokes the `Lz70(XRayDNSService)` constructor. The service class descriptor is referenced but its class definition is absent from the primary DEX class-def table.

Recovered Xray JSON template families in this worker:

- VLESS: TCP+REALITY; TCP+TLS; WebSocket+TLS; XHTTP with TLS and without TLS.
- VMess: WebSocket with TLS and without TLS.
- Shadowsocks: TCP.
- The templates include local SOCKS/HTTP inbounds, DNS, routing, and direct/block outbounds. A `vmess://` prefix also appears in the same parsing path.
- No Trojan or Hysteria literal/template was found among the 287 recovered primary-DEX LSParanoid strings. This is a bounded negative result only. A later live updater catalog decryption recovered three records in category `ocstrojanworker`; that establishes a Trojan-worker catalog category, not the wire protocol or runtime implementation. See `docs/reverse-engineering/updater-catalog-crypto-and-protocol-taxonomy-2026-11-29.md`.

### SocksDNSService-related UDP client worker

- `LU10` is a `Thread` worker; its `run()` code item is `0x83483c`.
- A setup path in `Lk8.run()` allocates `LU10`, stores it in the `SocksDNSService.e` field, and starts the thread.
- `LU10.run()` reads `ApplicationInfo.nativeLibraryDir`, appends the recovered filename `libudpqtwo.so`, and creates `config.json` under `Context.getFilesDir()`.
- `LU10.b(File,String)` writes the config with `PrintWriter(File)`, `println`, `flush`, and `close`.
- The process argument array is equivalent to `[<nativeLibraryDir>/libudpqtwo.so, "client", "--config", <filesDir>/config.json]`; `ProcessBuilder.start()` is invoked in this worker.
- The recovered JSON keys are `server`, `validate`, `confuse`, `rx`, `tx`, `retry`, `retry_interval`, `socks5.listen`, `recv_window_conn`, `recv_window`, and `report`.

This establishes a separate client executable and a SOCKS5 listener/config shape, but not the underlying wire protocol. Do not identify it as Hysteria, QUIC, StarUDP, or any other protocol without the actual `libudpqtwo.so` binary and protocol-level evidence.

### Whole-primary-DEX scan limits

The local focused instruction walker traversed 49,498 defined methods (46,106 with code items) with zero code-item traversal errors. It recovered 695 LSParanoid string callsites and found the two process launch paths above. This was a targeted analysis script, not a committed general-purpose DEX disassembler; the production DEX scanner tests remain unexecuted. No native process or APK code was executed.

### Remaining dependencies

- The primary DEX still lacks class definitions for `XRayDNSService` and `SocksDNSService`; the actual service payload/split location is not identified.
- `libudpqtwo.so` and `libsalamander.so` remain unavailable as materialized Library binaries. UDP protocol identification and Salamander behavior remain open.
- The standalone uploaded `libxray.so` has not yet been hash-matched to the APK's `nativeLibraryDir/libxray.so` member; the Java launch path and Go binary analysis are separate evidence until that match is made.
- No APK code/native binary was executed; no CI, Windows build, SSH change, or merge was performed.

See the focused report: `docs/reverse-engineering/xray-and-udp-engine-launch-trace-2026-11-29.md`.


## Updater catalog cryptography and live protocol taxonomy — 2026-11-29

The primary DEX's obfuscated class `LAn;` implements the updater catalog decoder. `LAn.c(String,String)` calls `LvC0.J(String)` to Base64-decode the response, converts its second argument to UTF-8, and calls `LAn.b(byte[],byte[])`. The class initializer recovers and stores the static key string `...|...`; `LAn.b` zero-pads it to 16 bytes. The byte-array transform packs little-endian 32-bit words and uses an XXTEA-shaped round function, but the delta is the custom constant `0x9E5729B1`, not standard XXTEA's `0x9E3779B9`. The decrypted final word is validated as the original byte length and removed with padding.

Two independent artifacts validate the implementation:

- Bundled `assets/janur.json`: decrypted successfully, version `580`, 44 free-server records and 623 payload records.
- Live updater resource `/updater/6aa1acd5d8b2b25e6884eae4483e57`: 405,600 Base64 characters, 304,200 ciphertext bytes, 304,196 plaintext JSON bytes, SHA-256 `6b40e4ee1a70489e4d6b52d019a9976deb680ab59158103fe6fdf278c44d87e0`, catalog version `870`, 50 free-server records and 646 payload records.

The live catalog's payload category counts are: `ocsnormal` 289, `ocsws` 180, `ocscf` 114, `ocszafar` 25, `ocsudp` 16, `ocsshadow` 6, `ocsxray` 5, `ocsv2ray` 4, `ocstrojanworker` 3, `ocslatin` 2, `ocsfb` 1, and `ocshttp` 1. The focused report contains per-category method counts and the field schema. Server records include credential-bearing fields; none of their values, nor host lists or decrypted payload bodies, are stored in the repository.

This corrects the scope of earlier negative findings: no Trojan template was found in the primary DEX strings, but the live catalog contains three records labeled `ocstrojanworker`. The label is not sufficient to prove a particular wire protocol or successful runtime engine. Similarly, the `ocsudp`, `ocsshadow`, `ocsxray`, and `ocsv2ray` categories are catalog taxonomy; their precise runtime mappings still need callsite tracing.

A reusable local tool now exists at `tools/decrypt_apnawin_catalog.py`. It prints redacted structural summaries by default and only writes decrypted JSON when explicitly requested, using owner-only file permissions. Unit tests are in `tests/test_catalog_crypto.py`; repository-wide tests have not yet been run.


## Hidden service/activity linkage and Salamander lifecycle — 2026-11-29

A class-def-table cross-check confirms that several app-owned types referenced by primary DEX method IDs have no class definition in the primary DEX. Missing referenced types include:

- `prince.open.vpn.activities.OpenVPNClient` (29 method IDs)
- `prince.open.vpn.service.SalamanderService` (7 method IDs)
- `prince.open.vpn.service.SocksDNSService` (4 method IDs)
- `prince.open.vpn.service.XRayDNSService` (4 method IDs)
- `prince.open.vpn.service.vpn.TunnelVpnService` (2 method IDs)
- `prince.open.vpn.utils.PUtils` (4 method IDs)
- `prince.open.vpn.activities.IPHunterActivity`, `VPNShareActivity`, `prince.open.vpn.tethering.ProxyService`, and an app-owned activity helper.

This is stronger evidence of an incomplete primary-DEX app implementation than the missing service descriptors alone. The primary DEX contains many direct callsites into the missing `OpenVPNClient` class, including selection/configuration methods (`P(JSONArray,String)`, `d0(JSONObject,String)`, `f0(JSONObject,String)`, `N(JSONObject)`, and status/connection methods). The visible primary-DEX UI classes therefore delegate key app behavior to a class not defined in the inspected DEX. LIAPP's ClassLoader patching is a plausible mechanism for supplying it, but the actual payload location and class bytes remain unproven.

### Three distinct engine configure-intent paths

In `prince.open.vpn.service.vpn.Tunnel.startVpn()` (code item `0xc14c0c`), the code obtains a `VpnService.Builder`, sets its session, then calls `setConfigureIntent()` with PendingIntents returned from three different service classes:

- `XRayDNSService.b(Context)` around code-unit offset 837;
- `SalamanderService.c(Context)` around offset 890;
- `SocksDNSService.b(Context)` around offset 915.

The method also invokes `VpnService.Builder.establish()` in the Xray-associated branch. These are distinct engine-specific configure-intent paths within the VPN setup method. A `setConfigureIntent()` call is a UI/notification configuration hook, not proof that the service was started by that call; keep that distinction explicit.

### Salamander lifecycle evidence

- `LwS` is a small helper object holding a `SalamanderService` reference and an integer field. Its `run()` method calls `SalamanderService.f()`, interrupts a thread, destroys a `Process`, invokes `VpnUtils.killProcess(File)`, unregisters a BroadcastReceiver and a network callback, removes a status listener, calls `SalamanderService.a()`, sleeps for one second, updates the status string, calls `OpenVPNClient.K(String)`, invokes `SalamanderService.i()`, then calls `Service.stopForeground()` and `Service.stopSelf()`.
- `LxS` is a `BroadcastReceiver` holding a `SalamanderService` reference. Its `onReceive()` checks intent action/boolean extras and calls `SalamanderService.i()` on a matching branch.
- `LJv.onLine(String)` is another primary-DEX callback with calls to `SalamanderService.h()`, `i()`, `a()`, updates status, and writes preference values through the app's preference helper. Its enclosing class is heavily obfuscated and has unrelated interface methods, so only the observed callsites are attributed here.

This establishes that Salamander has a distinct service lifecycle, status/broadcast handling, process cleanup, and VPN configure-intent integration. It does not yet identify the actual worker executable, protocol, or native library. The class definition remains absent from the primary DEX.

### Interpretation boundary

The missing `OpenVPNClient` and service definitions, together with the confirmed LIAPP DEX injection mechanism, make dynamically supplied app code a strong hypothesis. Static references do not establish the exact source archive/asset or prove runtime loading on a device. Do not treat `setConfigureIntent()` as `startService()`, and do not infer Salamander's protocol from its service name.

## Repository split availability correction — 2026-12-01

The earlier Library inventory finding remains accurate for the personal Library: it exposed `base.apk` but not the split APKs. A separate GitHub repository directory check now confirms the committed `APNA-APKs/` folder includes:
- `split_config.arm64_v8a.apk` — 22,193,156 bytes; Git blob SHA-1 `a0ebce9d509dd5e1371705e729037abff8a097ba`.
- `split_config.de.apk`, `split_config.en.apk`, `split_config.fa.apk`, and `split_config.xxhdpi.apk`.

The same folder contains standalone native artifacts including `libudpqtwo.so`, `libsalamander.so`, and `libputils.so`. This proves repository availability and file identity at the Git object/size level only. No fresh APK ZIP-member inventory or SHA-256 match was performed in this check. The next offline pass should inspect the base plus all committed splits and compare exact member hashes against each standalone native artifact before attributing provenance.
