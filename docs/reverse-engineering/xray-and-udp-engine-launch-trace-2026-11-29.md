# Xray and UDP engine launch trace — 2026-11-29

## Scope and artifact identity

This report records a direct, instruction-level static trace from the Library-backed APK:

- APK: `com.apnatunnel.lite`, versionCode 51.
- APK SHA-256: `b1f650b168665b0728b1be0e25a0c722cd77ec873e1a1c7e2711a78aa1012a6d`.
- Primary `classes.dex`: 13,774,224 bytes; SHA-256 `c34250d70882cd68a68d9138b6bebe3eac1e1fe8cc27c1f3a604adf22ab4fa01`.
- Evidence is static DEX analysis only. No APK code, native process, or VPN connection was executed.

## Recovery of LSParanoid strings

The application includes `org.lsposed.lsparanoid.Deobfuscator$APNATunnelLite$app`, `DeobfuscatorHelper`, and `RandomHelper`. Its helper matches the published LSParanoid algorithm:

- `getString(long, String[])` seeds a 64-bit state from the low 32 bits of the ID.
- `RandomHelper.next` advances the state.
- The upper state bits derive an index into a six-element chunk array.
- The chunk characters are XORed with the generated state to recover UTF-16 characters.
- Chunk size is `0x1fff` (8191); recovered chunks are 8191, 8191, 8191, 8191, 8191, and 6261 UTF-16 characters.

Primary upstream references:
- https://github.com/LSPosed/LSParanoid/blob/master/core/src/main/java/org/lsposed/lsparanoid/DeobfuscatorHelper.java
- https://raw.githubusercontent.com/LSPosed/LSParanoid/master/core/src/main/java/org/lsposed/lsparanoid/RandomHelper.java

A targeted whole-primary-DEX pass recovered 695 `getString(J)` callsites and 287 distinct plaintext strings. This is materially different from the separate LIAPP reverse-XOR decoder described in `liapp-string-decryption-classloader-trace-2026-11-29.md`; the two transforms must not be conflated.

## Xray process launch — directly confirmed

### Worker and file paths

- Worker class: `Lz70`, a `Thread` subclass.
- Constructor signature: `Lz70.<init>(Lprince/open/vpn/service/XRayDNSService;)`.
- `Lz70.run()` code item: `0xca0b8c`.
- A caller in `Lk8.b()` (code item `0xb5a7f8`, code-unit offset 60) invokes that constructor.
- The service descriptor `Lprince/open/vpn/service/XRayDNSService;` is referenced by the DEX but its class definition is absent from the primary DEX class-def table. This is consistent with, but does not by itself prove, LIAPP-delivered service code.

Inside `Lz70.run()`:

1. Reads `ApplicationInfo.nativeLibraryDir`.
2. Decodes the literal `libxray.so` and constructs a `File(nativeLibraryDir, "libxray.so")`.
3. Builds the configuration file under `Context.getFilesDir()` with the name `xray.json`.
4. Calls `Lz70.b(File, String)` to write the generated configuration. That helper uses `PrintWriter(File)`, `println`, `flush`, and `close`.
5. Builds and starts a `ProcessBuilder` command equivalent to:

   ```text
   <nativeLibraryDir>/libxray.so run -c <filesDir>/xray.json
   ```

The DEX callsites are in `Lz70.run()`: the `ProcessBuilder` and string-array construction are around code-unit offsets 1911–1922; `ProcessBuilder.start()` is at offset 1930. This is a direct Java-to-native executable launch path, not merely a library-name string or JNI-load inference.

### Recovered Xray configuration families

The recovered LSParanoid strings include JSON templates with these outbound families and transport/security combinations:

- VLESS over TCP with REALITY.
- VLESS over TCP with TLS, including a template that chains through a local HTTP outbound.
- VLESS over WebSocket with TLS.
- VLESS over XHTTP, with TLS and without TLS variants.
- VMess over WebSocket, with TLS and non-TLS variants.
- Shadowsocks over TCP.

The templates also define local SOCKS and HTTP inbounds, DNS settings, routing, and direct/block outbounds. A `vmess://` prefix is present in the same worker's parsing path.

No `trojan` or `hysteria` token/template was found in the 287 recovered LSParanoid strings from the primary DEX. This is a bounded negative result only; it does not establish that those protocols are absent from other DEX payloads, splits, or native code. In particular, do not describe Trojan as implemented based only on Xray's compiled Go package inventory.

## UDP helper process — directly confirmed, protocol still unresolved

### Worker and launch path

- Worker class: `LU10`, a `Thread` subclass.
- `LU10.run()` code item: `0x83483c`.
- A setup path in `Lk8.run()` (code item `0xb5aa40`, code-unit offset 230) allocates `LU10`, stores it in the `SocksDNSService.e` field, and calls `Thread.start()` (offset 245).
- The service descriptor `Lprince/open/vpn/service/SocksDNSService;` is referenced but its class definition is absent from the primary DEX class-def table.

Inside `LU10.run()`:

1. Reads `ApplicationInfo.nativeLibraryDir`.
2. Decodes `libudpqtwo.so` and constructs a file path under `nativeLibraryDir`.
3. Creates `config.json` under `Context.getFilesDir()`.
4. Writes the generated JSON through `LU10.b(File, String)`, which uses `PrintWriter(File)`, `println`, `flush`, and `close`.
5. Builds and starts a process equivalent to:

   ```text
   <nativeLibraryDir>/libudpqtwo.so client --config <filesDir>/config.json
   ```

The `ProcessBuilder` setup occurs around code-unit offsets 374–385; `ProcessBuilder.start()` is at offset 394.

### Recovered UDP client configuration shape

The decoded JSON template contains these fields:

- `server`
- `validate`
- `confuse`
- `rx`
- `tx`
- `retry`
- `retry_interval`
- `socks5.listen`
- `recv_window_conn`
- `recv_window`
- `report`

This proves that the Android-side worker launches a separate client executable and supplies it a structured configuration with a SOCKS5 listener and receive-window/retry parameters. It does **not** identify the wire protocol. The native binary `libudpqtwo.so` is not currently available in the materialized Library inventory, so do not label this engine Hysteria, QUIC, StarUDP, or any other protocol until its binary/handshake/config semantics are examined.

## Whole-primary-DEX scan and limits

A targeted direct-instruction scan traversed all 49,498 defined methods in the primary DEX, including 46,106 methods with code items. The instruction walker completed with zero code-item traversal errors. It found the two `ProcessBuilder.start()` launch paths described above.

The scan also recovered 695 LSParanoid string-decoder callsites (287 unique plaintext strings). This was a focused local analysis pass, not a committed general-purpose DEX disassembler or a replacement for the repository's bounded DEX scanner. The production scanner tests were not run as part of this pass.

## Implications and next dependencies

1. Xray's process launch and configuration generation are now directly mapped. Protocol evidence from the primary DEX confirms VLESS, VMess, and Shadowsocks template families and their observed transports/security modes.
2. The separate `libudpqtwo.so` client is directly linked to the `SocksDNSService` path, but its actual transport/protocol remains unknown without the binary.
3. The missing `XRayDNSService` and `SocksDNSService` definitions remain an important LIAPP payload/split dependency. The ClassLoader mechanism is confirmed separately, but the actual delivered payload is not yet identified.
4. The ABI split and `libsalamander.so` are still needed for the remaining native-service track. Do not infer Salamander's role from its filename.
5. No SSH changes, Windows build, CI run, branch merge, or device/runtime execution was performed.
