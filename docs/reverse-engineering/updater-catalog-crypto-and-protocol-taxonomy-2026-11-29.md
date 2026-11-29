# Updater catalog cryptography and protocol taxonomy — 2026-11-29

## Executive result

The Android app's updater response is not an opaque or irrecoverable blob. Its primary DEX contains a custom Base64 decoder and a modified XXTEA-like byte-array transform. Reimplementing those routines recovered both the bundled catalog and a live updater response.

The live response was retrieved from the APK-referenced updater resource:

- Resource path: `/updater/6aa1acd5d8b2b25e6884eae4483e57`
- Encoded body: 405,600 Base64 characters.
- Decoded ciphertext: 304,200 bytes.
- Decrypted JSON: 304,196 bytes.
- Decrypted JSON SHA-256: `6b40e4ee1a70489e4d6b52d019a9976deb680ab59158103fe6fdf278c44d87e0`.
- Catalog version: `870`.
- Server groups: 50 free; 0 premium; 0 VIP; 0 private.
- Payload records: 646.

The previous APK-bundled `assets/janur.json` was also decrypted with the same routine: version `580`, 44 free server records, and 623 payload records. It contains six `ocstrojanworker` records (versus three in live version 870), 11 `ocsudp`, six `ocsshadow`, five `ocsxray`, and three `ocsv2ray` records. This independently validates both the transform and the Trojan-worker category across bundled and live catalogs.

No decrypted catalog, server hostname list, username, password, certificate, or payload value is committed to the repository. The tool emits structural counts only unless an explicit output path is supplied.

## Exact transform recovered from DEX

### Entry points and key

- Class: obfuscated `LAn;`.
- `LAn.c(String, String): String` is the decrypting string entry point.
- It calls `LvC0.J(String): byte[]` to decode the Base64 envelope, converts the second string argument to UTF-8 bytes, and calls `LAn.b(byte[], byte[]): byte[]`.
- The class static initializer calls the LSParanoid decoder and stores the key string `...|...` in static field `LAn.a`.
- `LAn.b` pads a key shorter than 16 bytes with zero bytes to exactly 16 bytes. The recovered key is therefore a fixed 16-byte key buffer containing the 7 ASCII key bytes followed by nine zero bytes.
- The Base64 decoder uses a 128-byte lookup table and emits bytes through a ByteArrayOutputStream. The live response is accepted by standard Base64 decoding, and the resulting ciphertext decrypts with the recovered DEX key and length trailer.

### Word conversion and round function

- Byte arrays are packed into 32-bit little-endian words.
- The key is packed the same way after 16-byte zero-padding.
- The round function has the XXTEA shape:
  `MX(z,y,sum,p,e,k) = (((z >>> 5 ^ y << 2) + (y >>> 3 ^ z << 4)) ^ ((sum ^ y) + (k[(p & 3) ^ e] ^ z)))`.
- **Important:** the app does not use the canonical XXTEA delta `0x9E3779B9`. The DEX constant is `0x9E5729B1`; substituting the standard delta fails the plaintext length-trailer check.
- The round count is `6 + floor(52 / (wordCount - 1))`, with unsigned 32-bit arithmetic.
- Decryption walks the word array backwards, updates the running sum by subtracting the custom delta, and uses the final plaintext word as the original byte length.
- The output converter validates that the length trailer is within the final word's legal 0–3 byte padding range, then strips the trailer and padding.

This is a custom XXTEA-like variant, not a claim that every implementation detail is interchangeable with a standard XXTEA library.

## Live catalog schema and protocol taxonomy

The decrypted top-level JSON keys are:

- `Premium_servers`, `Vip_servers`, `Private_servers`, `Free_servers`
- `UpdaterLink`, `Username`, `Password`
- `Payloads`, `Version`, `Changelogs`

Server records contain fields including `server_name`, `server_host`, `server_port`, `server_udp_port`, `ssl_port`, `category`, `username`, `password`, and `custom_cert`. These values are deliberately not reproduced here.

Payload records contain:

`friendly_name`, `payload`, `sausage`, `host`, `port`, `dothost`, `message`, `method`, `category`, `query`, `sslws`.

The bundled version 580 and live version 870 category comparison is useful for tracking catalog churn. The older snapshot also has `ocsws` 469, `ocscf` 118, `ocsshadow` 6, `ocstrojanworker` 6, `ocsudp` 11, `ocsxray` 5, `ocsv2ray` 3, `ocsnormal` 1, `ocsfb` 1, `ocsfbgcp` 1, `ocshttp` 1, and `ocsv2gcp` 1. The live version replaces/reshapes several of these families (notably `ocsws` 180, `ocsnormal` 289, and adds `ocszafar`/`ocslatin`).

The current live catalog's 646 payload records break down as follows:

| Category | Records | Methods |
|---|---:|---|
| `ocsnormal` | 289 | ssl 240; http 49 |
| `ocsws` | 180 | http 179; direct 1 |
| `ocscf` | 114 | http 114 |
| `ocszafar` | 25 | http 25 |
| `ocsudp` | 16 | udp 16 |
| `ocsshadow` | 6 | direct 6 |
| `ocsxray` | 5 | ssl 5 |
| `ocsv2ray` | 4 | ssl 4 |
| `ocstrojanworker` | 3 | ssl 3 |
| `ocslatin` | 2 | http 2 |
| `ocsfb` | 1 | http 1 |
| `ocshttp` | 1 | ssl 1 |
| **Total** | **646** | |

### What this proves — and what it does not

- `ocstrojanworker` is a real category in the live catalog, with three records. This corrects the earlier bounded observation that no Trojan template was found in the primary DEX string table. It does **not** alone prove the worker's wire protocol or runtime engine implementation.
- `ocsxray` and `ocsv2ray` are separate live catalog categories (five and four records respectively). These are data taxonomy labels, not proof that every record activates the corresponding engine successfully.
- `ocsudp` has 16 records and is consistent with the separately traced UDP client worker and the app's UDPQ selector. The exact wire protocol of `libudpqtwo.so` remains unknown.
- `ocsshadow` has six records, consistent with a separate Shadowsocks-related catalog path; the exact mapping to a native or Go runtime still needs direct callsite tracing.
- `ocsnormal`, `ocsws`, `ocscf`, `ocszafar`, `ocslatin`, `ocsfb`, and `ocshttp` represent additional HTTP/SSL/custom-payload families; their labels should not be promoted to formal protocol names without tracing the consumers.

## Reproducible local utility

Added `tools/decrypt_apnawin_catalog.py` and unit tests in `tests/test_catalog_crypto.py`.

Example:

```bash
python tools/decrypt_apnawin_catalog.py /path/to/updater-response.txt
python tools/decrypt_apnawin_catalog.py /path/to/updater-response.txt --output /secure/path/catalog.json
```

By default, the tool prints only version, record counts, category counts, and a plaintext SHA-256. If `--output` is supplied, it writes the decrypted JSON with owner-only permissions because server records may contain credentials. Do not commit decrypted catalogs or generated server lists.

The unit tests cover round-trip vectors, Base64 whitespace, category summary redaction, wrong-key rejection, and malformed ciphertext/Base64.

## Next reverse-engineering tracks

1. Trace the consumer of `ocstrojanworker` records and prove whether it invokes a Trojan worker, a TLS wrapper, or another transport.
2. Correlate `ocsudp` records to the `LU10` / `SocksDNSService` process and inspect the exact config fields after catalog-to-worker conversion.
3. Trace `ocsshadow` records through the Shadowsocks selector and runtime.
4. Continue locating the missing service classes and ABI-specific native payloads, particularly `libudpqtwo.so` and `libsalamander.so`.
5. Add a general class-independent DEX invoke index to the production scanner; the targeted local instruction walker used for this finding is not yet a committed general disassembler.

No SSH changes, Windows build, CI run, branch merge, or main-branch modification was performed.


## Primary-DEX catalog consumers and UI category dispatch boundary

The catalog consumer is only partially present in the primary DEX:

- `Lbh.run()` handles the updater response, decodes it through `LAn.c`, reads the JSON `Version` and `Payloads` fields, and persists the resulting catalog under the app files directory as `janur.json`. The path is not a plain-text string in the DEX; it is recovered through the LSParanoid decoder.
- `LY1.onClick()` removes an item from the `Payloads` JSONArray and serializes/re-encrypts the updated JSON before writing `janur.json`. `LcL.onClick()` creates custom payload records and appends them to the same array.
- The six custom-tweak branches in `LcL.onClick()` create these explicit category/method pairs: Direct → `ocsws/direct`; HTTP → `ocsws/http`; SSL → `ocsws/ssl`; SSL Proxy → `ocsws/http`; UDPQ → `ocsudp/udp`; ShadowSocks → `ocsshadow/direct`. This is a direct mapping from the custom-tweak editor, not a mapping for every catalog record.
- `LJK.onItemClick()` reads a selected JSON object, obtains the `Networks_Mode` preference, then calls `OpenVPNClient.P(JSONArray,String)` and `OpenVPNClient.X()`. The `OpenVPNClient` class has no class definition in the primary DEX despite 29 method IDs referencing it. Therefore the actual selection/dispatch logic for `ocsxray`, `ocsv2ray`, and `ocstrojanworker` is inside a missing class/payload and cannot be reconstructed from the visible primary DEX alone.

This explains why a catalog category's presence does not itself prove a protocol's execution path. The visible DEX proves updater persistence and the six custom-tweak mappings; the main selection dispatch is delegated to a missing class. The hidden class/payload must be recovered before attributing Trojan worker records to a specific executable or protocol implementation.


## Catalog utility input/output hardening — 2026-11-29

The local decryptor now applies explicit size limits at each untrusted-data boundary:

- Base64 envelope: 16 MiB maximum, including whitespace.
- Decoded ciphertext: 12 MiB maximum.
- Decrypted plaintext / JSON summary input: 12 MiB maximum.
- File input is read with a limit-plus-one bounded read, rather than unbounded Path.read_bytes().
- Deeply nested JSON recursion failures are converted into a controlled ValueError.
- --output now writes to a temporary file created in the destination directory with owner-only creation permissions, flushes and fsyncs it, then atomically replaces the destination. A destination symlink is replaced as a link rather than followed. On POSIX, the temporary file is mode 0600; on Windows, it inherits the destination directory ACL, which must be appropriately restricted.

Regression tests cover each size boundary, bounded file reads, output mode/atomic cleanup, symlink replacement, and excessive JSON nesting. Tests are authored but have not been executed. These limits are defensive engineering bounds; the observed updater response is substantially smaller. No plaintext catalog or credentials were committed.
