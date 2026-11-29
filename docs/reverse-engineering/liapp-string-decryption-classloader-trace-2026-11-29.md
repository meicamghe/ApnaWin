# LIAPP string decryption and ClassLoader trace — 2026-11-29

## Scope and source identity

- Source: Library-backed `base.apk`, byte-identical to the committed repository APK.
- Package: `com.apnatunnel.lite`, versionCode 51.
- APK SHA-256: `b1f650b168665b0728b1be0e25a0c722cd77ec873e1a1c7e2711a78aa1012a6d`.
- Analysis is static. No APK code or native library was executed.

## Exact first-stage LIAPP string transform recovered

The primary DEX defines `com.liapp.k` method `ڮ۱ݮݲ߮(String): String` at code-item offset `0xaf39ac`. Its loop was decoded instruction-by-instruction. It walks the input from the final UTF-16 character to the first, XORs each character with a rolling key, then updates the key using the current index:

```text
key = 0x7c
for i from (input.length - 1) down to 0:
    output[i] = input[i] XOR key
    key = (key XOR i) AND 0x3f
```

This transform is supported by multiple independent plaintext recoveries from actual DEX constants, not a guessed XOR key. Examples:

| Stored DEX string | Recovered string |
|---|---|
| `L\\KTtTH\x08` | `pathList` |
| `SSLr_S]RQB\x0f` | `dexElements` |
| `^S[VsWLvWWUVQF\x0f` | `makeDexElements` |
| `Q\\TYh\\OTqQRQUSG\x0f` | `makePathElements` |
| `GGXfKGIFEV[pZR\\QVQCFSgL@^RLJPL\x0f` | `dexElementsSuppressedExceptions` |
| `L\\K\x14` | `path` |
| `U}^@\x0f` | `mDexs` |
| `UcRH\x0f` | `mZips` |
| `PzWQ\\\x0f` | `mFiles` |
| `Pl_IQ\x0f` | `mPaths` |
| `\x12YZ\x04` | `.dex` |

The method is distinct from a second obfuscated `com.liapp.k` method. Its exact transform is now reconstructed below; however, no direct invoke callsite to that second method was found in the primary DEX scan, so its active use remains unproven.

## Confirmed DEX/ClassLoader patching paths

The decoded strings and direct method references reveal several compatibility implementations inside the LIAPP package:

### ART-style `BaseDexClassLoader` path

- `com.liapp.a` obtains the `pathList` field from a ClassLoader, reads its `dexElements` field, creates a list from the existing elements, and invokes a reflected method whose decoded name is `makeDexElements`.
- `com.liapp.i` and `com.liapp.n` also access `pathList` and `dexElements`; both read `dexElementsSuppressedExceptions`, combine old/new element arrays, use `System.arraycopy`, and write the resulting array back through `Field.set`.
- `com.liapp.i` resolves the reflected method name `makeDexElements`; `com.liapp.n` resolves `makePathElements`.
- The code therefore does more than inspect ClassLoader internals: it constructs replacement/extended DEX element arrays and writes them into the live path list.

### Legacy Dalvik `DexFile` path

- `com.liapp.v` accesses legacy ClassLoader fields `path`, `mDexs`, `mZips`, `mFiles`, and `mPaths`.
- It iterates supplied file paths, opens each through `java.util.zip.ZipFile`, builds a `.dex` output path, invokes `dalvik.system.DexFile.loadDex`, and updates the reflected loader fields.

### Orchestration

- `com.liapp.x` has reflection helpers using `Class.getDeclaredField`, `Class.getDeclaredMethods`, `Class.getDeclaredMethod`, `Field.setAccessible`, and `Method.setAccessible`.
- `com.liapp.x`'s loader orchestration obtains the application ClassLoader and ApplicationInfo, creates a `File` from a supplied path, and attempts the `n`, `i`, `a`, and `v` patchers in sequence.
- This establishes a LIAPP runtime DEX/classpath injection mechanism in static code. It does not identify the exact payload file or prove that a particular hidden service class is supplied by it.

## Other LIAPP security/runtime behavior recovered

### Certificate validation and pinning indicators

- `com.liapp.l` wraps Android `X509TrustManagerExtensions` and implements `checkServerTrusted`/`checkClientTrusted`.
- It examines certificate Subject Alternative Names and parses X.500 distinguished names using `RFC2253`.
- It computes certificate digests using `SHA-256` and `MD5` and contains explicit errors `Pin verification failed`, `Liapp Pin verification failed`, and `Certificate validation failed for`.
- This is direct evidence of custom certificate validation and pin-verification logic. The expected pin source, exact digest comparison policy, and endpoint list remain unresolved.

### Environment and process checks

Decoded strings in the LIAPP Application class include `TimeOut`, `x86_64`, `ADB_ENABLED`, `JNI_onLoad`, `LifeCycle`, `libmain`, `main`, `checkPermissions`, `permissionList`, and `getprop`. The same code reads `Settings.Global` key `adb_enabled`, calls `Process.myUid`, constructs a `getprop` command via `Runtime.exec`, and has `System.load`/`System.loadLibrary` paths.

These are environment/runtime-inspection indicators. Do not label every check as root detection or anti-tamper without reconstructing its branch conditions and correlating the results with the native bootstrap.

### Startup native bootstrap remains exact

- Manifest Application class: `com.liapp.x`.
- `attachBaseContext` invokes the obfuscated initializer before `Application.attachBaseContext`.
- At method `com.liapp.x.۲۬٬֭ة(Context)`, code-unit offset `0x316` loads the literal `bxdtcxfzx`; offset `0x318` invokes `System.loadLibrary`.
- This directly links app startup to `libbxdtcxfzx.so` by Android naming convention. It does not prove that the embedded string `libliapp.so` is loaded; that name is not a `DT_NEEDED` dependency of `libbxdtcxfzx.so`.

## Implications for ApnaWin reverse engineering

1. The missing manifest service class definitions in the base DEX may be supplied through LIAPP's DEX patching mechanism, but this remains a hypothesis until a matching payload/split is inspected and the service descriptors are found there.
2. The exact hidden-string transform can now be applied to LIAPP-owned DEX constants; do not apply it indiscriminately to every string. Some constants, including `bxdtcxfzx`, are intentionally plaintext and are not passed through the decoder.
3. The class-loader patching track is separate from Xray/VLESS/VMess/Trojan/Shadowsocks protocol identification. It explains how code may be made visible to the runtime, not which tunnel protocol is active.
4. Next binary dependency: inspect the required ABI split and directly supplied `libudpqtwo.so`/`libsalamander.so`, then map any extracted DEX/JAR payload to the missing service classes.

## Methodology and limitations

- The transform was reconstructed from the actual DEX instructions at `0xaf39ac` and checked against multiple independently recognizable recovered strings (`pathList`, `dexElements`, `makeDexElements`, `makePathElements`, and related field names).
- ClassLoader call paths were traced through direct DEX invoke references and decoded constants. This was a targeted local DEX pass, not a full verified disassembler implementation.
- No general claim is made that the temporary parser handles every DEX opcode or payload form. Production scanner tests remain unexecuted.
- No APK code was executed; no device behavior, successful dynamic loading, endpoint pinning result, or VPN connectivity is claimed.
## Startup gate refinement

A targeted callsite check of `com.liapp.x.۲۬٬֭ة(Context)` also confirms direct environment gates before/around the native bootstrap:

- `Context.checkCallingOrSelfPermission` is called with decoded `android.permission.INTERNET` and `android.permission.ACCESS_NETWORK_STATE` strings.
- `android.os.Debug.isDebuggerConnected()` is invoked and its boolean result is tested in the initializer.
- A separate LIAPP method calls `Settings.Global.getInt` with decoded key `adb_enabled`.
- The Application initializer also reads `java.vm.version`, checks application/package metadata and calls the native loader; another LIAPP method builds and executes `getprop` through `Runtime.exec`.

These are explicit debugger/ADB/environment inspection paths. They support describing LIAPP as performing runtime/environment gating, but they do not by themselves prove a complete root-detection policy or identify the exact response for each failed check.

## Exact payload-path construction refinement — 2026-11-29

A follow-up instruction-level trace connected the LIAPP loader orchestration to its file-path helper:

- In the com.liapp.x loader helper at code-item offset 0xaf4de4, the two supplied string arguments are combined as first + "/" + second using StringBuilder.
- The helper constructs a File from that combined path, checks File.exists(), and only then passes the file through the DEX/ClassLoader patching path.
- The caller is the LIAPP Application initializer at code-item offset 0xaf59e0. Its path components are derived from a string returned by a native method and subsequent split/selection logic; the actual resolved component values are not yet recovered.
- Therefore the loader's expected input is a two-part path, but the exact payload filename, directory and payload bytes remain unresolved. Do not infer a particular service or asset from this path join alone.

This refines the earlier statement that the exact path was unknown: the path-composition and existence-check behavior are now confirmed, while the values supplied to the helper are still unknown.


## Second caller-bound LIAPP string transform — 2026-11-29

The second static method in com.liapp.k (code-item offset 0xaf3a2c; signature takes and returns String) was decoded instruction-by-instruction. Unlike the first reverse-XOR decoder, it derives a per-call key from the immediate caller's stack frame:

1. Creates a LinkageError and calls getStackTrace().
2. Reads stackTrace[1], then concatenates StackTraceElement.getClassName() and getMethodName() with no separator. This is the caller-frame key string.
3. Sets state = 0x7c, inputIndex = input.length - 1, and keyIndex = key.length - 1.
4. Iterates the input backwards. For each input index i, it reads keyChar = key[keyIndex], then writes out[i] = input[i] XOR state XOR keyChar.
5. Updates state = (state XOR keyChar XOR i) AND 0x3f.
6. Decrements keyIndex, wrapping it to key.length - 1 when it becomes negative; decrements inputIndex and repeats.
7. Constructs and returns a String from the resulting char array.

Equivalent pseudocode:

```python
key = caller_class_name + caller_method_name
state = 0x7c
key_index = len(key) - 1
out = [''] * len(ciphertext)
for i in range(len(ciphertext) - 1, -1, -1):
    key_char = ord(key[key_index])
    out[i] = chr(ord(ciphertext[i]) ^ state ^ key_char)
    state = (state ^ key_char ^ i) & 0x3f
    key_index -= 1
    if key_index < 0:
        key_index = len(key) - 1
plaintext = ''.join(out)
```

The caller-frame dependence means the same ciphertext can decode differently when called from a different class/method. The primary-DEX direct-invoke scan found no direct callsite to this second method; reflection, JNI/native invocation, or dead/legacy code remain possible. No claim is made that this routine is actively used by the app's service/config paths.
