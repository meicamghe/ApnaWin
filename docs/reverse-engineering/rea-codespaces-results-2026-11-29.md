# REA Codespaces inspection results — 2026-11-29

## Environment and test result

The user ran the REA commands in the ApnaWin Codespaces workspace on branch `research/parallel-re-audit-20261128`.

- `rea inspect-android-package APNA-APKs/base.apk --detail summary ... --json` did not analyze the APK. It returned `capability_unavailable` / `unsupported_provider`: JADX provider JAR is not configured.
- REA's remediation requests the `jadx-headless-mcp 0.7.1` all-in-one JAR and gives the expected SHA-256:
  `6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75`.
  The user must download it, verify that digest, and set `REA_JADX_MCP_JAR` to its absolute path. REA explicitly does not download/install this dependency. Until configured, manifest/component inspection through this command remains blocked.
- `python -m pip install pytest` succeeded with pytest 9.2.0.
- `python -m pytest -q tests/test_ssh_protocol.py` passed: **13 passed in 0.04s**. This verifies the current synthetic parser tests only; it does not establish live SSH interoperability, encryption/MAC support, authentication, or post-NEWKEYS packet parsing.

## UDPQ native binary

Command: `rea inspect-go-binary APNA-APKs/libudpqtwo.so --include-string-literals --detail summary ... --json`.

- Artifact: `libudpqtwo.so`, ELF64 little-endian AArch64, 17,924,504 bytes.
- SHA-256: `a3dea2c032fe01cf335246a53e0b5d0035acc64cca3e66c67ba64fd46baa47b3`.
- REA decoded an inline build-information record, but compiler version is reported as `unknown`; no main module path or main-module record was decoded. Dependency coverage is therefore unknown, not empty/absent.
- REA inferred 1,637 static string-literal candidates totaling 25,703 bytes. The extraction is explicitly truncated at `max_string_literal_bytes=4096`; additional candidates may exist.
- Evidence bundle: `/tmp/apnawin-udpq-20261129.evidence`, 202,262 bytes.
- Evidence IDs: parent `ev_f343913da08ea67672414ba0e03bbfd5309e11e1e1a9dfce1052ffc1e7b3bb9a`; summary view `ev_76abdfa7b76f2a76374fe2ac7dfa608ffabab776a64ef1dc4077973f0a234748`.

The output does not recover function names, source mappings, type metadata, decompiled code, or runtime reachability. The fact that this command found build-info/string candidates does not by itself prove a Go compiler identity or the UDPQ wire protocol.

## Salamander native binary

Command: `rea inspect-go-binary APNA-APKs/libsalamander.so --include-string-literals --detail summary ... --json`.

- Artifact: `libsalamander.so`, ELF64 little-endian AArch64, 8,352,128 bytes.
- SHA-256: `8c31a6010807bde170d237119ea98187855e03f2e853b437ca8ce05b3f571ab5`.
- REA decoded an inline build-information record, but compiler version is `unknown`; no main module path or main-module record was decoded. Dependency coverage is unknown.
- REA inferred 1,224 static string-literal candidates totaling 10,778 bytes. Extraction is truncated at the same 4,096-byte per-string limit.
- Evidence bundle: `/tmp/apnawin-salamander-20261129.evidence`, 142,391 bytes.
- Evidence IDs: parent `ev_e1a9ab5817c6cb18c3e41fde700db28008b5c319c0ca9e461df5ec84ae269fef`; summary view `ev_1fc672eae1cb3187ea204046ba1ddf3bb78c9ad890dab7a532e2aca17fdf650f`.

As with UDPQ, these results are static candidates only. They do not establish protocol, entry points, function behavior, or runtime reachability.

## Next analysis steps

1. Configure the verified JADX JAR in Codespaces, then rerun `inspect-android-package` to obtain manifest/component evidence.
2. Inspect the exact `inspect-go-binary --help` options for raising the string-literal byte budget. Re-run each native analysis with an increased, bounded budget; do not guess unsupported flags.
3. Obtain the full native inspection evidence or summary view with string-literal contents, then classify strings by context (CLI/options, config keys, network framing, crypto/TLS, logging, dependencies). Strings alone remain leads until cross-referenced to code/dataflow.
4. Use the advertised REA ELF commands (dependencies, notes, unwind ranges) on both libraries, and use Ghidra for function/xref analysis if the configured provider exposes the relevant operations.
5. Keep UDPQ and Salamander separate until their launch/config paths and native behavior are independently mapped.

## Evidence and safety boundaries

- The APK manifest command did not succeed; no new manifest/component result is claimed.
- Do not infer protocol semantics from library names or string labels alone.
- Do not commit raw evidence bundles, decrypted server catalogs, payloads, credentials, endpoint values, or other secrets.
- The user's Codespaces commands were executed by the user. This report records the supplied output; no shell execution in the user's Codespaces is claimed.
- No CI workflow, Windows build, PR, merge, or change to `main` was performed.


### Reproducible JADX provider setup

The REA remediation requires the provider JAR to be installed separately. The release artifact URL is:

`https://github.com/1013503897/jadx-headless-mcp/releases/download/v0.7.1/jadx-headless-mcp-0.7.1-all.jar`

In the Codespaces terminal:

```bash
mkdir -p "$HOME/.cache/apnawin-rea"
JADX_JAR="$HOME/.cache/apnawin-rea/jadx-headless-mcp-0.7.1-all.jar"
curl -fL --retry 3 \
  -o "$JADX_JAR" \
  "https://github.com/1013503897/jadx-headless-mcp/releases/download/v0.7.1/jadx-headless-mcp-0.7.1-all.jar"
echo "6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75  $JADX_JAR" | sha256sum -c -
export REA_JADX_MCP_JAR="$JADX_JAR"
rea doctor --json
rea capabilities --json
```

Only continue with the APK inspection after the checksum passes and REA reports the JADX provider as configured. If the shell session is restarted, export `REA_JADX_MCP_JAR` again (or add it to the workspace environment). The JAR is a local analysis dependency and must not be committed to the repository.
