# Third-party MCP reverse-engineering tool review — 2026-11-29

## Candidate

- Repository: https://github.com/ronilowtoned410/mcp_reverse_engineering
- Default branch: `main`
- Repository head observed: `6b3eed2c2bcdc2bcafcfab4ee65d1f8416229ab4`
- Last observed push: 2026-10-12
- Repository description claims a sandboxed MCP binary-analysis tool with filesystem isolation, timeouts, and input checks.
- The repository tree contains only `README.md` and `blastodisk/reverse-engineering-mcp-v1.4-beta.5.zip` (462,603 bytes). No source tree, tests, dependency lockfile, CI workflow, license file, checksum manifest, or signed release metadata is present in the inspected tree.
- The README describes a Windows-first downloadable application and lists angr, binwalk, Frida, GDB, Ghidra, objdump, radare2, readelf, strings, and related tools. It does not document an MCP transport/configuration contract, tool schemas, sandbox implementation, supported Linux deployment, or reproducible build procedure.

## Provenance cross-check

The repository appears to be a fork of `imakealol/mcp_reverse_engineering`. Both repositories expose the same README blob SHA `228d5dc1cebe9a97b1cf1c3106b80e14df840923` and ZIP blob SHA `c507df3c6130b57b057f0ae920a29f5d11743c40` in their inspected trees. This establishes identical Git objects for those two files, not the safety or contents of the executable inside the ZIP.

The latest visible commit updates only the README. The ZIP itself is a binary archive and could not be unpacked or statically audited through the available GitHub text interface in this environment. A web scraper also rejected it as an unsupported application/zip binary. No executable was launched.

## ApnaWin suitability

| Requirement | Assessment |
|---|---|
| Linux/Codespaces support | Not documented; README targets Windows |
| MCP protocol and tool contract | Not documented in the repository README |
| DEX/APK analysis | No verified JADX/APK-specific capability |
| ELF/Go analysis | Tool names are listed, but no invocation contract or test evidence |
| Filesystem isolation / timeouts | Claimed by repository description only; implementation unavailable for audit |
| Reproducibility and supply-chain verification | Insufficient evidence: no source, checksum manifest, license, or signed release details in inspected tree |
| Safe to install/run in the analysis environment | Not established |

## Decision

**Do not install or execute this candidate in the ApnaWin analysis environment at this stage.** It is not a verified replacement for REA and does not currently unblock the missing JADX provider or local access to the APK/native binaries.

Keep the already-installed REA workflow as the primary MCP route. The outstanding REA blocker remains configuration of the JADX headless provider JAR and `REA_JADX_MCP_JAR`. Continue independent static source/parser work while binary access is unavailable.

## Reconsideration gate

Reconsider only after obtaining the archive in a disposable offline sandbox and recording:

1. ZIP member inventory, hashes, file types, and executable architecture.
2. Static inspection of launch scripts, MCP server implementation, subprocess invocation, environment-variable handling, network behavior, and filesystem boundaries.
3. Exact MCP transport and tool schemas.
4. Actual enforcement tests for path traversal/symlink escape, arbitrary command execution, timeout handling, output caps, and concurrent requests.
5. A documented Linux/Codespaces setup path and reproducible dependency/runtime versions.

Do not expose APK contents, decrypted catalog records, credentials, or user data to a third-party hosted service. Prefer local/offline processing.

## Evidence limits

This review is based on GitHub repository metadata, the recursive Git tree, README text, commit metadata, and ZIP blob metadata. The ZIP's internal contents, executable hashes, runtime behavior, and claimed sandbox controls remain **unverified**.
