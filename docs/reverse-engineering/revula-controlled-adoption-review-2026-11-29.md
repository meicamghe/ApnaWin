# Revula assessment and controlled adoption plan — 2026-11-29

## Decision

Revula is **usable as a supplementary, isolated reverse-engineering MCP**, especially for Android DEX triage, ELF/ARM64 static analysis, and offline PCAP/protocol structure analysis. It is not yet approved as a trusted sandbox, and it must not replace REA or the ApnaWin-owned bounded analyzers.

The repository is public and active enough to inspect, but its declared status is Alpha (0.1.0). Its license is GPL-3.0-or-later. Keep it as a separate developer tool/process; do not copy Revula source into ApnaWin or bundle it into the ApnaWin product without a separate GPL compatibility/distribution review.

Upstream: https://github.com/president-xd/revula
Default branch: `main`
Reviewed/pinned upstream commit: `6c7ceb9267dd2a75da1865cc21c70b273679b30e` (signed GitHub merge commit, verified by GitHub API)
Inspected dependency manifest SHA: `706fa85db17acb4f9fa5f9bd1be671ec9b087b8d`
Inspected MCP entrypoint SHA: `ce6af0de562b3a8b98d9ddf969ee771eabc400af`

## What is directly useful to ApnaWin

1. **DEX triage** — `re_android_dex_analyze` extracts DEX header/string indicators and, when Androguard is installed, class/method/native/reflection/dynamic-loading metadata. It can help cross-check the existing ApnaWin DEX evidence and identify candidate callsites. Its fallback is not a full DEX disassembler and does not replace JADX/REA.
2. **Android decompilation and Smali** — `re_android_decompile` and Smali tools can be useful after JADX is installed. Use read-only analysis first; do not invoke repack, patch, assemble, or device tools on the production APK.
3. **ELF/ARM64** — the broader static analysis tools (Capstone, LIEF, pyelftools, symbols/disassembly and platform helpers) are relevant to `libudpqtwo.so`, `libsalamander.so`, `libputils.so`, and the Xray artifact, provided the exact input bytes and SHA-256 provenance are recorded.
4. **PCAP/protocol** — `re_protocol_pcap` and `re_protocol_dissect` may help inspect authorized captures and compare packet structures. Heuristic dissection is candidate evidence only; it does not establish a protocol or endpoint by itself.
5. **MCP stdio** — `src/revula/server.py` exposes a stdio MCP server and registers Android, static, native, protocol, and other tool groups. This is compatible in concept with a separate local MCP process; no live client connection was tested.

## Security and correctness findings from source review

### Positive controls observed

- Core dependencies are declared in `pyproject.toml`; Python >=3.11; optional feature groups are separated. `angr` is not in flat requirements and is explicitly described as large.
- License is explicitly GPL-3.0-or-later.
- MCP server uses stdio, sends logs to stderr, has a rate limiter, result cache, tool registry and tool annotations.
- `safe_subprocess` uses argument arrays and `shell=False`; synchronous subprocess calls have timeouts and POSIX RLIMIT_AS/RLIMIT_CPU setup.
- `validate_path` resolves symlinks before allowlist checks, uses path-boundary containment, blocks /proc, /sys and /dev, and checks file type and a default 500 MiB file cap.
- Tests exist for path traversal, symlink behavior, size limits, command-string rejection, timeout behavior and source invariants. Their presence is not a claim that they passed in this review.

### Blocking issues before treating it as a sandbox

- POSIX RLIMITs are process resource limits, **not OS isolation**. No verified container, namespace, seccomp, network isolation, or dedicated low-privilege execution boundary was established.
- `safe_subprocess_sync` captures stdout/stderr without a hard aggregate output-byte cap. A noisy or hostile tool/input can consume substantial memory before the caller truncates returned text.
- `safe_subprocess_streaming` accumulates stderr lines in an unbounded list; timeout kills the direct process, but process-group/descendant cleanup was not demonstrated.
- `cwd` is checked for directory existence but is not passed through the configured allowed-directory validator in the reviewed implementation.
- Path validation followed by later open/use has a possible TOCTOU window; path resolution alone does not pin the opened file descriptor.
- The DEX fallback reads each ZIP DEX member wholly with `zf.read`; no explicit per-entry uncompressed-size/aggregate expansion budget was visible in that path.
- The DEX ULEB128 string-length prefix loop lacks an explicit maximum encoded-byte/shift bound. Malformed DEX inputs warrant dedicated fuzz/regression coverage.
- Caller regex length and candidate-string length caps do not provide a reliable ReDoS timeout for Python's backtracking regex engine.
- The PCAP `extract_files` path creates a temporary export directory outside the configured allowed-dir policy, and cleanup/disk quota were not visible in the reviewed handler.
- Protocol dissection/fuzzing input lengths and generated corpus/mutation counts need explicit schema/runtime bounds before processing untrusted inputs.
- Dockerfile installs a very broad toolchain and downloads many upstream assets; each artifact's integrity/provenance and final image size need separate review. Do not run the Docker build merely to test the MCP.

These findings are based on selected source files, not a complete security audit of every registered tool.

## Controlled adoption rules for ApnaWin

- Keep Revula separate from the ApnaWin runtime and repository dependencies. Do not bundle it with the Windows application.
- Use only offline/local analysis on user-authorized APKs, ELF files and PCAPs. Do not send APKs, credentials, decrypted catalog data, payloads or captures to a hosted third party.
- Start with read-only operations only: APK/DEX metadata, decompilation, ELF metadata/disassembly, strings/symbols, and PCAP summary/dissection.
- Do not invoke device control, Frida injection, repacking, Smali patching/assembly, exploit helpers, shellcode execution, or protocol fuzzing against a live endpoint as part of this phase.
- Configure a dedicated working directory and narrow allowlist containing only copied analysis inputs and outputs. Never allow the home directory wholesale when a smaller project evidence directory suffices.
- If a local isolated Linux execution environment is explicitly made available, use a disposable unprivileged workspace with no secrets mounted and no production credentials. Codespaces is not part of the active workflow. Treat RLIMITs/timeouts as defense-in-depth, not isolation.
- Before analyzing an input, record its SHA-256, byte size, source/member path and ABI. Keep raw credentials and decrypted catalog payloads out of reports and commits.
- Compare Revula results against REA/JADX and existing ApnaWin analyzers. A disagreement becomes a review item; do not automatically prefer Revula.
- Any source-code reuse, vendoring, bundling, or distribution requires GPL-3.0-or-later compatibility review first.

## Recommended first-use sequence

1. If a suitable local isolated Linux environment becomes available and runtime use is still justified, clone Revula and check out the exact reviewed commit `6c7ceb9267dd2a75da1865cc21c70b273679b30e`; install into its own virtual environment with `pip install .` (do not install the `full` extra initially). Resolve and pin the dependency set before using it on project evidence. Do not use Codespaces, and do not add Revula to ApnaWin's `pyproject.toml` or Windows bundle.
2. Configure the MCP client to launch `revula` over stdio with a restricted allowlist pointing only to an analysis staging directory. Keep environment variables/secrets out of the MCP process.
3. Verify tool inventory and versions; run the upstream unit/security tests in that disposable environment. This assessment has not executed those tests.
4. Run read-only DEX analysis on a copy of `base.apk` and compare class/string counts and selected evidence against REA/JADX. Use a time/resource-limited process and record the exact analyzer/provider.
5. Run ELF metadata/disassembly on separately staged native libraries only after hash-matching them to exact APK members. Do not execute the native binaries.
6. Use PCAP tools only if an authorized capture becomes available; keep capture files and extracted objects in the restricted staging directory and manually enforce output/disk caps.

## Current status

- Source review: partial, read-only.
- Installation: not performed.
- MCP client connection: not tested.
- Upstream tests: not run.
- Analysis of ApnaWin APK/native binaries through Revula: not run.
- Security posture: useful defense-in-depth, not a trusted sandbox.
- Adoption: approved only as an isolated supplementary research tool, subject to the controls above.
- ApnaWin code changes: none in this assessment; no main-branch change, CI, Windows build, PR, or merge.

## Additional integration audit — 2026-11-29

### MCP exposure is broader than the desired research scope

- `server.py:list_tools()` publishes every registered tool; the reviewed server has no configuration-based tool allowlist/denylist. `call_tool()` dispatches any registered tool name. Tool annotations are metadata, not an enforcement boundary.
- `_register_all_tools()` imports Android device/Frida/repack tools, dynamic debuggers, network helpers, exploit-development tools, shellcode helpers, anti-analysis bypasses, malware triage and admin/infrastructure tools, in addition to the read-only tools we want.
- The repository's sample VS Code MCP config starts `revula` with empty args and env. Connecting that stock configuration would expose far more capabilities than ApnaWin needs.
- Therefore **do not connect the unmodified server to a general-purpose agent session yet**. A safe integration needs a reviewed fork/patch that filters both `list_tools` and `call_tool` to a strict allowlist, or an independently enforced MCP proxy. Hiding tools from discovery alone is insufficient because direct calls must also be rejected.
- Minimum initial allowlist: `re_android_dex_analyze`, `re_android_apk_parse` only if bounded ZIP parsing is fixed/avoided, selected read-only static ELF tools, and `re_protocol_dissect`. Add `re_protocol_pcap` only for summary/protocol/conversation actions after argument bounds are fixed. Explicitly exclude device, Frida, repack, patch, shellcode, exploit, bypass, malware API and admin tools.

### Default filesystem scope and install profile

- `SecurityConfig.allowed_dirs` defaults to the entire resolved home directory plus `/tmp`; this is too broad for the ApnaWin evidence workflow. `REVULA_ALLOWED_DIRS` is parsed as a colon-separated list and can narrow it to a dedicated staging directory.
- Recommended environment for a disposable workspace: `REVULA_ALLOWED_DIRS=/workspaces/ApnaWin/research/revula-stage`, `REVULA_MAX_MEMORY_MB=1024`, `REVULA_DEFAULT_TIMEOUT=60`, `REVULA_MAX_TIMEOUT=120`. Create the staging directory explicitly and copy only the intended sample into it. Do not include the repository root, home directory or `/tmp` in the allowlist.
- Install only the core project via `python -m pip install .` from the pinned commit in a dedicated virtual environment. Do **not** install `requirements.txt` (it includes many optional/dynamic/exploit packages) or the `full` extra. Core dependencies still include MCP, Capstone, LIEF, pefile, pyelftools and yara-python; review the resolved lock before installing.
- The checked-in sample MCP config (`.vscode/mcp.json`) uses `command: revula`, empty args and empty env; it is not a safe ApnaWin configuration as-is.

### Additional correctness/resource findings

- The DEX fallback reads each ZIP member with `zf.read`, has no per-member/aggregate uncompressed-byte budget in that path, and its ULEB128 prefix loop has no explicit maximum encoded-byte count or shift bound. It is unsuitable as a first parser for adversarial APKs without a wrapper/patch.
- The Androguard path materializes DEX data and accumulates class/method/string collections; its output caps do not constitute a hard memory budget.
- APK parsing's ZIP fallback reads every DEX member fully, and the handler subsequently reads the entire APK again to compute hashes. The advertised component selection is present in the schema but is not applied in the reviewed handler.
- The DEX string regex caps pattern and candidate lengths but has no actual execution timeout; the code comment overstates the protection against catastrophic backtracking.
- PCAP `max_packets` is passed to tshark without explicit positive upper-bound validation in the reviewed handler; stream indexes and display filters also need schema/runtime limits. `extract_files` writes to a newly created temp directory outside the configured allowlist and has no demonstrated disk quota/cleanup.
- Revula's native ELF checker is a useful quick checksec-style summary, but it is not a substitute for ApnaWin's more defensive ELF structural parser and its malformed-input tests. Prefer ApnaWin's bounded parser for primary evidence; use Revula only as a secondary comparison after staging and hash verification.

### Revised integration decision

Revula source is useful, but the stock MCP server is **not yet safe to connect as-is** because the tool surface is broad and not enforceably filtered. Continue using it as a source of offline analysis capabilities and prepare a minimal allowlisted fork/proxy before any runtime connection. The current first-use sequence is therefore blocked before installation/connection; no tool has been installed or executed.


## Workflow decision update — 2026-11-29

The user has explicitly discontinued Codespaces for this project. All references above to a future Codespaces installation/execution are superseded: do not request or use Codespaces. The existing Codespaces installation and reported results remain historical evidence only. Continue source review through repository access; defer execution-dependent REA/Revula work until a suitable local environment or supplied artifacts are available.
