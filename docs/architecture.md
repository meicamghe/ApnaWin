# ApnaWin architecture

## Product goal

Build a native Windows 10/11 client that offers a clear desktop workflow for tunnel profiles, connection status, diagnostics, and supported transport engines. It is not an Android emulator or an Android APK wrapper.

## Design principles

- Keep the desktop UI independent from tunnel implementation details.
- Keep privileged networking operations out of the UI process.
- Make engine capabilities explicit; never show a transport as supported until its Windows implementation is integrated and tested.
- Do not embed credentials, private keys, server lists, or vendor endpoints in source control.
- Make diagnostics useful without logging secrets.
- Record exact Windows build and architecture in test reports.

## Proposed layers

1. Presentation: PySide6 desktop window and profile editor.
2. Application: profile lifecycle, validation, persistence and, later, connection orchestration.
3. Domain: transport-neutral profiles, connection states and capability declarations.
4. Engines: adapters for independently licensed Windows-compatible engines, after protocol/config compatibility is established.
5. Platform: Windows service integration, process management, firewall/DNS and TUN adapter lifecycle.
6. Diagnostics: redacted logs, environment checks and support bundles.

## Current implementation

- Native PySide6 application shell.
- Add, edit, select and remove connection profiles.
- SSH is now selectable as profile metadata and round-trips through the existing strict profile store; this does not imply an SSH engine or an enabled Connect action.
- Profile metadata is stored as UTF-8 JSON under the current user's application-data directory.
- The profile format stores only name, transport, endpoint host and port. It does not store credentials or private keys.
- Profile loading validates strict JSON/schema types, rejects duplicate JSON keys and duplicate case-insensitive profile names, and rejects unsupported format versions or unexpected fields.
- Profile writes use unique same-directory temporary files, flush/fsync before atomic replacement, and clean up temporary files on failure.
- Xray configuration parsing rejects duplicate JSON object keys and non-standard non-finite constants before any executable validation or launch.
- Windows process-tree containment uses Job Objects and creation-time job assignment; the Xray runner fails closed rather than launching an uncontained Windows child process.
- Remote catalog documents have a strict, bounded, provider-neutral schema; the local last-known-good cache uses atomic replacement and revalidation on load.
- Remote refresh orchestration provides generation-specific single-flight results, bounded exponential backoff, forced refresh, cache fallback and redacted failure results. Waiting callers cannot accidentally receive a later refresh generation's result.
- A reusable HTTPS catalog transport accepts an explicitly configured URL, uses the platform's default certificate validation, rejects redirects and bounds response reads. It does not assume an APNA endpoint or authentication scheme.
- Connect remains disabled: no real Windows tunnel engine is integrated.

## Milestones

- M0: repository skeleton, coding conventions and architecture record — complete.
- M1: inspect APK metadata/resources and document observable features and protocols — preliminary; reproducible verification remains.
- M2: define profile schema, persistence, mock engine contract and desktop profile workflow — core implementation and security/failure-path coverage present.
- M2a: add a safe Xray process runner and automated process-supervision tests — implemented.
- M2b: Windows Job Object process-tree launcher and Xray runner integration — implemented and verified in Windows CI.
- M2c: document the remote server/config refresh evidence plan and provider-neutral security architecture — implemented.
- M2d: strict remote catalog model, atomic last-known-good cache and provider-neutral refresh coordinator — implemented and verified.
- M2e: bounded HTTPS transport for an explicitly configured catalog provider — implemented; APNA endpoint, authentication and upstream schema remain unverified.
- M2f: preserve exact refresh-generation results for concurrent waiters and cover result lifecycle — implemented; Windows CI verification pending.
- M3: integrate one Windows engine end-to-end using an authorized test server and documented configuration. This is currently blocked on obtaining a compatible, authorized test configuration; no private server details or credentials will be inferred.
- M4: implement elevation/service and TUN adapter lifecycle with rollback and cleanup.
- M5: package, sign where possible, test on clean Windows 10/11 VMs and publish releases.

## Security and compatibility boundaries

The APK's Android native libraries cannot be assumed to run on Windows. Use Windows builds of suitable engines, after verifying their license, architecture, command-line interface, configuration format and redistribution terms. Do not copy proprietary application code, assets, keys, or backend credentials. Implement independently and lawfully compatible behavior.

## Verification status

The Windows GitHub Actions workflow runs the Python test suite on Windows and builds/smoke-tests the portable application folder. Workflow run [#144](https://github.com/meicamghe/ApnaWin/actions/runs/43568756016) passed both the test and Windows build/smoke-test jobs, including artifact upload. Passing unit tests and a packaged-app smoke test do not establish VPN connectivity, server compatibility, privileged networking behavior, or successful operation on a clean machine. Connect remains disabled until the separate end-to-end networking acceptance criteria are met.

## Profile text rendering

Profile fields originate from imported or user-edited local data. The profile details label is explicitly configured for plain-text rendering, so values resembling Qt rich text are displayed literally rather than interpreted as markup. The profile name inserted into the remove-confirmation dialog is HTML-escaped before being passed to Qt's auto-detecting message text.

## Remote server configuration

The Android app may refresh its server catalog and connection parameters remotely. This behavior is not yet reproducibly verified. The discovery evidence requirements, separation of catalog/profile/account data, secure refresh pipeline and acceptance criteria are recorded in [remote configuration discovery](remote-configuration.md). The current catalog schema is an internal normalized format, not a claim about APNA's upstream API. Do not hard-code guessed backend endpoints or treat a downloaded server list as proof of engine compatibility.
