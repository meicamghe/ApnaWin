# SSH transport reactivation and implementation plan

**Status:** reactivated for parallel implementation; protocol compatibility is not yet established.

## Repository audit (2026-11-29)

- The active research branch is `research/parallel-re-audit-20261128`.
- The current profile model supports only `xray`, `openvpn`, and `socks`; there is no SSH transport enum or SSH engine adapter.
- The engine package currently has a transport-neutral contract, a mock adapter, packet-queue support, Windows process/job support, and an Xray runner. No SSH-specific source module or SSH-specific test module exists in the branch tree.
- The repository's existing SSH investigation is in [ssh-transport-probe-findings.md](ssh-transport-probe-findings.md). It records user-session diagnostics, not a validated SSH implementation.
- The reported `strawberry` cipher name was not confirmed from a raw SSH_MSG_KEXINIT capture. It must not be aliased to a standard cipher or enabled as an algorithm based on its name.

## Workstreams

1. **Protocol evidence:** recover the exact APNA SSH mode and connection sequence from APK DEX/native code and catalog records. Separate SSH transport, HTTP proxy/injection, TLS wrapping, payload generation, authentication, and local forwarding.
2. **Standards-compliant SSH baseline:** prototype against a maintained SSH implementation with host-key verification and modern algorithm negotiation. Keep algorithm negotiation fail-closed. Do not add cipher downgrades or certificate bypasses.
3. **Profile and engine contract:** add an explicit SSH profile/config model only after the required fields and mode variants are evidenced. Keep credentials and private keys out of logs and source control.
4. **Windows integration:** implement a separately supervised SSH process/adapter and lifecycle only after its command-line/config contract, redistribution license, architecture, and authorized test endpoint are verified.
5. **Acceptance:** prove SSH identification, KEX negotiation, host-key validation, authentication, forwarding, traffic transfer, disconnect, and cleanup against an authorized test endpoint. TCP reachability alone is not success.

## Current blockers

- No authorized SSH test endpoint/configuration is recorded in the repository.
- The previous probe reported a non-overlapping cipher list and the unverified name `strawberry`; packet-level evidence is missing.
- The APK's exact SSH engine implementation and the relation between SSH, payload injection, and the VPN/TUN layer remain to be recovered.
- The tested Windows artifact's source commit/build provenance was not established in the earlier probe report.

## Safety and scope

- Do not change existing Xray behavior while introducing SSH.
- Do not guess or substitute Host, SNI, HTTP path, payload, port, credentials, or cipher values across profiles.
- Do not disable TLS or SSH host-key verification.
- Do not run a Windows build or CI as part of this reverse-engineering milestone.
- Keep work on the research branch; do not merge it into `main` without explicit approval.

## Exit criteria for calling SSH complete

SSH is complete only when an authorized, reproducible test demonstrates successful negotiation, authenticated session establishment, required forwarding/tunneling behavior, useful redacted diagnostics, and reliable disconnect/cleanup on the target Windows environment. Unit tests and parser fixtures are necessary but insufficient.
