# SSH transport reactivation and implementation plan

**Status:** reactivated for parallel implementation; protocol compatibility is not yet established.

## Repository audit (2026-11-29)

- The active research branch is `research/parallel-re-audit-20261128`.
- The profile model includes `Transport.SSH` for metadata persistence only. This does not provide an SSH engine adapter or enable Connect.
- `src/apnawin/services/ssh_protocol.py` and `tests/test_ssh_protocol.py` exist. They currently parse identification lines, SSH_MSG_KEXINIT payloads, and (after the 2026-11-29 update) one complete unencrypted binary packet. They do not negotiate, authenticate, decrypt, verify MACs, or forward traffic.
- The repository's existing SSH investigation is in [ssh-transport-probe-findings.md](ssh-transport-probe-findings.md). It records user-session diagnostics, not a validated SSH implementation.
- The reported `strawberry` cipher name was not confirmed from a raw SSH_MSG_KEXINIT capture. It must not be aliased to a standard cipher or enabled as an algorithm based on its name.

## Workstreams

1. **Protocol evidence:** recover the exact APNA SSH mode and connection sequence from APK DEX/native code and catalog records. Separate SSH transport, HTTP proxy/injection, TLS wrapping, payload generation, authentication, and local forwarding.
2. **Standards-compliant SSH baseline:** prototype against a maintained SSH implementation with host-key verification and modern algorithm negotiation. Keep algorithm negotiation fail-closed. Do not add cipher downgrades or certificate bypasses.
3. **Profile and engine contract:** add an explicit SSH profile/config model only after the required fields and mode variants are evidenced. Keep credentials and private keys out of logs and source control.
4. **Windows integration:** implement a separately supervised SSH process/adapter and lifecycle only after its command-line/config contract, redistribution license, architecture, and authorized test endpoint are verified.
5. **Packet evidence:** capture or obtain a redacted, authorized pre-NEWKEYS SSH exchange and validate packet framing plus KEXINIT parsing against real packets. The parser's unit fixtures are synthetic and are not packet-level APNA evidence.
6. **Acceptance:** prove SSH identification, KEX negotiation, host-key validation, authentication, forwarding, traffic transfer, disconnect, and cleanup against an authorized test endpoint. TCP reachability alone is not success.

## Implemented parser boundary (2026-11-29)

- SSH identification accepts SSH-1.99 and SSH-2.0 printable identification lines, with a 255-byte bound that includes the line terminator.
- SSH_MSG_KEXINIT parser preserves all ten name-lists and both directional cipher/MAC/compression lists; names are never normalized or aliased.
- Unencrypted binary-packet parser checks packet length, minimum padding, payload presence, exact input length, configured block alignment, and a 256 KiB upper bound.
- The packet parser is valid only for unencrypted packets. After NEWKEYS, encrypted packet parsing requires the negotiated cipher/AEAD and MAC framing and must not reuse this parser.
- The newly added tests are synthetic fixtures. They have not been executed in this session.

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


### Identification-line length correction — 2026-11-29

- The identification parser now counts CRLF/LF terminator bytes toward the 255-byte maximum, rather than allowing a 255-byte content line plus terminator.
- Added a boundary test for a valid 255-byte CRLF line and rejection when the total is 256 bytes. This is parser-boundary correctness only; it does not establish APNA SSH interoperability. The test has not been executed here.


## Raw algorithm-name preservation regression — 2026-11-29

- Added a synthetic KEXINIT regression proving the parser preserves an unregistered/unknown cipher token such as \`strawberry\` exactly as advertised, independently in each direction.
- This is parser behavior only. It does not prove any endpoint sent that token, that it is a valid SSH cipher, or that the client can negotiate/use it.
- No aliasing to AES or any other cipher is permitted. Actual algorithm selection remains blocked on authorized packet evidence and a verified APNA SSH dispatch path.
- Test authored; not executed.


### Software-version token restriction — 2026-11-29

- The identification parser rejects hyphens inside the software-version token and still permits hyphens in optional comments. This matches the RFC 4253 section 4.2 restriction on the software-version token.
- Synthetic regression added; not executed. This is a standards-parser correction, not evidence of a particular APNA server banner.


## First working SSH transport slice — 2026-12-01

- Added `SSHForwardEngine` using Paramiko. It establishes a real authenticated SSH session and exposes dynamic TCP forwarding through a loopback-only SOCKS5 listener (`127.0.0.1`, ephemeral port).
- Added password, private-key, key-passphrase and agent/default-key inputs in a session-only credentials dialog. Credentials are not added to the profile JSON or exported profile files.
- The GUI now enables Connect for SSH profiles, runs connection establishment off the UI thread, displays the local SOCKS5 endpoint, and supports disconnect/close cleanup.
- Added Paramiko as a runtime dependency and synthetic tests for SSH lifecycle, SOCKS5 CONNECT relay and UI profile gating.
- Scope: this is a functional standards-based SSH dynamic proxy, not a system-wide Windows TUN/VPN. It does not yet reproduce APNA-specific payload injection or proprietary/non-standard SSH behavior. Real endpoint authentication and traffic tests are still required; tests have been authored but not executed here.

- Added a local end-to-end integration fixture using a real Paramiko SSH server, password authentication, host-key persistence, SOCKS5 CONNECT and TCP echo forwarding. It is authored but has not been run.

- The client transport now sends a 30-second SSH keepalive, and the SOCKS relay remains open across idle periods until either side closes the stream.
