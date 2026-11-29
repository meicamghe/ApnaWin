# Xray share-link import — implementation status

## Status: not implemented in the current repository source

The earlier version of this document described VLESS, VMess, Trojan, Shadowsocks and Hysteria2 URI parsing as implemented. A fresh source-tree audit of branch research/parallel-re-audit-20261128 found no share-link parser, URI conversion module, or protocol-specific share-link tests. That earlier implementation claim was incorrect and is superseded by this status document.

## What is implemented

- The desktop UI exposes an "Import Xray config…" action for an Xray profile.
- The action imports a complete JSON Xray TUN configuration, not a text file of share links.
- The config store validates bounded UTF-8 JSON, rejects duplicate keys/non-finite constants, checks the TUN inbound policy, and persists the configuration through the current-user DPAPI-backed store.
- The Xray process adapter validates/supervises a separately installed Xray executable. A running process or local listener is not treated as proof of a working remote tunnel.
- The current profile model has XRAY, OPENVPN, SOCKS and SSH transport labels. Those enum values do not establish independent OpenVPN, SOCKS or SSH connection engines.

The JSON import path validates the TUN inbound policy. It does not provide an ApnaWin-owned VLESS/VMess/Trojan/Shadowsocks/Hysteria2 URI parser or a catalog-record-to-outbound converter. Xray itself may reject unsupported or invalid outbound configuration when it validates/runs a supplied config, but that is not share-link import support.

## APNA reverse-engineering boundary

The APNA Android evidence is a separate question from generic Xray URI compatibility:

- Primary-DEX templates directly support VLESS TCP/REALITY, VLESS TCP/TLS, VLESS WebSocket/TLS, VLESS XHTTP (TLS and non-TLS variants), VMess WebSocket (TLS and non-TLS), and Shadowsocks TCP.
- The live catalog contains an ocstrojanworker category, but the primary-DEX selection dispatch calls an OpenVPNClient class whose definition is missing from the primary DEX. The category alone does not prove the wire protocol or runtime worker.
- UDPQ is a separate executable/config path; its wire protocol remains unidentified.
- Hysteria package symbols in the Xray Go binary are not proof that APNA activates Hysteria.
- XHTTP is present in recovered APNA VLESS templates, so a future compatible config converter must not silently map it to WebSocket or another transport.

These are static observations. No live server connection, native execution, or end-to-end APNA compatibility test is claimed.

## Requirements before implementing share-link conversion

1. Finish recovering the missing APNA dispatch and payload provenance before asserting APNA-specific category-to-engine mappings.
2. Define an explicit, versioned parser contract for each accepted URI scheme and transport. Reject unknown query parameters and unsupported extensions rather than dropping them.
3. Convert parsed inputs into a complete Xray config using allowlisted outbound/security/transport fields; never infer host, SNI, path, port, cipher or credentials.
4. Keep credential-bearing objects out of repr/logging and persist secrets only through the protected config store.
5. Add unit tests for malformed inputs, duplicate parameters, URI encoding, credential redaction, transport-specific conversion, and Xray config validation.
6. Validate generated configs against the exact packaged Xray-core version and require controlled live-tunnel acceptance tests before claiming connectivity.

## Security and acceptance boundary

- Do not log raw share links, credentials or complete outbound dictionaries.
- Do not enable insecure TLS verification as a fallback.
- Do not claim protocol support from a profile enum, catalog category, template string or compiled Go package alone.
- A successful Xray process launch is not a successful tunnel. Acceptance requires a verified remote connection and traffic-routing/leak tests.
- SSH remains on hold; this document does not introduce an SSH engine.
