# Engine contract

## Purpose

The engine adapter is the boundary between application orchestration and a concrete Windows transport implementation. The UI must not launch arbitrary commands or manipulate routes directly.

## Current contract

`apnawin.engines.base.TunnelEngine` defines:
- A stable adapter name.
- A shared `ConnectionState`.
- Profile validation.
- Connect and disconnect lifecycle methods.

A production adapter must report failures, clean up child processes, and restore resources it changed. It must not claim `CONNECTED` merely because a process started; it should verify backend readiness and, where feasible, a usable tunnel.

## Mock adapter

`MockTunnelEngine` is only an in-memory development aid. It does not create sockets, routes, DNS changes, a TUN interface, or an encrypted tunnel. Its name explicitly says "no network". It must never be shipped as an actual VPN option.

## Production adapter acceptance checklist

- Windows 10 and Windows 11 support matrix documented.
- Supported CPU architectures and binary hashes recorded.
- License and redistribution terms reviewed.
- Input configuration validated before process launch.
- Arguments passed without shell interpolation.
- Secrets redacted from logs and process diagnostics.
- Child process monitored and terminated reliably.
- DNS/routes/TUN changes have rollback and disconnect cleanup.
- Connection readiness and failure states tested with an authorized test server.


## SSH dynamic-forwarding adapter

The SSH adapter uses Paramiko to establish an authenticated SSH session and exposes dynamic TCP forwarding as a loopback-only SOCKS5 listener. The UI collects username/password or private-key credentials for the current session and does not add them to profile metadata. The SOCKS proxy supports TCP CONNECT; it does not provide UDP ASSOCIATE or a system-wide TUN. Xray remains the full-tunnel adapter path.
