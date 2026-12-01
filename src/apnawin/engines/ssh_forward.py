"""SSH dynamic SOCKS5 forwarding over a real Paramiko SSH session.

This adapter provides an authenticated SSH session and a loopback-only SOCKS5
proxy. It is an SSH proxy, not a system-wide Windows TUN/VPN adapter.
"""
from __future__ import annotations

import socket
import socketserver
import threading
from pathlib import Path

from apnawin.domain.profile import ConnectionProfile, Transport
from apnawin.domain.state import ConnectionState


class SSHForwardError(RuntimeError):
    """Raised when an SSH session or its local SOCKS forward cannot start."""


def _recv_exact(stream: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise OSError("SOCKS client closed during request")
        data.extend(chunk)
    return bytes(data)


def _shutdown_write(stream) -> None:
    try:
        shutdown_write = getattr(stream, "shutdown_write", None)
        if callable(shutdown_write):
            shutdown_write()
        else:
            stream.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _copy_stream(source, destination) -> None:
    try:
        while True:
            data = source.recv(65536)
            if not data:
                return
            destination.sendall(data)
    except OSError:
        return
    finally:
        _shutdown_write(destination)


def _relay(left: socket.socket, right) -> None:
    # Paramiko channels are not selectable with select() on Windows. Two
    # directional pumps preserve full-duplex TCP and half-close semantics.
    upstream = threading.Thread(
        target=_copy_stream, args=(left, right), name="ApnaWin-SSH-Up", daemon=True
    )
    downstream = threading.Thread(
        target=_copy_stream, args=(right, left), name="ApnaWin-SSH-Down", daemon=True
    )
    upstream.start()
    downstream.start()
    upstream.join()
    downstream.join()


class _SocksHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client = self.request
        channel = None
        connect_reply_sent = False
        client.settimeout(15)
        try:
            version, method_count = _recv_exact(client, 2)
            methods = _recv_exact(client, method_count)
            if version != 5 or 0 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x00")

            version, command, reserved, address_type = _recv_exact(client, 4)
            if version != 5 or reserved != 0 or command != 1:
                client.sendall(b"\x05\x07\x00\x01" + bytes(6))
                return
            if address_type == 1:
                host = socket.inet_ntop(socket.AF_INET, _recv_exact(client, 4))
            elif address_type == 3:
                length = _recv_exact(client, 1)[0]
                if not length:
                    raise ValueError("SOCKS destination hostname is empty")
                host = _recv_exact(client, length).decode("idna")
            elif address_type == 4:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
            else:
                client.sendall(b"\x05\x08\x00\x01" + bytes(6))
                return
            port = int.from_bytes(_recv_exact(client, 2), "big")
            if not port:
                client.sendall(b"\x05\x01\x00\x01" + bytes(6))
                return

            transport = self.server.engine._transport
            if transport is None or not transport.is_active() or not transport.is_authenticated():
                raise SSHForwardError("SSH session is no longer authenticated")
            channel = transport.open_channel(
                "direct-tcpip", (host, port), self.client_address, timeout=15
            )
            if channel is None:
                raise SSHForwardError("SSH server refused the forwarding channel")
            client.sendall(b"\x05\x00\x00\x01" + bytes(6))
            connect_reply_sent = True
            client.settimeout(None)
            _relay(client, channel)
        except Exception:
            if not connect_reply_sent:
                try:
                    client.sendall(b"\x05\x05\x00\x01" + bytes(6))
                except OSError:
                    pass
        finally:
            if channel is not None:
                try:
                    channel.close()
                except OSError:
                    pass


class _ThreadingSocksServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def __init__(self, engine: "SSHForwardEngine") -> None:
        self.engine = engine
        super().__init__(("127.0.0.1", 0), _SocksHandler)


class SSHForwardEngine:
    """Authenticated SSH client exposing a local dynamic SOCKS5 proxy."""

    def __init__(
        self,
        *,
        username: str,
        password: str | None = None,
        key_filename: str | None = None,
        key_passphrase: str | None = None,
        known_hosts_path: str | Path | None = None,
        timeout: float = 12.0,
    ) -> None:
        if not isinstance(username, str) or not username.strip():
            raise ValueError("SSH username is required")
        self.username = username.strip()
        self.password = password or None
        self.key_filename = str(key_filename) if key_filename else None
        self.key_passphrase = key_passphrase or None
        self.known_hosts_path = Path(known_hosts_path) if known_hosts_path else None
        self.timeout = timeout
        self._state = ConnectionState.DISCONNECTED
        self._client = None
        self._transport = None
        self._server: _ThreadingSocksServer | None = None
        self._server_thread: threading.Thread | None = None
        self._lock = threading.RLock()

    @property
    def name(self) -> str:
        return "SSH dynamic SOCKS5 forwarding"

    @property
    def state(self) -> ConnectionState:
        with self._lock:
            return self._state

    @property
    def local_proxy_address(self) -> tuple[str, int] | None:
        with self._lock:
            if self._server is None:
                return None
            host, port = self._server.server_address
            return str(host), int(port)

    def validate_profile(self, profile: ConnectionProfile) -> None:
        if not isinstance(profile, ConnectionProfile):
            raise TypeError("SSH engine requires a ConnectionProfile")
        if profile.transport is not Transport.SSH:
            raise ValueError("SSH engine only accepts SSH profiles")

    def connect(self, profile: ConnectionProfile) -> None:
        self.validate_profile(profile)
        with self._lock:
            if self._state is not ConnectionState.DISCONNECTED:
                raise SSHForwardError("SSH engine is already active")
            self._state = ConnectionState.CONNECTING
            try:
                import paramiko

                client = paramiko.SSHClient()
                self._client = client
                try:
                    client.load_system_host_keys()
                except OSError:
                    # A clean Windows account may not have a system known_hosts file yet.
                    pass
                if self.known_hosts_path and self.known_hosts_path.exists():
                    client.load_host_keys(str(self.known_hosts_path))
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(
                    hostname=profile.endpoint_host,
                    port=profile.endpoint_port,
                    username=self.username,
                    password=self.password,
                    key_filename=self.key_filename,
                    passphrase=self.key_passphrase,
                    timeout=self.timeout,
                    banner_timeout=self.timeout,
                    auth_timeout=self.timeout,
                    allow_agent=True,
                    look_for_keys=True,
                )
                transport = client.get_transport()
                self._transport = transport
                if transport is None or not transport.is_active() or not transport.is_authenticated():
                    raise SSHForwardError("SSH server did not establish an authenticated session")
                transport.set_keepalive(30)
                if self.known_hosts_path:
                    self.known_hosts_path.parent.mkdir(parents=True, exist_ok=True)
                    client.save_host_keys(str(self.known_hosts_path))

                server = _ThreadingSocksServer(self)
                self._server = server
                thread = threading.Thread(
                    target=server.serve_forever,
                    name="ApnaWin-SSH-SOCKS5",
                    daemon=True,
                )
                self._server_thread = thread
                thread.start()
                self._state = ConnectionState.CONNECTED
            except Exception as exc:
                self._state = ConnectionState.ERROR
                try:
                    self._close_resources()
                except Exception as cleanup_exc:
                    raise SSHForwardError(
                        f"SSH startup failed and cleanup also failed: {cleanup_exc}"
                    ) from exc
                self._state = ConnectionState.DISCONNECTED
                raise

    def _close_resources(self) -> None:
        server = self._server
        thread = self._server_thread
        if server is not None:
            if thread is not None and thread.is_alive():
                server.shutdown()
            server.server_close()
            self._server = None
            self._server_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=2)
        client = self._client
        if client is not None:
            client.close()
            self._client = None
        self._transport = None

    def disconnect(self) -> None:
        with self._lock:
            if self._state is ConnectionState.DISCONNECTED:
                return
            self._state = ConnectionState.DISCONNECTING
            try:
                self._close_resources()
            except Exception:
                self._state = ConnectionState.ERROR
                raise
            self._state = ConnectionState.DISCONNECTED
