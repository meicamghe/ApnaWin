import socket
import socketserver
import sys
import types

import pytest

from apnawin.domain.profile import ConnectionProfile, Transport
from apnawin.domain.state import ConnectionState
from apnawin.engines.ssh_forward import SSHForwardEngine


class FakeTransport:
    def __init__(self):
        self.active = True
        self.authenticated = True
        self.channels = []

    def is_active(self):
        return self.active

    def is_authenticated(self):
        return self.authenticated

    def set_keepalive(self, interval):
        self.keepalive_interval = interval

    def open_channel(self, kind, destination, origin, timeout=None):
        assert kind == "direct-tcpip"
        assert destination == ("example.org", 443)
        local, peer = socket.socketpair()
        self.channels.append((local, peer))
        return local


class FakeSSHClient:
    def __init__(self):
        self.transport = FakeTransport()
        self.closed = False
        self.connect_args = None

    def load_system_host_keys(self):
        pass

    def set_missing_host_key_policy(self, _policy):
        pass

    def connect(self, **kwargs):
        self.connect_args = kwargs

    def get_transport(self):
        return self.transport

    def save_host_keys(self, _path):
        pass

    def close(self):
        self.closed = True
        self.transport.active = False


def _read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise OSError("unexpected EOF in test stream")
        data.extend(chunk)
    return bytes(data)


@pytest.fixture
def ssh_profile():
    return ConnectionProfile("SSH", Transport.SSH, "ssh.example.org", 443)


@pytest.fixture
def fake_paramiko(monkeypatch):
    client = FakeSSHClient()
    module = types.SimpleNamespace(
        SSHClient=lambda: client,
        AutoAddPolicy=type("AutoAddPolicy", (), {}),
    )
    monkeypatch.setitem(sys.modules, "paramiko", module)
    return client


def test_ssh_engine_authenticates_and_starts_loopback_socks(ssh_profile, fake_paramiko):
    engine = SSHForwardEngine(username="alice", password="secret")
    engine.connect(ssh_profile)

    assert engine.state is ConnectionState.CONNECTED
    assert engine.local_proxy_address[0] == "127.0.0.1"
    assert engine.local_proxy_address[1] > 0
    assert fake_paramiko.connect_args["hostname"] == "ssh.example.org"
    assert fake_paramiko.connect_args["username"] == "alice"
    assert fake_paramiko.connect_args["password"] == "secret"
    assert fake_paramiko.transport.keepalive_interval == 30

    proxy = socket.create_connection(engine.local_proxy_address, timeout=2)
    proxy.sendall(b"\x05\x01\x00")
    assert _read_exact(proxy, 2) == b"\x05\x00"
    host = b"example.org"
    proxy.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + (443).to_bytes(2, "big"))
    assert _read_exact(proxy, 10) == b"\x05\x00\x00\x01" + bytes(6)

    remote_channel, peer = fake_paramiko.transport.channels[0]
    proxy.sendall(b"hello")
    assert _read_exact(peer, 5) == b"hello"
    peer.sendall(b"world")
    assert _read_exact(proxy, 5) == b"world"
    proxy.close()
    peer.close()
    engine.disconnect()

    assert engine.state is ConnectionState.DISCONNECTED
    assert engine.local_proxy_address is None
    assert fake_paramiko.closed


def test_ssh_engine_rejects_non_ssh_profile():
    engine = SSHForwardEngine(username="alice")
    profile = ConnectionProfile("SOCKS", Transport.SOCKS, "127.0.0.1", 1080)
    with pytest.raises(ValueError, match="only accepts SSH"):
        engine.validate_profile(profile)


def test_ssh_engine_requires_username():
    with pytest.raises(ValueError, match="username is required"):
        SSHForwardEngine(username=" ")


def test_ssh_authentication_failure_resets_engine_state(ssh_profile, monkeypatch):
    class FailingClient(FakeSSHClient):
        def connect(self, **kwargs):
            raise OSError("authentication failed")

    client = FailingClient()
    monkeypatch.setitem(
        sys.modules,
        "paramiko",
        types.SimpleNamespace(
            SSHClient=lambda: client,
            AutoAddPolicy=type("AutoAddPolicy", (), {}),
        ),
    )
    engine = SSHForwardEngine(username="alice", password="wrong")
    with pytest.raises(OSError, match="authentication failed"):
        engine.connect(ssh_profile)
    assert engine.state is ConnectionState.DISCONNECTED
    assert engine.local_proxy_address is None
    assert client.closed



def test_ssh_engine_passes_private_key_and_passphrase_to_paramiko(ssh_profile, fake_paramiko):
    engine = SSHForwardEngine(
        username="alice",
        password="account-password",
        key_filename="C:/keys/id_ed25519",
        key_passphrase="key-passphrase",
    )
    engine.connect(ssh_profile)
    assert fake_paramiko.connect_args["password"] == "account-password"
    assert fake_paramiko.connect_args["key_filename"] == "C:/keys/id_ed25519"
    assert fake_paramiko.connect_args["passphrase"] == "key-passphrase"
    engine.disconnect()



def test_disconnect_cleanup_failure_can_be_retried(ssh_profile, monkeypatch):
    class FlakyCloseClient(FakeSSHClient):
        fail_close = True

        def close(self):
            if self.fail_close:
                raise OSError("close failed")
            super().close()

    client = FlakyCloseClient()
    monkeypatch.setitem(
        sys.modules,
        "paramiko",
        types.SimpleNamespace(
            SSHClient=lambda: client,
            AutoAddPolicy=type("AutoAddPolicy", (), {}),
        ),
    )
    engine = SSHForwardEngine(username="alice", password="secret")
    engine.connect(ssh_profile)
    with pytest.raises(OSError, match="close failed"):
        engine.disconnect()
    assert engine.state is ConnectionState.ERROR

    client.fail_close = False
    engine.disconnect()
    assert engine.state is ConnectionState.DISCONNECTED
    assert client.closed



def test_real_paramiko_server_auth_and_tcp_forwarding(tmp_path):
    import threading
    import paramiko

    class EchoHandler(socketserver.BaseRequestHandler):
        def handle(self):
            while True:
                data = self.request.recv(4096)
                if not data:
                    return
                self.request.sendall(data)

    class EchoServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    class ServerAuth(paramiko.ServerInterface):
        def __init__(self):
            self.destinations = {}

        def check_auth_password(self, username, password):
            if username == "test-user" and password == "test-password":
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "password"

        def check_channel_direct_tcpip_request(self, chanid, origin, destination):
            self.destinations[chanid] = destination
            return paramiko.OPEN_SUCCEEDED

    class LocalSSHServer:
        def __init__(self, echo_address):
            self.echo_address = echo_address
            self.listener = socket.socket()
            self.listener.bind(("127.0.0.1", 0))
            self.listener.listen(1)
            self.listener.settimeout(0.2)
            self.address = self.listener.getsockname()
            self.host_key = paramiko.RSAKey.generate(2048)
            self.transport = None
            self.stop_event = threading.Event()
            self.thread = threading.Thread(target=self._run, daemon=True)
            self.thread.start()

        def _run(self):
            connection = None
            while not self.stop_event.is_set():
                try:
                    connection, _peer = self.listener.accept()
                    break
                except socket.timeout:
                    continue
                except OSError:
                    return
            if connection is None:
                return
            self.transport = paramiko.Transport(connection)
            self.transport.add_server_key(self.host_key)
            interface = ServerAuth()
            try:
                self.transport.start_server(server=interface)
                while self.transport.is_active():
                    channel = self.transport.accept(0.2)
                    if channel is None:
                        continue
                    destination = interface.destinations.get(channel.get_id())
                    if destination != self.echo_address:
                        channel.close()
                        continue
                    threading.Thread(
                        target=self._relay_channel,
                        args=(channel, self.echo_address),
                        daemon=True,
                    ).start()
            except Exception:
                pass
            finally:
                self.transport.close()

        @staticmethod
        def _relay_channel(channel, destination):
            def copy_stream(source, target):
                try:
                    while True:
                        data = source.recv(65536)
                        if not data:
                            return
                        target.sendall(data)
                except OSError:
                    return
                finally:
                    try:
                        shutdown_write = getattr(target, "shutdown_write", None)
                        if callable(shutdown_write):
                            shutdown_write()
                        else:
                            target.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            try:
                with socket.create_connection(destination, timeout=3) as remote:
                    remote.settimeout(None)
                    upstream = threading.Thread(
                        target=copy_stream, args=(channel, remote), daemon=True
                    )
                    downstream = threading.Thread(
                        target=copy_stream, args=(remote, channel), daemon=True
                    )
                    upstream.start()
                    downstream.start()
                    upstream.join()
                    downstream.join()
            except OSError:
                pass
            finally:
                channel.close()

        def close(self):
            self.stop_event.set()
            self.listener.close()
            if self.transport is not None:
                self.transport.close()
            self.thread.join(timeout=3)

    echo = EchoServer(("127.0.0.1", 0), EchoHandler)
    echo_thread = threading.Thread(target=echo.serve_forever, daemon=True)
    echo_thread.start()
    ssh_server = LocalSSHServer(echo.server_address)
    engine = SSHForwardEngine(
        username="test-user",
        password="test-password",
        known_hosts_path=tmp_path / "known_hosts",
    )
    try:
        profile = ConnectionProfile(
            "Local SSH integration",
            Transport.SSH,
            ssh_server.address[0],
            ssh_server.address[1],
        )
        engine.connect(profile)
        assert engine.state is ConnectionState.CONNECTED

        with socket.create_connection(engine.local_proxy_address, timeout=3) as proxy:
            proxy.sendall(b"\x05\x01\x00")
            assert _read_exact(proxy, 2) == b"\x05\x00"
            host = b"127.0.0.1"
            request = (
                b"\x05\x01\x00\x01"
                + socket.inet_aton(host.decode("ascii"))
                + echo.server_address[1].to_bytes(2, "big")
            )
            proxy.sendall(request)
            assert _read_exact(proxy, 10) == b"\x05\x00\x00\x01" + bytes(6)
            proxy.sendall(b"ApnaWin SSH integration")
            assert _read_exact(proxy, len(b"ApnaWin SSH integration")) == b"ApnaWin SSH integration"

        assert (tmp_path / "known_hosts").is_file()
    finally:
        engine.disconnect()
        ssh_server.close()
        echo.shutdown()
        echo.server_close()
        echo_thread.join(timeout=2)
