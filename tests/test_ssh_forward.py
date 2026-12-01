import socket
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

    proxy = socket.create_connection(engine.local_proxy_address, timeout=2)
    proxy.sendall(b"\x05\x01\x00")
    assert proxy.recv(2) == b"\x05\x00"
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
