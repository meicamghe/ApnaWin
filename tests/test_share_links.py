import base64
import json

import pytest

from apnawin.engines.xray_process import inspect_tun_inbound
from apnawin.services.share_links import (
    ShareLinkError,
    build_xray_outbound,
    build_xray_tun_config,
    parse_share_link,
)


def test_parse_vless_reality_grpc_and_build_current_xray_outbound():
    link = parse_share_link(
        "vless://00000000-0000-4000-8000-000000000001@edge.example:443"
        "?encryption=none&security=reality&type=grpc&sni=cover.example"
        "&fp=chrome&pbk=public-key&sid=0123&serviceName=tunnel#Reality%20Node"
    )
    outbound = build_xray_outbound(link)

    assert link.name == "Reality Node"
    assert link.protocol == "vless"
    assert outbound["settings"] == {
        "address": "edge.example",
        "port": 443,
        "id": "00000000-0000-4000-8000-000000000001",
        "encryption": "none",
    }
    assert outbound["streamSettings"]["network"] == "grpc"
    assert outbound["streamSettings"]["security"] == "reality"
    assert outbound["streamSettings"]["realitySettings"] == {
        "serverName": "cover.example",
        "password": "public-key",
        "fingerprint": "chrome",
        "shortId": "0123",
    }
    assert outbound["streamSettings"]["grpcSettings"]["serviceName"] == "tunnel"


def test_parse_vmess_aead_ws_and_build_tls_settings():
    payload = {
        "v": "2",
        "ps": "VMess edge",
        "add": "vmess.example",
        "port": "8443",
        "id": "00000000-0000-4000-8000-000000000001",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "host": "cdn.example",
        "path": "/v2",
        "tls": "tls",
        "sni": "sni.example",
        "fp": "chrome",
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    link = parse_share_link("vmess://" + encoded)
    outbound = build_xray_outbound(link)

    assert link.name == "VMess edge"
    assert outbound["settings"]["id"] == payload["id"]
    assert outbound["settings"]["security"] == "auto"
    assert outbound["streamSettings"]["network"] == "websocket"
    assert outbound["streamSettings"]["wsSettings"] == {
        "path": "/v2",
        "host": "cdn.example",
    }
    assert outbound["streamSettings"]["tlsSettings"]["serverName"] == "sni.example"


def test_parse_trojan_tls_websocket():
    link = parse_share_link(
        "trojan://p%40ss%3Aword@trojan.example:443?security=tls&type=ws"
        "&sni=front.example&host=cdn.example&path=%2Fgate#Trojan"
    )
    outbound = build_xray_outbound(link)

    assert link.credential == "p@ss:word"
    assert outbound["protocol"] == "trojan"
    assert outbound["settings"]["password"] == "p@ss:word"
    assert outbound["streamSettings"]["network"] == "websocket"
    assert outbound["streamSettings"]["wsSettings"] == {
        "path": "/gate",
        "host": "cdn.example",
    }


def test_parse_shadowsocks_plain_and_sip002_base64_userinfo():
    plain = parse_share_link("ss://aes-128-gcm:secret@ss.example:8388#Plain")
    user_info = base64.urlsafe_b64encode(b"chacha20-poly1305:top-secret").decode().rstrip("=")
    encoded = parse_share_link(f"ss://{user_info}@ss2.example:443#Encoded")

    assert plain.cipher == "aes-128-gcm"
    assert plain.credential == "secret"
    assert encoded.cipher == "chacha20-poly1305"
    assert encoded.credential == "top-secret"
    assert build_xray_outbound(encoded)["settings"]["method"] == "chacha20-poly1305"


def test_parse_legacy_shadowsocks_base64_uri():
    payload = base64.urlsafe_b64encode(
        b"aes-256-gcm:legacy-password@legacy.example:8388"
    ).decode().rstrip("=")
    link = parse_share_link(f"ss://{payload}#Legacy")
    assert link.server == "legacy.example"
    assert link.port == 8388
    assert link.cipher == "aes-256-gcm"
    assert link.credential == "legacy-password"


def test_build_tun_config_has_one_proxy_default_route():
    link = parse_share_link(
        "vless://00000000-0000-4000-8000-000000000001@node.example:443"
        "?security=tls&sni=node.example"
    )
    config = build_xray_tun_config(link)
    inbound = inspect_tun_inbound(config)

    assert inbound.routes == ("0.0.0.0/0", "::/0")
    assert config["outbounds"][0]["tag"] == "proxy"
    assert config["routing"]["rules"] == [
        {
            "type": "field",
            "inboundTag": ["system-tun"],
            "outboundTag": "proxy",
        }
    ]


@pytest.mark.parametrize(
    "link, message",
    [
        ("vless://id@node.example:443?security=reality", "public key"),
        ("vless://id@node.example:443?security=unknown", "security mode"),
        ("vmess://not-base64!", "Base64"),
        ("trojan://@node.example:443", "password"),
        ("ss://aes-128-gcm:secret@node.example:8388?plugin=obfs", "plugins"),
        ("vmess://", "Base64"),
    ],
)
def test_rejects_malformed_or_unsupported_share_links(link, message):
    with pytest.raises(ShareLinkError, match=message):
        parse_share_link(link)


def test_vmess_legacy_nonzero_alter_id_is_rejected():
    payload = {
        "add": "vmess.example",
        "port": "443",
        "id": "00000000-0000-4000-8000-000000000001",
        "aid": "16",
    }
    encoded = base64.b64encode(json.dumps(payload).encode()).decode()
    with pytest.raises(ShareLinkError, match="alterId"):
        parse_share_link("vmess://" + encoded)


def test_share_link_repr_does_not_expose_password():
    link = parse_share_link("trojan://super-secret@node.example:443#node")
    assert "super-secret" not in repr(link)
