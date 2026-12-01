"""Standard proxy share-link parsing and Xray TUN config generation.

Supported schemes: VLESS, VMess (AEAD-era links), Trojan and Shadowsocks.
Provider-specific values are copied from the link; unsupported transports and
Shadowsocks plugins are rejected instead of guessed.
"""
from __future__ import annotations

import base64
import binascii
import json
import uuid
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from apnawin.domain.profile import ConnectionProfile, Transport


class ShareLinkError(ValueError):
    """Raised when a proxy share link is malformed or unsupported."""


@dataclass(frozen=True)
class ParsedShareLink:
    protocol: str
    name: str
    server: str
    port: int
    credential: str = field(repr=False)
    cipher: str | None = None
    encryption: str | None = None
    flow: str | None = None
    network: str = "raw"
    security: str = "none"
    sni: str | None = None
    fingerprint: str | None = None
    public_key: str | None = None
    short_id: str | None = None
    path: str | None = None
    host: str | None = None
    service_name: str | None = None
    mode: str | None = None
    alpn: tuple[str, ...] = ()
    allow_insecure: bool = False


def _decode_base64(value: str) -> bytes:
    compact = value.strip()
    if not compact:
        raise ShareLinkError("share link contains an empty Base64 payload")
    compact += "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(compact, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ShareLinkError("share link contains invalid Base64 data") from exc


def _query_values(query: str) -> dict[str, str]:
    pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=False)
    values: dict[str, str] = {}
    for key, value in pairs:
        if key in values:
            raise ShareLinkError(f"share link repeats query parameter {key!r}")
        values[key] = value
    return values


def _bool_value(value: str | None) -> bool:
    if value is None or value == "":
        return False
    lowered = value.casefold()
    if lowered in {"1", "true", "yes"}:
        return True
    if lowered in {"0", "false", "no"}:
        return False
    raise ShareLinkError("allowInsecure must be true or false")


def _transport(value: str | None) -> str:
    name = (value or "tcp").strip().casefold()
    mapping = {
        "tcp": "raw",
        "raw": "raw",
        "ws": "websocket",
        "websocket": "websocket",
        "grpc": "grpc",
        "xhttp": "xhttp",
        "splithttp": "xhttp",
        "httpupgrade": "httpupgrade",
    }
    if name not in mapping:
        raise ShareLinkError(f"unsupported share-link transport {name!r}")
    return mapping[name]


def _endpoint(name: str, server: str | None, port: int | None) -> tuple[str, int, str]:
    if not isinstance(server, str) or not server.strip():
        raise ShareLinkError("share link is missing a server address")
    if isinstance(port, bool) or not isinstance(port, int):
        raise ShareLinkError("share link is missing a numeric port")
    display_name = name.strip() if isinstance(name, str) else ""
    if not display_name:
        display_name = f"Proxy {server}:{port}"
    try:
        profile = ConnectionProfile(display_name, Transport.XRAY, server.strip(), port)
    except (TypeError, ValueError) as exc:
        raise ShareLinkError(str(exc)) from exc
    return profile.endpoint_host, profile.endpoint_port, profile.name


def _parsed_url(raw: str, schemes: set[str]):
    try:
        parsed = urlsplit(raw.strip())
        port = parsed.port
    except ValueError as exc:
        raise ShareLinkError("share link has an invalid host or port") from exc
    if parsed.scheme.casefold() not in schemes:
        raise ShareLinkError("unsupported proxy share-link scheme")
    if not parsed.hostname or port is None:
        raise ShareLinkError("share link must include a host and port")
    return parsed, port


def _parse_vless(raw: str) -> ParsedShareLink:
    parsed, port = _parsed_url(raw, {"vless"})
    user_id = unquote(parsed.username or "")
    if not user_id or len(user_id.encode("utf-8")) > 128:
        raise ShareLinkError("VLESS user ID must contain 1 to 128 UTF-8 bytes")
    if parsed.password is not None:
        raise ShareLinkError("VLESS share link must not include a password field")
    query = _query_values(parsed.query)
    encryption = query.get("encryption", "none") or "none"
    security = query.get("security", "none").casefold()
    if security not in {"none", "tls", "reality"}:
        raise ShareLinkError(f"unsupported VLESS security mode {security!r}")
    network = _transport(query.get("type"))
    name = unquote(parsed.fragment)
    server, port, name = _endpoint(name, parsed.hostname, port)
    alpn = tuple(item.strip() for item in query.get("alpn", "").split(",") if item.strip())
    public_key = query.get("pbk") or query.get("password")
    short_id = query.get("sid") or query.get("shortId")
    if security == "reality" and not public_key:
        raise ShareLinkError("VLESS REALITY link is missing its public key (pbk)")
    service_name = query.get("serviceName") or query.get("service_name") or query.get("path")
    if network == "grpc" and not service_name:
        raise ShareLinkError("VLESS gRPC link is missing its serviceName")
    return ParsedShareLink(
        protocol="vless",
        name=name,
        server=server,
        port=port,
        credential=user_id,
        encryption=encryption,
        flow=query.get("flow") or None,
        network=network,
        security=security,
        sni=query.get("sni") or None,
        fingerprint=query.get("fp") or None,
        public_key=public_key,
        short_id=short_id,
        path=query.get("path") or None,
        host=query.get("host") or None,
        service_name=service_name or None,
        mode=query.get("mode") or None,
        alpn=alpn,
        allow_insecure=_bool_value(query.get("allowInsecure")),
    )


def _parse_vmess(raw: str) -> ParsedShareLink:
    payload = raw.strip().split("://", 1)[1].split("#", 1)[0]
    try:
        document = json.loads(_decode_base64(payload).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ShareLinkError("VMess share link does not contain valid JSON") from exc
    if not isinstance(document, dict):
        raise ShareLinkError("VMess share-link JSON must be an object")
    user_id = str(document.get("id", "")).strip()
    if not user_id:
        raise ShareLinkError("VMess share link is missing its user ID")
    try:
        uuid.UUID(user_id)
    except ValueError as exc:
        raise ShareLinkError("VMess user ID must be a UUID") from exc
    try:
        alter_id = int(document.get("aid", document.get("alterId", 0)) or 0)
    except (TypeError, ValueError) as exc:
        raise ShareLinkError("VMess alterId must be an integer") from exc
    if alter_id != 0:
        raise ShareLinkError(
            "VMess alterId is not supported by the bundled Xray-core AEAD implementation"
        )
    try:
        port = int(document.get("port"))
    except (TypeError, ValueError) as exc:
        raise ShareLinkError("VMess share link is missing a numeric port") from exc
    network = _transport(str(document.get("net", "tcp")))
    header_type = str(document.get("type", "none")).casefold()
    if header_type not in {"", "none"}:
        raise ShareLinkError(f"unsupported VMess TCP header type {header_type!r}")
    tls_value = str(document.get("tls", "")).casefold()
    security = "tls" if tls_value in {"tls", "true", "1"} else "none"
    cipher = str(document.get("scy") or document.get("security") or "auto")
    if cipher not in {"auto", "aes-128-gcm", "chacha20-poly1305"}:
        raise ShareLinkError(f"unsupported VMess AEAD security value {cipher!r}")
    server, port, name = _endpoint(
        str(document.get("ps") or ""), str(document.get("add") or ""), port
    )
    alpn_value = document.get("alpn") or ""
    if isinstance(alpn_value, list):
        alpn = tuple(str(item).strip() for item in alpn_value if str(item).strip())
    else:
        alpn = tuple(item.strip() for item in str(alpn_value).split(",") if item.strip())
    service_name = str(document.get("serviceName") or document.get("path") or "") or None
    if network == "grpc" and not service_name:
        raise ShareLinkError("VMess gRPC link is missing its serviceName")
    host_value = document.get("host") or None
    if isinstance(host_value, list):
        host_value = host_value[0] if host_value else None
    return ParsedShareLink(
        protocol="vmess",
        name=name,
        server=server,
        port=port,
        credential=user_id,
        cipher=cipher,
        network=network,
        security=security,
        sni=str(document.get("sni") or "") or None,
        fingerprint=str(document.get("fp") or "") or None,
        path=str(document.get("path") or "") or None,
        host=str(host_value) if host_value else None,
        service_name=service_name,
        alpn=alpn,
        allow_insecure=_bool_value(str(document.get("allowInsecure", ""))),
    )


def _parse_trojan(raw: str) -> ParsedShareLink:
    parsed, port = _parsed_url(raw, {"trojan"})
    password = unquote(parsed.username or "")
    if parsed.password is not None:
        password += ":" + unquote(parsed.password)
    if not password:
        raise ShareLinkError("Trojan share link is missing its password")
    query = _query_values(parsed.query)
    security = query.get("security", "tls").casefold()
    if security not in {"none", "tls"}:
        raise ShareLinkError(f"unsupported Trojan security mode {security!r}")
    network = _transport(query.get("type"))
    server, port, name = _endpoint(unquote(parsed.fragment), parsed.hostname, port)
    alpn = tuple(item.strip() for item in query.get("alpn", "").split(",") if item.strip())
    service_name = query.get("serviceName") or query.get("path")
    if network == "grpc" and not service_name:
        raise ShareLinkError("Trojan gRPC link is missing its serviceName")
    return ParsedShareLink(
        protocol="trojan",
        name=name,
        server=server,
        port=port,
        credential=password,
        network=network,
        security=security,
        sni=query.get("sni") or None,
        fingerprint=query.get("fp") or None,
        path=query.get("path") or None,
        host=query.get("host") or None,
        service_name=service_name or None,
        mode=query.get("mode") or None,
        alpn=alpn,
        allow_insecure=_bool_value(query.get("allowInsecure")),
    )


def _parse_shadowsocks(raw: str) -> ParsedShareLink:
    parsed = urlsplit(raw.strip())
    if parsed.scheme.casefold() != "ss":
        raise ShareLinkError("unsupported Shadowsocks share-link scheme")
    query = _query_values(parsed.query)
    if "plugin" in query:
        raise ShareLinkError("Shadowsocks share-link plugins are not supported yet")
    if parsed.hostname and parsed.port and parsed.username:
        user_info = unquote(parsed.username)
        if parsed.password is not None:
            user_info += ":" + unquote(parsed.password)
        if ":" not in user_info:
            try:
                user_info = _decode_base64(user_info).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ShareLinkError("Shadowsocks user info is not valid UTF-8") from exc
        server = parsed.hostname
        port = parsed.port
        name = unquote(parsed.fragment)
    else:
        payload = (parsed.netloc + parsed.path).split("?", 1)[0].split("#", 1)[0]
        try:
            decoded = _decode_base64(payload).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ShareLinkError("legacy Shadowsocks payload is not valid UTF-8") from exc
        nested = urlsplit("ss://" + decoded)
        if not nested.hostname or nested.port is None or not nested.username:
            raise ShareLinkError("legacy Shadowsocks payload must contain method:password@host:port")
        user_info = unquote(nested.username)
        if nested.password is not None:
            user_info += ":" + unquote(nested.password)
        server = nested.hostname
        port = nested.port
        name = unquote(parsed.fragment) or unquote(nested.fragment)
    if ":" not in user_info:
        raise ShareLinkError("Shadowsocks user info must contain method:password")
    method, password = user_info.split(":", 1)
    if not method or not password:
        raise ShareLinkError("Shadowsocks method and password are required")
    server, port, name = _endpoint(name, server, port)
    return ParsedShareLink(
        protocol="shadowsocks",
        name=name,
        server=server,
        port=port,
        credential=password,
        cipher=method,
        network="raw",
        security="none",
    )


def parse_share_link(raw: str) -> ParsedShareLink:
    """Parse one standard proxy share URI without logging or exposing its secret."""
    if not isinstance(raw, str) or not raw.strip():
        raise ShareLinkError("paste one non-empty proxy share link")
    scheme = raw.strip().split("://", 1)[0].casefold() if "://" in raw else ""
    parsers = {
        "vless": _parse_vless,
        "vmess": _parse_vmess,
        "trojan": _parse_trojan,
        "ss": _parse_shadowsocks,
    }
    parser = parsers.get(scheme)
    if parser is None:
        raise ShareLinkError(f"unsupported proxy share-link scheme {scheme!r}")
    try:
        return parser(raw.strip())
    except ShareLinkError:
        raise
    except (UnicodeError, ValueError, TypeError) as exc:
        raise ShareLinkError(f"invalid {scheme.upper()} share link: {exc}") from exc


def build_xray_outbound(link: ParsedShareLink) -> dict:
    """Convert parsed provider fields into the bundled Xray-core outbound schema."""
    settings: dict = {"address": link.server, "port": link.port}
    if link.protocol == "vless":
        settings.update({"id": link.credential, "encryption": link.encryption or "none"})
        if link.flow:
            settings["flow"] = link.flow
    elif link.protocol == "vmess":
        settings.update({"id": link.credential, "security": link.cipher or "auto"})
    elif link.protocol == "trojan":
        settings["password"] = link.credential
    elif link.protocol == "shadowsocks":
        settings.update({"method": link.cipher, "password": link.credential})
    else:
        raise ShareLinkError(f"unsupported outbound protocol {link.protocol!r}")

    outbound = {"tag": "proxy", "protocol": link.protocol, "settings": settings}
    stream: dict = {"network": link.network, "security": link.security}
    if link.security == "tls":
        tls: dict = {"serverName": link.sni or link.server}
        if link.fingerprint:
            tls["fingerprint"] = link.fingerprint
        if link.alpn:
            tls["alpn"] = list(link.alpn)
        if link.allow_insecure:
            tls["allowInsecure"] = True
        stream["tlsSettings"] = tls
    elif link.security == "reality":
        if link.protocol != "vless" or not link.public_key:
            raise ShareLinkError("REALITY is supported only for VLESS links with a public key")
        reality: dict = {
            "serverName": link.sni or link.server,
            "password": link.public_key,
        }
        if link.fingerprint:
            reality["fingerprint"] = link.fingerprint
        if link.short_id is not None:
            reality["shortId"] = link.short_id
        stream["realitySettings"] = reality

    if link.network == "websocket":
        ws: dict = {"path": link.path or "/"}
        if link.host:
            ws["host"] = link.host
        stream["wsSettings"] = ws
    elif link.network == "grpc":
        grpc: dict = {"serviceName": link.service_name or ""}
        if link.host:
            grpc["authority"] = link.host
        stream["grpcSettings"] = grpc
    elif link.network == "xhttp":
        xhttp: dict = {"path": link.path or "/"}
        if link.host:
            xhttp["host"] = link.host
        if link.mode:
            xhttp["mode"] = link.mode
        stream["xhttpSettings"] = xhttp
    elif link.network == "httpupgrade":
        httpupgrade: dict = {"path": link.path or "/"}
        if link.host:
            httpupgrade["host"] = link.host
        stream["httpupgradeSettings"] = httpupgrade

    outbound["streamSettings"] = stream
    return outbound


def build_xray_tun_config(link: ParsedShareLink) -> dict:
    """Build the project's strict dual-stack Windows TUN envelope around one outbound."""
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "protocol": "tun",
                "port": 0,
                "tag": "system-tun",
                "settings": {
                    "name": "ApnaWin",
                    "desc": "Wintun",
                    "mtu": 1500,
                    "gateway": ["10.255.0.1/30", "fd42:6170:6e61:7769::1/64"],
                    "dns": ["1.1.1.1", "2606:4700:4700::1111"],
                    "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
                    "autoOutboundsInterface": "auto",
                    "autoSystemWfpBlockLeak": ["allexceptlan", "dns"],
                },
            }
        ],
        "outbounds": [
            build_xray_outbound(link),
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["system-tun"],
                    "outboundTag": "proxy",
                }
            ]
        },
    }
