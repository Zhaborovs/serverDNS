#!/usr/bin/env python3
"""
Combain-Mesh threaded HTTP API server.

Endpoints:
  - Mesh peer (HMAC-SHA256 authenticated via X-Mesh-Sig + X-Mesh-Timestamp, peer/local socket only):
      GET  /mesh/health
      POST /mesh/sync
      POST /mesh/update
  - Client (SCRAM-SHA-256-PLUS / Token + HWID enforcement):
      POST /api/v1/client/login
      GET  /api/v1/client/bootstrap
      GET  /api/v1/client/apple-doh.mobileconfig
      GET  /u-json/<sub_token>
      GET  /u/<sub_token>
      GET  /go
  - Web Admin (Session cookie `__Host-combain_adm` + `X-CSRF-Token` + CSP nonce):
      GET  /<USERS_ADMIN_PATH>/
      GET  /<USERS_ADMIN_PATH>/api/sso-consume
      POST /<USERS_ADMIN_PATH>/api/login
      POST /<USERS_ADMIN_PATH>/api/logout
      GET  /<USERS_ADMIN_PATH>/api/session
      GET  /<USERS_ADMIN_PATH>/api/overview
      POST /<USERS_ADMIN_PATH>/api/users
      POST /<USERS_ADMIN_PATH>/api/users/action
      POST /<USERS_ADMIN_PATH>/api/dns/node
      POST /<USERS_ADMIN_PATH>/api/dns/external
      POST /<USERS_ADMIN_PATH>/api/dns/settings
      POST /<USERS_ADMIN_PATH>/api/dns/rules
      POST /<USERS_ADMIN_PATH>/api/dns/wg-tunnel
      POST /<USERS_ADMIN_PATH>/api/admin/jump-node
      POST /<USERS_ADMIN_PATH>/api/sync-now
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import hashlib
import hmac
from http import cookies as http_cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.parse
import uuid

from .mesh_db import (
    SCRAM_DEFAULT_ITERATIONS,
    SELF_RESET_COOLDOWN_MS,
    MeshDB,
    compute_spki_pin_from_cert_der,
    compute_spki_pin_from_pem_file,
    extract_dot_hostname_for_entry,
    extract_first_pem_cert_der,
    from_base64url_nopad,
    generate_access_code,
    infer_device_name_from_ua,
    normalize_access_code,
    normalize_doh_url_input,
    normalize_dot_url_input,
    normalize_username,
    now_ms,
    parse_scram_verifier,
    sanitize_country_code,
    sanitize_device_name,
    to_base64url_nopad,
    validate_hwid,
)
from .mesh_sync import (
    DEFAULT_API_PORT,
    DEFAULT_MAX_SKEW_SEC,
    MESH_REGISTER_HTTPS_PATH,
    MeshSyncEngine,
    reconcile_wireguard_peers,
    sign_mesh_request,
    verify_mesh_request,
)
from ..py_helpers.warp_manager import (
    check_wg_tunnel_health,
    disable_wg_tunnel,
    discover_opera_servers,
    enable_custom_proxy_tunnel,
    enable_custom_wg_tunnel,
    enable_mesh_peer_tunnel,
    enable_opera_tunnel,
    enable_warp_tunnel,
    get_local_wg_state,
    reconcile_local_dns_routing,
    set_bypass_failover_policy,
)


SCRAM_GS2_HEADER = "p=tls-server-end-point,,"
SCRAM_SESSION_TTL_SEC = 60.0
MOBILECONFIG_TICKET_TTL_SEC = 300
ADMIN_SSO_TICKET_TTL_SEC = 30
ADMIN_SESSION_TTL_SEC = 12 * 3600
MAX_JSON_BODY_BYTES = 65_536
MAX_MESH_SYNC_BODY_BYTES = 4 * 1024 * 1024

DEFAULT_SERVER_STATE_DIR = Path("/etc/server-combain")
DEFAULT_IP_AUTH_CERT_PATH = DEFAULT_SERVER_STATE_DIR / "nginx" / "conf.d" / "ip_auth.crt"

# Anti-TSPU constants (aligned with scripts/py_helpers/xui_db_manager.py)
DIRECT_XHTTP_XMUX = {
    "maxConcurrency": "4-8",
    "cMaxLifetimeMs": "300000-600000",
    "hMaxRequestTimes": "200-400",
    "hMaxReusableSecs": "600-1200",
}

BROWSER_MASK_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
}

ANTI_TSPU_FINALMASK = {
    "tcp": [
        {
            "type": "fragment",
            "settings": {
                "packets": "1-1",
                "length": "10-25",
                "delay": "5-10",
                "lengths": ["10-25"],
                "delays": ["5-10"],
            },
        }
    ]
}

FALLBACK_PRIVATE_CIDRS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]

FALLBACK_RU_BYPASS_DOMAINS = [
    "gosuslugi.ru",
    "esia.gosuslugi.ru",
    "gu-st.ru",
    "nalog.ru",
    "mos.ru",
    "gov.ru",
    "pochta.ru",
    "max.ru",
    "oneme.ru",
    "vk.com",
    "vk.me",
    "vk.ru",
    "vkvideo.ru",
    "userapi.com",
    "mail.ru",
    "ok.ru",
    "sberbank.ru",
    "sberbank.com",
    "sber.ru",
    "tbank.ru",
    "tinkoff.ru",
    "alfabank.ru",
    "vtb.ru",
    "gazprombank.ru",
    "raiffeisen.ru",
    "nspk.ru",
    "mirpay.ru",
    "yoomoney.ru",
    "ozon.ru",
    "wildberries.ru",
    "wb.ru",
    "yandex.ru",
    "ya.ru",
    "kinopoisk.ru",
    "dzen.ru",
    "rutube.ru",
    "avito.ru",
    "2gis.ru",
    "rzd.ru",
    "mts.ru",
    "megafon.ru",
    "beeline.ru",
    "t2.ru",
    "rt.ru",
]


def _load_ru_bypass_rules_builder():
    """Import `build_ru_bypass_routing_rules` from xui_db_manager if available."""
    repo_root = Path(__file__).resolve().parents[2]
    root_str = str(repo_root)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    try:
        from scripts.py_helpers import xui_db_manager  # type: ignore

        fn = getattr(xui_db_manager, "build_ru_bypass_routing_rules", None)
        if callable(fn):
            return fn
    except Exception:
        pass
    return None


def get_ru_bypass_routing_rules(exclude_domains: list[str] | None = None) -> list[dict[str, Any]]:
    """Return Xray routing rules for direct RU/MAX/Gosuslugi/banks & LAN split-tunneling."""
    builder = _load_ru_bypass_rules_builder()
    if builder is not None:
        try:
            rules = builder(exclude_domains=exclude_domains)
            if isinstance(rules, list) and rules:
                return rules
        except Exception:
            pass

    rules: list[dict[str, Any]] = [
        {
            "type": "field",
            "ip": list(FALLBACK_PRIVATE_CIDRS),
            "outboundTag": "direct",
        }
    ]
    clean_excludes = [d.strip().lower() for d in (exclude_domains or []) if d and d.strip()]
    if clean_excludes:
        rules.append(
            {
                "type": "field",
                "domain": [f"domain:{d}" for d in clean_excludes],
                "outboundTag": "proxy",
            }
        )
    rules.append(
        {
            "type": "field",
            "domain": [f"domain:{d}" for d in FALLBACK_RU_BYPASS_DOMAINS]
            + [r"regexp:.*\.(ru|su|xn--p1ai)$"],
            "outboundTag": "direct",
        }
    )
    return rules


def build_vless_encryption(pub_key: str) -> str:
    """Build native VLESS Encryption client parameter (`mlkem768x25519plus.random.0rtt.<pub>`)."""
    key = (pub_key or "").strip()
    if not key:
        return "none"
    if key.startswith("mlkem768x25519plus."):
        return key
    return f"mlkem768x25519plus.random.0rtt.{key}"


def _wrap_client_xray_doc(
    remark: str,
    proxy_outbound: dict[str, Any],
    ru_rules: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a full client Xray JSON config doc (compatible with v2RayTun, v2rayNG, Happ)."""
    return {
        "remarks": remark,
        "log": {"loglevel": "warning"},
        "dns": {
            "tag": "dns_out",
            "queryStrategy": "UseIPv4",
            "servers": ["1.1.1.1", "8.8.8.8"],
        },
        "inbounds": [
            {
                "tag": "mixed",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic", "fakedns"],
                },
            },
            {
                "tag": "http",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "settings": {"userLevel": 8},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic", "fakedns"],
                },
            },
        ],
        "outbounds": [
            proxy_outbound,
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "network": "udp", "port": "443", "outboundTag": "block"},
                *json.loads(json.dumps(ru_rules)),
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
            ],
        },
    }


def _country_to_flag(country_code: str, role: str = "") -> str:
    cc = (country_code or "").strip().upper()
    if not cc and role == "ru_relay":
        cc = "RU"
    if len(cc) == 2 and cc.isascii() and cc.isalpha():
        return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))
    return "🌐"


def _node_label(node: dict[str, Any]) -> str:
    name = str(node.get("name") or "").strip()
    domain = str(node.get("base_domain") or "").strip()
    if name and domain:
        return f"{name} | {domain}"
    return name or domain or str(node.get("node_id") or "node")


def build_xray_json_subscription(
    user: dict[str, Any],
    healthy_nodes: list[dict[str, Any]],
    *,
    db: MeshDB | None = None,
    exclude_domains: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Generate multi-node Xray JSON array for all healthy mesh nodes (with country flags & IPv6 fallback)."""
    default_ru_rules = get_ru_bypass_routing_rules(exclude_domains=exclude_domains)
    docs: list[dict[str, Any]] = []
    client_uuid = str(user["uuid"])

    for node in healthy_nodes:
        domain = str(node.get("base_domain") or "").strip()
        if not domain:
            continue
        if db is not None and exclude_domains is None:
            node_excl = db.compile_effective_node_routing(
                str(node.get("node_id") or ""),
                wg_tunnel_active=True,
            ).get("all_rewritten_domains", [])
            ru_rules = get_ru_bypass_routing_rules(exclude_domains=node_excl)
        else:
            ru_rules = default_ru_rules
        flag = _country_to_flag(str(node.get("country_code") or ""), str(node.get("role") or ""))
        label = _node_label(node)
        vless_enc = build_vless_encryption(str(node.get("vless_pub_key") or ""))
        xhttp_path = str(node.get("xhttp_path") or "").strip()
        ws_path = str(node.get("ws_path") or "").strip()
        ipv6 = str(node.get("public_ipv6") or "").strip()

        endpoints = [(domain, "")]
        if ipv6:
            endpoints.append((ipv6, "-IPv6"))

        for addr, suffix in endpoints:
            if xhttp_path:
                docs.append(
                    _wrap_client_xray_doc(
                        f"{flag} Combain-Direct-XHTTP{suffix} [{label}]",
                        {
                            "tag": "proxy",
                            "protocol": "vless",
                            "settings": {
                                "vnext": [
                                    {
                                        "address": addr,
                                        "port": 443,
                                        "users": [{"id": client_uuid, "encryption": vless_enc}],
                                    }
                                ]
                            },
                            "streamSettings": {
                                "network": "xhttp",
                                "security": "tls",
                                "tlsSettings": {
                                    "serverName": domain,
                                    "fingerprint": "chrome",
                                    "alpn": ["h2"],
                                },
                                "xhttpSettings": {
                                    "path": f"/{xhttp_path.lstrip('/')}",
                                    "host": domain,
                                    "mode": "stream-one",
                                    "xPaddingBytes": "150-900",
                                    "headers": dict(BROWSER_MASK_HEADERS),
                                    "xmux": json.loads(json.dumps(DIRECT_XHTTP_XMUX)),
                                },
                                "finalmask": json.loads(json.dumps(ANTI_TSPU_FINALMASK)),
                            },
                        },
                        ru_rules,
                    )
                )

            if ws_path:
                docs.append(
                    _wrap_client_xray_doc(
                        f"{flag} Combain-Direct-WS{suffix} [{label}]",
                        {
                            "tag": "proxy",
                            "protocol": "vless",
                            "settings": {
                                "vnext": [
                                    {
                                        "address": addr,
                                        "port": 443,
                                        "users": [{"id": client_uuid, "encryption": vless_enc}],
                                    }
                                ]
                            },
                            "streamSettings": {
                                "network": "ws",
                                "security": "tls",
                                "tlsSettings": {
                                    "serverName": domain,
                                    "fingerprint": "chrome",
                                    "alpn": ["http/1.1"],
                                },
                                "wsSettings": {
                                    "path": f"/{ws_path.lstrip('/')}",
                                    "host": domain,
                                    "headers": dict(BROWSER_MASK_HEADERS),
                                },
                                "finalmask": json.loads(json.dumps(ANTI_TSPU_FINALMASK)),
                            },
                        },
                        ru_rules,
                    )
                )

    return docs


def _build_vless_uri(
    client_uuid: str,
    address: str,
    port: int,
    params: dict[str, str],
    name: str,
) -> str:
    host = address.strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    qs = urllib.parse.urlencode(params, safe="")
    frag = urllib.parse.quote(name, safe="")
    return f"vless://{client_uuid}@{host}:{port}?{qs}#{frag}"


def build_vless_base64_subscription(
    user: dict[str, Any],
    healthy_nodes: list[dict[str, Any]],
) -> str:
    """Generate Base64-encoded newline-separated `vless://` URI list for all healthy mesh nodes."""
    uris: list[str] = []
    client_uuid = str(user["uuid"])
    fm_json = json.dumps(ANTI_TSPU_FINALMASK, separators=(",", ":"))

    for node in healthy_nodes:
        domain = str(node.get("base_domain") or "").strip()
        if not domain:
            continue
        flag = _country_to_flag(str(node.get("country_code") or ""), str(node.get("role") or ""))
        label = _node_label(node)
        vless_enc = build_vless_encryption(str(node.get("vless_pub_key") or ""))
        xhttp_path = str(node.get("xhttp_path") or "").strip()
        ws_path = str(node.get("ws_path") or "").strip()
        ipv6 = str(node.get("public_ipv6") or "").strip()

        endpoints = [(domain, "")]
        if ipv6:
            endpoints.append((ipv6, "-IPv6"))

        for addr, suffix in endpoints:
            if xhttp_path:
                uris.append(
                    _build_vless_uri(
                        client_uuid,
                        addr,
                        443,
                        {
                            "encryption": vless_enc,
                            "type": "xhttp",
                            "security": "tls",
                            "sni": domain,
                            "host": domain,
                            "fp": "chrome",
                            "alpn": "h2",
                            "mode": "stream-one",
                            "path": f"/{xhttp_path.lstrip('/')}",
                            "fm": fm_json,
                        },
                        f"{flag} Combain-Direct-XHTTP{suffix} [{label}]",
                    )
                )

            if ws_path:
                uris.append(
                    _build_vless_uri(
                        client_uuid,
                        addr,
                        443,
                        {
                            "encryption": vless_enc,
                            "type": "ws",
                            "security": "tls",
                            "sni": domain,
                            "host": domain,
                            "fp": "chrome",
                            "alpn": "http/1.1",
                            "path": f"/{ws_path.lstrip('/')}",
                            "fm": fm_json,
                        },
                        f"{flag} Combain-Direct-WS{suffix} [{label}]",
                    )
                )

    return base64.b64encode("\n".join(uris).encode("utf-8")).decode("ascii")


# ----------------------------------------------------------------------
# Short-Lived Mobileconfig Tickets, Apple Profile Builder & Telegram Cards
# ----------------------------------------------------------------------


def create_mobileconfig_ticket(
    mesh_secret: str,
    user_id: str,
    node_id: str = "",
    ttl_sec: int = MOBILECONFIG_TICKET_TTL_SEC,
) -> str:
    """Create a 5-minute HMAC-signed ticket for iOS/macOS `.mobileconfig` downloads."""
    payload = {
        "u": str(user_id),
        "n": str(node_id or ""),
        "e": int(time.time()) + int(ttl_sec),
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = to_base64url_nopad(raw)
    sig = hmac.new(mesh_secret.encode("utf-8"), b"mcfg-v1:" + b64.encode("ascii"), hashlib.sha256).digest()[:16]
    return f"{b64}.{to_base64url_nopad(sig)}"


def verify_mobileconfig_ticket(mesh_secret: str, ticket: str) -> tuple[str, str] | None:
    """Verify 5-minute `.mobileconfig` HMAC ticket. Returns `(user_id, node_id)` or `None`."""
    if not mesh_secret or not ticket or "." not in ticket:
        return None
    b64, sig_part = ticket.strip().split(".", 1)
    try:
        actual_sig = from_base64url_nopad(sig_part)
        expected_sig = hmac.new(
            mesh_secret.encode("utf-8"),
            b"mcfg-v1:" + b64.encode("ascii"),
            hashlib.sha256,
        ).digest()[:16]
        if not hmac.compare_digest(actual_sig, expected_sig):
            return None
        data = json.loads(from_base64url_nopad(b64).decode("utf-8"))
        if int(data.get("e") or 0) < int(time.time()):
            return None
        uid = str(data.get("u") or "").strip()
        nid = str(data.get("n") or "").strip()
        return (uid, nid) if uid else None
    except Exception:
        return None


def _derive_admin_sso_key(mesh_secret: str) -> bytes:
    return hmac.new(
        mesh_secret.encode("utf-8"),
        b"combain-admin-sso-v1",
        hashlib.sha256,
    ).digest()


def create_admin_sso_ticket(
    mesh_secret: str,
    *,
    src_node_id: str,
    dst_node_id: str,
    admin_user: str,
    ttl_sec: int = ADMIN_SSO_TICKET_TTL_SEC,
    now_ts: int | None = None,
) -> str:
    """Mint a 30-second single-use HMAC-SHA256 SSO ticket bound to `dst_node_id` and random `jti`."""
    if not mesh_secret or not dst_node_id:
        raise ValueError("mesh_secret and dst_node_id are required for SSO ticket")
    iat = int(now_ts) if now_ts is not None else int(time.time())
    claims = {
        "v": 1,
        "src": str(src_node_id or ""),
        "dst": str(dst_node_id),
        "usr": str(admin_user or "admin"),
        "iat": iat,
        "exp": iat + max(1, int(ttl_sec)),
        "jti": secrets.token_hex(16),
    }
    b64 = to_base64url_nopad(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(_derive_admin_sso_key(mesh_secret), b64.encode("ascii"), hashlib.sha256).digest()
    return f"{b64}.{to_base64url_nopad(sig)}"


def verify_admin_sso_ticket(
    mesh_secret: str,
    ticket: str,
    *,
    expected_dst_node_id: str,
    now_ts: int | None = None,
) -> tuple[str, str] | None:
    """
    Verify 30s HMAC-SHA256 admin SSO ticket (`dst == expected_dst_node_id`, `exp >= now`).
    Returns `(admin_user, jti)` or `None`. Caller MUST burn `jti` atomically!
    """
    if not mesh_secret or not ticket or "." not in ticket or not expected_dst_node_id:
        return None
    b64, sig_part = ticket.strip().split(".", 1)
    try:
        actual_sig = from_base64url_nopad(sig_part)
        expected_sig = hmac.new(
            _derive_admin_sso_key(mesh_secret),
            b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(actual_sig, expected_sig):
            return None
        claims = json.loads(from_base64url_nopad(b64).decode("utf-8"))
        now_val = int(now_ts) if now_ts is not None else int(time.time())
        if int(claims.get("v") or 0) != 1:
            return None
        if str(claims.get("dst") or "") != str(expected_dst_node_id):
            return None
        exp = int(claims.get("exp") or 0)
        iat = int(claims.get("iat") or 0)
        if exp < now_val or iat > now_val + 15:
            return None
        jti = str(claims.get("jti") or "").strip()
        usr = str(claims.get("usr") or "admin").strip() or "admin"
        if len(jti) < 16:
            return None
        return usr, jti
    except Exception:
        return None


class _ConsumedSsoNonceStore:
    """Thread-safe bounded cache of burned single-use SSO `jti` nonces to block replay attacks."""

    def __init__(self, max_entries: int = 2048) -> None:
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._used: OrderedDict[str, float] = OrderedDict()

    def try_consume(self, jti: str, ttl_sec: float = 120.0) -> bool:
        now = time.monotonic()
        with self._lock:
            expired = [k for k, exp in self._used.items() if exp < now]
            for k in expired:
                self._used.pop(k, None)
            if jti in self._used:
                return False
            while len(self._used) >= self._max_entries:
                self._used.popitem(last=False)
            self._used[jti] = now + ttl_sec
            return True


def build_apple_doh_mobileconfig(
    *,
    dns_domain: str = "",
    doh_url: str = "",
    node_name: str = "",
    public_ip: str = "",
    public_ipv6: str = "",
    sign_cert_dir: Path | None = None,
) -> bytes:
    """
    Generate Apple `com.apple.dnsSettings.managed` `.mobileconfig` XML via `plistlib.dumps()`,
    supporting both standard Combain domains (`dns_domain`) and arbitrary DoH URLs (`doh_url`,
    including custom paths like `/p2` and entries without static bootstrap IPs),
    with Captive Portal bypass rules and optional Let's Encrypt S/MIME signing (`openssl smime`).
    """
    raw_doh = (doh_url or "").strip()
    clean_dom = (dns_domain or "").strip().lower()
    if raw_doh:
        server_url = normalize_doh_url_input(raw_doh)
        parsed = urllib.parse.urlsplit(server_url)
        host_part = (parsed.hostname or clean_dom or "external").lower()
        clean_host_slug = re.sub(r"[^a-z0-9.-]+", "-", host_part).strip("-") or "external"
        has_custom_path = parsed.path not in ("", "/", "/dns-query") or bool(parsed.query)
        if has_custom_path:
            path_hash = hashlib.sha256(server_url.encode("utf-8")).hexdigest()[:8]
            ident_key = f"{clean_host_slug}.{path_hash}"
            uuid_seed = server_url
        else:
            ident_key = clean_host_slug
            uuid_seed = host_part
    else:
        if not clean_dom:
            raise ValueError("dns_domain or doh_url must not be empty")
        server_url = f"https://{clean_dom}/dns-query"
        ident_key = clean_dom
        uuid_seed = clean_dom

    label = (node_name or clean_dom or ident_key).strip()

    dns_settings: dict[str, Any] = {
        "DNSProtocol": "HTTPS",
        "ServerURL": server_url,
    }
    srv_addrs: list[str] = []
    for cand in (public_ip, public_ipv6):
        c = (cand or "").strip()
        if c:
            try:
                srv_addrs.append(ipaddress.ip_address(c).compressed)
            except ValueError:
                pass
    if srv_addrs:
        dns_settings["ServerAddresses"] = srv_addrs

    profile_dict: dict[str, Any] = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": f"com.combain.smartdns.{ident_key}",
        "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"combain-profile:{uuid_seed}")),
        "PayloadDisplayName": f"Combain Smart DNS ({label})",
        "PayloadDescription": (
            "Зашифрованный Smart DNS поверх HTTPS (DoH) с сохранением работы "
            "Wi-Fi авторизации в метро, отелях и аэропортах."
        ),
        "PayloadOrganization": "Server-Combain",
        "PayloadRemovalDisallowed": False,
        "PayloadScope": "System",
        "PayloadContent": [
            {
                "PayloadType": "com.apple.dnsSettings.managed",
                "PayloadVersion": 1,
                "PayloadIdentifier": f"com.combain.smartdns.{ident_key}.dnssettings",
                "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"combain-dnssettings:{uuid_seed}")),
                "PayloadDisplayName": f"Combain DoH ({label})",
                "ProhibitDisablement": False,
                "DNSSettings": dns_settings,
                "OnDemandRules": [
                    {
                        "Action": "EvaluateConnection",
                        "ActionParameters": [
                            {
                                "DomainAction": "NeverConnect",
                                "Domains": [
                                    "captive.apple.com",
                                    "local",
                                    "lan",
                                    "home.arpa",
                                ],
                            }
                        ],
                    },
                    {
                        "Action": "Connect",
                    },
                ],
            }
        ],
    }

    xml_bytes = plistlib.dumps(profile_dict, fmt=plistlib.FMT_XML, sort_keys=False)

    if sign_cert_dir is not None and sign_cert_dir.is_dir() and shutil.which("openssl"):
        cert_pem = sign_cert_dir / "cert.pem"
        chain_pem = sign_cert_dir / "chain.pem"
        privkey_pem = sign_cert_dir / "privkey.pem"
        if cert_pem.is_file() and chain_pem.is_file() and privkey_pem.is_file():
            try:
                proc = subprocess.run(
                    [
                        "openssl",
                        "smime",
                        "-sign",
                        "-signer",
                        str(cert_pem),
                        "-inkey",
                        str(privkey_pem),
                        "-certfile",
                        str(chain_pem),
                        "-noderts",
                        "-outform",
                        "der",
                        "-binary",
                    ],
                    input=xml_bytes,
                    capture_output=True,
                    timeout=5.0,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout:
                    return proc.stdout
            except Exception:
                pass

    return xml_bytes


def update_env_file(env_path: Path, updates: dict[str, str]) -> bool:
    """Safely update or append KEY="VALUE" entries in `/etc/server-combain/state.env`."""
    if not updates:
        return False
    try:
        lines: list[str] = []
        if env_path.is_file():
            lines = env_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        else:
            env_path.parent.mkdir(parents=True, exist_ok=True)

        remaining = {k: str(v).replace('"', "") for k, v in updates.items() if k}
        new_lines: list[str] = []
        for raw_line in lines:
            stripped = raw_line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                key_part = stripped[7:].strip() if stripped.startswith("export ") else stripped
                k = key_part.split("=", 1)[0].strip()
                if k in remaining:
                    new_lines.append(f'{k}="{remaining.pop(k)}"')
                    continue
            new_lines.append(raw_line)

        for k, v in remaining.items():
            new_lines.append(f'{k}="{v}"')

        tmp_path = env_path.with_suffix(".env.tmp")
        tmp_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except Exception:
            pass
        os.replace(tmp_path, env_path)
        return True
    except Exception:
        return False


def _extract_env_value(raw_val: str) -> str:
    """Extract shell-style `VALUE` from `"8446"  # inline comment` or `8446 # comment` without `eval`."""
    val = raw_val.strip()
    if not val:
        return ""
    if val[0] in ('"', "'"):
        q = val[0]
        out_chars: list[str] = []
        i = 1
        while i < len(val):
            ch = val[i]
            if ch == "\\" and q == '"' and i + 1 < len(val):
                out_chars.append(val[i + 1])
                i += 2
                continue
            if ch == q:
                return "".join(out_chars)
            out_chars.append(ch)
            i += 1
        return "".join(out_chars)
    # Unquoted value: strip trailing ` # comment`
    for idx, ch in enumerate(val):
        if ch == "#" and (idx == 0 or val[idx - 1].isspace()):
            return val[:idx].strip()
    return val


def parse_env_file(env_path: Path) -> dict[str, str]:
    """Safely parse KEY="VALUE" pairs (including inline `#` comments) from `/etc/server-combain/state.env`."""
    result: dict[str, str] = {}
    if not env_path.is_file():
        return result
    try:
        for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            key, val = line.split("=", 1)
            result[key.strip()] = _extract_env_value(val)
    except Exception:
        pass
    return result


def build_comb_uri(
    *,
    host: str,
    username: str | None = None,
    access_code: str | None = None,
    sub_token: str | None = None,
    spki_pin: str = "",
) -> str:
    """Format `comb://<user>:<code>@<host>[?s=<spki>]` or `comb://tok:<sub_token>@<host>[?s=<spki>]`."""
    clean_host = (host or "").strip()
    if ":" in clean_host and not clean_host.startswith("["):
        clean_host = f"[{clean_host}]"
    if sub_token and not access_code:
        left = "tok"
        right = urllib.parse.quote(sub_token.strip(), safe="")
    else:
        left = urllib.parse.quote((username or "").strip().lower(), safe="")
        right = urllib.parse.quote((access_code or "").strip(), safe="-")
    uri = f"comb://{left}:{right}@{clean_host}"
    if spki_pin:
        uri += f"?s={urllib.parse.quote(spki_pin.strip(), safe='-_')}"
    return uri


def format_telegram_access_card(
    *,
    username: str,
    comb_uri: str,
    sub_json_url: str,
    access_code: str | None = None,
    server_host: str = "",
) -> str:
    """Format a clean ready-to-send Russian access card for Telegram."""
    lines = [
        f"🛡 Доступ Combain ({username})",
        "",
        "💻 Для Windows (1 клик — скопируйте это сообщение целиком и откройте Combain):",
        comb_uri,
    ]
    if access_code and server_host:
        lines.extend(
            [
                "",
                f"Сервер: {server_host}",
                f"Логин: {username}",
                f"Код входа: {access_code}",
            ]
        )
    if sub_json_url:
        lines.extend(
            [
                "",
                "📱 Полный VPN для телефона (v2RayTun / Happ):",
                sub_json_url,
            ]
        )
    return "\n".join(lines)


_GO_LAUNCH_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Combain — Быстрый вход</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
       background:#0d1117;color:#e6edf3;font-family:system-ui,-apple-system,Segoe UI,sans-serif;padding:16px}
  .card{max-width:440px;width:100%;background:#161b22;border:1px solid #30363d;border-radius:16px;padding:28px;box-sizing:border-box}
  h1{font-size:20px;margin:0 0 10px}
  p{font-size:14px;color:#8b949e;line-height:1.5;margin:0 0 18px}
  .btn{display:block;width:100%;padding:12px 16px;border-radius:10px;border:none;font-size:15px;font-weight:600;
       cursor:pointer;text-align:center;text-decoration:none;box-sizing:border-box;margin-bottom:10px}
  .primary{background:#238636;color:#fff}
  .secondary{background:#21262d;color:#c9d1d9;border:1px solid #30363d}
  code{display:block;word-break:break-all;background:#0d1117;border:1px solid #30363d;padding:10px;border-radius:8px;
       font-size:12px;color:#79c0ff;margin-bottom:14px}
  .hidden{display:none}
</style>
</head>
<body>
<div class="card">
  <h1>Подключение Combain</h1>
  <p id="status">Проверяем ключ быстрого входа в локальном браузере...</p>
  <code id="keyBox" class="hidden"></code>
  <button id="openBtn" class="btn primary hidden" type="button">Открыть в приложении Combain</button>
  <button id="copyBtn" class="btn secondary hidden" type="button">Скопировать ключ в буфер обмена</button>
</div>
<script nonce="__CSP_NONCE__">
(function(){
  var statusEl = document.getElementById('status');
  var keyBox = document.getElementById('keyBox');
  var openBtn = document.getElementById('openBtn');
  var copyBtn = document.getElementById('copyBtn');
  var rawHash = (window.location.hash || '').replace(/^#/, '').trim();
  if (!rawHash) {
    statusEl.textContent = 'Ключ доступа не передан в ссылке (#...). Скопируйте сообщение от администратора в приложение Combain.';
    return;
  }
  var decoded = '';
  try {
    if (rawHash.indexOf('comb://') === 0) {
      decoded = decodeURIComponent(rawHash);
    } else {
      var b64 = rawHash.replace(/-/g, '+').replace(/_/g, '/');
      while (b64.length % 4) b64 += '=';
      decoded = decodeURIComponent(escape(window.atob(b64)));
    }
  } catch (e) {
    statusEl.textContent = 'Некорректный формат ключа быстрого входа.';
    return;
  }
  if (!/^comb:\\/\\/[A-Za-z0-9_.%~:@?=&\\-\\[\\]]+$/.test(decoded)) {
    statusEl.textContent = 'Ключ отклонен проверкой безопасности.';
    return;
  }
  keyBox.textContent = decoded;
  keyBox.classList.remove('hidden');
  openBtn.classList.remove('hidden');
  copyBtn.classList.remove('hidden');
  statusEl.textContent = 'Нажмите «Открыть в приложении Combain» или скопируйте ключ (приложение подхватит его автоматически).';
  openBtn.addEventListener('click', function(){ window.location.href = decoded; });
  copyBtn.addEventListener('click', function(){
    navigator.clipboard.writeText(decoded).then(function(){
      copyBtn.textContent = 'Скопировано!';
      setTimeout(function(){ copyBtn.textContent = 'Скопировать ключ в буфер обмена'; }, 2000);
    });
  });
  window.location.href = decoded;
})();
</script>
</body>
</html>
"""


# ----------------------------------------------------------------------
# Rate Limiter, SCRAM Ephemeral Challenge Store & Admin Sessions
# ----------------------------------------------------------------------


def _normalize_rate_limit_ip_bucket(ip_str: str) -> tuple[str, str]:
    """Return `(exact_or_64_key, subnet_key)` normalizing IPv6 to `/64` and IPv4 to `/32` + `/24`."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        if isinstance(addr, ipaddress.IPv6Address):
            net64 = ipaddress.ip_network(f"{addr.compressed}/64", strict=False)
            return str(net64), str(net64)
        net24 = ipaddress.ip_network(f"{addr.compressed}/24", strict=False)
        return addr.compressed, str(net24)
    except ValueError:
        return "unknown", "unknown"


class _BoundedFailureWindow:
    """Thread-safe bounded sliding-window failure tracker."""

    def __init__(self, max_keys: int = 4096) -> None:
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, list[float]] = OrderedDict()

    def is_limited(self, key: str, max_failures: int, window_sec: float) -> bool:
        if not key:
            return False
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            hits = self._buckets.get(key)
            if not hits:
                return False
            fresh = [t for t in hits if t >= cutoff]
            if fresh:
                self._buckets[key] = fresh
                self._buckets.move_to_end(key)
            else:
                self._buckets.pop(key, None)
            return len(fresh) >= max_failures

    def record_failure(self, key: str, window_sec: float) -> int:
        if not key:
            return 0
        now = time.monotonic()
        cutoff = now - window_sec
        with self._lock:
            hits = [t for t in self._buckets.get(key, []) if t >= cutoff]
            hits.append(now)
            self._buckets[key] = hits
            self._buckets.move_to_end(key)
            while len(self._buckets) > self._max_keys:
                self._buckets.popitem(last=False)
            return len(hits)

    def clear(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)


class _ScramSessionStore:
    """Short-lived (60s) one-time SCRAM challenge store."""

    def __init__(self, max_sessions: int = 2048, ttl_sec: float = SCRAM_SESSION_TTL_SEC) -> None:
        self._max_sessions = max_sessions
        self._ttl_sec = ttl_sec
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def create(self, data: dict[str, Any]) -> str:
        sid = secrets.token_urlsafe(18)
        now = time.monotonic()
        record = dict(data)
        record["expires_mono"] = now + self._ttl_sec
        with self._lock:
            self._purge_expired_locked(now)
            self._sessions[sid] = record
            while len(self._sessions) > self._max_sessions:
                self._sessions.popitem(last=False)
        return sid

    def pop(self, sid: str) -> dict[str, Any] | None:
        if not sid:
            return None
        now = time.monotonic()
        with self._lock:
            self._purge_expired_locked(now)
            rec = self._sessions.pop(sid, None)
            if rec is None or float(rec.get("expires_mono", 0)) < now:
                return None
            return rec

    def _purge_expired_locked(self, now: float) -> None:
        expired = [k for k, v in self._sessions.items() if float(v.get("expires_mono", 0)) < now]
        for k in expired:
            self._sessions.pop(k, None)


class _AdminSessionStore:
    """In-memory Web Admin session store with HMAC CSRF tokens."""

    def __init__(self, mesh_secret: str, ttl_sec: int = ADMIN_SESSION_TTL_SEC) -> None:
        self._secret = mesh_secret
        self._ttl_sec = ttl_sec
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def create(self, admin_user: str) -> tuple[str, str]:
        tok = secrets.token_urlsafe(32)
        csrf = hmac.new(
            self._secret.encode("utf-8"),
            b"adm-csrf:" + tok.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        with self._lock:
            self._purge_locked()
            self._sessions[tok] = {
                "user": admin_user,
                "csrf": csrf,
                "exp": time.monotonic() + self._ttl_sec,
            }
            while len(self._sessions) > 64:
                self._sessions.popitem(last=False)
        return tok, csrf

    def get(self, tok: str | None) -> dict[str, Any] | None:
        if not tok:
            return None
        with self._lock:
            self._purge_locked()
            rec = self._sessions.get(tok)
            return dict(rec) if rec else None

    def delete(self, tok: str | None) -> None:
        if not tok:
            return
        with self._lock:
            self._sessions.pop(tok, None)

    def _purge_locked(self) -> None:
        now = time.monotonic()
        for k in [k for k, v in self._sessions.items() if float(v["exp"]) < now]:
            self._sessions.pop(k, None)


# ----------------------------------------------------------------------
# Shared Server State & Threaded HTTP Server
# ----------------------------------------------------------------------


class _SharedApiContext:
    """Holds shared rate-limiters, SCRAM challenges, cert cache, and admin sessions across listeners."""

    def __init__(
        self,
        *,
        db: MeshDB,
        local_node_id: str,
        mesh_secret: str,
        sync_engine: MeshSyncEngine | None = None,
        max_skew_sec: int = DEFAULT_MAX_SKEW_SEC,
        state_dir: Path | None = None,
        users_admin_path: str | None = None,
        admin_username: str | None = None,
        admin_password: str | None = None,
        tls_cert_der_by_port: dict[str, bytes] | None = None,
        letsencrypt_live_dir: Path | None = None,
        admin_fail_delay_sec: float = 0.25,
        agh_api_base_url: str = "http://127.0.0.1:3000",
        agh_config_path: Path | None = None,
        sniproxy_conf_path: Path | None = None,
        xui_db_path: Path | None = None,
        warp_http_requester: Any | None = None,
        warp_trace_prober: Any | None = None,
        warp_netns_applier: Any | None = None,
        opera_applier: Any | None = None,
        opera_list_runner: Any | None = None,
        opera_ping_prober: Any | None = None,
        proxy_trace_prober: Any | None = None,
        peer_tcp_prober: Any | None = None,
    ) -> None:
        self.db = db
        self.local_node_id = local_node_id
        self.mesh_secret = mesh_secret
        self.sync_engine = sync_engine
        self.max_skew_sec = int(max_skew_sec)
        self.state_dir = state_dir or DEFAULT_SERVER_STATE_DIR
        self.explicit_users_admin_path = users_admin_path
        self.explicit_admin_user = admin_username
        self.explicit_admin_pass = admin_password
        self.tls_cert_der_by_port: dict[str, bytes] = dict(tls_cert_der_by_port or {})
        self.letsencrypt_live_dir = letsencrypt_live_dir or Path("/etc/letsencrypt/live")
        self.admin_fail_delay_sec = float(admin_fail_delay_sec)
        self.agh_api_base_url = agh_api_base_url
        self.agh_config_path = agh_config_path
        self.sniproxy_conf_path = sniproxy_conf_path
        self.xui_db_path = xui_db_path
        self.warp_http_requester = warp_http_requester
        self.warp_trace_prober = warp_trace_prober
        self.warp_netns_applier = warp_netns_applier
        self.opera_applier = opera_applier
        self.opera_list_runner = opera_list_runner
        self.opera_ping_prober = opera_ping_prober
        self.proxy_trace_prober = proxy_trace_prober
        self.peer_tcp_prober = peer_tcp_prober

        self.ip_failures = _BoundedFailureWindow()
        self.subnet_failures = _BoundedFailureWindow()
        self.user_failures = _BoundedFailureWindow()
        self.admin_ip_failures = _BoundedFailureWindow()
        self.admin_fail_mutex = threading.Lock()
        self.kdf_semaphore = threading.BoundedSemaphore(4)
        self.scram_sessions = _ScramSessionStore()
        self.admin_sessions = _AdminSessionStore(mesh_secret or secrets.token_hex(16))
        self.consumed_sso_nonces = _ConsumedSsoNonceStore()

        self._cert_cache_lock = threading.Lock()
        self._cert_cache: dict[str, tuple[float, bytes]] = {}
        self._reconcile_thread_lock = threading.Lock()

        # Seed default 11 rule groups (and migrate legacy custom/excluded files once if present)
        try:
            self.db.ensure_default_dns_rules(state_dir=self.state_dir)
        except Exception:
            pass

    def ensure_local_admin_path_recorded(self) -> None:
        if not self.local_node_id:
            return
        adm_path = self.resolve_users_admin_path()
        if not adm_path:
            return
        ln = self.db.get_node(self.local_node_id)
        if ln and str(ln.get("admin_path") or "") != adm_path:
            self.db.update_node_wg_telemetry(self.local_node_id, admin_path=adm_path)

    def resolve_local_role(self) -> str:
        if self.local_node_id:
            ln = self.db.get_node(self.local_node_id)
            if ln and ln.get("role"):
                return str(ln["role"])
        env = self.load_state_env()
        return str(env.get("MESH_ROLE") or "exit").strip() or "exit"

    def resolve_local_country(self) -> str:
        if self.local_node_id:
            ln = self.db.get_node(self.local_node_id)
            if ln and ln.get("country_code"):
                return str(ln["country_code"]).strip().upper()
        env = self.load_state_env()
        return str(env.get("SERVER_COUNTRY") or "").strip().upper()

    def resolve_own_ips(self) -> set[str]:
        env = self.load_state_env()
        own_ips: set[str] = set()
        for cand in (env.get("SERVER_IP", ""), env.get("SERVER_IPV6", "")):
            if cand:
                own_ips.add(str(cand))
        if self.local_node_id:
            ln = self.db.get_node(self.local_node_id)
            if ln:
                for cand in (ln.get("public_ip") or "", ln.get("public_ipv6") or ""):
                    if cand:
                        own_ips.add(str(cand))
        return own_ips

    def reconcile_local_routing(self, *, defer_main_sniproxy_restart: bool = False) -> dict[str, Any]:
        eff_xui = self.xui_db_path
        if eff_xui is None and self.sync_engine is not None and self.sync_engine.xui_db_path:
            cand_xui = Path(self.sync_engine.xui_db_path)
            if cand_xui.is_file():
                eff_xui = cand_xui
        return reconcile_local_dns_routing(
            self.db,
            self.state_dir,
            local_node_id=self.local_node_id,
            agh_config_path=self.agh_config_path,
            agh_api_base_url=self.agh_api_base_url,
            sniproxy_conf_path=self.sniproxy_conf_path,
            xui_db_path=eff_xui,
            defer_main_sniproxy_restart=defer_main_sniproxy_restart,
        )

    def reconcile_local_routing_async(self) -> None:
        def _runner() -> None:
            if not self._reconcile_thread_lock.acquire(blocking=False):
                return
            try:
                self.reconcile_local_routing()
            except Exception:
                pass
            finally:
                self._reconcile_thread_lock.release()

        threading.Thread(target=_runner, name="combain-dns-reconcile", daemon=True).start()

    def load_state_env(self) -> dict[str, str]:
        env_map: dict[str, str] = {}
        for candidate in (
            self.state_dir / "state.env",
            self.db.db_path.parent / "state.env",
        ):
            if candidate.is_file():
                env_map.update(parse_env_file(candidate))
                break
        for k in (
            "USERS_ADMIN_PATH",
            "USERS_ADMIN_USER",
            "USERS_ADMIN_PASS",
            "PANEL_USER",
            "PANEL_PASS",
            "AGH_USER",
            "AGH_PASS",
            "BASE_DOMAIN",
            "DNS_DOMAIN",
            "SERVER_IP",
            "SERVER_IPV6",
            "SERVER_COUNTRY",
            "SERVER_COUNTRY_LOCKED",
            "MESH_ROLE",
            "MESH_NODE_NAME",
            "DNS_NODE_HIDDEN",
            "AGH_CUSTOM_DOT_PORT",
            "IP_AUTH_SPKI_PIN",
            "MTPROTO_PORT",
            "MTPROTO_SECRET",
            "SOCKS5_PORT",
            "SOCKS5_USER",
            "SOCKS5_PASS",
        ):
            if k in os.environ and os.environ[k]:
                env_map[k] = os.environ[k]
        return env_map

    def sync_local_node_state_env(self, node: dict[str, Any]) -> None:
        """Persist local node location/role/visibility changes into `state.env` when present."""
        target_env: Path | None = None
        for candidate in (
            self.state_dir / "state.env",
            self.db.db_path.parent / "state.env",
        ):
            if candidate.is_file():
                target_env = candidate
                break
        if target_env is None:
            return
        updates: dict[str, str] = {
            "MESH_ROLE": str(node.get("role") or "exit"),
            "SERVER_COUNTRY_LOCKED": "1" if int(node.get("country_locked") or 0) else "0",
            "DNS_NODE_HIDDEN": "1" if int(node.get("dns_hidden") or 0) else "0",
        }
        if str(node.get("name") or "").strip():
            updates["MESH_NODE_NAME"] = str(node["name"]).strip()
        cc = str(node.get("country_code") or "").strip().upper()
        if cc:
            updates["SERVER_COUNTRY"] = cc
        update_env_file(target_env, updates)

    def resolve_users_admin_path(self, state_env: dict[str, str] | None = None) -> str:
        if self.explicit_users_admin_path is not None:
            return self.explicit_users_admin_path.strip("/")
        env = state_env if state_env is not None else self.load_state_env()
        return (env.get("USERS_ADMIN_PATH") or "").strip().strip("/")

    def resolve_admin_credentials(self, state_env: dict[str, str] | None = None) -> tuple[str, str]:
        env = state_env if state_env is not None else self.load_state_env()
        user = (
            self.explicit_admin_user
            or env.get("USERS_ADMIN_USER")
            or env.get("PANEL_USER")
            or env.get("AGH_USER")
            or "admin"
        ).strip()
        pw = (
            self.explicit_admin_pass
            or env.get("USERS_ADMIN_PASS")
            or env.get("PANEL_PASS")
            or env.get("AGH_PASS")
            or ""
        ).strip()
        return user, pw

    def get_tls_cert_der(self, tls_port: str, state_env: dict[str, str] | None = None) -> bytes | None:
        port_key = (tls_port or "8443").strip()
        if port_key in self.tls_cert_der_by_port:
            return self.tls_cert_der_by_port[port_key]
        if "*" in self.tls_cert_der_by_port:
            return self.tls_cert_der_by_port["*"]

        env = state_env if state_env is not None else self.load_state_env()
        if port_key == "8445":
            cand = self.state_dir / "nginx" / "conf.d" / "ip_auth.crt"
            if not cand.is_file():
                cand = DEFAULT_IP_AUTH_CERT_PATH
        else:
            base_dom = env.get("BASE_DOMAIN") or ""
            if not base_dom and self.local_node_id:
                ln = self.db.get_node(self.local_node_id)
                if ln:
                    base_dom = str(ln.get("base_domain") or "")
            if not base_dom:
                return None
            cand = self.letsencrypt_live_dir / base_dom / "fullchain.pem"

        if not cand.is_file():
            return None

        key_str = str(cand)
        try:
            mtime = cand.stat().st_mtime
            with self._cert_cache_lock:
                cached = self._cert_cache.get(key_str)
                if cached and cached[0] == mtime:
                    return cached[1]
            der = extract_first_pem_cert_der(cand.read_bytes())
            with self._cert_cache_lock:
                self._cert_cache[key_str] = (mtime, der)
            return der
        except Exception:
            return None

    def get_local_ip_spki_pin(self, state_env: dict[str, str] | None = None) -> str:
        if "8445" in self.tls_cert_der_by_port:
            try:
                return compute_spki_pin_from_cert_der(self.tls_cert_der_by_port["8445"])
            except Exception:
                pass
        env = state_env if state_env is not None else self.load_state_env()
        if env.get("IP_AUTH_SPKI_PIN"):
            return env["IP_AUTH_SPKI_PIN"].strip()
        for cand in (
            self.state_dir / "nginx" / "conf.d" / "ip_auth.crt",
            DEFAULT_IP_AUTH_CERT_PATH,
        ):
            pin = compute_spki_pin_from_pem_file(cand)
            if pin:
                return pin
        return ""

    def has_active_local_cascade(self) -> bool:
        for parent in (self.db.db_path.parent, self.state_dir):
            cand = parent / "mesh_cascade_target.json"
            if cand.is_file():
                try:
                    obj = json.loads(cand.read_text(encoding="utf-8"))
                    ce = obj.get("cascade_exit")
                    if isinstance(ce, dict) and str(ce.get("mesh_ip") or "").strip():
                        return True
                except Exception:
                    pass
        return False


class _MeshHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        ctx: _SharedApiContext,
        is_peer_listener: bool = False,
    ) -> None:
        self.ctx = ctx
        self.db = ctx.db
        self.local_node_id = ctx.local_node_id
        self.mesh_secret = ctx.mesh_secret
        self.sync_engine = ctx.sync_engine
        self.max_skew_sec = ctx.max_skew_sec
        self.is_peer_listener = is_peer_listener
        super().__init__(server_address, handler_class)


class MeshRequestHandler(BaseHTTPRequestHandler):
    server: _MeshHTTPServer
    timeout = 10

    def log_message(self, format: str, *args: Any) -> None:
        if os.environ.get("COMBAIN_MESH_DEBUG") == "1":
            super().log_message(format, *args)

    def _send_bytes(
        self,
        status_code: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        status_code: int,
        payload: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status_code, body, "application/json; charset=utf-8", extra_headers)

    def _send_text(
        self,
        status_code: int,
        text: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send_bytes(status_code, text.encode("utf-8"), "text/plain; charset=utf-8", extra_headers)

    def _read_body(self, max_bytes: int = MAX_JSON_BODY_BYTES) -> bytes | None:
        te_hdr = (self.headers.get("Transfer-Encoding") or "").strip().lower()
        raw_len = self.headers.get("Content-Length")

        if te_hdr:
            if raw_len is not None:
                # RFC 9112 §6.3: reject ambiguous CL + TE framing (request smuggling defense)
                self.close_connection = True
                self._send_json(400, {"error": "ambiguous_body_framing"})
                return None
            if "chunked" not in [p.strip() for p in te_hdr.split(",")]:
                self.close_connection = True
                self._send_json(400, {"error": "unsupported_transfer_encoding"})
                return None
            return self._read_chunked_body(max_bytes)

        if not raw_len:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            self.close_connection = True
            self._send_json(400, {"error": "invalid_content_length"})
            return None
        if length < 0:
            self.close_connection = True
            self._send_json(400, {"error": "invalid_content_length"})
            return None
        if length > max_bytes:
            self.close_connection = True
            self._send_json(413, {"error": "payload_too_large"})
            return None
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            self.close_connection = True
            self._send_json(400, {"error": "truncated_body"})
            return None
        return data

    def _read_chunked_body(self, max_bytes: int) -> bytes | None:
        chunks: list[bytes] = []
        total = 0
        while True:
            size_line = self.rfile.readline(256)
            if not size_line or not size_line.endswith(b"\n") or len(size_line) >= 256:
                self.close_connection = True
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None
            size_token = size_line.strip().split(b";", 1)[0].strip()
            if not size_token:
                self.close_connection = True
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None
            try:
                chunk_size = int(size_token, 16)
            except ValueError:
                self.close_connection = True
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None
            if chunk_size < 0:
                self.close_connection = True
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None

            if chunk_size == 0:
                # Consume optional trailer headers up to blank CRLF/LF line (max 16 lines)
                for _ in range(16):
                    trailer = self.rfile.readline(1024)
                    if not trailer:
                        self.close_connection = True
                        self._send_json(400, {"error": "malformed_chunked_body"})
                        return None
                    if trailer in (b"\r\n", b"\n"):
                        return b"".join(chunks)
                self.close_connection = True
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None

            if total + chunk_size > max_bytes:
                self.close_connection = True
                self._send_json(413, {"error": "payload_too_large"})
                return None

            chunk_data = self.rfile.read(chunk_size)
            if len(chunk_data) != chunk_size:
                self.close_connection = True
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None

            crlf = self.rfile.readline(4)
            if crlf not in (b"\r\n", b"\n"):
                self.close_connection = True
                self._send_json(400, {"error": "malformed_chunked_body"})
                return None

            chunks.append(chunk_data)
            total += chunk_size

    def _client_ip(self) -> str:
        peer_ip = str(self.client_address[0])
        if not self.server.is_peer_listener and peer_ip in ("127.0.0.1", "::1"):
            real_hdr = (self.headers.get("X-Real-IP") or "").strip()
            if not real_hdr:
                xff = (self.headers.get("X-Forwarded-For") or "").strip()
                if xff:
                    real_hdr = xff.split(",")[0].strip()
            if real_hdr:
                try:
                    return ipaddress.ip_address(real_hdr).compressed
                except ValueError:
                    pass
        return peer_ip

    def _is_proxied_external(self) -> bool:
        return bool(self.headers.get("X-Combain-Tls-Port") or self.headers.get("X-Real-IP"))

    def _tls_port(self) -> str:
        return (self.headers.get("X-Combain-Tls-Port") or "").strip()

    def _is_https_request(self) -> bool:
        proto = (self.headers.get("X-Forwarded-Proto") or "").strip().lower()
        return proto == "https" or bool(self._tls_port())

    def _verify_peer_hmac(self, method: str, path: str, body: bytes) -> bool:
        sig = self.headers.get("X-Mesh-Sig")
        ts = self.headers.get("X-Mesh-Timestamp")
        return verify_mesh_request(
            self.server.mesh_secret,
            method,
            path,
            body,
            sig,
            ts,
            max_skew_sec=self.server.max_skew_sec,
        )

    def _check_client_auth_rate_limit(self, ip_str: str, username: str = "") -> bool:
        ctx = self.server.ctx
        ip_key, subnet_key = _normalize_rate_limit_ip_bucket(ip_str)
        if ctx.ip_failures.is_limited(ip_key, max_failures=10, window_sec=300.0):
            return True
        if subnet_key != ip_key and ctx.subnet_failures.is_limited(subnet_key, max_failures=30, window_sec=300.0):
            return True
        if username and ctx.user_failures.is_limited(username.lower(), max_failures=8, window_sec=300.0):
            return True
        return False

    def _record_client_auth_failure(self, ip_str: str, username: str = "") -> None:
        ctx = self.server.ctx
        ip_key, subnet_key = _normalize_rate_limit_ip_bucket(ip_str)
        ctx.ip_failures.record_failure(ip_key, window_sec=300.0)
        if subnet_key != ip_key:
            ctx.subnet_failures.record_failure(subnet_key, window_sec=300.0)
        if username:
            ctx.user_failures.record_failure(username.lower()[:64], window_sec=300.0)

    def _resolve_request_device_name(self, explicit_name: str | None = None) -> str:
        raw = explicit_name if explicit_name is not None else self.headers.get("X-Device-Name")
        if raw:
            return sanitize_device_name(raw)
        return infer_device_name_from_ua(self.headers.get("User-Agent"))

    def _authenticate_client(
        self,
        sub_token: str,
        hwid: str,
        device_name: str = "",
    ) -> tuple[dict[str, Any] | None, int, dict[str, Any] | None]:
        """Validate client token, enabled state, expiration, and optional HWID device limit."""
        clean_token = (sub_token or "").strip()
        if not clean_token:
            return None, 0, {"status": 401, "body": {"error": "missing_token"}}

        try:
            clean_hwid = validate_hwid(hwid)
        except ValueError:
            return None, 0, {"status": 400, "body": {"error": "invalid_hwid"}}

        user = self.server.db.get_user_by_token(clean_token)
        if not user:
            return None, 0, {"status": 404, "body": {"error": "user_not_found"}}

        if int(user.get("enabled") or 0) != 1:
            return None, 0, {"status": 403, "body": {"error": "user_disabled"}}

        exp = int(user.get("expires_at") or 0)
        if exp > 0 and exp <= now_ms():
            return None, 0, {"status": 403, "body": {"error": "user_expired", "expires_at": exp}}

        max_dev = int(user.get("max_devices") or 0)
        if clean_hwid:
            allowed, used, changed = self.server.db.register_or_check_device(
                user["user_id"],
                clean_hwid,
                last_ip=self._client_ip(),
                max_devices=max_dev,
                device_name=device_name,
            )
            if not allowed:
                can_rst = self.server.db.can_user_self_reset(user)
                next_rst = int(user.get("last_self_reset_at") or 0) + SELF_RESET_COOLDOWN_MS
                return (
                    None,
                    used,
                    {
                        "status": 403,
                        "body": {
                            "error": "device_limit_exceeded",
                            "max_devices": max_dev,
                            "used_devices": used,
                            "can_self_reset_devices": can_rst,
                            "self_reset_available_at": 0 if can_rst else next_rst,
                        },
                    },
                )
            if changed and self.server.sync_engine is not None:
                self.server.sync_engine.trigger_sync_async()
        else:
            used = self.server.db.count_active_devices(user["user_id"])

        return user, used, None

    def _node_is_dns_capable(
        self,
        node: dict[str, Any],
        local_has_cascade: bool,
        total_healthy_nodes: int = 2,
    ) -> bool:
        # In single-server standalone mode (no peer nodes in cluster), the server itself MUST always
        # serve Smart DNS even if GeoIP on a Russian hoster's RIPE block previously marked role='ru_relay'.
        if total_healthy_nodes <= 1 and str(node.get("node_id") or "") == self.server.local_node_id:
            return True
        role = str(node.get("role") or "exit")
        if role == "exit":
            return bool(int(node.get("dns_capable") if node.get("dns_capable") is not None else 1))
        # ru_relay in a multi-node cluster is Smart DNS capable ONLY when cascade to an online exit node is active
        if str(node.get("node_id") or "") == self.server.local_node_id:
            return local_has_cascade
        return bool(int(node.get("dns_capable") or 0))

    def _build_bootstrap_payload(self, user: dict[str, Any], used_devices: int) -> dict[str, Any]:
        ctx = self.server.ctx
        state_env = ctx.load_state_env()
        local_spki = ctx.get_local_ip_spki_pin(state_env)
        local_custom_dot = int(state_env.get("AGH_CUSTOM_DOT_PORT") or 0)
        local_has_cascade = ctx.has_active_local_cascade()

        healthy = list(self.server.db.get_healthy_nodes(local_node_id=self.server.local_node_id))
        # Always place the server the client connected to (local_node_id) FIRST in mirrors!
        healthy.sort(key=lambda item: 0 if str(item.get("node_id") or "") == self.server.local_node_id else 1)
        total_healthy = len(healthy)
        combain_dns_candidates: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
        mirrors: list[Any] = []
        ip_mirrors: list[dict[str, Any]] = []
        primary_https_base = ""

        for n in healthy:
            nid = str(n["node_id"])
            is_local = nid == self.server.local_node_id
            base_dom = str(n.get("base_domain") or "").strip() or (
                str(state_env.get("BASE_DOMAIN") or "").strip() if is_local else ""
            )
            dns_dom = (
                str(n.get("dns_domain") or "").strip()
                or (str(state_env.get("DNS_DOMAIN") or "").strip() if is_local else "")
                or base_dom
            )
            pub_ip = str(n.get("public_ip") or "").strip() or (
                str(state_env.get("SERVER_IP") or "").strip() if is_local else ""
            )
            pub_ipv6 = str(n.get("public_ipv6") or "").strip() or (
                str(state_env.get("SERVER_IPV6") or "").strip() if is_local else ""
            )
            role = str(n.get("role") or "exit")
            cc = str(n.get("country_code") or "").strip().upper()
            if not cc and role == "ru_relay":
                cc = "RU"
            spki_pin = str(n.get("ip_spki_pin") or "").strip() or (local_spki if is_local else "")
            dot_port = int(n.get("custom_dot_port") or 0) or (local_custom_dot if is_local else 0)
            dns_capable = self._node_is_dns_capable(n, local_has_cascade, total_healthy)
            dns_hidden = bool(int(n.get("dns_hidden") or 0))
            sort_ord = int(n.get("dns_sort_order") if n.get("dns_sort_order") is not None else 100)
            dns_desc = str(n.get("dns_description") or "")
            is_cdn = bool(int(n.get("is_cdn") or 0))

            if base_dom:
                dom_url = f"https://{base_dom}"
                if dom_url not in mirrors:
                    mirrors.append(dom_url)
                if not primary_https_base:
                    primary_https_base = dom_url

            if pub_ip and spki_pin:
                ip_entry: dict[str, Any] = {
                    "type": "ip",
                    "ip": pub_ip,
                    "spki_pin": spki_pin,
                    "node_id": nid,
                }
                if pub_ipv6:
                    ip_entry["ipv6"] = pub_ipv6
                ip_mirrors.append(ip_entry)

            if not dns_hidden and (dns_dom or pub_ip):
                node_name = str(n.get("name") or "")
                combain_dns_candidates.append(
                    (
                        (sort_ord, 0 if role == "exit" else 1, 0 if is_local else 1, node_name.lower()),
                        {
                            "node_id": nid,
                            "name": node_name,
                            "source": "combain",
                            "description": dns_desc,
                            "is_cdn": is_cdn,
                            "sort_order": sort_ord,
                            "role": role,
                            "country_code": cc,
                            "dns_capable": dns_capable,
                            "ip": pub_ip,
                            "ipv6": pub_ipv6,
                            "doh": f"https://{dns_dom}/dns-query" if dns_dom else "",
                            "dot": f"tls://{dns_dom}" if dns_dom else "",
                            "dot_hostname": dns_dom,
                            "custom_dot_port": dot_port,
                        },
                    )
                )

        combain_dns_candidates.sort(key=lambda pair: pair[0])
        smart_dns: list[dict[str, Any]] = [entry for _, entry in combain_dns_candidates]
        mirrors.extend(ip_mirrors)

        if not healthy:
            cfg_dom = (state_env.get("BASE_DOMAIN") or "").strip()
            cfg_dns_dom = (state_env.get("DNS_DOMAIN") or "").strip() or cfg_dom
            cfg_ip = (state_env.get("SERVER_IP") or "").strip()
            cfg_ipv6 = (state_env.get("SERVER_IPV6") or "").strip()
            cfg_role = (state_env.get("MESH_ROLE") or "exit").strip() or "exit"
            cfg_cc = (
                state_env.get("MESH_COUNTRY_CODE")
                or state_env.get("SERVER_COUNTRY_CODE")
                or state_env.get("SERVER_COUNTRY")
                or ""
            ).strip().upper()
            if not cfg_cc and cfg_role == "ru_relay":
                cfg_cc = "RU"
            cfg_hidden = (state_env.get("DNS_NODE_HIDDEN") or "0").strip() == "1"
            if cfg_dns_dom or cfg_ip:
                nid = self.server.local_node_id or "local"
                fallback_name = (
                    state_env.get("MESH_NODE_NAME") or cfg_dom or cfg_ip or "Основной сервер"
                ).strip()
                if not cfg_hidden:
                    smart_dns.append(
                        {
                            "node_id": nid,
                            "name": fallback_name,
                            "source": "combain",
                            "description": "",
                            "is_cdn": False,
                            "sort_order": 100,
                            "role": cfg_role,
                            "country_code": cfg_cc,
                            "dns_capable": True,
                            "ip": cfg_ip,
                            "ipv6": cfg_ipv6,
                            "doh": f"https://{cfg_dns_dom}/dns-query" if cfg_dns_dom else "",
                            "dot": f"tls://{cfg_dns_dom}" if cfg_dns_dom else "",
                            "dot_hostname": cfg_dns_dom,
                            "custom_dot_port": local_custom_dot,
                        }
                    )
                if cfg_dom:
                    dom_url = f"https://{cfg_dom}"
                    if dom_url not in mirrors:
                        mirrors.append(dom_url)
                if cfg_ip and local_spki:
                    ip_entry_fb: dict[str, Any] = {
                        "type": "ip",
                        "ip": cfg_ip,
                        "spki_pin": local_spki,
                        "node_id": nid,
                    }
                    if cfg_ipv6:
                        ip_entry_fb["ipv6"] = cfg_ipv6
                    mirrors.append(ip_entry_fb)

        # Append active admin-configured external DNS servers (sorted by sort_order ASC, name ASC)
        for ext in self.server.db.list_external_dns(include_deleted=False, only_enabled=True):
            ext_doh = str(ext.get("doh_url") or "").strip()
            if not ext_doh:
                continue
            ext_dot = str(ext.get("dot_url") or "").strip()
            smart_dns.append(
                {
                    "node_id": f"ext:{ext['dns_id']}",
                    "name": str(ext.get("name") or ""),
                    "source": "external",
                    "description": str(ext.get("description") or ""),
                    "is_cdn": bool(int(ext.get("is_cdn") or 0)),
                    "sort_order": int(ext.get("sort_order") if ext.get("sort_order") is not None else 100),
                    "role": "exit",
                    "country_code": str(ext.get("country_code") or "").strip().upper(),
                    "dns_capable": True,
                    "ip": str(ext.get("ip") or "").strip(),
                    "ipv6": str(ext.get("ipv6") or "").strip(),
                    "doh": ext_doh,
                    "dot": ext_dot,
                    "dot_hostname": extract_dot_hostname_for_entry(ext_doh, ext_dot),
                    "custom_dot_port": 0,
                }
            )

        if not primary_https_base:
            cfg_dom = (state_env.get("BASE_DOMAIN") or "").strip()
            cfg_ip = (state_env.get("SERVER_IP") or "").strip()
            if cfg_dom:
                primary_https_base = f"https://{cfg_dom}"
            elif cfg_ip:
                primary_https_base = f"https://{cfg_ip}"
            else:
                primary_https_base = f"http://127.0.0.1:{self.server.server_port}"

        ios_urls: dict[str, str] = {}
        primary_ios_url = ""
        fallback_cdn_ios_url = ""
        for entry in smart_dns:
            if not entry["dns_capable"] or not (entry.get("doh") or entry.get("dot_hostname")):
                continue
            nid = entry["node_id"]
            ticket = create_mobileconfig_ticket(self.server.mesh_secret, user["user_id"], nid)
            m_url = (
                f"{primary_https_base}/api/v1/client/apple-doh.mobileconfig?"
                + urllib.parse.urlencode({"ticket": ticket, "node": nid})
            )
            ios_urls[nid] = m_url
            if not entry.get("is_cdn") and not primary_ios_url:
                primary_ios_url = m_url
            elif not fallback_cdn_ios_url:
                fallback_cdn_ios_url = m_url
        if not primary_ios_url:
            primary_ios_url = fallback_cdn_ios_url

        telegram_info = self._build_telegram_info(state_env, healthy)
        awg_uri = self._read_awg_vpn_uri()

        sub_tok = user["sub_token"]
        payload: dict[str, Any] = {
            "account": {
                "username": user["username"],
                "expires_at": int(user["expires_at"]),
                "max_devices": int(user["max_devices"]),
                "used_devices": int(used_devices),
                "enabled": bool(user["enabled"]),
                "can_self_reset_devices": self.server.db.can_user_self_reset(user),
            },
            "smart_dns": smart_dns,
            "dns_allow_auto": self.server.db.get_dns_allow_auto(),
            "mirrors": mirrors,
            "sub_url": f"{primary_https_base}/u/{sub_tok}",
            "sub_json_url": f"{primary_https_base}/u-json/{sub_tok}",
            "ios_mobileconfig_url": primary_ios_url,
            "ios_mobileconfig_urls": ios_urls,
        }
        if telegram_info:
            payload["telegram"] = telegram_info
        if awg_uri:
            payload["awg_vpn_uri"] = awg_uri
        return payload

    def _build_telegram_info(
        self,
        state_env: dict[str, str],
        healthy_nodes: list[dict[str, Any]],
    ) -> dict[str, str] | None:
        tg_host = (state_env.get("BASE_DOMAIN") or state_env.get("SERVER_IP") or "").strip()
        if not tg_host:
            for n in healthy_nodes:
                if n["node_id"] == self.server.local_node_id:
                    tg_host = str(n.get("base_domain") or n.get("public_ip") or "").strip()
                    break
        if not tg_host:
            return None

        out: dict[str, str] = {}
        mtp_port = (state_env.get("MTPROTO_PORT") or "").strip()
        mtp_sec = (state_env.get("MTPROTO_SECRET") or "").strip()
        if mtp_port and mtp_sec and mtp_sec != "00000000000000000000000000000000":
            out["mtproto_url"] = (
                "tg://proxy?"
                + urllib.parse.urlencode({"server": tg_host, "port": mtp_port, "secret": mtp_sec})
            )

        s5_port = (state_env.get("SOCKS5_PORT") or "").strip()
        s5_user = (state_env.get("SOCKS5_USER") or "").strip()
        s5_pass = (state_env.get("SOCKS5_PASS") or "").strip()
        if s5_port and s5_user and s5_pass and s5_pass != "changeme":
            out["socks5_url"] = (
                "tg://socks?"
                + urllib.parse.urlencode(
                    {"server": tg_host, "port": s5_port, "user": s5_user, "pass": s5_pass}
                )
            )
        return out or None

    def _read_awg_vpn_uri(self) -> str | None:
        for parent in (self.server.ctx.state_dir, self.server.db.db_path.parent):
            cand = parent / "clients" / "awg_default.vpn"
            if cand.is_file():
                try:
                    txt = cand.read_text(encoding="utf-8", errors="ignore").strip()
                    if txt:
                        return txt
                except Exception:
                    pass
        return None

    def _sub_headers(self, user: dict[str, Any]) -> dict[str, str]:
        exp_sec = int(user.get("expires_at") or 0) // 1000
        title = base64.b64encode(f"Combain ({user['username']})".encode("utf-8")).decode("ascii")
        return {
            "profile-title": f"base64:{title}",
            "profile-update-interval": "6",
            "subscription-userinfo": f"upload=0; download=0; total=0; expire={exp_sec}",
            "announce": "base64:"
            + base64.b64encode(
                "Совет: исключите MAX, Госуслуги и банки в Настройки -> Приложения".encode("utf-8")
            ).decode("ascii"),
        }

    # ------------------------------------------------------------------
    # Client Login Handler (SCRAM-SHA-256-PLUS & Token)
    # ------------------------------------------------------------------

    def _handle_client_login(self, body: bytes) -> None:
        try:
            req = json.loads(body.decode("utf-8") or "{}")
            if not isinstance(req, dict):
                raise ValueError("not object")
        except Exception:
            self._send_json(400, {"ok": False, "error": "invalid_json"})
            return

        mode = str(req.get("mode") or "").strip().lower()
        client_ip = self._client_ip()

        if mode == "scram_init":
            self._handle_scram_init(req, client_ip)
            return
        if mode == "scram_final":
            self._handle_scram_final(req, client_ip)
            return
        if mode == "token":
            self._handle_token_login(req, client_ip)
            return

        self._send_json(400, {"ok": False, "error": "unsupported_login_mode"})

    def _handle_scram_init(self, req: dict[str, Any], client_ip: str) -> None:
        raw_user = str(req.get("username") or "").strip().lower()
        c_first = str(req.get("client_first_message") or "").strip()

        if self._check_client_auth_rate_limit(client_ip, raw_user):
            self._send_json(429, {"ok": False, "error": "rate_limited"})
            return

        if not c_first.startswith(SCRAM_GS2_HEADER):
            self._send_json(400, {"ok": False, "error": "channel_binding_required"})
            return

        c_bare = c_first[len(SCRAM_GS2_HEADER) :]
        parts = c_bare.split(",")
        if len(parts) < 2 or not parts[0].startswith("n=") or not parts[1].startswith("r="):
            self._send_json(400, {"ok": False, "error": "malformed_scram_init"})
            return

        sasl_user = parts[0][2:].replace("=2C", ",").replace("=3D", "=").strip().lower()
        client_nonce = parts[1][2:]
        if len(client_nonce) < 12 or any(ord(ch) < 33 or ord(ch) > 126 for ch in client_nonce):
            self._send_json(400, {"ok": False, "error": "invalid_client_nonce"})
            return

        lookup_user = raw_user or sasl_user
        if self._check_client_auth_rate_limit(client_ip, lookup_user):
            self._send_json(429, {"ok": False, "error": "rate_limited"})
            return

        user = self.server.db.get_user_by_username(lookup_user) if lookup_user else None
        is_dummy = True
        salt_bytes = b""
        iterations = SCRAM_DEFAULT_ITERATIONS
        stored_key = b""
        server_key = b""
        user_id = ""

        if user and int(user.get("deleted") or 0) == 0 and user.get("scram_verifier"):
            try:
                salt_bytes, iterations, stored_key, server_key = parse_scram_verifier(
                    str(user["scram_verifier"])
                )
                user_id = str(user["user_id"])
                is_dummy = False
            except ValueError:
                is_dummy = True

        if is_dummy:
            # Anti-enumeration deterministic salt & dummy keys so response + timing match real users
            seed = (self.server.mesh_secret or "combain").encode("utf-8")
            salt_bytes = hmac.new(seed, f"scram-salt:{lookup_user}".encode("utf-8"), hashlib.sha256).digest()[:16]
            stored_key = hmac.new(seed, f"scram-stored:{lookup_user}".encode("utf-8"), hashlib.sha256).digest()
            server_key = hmac.new(seed, f"scram-server:{lookup_user}".encode("utf-8"), hashlib.sha256).digest()
            iterations = SCRAM_DEFAULT_ITERATIONS

        server_nonce = to_base64url_nopad(os.urandom(18))
        combined_nonce = f"{client_nonce}{server_nonce}"
        salt_b64 = base64.b64encode(salt_bytes).decode("ascii")
        server_first = f"r={combined_nonce},s={salt_b64},i={iterations}"

        sid = self.server.ctx.scram_sessions.create(
            {
                "is_dummy": is_dummy,
                "user_id": user_id,
                "username": lookup_user,
                "client_first_bare": c_bare,
                "server_first": server_first,
                "combined_nonce": combined_nonce,
                "stored_key": stored_key,
                "server_key": server_key,
                "tls_port": self._tls_port() or "8443",
            }
        )

        self._send_json(
            200,
            {
                "ok": True,
                "mode": "scram_challenge",
                "scram_session_id": sid,
                "server_first_message": server_first,
            },
        )

    def _handle_scram_final(self, req: dict[str, Any], client_ip: str) -> None:
        sid = str(req.get("scram_session_id") or "").strip()
        c_final = str(req.get("client_final_message") or "").strip()

        sess = self.server.ctx.scram_sessions.pop(sid)
        if sess is None:
            self._record_client_auth_failure(client_ip)
            self._send_json(401, {"ok": False, "error": "invalid_credentials"})
            return

        uname = str(sess.get("username") or "")
        if self._check_client_auth_rate_limit(client_ip, uname):
            self._send_json(429, {"ok": False, "error": "rate_limited"})
            return

        tls_port = self._tls_port() or str(sess.get("tls_port") or "8443")
        cert_der = self.server.ctx.get_tls_cert_der(tls_port)
        if not cert_der:
            self._send_json(500, {"ok": False, "error": "server_tls_cert_unavailable"})
            return

        proof_idx = c_final.rfind(",p=")
        if proof_idx <= 0:
            self._record_client_auth_failure(client_ip, uname)
            self._send_json(400, {"ok": False, "error": "malformed_scram_final"})
            return

        c_final_no_proof = c_final[:proof_idx]
        try:
            client_proof = base64.b64decode(c_final[proof_idx + 3 :])
        except Exception:
            self._record_client_auth_failure(client_ip, uname)
            self._send_json(400, {"ok": False, "error": "malformed_scram_proof"})
            return

        if len(client_proof) != 32:
            self._record_client_auth_failure(client_ip, uname)
            self._send_json(401, {"ok": False, "error": "invalid_credentials"})
            return

        cb_data = hashlib.sha256(cert_der).digest()
        expected_cbind = SCRAM_GS2_HEADER.encode("ascii") + cb_data
        expected_no_proof = (
            f"c={base64.b64encode(expected_cbind).decode('ascii')},r={sess['combined_nonce']}"
        )

        binding_ok = hmac.compare_digest(
            c_final_no_proof.encode("utf-8"),
            expected_no_proof.encode("utf-8"),
        )

        auth_msg_bytes = (
            f"{sess['client_first_bare']},{sess['server_first']},{c_final_no_proof}".encode("utf-8")
        )
        stored_key: bytes = sess["stored_key"]
        server_key: bytes = sess["server_key"]

        client_sig = hmac.new(stored_key, auth_msg_bytes, hashlib.sha256).digest()
        cand_client_key = bytes(a ^ b for a, b in zip(client_proof, client_sig))
        cand_stored_key = hashlib.sha256(cand_client_key).digest()
        proof_ok = hmac.compare_digest(cand_stored_key, stored_key)

        if bool(sess["is_dummy"]) or not binding_ok or not proof_ok:
            self._record_client_auth_failure(client_ip, uname)
            self._send_json(
                401,
                {
                    "ok": False,
                    "error": "invalid_credentials",
                    "message": "Неверный логин или код доступа",
                },
            )
            return

        user = self.server.db.get_user_by_id(str(sess["user_id"]))
        if not user or int(user.get("deleted") or 0) != 0:
            self._record_client_auth_failure(client_ip, uname)
            self._send_json(401, {"ok": False, "error": "invalid_credentials"})
            return

        server_sig = hmac.new(server_key, auth_msg_bytes, hashlib.sha256).digest()
        server_final_msg = f"v={base64.b64encode(server_sig).decode('ascii')}"
        self._finalize_authenticated_login(req, user, server_final_message=server_final_msg)

    def _handle_token_login(self, req: dict[str, Any], client_ip: str) -> None:
        if self._check_client_auth_rate_limit(client_ip):
            self._send_json(429, {"ok": False, "error": "rate_limited"})
            return

        sub_tok = str(req.get("sub_token") or "").strip()
        if not sub_tok:
            self._record_client_auth_failure(client_ip)
            self._send_json(401, {"ok": False, "error": "invalid_credentials"})
            return

        user = self.server.db.get_user_by_token(sub_tok)
        if not user:
            self._record_client_auth_failure(client_ip)
            self._send_json(401, {"ok": False, "error": "invalid_credentials"})
            return

        self._finalize_authenticated_login(req, user, server_final_message=None)

    def _finalize_authenticated_login(
        self,
        req: dict[str, Any],
        user: dict[str, Any],
        *,
        server_final_message: str | None,
    ) -> None:
        if int(user.get("enabled") or 0) != 1:
            self._send_json(403, {"ok": False, "error": "user_disabled"})
            return

        exp = int(user.get("expires_at") or 0)
        if exp > 0 and exp <= now_ms():
            self._send_json(403, {"ok": False, "error": "user_expired", "expires_at": exp})
            return

        if bool(req.get("reset_devices")):
            allowed_rst, _cnt, next_avail = self.server.db.perform_user_self_reset(user["user_id"])
            if not allowed_rst:
                self._send_json(
                    429,
                    {
                        "ok": False,
                        "error": "self_reset_cooldown",
                        "can_self_reset_devices": False,
                        "self_reset_available_at": next_avail,
                        "message": "Самостоятельный сброс устройств доступен 1 раз в 7 дней.",
                    },
                )
                return
            user = self.server.db.get_user_by_id(user["user_id"]) or user
            if self.server.sync_engine is not None:
                self.server.sync_engine.trigger_sync_async()

        raw_hwid = str(req.get("hwid") or self.headers.get("X-HWID") or "").strip()
        dev_name = self._resolve_request_device_name(
            str(req.get("device_name")) if req.get("device_name") is not None else None
        )
        authed_user, used_devices, err = self._authenticate_client(
            user["sub_token"], raw_hwid, device_name=dev_name
        )
        if err is not None:
            err_body = dict(err["body"])
            err_body["ok"] = False
            self._send_json(err["status"], err_body)
            return
        assert authed_user is not None

        bootstrap = self._build_bootstrap_payload(authed_user, used_devices)
        resp_body: dict[str, Any] = {
            "ok": True,
            "mode": "authenticated",
            "sub_token": authed_user["sub_token"],
            "bootstrap": bootstrap,
        }
        if server_final_message:
            resp_body["server_final_message"] = server_final_message
        self._send_json(200, resp_body)

    # ------------------------------------------------------------------
    # Web Admin Panel (`/<USERS_ADMIN_PATH>/*`)
    # ------------------------------------------------------------------

    def _admin_base_headers(self) -> dict[str, str]:
        return {
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
        }

    def _extract_admin_session(self) -> dict[str, Any] | None:
        raw_cookie = self.headers.get("Cookie") or ""
        if not raw_cookie:
            return None
        jar = http_cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        for cname in ("__Host-combain_adm", "combain_adm"):
            morsel = jar.get(cname)
            if morsel and morsel.value:
                sess = self.server.ctx.admin_sessions.get(morsel.value)
                if sess:
                    sess["cookie_token"] = morsel.value
                    return sess
        return None

    def _require_admin_csrf(self) -> dict[str, Any] | None:
        sess = self._extract_admin_session()
        if not sess:
            self._send_json(401, {"error": "unauthorized"}, self._admin_base_headers())
            return None
        csrf_hdr = (self.headers.get("X-CSRF-Token") or "").strip()
        if not csrf_hdr or not hmac.compare_digest(csrf_hdr, str(sess["csrf"])):
            self._send_json(403, {"error": "csrf_invalid"}, self._admin_base_headers())
            return None
        origin = (self.headers.get("Origin") or "").strip()
        host = (self.headers.get("Host") or "").strip()
        if origin and host:
            parsed_origin = urllib.parse.urlsplit(origin)
            if parsed_origin.netloc and parsed_origin.netloc.lower() != host.lower():
                self._send_json(403, {"error": "origin_mismatch"}, self._admin_base_headers())
                return None
        return sess

    def _handle_admin_get(self, sub_path: str) -> None:
        headers = self._admin_base_headers()
        if sub_path in ("", "/"):
            nonce = secrets.token_urlsafe(16)
            html_path = Path(__file__).resolve().parents[2] / "web" / "users_admin" / "index.html"
            if not html_path.is_file():
                self._send_json(500, {"error": "admin_template_missing"}, headers)
                return
            html = html_path.read_text(encoding="utf-8").replace("__CSP_NONCE__", nonce)
            headers["Content-Security-Policy"] = (
                f"default-src 'none'; script-src 'nonce-{nonce}'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            )
            self._send_bytes(200, html.encode("utf-8"), "text/html; charset=utf-8", headers)
            return

        if sub_path == "/api/session":
            sess = self._extract_admin_session()
            if not sess:
                self._send_json(200, {"authenticated": False}, headers)
            else:
                self._send_json(
                    200,
                    {
                        "authenticated": True,
                        "admin_user": sess["user"],
                        "csrf_token": sess["csrf"],
                    },
                    headers,
                )
            return

        if sub_path == "/api/overview":
            sess = self._extract_admin_session()
            if not sess:
                self._send_json(401, {"error": "unauthorized"}, headers)
                return
            self._send_json(200, self._build_admin_overview(), headers)
            return

        if sub_path == "/api/sso-consume":
            parsed_qs = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
            raw_ticket = str(parsed_qs.get("ticket") or "").strip()
            raw_tab = str(parsed_qs.get("tab") or "users").strip().lower()
            safe_tab = raw_tab if raw_tab in ("users", "dns", "rules") else "users"

            verified = verify_admin_sso_ticket(
                self.server.mesh_secret,
                raw_ticket,
                expected_dst_node_id=self.server.local_node_id,
            )
            if not verified:
                self._send_json(401, {"ok": False, "error": "invalid_or_expired_sso_ticket"}, headers)
                return
            _sso_user, jti = verified
            if not self.server.ctx.consumed_sso_nonces.try_consume(jti):
                self._send_json(401, {"ok": False, "error": "sso_ticket_already_used"}, headers)
                return

            exp_user, _exp_pass = self.server.ctx.resolve_admin_credentials()
            tok, _csrf = self.server.ctx.admin_sessions.create(exp_user or _sso_user)
            if self._is_https_request():
                cookie_hdr = (
                    f"__Host-combain_adm={tok}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={ADMIN_SESSION_TTL_SEC}"
                )
            else:
                cookie_hdr = (
                    f"combain_adm={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ADMIN_SESSION_TTL_SEC}"
                )
            headers["Set-Cookie"] = cookie_hdr
            nonce = secrets.token_urlsafe(16)
            admin_prefix = self.server.ctx.resolve_users_admin_path()
            target_loc = f"/{admin_prefix}/#{safe_tab}"
            headers["Content-Security-Policy"] = (
                f"default-src 'none'; script-src 'nonce-{nonce}'; "
                "style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
            )
            bounce_html = (
                "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
                "<meta name=\"referrer\" content=\"no-referrer\"><title>Combain SSO</title></head>"
                "<body style=\"background:#0b0f17;color:#8b98ae;font-family:system-ui,sans-serif;padding:24px\">"
                "Переход в панель управления ноды…"
                f"<script nonce=\"{nonce}\">window.location.replace({json.dumps(target_loc)});</script>"
                "</body></html>"
            )
            self._send_bytes(200, bounce_html.encode("utf-8"), "text/html; charset=utf-8", headers)
            return

        self._send_json(404, {"error": "not_found"}, headers)

    def _handle_admin_post(self, sub_path: str, body: bytes) -> None:
        headers = self._admin_base_headers()

        if sub_path == "/api/login":
            client_ip = self._client_ip()
            ip_key, _ = _normalize_rate_limit_ip_bucket(client_ip)
            if self.server.ctx.admin_ip_failures.is_limited(ip_key, max_failures=5, window_sec=900.0):
                self._send_json(429, {"ok": False, "error": "rate_limited"}, headers)
                return

            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except Exception:
                self._send_json(400, {"ok": False, "error": "invalid_json"}, headers)
                return

            in_user = str(data.get("username") or "").strip()
            in_pass = str(data.get("password") or "").strip()
            exp_user, exp_pass = self.server.ctx.resolve_admin_credentials()

            if not exp_pass:
                self._send_json(503, {"ok": False, "error": "admin_password_not_configured"}, headers)
                return

            u_ok = hmac.compare_digest(in_user.encode("utf-8"), exp_user.encode("utf-8"))
            p_ok = hmac.compare_digest(in_pass.encode("utf-8"), exp_pass.encode("utf-8"))

            if not (u_ok and p_ok):
                with self.server.ctx.admin_fail_mutex:
                    if self.server.ctx.admin_fail_delay_sec > 0:
                        time.sleep(self.server.ctx.admin_fail_delay_sec)
                self.server.ctx.admin_ip_failures.record_failure(ip_key, window_sec=900.0)
                self._send_json(401, {"ok": False, "error": "invalid_credentials"}, headers)
                return

            self.server.ctx.admin_ip_failures.clear(ip_key)
            tok, csrf = self.server.ctx.admin_sessions.create(exp_user)
            if self._is_https_request():
                cookie_hdr = (
                    f"__Host-combain_adm={tok}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={ADMIN_SESSION_TTL_SEC}"
                )
            else:
                cookie_hdr = (
                    f"combain_adm={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={ADMIN_SESSION_TTL_SEC}"
                )
            headers["Set-Cookie"] = cookie_hdr
            self._send_json(200, {"ok": True, "csrf_token": csrf, "admin_user": exp_user}, headers)
            return

        sess = self._require_admin_csrf()
        if not sess:
            return

        if sub_path == "/api/logout":
            self.server.ctx.admin_sessions.delete(sess.get("cookie_token"))
            cname = "__Host-combain_adm" if self._is_https_request() else "combain_adm"
            sec = " Secure;" if self._is_https_request() else ""
            headers["Set-Cookie"] = f"{cname}=; Path=/;{sec} HttpOnly; SameSite=Strict; Max-Age=0"
            self._send_json(200, {"ok": True}, headers)
            return

        if sub_path == "/api/sync-now":
            peers_res: dict[str, bool] = {}
            xui_cnt = 0
            if self.server.sync_engine is not None:
                peers_res = self.server.sync_engine.sync_all_peers()
                xui_cnt = self.server.sync_engine.sync_xui()
            self._send_json(200, {"ok": True, "peers": peers_res, "xui_users": xui_cnt}, headers)
            return

        try:
            data = json.loads(body.decode("utf-8") or "{}")
            if not isinstance(data, dict):
                raise ValueError("not dict")
        except Exception:
            self._send_json(400, {"ok": False, "error": "invalid_json"}, headers)
            return

        if sub_path == "/api/users":
            self._handle_admin_create_user(data, headers)
            return

        if sub_path == "/api/users/action":
            self._handle_admin_user_action(data, headers)
            return

        if sub_path == "/api/dns/node":
            self._handle_admin_dns_node(data, headers)
            return

        if sub_path == "/api/dns/external":
            self._handle_admin_dns_external(data, headers)
            return

        if sub_path == "/api/dns/settings":
            self._handle_admin_dns_settings(data, headers)
            return

        if sub_path == "/api/dns/rules":
            self._handle_admin_dns_rules(data, headers)
            return

        if sub_path == "/api/dns/wg-tunnel":
            self._handle_admin_wg_tunnel(data, headers)
            return

        if sub_path == "/api/admin/jump-node":
            self._handle_admin_jump_node(data, sess, headers)
            return

        self._send_json(404, {"error": "not_found"}, headers)

    def _admin_host_and_spki(self) -> tuple[str, str, str]:
        """Return `(connect_host, https_base_url, spki_pin_for_uri)`."""
        state_env = self.server.ctx.load_state_env()
        spki = self.server.ctx.get_local_ip_spki_pin(state_env)
        base_dom = (state_env.get("BASE_DOMAIN") or "").strip()
        pub_ip = (state_env.get("SERVER_IP") or "").strip()

        if self.server.local_node_id:
            ln = self.server.db.get_node(self.server.local_node_id)
            if ln:
                base_dom = base_dom or str(ln.get("base_domain") or "").strip()
                pub_ip = pub_ip or str(ln.get("public_ip") or "").strip()
                spki = spki or str(ln.get("ip_spki_pin") or "").strip()

        if not base_dom:
            for n in self.server.db.get_healthy_nodes(local_node_id=self.server.local_node_id):
                if n.get("base_domain"):
                    base_dom = str(n["base_domain"]).strip()
                    break

        host = base_dom or pub_ip or "127.0.0.1"
        https_base = f"https://{host}"
        uri_spki = spki if (not base_dom and spki) else ""
        return host, https_base, uri_spki

    def _serialize_admin_user(
        self,
        user: dict[str, Any],
        *,
        host: str,
        https_base: str,
        uri_spki: str,
        one_time_code: str | None = None,
    ) -> dict[str, Any]:
        devs = self.server.db.list_user_devices(user["user_id"], include_deleted=False)
        sub_tok = str(user["sub_token"])
        sub_json_url = f"{https_base}/u-json/{sub_tok}"
        sub_url = f"{https_base}/u/{sub_tok}"
        tok_uri = build_comb_uri(host=host, sub_token=sub_tok, spki_pin=uri_spki)

        cred_uri = (
            build_comb_uri(
                host=host,
                username=user["username"],
                access_code=one_time_code,
                spki_pin=uri_spki,
            )
            if one_time_code
            else None
        )
        card = format_telegram_access_card(
            username=user["username"],
            comb_uri=cred_uri or tok_uri,
            sub_json_url=sub_json_url,
            access_code=one_time_code,
            server_host=host if one_time_code else "",
        )

        out: dict[str, Any] = {
            "user_id": user["user_id"],
            "username": user["username"],
            "max_devices": int(user["max_devices"]),
            "used_devices": len(devs),
            "expires_at": int(user["expires_at"]),
            "enabled": bool(user["enabled"]),
            "note": user.get("note") or "",
            "updated_at": int(user["updated_at"]),
            "has_password": bool(user.get("scram_verifier")),
            "comb_token_uri": tok_uri,
            "sub_url": sub_url,
            "sub_json_url": sub_json_url,
            "telegram_card": card,
            "devices": [
                {
                    "hwid": d["hwid"],
                    "device_name": d.get("device_name") or "",
                    "last_ip": d.get("last_ip") or "",
                    "last_seen": int(d.get("last_seen") or 0),
                }
                for d in devs
            ],
        }
        if one_time_code:
            out["access_code"] = one_time_code
            out["comb_cred_uri"] = cred_uri
        return out

    def _build_admin_overview(self) -> dict[str, Any]:
        self.server.ctx.ensure_local_admin_path_recorded()
        self.server.db.ensure_default_dns_rules(state_dir=self.server.ctx.state_dir)
        host, https_base, uri_spki = self._admin_host_and_spki()
        local_has_cascade = self.server.ctx.has_active_local_cascade()
        total_healthy = len(self.server.db.get_healthy_nodes(local_node_id=self.server.local_node_id))
        local_role = self.server.ctx.resolve_local_role()
        local_cc = self.server.ctx.resolve_local_country()
        wg_local = get_local_wg_state(
            self.server.ctx.state_dir,
            role=local_role,
            node_country=local_cc,
        )

        raw_nodes = self.server.db.list_nodes(include_deleted=False)
        raw_nodes.sort(
            key=lambda n: (
                int(n.get("dns_sort_order") if n.get("dns_sort_order") is not None else 100),
                0 if n["node_id"] == self.server.local_node_id else 1,
                str(n.get("name") or "").lower(),
            )
        )
        nodes_out = []
        for n in raw_nodes:
            is_loc = n["node_id"] == self.server.local_node_id
            can_jump = bool(
                not is_loc
                and str(n.get("admin_path") or "").strip()
                and (str(n.get("base_domain") or "").strip() or str(n.get("public_ip") or "").strip())
            )
            nodes_out.append(
                {
                    "node_id": n["node_id"],
                    "name": n["name"],
                    "role": n["role"],
                    "country_code": n.get("country_code") or ("RU" if n["role"] == "ru_relay" else ""),
                    "country_locked": bool(int(n.get("country_locked") or 0)),
                    "status": "online" if is_loc else n["status"],
                    "public_ip": n["public_ip"],
                    "base_domain": n["base_domain"],
                    "dns_domain": n.get("dns_domain") or n["base_domain"] or "",
                    "last_seen": int(n["last_seen"]),
                    "dns_capable": self._node_is_dns_capable(n, local_has_cascade, total_healthy),
                    "dns_hidden": bool(int(n.get("dns_hidden") or 0)),
                    "dns_sort_order": int(n.get("dns_sort_order") if n.get("dns_sort_order") is not None else 100),
                    "dns_description": n.get("dns_description") or "",
                    "is_cdn": bool(int(n.get("is_cdn") or 0)),
                    "is_local": is_loc,
                    "can_jump": can_jump,
                    "can_wg_peer": bool(
                        not is_loc
                        and n["role"] != "ru_relay"
                        and str(n.get("wg_mode") or "off") != "mesh_peer"
                        and (str(n.get("mesh_ip") or "").strip() or str(n.get("public_ip") or "").strip())
                    ),
                    "wg_mode": wg_local["mode"] if is_loc else str(n.get("wg_mode") or "off"),
                    "wg_status": wg_local["status"] if is_loc else str(n.get("wg_status") or "off"),
                    "wg_exit_ip": wg_local["exit_ip"] if is_loc else str(n.get("wg_exit_ip") or ""),
                    "wg_exit_country": wg_local["exit_country"] if is_loc else str(n.get("wg_exit_country") or ""),
                }
            )

        ext_out = []
        for ext in self.server.db.list_external_dns(include_deleted=False, only_enabled=False):
            ext_doh = str(ext.get("doh_url") or "")
            ext_dot = str(ext.get("dot_url") or "")
            ext_out.append(
                {
                    "dns_id": ext["dns_id"],
                    "name": ext["name"],
                    "description": ext.get("description") or "",
                    "country_code": ext.get("country_code") or "",
                    "doh_url": ext_doh,
                    "dot_url": ext_dot,
                    "dot_hostname": extract_dot_hostname_for_entry(ext_doh, ext_dot) if ext_doh else "",
                    "ip": ext.get("ip") or "",
                    "ipv6": ext.get("ipv6") or "",
                    "is_cdn": bool(int(ext.get("is_cdn") or 0)),
                    "enabled": bool(int(ext.get("enabled") if ext.get("enabled") is not None else 1)),
                    "sort_order": int(ext.get("sort_order") if ext.get("sort_order") is not None else 100),
                    "updated_at": int(ext.get("updated_at") or 0),
                }
            )

        local_nid = self.server.local_node_id or ""
        active_nids = [n["node_id"] for n in raw_nodes]
        all_node_modes = self.server.db.get_all_node_dns_modes()
        groups_out = []
        for g in self.server.db.list_dns_rule_groups(include_deleted=False):
            gid = g["group_id"]
            def_m = g["default_mode"]
            per_node = all_node_modes.get(gid, {})
            node_modes_map = {nid: per_node.get(nid, def_m) for nid in active_nids}
            if local_nid and local_nid not in node_modes_map:
                node_modes_map[local_nid] = per_node.get(local_nid, def_m)
            local_m = node_modes_map.get(local_nid, def_m) if local_nid else def_m
            groups_out.append(
                {
                    "group_id": gid,
                    "name": g["name"],
                    "description": g["description"],
                    "is_builtin": bool(g["is_builtin"]),
                    "sort_order": int(g["sort_order"]),
                    "default_mode": def_m,
                    "local_mode": local_m,
                    "node_modes": node_modes_map,
                    "domains": g["domains"],
                    "disabled_domains": g["disabled_domains"],
                }
            )

        users_out = [
            self._serialize_admin_user(u, host=host, https_base=https_base, uri_spki=uri_spki)
            for u in self.server.db.list_users(include_deleted=False)
        ]
        return {
            "server": {
                "host": host,
                "https_base": https_base,
                "local_node_id": local_nid,
                "next_suggested_code": generate_access_code(),
            },
            "nodes": nodes_out,
            "external_dns": ext_out,
            "dns_settings": {
                "dns_allow_auto": self.server.db.get_dns_allow_auto(),
            },
            "wg_local": wg_local,
            "dns_rules": {
                "local_node_id": local_nid,
                "groups": groups_out,
            },
            "users": users_out,
        }

    def _handle_admin_dns_node(self, data: dict[str, Any], headers: dict[str, str]) -> None:
        target_nid = str(data.get("node_id") or self.server.local_node_id or "").strip()
        if not target_nid:
            self._send_json(400, {"ok": False, "error": "missing_node_id"}, headers)
            return

        kwargs: dict[str, Any] = {}
        if "name" in data and data["name"] is not None:
            kwargs["name"] = str(data["name"])
        if "country_code" in data and data["country_code"] is not None:
            kwargs["country_code"] = str(data["country_code"])
        if "country_locked" in data and data["country_locked"] is not None:
            kwargs["country_locked"] = 1 if bool(data["country_locked"]) else 0
        if "role" in data and data["role"] is not None:
            kwargs["role"] = str(data["role"])
        if "dns_hidden" in data and data["dns_hidden"] is not None:
            kwargs["dns_hidden"] = 1 if bool(data["dns_hidden"]) else 0
        if "is_cdn" in data and data["is_cdn"] is not None:
            kwargs["is_cdn"] = 1 if bool(data["is_cdn"]) else 0
        if "dns_sort_order" in data and data["dns_sort_order"] is not None:
            try:
                kwargs["dns_sort_order"] = int(data["dns_sort_order"])
            except (TypeError, ValueError):
                self._send_json(
                    400,
                    {"ok": False, "error": "invalid_sort_order", "message": "Порядок сортировки должен быть числом."},
                    headers,
                )
                return
        if "dns_description" in data and data["dns_description"] is not None:
            kwargs["dns_description"] = str(data["dns_description"])

        try:
            updated = self.server.db.configure_node(target_nid, **kwargs)
        except KeyError:
            self._send_json(404, {"ok": False, "error": "node_not_found"}, headers)
            return
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": "invalid_params", "message": str(exc)}, headers)
            return

        if updated["node_id"] == self.server.local_node_id:
            self.server.ctx.sync_local_node_state_env(updated)

        self._trigger_post_admin_sync()
        self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)

    def _handle_admin_dns_external(self, data: dict[str, Any], headers: dict[str, str]) -> None:
        action = str(data.get("action") or "").strip().lower()
        if action == "seed_defaults":
            seeded = self.server.db.ensure_default_external_dns(restore_deleted=True)
            if seeded > 0:
                self._trigger_post_admin_sync()
            self._send_json(
                200,
                {"ok": True, "seeded": seeded, "overview": self._build_admin_overview()},
                headers,
            )
            return

        if action == "create":
            existing = self.server.db.list_external_dns(include_deleted=False, only_enabled=False)
            raw_order = data.get("sort_order")
            if raw_order is None or str(raw_order).strip() == "":
                max_ord = max((int(item.get("sort_order") or 0) for item in existing), default=90)
                sort_ord = max_ord + 10
            else:
                try:
                    sort_ord = int(raw_order)
                except (TypeError, ValueError):
                    sort_ord = 100
            try:
                created = self.server.db.upsert_external_dns(
                    name=str(data.get("name") or ""),
                    doh_url=str(data.get("doh_url") or ""),
                    description=str(data.get("description") or ""),
                    country_code=str(data.get("country_code") or ""),
                    dot_url=str(data.get("dot_url") or ""),
                    ip=str(data.get("ip") or ""),
                    ipv6=str(data.get("ipv6") or ""),
                    is_cdn=1 if bool(data.get("is_cdn")) else 0,
                    enabled=0 if data.get("enabled") is False else 1,
                    sort_order=sort_ord,
                )
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": "invalid_external_dns", "message": str(exc)}, headers)
                return
            self._trigger_post_admin_sync()
            self._send_json(
                200,
                {"ok": True, "dns_id": created["dns_id"], "overview": self._build_admin_overview()},
                headers,
            )
            return

        dns_id = str(data.get("dns_id") or "").strip()
        if not dns_id:
            self._send_json(400, {"ok": False, "error": "missing_dns_id"}, headers)
            return

        if action == "update":
            upd_kwargs: dict[str, Any] = {}
            for key in ("name", "description", "country_code", "doh_url", "dot_url", "ip", "ipv6"):
                if key in data and data[key] is not None:
                    upd_kwargs[key] = str(data[key])
            if "is_cdn" in data and data["is_cdn"] is not None:
                upd_kwargs["is_cdn"] = 1 if bool(data["is_cdn"]) else 0
            if "enabled" in data and data["enabled"] is not None:
                upd_kwargs["enabled"] = 1 if bool(data["enabled"]) else 0
            if "sort_order" in data and data["sort_order"] is not None and str(data["sort_order"]).strip() != "":
                try:
                    upd_kwargs["sort_order"] = int(data["sort_order"])
                except (TypeError, ValueError):
                    self._send_json(400, {"ok": False, "error": "invalid_sort_order"}, headers)
                    return
            try:
                updated = self.server.db.update_external_dns(dns_id, **upd_kwargs)
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": "invalid_external_dns", "message": str(exc)}, headers)
                return
            if not updated:
                self._send_json(404, {"ok": False, "error": "external_dns_not_found"}, headers)
                return
            self._trigger_post_admin_sync()
            self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
            return

        if action == "toggle_enabled":
            updated = self.server.db.update_external_dns(dns_id, enabled=1 if bool(data.get("enabled")) else 0)
            if not updated:
                self._send_json(404, {"ok": False, "error": "external_dns_not_found"}, headers)
                return
            self._trigger_post_admin_sync()
            self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
            return

        if action == "move":
            direction = str(data.get("direction") or "").strip().lower()
            items = self.server.db.list_external_dns(include_deleted=False, only_enabled=False)
            clean_target = dns_id[4:] if dns_id.startswith("ext:") else dns_id
            idx = next((i for i, it in enumerate(items) if it["dns_id"] == clean_target), -1)
            if idx < 0:
                self._send_json(404, {"ok": False, "error": "external_dns_not_found"}, headers)
                return
            swap_idx = idx - 1 if direction == "up" else (idx + 1 if direction == "down" else idx)
            if 0 <= swap_idx < len(items) and swap_idx != idx:
                items[idx], items[swap_idx] = items[swap_idx], items[idx]
                for pos, it in enumerate(items):
                    desired_order = (pos + 1) * 10
                    if int(it.get("sort_order") or 0) != desired_order:
                        self.server.db.update_external_dns(it["dns_id"], sort_order=desired_order)
                self._trigger_post_admin_sync()
            self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
            return

        if action == "delete":
            deleted = self.server.db.delete_external_dns(dns_id)
            if not deleted:
                self._send_json(404, {"ok": False, "error": "external_dns_not_found"}, headers)
                return
            self._trigger_post_admin_sync()
            self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
            return

        self._send_json(400, {"ok": False, "error": "unknown_action"}, headers)

    def _handle_admin_dns_settings(self, data: dict[str, Any], headers: dict[str, str]) -> None:
        allow_auto = bool(data.get("dns_allow_auto"))
        self.server.db.set_dns_allow_auto(allow_auto)
        self._trigger_post_admin_sync()
        self._send_json(
            200,
            {"ok": True, "dns_settings": {"dns_allow_auto": self.server.db.get_dns_allow_auto()}},
            headers,
        )

    def _sync_local_wg_telemetry_to_db(self, wg_state: dict[str, Any]) -> None:
        if self.server.local_node_id:
            self.server.db.update_node_wg_telemetry(
                self.server.local_node_id,
                wg_mode=str(wg_state.get("mode") or "off"),
                wg_status=str(wg_state.get("status") or "off"),
                wg_exit_ip=str(wg_state.get("exit_ip") or ""),
                wg_exit_country=str(wg_state.get("exit_country") or ""),
            )

    def _handle_admin_wg_tunnel(self, data: dict[str, Any], headers: dict[str, str]) -> None:
        action = str(data.get("action") or "").strip().lower()
        ctx = self.server.ctx
        role = ctx.resolve_local_role()
        local_cc = ctx.resolve_local_country()

        try:
            if action == "list_opera_servers":
                discovery = discover_opera_servers(
                    ctx.state_dir,
                    region=str(data.get("region") or ""),
                    role=role,
                    node_country=local_cc,
                    list_runner=ctx.opera_list_runner,
                    ping_prober=ctx.opera_ping_prober,
                )
                self._send_json(
                    200,
                    {
                        "ok": True,
                        **discovery,
                        "wg_local": get_local_wg_state(ctx.state_dir, role=role, node_country=local_cc),
                    },
                    headers,
                )
                return
            if action == "enable_opera":
                wg_state = enable_opera_tunnel(
                    ctx.state_dir,
                    region=str(data.get("region") or ""),
                    server_override=str(data.get("server_override") or ""),
                    role=role,
                    node_country=local_cc,
                    opera_applier=ctx.opera_applier,
                    proxy_prober=ctx.proxy_trace_prober,
                )
            elif action == "enable_warp":
                wg_state = enable_warp_tunnel(
                    ctx.state_dir,
                    license_key=str(data.get("license_key") or ""),
                    role=role,
                    node_country=local_cc,
                    http_requester=ctx.warp_http_requester,
                    trace_prober=ctx.warp_trace_prober,
                    netns_applier=ctx.warp_netns_applier,
                )
            elif action == "set_custom_wg":
                wg_state = enable_custom_wg_tunnel(
                    ctx.state_dir,
                    str(data.get("wg_conf") or ""),
                    role=role,
                    node_country=local_cc,
                    own_ips=ctx.resolve_own_ips(),
                    trace_prober=ctx.warp_trace_prober,
                    netns_applier=ctx.warp_netns_applier,
                )
            elif action == "set_custom_proxy":
                wg_state = enable_custom_proxy_tunnel(
                    ctx.state_dir,
                    str(data.get("proxy_url") or ""),
                    role=role,
                    node_country=local_cc,
                    own_ips=ctx.resolve_own_ips(),
                    proxy_prober=ctx.proxy_trace_prober,
                )
            elif action == "set_mesh_peer":
                peer_nid = str(data.get("peer_node_id") or "").strip()
                if not peer_nid or peer_nid == self.server.local_node_id:
                    raise ValueError("Выберите соседнюю зарубежную ноду кластера.")
                peer = self.server.db.get_node(peer_nid)
                if not peer or int(peer.get("deleted") or 0) != 0:
                    raise ValueError("Выбранная нода кластера не найдена.")
                if str(peer.get("role") or "exit") == "ru_relay":
                    raise ValueError("Транзитный РФ-релей нельзя использовать как выход Байпаса.")
                if str(peer.get("wg_mode") or "off") == "mesh_peer":
                    raise ValueError(
                        f"На ноде «{peer.get('name')}» уже включён каскад на другую ноду — избегаем петли маршрутизации."
                    )
                target_ip = str(peer.get("mesh_ip") or peer.get("public_ip") or "").strip()
                if not target_ip:
                    raise ValueError("У выбранной ноды не определён IP-адрес в кластере wg-mesh0.")
                wg_state = enable_mesh_peer_tunnel(
                    ctx.state_dir,
                    peer_node_id=peer_nid,
                    peer_name=str(peer.get("name") or peer_nid),
                    peer_target_ip=target_ip,
                    peer_public_ip=str(peer.get("public_ip") or target_ip),
                    peer_country=str(peer.get("country_code") or ""),
                    role=role,
                    node_country=local_cc,
                    tcp_prober=ctx.peer_tcp_prober,
                )
            elif action == "set_failover_policy":
                wg_state = set_bypass_failover_policy(
                    ctx.state_dir,
                    str(data.get("failover_policy") or ""),
                    role=role,
                    node_country=local_cc,
                )
            elif action == "disable":
                wg_state = disable_wg_tunnel(ctx.state_dir, role=role, node_country=local_cc)
            elif action == "check":
                wg_state, _changed = check_wg_tunnel_health(
                    ctx.state_dir,
                    role=role,
                    node_country=local_cc,
                    db=self.server.db,
                    local_node_id=self.server.local_node_id,
                    explicit_manual_check=True,
                    trace_prober=ctx.warp_trace_prober,
                    proxy_prober=ctx.proxy_trace_prober,
                    tcp_prober=ctx.peer_tcp_prober,
                    netns_applier=ctx.warp_netns_applier,
                    opera_applier=ctx.opera_applier,
                )
            else:
                self._send_json(400, {"ok": False, "error": "unknown_action"}, headers)
                return
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": "invalid_wg_config", "message": str(exc)}, headers)
            return
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": "wg_tunnel_failed", "message": str(exc)}, headers)
            return

        self._sync_local_wg_telemetry_to_db(wg_state)
        ctx.reconcile_local_routing(defer_main_sniproxy_restart=True)
        self._trigger_post_admin_sync()
        self._send_json(
            200,
            {"ok": True, "wg_local": wg_state, "overview": self._build_admin_overview()},
            headers,
        )

    def _ensure_local_wg_ready_for_wg_modes(self, has_wg_mode: bool, explicit_auto_bypass: bool = False) -> None:
        """
        If an admin assigns any group to `🟣 Байпас` (`wg`) on an exit node and clicks Save:
          - If Bypass engine is still `"off"`, automatically enable `opera_auto` with `recommended_opera_region`!
          - If Bypass engine was `"degraded"` / `"error"`, run `check_wg_tunnel_health` to self-heal!
        """
        if not has_wg_mode:
            return
        ctx = self.server.ctx
        role = ctx.resolve_local_role()
        if role == "ru_relay":
            return
        local_cc = ctx.resolve_local_country()
        cur_wg = get_local_wg_state(ctx.state_dir, role=role, node_country=local_cc)
        can_auto_provision = (
            explicit_auto_bypass
            or ctx.proxy_trace_prober is not None
            or ctx.opera_applier is not None
            or ctx.warp_http_requester is not None
            or (sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0)
        )
        if cur_wg["mode"] == "off" and can_auto_provision:
            new_wg = enable_opera_tunnel(
                ctx.state_dir,
                region="",
                role=role,
                node_country=local_cc,
                opera_applier=ctx.opera_applier,
                proxy_prober=ctx.proxy_trace_prober,
            )
            self._sync_local_wg_telemetry_to_db(new_wg)
        elif cur_wg["mode"] != "off" and cur_wg["status"] not in ("active", "failover_peer"):
            healed_wg, _ = check_wg_tunnel_health(
                ctx.state_dir,
                role=role,
                node_country=local_cc,
                db=self.server.db,
                local_node_id=self.server.local_node_id,
                trace_prober=ctx.warp_trace_prober,
                proxy_prober=ctx.proxy_trace_prober,
                tcp_prober=ctx.peer_tcp_prober,
                netns_applier=ctx.warp_netns_applier,
                opera_applier=ctx.opera_applier,
            )
            self._sync_local_wg_telemetry_to_db(healed_wg)

    def _handle_admin_dns_rules(self, data: dict[str, Any], headers: dict[str, str]) -> None:
        action = str(data.get("action") or "").strip().lower()
        ctx = self.server.ctx
        self.server.db.ensure_default_dns_rules(state_dir=ctx.state_dir)
        local_nid = self.server.local_node_id or "local"

        try:
            if action == "set_local_modes":
                modes_in = data.get("modes")
                if not isinstance(modes_in, dict):
                    raise ValueError("Параметр modes должен быть словарём {group_id: mode}.")
                norm_modes = {str(k): str(v) for k, v in modes_in.items()}
                self.server.db.set_node_dns_modes(local_nid, norm_modes)
                all_local_modes = self.server.db.get_node_dns_modes(local_nid)
                wants_wg = any(v == "wg" for v in norm_modes.values()) or any(v == "wg" for v in all_local_modes.values())
                explicit_auto = bool(data.get("auto_enable_bypass") or data.get("auto_enable_warp"))
                self._ensure_local_wg_ready_for_wg_modes(wants_wg, explicit_auto_bypass=explicit_auto)
                ctx.reconcile_local_routing(defer_main_sniproxy_restart=True)
                self._trigger_post_admin_sync()
                self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
                return

            if action == "copy_from_node":
                src_nid = str(data.get("source_node_id") or "").strip()
                self.server.db.copy_node_dns_modes(src_nid, local_nid)
                all_local_modes = self.server.db.get_node_dns_modes(local_nid)
                self._ensure_local_wg_ready_for_wg_modes(any(v == "wg" for v in all_local_modes.values()))
                ctx.reconcile_local_routing(defer_main_sniproxy_restart=True)
                self._trigger_post_admin_sync()
                self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
                return

            if action == "create_group":
                raw_doms = str(data.get("raw_domains") or "")
                doms_arr = data.get("domains") if isinstance(data.get("domains"), list) else None
                grp = self.server.db.create_custom_dns_rule_group(
                    name=str(data.get("name") or ""),
                    description=str(data.get("description") or ""),
                    raw_domains=raw_doms,
                    domains=[str(x) for x in doms_arr] if doms_arr else None,
                    default_mode=str(data.get("default_mode") or "proxy"),
                )
                if data.get("local_mode") is not None:
                    self.server.db.set_node_dns_modes(local_nid, {grp["group_id"]: str(data["local_mode"])})
                    self._ensure_local_wg_ready_for_wg_modes(str(data["local_mode"]) == "wg")
                ctx.reconcile_local_routing(defer_main_sniproxy_restart=True)
                self._trigger_post_admin_sync()
                self._send_json(
                    200,
                    {"ok": True, "group_id": grp["group_id"], "overview": self._build_admin_overview()},
                    headers,
                )
                return

            if action == "update_group":
                gid = str(data.get("group_id") or "").strip()
                self.server.db.update_dns_rule_group_meta(
                    gid,
                    name=str(data["name"]) if data.get("name") is not None else None,
                    description=str(data["description"]) if data.get("description") is not None else None,
                )
                self._trigger_post_admin_sync()
                self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
                return

            if action == "delete_group":
                gid = str(data.get("group_id") or "").strip()
                if not self.server.db.delete_dns_rule_group(gid):
                    self._send_json(404, {"ok": False, "error": "group_not_found"}, headers)
                    return
                ctx.reconcile_local_routing(defer_main_sniproxy_restart=True)
                self._trigger_post_admin_sync()
                self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
                return

            if action == "add_domains":
                gid = str(data.get("group_id") or "").strip()
                raw_doms = str(data.get("raw_domains") or "")
                doms_arr = data.get("domains") if isinstance(data.get("domains"), list) else None
                self.server.db.add_domains_to_group(
                    gid,
                    raw_domains=raw_doms,
                    domains=[str(x) for x in doms_arr] if doms_arr else None,
                )
                ctx.reconcile_local_routing(defer_main_sniproxy_restart=True)
                self._trigger_post_admin_sync()
                self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
                return

            if action == "toggle_domain":
                gid = str(data.get("group_id") or "").strip()
                dom = str(data.get("domain") or "").strip()
                self.server.db.toggle_domain_in_group(
                    gid,
                    dom,
                    disabled=bool(data.get("disabled", True)),
                    remove=bool(data.get("remove", False)),
                )
                ctx.reconcile_local_routing(defer_main_sniproxy_restart=True)
                self._trigger_post_admin_sync()
                self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
                return

            if action == "reset_defaults":
                self.server.db.ensure_default_dns_rules(state_dir=ctx.state_dir, restore_defaults=True)
                ctx.reconcile_local_routing(defer_main_sniproxy_restart=True)
                self._trigger_post_admin_sync()
                self._send_json(200, {"ok": True, "overview": self._build_admin_overview()}, headers)
                return

            self._send_json(400, {"ok": False, "error": "unknown_action"}, headers)
        except KeyError as exc:
            self._send_json(404, {"ok": False, "error": "not_found", "message": str(exc).strip("'")}, headers)
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": "invalid_dns_rule", "message": str(exc)}, headers)

    def _handle_admin_jump_node(
        self,
        data: dict[str, Any],
        sess: dict[str, Any],
        headers: dict[str, str],
    ) -> None:
        target_nid = str(data.get("target_node_id") or "").strip()
        raw_tab = str(data.get("tab") or "users").strip().lower()
        safe_tab = raw_tab if raw_tab in ("users", "dns", "rules") else "users"

        if not target_nid or target_nid == self.server.local_node_id:
            self._send_json(400, {"ok": False, "error": "invalid_target_node"}, headers)
            return

        target = self.server.db.get_node(target_nid)
        if not target or int(target.get("deleted") or 0) != 0:
            self._send_json(404, {"ok": False, "error": "target_node_not_found"}, headers)
            return

        target_adm_path = str(target.get("admin_path") or "").strip().strip("/")
        target_host = (
            str(target.get("base_domain") or "").strip()
            or str(target.get("public_ip") or "").strip()
        )
        if not target_adm_path or not target_host:
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": "target_admin_path_unavailable",
                    "message": "Целевая нода ещё не передала адрес своей панели — нажмите «Синхронизировать сейчас».",
                },
                headers,
            )
            return

        ticket = create_admin_sso_ticket(
            self.server.mesh_secret,
            src_node_id=self.server.local_node_id,
            dst_node_id=target["node_id"],
            admin_user=str(sess.get("user") or "admin"),
        )
        host_fmt = f"[{target_host}]" if ":" in target_host and not target_host.startswith("[") else target_host
        redirect_url = (
            f"https://{host_fmt}/{target_adm_path}/api/sso-consume?"
            + urllib.parse.urlencode({"ticket": ticket, "tab": safe_tab})
        )
        self._send_json(200, {"ok": True, "redirect_url": redirect_url}, headers)

    def _trigger_post_admin_sync(self) -> None:
        if self.server.sync_engine is not None:
            self.server.sync_engine.sync_xui()
            self.server.sync_engine.trigger_sync_async()

    def _handle_admin_create_user(self, data: dict[str, Any], headers: dict[str, str]) -> None:
        raw_uname = str(data.get("username") or "").strip()
        raw_code = str(data.get("access_code") or "").strip()
        code = raw_code or generate_access_code()
        if len(normalize_access_code(code)) < 8:
            self._send_json(
                400,
                {"ok": False, "error": "weak_access_code", "message": "Код должен быть не короче 8 символов."},
                headers,
            )
            return

        max_dev = max(1, min(100, int(data.get("max_devices") or 3)))
        days = max(0, int(data.get("days") or 0))
        note = str(data.get("note") or "")

        try:
            user = self.server.db.create_user(
                username=raw_uname,
                access_code=code,
                max_devices=max_dev,
                days=days if days > 0 else None,
                note=note,
            )
        except sqlite3.IntegrityError:
            self._send_json(
                409,
                {"ok": False, "error": "user_exists", "message": "Пользователь с таким логином уже существует."},
                headers,
            )
            return
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": "invalid_username", "message": str(exc)}, headers)
            return

        self._trigger_post_admin_sync()
        host, https_base, uri_spki = self._admin_host_and_spki()
        serialized = self._serialize_admin_user(
            user,
            host=host,
            https_base=https_base,
            uri_spki=uri_spki,
            one_time_code=code,
        )
        self._send_json(
            200,
            {
                "ok": True,
                "user": serialized,
                "next_suggested_code": generate_access_code(),
            },
            headers,
        )

    def _handle_admin_user_action(self, data: dict[str, Any], headers: dict[str, str]) -> None:
        target = str(data.get("username") or data.get("user_id") or "").strip()
        action = str(data.get("action") or "").strip()
        if not target or not action:
            self._send_json(400, {"ok": False, "error": "missing_params"}, headers)
            return

        host, https_base, uri_spki = self._admin_host_and_spki()

        if action == "toggle_enabled":
            en = bool(data.get("enabled"))
            u = self.server.db.set_user_enabled(target, en)
            if not u:
                self._send_json(404, {"ok": False, "error": "user_not_found"}, headers)
                return
            self._trigger_post_admin_sync()
            self._send_json(
                200,
                {"ok": True, "user": self._serialize_admin_user(u, host=host, https_base=https_base, uri_spki=uri_spki)},
                headers,
            )
            return

        if action == "extend":
            days = max(1, min(3650, int(data.get("days") or 30)))
            u = self.server.db.extend_user(target, days)
            if not u:
                self._send_json(404, {"ok": False, "error": "user_not_found"}, headers)
                return
            self._trigger_post_admin_sync()
            self._send_json(
                200,
                {"ok": True, "user": self._serialize_admin_user(u, host=host, https_base=https_base, uri_spki=uri_spki)},
                headers,
            )
            return

        if action == "reset_devices":
            u = self.server.db.get_user_by_username(target) or self.server.db.get_user_by_id(target)
            if not u:
                self._send_json(404, {"ok": False, "error": "user_not_found"}, headers)
                return
            cnt = self.server.db.reset_user_devices(u["user_id"])
            if self.server.sync_engine is not None:
                self.server.sync_engine.trigger_sync_async()
            u_fresh = self.server.db.get_user_by_id(u["user_id"]) or u
            self._send_json(
                200,
                {
                    "ok": True,
                    "devices_reset": cnt,
                    "user": self._serialize_admin_user(u_fresh, host=host, https_base=https_base, uri_spki=uri_spki),
                },
                headers,
            )
            return

        if action == "delete_device":
            hwid = str(data.get("hwid") or "").strip()
            u = self.server.db.get_user_by_username(target) or self.server.db.get_user_by_id(target)
            if not u:
                self._send_json(404, {"ok": False, "error": "user_not_found"}, headers)
                return
            deleted = self.server.db.delete_user_device(u["user_id"], hwid)
            if deleted and self.server.sync_engine is not None:
                self.server.sync_engine.trigger_sync_async()
            u_fresh = self.server.db.get_user_by_id(u["user_id"]) or u
            self._send_json(
                200,
                {
                    "ok": True,
                    "deleted": deleted,
                    "user": self._serialize_admin_user(u_fresh, host=host, https_base=https_base, uri_spki=uri_spki),
                },
                headers,
            )
            return

        if action == "rotate":
            res = self.server.db.rotate_user_credentials(
                target,
                rotate_uuid=bool(data.get("rotate_uuid")),
            )
            if not res:
                self._send_json(404, {"ok": False, "error": "user_not_found"}, headers)
                return
            u_rot, new_code, dev_cnt = res
            self._trigger_post_admin_sync()
            self._send_json(
                200,
                {
                    "ok": True,
                    "devices_reset": dev_cnt,
                    "user": self._serialize_admin_user(
                        u_rot,
                        host=host,
                        https_base=https_base,
                        uri_spki=uri_spki,
                        one_time_code=new_code,
                    ),
                },
                headers,
            )
            return

        if action == "delete":
            u = self.server.db.delete_user(target)
            if not u:
                self._send_json(404, {"ok": False, "error": "user_not_found"}, headers)
                return
            self._trigger_post_admin_sync()
            self._send_json(200, {"ok": True}, headers)
            return

        self._send_json(400, {"ok": False, "error": "unknown_action"}, headers)

    # ------------------------------------------------------------------
    # HTTP verbs
    # ------------------------------------------------------------------

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = dict(urllib.parse.parse_qsl(parsed.query))

        # Port 8445 (bare IP synthetic SNI) strictly permits ONLY POST /api/v1/client/login
        if self._tls_port() == "8445":
            self._send_json(404, {"error": "not_found"})
            return

        # Peer-only mesh endpoints are never reachable via Nginx external proxy
        if path == "/mesh/health":
            if self._is_proxied_external():
                self._send_json(404, {"error": "not_found"})
                return
            if not self._verify_peer_hmac("GET", path, b""):
                self._send_json(401, {"error": "unauthorized"})
                return
            sender_id = (self.headers.get("X-Mesh-Node-Id") or "").strip()
            if sender_id:
                self.server.db.mark_node_status(sender_id, "online", last_seen=now_ms())
            self._send_json(
                200,
                {
                    "ok": True,
                    "node_id": self.server.local_node_id,
                    "status": "online",
                    "time_ms": now_ms(),
                    "nodes_count": len(self.server.db.list_nodes(include_deleted=False)),
                    "users_count": len(self.server.db.list_users(include_deleted=False)),
                },
            )
            return

        if self.server.is_peer_listener:
            self._send_json(404, {"error": "not_found"})
            return

        if path == "/go":
            nonce = secrets.token_urlsafe(16)
            html = _GO_LAUNCH_HTML.replace("__CSP_NONCE__", nonce)
            self._send_bytes(
                200,
                html.encode("utf-8"),
                "text/html; charset=utf-8",
                {
                    "Referrer-Policy": "no-referrer",
                    "X-Frame-Options": "DENY",
                    "Content-Security-Policy": (
                        f"default-src 'none'; script-src 'nonce-{nonce}'; "
                        "style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
                    ),
                },
            )
            return

        if path == "/api/v1/client/bootstrap":
            token = self.headers.get("X-Sub-Token") or qs.get("token", "")
            hwid = self.headers.get("X-HWID") or qs.get("hwid", "")
            dev_name = self._resolve_request_device_name()
            user, used_devices, err = self._authenticate_client(token, hwid, device_name=dev_name)
            if err is not None:
                self._send_json(err["status"], err["body"])
                return
            assert user is not None
            self._send_json(200, self._build_bootstrap_payload(user, used_devices))
            return

        if path == "/api/v1/client/apple-doh.mobileconfig":
            ticket = qs.get("ticket", "")
            req_node_id = qs.get("node", "")
            user = None
            if ticket:
                verified = verify_mobileconfig_ticket(self.server.mesh_secret, ticket)
                if not verified:
                    self._send_json(401, {"error": "invalid_or_expired_ticket"})
                    return
                uid, ticket_node_id = verified
                req_node_id = req_node_id or ticket_node_id
                cand_user = self.server.db.get_user_by_id(uid)
                if (
                    not cand_user
                    or int(cand_user.get("deleted") or 0) != 0
                    or int(cand_user.get("enabled") or 0) != 1
                ):
                    self._send_json(403, {"error": "user_disabled"})
                    return
                exp = int(cand_user.get("expires_at") or 0)
                if exp > 0 and exp <= now_ms():
                    self._send_json(403, {"error": "user_expired"})
                    return
                user = cand_user
            else:
                tok = self.headers.get("X-Sub-Token") or qs.get("token", "")
                user, _u, err = self._authenticate_client(tok, "")
                if err is not None:
                    self._send_json(err["status"], err["body"])
                    return

            assert user is not None
            state_env = self.server.ctx.load_state_env()
            local_base_dom = str(state_env.get("BASE_DOMAIN") or "").strip()
            if not local_base_dom and self.server.local_node_id:
                ln = self.server.db.get_node(self.server.local_node_id)
                if ln:
                    local_base_dom = str(ln.get("base_domain") or "").strip()

            if req_node_id.startswith("ext:"):
                ext = self.server.db.get_external_dns(req_node_id)
                if (
                    not ext
                    or int(ext.get("deleted") or 0) != 0
                    or int(ext.get("enabled") if ext.get("enabled") is not None else 1) != 1
                ):
                    self._send_json(404, {"error": "external_dns_not_found"})
                    return
                ext_doh = str(ext.get("doh_url") or "").strip()
                ext_dot = str(ext.get("dot_url") or "").strip()
                sign_dir = self.server.ctx.letsencrypt_live_dir / local_base_dom if local_base_dom else None
                mcfg_bytes = build_apple_doh_mobileconfig(
                    dns_domain=extract_dot_hostname_for_entry(ext_doh, ext_dot),
                    doh_url=ext_doh,
                    node_name=str(ext.get("name") or ext_doh),
                    public_ip=str(ext.get("ip") or ""),
                    public_ipv6=str(ext.get("ipv6") or ""),
                    sign_cert_dir=sign_dir,
                )
                self._send_bytes(
                    200,
                    mcfg_bytes,
                    "application/x-apple-aspen-config",
                    {"Content-Disposition": 'attachment; filename="combain-dns.mobileconfig"'},
                )
                return

            local_has_cascade = self.server.ctx.has_active_local_cascade()
            healthy = self.server.db.get_healthy_nodes(local_node_id=self.server.local_node_id)
            total_healthy = len(healthy)
            target_node: dict[str, Any] | None = None
            for n in healthy:
                if not self._node_is_dns_capable(n, local_has_cascade, total_healthy):
                    continue
                if req_node_id and n["node_id"] == req_node_id:
                    target_node = n
                    break
                if not req_node_id and int(n.get("dns_hidden") or 0) == 0 and target_node is None:
                    target_node = n

            if target_node is None and not req_node_id:
                ext_list = self.server.db.list_external_dns(include_deleted=False, only_enabled=True)
                if ext_list:
                    ext0 = ext_list[0]
                    ext0_doh = str(ext0.get("doh_url") or "").strip()
                    ext0_dot = str(ext0.get("dot_url") or "").strip()
                    sign_dir = self.server.ctx.letsencrypt_live_dir / local_base_dom if local_base_dom else None
                    mcfg_bytes = build_apple_doh_mobileconfig(
                        dns_domain=extract_dot_hostname_for_entry(ext0_doh, ext0_dot),
                        doh_url=ext0_doh,
                        node_name=str(ext0.get("name") or ext0_doh),
                        public_ip=str(ext0.get("ip") or ""),
                        public_ipv6=str(ext0.get("ipv6") or ""),
                        sign_cert_dir=sign_dir,
                    )
                    self._send_bytes(
                        200,
                        mcfg_bytes,
                        "application/x-apple-aspen-config",
                        {"Content-Disposition": 'attachment; filename="combain-dns.mobileconfig"'},
                    )
                    return

            if target_node is None:
                self._send_json(404, {"error": "no_dns_capable_node"})
                return

            base_dom = str(target_node.get("base_domain") or "").strip() or local_base_dom
            dns_dom = str(target_node.get("dns_domain") or "").strip() or base_dom
            if not dns_dom:
                self._send_json(404, {"error": "dns_domain_not_configured"})
                return

            sign_dir = self.server.ctx.letsencrypt_live_dir / base_dom if base_dom else None
            mcfg_bytes = build_apple_doh_mobileconfig(
                dns_domain=dns_dom,
                node_name=str(target_node.get("name") or dns_dom),
                public_ip=str(target_node.get("public_ip") or ""),
                public_ipv6=str(target_node.get("public_ipv6") or ""),
                sign_cert_dir=sign_dir,
            )
            self._send_bytes(
                200,
                mcfg_bytes,
                "application/x-apple-aspen-config",
                {"Content-Disposition": 'attachment; filename="combain-dns.mobileconfig"'},
            )
            return

        if path.startswith("/u-json/"):
            token = urllib.parse.unquote(path[len("/u-json/") :]).strip("/")
            hwid = self.headers.get("X-HWID") or qs.get("hwid", "")
            dev_name = self._resolve_request_device_name()
            user, _used, err = self._authenticate_client(token, hwid, device_name=dev_name)
            if err is not None:
                self._send_json(err["status"], err["body"])
                return
            assert user is not None
            healthy = self.server.db.get_healthy_nodes(local_node_id=self.server.local_node_id)
            docs = build_xray_json_subscription(user, healthy, db=self.server.db)
            self._send_json(200, docs, extra_headers=self._sub_headers(user))
            return

        if path.startswith("/u/"):
            token = urllib.parse.unquote(path[len("/u/") :]).strip("/")
            hwid = self.headers.get("X-HWID") or qs.get("hwid", "")
            dev_name = self._resolve_request_device_name()
            user, _used, err = self._authenticate_client(token, hwid, device_name=dev_name)
            if err is not None:
                self._send_json(err["status"], err["body"])
                return
            assert user is not None
            healthy = self.server.db.get_healthy_nodes(local_node_id=self.server.local_node_id)
            b64_payload = build_vless_base64_subscription(user, healthy)
            self._send_text(200, b64_payload, extra_headers=self._sub_headers(user))
            return

        admin_prefix = self.server.ctx.resolve_users_admin_path()
        if admin_prefix and (path == f"/{admin_prefix}" or path.startswith(f"/{admin_prefix}/")):
            sub_path = path[len(admin_prefix) + 1 :]
            self._handle_admin_get(sub_path)
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if self._tls_port() == "8445" and path not in ("/api/v1/client/login", MESH_REGISTER_HTTPS_PATH):
            self._send_json(404, {"error": "not_found"})
            return

        if path == MESH_REGISTER_HTTPS_PATH:
            if self.server.is_peer_listener:
                self._send_json(404, {"error": "not_found"})
                return
            body = self._read_body(max_bytes=MAX_MESH_SYNC_BODY_BYTES)
            if body is None:
                return
            if not self._verify_peer_hmac("POST", path, body):
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            incoming_delta = data.get("delta") or {}
            sender_id = str(
                data.get("sender_node_id") or self.headers.get("X-Mesh-Node-Id") or ""
            ).strip()

            stats = self.server.db.merge_delta(incoming_delta)
            if sender_id:
                self.server.db.mark_node_status(sender_id, "online", last_seen=now_ms())

            wg_conf = (
                self.server.sync_engine.wg_conf_path
                if self.server.sync_engine is not None
                else "/etc/wireguard/wg-mesh0.conf"
            )
            reconcile_wireguard_peers(
                self.server.db,
                self.server.local_node_id,
                wg_conf_path=wg_conf,
            )

            if stats.get("users_applied", 0) > 0 and self.server.sync_engine is not None:
                try:
                    self.server.sync_engine.sync_xui()
                except Exception:
                    pass
            if (
                stats.get("dns_rule_groups_applied", 0) > 0
                or stats.get("dns_node_modes_applied", 0) > 0
            ):
                self.server.ctx.reconcile_local_routing_async()

            if self.server.sync_engine is not None:
                self.server.sync_engine.trigger_sync_async()

            local_delta = self.server.db.export_delta(since_ms=0)
            resp_payload = {
                "ok": True,
                "node_id": self.server.local_node_id,
                "server_time": now_ms(),
                "applied": stats,
                "delta": local_delta,
            }
            resp_bytes = json.dumps(resp_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            resp_sig, resp_ts = sign_mesh_request(self.server.mesh_secret, "RESP", path, resp_bytes)
            self._send_bytes(
                200,
                resp_bytes,
                "application/json; charset=utf-8",
                {"X-Mesh-Sig": resp_sig, "X-Mesh-Timestamp": resp_ts},
            )
            return

        if path == "/mesh/sync":
            if self._is_proxied_external():
                self._send_json(404, {"error": "not_found"})
                return
            body = self._read_body(max_bytes=MAX_MESH_SYNC_BODY_BYTES)
            if body is None:
                return
            if not self._verify_peer_hmac("POST", path, body):
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                data = json.loads(body.decode("utf-8") or "{}")
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            incoming_delta = data.get("delta") or {}
            since_ms = int(data.get("since_ms") or 0)
            sender_id = str(
                data.get("sender_node_id") or self.headers.get("X-Mesh-Node-Id") or ""
            ).strip()

            stats = self.server.db.merge_delta(incoming_delta)
            if sender_id:
                self.server.db.mark_node_status(sender_id, "online", last_seen=now_ms())
            if stats.get("nodes_applied", 0) > 0:
                wg_conf = (
                    self.server.sync_engine.wg_conf_path
                    if self.server.sync_engine is not None
                    else "/etc/wireguard/wg-mesh0.conf"
                )
                reconcile_wireguard_peers(
                    self.server.db,
                    self.server.local_node_id,
                    wg_conf_path=wg_conf,
                )
            if stats.get("users_applied", 0) > 0 and self.server.sync_engine is not None:
                try:
                    self.server.sync_engine.sync_xui()
                except Exception:
                    pass
            if (
                stats.get("dns_rule_groups_applied", 0) > 0
                or stats.get("dns_node_modes_applied", 0) > 0
            ):
                self.server.ctx.reconcile_local_routing_async()

            local_delta = self.server.db.export_delta(since_ms=since_ms)
            self._send_json(
                200,
                {
                    "ok": True,
                    "node_id": self.server.local_node_id,
                    "server_time": now_ms(),
                    "applied": stats,
                    "delta": local_delta,
                },
            )
            return

        if path == "/mesh/update":
            if self._is_proxied_external():
                self._send_json(404, {"error": "not_found"})
                return
            body = self._read_body()
            if body is None:
                return
            if not self._verify_peer_hmac("POST", path, body):
                self._send_json(401, {"error": "unauthorized"})
                return

            combain_bin = shutil.which("combain") or "/usr/local/bin/combain"
            if not os.path.exists(combain_bin):
                self._send_json(
                    200,
                    {"ok": False, "node_id": self.server.local_node_id, "error": "combain_not_found"},
                )
                return
            try:
                subprocess.Popen(
                    [combain_bin, "update"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                self._send_json(200, {"ok": True, "node_id": self.server.local_node_id, "started": True})
            except Exception as exc:
                self._send_json(500, {"ok": False, "node_id": self.server.local_node_id, "error": str(exc)})
            return

        if self.server.is_peer_listener:
            self._send_json(404, {"error": "not_found"})
            return

        body = self._read_body(max_bytes=MAX_JSON_BODY_BYTES)
        if body is None:
            return

        if path == "/api/v1/client/login":
            self._handle_client_login(body)
            return

        admin_prefix = self.server.ctx.resolve_users_admin_path()
        if admin_prefix and path.startswith(f"/{admin_prefix}/"):
            sub_path = path[len(admin_prefix) + 1 :]
            self._handle_admin_post(sub_path, body)
            return

        self._send_json(404, {"error": "not_found"})


class MeshAPIServer:
    """Manages one or two threaded HTTP listeners (localhost + optional WireGuard mesh IP)."""

    def __init__(
        self,
        db: MeshDB,
        local_node_id: str,
        mesh_secret: str,
        *,
        bind_host: str = "127.0.0.1",
        port: int = DEFAULT_API_PORT,
        mesh_bind_host: str | None = None,
        sync_engine: MeshSyncEngine | None = None,
        max_skew_sec: int = DEFAULT_MAX_SKEW_SEC,
        state_dir: Path | None = None,
        users_admin_path: str | None = None,
        admin_username: str | None = None,
        admin_password: str | None = None,
        tls_cert_der_by_port: dict[str, bytes] | None = None,
        letsencrypt_live_dir: Path | None = None,
        admin_fail_delay_sec: float = 0.25,
        agh_api_base_url: str = "http://127.0.0.1:3000",
        agh_config_path: Path | None = None,
        sniproxy_conf_path: Path | None = None,
        xui_db_path: Path | None = None,
        warp_http_requester: Any | None = None,
        warp_trace_prober: Any | None = None,
        warp_netns_applier: Any | None = None,
        opera_applier: Any | None = None,
        opera_list_runner: Any | None = None,
        opera_ping_prober: Any | None = None,
        proxy_trace_prober: Any | None = None,
        peer_tcp_prober: Any | None = None,
    ) -> None:
        self.db = db
        self.local_node_id = local_node_id
        self.mesh_secret = mesh_secret
        self.bind_host = bind_host
        self.port = int(port)
        self.mesh_bind_host = (mesh_bind_host or "").strip() or None
        self.sync_engine = sync_engine
        self.max_skew_sec = int(max_skew_sec)
        self.ctx = _SharedApiContext(
            db=db,
            local_node_id=local_node_id,
            mesh_secret=mesh_secret,
            sync_engine=sync_engine,
            max_skew_sec=max_skew_sec,
            state_dir=state_dir,
            users_admin_path=users_admin_path,
            admin_username=admin_username,
            admin_password=admin_password,
            tls_cert_der_by_port=tls_cert_der_by_port,
            letsencrypt_live_dir=letsencrypt_live_dir,
            admin_fail_delay_sec=admin_fail_delay_sec,
            agh_api_base_url=agh_api_base_url,
            agh_config_path=agh_config_path,
            sniproxy_conf_path=sniproxy_conf_path,
            xui_db_path=xui_db_path,
            warp_http_requester=warp_http_requester,
            warp_trace_prober=warp_trace_prober,
            warp_netns_applier=warp_netns_applier,
            opera_applier=opera_applier,
            opera_list_runner=opera_list_runner,
            opera_ping_prober=opera_ping_prober,
            proxy_trace_prober=proxy_trace_prober,
            peer_tcp_prober=peer_tcp_prober,
        )

        self._servers: list[_MeshHTTPServer] = []
        self._threads: list[threading.Thread] = []

    @property
    def actual_port(self) -> int:
        if self._servers:
            return int(self._servers[0].server_address[1])
        return self.port

    def start(self) -> None:
        if self._servers:
            return
        primary = _MeshHTTPServer(
            (self.bind_host, self.port),
            MeshRequestHandler,
            ctx=self.ctx,
            is_peer_listener=False,
        )
        self._servers.append(primary)
        bound_port = int(primary.server_address[1])

        if (
            self.mesh_bind_host
            and self.mesh_bind_host != self.bind_host
            and self.bind_host != "0.0.0.0"
        ):
            secondary = _MeshHTTPServer(
                (self.mesh_bind_host, bound_port),
                MeshRequestHandler,
                ctx=self.ctx,
                is_peer_listener=True,
            )
            self._servers.append(secondary)

        for idx, srv in enumerate(self._servers):
            t = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.2},
                name=f"combain-mesh-http-{idx}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()
        for t in self._threads:
            t.join(timeout=3.0)
        self._servers.clear()
        self._threads.clear()
