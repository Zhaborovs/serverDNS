#!/usr/bin/env python3
"""
Server-Combain — Universal WireGuard / Cloudflare WARP Netns Bypass & Live DNS/SNIProxy Reconciler.

Architecture:
  - Isolated Linux network namespace `combain-warp` using WireGuard's birth-namespace UDP socket:
      1. `wg-warp` is created in root netns (outer encrypted UDP socket stays bound to physical `eth0`),
         then moved into `ip netns combain-warp` (`172.16.0.2/32` or custom WG IPv4, `mtu 1280`, `default dev wg-warp`).
      2. Root netns has ZERO routes or interfaces from `wg-warp` (0% risk to SSH, `:443`, `3x-ui`, `AWG`, `wg-mesh0`).
      3. Point-to-point `/30` veth `veth-warp-host` (`10.200.99.1/30`) <-> `veth-warp-ns` (`10.200.99.2/30`).
      4. `combain-sniproxy-warp.service` runs inside `NetworkNamespacePath=/run/netns/combain-warp`
         on `10.200.99.2:14443`, resolving upstream domains via `1.1.1.1` through the WG tunnel itself.
  - Supports TWO tunnel providers via normalized local secret `${STATE_DIR}/warp/wg_tunnel.json` (`0600`):
      1. `warp_auto`: 1-click Cloudflare WARP consumer API registration (+ optional `WARP+` license key)
         with automatic UDP port fallback (`2408 -> 4500 -> 500 -> 1701`).
      2. `custom_wg`: safe pure-Python `[Interface]`/`[Peer]` `.conf` parser (strips `PostUp`/`PreUp`/`Table`
         shell hooks, enforces `MTU <= 1280`, blocks loopback/RFC1918/mesh/self-IP loops).
  - Live atomic reconciler (`reconcile_local_dns_routing`) protected by file lock (`dns_reconcile.lock`):
      - Pushes AdGuard Home rules in <10 ms via `http://127.0.0.1:3000/control/filtering/set_rules`
        (persisting YAML & flushing DNS cache with zero DoH downtime; falls back to YAML edit if `:3000` is cold).
      - Renders `/etc/sniproxy.conf` & `sniproxy-warp.conf` with `(^|\\.)domain$` specificity ordering,
        validates with `sniproxy -t`, and reloads `sniproxy` gracefully via `SIGHUP`.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import csv
import hashlib
import inspect
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.mesh.mesh_db import (
    VALID_FAILOVER_POLICIES,
    VALID_OPERA_REGIONS,
    VALID_WG_MODES,
    VALID_WG_STATUSES,
    recommend_opera_region,
)
from scripts.py_helpers.agh_config_manager import (
    build_user_rules,
    load_yaml_safe,
    merge_user_rules,
    push_rules_live_http,
    save_yaml_with_backup,
)
from scripts.py_helpers.xui_db_manager import sync_xray_bypass_routing

WARP_NETNS_NAME = "combain-warp"
WARP_IFACE_NAME = "wg-warp"
VETH_HOST_NAME = "veth-warp-host"
VETH_NS_NAME = "veth-warp-ns"
VETH_HOST_IP = "10.200.99.1"
VETH_NS_IP = "10.200.99.2"
VETH_PREFIX = "30"
SNIPROXY_WARP_PORT = 14443
SNIPROXY_WARP_LISTEN = f"{VETH_NS_IP}:{SNIPROXY_WARP_PORT}"
SAFE_WG_MTU = 1280

OPERA_PROXY_VERSION = "v1.32.0"
OPERA_PROXY_BIN_PATH = Path("/usr/local/libexec/combain/opera-proxy")
OPERA_PROXY_LISTEN_HOST = "127.0.0.1"
OPERA_PROXY_LISTEN_PORT = 14080
OPERA_PROXY_LISTEN = f"{OPERA_PROXY_LISTEN_HOST}:{OPERA_PROXY_LISTEN_PORT}"
OPERA_PROXY_ASSETS: dict[str, tuple[str, str]] = {
    "amd64": (
        f"https://github.com/Alexey71/opera-proxy/releases/download/{OPERA_PROXY_VERSION}/opera-proxy.linux-amd64",
        "90968944100293a70b4eae946b35a575b2a39b5fce24e80db69eb74d23e92bee",
    ),
    "arm64": (
        f"https://github.com/Alexey71/opera-proxy/releases/download/{OPERA_PROXY_VERSION}/opera-proxy.linux-arm64",
        "9983317ab55a0c93cb1c2e910d28f8c0f659d03a2b520c300dc09a1e110d3ec7",
    ),
}

SNI_BRIDGE_LISTEN_HOST = "127.0.0.1"
SNI_BRIDGE_LISTEN_PORT = 14444
SNI_BRIDGE_LISTEN = f"{SNI_BRIDGE_LISTEN_HOST}:{SNI_BRIDGE_LISTEN_PORT}"
XRAY_BYPASS_SOCKS_HOST = "127.0.0.1"
XRAY_BYPASS_SOCKS_PORT = 14445

CF_WARP_API_BASE = "https://api.cloudflareclient.com/v0a2158"
CF_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
CF_DEFAULT_PEER_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
CF_FALLBACK_ENDPOINTS: tuple[str, ...] = (
    "engage.cloudflareclient.com:2408",
    "162.159.192.1:2408",
    "162.159.192.1:4500",
    "162.159.192.1:500",
    "162.159.193.1:1701",
)

_PROCESS_RECONCILE_LOCK = threading.RLock()


@contextmanager
def _exclusive_reconcile_lock(lock_path: Path):
    """Cross-platform exclusive lock (POSIX `fcntl.flock` on Linux + in-process RLock everywhere)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _PROCESS_RECONCILE_LOCK:
        fh = open(lock_path, "a+", encoding="utf-8")
        try:
            try:
                import fcntl  # type: ignore

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            except ImportError:
                pass
            yield
        finally:
            try:
                import fcntl  # type: ignore

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except ImportError:
                pass
            fh.close()


def _write_secret_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def _validate_wg_key_b64(raw_key: str, field_name: str) -> str:
    val = (raw_key or "").strip()
    try:
        decoded = base64.b64decode(val, validate=True)
    except Exception as exc:
        raise ValueError(f"Некорректный Base64 ключ {field_name} в конфиге WireGuard.") from exc
    if len(decoded) != 32:
        raise ValueError(f"Ключ {field_name} должен быть длиной 32 байта (Curve25519).")
    return base64.b64encode(decoded).decode("ascii")


def generate_wg_keypair() -> tuple[str, str]:
    """Generate `(private_key_b64, public_key_b64)` via `wg` CLI or Python `cryptography` fallback."""
    wg_bin = shutil.which("wg")
    if wg_bin:
        p_gen = subprocess.run([wg_bin, "genkey"], capture_output=True, text=True, timeout=5, check=True)
        priv = p_gen.stdout.strip()
        p_pub = subprocess.run(
            [wg_bin, "pubkey"], input=priv + "\n", capture_output=True, text=True, timeout=5, check=True
        )
        pub = p_pub.stdout.strip()
        return _validate_wg_key_b64(priv, "PrivateKey"), _validate_wg_key_b64(pub, "PublicKey")

    try:
        from cryptography.hazmat.primitives import serialization  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import x25519  # type: ignore

        sk = x25519.X25519PrivateKey.generate()
        pk = sk.public_key()
        priv_bytes = sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = pk.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(priv_bytes).decode("ascii"), base64.b64encode(pub_bytes).decode("ascii")
    except Exception:
        # Deterministic clamped random X25519 private key + openssl fallback if available
        openssl_bin = shutil.which("openssl")
        if openssl_bin:
            p1 = subprocess.run(
                [openssl_bin, "genpkey", "-algorithm", "X25519", "-outform", "DER"],
                capture_output=True,
                timeout=5,
                check=True,
            )
            priv_raw = p1.stdout[-32:]
            p2 = subprocess.run(
                [openssl_bin, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                input=p1.stdout,
                capture_output=True,
                timeout=5,
                check=True,
            )
            pub_raw = p2.stdout[-32:]
            return base64.b64encode(priv_raw).decode("ascii"), base64.b64encode(pub_raw).decode("ascii")
        raise RuntimeError("Не найден пакет wireguard-tools (wg) или openssl для генерации ключей WireGuard.")


def _validate_public_endpoint(raw_endpoint: str, own_ips: set[str] | None = None) -> str:
    """Validate `<host_or_ip>:<port>` and reject loopback, private RFC1918, mesh 10.99.0.0/24, and own server IPs."""
    ep = (raw_endpoint or "").strip()
    if not ep:
        raise ValueError("В секции [Peer] отсутствует Endpoint (адрес:порт сервера WireGuard).")
    if "://" in ep or "/" in ep or any(c.isspace() for c in ep):
        raise ValueError(f"Некорректный формат Endpoint: {ep!r} (ожидается host:port).")

    parsed = urllib.parse.urlsplit(f"//{ep}")
    host = (parsed.hostname or "").strip().lower()
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Некорректный порт в Endpoint: {ep!r}") from exc
    if not host or not port or not (1 <= port <= 65535):
        raise ValueError(f"Укажите корректный host:port в Endpoint: {ep!r}")

    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".lan", ".internal")):
        raise ValueError("Локальный Endpoint запрещён (защита от петли маршрутизации).")

    forbidden_ips = {s.strip().lower() for s in (own_ips or set()) if s and s.strip()}

    def _check_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        if ip_obj.compressed.lower() in forbidden_ips:
            raise ValueError(f"Endpoint {ip_obj} совпадает с собственным IP этого сервера (петля!).")
        if (
            ip_obj.is_loopback
            or ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
        ):
            raise ValueError(f"Приватный или локальный IP в Endpoint запрещён: {ip_obj}")
        if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            raise ValueError(f"CGNAT IP в Endpoint запрещён: {ip_obj}")

    try:
        ip_lit = ipaddress.ip_address(host)
        _check_ip(ip_lit)
        host_fmt = f"[{ip_lit.compressed}]" if ip_lit.version == 6 else ip_lit.compressed
        return f"{host_fmt}:{port}"
    except ValueError as exc:
        if "Endpoint" in str(exc) or "IP" in str(exc):
            raise

    # Hostname validation
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", host):
        raise ValueError(f"Некорректное доменное имя в Endpoint: {host!r}")
    return f"{host}:{port}"


def parse_custom_wg_conf(raw_conf: str, *, own_ips: set[str] | None = None) -> dict[str, Any]:
    """
    Safely parse a user-supplied WireGuard `.conf` (`[Interface]` + `[Peer]`).
    Strictly ignores `PreUp`/`PostUp`/`PreDown`/`PostDown`/`Table` shell hooks to prevent command injection!
    """
    text = (raw_conf or "").strip()
    if not text or len(text) > 16_384:
        raise ValueError("Конфиг WireGuard пуст или превышает допустимый размер.")

    section = ""
    iface: dict[str, str] = {}
    peer: dict[str, str] = {}
    seen_peer = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec_name = line[1:-1].strip().lower()
            if sec_name == "interface":
                section = "interface"
            elif sec_name == "peer":
                if seen_peer:
                    # Ignore extra fallback [Peer] blocks beyond the first active peer
                    section = "extra_peer"
                else:
                    section = "peer"
                    seen_peer = True
            else:
                section = "other"
            continue

        if "=" not in line or section not in ("interface", "peer"):
            continue
        k, v = line.split("=", 1)
        # Strip inline comment unless inside base64 (WG base64 uses A-Za-z0-9+/= without '#')
        if " #" in v:
            v = v.split(" #", 1)[0]
        key = k.strip().lower()
        val = v.strip()

        # Security: explicitly ignore shell hook directives
        if key in ("preup", "postup", "predown", "postdown", "table", "saveconfig", "fwmark"):
            continue

        if section == "interface":
            iface[key] = val
        elif section == "peer":
            peer[key] = val

    if "privatekey" not in iface:
        raise ValueError("В секции [Interface] отсутствует PrivateKey.")
    if "address" not in iface:
        raise ValueError("В секции [Interface] отсутствует Address (IPv4-адрес туннеля).")
    if "publickey" not in peer:
        raise ValueError("В секции [Peer] отсутствует PublicKey.")
    if "endpoint" not in peer:
        raise ValueError("В секции [Peer] отсутствует Endpoint.")

    priv_key = _validate_wg_key_b64(iface["privatekey"], "PrivateKey")
    pub_key = _validate_wg_key_b64(peer["publickey"], "PublicKey")
    psk = _validate_wg_key_b64(peer["presharedkey"], "PresharedKey") if peer.get("presharedkey") else ""

    # Extract IPv4 address CIDR from Address = 10.66.66.2/32, fd42:...
    ipv4_cidr = ""
    for part in iface["address"].split(","):
        cand = part.strip()
        if not cand:
            continue
        try:
            iface_ip = ipaddress.ip_interface(cand if "/" in cand else f"{cand}/32")
            if iface_ip.version == 4:
                ipv4_cidr = f"{iface_ip.ip.compressed}/{iface_ip.network.prefixlen}"
                break
        except ValueError:
            continue
    if not ipv4_cidr:
        raise ValueError("В поле Address секции [Interface] не найден корректный IPv4-адрес.")

    dns_servers: list[str] = []
    if iface.get("dns"):
        for part in iface["dns"].split(","):
            cand = part.strip()
            try:
                ip_obj = ipaddress.ip_address(cand)
                if ip_obj.version == 4 and not ip_obj.is_loopback:
                    dns_servers.append(ip_obj.compressed)
            except ValueError:
                continue
    if not dns_servers:
        dns_servers = ["1.1.1.1", "8.8.8.8"]

    mtu = SAFE_WG_MTU
    if iface.get("mtu"):
        try:
            parsed_mtu = int(iface["mtu"])
            mtu = max(1200, min(SAFE_WG_MTU, parsed_mtu))
        except ValueError:
            mtu = SAFE_WG_MTU

    endpoint = _validate_public_endpoint(peer["endpoint"], own_ips=own_ips)

    return {
        "provider": "custom_wg",
        "private_key": priv_key,
        "address_v4": ipv4_cidr,
        "dns": dns_servers[:3],
        "mtu": mtu,
        "peer_public_key": pub_key,
        "preshared_key": psk,
        "endpoint": endpoint,
        "persistent_keepalive": 25,
        "warp_plus": False,
        "warp_device_id": "",
        "warp_token": "",
    }


def _cf_api_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    bearer_token: str = "",
    http_requester: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if http_requester is not None:
        return http_requester(url, method=method, payload=payload, bearer_token=bearer_token)

    headers = {
        "Accept": "application/json",
        "User-Agent": "okhttp/3.12.1",
        "CF-Client-Version": "a-6.10-2158",
    }
    body_bytes: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json; charset=UTF-8"
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"

    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            raw = resp.read().decode("utf-8")
            data = json.loads(raw) if raw else {}
            if isinstance(data, dict) and isinstance(data.get("result"), dict):
                return data["result"]
            return data if isinstance(data, dict) else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")[:240]
        raise RuntimeError(f"Ошибка API Cloudflare WARP (HTTP {exc.code}): {detail or exc.reason}") from exc
    except Exception as exc:
        raise RuntimeError(f"Не удалось связаться с API регистрации Cloudflare WARP: {exc}") from exc


def register_or_update_warp_profile(
    state_dir: Path,
    *,
    license_key: str = "",
    http_requester: Callable[..., dict[str, Any]] | None = None,
    keypair_gen: Callable[[], tuple[str, str]] = generate_wg_keypair,
) -> dict[str, Any]:
    """
    Register a new Cloudflare WARP WireGuard profile (or reuse existing local registration to avoid HTTP 429),
    optionally applying a `WARP+` license key. Stores secrets strictly locally in `${state_dir}/warp/wg_tunnel.json`.
    """
    warp_dir = state_dir / "warp"
    profile_path = warp_dir / "wg_tunnel.json"
    existing: dict[str, Any] = {}
    if profile_path.is_file():
        try:
            existing = json.loads(profile_path.read_text(encoding="utf-8"))
        except Exception:
            existing = {}

    clean_license = (license_key or "").strip()

    if (
        existing.get("provider") == "warp_auto"
        and existing.get("private_key")
        and existing.get("address_v4")
        and existing.get("peer_public_key")
        and existing.get("warp_device_id")
        and existing.get("warp_token")
    ):
        profile = dict(existing)
        reg_id = str(profile["warp_device_id"])
        tok = str(profile["warp_token"])
    else:
        priv_key, pub_key = keypair_gen()
        tos_iso = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        reg_resp = _cf_api_json(
            f"{CF_WARP_API_BASE}/reg",
            method="POST",
            payload={
                "key": pub_key,
                "install_id": "",
                "fcm_token": "",
                "tos": tos_iso,
                "model": "PC",
                "serial_number": secrets.token_hex(6),
                "locale": "en_US",
            },
            http_requester=http_requester,
        )
        reg_id = str(reg_resp.get("id") or "").strip()
        tok = str(reg_resp.get("token") or "").strip()
        cfg = reg_resp.get("config") or {}
        peers = cfg.get("peers") or [{}]
        peer0 = peers[0] if peers else {}
        peer_pub = str(peer0.get("public_key") or CF_DEFAULT_PEER_PUBKEY).strip()
        ep_obj = peer0.get("endpoint") or {}
        ep_host = str(ep_obj.get("v4") or ep_obj.get("host") or CF_FALLBACK_ENDPOINTS[0]).strip()
        if ":" not in ep_host:
            ep_host = f"{ep_host}:2408"
        # Strip `:0` if Cloudflare API returned `162.159.192.1:0`
        if ep_host.endswith(":0"):
            ep_host = ep_host[:-2] + ":2408"
        addrs = (cfg.get("interface") or {}).get("addresses") or {}
        v4_addr = str(addrs.get("v4") or "172.16.0.2").strip()
        if "/" not in v4_addr:
            v4_addr = f"{v4_addr}/32"
        acct = reg_resp.get("account") or {}
        is_plus = bool(acct.get("warp_plus"))

        if not reg_id:
            raise RuntimeError("Cloudflare WARP API вернул пустой идентификатор регистрации.")

        profile = {
            "provider": "warp_auto",
            "private_key": priv_key,
            "public_key": pub_key,
            "address_v4": v4_addr,
            "dns": ["1.1.1.1", "1.0.0.1"],
            "mtu": SAFE_WG_MTU,
            "peer_public_key": peer_pub,
            "preshared_key": "",
            "endpoint": ep_host,
            "persistent_keepalive": 25,
            "warp_plus": is_plus,
            "warp_device_id": reg_id,
            "warp_token": tok,
        }

    if clean_license and reg_id and tok:
        _cf_api_json(
            f"{CF_WARP_API_BASE}/reg/{reg_id}/account",
            method="PUT",
            payload={"license": clean_license},
            bearer_token=tok,
            http_requester=http_requester,
        )
        refreshed = _cf_api_json(
            f"{CF_WARP_API_BASE}/reg/{reg_id}",
            method="GET",
            bearer_token=tok,
            http_requester=http_requester,
        )
        acct2 = refreshed.get("account") or {}
        profile["warp_plus"] = bool(acct2.get("warp_plus", True))
        cfg2 = refreshed.get("config") or {}
        v4_new = str(((cfg2.get("interface") or {}).get("addresses") or {}).get("v4") or "").strip()
        if v4_new:
            profile["address_v4"] = v4_new if "/" in v4_new else f"{v4_new}/32"

    _write_secret_file(profile_path, json.dumps(profile, indent=2, ensure_ascii=False) + "\n")
    return profile


def parse_cf_trace_text(raw_text: str) -> dict[str, str]:
    """Parse `key=value` lines returned by `https://www.cloudflare.com/cdn-cgi/trace`."""
    out: dict[str, str] = {}
    for line in (raw_text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def build_wg_setconf_text(profile: dict[str, Any], endpoint_override: str = "") -> str:
    """Render pure WireGuard kernel `wg setconf` config (no wg-quick extensions, safe for netns)."""
    ep = (endpoint_override or profile.get("endpoint") or "").strip()
    # Resolve hostname in endpoint to IPv4 if needed because `wg setconf` resolves synchronously
    parsed = urllib.parse.urlsplit(f"//{ep}")
    host = parsed.hostname or ""
    port = parsed.port or 2408
    resolved_ep = ep
    if host and not _is_ip_literal(host):
        try:
            infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_DGRAM)
            if infos:
                resolved_ep = f"{infos[0][4][0]}:{port}"
        except Exception:
            resolved_ep = f"162.159.192.1:{port}"

    lines = [
        "[Interface]",
        f"PrivateKey = {profile['private_key']}",
        "",
        "[Peer]",
        f"PublicKey = {profile['peer_public_key']}",
    ]
    if profile.get("preshared_key"):
        lines.append(f"PresharedKey = {profile['preshared_key']}")
    lines.extend(
        [
            f"Endpoint = {resolved_ep}",
            "AllowedIPs = 0.0.0.0/0",
            f"PersistentKeepalive = {int(profile.get('persistent_keepalive') or 25)}",
            "",
        ]
    )
    return "\n".join(lines)


def _is_ip_literal(val: str) -> bool:
    try:
        ipaddress.ip_address(val.strip("[]"))
        return True
    except ValueError:
        return False


def _format_sniproxy_domain_rules(domains: list[str], target: str) -> str:
    """
    Format battle-tested `dlundquist/sniproxy` exact + dot-boundary subdomain rules
    without parentheses or `|` tokens (matching `templates/sniproxy.conf.tpl` lines 32-33).
    """
    lines: list[str] = []
    for dom in domains:
        esc = re.escape(dom)
        lines.append(f"    ^{esc}$ {target}")
        lines.append(f"    .*\\.{esc}$ {target}")
    return "\n".join(lines)


def render_sniproxy_warp_conf(wg_domains: list[str], dns_servers: list[str] | None = None) -> str:
    """Render `sniproxy-warp.conf` listening on `10.200.99.2:14443` inside `netns combain-warp`."""
    resolvers = [d for d in (dns_servers or ["1.1.1.1", "1.0.0.1"]) if _is_ip_literal(d)] or ["1.1.1.1", "8.8.8.8"]
    ns_lines = "\n".join(f"    nameserver {ip}" for ip in resolvers[:3])
    if wg_domains:
        rule_lines = _format_sniproxy_domain_rules(wg_domains, "*:443")
    else:
        rule_lines = "    # Нет активных доменов в режиме Байпас WG"

    return (
        "# Auto-generated by Server-Combain warp_manager.py (netns combain-warp)\n"
        "user daemon\n\n"
        "error_log {\n"
        "    syslog daemon\n"
        "    priority notice\n"
        "}\n\n"
        "resolver {\n"
        f"{ns_lines}\n"
        "    mode ipv4_only\n"
        "}\n\n"
        f"listener 0.0.0.0:{SNIPROXY_WARP_PORT} {{\n"
        "    proto tls\n"
        "    table warp_sni\n"
        "}\n\n"
        "table warp_sni {\n"
        f"{rule_lines}\n"
        "}\n"
    )


def _is_linux_root_runtime() -> bool:
    return sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0


def _load_saved_wg_json(state_dir: Path) -> dict[str, Any]:
    state_path = state_dir / "warp" / "wg_runtime_state.json"
    if state_path.is_file():
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def parse_custom_proxy_url(raw_url: str, *, own_ips: set[str] | None = None) -> dict[str, Any]:
    """
    Validate and normalize a user-supplied `socks5://[user:pass@]host:port` or `http://[user:pass@]host:port` URL.
    Strictly blocks loopback, RFC1918, `10.99.0.0/24` mesh, CGNAT, link-local, and own `SERVER_IP` loops!
    """
    raw = (raw_url or "").strip()
    if not raw or len(raw) > 1024 or any(c.isspace() for c in raw):
        raise ValueError("Укажите корректный URL прокси: socks5://[user:pass@]ip:port или http://[user:pass@]ip:port")
    if "://" not in raw:
        raise ValueError("Укажите протокол в начале адреса: socks5://... или http://...")

    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").strip().lower()
    if scheme in ("socks5", "socks5h"):
        upstream_type = "socks5"
        canon_scheme = "socks5"
    elif scheme in ("http", "https"):
        upstream_type = "http_connect"
        canon_scheme = "http"
    else:
        raise ValueError(f"Неподдерживаемый протокол прокси {scheme!r} (допустимы socks5:// или http://).")

    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("URL прокси не должен содержать HTTP-путь или параметры после порта.")

    host = (parsed.hostname or "").strip().lower()
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Некорректный порт в URL прокси.") from exc
    if not host or not port or not (1 <= port <= 65535):
        raise ValueError("Укажите хост и порт прокси (например, socks5://198.51.100.5:1080).")

    host_ep_in = f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"
    validated_ep = _validate_public_endpoint(host_ep_in, own_ips=own_ips)
    val_split = urllib.parse.urlsplit(f"//{validated_ep}")
    clean_host = (val_split.hostname or host).strip()
    clean_port = int(val_split.port or port)
    host_fmt = f"[{clean_host}]" if ":" in clean_host else clean_host

    username = urllib.parse.unquote(parsed.username) if parsed.username is not None else ""
    password = urllib.parse.unquote(parsed.password) if parsed.password is not None else ""
    if any(ch in username or ch in password for ch in ("\r", "\n", "\x00")):
        raise ValueError("Логин/пароль прокси содержат недопустимые управляющие символы.")

    if username or password:
        masked_url = f"{canon_scheme}://***@{host_fmt}:{clean_port}"
    else:
        masked_url = f"{canon_scheme}://{host_fmt}:{clean_port}"

    return {
        "scheme": canon_scheme,
        "upstream_type": upstream_type,
        "host": clean_host,
        "port": clean_port,
        "endpoint": f"{host_fmt}:{clean_port}",
        "username": username,
        "password": password,
        "masked_url": masked_url,
    }


def get_local_wg_state(
    state_dir: Path,
    *,
    role: str = "exit",
    node_country: str = "",
) -> dict[str, Any]:
    """Read local multi-engine Bypass runtime state matching frozen `wg_local` JSON contract (`#80`)."""
    warp_dir = state_dir / "warp"
    profile_path = warp_dir / "wg_tunnel.json"
    custom_conf_path = warp_dir / "custom_wg.conf"
    custom_proxy_path = warp_dir / "custom_proxy.json"

    saved = _load_saved_wg_json(state_dir)

    profile: dict[str, Any] = {}
    if profile_path.is_file():
        try:
            profile = json.loads(profile_path.read_text(encoding="utf-8"))
        except Exception:
            profile = {}

    proxy_cfg: dict[str, Any] = {}
    if custom_proxy_path.is_file():
        try:
            proxy_cfg = json.loads(custom_proxy_path.read_text(encoding="utf-8"))
        except Exception:
            proxy_cfg = {}

    cc = (node_country or "").strip().upper()
    if not cc:
        env_file = state_dir / "state.env"
        if env_file.is_file():
            cc = (_parse_simple_env(env_file).get("SERVER_COUNTRY") or "").strip().upper()
    rec_region = recommend_opera_region(cc)

    saved_region = str(saved.get("opera_region") or "").strip().upper()
    opera_region = saved_region if saved_region in VALID_OPERA_REGIONS else rec_region
    raw_opera_override = str(saved.get("opera_server_override") or "").strip()
    try:
        opera_server_override = validate_opera_server_override(raw_opera_override) if raw_opera_override else ""
    except ValueError:
        opera_server_override = ""

    saved_policy = str(saved.get("failover_policy") or "").strip().lower()
    failover_policy = (
        saved_policy
        if saved_policy in VALID_FAILOVER_POLICIES
        else "cluster_then_direct"
    )

    mode = str(saved.get("mode") or "off")
    if mode not in VALID_WG_MODES:
        mode = "off"
    status = str(saved.get("status") or "off")
    if status not in VALID_WG_STATUSES:
        status = "off"
    if mode == "off":
        status = "off"

    masked_proxy_url = str(proxy_cfg.get("masked_url") or saved.get("masked_proxy_url") or "")
    failover_peer_name = str(saved.get("failover_peer_name") or "") if status == "failover_peer" else ""

    endpoint = str(saved.get("endpoint") or "")
    if not endpoint:
        if mode == "opera_auto":
            endpoint = OPERA_PROXY_LISTEN
        elif mode == "custom_proxy":
            endpoint = str(proxy_cfg.get("endpoint") or "")
        elif mode in ("warp_auto", "custom_wg"):
            endpoint = str(profile.get("endpoint") or "")

    return {
        "supported": role != "ru_relay",
        "role": role,
        "mode": mode,
        "status": status,
        "exit_ip": str(saved.get("exit_ip") or ""),
        "exit_country": str(saved.get("exit_country") or ""),
        "opera_region": opera_region,
        "opera_server_override": opera_server_override,
        "recommended_opera_region": rec_region,
        "warp_plus": bool(profile.get("warp_plus") or saved.get("warp_plus")) if mode == "warp_auto" else False,
        "endpoint": endpoint,
        "peer_node_id": str(saved.get("peer_node_id") or ""),
        "peer_name": str(saved.get("peer_name") or ""),
        "masked_proxy_url": masked_proxy_url,
        "has_custom_proxy": bool(custom_proxy_path.is_file() and proxy_cfg.get("host")),
        "has_custom_conf": custom_conf_path.is_file() or profile.get("provider") == "custom_wg",
        "failover_policy": failover_policy,
        "failover_peer_name": failover_peer_name,
        "last_error": str(saved.get("last_error") or ""),
    }


def _save_local_wg_state(state_dir: Path, state_obj: dict[str, Any]) -> None:
    warp_dir = state_dir / "warp"
    prev = _load_saved_wg_json(state_dir)
    merged = dict(prev)
    merged.update(state_obj)
    if merged.get("failover_policy") not in VALID_FAILOVER_POLICIES:
        merged["failover_policy"] = "cluster_then_direct"
    _write_secret_file(warp_dir / "wg_runtime_state.json", json.dumps(merged, indent=2, ensure_ascii=False) + "\n")


def _probe_netns_trace_linux(timeout_sec: float = 6.0) -> tuple[bool, dict[str, str], str]:
    """
    Execute Cloudflare `/cdn-cgi/trace` inside `ip netns combain-warp`.
    First probes `1.1.1.1:443` directly with TLS SNI `one.one.one.one` (immune to any DNS / resolv.conf glitch),
    then falls back to `https://www.cloudflare.com/cdn-cgi/trace`.
    """
    py_snippet = (
        "import socket, ssl, urllib.request\n"
        f"t = {timeout_sec}\n"
        "body = ''\n"
        "try:\n"
        "    ctx = ssl.create_default_context()\n"
        "    with socket.create_connection(('1.1.1.1', 443), timeout=t) as raw:\n"
        "        with ctx.wrap_socket(raw, server_hostname='one.one.one.one') as tls:\n"
        "            tls.settimeout(t)\n"
        "            tls.sendall(b'GET /cdn-cgi/trace HTTP/1.1\\r\\nHost: one.one.one.one\\r\\nUser-Agent: curl/8.5\\r\\nConnection: close\\r\\n\\r\\n')\n"
        "            chunks = []\n"
        "            while True:\n"
        "                b = tls.recv(4096)\n"
        "                if not b: break\n"
        "                chunks.append(b)\n"
        "            resp = b''.join(chunks).decode('utf-8', 'ignore')\n"
        "            body = resp.split('\\r\\n\\r\\n', 1)[-1] if '\\r\\n\\r\\n' in resp else resp\n"
        "except Exception:\n"
        f"    r = urllib.request.urlopen('{CF_TRACE_URL}', timeout=t)\n"
        "    body = r.read().decode('utf-8', 'ignore')\n"
        "print(body)\n"
    )
    proc = subprocess.run(
        ["ip", "netns", "exec", WARP_NETNS_NAME, sys.executable, "-c", py_snippet],
        capture_output=True,
        text=True,
        timeout=timeout_sec + 4.0,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "trace failed").strip().splitlines()[-1:]
        return False, {}, (err[0] if err else "Туннель не отвечает на контрольный запрос.")
    parsed = parse_cf_trace_text(proc.stdout)
    if not parsed.get("ip"):
        return False, parsed, "Не удалось определить выходной IP туннеля."
    return True, parsed, ""


def _bring_up_netns_linux(state_dir: Path, profile: dict[str, Any], endpoint_override: str = "") -> None:
    """Create/refresh `ip netns combain-warp`, `/etc/netns/combain-warp/resolv.conf`, birth-netns `wg-warp` (`mtu 1280`), `/30` veth, and systemd unit."""
    warp_dir = state_dir / "warp"
    warp_dir.mkdir(parents=True, exist_ok=True)
    setconf_path = warp_dir / "wg-warp-setconf.conf"
    sniproxy_warp_conf = warp_dir / "sniproxy-warp.conf"
    _write_secret_file(setconf_path, build_wg_setconf_text(profile, endpoint_override=endpoint_override))
    if not sniproxy_warp_conf.is_file():
        sniproxy_warp_conf.write_text(
            render_sniproxy_warp_conf([], profile.get("dns")),
            encoding="utf-8",
        )

    # Ensure `ip netns exec combain-warp` does NOT inherit Ubuntu 24.04's `127.0.0.53` loopback stub!
    netns_etc_dir = Path(f"/etc/netns/{WARP_NETNS_NAME}")
    netns_etc_dir.mkdir(parents=True, exist_ok=True)
    ns_ips = [d for d in (profile.get("dns") or ["1.1.1.1", "1.0.0.1"]) if _is_ip_literal(str(d))] or ["1.1.1.1", "8.8.8.8"]
    (netns_etc_dir / "resolv.conf").write_text(
        "\n".join(f"nameserver {ip}" for ip in ns_ips[:3]) + "\n",
        encoding="utf-8",
    )

    mtu = int(profile.get("mtu") or SAFE_WG_MTU)
    addr_v4 = str(profile["address_v4"])

    helper_script = warp_dir / "netns-ctl.sh"
    helper_script.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "ACTION=\"${1:-up}\"\n"
        "if [[ \"$ACTION\" == \"down\" ]]; then\n"
        f"    ip link del {VETH_HOST_NAME} 2>/dev/null || true\n"
        f"    ip -n {WARP_NETNS_NAME} link del {WARP_IFACE_NAME} 2>/dev/null || true\n"
        f"    ip link del {WARP_IFACE_NAME} 2>/dev/null || true\n"
        f"    ip netns del {WARP_NETNS_NAME} 2>/dev/null || true\n"
        f"    rm -rf /etc/netns/{WARP_NETNS_NAME} 2>/dev/null || true\n"
        "    exit 0\n"
        "fi\n"
        f"mkdir -p /etc/netns/{WARP_NETNS_NAME}\n"
        f"printf 'nameserver 1.1.1.1\\nnameserver 1.0.0.1\\nnameserver 8.8.8.8\\n' > /etc/netns/{WARP_NETNS_NAME}/resolv.conf\n"
        f"ip netns add {WARP_NETNS_NAME} 2>/dev/null || true\n"
        f"ip -n {WARP_NETNS_NAME} link set lo up\n"
        f"ip -n {WARP_NETNS_NAME} link del {WARP_IFACE_NAME} 2>/dev/null || true\n"
        f"ip link del {WARP_IFACE_NAME} 2>/dev/null || true\n"
        f"ip link add {WARP_IFACE_NAME} type wireguard\n"
        f"wg setconf {WARP_IFACE_NAME} {str(setconf_path)!r}\n"
        f"ip link set {WARP_IFACE_NAME} netns {WARP_NETNS_NAME}\n"
        f"ip -n {WARP_NETNS_NAME} addr flush dev {WARP_IFACE_NAME} 2>/dev/null || true\n"
        f"ip -n {WARP_NETNS_NAME} addr add {addr_v4} dev {WARP_IFACE_NAME}\n"
        f"ip -n {WARP_NETNS_NAME} link set {WARP_IFACE_NAME} mtu {mtu} up\n"
        f"ip -n {WARP_NETNS_NAME} route replace default dev {WARP_IFACE_NAME}\n"
        f"if ! ip link show {VETH_HOST_NAME} >/dev/null 2>&1; then\n"
        f"    ip link add {VETH_HOST_NAME} type veth peer name {VETH_NS_NAME}\n"
        f"    ip link set {VETH_NS_NAME} netns {WARP_NETNS_NAME}\n"
        "fi\n"
        f"ip addr flush dev {VETH_HOST_NAME} 2>/dev/null || true\n"
        f"ip addr add {VETH_HOST_IP}/{VETH_PREFIX} dev {VETH_HOST_NAME}\n"
        f"ip link set {VETH_HOST_NAME} mtu {mtu} up\n"
        f"ip -n {WARP_NETNS_NAME} addr flush dev {VETH_NS_NAME} 2>/dev/null || true\n"
        f"ip -n {WARP_NETNS_NAME} addr add {VETH_NS_IP}/{VETH_PREFIX} dev {VETH_NS_NAME}\n"
        f"ip -n {WARP_NETNS_NAME} link set {VETH_NS_NAME} mtu {mtu} up\n"
        "if iptables -L COMBAIN-PROTECT -n >/dev/null 2>&1; then\n"
        f"    iptables -C COMBAIN-PROTECT -i {VETH_HOST_NAME} -s {VETH_NS_IP}/32 -j ACCEPT 2>/dev/null || \\\n"
        f"        iptables -I COMBAIN-PROTECT 1 -i {VETH_HOST_NAME} -s {VETH_NS_IP}/32 -j ACCEPT 2>/dev/null || true\n"
        "fi\n",
        encoding="utf-8",
    )
    os.chmod(helper_script, 0o700)

    sniproxy_bin = shutil.which("sniproxy") or "/usr/sbin/sniproxy"
    netns_unit = Path("/etc/systemd/system/combain-warp-netns.service")
    sni_unit = Path("/etc/systemd/system/combain-sniproxy-warp.service")

    netns_unit.write_text(
        "[Unit]\n"
        "Description=Server-Combain Isolated WireGuard/WARP Netns (combain-warp)\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart=/usr/bin/env bash {helper_script} up\n"
        f"ExecStop=/usr/bin/env bash {helper_script} down\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
        encoding="utf-8",
    )
    sni_unit.write_text(
        "[Unit]\n"
        "Description=Server-Combain SNI Proxy inside WireGuard/WARP Netns\n"
        "After=combain-warp-netns.service\n"
        "Requires=combain-warp-netns.service\n"
        "PartOf=combain-warp-netns.service\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"NetworkNamespacePath=/run/netns/{WARP_NETNS_NAME}\n"
        f"ExecStart={sniproxy_bin} -c {sniproxy_warp_conf} -f\n"
        "ExecReload=/bin/kill -HUP $MAINPID\n"
        "Restart=always\n"
        "RestartSec=2\n"
        "LimitNOFILE=262144\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
        encoding="utf-8",
    )
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10, check=False)
    subprocess.run(["bash", str(helper_script), "up"], capture_output=True, text=True, timeout=15, check=True)
    subprocess.run(["systemctl", "enable", "combain-warp-netns.service", "combain-sniproxy-warp.service"], capture_output=True, timeout=10, check=False)
    subprocess.run(["systemctl", "restart", "combain-sniproxy-warp.service"], capture_output=True, timeout=10, check=False)


def _tear_down_netns_linux(state_dir: Path) -> None:
    helper_script = state_dir / "warp" / "netns-ctl.sh"
    subprocess.run(["systemctl", "disable", "--now", "combain-sniproxy-warp.service"], capture_output=True, timeout=10, check=False)
    subprocess.run(["systemctl", "disable", "--now", "combain-warp-netns.service"], capture_output=True, timeout=10, check=False)
    if helper_script.is_file():
        subprocess.run(["bash", str(helper_script), "down"], capture_output=True, timeout=10, check=False)


def _detect_opera_arch_key() -> str:
    mach = (platform.machine() or "").strip().lower()
    if mach in ("x86_64", "amd64"):
        return "amd64"
    if mach in ("aarch64", "arm64"):
        return "arm64"
    raise RuntimeError(f"Архитектура процессора {mach!r} не поддерживается бинарником opera-proxy (ожидается amd64 или arm64).")


def _ensure_opera_proxy_binary_linux() -> Path:
    """Download `Alexey71/opera-proxy` `v1.32.0` once and verify pinned SHA-256 before `chmod 0755`."""
    arch_key = _detect_opera_arch_key()
    url, expected_sha = OPERA_PROXY_ASSETS[arch_key]
    dst = OPERA_PROXY_BIN_PATH
    if dst.is_file():
        try:
            cur_sha = hashlib.sha256(dst.read_bytes()).hexdigest().lower()
            if cur_sha == expected_sha:
                os.chmod(dst, 0o755)
                return dst
        except Exception:
            pass

    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(".download_tmp")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Server-Combain/2.3"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=25.0) as resp:
            payload = resp.read()
    except Exception as exc:
        raise RuntimeError(f"Не удалось скачать бинарник opera-proxy ({arch_key}): {exc}") from exc

    got_sha = hashlib.sha256(payload).hexdigest().lower()
    if got_sha != expected_sha:
        raise RuntimeError(
            f"Ошибка проверки контрольной суммы SHA-256 opera-proxy ({arch_key}): ожидалась {expected_sha[:16]}…, получена {got_sha[:16]}…"
        )
    tmp.write_bytes(payload)
    os.chmod(tmp, 0o755)
    os.replace(tmp, dst)
    return dst


_OPERA_HOST_RE = re.compile(r"^[a-z0-9-]{1,32}\.sec-tunnel\.com$", re.IGNORECASE)


def validate_opera_server_override(raw_override: str) -> str:
    """
    Validate and normalize an optional manual Opera upstream server address (`""` / `"auto"` -> `""`,
    or public `<ip>:<port>` / `<sub.sec-tunnel.com>:<port>`). Rejects private/loopback IPs and CLI flag injection.
    """
    val = (raw_override or "").strip()
    if not val or val.lower() == "auto":
        return ""
    if any(ch.isspace() for ch in val) or val.startswith("-") or "/" in val or "@" in val:
        raise ValueError("Некорректный адрес сервера Opera (ожидается публичный IP:порт).")

    parsed = urllib.parse.urlsplit(f"//{val}")
    host = (parsed.hostname or "").strip()
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError("Некорректный порт сервера Opera.") from exc
    if not host or not (1 <= int(port) <= 65535):
        raise ValueError("Некорректный адрес или порт сервера Opera.")

    try:
        ip_obj = ipaddress.ip_address(host)
        if (
            ip_obj.is_loopback
            or ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or not ip_obj.is_global
        ):
            raise ValueError(f"Адрес {ip_obj.compressed} не является публичным внешним сервером Opera.")
        return f"[{ip_obj.compressed}]:{port}" if ip_obj.version == 6 else f"{ip_obj.compressed}:{port}"
    except ValueError as exc:
        if "не является публичным" in str(exc):
            raise
        if not _OPERA_HOST_RE.match(host):
            raise ValueError("Разрешены только публичные IP-адреса или узлы *.sec-tunnel.com.") from exc
        return f"{host.lower()}:{port}"


def parse_opera_proxy_list_output(raw_output: str, default_region: str = "EU") -> list[dict[str, Any]]:
    """
    Parse CSV rows from `opera-proxy -country <REG> -list-proxies` while strictly discarding
    any `Proxy login` / `Proxy password` / `Proxy-Authorization` credential header lines.
    """
    lines = (raw_output or "").splitlines()
    csv_start_idx = -1
    for idx, line in enumerate(lines):
        low = line.strip().lower()
        if not low or low.startswith(("proxy login", "proxy password", "proxy-authorization")):
            continue
        cols = [c.strip() for c in low.split(",")]
        if "ip_address" in cols and "port" in cols:
            csv_start_idx = idx
            break
    if csv_start_idx < 0:
        return []

    clean_default_reg = (default_region or "EU").strip().upper()
    if clean_default_reg not in VALID_OPERA_REGIONS:
        clean_default_reg = "EU"

    csv_body = "\n".join(ln for ln in lines[csv_start_idx:] if ln.strip())
    reader = csv.DictReader(io.StringIO(csv_body))
    seen: set[str] = set()
    entries: list[dict[str, Any]] = []

    for row in reader:
        if not isinstance(row, dict):
            continue
        norm_row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        raw_ip = norm_row.get("ip_address", "")
        raw_port = norm_row.get("port", "") or "443"
        if not raw_ip:
            continue
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
            if not ip_obj.is_global:
                continue
            port = int(raw_port)
            if not (1 <= port <= 65535):
                continue
        except ValueError:
            continue

        ip_str = ip_obj.compressed
        addr = f"[{ip_str}]:{port}" if ip_obj.version == 6 else f"{ip_str}:{port}"
        if addr in seen:
            continue
        seen.add(addr)

        reg = (norm_row.get("country_code") or clean_default_reg).strip().upper()
        host = (norm_row.get("host") or "").strip().lower()
        if not host:
            host = f"{reg.lower()}{len(entries)}.sec-tunnel.com"
        entries.append(
            {
                "region": reg,
                "country_name": norm_row.get("country_name") or reg,
                "host": host,
                "ip": ip_str,
                "port": port,
                "address": addr,
            }
        )
    return entries


def _run_opera_list_proxies_linux(region: str, timeout_sec: float = 18.0) -> str:
    """Query SurfEasy/Opera proxy catalog for `region` (`AM`|`EU`|`AS`) without binding any local port."""
    clean_reg = region if region in VALID_OPERA_REGIONS else "EU"
    bin_path = _ensure_opera_proxy_binary_linux()
    proc = subprocess.run(
        [
            str(bin_path),
            "-country",
            clean_reg,
            "-list-proxies",
            "-discover-repeat",
            "2",
            "-timeout",
            "10s",
            "-init-retries",
            "2",
            "-init-retry-interval",
            "1s",
            "-bootstrap-dns",
            "https://1.1.1.1/dns-query,https://8.8.8.8/dns-query",
            "-verbosity",
            "60",
        ],
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    if proc.returncode != 0:
        err_tail = ((proc.stderr or "").strip() or "код ошибки " + str(proc.returncode)).splitlines()[-1]
        raise RuntimeError(f"Не удалось получить список серверов Opera ({clean_reg}): {err_tail}")
    return proc.stdout or ""


def _measure_tcp_ping_ms(ip: str, port: int, timeout_sec: float = 2.2) -> int | None:
    """Measure pure TCP handshake RTT (`SYN -> SYN-ACK`) in integer milliseconds from this VPS."""
    best_ms: float | None = None
    for attempt in range(2):
        t_limit = timeout_sec if attempt == 0 else min(timeout_sec, 1.2)
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip, int(port)), timeout=t_limit):
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
        except OSError:
            if attempt == 0:
                return None
            break
        best_ms = elapsed_ms if best_ms is None else min(best_ms, elapsed_ms)
        if elapsed_ms > 280.0:
            break
    if best_ms is None:
        return None
    return max(1, int(round(best_ms)))


def discover_opera_servers(
    state_dir: Path,
    *,
    region: str = "",
    role: str = "exit",
    node_country: str = "",
    list_runner: Callable[[str], str] | None = None,
    ping_prober: Callable[[str, int], int | None] | None = None,
) -> dict[str, Any]:
    """
    Discover available Opera upstream proxy servers for `region` (`AM`|`EU`|`AS`), measure parallel
    TCP ping (`ms`) from this server, and return them sorted ascending by latency (fastest first).
    """
    cur = get_local_wg_state(state_dir, role=role, node_country=node_country)
    clean_reg = (region or "").strip().upper() or cur["opera_region"] or cur["recommended_opera_region"]
    if clean_reg not in VALID_OPERA_REGIONS:
        raise ValueError(f"Недопустимый регион Opera {region!r} (ожидается AM, EU или AS).")

    runner = list_runner or (_run_opera_list_proxies_linux if _is_linux_root_runtime() else None)
    if runner is None:
        raw_out = ""
    else:
        raw_out = runner(clean_reg)

    base_entries = parse_opera_proxy_list_output(raw_out, default_region=clean_reg)
    prober = ping_prober or (_measure_tcp_ping_ms if (runner is not None) else None)

    pings_by_addr: dict[str, int | None] = {}
    if prober is not None and base_entries:
        workers = min(8, len(base_entries))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            fut_map = {
                entry["address"]: pool.submit(prober, str(entry["ip"]), int(entry["port"]))
                for entry in base_entries
            }
            for addr, fut in fut_map.items():
                try:
                    val = fut.result(timeout=4.0)
                    pings_by_addr[addr] = int(val) if (val is not None and int(val) >= 0) else None
                except Exception:
                    pings_by_addr[addr] = None

    is_same_active_opera = cur["mode"] == "opera_auto" and cur["opera_region"] == clean_reg
    cur_override = cur["opera_server_override"] if is_same_active_opera else ""
    cur_exit_ip = cur["exit_ip"] if (is_same_active_opera and cur["status"] == "active") else ""

    servers: list[dict[str, Any]] = []
    for entry in base_entries:
        addr = str(entry["address"])
        ip_str = str(entry["ip"])
        p_ms = pings_by_addr.get(addr) if prober is not None else None
        reachable = p_ms is not None
        servers.append(
            {
                "address": addr,
                "host": str(entry["host"]),
                "ip": ip_str,
                "port": int(entry["port"]),
                "region": clean_reg,
                "ping_ms": max(1, p_ms) if p_ms is not None else None,
                "reachable": reachable,
                "is_pinned": bool(cur_override and cur_override == addr),
                "is_active_exit": bool(cur_exit_ip and cur_exit_ip == ip_str),
            }
        )

    servers.sort(
        key=lambda s: (
            0 if s["reachable"] else 1,
            s["ping_ms"] if s["ping_ms"] is not None else 999_999,
            s["ip"],
            s["port"],
        )
    )

    return {
        "region": clean_reg,
        "current_mode": cur["mode"],
        "current_region": cur["opera_region"],
        "current_override": cur["opera_server_override"],
        "current_exit_ip": cur["exit_ip"],
        "servers": servers,
    }


def _invoke_opera_applier(
    applier: Callable[..., None],
    state_dir: Path,
    region: str,
    server_override: str = "",
) -> None:
    """Invoke `opera_applier` compatibly across both 2-arg `(state_dir, region)` and 3-arg `(..., server_override)`."""
    try:
        sig = inspect.signature(applier)
        params = list(sig.parameters.values())
        accepts_three = any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in params
        ) or sum(
            1
            for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ) >= 3
    except (TypeError, ValueError):
        accepts_three = True

    if accepts_three:
        applier(state_dir, region, server_override)
    else:
        applier(state_dir, region)


def _bring_up_opera_proxy_linux(_state_dir: Path, region: str, server_override: str = "") -> None:
    """Install/update `combain-opera-proxy.service` (`DynamicUser=yes`, `/run/combain-opera`) and wait for `127.0.0.1:14080`."""
    clean_reg = region if region in VALID_OPERA_REGIONS else "EU"
    clean_override = validate_opera_server_override(server_override)
    bin_path = _ensure_opera_proxy_binary_linux()
    unit_path = Path("/etc/systemd/system/combain-opera-proxy.service")
    selection_flags = (
        f"-override-proxy-address {clean_override} "
        if clean_override
        else (
            "-server-selection fastest "
            "-server-selection-timeout 12s "
            "-server-selection-dl-limit 32768 "
        )
    )
    desc_suffix = f"{clean_reg} pinned {clean_override}" if clean_override else clean_reg
    exec_cmd = (
        f"{bin_path} "
        f"-country {clean_reg} "
        f"-bind-address {OPERA_PROXY_LISTEN} "
        f"{selection_flags}"
        "-timeout 10s "
        "-init-retries 3 "
        "-init-retry-interval 2s "
        "-bootstrap-dns https://1.1.1.1/dns-query,https://8.8.8.8/dns-query "
        "-refresh 4h "
        "-refresh-retry 5s "
        "-verbosity 30"
    )
    unit_path.write_text(
        "[Unit]\n"
        f"Description=Server-Combain Opera Regional Bypass Proxy ({desc_suffix})\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        "DynamicUser=yes\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n"
        "RuntimeDirectory=combain-opera\n"
        "WorkingDirectory=/run/combain-opera\n"
        f"ExecStart={exec_cmd}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "LimitNOFILE=131072\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
        encoding="utf-8",
    )
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10, check=False)
    subprocess.run(["systemctl", "enable", "combain-opera-proxy.service"], capture_output=True, timeout=10, check=False)
    subprocess.run(["systemctl", "restart", "combain-opera-proxy.service"], capture_output=True, timeout=15, check=True)

    # Wait up to 9s for opera-proxy to finish fastest-node selection (<1s with dl-limit 32768 / instant when pinned) and bind 127.0.0.1:14080
    deadline = time.monotonic() + 9.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((OPERA_PROXY_LISTEN_HOST, OPERA_PROXY_LISTEN_PORT), timeout=0.4):
                return
        except OSError:
            time.sleep(0.25)


def _tear_down_opera_proxy_linux(_state_dir: Path | None = None) -> None:
    subprocess.run(["systemctl", "disable", "--now", "combain-opera-proxy.service"], capture_output=True, timeout=10, check=False)


def _probe_proxy_trace_runtime(
    upstream_type: str,
    host: str,
    port: int,
    username: str = "",
    password: str = "",
    timeout_sec: float = 7.0,
) -> tuple[bool, dict[str, str], str]:
    """Probe Cloudflare `/cdn-cgi/trace` through an `http_connect` or `socks5` proxy (`sni_proxy_bridge.probe_proxy_trace`)."""
    try:
        from scripts.py_helpers.sni_proxy_bridge import probe_proxy_trace  # type: ignore

        return probe_proxy_trace(
            upstream_type=upstream_type,
            host=host,
            port=port,
            username=username,
            password=password,
            timeout_sec=timeout_sec,
        )
    except ImportError:
        pass

    # Built-in stdlib fallback in case `sni_proxy_bridge` is unavailable
    target_host = "one.one.one.one"
    target_port = 443
    try:
        with socket.create_connection((host, port), timeout=timeout_sec) as raw_sock:
            raw_sock.settimeout(timeout_sec)
            if upstream_type == "socks5":
                methods = b"\x05\x02\x00\x02" if (username or password) else b"\x05\x01\x00"
                raw_sock.sendall(methods)
                m_resp = raw_sock.recv(2)
                if len(m_resp) < 2 or m_resp[0] != 0x05 or m_resp[1] == 0xFF:
                    return False, {}, "SOCKS5 прокси отклонил метод авторизации."
                if m_resp[1] == 0x02:
                    u_b = username.encode("utf-8")[:255]
                    p_b = password.encode("utf-8")[:255]
                    raw_sock.sendall(bytes([0x01, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
                    a_resp = raw_sock.recv(2)
                    if len(a_resp) < 2 or a_resp[1] != 0x00:
                        return False, {}, "Неверный логин или пароль SOCKS5 прокси."
                h_b = target_host.encode("ascii")
                raw_sock.sendall(b"\x05\x01\x00\x03" + bytes([len(h_b)]) + h_b + target_port.to_bytes(2, "big"))
                c_hdr = raw_sock.recv(4)
                if len(c_hdr) < 4 or c_hdr[1] != 0x00:
                    return False, {}, "SOCKS5 прокси не смог соединиться с целевым узлом."
                atyp = c_hdr[3]
                if atyp == 0x01:
                    raw_sock.recv(6)
                elif atyp == 0x04:
                    raw_sock.recv(18)
                elif atyp == 0x03:
                    dlen = raw_sock.recv(1)[0]
                    raw_sock.recv(dlen + 2)
            else:
                auth_hdr = ""
                if username or password:
                    b64 = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
                    auth_hdr = f"Proxy-Authorization: Basic {b64}\r\n"
                req_txt = (
                    f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
                    f"Host: {target_host}:{target_port}\r\n"
                    f"{auth_hdr}\r\n"
                )
                raw_sock.sendall(req_txt.encode("utf-8"))
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 8192:
                    chunk = raw_sock.recv(1024)
                    if not chunk:
                        break
                    buf += chunk
                status_line = buf.split(b"\r\n", 1)[0].decode("latin1", "ignore")
                if " 200" not in status_line:
                    return False, {}, f"HTTP прокси вернул ошибку: {status_line or 'пустой ответ'}"

            ctx = ssl.create_default_context()
            with ctx.wrap_socket(raw_sock, server_hostname=target_host) as tls_sock:
                tls_sock.settimeout(timeout_sec)
                tls_sock.sendall(
                    (
                        f"GET /cdn-cgi/trace HTTP/1.1\r\n"
                        f"Host: {target_host}\r\n"
                        "User-Agent: curl/8.5\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                )
                chunks: list[bytes] = []
                while True:
                    b = tls_sock.recv(4096)
                    if not b:
                        break
                    chunks.append(b)
                resp = b"".join(chunks).decode("utf-8", "ignore")
                body = resp.split("\r\n\r\n", 1)[-1] if "\r\n\r\n" in resp else resp
                parsed = parse_cf_trace_text(body)
                if not parsed.get("ip"):
                    return False, parsed, "Не удалось определить выходной IP прокси."
                return True, parsed, ""
    except Exception as exc:
        return False, {}, f"Прокси {host}:{port} не ответил ({exc})."


def enable_opera_tunnel(
    state_dir: Path,
    *,
    region: str = "",
    server_override: str = "",
    role: str = "exit",
    node_country: str = "",
    opera_applier: Callable[..., None] | None = None,
    proxy_prober: Callable[..., tuple[bool, dict[str, str], str]] | None = None,
    netns_teardown: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """Enable 1-click Opera Regional Proxy (`AM` | `EU` | `AS`, auto fastest or pinned server) on `127.0.0.1:14080`."""
    cur = get_local_wg_state(state_dir, role=role, node_country=node_country)
    clean_reg = (region or "").strip().upper() or cur["recommended_opera_region"]
    if clean_reg not in VALID_OPERA_REGIONS:
        raise ValueError(f"Недопустимый регион Opera {region!r} (ожидается AM, EU или AS).")
    clean_override = validate_opera_server_override(server_override)

    teardown_ns = netns_teardown or (_tear_down_netns_linux if _is_linux_root_runtime() else None)
    if teardown_ns is not None:
        try:
            teardown_ns(state_dir)
        except Exception:
            pass

    applier = opera_applier or (_bring_up_opera_proxy_linux if _is_linux_root_runtime() else None)
    prober = proxy_prober or (_probe_proxy_trace_runtime if _is_linux_root_runtime() else None)

    ok = True
    trace_info: dict[str, str] = {"ip": "", "loc": ""}
    last_err = ""
    if applier is not None:
        try:
            _invoke_opera_applier(applier, state_dir, clean_reg, clean_override)
        except Exception as exc:
            ok = False
            last_err = str(exc)

    if ok and prober is not None:
        ok, trace_info, last_err = prober("http_connect", OPERA_PROXY_LISTEN_HOST, OPERA_PROXY_LISTEN_PORT)

    default_cc_map = {"AM": "US", "EU": "NL", "AS": "SG"}
    exit_cc = (trace_info.get("loc") or "").upper()[:2]
    if ok and not exit_cc and prober is None:
        exit_cc = default_cc_map.get(clean_reg, "")
    exit_ip = trace_info.get("ip", "")
    if ok and not exit_ip and prober is None and clean_override:
        cand_host = urllib.parse.urlsplit(f"//{clean_override}").hostname or ""
        if _is_ip_literal(cand_host):
            exit_ip = cand_host

    state_obj = {
        "mode": "opera_auto",
        "status": "active" if ok else "degraded",
        "opera_region": clean_reg,
        "opera_server_override": clean_override,
        "exit_ip": exit_ip,
        "exit_country": exit_cc,
        "warp_plus": False,
        "endpoint": OPERA_PROXY_LISTEN,
        "peer_node_id": "",
        "peer_name": "",
        "failover_peer_node_id": "",
        "failover_peer_name": "",
        "failover_peer_endpoint": "",
        "recovery_streak": 0,
        "last_error": "" if ok else (last_err or "Opera Proxy не ответил на контрольный запрос (включён авто-резерв)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role, node_country=node_country)


def enable_custom_proxy_tunnel(
    state_dir: Path,
    raw_proxy_url: str,
    *,
    role: str = "exit",
    node_country: str = "",
    own_ips: set[str] | None = None,
    proxy_prober: Callable[..., tuple[bool, dict[str, str], str]] | None = None,
    netns_teardown: Callable[[Path], None] | None = None,
    opera_teardown: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """Validate, persist (`0600`), and activate a custom `SOCKS5` or `HTTP CONNECT` upstream proxy."""
    warp_dir = state_dir / "warp"
    custom_proxy_path = warp_dir / "custom_proxy.json"

    if (raw_proxy_url or "").strip():
        proxy_cfg = parse_custom_proxy_url(raw_proxy_url, own_ips=own_ips)
        _write_secret_file(custom_proxy_path, json.dumps(proxy_cfg, indent=2, ensure_ascii=False) + "\n")
    elif custom_proxy_path.is_file():
        proxy_cfg = json.loads(custom_proxy_path.read_text(encoding="utf-8"))
        if not isinstance(proxy_cfg, dict) or not proxy_cfg.get("host") or not proxy_cfg.get("port"):
            raise ValueError("Сохранённый профиль прокси повреждён — введите URL прокси заново.")
    else:
        raise ValueError("Введите URL прокси: socks5://[user:pass@]ip:port или http://[user:pass@]ip:port")

    teardown_ns = netns_teardown or (_tear_down_netns_linux if _is_linux_root_runtime() else None)
    if teardown_ns is not None:
        try:
            teardown_ns(state_dir)
        except Exception:
            pass
    teardown_op = opera_teardown or (_tear_down_opera_proxy_linux if _is_linux_root_runtime() else None)
    if teardown_op is not None:
        try:
            teardown_op(state_dir)
        except Exception:
            pass

    prober = proxy_prober or (_probe_proxy_trace_runtime if _is_linux_root_runtime() else None)
    ok = True
    trace_info: dict[str, str] = {"ip": "", "loc": ""}
    last_err = ""
    if prober is not None:
        ok, trace_info, last_err = prober(
            str(proxy_cfg["upstream_type"]),
            str(proxy_cfg["host"]),
            int(proxy_cfg["port"]),
            str(proxy_cfg.get("username") or ""),
            str(proxy_cfg.get("password") or ""),
        )

    state_obj = {
        "mode": "custom_proxy",
        "status": "active" if ok else "degraded",
        "exit_ip": trace_info.get("ip", ""),
        "exit_country": (trace_info.get("loc") or "").upper()[:2],
        "warp_plus": False,
        "endpoint": str(proxy_cfg["endpoint"]),
        "masked_proxy_url": str(proxy_cfg["masked_url"]),
        "peer_node_id": "",
        "peer_name": "",
        "failover_peer_node_id": "",
        "failover_peer_name": "",
        "failover_peer_endpoint": "",
        "recovery_streak": 0,
        "last_error": "" if ok else (last_err or "Прокси-сервер не ответил на контрольный запрос (включён авто-резерв)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role, node_country=node_country)


def set_bypass_failover_policy(
    state_dir: Path,
    failover_policy: str,
    *,
    role: str = "exit",
    node_country: str = "",
) -> dict[str, Any]:
    """Update automatic survivability policy (`cluster_then_direct` | `direct_only`)."""
    clean_pol = (failover_policy or "").strip().lower()
    if clean_pol not in VALID_FAILOVER_POLICIES:
        raise ValueError(f"Недопустимая политика резервирования: {failover_policy!r}")
    saved = _load_saved_wg_json(state_dir)
    updates: dict[str, Any] = {
        "failover_policy": clean_pol,
        "updated_at": int(time.time() * 1000),
    }
    if clean_pol == "direct_only" and saved.get("status") == "failover_peer":
        updates["status"] = "degraded"
        updates["failover_peer_node_id"] = ""
        updates["failover_peer_name"] = ""
        updates["failover_peer_endpoint"] = ""
    _save_local_wg_state(state_dir, updates)
    return get_local_wg_state(state_dir, role=role, node_country=node_country)


def enable_warp_tunnel(
    state_dir: Path,
    *,
    license_key: str = "",
    role: str = "exit",
    node_country: str = "",
    http_requester: Callable[..., dict[str, Any]] | None = None,
    keypair_gen: Callable[[], tuple[str, str]] = generate_wg_keypair,
    trace_prober: Callable[[], tuple[bool, dict[str, str], str]] | None = None,
    netns_applier: Callable[[Path, dict[str, Any], str], None] | None = None,
    opera_teardown: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """Enable 1-click Cloudflare WARP (+ optional WARP+) on this node and verify tunnel connectivity."""
    teardown_op = opera_teardown or (_tear_down_opera_proxy_linux if _is_linux_root_runtime() else None)
    if teardown_op is not None:
        try:
            teardown_op(state_dir)
        except Exception:
            pass

    profile = register_or_update_warp_profile(
        state_dir,
        license_key=license_key,
        http_requester=http_requester,
        keypair_gen=keypair_gen,
    )
    applier = netns_applier or (_bring_up_netns_linux if _is_linux_root_runtime() else None)
    prober = trace_prober or (_probe_netns_trace_linux if _is_linux_root_runtime() else None)

    candidates = [str(profile.get("endpoint") or CF_FALLBACK_ENDPOINTS[0])]
    for fb in CF_FALLBACK_ENDPOINTS:
        if fb not in candidates:
            candidates.append(fb)

    chosen_ep = candidates[0]
    ok = True
    trace_info: dict[str, str] = {"ip": "", "loc": ""}
    last_err = ""

    if applier is not None and prober is not None:
        ok = False
        for ep in candidates:
            try:
                applier(state_dir, profile, ep)
                probe_ok, t_data, err_msg = prober()
                if probe_ok:
                    ok = True
                    chosen_ep = ep
                    trace_info = t_data
                    last_err = ""
                    break
                last_err = err_msg
            except Exception as exc:
                last_err = str(exc)
        if ok and chosen_ep != profile.get("endpoint"):
            profile["endpoint"] = chosen_ep
            _write_secret_file(
                state_dir / "warp" / "wg_tunnel.json",
                json.dumps(profile, indent=2, ensure_ascii=False) + "\n",
            )
    elif prober is not None:
        ok, trace_info, last_err = prober()

    state_obj = {
        "mode": "warp_auto",
        "status": "active" if ok else "degraded",
        "exit_ip": trace_info.get("ip", ""),
        "exit_country": trace_info.get("loc", "").upper()[:2],
        "warp_plus": bool(profile.get("warp_plus")) or trace_info.get("warp") == "plus",
        "endpoint": chosen_ep,
        "peer_node_id": "",
        "peer_name": "",
        "failover_peer_node_id": "",
        "failover_peer_name": "",
        "failover_peer_endpoint": "",
        "recovery_streak": 0,
        "last_error": "" if ok else (last_err or "WARP не ответил на рукопожатие (включён авто-резерв)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role, node_country=node_country)


def enable_custom_wg_tunnel(
    state_dir: Path,
    raw_wg_conf: str,
    *,
    role: str = "exit",
    node_country: str = "",
    own_ips: set[str] | None = None,
    trace_prober: Callable[[], tuple[bool, dict[str, str], str]] | None = None,
    netns_applier: Callable[[Path, dict[str, Any], str], None] | None = None,
    opera_teardown: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """Validate and activate a custom WireGuard `[Interface]/[Peer]` config inside `netns combain-warp`."""
    profile = parse_custom_wg_conf(raw_wg_conf, own_ips=own_ips)
    warp_dir = state_dir / "warp"
    _write_secret_file(warp_dir / "custom_wg.conf", raw_wg_conf.strip() + "\n")
    _write_secret_file(warp_dir / "wg_tunnel.json", json.dumps(profile, indent=2, ensure_ascii=False) + "\n")

    teardown_op = opera_teardown or (_tear_down_opera_proxy_linux if _is_linux_root_runtime() else None)
    if teardown_op is not None:
        try:
            teardown_op(state_dir)
        except Exception:
            pass

    applier = netns_applier or (_bring_up_netns_linux if _is_linux_root_runtime() else None)
    prober = trace_prober or (_probe_netns_trace_linux if _is_linux_root_runtime() else None)

    ok = True
    trace_info: dict[str, str] = {"ip": "", "loc": ""}
    last_err = ""
    if applier is not None:
        try:
            applier(state_dir, profile, profile["endpoint"])
        except Exception as exc:
            ok = False
            last_err = str(exc)
    if ok and prober is not None:
        ok, trace_info, last_err = prober()

    state_obj = {
        "mode": "custom_wg",
        "status": "active" if ok else "degraded",
        "exit_ip": trace_info.get("ip", ""),
        "exit_country": trace_info.get("loc", "").upper()[:2],
        "warp_plus": False,
        "endpoint": profile["endpoint"],
        "peer_node_id": "",
        "peer_name": "",
        "failover_peer_node_id": "",
        "failover_peer_name": "",
        "failover_peer_endpoint": "",
        "recovery_streak": 0,
        "last_error": "" if ok else (last_err or "WireGuard-пир не ответил (включён авто-резерв)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role, node_country=node_country)


def disable_wg_tunnel(
    state_dir: Path,
    *,
    role: str = "exit",
    node_country: str = "",
    netns_teardown: Callable[[Path], None] | None = None,
    opera_teardown: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """Stop active Bypass engine (`combain-warp` netns / `combain-opera-proxy`) while keeping cached credentials."""
    teardown = netns_teardown or (_tear_down_netns_linux if _is_linux_root_runtime() else None)
    if teardown is not None:
        try:
            teardown(state_dir)
        except Exception:
            pass
    teardown_op = opera_teardown or (_tear_down_opera_proxy_linux if _is_linux_root_runtime() else None)
    if teardown_op is not None:
        try:
            teardown_op(state_dir)
        except Exception:
            pass
    state_obj = {
        "mode": "off",
        "status": "off",
        "exit_ip": "",
        "exit_country": "",
        "warp_plus": False,
        "endpoint": "",
        "peer_node_id": "",
        "peer_name": "",
        "failover_peer_node_id": "",
        "failover_peer_name": "",
        "failover_peer_endpoint": "",
        "recovery_streak": 0,
        "last_error": "",
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role, node_country=node_country)


def _probe_tcp_endpoint(endpoint: str, timeout_sec: float = 2.5) -> tuple[bool, str]:
    """Verify TCP reachability of `<host_or_ip>:<port>` (e.g. `10.99.0.2:443` over `wg-mesh0`)."""
    parsed = urllib.parse.urlsplit(f"//{endpoint.strip()}")
    host = (parsed.hostname or "").strip()
    port = parsed.port or 443
    if not host:
        return False, "Некорректный адрес ноды кластера."
    try:
        with socket.create_connection((host, port), timeout=timeout_sec):
            return True, ""
    except Exception as exc:
        return False, f"Порт {host}:{port} ноды кластера не отвечает ({exc})."


def enable_mesh_peer_tunnel(
    state_dir: Path,
    *,
    peer_node_id: str,
    peer_name: str,
    peer_target_ip: str,
    peer_public_ip: str,
    peer_country: str,
    role: str = "exit",
    node_country: str = "",
    tcp_prober: Callable[[str], tuple[bool, str]] | None = None,
    netns_teardown: Callable[[Path], None] | None = None,
    opera_teardown: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """
    Route `🟣 Байпас` groups over Combain's encrypted `wg-mesh0` tunnel directly to a clean foreign Combain
    `exit` peer (`<peer_mesh_ip>:443`), tearing down any unused local `combain-warp` netns or `opera-proxy`.
    """
    clean_ip = (peer_target_ip or "").strip().split("/")[0].strip().strip("[]")
    ip_obj = ipaddress.ip_address(clean_ip)
    ep = f"[{ip_obj.compressed}]:443" if ip_obj.version == 6 else f"{ip_obj.compressed}:443"

    teardown = netns_teardown or (_tear_down_netns_linux if _is_linux_root_runtime() else None)
    if teardown is not None:
        try:
            teardown(state_dir)
        except Exception:
            pass
    teardown_op = opera_teardown or (_tear_down_opera_proxy_linux if _is_linux_root_runtime() else None)
    if teardown_op is not None:
        try:
            teardown_op(state_dir)
        except Exception:
            pass

    prober = tcp_prober or (_probe_tcp_endpoint if _is_linux_root_runtime() else None)
    ok = True
    err_msg = ""
    if prober is not None:
        ok, err_msg = prober(ep)

    state_obj = {
        "mode": "mesh_peer",
        "status": "active" if ok else "degraded",
        "exit_ip": (peer_public_ip or clean_ip).strip(),
        "exit_country": (peer_country or "").strip().upper()[:2],
        "warp_plus": False,
        "endpoint": ep,
        "peer_node_id": (peer_node_id or "").strip(),
        "peer_name": (peer_name or "").strip(),
        "failover_peer_node_id": "",
        "failover_peer_name": "",
        "failover_peer_endpoint": "",
        "recovery_streak": 0,
        "last_error": "" if ok else (err_msg or "Соседняя нода кластера недоступна по порту 443 (активен Fail-Open)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role, node_country=node_country)


def _select_healthy_failover_peer(
    db: Any | None,
    local_node_id: str,
    p_tcp: Callable[[str], tuple[bool, str]] | None,
) -> dict[str, str] | None:
    """Find an online foreign Combain `exit` peer (`country_code != 'RU'`, no loop) responding on `:443`."""
    if db is None or p_tcp is None:
        return None
    try:
        candidates = db.get_healthy_nodes(local_node_id=local_node_id)
    except Exception:
        return None

    for cand in candidates:
        cid = str(cand.get("node_id") or "").strip()
        if not cid or cid == local_node_id:
            continue
        if str(cand.get("role") or "exit") != "exit":
            continue
        cc = str(cand.get("country_code") or "").strip().upper()
        if cc == "RU":
            continue
        if str(cand.get("wg_mode") or "off") == "mesh_peer":
            continue
        raw_target = str(cand.get("mesh_ip") or cand.get("public_ip") or "").strip().split("/")[0].strip().strip("[]")
        if not raw_target or "://" in raw_target:
            continue
        try:
            ip_obj = ipaddress.ip_address(raw_target)
            ep = f"[{ip_obj.compressed}]:443" if ip_obj.version == 6 else f"{ip_obj.compressed}:443"
        except ValueError:
            continue
        ok_peer, _ = p_tcp(ep)
        if ok_peer:
            return {
                "node_id": cid,
                "name": str(cand.get("name") or cid),
                "endpoint": ep,
                "exit_ip": str(cand.get("public_ip") or raw_target).strip(),
                "exit_country": cc[:2],
            }
    return None


def check_wg_tunnel_health(
    state_dir: Path,
    *,
    role: str = "exit",
    node_country: str = "",
    db: Any | None = None,
    local_node_id: str = "",
    explicit_manual_check: bool = False,
    trace_prober: Callable[[], tuple[bool, dict[str, str], str]] | None = None,
    proxy_prober: Callable[..., tuple[bool, dict[str, str], str]] | None = None,
    tcp_prober: Callable[[str], tuple[bool, str]] | None = None,
    netns_applier: Callable[[Path, dict[str, Any], str], None] | None = None,
    opera_applier: Callable[[Path, str], None] | None = None,
) -> tuple[dict[str, Any], bool]:
    """
    3-Tier Survivability Healthcheck (used by Web Admin `[🔄 Проверить]` and 45s background watchdog):
      - Tier 1: Probe active primary engine (`opera_auto` / `custom_proxy` / `warp_auto` / `custom_wg` / `mesh_peer`)
        with 1 local self-heal attempt on failure.
      - Tier 2 (`status = "failover_peer"`): If primary engine still fails AND `failover_policy == "cluster_then_direct"`,
        seamlessly fail over `🟣 Байпас` groups to a healthy foreign Combain `exit` peer over `wg-mesh0`.
      - Tier 3 (`status = "degraded"`): Graceful Direct Fail-Open (`*:443`) if no cluster exit peer is available.
      - Anti-Flap Switchback: Requires 2 consecutive healthy watchdog probes (or 1 explicit manual check) to switch back.
    Returns `(wg_local_state, routing_transitioned)`.
    """
    saved_raw = _load_saved_wg_json(state_dir)
    cur = get_local_wg_state(state_dir, role=role, node_country=node_country)
    mode = cur["mode"]
    if mode == "off":
        return cur, False

    prev_status = cur["status"]
    prev_failover_ep = str(saved_raw.get("failover_peer_endpoint") or "")
    prev_streak = int(saved_raw.get("recovery_streak") or 0)
    p_tcp = tcp_prober or (_probe_tcp_endpoint if _is_linux_root_runtime() else None)

    primary_ok = False
    trace_info: dict[str, str] = {}
    err_msg = ""
    chosen_ep = cur["endpoint"]

    if mode == "mesh_peer":
        if p_tcp is None:
            return cur, False
        primary_ok, err_msg = p_tcp(cur["endpoint"])
        if primary_ok:
            trace_info = {"ip": cur["exit_ip"], "loc": cur["exit_country"]}
    elif mode == "opera_auto":
        p_proxy = proxy_prober or (_probe_proxy_trace_runtime if _is_linux_root_runtime() else None)
        op_apply = opera_applier or (_bring_up_opera_proxy_linux if _is_linux_root_runtime() else None)
        if p_proxy is None:
            return cur, False
        primary_ok, trace_info, err_msg = p_proxy("http_connect", OPERA_PROXY_LISTEN_HOST, OPERA_PROXY_LISTEN_PORT)
        cur_override = str(cur.get("opera_server_override") or "")
        if not primary_ok and op_apply is not None:
            try:
                _invoke_opera_applier(op_apply, state_dir, cur["opera_region"], cur_override)
                primary_ok, trace_info, err_msg = p_proxy("http_connect", OPERA_PROXY_LISTEN_HOST, OPERA_PROXY_LISTEN_PORT)
            except Exception as exc:
                err_msg = str(exc)
            # If a manually pinned Opera server went offline, automatically fall back to auto-fastest in the SAME region
            # before ever dropping to a different country's cluster peer!
            if not primary_ok and cur_override:
                try:
                    _invoke_opera_applier(op_apply, state_dir, cur["opera_region"], "")
                    primary_ok, trace_info, err_msg = p_proxy("http_connect", OPERA_PROXY_LISTEN_HOST, OPERA_PROXY_LISTEN_PORT)
                    if primary_ok:
                        _save_local_wg_state(state_dir, {"opera_server_override": ""})
                except Exception as exc:
                    err_msg = str(exc)
        chosen_ep = OPERA_PROXY_LISTEN
    elif mode == "custom_proxy":
        p_proxy = proxy_prober or (_probe_proxy_trace_runtime if _is_linux_root_runtime() else None)
        if p_proxy is None:
            return cur, False
        custom_proxy_path = state_dir / "warp" / "custom_proxy.json"
        proxy_cfg: dict[str, Any] = {}
        if custom_proxy_path.is_file():
            try:
                proxy_cfg = json.loads(custom_proxy_path.read_text(encoding="utf-8"))
            except Exception:
                proxy_cfg = {}
        if not proxy_cfg.get("host") or not proxy_cfg.get("port"):
            primary_ok = False
            err_msg = "Отсутствует конфигурация пользовательского прокси."
        else:
            primary_ok, trace_info, err_msg = p_proxy(
                str(proxy_cfg["upstream_type"]),
                str(proxy_cfg["host"]),
                int(proxy_cfg["port"]),
                str(proxy_cfg.get("username") or ""),
                str(proxy_cfg.get("password") or ""),
            )
            chosen_ep = str(proxy_cfg.get("endpoint") or chosen_ep)
    else:
        # `warp_auto` or `custom_wg` inside `ip netns combain-warp`
        prober = trace_prober or (_probe_netns_trace_linux if _is_linux_root_runtime() else None)
        applier = netns_applier or (_bring_up_netns_linux if _is_linux_root_runtime() else None)
        if prober is None:
            return cur, False
        if _is_linux_root_runtime():
            netns_etc_dir = Path(f"/etc/netns/{WARP_NETNS_NAME}")
            if not (netns_etc_dir / "resolv.conf").is_file():
                netns_etc_dir.mkdir(parents=True, exist_ok=True)
                (netns_etc_dir / "resolv.conf").write_text(
                    "nameserver 1.1.1.1\nnameserver 1.0.0.1\nnameserver 8.8.8.8\n",
                    encoding="utf-8",
                )
        primary_ok, trace_info, err_msg = prober()
        profile_path = state_dir / "warp" / "wg_tunnel.json"
        profile: dict[str, Any] = {}
        if profile_path.is_file():
            try:
                profile = json.loads(profile_path.read_text(encoding="utf-8"))
            except Exception:
                profile = {}
        if not primary_ok and applier is not None and profile:
            heal_eps = (
                list(CF_FALLBACK_ENDPOINTS)
                if mode == "warp_auto"
                else [str(profile.get("endpoint") or cur["endpoint"])]
            )
            for ep in heal_eps:
                if not ep:
                    continue
                try:
                    applier(state_dir, profile, ep)
                    primary_ok, trace_info, err_msg = prober()
                    if primary_ok:
                        chosen_ep = ep
                        break
                except Exception as exc:
                    err_msg = str(exc)

    if primary_ok:
        # Anti-Flap Switchback Hysteresis: require 2 consecutive background passes when returning from failover/degraded
        if prev_status in ("failover_peer", "degraded") and not explicit_manual_check:
            new_streak = prev_streak + 1
            if new_streak < 2:
                # Keep current backup route for 1 more check cycle unless failover peer itself died
                keep_peer_alive = True
                if prev_status == "failover_peer" and prev_failover_ep and p_tcp is not None:
                    keep_peer_alive, _ = p_tcp(prev_failover_ep)
                if prev_status != "failover_peer" or keep_peer_alive:
                    _save_local_wg_state(
                        state_dir,
                        {
                            "recovery_streak": new_streak,
                            "updated_at": int(time.time() * 1000),
                        },
                    )
                    return get_local_wg_state(state_dir, role=role, node_country=node_country), False

        new_status = "active"
        state_obj: dict[str, Any] = {
            "mode": mode,
            "status": "active",
            "exit_ip": trace_info.get("ip") or cur["exit_ip"],
            "exit_country": (trace_info.get("loc") or "").upper()[:2] or cur["exit_country"],
            "warp_plus": (bool(cur["warp_plus"]) or trace_info.get("warp") == "plus") if mode == "warp_auto" else False,
            "endpoint": chosen_ep,
            "failover_peer_node_id": "",
            "failover_peer_name": "",
            "failover_peer_endpoint": "",
            "recovery_streak": 0,
            "last_error": "",
            "updated_at": int(time.time() * 1000),
        }
        _save_local_wg_state(state_dir, state_obj)
        updated = get_local_wg_state(state_dir, role=role, node_country=node_country)
        return updated, (prev_status != new_status)

    # Primary engine failed -> evaluate Tier 2 (`failover_peer`) then Tier 3 (`degraded` Fail-Open)
    backup_peer: dict[str, str] | None = None
    if cur["failover_policy"] == "cluster_then_direct" and mode != "mesh_peer":
        backup_peer = _select_healthy_failover_peer(db, local_node_id, p_tcp)

    if backup_peer is not None:
        new_status = "failover_peer"
        new_failover_ep = backup_peer["endpoint"]
        state_obj = {
            "mode": mode,
            "status": "failover_peer",
            "exit_ip": backup_peer["exit_ip"],
            "exit_country": backup_peer["exit_country"],
            "endpoint": chosen_ep,
            "failover_peer_node_id": backup_peer["node_id"],
            "failover_peer_name": backup_peer["name"],
            "failover_peer_endpoint": new_failover_ep,
            "recovery_streak": 0,
            "last_error": err_msg or "Основной движок недоступен — трафик временно защищён резервной нодой кластера.",
            "updated_at": int(time.time() * 1000),
        }
        _save_local_wg_state(state_dir, state_obj)
        updated = get_local_wg_state(state_dir, role=role, node_country=node_country)
        return updated, (prev_status != new_status or prev_failover_ep != new_failover_ep)

    new_status = "degraded"
    state_obj = {
        "mode": mode,
        "status": "degraded",
        "exit_ip": "",
        "exit_country": "",
        "endpoint": chosen_ep,
        "failover_peer_node_id": "",
        "failover_peer_name": "",
        "failover_peer_endpoint": "",
        "recovery_streak": 0,
        "last_error": err_msg or "Основной движок недоступен (включён прямой выход Fail-Open).",
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    updated = get_local_wg_state(state_dir, role=role, node_country=node_country)
    return updated, (prev_status != new_status)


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
    for idx, ch in enumerate(val):
        if ch == "#" and (idx == 0 or val[idx - 1].isspace()):
            return val[:idx].strip()
    return val


def _parse_simple_env(env_path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not env_path.is_file():
        return out
    for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        k, v = line.split("=", 1)
        out[k.strip()] = _extract_env_value(v)
    return out


def _compute_synth_sni_for_ip(raw_ip: str) -> str:
    s = (raw_ip or "").strip().strip("[]").strip()
    if not s:
        return ""
    try:
        canon = ipaddress.ip_address(s).compressed.lower()
    except ValueError:
        canon = s.lower()
    h16 = hashlib.sha256(f"combain-sni-v1:{canon}".encode("utf-8")).hexdigest()[:16]
    return f"c-{h16}.net"


def _resolve_cascade_upstream(state_dir: Path, role: str) -> str:
    cand = state_dir / "mesh_cascade_target.json"
    if not cand.is_file():
        return "*:443"
    try:
        data = json.loads(cand.read_text(encoding="utf-8"))
        local_role = str(data.get("local_role") or role).strip().lower()
        if local_role != "ru_relay" and role != "ru_relay":
            return "*:443"
        ce = data.get("cascade_exit")
        if not isinstance(ce, dict):
            return "*:443"
        mip = str(ce.get("mesh_ip") or "").strip().split("/")[0].strip().strip("[]")
        if not mip or "://" in mip:
            return "*:443"
        ip_obj = ipaddress.ip_address(mip)
        return f"[{ip_obj.compressed}]:443" if ip_obj.version == 6 else f"{ip_obj.compressed}:443"
    except Exception:
        return "*:443"


def render_main_sniproxy_conf(
    *,
    tpl_path: Path,
    base_domain: str,
    dns_domain: str,
    server_ip: str,
    server_ipv6: str,
    use_proxy_protocol: bool,
    nginx_pp_port: int = 8446,
    nginx_https_port: int = 8443,
    ip_auth_pp_port: int = 8447,
    ip_auth_port: int = 8445,
    reality_port: int = 0,
    reality_sni: str = "",
    geo_upstream: str = "*:443",
    wg_upstream: str = SNIPROXY_WARP_LISTEN,
    wg_domains: list[str] | None = None,
    proxy_domains: list[str] | None = None,
) -> str:
    """Render `/etc/sniproxy.conf` from `templates/sniproxy.conf.tpl` with exact 3-mode specificity rules."""
    base_rx = re.escape(base_domain.strip())
    dns_rx = re.escape((dns_domain or base_domain).strip())
    nginx_target = str(nginx_pp_port if use_proxy_protocol else nginx_https_port)
    ip_target = str(ip_auth_pp_port if use_proxy_protocol else ip_auth_port)
    pp_suffix = " proxy_protocol" if use_proxy_protocol else ""

    if dns_domain and dns_domain.strip() != base_domain.strip():
        dns_rules = f"    ^{dns_rx}$ 127.0.0.1:{nginx_target}{pp_suffix}"
    else:
        dns_rules = "    # Single-domain режим: /dns-query проксируется через Nginx"

    synth_snis: list[str] = []
    for ip_cand in (server_ip, server_ipv6):
        s_sni = _compute_synth_sni_for_ip(ip_cand)
        if s_sni and s_sni not in synth_snis:
            synth_snis.append(s_sni)
    if synth_snis:
        synth_rules = "\n".join(
            f"    ^{re.escape(s)}$ 127.0.0.1:{ip_target}{pp_suffix}" for s in synth_snis
        )
    else:
        synth_rules = "    # SERVER_IP еще не определен (синтетический псевдо-SNI пропущен)"

    if reality_port and reality_sni and reality_sni != base_domain:
        wl_rules = _format_sniproxy_domain_rules([reality_sni], f"127.0.0.1:{reality_port}")
    else:
        wl_rules = "    # Режим максимальной маскировки: снаружи открыт только 443/tcp (Nginx + Direct-XHTTP/WS)"

    if wg_domains:
        # Strictly NO proxy_protocol between main sniproxy and sniproxy-warp / peer sniproxy!
        warp_rules = _format_sniproxy_domain_rules(wg_domains, wg_upstream or SNIPROXY_WARP_LISTEN)
    else:
        warp_rules = "    # Направления в режиме «Байпас WG» на этой ноде не активны"

    if proxy_domains:
        geo_rules = _format_sniproxy_domain_rules(proxy_domains, geo_upstream)
    else:
        geo_rules = "    # Направления в режиме «Прокси-адрес» пусты"

    if server_ipv6.strip():
        clean_v6 = server_ipv6.strip().strip("[]")
        ipv6_block = f"\nlistener [{clean_v6}]:443 {{\n    proto tls\n    table combain_sni\n}}"
    else:
        ipv6_block = "\n# IPv6 не обнаружен на этом сервере (только 0.0.0.0:443)"

    tpl_text = tpl_path.read_text(encoding="utf-8")
    rendered = (
        tpl_text.replace("${BASE_DOMAIN_REGEX}", base_rx)
        .replace("${NGINX_TARGET_PORT}", nginx_target)
        .replace("${BASE_DOMAIN_TARGET_PORT}", nginx_target)
        .replace("${SNIPROXY_PP_SUFFIX}", pp_suffix)
        .replace("${DNS_DOMAIN_RULES}", dns_rules)
        .replace("${SYNTH_IP_AUTH_RULES}", synth_rules)
        .replace("${WHITELIST_SNI_RULES}", wl_rules)
        .replace("${WARP_DOMAIN_RULES}", warp_rules)
        .replace("${GEO_DOMAIN_RULES}", geo_rules)
        .replace("${IPV6_LISTENER_BLOCK}", ipv6_block)
    )
    return rendered


def _sniproxy_supports_test_flag(sniproxy_bin: str) -> bool:
    """Check whether this `sniproxy` binary supports `-t` (Ubuntu 24.04's `0.6.x` package does NOT have `-t`!)."""
    try:
        help_res = subprocess.run([sniproxy_bin, "-h"], capture_output=True, text=True, timeout=3, check=False)
        combined = f"{help_res.stdout or ''}\n{help_res.stderr or ''}"
        return "-t" in combined
    except Exception:
        return False


def _sniproxy_supports_proxy_protocol(sniproxy_bin: str, pp_conf_path: Path) -> bool:
    """Match `04_sniproxy.sh`: test with `-t` if supported, else inspect binary bytes for `proxy_protocol`."""
    if _sniproxy_supports_test_flag(sniproxy_bin):
        chk = subprocess.run([sniproxy_bin, "-c", str(pp_conf_path), "-t"], capture_output=True, timeout=5, check=False)
        return chk.returncode == 0
    try:
        return b"proxy_protocol" in Path(sniproxy_bin).read_bytes()
    except Exception:
        return True


def _reload_sniproxy_unit(
    unit_name: str,
    conf_path: Path,
    *,
    config_changed: bool = True,
    defer_restart: bool = False,
) -> bool:
    """
    Validate `sniproxy -c <conf> -t` ONLY if binary actually supports `-t`, then restart `unit_name`.
    Note: upstream `dlundquist/sniproxy` (Ubuntu 24.04) has neither `-t` nor `SIGHUP` config reload!
    When `defer_restart=True` (invoked inside an HTTP response riding over main `:443` `sniproxy`),
    the restart is detached by 0.35s so the Web Admin HTTP 200 JSON response finishes cleanly first.
    """
    sniproxy_bin = shutil.which("sniproxy")
    if sniproxy_bin and os.path.isfile(sniproxy_bin) and _sniproxy_supports_test_flag(sniproxy_bin):
        chk = subprocess.run([sniproxy_bin, "-c", str(conf_path), "-t"], capture_output=True, timeout=5, check=False)
        if chk.returncode != 0:
            return False

    if not _is_linux_root_runtime():
        return True

    is_act = subprocess.run(
        ["systemctl", "is-active", "--quiet", unit_name], capture_output=True, timeout=5, check=False
    )
    if is_act.returncode == 0 and not config_changed:
        return True

    if defer_restart and is_act.returncode == 0:
        subprocess.Popen(
            ["bash", "-c", f"sleep 0.35 && systemctl restart {unit_name}"],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True

    res = subprocess.run(["systemctl", "restart", unit_name], capture_output=True, timeout=10, check=False)
    return res.returncode == 0


def resolve_wg_upstream_target(state_dir: Path, wg_local: dict[str, Any] | None = None) -> str:
    """
    Resolve main `/etc/sniproxy.conf` `wg_upstream` target (`127.0.0.1:14444` | `10.200.99.2:14443` | `<peer>:443`)
    for the active engine or Tier-2 `failover_peer`.
    """
    st = wg_local if wg_local is not None else get_local_wg_state(state_dir)
    saved_raw = _load_saved_wg_json(state_dir)
    if st.get("status") == "failover_peer":
        fb_ep = str(saved_raw.get("failover_peer_endpoint") or "").strip()
        if fb_ep:
            return fb_ep
    mode = str(st.get("mode") or "off")
    if mode in ("opera_auto", "custom_proxy"):
        return SNI_BRIDGE_LISTEN
    if mode == "mesh_peer":
        return str(st.get("endpoint") or SNIPROXY_WARP_LISTEN)
    return SNIPROXY_WARP_LISTEN


def build_sni_bridge_config(
    state_dir: Path,
    *,
    wg_local: dict[str, Any],
    allowed_domains: list[str],
) -> dict[str, Any]:
    """Build frozen `<state_dir>/warp/sni_bridge.json` dict (`#80` Section 2.2)."""
    saved_raw = _load_saved_wg_json(state_dir)
    mode = str(wg_local.get("mode") or "off")
    status = str(wg_local.get("status") or "off")

    upstream_type = "direct"
    upstream_host = OPERA_PROXY_LISTEN_HOST
    upstream_port = OPERA_PROXY_LISTEN_PORT
    upstream_username = ""
    upstream_password = ""
    mesh_peer_addr = ""

    if status == "failover_peer":
        fb_ep = str(saved_raw.get("failover_peer_endpoint") or "").strip()
        if fb_ep:
            upstream_type = "mesh_peer"
            mesh_peer_addr = fb_ep
    elif status == "active":
        if mode == "opera_auto":
            upstream_type = "http_connect"
            upstream_host = OPERA_PROXY_LISTEN_HOST
            upstream_port = OPERA_PROXY_LISTEN_PORT
        elif mode == "custom_proxy":
            custom_proxy_path = state_dir / "warp" / "custom_proxy.json"
            proxy_cfg: dict[str, Any] = {}
            if custom_proxy_path.is_file():
                try:
                    proxy_cfg = json.loads(custom_proxy_path.read_text(encoding="utf-8"))
                except Exception:
                    proxy_cfg = {}
            if proxy_cfg.get("host") and proxy_cfg.get("port"):
                upstream_type = str(proxy_cfg.get("upstream_type") or "socks5")
                upstream_host = str(proxy_cfg["host"])
                upstream_port = int(proxy_cfg["port"])
                upstream_username = str(proxy_cfg.get("username") or "")
                upstream_password = str(proxy_cfg.get("password") or "")
        elif mode in ("warp_auto", "custom_wg"):
            upstream_type = "wg_netns"
        elif mode == "mesh_peer":
            ep = str(wg_local.get("endpoint") or "").strip()
            if ep:
                upstream_type = "mesh_peer"
                mesh_peer_addr = ep

    return {
        "sni_listen_host": SNI_BRIDGE_LISTEN_HOST,
        "sni_listen_port": SNI_BRIDGE_LISTEN_PORT,
        "xray_socks_host": XRAY_BYPASS_SOCKS_HOST,
        "xray_socks_port": XRAY_BYPASS_SOCKS_PORT,
        "allowed_domains": list(allowed_domains),
        "upstream_type": upstream_type,
        "upstream_host": upstream_host,
        "upstream_port": int(upstream_port),
        "upstream_username": upstream_username,
        "upstream_password": upstream_password,
        "wg_netns_name": WARP_NETNS_NAME,
        "wg_sniproxy_addr": SNIPROXY_WARP_LISTEN,
        "mesh_peer_addr": mesh_peer_addr,
    }


def _ensure_sni_bridge_service_linux(state_dir: Path, project_root: Path, *, should_run: bool) -> None:
    """Ensure `combain-sni-bridge.service` (`127.0.0.1:14444` + `:14445`) is installed and running on Linux."""
    bridge_script = project_root / "scripts" / "py_helpers" / "sni_proxy_bridge.py"
    if not bridge_script.is_file():
        return
    unit_path = Path("/etc/systemd/system/combain-sni-bridge.service")
    cfg_path = state_dir / "warp" / "sni_bridge.json"
    if not should_run:
        if unit_path.is_file():
            subprocess.run(
                ["systemctl", "disable", "--now", "combain-sni-bridge.service"],
                capture_output=True,
                timeout=10,
                check=False,
            )
        return

    desired_unit = (
        "[Unit]\n"
        "Description=Server-Combain Universal SNI & Xray Bypass Bridge (127.0.0.1:14444/14445)\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={sys.executable} {bridge_script} --config {cfg_path}\n"
        "Restart=always\n"
        "RestartSec=2\n"
        "LimitNOFILE=262144\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    unit_changed = not unit_path.is_file() or unit_path.read_text(encoding="utf-8", errors="ignore") != desired_unit
    if unit_changed:
        unit_path.write_text(desired_unit, encoding="utf-8")
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=10, check=False)

    subprocess.run(["systemctl", "enable", "combain-sni-bridge.service"], capture_output=True, timeout=10, check=False)
    is_act = subprocess.run(
        ["systemctl", "is-active", "--quiet", "combain-sni-bridge.service"],
        capture_output=True,
        timeout=5,
        check=False,
    )
    if is_act.returncode != 0 or unit_changed:
        subprocess.run(["systemctl", "restart", "combain-sni-bridge.service"], capture_output=True, timeout=10, check=False)


def reconcile_local_dns_routing(
    db: Any,
    state_dir: Path,
    *,
    local_node_id: str = "",
    project_root: Path | None = None,
    agh_config_path: Path | None = None,
    agh_api_base_url: str = "http://127.0.0.1:3000",
    sniproxy_conf_path: Path | None = None,
    xui_db_path: Path | None = None,
    defer_main_sniproxy_restart: bool = False,
) -> dict[str, Any]:
    """
    Atomically compile & apply 3-way DNS routing rules for `local_node_id` across all 5 runtime planes:
      1. `<state_dir>/warp/sni_bridge.json` (`0600`, hot-reloaded by `combain-sni-bridge.service` on `:14444`/`:14445`)
      2. `sniproxy-warp.conf` (inside `netns combain-warp` on `10.200.99.2:14443` when WG/WARP is active)
      3. AdGuard Home (`POST 127.0.0.1:3000/control/filtering/set_rules` live in <10 ms, or YAML fallback)
      4. Main `/etc/sniproxy.conf` (SHA-256 diffed — 0 restarts when switching Opera regions or proxies!)
      5. Local Xray / 3x-ui `/etc/x-ui/x-ui.db` (`combain-bypass` `:14445` + `ru_telemetry_block`)
    Safe to invoke on Windows/macOS test harnesses without root (updates provided temp config paths / mock HTTP API).
    """
    proj_root = project_root or REPO_ROOT
    tpl_path = proj_root / "templates" / "sniproxy.conf.tpl"
    lock_file = state_dir / "dns_reconcile.lock"

    with _exclusive_reconcile_lock(lock_file):
        db.ensure_default_dns_rules(state_dir=state_dir)
        nid = (local_node_id or db.get_meta("local_node_id", "")).strip()
        node = db.get_node(nid) if nid else None
        env_map = _parse_simple_env(state_dir / "state.env")

        role = str((node or {}).get("role") or env_map.get("MESH_ROLE") or "exit")
        node_cc = str((node or {}).get("country_code") or env_map.get("SERVER_COUNTRY") or "")
        wg_local = get_local_wg_state(state_dir, role=role, node_country=node_cc)
        wg_active = wg_local["mode"] != "off" and wg_local["status"] in ("active", "failover_peer")
        wg_upstream_target = resolve_wg_upstream_target(state_dir, wg_local)

        compiled = db.compile_effective_node_routing(nid, wg_tunnel_active=wg_active)
        wg_domains = compiled["wg_domains"]
        proxy_domains = compiled["proxy_domains"]
        all_rewritten = compiled["all_rewritten_domains"]
        direct_exceptions = compiled["direct_exception_domains"]
        wg_exceptions = compiled.get("wg_exception_domains", [])

        # Also compute configured wg_domains (as if active) so `sni_bridge.json` keeps allowlist ready during failover
        configured_wg_domains = (
            wg_domains
            if wg_active
            else db.compile_effective_node_routing(nid, wg_tunnel_active=True)["wg_domains"]
        )

        server_ip = str(env_map.get("SERVER_IP") or (node or {}).get("public_ip") or "").strip()
        server_ipv6 = str(env_map.get("SERVER_IPV6") or (node or {}).get("public_ipv6") or "").strip()
        base_domain = str(env_map.get("BASE_DOMAIN") or (node or {}).get("base_domain") or "").strip()
        dns_domain = str(env_map.get("DNS_DOMAIN") or (node or {}).get("dns_domain") or base_domain).strip()

        warp_dir = state_dir / "warp"
        warp_dir.mkdir(parents=True, exist_ok=True)

        # 0. Write `sni_bridge.json` (`0600`) & ensure `combain-sni-bridge.service` on Linux
        bridge_cfg = build_sni_bridge_config(
            state_dir,
            wg_local=wg_local,
            allowed_domains=configured_wg_domains,
        )
        _write_secret_file(
            warp_dir / "sni_bridge.json",
            json.dumps(bridge_cfg, indent=2, ensure_ascii=False) + "\n",
        )
        if _is_linux_root_runtime():
            _ensure_sni_bridge_service_linux(
                state_dir,
                proj_root,
                should_run=bool(wg_local["mode"] != "off" or configured_wg_domains),
            )

        # 1. Update sniproxy-warp.conf inside state_dir/warp/ (for netns modes warp_auto / custom_wg)
        profile_dns = ["1.1.1.1", "1.0.0.1"]
        prof_file = warp_dir / "wg_tunnel.json"
        if prof_file.is_file():
            try:
                prof_dns_cand = json.loads(prof_file.read_text(encoding="utf-8")).get("dns")
                if isinstance(prof_dns_cand, list) and prof_dns_cand:
                    profile_dns = [str(x) for x in prof_dns_cand]
            except Exception:
                pass
        sni_warp_path = warp_dir / "sniproxy-warp.conf"
        sni_warp_hash_file = warp_dir / "sniproxy-warp.applied_sha256"
        use_warp_sni = wg_local["status"] == "active" and wg_local["mode"] in ("warp_auto", "custom_wg")
        new_warp_txt = render_sniproxy_warp_conf(wg_domains if use_warp_sni else [], profile_dns)
        new_warp_hash = hashlib.sha256(new_warp_txt.encode("utf-8")).hexdigest()
        applied_warp_hash = (
            sni_warp_hash_file.read_text(encoding="utf-8", errors="ignore").strip()
            if sni_warp_hash_file.is_file()
            else ""
        )
        sni_warp_tmp = warp_dir / "sniproxy-warp.conf.tmp"
        sni_warp_tmp.write_text(new_warp_txt, encoding="utf-8")
        os.replace(sni_warp_tmp, sni_warp_path)
        if use_warp_sni and _is_linux_root_runtime():
            if _reload_sniproxy_unit(
                "combain-sniproxy-warp.service",
                sni_warp_path,
                config_changed=(new_warp_hash != applied_warp_hash),
                defer_restart=False,
            ):
                sni_warp_hash_file.write_text(new_warp_hash + "\n", encoding="utf-8")

        # 2. Push AdGuard Home DNS rewrite rules (live HTTP API first, YAML fallback if :3000 is cold)
        agh_applied_mode = "skipped"
        eff_agh_cfg = agh_config_path if agh_config_path is not None else (
            Path("/opt/AdGuardHome/AdGuardHome.yaml") if _is_linux_root_runtime() else None
        )
        if server_ip:
            agh_user = env_map.get("AGH_USER", "dnsadmin")
            agh_pass = env_map.get("AGH_PASS", "")
            managed_block = build_user_rules(
                all_rewritten,
                server_ip,
                exception_domains=direct_exceptions,
            )
            pushed_live = False
            if agh_api_base_url:
                pushed_live = push_rules_live_http(
                    managed_block,
                    base_url=agh_api_base_url,
                    username=agh_user,
                    password=agh_pass,
                    timeout_sec=1.8,
                )
            if pushed_live:
                agh_applied_mode = "live_http"
            elif eff_agh_cfg is not None and eff_agh_cfg.is_file():
                try:
                    if _is_linux_root_runtime():
                        subprocess.run(["systemctl", "stop", "AdGuardHome"], capture_output=True, timeout=10, check=False)
                    ydata = load_yaml_safe(eff_agh_cfg)
                    ydata["user_rules"] = merge_user_rules(ydata.get("user_rules"), managed_block)
                    save_yaml_with_backup(eff_agh_cfg, ydata)
                    if _is_linux_root_runtime():
                        subprocess.run(["systemctl", "start", "AdGuardHome"], capture_output=True, timeout=10, check=False)
                    agh_applied_mode = "yaml_fallback"
                except Exception:
                    agh_applied_mode = "yaml_error"

        # 3. Render & reload main /etc/sniproxy.conf
        sni_applied = False
        eff_sni_path = sniproxy_conf_path if sniproxy_conf_path is not None else (
            Path("/etc/sniproxy.conf") if _is_linux_root_runtime() else None
        )
        if eff_sni_path is not None and base_domain and tpl_path.is_file():
            sni_main_hash_file = state_dir / "warp" / "sniproxy-main.applied_sha256"
            applied_main_hash = (
                sni_main_hash_file.read_text(encoding="utf-8", errors="ignore").strip()
                if sni_main_hash_file.is_file()
                else ""
            )
            use_pp = env_map.get("SNIPROXY_PP_ACTIVE", "1") != "0"
            geo_upstream = _resolve_cascade_upstream(state_dir, role)
            rendered_main = render_main_sniproxy_conf(
                tpl_path=tpl_path,
                base_domain=base_domain,
                dns_domain=dns_domain,
                server_ip=server_ip,
                server_ipv6=server_ipv6,
                use_proxy_protocol=use_pp,
                nginx_pp_port=int(env_map.get("NGINX_INTERNAL_PP_PORT") or 8446),
                nginx_https_port=int(env_map.get("NGINX_INTERNAL_HTTPS_PORT") or 8443),
                ip_auth_pp_port=int(env_map.get("NGINX_IP_AUTH_PP_PORT") or 8447),
                ip_auth_port=int(env_map.get("NGINX_IP_AUTH_PORT") or 8445),
                reality_port=int(env_map.get("XRAY_DIRECT_REALITY_PORT") or 0),
                reality_sni=str(env_map.get("REALITY_SNI") or ""),
                geo_upstream=geo_upstream,
                wg_upstream=wg_upstream_target,
                wg_domains=wg_domains,
                proxy_domains=proxy_domains,
            )
            eff_sni_path.parent.mkdir(parents=True, exist_ok=True)
            cand_tmp = eff_sni_path.with_suffix(".conf.reconcile_tmp")
            cand_tmp.write_text(rendered_main, encoding="utf-8")
            final_main_txt = rendered_main
            sniproxy_bin = shutil.which("sniproxy")
            if sniproxy_bin and os.path.isfile(sniproxy_bin) and use_pp:
                if not _sniproxy_supports_proxy_protocol(sniproxy_bin, cand_tmp):
                    rendered_plain = render_main_sniproxy_conf(
                        tpl_path=tpl_path,
                        base_domain=base_domain,
                        dns_domain=dns_domain,
                        server_ip=server_ip,
                        server_ipv6=server_ipv6,
                        use_proxy_protocol=False,
                        nginx_pp_port=int(env_map.get("NGINX_INTERNAL_PP_PORT") or 8446),
                        nginx_https_port=int(env_map.get("NGINX_INTERNAL_HTTPS_PORT") or 8443),
                        ip_auth_pp_port=int(env_map.get("NGINX_IP_AUTH_PP_PORT") or 8447),
                        ip_auth_port=int(env_map.get("NGINX_IP_AUTH_PORT") or 8445),
                        reality_port=int(env_map.get("XRAY_DIRECT_REALITY_PORT") or 0),
                        reality_sni=str(env_map.get("REALITY_SNI") or ""),
                        geo_upstream=geo_upstream,
                        wg_upstream=wg_upstream_target,
                        wg_domains=wg_domains,
                        proxy_domains=proxy_domains,
                    )
                    cand_tmp.write_text(rendered_plain, encoding="utf-8")
                    final_main_txt = rendered_plain
            new_main_hash = hashlib.sha256(final_main_txt.encode("utf-8")).hexdigest()
            os.replace(cand_tmp, eff_sni_path)
            sni_applied = _reload_sniproxy_unit(
                "sniproxy.service",
                eff_sni_path,
                config_changed=(new_main_hash != applied_main_hash),
                defer_restart=defer_main_sniproxy_restart,
            )
            if sni_applied:
                sni_main_hash_file.write_text(new_main_hash + "\n", encoding="utf-8")

        # 4. Sync server-side Xray (`combain-bypass` 127.0.0.1:14445 + `ru_telemetry_block`) in x-ui.db
        eff_xui_db = xui_db_path if xui_db_path is not None else (
            Path("/etc/x-ui/x-ui.db") if _is_linux_root_runtime() else None
        )
        xray_res: dict[str, Any] = {"updated": False, "reloaded": "skipped"}
        if eff_xui_db is not None and eff_xui_db.is_file():
            xray_res = sync_xray_bypass_routing(
                eff_xui_db,
                wg_domains=wg_domains,
                wg_exception_domains=wg_exceptions,
                active_geo_domains=all_rewritten,
                apply_live=_is_linux_root_runtime(),
            )

        return {
            "wg_active": wg_active,
            "wg_upstream": wg_upstream_target if wg_active else "*:443",
            "wg_domains_count": len(wg_domains),
            "proxy_domains_count": len(proxy_domains),
            "direct_exceptions_count": len(direct_exceptions),
            "adguard_apply": agh_applied_mode,
            "sniproxy_reloaded": sni_applied,
            "xray_sync": xray_res,
        }
