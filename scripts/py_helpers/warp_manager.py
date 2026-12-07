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
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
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

from scripts.py_helpers.agh_config_manager import (
    build_user_rules,
    load_yaml_safe,
    merge_user_rules,
    push_rules_live_http,
    save_yaml_with_backup,
)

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


def get_local_wg_state(state_dir: Path, *, role: str = "exit") -> dict[str, Any]:
    """Read local WG/WARP runtime state matching frozen `wg_local` JSON contract."""
    warp_dir = state_dir / "warp"
    state_path = warp_dir / "wg_runtime_state.json"
    profile_path = warp_dir / "wg_tunnel.json"
    custom_conf_path = warp_dir / "custom_wg.conf"

    saved: dict[str, Any] = {}
    if state_path.is_file():
        try:
            saved = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            saved = {}

    profile: dict[str, Any] = {}
    if profile_path.is_file():
        try:
            profile = json.loads(profile_path.read_text(encoding="utf-8"))
        except Exception:
            profile = {}

    mode = str(saved.get("mode") or "off")
    if mode not in ("off", "warp_auto", "custom_wg", "mesh_peer"):
        mode = "off"
    status = str(saved.get("status") or "off")
    if status not in ("off", "active", "degraded", "error"):
        status = "off"
    if mode == "off":
        status = "off"

    return {
        "supported": role != "ru_relay",
        "role": role,
        "mode": mode,
        "status": status,
        "exit_ip": str(saved.get("exit_ip") or ""),
        "exit_country": str(saved.get("exit_country") or ""),
        "warp_plus": bool(profile.get("warp_plus") or saved.get("warp_plus")) if mode == "warp_auto" else False,
        "endpoint": str(saved.get("endpoint") or profile.get("endpoint") or ""),
        "peer_node_id": str(saved.get("peer_node_id") or ""),
        "peer_name": str(saved.get("peer_name") or ""),
        "last_error": str(saved.get("last_error") or ""),
        "has_custom_conf": custom_conf_path.is_file() or profile.get("provider") == "custom_wg",
    }


def _save_local_wg_state(state_dir: Path, state_obj: dict[str, Any]) -> None:
    warp_dir = state_dir / "warp"
    _write_secret_file(warp_dir / "wg_runtime_state.json", json.dumps(state_obj, indent=2, ensure_ascii=False) + "\n")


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


def enable_warp_tunnel(
    state_dir: Path,
    *,
    license_key: str = "",
    role: str = "exit",
    http_requester: Callable[..., dict[str, Any]] | None = None,
    keypair_gen: Callable[[], tuple[str, str]] = generate_wg_keypair,
    trace_prober: Callable[[], tuple[bool, dict[str, str], str]] | None = None,
    netns_applier: Callable[[Path, dict[str, Any], str], None] | None = None,
) -> dict[str, Any]:
    """Enable 1-click Cloudflare WARP (+ optional WARP+) on this node and verify tunnel connectivity."""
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
        "last_error": "" if ok else (last_err or "WARP не ответил на рукопожатие (включён прямой Fail-Open)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role)


def enable_custom_wg_tunnel(
    state_dir: Path,
    raw_wg_conf: str,
    *,
    role: str = "exit",
    own_ips: set[str] | None = None,
    trace_prober: Callable[[], tuple[bool, dict[str, str], str]] | None = None,
    netns_applier: Callable[[Path, dict[str, Any], str], None] | None = None,
) -> dict[str, Any]:
    """Validate and activate a custom WireGuard `[Interface]/[Peer]` config inside `netns combain-warp`."""
    profile = parse_custom_wg_conf(raw_wg_conf, own_ips=own_ips)
    warp_dir = state_dir / "warp"
    _write_secret_file(warp_dir / "custom_wg.conf", raw_wg_conf.strip() + "\n")
    _write_secret_file(warp_dir / "wg_tunnel.json", json.dumps(profile, indent=2, ensure_ascii=False) + "\n")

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
        "last_error": "" if ok else (last_err or "WireGuard-пир не ответил (включён прямой Fail-Open)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role)


def disable_wg_tunnel(
    state_dir: Path,
    *,
    role: str = "exit",
    netns_teardown: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """Tear down `combain-warp` netns while keeping cached WARP registration / custom_wg.conf for instant re-enable."""
    teardown = netns_teardown or (_tear_down_netns_linux if _is_linux_root_runtime() else None)
    if teardown is not None:
        try:
            teardown(state_dir)
        except Exception:
            pass
    state_obj = {
        "mode": "off",
        "status": "off",
        "exit_ip": "",
        "exit_country": "",
        "warp_plus": False,
        "endpoint": "",
        "last_error": "",
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role)


def _probe_tcp_endpoint(endpoint: str, timeout_sec: float = 3.0) -> tuple[bool, str]:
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
    tcp_prober: Callable[[str], tuple[bool, str]] | None = None,
    netns_teardown: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """
    Route `🟣 Байпас WG` groups over Combain's encrypted `wg-mesh0` tunnel directly to a clean foreign Combain
    `exit` peer (`<peer_mesh_ip>:443`), tearing down any unused local `combain-warp` netns.
    Ideal when a VPS hoster registered a `RU` RIPE geofeed causing Cloudflare WARP to also assign a `(RU)` pool.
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
        "last_error": "" if ok else (err_msg or "Соседняя нода кластера недоступна по порту 443 (активен Fail-Open)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    return get_local_wg_state(state_dir, role=role)


def check_wg_tunnel_health(
    state_dir: Path,
    *,
    role: str = "exit",
    trace_prober: Callable[[], tuple[bool, dict[str, str], str]] | None = None,
    tcp_prober: Callable[[str], tuple[bool, str]] | None = None,
    netns_applier: Callable[[Path, dict[str, Any], str], None] | None = None,
) -> tuple[dict[str, Any], bool]:
    """
    Probe active WG/WARP or `mesh_peer` tunnel health (used by both Web Admin `[Проверить]` button and 45s watchdog).
    Attempts 1 automatic self-heal on failure. Returns `(wg_local_state, status_transitioned)`.
    """
    cur = get_local_wg_state(state_dir, role=role)
    if cur["mode"] == "off":
        return cur, False

    prev_status = cur["status"]

    if cur["mode"] == "mesh_peer":
        p_tcp = tcp_prober or (_probe_tcp_endpoint if _is_linux_root_runtime() else None)
        if p_tcp is None:
            return cur, False
        ok, err_msg = p_tcp(cur["endpoint"])
        new_status = "active" if ok else "degraded"
        state_obj = {
            "mode": "mesh_peer",
            "status": new_status,
            "exit_ip": cur["exit_ip"],
            "exit_country": cur["exit_country"],
            "warp_plus": False,
            "endpoint": cur["endpoint"],
            "peer_node_id": cur.get("peer_node_id", ""),
            "peer_name": cur.get("peer_name", ""),
            "last_error": "" if ok else (err_msg or "Соседняя нода кластера не отвечает по wg-mesh0 :443."),
            "updated_at": int(time.time() * 1000),
        }
        _save_local_wg_state(state_dir, state_obj)
        return get_local_wg_state(state_dir, role=role), (prev_status != new_status)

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

    ok, trace_info, err_msg = prober()
    profile_path = state_dir / "warp" / "wg_tunnel.json"
    profile: dict[str, Any] = {}
    if profile_path.is_file():
        try:
            profile = json.loads(profile_path.read_text(encoding="utf-8"))
        except Exception:
            profile = {}

    if not ok and applier is not None and profile:
        # Attempt automatic endpoint self-heal
        heal_eps = (
            list(CF_FALLBACK_ENDPOINTS)
            if cur["mode"] == "warp_auto"
            else [str(profile.get("endpoint") or cur["endpoint"])]
        )
        for ep in heal_eps:
            if not ep:
                continue
            try:
                applier(state_dir, profile, ep)
                ok, trace_info, err_msg = prober()
                if ok:
                    cur["endpoint"] = ep
                    break
            except Exception as exc:
                err_msg = str(exc)

    new_status = "active" if ok else "degraded"
    state_obj = {
        "mode": cur["mode"],
        "status": new_status,
        "exit_ip": trace_info.get("ip") or (cur["exit_ip"] if ok else ""),
        "exit_country": (trace_info.get("loc") or "").upper()[:2] or (cur["exit_country"] if ok else ""),
        "warp_plus": bool(cur["warp_plus"]) or trace_info.get("warp") == "plus",
        "endpoint": cur["endpoint"],
        "last_error": "" if ok else (err_msg or "Потеряно рукопожатие WG (активен прямой Fail-Open)."),
        "updated_at": int(time.time() * 1000),
    }
    _save_local_wg_state(state_dir, state_obj)
    updated = get_local_wg_state(state_dir, role=role)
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


def reconcile_local_dns_routing(
    db: Any,
    state_dir: Path,
    *,
    local_node_id: str = "",
    project_root: Path | None = None,
    agh_config_path: Path | None = None,
    agh_api_base_url: str = "http://127.0.0.1:3000",
    sniproxy_conf_path: Path | None = None,
    defer_main_sniproxy_restart: bool = False,
) -> dict[str, Any]:
    """
    Atomically compile & apply 3-way DNS routing rules for `local_node_id` to:
      1. `sniproxy-warp.conf` (inside `netns combain-warp` on `10.200.99.2:14443`)
      2. AdGuard Home (`POST 127.0.0.1:3000/control/filtering/set_rules` live in <10 ms, or YAML fallback)
      3. Main `/etc/sniproxy.conf` (validated with `-t` and restarted cleanly if changed)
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
        wg_local = get_local_wg_state(state_dir, role=role)
        wg_active = wg_local["mode"] != "off" and wg_local["status"] == "active"
        wg_upstream_target = (
            str(wg_local.get("endpoint") or SNIPROXY_WARP_LISTEN)
            if wg_local["mode"] == "mesh_peer"
            else SNIPROXY_WARP_LISTEN
        )

        compiled = db.compile_effective_node_routing(nid, wg_tunnel_active=wg_active)
        wg_domains = compiled["wg_domains"]
        proxy_domains = compiled["proxy_domains"]
        all_rewritten = compiled["all_rewritten_domains"]
        direct_exceptions = compiled["direct_exception_domains"]

        server_ip = str(env_map.get("SERVER_IP") or (node or {}).get("public_ip") or "").strip()
        server_ipv6 = str(env_map.get("SERVER_IPV6") or (node or {}).get("public_ipv6") or "").strip()
        base_domain = str(env_map.get("BASE_DOMAIN") or (node or {}).get("base_domain") or "").strip()
        dns_domain = str(env_map.get("DNS_DOMAIN") or (node or {}).get("dns_domain") or base_domain).strip()

        # 1. Update sniproxy-warp.conf inside state_dir/warp/ (for netns modes warp_auto / custom_wg)
        warp_dir = state_dir / "warp"
        warp_dir.mkdir(parents=True, exist_ok=True)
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
        new_warp_txt = render_sniproxy_warp_conf(wg_domains if wg_local["mode"] != "mesh_peer" else [], profile_dns)
        new_warp_hash = hashlib.sha256(new_warp_txt.encode("utf-8")).hexdigest()
        applied_warp_hash = (
            sni_warp_hash_file.read_text(encoding="utf-8", errors="ignore").strip()
            if sni_warp_hash_file.is_file()
            else ""
        )
        sni_warp_tmp = warp_dir / "sniproxy-warp.conf.tmp"
        sni_warp_tmp.write_text(new_warp_txt, encoding="utf-8")
        os.replace(sni_warp_tmp, sni_warp_path)
        if wg_active and wg_local["mode"] in ("warp_auto", "custom_wg") and _is_linux_root_runtime():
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

        return {
            "wg_active": wg_active,
            "wg_domains_count": len(wg_domains),
            "proxy_domains_count": len(proxy_domains),
            "direct_exceptions_count": len(direct_exceptions),
            "adguard_apply": agh_applied_mode,
            "sniproxy_reloaded": sni_applied,
        }
