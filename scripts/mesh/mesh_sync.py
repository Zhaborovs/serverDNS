#!/usr/bin/env python3
"""
Combain-Mesh P2P gossip, healthcheck failover, HMAC auth, and local 3x-ui sync hook.

Uses Python 3 stdlib only (`hmac`, `hashlib`, `json`, `sqlite3`, `threading`, `time`, `urllib`).
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from .mesh_db import MeshDB, compute_synth_sni, now_ms


DEFAULT_API_PORT = 22777
DEFAULT_SYNC_INTERVAL_SEC = 15.0
DEFAULT_OFFLINE_THRESHOLD_SEC = 45.0
DEFAULT_MAX_SKEW_SEC = 60
DEFAULT_XUI_DB_PATH = "/etc/x-ui/x-ui.db"
DEFAULT_WG_IFACE = "wg-mesh0"
DEFAULT_WG_CONF_PATH = "/etc/wireguard/wg-mesh0.conf"
MESH_REGISTER_HTTPS_PATH = "/api/v1/client/mesh-register"
MESH_CLIENT_EMAIL_PREFIX = "mesh_"


def _inbound_client_email(username: str, inbound_index: int, inbound_id: int) -> str:
    """
    Build a deterministic per-inbound email for 3x-ui (`client_traffics.email` has a global UNIQUE index
    across all inbounds in 3x-ui, and Xray stats also require unique emails across inbounds).
    """
    base = f"{MESH_CLIENT_EMAIL_PREFIX}{username}"
    return base if inbound_index == 0 else f"{base}_i{inbound_id}"


# ----------------------------------------------------------------------
# HMAC-SHA256 peer authentication with timestamp replay protection
# ----------------------------------------------------------------------


def sign_mesh_request(
    secret: str,
    method: str,
    path: str,
    body: bytes = b"",
    timestamp: int | None = None,
) -> tuple[str, str]:
    """Compute `(X-Mesh-Sig, X-Mesh-Timestamp)` for a peer-to-peer HTTP request."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    ts_str = str(ts)
    prefix = f"{ts_str}.{method.upper()}.{path}.".encode("utf-8")
    digest = hmac.new(
        secret.encode("utf-8"),
        prefix + body,
        hashlib.sha256,
    ).hexdigest()
    return digest, ts_str


def verify_mesh_request(
    secret: str,
    method: str,
    path: str,
    body: bytes,
    signature: str | None,
    timestamp_str: str | None,
    max_skew_sec: int = DEFAULT_MAX_SKEW_SEC,
) -> bool:
    """Validate HMAC-SHA256 signature and timestamp replay window."""
    if not secret or not signature or not timestamp_str:
        return False
    try:
        ts = int(timestamp_str.strip())
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > int(max_skew_sec):
        return False
    expected, _ = sign_mesh_request(secret, method, path, body, timestamp=ts)
    return hmac.compare_digest(expected, signature.strip().lower())


# ----------------------------------------------------------------------
# Local 3x-ui (/etc/x-ui/x-ui.db) client synchronization
# ----------------------------------------------------------------------


def _get_table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row[1] for row in rows}


def sync_local_xui_clients(
    db: MeshDB,
    xui_db_path: str | Path | None = DEFAULT_XUI_DB_PATH,
    callback: Callable[[list[dict[str, Any]]], None] | None = None,
) -> int:
    """
    Sync active, non-expired mesh users' UUIDs into local `/etc/x-ui/x-ui.db` (if present)
    and/or invoke an optional callback.

    Non-mesh clients (whose email does not start with `mesh_`) are preserved untouched.
    Disabled, expired, or deleted mesh users are removed from active Xray inbound client lists
    so they immediately lose VPN access across all nodes.
    """
    active_users = db.get_active_users()
    if callback is not None:
        callback(active_users)

    if not xui_db_path:
        return len(active_users)

    xui_path = Path(xui_db_path)
    if not xui_path.is_file():
        return len(active_users)

    active_by_email: dict[str, dict[str, Any]] = {
        f"{MESH_CLIENT_EMAIL_PREFIX}{u['username']}": u for u in active_users
    }
    ts_now = now_ms()

    conn = sqlite3.connect(str(xui_path), timeout=10.0)
    try:
        with conn:
            inb_cols = _get_table_columns(conn, "inbounds")
            if not inb_cols:
                return len(active_users)

            inbounds = conn.execute(
                "SELECT id, protocol, settings FROM inbounds WHERE protocol = 'vless'"
            ).fetchall()

            inbound_ids: list[int] = []
            expected_ct_rows: list[tuple[int, str, dict[str, Any]]] = []
            for inb_idx, (inb_id_raw, _proto, raw_settings) in enumerate(inbounds):
                inb_id = int(inb_id_raw)
                inbound_ids.append(inb_id)
                try:
                    settings_obj = json.loads(raw_settings or "{}")
                except Exception:
                    settings_obj = {}
                if not isinstance(settings_obj, dict):
                    settings_obj = {}

                existing_clients = settings_obj.get("clients")
                if not isinstance(existing_clients, list):
                    existing_clients = []

                # Preserve non-mesh clients (e.g. default combain admin client)
                preserved: list[dict[str, Any]] = []
                default_flow = ""
                for cl in existing_clients:
                    if not isinstance(cl, dict):
                        continue
                    email = str(cl.get("email") or "")
                    if not email.startswith(MESH_CLIENT_EMAIL_PREFIX):
                        preserved.append(cl)
                        if not default_flow and cl.get("flow"):
                            default_flow = str(cl["flow"])

                # Append all active mesh users with per-inbound unique emails
                for u in active_users:
                    inb_email = _inbound_client_email(str(u["username"]), inb_idx, inb_id)
                    expected_ct_rows.append((inb_id, inb_email, u))
                    preserved.append(
                        {
                            "id": u["uuid"],
                            "flow": default_flow,
                            "email": inb_email,
                            "limitIp": int(u["max_devices"]),
                            "totalGB": 0,
                            "expiryTime": int(u["expires_at"]),
                            "enable": True,
                            "tgId": 0,
                            "subId": u["sub_token"],
                            "reset": 0,
                        }
                    )

                settings_obj["clients"] = preserved
                conn.execute(
                    "UPDATE inbounds SET settings = ? WHERE id = ?",
                    (json.dumps(settings_obj, separators=(",", ":")), inb_id),
                )

            # Sync client_traffics table if present (NOTE: 3x-ui enforces global UNIQUE(email) on client_traffics!)
            ct_cols = _get_table_columns(conn, "client_traffics")
            if ct_cols and inbound_ids:
                # Disable all mesh_ entries first, then enable/upsert active per-inbound ones by `email`
                if "enable" in ct_cols:
                    conn.execute(
                        "UPDATE client_traffics SET enable = 0 WHERE email LIKE ?",
                        (f"{MESH_CLIENT_EMAIL_PREFIX}%",),
                    )
                for inb_id, inb_email, user in expected_ct_rows:
                    row = conn.execute(
                        "SELECT id FROM client_traffics WHERE email = ?",
                        (inb_email,),
                    ).fetchone()
                    if row:
                        upd = {
                            "inbound_id": inb_id,
                            "enable": 1,
                            "expiry_time": int(user["expires_at"]),
                        }
                        upd_f = {k: v for k, v in upd.items() if k in ct_cols}
                        if upd_f:
                            set_sql = ", ".join(f"{k} = ?" for k in upd_f)
                            conn.execute(
                                f"UPDATE client_traffics SET {set_sql} WHERE id = ?",
                                (*upd_f.values(), row[0]),
                            )
                    else:
                        ins = {
                            "inbound_id": inb_id,
                            "enable": 1,
                            "email": inb_email,
                            "up": 0,
                            "down": 0,
                            "expiry_time": int(user["expires_at"]),
                            "total": 0,
                            "reset": 0,
                            "last_online": 0,
                            "all_time": 0,
                        }
                        ins_f = {k: v for k, v in ins.items() if k in ct_cols}
                        cols_sql = ", ".join(ins_f.keys())
                        qs_sql = ", ".join("?" for _ in ins_f)
                        conn.execute(
                            f"INSERT INTO client_traffics ({cols_sql}) VALUES ({qs_sql})",
                            tuple(ins_f.values()),
                        )

            # Sync 3x-ui v3.x relational `clients` + `client_inbounds` tables if present
            cl_cols = _get_table_columns(conn, "clients")
            if cl_cols:
                if "enable" in cl_cols:
                    conn.execute(
                        "UPDATE clients SET enable = 0, updated_at = ? WHERE email LIKE ?",
                        (ts_now, f"{MESH_CLIENT_EMAIL_PREFIX}%"),
                    )
                ci_cols = _get_table_columns(conn, "client_inbounds")
                for email, user in active_by_email.items():
                    row = conn.execute(
                        "SELECT id FROM clients WHERE email = ?", (email,)
                    ).fetchone()
                    if row:
                        client_id = int(row[0])
                        upd = {
                            "sub_id": user["sub_token"],
                            "uuid": user["uuid"],
                            "limit_ip": int(user["max_devices"]),
                            "expiry_time": int(user["expires_at"]),
                            "enable": 1,
                            "updated_at": ts_now,
                        }
                        upd_f = {k: v for k, v in upd.items() if k in cl_cols}
                        if upd_f:
                            set_sql = ", ".join(f"{k} = ?" for k in upd_f)
                            conn.execute(
                                f"UPDATE clients SET {set_sql} WHERE id = ?",
                                (*upd_f.values(), client_id),
                            )
                    else:
                        ins = {
                            "email": email,
                            "sub_id": user["sub_token"],
                            "uuid": user["uuid"],
                            "password": "",
                            "flow": "",
                            "limit_ip": int(user["max_devices"]),
                            "limit_hwid": 0,
                            "total_gb": 0,
                            "expiry_time": int(user["expires_at"]),
                            "enable": 1,
                            "tg_id": 0,
                            "group_name": "mesh",
                            "comment": user.get("note", ""),
                            "reset": 0,
                            "traffic_reset": "never",
                            "traffic_reset_day": 1,
                            "created_at": ts_now,
                            "updated_at": ts_now,
                        }
                        ins_f = {k: v for k, v in ins.items() if k in cl_cols}
                        cols_sql = ", ".join(ins_f.keys())
                        qs_sql = ", ".join("?" for _ in ins_f)
                        cur = conn.execute(
                            f"INSERT INTO clients ({cols_sql}) VALUES ({qs_sql})",
                            tuple(ins_f.values()),
                        )
                        client_id = int(cur.lastrowid)

                    if ci_cols and inbound_ids:
                        for inb_id in inbound_ids:
                            exists = conn.execute(
                                "SELECT 1 FROM client_inbounds WHERE client_id = ? AND inbound_id = ?",
                                (client_id, inb_id),
                            ).fetchone()
                            if not exists:
                                ci_ins = {
                                    "client_id": client_id,
                                    "inbound_id": inb_id,
                                    "flow_override": "",
                                    "created_at": ts_now,
                                }
                                ci_f = {k: v for k, v in ci_ins.items() if k in ci_cols}
                                cols_sql = ", ".join(ci_f.keys())
                                qs_sql = ", ".join("?" for _ in ci_f)
                                conn.execute(
                                    f"INSERT INTO client_inbounds ({cols_sql}) VALUES ({qs_sql})",
                                    tuple(ci_f.values()),
                                )
    finally:
        conn.close()

    return len(active_users)


def _is_valid_mesh_ipv4(raw_ip: str) -> str:
    s = (raw_ip or "").strip().split("/")[0].strip()
    if not s or "://" in s or ":" in s:
        return ""
    try:
        ip_obj = ipaddress.ip_address(s)
        return ip_obj.compressed if ip_obj.version == 4 and not ip_obj.is_loopback else ""
    except ValueError:
        return ""


def reconcile_wireguard_peers(
    db: MeshDB,
    local_node_id: str,
    *,
    wg_iface: str = DEFAULT_WG_IFACE,
    wg_conf_path: str | Path | None = DEFAULT_WG_CONF_PATH,
    run_wg_cmd: bool = True,
) -> int:
    """
    Idempotently register all non-deleted remote cluster nodes' WireGuard public keys
    in `/etc/wireguard/wg-mesh0.conf` and live kernel `wg set wg-mesh0`.
    Eliminates manual `wg_pubkey` copy-paste on existing nodes when a new server joins via invite.
    """
    if not wg_conf_path:
        return 0
    conf_file = Path(wg_conf_path)
    if not conf_file.is_file():
        return 0

    try:
        conf_text = conf_file.read_text(encoding="utf-8")
    except Exception:
        return 0

    peers = [
        n
        for n in db.list_nodes(include_deleted=False)
        if n["node_id"] != local_node_id
    ]
    added_or_synced = 0
    appended_blocks: list[str] = []
    wg_bin = shutil.which("wg") if run_wg_cmd else None
    iface_live = bool(wg_bin and Path(f"/sys/class/net/{wg_iface}").exists())

    for p in peers:
        wg_pub = str(p.get("wg_pubkey") or "").strip()
        mesh_ip = _is_valid_mesh_ipv4(str(p.get("mesh_ip") or ""))
        if not wg_pub or any(ch.isspace() for ch in wg_pub) or not mesh_ip:
            continue

        pub_ip = str(p.get("public_ip") or "").strip()
        if pub_ip in ("127.0.0.1", "::1", "0.0.0.0"):
            pub_ip = ""
        wg_port = int(p.get("wg_port") or 51829)
        endpoint = f"{pub_ip}:{wg_port}" if pub_ip and ":" not in pub_ip else (f"[{pub_ip}]:{wg_port}" if pub_ip else "")

        if wg_pub not in conf_text:
            lines = [
                "",
                "[Peer]",
                f"PublicKey = {wg_pub}",
            ]
            if endpoint:
                lines.append(f"Endpoint = {endpoint}")
            lines.append(f"AllowedIPs = {mesh_ip}/32")
            lines.append("PersistentKeepalive = 25")
            block = "\n".join(lines)
            appended_blocks.append(block)
            conf_text += "\n" + block

        if iface_live and wg_bin:
            cmd = [
                wg_bin,
                "set",
                wg_iface,
                "peer",
                wg_pub,
                "allowed-ips",
                f"{mesh_ip}/32",
                "persistent-keepalive",
                "25",
            ]
            if endpoint:
                cmd.extend(["endpoint", endpoint])
            try:
                subprocess.run(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
            except Exception:
                pass

        added_or_synced += 1

    if appended_blocks:
        try:
            conf_file.write_text(conf_text.rstrip() + "\n", encoding="utf-8")
        except Exception:
            pass

    return added_or_synced


# ----------------------------------------------------------------------
# P2P Gossip & Healthcheck Engine
# ----------------------------------------------------------------------


class MeshSyncEngine:
    """
    Background P2P gossip and healthcheck coordinator.

    - Pulls and pushes LWW deltas with every known peer every `sync_interval_sec` (default 15s).
    - Supports immediate push via `trigger_sync_async()` on local admin writes.
    - Marks peers `offline` if unreachable for longer than `offline_threshold_sec` (default 45s).
    - Syncs active users to local 3x-ui DB whenever user state changes.
    """

    def __init__(
        self,
        db: MeshDB,
        local_node_id: str,
        mesh_secret: str,
        *,
        api_port: int = DEFAULT_API_PORT,
        sync_interval_sec: float = DEFAULT_SYNC_INTERVAL_SEC,
        offline_threshold_sec: float = DEFAULT_OFFLINE_THRESHOLD_SEC,
        request_timeout_sec: float = 5.0,
        xui_db_path: str | Path | None = DEFAULT_XUI_DB_PATH,
        wg_conf_path: str | Path | None = DEFAULT_WG_CONF_PATH,
        state_dir: str | Path | None = None,
        xui_sync_callback: Callable[[list[dict[str, Any]]], None] | None = None,
        peer_url_resolver: Callable[[dict[str, Any]], str] | None = None,
    ) -> None:
        self.db = db
        self.local_node_id = local_node_id
        self.mesh_secret = mesh_secret
        self.api_port = int(api_port)
        self.sync_interval_sec = float(sync_interval_sec)
        self.offline_threshold_sec = float(offline_threshold_sec)
        self.request_timeout_sec = float(request_timeout_sec)
        self.xui_db_path = xui_db_path
        self.wg_conf_path = wg_conf_path
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.xui_sync_callback = xui_sync_callback
        self.peer_url_resolver = peer_url_resolver

        self._stop_event = threading.Event()
        self._wakeup_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._sync_lock = threading.Lock()
        # Track last successful sync timestamp per peer for incremental pull
        self._peer_since_ms: dict[str, int] = {}
        self._last_wg_watchdog_mono: float = 0.0

    def resolve_peer_url(self, peer: dict[str, Any]) -> str:
        """Build base HTTP URL for a peer node over the WireGuard mesh."""
        if self.peer_url_resolver is not None:
            return self.peer_url_resolver(peer).rstrip("/")
        mesh_ip = str(peer.get("mesh_ip") or "").strip()
        if not mesh_ip:
            return ""
        if mesh_ip.startswith("http://") or mesh_ip.startswith("https://"):
            return mesh_ip.rstrip("/")
        if ":" in mesh_ip and not mesh_ip.startswith("["):
            # Host:port already embedded (e.g. 127.0.0.1:22801 in tests)
            return f"http://{mesh_ip}"
        return f"http://{mesh_ip}:{self.api_port}"

    def _signed_request(
        self,
        base_url: str,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body = (
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
            if payload is not None
            else b""
        )
        sig, ts_str = sign_mesh_request(self.mesh_secret, method, path, body)
        headers = {
            "X-Mesh-Sig": sig,
            "X-Mesh-Timestamp": ts_str,
            "X-Mesh-Node-Id": self.local_node_id,
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(
            f"{base_url}{path}",
            data=body if method.upper() != "GET" else None,
            headers=headers,
            method=method.upper(),
        )
        with urllib.request.urlopen(req, timeout=self.request_timeout_sec) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}

    def check_peer_health(self, peer: dict[str, Any]) -> bool:
        """Probe `GET /mesh/health` on a single peer and update its status/last_seen."""
        peer_id = str(peer["node_id"])
        base_url = self.resolve_peer_url(peer)
        if not base_url:
            return False
        try:
            res = self._signed_request(base_url, "GET", "/mesh/health")
            if res.get("ok"):
                self.db.mark_node_status(peer_id, "online", last_seen=now_ms())
                return True
        except Exception:
            pass
        self._handle_peer_unreachable(peer)
        return False

    def _handle_peer_unreachable(self, peer: dict[str, Any]) -> None:
        peer_id = str(peer["node_id"])
        fresh = self.db.get_node(peer_id) or peer
        last_seen = int(fresh.get("last_seen") or 0)
        elapsed_ms = now_ms() - last_seen
        if elapsed_ms >= int(self.offline_threshold_sec * 1000):
            self.db.mark_node_status(peer_id, "offline")

    def sync_with_peer(self, peer: dict[str, Any]) -> dict[str, Any] | None:
        """Push full/incremental delta to `peer` and merge the delta it returns."""
        peer_id = str(peer["node_id"])
        base_url = self.resolve_peer_url(peer)
        if not base_url:
            return None

        since_ms = self._peer_since_ms.get(peer_id, 0)
        # Always push full delta on first sync or incremental if known;
        # full LWW export is tiny for 50-100 devices (<20KB), so sending since_ms=0 guarantees convergence.
        local_delta = self.db.export_delta(since_ms=0)
        req_body = {
            "sender_node_id": self.local_node_id,
            "since_ms": since_ms,
            "delta": local_delta,
        }
        try:
            resp = self._signed_request(base_url, "POST", "/mesh/sync", req_body)
            remote_delta = resp.get("delta") or {}
            stats = self.db.merge_delta(remote_delta)
            self.db.mark_node_status(peer_id, "online", last_seen=now_ms())
            if resp.get("server_time"):
                self._peer_since_ms[peer_id] = int(resp["server_time"])
            if stats.get("nodes_applied", 0) > 0:
                reconcile_wireguard_peers(self.db, self.local_node_id, wg_conf_path=self.wg_conf_path)
            if stats.get("users_applied", 0) > 0:
                self._safe_sync_xui()
            if (
                stats.get("dns_rule_groups_applied", 0) > 0
                or stats.get("dns_node_modes_applied", 0) > 0
            ):
                self._reconcile_local_dns_if_configured()
            return stats
        except Exception:
            # Fallback: if wg-mesh0 handshake isn't up yet (e.g. fresh invite join where old node
            # does not have our WG pubkey yet), register bi-directionally over HTTPS :443 using MESH_SECRET HMAC!
            https_stats = self._bootstrap_register_over_https(peer, local_delta)
            if https_stats is not None:
                return https_stats
            self._handle_peer_unreachable(peer)
            return None

    def _bootstrap_register_over_https(
        self,
        peer: dict[str, Any],
        local_delta: dict[str, Any],
    ) -> dict[str, Any] | None:
        """
        Send HMAC-SHA256 authenticated `POST /api/v1/client/mesh-register` over external HTTPS :443
        (via `base_domain` or bare-IP `SynthSni`) so the remote peer automatically registers our
        `wg_pubkey` into its `wg-mesh0` and returns its full cluster delta.
        """
        if self.peer_url_resolver is not None or not self.mesh_secret:
            return None

        peer_id = str(peer.get("node_id") or "")
        base_dom = str(peer.get("base_domain") or "").strip().lower()
        pub_ip = str(peer.get("public_ip") or "").strip()

        targets: list[tuple[str, int, str]] = []
        if base_dom and "." in base_dom and "://" not in base_dom:
            targets.append((base_dom, 443, base_dom))
        if pub_ip and pub_ip not in ("127.0.0.1", "::1", "0.0.0.0"):
            try:
                ip_obj = ipaddress.ip_address(pub_ip)
                if not ip_obj.is_loopback and not ip_obj.is_private:
                    targets.append((ip_obj.compressed, 443, compute_synth_sni(ip_obj.compressed)))
            except ValueError:
                pass

        if not targets:
            return None

        req_payload = {
            "sender_node_id": self.local_node_id,
            "since_ms": 0,
            "delta": local_delta,
        }
        body = json.dumps(req_payload, separators=(",", ":")).encode("utf-8")
        sig, ts_str = sign_mesh_request(self.mesh_secret, "POST", MESH_REGISTER_HTTPS_PATH, body)
        headers = {
            "Host": "",
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "X-Mesh-Sig": sig,
            "X-Mesh-Timestamp": ts_str,
            "X-Mesh-Node-Id": self.local_node_id,
            "Connection": "close",
        }

        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        for connect_host, port, sni_host in targets:
            sock: socket.socket | None = None
            tls_sock: ssl.SSLSocket | None = None
            try:
                raw_sock = socket.create_connection((connect_host, port), timeout=self.request_timeout_sec)
                sock = raw_sock
                tls_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=sni_host)
                sock = None  # owned by tls_sock now

                req_headers = dict(headers)
                req_headers["Host"] = sni_host

                conn = http.client.HTTPConnection(sni_host, port, timeout=self.request_timeout_sec)
                conn.sock = tls_sock
                conn.request("POST", MESH_REGISTER_HTTPS_PATH, body=body, headers=req_headers)
                http_resp = conn.getresponse()
                resp_bytes = http_resp.read(4 * 1024 * 1024)
                status_code = http_resp.status
                resp_sig = http_resp.getheader("X-Mesh-Sig")
                resp_ts = http_resp.getheader("X-Mesh-Timestamp")
                conn.close()
                tls_sock = None

                if status_code != 200:
                    continue

                # Mandatory cryptographic verification that the responder possesses MESH_SECRET!
                if not verify_mesh_request(
                    self.mesh_secret,
                    "RESP",
                    MESH_REGISTER_HTTPS_PATH,
                    resp_bytes,
                    resp_sig,
                    resp_ts,
                ):
                    continue

                resp_obj = json.loads(resp_bytes.decode("utf-8") or "{}")
                remote_delta = resp_obj.get("delta") or {}
                stats = self.db.merge_delta(remote_delta)
                if peer_id:
                    self.db.mark_node_status(peer_id, "online", last_seen=now_ms())
                if resp_obj.get("server_time") and peer_id:
                    self._peer_since_ms[peer_id] = int(resp_obj["server_time"])

                reconcile_wireguard_peers(self.db, self.local_node_id, wg_conf_path=self.wg_conf_path)
                if stats.get("users_applied", 0) > 0:
                    self._safe_sync_xui()
                return stats
            except Exception:
                pass
            finally:
                if tls_sock is not None:
                    try:
                        tls_sock.close()
                    except Exception:
                        pass
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass

        return None

    def _safe_sync_xui(self) -> int:
        try:
            return self.sync_xui()
        except Exception:
            return 0

    def sync_all_peers(self) -> dict[str, bool]:
        """Run one gossip + healthcheck pass against every known peer."""
        results: dict[str, bool] = {}
        with self._sync_lock:
            # Keep local node fresh as online
            if self.local_node_id:
                self.db.mark_node_status(self.local_node_id, "online", last_seen=now_ms())

            peers = [
                n
                for n in self.db.list_nodes(include_deleted=False)
                if n["node_id"] != self.local_node_id and n.get("mesh_ip")
            ]
            for peer in peers:
                stats = self.sync_with_peer(peer)
                results[peer["node_id"]] = stats is not None

            self._update_cascade_state()
        return results

    def _update_cascade_state(self) -> None:
        """Persist active local role & healthy exit failover target next to mesh.db."""
        if not self.local_node_id:
            return
        local_node = self.db.get_node(self.local_node_id)
        if not local_node:
            return
        try:
            target_exit = (
                self.db.select_cascade_exit(local_node_id=self.local_node_id)
                if local_node.get("role") == "ru_relay"
                else None
            )
            state_out = {
                "local_node_id": self.local_node_id,
                "local_role": local_node.get("role"),
                "updated_at": now_ms(),
                "cascade_exit": {
                    "node_id": target_exit["node_id"],
                    "name": target_exit["name"],
                    "mesh_ip": target_exit["mesh_ip"],
                    "base_domain": target_exit["base_domain"],
                }
                if target_exit
                else None,
            }
            out_path = self.db.db_path.parent / "mesh_cascade_target.json"
            out_path.write_text(json.dumps(state_out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        except Exception:
            pass

    def sync_xui(self) -> int:
        """Sync active mesh users into local 3x-ui DB / callback."""
        return sync_local_xui_clients(
            self.db,
            xui_db_path=self.xui_db_path,
            callback=self.xui_sync_callback,
        )

    def trigger_sync_async(self) -> None:
        """Wake the background loop immediately (or run a one-shot push thread if daemon not started)."""
        if self._stop_event.is_set():
            return
        if self._thread is not None and self._thread.is_alive():
            self._wakeup_event.set()
        else:
            def _safe_one_shot() -> None:
                try:
                    if not self._stop_event.is_set():
                        self.sync_all_peers()
                except Exception:
                    pass

            t = threading.Thread(target=_safe_one_shot, daemon=True)
            t.start()

    def _reconcile_local_dns_if_configured(self) -> None:
        if self.state_dir is None:
            return
        try:
            from ..py_helpers.warp_manager import reconcile_local_dns_routing

            xui_p = Path(self.xui_db_path) if self.xui_db_path else None
            reconcile_local_dns_routing(
                self.db,
                self.state_dir,
                local_node_id=self.local_node_id,
                xui_db_path=xui_p if (xui_p and xui_p.is_file()) else None,
            )
        except Exception:
            pass

    def _run_wg_watchdog_if_due(self) -> None:
        """Every 45s run 3-Tier Bypass healthcheck (Primary -> Cluster Peer -> Direct Fail-Open + Anti-Flap Switchback)."""
        if self.state_dir is None:
            return
        now_mono = time.monotonic()
        if now_mono - self._last_wg_watchdog_mono < 45.0:
            return
        self._last_wg_watchdog_mono = now_mono
        try:
            from ..py_helpers.warp_manager import check_wg_tunnel_health, reconcile_local_dns_routing

            ln = self.db.get_node(self.local_node_id) if self.local_node_id else None
            role = str((ln or {}).get("role") or "exit")
            node_cc = str((ln or {}).get("country_code") or "")
            wg_st, transitioned = check_wg_tunnel_health(
                self.state_dir,
                role=role,
                node_country=node_cc,
                db=self.db,
                local_node_id=self.local_node_id,
                explicit_manual_check=False,
            )
            if self.local_node_id:
                self.db.update_node_wg_telemetry(
                    self.local_node_id,
                    wg_mode=wg_st["mode"],
                    wg_status=wg_st["status"],
                    wg_exit_ip=wg_st["exit_ip"],
                    wg_exit_country=wg_st["exit_country"],
                )
            if transitioned:
                xui_p = Path(self.xui_db_path) if self.xui_db_path else None
                reconcile_local_dns_routing(
                    self.db,
                    self.state_dir,
                    local_node_id=self.local_node_id,
                    xui_db_path=xui_p if (xui_p and xui_p.is_file()) else None,
                )
        except Exception:
            pass

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._run_wg_watchdog_if_due()
                self.sync_all_peers()
            except Exception:
                pass
            self._wakeup_event.wait(timeout=self.sync_interval_sec)
            self._wakeup_event.clear()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._wakeup_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="combain-mesh-sync", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        self._wakeup_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
