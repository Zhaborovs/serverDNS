#!/usr/bin/env python3
"""Comprehensive unit and integration tests for Combain-Mesh P2P control plane."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.mesh import combain_mesh
from scripts.mesh.api_server import MeshAPIServer
from scripts.mesh.mesh_db import MeshDB, now_ms
from scripts.mesh.mesh_sync import (
    MeshSyncEngine,
    sign_mesh_request,
    sync_local_xui_clients,
)


TEST_SECRET = "test-combain-mesh-secret-32bytes!"
SAMPLE_VLESS_PUB = "AAAAAAAAAAAAAAAAAAAAAA"


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


class _MeshNodeHarness:
    """Helper wrapping a temp SQLite MeshDB + real local MeshAPIServer + MeshSyncEngine."""

    def __init__(
        self,
        tmpdir: Path,
        *,
        node_id: str,
        name: str,
        role: str,
        public_ip: str,
        base_domain: str,
        dns_domain: str = "",
        xhttp_path: str = "xhttp-mesh",
        ws_path: str = "ws-mesh",
        vless_pub_key: str = SAMPLE_VLESS_PUB,
        offline_threshold_sec: float = 45.0,
        port: int = 0,
    ) -> None:
        self.node_id = node_id
        self.db_path = tmpdir / f"{node_id}.db"
        self.db = MeshDB(self.db_path)
        self.db.set_meta("local_node_id", node_id)
        self.db.set_meta("mesh_secret", TEST_SECRET)
        self.engine = MeshSyncEngine(
            self.db,
            node_id,
            TEST_SECRET,
            offline_threshold_sec=offline_threshold_sec,
            xui_db_path=None,
        )
        self.server = MeshAPIServer(
            self.db,
            node_id,
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=port,
            sync_engine=self.engine,
        )
        self.server.start()
        self.port = self.server.actual_port
        self.mesh_ip = f"127.0.0.1:{self.port}"
        self.base_url = f"http://{self.mesh_ip}"
        self.node_record = self.db.upsert_node(
            node_id=node_id,
            name=name,
            role=role,
            public_ip=public_ip,
            mesh_ip=self.mesh_ip,
            base_domain=base_domain,
            dns_domain=dns_domain or base_domain,
            xhttp_path=xhttp_path,
            ws_path=ws_path,
            vless_pub_key=vless_pub_key,
            awg_port=51820,
            status="online",
            last_seen=now_ms(),
        )

    def add_peer(self, other: "_MeshNodeHarness") -> None:
        self.db.merge_delta({"nodes": [other.node_record], "users": [], "user_devices": []})

    def stop_server(self) -> None:
        self.server.stop()

    def restart_server(self) -> None:
        self.server = MeshAPIServer(
            self.db,
            self.node_id,
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=self.port,
            sync_engine=self.engine,
        )
        self.server.start()

    def close(self) -> None:
        self.engine.stop()
        self.server.stop()
        self.db.close()


class TestCombainMesh(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self._tmp.name)
        self._harnesses: list[_MeshNodeHarness] = []

    def tearDown(self) -> None:
        for h in self._harnesses:
            h.close()
        self._tmp.cleanup()

    def _spawn_node(self, **kwargs) -> _MeshNodeHarness:
        h = _MeshNodeHarness(self.tmpdir, **kwargs)
        self._harnesses.append(h)
        return h

    # ------------------------------------------------------------------
    # 1. 3-Node P2P LWW Merge & Tombstone Propagation + HMAC Auth
    # ------------------------------------------------------------------

    def test_three_node_lww_merge_and_tombstone_propagation(self) -> None:
        n1 = self._spawn_node(
            node_id="ru-relay-1",
            name="RU-Relay",
            role="ru_relay",
            public_ip="185.10.10.1",
            base_domain="ru.example.net",
        )
        n2 = self._spawn_node(
            node_id="exit-nl-1",
            name="NL-Exit",
            role="exit",
            public_ip="45.20.20.2",
            base_domain="nl.example.net",
        )
        n3 = self._spawn_node(
            node_id="exit-de-1",
            name="DE-Exit",
            role="exit",
            public_ip="95.30.30.3",
            base_domain="de.example.net",
        )

        # Ring/mesh peer discovery: n1 <-> n2 <-> n3
        n1.add_peer(n2)
        n2.add_peer(n3)

        alice = n1.db.create_user(username="alice", max_devices=3, note="family")
        bob = n2.db.create_user(username="bob", max_devices=2, note="friend")

        # Gossip round 1 & 2 across 3 nodes
        n1.engine.sync_all_peers()
        n2.engine.sync_all_peers()
        n3.engine.sync_all_peers()
        n1.engine.sync_all_peers()

        for node in (n1, n2, n3):
            self.assertEqual(len(node.db.list_nodes()), 3)
            self.assertIsNotNone(node.db.get_user_by_username("alice"))
            self.assertIsNotNone(node.db.get_user_by_username("bob"))

        # Concurrent updates on different nodes:
        # - Node 3 updates alice.max_devices -> 5 with newer timestamp
        # - Node 1 deletes bob (tombstone)
        time.sleep(0.01)
        n3.db.update_user("alice", max_devices=5, note="upgraded-on-de")
        n1.db.delete_user("bob")

        # Propagate via gossip
        n3.engine.sync_all_peers()
        n1.engine.sync_all_peers()
        n2.engine.sync_all_peers()

        for node in (n1, n2, n3):
            a = node.db.get_user_by_username("alice")
            b = node.db.get_user_by_username("bob")
            self.assertIsNotNone(a)
            self.assertEqual(a["max_devices"], 5)
            self.assertEqual(a["note"], "upgraded-on-de")
            self.assertIsNotNone(b)
            self.assertEqual(b["deleted"], 1)
            self.assertIsNone(node.db.get_user_by_token(bob["sub_token"]))

        # Idempotency check: re-merging same delta applies 0 changes
        delta_from_n1 = n1.db.export_delta(since_ms=0)
        stats = n3.db.merge_delta(delta_from_n1)
        self.assertEqual(
            stats,
            {
                "nodes_applied": 0,
                "users_applied": 0,
                "devices_applied": 0,
                "external_dns_applied": 0,
                "cluster_settings_applied": 0,
                "dns_rule_groups_applied": 0,
                "dns_node_modes_applied": 0,
            },
        )

    def test_hmac_auth_and_replay_protection(self) -> None:
        n1 = self._spawn_node(
            node_id="exit-nl-auth",
            name="NL-Auth",
            role="exit",
            public_ip="45.20.20.2",
            base_domain="nl.example.net",
        )
        # Missing signature -> 401
        code, _, _ = _http_request(f"{n1.base_url}/mesh/health")
        self.assertEqual(code, 401)

        # Invalid signature -> 401
        code, _, _ = _http_request(
            f"{n1.base_url}/mesh/health",
            headers={"X-Mesh-Sig": "deadbeef", "X-Mesh-Timestamp": str(int(time.time()))},
        )
        self.assertEqual(code, 401)

        # Expired timestamp (replay protection) -> 401
        old_ts = int(time.time()) - 120
        old_sig, old_ts_str = sign_mesh_request(TEST_SECRET, "GET", "/mesh/health", b"", old_ts)
        code, _, _ = _http_request(
            f"{n1.base_url}/mesh/health",
            headers={"X-Mesh-Sig": old_sig, "X-Mesh-Timestamp": old_ts_str},
        )
        self.assertEqual(code, 401)

        # Valid signature -> 200
        sig, ts_str = sign_mesh_request(TEST_SECRET, "GET", "/mesh/health", b"")
        code, _, raw = _http_request(
            f"{n1.base_url}/mesh/health",
            headers={"X-Mesh-Sig": sig, "X-Mesh-Timestamp": ts_str},
        )
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(raw)["ok"])

    # ------------------------------------------------------------------
    # 2. Healthcheck Failover & Multi-Node Subscription Generation
    # ------------------------------------------------------------------

    def test_healthcheck_failover_excludes_offline_node(self) -> None:
        n1 = self._spawn_node(
            node_id="exit-nl-1",
            name="NL-Exit",
            role="exit",
            public_ip="45.20.20.2",
            base_domain="nl.example.net",
            offline_threshold_sec=1.0,
        )
        n2 = self._spawn_node(
            node_id="exit-de-1",
            name="DE-Exit",
            role="exit",
            public_ip="95.30.30.3",
            base_domain="de.example.net",
            offline_threshold_sec=1.0,
        )
        n1.add_peer(n2)
        user = n1.db.create_user(username="ivan", max_devices=3)
        n1.engine.sync_all_peers()

        # Both nodes healthy -> /u-json/<token> has 4 profiles (XHTTP + WS per node)
        code, _, raw = _http_request(f"{n1.base_url}/u-json/{user['sub_token']}")
        self.assertEqual(code, 200)
        docs = json.loads(raw)
        self.assertEqual(len(docs), 4)
        remarks = [d["remarks"] for d in docs]
        self.assertTrue(any("nl.example.net" in r and "XHTTP" in r for r in remarks))
        self.assertTrue(any("nl.example.net" in r and "WS" in r for r in remarks))
        self.assertTrue(any("de.example.net" in r and "XHTTP" in r for r in remarks))
        self.assertTrue(any("de.example.net" in r and "WS" in r for r in remarks))

        # Validate anti-TSPU + VLESS Encryption + RU bypass routing inside generated Xray JSON
        xhttp_doc = next(d for d in docs if "XHTTP" in d["remarks"])
        proxy_ob = xhttp_doc["outbounds"][0]
        self.assertEqual(
            proxy_ob["settings"]["vnext"][0]["users"][0]["encryption"],
            f"mlkem768x25519plus.random.0rtt.{SAMPLE_VLESS_PUB}",
        )
        stream = proxy_ob["streamSettings"]
        self.assertEqual(stream["xhttpSettings"]["xmux"]["maxConcurrency"], "4-8")
        self.assertEqual(stream["finalmask"]["tcp"][0]["settings"]["packets"], "1-1")
        self.assertEqual(stream["finalmask"]["tcp"][0]["settings"]["length"], "10-25")

        rules = xhttp_doc["routing"]["rules"]
        self.assertEqual(rules[0], {"type": "field", "network": "udp", "port": "443", "outboundTag": "block"})
        direct_domains = []
        for r in rules:
            if r.get("outboundTag") == "direct" and "domain" in r:
                direct_domains.extend(r["domain"])
        self.assertIn("domain:gosuslugi.ru", direct_domains)
        self.assertIn("domain:max.ru", direct_domains)
        self.assertIn("domain:sberbank.ru", direct_domains)
        self.assertIn("domain:tbank.ru", direct_domains)

        # Also validate /u/<token> Base64 output
        code_b64, _, raw_b64 = _http_request(f"{n1.base_url}/u/{user['sub_token']}")
        self.assertEqual(code_b64, 200)
        uris = base64.b64decode(raw_b64).decode("utf-8").splitlines()
        self.assertEqual(len(uris), 4)
        self.assertTrue(all(u.startswith("vless://") for u in uris))

        # Simulate DE-Exit failure (> offline_threshold_sec unreachable)
        n2.stop_server()
        n1.db.mark_node_status(n2.node_id, "online", last_seen=now_ms() - 5000)
        n1.engine.sync_all_peers()

        n2_state = n1.db.get_node(n2.node_id)
        self.assertIsNotNone(n2_state)
        self.assertEqual(n2_state["status"], "offline")

        # Offline node MUST be excluded from /u-json/<token> and /api/v1/client/bootstrap
        code, _, raw = _http_request(f"{n1.base_url}/u-json/{user['sub_token']}")
        self.assertEqual(code, 200)
        docs_after = json.loads(raw)
        self.assertEqual(len(docs_after), 2)
        self.assertTrue(all("de.example.net" not in d["remarks"] for d in docs_after))
        self.assertTrue(all("nl.example.net" in d["remarks"] for d in docs_after))

        # Recovery: restart DE-Exit -> healthcheck restores it to online
        n2.restart_server()
        n1.engine.sync_all_peers()
        self.assertEqual(n1.db.get_node(n2.node_id)["status"], "online")
        code, _, raw = _http_request(f"{n1.base_url}/u-json/{user['sub_token']}")
        self.assertEqual(code, 200)
        self.assertEqual(len(json.loads(raw)), 4)

    # ------------------------------------------------------------------
    # 3. HWID max_devices, expires_at, enabled & Bootstrap Schema
    # ------------------------------------------------------------------

    def test_hwid_max_devices_and_expiration_and_bootstrap_schema(self) -> None:
        n1 = self._spawn_node(
            node_id="exit-nl-boot",
            name="NL-Boot",
            role="exit",
            public_ip="45.20.20.2",
            base_domain="nl.example.net",
            dns_domain="dns.nl.example.net",
        )
        user = n1.db.create_user(username="maria", max_devices=3, days=30)
        tok = user["sub_token"]

        # Register 3 distinct devices -> all 200 OK
        for idx in (1, 2, 3):
            code, _, raw = _http_request(
                f"{n1.base_url}/api/v1/client/bootstrap",
                headers={"X-Sub-Token": tok, "X-HWID": f"device-{idx}"},
            )
            self.assertEqual(code, 200)
            body = json.loads(raw)
            # Validate full bootstrap response schema
            self.assertIn("account", body)
            self.assertEqual(body["account"]["username"], "maria")
            self.assertEqual(body["account"]["max_devices"], 3)
            self.assertEqual(body["account"]["used_devices"], idx)
            self.assertGreater(body["account"]["expires_at"], now_ms())
            self.assertEqual(body["mirrors"], ["https://nl.example.net"])
            self.assertEqual(body["sub_url"], f"https://nl.example.net/u/{tok}")
            self.assertEqual(body["sub_json_url"], f"https://nl.example.net/u-json/{tok}")
            self.assertEqual(len(body["smart_dns"]), 1)
            dns_entry = body["smart_dns"][0]
            self.assertEqual(dns_entry["doh"], "https://dns.nl.example.net/dns-query")
            self.assertEqual(dns_entry["dot"], "tls://dns.nl.example.net")
            self.assertEqual(dns_entry["ip"], "45.20.20.2")

        # Re-using existing HWID via query param ?token= -> 200 OK, still 3 used
        code, _, raw = _http_request(
            f"{n1.base_url}/api/v1/client/bootstrap?token={tok}",
            headers={"X-HWID": "device-2"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["account"]["used_devices"], 3)

        # 4th device rejected with 403 on both bootstrap and /u-json/
        code, _, raw = _http_request(
            f"{n1.base_url}/api/v1/client/bootstrap",
            headers={"X-Sub-Token": tok, "X-HWID": "device-4"},
        )
        self.assertEqual(code, 403)
        self.assertEqual(json.loads(raw)["error"], "device_limit_exceeded")

        code_sub, _, raw_sub = _http_request(
            f"{n1.base_url}/u-json/{tok}",
            headers={"X-HWID": "device-4"},
        )
        self.assertEqual(code_sub, 403)
        self.assertEqual(json.loads(raw_sub)["error"], "device_limit_exceeded")

        # Reset devices -> device-4 is now allowed
        reset_cnt = n1.db.reset_user_devices("maria")
        self.assertEqual(reset_cnt, 3)
        code, _, raw = _http_request(
            f"{n1.base_url}/api/v1/client/bootstrap",
            headers={"X-Sub-Token": tok, "X-HWID": "device-4"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["account"]["used_devices"], 1)

        # Expired user -> 403 across all client endpoints
        expired = n1.db.create_user(
            username="expired_user",
            max_devices=3,
            expires_at=now_ms() - 60_000,
        )
        for endpoint in (
            f"{n1.base_url}/api/v1/client/bootstrap?token={expired['sub_token']}",
            f"{n1.base_url}/u-json/{expired['sub_token']}",
            f"{n1.base_url}/u/{expired['sub_token']}",
        ):
            c, _, r = _http_request(endpoint)
            self.assertEqual(c, 403)
            self.assertEqual(json.loads(r)["error"], "user_expired")

        # Disabled user -> 403 across all client endpoints
        n1.db.set_user_enabled("maria", False)
        c, _, r = _http_request(f"{n1.base_url}/u-json/{tok}")
        self.assertEqual(c, 403)
        self.assertEqual(json.loads(r)["error"], "user_disabled")

    # ------------------------------------------------------------------
    # 4. Local 3x-ui Sync Hook & CLI Subcommands
    # ------------------------------------------------------------------

    def test_sync_local_xui_clients_and_cli(self) -> None:
        mesh_db_path = self.tmpdir / "cli_mesh.db"
        xui_db_path = self.tmpdir / "x-ui.db"

        # Seed a minimal 3x-ui DB with one existing non-mesh admin client
        conn = sqlite3.connect(str(xui_db_path))
        with conn:
            conn.executescript(
                """
                CREATE TABLE inbounds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    protocol TEXT,
                    settings TEXT
                );
                CREATE TABLE client_traffics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inbound_id INTEGER,
                    enable INTEGER DEFAULT 1,
                    email TEXT,
                    expiry_time INTEGER DEFAULT 0
                );
                CREATE TABLE clients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE,
                    sub_id TEXT,
                    uuid TEXT,
                    limit_ip INTEGER DEFAULT 0,
                    expiry_time INTEGER DEFAULT 0,
                    enable INTEGER DEFAULT 1,
                    updated_at INTEGER DEFAULT 0
                );
                CREATE TABLE client_inbounds (
                    client_id INTEGER,
                    inbound_id INTEGER,
                    flow_override TEXT DEFAULT '',
                    created_at INTEGER DEFAULT 0,
                    PRIMARY KEY (client_id, inbound_id)
                );
                """
            )
            admin_settings = json.dumps(
                {
                    "clients": [{"id": "admin-uuid-000", "email": "combain-admin", "enable": True}],
                    "decryption": "none",
                }
            )
            conn.execute(
                "INSERT INTO inbounds (protocol, settings) VALUES ('vless', ?)",
                (admin_settings,),
            )
        conn.close()

        # Exercise CLI commands
        def _run_cli(*argv: str) -> str:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = combain_mesh.main(
                    ["--db", str(mesh_db_path), "--xui-db", str(xui_db_path), *argv]
                )
            self.assertEqual(rc, 0)
            return buf.getvalue()

        _run_cli(
            "init-node",
            "--name", "Exit-1",
            "--role", "exit",
            "--mesh-ip", "10.77.0.2",
            "--base-domain", "exit1.example.net",
            "--secret", TEST_SECRET,
        )
        _run_cli("user-add", "--username", "active1", "--max-devices", "3", "--days", "30", "--no-sync")
        _run_cli("user-add", "--username", "disabled1", "--max-devices", "2", "--no-sync")
        _run_cli("user-disable", "--username", "disabled1", "--no-sync")
        _run_cli("user-extend", "--username", "active1", "--days", "15", "--no-sync")
        _run_cli("user-reset-devices", "--username", "active1", "--no-sync")
        out_users = _run_cli("user-list", "--json")
        out_nodes = _run_cli("node-list", "--json")

        self.assertEqual(len(json.loads(out_users)), 2)
        self.assertEqual(len(json.loads(out_nodes)), 1)

        # Verify callback & x-ui.db contents
        seen_cb: list[str] = []
        with MeshDB(mesh_db_path) as db:
            cnt = sync_local_xui_clients(
                db,
                xui_db_path=xui_db_path,
                callback=lambda users: seen_cb.extend(u["username"] for u in users),
            )
        self.assertEqual(cnt, 1)
        self.assertEqual(seen_cb, ["active1"])

        conn = sqlite3.connect(str(xui_db_path))
        raw_settings = conn.execute("SELECT settings FROM inbounds WHERE id = 1").fetchone()[0]
        clients = json.loads(raw_settings)["clients"]
        emails = {c["email"] for c in clients}
        self.assertIn("combain-admin", emails)
        self.assertIn("mesh_active1", emails)
        self.assertNotIn("mesh_disabled1", emails)

        disabled_ct = conn.execute(
            "SELECT enable FROM client_traffics WHERE email = 'mesh_disabled1'"
        ).fetchone()
        self.assertIsNotNone(disabled_ct)
        self.assertEqual(disabled_ct[0], 0)
        conn.close()

    def test_invite_token_remote_role_switch_and_cascade_failover(self) -> None:
        """Verify 1-line invite token, auto mesh IP allocation, remote LWW role switch, and cascade failover."""
        from scripts.mesh.combain_mesh import decode_invite_token, main as cli_main
        import io
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            db_a_path = tdp / "inv_a.db"
            db_b_path = tdp / "inv_b.db"

            def _run_cli(dbp: Path, *argv: str) -> str:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main([*argv, "--db", str(dbp)])
                self.assertEqual(rc, 0, f"CLI failed for {argv}")
                return buf.getvalue().strip()

            _run_cli(
                db_a_path, "init-node", "--node-id", "ru-1", "--name", "ru-msk",
                "--role", "ru_relay", "--public-ip", "1.2.3.4", "--mesh-ip", "10.99.0.1",
                "--wg-pubkey", "WG_PUB_RU1", "--wg-port", "51829", "--secret", TEST_SECRET,
            )
            token = _run_cli(db_a_path, "invite-create")
            self.assertTrue(token.startswith("combain-join://"))
            decoded = decode_invite_token(token)
            self.assertEqual(decoded["secret"], TEST_SECRET)
            self.assertEqual(decoded["assigned_mesh_ip"], "10.99.0.2")
            self.assertEqual(decoded["peers"][0]["wg_pubkey"], "WG_PUB_RU1")

            # Simulate remote role change on node B and LWW merge back to node A
            with MeshDB(db_a_path) as dba, MeshDB(db_b_path) as dbb:
                dba.upsert_node(node_id="de-1", name="de-1", role="exit", mesh_ip="10.99.0.2", status="online")
                dba.upsert_node(node_id="nl-1", name="nl-1", role="exit", mesh_ip="10.99.0.3", status="online")
                dbb.merge_delta(dba.export_delta(0))

                # Remote node B switches de-1 -> ru_relay
                dbb.set_node_role("de-1", "ru_relay")
                dba.merge_delta(dbb.export_delta(0))
                self.assertEqual(dba.get_node("de-1")["role"], "ru_relay")

                # Cascade exit on ru-1 must now pick nl-1 (only remaining online exit)
                target = dba.select_cascade_exit(local_node_id="ru-1")
                self.assertIsNotNone(target)
                self.assertEqual(target["node_id"], "nl-1")

                # Mark nl-1 offline -> no online exit left
                dba.mark_node_status("nl-1", "offline")
                self.assertIsNone(dba.select_cascade_exit(local_node_id="ru-1"))

    # ------------------------------------------------------------------
    # 5. Schema Migration, Case-Insensitive Users, SCRAM-SHA-256-PLUS,
    #    Port 8445 Isolation, Self-Reset, .mobileconfig & Web Admin
    # ------------------------------------------------------------------

    def test_schema_migration_case_insensitive_username_and_lww_new_columns(self) -> None:
        from scripts.mesh.mesh_db import compute_spki_pin_from_cert_der, compute_synth_sni, extract_first_pem_cert_der

        legacy_db_path = self.tmpdir / "legacy_pre_v2.db"
        conn = sqlite3.connect(str(legacy_db_path))
        with conn:
            conn.executescript(
                """
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE nodes (
                    node_id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL, public_ip TEXT NOT NULL DEFAULT '',
                    mesh_ip TEXT NOT NULL DEFAULT '', base_domain TEXT NOT NULL DEFAULT '',
                    dns_domain TEXT NOT NULL DEFAULT '', xhttp_path TEXT NOT NULL DEFAULT '',
                    ws_path TEXT NOT NULL DEFAULT '', vless_pub_key TEXT NOT NULL DEFAULT '',
                    awg_port INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'online',
                    last_seen INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0,
                    deleted INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE users (
                    user_id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                    uuid TEXT NOT NULL, sub_token TEXT UNIQUE NOT NULL,
                    max_devices INTEGER NOT NULL DEFAULT 3, expires_at INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE user_devices (
                    user_id TEXT NOT NULL, hwid TEXT NOT NULL,
                    last_ip TEXT NOT NULL DEFAULT '', last_seen INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(user_id, hwid)
                );
                """
            )
        conn.close()

        peer_db_path = self.tmpdir / "peer_v2.db"
        with MeshDB(legacy_db_path) as db1, MeshDB(peer_db_path) as db2:
            # Verify synthetic SNI & SPKI ASN.1 DER extraction against OpenSSL test vector
            sample_ip_pem = (
                "-----BEGIN CERTIFICATE-----\n"
                "MIIBhDCCASugAwIBAgIUFjIXHhtRIiCpHBDDvbisGoVy3OgwCgYIKoZIzj0EAwIw\n"
                "GDEWMBQGA1UEAwwNZWRnZS5pbnRlcm5hbDAeFw0yNjEyMDUyMjMxMjVaFw0yNzEy\n"
                "MDUyMjMxMjVaMBgxFjAUBgNVBAMMDWVkZ2UuaW50ZXJuYWwwWTATBgcqhkjOPQIB\n"
                "BggqhkjOPQMBBwNCAATZrO0vN8/F3taPPuiSdh0OqgqwHKPmmj1Q/DlNaE2H8JMV\n"
                "X/eylbQhvKBHZ0QCe4bjfQt1XqBN7ynctb3w5iJQo1MwUTAdBgNVHQ4EFgQUhW23\n"
                "bcNZRRqMMEt/mY7Oc7lLzZIwHwYDVR0jBBgwFoAUhW23bcNZRRqMMEt/mY7Oc7lL\n"
                "zZIwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBvPJreZOE7ixNU\n"
                "50asWjuh1VhLvMjzIglqtQOM7KCjZgIgfRKkRT7iqIokQmCUwKNtT63UILdtUIB3\n"
                "ohOFktEEar4=\n"
                "-----END CERTIFICATE-----\n"
            )
            cert_der = extract_first_pem_cert_der(sample_ip_pem)
            self.assertEqual(compute_spki_pin_from_cert_der(cert_der), "1izbouYFUe59kEPC_kn6rg")
            self.assertEqual(
                compute_synth_sni("[2001:0db8:0000:0000:0000:0000:0000:0001]"),
                compute_synth_sni("2001:db8::1"),
            )

            db1.upsert_node(
                node_id="de-mig",
                name="DE",
                role="exit",
                public_ip="95.1.2.3",
                ip_spki_pin="1izbouYFUe59kEPC_kn6rg",
                custom_dot_port=8853,
            )
            u = db1.create_user(username="  Mama ", access_code="k7m9-p4x2-v8n3", note="Мама")
            self.assertEqual(u["username"], "mama")
            self.assertIsNotNone(db1.get_user_by_username("MAMA"))
            self.assertTrue(u["scram_verifier"].startswith("$scram-sha256$i=100000$"))

            allowed, used, _ = db1.register_or_check_device(
                u["user_id"], "hwid-aaaa1111bbbb2222cccc3333dddd4444", "203.0.113.10", 3, "ПК • Дом (Windows 11)"
            )
            self.assertTrue(allowed)
            self.assertEqual(used, 1)

            # Replicate to peer and verify all new columns survive LWW merge
            db2.merge_delta(db1.export_delta(0))
            peer_node = db2.get_node("de-mig")
            self.assertEqual(peer_node["ip_spki_pin"], "1izbouYFUe59kEPC_kn6rg")
            self.assertEqual(peer_node["custom_dot_port"], 8853)
            peer_user = db2.get_user_by_username("MaMa")
            self.assertEqual(peer_user["scram_verifier"], u["scram_verifier"])
            peer_devs = db2.list_user_devices(u["user_id"])
            self.assertEqual(len(peer_devs), 1)
            self.assertEqual(peer_devs[0]["device_name"], "ПК • Дом (Windows 11)")

            # Single-device tombstone replication
            self.assertTrue(db1.delete_user_device("MAMA", "hwid-aaaa1111bbbb2222cccc3333dddd4444"))
            db2.merge_delta(db1.export_delta(0))
            self.assertEqual(db2.count_active_devices(u["user_id"]), 0)

    def test_scram_sha256_plus_channel_binding_port_8445_isolation_and_self_reset(self) -> None:
        import hashlib
        import hmac
        from scripts.mesh.mesh_db import extract_first_pem_cert_der, normalize_access_code

        cert_8445_pem = (
            "-----BEGIN CERTIFICATE-----\n"
            "MIIBhDCCASugAwIBAgIUFjIXHhtRIiCpHBDDvbisGoVy3OgwCgYIKoZIzj0EAwIw\n"
            "GDEWMBQGA1UEAwwNZWRnZS5pbnRlcm5hbDAeFw0yNjEyMDUyMjMxMjVaFw0yNzEy\n"
            "MDUyMjMxMjVaMBgxFjAUBgNVBAMMDWVkZ2UuaW50ZXJuYWwwWTATBgcqhkjOPQIB\n"
            "BggqhkjOPQMBBwNCAATZrO0vN8/F3taPPuiSdh0OqgqwHKPmmj1Q/DlNaE2H8JMV\n"
            "X/eylbQhvKBHZ0QCe4bjfQt1XqBN7ynctb3w5iJQo1MwUTAdBgNVHQ4EFgQUhW23\n"
            "bcNZRRqMMEt/mY7Oc7lLzZIwHwYDVR0jBBgwFoAUhW23bcNZRRqMMEt/mY7Oc7lL\n"
            "zZIwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBvPJreZOE7ixNU\n"
            "50asWjuh1VhLvMjzIglqtQOM7KCjZgIgfRKkRT7iqIokQmCUwKNtT63UILdtUIB3\n"
            "ohOFktEEar4=\n"
            "-----END CERTIFICATE-----\n"
        )
        cert_8443_pem = (
            "-----BEGIN CERTIFICATE-----\n"
            "MIIBiDCCAS+gAwIBAgIUB7xxBOHBWbLys0R6QFUlCX1oigcwCgYIKoZIzj0EAwIw\n"
            "GjEYMBYGA1UEAwwPdnBuLmV4YW1wbGUubmV0MB4XDTI2MTIwNTIyMzE0M1oXDTI3\n"
            "MTIwNTIyMzE0M1owGjEYMBYGA1UEAwwPdnBuLmV4YW1wbGUubmV0MFkwEwYHKoZI\n"
            "zj0CAQYIKoZIzj0DAQcDQgAES0kL+NMtSyxIRzPXA1k/OMlrRCx9GQkLiVrKvr/6\n"
            "cXLRn4JZPaOVl6JywYJtTAFEY88Nn68jrRJiUta2aPSnDKNTMFEwHQYDVR0OBBYE\n"
            "FM+bx1oVfPa7r8icYY52pgoiT/j5MB8GA1UdIwQYMBaAFM+bx1oVfPa7r8icYY52\n"
            "pgoiT/j5MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgcr2fpmMU\n"
            "6dU/24ME1hJM3ZGPCb7mtLEBnHyaBhWRifsCIFhXV5Ht2HYQsYvYHjVLge9L7ZR2\n"
            "acOfQ1cmBdOU/5g1\n"
            "-----END CERTIFICATE-----\n"
        )
        der_8445 = extract_first_pem_cert_der(cert_8445_pem)
        der_8443 = extract_first_pem_cert_der(cert_8443_pem)

        db = MeshDB(self.tmpdir / "scram.db")
        srv = MeshAPIServer(
            db,
            "de-scram",
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=0,
            tls_cert_der_by_port={"8445": der_8445, "8443": der_8443},
            admin_fail_delay_sec=0.0,
        )
        srv.start()
        try:
            base = f"http://127.0.0.1:{srv.actual_port}"
            db.upsert_node(
                node_id="de-scram",
                name="Германия",
                role="exit",
                public_ip="185.20.30.40",
                base_domain="vpn.example.net",
                dns_domain="dns.vpn.example.net",
                ip_spki_pin="1izbouYFUe59kEPC_kn6rg",
            )
            user = db.create_user(username="mama", access_code="k7m9-p4x2-v8n3", max_devices=2)

            def do_scram_login(
                uname: str,
                raw_code: str,
                client_seen_der: bytes,
                tls_port_hdr: str,
                hwid: str,
                client_ip: str = "198.51.100.7",
                reset_devices: bool = False,
            ) -> tuple[int, dict]:
                c_nonce = "clientNonceAbc123456"
                c_bare = f"n={uname.strip().lower()},r={c_nonce}"
                c_first = f"p=tls-server-end-point,,{c_bare}"
                hdrs = {
                    "Content-Type": "application/json",
                    "X-Real-IP": client_ip,
                    "X-Combain-Tls-Port": tls_port_hdr,
                }
                st1, _, b1 = _http_request(
                    f"{base}/api/v1/client/login",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps({"mode": "scram_init", "username": uname, "client_first_message": c_first}).encode(),
                )
                if st1 != 200:
                    return st1, json.loads(b1)
                r1 = json.loads(b1)
                s_first = r1["server_first_message"]
                attrs = dict(part.split("=", 1) for part in s_first.split(","))
                salt = base64.b64decode(attrs["s"])
                iters = int(attrs["i"])
                comb_nonce = attrs["r"]

                cbind = b"p=tls-server-end-point,," + hashlib.sha256(client_seen_der).digest()
                c_no_proof = f"c={base64.b64encode(cbind).decode()},r={comb_nonce}"
                auth_msg = f"{c_bare},{s_first},{c_no_proof}".encode("utf-8")

                salted_pw = hashlib.pbkdf2_hmac(
                    "sha256", normalize_access_code(raw_code).encode("utf-8"), salt, iters, 32
                )
                c_key = hmac.new(salted_pw, b"Client Key", hashlib.sha256).digest()
                st_key = hashlib.sha256(c_key).digest()
                c_sig = hmac.new(st_key, auth_msg, hashlib.sha256).digest()
                c_proof = bytes(a ^ b for a, b in zip(c_key, c_sig))
                srv_key = hmac.new(salted_pw, b"Server Key", hashlib.sha256).digest()
                exp_srv_sig = base64.b64encode(hmac.new(srv_key, auth_msg, hashlib.sha256).digest()).decode()

                c_final = f"{c_no_proof},p={base64.b64encode(c_proof).decode()}"
                st2, _, b2 = _http_request(
                    f"{base}/api/v1/client/login",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps(
                        {
                            "mode": "scram_final",
                            "scram_session_id": r1["scram_session_id"],
                            "client_final_message": c_final,
                            "hwid": hwid,
                            "device_name": "ПК • Мама (Windows 11)",
                            "reset_devices": reset_devices,
                        }
                    ).encode(),
                )
                r2 = json.loads(b2)
                if st2 == 200:
                    self.assertEqual(r2["server_final_message"], f"v={exp_srv_sig}")
                return st2, r2

            # 1. Valid bare-IP SCRAM login on port 8445 with uppercase+spaces code
            st, resp = do_scram_login("MAMA", "K7M9 P4X2 V8N3", der_8445, "8445", "hwid-dev1")
            self.assertEqual(st, 200)
            self.assertEqual(resp["sub_token"], user["sub_token"])
            self.assertEqual(resp["bootstrap"]["account"]["used_devices"], 1)
            devs = db.list_user_devices(user["user_id"])
            self.assertEqual(devs[0]["last_ip"], "198.51.100.7")
            self.assertEqual(devs[0]["device_name"], "ПК • Мама (Windows 11)")

            # 2. Port 8445 blocks everything except POST /api/v1/client/login
            for blocked_path in (
                f"/api/v1/client/bootstrap?token={user['sub_token']}",
                f"/u-json/{user['sub_token']}",
                "/go",
                "/mesh/health",
            ):
                c_blk, _, _ = _http_request(
                    f"{base}{blocked_path}",
                    headers={"X-Combain-Tls-Port": "8445", "X-Real-IP": "198.51.100.7"},
                )
                self.assertEqual(c_blk, 404)

            # 3. Active MITM (client bound to 8443 cert while hitting 8445) -> 401 rejected!
            st_mitm, r_mitm = do_scram_login("mama", "k7m9-p4x2-v8n3", der_8443, "8445", "hwid-dev2")
            self.assertEqual(st_mitm, 401)
            self.assertEqual(r_mitm["error"], "invalid_credentials")

            # 4. Non-existent user returns identical error (anti-enumeration)
            st_ghost, r_ghost = do_scram_login("ghost_nobody", "k7m9-p4x2-v8n3", der_8445, "8445", "hwid-dev2")
            self.assertEqual(st_ghost, 401)
            self.assertEqual(r_ghost["error"], "invalid_credentials")

            # 5. Token login fills 2nd device slot, 3rd triggers limit + 7-day self-reset + cooldown
            st_tok, _, r_tok = _http_request(
                f"{base}/api/v1/client/login",
                method="POST",
                headers={"Content-Type": "application/json", "X-Real-IP": "198.51.100.8", "X-Combain-Tls-Port": "8443"},
                body=json.dumps({"mode": "token", "sub_token": user["sub_token"], "hwid": "hwid-dev2"}).encode(),
            )
            self.assertEqual(st_tok, 200)
            self.assertEqual(json.loads(r_tok)["bootstrap"]["account"]["used_devices"], 2)

            # 3rd device hits limit and reports can_self_reset_devices=True
            st_lim, r_lim = do_scram_login("mama", "k7m9-p4x2-v8n3", der_8443, "8443", "hwid-dev3")
            self.assertEqual(st_lim, 403)
            self.assertEqual(r_lim["error"], "device_limit_exceeded")
            self.assertTrue(r_lim["can_self_reset_devices"])

            # Self-reset succeeds once
            st_rst, r_rst = do_scram_login(
                "mama", "k7m9-p4x2-v8n3", der_8443, "8443", "hwid-dev3", reset_devices=True
            )
            self.assertEqual(st_rst, 200)
            self.assertEqual(r_rst["bootstrap"]["account"]["used_devices"], 1)
            self.assertFalse(r_rst["bootstrap"]["account"]["can_self_reset_devices"])

            # Immediate 2nd self-reset within 7 days is rejected with 429 self_reset_cooldown
            st_cd, r_cd = do_scram_login(
                "mama", "k7m9-p4x2-v8n3", der_8443, "8443", "hwid-dev4", reset_devices=True
            )
            self.assertEqual(st_cd, 429)
            self.assertEqual(r_cd["error"], "self_reset_cooldown")

            # 6. IPv6 /64 prefix rate-limiting stops rotated /128 brute-force from same /64
            for idx in range(10):
                do_scram_login(
                    f"rand_{idx}",
                    "w9w9-w9w9-w9w9",
                    der_8445,
                    "8445",
                    "hwid-bf",
                    client_ip=f"2001:db8:abcd:1234::{idx + 1}",
                )
            st_rl, r_rl = do_scram_login(
                "mama",
                "k7m9-p4x2-v8n3",
                der_8445,
                "8445",
                "hwid-bf",
                client_ip="2001:db8:abcd:1234::9999",
            )
            self.assertEqual(st_rl, 429)
            self.assertEqual(r_rl["error"], "rate_limited")
        finally:
            srv.stop()
            db.close()

    def test_extended_bootstrap_ru_relay_dns_capable_mobileconfig_and_go_page(self) -> None:
        import plistlib

        state_dir = self.tmpdir / "srv_state"
        (state_dir / "clients").mkdir(parents=True, exist_ok=True)
        (state_dir / "state.env").write_text(
            'BASE_DOMAIN="ru.example.net"\n'
            'SERVER_IP="185.10.10.1"\n'
            'AGH_CUSTOM_DOT_PORT="8853"\n'
            'MTPROTO_PORT="18445"\n'
            'MTPROTO_SECRET="ee0123456789abcdef0123456789abcdef"\n'
            'SOCKS5_PORT="10808"\n'
            'SOCKS5_USER="tguser"\n'
            'SOCKS5_PASS="s3cr3tPass"\n',
            encoding="utf-8",
        )
        (state_dir / "clients" / "awg_default.vpn").write_text("vpn://test-awg-bundle", encoding="utf-8")

        db = MeshDB(state_dir / "mesh.db")
        srv = MeshAPIServer(
            db,
            "ru-1",
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=0,
            state_dir=state_dir,
        )
        srv.start()
        try:
            base = f"http://127.0.0.1:{srv.actual_port}"
            db.upsert_node(
                node_id="ru-1",
                name="Москва Relay",
                role="ru_relay",
                country_code="RU",
                public_ip="185.10.10.1",
                base_domain="ru.example.net",
                dns_domain="dns.ru.example.net",
                ip_spki_pin="1izbouYFUe59kEPC_kn6rg",
            )
            db.upsert_node(
                node_id="de-1",
                name="Германия",
                role="exit",
                country_code="DE",
                public_ip="95.30.30.3",
                public_ipv6="2a01:4f8::1",
                base_domain="de.example.net",
                dns_domain="dns.de.example.net",
                ip_spki_pin="1izbouYFUe59kEPC_kn6rg",
                custom_dot_port=9853,
                status="online",
            )
            user = db.create_user(username="pavel", access_code="k7m9-p4x2-v8n3")

            # Without mesh_cascade_target.json, ru-1 must have dns_capable=False while de-1 has True
            st, _, raw = _http_request(
                f"{base}/api/v1/client/bootstrap",
                headers={"X-Sub-Token": user["sub_token"]},
            )
            self.assertEqual(st, 200)
            boot = json.loads(raw)
            by_id = {n["node_id"]: n for n in boot["smart_dns"]}
            self.assertTrue(by_id["de-1"]["dns_capable"])
            self.assertEqual(by_id["de-1"]["dot_hostname"], "dns.de.example.net")
            self.assertEqual(by_id["de-1"]["custom_dot_port"], 9853)
            self.assertFalse(by_id["ru-1"]["dns_capable"])
            self.assertIn("https://de.example.net", boot["mirrors"])
            self.assertTrue(any(isinstance(m, dict) and m.get("spki_pin") == "1izbouYFUe59kEPC_kn6rg" for m in boot["mirrors"]))
            self.assertEqual(boot["awg_vpn_uri"], "vpn://test-awg-bundle")
            self.assertIn("mtproto_url", boot["telegram"])
            self.assertIn("socks5_url", boot["telegram"])

            # Enable cascade -> ru-1 becomes dns_capable=True
            (state_dir / "mesh_cascade_target.json").write_text(
                json.dumps({"cascade_exit": {"node_id": "de-1", "mesh_ip": "10.99.0.2"}}),
                encoding="utf-8",
            )
            _, _, raw2 = _http_request(
                f"{base}/api/v1/client/bootstrap",
                headers={"X-Sub-Token": user["sub_token"]},
            )
            boot2 = json.loads(raw2)
            self.assertTrue({n["node_id"]: n for n in boot2["smart_dns"]}["ru-1"]["dns_capable"])

            # Fetch .mobileconfig using the 5-minute HMAC ticket from bootstrap
            mcfg_qs = urllib.parse.urlsplit(boot2["ios_mobileconfig_url"]).query
            mc_code, mc_hdrs, mc_bytes = _http_request(f"{base}/api/v1/client/apple-doh.mobileconfig?{mcfg_qs}")
            self.assertEqual(mc_code, 200)
            self.assertIn("application/x-apple-aspen-config", mc_hdrs.get("Content-Type", ""))
            plist = plistlib.loads(mc_bytes)
            self.assertFalse(plist["PayloadRemovalDisallowed"])
            dns_payload = plist["PayloadContent"][0]
            self.assertEqual(dns_payload["PayloadType"], "com.apple.dnsSettings.managed")
            self.assertFalse(dns_payload["ProhibitDisablement"])
            self.assertEqual(dns_payload["DNSSettings"]["ServerURL"], "https://dns.de.example.net/dns-query")
            bypass_domains = dns_payload["OnDemandRules"][0]["ActionParameters"][0]["Domains"]
            self.assertIn("captive.apple.com", bypass_domains)
            self.assertIn("local", bypass_domains)

            # Invalid mobileconfig ticket -> 401
            bad_mc, _, _ = _http_request(f"{base}/api/v1/client/apple-doh.mobileconfig?ticket=bad.sig")
            self.assertEqual(bad_mc, 401)

            # Subscription User-Agent device_name inference
            sub_st, _, _ = _http_request(
                f"{base}/u-json/{user['sub_token']}",
                headers={"X-HWID": "phone-hwid-01", "User-Agent": "v2RayTun/3.12 (Android 14; Pixel 8)"},
            )
            self.assertEqual(sub_st, 200)
            self.assertEqual(db.list_user_devices(user["user_id"])[0]["device_name"], "Android • v2RayTun")

            # /go page serves CSP nonce + no-referrer
            go_st, go_hdrs, go_body = _http_request(f"{base}/go")
            self.assertEqual(go_st, 200)
            self.assertEqual(go_hdrs.get("Referrer-Policy"), "no-referrer")
            self.assertIn("script-src 'nonce-", go_hdrs.get("Content-Security-Policy", ""))
            self.assertNotIn(b"__CSP_NONCE__", go_body)
        finally:
            srv.stop()
            db.close()

    def test_web_admin_auth_csrf_crud_and_cli_rotate_delete_device(self) -> None:
        db_path = self.tmpdir / "adm.db"
        db = MeshDB(db_path)
        db.upsert_node(
            node_id="de-adm",
            name="DE-1",
            role="exit",
            country_code="DE",
            public_ip="95.30.30.3",
            base_domain="de.example.net",
        )
        srv = MeshAPIServer(
            db,
            "de-adm",
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=0,
            users_admin_path="usr-secret-panel",
            admin_username="rootadmin",
            admin_password="SuperStrongAdminPassword!",
            admin_fail_delay_sec=0.0,
        )
        srv.start()
        try:
            base = f"http://127.0.0.1:{srv.actual_port}/usr-secret-panel"

            # 1. HTML page has strict CSP nonce and zero innerHTML usage
            st_html, hdr_html, raw_html = _http_request(f"{base}/")
            self.assertEqual(st_html, 200)
            self.assertEqual(hdr_html.get("Referrer-Policy"), "no-referrer")
            self.assertIn("script-src 'nonce-", hdr_html.get("Content-Security-Policy", ""))
            self.assertNotIn(b"innerHTML", raw_html)

            # 2. Unauthenticated overview -> 401
            st_unauth, _, _ = _http_request(f"{base}/api/overview")
            self.assertEqual(st_unauth, 401)

            # 3. Login over simulated HTTPS sets __Host-combain_adm cookie
            st_login, hdr_login, raw_login = _http_request(
                f"{base}/api/login",
                method="POST",
                headers={"Content-Type": "application/json", "X-Forwarded-Proto": "https"},
                body=json.dumps({"username": "rootadmin", "password": "SuperStrongAdminPassword!"}).encode(),
            )
            self.assertEqual(st_login, 200)
            set_cookie = hdr_login.get("Set-Cookie", "")
            self.assertTrue(set_cookie.startswith("__Host-combain_adm="))
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("SameSite=Strict", set_cookie)
            cookie_pair = set_cookie.split(";", 1)[0]
            csrf_token = json.loads(raw_login)["csrf_token"]

            # 4. State-changing POST without X-CSRF-Token -> 403 csrf_invalid
            st_csrf, _, raw_csrf = _http_request(
                f"{base}/api/users",
                method="POST",
                headers={"Content-Type": "application/json", "Cookie": cookie_pair},
                body=json.dumps({"username": "alex"}).encode(),
            )
            self.assertEqual(st_csrf, 403)
            self.assertEqual(json.loads(raw_csrf)["error"], "csrf_invalid")

            # 5. Create user via Admin API + verify zero password hash leak
            adm_hdrs = {
                "Content-Type": "application/json",
                "Cookie": cookie_pair,
                "X-CSRF-Token": csrf_token,
            }
            st_create, _, raw_create = _http_request(
                f"{base}/api/users",
                method="POST",
                headers=adm_hdrs,
                body=json.dumps({"username": "mama", "max_devices": 3, "days": 30, "note": "Мама"}).encode(),
            )
            self.assertEqual(st_create, 200)
            created_user = json.loads(raw_create)["user"]
            self.assertEqual(created_user["username"], "mama")
            self.assertNotIn("scram_verifier", created_user)
            self.assertIn("comb://mama:", created_user["comb_cred_uri"])
            self.assertIn("comb://tok:", created_user["comb_token_uri"])

            # Duplicate username (case-insensitive) via Admin API -> 409 user_exists
            st_dup, _, raw_dup = _http_request(
                f"{base}/api/users",
                method="POST",
                headers=adm_hdrs,
                body=json.dumps({"username": "MAMA", "max_devices": 3}).encode(),
            )
            self.assertEqual(st_dup, 409)
            self.assertEqual(json.loads(raw_dup)["error"], "user_exists")

            # Bind a device and test rotate + delete via Admin API
            db.register_or_check_device(created_user["user_id"], "hwid-test-99", "203.0.113.5", 3, "ПК")
            st_rot, _, raw_rot = _http_request(
                f"{base}/api/users/action",
                method="POST",
                headers=adm_hdrs,
                body=json.dumps({"username": "mama", "action": "rotate"}).encode(),
            )
            self.assertEqual(st_rot, 200)
            rot_data = json.loads(raw_rot)
            self.assertEqual(rot_data["devices_reset"], 1)
            self.assertNotEqual(rot_data["user"]["comb_token_uri"], created_user["comb_token_uri"])

            # Also verify CLI user-rotate and user-delete-device
            db.register_or_check_device(created_user["user_id"], "hwid-cli-01", "203.0.113.9", 3, "iPhone")
            buf_del = io.StringIO()
            with redirect_stdout(buf_del):
                rc_del = combain_mesh.main(
                    ["--db", str(db_path), "--json", "user-delete-device", "--username", "mama", "--hwid", "hwid-cli-01", "--no-sync"]
                )
            self.assertEqual(rc_del, 0)
            self.assertTrue(json.loads(buf_del.getvalue())["deleted"])

            buf_rot = io.StringIO()
            with redirect_stdout(buf_rot):
                rc_rot = combain_mesh.main(
                    ["--db", str(db_path), "--json", "user-rotate", "--username", "mama", "--no-sync"]
                )
            self.assertEqual(rc_rot, 0)
            cli_rot = json.loads(buf_rot.getvalue())
            self.assertIn("comb://mama:", cli_rot["comb_uri"])
            self.assertEqual(len(cli_rot["access_code"]), 14)

            # Verify HTTP/1.1 Transfer-Encoding: chunked POST login (valid, oversized 413, malformed 400)
            import http.client

            fresh_u = db.get_user_by_username("mama")
            payload_bytes = json.dumps(
                {"mode": "token", "sub_token": fresh_u["sub_token"], "hwid": "hwid-chunked-1"}
            ).encode("utf-8")
            mid = len(payload_bytes) // 2
            p1, p2 = payload_bytes[:mid], payload_bytes[mid:]
            chunked_wire = (
                f"{len(p1):x}\r\n".encode("ascii")
                + p1
                + b"\r\n"
                + f"{len(p2):x}\r\n".encode("ascii")
                + p2
                + b"\r\n0\r\n\r\n"
            )

            hc = http.client.HTTPConnection("127.0.0.1", srv.actual_port, timeout=5)
            hc.putrequest("POST", "/api/v1/client/login")
            hc.putheader("Transfer-Encoding", "chunked")
            hc.putheader("Content-Type", "application/json")
            hc.endheaders()
            hc.send(chunked_wire)
            resp_ch = hc.getresponse()
            body_ch = json.loads(resp_ch.read())
            hc.close()
            self.assertEqual(resp_ch.status, 200)
            self.assertTrue(body_ch["ok"])

            # Oversized chunk (> 64 KB) -> 413 payload_too_large
            hc_big = http.client.HTTPConnection("127.0.0.1", srv.actual_port, timeout=5)
            hc_big.putrequest("POST", "/api/v1/client/login")
            hc_big.putheader("Transfer-Encoding", "chunked")
            hc_big.endheaders()
            hc_big.send(b"20000\r\n")
            resp_big = hc_big.getresponse()
            body_big = json.loads(resp_big.read())
            hc_big.close()
            self.assertEqual(resp_big.status, 413)
            self.assertEqual(body_big["error"], "payload_too_large")

            # Malformed chunk hex -> 400 malformed_chunked_body
            hc_bad = http.client.HTTPConnection("127.0.0.1", srv.actual_port, timeout=5)
            hc_bad.putrequest("POST", "/api/v1/client/login")
            hc_bad.putheader("Transfer-Encoding", "chunked")
            hc_bad.endheaders()
            hc_bad.send(b"ZZZZ\r\n")
            resp_bad = hc_bad.getresponse()
            body_bad = json.loads(resp_bad.read())
            hc_bad.close()
            self.assertEqual(resp_bad.status, 400)
            self.assertEqual(body_bad["error"], "malformed_chunked_body")
        finally:
            srv.stop()
            db.close()

    # ------------------------------------------------------------------
    # 6. Country Lock, External DNS LWW, Custom-Path .mobileconfig & Admin DNS API
    # ------------------------------------------------------------------

    def test_country_lock_external_dns_lww_mobileconfig_and_admin_dns_api(self) -> None:
        import plistlib
        from scripts.mesh.api_server import parse_env_file
        from scripts.mesh.mesh_db import extract_dot_hostname_for_entry, normalize_doh_url_input

        # 1. URL & DoT hostname helper edge cases
        self.assertEqual(normalize_doh_url_input("https://dns.comss.one"), "https://dns.comss.one/dns-query")
        self.assertEqual(normalize_doh_url_input("https://dns.controld.com/p2"), "https://dns.controld.com/p2")
        with self.assertRaises(ValueError):
            normalize_doh_url_input("tls://dns.comss.one")
        self.assertEqual(extract_dot_hostname_for_entry("https://dns.comss.one/dns-query", ""), "dns.comss.one")
        self.assertEqual(extract_dot_hostname_for_entry("https://dns.controld.com/p2", ""), "")
        self.assertEqual(
            extract_dot_hostname_for_entry("https://dns.controld.com/p2", "tls://p2.freedns.controld.com"),
            "p2.freedns.controld.com",
        )

        # 2. Country lock prevents auto-GeoIP overwrite in upsert_node & CLI init-node + LWW sync
        state_dir = self.tmpdir / "dns_mgmt_state"
        state_dir.mkdir(parents=True, exist_ok=True)
        state_env_path = state_dir / "state.env"
        state_env_path.write_text(
            'BASE_DOMAIN="de-hoster.example.net"\n'
            'SERVER_IP="45.90.10.20"\n'
            'SERVER_COUNTRY="RU"\n'
            'MESH_ROLE="ru_relay"\n',
            encoding="utf-8",
        )

        db1 = MeshDB(state_dir / "mesh.db")
        db2 = MeshDB(self.tmpdir / "peer_dns.db")
        srv = MeshAPIServer(
            db1,
            "node-hoster-1",
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=0,
            state_dir=state_dir,
            users_admin_path="adm-dns-panel",
            admin_username="rootadmin",
            admin_password="SuperStrongAdminPassword!",
            admin_fail_delay_sec=0.0,
        )
        srv.start()
        try:
            base = f"http://127.0.0.1:{srv.actual_port}"
            adm_base = f"{base}/adm-dns-panel"

            # Initially misclassified by RIPE GeoIP as RU / ru_relay
            db1.upsert_node(
                node_id="node-hoster-1",
                name="VPS-1",
                role="ru_relay",
                country_code="RU",
                public_ip="45.90.10.20",
                base_domain="de-hoster.example.net",
                dns_domain="dns.de-hoster.example.net",
                ip_spki_pin="1izbouYFUe59kEPC_kn6rg",
            )
            db1.upsert_node(
                node_id="node-fi-2",
                name="Финляндия",
                role="exit",
                country_code="FI",
                public_ip="95.10.20.30",
                base_domain="fi.example.net",
                dns_domain="dns.fi.example.net",
                dns_sort_order=50,
            )
            user = db1.create_user(username="sergey", access_code="k7m9-p4x2-v8n3")

            # Admin logs in & fixes node-hoster-1 -> DE / exit via Web Admin /api/dns/node
            st_login, hdr_login, raw_login = _http_request(
                f"{adm_base}/api/login",
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"username": "rootadmin", "password": "SuperStrongAdminPassword!"}).encode(),
            )
            self.assertEqual(st_login, 200)
            cookie_pair = hdr_login.get("Set-Cookie", "").split(";", 1)[0]
            csrf_token = json.loads(raw_login)["csrf_token"]
            adm_hdrs = {
                "Content-Type": "application/json",
                "Cookie": cookie_pair,
                "X-CSRF-Token": csrf_token,
            }

            st_node, _, raw_node = _http_request(
                f"{adm_base}/api/dns/node",
                method="POST",
                headers=adm_hdrs,
                body=json.dumps(
                    {
                        "node_id": "node-hoster-1",
                        "name": "Германия (Основной)",
                        "country_code": "de",
                        "country_locked": True,
                        "role": "exit",
                        "dns_sort_order": 10,
                        "dns_description": "Быстрый прямой узел",
                        "dns_hidden": False,
                        "is_cdn": False,
                    }
                ).encode(),
            )
            self.assertEqual(st_node, 200)

            # Verify state.env on disk was synchronously updated and locked!
            parsed_env = parse_env_file(state_env_path)
            self.assertEqual(parsed_env["SERVER_COUNTRY"], "DE")
            self.assertEqual(parsed_env["SERVER_COUNTRY_LOCKED"], "1")
            self.assertEqual(parsed_env["MESH_ROLE"], "exit")
            self.assertEqual(parsed_env["MESH_NODE_NAME"], "Германия (Основной)")
            self.assertEqual(parsed_env["DNS_NODE_HIDDEN"], "0")

            # Subsequent automated GeoIP upsert_node(role='ru_relay', country_code='RU') MUST NOT overwrite locked DE/exit!
            after_auto = db1.upsert_node(
                node_id="node-hoster-1",
                name="Германия (Основной)",
                role="ru_relay",
                country_code="RU",
                public_ip="45.90.10.20",
                base_domain="de-hoster.example.net",
                dns_domain="dns.de-hoster.example.net",
            )
            self.assertEqual(after_auto["country_code"], "DE")
            self.assertEqual(after_auto["role"], "exit")
            self.assertEqual(after_auto["country_locked"], 1)
            self.assertEqual(after_auto["dns_sort_order"], 10)
            self.assertEqual(after_auto["dns_description"], "Быстрый прямой узел")

            # 3. Add 2 external DNS servers via Web Admin (one regular, one custom-path /p2 marked is_cdn=True)
            st_e1, _, raw_e1 = _http_request(
                f"{adm_base}/api/dns/external",
                method="POST",
                headers=adm_hdrs,
                body=json.dumps(
                    {
                        "action": "create",
                        "name": "Comss DNS",
                        "doh_url": "https://dns.comss.one",
                        "description": "ИИ и игры",
                        "country_code": "NL",
                        "is_cdn": False,
                    }
                ).encode(),
            )
            self.assertEqual(st_e1, 200)
            ext1_id = json.loads(raw_e1)["dns_id"]

            st_e2, _, raw_e2 = _http_request(
                f"{adm_base}/api/dns/external",
                method="POST",
                headers=adm_hdrs,
                body=json.dumps(
                    {
                        "action": "create",
                        "name": "ControlD Backup",
                        "doh_url": "https://dns.controld.com/p2",
                        "description": "Резервный через CDN",
                        "is_cdn": True,
                    }
                ).encode(),
            )
            self.assertEqual(st_e2, 200)
            ext2_id = json.loads(raw_e2)["dns_id"]

            # Move ext2 up above ext1 via /api/dns/external action=move
            st_mv, _, _ = _http_request(
                f"{adm_base}/api/dns/external",
                method="POST",
                headers=adm_hdrs,
                body=json.dumps({"action": "move", "dns_id": ext2_id, "direction": "up"}).encode(),
            )
            self.assertEqual(st_mv, 200)

            # Toggle dns_allow_auto=True via /api/dns/settings
            st_set, _, raw_set = _http_request(
                f"{adm_base}/api/dns/settings",
                method="POST",
                headers=adm_hdrs,
                body=json.dumps({"dns_allow_auto": True}).encode(),
            )
            self.assertEqual(st_set, 200)
            self.assertTrue(json.loads(raw_set)["dns_settings"]["dns_allow_auto"])

            # 4. Verify client bootstrap order: Combain nodes (sort 10 -> 50), then External DNS (ext2 -> ext1)
            st_boot, _, raw_boot = _http_request(
                f"{base}/api/v1/client/bootstrap",
                headers={"X-Sub-Token": user["sub_token"]},
            )
            self.assertEqual(st_boot, 200)
            boot = json.loads(raw_boot)
            self.assertTrue(boot["dns_allow_auto"])
            ids_order = [item["node_id"] for item in boot["smart_dns"]]
            self.assertEqual(ids_order, ["node-hoster-1", "node-fi-2", f"ext:{ext2_id}", f"ext:{ext1_id}"])

            ext2_entry = boot["smart_dns"][2]
            self.assertEqual(ext2_entry["source"], "external")
            self.assertTrue(ext2_entry["is_cdn"])
            self.assertEqual(ext2_entry["doh"], "https://dns.controld.com/p2")
            self.assertEqual(ext2_entry["dot_hostname"], "")
            self.assertEqual(ext2_entry["ip"], "")

            # 5. Fetch .mobileconfig for custom-path external DoH without IP (`ext:<ext2_id>`)
            ext2_mcfg_url = boot["ios_mobileconfig_urls"][f"ext:{ext2_id}"]
            mcfg_qs = urllib.parse.urlsplit(ext2_mcfg_url).query
            mc_st, _, mc_bytes = _http_request(f"{base}/api/v1/client/apple-doh.mobileconfig?{mcfg_qs}")
            self.assertEqual(mc_st, 200)
            plist = plistlib.loads(mc_bytes)
            dns_settings = plist["PayloadContent"][0]["DNSSettings"]
            self.assertEqual(dns_settings["ServerURL"], "https://dns.controld.com/p2")
            self.assertNotIn("ServerAddresses", dns_settings)

            # 6. Hide Combain node from DNS list -> omitted from smart_dns, but kept in mirrors!
            db1.configure_node("node-hoster-1", dns_hidden=1)
            _, _, raw_boot_hid = _http_request(
                f"{base}/api/v1/client/bootstrap",
                headers={"X-Sub-Token": user["sub_token"]},
            )
            boot_hid = json.loads(raw_boot_hid)
            self.assertNotIn("node-hoster-1", [item["node_id"] for item in boot_hid["smart_dns"]])
            self.assertIn("https://de-hoster.example.net", boot_hid["mirrors"])

            # 7. Replicate full delta to peer db2 and verify LWW convergence + tombstone deletion
            stats_first = db2.merge_delta(db1.export_delta(0))
            self.assertEqual(stats_first["external_dns_applied"], 2)
            self.assertEqual(stats_first["cluster_settings_applied"], 1)
            self.assertTrue(db2.get_dns_allow_auto())
            self.assertEqual(db2.get_node("node-hoster-1")["country_locked"], 1)
            self.assertEqual(db2.get_node("node-hoster-1")["dns_hidden"], 1)
            self.assertEqual(len(db2.list_external_dns()), 2)

            # Delete ext1 on db1 and merge to db2
            db1.delete_external_dns(ext1_id)
            db2.merge_delta(db1.export_delta(0))
            self.assertEqual([e["dns_id"] for e in db2.list_external_dns()], [ext2_id])

            # Also verify CLI subcommands: ext-dns-list, ext-dns-add, dns-set-auto, node-configure
            buf_cli = io.StringIO()
            with redirect_stdout(buf_cli):
                rc_add = combain_mesh.main(
                    [
                        "--db", str(state_dir / "mesh.db"),
                        "--state-dir", str(state_dir),
                        "--json",
                        "ext-dns-add",
                        "--name", "CLI Quad9",
                        "--doh-url", "https://dns.quad9.net/dns-query",
                        "--country", "CH",
                        "--no-sync",
                    ]
                )
            self.assertEqual(rc_add, 0)
            self.assertEqual(json.loads(buf_cli.getvalue())["country_code"], "CH")
        finally:
            srv.stop()
            db1.close()
            db2.close()

    def test_default_external_dns_starter_pack_idempotency_and_lww(self) -> None:
        """
        Verify starter DNS pack (Comss.one, Xbox DNS, Cloudflare, Google, AdGuard, Quad9):
        - `ensure_default_external_dns(restore_deleted=False)` seeds 6 entries once (`updated_at=1`).
        - Admin deletions (`deleted=1`) and edits (`updated_at > 1`) are never overwritten on subsequent runs.
        - `ensure_default_external_dns(restore_deleted=True)` revives deleted presets without touching edited active ones.
        """
        db_a = MeshDB(self.tmpdir / "pack_a.db")
        db_b = MeshDB(self.tmpdir / "pack_b.db")
        try:
            seeded_1 = db_a.ensure_default_external_dns(restore_deleted=False)
            self.assertEqual(seeded_1, 6)
            seeded_2 = db_a.ensure_default_external_dns(restore_deleted=False)
            self.assertEqual(seeded_2, 0)

            items = db_a.list_external_dns()
            ids = [x["dns_id"] for x in items]
            self.assertEqual(
                ids,
                [
                    "preset-comss",
                    "preset-xbox",
                    "preset-cloudflare",
                    "preset-google",
                    "preset-adguard",
                    "preset-quad9",
                ],
            )

            # Admin customizes Comss title and deletes Quad9
            db_a.update_external_dns("preset-comss", name="Comss Custom")
            db_a.delete_external_dns("preset-quad9")

            # Daemon restart must NOT re-add deleted Quad9 or overwrite Comss Custom
            self.assertEqual(db_a.ensure_default_external_dns(restore_deleted=False), 0)
            self.assertEqual(db_a.get_external_dns("preset-comss")["name"], "Comss Custom")
            self.assertEqual(len(db_a.list_external_dns()), 5)

            # Peer B also starts with default pack (`updated_at=1`) and receives delta from A -> LWW applies!
            db_b.ensure_default_external_dns(restore_deleted=False)
            db_b.merge_delta(db_a.export_delta(0))
            self.assertEqual(db_b.get_external_dns("preset-comss")["name"], "Comss Custom")
            self.assertNotIn("preset-quad9", [x["dns_id"] for x in db_b.list_external_dns()])

            # Explicit admin restore (`restore_deleted=True`) revives only deleted Quad9 while preserving Comss Custom
            revived = db_a.ensure_default_external_dns(restore_deleted=True)
            self.assertEqual(revived, 1)
            self.assertEqual(len(db_a.list_external_dns()), 6)
            self.assertEqual(db_a.get_external_dns("preset-comss")["name"], "Comss Custom")
        finally:
            db_a.close()
            db_b.close()

    def test_multi_inbound_xui_unique_email_and_twoway_https_mesh_register(self) -> None:
        """
        Regression test for:
        1) `sqlite3.IntegrityError: UNIQUE constraint failed: client_traffics.email` when 3x-ui has 4 VLESS inbounds
           and `client_traffics.email` enforces a global UNIQUE constraint across all inbounds.
        2) Two-way `POST /api/v1/client/mesh-register` (HMAC-SHA256 authenticated on both :8443 and :8445)
           automatically reconciling the joining server's `wg_pubkey` into the old server's `wg-mesh0.conf`
           and returning the old server's full users/DNS/nodes delta signed with `MESH_SECRET`.
        """
        from scripts.mesh.mesh_sync import (
            MESH_REGISTER_HTTPS_PATH,
            MeshSyncEngine,
            sign_mesh_request,
            sync_local_xui_clients,
            verify_mesh_request,
        )

        # --- Part 1: 4 VLESS inbounds with global UNIQUE(email) on client_traffics ---
        xui_path = self.tmpdir / "multi_inb_xui.db"
        conn = sqlite3.connect(str(xui_path))
        try:
            conn.executescript(
                """
                CREATE TABLE inbounds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    protocol TEXT,
                    settings TEXT
                );
                CREATE TABLE client_traffics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    inbound_id INTEGER,
                    enable INTEGER,
                    email TEXT UNIQUE,
                    up INTEGER,
                    down INTEGER,
                    expiry_time INTEGER,
                    total INTEGER,
                    reset INTEGER,
                    last_online INTEGER,
                    all_time INTEGER
                );
                """
            )
            for idx, base_email in enumerate(("vk-xhttp", "vk-ws", "ya-xhttp", "ya-ws"), start=1):
                settings = json.dumps({"clients": [{"id": f"admin-{idx}", "email": base_email}]})
                conn.execute("INSERT INTO inbounds (protocol, settings) VALUES ('vless', ?)", (settings,))
                conn.execute(
                    "INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) "
                    "VALUES (?, 1, ?, 0, 0, 0, 0, 0)",
                    (idx, base_email),
                )
            # Pre-seed an orphan row on inbound 3 to prove existing `mesh_owner` never triggers UNIQUE crash
            conn.execute(
                "INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total, reset) "
                "VALUES (3, 1, 'mesh_owner', 0, 0, 0, 0, 0)"
            )
            conn.commit()
        finally:
            conn.close()

        old_db = MeshDB(self.tmpdir / "old_usa.db")
        new_db = MeshDB(self.tmpdir / "new_eu.db")
        wg_conf_old = self.tmpdir / "wg-mesh0.conf"
        wg_conf_old.write_text(
            "[Interface]\nAddress = 10.99.0.1/24\nListenPort = 51829\nPrivateKey = AAAA_OLD_PRIV\n",
            encoding="utf-8",
        )

        secret = "cluster-shared-secret-2026-xyz"
        srv_old = None
        try:
            old_node = old_db.upsert_node(
                node_id="node-usa",
                name="USA",
                role="exit",
                public_ip="80.66.75.131",
                country_code="US",
                country_locked=1,
                mesh_ip="10.99.0.1",
                base_domain="usa.example.net",
                dns_domain="dns.usa.example.net",
                wg_pubkey="PUBKEY_USA_11111111111111111111111111111111=",
                wg_port=51829,
                status="online",
            )
            owner = old_db.create_user(username="owner", max_devices=5)
            friend = old_db.create_user(username="friend", max_devices=3)

            # Must sync both users across all 4 VLESS inbounds without UNIQUE constraint error!
            cnt1 = sync_local_xui_clients(old_db, xui_db_path=xui_path)
            self.assertEqual(cnt1, 2)
            # Idempotent second run + after disabling one user
            old_db.set_user_enabled("friend", False)
            cnt2 = sync_local_xui_clients(old_db, xui_db_path=xui_path)
            self.assertEqual(cnt2, 1)

            chk = sqlite3.connect(str(xui_path))
            try:
                rows = chk.execute(
                    "SELECT inbound_id, email, enable FROM client_traffics WHERE email LIKE 'mesh_%' ORDER BY inbound_id, email"
                ).fetchall()
                enabled_owner = [r for r in rows if r[1].startswith("mesh_owner") and r[2] == 1]
                disabled_friend = [r for r in rows if r[1].startswith("mesh_friend") and r[2] == 0]
                self.assertEqual(len(enabled_owner), 4)
                self.assertEqual(len(disabled_friend), 4)
            finally:
                chk.close()

            # --- Part 2: Two-way HTTPS `/api/v1/client/mesh-register` auto-registers new WG peer ---
            eng_old = MeshSyncEngine(
                old_db,
                old_node["node_id"],
                secret,
                xui_db_path=xui_path,
                wg_conf_path=wg_conf_old,
            )
            srv_old = MeshAPIServer(
                old_db,
                old_node["node_id"],
                secret,
                bind_host="127.0.0.1",
                port=0,
                sync_engine=eng_old,
            )
            srv_old.start()
            base_url = f"http://127.0.0.1:{srv_old.actual_port}"

            new_node = new_db.upsert_node(
                node_id="node-nl",
                name="Netherlands",
                role="exit",
                public_ip="185.10.20.30",
                country_code="NL",
                mesh_ip="10.99.0.2",
                base_domain="nl.example.net",
                dns_domain="dns.nl.example.net",
                wg_pubkey="PUBKEY_NL_222222222222222222222222222222222=",
                wg_port=51829,
                status="online",
            )

            reg_payload = {
                "sender_node_id": new_node["node_id"],
                "since_ms": 0,
                "delta": new_db.export_delta(0),
            }
            reg_body = json.dumps(reg_payload, separators=(",", ":")).encode("utf-8")
            sig, ts_str = sign_mesh_request(secret, "POST", MESH_REGISTER_HTTPS_PATH, reg_body)

            # Verify wrong secret is rejected with 401
            bad_sig, _ = sign_mesh_request("wrong-secret", "POST", MESH_REGISTER_HTTPS_PATH, reg_body)
            st_bad, _, _ = _http_request(
                f"{base_url}{MESH_REGISTER_HTTPS_PATH}",
                method="POST",
                body=reg_body,
                headers={"X-Mesh-Sig": bad_sig, "X-Mesh-Timestamp": ts_str, "X-Combain-Tls-Port": "8445"},
            )
            self.assertEqual(st_bad, 401)

            # Valid HMAC succeeds even on port :8445 (`SynthSni` IP listener)!
            st_ok, resp_hdrs, resp_raw = _http_request(
                f"{base_url}{MESH_REGISTER_HTTPS_PATH}",
                method="POST",
                body=reg_body,
                headers={
                    "X-Mesh-Sig": sig,
                    "X-Mesh-Timestamp": ts_str,
                    "X-Mesh-Node-Id": new_node["node_id"],
                    "X-Combain-Tls-Port": "8445",
                },
            )
            self.assertEqual(st_ok, 200)
            hdr_ci = {k.lower(): v for k, v in resp_hdrs.items()}
            self.assertTrue(
                verify_mesh_request(
                    secret,
                    "RESP",
                    MESH_REGISTER_HTTPS_PATH,
                    resp_raw,
                    hdr_ci.get("x-mesh-sig"),
                    hdr_ci.get("x-mesh-timestamp"),
                )
            )

            # Old server automatically added New Server to its mesh.db AND its wg-mesh0.conf!
            self.assertIsNotNone(old_db.get_node("node-nl"))
            wg_text = wg_conf_old.read_text(encoding="utf-8")
            self.assertIn("PublicKey = PUBKEY_NL_222222222222222222222222222222222=", wg_text)
            self.assertIn("AllowedIPs = 10.99.0.2/32", wg_text)
            self.assertIn("Endpoint = 185.10.20.30:51829", wg_text)

            # New server merges returned delta and immediately gets `owner` user from Old server!
            resp_json = json.loads(resp_raw.decode("utf-8"))
            new_db.merge_delta(resp_json["delta"])
            self.assertEqual(new_db.get_user_by_username("owner")["uuid"], owner["uuid"])
            self.assertEqual(new_db.get_node("node-usa")["base_domain"], "usa.example.net")
        finally:
            if "eng_old" in locals():
                eng_old.stop()
            if srv_old is not None:
                srv_old.stop()
            old_db.close()
            new_db.close()

    # ------------------------------------------------------------------
    # 8. 3-Mode DNS Rule Groups, WG/WARP Bypass, Live AdGuard/SNIProxy
    #    Reconcile, Fail-Open Watchdog & 1-Click Single-Use Admin SSO Jump
    # ------------------------------------------------------------------

    def test_dns_rules_three_modes_wg_bypass_live_reconcile_and_admin_sso_jump(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        import urllib.parse
        from scripts.mesh.api_server import create_admin_sso_ticket
        from scripts.py_helpers.warp_manager import check_wg_tunnel_health, parse_custom_wg_conf

        # 1. Verify safe custom WireGuard .conf parser (strips PostUp, clamps MTU=1280, blocks loops)
        k_priv = base64.b64encode(b"\x11" * 32).decode("ascii")
        k_pub = base64.b64encode(b"\x22" * 32).decode("ascii")
        safe_parsed = parse_custom_wg_conf(
            f"[Interface]\n"
            f"PrivateKey = {k_priv}\n"
            f"Address = 10.66.66.2/32, fd42:42:42::2/128\n"
            f"DNS = 1.1.1.1, 9.9.9.9\n"
            f"MTU = 1420\n"
            f"PostUp = rm -rf /tmp/evil\n"
            f"[Peer]\n"
            f"PublicKey = {k_pub}\n"
            f"Endpoint = 199.242.187.5:51820\n",
            own_ips={"80.66.75.131"},
        )
        self.assertEqual(safe_parsed["mtu"], 1280)
        self.assertEqual(safe_parsed["address_v4"], "10.66.66.2/32")
        self.assertEqual(safe_parsed["endpoint"], "199.242.187.5:51820")

        for bad_ep in ("127.0.0.1:51820", "10.99.0.2:51829", "80.66.75.131:51820", "localhost:51820"):
            with self.assertRaises(ValueError):
                parse_custom_wg_conf(
                    f"[Interface]\nPrivateKey = {k_priv}\nAddress = 10.66.66.2/32\n"
                    f"[Peer]\nPublicKey = {k_pub}\nEndpoint = {bad_ep}\n",
                    own_ips={"80.66.75.131"},
                )

        # 2. Spin up mock AdGuard Home HTTP control API (:3000 equivalent) to verify live zero-downtime push
        agh_state: dict = {"user_rules": ["||manual.keep.test^"]}

        class _MockAghHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/control/filtering/status":
                    raw = json.dumps({"enabled": True, "user_rules": agh_state["user_rules"]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                if self.path == "/control/filtering/set_rules":
                    ln = int(self.headers.get("Content-Length") or 0)
                    data = json.loads(self.rfile.read(ln).decode("utf-8"))
                    agh_state["user_rules"] = list(data.get("rules") or [])
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"OK")
                else:
                    self.send_response(404)
                    self.end_headers()

        agh_srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockAghHandler)
        agh_thread = threading.Thread(target=agh_srv.serve_forever, daemon=True)
        agh_thread.start()
        agh_url = f"http://127.0.0.1:{agh_srv.server_address[1]}"

        # 3. Prepare 2 cluster nodes: USA (with legacy custom/excluded files) and GERMAN
        usa_dir = self.tmpdir / "usa_state"
        de_dir = self.tmpdir / "de_state"
        usa_dir.mkdir(parents=True, exist_ok=True)
        de_dir.mkdir(parents=True, exist_ok=True)

        (usa_dir / "state.env").write_text(
            'BASE_DOMAIN="usa.example.net"\nSERVER_IP="80.66.75.131"\nAGH_USER="dnsadmin"\nAGH_PASS="secret"\n',
            encoding="utf-8",
        )
        (usa_dir / "custom_geo_domains.list").write_text("cursor.com\n", encoding="utf-8")
        (usa_dir / "excluded_geo_domains.list").write_text("2ip.ru\n", encoding="utf-8")
        (de_dir / "state.env").write_text(
            'BASE_DOMAIN="german.example.net"\n'
            'SERVER_IP="199.242.187.5"\n'
            'NGINX_INTERNAL_PP_PORT="8446"     # Внутренний порт Nginx с PROXY protocol (честный клиентский IP от sniproxy)\n',
            encoding="utf-8",
        )

        usa_sni_conf = usa_dir / "sniproxy.conf"
        de_sni_conf = de_dir / "sniproxy.conf"
        trace_healthy = {"ok": True, "ip": "104.28.201.99", "loc": "US", "warp": "on"}

        def _mock_warp_api(url: str, *, method: str = "GET", payload=None, bearer_token: str = ""):
            if method == "POST" and url.endswith("/reg"):
                return {
                    "id": "reg-usa-001",
                    "token": "tok-usa-secret",
                    "account": {"warp_plus": False},
                    "config": {
                        "interface": {"addresses": {"v4": "172.16.0.2"}},
                        "peers": [{"public_key": k_pub, "endpoint": {"v4": "162.159.192.1:2408"}}],
                    },
                }
            if method == "PUT" and url.endswith("/account"):
                return {"warp_plus": True}
            return {
                "id": "reg-usa-001",
                "account": {"warp_plus": True},
                "config": {"interface": {"addresses": {"v4": "172.16.0.2"}}},
            }

        def _mock_trace_prober():
            if trace_healthy["ok"]:
                return True, {"ip": trace_healthy["ip"], "loc": trace_healthy["loc"], "warp": trace_healthy["warp"]}, ""
            return False, {}, "handshake timeout"

        def _noop_netns_applier(_sdir: Path, _prof: dict, _ep: str) -> None:
            pass

        db_usa = MeshDB(usa_dir / "mesh.db")
        db_de = MeshDB(de_dir / "mesh.db")
        srv_usa = MeshAPIServer(
            db_usa,
            "node-usa",
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=0,
            state_dir=usa_dir,
            users_admin_path="adm-usa-secret",
            admin_username="admin",
            admin_password="UsaPassword123!",
            admin_fail_delay_sec=0.0,
            agh_api_base_url=agh_url,
            sniproxy_conf_path=usa_sni_conf,
            warp_http_requester=_mock_warp_api,
            warp_trace_prober=_mock_trace_prober,
            warp_netns_applier=_noop_netns_applier,
        )
        srv_de = MeshAPIServer(
            db_de,
            "node-de",
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=0,
            state_dir=de_dir,
            users_admin_path="adm-de-different",
            admin_username="admin",
            admin_password="GermanDifferentPassword999!",
            admin_fail_delay_sec=0.0,
            agh_api_base_url="",
            sniproxy_conf_path=de_sni_conf,
        )
        srv_usa.start()
        srv_de.start()
        try:
            usa_adm = f"http://127.0.0.1:{srv_usa.actual_port}/adm-usa-secret"
            de_adm = f"http://127.0.0.1:{srv_de.actual_port}/adm-de-different"

            db_usa.upsert_node(
                node_id="node-usa",
                name="USA",
                role="exit",
                country_code="US",
                country_locked=1,
                public_ip="80.66.75.131",
                mesh_ip="10.99.0.1",
                base_domain="usa.example.net",
                dns_domain="dns.usa.example.net",
                admin_path="adm-usa-secret",
            )
            db_de.upsert_node(
                node_id="node-de",
                name="GERMAN",
                role="exit",
                country_code="DE",
                country_locked=1,
                public_ip="199.242.187.5",
                mesh_ip="10.99.0.2",
                base_domain="german.example.net",
                dns_domain="dns.german.example.net",
                admin_path="adm-de-different",
            )
            db_usa.merge_delta(db_de.export_delta(0))
            db_de.merge_delta(db_usa.export_delta(0))
            client_user = db_usa.create_user(username="ivan", access_code="k7m9-p4x2-v8n3")

            # Login to USA Web Admin
            st_l, hdr_l, raw_l = _http_request(
                f"{usa_adm}/api/login",
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"username": "admin", "password": "UsaPassword123!"}).encode(),
            )
            self.assertEqual(st_l, 200)
            usa_cookie = hdr_l.get("Set-Cookie", "").split(";", 1)[0]
            usa_csrf = json.loads(raw_l)["csrf_token"]
            usa_hdrs = {"Content-Type": "application/json", "Cookie": usa_cookie, "X-CSRF-Token": usa_csrf}

            # Verify /api/overview contract: 11 builtin groups + migrated custom_user group, 2ip.ru in disabled_domains,
            # can_jump=True on GERMAN, and ZERO admin_path leak!
            st_ov, _, raw_ov = _http_request(f"{usa_adm}/api/overview", headers={"Cookie": usa_cookie})
            self.assertEqual(st_ov, 200)
            ov = json.loads(raw_ov)
            self.assertNotIn(b"adm-de-different", raw_ov)
            nodes_by_id = {n["node_id"]: n for n in ov["nodes"]}
            self.assertFalse(nodes_by_id["node-usa"]["can_jump"])
            self.assertTrue(nodes_by_id["node-de"]["can_jump"])

            groups_by_id = {g["group_id"]: g for g in ov["dns_rules"]["groups"]}
            self.assertIn("google_gemini", groups_by_id)
            self.assertIn("openai", groups_by_id)
            self.assertIn("custom_user", groups_by_id)
            self.assertIn("cursor.com", groups_by_id["custom_user"]["domains"])
            self.assertIn("2ip.ru", groups_by_id["ip_checkers"]["disabled_domains"])

            #Also verify client bootstrap NEVER leaks admin_path
            _, _, raw_cboot = _http_request(
                f"http://127.0.0.1:{srv_usa.actual_port}/api/v1/client/bootstrap",
                headers={"X-Sub-Token": client_user["sub_token"]},
            )
            self.assertNotIn(b"adm-usa-secret", raw_cboot)
            self.assertNotIn(b"adm-de-different", raw_cboot)

            # 4. Switch Google Gemini -> wg (with auto_enable_bypass) and ip_checkers -> direct on USA!
            # Default 1-click auto-provision on US node activates `opera_auto` (`AM` -> `127.0.0.1:14444`),
            # then explicit `enable_warp` switches to `warp_auto` (`10.200.99.2:14443`).
            st_modes, _, raw_modes = _http_request(
                f"{usa_adm}/api/dns/rules",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps(
                    {
                        "action": "set_local_modes",
                        "auto_enable_warp": True,
                        "modes": {
                            "google_gemini": "wg",
                            "openai": "proxy",
                            "ip_checkers": "direct",
                        },
                    }
                ).encode(),
            )
            self.assertEqual(st_modes, 200)
            ov_opera_auto = json.loads(raw_modes)["overview"]
            self.assertEqual(ov_opera_auto["wg_local"]["mode"], "opera_auto")
            self.assertEqual(ov_opera_auto["wg_local"]["opera_region"], "AM")
            self.assertEqual(ov_opera_auto["wg_local"]["status"], "active")
            self.assertIn(r"^gemini\.google\.com$ 127.0.0.1:14444", usa_sni_conf.read_text(encoding="utf-8"))

            st_ew, _, raw_ew = _http_request(
                f"{usa_adm}/api/dns/wg-tunnel",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps({"action": "enable_warp"}).encode(),
            )
            self.assertEqual(st_ew, 200)
            ov_after = json.loads(raw_ew)["overview"]
            self.assertEqual(ov_after["wg_local"]["mode"], "warp_auto")
            self.assertEqual(ov_after["wg_local"]["status"], "active")
            self.assertEqual(ov_after["wg_local"]["exit_ip"], "104.28.201.99")

            # Verify live AdGuard Home push via HTTP API preserved manual rule and rewrote Gemini+OpenAI, NOT ip_checkers!
            self.assertIn("||manual.keep.test^", agh_state["user_rules"])
            self.assertIn("||gemini.google.com^$dnsrewrite=NOERROR;A;80.66.75.131", agh_state["user_rules"])
            self.assertIn("||chatgpt.com^$dnsrewrite=NOERROR;A;80.66.75.131", agh_state["user_rules"])
            self.assertNotIn("||2ip.io^$dnsrewrite=NOERROR;A;80.66.75.131", agh_state["user_rules"])

            # Verify sniproxy.conf routes Gemini to 10.200.99.2:14443 (NO proxy_protocol!), OpenAI to *:443,
            # excludes 2ip.io, and has NO hardcoded .*google\.com$ catch-all!
            sni_txt = usa_sni_conf.read_text(encoding="utf-8")
            self.assertIn(r"^gemini\.google\.com$ 10.200.99.2:14443", sni_txt)
            self.assertIn(r".*\.gemini\.google\.com$ 10.200.99.2:14443", sni_txt)
            self.assertNotIn("10.200.99.2:14443 proxy_protocol", sni_txt)
            self.assertIn(r"^chatgpt\.com$ *:443", sni_txt)
            self.assertIn(r".*\.chatgpt\.com$ *:443", sni_txt)
            self.assertNotIn("2ip\\.io", sni_txt)
            self.assertNotIn(".*google\\.com$", sni_txt)

            # 5. Add custom group + test domain cleaning, duplicate rejection, and @@||sub^$dnsrewrite exception!
            st_cg, _, raw_cg = _http_request(
                f"{usa_adm}/api/dns/rules",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps(
                    {
                        "action": "create_group",
                        "name": "Dev Tools",
                        "raw_domains": "https://*.Windsurf.com/download, example-parent.org, sub.example-parent.org",
                        "local_mode": "proxy",
                    }
                ).encode(),
            )
            self.assertEqual(st_cg, 200)
            new_gid = json.loads(raw_cg)["group_id"]

            # Duplicate domain across groups (`chatgpt.com` already in `openai`) -> 400 invalid_dns_rule
            st_dup_dom, _, _ = _http_request(
                f"{usa_adm}/api/dns/rules",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps({"action": "add_domains", "group_id": new_gid, "raw_domains": "chatgpt.com"}).encode(),
            )
            self.assertEqual(st_dup_dom, 400)

            # Disable `sub.example-parent.org` inside `Dev Tools` while `example-parent.org` stays active ->
            # AdGuard Home MUST receive `@@||sub.example-parent.org^$dnsrewrite` exception!
            st_tog, _, _ = _http_request(
                f"{usa_adm}/api/dns/rules",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps(
                    {
                        "action": "toggle_domain",
                        "group_id": new_gid,
                        "domain": "sub.example-parent.org",
                        "disabled": True,
                    }
                ).encode(),
            )
            self.assertEqual(st_tog, 200)
            self.assertIn("@@||sub.example-parent.org^$dnsrewrite", agh_state["user_rules"])

            # 6. Simulate WARP handshake failure -> watchdog Fail-Open switches Gemini to *:443 in sniproxy.conf!
            trace_healthy["ok"] = False
            st_chk, _, raw_chk = _http_request(
                f"{usa_adm}/api/dns/wg-tunnel",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps({"action": "check"}).encode(),
            )
            self.assertEqual(st_chk, 200)
            self.assertEqual(json.loads(raw_chk)["wg_local"]["status"], "degraded")
            sni_failopen = usa_sni_conf.read_text(encoding="utf-8")
            self.assertIn(r"^gemini\.google\.com$ *:443", sni_failopen)
            self.assertNotIn("10.200.99.2:14443", sni_failopen)

            # Restore WARP health -> Gemini routes back through 10.200.99.2:14443!
            trace_healthy["ok"] = True
            _http_request(
                f"{usa_adm}/api/dns/wg-tunnel",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps({"action": "check"}).encode(),
            )
            self.assertIn(r"^gemini\.google\.com$ 10.200.99.2:14443", usa_sni_conf.read_text(encoding="utf-8"))

            # 6b. Switch WG Bypass source on USA to foreign cluster peer `node-de` (`10.99.0.2:443`) ->
            # Gemini routes directly over wg-mesh0 `10.99.0.2:443` while OpenAI stays `*:443`!
            st_peer_wg, _, raw_peer_wg = _http_request(
                f"{usa_adm}/api/dns/wg-tunnel",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps({"action": "set_mesh_peer", "peer_node_id": "node-de"}).encode(),
            )
            self.assertEqual(st_peer_wg, 200)
            peer_wg_body = json.loads(raw_peer_wg)
            self.assertEqual(peer_wg_body["wg_local"]["mode"], "mesh_peer")
            self.assertEqual(peer_wg_body["wg_local"]["exit_country"], "DE")
            sni_mesh_peer = usa_sni_conf.read_text(encoding="utf-8")
            self.assertIn(r"^gemini\.google\.com$ 10.99.0.2:443", sni_mesh_peer)
            self.assertIn(r"^chatgpt\.com$ *:443", sni_mesh_peer)

            # 7. Sync LWW delta to GERMAN: catalog (Dev Tools + windsurf.com) is shared,
            # while GERMAN keeps its own independent toggle (`google_gemini == "proxy"`)!
            db_de.merge_delta(db_usa.export_delta(0))
            de_modes = db_de.get_node_dns_modes("node-de")
            usa_modes_seen_on_de = db_de.get_node_dns_modes("node-usa")
            self.assertEqual(de_modes["google_gemini"], "proxy")
            self.assertEqual(usa_modes_seen_on_de["google_gemini"], "wg")
            self.assertIn("windsurf.com", db_de.get_dns_rule_group(new_gid)["domains"])

            # 8. 1-Click Admin SSO Jump from USA -> GERMAN (even though GERMAN has a different password & admin_path!)
            st_jmp, _, raw_jmp = _http_request(
                f"{usa_adm}/api/admin/jump-node",
                method="POST",
                headers=usa_hdrs,
                body=json.dumps({"target_node_id": "node-de", "tab": "rules"}).encode(),
            )
            self.assertEqual(st_jmp, 200)
            redir_url = json.loads(raw_jmp)["redirect_url"]
            self.assertTrue(redir_url.startswith("https://german.example.net/adm-de-different/api/sso-consume?"))
            sso_qs = urllib.parse.urlsplit(redir_url).query

            # Wrong destination node (`USA` trying to consume ticket minted for `GERMAN`) -> 401!
            st_wrong_dst, _, _ = _http_request(f"{usa_adm}/api/sso-consume?{sso_qs}")
            self.assertEqual(st_wrong_dst, 401)

            # Valid first consumption on GERMAN -> 200 CSP-nonced bounce page + SameSite=Strict session cookie!
            st_sso_ok, hdr_sso, raw_sso = _http_request(
                f"{de_adm}/api/sso-consume?{sso_qs}",
                headers={"X-Forwarded-Proto": "https"},
            )
            self.assertEqual(st_sso_ok, 200)
            de_cookie = hdr_sso.get("Set-Cookie", "")
            self.assertTrue(de_cookie.startswith("__Host-combain_adm="))
            self.assertIn("SameSite=Strict", de_cookie)
            self.assertIn("script-src 'nonce-", hdr_sso.get("Content-Security-Policy", ""))
            self.assertIn(b'window.location.replace("/adm-de-different/#rules")', raw_sso)

            # Session cookie from SSO grants full access to GERMAN's /api/overview!
            de_cookie_pair = de_cookie.split(";", 1)[0]
            st_de_ov, _, raw_de_ov = _http_request(f"{de_adm}/api/overview", headers={"Cookie": de_cookie_pair})
            self.assertEqual(st_de_ov, 200)
            de_ov = json.loads(raw_de_ov)
            self.assertEqual(de_ov["server"]["local_node_id"], "node-de")

            # Replay of the exact same SSO ticket a 2nd time -> 401 sso_ticket_already_used!
            st_replay, _, raw_replay = _http_request(f"{de_adm}/api/sso-consume?{sso_qs}")
            self.assertEqual(st_replay, 401)
            self.assertEqual(json.loads(raw_replay)["error"], "sso_ticket_already_used")

            # Expired SSO ticket -> 401!
            expired_tok = create_admin_sso_ticket(
                TEST_SECRET,
                src_node_id="node-usa",
                dst_node_id="node-de",
                admin_user="admin",
                ttl_sec=5,
                now_ts=int(time.time()) - 60,
            )
            st_exp, _, _ = _http_request(f"{de_adm}/api/sso-consume?ticket={expired_tok}&tab=rules")
            self.assertEqual(st_exp, 401)
        finally:
            srv_usa.stop()
            srv_de.stop()
            agh_srv.shutdown()
            agh_srv.server_close()
            db_usa.close()
            db_de.close()

    def test_multi_engine_opera_custom_proxy_3tier_failover_transit_sni_and_xray_sync(self) -> None:
        """
        End-to-end verification of universal `🟣 Байпас` (`opera_auto` / `custom_proxy` / `mesh_peer` / `WG`),
        `<state_dir>/warp/sni_bridge.json` contract, 3-Tier Watchdog Failover + 2-Probe Anti-Flap Switchback,
        `transit_sni_domains` on cluster exit peers, server-side Xray `combain-bypass` (`127.0.0.1:14445`),
        and `/u-json/<token>` split-tunnel exclusions (`2ip.ru`, `ifconfig.me`).
        """
        from scripts.py_helpers.warp_manager import check_wg_tunnel_health, reconcile_local_dns_routing
        from scripts.py_helpers.xui_db_manager import ensure_schema

        base_tmp = Path(self._tmp.name)
        usa_dir = base_tmp / "multi_usa"
        de_dir = base_tmp / "multi_de"
        usa_dir.mkdir(parents=True, exist_ok=True)
        de_dir.mkdir(parents=True, exist_ok=True)
        usa_sni_conf = usa_dir / "sniproxy.conf"
        de_sni_conf = de_dir / "sniproxy.conf"
        usa_xui_db = usa_dir / "x-ui.db"

        # Initialize empty 3x-ui SQLite DB on USA (explicit `.close()` for Windows file-lock safety)
        xconn0 = sqlite3.connect(str(usa_xui_db))
        try:
            ensure_schema(xconn0)
        finally:
            xconn0.close()

        (usa_dir / "state.env").write_text(
            'SERVER_IP="80.66.75.131"  # inline comment test\n'
            'BASE_DOMAIN="usa.example.net"\n'
            'DNS_DOMAIN="dns.usa.example.net"\n'
            'NGINX_INTERNAL_PP_PORT="8446"   # inline comment after quote\n'
            'USERS_ADMIN_USER="admin"\n'
            'USERS_ADMIN_PASS="UsaPass123!"\n',
            encoding="utf-8",
        )
        (de_dir / "state.env").write_text(
            'SERVER_IP="199.242.187.5"\n'
            'BASE_DOMAIN="german.example.net"\n'
            'DNS_DOMAIN="dns.german.example.net"\n',
            encoding="utf-8",
        )

        proxy_health = {"ok": True, "ip": "77.111.246.38", "loc": "US"}
        peer_health = {"10.99.0.2:443": True}
        applied_opera_regions: list[str] = []

        def _mock_opera_applier(_sdir: Path, reg: str) -> None:
            applied_opera_regions.append(reg)

        def _mock_proxy_prober(
            upstream_type: str,
            host: str,
            port: int,
            username: str = "",
            password: str = "",
            timeout_sec: float = 7.0,
        ) -> tuple[bool, dict[str, str], str]:
            if not proxy_health["ok"]:
                return False, {}, f"{upstream_type}://{host}:{port} unreachable"
            return True, {"ip": proxy_health["ip"], "loc": proxy_health["loc"]}, ""

        def _mock_peer_tcp(ep: str) -> tuple[bool, str]:
            if peer_health.get(ep, False):
                return True, ""
            return False, f"peer {ep} down"

        db_usa = MeshDB(usa_dir / "mesh.db")
        db_de = MeshDB(de_dir / "mesh.db")
        srv_usa = MeshAPIServer(
            db_usa,
            "node-usa",
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=0,
            state_dir=usa_dir,
            users_admin_path="adm-usa",
            admin_username="admin",
            admin_password="UsaPass123!",
            admin_fail_delay_sec=0.0,
            agh_api_base_url="",
            sniproxy_conf_path=usa_sni_conf,
            xui_db_path=usa_xui_db,
            opera_applier=_mock_opera_applier,
            proxy_trace_prober=_mock_proxy_prober,
            peer_tcp_prober=_mock_peer_tcp,
        )
        srv_usa.start()
        try:
            db_usa.upsert_node(
                node_id="node-usa",
                name="USA",
                role="exit",
                country_code="US",
                country_locked=1,
                public_ip="80.66.75.131",
                mesh_ip="10.99.0.1",
                base_domain="usa.example.net",
                dns_domain="dns.usa.example.net",
                xhttp_path="xh-usa",
                ws_path="ws-usa",
            )
            db_de.upsert_node(
                node_id="node-de",
                name="GERMAN",
                role="exit",
                country_code="DE",
                country_locked=1,
                public_ip="199.242.187.5",
                mesh_ip="10.99.0.2",
                base_domain="german.example.net",
                dns_domain="dns.german.example.net",
                xhttp_path="xh-de",
                ws_path="ws-de",
            )
            db_usa.merge_delta(db_de.export_delta(0))
            db_de.merge_delta(db_usa.export_delta(0))
            user = db_usa.create_user(username="tester", access_code="p9k4-m2x7-v5n8")

            usa_adm = f"http://127.0.0.1:{srv_usa.actual_port}/adm-usa"
            st_l, hdr_l, raw_l = _http_request(
                f"{usa_adm}/api/login",
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"username": "admin", "password": "UsaPass123!"}).encode(),
            )
            self.assertEqual(st_l, 200)
            cookie = hdr_l.get("Set-Cookie", "").split(";", 1)[0]
            csrf = json.loads(raw_l)["csrf_token"]
            hdrs = {"Content-Type": "application/json", "Cookie": cookie, "X-CSRF-Token": csrf}

            # 1. Verify frozen `wg_local` overview fields (`recommended_opera_region == "AM"` on US node)
            _, _, raw_ov0 = _http_request(f"{usa_adm}/api/overview", headers={"Cookie": cookie})
            ov0 = json.loads(raw_ov0)
            self.assertEqual(ov0["wg_local"]["recommended_opera_region"], "AM")
            self.assertEqual(ov0["wg_local"]["failover_policy"], "cluster_then_direct")

            # Enable `google_gemini` + `ip_checkers` in `wg` mode and un-disable `2ip.ru` to test `.ru` JSON sub exclusion!
            _http_request(
                f"{usa_adm}/api/dns/rules",
                method="POST",
                headers=hdrs,
                body=json.dumps(
                    {
                        "action": "toggle_domain",
                        "group_id": "ip_checkers",
                        "domain": "2ip.ru",
                        "disabled": False,
                    }
                ).encode(),
            )
            st_m, _, raw_m = _http_request(
                f"{usa_adm}/api/dns/rules",
                method="POST",
                headers=hdrs,
                body=json.dumps(
                    {
                        "action": "set_local_modes",
                        "auto_enable_bypass": True,
                        "modes": {"google_gemini": "wg", "ip_checkers": "wg"},
                    }
                ).encode(),
            )
            self.assertEqual(st_m, 200)
            wg_after_auto = json.loads(raw_m)["overview"]["wg_local"]
            self.assertEqual(wg_after_auto["mode"], "opera_auto")
            self.assertEqual(wg_after_auto["opera_region"], "AM")
            self.assertEqual(wg_after_auto["exit_ip"], "77.111.246.38")
            self.assertEqual(wg_after_auto["exit_country"], "US")
            self.assertIn("AM", applied_opera_regions)

            # Verify `<state_dir>/warp/sni_bridge.json` matches frozen Section 2.2 contract
            bridge_path = usa_dir / "warp" / "sni_bridge.json"
            self.assertTrue(bridge_path.is_file())
            bridge_cfg = json.loads(bridge_path.read_text(encoding="utf-8"))
            self.assertEqual(bridge_cfg["sni_listen_port"], 14444)
            self.assertEqual(bridge_cfg["xray_socks_port"], 14445)
            self.assertEqual(bridge_cfg["upstream_type"], "http_connect")
            self.assertEqual(bridge_cfg["upstream_host"], "127.0.0.1")
            self.assertEqual(bridge_cfg["upstream_port"], 14080)
            self.assertIn("gemini.google.com", bridge_cfg["allowed_domains"])
            self.assertIn("2ip.io", bridge_cfg["allowed_domains"])
            self.assertIn(r"^gemini\.google\.com$ 127.0.0.1:14444", usa_sni_conf.read_text(encoding="utf-8"))

            # 2. Verify Xray `x-ui.db` synced `combain-bypass` (`127.0.0.1:14445`) & `udp:443` QUIC block above it!
            xconn1 = sqlite3.connect(str(usa_xui_db))
            try:
                raw_tpl = xconn1.execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchone()[0]
            finally:
                xconn1.close()
            xtpl = json.loads(raw_tpl)
            self.assertEqual(xtpl["outbounds"][0]["tag"], "direct")
            bypass_obs = [o for o in xtpl["outbounds"] if o.get("tag") == "combain-bypass"]
            self.assertEqual(len(bypass_obs), 1)
            self.assertEqual(bypass_obs[0]["protocol"], "socks")
            self.assertEqual(bypass_obs[0]["settings"]["servers"][0]["port"], 14445)

            xrules = xtpl["routing"]["rules"]
            rule_tags = [r.get("ruleTag") for r in xrules if r.get("ruleTag")]
            self.assertIn("combain_quic_block", rule_tags)
            self.assertIn("combain_telemetry_block", rule_tags)
            self.assertIn("combain_bypass_wg", rule_tags)
            self.assertLess(rule_tags.index("combain_quic_block"), rule_tags.index("combain_bypass_wg"))
            wg_rule = next(r for r in xrules if r.get("ruleTag") == "combain_bypass_wg")
            self.assertEqual(wg_rule["network"], "tcp")
            self.assertIn("domain:gemini.google.com", wg_rule["domain"])
            # Active `ifconfig.me` in `ip_checkers` MUST NOT be blocked by `combain_telemetry_block`!
            tel_rule = next(r for r in xrules if r.get("ruleTag") == "combain_telemetry_block")
            self.assertNotIn("domain:ifconfig.me", tel_rule["domain"])

            # 3. Verify `/u-json/<token>` excludes `2ip.ru` & `ifconfig.me` from client `direct` / `block`!
            st_uj, _, raw_uj = _http_request(f"http://127.0.0.1:{srv_usa.actual_port}/u-json/{user['sub_token']}")
            self.assertEqual(st_uj, 200)
            uj_docs = json.loads(raw_uj)
            usa_doc = next(d for d in uj_docs if "USA" in d["remarks"])
            client_rules = usa_doc["routing"]["rules"]
            block_domains = [
                dom
                for r in client_rules
                if r.get("outboundTag") == "block" and isinstance(r.get("domain"), list)
                for dom in r["domain"]
            ]
            self.assertNotIn("domain:ifconfig.me", block_domains)
            proxy_rule_idx = next(
                i
                for i, r in enumerate(client_rules)
                if r.get("outboundTag") == "proxy"
                and isinstance(r.get("domain"), list)
                and "domain:2ip.ru" in r["domain"]
                and "domain:ifconfig.me" in r["domain"]
            )
            direct_ru_idx = next(
                i
                for i, r in enumerate(client_rules)
                if r.get("outboundTag") == "direct"
                and isinstance(r.get("domain"), list)
                and any("regexp:" in d for d in r["domain"])
            )
            self.assertLess(proxy_rule_idx, direct_ru_idx)

            # 4. Test `set_custom_proxy` SSRF rejection + secret masking!
            for bad_url in (
                "socks5://127.0.0.1:1080",
                "socks5://10.99.0.2:1080",
                "http://80.66.75.131:8080",
                "ftp://89.187.169.42:21",
            ):
                st_bad, _, _ = _http_request(
                    f"{usa_adm}/api/dns/wg-tunnel",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps({"action": "set_custom_proxy", "proxy_url": bad_url}).encode(),
                )
                self.assertEqual(st_bad, 400, f"Expected 400 for unsafe proxy URL {bad_url}")

            proxy_health["ip"] = "89.187.169.42"
            proxy_health["loc"] = "US"
            st_cp, _, raw_cp = _http_request(
                f"{usa_adm}/api/dns/wg-tunnel",
                method="POST",
                headers=hdrs,
                body=json.dumps(
                    {
                        "action": "set_custom_proxy",
                        "proxy_url": "socks5://vipuser:TopSecretPass99!@89.187.169.42:1080",
                    }
                ).encode(),
            )
            self.assertEqual(st_cp, 200)
            self.assertNotIn(b"TopSecretPass99!", raw_cp)
            cp_body = json.loads(raw_cp)
            self.assertEqual(cp_body["wg_local"]["mode"], "custom_proxy")
            self.assertEqual(cp_body["wg_local"]["masked_proxy_url"], "socks5://***@89.187.169.42:1080")
            self.assertTrue(cp_body["wg_local"]["has_custom_proxy"])
            self.assertNotIn("TopSecretPass99!", json.dumps(db_usa.export_delta(0)))
            bridge_cp = json.loads(bridge_path.read_text(encoding="utf-8"))
            self.assertEqual(bridge_cp["upstream_type"], "socks5")
            self.assertEqual(bridge_cp["upstream_password"], "TopSecretPass99!")
            # Main sniproxy.conf still points to `127.0.0.1:14444` without changing!
            self.assertIn(r"^gemini\.google\.com$ 127.0.0.1:14444", usa_sni_conf.read_text(encoding="utf-8"))

            # 5. Test 3-Tier Watchdog Survivability Chain + 2-Probe Anti-Flap Switchback!
            # Tier 1 fails -> Tier 2 (`failover_peer` -> `GERMAN` `10.99.0.2:443`) activates!
            proxy_health["ok"] = False
            peer_health["10.99.0.2:443"] = True
            st_fb1, _, raw_fb1 = _http_request(
                f"{usa_adm}/api/dns/wg-tunnel",
                method="POST",
                headers=hdrs,
                body=json.dumps({"action": "check"}).encode(),
            )
            self.assertEqual(st_fb1, 200)
            wg_fb1 = json.loads(raw_fb1)["wg_local"]
            self.assertEqual(wg_fb1["mode"], "custom_proxy")
            self.assertEqual(wg_fb1["status"], "failover_peer")
            self.assertEqual(wg_fb1["failover_peer_name"], "GERMAN")
            self.assertEqual(wg_fb1["exit_country"], "DE")
            self.assertIn(r"^gemini\.google\.com$ 10.99.0.2:443", usa_sni_conf.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(bridge_path.read_text(encoding="utf-8"))["upstream_type"], "mesh_peer")

            # Tier 2 peer ALSO goes down -> Tier 3 (`degraded` -> `*:443` Fail-Open) activates!
            peer_health["10.99.0.2:443"] = False
            st_fb2, _, raw_fb2 = _http_request(
                f"{usa_adm}/api/dns/wg-tunnel",
                method="POST",
                headers=hdrs,
                body=json.dumps({"action": "check"}).encode(),
            )
            self.assertEqual(st_fb2, 200)
            self.assertEqual(json.loads(raw_fb2)["wg_local"]["status"], "degraded")
            self.assertIn(r"^gemini\.google\.com$ *:443", usa_sni_conf.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(bridge_path.read_text(encoding="utf-8"))["upstream_type"], "direct")

            # Anti-Flap Switchback in background watchdog (`explicit_manual_check=False`):
            # 1st healthy probe stays `degraded` (`transitioned == False`), 2nd consecutive probe restores `active`!
            proxy_health["ok"] = True
            wg_h1, trans1 = check_wg_tunnel_health(
                usa_dir,
                role="exit",
                node_country="US",
                db=db_usa,
                local_node_id="node-usa",
                explicit_manual_check=False,
                proxy_prober=_mock_proxy_prober,
                tcp_prober=_mock_peer_tcp,
            )
            self.assertFalse(trans1)
            self.assertEqual(wg_h1["status"], "degraded")

            wg_h2, trans2 = check_wg_tunnel_health(
                usa_dir,
                role="exit",
                node_country="US",
                db=db_usa,
                local_node_id="node-usa",
                explicit_manual_check=False,
                proxy_prober=_mock_proxy_prober,
                tcp_prober=_mock_peer_tcp,
            )
            self.assertTrue(trans2)
            self.assertEqual(wg_h2["status"], "active")
            reconcile_local_dns_routing(
                db_usa,
                usa_dir,
                local_node_id="node-usa",
                agh_api_base_url="",
                sniproxy_conf_path=usa_sni_conf,
                xui_db_path=usa_xui_db,
            )
            self.assertIn(r"^gemini\.google\.com$ 127.0.0.1:14444", usa_sni_conf.read_text(encoding="utf-8"))

            # 6. Verify `transit_sni_domains` on `GERMAN`: even if `GERMAN` sets `google_gemini` locally to `"direct"`,
            # `GERMAN` still accepts `gemini.google.com` in `sniproxy.conf` (`*:443`) WITHOUT rewriting local AdGuard DNS!
            db_de.merge_delta(db_usa.export_delta(0))
            db_de.set_node_dns_modes("node-de", {"google_gemini": "direct"})
            comp_de = db_de.compile_effective_node_routing("node-de", wg_tunnel_active=False)
            self.assertNotIn("gemini.google.com", comp_de["all_rewritten_domains"])
            self.assertIn("gemini.google.com", comp_de["transit_sni_domains"])
            self.assertIn("gemini.google.com", comp_de["proxy_domains"])
            reconcile_local_dns_routing(
                db_de,
                de_dir,
                local_node_id="node-de",
                agh_api_base_url="",
                sniproxy_conf_path=de_sni_conf,
            )
            self.assertIn(r"^gemini\.google\.com$ *:443", de_sni_conf.read_text(encoding="utf-8"))
        finally:
            srv_usa.stop()
            db_usa.close()
            db_de.close()

    def test_opera_server_discovery_ping_sort_manual_pin_and_same_region_self_heal(self) -> None:
        """
        Verify Opera server discovery, ping sorting, manual server pinning, and intra-region self-heal:
          1. `list_opera_servers` strips `Proxy-Authorization` secrets, filters non-global IPs,
             measures parallel TCP pings, and sorts reachable servers ascending by `ping_ms` (offline last).
          2. `enable_opera` with `server_override` rejects loopback/RFC1918/flag-injection/arbitrary hosts (`400`),
             pins a valid Opera server (`77.111.246.61:443`), and exposes `opera_server_override` + `is_pinned`.
          3. If a manually pinned Opera IP dies, `check_wg_tunnel_health` automatically falls back to auto-fastest
             in the SAME Opera region (`AM`) before dropping to another country's cluster peer.
        """
        from scripts.py_helpers.warp_manager import check_wg_tunnel_health

        sdir = self.tmpdir / "opera_pin_node"
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "state.env").write_text(
            'SERVER_IP="80.66.75.131"\n'
            'BASE_DOMAIN="usa.example.net"\n'
            'DNS_DOMAIN="dns.usa.example.net"\n'
            'USERS_ADMIN_USER="admin"\n'
            'USERS_ADMIN_PASS="PinPass123!"\n',
            encoding="utf-8",
        )
        sni_conf = sdir / "sniproxy.conf"
        sni_conf.write_text("# init\n", encoding="utf-8")

        applied_calls: list[tuple[str, str]] = []
        active_opera_override = {"val": ""}
        dead_overrides: set[str] = set()

        def _opera_applier_3arg(_d: Path, reg: str, srv_override: str = "") -> None:
            applied_calls.append((reg, srv_override))
            active_opera_override["val"] = srv_override

        def _opera_list_runner(reg: str) -> str:
            return (
                "Proxy login: SECRET_OPERA_LOGIN_DO_NOT_LEAK\n"
                "Proxy password: SECRET_JWT_PASSWORD_DO_NOT_LEAK\n"
                "Proxy-Authorization: Basic U0VDUkVUX0JBU0lDX1RPS0VO\n\n"
                "country_code,country_name,host,ip_address,port\n"
                f"{reg},Americas,am0.sec-tunnel.com,77.111.246.38,443\n"
                f"{reg},Americas,am1.sec-tunnel.com,77.111.246.61,443\n"
                f"{reg},Americas,am2.sec-tunnel.com,77.111.246.99,443\n"
                f"{reg},Internal,bad.sec-tunnel.com,127.0.0.1,443\n"
            )

        ping_table = {
            "77.111.246.38": 42,
            "77.111.246.61": 11,
            "77.111.246.99": None,  # offline
        }

        def _opera_ping_prober(ip: str, _port: int) -> int | None:
            return ping_table.get(ip)

        def _proxy_prober(
            _utype: str,
            _host: str,
            _port: int,
            _u: str = "",
            _p: str = "",
            timeout_sec: float = 7.0,
        ) -> tuple[bool, dict[str, str], str]:
            cur_ov = active_opera_override["val"]
            if cur_ov and cur_ov in dead_overrides:
                return False, {}, f"pinned {cur_ov} offline"
            ip_out = cur_ov.split(":", 1)[0] if cur_ov else "77.111.246.61"
            return True, {"ip": ip_out, "loc": "US"}, ""

        db = MeshDB(sdir / "mesh.db")
        srv = MeshAPIServer(
            db,
            "node-usa",
            TEST_SECRET,
            bind_host="127.0.0.1",
            port=0,
            state_dir=sdir,
            users_admin_path="adm-pin",
            admin_username="admin",
            admin_password="PinPass123!",
            admin_fail_delay_sec=0.0,
            agh_api_base_url="",
            sniproxy_conf_path=sni_conf,
            opera_applier=_opera_applier_3arg,
            opera_list_runner=_opera_list_runner,
            opera_ping_prober=_opera_ping_prober,
            proxy_trace_prober=_proxy_prober,
        )
        srv.start()
        try:
            db.upsert_node(
                node_id="node-usa",
                name="USA",
                role="exit",
                country_code="US",
                country_locked=1,
                public_ip="80.66.75.131",
                mesh_ip="10.99.0.1",
                base_domain="usa.example.net",
                dns_domain="dns.usa.example.net",
            )
            adm = f"http://127.0.0.1:{srv.actual_port}/adm-pin"
            st_l, hdr_l, raw_l = _http_request(
                f"{adm}/api/login",
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"username": "admin", "password": "PinPass123!"}).encode(),
            )
            self.assertEqual(st_l, 200)
            cookie = hdr_l.get("Set-Cookie", "").split(";", 1)[0]
            csrf = json.loads(raw_l)["csrf_token"]
            hdrs = {"Content-Type": "application/json", "Cookie": cookie, "X-CSRF-Token": csrf}

            # 1. Discover & sort Opera servers by ascending ping (offline last), zero secret leakage
            st_ls, _, raw_ls = _http_request(
                f"{adm}/api/dns/wg-tunnel",
                method="POST",
                headers=hdrs,
                body=json.dumps({"action": "list_opera_servers", "region": "AM"}).encode(),
            )
            self.assertEqual(st_ls, 200)
            self.assertNotIn(b"SECRET_OPERA_LOGIN", raw_ls)
            self.assertNotIn(b"SECRET_JWT_PASSWORD", raw_ls)
            self.assertNotIn(b"U0VDUkVUX0JBU0lDX1RPS0VO", raw_ls)
            ls_body = json.loads(raw_ls)
            self.assertEqual(ls_body["region"], "AM")
            servers = ls_body["servers"]
            self.assertEqual(
                [(s["ip"], s["ping_ms"], s["reachable"]) for s in servers],
                [
                    ("77.111.246.61", 11, True),
                    ("77.111.246.38", 42, True),
                    ("77.111.246.99", None, False),
                ],
            )

            # 2. Reject unsafe manual overrides (loopback, RFC1918, CLI flag injection, non-Opera domain)
            for bad_srv in (
                "127.0.0.1:443",
                "10.99.0.2:443",
                "-socks-mode",
                "77.111.246.61:443 -verbosity 10",
                "evil.example.com:443",
            ):
                st_bad, _, _ = _http_request(
                    f"{adm}/api/dns/wg-tunnel",
                    method="POST",
                    headers=hdrs,
                    body=json.dumps(
                        {"action": "enable_opera", "region": "AM", "server_override": bad_srv}
                    ).encode(),
                )
                self.assertEqual(st_bad, 400, f"Expected 400 for unsafe server_override={bad_srv!r}")

            # 3. Manually pin `77.111.246.38:443`
            st_pin, _, raw_pin = _http_request(
                f"{adm}/api/dns/wg-tunnel",
                method="POST",
                headers=hdrs,
                body=json.dumps(
                    {"action": "enable_opera", "region": "AM", "server_override": "77.111.246.38:443"}
                ).encode(),
            )
            self.assertEqual(st_pin, 200)
            wg_pin = json.loads(raw_pin)["wg_local"]
            self.assertEqual(wg_pin["mode"], "opera_auto")
            self.assertEqual(wg_pin["opera_region"], "AM")
            self.assertEqual(wg_pin["opera_server_override"], "77.111.246.38:443")
            self.assertEqual(wg_pin["exit_ip"], "77.111.246.38")
            self.assertEqual(applied_calls[-1], ("AM", "77.111.246.38:443"))

            # Subsequent scan highlights `77.111.246.38:443` as `is_pinned` and `is_active_exit`
            _, _, raw_ls2 = _http_request(
                f"{adm}/api/dns/wg-tunnel",
                method="POST",
                headers=hdrs,
                body=json.dumps({"action": "list_opera_servers", "region": "AM"}).encode(),
            )
            s38 = next(s for s in json.loads(raw_ls2)["servers"] if s["ip"] == "77.111.246.38")
            self.assertTrue(s38["is_pinned"])
            self.assertTrue(s38["is_active_exit"])

            # 4. Pinned IP `77.111.246.38:443` goes offline -> Watchdog self-heals to Auto-Fastest in SAME region `AM`!
            dead_overrides.add("77.111.246.38:443")
            wg_healed, transitioned = check_wg_tunnel_health(
                sdir,
                role="exit",
                node_country="US",
                db=db,
                local_node_id="node-usa",
                explicit_manual_check=True,
                opera_applier=_opera_applier_3arg,
                proxy_prober=_proxy_prober,
            )
            self.assertFalse(transitioned)  # stayed active without ever dropping!
            self.assertEqual(wg_healed["status"], "active")
            self.assertEqual(wg_healed["opera_region"], "AM")
            self.assertEqual(wg_healed["opera_server_override"], "")
            self.assertEqual(wg_healed["exit_ip"], "77.111.246.61")
            self.assertEqual(applied_calls[-1], ("AM", ""))
        finally:
            srv.stop()
            db.close()


if __name__ == "__main__":
    unittest.main()
