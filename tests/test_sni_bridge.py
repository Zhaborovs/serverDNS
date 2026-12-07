import asyncio
import base64
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.py_helpers.sni_proxy_bridge import (  # noqa: E402
    SniBridgeServer,
    extract_tls_client_hello_sni,
    is_domain_allowed,
    probe_proxy_trace,
)


def build_synthetic_client_hello(
    sni: str | None,
    *,
    pq_padding_bytes: int = 0,
    split_records: int = 1,
) -> bytes:
    """
    Build a valid RFC 8446 TLS 1.3 ClientHello wire buffer:
      - Optional large `key_share`-like dummy extension (`0x0033`) BEFORE `server_name` (`0x0000`)
        to simulate post-quantum ML-KEM-768 / X25519Kyber768ClientHello (>2–4 KiB).
      - Optional splitting of the Handshake payload across `split_records` TLSPlaintext (`0x16`) records.
    """
    exts = bytearray()
    if pq_padding_bytes > 0:
        dummy_payload = b"K" * pq_padding_bytes
        exts.extend(struct.pack("!HH", 0x0033, len(dummy_payload)))
        exts.extend(dummy_payload)

    if sni is not None:
        host_bytes = sni.encode("utf-8")
        # server_name_list: NameType(1)=0x00 + HostNameLen(2) + HostName
        sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
        sni_ext_body = struct.pack("!H", len(sni_entry)) + sni_entry
        exts.extend(struct.pack("!HH", 0x0000, len(sni_ext_body)))
        exts.extend(sni_ext_body)

    # supported_versions extension (0x002b)
    exts.extend(struct.pack("!HHB", 0x002B, 3, 2) + b"\x03\x04")

    legacy_version = b"\x03\x03"
    client_random = bytes(range(32))
    session_id = b"\x20" + (b"\xaa" * 32)
    cipher_suites = struct.pack("!HHH", 4, 0x1301, 0x1302)
    comp_methods = b"\x01\x00"
    ext_block = struct.pack("!H", len(exts)) + bytes(exts)

    ch_body = legacy_version + client_random + session_id + cipher_suites + comp_methods + ext_block
    hs_msg = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body

    if split_records <= 1:
        return b"\x16\x03\x01" + struct.pack("!H", len(hs_msg)) + hs_msg

    out = bytearray()
    step = max(1, len(hs_msg) // split_records)
    offset = 0
    while offset < len(hs_msg):
        frag = hs_msg[offset : offset + step]
        out.extend(b"\x16\x03\x01" + struct.pack("!H", len(frag)) + frag)
        offset += step
    return bytes(out)


class MockUpstreamProxies:
    """In-process `asyncio` mock HTTP CONNECT and SOCKS5 servers recording proxy requests and echoing/serving payloads."""

    def __init__(self, *, expected_user: str = "", expected_pass: str = "") -> None:
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.connect_requests: list[tuple[str, int]] = []
        self.received_initial_payloads: list[bytes] = []
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start_http_connect(self) -> int:
        self._server = await asyncio.start_server(self._handle_http_connect, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def start_socks5(self) -> int:
        self._server = await asyncio.start_server(self._handle_socks5, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def start_raw_echo(self, tag: bytes = b"RAW-UPSTREAM:") -> int:
        async def _handle_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                first = await asyncio.wait_for(reader.read(65536), timeout=3.0)
                if first:
                    self.received_initial_payloads.append(first)
                    writer.write(tag + first[:32])
                    await writer.drain()
                while True:
                    more = await reader.read(16384)
                    if not more:
                        break
                    writer.write(b"ECHO:" + more)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        self._server = await asyncio.start_server(_handle_raw, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _serve_tunneled_stream(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, tag: str) -> None:
        first = await asyncio.wait_for(reader.read(65536), timeout=3.0)
        if not first:
            return
        self.received_initial_payloads.append(first)
        if first.startswith(b"GET /cdn-cgi/trace "):
            body = f"fl=21f\nip=77.111.246.38\nloc=US\nwarp=off\nvia={tag}\n"
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/plain\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
                f"{body}"
            ).encode("utf-8")
            writer.write(resp)
            await writer.drain()
            return

        # Echo back digest/header + bidirectional stream chunks
        writer.write(f"TUNNELED-VIA-{tag}:len={len(first)}\n".encode("utf-8"))
        await writer.drain()
        while True:
            chunk = await reader.read(16384)
            if not chunk:
                break
            writer.write(b"PONG:" + chunk)
            await writer.drain()

    async def _handle_http_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3.0)
            lines = raw_hdr.decode("latin-1").split("\r\n")
            req_parts = lines[0].split(" ")
            if len(req_parts) < 2 or req_parts[0] != "CONNECT":
                writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                await writer.drain()
                return

            if self.expected_user or self.expected_pass:
                exp_tok = base64.b64encode(f"{self.expected_user}:{self.expected_pass}".encode("utf-8")).decode("ascii")
                exp_hdr = f"proxy-authorization: basic {exp_tok}"
                if not any(ln.strip().lower() == exp_hdr.lower() for ln in lines[1:]):
                    writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    await writer.drain()
                    return

            host_str, port_str = req_parts[1].rsplit(":", 1)
            self.connect_requests.append((host_str.strip("[]"), int(port_str)))
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()

            await self._serve_tunneled_stream(reader, writer, "HTTP_CONNECT")
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_socks5(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ver, nmethods = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
            if ver != 0x05:
                return
            methods = await asyncio.wait_for(reader.readexactly(nmethods), timeout=3.0)
            need_auth = bool(self.expected_user or self.expected_pass)
            if need_auth:
                if 0x02 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    return
                writer.write(b"\x05\x02")
                await writer.drain()
                a_ver = (await asyncio.wait_for(reader.readexactly(1), timeout=3.0))[0]
                u_len = (await asyncio.wait_for(reader.readexactly(1), timeout=3.0))[0]
                user = (await asyncio.wait_for(reader.readexactly(u_len), timeout=3.0)).decode("utf-8")
                p_len = (await asyncio.wait_for(reader.readexactly(1), timeout=3.0))[0]
                pw = (await asyncio.wait_for(reader.readexactly(p_len), timeout=3.0)).decode("utf-8")
                if a_ver != 0x01 or user != self.expected_user or pw != self.expected_pass:
                    writer.write(b"\x01\x01")
                    await writer.drain()
                    return
                writer.write(b"\x01\x00")
                await writer.drain()
            else:
                writer.write(b"\x05\x00")
                await writer.drain()

            r_ver, cmd, _rsv, atyp = await asyncio.wait_for(reader.readexactly(4), timeout=3.0)
            if r_ver != 0x05 or cmd != 0x01:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                return

            if atyp == 0x03:
                d_len = (await asyncio.wait_for(reader.readexactly(1), timeout=3.0))[0]
                host = (await asyncio.wait_for(reader.readexactly(d_len), timeout=3.0)).decode("ascii")
            elif atyp == 0x01:
                host = socket.inet_ntop(socket.AF_INET, await asyncio.wait_for(reader.readexactly(4), timeout=3.0))
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6, await asyncio.wait_for(reader.readexactly(16), timeout=3.0))
            else:
                return
            port = int.from_bytes(await asyncio.wait_for(reader.readexactly(2), timeout=3.0), "big")
            self.connect_requests.append((host, port))

            writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x10\x80")
            await writer.drain()
            await self._serve_tunneled_stream(reader, writer, "SOCKS5")
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class TestSniParserAndAllowlist(unittest.TestCase):
    def test_extract_standard_and_post_quantum_client_hello(self) -> None:
        ch_basic = build_synthetic_client_hello("Gemini.Google.COM.")
        self.assertEqual(extract_tls_client_hello_sni(ch_basic), "gemini.google.com")

        # 3.8 KiB Post-Quantum ML-KEM / Kyber key_share placed before SNI extension
        ch_pq = build_synthetic_client_hello("aistudio.google.com", pq_padding_bytes=3800)
        self.assertGreater(len(ch_pq), 3850)
        self.assertEqual(extract_tls_client_hello_sni(ch_pq), "aistudio.google.com")

        # Multi-record Post-Quantum ClientHello split across 3 TLSPlaintext (0x16) records
        ch_multi = build_synthetic_client_hello("antigravity.google", pq_padding_bytes=4200, split_records=3)
        self.assertEqual(extract_tls_client_hello_sni(ch_multi), "antigravity.google")

    def test_extract_sni_rejects_invalid_and_ip_literals(self) -> None:
        ch_full = build_synthetic_client_hello("gemini.google.com", pq_padding_bytes=1200)
        # Truncated mid-handshake must return None
        self.assertIsNone(extract_tls_client_hello_sni(ch_full[:40]))
        self.assertIsNone(extract_tls_client_hello_sni(ch_full[:-15]))

        # Non-TLS HTTP traffic
        self.assertIsNone(extract_tls_client_hello_sni(b"GET / HTTP/1.1\r\nHost: gemini.google.com\r\n\r\n"))
        self.assertIsNone(extract_tls_client_hello_sni(b""))

        # Missing SNI extension or IP literal inside SNI
        self.assertIsNone(extract_tls_client_hello_sni(build_synthetic_client_hello(None)))
        self.assertIsNone(extract_tls_client_hello_sni(build_synthetic_client_hello("80.66.75.131")))
        self.assertIsNone(extract_tls_client_hello_sni(build_synthetic_client_hello("2001:4860:4860::8888")))

    def test_is_domain_allowed_exact_and_dot_boundary(self) -> None:
        allowed = ["gemini.google.com", "2ip.io", "googleapis.com"]
        self.assertTrue(is_domain_allowed("gemini.google.com", allowed))
        self.assertTrue(is_domain_allowed("GEMINI.GOOGLE.COM.", allowed))
        self.assertTrue(is_domain_allowed("pro.gemini.google.com", allowed))
        self.assertTrue(is_domain_allowed("generativelanguage.googleapis.com", allowed))

        # Must reject dot-boundary spoofing, unlisted domains, empty strings, and IP literals
        self.assertFalse(is_domain_allowed("fakegemini.google.com", allowed))
        self.assertFalse(is_domain_allowed("google.com", allowed))
        self.assertFalse(is_domain_allowed("evil.org", allowed))
        self.assertFalse(is_domain_allowed("", allowed))
        self.assertFalse(is_domain_allowed("127.0.0.1", allowed))
        self.assertFalse(is_domain_allowed("2a0d:6c2:6::1", allowed))
        self.assertFalse(is_domain_allowed("gemini.google.com", []))


class TestSniBridgeAsyncEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def test_fragmented_pq_client_hello_over_http_connect_and_allowlist_block(self) -> None:
        mock_http = MockUpstreamProxies(expected_user="opera", expected_pass="sec-token")
        await mock_http.start_http_connect()

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "sni_bridge.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "sni_listen_host": "127.0.0.1",
                        "sni_listen_port": 0,
                        "xray_socks_host": "127.0.0.1",
                        "xray_socks_port": 0,
                        "allowed_domains": ["gemini.google.com", "2ip.io"],
                        "upstream_type": "http_connect",
                        "upstream_host": "127.0.0.1",
                        "upstream_port": mock_http.port,
                        "upstream_username": "opera",
                        "upstream_password": "sec-token",
                    }
                ),
                encoding="utf-8",
            )

            bridge = SniBridgeServer(cfg_path)
            await bridge.start()
            try:
                self.assertGreater(bridge.sni_port, 0)
                self.assertGreater(bridge.socks_port, 0)

                # 1. Disallowed SNI must be dropped BEFORE touching upstream proxy
                bad_hello = build_synthetic_client_hello("unlisted-evil.example.com")
                r_bad, w_bad = await asyncio.open_connection("127.0.0.1", bridge.sni_port)
                w_bad.write(bad_hello)
                await w_bad.drain()
                eof_data = await asyncio.wait_for(r_bad.read(1024), timeout=2.0)
                self.assertEqual(eof_data, b"")
                w_bad.close()
                await w_bad.wait_closed()
                self.assertEqual(len(mock_http.connect_requests), 0)

                # 2. Allowed 3.6 KiB Post-Quantum ClientHello split across 4 fragmented TCP chunks (11B + 18B + 600B + rest)
                pq_hello = build_synthetic_client_hello("gemini.google.com", pq_padding_bytes=3600)
                reader, writer = await asyncio.open_connection("127.0.0.1", bridge.sni_port)
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                cuts = [0, 11, 29, 629, len(pq_hello)]
                for i in range(len(cuts) - 1):
                    writer.write(pq_hello[cuts[i] : cuts[i + 1]])
                    await writer.drain()
                    await asyncio.sleep(0.01)

                banner = await asyncio.wait_for(reader.readline(), timeout=3.0)
                self.assertEqual(
                    banner,
                    f"TUNNELED-VIA-HTTP_CONNECT:len={len(pq_hello)}\n".encode("utf-8"),
                )
                self.assertEqual(mock_http.connect_requests, [("gemini.google.com", 443)])
                self.assertEqual(mock_http.received_initial_payloads[0], pq_hello)

                # Verify bidirectional TCP splicing after ClientHello
                writer.write(b"tls-app-data-frame-123")
                await writer.drain()
                pong = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                self.assertEqual(pong, b"PONG:tls-app-data-frame-123")

                writer.close()
                await writer.wait_closed()
            finally:
                await bridge.stop()
                await mock_http.stop()

    async def test_xray_local_socks5_port_and_hot_reload_to_authenticated_socks5(self) -> None:
        mock_http = MockUpstreamProxies()
        await mock_http.start_http_connect()

        mock_socks = MockUpstreamProxies(expected_user="us_res", expected_pass="p@ss99")
        await mock_socks.start_socks5()

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "sni_bridge.json"
            base_cfg = {
                "sni_listen_host": "127.0.0.1",
                "sni_listen_port": 0,
                "xray_socks_host": "127.0.0.1",
                "xray_socks_port": 0,
                "allowed_domains": ["2ip.io", "ifconfig.me"],
                "upstream_type": "http_connect",
                "upstream_host": "127.0.0.1",
                "upstream_port": mock_http.port,
                "upstream_username": "",
                "upstream_password": "",
            }
            cfg_path.write_text(json.dumps(base_cfg), encoding="utf-8")

            bridge = SniBridgeServer(cfg_path)
            await bridge.start()
            try:
                # 1. Connect via Xray local SOCKS5 (:14445) to non-443 HTTP port (`ifconfig.me:80`)
                r1, w1 = await asyncio.open_connection("127.0.0.1", bridge.socks_port)
                w1.write(b"\x05\x01\x00")
                await w1.drain()
                self.assertEqual(await asyncio.wait_for(r1.readexactly(2), timeout=2.0), b"\x05\x00")

                dom = b"ifconfig.me"
                w1.write(b"\x05\x01\x00\x03" + bytes([len(dom)]) + dom + struct.pack("!H", 80))
                await w1.drain()
                rep1 = await asyncio.wait_for(r1.readexactly(10), timeout=2.0)
                self.assertEqual(rep1[:2], b"\x05\x00")

                w1.write(b"GET /ip HTTP/1.1\r\nHost: ifconfig.me\r\n\r\n")
                await w1.drain()
                line1 = await asyncio.wait_for(r1.readline(), timeout=2.0)
                self.assertIn(b"TUNNELED-VIA-HTTP_CONNECT:", line1)
                self.assertEqual(mock_http.connect_requests, [("ifconfig.me", 80)])
                w1.close()
                await w1.wait_closed()

                # 2. Unlisted domain (`claude.ai`) on Xray SOCKS5 must get REP=0x02 (not allowed by ruleset)
                r_deny, w_deny = await asyncio.open_connection("127.0.0.1", bridge.socks_port)
                w_deny.write(b"\x05\x01\x00")
                await w_deny.drain()
                await asyncio.wait_for(r_deny.readexactly(2), timeout=2.0)
                bad_dom = b"claude.ai"
                w_deny.write(b"\x05\x01\x00\x03" + bytes([len(bad_dom)]) + bad_dom + struct.pack("!H", 443))
                await w_deny.drain()
                rep_deny = await asyncio.wait_for(r_deny.readexactly(10), timeout=2.0)
                self.assertEqual(rep_deny[1], 0x02)
                w_deny.close()
                await w_deny.wait_closed()

                # 3. Hot-reload `sni_bridge.json` WITHOUT restarting SniBridgeServer -> switch to authenticated SOCKS5 + add `claude.ai`
                updated_cfg = dict(base_cfg)
                updated_cfg["allowed_domains"] = ["2ip.io", "ifconfig.me", "claude.ai"]
                updated_cfg["upstream_type"] = "socks5"
                updated_cfg["upstream_port"] = mock_socks.port
                updated_cfg["upstream_username"] = "us_res"
                updated_cfg["upstream_password"] = "p@ss99"
                cfg_path.write_text(json.dumps(updated_cfg), encoding="utf-8")
                # Bump mtime explicitly to guarantee st_mtime advance even on coarse filesystems
                bumped_ns = time.time_ns() + 2_000_000_000
                os.utime(cfg_path, ns=(bumped_ns, bumped_ns))

                # 4. Verify TLS-SNI port immediately routes `claude.ai` via authenticated SOCKS5 (with ATYP=0x03 remote DNS!)
                ch_claude = build_synthetic_client_hello("claude.ai", pq_padding_bytes=900)
                r2, w2 = await asyncio.open_connection("127.0.0.1", bridge.sni_port)
                w2.write(ch_claude)
                await w2.drain()
                line2 = await asyncio.wait_for(r2.readline(), timeout=3.0)
                self.assertEqual(line2, f"TUNNELED-VIA-SOCKS5:len={len(ch_claude)}\n".encode("utf-8"))
                self.assertEqual(mock_socks.connect_requests, [("claude.ai", 443)])
                self.assertEqual(mock_socks.received_initial_payloads[0], ch_claude)
                w2.close()
                await w2.wait_closed()

                # 5. Verify Xray local SOCKS5 port ALSO routes `claude.ai` via the hot-reloaded SOCKS5 upstream
                r3, w3 = await asyncio.open_connection("127.0.0.1", bridge.socks_port)
                w3.write(b"\x05\x01\x00")
                await w3.drain()
                await asyncio.wait_for(r3.readexactly(2), timeout=2.0)
                w3.write(b"\x05\x01\x00\x03" + bytes([len(bad_dom)]) + bad_dom + struct.pack("!H", 443))
                await w3.drain()
                rep3 = await asyncio.wait_for(r3.readexactly(10), timeout=2.0)
                self.assertEqual(rep3[:2], b"\x05\x00")
                w3.write(ch_claude)
                await w3.drain()
                line3 = await asyncio.wait_for(r3.readline(), timeout=3.0)
                self.assertIn(b"TUNNELED-VIA-SOCKS5:", line3)
                self.assertEqual(len(mock_socks.connect_requests), 2)
                w3.close()
                await w3.wait_closed()
            finally:
                await bridge.stop()
                await mock_http.stop()
                await mock_socks.stop()

    async def test_wg_netns_and_mesh_peer_passthrough_targets(self) -> None:
        mock_wg_sni = MockUpstreamProxies()
        await mock_wg_sni.start_raw_echo(tag=b"WG-NETNS:")

        mock_mesh_peer = MockUpstreamProxies()
        await mock_mesh_peer.start_raw_echo(tag=b"MESH-PEER:")

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "sni_bridge.json"
            cfg = {
                "sni_listen_host": "127.0.0.1",
                "sni_listen_port": 0,
                "xray_socks_host": "127.0.0.1",
                "xray_socks_port": 0,
                "allowed_domains": ["gemini.google.com"],
                "upstream_type": "wg_netns",
                "wg_sniproxy_addr": f"127.0.0.1:{mock_wg_sni.port}",
                "mesh_peer_addr": f"127.0.0.1:{mock_mesh_peer.port}",
            }
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

            bridge = SniBridgeServer(cfg_path)
            await bridge.start()
            try:
                hello = build_synthetic_client_hello("gemini.google.com")
                # Xray SOCKS5 :443 -> wg_sniproxy_addr
                r1, w1 = await asyncio.open_connection("127.0.0.1", bridge.socks_port)
                w1.write(b"\x05\x01\x00")
                await w1.drain()
                await asyncio.wait_for(r1.readexactly(2), timeout=2.0)
                dom = b"gemini.google.com"
                w1.write(b"\x05\x01\x00\x03" + bytes([len(dom)]) + dom + struct.pack("!H", 443))
                await w1.drain()
                rep = await asyncio.wait_for(r1.readexactly(10), timeout=2.0)
                self.assertEqual(rep[:2], b"\x05\x00")
                w1.write(hello)
                await w1.drain()
                resp1 = await asyncio.wait_for(r1.read(128), timeout=2.0)
                self.assertTrue(resp1.startswith(b"WG-NETNS:"))
                self.assertEqual(mock_wg_sni.received_initial_payloads[0], hello)
                w1.close()
                await w1.wait_closed()

                # Switch to mesh_peer -> mesh_peer_addr
                cfg["upstream_type"] = "mesh_peer"
                cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
                bumped_ns = time.time_ns() + 4_000_000_000
                os.utime(cfg_path, ns=(bumped_ns, bumped_ns))

                r2, w2 = await asyncio.open_connection("127.0.0.1", bridge.sni_port)
                w2.write(hello)
                await w2.drain()
                resp2 = await asyncio.wait_for(r2.read(128), timeout=2.0)
                self.assertTrue(resp2.startswith(b"MESH-PEER:"))
                self.assertEqual(mock_mesh_peer.received_initial_payloads[0], hello)
                w2.close()
                await w2.wait_closed()
            finally:
                await bridge.stop()
                await mock_wg_sni.stop()
                await mock_mesh_peer.stop()

    async def test_direct_mode_self_loop_guard_and_natural_mtime_reload(self) -> None:
        mock_direct_target = MockUpstreamProxies()
        await mock_direct_target.start_raw_echo(tag=b"DIRECT-ECHO:")

        mock_http_b = MockUpstreamProxies()
        await mock_http_b.start_http_connect()

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "sni_bridge.json"
            cfg = {
                "sni_listen_host": "127.0.0.1",
                "sni_listen_port": 0,
                "xray_socks_host": "127.0.0.1",
                "xray_socks_port": 0,
                "allowed_domains": ["2ip.io"],
                "upstream_type": "direct",
            }
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

            bridge = SniBridgeServer(cfg_path)
            await bridge.start()
            try:
                # 1. Self-loop protection: connecting via Xray SOCKS5 back to bridge's own sni_port must return REP=0x02
                r_loop, w_loop = await asyncio.open_connection("127.0.0.1", bridge.socks_port)
                w_loop.write(b"\x05\x01\x00")
                await w_loop.drain()
                await asyncio.wait_for(r_loop.readexactly(2), timeout=2.0)
                w_loop.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", bridge.sni_port))
                await w_loop.drain()
                rep_loop = await asyncio.wait_for(r_loop.readexactly(10), timeout=2.0)
                self.assertEqual(rep_loop[1], 0x02)
                w_loop.close()
                await w_loop.wait_closed()

                # 2. Direct mode via Xray SOCKS5 to an external IP:port works cleanly
                r_dir, w_dir = await asyncio.open_connection("127.0.0.1", bridge.socks_port)
                w_dir.write(b"\x05\x01\x00")
                await w_dir.drain()
                await asyncio.wait_for(r_dir.readexactly(2), timeout=2.0)
                w_dir.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", mock_direct_target.port))
                await w_dir.drain()
                rep_dir = await asyncio.wait_for(r_dir.readexactly(10), timeout=2.0)
                self.assertEqual(rep_dir[:2], b"\x05\x00")
                w_dir.write(b"ping-direct")
                await w_dir.drain()
                out_dir = await asyncio.wait_for(r_dir.read(128), timeout=2.0)
                self.assertEqual(out_dir, b"DIRECT-ECHO:ping-direct")
                w_dir.close()
                await w_dir.wait_closed()

                # 3. Immediate same-millisecond atomic write WITHOUT manual os.utime must still hot-reload
                cfg["upstream_type"] = "http_connect"
                cfg["upstream_host"] = "127.0.0.1"
                cfg["upstream_port"] = mock_http_b.port
                tmp_path = cfg_path.with_suffix(".json.tmp")
                tmp_path.write_text(json.dumps(cfg), encoding="utf-8")
                os.replace(tmp_path, cfg_path)

                hello = build_synthetic_client_hello("2ip.io")
                r_hot, w_hot = await asyncio.open_connection("127.0.0.1", bridge.sni_port)
                w_hot.write(hello)
                await w_hot.drain()
                line_hot = await asyncio.wait_for(r_hot.readline(), timeout=2.0)
                self.assertIn(b"TUNNELED-VIA-HTTP_CONNECT:", line_hot)
                self.assertEqual(mock_http_b.connect_requests, [("2ip.io", 443)])
                w_hot.close()
                await w_hot.wait_closed()
            finally:
                await bridge.stop()
                await mock_direct_target.stop()
                await mock_http_b.stop()


class TestProbeProxyTraceSync(unittest.TestCase):
    def test_probe_proxy_trace_http_connect_and_socks5(self) -> None:
        loop = asyncio.new_event_loop()
        mock_http = MockUpstreamProxies()
        mock_socks = MockUpstreamProxies(expected_user="checker", expected_pass="secret123")

        ready = threading.Event()

        def _bg_runner() -> None:
            asyncio.set_event_loop(loop)
            loop.run_until_complete(mock_http.start_http_connect())
            loop.run_until_complete(mock_socks.start_socks5())
            ready.set()
            loop.run_forever()
            loop.run_until_complete(mock_http.stop())
            loop.run_until_complete(mock_socks.stop())
            loop.close()

        t = threading.Thread(target=_bg_runner, daemon=True)
        t.start()
        self.assertTrue(ready.wait(timeout=3.0))
        try:
            ok1, trace1, err1 = probe_proxy_trace(
                "http_connect",
                "127.0.0.1",
                mock_http.port,
                timeout_sec=3.0,
                use_tls=False,
            )
            self.assertTrue(ok1, msg=err1)
            self.assertEqual(trace1.get("ip"), "77.111.246.38")
            self.assertEqual(trace1.get("loc"), "US")

            ok2, trace2, err2 = probe_proxy_trace(
                "socks5",
                "127.0.0.1",
                mock_socks.port,
                username="checker",
                password="secret123",
                timeout_sec=3.0,
                use_tls=False,
            )
            self.assertTrue(ok2, msg=err2)
            self.assertEqual(trace2.get("ip"), "77.111.246.38")
            self.assertEqual(trace2.get("via"), "SOCKS5")

            # Wrong credentials must fail cleanly without raising
            ok_bad, _trace_bad, err_bad = probe_proxy_trace(
                "socks5",
                "127.0.0.1",
                mock_socks.port,
                username="checker",
                password="wrong",
                timeout_sec=2.0,
                use_tls=False,
            )
            self.assertFalse(ok_bad)
            self.assertTrue(bool(err_bad))
        finally:
            loop.call_soon_threadsafe(loop.stop)
            t.join(timeout=3.0)


if __name__ == "__main__":
    unittest.main()
