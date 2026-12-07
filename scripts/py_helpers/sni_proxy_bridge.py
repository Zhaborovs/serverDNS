#!/usr/bin/env python3
"""
Server-Combain — Universal Zero-MITM TLS-SNI & Local SOCKS5 Egress Bridge (`sni_proxy_bridge.py`).

Architecture:
  - Listener 1 (`sni_listen_host:sni_listen_port`, default `127.0.0.1:14444`):
      Transparent TLS-SNI passthrough acceptor for main `sniproxy` (Smart DNS & AmneziaWG `:443`).
      Reassembles fragmented TCP segments and multi-record post-quantum (ML-KEM / Kyber) TLS `ClientHello`
      up to 16 KiB payload (`5.0s` timeout), extracts `server_name` (`0x0000`), enforces strict
      `allowed_domains` allowlist (blocking empty SNI, IP literals, and unlisted domains), tunnels to
      `(sni, 443)` via the configured upstream (`http_connect` / `socks5` / `wg_netns` / `mesh_peer` / `direct`),
      replays the untouched `ClientHello` bytes verbatim, and splices TCP in 64 KiB chunks (`TCP_NODELAY`).
  - Listener 2 (`xray_socks_host:xray_socks_port`, default `127.0.0.1:14445`):
      Local loopback SOCKS5 acceptor (`NO AUTH`, `CMD=CONNECT`) for Xray-core outbound `"combain-bypass"`.
      Routes all TCP ports (`:443`, `:80`, etc.) with remote DNS resolution (`ATYP=0x03` / HTTP `CONNECT`)
      through the active bypass engine.
  - Zero-downtime hot-reload:
      Automatically reloads `<state_dir>/warp/sni_bridge.json` whenever `(st_mtime_ns, st_size)` changes,
      requiring zero restarts of `sniproxy`, `Xray`, or `SniBridgeServer` when switching bypass engines.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
from dataclasses import dataclass, field
import ipaddress
import json
import logging
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import sys
import time
from typing import Iterable

LOGGER = logging.getLogger("combain.sni_bridge")

TLS_RECORD_HEADER_LEN = 5
TLS_CONTENT_TYPE_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01
TLS_EXT_SERVER_NAME = 0x0000
TLS_SNI_HOST_NAME = 0x00

MAX_TLS_RECORD_PAYLOAD = 16_384
# Allow full 16 KiB RFC 8446 TLSPlaintext record + 5-byte header (or 2 fragmented records within 16 KiB payload)
MAX_CLIENT_HELLO_WIRE_BYTES = MAX_TLS_RECORD_PAYLOAD + TLS_RECORD_HEADER_LEN * 2
CLIENT_HELLO_READ_TIMEOUT_SEC = 5.0
UPSTREAM_CONNECT_TIMEOUT_SEC = 8.0
SOCKS_HANDSHAKE_TIMEOUT_SEC = 5.0
SPLICE_CHUNK_BYTES = 65_536
MAX_HTTP_CONNECT_HEADER_BYTES = 8_192

VALID_UPSTREAM_TYPES = frozenset({"http_connect", "socks5", "wg_netns", "mesh_peer", "direct"})


def _is_ip_literal(host: str) -> bool:
    cand = (host or "").strip().strip("[]")
    if not cand:
        return False
    try:
        ipaddress.ip_address(cand)
        return True
    except ValueError:
        return False


def _normalize_hostname(raw_host: str) -> str:
    """Normalize a DNS hostname to lowercase ASCII without trailing dot; return `""` if invalid or IP literal."""
    if not raw_host:
        return ""
    host = raw_host.strip().rstrip(".").lower()
    if not host or len(host) > 253 or host.startswith("."):
        return ""
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch in ("/", "\\", ":", "@", "?") for ch in host):
        return ""
    if _is_ip_literal(host):
        return ""
    labels = host.split(".")
    if len(labels) < 2:
        return ""
    for lbl in labels:
        if not lbl or len(lbl) > 63 or lbl.startswith("-") or lbl.endswith("-"):
            return ""
        for ch in lbl:
            if not (ch.isalnum() or ch in ("-", "_")):
                return ""
    return host


def _parse_host_port(addr: str, default_port: int = 443) -> tuple[str, int]:
    """Parse `host:port` or `[ipv6]:port` into `(host, port)`."""
    raw = (addr or "").strip()
    if not raw:
        raise ValueError("Empty host:port address")
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket <= 1:
            raise ValueError(f"Malformed IPv6 bracket address: {addr!r}")
        host = raw[1:end_bracket].strip()
        rest = raw[end_bracket + 1 :].strip()
        if rest.startswith(":"):
            port = int(rest[1:])
        elif not rest:
            port = default_port
        else:
            raise ValueError(f"Malformed port in address: {addr!r}")
    elif raw.count(":") == 1:
        h_part, p_part = raw.rsplit(":", 1)
        host = h_part.strip()
        port = int(p_part.strip())
    else:
        host = raw
        port = default_port
    if not host or not (1 <= port <= 65535):
        raise ValueError(f"Invalid host or port in address: {addr!r}")
    return host, port


def _format_host_for_connect(host: str, port: int) -> str:
    clean = host.strip().strip("[]")
    if ":" in clean:
        return f"[{clean}]:{port}"
    return f"{clean}:{port}"


def _set_tcp_nodelay(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


def _inspect_client_hello_wire(data: bytes) -> tuple[str, str | None]:
    """
    Inspect buffered TLS wire bytes and return `(state, sni)`:
      - `("need_more", None)` if `data` is a valid prefix of a TLS Handshake `ClientHello` that needs more bytes;
      - `("invalid", None)` if `data` is malformed, not TLS Handshake (`0x16`), not `ClientHello` (`0x01`),
        exceeds RFC bounds, or finished `ClientHello` without a valid DNS `server_name`;
      - `("ok", sni)` once the complete outer TLS record(s) covering `ClientHello` are present and SNI is valid.
    """
    buf_len = len(data)
    if buf_len == 0:
        return "need_more", None
    if data[0] != TLS_CONTENT_TYPE_HANDSHAKE:
        return "invalid", None
    if buf_len < TLS_RECORD_HEADER_LEN:
        return "need_more", None

    # Reassemble one or more contiguous TLSPlaintext Handshake (0x16) records
    hs_buf = bytearray()
    pos = 0
    last_record_complete = True
    while pos < buf_len:
        if data[pos] != TLS_CONTENT_TYPE_HANDSHAKE:
            # Subsequent non-handshake record (e.g. ChangeCipherSpec / early data) after ClientHello
            break
        if pos + TLS_RECORD_HEADER_LEN > buf_len:
            last_record_complete = False
            break
        ver_major = data[pos + 1]
        if ver_major != 0x03:
            return "invalid", None
        rec_len = int.from_bytes(data[pos + 3 : pos + 5], "big")
        if rec_len == 0 or rec_len > MAX_TLS_RECORD_PAYLOAD:
            return "invalid", None
        rec_end = pos + TLS_RECORD_HEADER_LEN + rec_len
        if rec_end > buf_len:
            hs_buf.extend(data[pos + TLS_RECORD_HEADER_LEN : buf_len])
            last_record_complete = False
            break
        hs_buf.extend(data[pos + TLS_RECORD_HEADER_LEN : rec_end])
        pos = rec_end
        if len(hs_buf) >= 4:
            hs_total = 4 + int.from_bytes(hs_buf[1:4], "big")
            if len(hs_buf) >= hs_total:
                break

    if len(hs_buf) == 0:
        return "need_more", None
    if hs_buf[0] != TLS_HANDSHAKE_CLIENT_HELLO:
        return "invalid", None
    if len(hs_buf) < 4:
        return "need_more", None

    hs_len = int.from_bytes(hs_buf[1:4], "big")
    if hs_len < 38 or hs_len > MAX_TLS_RECORD_PAYLOAD:
        return "invalid", None

    hs_end = 4 + hs_len
    if len(hs_buf) < hs_end or not last_record_complete:
        return "need_more", None

    # Parse ClientHello body: legacy_version (2) + random (32)
    idx = 4 + 2 + 32
    if idx + 1 > hs_end:
        return "invalid", None
    session_id_len = hs_buf[idx]
    idx += 1 + session_id_len

    # cipher_suites (2-byte length)
    if idx + 2 > hs_end:
        return "invalid", None
    cipher_suites_len = int.from_bytes(hs_buf[idx : idx + 2], "big")
    if cipher_suites_len < 2 or cipher_suites_len % 2 != 0:
        return "invalid", None
    idx += 2 + cipher_suites_len

    # legacy_compression_methods (1-byte length)
    if idx + 1 > hs_end:
        return "invalid", None
    comp_methods_len = hs_buf[idx]
    if comp_methods_len < 1:
        return "invalid", None
    idx += 1 + comp_methods_len

    # Extensions block (optional in ancient SSL3/TLS1.0, required for SNI)
    if idx == hs_end:
        return "invalid", None
    if idx + 2 > hs_end:
        return "invalid", None
    extensions_len = int.from_bytes(hs_buf[idx : idx + 2], "big")
    idx += 2
    ext_end = idx + extensions_len
    if ext_end > hs_end:
        return "invalid", None

    while idx + 4 <= ext_end:
        ext_type = int.from_bytes(hs_buf[idx : idx + 2], "big")
        ext_len = int.from_bytes(hs_buf[idx + 2 : idx + 4], "big")
        idx += 4
        if idx + ext_len > ext_end:
            return "invalid", None

        if ext_type == TLS_EXT_SERVER_NAME:
            if ext_len < 2:
                return "invalid", None
            list_len = int.from_bytes(hs_buf[idx : idx + 2], "big")
            if list_len < 3 or 2 + list_len > ext_len:
                return "invalid", None
            s_idx = idx + 2
            s_end = idx + 2 + list_len
            while s_idx + 3 <= s_end:
                name_type = hs_buf[s_idx]
                name_len = int.from_bytes(hs_buf[s_idx + 1 : s_idx + 3], "big")
                s_idx += 3
                if s_idx + name_len > s_end:
                    return "invalid", None
                if name_type == TLS_SNI_HOST_NAME:
                    try:
                        raw_sni = bytes(hs_buf[s_idx : s_idx + name_len]).decode("ascii", errors="strict")
                    except UnicodeDecodeError:
                        return "invalid", None
                    norm_sni = _normalize_hostname(raw_sni)
                    if not norm_sni:
                        return "invalid", None
                    return "ok", norm_sni
                s_idx += name_len
            return "invalid", None

        idx += ext_len

    return "invalid", None


def extract_tls_client_hello_sni(data: bytes) -> str | None:
    """
    Extract and normalize the DNS `server_name` (`SNI`) from a complete TLS `ClientHello` buffer
    (supporting single-record and multi-record post-quantum `ClientHello`).
    Returns `None` if `data` is incomplete, malformed, non-TLS, lacks SNI, or carries an IP literal.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    state, sni = _inspect_client_hello_wire(bytes(data))
    return sni if state == "ok" else None


def _compile_allowed_set(allowed_domains: Iterable[str]) -> frozenset[str]:
    out: set[str] = set()
    for item in allowed_domains or ():
        if not isinstance(item, str):
            continue
        cand = item.strip().lstrip(".").rstrip(".").lower()
        if cand and not _is_ip_literal(cand):
            out.add(cand)
    return frozenset(out)


def _is_normalized_domain_in_set(norm_host: str, compiled_allowed: frozenset[str]) -> bool:
    if not norm_host or not compiled_allowed:
        return False
    if norm_host in compiled_allowed:
        return True
    parts = norm_host.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in compiled_allowed:
            return True
    return False


def is_domain_allowed(host: str, allowed_domains: list[str] | set[str]) -> bool:
    """
    Return `True` iff `host` is a valid DNS hostname (strictly NOT empty and NOT an IPv4/IPv6 literal)
    matching an entry in `allowed_domains` by exact domain or dot-boundary subdomain.
    """
    norm_host = _normalize_hostname(host)
    if not norm_host or not allowed_domains:
        return False
    if isinstance(allowed_domains, frozenset):
        compiled = allowed_domains
    else:
        compiled = _compile_allowed_set(allowed_domains)
    return _is_normalized_domain_in_set(norm_host, compiled)


def _normalize_upstream_type(raw_type: str) -> str:
    val = (raw_type or "").strip().lower()
    if val in ("http", "https", "http_connect", "https_connect"):
        return "http_connect"
    if val in ("socks5", "socks5h", "socks"):
        return "socks5"
    if val in VALID_UPSTREAM_TYPES:
        return val
    return "direct"


@dataclass(frozen=True)
class BridgeRuntimeConfig:
    sni_listen_host: str = "127.0.0.1"
    sni_listen_port: int = 14444
    xray_socks_host: str = "127.0.0.1"
    xray_socks_port: int = 14445
    allowed_domains: frozenset[str] = field(default_factory=frozenset)
    upstream_type: str = "http_connect"
    upstream_host: str = "127.0.0.1"
    upstream_port: int = 14080
    upstream_username: str = ""
    upstream_password: str = ""
    upstream_tls: bool = False
    wg_netns_name: str = "combain-warp"
    wg_sniproxy_addr: str = "10.200.99.2:14443"
    mesh_peer_addr: str = ""

    @classmethod
    def from_dict(cls, raw: dict) -> BridgeRuntimeConfig:
        raw_utype = str(raw.get("upstream_type") or "http_connect").strip().lower()
        use_upstream_tls = raw_utype in ("https", "https_connect") or bool(raw.get("upstream_tls", False))
        utype = _normalize_upstream_type(raw_utype)
        raw_allowed = raw.get("allowed_domains")
        allowed_iter = raw_allowed if isinstance(raw_allowed, (list, set, tuple, frozenset)) else ()
        return cls(
            sni_listen_host=str(raw.get("sni_listen_host") or "127.0.0.1").strip(),
            sni_listen_port=int(raw.get("sni_listen_port", 14444)),
            xray_socks_host=str(raw.get("xray_socks_host") or "127.0.0.1").strip(),
            xray_socks_port=int(raw.get("xray_socks_port", 14445)),
            allowed_domains=_compile_allowed_set(allowed_iter),
            upstream_type=utype,
            upstream_host=str(raw.get("upstream_host") or "127.0.0.1").strip(),
            upstream_port=int(raw.get("upstream_port") or 14080),
            upstream_username=str(raw.get("upstream_username") or ""),
            upstream_password=str(raw.get("upstream_password") or ""),
            upstream_tls=use_upstream_tls,
            wg_netns_name=str(raw.get("wg_netns_name") or "combain-warp").strip(),
            wg_sniproxy_addr=str(raw.get("wg_sniproxy_addr") or "10.200.99.2:14443").strip(),
            mesh_peer_addr=str(raw.get("mesh_peer_addr") or "").strip(),
        )


def _build_basic_auth_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Proxy-Authorization: Basic {token}\r\n"


def _pack_socks5_target_addr(target_host: str, target_port: int) -> bytes:
    clean = target_host.strip().strip("[]")
    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.version == 4:
            return b"\x01" + ip_obj.packed + struct.pack("!H", target_port)
        return b"\x04" + ip_obj.packed + struct.pack("!H", target_port)
    except ValueError:
        host_bytes = clean.encode("idna")
        if not host_bytes or len(host_bytes) > 255:
            raise ValueError(f"Invalid SOCKS5 domain length: {target_host!r}")
        return b"\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port)


def _recv_exact_sync(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF during proxy handshake")
        buf.extend(chunk)
    return bytes(buf)


def _handshake_http_connect_sync(
    sock: socket.socket,
    target_host: str,
    target_port: int,
    username: str = "",
    password: str = "",
) -> None:
    authority = _format_host_for_connect(target_host, target_port)
    auth_line = _build_basic_auth_header(username, password) if (username or password) else ""
    req = (
        f"CONNECT {authority} HTTP/1.1\r\n"
        f"Host: {authority}\r\n"
        f"{auth_line}"
        "Proxy-Connection: keep-alive\r\n\r\n"
    ).encode("utf-8")
    sock.sendall(req)

    hdr = bytearray()
    while b"\r\n\r\n" not in hdr:
        if len(hdr) >= MAX_HTTP_CONNECT_HEADER_BYTES:
            raise RuntimeError("HTTP CONNECT proxy response header exceeded 8 KiB")
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("HTTP CONNECT proxy closed connection before response")
        hdr.extend(chunk)

    status_line = hdr.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or parts[1] != "200":
        raise RuntimeError(f"HTTP CONNECT rejected: {status_line}")


def _handshake_socks5_sync(
    sock: socket.socket,
    target_host: str,
    target_port: int,
    username: str = "",
    password: str = "",
) -> None:
    has_auth = bool(username or password)
    methods = b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00"
    sock.sendall(methods)

    ver, chosen = _recv_exact_sync(sock, 2)
    if ver != 0x05 or chosen == 0xFF:
        raise RuntimeError("SOCKS5 proxy rejected authentication methods")

    if chosen == 0x02:
        if not has_auth:
            raise RuntimeError("SOCKS5 proxy requires username/password authentication")
        u_bytes = username.encode("utf-8")
        p_bytes = password.encode("utf-8")
        if len(u_bytes) > 255 or len(p_bytes) > 255:
            raise ValueError("SOCKS5 credentials exceed 255 bytes")
        sock.sendall(b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
        auth_ver, auth_status = _recv_exact_sync(sock, 2)
        if auth_ver != 0x01 or auth_status != 0x00:
            raise RuntimeError("SOCKS5 username/password authentication failed")
    elif chosen != 0x00:
        raise RuntimeError(f"Unsupported SOCKS5 auth method: 0x{chosen:02x}")

    req = b"\x05\x01\x00" + _pack_socks5_target_addr(target_host, target_port)
    sock.sendall(req)

    r_ver, rep, _rsv, atyp = _recv_exact_sync(sock, 4)
    if r_ver != 0x05:
        raise RuntimeError("Malformed SOCKS5 CONNECT reply version")
    if atyp == 0x01:
        _recv_exact_sync(sock, 4 + 2)
    elif atyp == 0x04:
        _recv_exact_sync(sock, 16 + 2)
    elif atyp == 0x03:
        d_len = _recv_exact_sync(sock, 1)[0]
        _recv_exact_sync(sock, d_len + 2)
    else:
        raise RuntimeError(f"Unsupported SOCKS5 reply ATYP: 0x{atyp:02x}")

    if rep != 0x00:
        raise RuntimeError(f"SOCKS5 CONNECT failed with code 0x{rep:02x}")


def _parse_trace_kv(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_line in (body or "").splitlines():
        line = raw_line.strip()
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip()
            if key:
                out[key] = v.strip()
    return out


def probe_proxy_trace(
    upstream_type: str,
    host: str,
    port: int,
    username: str = "",
    password: str = "",
    timeout_sec: float = 7.0,
    target_host: str = "one.one.one.one",
    target_port: int = 443,
    use_tls: bool = True,
) -> tuple[bool, dict[str, str], str]:
    """
    Synchronous health-probe through an `http_connect` or `socks5` proxy to `/cdn-cgi/trace`.
    Returns `(ok, trace_dict, error_message)` without raising.
    """
    raw_type = (upstream_type or "").strip().lower()
    proxy_uses_tls = raw_type in ("https", "https_connect")
    norm_type = _normalize_upstream_type(raw_type)
    if norm_type not in ("http_connect", "socks5"):
        return False, {}, f"Неподдерживаемый тип прокси для проверки: {upstream_type!r}"
    if not host or not (1 <= int(port) <= 65535):
        return False, {}, "Некорректный адрес или порт прокси-сервера."

    deadline = time.monotonic() + max(0.5, float(timeout_sec))
    raw_sock: socket.socket | None = None
    active_sock: socket.socket | None = None
    try:
        raw_sock = socket.create_connection((host, int(port)), timeout=max(0.5, float(timeout_sec)))
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        active_sock = raw_sock
        if proxy_uses_tls and norm_type == "http_connect":
            proxy_ctx = ssl.create_default_context()
            active_sock = proxy_ctx.wrap_socket(raw_sock, server_hostname=host)

        rem = max(0.5, deadline - time.monotonic())
        active_sock.settimeout(rem)

        if norm_type == "http_connect":
            _handshake_http_connect_sync(active_sock, target_host, int(target_port), username, password)
        else:
            _handshake_socks5_sync(active_sock, target_host, int(target_port), username, password)

        rem = max(0.5, deadline - time.monotonic())
        active_sock.settimeout(rem)

        sni_name = "one.one.one.one" if target_host in ("1.1.1.1", "1.0.0.1") else target_host
        if use_tls:
            ctx = ssl.create_default_context()
            active_sock = ctx.wrap_socket(active_sock, server_hostname=sni_name)
            active_sock.settimeout(max(0.5, deadline - time.monotonic()))

        http_req = (
            f"GET /cdn-cgi/trace HTTP/1.1\r\n"
            f"Host: {sni_name}\r\n"
            "User-Agent: curl/8.5\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("utf-8")
        active_sock.sendall(http_req)

        chunks: list[bytes] = []
        total = 0
        while total < 65_536:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            active_sock.settimeout(max(0.2, rem))
            data = active_sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)

        resp_text = b"".join(chunks).decode("utf-8", errors="replace")
        if "\r\n\r\n" in resp_text:
            hdr_part, body_part = resp_text.split("\r\n\r\n", 1)
            status_line = hdr_part.splitlines()[0] if hdr_part else ""
            if status_line.startswith("HTTP/") and " 200" not in status_line:
                return False, {}, f"Неожиданный HTTP-статус контрольного запроса: {status_line}"
        else:
            body_part = resp_text

        parsed = _parse_trace_kv(body_part)
        if not parsed.get("ip"):
            return False, parsed, "Прокси не вернул выходной IP в контрольном ответе /cdn-cgi/trace."
        return True, parsed, ""
    except Exception as exc:
        return False, {}, str(exc)
    finally:
        for s in (active_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


class _SubprocessStreamAdapter:
    """ Wrap an `asyncio.subprocess.Process` (`ip netns exec ...`) as a `(StreamReader, StreamWriter)`-compatible pair."""

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self._proc = proc
        assert proc.stdin is not None
        self._stdin = proc.stdin

    def write(self, data: bytes) -> None:
        self._stdin.write(data)

    async def drain(self) -> None:
        await self._stdin.drain()

    def can_write_eof(self) -> bool:
        return self._stdin.can_write_eof()

    def write_eof(self) -> None:
        try:
            self._stdin.write_eof()
        except Exception:
            pass

    def close(self) -> None:
        try:
            self._stdin.close()
        except Exception:
            pass
        if self._proc.returncode is None:
            try:
                self._proc.terminate()
            except Exception:
                pass

    async def wait_closed(self) -> None:
        try:
            await asyncio.wait_for(self._proc.wait(), timeout=1.5)
        except Exception:
            if self._proc.returncode is None:
                try:
                    self._proc.kill()
                except Exception:
                    pass


class SniBridgeServer:
    """
    Dual-port `asyncio` Zero-MITM TLS-SNI (`:14444`) and Local Xray SOCKS5 (`:14445`) bridge
    with `st_mtime_ns` hot-reloading of `sni_bridge.json`.
    """

    def __init__(self, config_path: Path | str) -> None:
        self.config_path = Path(config_path)
        self._cfg = BridgeRuntimeConfig()
        self._last_stat_sig: tuple[int, int, int] | None = None
        self._last_raw_bytes: bytes | None = None
        self._sni_server: asyncio.AbstractServer | None = None
        self._socks_server: asyncio.AbstractServer | None = None
        self._sni_port: int = 0
        self._socks_port: int = 0
        self._active_tasks: set[asyncio.Task[None]] = set()
        self._reload_config_if_needed(force=True)

    @property
    def sni_port(self) -> int:
        return self._sni_port

    @property
    def socks_port(self) -> int:
        return self._socks_port

    def get_runtime_config(self) -> BridgeRuntimeConfig:
        return self._reload_config_if_needed(force=False)

    def _reload_config_if_needed(self, *, force: bool = False) -> BridgeRuntimeConfig:
        try:
            st = self.config_path.stat()
        except OSError:
            return self._cfg

        sig = (st.st_mtime_ns, st.st_size, st.st_ino)
        # Guard against coarse (4–16 ms) filesystem mtime granularity when two same-size writes occur in <20 ms
        within_coarse_window = abs(time.time_ns() - st.st_mtime_ns) < 100_000_000
        if not force and not within_coarse_window and self._last_stat_sig == sig:
            return self._cfg

        try:
            raw_bytes = self.config_path.read_bytes()
            if not force and self._last_raw_bytes == raw_bytes:
                self._last_stat_sig = sig
                return self._cfg
            parsed = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(parsed, dict):
                self._cfg = BridgeRuntimeConfig.from_dict(parsed)
                self._last_stat_sig = sig
                self._last_raw_bytes = raw_bytes
        except Exception as exc:
            LOGGER.warning("Failed to reload %s (keeping previous config): %s", self.config_path, exc)
        return self._cfg

    async def start(self) -> None:
        cfg = self._reload_config_if_needed(force=True)
        if cfg.sni_listen_port >= 0:
            self._sni_server = await asyncio.start_server(
                self._on_sni_client,
                host=cfg.sni_listen_host,
                port=cfg.sni_listen_port,
                backlog=1024,
            )
            self._sni_port = self._extract_bound_port(self._sni_server)

        if cfg.xray_socks_port >= 0:
            self._socks_server = await asyncio.start_server(
                self._on_socks_client,
                host=cfg.xray_socks_host,
                port=cfg.xray_socks_port,
                backlog=1024,
            )
            self._socks_port = self._extract_bound_port(self._socks_server)

        LOGGER.info(
            "SniBridgeServer listening: TLS-SNI=%s:%d, Xray-SOCKS5=%s:%d (upstream=%s)",
            cfg.sni_listen_host,
            self._sni_port,
            cfg.xray_socks_host,
            self._socks_port,
            cfg.upstream_type,
        )

    async def stop(self) -> None:
        for srv in (self._sni_server, self._socks_server):
            if srv is not None:
                srv.close()
        for srv in (self._sni_server, self._socks_server):
            if srv is not None:
                try:
                    await srv.wait_closed()
                except Exception:
                    pass
        self._sni_server = None
        self._socks_server = None

        if self._active_tasks:
            tasks = list(self._active_tasks)
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            self._active_tasks.clear()

    @staticmethod
    def _extract_bound_port(server: asyncio.AbstractServer) -> int:
        sockets = server.sockets
        if sockets:
            addr = sockets[0].getsockname()
            if isinstance(addr, tuple) and len(addr) >= 2:
                return int(addr[1])
        return 0

    def _track_handler(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    def _on_sni_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._track_handler(self._handle_sni_client(reader, writer))

    def _on_socks_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._track_handler(self._handle_socks_client(reader, writer))

    def _is_self_listener_target(self, host: str, port: int) -> bool:
        if int(port) not in (self._sni_port, self._socks_port):
            return False
        clean = (host or "").strip().strip("[]").lower()
        if clean == "localhost":
            return True
        try:
            return ipaddress.ip_address(clean).is_loopback
        except ValueError:
            return False

    async def _read_full_client_hello(self, reader: asyncio.StreamReader) -> tuple[bytes, str] | None:
        buf = bytearray()
        deadline = asyncio.get_running_loop().time() + CLIENT_HELLO_READ_TIMEOUT_SEC
        while len(buf) < MAX_CLIENT_HELLO_WIRE_BYTES:
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                return None
            chunk = await asyncio.wait_for(
                reader.read(min(16_384, MAX_CLIENT_HELLO_WIRE_BYTES - len(buf))),
                timeout=rem,
            )
            if not chunk:
                return None
            buf.extend(chunk)
            state, sni = _inspect_client_hello_wire(bytes(buf))
            if state == "invalid":
                return None
            if state == "ok" and sni:
                return bytes(buf), sni
        return None

    async def _handle_sni_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        up_reader: asyncio.StreamReader | None = None
        up_writer: asyncio.StreamWriter | _SubprocessStreamAdapter | None = None
        try:
            _set_tcp_nodelay(client_writer)
            parsed = await self._read_full_client_hello(client_reader)
            if parsed is None:
                return
            hello_bytes, sni = parsed

            cfg = self._reload_config_if_needed(force=False)
            if not _is_normalized_domain_in_set(sni, cfg.allowed_domains):
                LOGGER.debug("Rejected unlisted SNI %r on :%d", sni, self._sni_port)
                return

            up_reader, up_writer = await self._open_upstream(cfg, sni, 443)
            up_writer.write(hello_bytes)
            await up_writer.drain()

            await self._splice_bidirectional(client_reader, client_writer, up_reader, up_writer)
        except (asyncio.TimeoutError, ConnectionError, OSError, RuntimeError, ValueError):
            pass
        finally:
            await self._close_writer_quiet(up_writer)
            await self._close_writer_quiet(client_writer)

    async def _handle_socks_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        up_reader: asyncio.StreamReader | None = None
        up_writer: asyncio.StreamWriter | _SubprocessStreamAdapter | None = None
        try:
            _set_tcp_nodelay(client_writer)

            # 1. RFC 1928 Greeting
            hdr = await asyncio.wait_for(client_reader.readexactly(2), timeout=SOCKS_HANDSHAKE_TIMEOUT_SEC)
            ver, nmethods = hdr[0], hdr[1]
            if ver != 0x05 or nmethods == 0:
                return
            methods = await asyncio.wait_for(client_reader.readexactly(nmethods), timeout=SOCKS_HANDSHAKE_TIMEOUT_SEC)
            if 0x00 not in methods:
                client_writer.write(b"\x05\xff")
                await client_writer.drain()
                return
            client_writer.write(b"\x05\x00")
            await client_writer.drain()

            # 2. RFC 1928 Request
            req_head = await asyncio.wait_for(client_reader.readexactly(4), timeout=SOCKS_HANDSHAKE_TIMEOUT_SEC)
            r_ver, cmd, _rsv, atyp = req_head[0], req_head[1], req_head[2], req_head[3]
            if r_ver != 0x05:
                return
            if cmd != 0x01:
                client_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await client_writer.drain()
                return

            is_domain = False
            if atyp == 0x01:
                raw_ip = await asyncio.wait_for(client_reader.readexactly(4), timeout=SOCKS_HANDSHAKE_TIMEOUT_SEC)
                dest_host = socket.inet_ntop(socket.AF_INET, raw_ip)
            elif atyp == 0x04:
                raw_ip6 = await asyncio.wait_for(client_reader.readexactly(16), timeout=SOCKS_HANDSHAKE_TIMEOUT_SEC)
                dest_host = socket.inet_ntop(socket.AF_INET6, raw_ip6)
            elif atyp == 0x03:
                d_len = (await asyncio.wait_for(client_reader.readexactly(1), timeout=SOCKS_HANDSHAKE_TIMEOUT_SEC))[0]
                if d_len == 0:
                    client_writer.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                    await client_writer.drain()
                    return
                raw_dom = await asyncio.wait_for(client_reader.readexactly(d_len), timeout=SOCKS_HANDSHAKE_TIMEOUT_SEC)
                dest_host = raw_dom.decode("ascii", errors="strict").strip().rstrip(".").lower()
                is_domain = not _is_ip_literal(dest_host)
            else:
                client_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await client_writer.drain()
                return

            raw_port = await asyncio.wait_for(client_reader.readexactly(2), timeout=SOCKS_HANDSHAKE_TIMEOUT_SEC)
            dest_port = int.from_bytes(raw_port, "big")
            if dest_port <= 0 or self._is_self_listener_target(dest_host, dest_port):
                client_writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                await client_writer.drain()
                return

            cfg = self._reload_config_if_needed(force=False)
            if is_domain and cfg.allowed_domains:
                norm_dom = _normalize_hostname(dest_host)
                if not norm_dom or not _is_normalized_domain_in_set(norm_dom, cfg.allowed_domains):
                    client_writer.write(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00")
                    await client_writer.drain()
                    return

            try:
                up_reader, up_writer = await self._open_upstream(cfg, dest_host, dest_port)
            except Exception:
                client_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await client_writer.drain()
                return

            client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()

            await self._splice_bidirectional(client_reader, client_writer, up_reader, up_writer)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError, UnicodeDecodeError):
            pass
        finally:
            await self._close_writer_quiet(up_writer)
            await self._close_writer_quiet(client_writer)

    async def _open_upstream(
        self,
        cfg: BridgeRuntimeConfig,
        dest_host: str,
        dest_port: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter | _SubprocessStreamAdapter]:
        utype = cfg.upstream_type

        if utype == "http_connect":
            return await self._open_http_connect_upstream(cfg, dest_host, dest_port)

        if utype == "socks5":
            return await self._open_socks5_upstream(cfg, dest_host, dest_port)

        if utype == "wg_netns":
            if dest_port == 443 and cfg.wg_sniproxy_addr:
                wg_host, wg_port = _parse_host_port(cfg.wg_sniproxy_addr, 14443)
                r, w = await asyncio.wait_for(
                    asyncio.open_connection(wg_host, wg_port),
                    timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
                )
                _set_tcp_nodelay(w)
                return r, w
            if sys.platform.startswith("linux") and cfg.wg_netns_name and Path(f"/run/netns/{cfg.wg_netns_name}").exists():
                return await self._open_linux_netns_tcp(cfg.wg_netns_name, dest_host, dest_port)
            r, w = await asyncio.wait_for(
                asyncio.open_connection(dest_host, dest_port),
                timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
            )
            _set_tcp_nodelay(w)
            return r, w

        if utype == "mesh_peer":
            if dest_port == 443 and cfg.mesh_peer_addr:
                peer_host, peer_port = _parse_host_port(cfg.mesh_peer_addr, 443)
                r, w = await asyncio.wait_for(
                    asyncio.open_connection(peer_host, peer_port),
                    timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
                )
                _set_tcp_nodelay(w)
                return r, w
            r, w = await asyncio.wait_for(
                asyncio.open_connection(dest_host, dest_port),
                timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
            )
            _set_tcp_nodelay(w)
            return r, w

        # Default / "direct"
        r, w = await asyncio.wait_for(
            asyncio.open_connection(dest_host, dest_port),
            timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
        )
        _set_tcp_nodelay(w)
        return r, w

    async def _open_http_connect_upstream(
        self,
        cfg: BridgeRuntimeConfig,
        dest_host: str,
        dest_port: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        ssl_ctx = ssl.create_default_context() if cfg.upstream_tls else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                cfg.upstream_host,
                cfg.upstream_port,
                ssl=ssl_ctx,
                server_hostname=cfg.upstream_host if ssl_ctx else None,
            ),
            timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
        )
        try:
            _set_tcp_nodelay(writer)
            authority = _format_host_for_connect(dest_host, dest_port)
            auth_hdr = (
                _build_basic_auth_header(cfg.upstream_username, cfg.upstream_password)
                if (cfg.upstream_username or cfg.upstream_password)
                else ""
            )
            req = (
                f"CONNECT {authority} HTTP/1.1\r\n"
                f"Host: {authority}\r\n"
                f"{auth_hdr}"
                "Proxy-Connection: keep-alive\r\n\r\n"
            ).encode("utf-8")
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)

            resp_hdr = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"),
                timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
            )
            if len(resp_hdr) > MAX_HTTP_CONNECT_HEADER_BYTES:
                raise RuntimeError("HTTP CONNECT header too large")
            status_line = resp_hdr.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            parts = status_line.split(" ", 2)
            if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or parts[1] != "200":
                raise RuntimeError(f"HTTP CONNECT rejected: {status_line}")
            return reader, writer
        except Exception:
            await self._close_writer_quiet(writer)
            raise

    async def _open_socks5_upstream(
        self,
        cfg: BridgeRuntimeConfig,
        dest_host: str,
        dest_port: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(cfg.upstream_host, cfg.upstream_port),
            timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
        )
        try:
            _set_tcp_nodelay(writer)
            has_auth = bool(cfg.upstream_username or cfg.upstream_password)
            writer.write(b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00")
            await asyncio.wait_for(writer.drain(), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)

            ver, chosen = await asyncio.wait_for(reader.readexactly(2), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)
            if ver != 0x05 or chosen == 0xFF:
                raise RuntimeError("Upstream SOCKS5 rejected auth methods")

            if chosen == 0x02:
                if not has_auth:
                    raise RuntimeError("Upstream SOCKS5 requested credentials, none configured")
                u_bytes = cfg.upstream_username.encode("utf-8")
                p_bytes = cfg.upstream_password.encode("utf-8")
                if len(u_bytes) > 255 or len(p_bytes) > 255:
                    raise ValueError("SOCKS5 credentials exceed 255 bytes")
                writer.write(b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
                await asyncio.wait_for(writer.drain(), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)
                a_ver, a_status = await asyncio.wait_for(reader.readexactly(2), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)
                if a_ver != 0x01 or a_status != 0x00:
                    raise RuntimeError("Upstream SOCKS5 auth failed")
            elif chosen != 0x00:
                raise RuntimeError(f"Unsupported upstream SOCKS5 auth method: 0x{chosen:02x}")

            writer.write(b"\x05\x01\x00" + _pack_socks5_target_addr(dest_host, dest_port))
            await asyncio.wait_for(writer.drain(), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)

            r_ver, rep, _rsv, atyp = await asyncio.wait_for(reader.readexactly(4), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)
            if r_ver != 0x05:
                raise RuntimeError("Invalid SOCKS5 reply version")
            if atyp == 0x01:
                await asyncio.wait_for(reader.readexactly(6), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)
            elif atyp == 0x04:
                await asyncio.wait_for(reader.readexactly(18), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)
            elif atyp == 0x03:
                d_len = (await asyncio.wait_for(reader.readexactly(1), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC))[0]
                await asyncio.wait_for(reader.readexactly(d_len + 2), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)
            else:
                raise RuntimeError(f"Unsupported SOCKS5 reply ATYP: 0x{atyp:02x}")

            if rep != 0x00:
                raise RuntimeError(f"Upstream SOCKS5 CONNECT error 0x{rep:02x}")
            return reader, writer
        except Exception:
            await self._close_writer_quiet(writer)
            raise

    async def _open_linux_netns_tcp(
        self,
        netns_name: str,
        dest_host: str,
        dest_port: int,
    ) -> tuple[asyncio.StreamReader, _SubprocessStreamAdapter]:
        """Fallback helper for non-443 TCP connections routed inside `ip netns exec <netns_name>`."""
        helper_code = (
            "import os, select, socket, sys\n"
            "h, p = sys.argv[1], int(sys.argv[2])\n"
            "s = socket.create_connection((h, p), timeout=7.0)\n"
            "s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n"
            "sys.stdout.buffer.write(b'OK\\n'); sys.stdout.buffer.flush()\n"
            "s.setblocking(False)\n"
            "in_fd = sys.stdin.fileno(); out_fd = sys.stdout.fileno(); s_fd = s.fileno()\n"
            "stdin_open = True\n"
            "while True:\n"
            "    rlist = [s_fd] + ([in_fd] if stdin_open else [])\n"
            "    r, _, _ = select.select(rlist, [], [], 30.0)\n"
            "    if s_fd in r:\n"
            "        d = s.recv(65536)\n"
            "        if not d: break\n"
            "        os.write(out_fd, d)\n"
            "    if in_fd in r:\n"
            "        c = os.read(in_fd, 65536)\n"
            "        if not c:\n"
            "            stdin_open = False\n"
            "            try: s.shutdown(socket.SHUT_WR)\n"
            "            except OSError: pass\n"
            "        else:\n"
            "            s.setblocking(True); s.sendall(c); s.setblocking(False)\n"
        )
        proc = await asyncio.create_subprocess_exec(
            "ip",
            "netns",
            "exec",
            netns_name,
            sys.executable,
            "-c",
            helper_code,
            dest_host,
            str(int(dest_port)),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        assert proc.stdout is not None
        adapter = _SubprocessStreamAdapter(proc)
        try:
            ready = await asyncio.wait_for(proc.stdout.readline(), timeout=UPSTREAM_CONNECT_TIMEOUT_SEC)
            if ready != b"OK\n":
                raise RuntimeError("Failed to connect inside Linux network namespace")
            return proc.stdout, adapter
        except Exception:
            await self._close_writer_quiet(adapter)
            raise

    @staticmethod
    async def _pipe_one_way(
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter | _SubprocessStreamAdapter,
    ) -> None:
        try:
            while True:
                chunk = await src.read(SPLICE_CHUNK_BYTES)
                if not chunk:
                    if dst.can_write_eof():
                        try:
                            dst.write_eof()
                        except Exception:
                            pass
                    break
                dst.write(chunk)
                await dst.drain()
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass

    async def _splice_bidirectional(
        self,
        c_reader: asyncio.StreamReader,
        c_writer: asyncio.StreamWriter,
        u_reader: asyncio.StreamReader,
        u_writer: asyncio.StreamWriter | _SubprocessStreamAdapter,
    ) -> None:
        t_up = asyncio.create_task(self._pipe_one_way(c_reader, u_writer))
        t_down = asyncio.create_task(self._pipe_one_way(u_reader, c_writer))
        try:
            await asyncio.gather(t_up, t_down)
        finally:
            for t in (t_up, t_down):
                if not t.done():
                    t.cancel()
            await asyncio.gather(t_up, t_down, return_exceptions=True)

    @staticmethod
    async def _close_writer_quiet(writer: asyncio.StreamWriter | _SubprocessStreamAdapter | None) -> None:
        if writer is None:
            return
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def _run_daemon(config_path: Path) -> int:
    server = SniBridgeServer(config_path)
    await server.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass

    try:
        await stop_event.wait()
    finally:
        await server.stop()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Server-Combain Universal TLS-SNI & Local SOCKS5 Egress Bridge")
    parser.add_argument(
        "--config",
        type=Path,
        required=True,
        help="Path to sni_bridge.json runtime configuration file",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="Logging verbosity level",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    try:
        return asyncio.run(_run_daemon(args.config))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
