#!/usr/bin/env python3
"""
Combain-Mesh SQLite state store with Last-Write-Wins (LWW) replication, tombstones,
Crockford Base32 access codes, and SCRAM-SHA-256 verifiers.

Every node holds a full copy of `nodes`, `users`, and `user_devices`.
Any node can create, update, disable, or delete records without a single master;
conflicts are resolved deterministically by `updated_at` (Unix epoch milliseconds).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import threading
import time
from typing import Any
import uuid


SCHEMA_PATH = Path(__file__).with_name("schema.sql")

# Self-service HWID reset cooldown: 7 days in milliseconds
SELF_RESET_COOLDOWN_MS = 7 * 86_400_000

# SCRAM-SHA-256 constants (must match C# Combain.Shared.Crypto.ScramSha256Client bit-for-bit)
CROCKFORD_GENERATION_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
SCRAM_DEFAULT_ITERATIONS = 100_000
SCRAM_MIN_ITERATIONS = 10_000
SCRAM_MAX_ITERATIONS = 600_000
SCRAM_SALT_BYTES = 16
SPKI_PIN_BYTES = 16

_LOOKALIKE_MAP = str.maketrans({"O": "0", "I": "1", "L": "1"})
_DASH_CHARS = {"-", "\u2010", "\u2011", "\u2012", "\u2013", "\u2014"}

_SAFE_USERNAME_RE = re.compile(r"^[a-z0-9_.-]{1,64}$")
_SAFE_HWID_RE = re.compile(r"^[A-Za-z0-9._:-]{3,64}$")
_UNSAFE_DEVICE_NAME_RE = re.compile(r"[^\w •._()-]", re.UNICODE)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_MULTI_SPACE_RE = re.compile(r"\s{2,}")
_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\r\n\s]+?)\s*-----END CERTIFICATE-----"
)


NODE_COLUMNS = (
    "node_id",
    "name",
    "role",
    "public_ip",
    "public_ipv6",
    "country_code",
    "mesh_ip",
    "base_domain",
    "dns_domain",
    "xhttp_path",
    "ws_path",
    "vless_pub_key",
    "awg_port",
    "wg_pubkey",
    "wg_port",
    "ip_spki_pin",
    "custom_dot_port",
    "dns_capable",
    "status",
    "last_seen",
    "updated_at",
    "deleted",
)

USER_COLUMNS = (
    "user_id",
    "username",
    "uuid",
    "sub_token",
    "scram_verifier",
    "max_devices",
    "expires_at",
    "last_self_reset_at",
    "enabled",
    "note",
    "updated_at",
    "deleted",
)

DEVICE_COLUMNS = (
    "user_id",
    "hwid",
    "device_name",
    "last_ip",
    "last_seen",
    "updated_at",
    "deleted",
)


def now_ms() -> int:
    """Return current Unix timestamp in milliseconds."""
    return int(time.time() * 1000)


# ----------------------------------------------------------------------
# Crypto, Input Validation & X.509 DER Helpers (Pure Python 3 Stdlib)
# ----------------------------------------------------------------------


def to_base64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_base64url_nopad(text: str) -> bytes:
    s = (text or "").strip()
    if not s or len(s) % 4 == 1:
        raise ValueError("Invalid base64url string")
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def generate_access_code(groups: int = 3, group_len: int = 4) -> str:
    """Generate a CSPRNG human-friendly access code (`xxxx-xxxx-xxxx`, ~60 bits entropy)."""
    if groups <= 0 or group_len <= 0:
        raise ValueError("groups and group_len must be positive")
    parts = [
        "".join(secrets.choice(CROCKFORD_GENERATION_ALPHABET) for _ in range(group_len))
        for _ in range(groups)
    ]
    return "-".join(parts)


def normalize_access_code(raw: str | None) -> str:
    """
    Normalize access code/password identically to C# `CrockfordBase32.Normalize`:
    strip whitespace and hyphens, uppercase ASCII letters, fold O->0 and I/L->1.
    """
    if not raw:
        return ""
    chars: list[str] = []
    for ch in raw:
        if ch.isspace() or ch in _DASH_CHARS:
            continue
        chars.append(ch.upper())
    return "".join(chars).translate(_LOOKALIKE_MAP)


def format_access_code_display(raw: str, group_len: int = 4) -> str:
    norm = normalize_access_code(raw).lower()
    if not norm or group_len <= 0:
        return norm
    return "-".join(norm[i : i + group_len] for i in range(0, len(norm), group_len))


def create_scram_verifier(
    raw_password_or_code: str,
    salt: bytes | None = None,
    iterations: int = SCRAM_DEFAULT_ITERATIONS,
) -> str:
    """
    Create `$scram-sha256$i=<iter>$<salt_b64>$<stored_key_b64>$<server_key_b64>`
    matching C# `ScramSha256Client.CreateVerifier` bit-for-bit.
    """
    if not (SCRAM_MIN_ITERATIONS <= int(iterations) <= SCRAM_MAX_ITERATIONS):
        raise ValueError(f"SCRAM iterations out of range: {iterations}")
    norm = normalize_access_code(raw_password_or_code)
    if not norm:
        raise ValueError("Access code / password must not be empty")

    actual_salt = salt if salt is not None else os.urandom(SCRAM_SALT_BYTES)
    if len(actual_salt) < 8:
        raise ValueError("SCRAM salt must be at least 8 bytes")

    salted_pw = hashlib.pbkdf2_hmac(
        "sha256",
        norm.encode("utf-8"),
        actual_salt,
        int(iterations),
        dklen=32,
    )
    client_key = hmac.new(salted_pw, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted_pw, b"Server Key", hashlib.sha256).digest()

    s_b64 = base64.b64encode(actual_salt).decode("ascii")
    st_b64 = base64.b64encode(stored_key).decode("ascii")
    sv_b64 = base64.b64encode(server_key).decode("ascii")
    return f"$scram-sha256$i={int(iterations)}${s_b64}${st_b64}${sv_b64}"


def parse_scram_verifier(encoded: str) -> tuple[bytes, int, bytes, bytes]:
    """Parse `$scram-sha256$i=<iter>$<salt_b64>$<stored_b64>$<server_b64>` -> `(salt, iter, stored_key, server_key)`."""
    raw = (encoded or "").strip()
    parts = [p for p in raw.split("$") if p]
    if len(parts) != 5 or parts[0] != "scram-sha256" or not parts[1].startswith("i="):
        raise ValueError("Invalid SCRAM-SHA-256 verifier string")
    iterations = int(parts[1][2:])
    if not (SCRAM_MIN_ITERATIONS <= iterations <= SCRAM_MAX_ITERATIONS):
        raise ValueError("SCRAM verifier iterations out of bounds")
    salt = base64.b64decode(parts[2])
    stored_key = base64.b64decode(parts[3])
    server_key = base64.b64decode(parts[4])
    if len(salt) < 8 or len(stored_key) != 32 or len(server_key) != 32:
        raise ValueError("Malformed SCRAM verifier key lengths")
    return salt, iterations, stored_key, server_key


def compute_synth_sni(ip_str: str) -> str:
    """Compute `"c-" + sha256("combain-sni-v1:" + canonical_ip)[:16] + ".net"` matching C# `SynthSni.FromIp`."""
    raw = (ip_str or "").strip()
    if raw.startswith("[") and raw.endswith("]") and len(raw) > 2:
        raw = raw[1:-1].strip()
    if not raw:
        raise ValueError("IP address must not be empty")
    try:
        canonical = ipaddress.ip_address(raw).compressed.lower()
    except ValueError:
        canonical = raw.lower()
    digest = hashlib.sha256(f"combain-sni-v1:{canonical}".encode("utf-8")).hexdigest()
    return f"c-{digest[:16]}.net"


def extract_first_pem_cert_der(pem_text_or_bytes: str | bytes) -> bytes:
    """Extract raw ASN.1 DER bytes of the leaf (first) X.509 certificate from a PEM chain."""
    text = (
        pem_text_or_bytes.decode("ascii", errors="ignore")
        if isinstance(pem_text_or_bytes, bytes)
        else pem_text_or_bytes
    )
    match = _PEM_CERT_RE.search(text)
    if not match:
        raise ValueError("No PEM CERTIFICATE block found")
    first_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + match.group(1).strip()
        + "\n-----END CERTIFICATE-----\n"
    )
    return ssl.PEM_cert_to_DER_cert(first_pem)


def _read_asn1_der_tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """
    Read one ASN.1 DER TLV header at `offset`.
    Returns `(tag, value_start, value_end, next_offset)` while validating bounds.
    """
    n = len(data)
    if offset + 2 > n:
        raise ValueError("Truncated ASN.1 DER header")
    tag = data[offset]
    first_len = data[offset + 1]
    if first_len < 0x80:
        length = first_len
        val_start = offset + 2
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or num_octets > 4 or offset + 2 + num_octets > n:
            raise ValueError("Invalid ASN.1 DER length octets")
        length = int.from_bytes(data[offset + 2 : offset + 2 + num_octets], "big")
        val_start = offset + 2 + num_octets
    val_end = val_start + length
    if val_end > n:
        raise ValueError("ASN.1 DER value exceeds buffer")
    return tag, val_start, val_end, val_end


def extract_spki_der_from_cert_der(cert_der: bytes) -> bytes:
    """
    Extract exact ASN.1 DER `SubjectPublicKeyInfo` bytes from a DER X.509 certificate (RFC 5280 §4.1).
    Matches .NET `cert.PublicKey.ExportSubjectPublicKeyInfo()` bit-for-bit without external packages.
    """
    tag, cert_val_start, cert_val_end, _ = _read_asn1_der_tlv(cert_der, 0)
    if tag != 0x30:
        raise ValueError("X.509 certificate outer tag is not SEQUENCE")

    tbs_tag, tbs_val_start, tbs_val_end, _ = _read_asn1_der_tlv(cert_der, cert_val_start)
    if tbs_tag != 0x30 or tbs_val_end > cert_val_end:
        raise ValueError("Invalid TBSCertificate SEQUENCE")

    pos = tbs_val_start
    first_tag, _, _, next_pos = _read_asn1_der_tlv(cert_der, pos)
    if first_tag == 0xA0:
        # Optional [0] EXPLICIT Version present (v2/v3 cert)
        pos = next_pos

    # Skip: 1) serialNumber, 2) signature, 3) issuer, 4) validity, 5) subject
    for _ in range(5):
        _, _, _, pos = _read_asn1_der_tlv(cert_der, pos)

    # Element 6 is subjectPublicKeyInfo (SEQUENCE)
    spki_start = pos
    spki_tag, _, spki_end, _ = _read_asn1_der_tlv(cert_der, spki_start)
    if spki_tag != 0x30 or spki_end > tbs_val_end:
        raise ValueError("Invalid SubjectPublicKeyInfo SEQUENCE in X.509 certificate")
    return cert_der[spki_start:spki_end]


def compute_spki_pin_from_cert_der(cert_der: bytes) -> str:
    """Return 22-char base64url `SHA256(DER(SPKI))[:16]` matching C# `SpkiPin.ComputePin`."""
    spki_der = extract_spki_der_from_cert_der(cert_der)
    digest = hashlib.sha256(spki_der).digest()[:SPKI_PIN_BYTES]
    return to_base64url_nopad(digest)


def compute_spki_pin_from_pem_file(pem_path: str | Path) -> str:
    """Read leaf PEM cert from disk and return its 22-char base64url SPKI pin (or `''` on failure)."""
    try:
        p = Path(pem_path)
        if not p.is_file():
            return ""
        cert_der = extract_first_pem_cert_der(p.read_bytes())
        return compute_spki_pin_from_cert_der(cert_der)
    except Exception:
        return ""


def normalize_username(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    if not cleaned or not _SAFE_USERNAME_RE.match(cleaned):
        raise ValueError(f"Invalid username: {raw!r} (expected 1..64 of a-z, 0-9, '_', '.', '-')")
    return cleaned


def validate_hwid(raw: str) -> str:
    cleaned = (raw or "").strip()
    if not cleaned:
        return ""
    if not _SAFE_HWID_RE.match(cleaned):
        raise ValueError("Invalid HWID format")
    return cleaned


def sanitize_device_name(raw: str | None, max_len: int = 48) -> str:
    if not raw:
        return ""
    cleaned = _UNSAFE_DEVICE_NAME_RE.sub("", raw.strip())
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned).strip()
    return cleaned[:max_len].rstrip()


def sanitize_note(raw: str | None, max_len: int = 200) -> str:
    if not raw:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", raw).strip()
    return cleaned[:max_len]


def sanitize_ip_str(raw: str | None) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    try:
        return ipaddress.ip_address(s).compressed
    except ValueError:
        return ""


def infer_device_name_from_ua(user_agent: str | None) -> str:
    """Infer a concise human-friendly device label (e.g. `Android • v2RayTun`) from User-Agent."""
    ua = (user_agent or "").strip()
    if not ua:
        return ""
    ua_low = ua.lower()

    os_label = ""
    if "ipad" in ua_low:
        os_label = "iPad"
    elif "iphone" in ua_low or "cfnetwork" in ua_low or "ios" in ua_low:
        os_label = "iPhone"
    elif "android" in ua_low:
        os_label = "Android"
    elif "windows" in ua_low:
        os_label = "ПК Windows"
    elif "macintosh" in ua_low or "mac os" in ua_low:
        os_label = "Mac"
    elif "linux" in ua_low:
        os_label = "Linux"

    app_label = ""
    for token, label in (
        ("v2raytun", "v2RayTun"),
        ("happ", "Happ"),
        ("hiddify", "Hiddify"),
        ("v2rayng", "v2rayNG"),
        ("shadowrocket", "Shadowrocket"),
        ("streisand", "Streisand"),
        ("sing-box", "sing-box"),
        ("sfa/", "sing-box"),
        ("sfi/", "sing-box"),
        ("combain", "Combain"),
    ):
        if token in ua_low:
            app_label = label
            break

    if os_label and app_label:
        return sanitize_device_name(f"{os_label} • {app_label}")
    return sanitize_device_name(app_label or os_label)


class MeshDB:
    """Thread-safe SQLite database wrapper for Combain-Mesh state."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._last_ts = 0
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=NORMAL;")
                self._conn.execute("PRAGMA busy_timeout=5000;")
                self._run_migrations()
                schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
                self._conn.executescript(schema_sql)
                self._run_migrations()
                self._conn.commit()
        except Exception:
            self._conn.close()
            raise

    def _run_migrations(self) -> None:
        """Idempotent schema migrations for existing live databases."""
        existing_tables = {
            r[0]
            for r in self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "nodes" in existing_tables:
            node_cols = {
                r[1] for r in self._conn.execute("PRAGMA table_info(nodes)").fetchall()
            }
            node_migrations = (
                ("wg_pubkey", "TEXT NOT NULL DEFAULT ''"),
                ("wg_port", "INTEGER NOT NULL DEFAULT 51829"),
                ("public_ipv6", "TEXT NOT NULL DEFAULT ''"),
                ("country_code", "TEXT NOT NULL DEFAULT ''"),
                ("ip_spki_pin", "TEXT NOT NULL DEFAULT ''"),
                ("custom_dot_port", "INTEGER NOT NULL DEFAULT 0"),
                ("dns_capable", "INTEGER NOT NULL DEFAULT 1"),
            )
            for col, col_def in node_migrations:
                if col not in node_cols:
                    self._conn.execute(f"ALTER TABLE nodes ADD COLUMN {col} {col_def}")

        if "users" in existing_tables:
            user_cols = {
                r[1] for r in self._conn.execute("PRAGMA table_info(users)").fetchall()
            }
            user_migrations = (
                ("scram_verifier", "TEXT NOT NULL DEFAULT ''"),
                ("last_self_reset_at", "INTEGER NOT NULL DEFAULT 0"),
            )
            for col, col_def in user_migrations:
                if col not in user_cols:
                    self._conn.execute(f"ALTER TABLE users ADD COLUMN {col} {col_def}")

        if "user_devices" in existing_tables:
            dev_cols = {
                r[1] for r in self._conn.execute("PRAGMA table_info(user_devices)").fetchall()
            }
            dev_migrations = (
                ("deleted", "INTEGER NOT NULL DEFAULT 0"),
                ("device_name", "TEXT NOT NULL DEFAULT ''"),
            )
            for col, col_def in dev_migrations:
                if col not in dev_cols:
                    self._conn.execute(f"ALTER TABLE user_devices ADD COLUMN {col} {col_def}")

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> "MeshDB":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _next_ts(self, min_ts: int = 0) -> int:
        """Return a strictly increasing millisecond timestamp for local writes."""
        ts = max(now_ms(), self._last_ts + 1, min_ts + 1)
        self._last_ts = ts
        return ts

    # ------------------------------------------------------------------
    # Meta helpers (local node identity / config)
    # ------------------------------------------------------------------

    def get_meta(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO meta(key, value) VALUES(?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, str(value)),
                )

    # ------------------------------------------------------------------
    # Nodes CRUD
    # ------------------------------------------------------------------

    def upsert_node(
        self,
        *,
        node_id: str | None = None,
        name: str = "",
        role: str = "exit",
        public_ip: str = "",
        public_ipv6: str = "",
        country_code: str = "",
        mesh_ip: str = "",
        base_domain: str = "",
        dns_domain: str = "",
        xhttp_path: str = "",
        ws_path: str = "",
        vless_pub_key: str = "",
        awg_port: int = 0,
        wg_pubkey: str = "",
        wg_port: int = 51829,
        ip_spki_pin: str = "",
        custom_dot_port: int = 0,
        dns_capable: int | bool | None = None,
        status: str = "online",
        last_seen: int | None = None,
        updated_at: int | None = None,
        deleted: int = 0,
    ) -> dict[str, Any]:
        if role not in ("ru_relay", "exit"):
            raise ValueError(f"Invalid node role: {role!r} (expected 'ru_relay' or 'exit')")
        nid = (node_id or "").strip() or str(uuid.uuid4())
        with self._lock:
            existing = self._conn.execute(
                "SELECT updated_at, last_seen, dns_capable FROM nodes WHERE node_id = ?", (nid,)
            ).fetchone()
            prev_ts = int(existing["updated_at"]) if existing else 0
            ts = int(updated_at) if updated_at is not None else self._next_ts(prev_ts)
            seen = int(last_seen) if last_seen is not None else now_ms()
            if dns_capable is None:
                eff_dns_cap = 1 if role == "exit" else 0
            else:
                eff_dns_cap = 1 if int(dns_capable) else 0

            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO nodes (
                        node_id, name, role, public_ip, public_ipv6, country_code, mesh_ip, base_domain, dns_domain,
                        xhttp_path, ws_path, vless_pub_key, awg_port, wg_pubkey, wg_port,
                        ip_spki_pin, custom_dot_port, dns_capable,
                        status, last_seen, updated_at, deleted
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(node_id) DO UPDATE SET
                        name = excluded.name,
                        role = excluded.role,
                        public_ip = excluded.public_ip,
                        public_ipv6 = CASE WHEN excluded.public_ipv6 != '' THEN excluded.public_ipv6 ELSE nodes.public_ipv6 END,
                        country_code = CASE WHEN excluded.country_code != '' THEN excluded.country_code ELSE nodes.country_code END,
                        mesh_ip = excluded.mesh_ip,
                        base_domain = excluded.base_domain,
                        dns_domain = excluded.dns_domain,
                        xhttp_path = excluded.xhttp_path,
                        ws_path = excluded.ws_path,
                        vless_pub_key = excluded.vless_pub_key,
                        awg_port = excluded.awg_port,
                        wg_pubkey = CASE WHEN excluded.wg_pubkey != '' THEN excluded.wg_pubkey ELSE nodes.wg_pubkey END,
                        wg_port = CASE WHEN excluded.wg_port > 0 THEN excluded.wg_port ELSE nodes.wg_port END,
                        ip_spki_pin = CASE WHEN excluded.ip_spki_pin != '' THEN excluded.ip_spki_pin ELSE nodes.ip_spki_pin END,
                        custom_dot_port = CASE WHEN excluded.custom_dot_port > 0 THEN excluded.custom_dot_port ELSE nodes.custom_dot_port END,
                        dns_capable = excluded.dns_capable,
                        status = excluded.status,
                        last_seen = excluded.last_seen,
                        updated_at = excluded.updated_at,
                        deleted = excluded.deleted
                    """,
                    (
                        nid,
                        name,
                        role,
                        public_ip,
                        str(public_ipv6 or "").strip(),
                        str(country_code or "").strip().upper(),
                        mesh_ip,
                        base_domain,
                        dns_domain,
                        xhttp_path,
                        ws_path,
                        vless_pub_key,
                        int(awg_port),
                        str(wg_pubkey or ""),
                        int(wg_port or 51829),
                        str(ip_spki_pin or "").strip(),
                        int(custom_dot_port or 0),
                        eff_dns_cap,
                        status,
                        seen,
                        ts,
                        int(deleted),
                    ),
                )
            row = self.get_node(nid)
            assert row is not None
            return row

    def set_node_role(self, node_id_or_name: str, role: str) -> dict[str, Any]:
        """Change any node's role ('exit' or 'ru_relay') from any cluster member via LWW."""
        if role not in ("ru_relay", "exit"):
            raise ValueError(f"Invalid node role: {role!r} (expected 'ru_relay' or 'exit')")
        target = (node_id_or_name or "").strip()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM nodes WHERE deleted = 0 AND (node_id = ? OR name = ?) LIMIT 1",
                (target, target),
            ).fetchone()
            if not row:
                raise KeyError(f"Node not found: {target}")
            ts = self._next_ts(int(row["updated_at"]))
            dns_cap = 1 if role == "exit" else 0
            with self._conn:
                self._conn.execute(
                    "UPDATE nodes SET role = ?, dns_capable = ?, updated_at = ? WHERE node_id = ?",
                    (role, dns_cap, ts, row["node_id"]),
                )
            updated = self.get_node(str(row["node_id"]))
            assert updated is not None
            return updated

    def allocate_next_mesh_ip(self, subnet_prefix: str = "10.99.0.") -> str:
        """Pick the lowest free IP in subnet_prefix (from .2 to .250)."""
        used: set[int] = set()
        for n in self.list_nodes(include_deleted=False):
            mip = str(n.get("mesh_ip") or "").strip().split("/")[0]
            if mip.startswith(subnet_prefix):
                try:
                    used.add(int(mip[len(subnet_prefix) :]))
                except ValueError:
                    pass
        for octet in range(2, 251):
            if octet not in used:
                return f"{subnet_prefix}{octet}"
        raise RuntimeError(f"No free mesh IPs left in {subnet_prefix}0/24")

    def select_cascade_exit(self, local_node_id: str | None = None) -> dict[str, Any] | None:
        """Return the best currently online exit node (for automatic ru_relay failover)."""
        healthy = self.get_healthy_nodes(local_node_id=local_node_id)
        for n in healthy:
            if n.get("role") == "exit" and n.get("node_id") != (local_node_id or ""):
                return n
        return None

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM nodes WHERE node_id = ?", (node_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_nodes(self, include_deleted: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            if include_deleted:
                rows = self._conn.execute(
                    "SELECT * FROM nodes ORDER BY role ASC, name ASC, node_id ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM nodes WHERE deleted = 0 ORDER BY role ASC, name ASC, node_id ASC"
                ).fetchall()
            return [dict(r) for r in rows]

    def get_healthy_nodes(self, local_node_id: str | None = None) -> list[dict[str, Any]]:
        """Return non-deleted nodes currently marked online (always treating local node as online if not deleted)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM nodes WHERE deleted = 0 AND (status = 'online' OR node_id = ?) "
                "ORDER BY CASE role WHEN 'exit' THEN 0 ELSE 1 END, name ASC, node_id ASC",
                (local_node_id or "",),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_node_status(
        self,
        node_id: str,
        status: str,
        last_seen: int | None = None,
    ) -> bool:
        """Update local health observation (status / last_seen) without clobbering metadata LWW."""
        with self._lock:
            row = self._conn.execute(
                "SELECT last_seen FROM nodes WHERE node_id = ?", (node_id,)
            ).fetchone()
            if not row:
                return False
            new_seen = int(last_seen) if last_seen is not None else int(row["last_seen"])
            with self._conn:
                self._conn.execute(
                    "UPDATE nodes SET status = ?, last_seen = ? WHERE node_id = ?",
                    (status, new_seen, node_id),
                )
            return True

    def delete_node(self, node_id: str) -> bool:
        """Mark a node as deleted (tombstone) for P2P propagation."""
        with self._lock:
            row = self._conn.execute(
                "SELECT updated_at FROM nodes WHERE node_id = ?", (node_id,)
            ).fetchone()
            if not row:
                return False
            ts = self._next_ts(int(row["updated_at"]))
            with self._conn:
                self._conn.execute(
                    "UPDATE nodes SET deleted = 1, status = 'offline', updated_at = ? WHERE node_id = ?",
                    (ts, node_id),
                )
            return True

    # ------------------------------------------------------------------
    # Users CRUD (Case-Insensitive Username + SCRAM Verifier)
    # ------------------------------------------------------------------

    def create_user(
        self,
        *,
        username: str,
        access_code: str | None = None,
        scram_verifier: str | None = None,
        max_devices: int = 3,
        expires_at: int = 0,
        days: int | None = None,
        enabled: int = 1,
        note: str = "",
        user_id: str | None = None,
        user_uuid: str | None = None,
        sub_token: str | None = None,
        last_self_reset_at: int = 0,
        updated_at: int | None = None,
    ) -> dict[str, Any]:
        uname = normalize_username(username)
        uid = (user_id or "").strip() or str(uuid.uuid4())
        u_uuid = (user_uuid or "").strip() or str(uuid.uuid4())
        token = (sub_token or "").strip() or secrets.token_urlsafe(18)
        exp = int(expires_at)
        if days is not None and days > 0:
            exp = now_ms() + int(days) * 86_400_000

        verifier_str = (scram_verifier or "").strip()
        if not verifier_str and access_code:
            verifier_str = create_scram_verifier(access_code)

        clean_note = sanitize_note(note)

        with self._lock:
            # If a tombstoned (deleted=1) user had the same username, allow re-creating cleanly
            existing = self._conn.execute(
                "SELECT user_id, updated_at, deleted FROM users WHERE lower(username) = ?",
                (uname,),
            ).fetchone()
            prev_ts = int(existing["updated_at"]) if existing else 0
            ts = int(updated_at) if updated_at is not None else self._next_ts(prev_ts)

            if existing and int(existing["deleted"]) == 1:
                uid = str(existing["user_id"])
                with self._conn:
                    self._conn.execute(
                        """
                        UPDATE users SET
                            username = ?, uuid = ?, sub_token = ?, scram_verifier = ?,
                            max_devices = ?, expires_at = ?, last_self_reset_at = ?,
                            enabled = ?, note = ?, updated_at = ?, deleted = 0
                        WHERE user_id = ?
                        """,
                        (
                            uname,
                            u_uuid,
                            token,
                            verifier_str,
                            int(max_devices),
                            exp,
                            int(last_self_reset_at),
                            1 if enabled else 0,
                            clean_note,
                            ts,
                            uid,
                        ),
                    )
            else:
                with self._conn:
                    self._conn.execute(
                        """
                        INSERT INTO users (
                            user_id, username, uuid, sub_token, scram_verifier, max_devices,
                            expires_at, last_self_reset_at, enabled, note, updated_at, deleted
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                        """,
                        (
                            uid,
                            uname,
                            u_uuid,
                            token,
                            verifier_str,
                            int(max_devices),
                            exp,
                            int(last_self_reset_at),
                            1 if enabled else 0,
                            clean_note,
                            ts,
                        ),
                    )
            row = self.get_user_by_id(uid)
            assert row is not None
            return row

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        clean = (username or "").strip().lower()
        if not clean:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE lower(username) = ?", (clean,)
            ).fetchone()
            return dict(row) if row else None

    def get_user_by_token(self, sub_token: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE sub_token = ? AND deleted = 0", (sub_token,)
            ).fetchone()
            return dict(row) if row else None

    def list_users(self, include_deleted: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            if include_deleted:
                rows = self._conn.execute(
                    "SELECT * FROM users ORDER BY username ASC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM users WHERE deleted = 0 ORDER BY username ASC"
                ).fetchall()
            return [dict(r) for r in rows]

    def get_active_users(self, current_ms: int | None = None) -> list[dict[str, Any]]:
        """Return enabled, non-deleted, non-expired users."""
        ts_now = now_ms() if current_ms is None else int(current_ms)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM users WHERE deleted = 0 AND enabled = 1 "
                "AND (expires_at = 0 OR expires_at > ?) ORDER BY username ASC",
                (ts_now,),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_user(
        self,
        username_or_id: str,
        *,
        max_devices: int | None = None,
        expires_at: int | None = None,
        enabled: int | None = None,
        note: str | None = None,
        scram_verifier: str | None = None,
        sub_token: str | None = None,
        user_uuid: str | None = None,
        last_self_reset_at: int | None = None,
        deleted: int | None = None,
        updated_at: int | None = None,
    ) -> dict[str, Any] | None:
        key = (username_or_id or "").strip()
        if not key:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE user_id = ? OR lower(username) = ?",
                (key, key.lower()),
            ).fetchone()
            if not row:
                return None
            fields: dict[str, Any] = {}
            if max_devices is not None:
                fields["max_devices"] = int(max_devices)
            if expires_at is not None:
                fields["expires_at"] = int(expires_at)
            if enabled is not None:
                fields["enabled"] = 1 if enabled else 0
            if note is not None:
                fields["note"] = sanitize_note(note)
            if scram_verifier is not None:
                fields["scram_verifier"] = str(scram_verifier)
            if sub_token is not None:
                fields["sub_token"] = str(sub_token)
            if user_uuid is not None:
                fields["uuid"] = str(user_uuid)
            if last_self_reset_at is not None:
                fields["last_self_reset_at"] = int(last_self_reset_at)
            if deleted is not None:
                fields["deleted"] = 1 if deleted else 0

            ts = (
                int(updated_at)
                if updated_at is not None
                else self._next_ts(int(row["updated_at"]))
            )
            fields["updated_at"] = ts
            set_clause = ", ".join(f"{k} = ?" for k in fields)
            with self._conn:
                self._conn.execute(
                    f"UPDATE users SET {set_clause} WHERE user_id = ?",
                    (*fields.values(), row["user_id"]),
                )
            return self.get_user_by_id(row["user_id"])

    def rotate_user_credentials(
        self,
        username_or_id: str,
        *,
        new_access_code: str | None = None,
        rotate_uuid: bool = False,
    ) -> tuple[dict[str, Any], str, int] | None:
        """
        Re-issue a fresh access code + SCRAM verifier + `sub_token` (and optionally `uuid`),
        and tombstone all bound devices. Returns `(updated_user, plaintext_access_code, devices_reset)`.
        """
        code = (new_access_code or "").strip() or generate_access_code()
        verifier = create_scram_verifier(code)
        new_token = secrets.token_urlsafe(18)
        with self._lock:
            row = self._conn.execute(
                "SELECT user_id FROM users WHERE (user_id = ? OR lower(username) = ?) AND deleted = 0",
                (username_or_id.strip(), username_or_id.strip().lower()),
            ).fetchone()
            if not row:
                return None
            uid = str(row["user_id"])
            dev_reset = self.reset_user_devices(uid)
            updated = self.update_user(
                uid,
                scram_verifier=verifier,
                sub_token=new_token,
                user_uuid=str(uuid.uuid4()) if rotate_uuid else None,
            )
            assert updated is not None
            return updated, code, dev_reset

    def can_user_self_reset(self, user: dict[str, Any], current_ms: int | None = None) -> bool:
        now = now_ms() if current_ms is None else int(current_ms)
        last_rst = int(user.get("last_self_reset_at") or 0)
        return (now - last_rst) >= SELF_RESET_COOLDOWN_MS

    def perform_user_self_reset(self, user_id: str) -> tuple[bool, int, int]:
        """
        Enforce once-per-7-days self-service device reset.
        Returns `(allowed, reset_count, next_available_ms)`.
        """
        with self._lock:
            user = self.get_user_by_id(user_id)
            if not user or int(user.get("deleted") or 0) != 0:
                return False, 0, 0
            now = now_ms()
            last_rst = int(user.get("last_self_reset_at") or 0)
            if (now - last_rst) < SELF_RESET_COOLDOWN_MS:
                return False, 0, last_rst + SELF_RESET_COOLDOWN_MS

            cnt = self.reset_user_devices(user_id)
            self.update_user(user_id, last_self_reset_at=now)
            return True, cnt, now + SELF_RESET_COOLDOWN_MS

    def set_user_enabled(self, username_or_id: str, enabled: bool) -> dict[str, Any] | None:
        return self.update_user(username_or_id, enabled=1 if enabled else 0)

    def extend_user(self, username_or_id: str, days: int) -> dict[str, Any] | None:
        if days <= 0:
            raise ValueError("days must be positive")
        key = (username_or_id or "").strip()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE user_id = ? OR lower(username) = ?",
                (key, key.lower()),
            ).fetchone()
            if not row:
                return None
            base_ms = max(now_ms(), int(row["expires_at"]))
            new_exp = base_ms + int(days) * 86_400_000
            return self.update_user(row["user_id"], expires_at=new_exp)

    def delete_user(self, username_or_id: str) -> dict[str, Any] | None:
        """Mark a user as deleted (tombstone) for P2P propagation."""
        return self.update_user(username_or_id, enabled=0, deleted=1)

    # ------------------------------------------------------------------
    # User Devices (HWID enforcement & Device Name)
    # ------------------------------------------------------------------

    def list_user_devices(
        self, user_id: str, include_deleted: bool = False
    ) -> list[dict[str, Any]]:
        with self._lock:
            if include_deleted:
                rows = self._conn.execute(
                    "SELECT * FROM user_devices WHERE user_id = ? ORDER BY last_seen DESC",
                    (user_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM user_devices WHERE user_id = ? AND deleted = 0 "
                    "ORDER BY last_seen DESC",
                    (user_id,),
                ).fetchall()
            return [dict(r) for r in rows]

    def count_active_devices(self, user_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM user_devices WHERE user_id = ? AND deleted = 0",
                (user_id,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def register_or_check_device(
        self,
        user_id: str,
        hwid: str,
        last_ip: str = "",
        max_devices: int = 3,
        device_name: str = "",
    ) -> tuple[bool, int, bool]:
        """
        Check HWID against user's `max_devices` limit and register/touch the device if allowed.

        Returns `(allowed, used_devices, changed)`.
        """
        clean_hwid = validate_hwid(hwid)
        if not clean_hwid:
            return True, self.count_active_devices(user_id), False

        clean_ip = sanitize_ip_str(last_ip)
        clean_name = sanitize_device_name(device_name)

        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM user_devices WHERE user_id = ? AND hwid = ?",
                (user_id, clean_hwid),
            ).fetchone()
            active_count = self.count_active_devices(user_id)

            if existing and int(existing["deleted"]) == 0:
                ts = self._next_ts(int(existing["updated_at"]))
                seen = now_ms()
                eff_name = clean_name or str(existing["device_name"] or "")
                name_changed = bool(clean_name and clean_name != str(existing["device_name"] or ""))
                with self._conn:
                    self._conn.execute(
                        "UPDATE user_devices SET device_name = ?, last_ip = ?, last_seen = ?, updated_at = ? "
                        "WHERE user_id = ? AND hwid = ?",
                        (eff_name, clean_ip, seen, ts, user_id, clean_hwid),
                    )
                return True, active_count, name_changed

            if max_devices > 0 and active_count >= max_devices:
                return False, active_count, False

            prev_ts = int(existing["updated_at"]) if existing else 0
            ts = self._next_ts(prev_ts)
            seen = now_ms()
            eff_name = clean_name or (str(existing["device_name"] or "") if existing else "")
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO user_devices (user_id, hwid, device_name, last_ip, last_seen, updated_at, deleted)
                    VALUES (?, ?, ?, ?, ?, ?, 0)
                    ON CONFLICT(user_id, hwid) DO UPDATE SET
                        device_name = excluded.device_name,
                        last_ip = excluded.last_ip,
                        last_seen = excluded.last_seen,
                        updated_at = excluded.updated_at,
                        deleted = 0
                    """,
                    (user_id, clean_hwid, eff_name, clean_ip, seen, ts),
                )
            return True, active_count + 1, True

    def delete_user_device(self, username_or_id: str, hwid: str) -> bool:
        """Tombstone a single specific device for a user."""
        clean_hwid = (hwid or "").strip()
        if not clean_hwid:
            return False
        key = (username_or_id or "").strip()
        with self._lock:
            user = self._conn.execute(
                "SELECT user_id FROM users WHERE user_id = ? OR lower(username) = ?",
                (key, key.lower()),
            ).fetchone()
            if not user:
                return False
            uid = str(user["user_id"])
            row = self._conn.execute(
                "SELECT updated_at FROM user_devices WHERE user_id = ? AND hwid = ? AND deleted = 0",
                (uid, clean_hwid),
            ).fetchone()
            if not row:
                return False
            ts = self._next_ts(int(row["updated_at"]))
            with self._conn:
                self._conn.execute(
                    "UPDATE user_devices SET deleted = 1, updated_at = ? WHERE user_id = ? AND hwid = ?",
                    (ts, uid, clean_hwid),
                )
            return True

    def reset_user_devices(self, username_or_id: str) -> int:
        """Tombstone all active devices for a user so device slots reset across the mesh."""
        key = (username_or_id or "").strip()
        with self._lock:
            user = self._conn.execute(
                "SELECT user_id FROM users WHERE user_id = ? OR lower(username) = ?",
                (key, key.lower()),
            ).fetchone()
            if not user:
                return 0
            uid = user["user_id"]
            rows = self._conn.execute(
                "SELECT hwid, updated_at FROM user_devices WHERE user_id = ? AND deleted = 0",
                (uid,),
            ).fetchall()
            if not rows:
                return 0
            with self._conn:
                for r in rows:
                    ts = self._next_ts(int(r["updated_at"]))
                    self._conn.execute(
                        "UPDATE user_devices SET deleted = 1, updated_at = ? "
                        "WHERE user_id = ? AND hwid = ?",
                        (ts, uid, r["hwid"]),
                    )
            return len(rows)

    # ------------------------------------------------------------------
    # LWW Delta Export & Idempotent Merge
    # ------------------------------------------------------------------

    def export_delta(self, since_ms: int = 0) -> dict[str, Any]:
        """Export all rows modified after `since_ms` (or all rows if `since_ms <= 0`)."""
        since = int(since_ms)
        op = ">=" if since <= 0 else ">"
        with self._lock:
            nodes = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT * FROM nodes WHERE updated_at {op} ? ORDER BY updated_at ASC",
                    (since,),
                ).fetchall()
            ]
            users = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT * FROM users WHERE updated_at {op} ? ORDER BY updated_at ASC",
                    (since,),
                ).fetchall()
            ]
            devices = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT * FROM user_devices WHERE updated_at {op} ? ORDER BY updated_at ASC",
                    (since,),
                ).fetchall()
            ]
        return {
            "exported_at": now_ms(),
            "nodes": nodes,
            "users": users,
            "user_devices": devices,
        }

    def merge_delta(self, payload: dict[str, Any]) -> dict[str, int]:
        """
        Idempotent LWW merge of incoming delta (`nodes`, `users`, `user_devices`).
        Higher `updated_at` wins; on exact tie, `deleted=1` (tombstone) wins deterministically.
        """
        nodes_in = payload.get("nodes") or []
        users_in = payload.get("users") or []
        devices_in = payload.get("user_devices") or []

        stats = {"nodes_applied": 0, "users_applied": 0, "devices_applied": 0}

        with self._lock:
            with self._conn:
                for item in nodes_in:
                    if self._merge_node(item):
                        stats["nodes_applied"] += 1
                for item in users_in:
                    if self._merge_user(item):
                        stats["users_applied"] += 1
                for item in devices_in:
                    if self._merge_device(item):
                        stats["devices_applied"] += 1
        return stats

    def _should_apply_lww(
        self,
        existing_updated_at: int,
        existing_deleted: int,
        incoming_updated_at: int,
        incoming_deleted: int,
    ) -> bool:
        if incoming_updated_at > existing_updated_at:
            return True
        if incoming_updated_at == existing_updated_at:
            if incoming_deleted > existing_deleted:
                return True
        return False

    def _merge_node(self, item: dict[str, Any]) -> bool:
        nid = str(item.get("node_id") or "").strip()
        role = str(item.get("role") or "")
        if not nid or role not in ("ru_relay", "exit"):
            return False

        in_ts = int(item.get("updated_at") or 0)
        in_del = 1 if int(item.get("deleted") or 0) else 0
        in_seen = int(item.get("last_seen") or 0)
        in_status = str(item.get("status") or "online")
        in_dns_cap = (
            (1 if int(item["dns_capable"]) else 0)
            if "dns_capable" in item and item["dns_capable"] is not None
            else (1 if role == "exit" else 0)
        )

        existing = self._conn.execute(
            "SELECT * FROM nodes WHERE node_id = ?", (nid,)
        ).fetchone()

        if existing is None:
            self._conn.execute(
                """
                INSERT INTO nodes (
                    node_id, name, role, public_ip, public_ipv6, country_code, mesh_ip, base_domain, dns_domain,
                    xhttp_path, ws_path, vless_pub_key, awg_port, wg_pubkey, wg_port,
                    ip_spki_pin, custom_dot_port, dns_capable,
                    status, last_seen, updated_at, deleted
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    nid,
                    str(item.get("name") or ""),
                    role,
                    str(item.get("public_ip") or ""),
                    str(item.get("public_ipv6") or "").strip(),
                    str(item.get("country_code") or "").strip().upper(),
                    str(item.get("mesh_ip") or ""),
                    str(item.get("base_domain") or ""),
                    str(item.get("dns_domain") or ""),
                    str(item.get("xhttp_path") or ""),
                    str(item.get("ws_path") or ""),
                    str(item.get("vless_pub_key") or ""),
                    int(item.get("awg_port") or 0),
                    str(item.get("wg_pubkey") or ""),
                    int(item.get("wg_port") or 51829),
                    str(item.get("ip_spki_pin") or "").strip(),
                    int(item.get("custom_dot_port") or 0),
                    in_dns_cap,
                    in_status,
                    in_seen or now_ms(),
                    in_ts,
                    in_del,
                ),
            )
            return True

        if not self._should_apply_lww(
            int(existing["updated_at"]), int(existing["deleted"]), in_ts, in_del
        ):
            return False

        # Preserve local health status unless node is being deleted
        merged_status = "offline" if in_del else str(existing["status"])
        merged_seen = max(int(existing["last_seen"]), in_seen)
        merged_wg_pub = str(item.get("wg_pubkey") or "") or str(existing["wg_pubkey"] or "")
        merged_wg_port = int(item.get("wg_port") or 0) or int(existing["wg_port"] or 51829)
        merged_ipv6 = str(item.get("public_ipv6") or "").strip() or str(existing["public_ipv6"] or "")
        merged_cc = str(item.get("country_code") or "").strip().upper() or str(existing["country_code"] or "")
        merged_spki = str(item.get("ip_spki_pin") or "").strip() or str(existing["ip_spki_pin"] or "")
        merged_dot_port = int(item.get("custom_dot_port") or 0) or int(existing["custom_dot_port"] or 0)
        merged_dns_cap = (
            in_dns_cap
            if "dns_capable" in item and item["dns_capable"] is not None
            else int(existing["dns_capable"])
        )

        self._conn.execute(
            """
            UPDATE nodes SET
                name = ?, role = ?, public_ip = ?, public_ipv6 = ?, country_code = ?, mesh_ip = ?, base_domain = ?,
                dns_domain = ?, xhttp_path = ?, ws_path = ?, vless_pub_key = ?,
                awg_port = ?, wg_pubkey = ?, wg_port = ?,
                ip_spki_pin = ?, custom_dot_port = ?, dns_capable = ?,
                status = ?, last_seen = ?,
                updated_at = ?, deleted = ?
            WHERE node_id = ?
            """,
            (
                str(item.get("name") or ""),
                role,
                str(item.get("public_ip") or ""),
                merged_ipv6,
                merged_cc,
                str(item.get("mesh_ip") or ""),
                str(item.get("base_domain") or ""),
                str(item.get("dns_domain") or ""),
                str(item.get("xhttp_path") or ""),
                str(item.get("ws_path") or ""),
                str(item.get("vless_pub_key") or ""),
                int(item.get("awg_port") or 0),
                merged_wg_pub,
                merged_wg_port,
                merged_spki,
                merged_dot_port,
                merged_dns_cap,
                merged_status,
                merged_seen,
                in_ts,
                in_del,
                nid,
            ),
        )
        return True

    def _merge_user(self, item: dict[str, Any]) -> bool:
        uid = str(item.get("user_id") or "").strip()
        try:
            uname = normalize_username(str(item.get("username") or ""))
        except ValueError:
            return False
        u_uuid = str(item.get("uuid") or "").strip()
        token = str(item.get("sub_token") or "").strip()
        if not uid or not uname or not u_uuid or not token:
            return False

        in_ts = int(item.get("updated_at") or 0)
        in_del = 1 if int(item.get("deleted") or 0) else 0

        existing = self._conn.execute(
            "SELECT * FROM users WHERE user_id = ?", (uid,)
        ).fetchone()

        if existing is not None:
            if not self._should_apply_lww(
                int(existing["updated_at"]), int(existing["deleted"]), in_ts, in_del
            ):
                return False
            eff_verifier = (
                str(item.get("scram_verifier") or "")
                if "scram_verifier" in item
                else str(existing["scram_verifier"] or "")
            )
            eff_last_rst = max(
                int(existing["last_self_reset_at"] or 0),
                int(item.get("last_self_reset_at") or 0),
            )
        else:
            conflict = self._conn.execute(
                "SELECT * FROM users WHERE (lower(username) = ? OR sub_token = ?) AND user_id != ?",
                (uname, token, uid),
            ).fetchone()
            if conflict is not None:
                if self._should_apply_lww(
                    int(conflict["updated_at"]), int(conflict["deleted"]), in_ts, in_del
                ):
                    self._conn.execute(
                        "DELETE FROM users WHERE user_id = ?", (conflict["user_id"],)
                    )
                else:
                    return False
            eff_verifier = str(item.get("scram_verifier") or "")
            eff_last_rst = int(item.get("last_self_reset_at") or 0)

        self._conn.execute(
            """
            INSERT INTO users (
                user_id, username, uuid, sub_token, scram_verifier, max_devices,
                expires_at, last_self_reset_at, enabled, note, updated_at, deleted
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                username = excluded.username,
                uuid = excluded.uuid,
                sub_token = excluded.sub_token,
                scram_verifier = excluded.scram_verifier,
                max_devices = excluded.max_devices,
                expires_at = excluded.expires_at,
                last_self_reset_at = excluded.last_self_reset_at,
                enabled = excluded.enabled,
                note = excluded.note,
                updated_at = excluded.updated_at,
                deleted = excluded.deleted
            """,
            (
                uid,
                uname,
                u_uuid,
                token,
                eff_verifier,
                int(item.get("max_devices") if item.get("max_devices") is not None else 3),
                int(item.get("expires_at") or 0),
                eff_last_rst,
                1 if int(item.get("enabled") if item.get("enabled") is not None else 1) else 0,
                sanitize_note(str(item.get("note") or "")),
                in_ts,
                in_del,
            ),
        )
        return True

    def _merge_device(self, item: dict[str, Any]) -> bool:
        uid = str(item.get("user_id") or "").strip()
        try:
            hwid = validate_hwid(str(item.get("hwid") or ""))
        except ValueError:
            return False
        if not uid or not hwid:
            return False

        in_ts = int(item.get("updated_at") or 0)
        in_del = 1 if int(item.get("deleted") or 0) else 0
        in_seen = int(item.get("last_seen") or 0)
        in_ip = sanitize_ip_str(str(item.get("last_ip") or ""))
        in_name = sanitize_device_name(str(item.get("device_name") or ""))

        existing = self._conn.execute(
            "SELECT * FROM user_devices WHERE user_id = ? AND hwid = ?",
            (uid, hwid),
        ).fetchone()

        if existing is not None:
            if not self._should_apply_lww(
                int(existing["updated_at"]), int(existing["deleted"]), in_ts, in_del
            ):
                return False
            eff_name = in_name or str(existing["device_name"] or "")
        else:
            eff_name = in_name

        self._conn.execute(
            """
            INSERT INTO user_devices (user_id, hwid, device_name, last_ip, last_seen, updated_at, deleted)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, hwid) DO UPDATE SET
                device_name = excluded.device_name,
                last_ip = excluded.last_ip,
                last_seen = excluded.last_seen,
                updated_at = excluded.updated_at,
                deleted = excluded.deleted
            """,
            (uid, hwid, eff_name, in_ip, in_seen, in_ts, in_del),
        )
        return True
