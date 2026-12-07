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
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import threading
import time
from typing import Any
import urllib.parse
import uuid


SCHEMA_PATH = Path(__file__).with_name("schema.sql")
DEFAULT_GEO_PRESET_PATH = Path(__file__).resolve().parents[2] / "config" / "presets" / "geo_domains.list"

VALID_DNS_MODES: tuple[str, ...] = ("direct", "proxy", "wg")
VALID_WG_MODES: tuple[str, ...] = (
    "off",
    "opera_auto",
    "mesh_peer",
    "custom_wg",
    "warp_auto",
    "custom_proxy",
)
VALID_WG_STATUSES: tuple[str, ...] = ("off", "active", "failover_peer", "degraded", "error")
VALID_OPERA_REGIONS: tuple[str, ...] = ("AM", "EU", "AS")
VALID_FAILOVER_POLICIES: tuple[str, ...] = ("cluster_then_direct", "direct_only")


def recommend_opera_region(country_code: str) -> str:
    """Return optimal Opera regional pool (`AM`, `EU`, `AS`) for a node's 2-letter ISO country code."""
    cc = (country_code or "").strip().upper()
    if cc in {"US", "CA", "MX", "BR", "AR"}:
        return "AM"
    if cc in {"JP", "SG", "HK", "KR", "IN", "KZ"}:
        return "AS"
    return "EU"
_FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ADMIN_PATH_RE = re.compile(r"^[A-Za-z0-9_.-]{1,96}$")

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
    "country_locked",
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
    "dns_hidden",
    "dns_sort_order",
    "dns_description",
    "is_cdn",
    "admin_path",
    "wg_mode",
    "wg_status",
    "wg_exit_ip",
    "wg_exit_country",
    "status",
    "last_seen",
    "updated_at",
    "deleted",
)

EXTERNAL_DNS_COLUMNS = (
    "dns_id",
    "name",
    "description",
    "country_code",
    "doh_url",
    "dot_url",
    "ip",
    "ipv6",
    "is_cdn",
    "enabled",
    "sort_order",
    "updated_at",
    "deleted",
)

# Pre-populated starter pack of popular community Smart DNS & open non-bypass encrypted DNS resolvers.
# Seeded once with `updated_at = 1` so any admin edit, toggle, reorder, or tombstone (`updated_at > 1`)
# strictly wins during LWW cluster replication and restarts.
DEFAULT_EXTERNAL_DNS_PACK: tuple[dict[str, Any], ...] = (
    {
        "dns_id": "preset-comss",
        "name": "Comss.one DNS (Smart DNS)",
        "description": "Сторонний Smart DNS: ИИ (ChatGPT, Gemini, Copilot), обновления и антиреклама",
        "country_code": "",
        "doh_url": "https://dns.comss.one/dns-query",
        "dot_url": "tls://dns.comss.one",
        "ip": "",
        "ipv6": "",
        "is_cdn": 0,
        "enabled": 1,
        "sort_order": 210,
    },
    {
        "dns_id": "preset-xbox",
        "name": "Xbox DNS (Smart DNS)",
        "description": "Сторонний Smart DNS: игры и сервисы Xbox, обход геоблоков",
        "country_code": "",
        "doh_url": "https://xbox-dns.ru/dns-query",
        "dot_url": "tls://xbox-dns.ru",
        "ip": "",
        "ipv6": "",
        "is_cdn": 0,
        "enabled": 1,
        "sort_order": 220,
    },
    {
        "dns_id": "preset-cloudflare",
        "name": "Cloudflare 1.1.1.1 (Открытый)",
        "description": "Открытый шифрованный DNS без обхода геоблока (защита от подмены DNS провайдером)",
        "country_code": "",
        "doh_url": "https://cloudflare-dns.com/dns-query",
        "dot_url": "tls://one.one.one.one",
        "ip": "1.1.1.1",
        "ipv6": "2606:4700:4700::1111",
        "is_cdn": 0,
        "enabled": 1,
        "sort_order": 310,
    },
    {
        "dns_id": "preset-google",
        "name": "Google 8.8.8.8 (Открытый)",
        "description": "Открытый шифрованный DNS Google без обхода геоблока (защита от подмены DNS)",
        "country_code": "",
        "doh_url": "https://dns.google/dns-query",
        "dot_url": "tls://dns.google",
        "ip": "8.8.8.8",
        "ipv6": "2001:4860:4860::8888",
        "is_cdn": 0,
        "enabled": 1,
        "sort_order": 320,
    },
    {
        "dns_id": "preset-adguard",
        "name": "AdGuard DNS (Открытый, антиреклама)",
        "description": "Открытый DNS с блокировкой рекламы и трекеров, без обхода геоблока",
        "country_code": "",
        "doh_url": "https://dns.adguard-dns.com/dns-query",
        "dot_url": "tls://dns.adguard-dns.com",
        "ip": "94.140.14.14",
        "ipv6": "2a10:50c0::ad1:ff",
        "is_cdn": 0,
        "enabled": 1,
        "sort_order": 330,
    },
    {
        "dns_id": "preset-quad9",
        "name": "Quad9 9.9.9.9 (Открытый)",
        "description": "Открытый защищённый DNS без обхода геоблока",
        "country_code": "",
        "doh_url": "https://dns.quad9.net/dns-query",
        "dot_url": "tls://dns.quad9.net",
        "ip": "9.9.9.9",
        "ipv6": "2620:fe::fe",
        "is_cdn": 0,
        "enabled": 1,
        "sort_order": 340,
    },
)

CLUSTER_SETTING_COLUMNS = (
    "key",
    "value",
    "updated_at",
    "deleted",
)

DNS_RULE_GROUP_COLUMNS = (
    "group_id",
    "name",
    "description",
    "default_mode",
    "domains_json",
    "disabled_domains_json",
    "is_builtin",
    "sort_order",
    "updated_at",
    "deleted",
)

DNS_NODE_MODE_COLUMNS = (
    "node_id",
    "group_id",
    "mode",
    "updated_at",
    "deleted",
)

# Metadata mapping `# --- Section Title ---` in `config/presets/geo_domains.list` to stable group IDs & descriptions
BUILTIN_GEO_SECTION_META: tuple[tuple[str, str, str, str, int], ...] = (
    ("openai", "openai", "OpenAI / ChatGPT / Sora", "ChatGPT, OpenAI API, Sora и авторизация Auth0", 100),
    ("gemini", "google_gemini", "Google Gemini / AI Studio / NotebookLM", "Gemini, AI Studio, NotebookLM, DeepMind, Jules и Labs", 110),
    ("antigravity", "google_antigravity", "Google Antigravity IDE", "Antigravity IDE, Cloud Code и OAuth2 авторизация", 120),
    ("anthropic", "anthropic", "Anthropic / Claude", "Claude AI и API Anthropic", 130),
    ("grok", "xai_grok", "xAI / Grok", "Нейросеть Grok и платформа x.ai", 140),
    ("copilot", "microsoft_copilot", "Microsoft & GitHub Copilot", "Microsoft Copilot, Bing AI и GitHub Copilot", 150),
    ("perplexity", "other_ai", "Perplexity & ElevenLabs", "Поисковик Perplexity AI и синтез речи ElevenLabs", 160),
    ("spotify", "productivity_music", "Spotify / JetBrains / Notion / Canva", "Музыка, IDE и сервисы продуктивности", 170),
    ("autodesk", "autodesk_fusion", "Autodesk Fusion 360", "Облачные сервисы САПР Autodesk Fusion", 180),
    ("telegram", "telegram_web", "Веб-клиент Telegram", "Веб-версия и превью ссылок t.me / telegram.org", 190),
    ("определители ip", "ip_checkers", "Тестовые определители IP (2ip / ifconfig)", "Сайты проверки подмены IP через Smart DNS", 200),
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
    if s.startswith("[") and s.endswith("]") and len(s) > 2:
        s = s[1:-1].strip()
    if not s:
        return ""
    try:
        return ipaddress.ip_address(s).compressed
    except ValueError:
        return ""


def sanitize_country_code(raw: str | None) -> str:
    cc = (raw or "").strip().upper()
    if not cc:
        return ""
    if len(cc) != 2 or not cc.isascii() or not cc.isalpha():
        raise ValueError(f"Invalid ISO-2 country code: {raw!r} (expected 2 ASCII letters, e.g. DE, NL, US)")
    return cc


def sanitize_admin_path(raw: str | None) -> str:
    s = (raw or "").strip().strip("/")
    if not s:
        return ""
    if not _ADMIN_PATH_RE.match(s):
        return ""
    return s


def sanitize_dns_mode(raw: str | None, default: str = "proxy") -> str:
    m = (raw or "").strip().lower()
    if not m:
        return default
    if m not in VALID_DNS_MODES:
        raise ValueError(f"Недопустимый режим маршрута: {raw!r} (ожидается direct, proxy или wg)")
    return m


def normalize_domain_entry(raw: str | None) -> str:
    """
    Clean and validate a domain name from user input (`https://*.Gemini.Google.com/app?x=1` -> `gemini.google.com`).
    Rejects raw IP literals, localhost, single-label hosts, and invalid characters.
    """
    s = (raw or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        parsed = urllib.parse.urlsplit(s)
        s = (parsed.hostname or "").strip().lower()
    else:
        s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
        if ":" in s and not s.startswith("["):
            s = s.split(":", 1)[0].strip()

    while s.startswith("*.") or s.startswith("."):
        s = s[2:] if s.startswith("*.") else s[1:]
    s = s.rstrip(".")

    if not s or len(s) > 253:
        raise ValueError(f"Пустой или слишком длинный домен: {raw!r}")
    if sanitize_ip_str(s):
        raise ValueError(f"Укажите доменное имя, а не IP-адрес: {s}")

    try:
        s_ascii = s.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Некорректное доменное имя: {raw!r}") from exc

    labels = s_ascii.split(".")
    if len(labels) < 2:
        raise ValueError(f"Некорректный домен (нужен домен второго уровня и выше): {s}")
    if labels[-1] in ("local", "lan", "internal", "localhost", "invalid") or s_ascii == "localhost":
        raise ValueError(f"Локальный домен запрещён в Smart DNS: {s}")
    for lbl in labels:
        if not _FQDN_LABEL_RE.match(lbl) and not lbl.startswith("xn--"):
            raise ValueError(f"Некорректный символ в домене: {s}")
    if labels[-1].isdigit():
        raise ValueError(f"TLD домена не может состоять только из цифр: {s}")
    return s_ascii


def parse_domain_inputs(
    raw_domains: str | None = None,
    domains_list: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """Parse & deduplicate domains from both a free-form string (spaces/commas/newlines) and/or a list."""
    tokens: list[str] = []
    if raw_domains:
        for tok in re.split(r"[\s,;]+", str(raw_domains)):
            if tok.strip():
                tokens.append(tok.strip())
    if domains_list:
        for item in domains_list:
            if item is not None:
                for tok in re.split(r"[\s,;]+", str(item)):
                    if tok.strip():
                        tokens.append(tok.strip())
    cleaned: list[str] = []
    seen: set[str] = set()
    for tok in tokens:
        dom = normalize_domain_entry(tok)
        if dom and dom not in seen:
            seen.add(dom)
            cleaned.append(dom)
    return cleaned


def domain_specificity_key(domain: str) -> tuple[int, int, str]:
    """Sort key placing deeper/longer subdomains strictly before broader parent domains."""
    d = domain.strip().lower()
    return (-d.count("."), -len(d), d)


def parse_builtin_geo_groups(preset_path: Path | None = None) -> list[dict[str, Any]]:
    """Parse `config/presets/geo_domains.list` into structured builtin rule groups."""
    path = preset_path if preset_path is not None else DEFAULT_GEO_PRESET_PATH
    if not path.is_file():
        return []

    sections: list[tuple[str, list[str]]] = []
    current_title = "Общие домены"
    current_domains: list[str] = []

    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            m = re.match(r"^#\s*---\s*(.+?)\s*---\s*$", line)
            if m:
                if current_domains:
                    sections.append((current_title, current_domains))
                    current_domains = []
                current_title = m.group(1).strip()
            continue
        try:
            dom = normalize_domain_entry(line)
        except ValueError:
            continue
        if dom not in current_domains:
            current_domains.append(dom)

    if current_domains:
        sections.append((current_title, current_domains))

    groups: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    for idx, (sec_title, doms) in enumerate(sections):
        low_title = sec_title.lower()
        matched_meta = None
        for needle, gid, friendly_name, desc, order in BUILTIN_GEO_SECTION_META:
            if needle in low_title and gid not in used_ids:
                matched_meta = (gid, friendly_name, desc, order)
                break
        if matched_meta is not None:
            gid, name, desc, sort_ord = matched_meta
        else:
            slug = re.sub(r"[^a-z0-9]+", "_", low_title).strip("_")[:24] or f"preset_{idx + 1}"
            gid = slug if slug not in used_ids else f"{slug}_{idx + 1}"
            name = sec_title
            desc = "Системная группа Smart DNS"
            sort_ord = 210 + idx * 10

        used_ids.add(gid)
        groups.append(
            {
                "group_id": gid,
                "name": name,
                "description": desc,
                "default_mode": "proxy",
                "domains": doms,
                "disabled_domains": [],
                "is_builtin": 1,
                "sort_order": sort_ord,
            }
        )
    return groups


def normalize_doh_url_input(raw_url: str | None) -> str:
    """
    Normalize a DoH endpoint URL (`https://host[:port]/path`) while preserving custom profile paths (`/p2`, `/abc123`).
    Bare hostnames (`dns.comss.one`) or root URLs (`https://dns.comss.one/`) default to `/dns-query`.
    """
    raw = (raw_url or "").strip()
    if not raw or len(raw) > 512:
        raise ValueError("DoH URL must be non-empty and <= 512 characters")
    if "://" not in raw:
        raw = f"https://{raw}"
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        raise ValueError(f"Unsupported DoH scheme {scheme!r}: expected 'https://'")
    if parsed.username or parsed.password or parsed.fragment:
        raise ValueError("DoH URL must not contain credentials or fragments")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("DoH URL is missing hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in DoH URL") from exc

    path = parsed.path or ""
    query = parsed.query or ""
    if path in ("", "/") and not query:
        path = "/dns-query"

    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    netloc = f"{host_fmt}:{port}" if port and port != 443 else host_fmt
    return urllib.parse.urlunsplit(("https", netloc, path, query, ""))


def normalize_dot_url_input(raw_dot: str | None) -> str:
    """Normalize an optional DoT endpoint (`tls://host[:port]`) or bare hostname."""
    raw = (raw_dot or "").strip()
    if not raw:
        return ""
    if len(raw) > 256:
        raise ValueError("DoT URL is too long")
    if "://" not in raw:
        raw = f"tls://{raw}"
    parsed = urllib.parse.urlsplit(raw)
    if (parsed.scheme or "").lower() != "tls":
        raise ValueError("DoT endpoint must start with 'tls://' or be a hostname")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("DoT endpoint is missing hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in DoT endpoint") from exc
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    netloc = f"{host_fmt}:{port}" if port and port != 853 else host_fmt
    return f"tls://{netloc}"


def extract_dot_hostname_for_entry(doh_url: str, dot_url: str = "") -> str:
    """
    Return clean Android Private DNS (DoT) hostname when available:
    1) Explicit `dot_url` hostname (unless it is a raw IP literal), OR
    2) `doh_url` hostname ONLY when path is standard (`''`, `'/'`, `'/dns-query'`) without query string.
    """
    if dot_url:
        p_dot = urllib.parse.urlsplit(dot_url if "://" in dot_url else f"tls://{dot_url}")
        h_dot = (p_dot.hostname or "").strip().lower()
        if h_dot and not sanitize_ip_str(h_dot):
            return h_dot
    if doh_url:
        p_doh = urllib.parse.urlsplit(doh_url)
        h_doh = (p_doh.hostname or "").strip().lower()
        if (
            h_doh
            and not sanitize_ip_str(h_doh)
            and (p_doh.path or "") in ("", "/", "/dns-query")
            and not p_doh.query
        ):
            return h_doh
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
                ("country_locked", "INTEGER NOT NULL DEFAULT 0"),
                ("ip_spki_pin", "TEXT NOT NULL DEFAULT ''"),
                ("custom_dot_port", "INTEGER NOT NULL DEFAULT 0"),
                ("dns_capable", "INTEGER NOT NULL DEFAULT 1"),
                ("dns_hidden", "INTEGER NOT NULL DEFAULT 0"),
                ("dns_sort_order", "INTEGER NOT NULL DEFAULT 100"),
                ("dns_description", "TEXT NOT NULL DEFAULT ''"),
                ("is_cdn", "INTEGER NOT NULL DEFAULT 0"),
                ("admin_path", "TEXT NOT NULL DEFAULT ''"),
                ("wg_mode", "TEXT NOT NULL DEFAULT 'off'"),
                ("wg_status", "TEXT NOT NULL DEFAULT 'off'"),
                ("wg_exit_ip", "TEXT NOT NULL DEFAULT ''"),
                ("wg_exit_country", "TEXT NOT NULL DEFAULT ''"),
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
        country_locked: int | bool | None = None,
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
        dns_hidden: int | bool | None = None,
        dns_sort_order: int | None = None,
        dns_description: str | None = None,
        is_cdn: int | bool | None = None,
        admin_path: str | None = None,
        wg_mode: str | None = None,
        wg_status: str | None = None,
        wg_exit_ip: str | None = None,
        wg_exit_country: str | None = None,
        status: str = "online",
        last_seen: int | None = None,
        updated_at: int | None = None,
        deleted: int = 0,
    ) -> dict[str, Any]:
        if role not in ("ru_relay", "exit"):
            raise ValueError(f"Invalid node role: {role!r} (expected 'ru_relay' or 'exit')")
        nid = (node_id or "").strip() or str(uuid.uuid4())
        clean_cc = str(country_code or "").strip().upper()
        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM nodes WHERE node_id = ?", (nid,)
            ).fetchone()
            prev_ts = int(existing["updated_at"]) if existing else 0
            ts = int(updated_at) if updated_at is not None else self._next_ts(prev_ts)
            seen = int(last_seen) if last_seen is not None else now_ms()

            was_locked = bool(int(existing["country_locked"])) if existing else False
            if country_locked is None:
                eff_locked = 1 if was_locked else 0
            else:
                eff_locked = 1 if int(country_locked) else 0

            # When country_locked == 1 and caller did not explicitly pass country_locked,
            # NEVER overwrite admin-locked country_code or role via automated GeoIP / init-node!
            if was_locked and country_locked is None and existing is not None:
                eff_role = str(existing["role"])
                eff_cc = str(existing["country_code"] or "")
                eff_dns_cap = (
                    (1 if int(dns_capable) else 0)
                    if dns_capable is not None
                    else int(existing["dns_capable"])
                )
            else:
                eff_role = role
                eff_cc = clean_cc or (str(existing["country_code"] or "") if existing and country_locked is None else clean_cc)
                if dns_capable is None:
                    eff_dns_cap = 1 if eff_role == "exit" else 0
                else:
                    eff_dns_cap = 1 if int(dns_capable) else 0

            eff_hidden = (
                (1 if int(dns_hidden) else 0)
                if dns_hidden is not None
                else (int(existing["dns_hidden"]) if existing else 0)
            )
            eff_sort_order = (
                int(dns_sort_order)
                if dns_sort_order is not None
                else (int(existing["dns_sort_order"]) if existing else 100)
            )
            eff_desc = (
                sanitize_note(dns_description, max_len=160)
                if dns_description is not None
                else (str(existing["dns_description"] or "") if existing else "")
            )
            eff_is_cdn = (
                (1 if int(is_cdn) else 0)
                if is_cdn is not None
                else (int(existing["is_cdn"]) if existing else 0)
            )
            eff_admin_path = (
                sanitize_admin_path(admin_path)
                if admin_path is not None and sanitize_admin_path(admin_path)
                else (str(existing["admin_path"] or "") if existing else "")
            )
            eff_wg_mode = (
                wg_mode
                if wg_mode in VALID_WG_MODES
                else (str(existing["wg_mode"] or "off") if existing else "off")
            )
            eff_wg_status = (
                wg_status
                if wg_status in VALID_WG_STATUSES
                else (str(existing["wg_status"] or "off") if existing else "off")
            )
            eff_wg_exit_ip = (
                sanitize_ip_str(wg_exit_ip)
                if wg_exit_ip is not None
                else (str(existing["wg_exit_ip"] or "") if existing else "")
            )
            eff_wg_exit_cc = (
                str(wg_exit_country).strip().upper()[:2]
                if wg_exit_country is not None
                else (str(existing["wg_exit_country"] or "") if existing else "")
            )
            eff_name = name or (str(existing["name"] or "") if existing else "")

            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO nodes (
                        node_id, name, role, public_ip, public_ipv6, country_code, country_locked,
                        mesh_ip, base_domain, dns_domain,
                        xhttp_path, ws_path, vless_pub_key, awg_port, wg_pubkey, wg_port,
                        ip_spki_pin, custom_dot_port, dns_capable,
                        dns_hidden, dns_sort_order, dns_description, is_cdn,
                        admin_path, wg_mode, wg_status, wg_exit_ip, wg_exit_country,
                        status, last_seen, updated_at, deleted
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(node_id) DO UPDATE SET
                        name = excluded.name,
                        role = excluded.role,
                        public_ip = excluded.public_ip,
                        public_ipv6 = CASE WHEN excluded.public_ipv6 != '' THEN excluded.public_ipv6 ELSE nodes.public_ipv6 END,
                        country_code = excluded.country_code,
                        country_locked = excluded.country_locked,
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
                        dns_hidden = excluded.dns_hidden,
                        dns_sort_order = excluded.dns_sort_order,
                        dns_description = excluded.dns_description,
                        is_cdn = excluded.is_cdn,
                        admin_path = CASE WHEN excluded.admin_path != '' THEN excluded.admin_path ELSE nodes.admin_path END,
                        wg_mode = excluded.wg_mode,
                        wg_status = excluded.wg_status,
                        wg_exit_ip = excluded.wg_exit_ip,
                        wg_exit_country = excluded.wg_exit_country,
                        status = excluded.status,
                        last_seen = excluded.last_seen,
                        updated_at = excluded.updated_at,
                        deleted = excluded.deleted
                    """,
                    (
                        nid,
                        eff_name,
                        eff_role,
                        public_ip,
                        str(public_ipv6 or "").strip(),
                        eff_cc,
                        eff_locked,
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
                        eff_hidden,
                        eff_sort_order,
                        eff_desc,
                        eff_is_cdn,
                        eff_admin_path,
                        eff_wg_mode,
                        eff_wg_status,
                        eff_wg_exit_ip,
                        eff_wg_exit_cc,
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
        """Change any node's role ('exit' or 'ru_relay') from any cluster member via LWW and lock it."""
        return self.configure_node(node_id_or_name, role=role, country_locked=True)

    def configure_node(
        self,
        node_id_or_name: str,
        *,
        name: str | None = None,
        country_code: str | None = None,
        country_locked: int | bool | None = None,
        role: str | None = None,
        dns_capable: int | bool | None = None,
        dns_hidden: int | bool | None = None,
        is_cdn: int | bool | None = None,
        dns_sort_order: int | None = None,
        dns_description: str | None = None,
    ) -> dict[str, Any]:
        """Update DNS/location/role attributes on any cluster node with LWW timestamp bump."""
        target = (node_id_or_name or "").strip()
        with self._lock:
            if target in ("", "local"):
                target = self.get_meta("local_node_id", "")
            row = self._conn.execute(
                "SELECT * FROM nodes WHERE deleted = 0 AND (node_id = ? OR name = ?) LIMIT 1",
                (target, target),
            ).fetchone()
            if not row:
                raise KeyError(f"Node not found: {node_id_or_name}")

            fields: dict[str, Any] = {}
            if name is not None:
                clean_name = sanitize_note(name, max_len=64)
                if clean_name:
                    fields["name"] = clean_name

            if country_code is not None:
                clean_cc = sanitize_country_code(country_code)
                fields["country_code"] = clean_cc
                if country_locked is None and clean_cc:
                    fields["country_locked"] = 1

            if role is not None:
                if role not in ("ru_relay", "exit"):
                    raise ValueError(f"Invalid node role: {role!r} (expected 'ru_relay' or 'exit')")
                fields["role"] = role
                if dns_capable is None:
                    fields["dns_capable"] = 1 if role == "exit" else 0
                if country_locked is None:
                    fields["country_locked"] = 1

            if country_locked is not None:
                fields["country_locked"] = 1 if int(country_locked) else 0

            if dns_capable is not None:
                fields["dns_capable"] = 1 if int(dns_capable) else 0

            if dns_hidden is not None:
                fields["dns_hidden"] = 1 if int(dns_hidden) else 0

            if is_cdn is not None:
                fields["is_cdn"] = 1 if int(is_cdn) else 0

            if dns_sort_order is not None:
                fields["dns_sort_order"] = max(-9999, min(99999, int(dns_sort_order)))

            if dns_description is not None:
                fields["dns_description"] = sanitize_note(dns_description, max_len=160)

            ts = self._next_ts(int(row["updated_at"]))
            fields["updated_at"] = ts
            set_clause = ", ".join(f"{k} = ?" for k in fields)
            with self._conn:
                self._conn.execute(
                    f"UPDATE nodes SET {set_clause} WHERE node_id = ?",
                    (*fields.values(), row["node_id"]),
                )
            updated = self.get_node(str(row["node_id"]))
            assert updated is not None
            return updated

    def update_node_wg_telemetry(
        self,
        node_id: str,
        *,
        admin_path: str | None = None,
        wg_mode: str | None = None,
        wg_status: str | None = None,
        wg_exit_ip: str | None = None,
        wg_exit_country: str | None = None,
    ) -> dict[str, Any] | None:
        """Update local node's secret `admin_path` and/or public WG bypass telemetry with LWW bump."""
        nid = (node_id or "").strip()
        if not nid:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM nodes WHERE node_id = ? AND deleted = 0", (nid,)
            ).fetchone()
            if not row:
                return None

            fields: dict[str, Any] = {}
            if admin_path is not None:
                clean_ap = sanitize_admin_path(admin_path)
                if clean_ap and clean_ap != str(row["admin_path"] or ""):
                    fields["admin_path"] = clean_ap
            if wg_mode is not None and wg_mode in VALID_WG_MODES:
                if wg_mode != str(row["wg_mode"] or "off"):
                    fields["wg_mode"] = wg_mode
            if wg_status is not None and wg_status in VALID_WG_STATUSES:
                if wg_status != str(row["wg_status"] or "off"):
                    fields["wg_status"] = wg_status
            if wg_exit_ip is not None:
                clean_ip = sanitize_ip_str(wg_exit_ip)
                if clean_ip != str(row["wg_exit_ip"] or ""):
                    fields["wg_exit_ip"] = clean_ip
            if wg_exit_country is not None:
                clean_cc = str(wg_exit_country).strip().upper()[:2]
                if clean_cc != str(row["wg_exit_country"] or ""):
                    fields["wg_exit_country"] = clean_cc

            if not fields:
                return dict(row)

            fields["updated_at"] = self._next_ts(int(row["updated_at"]))
            set_clause = ", ".join(f"{k} = ?" for k in fields)
            with self._conn:
                self._conn.execute(
                    f"UPDATE nodes SET {set_clause} WHERE node_id = ?",
                    (*fields.values(), nid),
                )
            return self.get_node(nid)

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
    # External DNS & Replicated Cluster Settings CRUD
    # ------------------------------------------------------------------

    def upsert_external_dns(
        self,
        *,
        dns_id: str | None = None,
        name: str,
        doh_url: str,
        description: str = "",
        country_code: str = "",
        dot_url: str = "",
        ip: str = "",
        ipv6: str = "",
        is_cdn: int | bool = 0,
        enabled: int | bool = 1,
        sort_order: int = 100,
        updated_at: int | None = None,
        deleted: int = 0,
    ) -> dict[str, Any]:
        did = (dns_id or "").strip() or str(uuid.uuid4())
        clean_doh = normalize_doh_url_input(doh_url)
        clean_dot = normalize_dot_url_input(dot_url)
        clean_cc = sanitize_country_code(country_code)
        clean_name = sanitize_note(name, max_len=64)
        if not clean_name:
            clean_name = urllib.parse.urlsplit(clean_doh).hostname or did
        clean_desc = sanitize_note(description, max_len=160)
        clean_ip = sanitize_ip_str(ip)
        clean_ipv6 = sanitize_ip_str(ipv6)
        if clean_ip and ":" in clean_ip:
            raise ValueError(f"Expected IPv4 address in ip field, got: {ip!r}")
        if clean_ipv6 and ":" not in clean_ipv6:
            raise ValueError(f"Expected IPv6 address in ipv6 field, got: {ipv6!r}")
        if ip.strip() and not clean_ip:
            raise ValueError(f"Invalid IPv4 address: {ip!r}")
        if ipv6.strip() and not clean_ipv6:
            raise ValueError(f"Invalid IPv6 address: {ipv6!r}")

        order_val = max(-9999, min(99999, int(sort_order)))

        with self._lock:
            existing = self._conn.execute(
                "SELECT updated_at FROM external_dns WHERE dns_id = ?", (did,)
            ).fetchone()
            prev_ts = int(existing["updated_at"]) if existing else 0
            ts = int(updated_at) if updated_at is not None else self._next_ts(prev_ts)
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO external_dns (
                        dns_id, name, description, country_code, doh_url, dot_url,
                        ip, ipv6, is_cdn, enabled, sort_order, updated_at, deleted
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(dns_id) DO UPDATE SET
                        name = excluded.name,
                        description = excluded.description,
                        country_code = excluded.country_code,
                        doh_url = excluded.doh_url,
                        dot_url = excluded.dot_url,
                        ip = excluded.ip,
                        ipv6 = excluded.ipv6,
                        is_cdn = excluded.is_cdn,
                        enabled = excluded.enabled,
                        sort_order = excluded.sort_order,
                        updated_at = excluded.updated_at,
                        deleted = excluded.deleted
                    """,
                    (
                        did,
                        clean_name,
                        clean_desc,
                        clean_cc,
                        clean_doh,
                        clean_dot,
                        clean_ip,
                        clean_ipv6,
                        1 if int(is_cdn) else 0,
                        1 if int(enabled) else 0,
                        order_val,
                        ts,
                        1 if int(deleted) else 0,
                    ),
                )
            row = self.get_external_dns(did)
            assert row is not None
            return row

    def update_external_dns(
        self,
        dns_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        country_code: str | None = None,
        doh_url: str | None = None,
        dot_url: str | None = None,
        ip: str | None = None,
        ipv6: str | None = None,
        is_cdn: int | bool | None = None,
        enabled: int | bool | None = None,
        sort_order: int | None = None,
    ) -> dict[str, Any] | None:
        did = (dns_id or "").strip()
        if not did:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM external_dns WHERE dns_id = ? AND deleted = 0", (did,)
            ).fetchone()
            if not row:
                return None
            return self.upsert_external_dns(
                dns_id=did,
                name=name if name is not None else str(row["name"]),
                description=description if description is not None else str(row["description"]),
                country_code=country_code if country_code is not None else str(row["country_code"]),
                doh_url=doh_url if doh_url is not None else str(row["doh_url"]),
                dot_url=dot_url if dot_url is not None else str(row["dot_url"]),
                ip=ip if ip is not None else str(row["ip"]),
                ipv6=ipv6 if ipv6 is not None else str(row["ipv6"]),
                is_cdn=is_cdn if is_cdn is not None else int(row["is_cdn"]),
                enabled=enabled if enabled is not None else int(row["enabled"]),
                sort_order=sort_order if sort_order is not None else int(row["sort_order"]),
            )

    def delete_external_dns(self, dns_id: str) -> bool:
        did = (dns_id or "").strip()
        if not did:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT updated_at FROM external_dns WHERE dns_id = ? AND deleted = 0", (did,)
            ).fetchone()
            if not row:
                return False
            ts = self._next_ts(int(row["updated_at"]))
            with self._conn:
                self._conn.execute(
                    "UPDATE external_dns SET deleted = 1, enabled = 0, updated_at = ? WHERE dns_id = ?",
                    (ts, did),
                )
            return True

    def get_external_dns(self, dns_id: str) -> dict[str, Any] | None:
        clean = (dns_id or "").strip()
        if clean.startswith("ext:"):
            clean = clean[4:]
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM external_dns WHERE dns_id = ?", (clean,)
            ).fetchone()
            return dict(row) if row else None

    def list_external_dns(
        self,
        include_deleted: bool = False,
        only_enabled: bool = False,
    ) -> list[dict[str, Any]]:
        with self._lock:
            where_parts: list[str] = []
            if not include_deleted:
                where_parts.append("deleted = 0")
            if only_enabled:
                where_parts.append("enabled = 1")
            where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""
            rows = self._conn.execute(
                f"SELECT * FROM external_dns {where_sql} ORDER BY sort_order ASC, name ASC, dns_id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def ensure_default_external_dns(self, *, restore_deleted: bool = False) -> int:
        """
        Idempotently seed `DEFAULT_EXTERNAL_DNS_PACK` into `external_dns`.
        - When `restore_deleted=False` (automatic daemon/node init): inserts ONLY `dns_id`s
          that have never existed in `external_dns`, using `updated_at = 1` so any admin edit,
          disable, reorder, or tombstone (`deleted = 1`, `updated_at > 1`) is preserved forever.
        - When `restore_deleted=True` (explicit admin restore button): also revives presets
          that were previously deleted (`deleted = 1`) with a fresh LWW timestamp.
        """
        seeded = 0
        with self._lock:
            for item in DEFAULT_EXTERNAL_DNS_PACK:
                did = str(item["dns_id"])
                existing = self._conn.execute(
                    "SELECT updated_at, deleted FROM external_dns WHERE dns_id = ?",
                    (did,),
                ).fetchone()
                if existing is None:
                    self.upsert_external_dns(
                        dns_id=did,
                        name=str(item["name"]),
                        description=str(item["description"]),
                        country_code=str(item["country_code"]),
                        doh_url=str(item["doh_url"]),
                        dot_url=str(item["dot_url"]),
                        ip=str(item["ip"]),
                        ipv6=str(item["ipv6"]),
                        is_cdn=int(item["is_cdn"]),
                        enabled=int(item["enabled"]),
                        sort_order=int(item["sort_order"]),
                        updated_at=1,
                        deleted=0,
                    )
                    seeded += 1
                elif restore_deleted and int(existing["deleted"] or 0) == 1:
                    self.upsert_external_dns(
                        dns_id=did,
                        name=str(item["name"]),
                        description=str(item["description"]),
                        country_code=str(item["country_code"]),
                        doh_url=str(item["doh_url"]),
                        dot_url=str(item["dot_url"]),
                        ip=str(item["ip"]),
                        ipv6=str(item["ipv6"]),
                        is_cdn=int(item["is_cdn"]),
                        enabled=int(item["enabled"]),
                        sort_order=int(item["sort_order"]),
                        deleted=0,
                    )
                    seeded += 1
        return seeded

    def get_cluster_setting(self, key: str, default: str = "") -> str:
        clean_key = (key or "").strip()
        if not clean_key:
            return default
        with self._lock:
            row = self._conn.execute(
                "SELECT value, deleted FROM cluster_settings WHERE key = ?", (clean_key,)
            ).fetchone()
            if not row or int(row["deleted"]) != 0:
                return default
            return str(row["value"])

    def set_cluster_setting(
        self,
        key: str,
        value: str,
        *,
        updated_at: int | None = None,
        deleted: int = 0,
    ) -> dict[str, Any]:
        clean_key = (key or "").strip()
        if not clean_key or len(clean_key) > 64:
            raise ValueError("Invalid cluster setting key")
        clean_val = sanitize_note(str(value), max_len=512)
        with self._lock:
            existing = self._conn.execute(
                "SELECT updated_at FROM cluster_settings WHERE key = ?", (clean_key,)
            ).fetchone()
            prev_ts = int(existing["updated_at"]) if existing else 0
            ts = int(updated_at) if updated_at is not None else self._next_ts(prev_ts)
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO cluster_settings (key, value, updated_at, deleted)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = excluded.updated_at,
                        deleted = excluded.deleted
                    """,
                    (clean_key, clean_val, ts, 1 if int(deleted) else 0),
                )
            row = self._conn.execute(
                "SELECT * FROM cluster_settings WHERE key = ?", (clean_key,)
            ).fetchone()
            assert row is not None
            return dict(row)

    def get_dns_allow_auto(self) -> bool:
        return self.get_cluster_setting("dns_allow_auto", "0") == "1"

    def set_dns_allow_auto(self, allow: bool) -> dict[str, Any]:
        return self.set_cluster_setting("dns_allow_auto", "1" if allow else "0")

    # ------------------------------------------------------------------
    # Smart DNS Rule Groups (Cluster-Wide Catalog) & Per-Node 3-Way Modes
    # ------------------------------------------------------------------

    @staticmethod
    def _decode_domain_json_list(raw_json: str | None) -> list[str]:
        if not raw_json:
            return []
        try:
            parsed = json.loads(raw_json)
            if not isinstance(parsed, list):
                return []
            out: list[str] = []
            seen: set[str] = set()
            for item in parsed:
                try:
                    d = normalize_domain_entry(str(item))
                except ValueError:
                    continue
                if d and d not in seen:
                    seen.add(d)
                    out.append(d)
            return out
        except Exception:
            return []

    def _deserialize_rule_group(self, row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        d = dict(row)
        d["domains"] = self._decode_domain_json_list(d.get("domains_json"))
        d["disabled_domains"] = self._decode_domain_json_list(d.get("disabled_domains_json"))
        d["is_builtin"] = bool(int(d.get("is_builtin") or 0))
        d["sort_order"] = int(d.get("sort_order") if d.get("sort_order") is not None else 100)
        d["default_mode"] = sanitize_dns_mode(d.get("default_mode"), "proxy")
        return d

    def get_dns_rule_group(self, group_id: str) -> dict[str, Any] | None:
        gid = (group_id or "").strip()
        if not gid:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM dns_rule_groups WHERE group_id = ?", (gid,)
            ).fetchone()
            return self._deserialize_rule_group(row) if row else None

    def list_dns_rule_groups(self, include_deleted: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            where_sql = "" if include_deleted else "WHERE deleted = 0"
            rows = self._conn.execute(
                f"SELECT * FROM dns_rule_groups {where_sql} "
                "ORDER BY sort_order ASC, is_builtin DESC, name ASC, group_id ASC"
            ).fetchall()
            return [self._deserialize_rule_group(r) for r in rows]

    def upsert_dns_rule_group(
        self,
        *,
        group_id: str | None = None,
        name: str,
        description: str = "",
        default_mode: str = "proxy",
        domains: list[str] | None = None,
        disabled_domains: list[str] | None = None,
        is_builtin: int | bool = 0,
        sort_order: int = 100,
        updated_at: int | None = None,
        deleted: int = 0,
    ) -> dict[str, Any]:
        gid = (group_id or "").strip() or f"grp-{secrets.token_hex(4)}"
        if len(gid) > 64 or not re.match(r"^[A-Za-z0-9_:-]+$", gid):
            raise ValueError(f"Некорректный идентификатор группы: {gid!r}")
        clean_name = sanitize_note(name, max_len=80)
        if not clean_name:
            raise ValueError("Название группы не может быть пустым.")
        clean_desc = sanitize_note(description, max_len=180)
        clean_def_mode = sanitize_dns_mode(default_mode, "proxy")
        dom_list = parse_domain_inputs(domains_list=domains or [])
        dis_set = set(parse_domain_inputs(domains_list=disabled_domains or []))
        dis_list = [d for d in dom_list if d in dis_set]
        order_val = max(-9999, min(99999, int(sort_order)))

        with self._lock:
            existing = self._conn.execute(
                "SELECT updated_at FROM dns_rule_groups WHERE group_id = ?", (gid,)
            ).fetchone()
            prev_ts = int(existing["updated_at"]) if existing else 0
            ts = int(updated_at) if updated_at is not None else self._next_ts(prev_ts)
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO dns_rule_groups (
                        group_id, name, description, default_mode,
                        domains_json, disabled_domains_json,
                        is_builtin, sort_order, updated_at, deleted
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(group_id) DO UPDATE SET
                        name = excluded.name,
                        description = excluded.description,
                        default_mode = excluded.default_mode,
                        domains_json = excluded.domains_json,
                        disabled_domains_json = excluded.disabled_domains_json,
                        is_builtin = excluded.is_builtin,
                        sort_order = excluded.sort_order,
                        updated_at = excluded.updated_at,
                        deleted = excluded.deleted
                    """,
                    (
                        gid,
                        clean_name,
                        clean_desc,
                        clean_def_mode,
                        json.dumps(dom_list, ensure_ascii=False, separators=(",", ":")),
                        json.dumps(dis_list, ensure_ascii=False, separators=(",", ":")),
                        1 if int(is_builtin) else 0,
                        order_val,
                        ts,
                        1 if int(deleted) else 0,
                    ),
                )
            grp = self.get_dns_rule_group(gid)
            assert grp is not None
            return grp

    def ensure_default_dns_rules(
        self,
        *,
        state_dir: Path | None = None,
        preset_path: Path | None = None,
        restore_defaults: bool = False,
    ) -> int:
        """
        Idempotently seed the 11 builtin groups from `config/presets/geo_domains.list` (`updated_at = 1`),
        and perform one-time migration of `custom_geo_domains.list` / `excluded_geo_domains.list` when present.
        When `restore_defaults=True`, restores all builtin groups & clears their `disabled_domains`
        with a fresh LWW timestamp while preserving user-created groups.
        """
        builtin_groups = parse_builtin_geo_groups(preset_path)
        changed = 0
        with self._lock:
            if not restore_defaults:
                existing_cnt = self._conn.execute("SELECT COUNT(*) FROM dns_rule_groups").fetchone()[0]
                if existing_cnt >= len(builtin_groups) and (
                    state_dir is None or self.get_meta("dns_rules_migrated_v1") == "1"
                ):
                    return 0
            with self._conn:
                for item in builtin_groups:
                    gid = str(item["group_id"])
                    existing = self._conn.execute(
                        "SELECT * FROM dns_rule_groups WHERE group_id = ?", (gid,)
                    ).fetchone()
                    if existing is None:
                        self._conn.execute(
                            """
                            INSERT INTO dns_rule_groups (
                                group_id, name, description, default_mode,
                                domains_json, disabled_domains_json,
                                is_builtin, sort_order, updated_at, deleted
                            ) VALUES (?, ?, ?, ?, ?, '[]', 1, ?, 1, 0)
                            """,
                            (
                                gid,
                                str(item["name"]),
                                str(item["description"]),
                                str(item["default_mode"]),
                                json.dumps(list(item["domains"]), ensure_ascii=False, separators=(",", ":")),
                                int(item["sort_order"]),
                            ),
                        )
                        changed += 1
                    elif restore_defaults:
                        cur_doms = self._decode_domain_json_list(existing["domains_json"])
                        merged_doms = list(item["domains"])
                        for d in cur_doms:
                            if d not in merged_doms:
                                merged_doms.append(d)
                        ts = self._next_ts(int(existing["updated_at"]))
                        self._conn.execute(
                            """
                            UPDATE dns_rule_groups SET
                                name = ?, description = ?, default_mode = ?,
                                domains_json = ?, disabled_domains_json = '[]',
                                is_builtin = 1, sort_order = ?, updated_at = ?, deleted = 0
                            WHERE group_id = ?
                            """,
                            (
                                str(item["name"]),
                                str(item["description"]),
                                str(item["default_mode"]),
                                json.dumps(merged_doms, ensure_ascii=False, separators=(",", ":")),
                                int(item["sort_order"]),
                                ts,
                                gid,
                            ),
                        )
                        changed += 1

            # One-time migration of legacy custom_geo_domains.list & excluded_geo_domains.list
            if state_dir is not None and not restore_defaults and self.get_meta("dns_rules_migrated_v1") != "1":
                excl_file = state_dir / "excluded_geo_domains.list"
                cust_file = state_dir / "custom_geo_domains.list"
                has_legacy = excl_file.is_file() or cust_file.is_file()
                if has_legacy:
                    excl_doms: set[str] = set()
                    if excl_file.is_file():
                        for raw_line in excl_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                            line = raw_line.strip()
                            if not line or line.startswith("#"):
                                continue
                            try:
                                excl_doms.add(normalize_domain_entry(line))
                            except ValueError:
                                pass

                    if excl_doms:
                        for grp in self.list_dns_rule_groups(include_deleted=False):
                            if int(grp.get("updated_at") or 0) > 2:
                                continue
                            hit = [d for d in grp["domains"] if d in excl_doms]
                            if hit:
                                merged_dis = list(dict.fromkeys([*grp["disabled_domains"], *hit]))
                                self.upsert_dns_rule_group(
                                    group_id=grp["group_id"],
                                    name=grp["name"],
                                    description=grp["description"],
                                    default_mode=grp["default_mode"],
                                    domains=grp["domains"],
                                    disabled_domains=merged_dis,
                                    is_builtin=grp["is_builtin"],
                                    sort_order=grp["sort_order"],
                                    updated_at=2,
                                )
                                changed += 1

                    if cust_file.is_file():
                        all_known: set[str] = set()
                        for grp in self.list_dns_rule_groups(include_deleted=False):
                            all_known.update(grp["domains"])
                        cust_doms: list[str] = []
                        for raw_line in cust_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                            line = raw_line.strip()
                            if not line or line.startswith("#"):
                                continue
                            try:
                                d = normalize_domain_entry(line)
                            except ValueError:
                                continue
                            if d not in all_known and d not in cust_doms and d not in excl_doms:
                                cust_doms.append(d)
                        if cust_doms and self.get_dns_rule_group("custom_user") is None:
                            self.upsert_dns_rule_group(
                                group_id="custom_user",
                                name="✨ Мои домены (пользовательские)",
                                description="Домены, добавленные вручную на сервере",
                                default_mode="proxy",
                                domains=cust_doms,
                                disabled_domains=[],
                                is_builtin=0,
                                sort_order=95,
                                updated_at=2,
                            )
                            changed += 1
                    self.set_meta("dns_rules_migrated_v1", "1")
        return changed

    def create_custom_dns_rule_group(
        self,
        *,
        name: str,
        description: str = "",
        raw_domains: str = "",
        domains: list[str] | None = None,
        default_mode: str = "proxy",
    ) -> dict[str, Any]:
        parsed_doms = parse_domain_inputs(raw_domains=raw_domains, domains_list=domains)
        with self._lock:
            existing_groups = self.list_dns_rule_groups(include_deleted=False)
            if parsed_doms:
                owner_by_dom: dict[str, str] = {}
                for g in existing_groups:
                    for d in g["domains"]:
                        owner_by_dom[d] = g["name"]
                dups = [f"{d} (уже в «{owner_by_dom[d]}»)" for d in parsed_doms if d in owner_by_dom]
                if dups:
                    raise ValueError("Домен уже есть в другой группе: " + ", ".join(dups[:3]))
            max_ord = max((int(g["sort_order"]) for g in existing_groups), default=200)
            return self.upsert_dns_rule_group(
                name=name,
                description=description,
                default_mode=default_mode,
                domains=parsed_doms,
                disabled_domains=[],
                is_builtin=0,
                sort_order=max_ord + 10,
            )

    def update_dns_rule_group_meta(
        self,
        group_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            grp = self.get_dns_rule_group(group_id)
            if not grp or int(grp.get("deleted") or 0) != 0:
                raise KeyError(f"Группа не найдена: {group_id}")
            return self.upsert_dns_rule_group(
                group_id=grp["group_id"],
                name=name if name is not None else grp["name"],
                description=description if description is not None else grp["description"],
                default_mode=grp["default_mode"],
                domains=grp["domains"],
                disabled_domains=grp["disabled_domains"],
                is_builtin=grp["is_builtin"],
                sort_order=grp["sort_order"],
            )

    def delete_dns_rule_group(self, group_id: str) -> bool:
        gid = (group_id or "").strip()
        with self._lock:
            grp = self.get_dns_rule_group(gid)
            if not grp or int(grp.get("deleted") or 0) != 0:
                return False
            if grp["is_builtin"]:
                raise ValueError("Системную группу пресета нельзя удалить — переведите её тумблер в «Без прокси».")
            ts = self._next_ts(int(grp["updated_at"]))
            with self._conn:
                self._conn.execute(
                    "UPDATE dns_rule_groups SET deleted = 1, updated_at = ? WHERE group_id = ?",
                    (ts, gid),
                )
            return True

    def add_domains_to_group(
        self,
        group_id: str,
        *,
        raw_domains: str = "",
        domains: list[str] | None = None,
    ) -> dict[str, Any]:
        new_doms = parse_domain_inputs(raw_domains=raw_domains, domains_list=domains)
        if not new_doms:
            raise ValueError("Введите хотя бы одно корректное доменное имя (например cursor.com).")
        with self._lock:
            target = self.get_dns_rule_group(group_id)
            if not target or int(target.get("deleted") or 0) != 0:
                raise KeyError(f"Группа не найдена: {group_id}")

            other_owners: dict[str, str] = {}
            for g in self.list_dns_rule_groups(include_deleted=False):
                if g["group_id"] == target["group_id"]:
                    continue
                for d in g["domains"]:
                    other_owners[d] = g["name"]

            conflicts = [f"{d} (уже в «{other_owners[d]}»)" for d in new_doms if d in other_owners]
            if conflicts:
                raise ValueError("Домен уже числится в другой группе: " + ", ".join(conflicts[:3]))

            merged_doms = list(target["domains"])
            dis_set = set(target["disabled_domains"])
            for d in new_doms:
                if d not in merged_doms:
                    merged_doms.append(d)
                dis_set.discard(d)

            return self.upsert_dns_rule_group(
                group_id=target["group_id"],
                name=target["name"],
                description=target["description"],
                default_mode=target["default_mode"],
                domains=merged_doms,
                disabled_domains=[d for d in merged_doms if d in dis_set],
                is_builtin=target["is_builtin"],
                sort_order=target["sort_order"],
            )

    def toggle_domain_in_group(
        self,
        group_id: str,
        domain: str,
        *,
        disabled: bool = True,
        remove: bool = False,
    ) -> dict[str, Any]:
        clean_dom = normalize_domain_entry(domain)
        with self._lock:
            target = self.get_dns_rule_group(group_id)
            if not target or int(target.get("deleted") or 0) != 0:
                raise KeyError(f"Группа не найдена: {group_id}")
            cur_doms = list(target["domains"])
            if clean_dom not in cur_doms:
                raise KeyError(f"Домен {clean_dom} не найден в группе «{target['name']}».")

            dis_set = set(target["disabled_domains"])
            if remove:
                # For builtin groups, confirm whether domain is part of builtin preset; if added by user, allow full removal
                builtin_doms_by_id = {g["group_id"]: set(g["domains"]) for g in parse_builtin_geo_groups()}
                is_preset_domain = clean_dom in builtin_doms_by_id.get(target["group_id"], set())
                if is_preset_domain:
                    dis_set.add(clean_dom)
                else:
                    cur_doms = [d for d in cur_doms if d != clean_dom]
                    dis_set.discard(clean_dom)
            else:
                if disabled:
                    dis_set.add(clean_dom)
                else:
                    dis_set.discard(clean_dom)

            return self.upsert_dns_rule_group(
                group_id=target["group_id"],
                name=target["name"],
                description=target["description"],
                default_mode=target["default_mode"],
                domains=cur_doms,
                disabled_domains=[d for d in cur_doms if d in dis_set],
                is_builtin=target["is_builtin"],
                sort_order=target["sort_order"],
            )

    def get_all_node_dns_modes(self) -> dict[str, dict[str, str]]:
        """Return `{group_id: {node_id: mode}}` for all active (non-deleted) per-node mode rows."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT node_id, group_id, mode FROM dns_node_modes WHERE deleted = 0"
            ).fetchall()
            out: dict[str, dict[str, str]] = {}
            for r in rows:
                gid = str(r["group_id"])
                nid = str(r["node_id"])
                out.setdefault(gid, {})[nid] = sanitize_dns_mode(r["mode"], "proxy")
            return out

    def get_node_dns_modes(self, node_id: str) -> dict[str, str]:
        """Return effective `{group_id: mode}` for `node_id` across all non-deleted groups."""
        nid = (node_id or "").strip()
        with self._lock:
            groups = self.list_dns_rule_groups(include_deleted=False)
            overrides: dict[str, str] = {}
            if nid:
                rows = self._conn.execute(
                    "SELECT group_id, mode FROM dns_node_modes WHERE node_id = ? AND deleted = 0",
                    (nid,),
                ).fetchall()
                overrides = {str(r["group_id"]): sanitize_dns_mode(r["mode"], "proxy") for r in rows}
            return {
                g["group_id"]: overrides.get(g["group_id"], g["default_mode"])
                for g in groups
            }

    def set_node_dns_modes(self, node_id: str, modes: dict[str, str]) -> int:
        """Atomically update one or more 3-way group modes (`direct|proxy|wg`) for `node_id`."""
        nid = (node_id or "").strip()
        if not nid:
            raise ValueError("node_id is required")
        applied = 0
        with self._lock:
            valid_gids = {g["group_id"] for g in self.list_dns_rule_groups(include_deleted=False)}
            with self._conn:
                for raw_gid, raw_mode in (modes or {}).items():
                    gid = str(raw_gid or "").strip()
                    if gid not in valid_gids:
                        continue
                    clean_mode = sanitize_dns_mode(raw_mode)
                    existing = self._conn.execute(
                        "SELECT mode, updated_at, deleted FROM dns_node_modes WHERE node_id = ? AND group_id = ?",
                        (nid, gid),
                    ).fetchone()
                    if (
                        existing is not None
                        and int(existing["deleted"]) == 0
                        and str(existing["mode"]) == clean_mode
                    ):
                        continue
                    prev_ts = int(existing["updated_at"]) if existing else 0
                    ts = self._next_ts(prev_ts)
                    self._conn.execute(
                        """
                        INSERT INTO dns_node_modes (node_id, group_id, mode, updated_at, deleted)
                        VALUES (?, ?, ?, ?, 0)
                        ON CONFLICT(node_id, group_id) DO UPDATE SET
                            mode = excluded.mode,
                            updated_at = excluded.updated_at,
                            deleted = 0
                        """,
                        (nid, gid, clean_mode, ts),
                    )
                    applied += 1
        return applied

    def copy_node_dns_modes(self, source_node_id: str, target_node_id: str) -> int:
        src = (source_node_id or "").strip()
        dst = (target_node_id or "").strip()
        if not src or not dst or src == dst:
            raise ValueError("Выберите другую ноду кластера в качестве источника маршрутов.")
        with self._lock:
            if not self.get_node(src):
                raise KeyError(f"Исходная нода не найдена: {src}")
            src_modes = self.get_node_dns_modes(src)
            return self.set_node_dns_modes(dst, src_modes)

    def compile_effective_node_routing(
        self,
        node_id: str,
        *,
        wg_tunnel_active: bool = True,
    ) -> dict[str, list[str]]:
        """
        Compile a node's effective domain routing sets:
        - `wg_domains`: active domains routed into the node's `🟣 Байпас` engine, sorted by specificity.
          When `wg_tunnel_active=False` (engine off or Fail-Open degraded), `wg`-mode groups gracefully
          fall back into `proxy_domains` so Smart DNS never blackholes user traffic!
        - `proxy_domains`: active domains routed via the node's own IP (`*:443` / cascade) + `transit_sni_domains`
          on `exit` nodes, sorted by specificity.
        - `transit_sni_domains`: domains belonging to groups enabled as `"wg"` on any peer node in the cluster
          that are locally `"direct"` on this `exit` node — included in `sniproxy` `proxy_domains` (so `mesh_peer`
          cascade / failover from a peer is always accepted on `:443`) WITHOUT rewriting local AdGuard Home DNS!
        - `all_rewritten_domains`: strictly local union (`local wg + local proxy`) written into AdGuard Home `$dnsrewrite`.
        - `direct_exception_domains`: domains in `direct` groups or `disabled_domains` that are subdomains of an
          active rewritten parent domain, emitted as `@@||sub.domain^$dnsrewrite` in AdGuard Home.
        - `wg_exception_domains`: domains not in `wg_domains` (`direct` or `proxy`) that are subdomains of an active
          `wg_domains` parent domain, used by Xray server routing to exempt specific subdomains above `combain-bypass`.
        """
        nid = (node_id or "").strip()
        with self._lock:
            groups = self.list_dns_rule_groups(include_deleted=False)
            modes = self.get_node_dns_modes(nid)
            local_node = self.get_node(nid) if nid else None
            peer_nodes = [
                n
                for n in self.list_nodes(include_deleted=False)
                if not nid or str(n.get("node_id") or "") != nid
            ]
            all_node_modes = self.get_all_node_dns_modes() if peer_nodes else {}

        domain_mode: dict[str, str] = {}
        explicitly_direct: set[str] = set()

        for grp in groups:
            gid = grp["group_id"]
            eff_mode = modes.get(gid, grp["default_mode"])
            dis_set = set(grp["disabled_domains"])
            for dom in grp["domains"]:
                if dom in dis_set or eff_mode == "direct":
                    explicitly_direct.add(dom)
                    continue
                # Precedence if same domain ever appears twice: wg > proxy
                prev = domain_mode.get(dom)
                if prev == "wg":
                    continue
                domain_mode[dom] = "wg" if eff_mode == "wg" else "proxy"

        # Any domain actively rewritten cannot simultaneously be direct
        explicitly_direct -= set(domain_mode.keys())

        wg_doms: list[str] = []
        local_proxy_set: set[str] = set()
        for dom, m in domain_mode.items():
            if m == "wg" and wg_tunnel_active:
                wg_doms.append(dom)
            else:
                local_proxy_set.add(dom)

        # Collect transit SNI domains on `exit` nodes so peer `mesh_peer` / `failover_peer` cascades
        # work even when a group is locally set to `direct` (`⚪ Без прокси`) on this exit node.
        local_role = str((local_node or {}).get("role") or "exit")
        transit_set: set[str] = set()
        if peer_nodes and local_role == "exit":
            for grp in groups:
                gid = grp["group_id"]
                def_m = grp["default_mode"]
                per_node = all_node_modes.get(gid, {})
                peer_uses_wg = any(
                    per_node.get(str(p.get("node_id") or ""), def_m) == "wg"
                    for p in peer_nodes
                )
                if not peer_uses_wg:
                    continue
                dis_set = set(grp["disabled_domains"])
                for dom in grp["domains"]:
                    if dom in dis_set or dom in domain_mode:
                        continue
                    transit_set.add(dom)

        proxy_doms = sorted(local_proxy_set | transit_set, key=domain_specificity_key)
        transit_doms = sorted(transit_set, key=domain_specificity_key)
        wg_doms.sort(key=domain_specificity_key)
        all_rewritten = sorted(domain_mode.keys(), key=domain_specificity_key)
        rewritten_set = set(all_rewritten)
        wg_set = set(wg_doms)

        # Detect direct subdomains covered by a broader rewritten parent domain (e.g. `foo.google.com` vs `google.com`)
        direct_exceptions: list[str] = []
        for d_dom in sorted(explicitly_direct, key=domain_specificity_key):
            parts = d_dom.split(".")
            for i in range(1, len(parts) - 1):
                parent = ".".join(parts[i:])
                if parent in rewritten_set:
                    direct_exceptions.append(d_dom)
                    break

        # Detect non-WG subdomains (`direct` or `proxy`) covered by a broader `wg_domains` parent domain
        wg_exceptions: list[str] = []
        if wg_set:
            non_wg_candidates = sorted(explicitly_direct | local_proxy_set, key=domain_specificity_key)
            for c_dom in non_wg_candidates:
                parts = c_dom.split(".")
                for i in range(1, len(parts) - 1):
                    parent = ".".join(parts[i:])
                    if parent in wg_set:
                        wg_exceptions.append(c_dom)
                        break

        return {
            "wg_domains": wg_doms,
            "proxy_domains": proxy_doms,
            "transit_sni_domains": transit_doms,
            "all_rewritten_domains": all_rewritten,
            "direct_exception_domains": direct_exceptions,
            "wg_exception_domains": wg_exceptions,
        }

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
            ext_dns = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT * FROM external_dns WHERE updated_at {op} ? ORDER BY updated_at ASC",
                    (since,),
                ).fetchall()
            ]
            c_settings = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT * FROM cluster_settings WHERE updated_at {op} ? ORDER BY updated_at ASC",
                    (since,),
                ).fetchall()
            ]
            rule_groups = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT * FROM dns_rule_groups WHERE updated_at {op} ? ORDER BY updated_at ASC",
                    (since,),
                ).fetchall()
            ]
            node_modes = [
                dict(r)
                for r in self._conn.execute(
                    f"SELECT * FROM dns_node_modes WHERE updated_at {op} ? ORDER BY updated_at ASC",
                    (since,),
                ).fetchall()
            ]
        return {
            "exported_at": now_ms(),
            "nodes": nodes,
            "users": users,
            "user_devices": devices,
            "external_dns": ext_dns,
            "cluster_settings": c_settings,
            "dns_rule_groups": rule_groups,
            "dns_node_modes": node_modes,
        }

    def merge_delta(self, payload: dict[str, Any]) -> dict[str, int]:
        """
        Idempotent LWW merge of incoming delta (`nodes`, `users`, `user_devices`, `external_dns`,
        `cluster_settings`, `dns_rule_groups`, `dns_node_modes`).
        Higher `updated_at` wins; on exact tie, `deleted=1` (tombstone) wins deterministically.
        """
        nodes_in = payload.get("nodes") or []
        users_in = payload.get("users") or []
        devices_in = payload.get("user_devices") or []
        ext_dns_in = payload.get("external_dns") or []
        c_settings_in = payload.get("cluster_settings") or []
        rule_groups_in = payload.get("dns_rule_groups") or []
        node_modes_in = payload.get("dns_node_modes") or []

        stats = {
            "nodes_applied": 0,
            "users_applied": 0,
            "devices_applied": 0,
            "external_dns_applied": 0,
            "cluster_settings_applied": 0,
            "dns_rule_groups_applied": 0,
            "dns_node_modes_applied": 0,
        }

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
                for item in ext_dns_in:
                    if self._merge_external_dns(item):
                        stats["external_dns_applied"] += 1
                for item in c_settings_in:
                    if self._merge_cluster_setting(item):
                        stats["cluster_settings_applied"] += 1
                for item in rule_groups_in:
                    if self._merge_dns_rule_group(item):
                        stats["dns_rule_groups_applied"] += 1
                for item in node_modes_in:
                    if self._merge_dns_node_mode(item):
                        stats["dns_node_modes_applied"] += 1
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
        in_cc_locked = (
            (1 if int(item["country_locked"]) else 0)
            if "country_locked" in item and item["country_locked"] is not None
            else 0
        )
        in_dns_hidden = (
            (1 if int(item["dns_hidden"]) else 0)
            if "dns_hidden" in item and item["dns_hidden"] is not None
            else 0
        )
        in_sort_order = (
            int(item["dns_sort_order"])
            if "dns_sort_order" in item and item["dns_sort_order"] is not None
            else 100
        )
        in_dns_desc = sanitize_note(str(item.get("dns_description") or ""), max_len=160)
        in_is_cdn = (
            (1 if int(item["is_cdn"]) else 0)
            if "is_cdn" in item and item["is_cdn"] is not None
            else 0
        )
        in_admin_path = sanitize_admin_path(str(item.get("admin_path") or ""))
        in_wg_mode = (
            str(item["wg_mode"])
            if item.get("wg_mode") in VALID_WG_MODES
            else "off"
        )
        in_wg_status = (
            str(item["wg_status"])
            if item.get("wg_status") in VALID_WG_STATUSES
            else "off"
        )
        in_wg_exit_ip = sanitize_ip_str(str(item.get("wg_exit_ip") or ""))
        in_wg_exit_cc = str(item.get("wg_exit_country") or "").strip().upper()[:2]

        existing = self._conn.execute(
            "SELECT * FROM nodes WHERE node_id = ?", (nid,)
        ).fetchone()

        if existing is None:
            self._conn.execute(
                """
                INSERT INTO nodes (
                    node_id, name, role, public_ip, public_ipv6, country_code, country_locked,
                    mesh_ip, base_domain, dns_domain,
                    xhttp_path, ws_path, vless_pub_key, awg_port, wg_pubkey, wg_port,
                    ip_spki_pin, custom_dot_port, dns_capable,
                    dns_hidden, dns_sort_order, dns_description, is_cdn,
                    admin_path, wg_mode, wg_status, wg_exit_ip, wg_exit_country,
                    status, last_seen, updated_at, deleted
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    nid,
                    str(item.get("name") or ""),
                    role,
                    str(item.get("public_ip") or ""),
                    str(item.get("public_ipv6") or "").strip(),
                    str(item.get("country_code") or "").strip().upper(),
                    in_cc_locked,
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
                    in_dns_hidden,
                    in_sort_order,
                    in_dns_desc,
                    in_is_cdn,
                    in_admin_path,
                    in_wg_mode,
                    in_wg_status,
                    in_wg_exit_ip,
                    in_wg_exit_cc,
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
        merged_cc = (
            str(item.get("country_code") or "").strip().upper()
            if "country_code" in item
            else str(existing["country_code"] or "")
        )
        if not merged_cc and "country_locked" not in item:
            merged_cc = str(existing["country_code"] or "")
        merged_cc_locked = (
            in_cc_locked
            if "country_locked" in item and item["country_locked"] is not None
            else int(existing["country_locked"])
        )
        merged_spki = str(item.get("ip_spki_pin") or "").strip() or str(existing["ip_spki_pin"] or "")
        merged_dot_port = int(item.get("custom_dot_port") or 0) or int(existing["custom_dot_port"] or 0)
        merged_dns_cap = (
            in_dns_cap
            if "dns_capable" in item and item["dns_capable"] is not None
            else int(existing["dns_capable"])
        )
        merged_dns_hidden = (
            in_dns_hidden
            if "dns_hidden" in item and item["dns_hidden"] is not None
            else int(existing["dns_hidden"])
        )
        merged_sort_order = (
            in_sort_order
            if "dns_sort_order" in item and item["dns_sort_order"] is not None
            else int(existing["dns_sort_order"])
        )
        merged_dns_desc = (
            in_dns_desc
            if "dns_description" in item and item["dns_description"] is not None
            else str(existing["dns_description"] or "")
        )
        merged_is_cdn = (
            in_is_cdn
            if "is_cdn" in item and item["is_cdn"] is not None
            else int(existing["is_cdn"])
        )
        merged_admin_path = in_admin_path or str(existing["admin_path"] or "")
        merged_wg_mode = (
            in_wg_mode
            if "wg_mode" in item and item["wg_mode"] in VALID_WG_MODES
            else str(existing["wg_mode"] or "off")
        )
        merged_wg_status = (
            in_wg_status
            if "wg_status" in item and item["wg_status"] in VALID_WG_STATUSES
            else str(existing["wg_status"] or "off")
        )
        merged_wg_exit_ip = (
            in_wg_exit_ip
            if "wg_exit_ip" in item and item["wg_exit_ip"] is not None
            else str(existing["wg_exit_ip"] or "")
        )
        merged_wg_exit_cc = (
            in_wg_exit_cc
            if "wg_exit_country" in item and item["wg_exit_country"] is not None
            else str(existing["wg_exit_country"] or "")
        )

        self._conn.execute(
            """
            UPDATE nodes SET
                name = ?, role = ?, public_ip = ?, public_ipv6 = ?, country_code = ?, country_locked = ?,
                mesh_ip = ?, base_domain = ?,
                dns_domain = ?, xhttp_path = ?, ws_path = ?, vless_pub_key = ?,
                awg_port = ?, wg_pubkey = ?, wg_port = ?,
                ip_spki_pin = ?, custom_dot_port = ?, dns_capable = ?,
                dns_hidden = ?, dns_sort_order = ?, dns_description = ?, is_cdn = ?,
                admin_path = ?, wg_mode = ?, wg_status = ?, wg_exit_ip = ?, wg_exit_country = ?,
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
                merged_cc_locked,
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
                merged_dns_hidden,
                merged_sort_order,
                merged_dns_desc,
                merged_is_cdn,
                merged_admin_path,
                merged_wg_mode,
                merged_wg_status,
                merged_wg_exit_ip,
                merged_wg_exit_cc,
                merged_status,
                merged_seen,
                in_ts,
                in_del,
                nid,
            ),
        )
        return True

    def _merge_dns_rule_group(self, item: dict[str, Any]) -> bool:
        gid = str(item.get("group_id") or "").strip()
        if not gid or len(gid) > 64 or not re.match(r"^[A-Za-z0-9_:-]+$", gid):
            return False
        in_ts = int(item.get("updated_at") or 0)
        in_del = 1 if int(item.get("deleted") or 0) else 0

        existing = self._conn.execute(
            "SELECT updated_at, deleted FROM dns_rule_groups WHERE group_id = ?", (gid,)
        ).fetchone()
        if existing is not None and not self._should_apply_lww(
            int(existing["updated_at"]), int(existing["deleted"]), in_ts, in_del
        ):
            return False

        clean_name = sanitize_note(str(item.get("name") or ""), max_len=80) or gid
        clean_desc = sanitize_note(str(item.get("description") or ""), max_len=180)
        try:
            clean_mode = sanitize_dns_mode(str(item.get("default_mode") or "proxy"), "proxy")
        except ValueError:
            clean_mode = "proxy"
        doms = self._decode_domain_json_list(str(item.get("domains_json") or "[]"))
        dis_set = set(self._decode_domain_json_list(str(item.get("disabled_domains_json") or "[]")))
        dis_doms = [d for d in doms if d in dis_set]
        is_builtin_val = 1 if int(item.get("is_builtin") or 0) else 0
        order_val = max(-9999, min(99999, int(item.get("sort_order") if item.get("sort_order") is not None else 100)))

        self._conn.execute(
            """
            INSERT INTO dns_rule_groups (
                group_id, name, description, default_mode,
                domains_json, disabled_domains_json,
                is_builtin, sort_order, updated_at, deleted
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(group_id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                default_mode = excluded.default_mode,
                domains_json = excluded.domains_json,
                disabled_domains_json = excluded.disabled_domains_json,
                is_builtin = excluded.is_builtin,
                sort_order = excluded.sort_order,
                updated_at = excluded.updated_at,
                deleted = excluded.deleted
            """,
            (
                gid,
                clean_name,
                clean_desc,
                clean_mode,
                json.dumps(doms, ensure_ascii=False, separators=(",", ":")),
                json.dumps(dis_doms, ensure_ascii=False, separators=(",", ":")),
                is_builtin_val,
                order_val,
                in_ts,
                in_del,
            ),
        )
        return True

    def _merge_dns_node_mode(self, item: dict[str, Any]) -> bool:
        nid = str(item.get("node_id") or "").strip()
        gid = str(item.get("group_id") or "").strip()
        if not nid or not gid or len(nid) > 96 or len(gid) > 64:
            return False
        try:
            clean_mode = sanitize_dns_mode(str(item.get("mode") or "proxy"))
        except ValueError:
            return False

        in_ts = int(item.get("updated_at") or 0)
        in_del = 1 if int(item.get("deleted") or 0) else 0

        existing = self._conn.execute(
            "SELECT updated_at, deleted FROM dns_node_modes WHERE node_id = ? AND group_id = ?",
            (nid, gid),
        ).fetchone()
        if existing is not None and not self._should_apply_lww(
            int(existing["updated_at"]), int(existing["deleted"]), in_ts, in_del
        ):
            return False

        self._conn.execute(
            """
            INSERT INTO dns_node_modes (node_id, group_id, mode, updated_at, deleted)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(node_id, group_id) DO UPDATE SET
                mode = excluded.mode,
                updated_at = excluded.updated_at,
                deleted = excluded.deleted
            """,
            (nid, gid, clean_mode, in_ts, in_del),
        )
        return True

    def _merge_external_dns(self, item: dict[str, Any]) -> bool:
        did = str(item.get("dns_id") or "").strip()
        if not did:
            return False
        in_ts = int(item.get("updated_at") or 0)
        in_del = 1 if int(item.get("deleted") or 0) else 0

        try:
            clean_doh = normalize_doh_url_input(str(item.get("doh_url") or ""))
        except ValueError:
            if in_del:
                clean_doh = str(item.get("doh_url") or "https://deleted.invalid/dns-query")
            else:
                return False

        try:
            clean_dot = normalize_dot_url_input(str(item.get("dot_url") or ""))
        except ValueError:
            clean_dot = ""

        try:
            clean_cc = sanitize_country_code(str(item.get("country_code") or ""))
        except ValueError:
            clean_cc = ""

        existing = self._conn.execute(
            "SELECT updated_at, deleted FROM external_dns WHERE dns_id = ?", (did,)
        ).fetchone()
        if existing is not None and not self._should_apply_lww(
            int(existing["updated_at"]), int(existing["deleted"]), in_ts, in_del
        ):
            return False

        clean_name = sanitize_note(str(item.get("name") or ""), max_len=64) or did
        clean_desc = sanitize_note(str(item.get("description") or ""), max_len=160)
        clean_ip = sanitize_ip_str(str(item.get("ip") or ""))
        clean_ipv6 = sanitize_ip_str(str(item.get("ipv6") or ""))
        is_cdn_val = 1 if int(item.get("is_cdn") or 0) else 0
        enabled_val = 0 if in_del else (1 if int(item.get("enabled") if item.get("enabled") is not None else 1) else 0)
        order_val = max(-9999, min(99999, int(item.get("sort_order") if item.get("sort_order") is not None else 100)))

        self._conn.execute(
            """
            INSERT INTO external_dns (
                dns_id, name, description, country_code, doh_url, dot_url,
                ip, ipv6, is_cdn, enabled, sort_order, updated_at, deleted
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(dns_id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                country_code = excluded.country_code,
                doh_url = excluded.doh_url,
                dot_url = excluded.dot_url,
                ip = excluded.ip,
                ipv6 = excluded.ipv6,
                is_cdn = excluded.is_cdn,
                enabled = excluded.enabled,
                sort_order = excluded.sort_order,
                updated_at = excluded.updated_at,
                deleted = excluded.deleted
            """,
            (
                did,
                clean_name,
                clean_desc,
                clean_cc,
                clean_doh,
                clean_dot,
                clean_ip,
                clean_ipv6,
                is_cdn_val,
                enabled_val,
                order_val,
                in_ts,
                in_del,
            ),
        )
        return True

    def _merge_cluster_setting(self, item: dict[str, Any]) -> bool:
        key = str(item.get("key") or "").strip()
        if not key or len(key) > 64:
            return False
        in_ts = int(item.get("updated_at") or 0)
        in_del = 1 if int(item.get("deleted") or 0) else 0

        existing = self._conn.execute(
            "SELECT updated_at, deleted FROM cluster_settings WHERE key = ?", (key,)
        ).fetchone()
        if existing is not None and not self._should_apply_lww(
            int(existing["updated_at"]), int(existing["deleted"]), in_ts, in_del
        ):
            return False

        clean_val = sanitize_note(str(item.get("value") or ""), max_len=512)
        self._conn.execute(
            """
            INSERT INTO cluster_settings (key, value, updated_at, deleted)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at,
                deleted = excluded.deleted
            """,
            (key, clean_val, in_ts, in_del),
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
