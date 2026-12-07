#!/usr/bin/env python3
"""
Server-Combain — Менеджер SQLite базы данных 3x-ui (/etc/x-ui/x-ui.db) и генератор Reality-ключей.

Назначение:
  - Генерация криптографической пары X25519 (Reality), shortId и UUIDv4
    (с чистым Python RFC 7748 fallback, не требующим внешних бинарников)
  - Настройка параметров панели 3x-ui (webListen=127.0.0.1, webPort, webBasePath)
  - Идемпотентное создание 5 инбаундов:
      1) VLESS-Reality (127.0.0.1:20443)
      2) VK-CDN-XHTTP (127.0.0.1:20444)
      3) VK-CDN-WS (127.0.0.1:20445)
      4) Yandex-CDN-XHTTP (127.0.0.1:20446)
      5) Yandex-CDN-WS (127.0.0.1:20447)
  - Экспорт готовых vless:// ссылок для всех профилей
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.parse
import uuid

_P = (1 << 255) - 19
_A24 = 121665

# Режим чистого GET-транспорта для VK Cloud CDN (где POST и WebSocket отключены по умолчанию)
VK_GET_XHTTP_EXTRA = {
    "mode": "packet-up",
    "xPaddingBytes": "100-1000",
    "uplinkHTTPMethod": "GET",
    "uplinkDataPlacement": "cookie",
    "uplinkDataKey": "x_data",
    "scMaxEachPostBytes": "2500-3500",
    "scMinPostsIntervalMs": "10-25",
}

# Anti-ТСПУ профиль XMUX для прямого XHTTP (до 4-8 потоков на H2-сокет: без HoL-затыков на видео + ротация как в браузере)
DIRECT_XHTTP_XMUX = {
    "maxConcurrency": "4-8",
    "cMaxLifetimeMs": "300000-600000",
    "hMaxRequestTimes": "200-400",
    "hMaxReusableSecs": "600-1200",
}

# Реалистичные браузерные заголовки для XHTTP/WS-хэндшейка
BROWSER_MASK_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
}

# Сырая TCP-сегментация первого пакета (10-25 байт — гарантированно разрезает SNI в ClientHello,
# совместима со sniproxy и Nginx, т.к. не ломает TLS Record Header)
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


def build_vless_decryption(priv_key: str) -> str:
    """Нативный VLESS Encryption (ML-KEM-768 + X25519, режим random с рандомным паддингом первых пакетов)."""
    key = (priv_key or "").strip()
    if not key:
        return "none"
    return f"mlkem768x25519plus.random.600s.{key}"


def build_vless_encryption(pub_key: str) -> str:
    """Клиентский параметр encryption для нативного VLESS Encryption (0-RTT + random padding)."""
    key = (pub_key or "").strip()
    if not key:
        return "none"
    return f"mlkem768x25519plus.random.0rtt.{key}"


def _x25519_clamp(scalar_bytes: bytes) -> int:
    b = bytearray(scalar_bytes)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    dummy = swap * (x_2 ^ x_3)
    return x_2 ^ dummy, x_3 ^ dummy


def x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes | None = None) -> bytes:
    """RFC 7748 Montgomery ladder на Curve25519 в чистом Python."""
    k = _x25519_clamp(scalar_bytes)
    if u_bytes is None:
        u = 9
    else:
        u_arr = bytearray(u_bytes)
        u_arr[31] &= 127
        u = int.from_bytes(u_arr, "little") % _P

    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        A = (x_2 + z_2) % _P
        AA = (A * A) % _P
        B = (x_2 - z_2) % _P
        BB = (B * B) % _P
        E = (AA - BB) % _P
        C = (x_3 + z_3) % _P
        D = (x_3 - z_3) % _P
        DA = (D * A) % _P
        CB = (C * B) % _P
        x_3 = pow((DA + CB) % _P, 2, _P)
        z_3 = (x_1 * pow((DA - CB) % _P, 2, _P)) % _P
        x_2 = (AA * BB) % _P
        z_2 = (E * (AA + _A24 * E)) % _P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    res = (x_2 * pow(z_2, _P - 2, _P)) % _P
    return res.to_bytes(32, "little")


def generate_reality_keypair() -> tuple[str, str]:
    """Генерирует пару ключей X25519 в URL-safe Base64 без '=' (формат Xray Reality)."""
    priv_raw = bytearray(os.urandom(32))
    priv_raw[0] &= 248
    priv_raw[31] &= 127
    priv_raw[31] |= 64
    priv_bytes = bytes(priv_raw)
    pub_bytes = x25519_scalarmult(priv_bytes)
    priv_b64 = base64.urlsafe_b64encode(priv_bytes).decode("ascii").rstrip("=")
    pub_b64 = base64.urlsafe_b64encode(pub_bytes).decode("ascii").rstrip("=")
    return priv_b64, pub_b64


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Создает минимально необходимые таблицы 3x-ui, если база пустая."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT,
            value TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS inbounds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER DEFAULT 1,
            up INTEGER DEFAULT 0,
            down INTEGER DEFAULT 0,
            total INTEGER DEFAULT 0,
            remark TEXT,
            enable INTEGER DEFAULT 1,
            expiry_time INTEGER DEFAULT 0,
            listen TEXT,
            port INTEGER,
            protocol TEXT,
            settings TEXT,
            stream_settings TEXT,
            tag TEXT,
            sniffing TEXT,
            allocate TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS client_traffics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            inbound_id INTEGER,
            enable INTEGER DEFAULT 1,
            email TEXT,
            up INTEGER DEFAULT 0,
            down INTEGER DEFAULT 0,
            expiry_time INTEGER DEFAULT 0,
            total INTEGER DEFAULT 0,
            reset INTEGER DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE,
            sub_id TEXT,
            uuid TEXT,
            password TEXT DEFAULT '',
            flow TEXT DEFAULT '',
            limit_ip INTEGER DEFAULT 0,
            limit_hwid INTEGER DEFAULT 0,
            total_gb INTEGER DEFAULT 0,
            expiry_time INTEGER DEFAULT 0,
            enable INTEGER DEFAULT 1,
            tg_id INTEGER DEFAULT 0,
            group_name TEXT DEFAULT '',
            comment TEXT DEFAULT '',
            reset INTEGER DEFAULT 0,
            traffic_reset TEXT DEFAULT 'never',
            traffic_reset_day INTEGER DEFAULT 1,
            created_at INTEGER DEFAULT 0,
            updated_at INTEGER DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS client_inbounds (
            client_id INTEGER,
            inbound_id INTEGER,
            flow_override TEXT DEFAULT '',
            created_at INTEGER DEFAULT 0,
            PRIMARY KEY (client_id, inbound_id)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS history_of_seeders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            seeder_name TEXT
        )
        """
    )
    conn.commit()


def upsert_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    cur = conn.execute("SELECT id FROM settings WHERE key = ?", (key,))
    row = cur.fetchone()
    if row:
        conn.execute("UPDATE settings SET value = ? WHERE id = ?", (value, row[0]))
    else:
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (key, value))


def get_table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    """Возвращает множество реально существующих колонок в SQLite-таблице."""
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row[1] for row in rows}


def upsert_inbound(
    conn: sqlite3.Connection,
    tag: str,
    remark: str,
    listen: str,
    port: int,
    protocol: str,
    settings_obj: dict,
    stream_obj: dict,
    client_email: str = "",
    client_uuid: str = "",
    client_flow: str = "",
) -> None:
    sniffing_obj = {
        "enabled": True,
        "destOverride": ["http", "tls", "quic", "fakedns"],
        "metadataOnly": False,
        "routeOnly": False,
    }
    allocate_obj = {"strategy": "always", "refresh": 5, "concurrency": 3}

    inb_cols = get_table_columns(conn, "inbounds")
    all_fields = {
        "user_id": 1,
        "up": 0,
        "down": 0,
        "total": 0,
        "remark": remark,
        "enable": 1,
        "expiry_time": 0,
        "listen": listen,
        "port": port,
        "protocol": protocol,
        "settings": json.dumps(settings_obj, separators=(",", ":")),
        "stream_settings": json.dumps(stream_obj, separators=(",", ":")),
        "tag": tag,
        "sniffing": json.dumps(sniffing_obj, separators=(",", ":")),
        "allocate": json.dumps(allocate_obj, separators=(",", ":")),
        "traffic_reset": "never",
    }
    filtered_fields = {k: v for k, v in all_fields.items() if k in inb_cols}

    cur = conn.execute("SELECT id FROM inbounds WHERE tag = ? OR port = ?", (tag, port))
    row = cur.fetchone()
    if row:
        inbound_id = row[0]
        update_fields = {k: v for k, v in filtered_fields.items() if k not in {"up", "down", "total"}}
        set_clause = ", ".join(f"{k}=?" for k in update_fields)
        conn.execute(
            f"UPDATE inbounds SET {set_clause} WHERE id=?",
            (*update_fields.values(), inbound_id),
        )
    else:
        cols_sql = ", ".join(filtered_fields.keys())
        qs_sql = ", ".join("?" for _ in filtered_fields)
        insert_cur = conn.execute(
            f"INSERT INTO inbounds ({cols_sql}) VALUES ({qs_sql})",
            tuple(filtered_fields.values()),
        )
        inbound_id = insert_cur.lastrowid

    # Синхронно создаем/включаем запись клиента в client_traffics для корректного отображения в UI 3x-ui
    ct_cols = get_table_columns(conn, "client_traffics")
    if ct_cols and client_email and inbound_id:
        ct_row = conn.execute(
            "SELECT id FROM client_traffics WHERE inbound_id = ? AND email = ?",
            (inbound_id, client_email),
        ).fetchone()
        if not ct_row:
            ct_fields = {
                "inbound_id": inbound_id,
                "enable": 1,
                "email": client_email,
                "up": 0,
                "down": 0,
                "expiry_time": 0,
                "total": 0,
                "reset": 0,
                "all_time": 0,
                "last_online": 0,
            }
            ct_filtered = {k: v for k, v in ct_fields.items() if k in ct_cols}
            ct_cols_sql = ", ".join(ct_filtered.keys())
            ct_qs_sql = ", ".join("?" for _ in ct_filtered)
            conn.execute(
                f"INSERT INTO client_traffics ({ct_cols_sql}) VALUES ({ct_qs_sql})",
                tuple(ct_filtered.values()),
            )
        else:
            if "enable" in ct_cols:
                conn.execute("UPDATE client_traffics SET enable = 1 WHERE id = ?", (ct_row[0],))

    # Синхронизация с реляционными таблицами 3x-ui v3.x (clients + client_inbounds), откуда GetXrayConfig читает UUID
    cl_cols = get_table_columns(conn, "clients")
    if cl_cols and client_email and client_uuid and inbound_id:
        now_ms = int(time.time() * 1000)
        cl_row = conn.execute("SELECT id FROM clients WHERE email = ?", (client_email,)).fetchone()
        if cl_row:
            client_id = cl_row[0]
            upd_map = {
                "sub_id": "combain",
                "uuid": client_uuid,
                "flow": client_flow,
                "enable": 1,
                "tg_id": 0,
                "updated_at": now_ms,
            }
            upd_filtered = {k: v for k, v in upd_map.items() if k in cl_cols}
            if upd_filtered:
                set_sql = ", ".join(f"{k}=?" for k in upd_filtered)
                conn.execute(
                    f"UPDATE clients SET {set_sql} WHERE id=?",
                    (*upd_filtered.values(), client_id),
                )
        else:
            ins_map = {
                "email": client_email,
                "sub_id": "combain",
                "uuid": client_uuid,
                "password": "",
                "flow": client_flow,
                "limit_ip": 0,
                "limit_hwid": 0,
                "total_gb": 0,
                "expiry_time": 0,
                "enable": 1,
                "tg_id": 0,
                "group_name": "",
                "comment": "",
                "reset": 0,
                "traffic_reset": "never",
                "traffic_reset_day": 1,
                "created_at": now_ms,
                "updated_at": now_ms,
            }
            ins_filtered = {k: v for k, v in ins_map.items() if k in cl_cols}
            ins_cols_sql = ", ".join(ins_filtered.keys())
            ins_qs_sql = ", ".join("?" for _ in ins_filtered)
            cur_cl = conn.execute(
                f"INSERT INTO clients ({ins_cols_sql}) VALUES ({ins_qs_sql})",
                tuple(ins_filtered.values()),
            )
            client_id = cur_cl.lastrowid

        ci_cols = get_table_columns(conn, "client_inbounds")
        if ci_cols and client_id:
            ci_row = conn.execute(
                "SELECT 1 FROM client_inbounds WHERE client_id = ? AND inbound_id = ?",
                (client_id, inbound_id),
            ).fetchone()
            if not ci_row:
                ci_map = {
                    "client_id": client_id,
                    "inbound_id": inbound_id,
                    "flow_override": client_flow,
                    "created_at": now_ms,
                }
                ci_filtered = {k: v for k, v in ci_map.items() if k in ci_cols}
                ci_cols_sql = ", ".join(ci_filtered.keys())
                ci_qs_sql = ", ".join("?" for _ in ci_filtered)
                conn.execute(
                    f"INSERT INTO client_inbounds ({ci_cols_sql}) VALUES ({ci_qs_sql})",
                    tuple(ci_filtered.values()),
                )
            elif "flow_override" in ci_cols:
                conn.execute(
                    "UPDATE client_inbounds SET flow_override = ? WHERE client_id = ? AND inbound_id = ?",
                    (client_flow, client_id, inbound_id),
                )


def build_vless_settings(
    client_uuid: str,
    email: str,
    flow: str = "",
    decryption: str = "none",
) -> dict:
    return {
        "clients": [
            {
                "id": client_uuid,
                "flow": flow,
                "email": email,
                "limitIp": 0,
                "totalGB": 0,
                "expiryTime": 0,
                "enable": True,
                "tgId": 0,
                "subId": "combain",
                "reset": 0,
            }
        ],
        "decryption": decryption or "none",
    }


def cmd_gen_keys(_: argparse.Namespace) -> int:
    priv, pub = generate_reality_keypair()
    sid = secrets.token_hex(6)
    client_uuid = str(uuid.uuid4())
    print(f"REALITY_PRIVATE_KEY={priv}")
    print(f"REALITY_PUBLIC_KEY={pub}")
    print(f"REALITY_SHORT_ID={sid}")
    print(f"MAIN_CLIENT_UUID={client_uuid}")
    return 0


COMBAIN_BYPASS_OUTBOUND_TAG = "combain-bypass"
COMBAIN_BYPASS_SOCKS_HOST = "127.0.0.1"
COMBAIN_BYPASS_SOCKS_PORT = 14445
MANAGED_XRAY_RULE_TAGS: tuple[str, ...] = (
    "combain_quic_block",
    "combain_telemetry_block",
    "combain_bypass_exc",
    "combain_bypass_wg",
)

DEFAULT_XRAY_TEMPLATE = {
    "api": {
        "services": ["HandlerService", "LoggerService", "StatsService", "RoutingService"],
        "tag": "api",
    },
    "dns": {
        "servers": ["1.1.1.1", "8.8.8.8"],
        "queryStrategy": "UseIPv4",
    },
    "inbounds": [
        {
            "listen": "127.0.0.1",
            "port": 62789,
            "protocol": "tunnel",
            "settings": {"rewriteAddress": "127.0.0.1"},
            "tag": "api",
        }
    ],
    "log": {"access": "none", "dnsLog": False, "error": "", "loglevel": "warning", "maskAddress": ""},
    "metrics": {"listen": "127.0.0.1:11111", "tag": "metrics_out"},
    "outbounds": [
        {
            "protocol": "freedom",
            "settings": {
                "finalRules": [
                    {"action": "block", "ip": ["geoip:private"]},
                    {"action": "allow"},
                ]
            },
            "streamSettings": {
                "sockopt": {
                    "domainStrategy": "UseIPv4",
                    "tcpFastOpen": True,
                }
            },
            "tag": "direct",
        },
        {
            "protocol": "socks",
            "settings": {
                "servers": [
                    {
                        "address": COMBAIN_BYPASS_SOCKS_HOST,
                        "port": COMBAIN_BYPASS_SOCKS_PORT,
                    }
                ]
            },
            "tag": COMBAIN_BYPASS_OUTBOUND_TAG,
        },
        {"protocol": "blackhole", "settings": {}, "tag": "blocked"},
    ],
    "policy": {
        "levels": {"0": {"statsUserDownlink": True, "statsUserUplink": True}},
        "system": {
            "statsInboundDownlink": True,
            "statsInboundUplink": True,
            "statsOutboundDownlink": False,
            "statsOutboundUplink": False,
        },
    },
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {"inboundTag": ["api"], "outboundTag": "api", "type": "field"},
            {"network": "udp", "outboundTag": "blocked", "port": "443", "ruleTag": "combain_quic_block", "type": "field"},
            {"ip": ["geoip:private"], "outboundTag": "blocked", "type": "field"},
            {"outboundTag": "blocked", "protocol": ["bittorrent"], "type": "field"},
        ],
    },
    "stats": {},
}


def _normalize_xray_template_dict(
    tpl: dict[str, Any] | None,
    *,
    wg_domains: list[str] | None = None,
    wg_exception_domains: list[str] | None = None,
    active_geo_domains: list[str] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    Normalize `xrayTemplateConfig` with:
      - Fast IPv4 DNS (`1.1.1.1`, `8.8.8.8`) & `UseIPv4` on `freedom` (`direct` stays `outbounds[0]`!)
      - Persistent `"combain-bypass"` local SOCKS5 outbound (`127.0.0.1:14445`)
      - Deterministic top-of-table Combain routing rules:
          1) `api` -> `api`
          2) `udp:443` -> `blocked` (`combain_quic_block`, forces QUIC clients onto TCP :443 for SNI + bypass)
          3) `ru_telemetry_block \\ active_geo` -> `blocked` (`combain_telemetry_block`)
          4) `tcp` + `wg_exception_domains` -> `direct` (`combain_bypass_exc`)
          5) `tcp` + `wg_domains` -> `combain-bypass` (`combain_bypass_wg`)
          6) remaining rules (`geoip:private -> blocked`, `bittorrent -> blocked`, custom rules)
    Returns `(updated_tpl, managed_dynamic_rules)`.
    """
    doc = json.loads(json.dumps(tpl if isinstance(tpl, dict) and tpl else DEFAULT_XRAY_TEMPLATE))
    doc["dns"] = {
        "servers": ["1.1.1.1", "8.8.8.8"],
        "queryStrategy": "UseIPv4",
    }

    raw_outbounds = doc.get("outbounds")
    outbounds: list[dict[str, Any]] = [ob for ob in raw_outbounds if isinstance(ob, dict)] if isinstance(raw_outbounds, list) else []
    bypass_ob = {
        "protocol": "socks",
        "settings": {
            "servers": [
                {
                    "address": COMBAIN_BYPASS_SOCKS_HOST,
                    "port": COMBAIN_BYPASS_SOCKS_PORT,
                }
            ]
        },
        "tag": COMBAIN_BYPASS_OUTBOUND_TAG,
    }

    has_direct = False
    replaced_bypass = False
    has_blocked = False
    cleaned_outbounds: list[dict[str, Any]] = []
    for ob in outbounds:
        tag = str(ob.get("tag") or "")
        if ob.get("protocol") == "freedom":
            has_direct = True
            ob.pop("targetStrategy", None)
            settings = ob.get("settings")
            if isinstance(settings, dict):
                settings.pop("domainStrategy", None)
                settings.pop("targetStrategy", None)
            stream = ob.setdefault("streamSettings", {})
            if not isinstance(stream, dict):
                stream = {}
                ob["streamSettings"] = stream
            sockopt = stream.setdefault("sockopt", {})
            if not isinstance(sockopt, dict):
                sockopt = {}
                stream["sockopt"] = sockopt
            sockopt["domainStrategy"] = "UseIPv4"
            sockopt["tcpFastOpen"] = True
            cleaned_outbounds.append(ob)
        elif tag == COMBAIN_BYPASS_OUTBOUND_TAG:
            cleaned_outbounds.append(dict(bypass_ob))
            replaced_bypass = True
        else:
            if tag == "blocked" or ob.get("protocol") == "blackhole":
                has_blocked = True
            cleaned_outbounds.append(ob)

    if not has_direct:
        cleaned_outbounds.insert(0, json.loads(json.dumps(DEFAULT_XRAY_TEMPLATE["outbounds"][0])))
    if not replaced_bypass:
        # Insert right after `direct` (`outbounds[0]`) so `direct` always remains the default outbound!
        cleaned_outbounds.insert(1, dict(bypass_ob))
    if not has_blocked:
        cleaned_outbounds.append({"protocol": "blackhole", "settings": {}, "tag": "blocked"})
    doc["outbounds"] = cleaned_outbounds

    routing = doc.get("routing")
    if not isinstance(routing, dict):
        routing = {"domainStrategy": "AsIs", "rules": []}
    routing.setdefault("domainStrategy", "AsIs")
    raw_rules = routing.get("rules")
    existing_rules: list[dict[str, Any]] = [r for r in raw_rules if isinstance(r, dict)] if isinstance(raw_rules, list) else []

    api_rules: list[dict[str, Any]] = []
    other_rules: list[dict[str, Any]] = []
    for r in existing_rules:
        r_tag = str(r.get("ruleTag") or "")
        if r_tag in MANAGED_XRAY_RULE_TAGS:
            continue
        # Strip legacy untaggedudp:443 block so we place canonical `combain_quic_block` at top
        if (
            r.get("network") == "udp"
            and str(r.get("port", "")) == "443"
            and r.get("outboundTag") in ("blocked", "block")
        ):
            continue
        if r.get("inboundTag") == ["api"] and r.get("outboundTag") == "api":
            api_rules.append(r)
        else:
            other_rules.append(r)

    if not api_rules:
        api_rules.append({"type": "field", "inboundTag": ["api"], "outboundTag": "api"})

    has_private_block = any(r.get("ip") == ["geoip:private"] for r in other_rules)
    if not has_private_block:
        other_rules.insert(0, {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"})

    quic_rule: dict[str, Any] = {
        "type": "field",
        "ruleTag": "combain_quic_block",
        "network": "udp",
        "port": "443",
        "outboundTag": "blocked",
    }

    active_geo_set = {
        d.strip().lower().lstrip(".")
        for d in (active_geo_domains or [])
        if d and d.strip()
    }
    clean_wg = [d.strip().lower().lstrip(".") for d in (wg_domains or []) if d and d.strip()]
    active_geo_set.update(clean_wg)
    clean_exc = [d.strip().lower().lstrip(".") for d in (wg_exception_domains or []) if d and d.strip()]

    dynamic_rules: list[dict[str, Any]] = []
    telemetry_doms = [d for d in load_ru_telemetry_block_domains() if d not in active_geo_set]
    if telemetry_doms:
        dynamic_rules.append(
            {
                "type": "field",
                "ruleTag": "combain_telemetry_block",
                "domain": [f"domain:{d}" for d in telemetry_doms],
                "outboundTag": "blocked",
            }
        )
    if clean_exc and clean_wg:
        dynamic_rules.append(
            {
                "type": "field",
                "ruleTag": "combain_bypass_exc",
                "network": "tcp",
                "domain": [f"domain:{d}" for d in clean_exc],
                "outboundTag": "direct",
            }
        )
    if clean_wg:
        dynamic_rules.append(
            {
                "type": "field",
                "ruleTag": "combain_bypass_wg",
                "network": "tcp",
                "domain": [f"domain:{d}" for d in clean_wg],
                "outboundTag": COMBAIN_BYPASS_OUTBOUND_TAG,
            }
        )

    routing["rules"] = [*api_rules, quic_rule, *dynamic_rules, *other_rules]
    doc["routing"] = routing
    return doc, [quic_rule, *dynamic_rules]


def ensure_fast_ipv4_xray_template(
    conn: sqlite3.Connection,
    *,
    wg_domains: list[str] | None = None,
    wg_exception_domains: list[str] | None = None,
    active_geo_domains: list[str] | None = None,
) -> None:
    """Включает быстрый IPv4 DNS, `combain-bypass` SOCKS5 (127.0.0.1:14445), блок QUIC (udp:443) и серверные правила Байпаса."""
    row = conn.execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchone()
    tpl = None
    if row and row[0]:
        try:
            parsed = json.loads(row[0])
            if isinstance(parsed, dict):
                tpl = parsed
        except Exception:
            tpl = None
    norm_doc, _ = _normalize_xray_template_dict(
        tpl,
        wg_domains=wg_domains,
        wg_exception_domains=wg_exception_domains,
        active_geo_domains=active_geo_domains,
    )
    upsert_setting(conn, "xrayTemplateConfig", json.dumps(norm_doc, indent=2))


def sync_xray_bypass_routing(
    xui_db_path: Path,
    *,
    wg_domains: list[str],
    wg_exception_domains: list[str] | None = None,
    active_geo_domains: list[str] | None = None,
    apply_live: bool = True,
) -> dict[str, Any]:
    """
    Idempotently sync `combain-bypass` (`127.0.0.1:14445`) and server-side routing rules
    (`ru_telemetry_block`, `wg_exception_domains`, `wg_domains`) into `/etc/x-ui/x-ui.db`.
    When changed on Linux, attempts zero-drop gRPC `RoutingService` update (`127.0.0.1:62789`)
    first, falling back to respawning `xray` inside `combain-3xui` only if needed.
    """
    if not xui_db_path.is_file():
        return {"updated": False, "reloaded": "db_missing"}

    conn = sqlite3.connect(str(xui_db_path), timeout=10.0)
    try:
        ensure_schema(conn)
        row = conn.execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchone()
        old_raw = str(row[0]) if row and row[0] else ""
        old_tpl: dict[str, Any] | None = None
        if old_raw:
            try:
                parsed = json.loads(old_raw)
                if isinstance(parsed, dict):
                    old_tpl = parsed
            except Exception:
                old_tpl = None

        norm_doc, managed_rules = _normalize_xray_template_dict(
            old_tpl,
            wg_domains=wg_domains,
            wg_exception_domains=wg_exception_domains,
            active_geo_domains=active_geo_domains,
        )
        new_raw = json.dumps(norm_doc, indent=2)
        if hashlib.sha256(new_raw.encode("utf-8")).hexdigest() == hashlib.sha256(old_raw.encode("utf-8")).hexdigest():
            return {"updated": False, "reloaded": "unchanged"}

        with conn:
            upsert_setting(conn, "xrayTemplateConfig", new_raw)
    finally:
        conn.close()

    reloaded_mode = "db_only"
    is_linux_root = sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0
    if apply_live and is_linux_root and shutil.which("docker"):
        reloaded_mode = _reload_live_xray_rules_linux(managed_rules)

    return {"updated": True, "reloaded": reloaded_mode}


def _reload_live_xray_rules_linux(managed_rules: list[dict[str, Any]]) -> str:
    """Apply updated routing rules to running `combain-3xui` with zero-drop gRPC API or child-process respawn."""
    try:
        ps_chk = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if "combain-3xui" not in (ps_chk.stdout or "").splitlines():
            return "container_stopped"

        # Check if running Xray config already has `combain-bypass` outbound loaded
        has_ob = subprocess.run(
            ["docker", "exec", "combain-3xui", "sh", "-c", "grep -q 'combain-bypass' /app/bin/config.json 2>/dev/null"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if has_ob.returncode == 0:
            rules_payload = json.dumps({"routing": {"rules": managed_rules}})
            rm_tags = " ".join(MANAGED_XRAY_RULE_TAGS)
            grpc_cmd = (
                "XBIN=$(ls /app/bin/xray-linux-* 2>/dev/null | head -n 1); "
                "if [ -z \"$XBIN\" ]; then exit 1; fi; "
                f"for t in {rm_tags}; do \"$XBIN\" api rmrules --server=127.0.0.1:62789 \"$t\" >/dev/null 2>&1 || true; done; "
                "TMPF=/tmp/combain_xray_rules.json; "
                "cat > \"$TMPF\" && \"$XBIN\" api adrules --server=127.0.0.1:62789 --append=false \"$TMPF\" >/dev/null 2>&1; "
                "RC=$?; rm -f \"$TMPF\"; exit $RC"
            )
            grpc_res = subprocess.run(
                ["docker", "exec", "-i", "combain-3xui", "sh", "-c", grpc_cmd],
                input=rules_payload,
                text=True,
                capture_output=True,
                timeout=8,
                check=False,
            )
            if grpc_res.returncode == 0:
                return "grpc_live"

        # Fallback: terminate child `xray-linux-*` so 3x-ui supervisor regenerates config.json from x-ui.db in <2s
        respawn = subprocess.run(
            ["docker", "exec", "combain-3xui", "sh", "-c", "pkill -TERM -f '/app/bin/xray-linux' || killall xray 2>/dev/null"],
            capture_output=True,
            timeout=6,
            check=False,
        )
        if respawn.returncode == 0:
            return "xray_respawn"

        subprocess.run(["docker", "restart", "combain-3xui"], capture_output=True, timeout=15, check=False)
        return "container_restart"
    except Exception:
        return "reload_error"


def cmd_init_all(args: argparse.Namespace) -> int:
    args.db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(args.db))
    try:
        ensure_schema(conn)
        panel_path = "/" + args.panel_path.strip("/") + "/"
        upsert_setting(conn, "webListen", "127.0.0.1")
        upsert_setting(conn, "webPort", str(args.panel_port))
        upsert_setting(conn, "webBasePath", panel_path)
        ensure_fast_ipv4_xray_template(conn)

        # 1. Опциональный прямой VLESS + TCP + TLS (xtls-rprx-vision) — по умолчанию отключен (порт 0 = только 443/tcp)
        inbound_count = 4
        direct_tls_port = int(getattr(args, "direct_tls_port", 0) or 0)
        if getattr(args, "base_domain", "") and direct_tls_port > 0:
            tls_settings = build_vless_settings(args.uuid, "combain-tls", "xtls-rprx-vision")
            tls_settings["fallbacks"] = [{"dest": "127.0.0.1:8080"}]
            tls_stream = {
                "network": "tcp",
                "security": "tls",
                "externalProxy": [],
                "tlsSettings": {
                    "serverName": args.base_domain,
                    "minVersion": "1.2",
                    "maxVersion": "1.3",
                    "alpn": ["h2", "http/1.1"],
                    "certificates": [
                        {
                            "certificateFile": f"/root/cert/live/{args.base_domain}/fullchain.pem",
                            "keyFile": f"/root/cert/live/{args.base_domain}/privkey.pem",
                            "ocspStapling": 3600,
                        }
                    ],
                },
                "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}},
            }
            upsert_inbound(
                conn,
                tag="combain-vless-tls",
                remark="Combain-VLESS-TLS",
                listen="0.0.0.0",
                port=direct_tls_port,
                protocol="vless",
                settings_obj=tls_settings,
                stream_obj=tls_stream,
                client_email="combain-tls",
                client_uuid=args.uuid,
                client_flow="xtls-rprx-vision",
            )
            inbound_count += 1
        else:
            conn.execute("DELETE FROM inbounds WHERE tag = 'combain-vless-tls'")
            conn.execute("DELETE FROM client_traffics WHERE email = 'combain-tls'")

        # 2. Опциональный прямой VLESS-Reality — по умолчанию отключен (порт 0 = максимальная маскировка, только 443/tcp)
        reality_port = int(getattr(args, "reality_port", 0) or 0)
        if reality_port > 0:
            reality_dest = args.reality_dest.strip() if getattr(args, "reality_dest", "") else f"{args.reality_sni}:443"
            reality_listen = getattr(args, "reality_listen", "0.0.0.0") or "0.0.0.0"
            reality_stream = {
                "network": "tcp",
                "security": "reality",
                "externalProxy": [],
                "realitySettings": {
                    "show": False,
                    "xver": 0,
                    "dest": reality_dest,
                    "serverNames": [args.reality_sni],
                    "privateKey": args.reality_private_key,
                    "minClient": "",
                    "maxClient": "",
                    "maxTimediff": 0,
                    "shortIds": [args.reality_short_id],
                    "settings": {
                        "publicKey": args.reality_public_key,
                        "fingerprint": "chrome",
                        "serverName": "",
                        "spiderX": "/",
                    },
                },
                "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}},
            }
            upsert_inbound(
                conn,
                tag="combain-reality",
                remark="Combain-VLESS-Reality",
                listen=reality_listen,
                port=reality_port,
                protocol="vless",
                settings_obj=build_vless_settings(args.uuid, "combain-reality", "xtls-rprx-vision"),
                stream_obj=reality_stream,
                client_email="combain-reality",
                client_uuid=args.uuid,
                client_flow="xtls-rprx-vision",
            )
            inbound_count += 1
        else:
            conn.execute("DELETE FROM inbounds WHERE tag = 'combain-reality'")
            conn.execute("DELETE FROM client_traffics WHERE email = 'combain-reality'")

        # 3-6. Инбаунды за Nginx на 443/tcp (XHTTP + WS) с нативным VLESS Encryption (ML-KEM-768+X25519 random padding)
        vless_dec = build_vless_decryption(args.reality_private_key)
        cdn_defs = [
            ("combain-vk-xhttp", "VK-CDN-XHTTP", args.vk_xhttp_port, "xhttp", f"/{args.vk_xhttp_path.lstrip('/')}", "vk-xhttp"),
            ("combain-vk-ws", "VK-CDN-WS", args.vk_ws_port, "ws", f"/{args.vk_ws_path.lstrip('/')}", "vk-ws"),
            ("combain-ya-xhttp", "Yandex-CDN-XHTTP", args.ya_xhttp_port, "xhttp", f"/{args.ya_xhttp_path.lstrip('/')}", "ya-xhttp"),
            ("combain-ya-ws", "Yandex-CDN-WS", args.ya_ws_port, "ws", f"/{args.ya_ws_path.lstrip('/')}", "ya-ws"),
        ]
        for tag, remark, port, net, path, email in cdn_defs:
            if net == "xhttp":
                if tag == "combain-vk-xhttp":
                    stream = {
                        "network": "xhttp",
                        "security": "none",
                        "externalProxy": [],
                        "xhttpSettings": {
                            "path": path,
                            "host": "",
                            "mode": "packet-up",
                            "xPaddingBytes": "100-1000",
                            "uplinkHTTPMethod": "GET",
                            "uplinkDataPlacement": "cookie",
                            "uplinkDataKey": "x_data",
                            "scMaxEachPostBytes": "2500-3500",
                            "scMinPostsIntervalMs": "10-25",
                            "scMaxBufferedPosts": 200,
                            "serverMaxHeaderBytes": 32768,
                        },
                    }
                else:
                    stream = {
                        "network": "xhttp",
                        "security": "none",
                        "externalProxy": [],
                        "xhttpSettings": {
                            "path": path,
                            "host": "",
                            "mode": "auto",
                            "xPaddingBytes": "150-900",
                        },
                    }
            else:
                stream = {
                    "network": "ws",
                    "security": "none",
                    "externalProxy": [],
                    "wsSettings": {"acceptProxyProtocol": False, "path": path, "headers": {}},
                }
            upsert_inbound(
                conn,
                tag=tag,
                remark=remark,
                listen="127.0.0.1",
                port=port,
                protocol="vless",
                settings_obj=build_vless_settings(args.uuid, email, "", decryption=vless_dec),
                stream_obj=stream,
                client_email=email,
                client_uuid=args.uuid,
                client_flow="",
            )

        if get_table_columns(conn, "history_of_seeders"):
            conn.execute(
                "DELETE FROM history_of_seeders WHERE seeder_name IN ('ClientsTable', 'InboundClientTgIdFix2')"
            )

        conn.commit()
    finally:
        conn.close()

    print(f"[OK] База 3x-ui ({args.db}) настроена: панель 127.0.0.1:{args.panel_port}/{args.panel_path.strip('/')}/ + {inbound_count} инбаундов.")
    return 0


def country_to_flag(country_code: str) -> str:
    """Конвертирует 2-буквенный ISO-код страны (US, DE, NL, RU...) в эмодзи флага (🇺🇸, 🇩🇪, 🇳🇱, 🇷🇺)."""
    cc = (country_code or "").strip().upper()
    if len(cc) == 2 and cc.isascii() and cc.isalpha():
        return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))
    return "🌐"


def build_vless_uri(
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


def _collect_vless_links(
    args: argparse.Namespace,
    append_domain_label: bool = False,
) -> list[tuple[str, str]]:
    """Формирует список (описание, vless:// URI) для локальной и CDN-подписок."""
    flag = country_to_flag(getattr(args, "country", ""))

    def _tag(base_name: str) -> str:
        prefix = f"{flag} {base_name}" if append_domain_label else base_name
        if append_domain_label and args.base_domain:
            return f"{prefix} [{args.base_domain}]"
        return prefix

    fm_json = json.dumps(ANTI_TSPU_FINALMASK, separators=(",", ":"))
    direct_tls_port = int(getattr(args, "direct_tls_port", 0) or 0)
    direct_reality_port = int(getattr(args, "direct_reality_port", 0) or 0)

    links: list[tuple[str, str]] = []

    if args.base_domain and direct_tls_port > 0:
        links.append(
            (
                f"VLESS-TLS Vision (прямой порт {direct_tls_port}, без sniproxy)",
                build_vless_uri(
                    args.uuid,
                    args.base_domain,
                    direct_tls_port,
                    {
                        "encryption": "none",
                        "type": "tcp",
                        "security": "tls",
                        "sni": args.base_domain,
                        "fp": "chrome",
                        "alpn": "h2,http/1.1",
                        "flow": "xtls-rprx-vision",
                        "fm": fm_json,
                    },
                    _tag("Combain-VLESS-TLS"),
                ),
            )
        )

    if direct_reality_port > 0:
        links.append(
            (
                f"VLESS-Reality (прямой порт {direct_reality_port}, без sniproxy)",
                build_vless_uri(
                    args.uuid,
                    args.server_ip,
                    direct_reality_port,
                    {
                        "encryption": "none",
                        "type": "tcp",
                        "security": "reality",
                        "pbk": args.reality_public_key,
                        "fp": "chrome",
                        "sni": args.reality_sni,
                        "sid": args.reality_short_id,
                        "spx": "/",
                        "flow": "xtls-rprx-vision",
                        "fm": fm_json,
                    },
                    _tag("Combain-Reality"),
                ),
            )
        )

    vless_enc = build_vless_encryption(args.reality_public_key)

    if args.base_domain:
        if args.ya_xhttp_path:
            direct_params = {
                "encryption": vless_enc,
                "type": "xhttp",
                "security": "tls",
                "sni": args.base_domain,
                "host": args.base_domain,
                "fp": "chrome",
                "alpn": "h2",
                "path": f"/{args.ya_xhttp_path.lstrip('/')}",
                "mode": "stream-one",
                "fm": fm_json,
            }
        else:
            direct_params = {
                "encryption": vless_enc,
                "type": "xhttp",
                "security": "tls",
                "sni": args.base_domain,
                "host": args.base_domain,
                "fp": "chrome",
                "path": f"/{args.vk_xhttp_path.lstrip('/')}",
                "mode": "packet-up",
                "extra": json.dumps(VK_GET_XHTTP_EXTRA, separators=(",", ":")),
            }
        links.append(
            (
                "VLESS-XHTTP (прямой через ваш домен)",
                build_vless_uri(
                    args.uuid,
                    args.base_domain,
                    443,
                    direct_params,
                    _tag("Combain-Direct-XHTTP"),
                ),
            )
        )
        if args.ya_ws_path:
            links.append(
                (
                    "VLESS-WS (резервный WebSocket через домен)",
                    build_vless_uri(
                        args.uuid,
                        args.base_domain,
                        443,
                        {
                            "encryption": vless_enc,
                            "type": "ws",
                            "security": "tls",
                            "sni": args.base_domain,
                            "host": args.base_domain,
                            "fp": "chrome",
                            "path": f"/{args.ya_ws_path.lstrip('/')}",
                            "fm": fm_json,
                        },
                        _tag("Combain-Direct-WS"),
                    ),
                )
            )
        srv_ipv6 = (getattr(args, "server_ipv6", "") or "").strip()
        if srv_ipv6 and args.ya_xhttp_path:
            links.append(
                (
                    "VLESS-XHTTP-IPv6 (альтернативный маршрут по IPv6)",
                    build_vless_uri(
                        args.uuid,
                        srv_ipv6,
                        443,
                        {
                            "encryption": vless_enc,
                            "type": "xhttp",
                            "security": "tls",
                            "sni": args.base_domain,
                            "host": args.base_domain,
                            "fp": "chrome",
                            "alpn": "h2",
                            "path": f"/{args.ya_xhttp_path.lstrip('/')}",
                            "mode": "stream-one",
                            "fm": fm_json,
                        },
                        _tag("Combain-Direct-XHTTP-IPv6"),
                    ),
                )
            )
        if srv_ipv6 and args.ya_ws_path:
            links.append(
                (
                    "VLESS-WS-IPv6 (резервный WebSocket по IPv6)",
                    build_vless_uri(
                        args.uuid,
                        srv_ipv6,
                        443,
                        {
                            "encryption": vless_enc,
                            "type": "ws",
                            "security": "tls",
                            "sni": args.base_domain,
                            "host": args.base_domain,
                            "fp": "chrome",
                            "path": f"/{args.ya_ws_path.lstrip('/')}",
                            "fm": fm_json,
                        },
                        _tag("Combain-Direct-WS-IPv6"),
                    ),
                )
            )

    if args.vk_cdn_domain:
        links.append(
            (
                "VK Cloud CDN (XHTTP GET-режим, белый список)",
                build_vless_uri(
                    args.uuid,
                    args.vk_cdn_domain,
                    443,
                    {
                        "encryption": vless_enc,
                        "type": "xhttp",
                        "security": "tls",
                        "sni": args.vk_cdn_domain,
                        "host": args.vk_cdn_domain,
                        "fp": "chrome",
                        "path": f"/{args.vk_xhttp_path.lstrip('/')}",
                        "mode": "packet-up",
                        "extra": json.dumps(VK_GET_XHTTP_EXTRA, separators=(",", ":")),
                    },
                    _tag("VK-CDN-XHTTP"),
                ),
            )
        )

    if args.ya_cdn_domain:
        links.append(
            (
                "Yandex Cloud CDN (XHTTP, белый список)",
                build_vless_uri(
                    args.uuid,
                    args.ya_cdn_domain,
                    443,
                    {
                        "encryption": vless_enc,
                        "type": "xhttp",
                        "security": "tls",
                        "sni": args.ya_cdn_domain,
                        "host": args.ya_cdn_domain,
                        "fp": "chrome",
                        "path": f"/{args.ya_xhttp_path.lstrip('/')}",
                    },
                    _tag("Yandex-CDN-XHTTP"),
                ),
            )
        )
        links.append(
            (
                "Yandex Cloud CDN (WebSocket fallback)",
                build_vless_uri(
                    args.uuid,
                    args.ya_cdn_domain,
                    443,
                    {
                        "encryption": vless_enc,
                        "type": "ws",
                        "security": "tls",
                        "sni": args.ya_cdn_domain,
                        "host": args.ya_cdn_domain,
                        "fp": "chrome",
                        "path": f"/{args.ya_ws_path.lstrip('/')}",
                    },
                    _tag("Yandex-CDN-WS"),
                ),
            )
        )

    return links


def cmd_export_links(args: argparse.Namespace) -> int:
    for label, uri in _collect_vless_links(args, append_domain_label=False):
        print(f"{label}: {uri}")
    return 0


# Явные CIDR-диапазоны локальных/приватных сетей (RFC1918, loopback, link-local, CGNAT, IPv6 ULA/link-local).
# Используются вместо geoip:private, чтобы Xray 26.x не требовал наличия geoip.dat на клиентах Android/Windows.
PRIVATE_IP_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

# Регулярное выражение для прямого обхода зон .ru / .su / .рф без зависимости от geosite.dat
RU_BYPASS_TLD_REGEXP = r"regexp:.*\.(ru|su|xn--p1ai)$"

# Встроенный резервный список RU / White-List доменов (используется, если config/presets/ru_bypass_domains.list недоступен)
DEFAULT_RU_BYPASS_DOMAINS: tuple[str, ...] = (
    # Госуслуги / Гос-сервисы
    "gosuslugi.ru",
    "esia.gosuslugi.ru",
    "gu-st.ru",
    "nalog.ru",
    "mos.ru",
    "pfr.gov.ru",
    "sfr.gov.ru",
    "fssp.gov.ru",
    "pochta.ru",
    "gov.ru",
    "mil.ru",
    "kremlin.ru",
    # Мессенджер MAX и экосистема VK / Mail.ru
    "max.ru",
    "oneme.ru",
    "vk.com",
    "vk.me",
    "vk.ru",
    "vkvideo.ru",
    "vk-portal.net",
    "userapi.com",
    "mycdn.me",
    "mail.ru",
    "ok.ru",
    "odnoklassniki.ru",
    # Банки, платёжные системы и СБП
    "sberbank.ru",
    "sberbank.com",
    "sber.ru",
    "sberdevices.ru",
    "tbank.ru",
    "tinkoff.ru",
    "t-static.ru",
    "alfabank.ru",
    "vtb.ru",
    "gazprombank.ru",
    "raiffeisen.ru",
    "psbank.ru",
    "sovcombank.ru",
    "rshb.ru",
    "open.ru",
    "nspk.ru",
    "mirpay.ru",
    "yoomoney.ru",
    # Маркетплейсы, Яндекс, операторы, транспорт и RU-сервисы
    "ozon.ru",
    "wildberries.ru",
    "wb.ru",
    "wbbasket.ru",
    "yandex.ru",
    "ya.ru",
    "yastatic.net",
    "yandex.net",
    "kinopoisk.ru",
    "dzen.ru",
    "rutube.ru",
    "avito.ru",
    "2gis.ru",
    "rzd.ru",
    "aeroflot.ru",
    "mts.ru",
    "megafon.ru",
    "beeline.ru",
    "t2.ru",
    "tele2.ru",
    "rt.ru",
    "rostelecom.ru",
    "dns-shop.ru",
    "citilink.ru",
    "mvideo.ru",
    "eldorado.ru",
    "lamoda.ru",
    "magnit.ru",
    "x5.ru",
    "pyaterochka.ru",
    "lenta.com",
    "samokat.ru",
    "kuper.ru",
    "sbermarket.ru",
    "ivi.ru",
    "okko.tv",
    "wink.ru",
    "start.ru",
    "premier.one",
    "hh.ru",
    "auto.ru",
    "cian.ru",
    "domclick.ru",
    "litres.ru",
    "gismeteo.ru",
    "ria.ru",
    "tass.ru",
    "rbc.ru",
    "kommersant.ru",
    "lenta.ru",
    "rambler.ru",
)


def load_ru_bypass_domains(preset_path: Path | str | None = None) -> list[str]:
    """Загружает список RU / White-List доменов прямого обхода из config/presets/ru_bypass_domains.list с fallback."""
    if preset_path is None:
        path = Path(__file__).resolve().parents[2] / "config" / "presets" / "ru_bypass_domains.list"
    else:
        path = Path(preset_path)

    domains: list[str] = []
    seen: set[str] = set()
    if path.is_file():
        try:
            for raw_line in path.read_text(encoding="utf-8").splitlines():
                line = raw_line.split("#", 1)[0].strip().lower().lstrip(".")
                if line and line not in seen:
                    seen.add(line)
                    domains.append(line)
        except OSError:
            domains = []

    if not domains:
        for item in DEFAULT_RU_BYPASS_DOMAINS:
            norm = item.strip().lower().lstrip(".")
            if norm and norm not in seen:
                seen.add(norm)
                domains.append(norm)
    return domains


DEFAULT_RU_TELEMETRY_BLOCK_DOMAINS: tuple[str, ...] = (
    "apptracer.ru",
    "sdk-api.apptracer.ru",
    "tracker-api.my.com",
    "tracker-api.vk-portal.net",
    "stats.vk-portal.net",
    "vk-analytics.ru",
    "top-fwz1.mail.ru",
    "rs.mail.ru",
    "report.appmetrica.yandex.net",
    "startup.mobile.yandex.net",
    "appmetrica.yandex.ru",
    "mc.yandex.ru",
    "api.ipify.org",
    "ifconfig.me",
    "checkip.amazonaws.com",
)


def load_ru_telemetry_block_domains(preset_path: Path | str | None = None) -> list[str]:
    """Загружает список доменов RU SDK-телеметрии (MAX/VK/AppMetrica/IP-пробы) для блокировки ДО direct."""
    if preset_path is None:
        path = Path(__file__).resolve().parents[2] / "config" / "presets" / "ru_telemetry_block.list"
    else:
        path = Path(preset_path)

    domains: list[str] = []
    seen: set[str] = set()
    if path.is_file():
        try:
            for raw_line in path.read_text(encoding="utf-8").splitlines():
                line = raw_line.split("#", 1)[0].strip().lower().lstrip(".")
                if line and line not in seen:
                    seen.add(line)
                    domains.append(line)
        except OSError:
            domains = []

    if not domains:
        for item in DEFAULT_RU_TELEMETRY_BLOCK_DOMAINS:
            norm = item.strip().lower().lstrip(".")
            if norm and norm not in seen:
                seen.add(norm)
                domains.append(norm)
    return domains


def build_ru_bypass_routing_rules(exclude_domains: list[str] | None = None) -> list[dict]:
    """Строит правила split-tunneling Xray: блок RU-телеметрии -> прямой обход LAN и RU/MAX/Госуслуги/банков без .dat файлов."""
    excluded: list[str] = []
    excluded_set: set[str] = set()
    for raw in exclude_domains or []:
        norm = (raw or "").strip().lower().lstrip(".")
        if norm and norm not in excluded_set:
            excluded_set.add(norm)
            excluded.append(norm)

    telemetry_domains = [d for d in load_ru_telemetry_block_domains() if d not in excluded_set]
    bypass_domains = [d for d in load_ru_bypass_domains() if d not in excluded_set]

    rules: list[dict] = []
    if telemetry_domains:
        rules.append(
            {
                "type": "field",
                "domain": [f"domain:{d}" for d in telemetry_domains],
                "outboundTag": "block",
            }
        )
    rules.append(
        {
            "type": "field",
            "ip": list(PRIVATE_IP_CIDRS),
            "outboundTag": "direct",
        }
    )
    if excluded:
        rules.append(
            {
                "type": "field",
                "domain": [f"domain:{d}" for d in excluded],
                "outboundTag": "proxy",
            }
        )
    rules.append(
        {
            "type": "field",
            "domain": [*(f"domain:{d}" for d in bypass_domains), RU_BYPASS_TLD_REGEXP],
            "outboundTag": "direct",
        }
    )
    return rules


def _discover_active_geo_exclusions(args: argparse.Namespace | None = None) -> list[str]:
    """Discover active `proxy`/`wg` domains from `mesh.db` (if present) or `geo_domains.list` so client JSON won't block `ifconfig.me` or bypass `2ip.ru`."""
    candidates: list[Path] = []
    out_path = getattr(args, "out", None) if args is not None else None
    if isinstance(out_path, Path):
        # `out` is typically `<STATE_DIR>/nginx/conf.d/sub_payload.b64`
        for parent in out_path.parents:
            candidates.append(parent / "mesh.db")
            candidates.append(parent / "mesh" / "mesh.db")
    for db_cand in candidates:
        if db_cand.is_file():
            try:
                repo_root = Path(__file__).resolve().parents[2]
                if str(repo_root) not in sys.path:
                    sys.path.insert(0, str(repo_root))
                from scripts.mesh.mesh_db import MeshDB  # type: ignore

                with MeshDB(db_cand) as mdb:
                    nid = mdb.get_meta("local_node_id", "")
                    comp = mdb.compile_effective_node_routing(nid, wg_tunnel_active=True)
                    return list(comp.get("all_rewritten_domains") or [])
            except Exception:
                break

    geo_preset = Path(__file__).resolve().parents[2] / "config" / "presets" / "geo_domains.list"
    fallback: list[str] = []
    if geo_preset.is_file():
        try:
            for raw in geo_preset.read_text(encoding="utf-8").splitlines():
                dom = raw.split("#", 1)[0].strip().lower()
                if dom:
                    fallback.append(dom)
        except OSError:
            pass
    return fallback


def _wrap_client_xray_doc(
    remark: str,
    proxy_outbound: dict,
    exclude_domains: list[str] | None = None,
) -> dict:
    """Собирает полный клиентский JSON-конфиг Xray (формат 3x-ui /json/ для v2RayTun, v2rayNG, Happ)."""
    sniffing_cfg = {
        "enabled": True,
        "destOverride": ["http", "tls", "quic", "fakedns"],
    }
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
                "sniffing": dict(sniffing_cfg),
            },
            {
                "tag": "http",
                "listen": "127.0.0.1",
                "port": 10809,
                "protocol": "http",
                "settings": {"userLevel": 8},
                "sniffing": dict(sniffing_cfg),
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
                *build_ru_bypass_routing_rules(exclude_domains=exclude_domains),
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
            ],
        },
    }


def _parse_external_vless_to_doc(
    uri: str,
    exclude_domains: list[str] | None = None,
) -> dict | None:
    """Конвертирует внешнюю vless:// ссылку (из extra_sub_links.list) в клиентский JSON с анти-ТСПУ finalmask."""
    if not uri.startswith("vless://"):
        return None
    try:
        parsed = urllib.parse.urlsplit(uri)
        if not parsed.username or not parsed.hostname:
            return None
        port = parsed.port or 443
        qs = dict(urllib.parse.parse_qsl(parsed.query))
        remark = urllib.parse.unquote(parsed.fragment) or f"Node {parsed.hostname}"
        net = qs.get("type", "tcp")
        sec = qs.get("security", "none")
        flow = qs.get("flow", "")
        user_obj: dict[str, object] = {
            "id": parsed.username,
            "encryption": qs.get("encryption", "none"),
        }
        if flow:
            user_obj["flow"] = flow

        stream: dict[str, object] = {
            "network": net,
            "security": sec,
            "finalmask": json.loads(json.dumps(ANTI_TSPU_FINALMASK)),
        }
        if sec == "reality":
            stream["realitySettings"] = {
                "serverName": qs.get("sni", ""),
                "fingerprint": qs.get("fp", "chrome"),
                "publicKey": qs.get("pbk", ""),
                "shortId": qs.get("sid", ""),
                "spiderX": qs.get("spx", "/"),
            }
        elif sec == "tls":
            tls_s: dict[str, object] = {
                "serverName": qs.get("sni", parsed.hostname),
                "fingerprint": qs.get("fp", "chrome"),
            }
            if qs.get("alpn"):
                tls_s["alpn"] = [x.strip() for x in qs["alpn"].split(",") if x.strip()]
            stream["tlsSettings"] = tls_s

        if net == "ws":
            stream["wsSettings"] = {
                "path": qs.get("path", "/"),
                "host": qs.get("host", qs.get("sni", parsed.hostname)),
            }
        elif net == "xhttp":
            xh: dict[str, object] = {
                "path": qs.get("path", "/"),
                "host": qs.get("host", qs.get("sni", parsed.hostname)),
                "mode": qs.get("mode", "auto"),
            }
            if qs.get("extra"):
                try:
                    ext_extra = json.loads(qs["extra"])
                    if isinstance(ext_extra, dict):
                        xh.update(ext_extra)
                except Exception:
                    pass
            stream["xhttpSettings"] = xh

        ob = {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": parsed.hostname, "port": port, "users": [user_obj]}]},
            "streamSettings": stream,
        }
        return _wrap_client_xray_doc(remark, ob, exclude_domains=exclude_domains)
    except Exception:
        return None


def _build_xray_json_configs(args: argparse.Namespace) -> list[dict]:
    """Строит массив клиентских JSON-конфигов Xray со встроенной TCP 1-1 фрагментацией (аналог zapret)."""
    flag = country_to_flag(getattr(args, "country", ""))
    active_exclusions = _discover_active_geo_exclusions(args)

    def _wrap_with_excl(rem: str, ob: dict) -> dict:
        return _wrap_client_xray_doc(rem, ob, exclude_domains=active_exclusions)

    def _tag(base_name: str) -> str:
        if args.base_domain:
            return f"{flag} {base_name} [{args.base_domain}]"
        return f"{flag} {base_name}"

    fm_copy = lambda: json.loads(json.dumps(ANTI_TSPU_FINALMASK))
    direct_tls_port = int(getattr(args, "direct_tls_port", 0) or 0)
    direct_reality_port = int(getattr(args, "direct_reality_port", 0) or 0)
    docs: list[dict] = []

    # 1. Опциональный Combain-VLESS-TLS (если задан внешний порт > 0)
    if args.base_domain and direct_tls_port > 0:
        docs.append(
            _wrap_with_excl(
                _tag("Combain-VLESS-TLS"),
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {
                                "address": args.base_domain,
                                "port": direct_tls_port,
                                "users": [
                                    {
                                        "id": args.uuid,
                                        "encryption": "none",
                                        "flow": "xtls-rprx-vision",
                                    }
                                ],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": args.base_domain,
                            "fingerprint": "chrome",
                            "alpn": ["h2", "http/1.1"],
                        },
                        "finalmask": fm_copy(),
                    },
                },
            )
        )

    # 2. Опциональный Combain-Reality (если задан внешний порт > 0)
    if direct_reality_port > 0:
        docs.append(
            _wrap_with_excl(
                _tag("Combain-Reality"),
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {
                                "address": args.server_ip,
                                "port": direct_reality_port,
                                "users": [
                                    {
                                        "id": args.uuid,
                                        "encryption": "none",
                                        "flow": "xtls-rprx-vision",
                                    }
                                ],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": args.reality_sni,
                            "fingerprint": "chrome",
                            "publicKey": args.reality_public_key,
                            "shortId": args.reality_short_id,
                            "spiderX": "/",
                        },
                        "finalmask": fm_copy(),
                    },
                },
            )
        )

    vless_enc = build_vless_encryption(args.reality_public_key)

    # 3. Combain-Direct-XHTTP (stream-one h2 + xPaddingBytes + браузерные заголовки + xmux ротация + VLESS Encryption + 10-25B SNI split)
    if args.base_domain and args.ya_xhttp_path:
        docs.append(
            _wrap_with_excl(
                _tag("Combain-Direct-XHTTP"),
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {
                                "address": args.base_domain,
                                "port": 443,
                                "users": [{"id": args.uuid, "encryption": vless_enc}],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": args.base_domain,
                            "fingerprint": "chrome",
                            "alpn": ["h2"],
                        },
                        "xhttpSettings": {
                            "path": f"/{args.ya_xhttp_path.lstrip('/')}",
                            "host": args.base_domain,
                            "mode": "stream-one",
                            "xPaddingBytes": "150-900",
                            "headers": dict(BROWSER_MASK_HEADERS),
                            "xmux": json.loads(json.dumps(DIRECT_XHTTP_XMUX)),
                        },
                        "finalmask": fm_copy(),
                    },
                },
            )
        )

    # 4. Combain-Direct-WS (WebSocket HTTP/1.1 + браузерные заголовки + VLESS Encryption + 10-25B SNI split)
    if args.base_domain and args.ya_ws_path:
        docs.append(
            _wrap_with_excl(
                _tag("Combain-Direct-WS"),
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {
                                "address": args.base_domain,
                                "port": 443,
                                "users": [{"id": args.uuid, "encryption": vless_enc}],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": args.base_domain,
                            "fingerprint": "chrome",
                            "alpn": ["http/1.1"],
                        },
                        "wsSettings": {
                            "path": f"/{args.ya_ws_path.lstrip('/')}",
                            "host": args.base_domain,
                            "headers": dict(BROWSER_MASK_HEADERS),
                        },
                        "finalmask": fm_copy(),
                    },
                },
            )
        )

    # 4b. Альтернативные IPv6-маршруты (если у сервера есть внешний IPv6)
    srv_ipv6 = (getattr(args, "server_ipv6", "") or "").strip()
    if args.base_domain and srv_ipv6 and args.ya_xhttp_path:
        docs.append(
            _wrap_with_excl(
                _tag("Combain-Direct-XHTTP-IPv6"),
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {
                                "address": srv_ipv6,
                                "port": 443,
                                "users": [{"id": args.uuid, "encryption": vless_enc}],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": args.base_domain,
                            "fingerprint": "chrome",
                            "alpn": ["h2"],
                        },
                        "xhttpSettings": {
                            "path": f"/{args.ya_xhttp_path.lstrip('/')}",
                            "host": args.base_domain,
                            "mode": "stream-one",
                            "xPaddingBytes": "150-900",
                            "headers": dict(BROWSER_MASK_HEADERS),
                            "xmux": json.loads(json.dumps(DIRECT_XHTTP_XMUX)),
                        },
                        "finalmask": fm_copy(),
                    },
                },
            )
        )
    if args.base_domain and srv_ipv6 and args.ya_ws_path:
        docs.append(
            _wrap_with_excl(
                _tag("Combain-Direct-WS-IPv6"),
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {
                                "address": srv_ipv6,
                                "port": 443,
                                "users": [{"id": args.uuid, "encryption": vless_enc}],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": args.base_domain,
                            "fingerprint": "chrome",
                            "alpn": ["http/1.1"],
                        },
                        "wsSettings": {
                            "path": f"/{args.ya_ws_path.lstrip('/')}",
                            "host": args.base_domain,
                            "headers": dict(BROWSER_MASK_HEADERS),
                        },
                        "finalmask": fm_copy(),
                    },
                },
            )
        )

    # 5. Yandex Cloud CDN (если задан)
    if args.ya_cdn_domain and args.ya_ws_path:
        docs.append(
            _wrap_with_excl(
                _tag("Yandex-CDN-WS"),
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {
                                "address": args.ya_cdn_domain,
                                "port": 443,
                                "users": [{"id": args.uuid, "encryption": vless_enc}],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": args.ya_cdn_domain,
                            "fingerprint": "chrome",
                            "alpn": ["http/1.1"],
                        },
                        "wsSettings": {
                            "path": f"/{args.ya_ws_path.lstrip('/')}",
                            "host": args.ya_cdn_domain,
                            "headers": dict(BROWSER_MASK_HEADERS),
                        },
                    },
                },
            )
        )

    if args.extra_links_file and args.extra_links_file.is_file():
        for raw_line in args.extra_links_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#"):
                ext_doc = _parse_external_vless_to_doc(line, exclude_domains=active_exclusions)
                if ext_doc:
                    docs.append(ext_doc)

    return docs


def cmd_export_sub(args: argparse.Namespace) -> int:
    """Генерирует Base64 и JSON полезную нагрузку единой подписки (с внешними нодами при наличии)."""
    uris = [uri for _, uri in _collect_vless_links(args, append_domain_label=True)]
    if args.extra_links_file and args.extra_links_file.is_file():
        for raw_line in args.extra_links_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#"):
                uris.append(line)

    payload_b64 = base64.b64encode("\n".join(uris).encode("utf-8")).decode("ascii")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(payload_b64, encoding="utf-8")

    if getattr(args, "json_out", None):
        json_docs = _build_xray_json_configs(args)
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(json_docs, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


def _add_common_link_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--server-ip", required=True)
    parser.add_argument("--server-ipv6", default="")
    parser.add_argument("--country", default="")
    parser.add_argument("--base-domain", default="")
    parser.add_argument("--uuid", required=True)
    parser.add_argument("--reality-sni", required=True)
    parser.add_argument("--reality-public-key", required=True)
    parser.add_argument("--reality-short-id", required=True)
    parser.add_argument("--direct-tls-port", type=int, default=0)
    parser.add_argument("--direct-reality-port", type=int, default=0)
    parser.add_argument("--vk-cdn-domain", default="")
    parser.add_argument("--vk-xhttp-path", default="")
    parser.add_argument("--vk-ws-path", default="")
    parser.add_argument("--ya-cdn-domain", default="")
    parser.add_argument("--ya-xhttp-path", default="")
    parser.add_argument("--ya-ws-path", default="")


def main() -> int:
    parser = argparse.ArgumentParser(description="3x-ui SQLite DB Manager for Server-Combain")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("gen-keys", help="Сгенерировать ключи X25519 Reality, shortId и UUID")

    p_init = subparsers.add_parser("init-all", help="Настроить панель и инбаунды в x-ui.db")
    p_init.add_argument("--db", type=Path, default=Path("/etc/x-ui/x-ui.db"))
    p_init.add_argument("--panel-port", type=int, required=True)
    p_init.add_argument("--panel-path", required=True)
    p_init.add_argument("--uuid", required=True)
    p_init.add_argument("--base-domain", default="")
    p_init.add_argument("--direct-tls-port", type=int, default=0)
    p_init.add_argument("--reality-sni", required=True)
    p_init.add_argument("--reality-dest", default="")
    p_init.add_argument("--reality-listen", default="0.0.0.0")
    p_init.add_argument("--reality-private-key", required=True)
    p_init.add_argument("--reality-public-key", required=True)
    p_init.add_argument("--reality-short-id", required=True)
    p_init.add_argument("--reality-port", type=int, default=0)
    p_init.add_argument("--vk-xhttp-port", type=int, default=20444)
    p_init.add_argument("--vk-xhttp-path", required=True)
    p_init.add_argument("--vk-ws-port", type=int, default=20445)
    p_init.add_argument("--vk-ws-path", required=True)
    p_init.add_argument("--ya-xhttp-port", type=int, default=20446)
    p_init.add_argument("--ya-xhttp-path", required=True)
    p_init.add_argument("--ya-ws-port", type=int, default=20447)
    p_init.add_argument("--ya-ws-path", required=True)

    p_links = subparsers.add_parser("export-links", help="Сформировать vless:// ссылки")
    _add_common_link_args(p_links)

    p_sub = subparsers.add_parser("export-sub", help="Сформировать Base64 и JSON файлы подписки")
    _add_common_link_args(p_sub)
    p_sub.add_argument("--extra-links-file", type=Path, default=None)
    p_sub.add_argument("--out", type=Path, required=True)
    p_sub.add_argument("--json-out", type=Path, default=None)

    args = parser.parse_args()
    handlers = {
        "gen-keys": cmd_gen_keys,
        "init-all": cmd_init_all,
        "export-links": cmd_export_links,
        "export-sub": cmd_export_sub,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
