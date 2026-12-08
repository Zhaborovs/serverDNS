#!/usr/bin/env python3
"""
Combain-Mesh CLI entrypoint.

Subcommands:
  init-node (alias: upsert-local-node), join-peer, invite-create, invite-parse,
  node-set-role, cascade-target, cluster-update, daemon,
  user-add, user-list, user-disable, user-enable, user-extend,
  user-reset-devices, user-rotate, user-delete-device,
  node-list, sync-now
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import signal
import sys
import time
from typing import Any
import urllib.request

# Allow running directly as `python3 scripts/mesh/combain_mesh.py` as well as `-m scripts.mesh.combain_mesh`
if __package__ in (None, ""):
    _repo_root = str(Path(__file__).resolve().parents[2])
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    from scripts.mesh.api_server import (
        DEFAULT_IP_AUTH_CERT_PATH,
        DEFAULT_SERVER_STATE_DIR,
        MeshAPIServer,
        build_comb_uri,
        format_telegram_access_card,
        parse_env_file,
        update_env_file,
    )
    from scripts.mesh.mesh_db import (
        MeshDB,
        compute_spki_pin_from_pem_file,
        generate_access_code,
        normalize_access_code,
        now_ms,
    )
    from scripts.mesh.mesh_sync import (
        DEFAULT_API_PORT,
        DEFAULT_OFFLINE_THRESHOLD_SEC,
        DEFAULT_SYNC_INTERVAL_SEC,
        DEFAULT_XUI_DB_PATH,
        MeshSyncEngine,
        reconcile_wireguard_peers,
        sync_local_xui_clients,
    )
else:
    from .api_server import (
        DEFAULT_IP_AUTH_CERT_PATH,
        DEFAULT_SERVER_STATE_DIR,
        MeshAPIServer,
        build_comb_uri,
        format_telegram_access_card,
        parse_env_file,
        update_env_file,
    )
    from .mesh_db import (
        MeshDB,
        compute_spki_pin_from_pem_file,
        generate_access_code,
        normalize_access_code,
        now_ms,
    )
    from .mesh_sync import (
        DEFAULT_API_PORT,
        DEFAULT_OFFLINE_THRESHOLD_SEC,
        DEFAULT_SYNC_INTERVAL_SEC,
        DEFAULT_XUI_DB_PATH,
        MeshSyncEngine,
        reconcile_wireguard_peers,
        sync_local_xui_clients,
    )


DEFAULT_STATE_DIR = "/var/lib/combain-mesh"


def _resolve_state_dir(args: argparse.Namespace) -> Path | None:
    raw = getattr(args, "state_dir", None) or os.environ.get("COMBAIN_MESH_STATE_DIR")
    if raw:
        return Path(raw)
    if DEFAULT_SERVER_STATE_DIR.is_dir():
        return DEFAULT_SERVER_STATE_DIR
    return None


def _resolve_db_path(args: argparse.Namespace) -> Path:
    explicit_db = getattr(args, "db", None)
    if explicit_db:
        return Path(explicit_db)
    state_dir = getattr(args, "state_dir", None) or os.environ.get("COMBAIN_MESH_STATE_DIR")
    if state_dir:
        return Path(state_dir) / "mesh.db"
    env_db = os.environ.get("COMBAIN_MESH_DB")
    if env_db:
        return Path(env_db)
    return Path(DEFAULT_STATE_DIR) / "mesh.db"


def _resolve_secret(args: argparse.Namespace, db: MeshDB) -> str:
    sec = getattr(args, "secret", None) or os.environ.get("MESH_SECRET") or ""
    if sec:
        return sec
    return db.get_meta("mesh_secret", "")


def _resolve_port(args: argparse.Namespace, db: MeshDB) -> int:
    port = getattr(args, "port", None)
    if port is not None:
        return int(port)
    env_port = os.environ.get("MESH_API_PORT")
    if env_port:
        return int(env_port)
    meta_port = db.get_meta("api_port", "")
    if meta_port:
        return int(meta_port)
    return DEFAULT_API_PORT


def _resolve_xui_db(args: argparse.Namespace) -> str | None:
    xui_db = getattr(args, "xui_db", None)
    if xui_db is not None:
        return xui_db or None
    return os.environ.get("COMBAIN_XUI_DB", DEFAULT_XUI_DB_PATH)


def _best_effort_post_write_sync(args: argparse.Namespace, db: MeshDB) -> None:
    sync_local_xui_clients(db, xui_db_path=_resolve_xui_db(args))
    if getattr(args, "no_sync", False):
        return
    secret = _resolve_secret(args, db)
    local_node_id = db.get_meta("local_node_id", "")
    if not secret or not local_node_id:
        return
    peers = [
        n
        for n in db.list_nodes(include_deleted=False)
        if n["node_id"] != local_node_id and n.get("mesh_ip")
    ]
    if not peers:
        return
    engine = MeshSyncEngine(
        db,
        local_node_id,
        secret,
        api_port=_resolve_port(args, db),
        request_timeout_sec=2.0,
        xui_db_path=_resolve_xui_db(args),
    )
    engine.sync_all_peers()


def _push_to_peers_best_effort(db: MeshDB, args: argparse.Namespace) -> None:
    _best_effort_post_write_sync(args, db)


def _format_expiry(expires_at: int) -> str:
    if not expires_at:
        return "never"
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(expires_at / 1000))


def _resolve_cli_host_and_spki(args: argparse.Namespace, db: MeshDB) -> tuple[str, str, str]:
    """Return `(connect_host, https_base_url, spki_pin_for_uri)` for CLI user cards."""
    sdir = _resolve_state_dir(args)
    env_map = parse_env_file(sdir / "state.env") if sdir and (sdir / "state.env").is_file() else {}

    base_dom = (os.environ.get("BASE_DOMAIN") or env_map.get("BASE_DOMAIN") or "").strip()
    pub_ip = (os.environ.get("SERVER_IP") or env_map.get("SERVER_IP") or "").strip()
    spki = (os.environ.get("IP_AUTH_SPKI_PIN") or env_map.get("IP_AUTH_SPKI_PIN") or "").strip()

    local_nid = db.get_meta("local_node_id", "")
    if local_nid:
        ln = db.get_node(local_nid)
        if ln:
            base_dom = base_dom or str(ln.get("base_domain") or "").strip()
            pub_ip = pub_ip or str(ln.get("public_ip") or "").strip()
            spki = spki or str(ln.get("ip_spki_pin") or "").strip()

    if not spki:
        cand_crt = (sdir / "nginx" / "conf.d" / "ip_auth.crt") if sdir else DEFAULT_IP_AUTH_CERT_PATH
        spki = compute_spki_pin_from_pem_file(cand_crt) or compute_spki_pin_from_pem_file(DEFAULT_IP_AUTH_CERT_PATH)

    if not base_dom:
        for n in db.get_healthy_nodes(local_node_id=local_nid):
            if n.get("base_domain"):
                base_dom = str(n["base_domain"]).strip()
                break
            if not pub_ip and n.get("public_ip"):
                pub_ip = str(n["public_ip"]).strip()
                spki = spki or str(n.get("ip_spki_pin") or "").strip()

    host = base_dom or pub_ip or "127.0.0.1"
    https_base = f"https://{host}"
    uri_spki = spki if (not base_dom and spki) else ""
    return host, https_base, uri_spki


INVITE_PREFIX = "combain-join://"


def detect_role_by_geoip(timeout_sec: float = 3.0) -> tuple[str, str]:
    """Auto-detect node role by external IP country: RU -> 'ru_relay', foreign -> 'exit'."""
    for url in ("https://ipinfo.io/country", "https://ifconfig.co/country-iso"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "combain-mesh/1.0"})
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                cc = resp.read().decode("utf-8", errors="ignore").strip().upper()
                if len(cc) == 2 and cc.isalpha():
                    return ("ru_relay" if cc == "RU" else "exit"), cc
        except Exception:
            continue
    return "exit", "UNKNOWN"


def encode_invite_token(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"{INVITE_PREFIX}{b64}"


def decode_invite_token(token: str) -> dict[str, Any]:
    tok = (token or "").strip()
    if tok.startswith(INVITE_PREFIX):
        tok = tok[len(INVITE_PREFIX) :]
    pad = "=" * (-len(tok) % 4)
    raw = base64.urlsafe_b64decode(tok + pad)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not data.get("secret"):
        raise ValueError("Invalid Combain-Mesh invite token")
    return data


def _sync_local_node_to_state_env(args: argparse.Namespace, node: dict[str, Any]) -> None:
    """Persist local node's locked country/role/name/DNS visibility back into state.env if present."""
    sdir = _resolve_state_dir(args)
    if not sdir:
        return
    env_file = sdir / "state.env"
    if not env_file.is_file():
        return
    updates: dict[str, str] = {
        "MESH_ROLE": str(node.get("role") or "exit"),
        "DNS_NODE_HIDDEN": "1" if int(node.get("dns_hidden") or 0) else "0",
    }
    if node.get("name"):
        updates["MESH_NODE_NAME"] = str(node["name"])
    cc = str(node.get("country_code") or "").strip().upper()
    if cc:
        updates["SERVER_COUNTRY"] = cc
    if int(node.get("country_locked") or 0):
        updates["SERVER_COUNTRY_LOCKED"] = "1"
    update_env_file(env_file, updates)


def cmd_init_node(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    sdir = _resolve_state_dir(args)
    env_map = parse_env_file(sdir / "state.env") if sdir and (sdir / "state.env").is_file() else {}
    env_locked = (
        os.environ.get("SERVER_COUNTRY_LOCKED") == "1"
        or env_map.get("SERVER_COUNTRY_LOCKED") == "1"
    )

    arg_cc_locked = getattr(args, "country_locked", None)
    country_locked_val: int | None = (
        int(arg_cc_locked)
        if arg_cc_locked is not None
        else (1 if env_locked else None)
    )

    ip_spki_pin = (
        getattr(args, "ip_spki_pin", "")
        or os.environ.get("IP_AUTH_SPKI_PIN", "")
    ).strip()
    if not ip_spki_pin:
        cand_crt = (sdir / "nginx" / "conf.d" / "ip_auth.crt") if sdir else DEFAULT_IP_AUTH_CERT_PATH
        ip_spki_pin = compute_spki_pin_from_pem_file(cand_crt) or compute_spki_pin_from_pem_file(
            DEFAULT_IP_AUTH_CERT_PATH
        )

    custom_dot_port = int(
        getattr(args, "custom_dot_port", 0)
        or os.environ.get("AGH_CUSTOM_DOT_PORT")
        or 0
    )
    raw_dns_cap = getattr(args, "dns_capable", None)
    dns_cap_val: int | None = int(raw_dns_cap) if raw_dns_cap is not None else None
    raw_dns_hidden = getattr(args, "dns_hidden", None)
    dns_hidden_val: int | None = int(raw_dns_hidden) if raw_dns_hidden is not None else None
    raw_is_cdn = getattr(args, "is_cdn", None)
    is_cdn_val: int | None = int(raw_is_cdn) if raw_is_cdn is not None else None
    raw_sort_order = getattr(args, "sort_order", None)
    sort_order_val: int | None = int(raw_sort_order) if raw_sort_order is not None else None
    raw_desc = getattr(args, "description", None)
    raw_admin_path = (
        getattr(args, "admin_path", "")
        or os.environ.get("USERS_ADMIN_PATH", "")
        or env_map.get("USERS_ADMIN_PATH", "")
    ).strip()

    with MeshDB(db_path) as db:
        db.ensure_default_external_dns(restore_deleted=False)
        db.ensure_default_dns_rules(state_dir=sdir)
        target_nid = args.node_id or db.get_meta("local_node_id") or None
        existing_node = db.get_node(target_nid) if target_nid else None
        db_locked = bool(existing_node and int(existing_node.get("country_locked") or 0) == 1)

        role = args.role
        detected_cc = ""
        country_code = (getattr(args, "country", "") or "").strip().upper()

        if db_locked and arg_cc_locked is None:
            # Honour locked role & country from MeshDB without calling external GeoIP
            role = str(existing_node["role"])  # type: ignore[index]
            country_code = str(existing_node.get("country_code") or "")  # type: ignore[union-attr]
        elif env_locked and role == "auto":
            env_role = (os.environ.get("MESH_ROLE") or env_map.get("MESH_ROLE") or "").strip()
            env_cc = (country_code or os.environ.get("SERVER_COUNTRY") or env_map.get("SERVER_COUNTRY") or "").strip().upper()
            country_code = env_cc
            if env_role in ("exit", "ru_relay"):
                role = env_role
            else:
                role = "ru_relay" if env_cc == "RU" else "exit"
        elif role == "auto":
            role, detected_cc = detect_role_by_geoip()
            if not country_code and detected_cc != "UNKNOWN":
                country_code = detected_cc

        node = db.upsert_node(
            node_id=target_nid,
            name=args.name,
            role=role,
            public_ip=args.public_ip,
            public_ipv6=getattr(args, "public_ipv6", ""),
            country_code=country_code,
            country_locked=country_locked_val,
            mesh_ip=args.mesh_ip,
            base_domain=args.base_domain,
            dns_domain=args.dns_domain,
            xhttp_path=args.xhttp_path,
            ws_path=args.ws_path,
            vless_pub_key=args.vless_pub_key,
            awg_port=args.awg_port,
            wg_pubkey=getattr(args, "wg_pubkey", ""),
            wg_port=getattr(args, "wg_port", 51829),
            ip_spki_pin=ip_spki_pin,
            custom_dot_port=custom_dot_port,
            dns_capable=dns_cap_val,
            dns_hidden=dns_hidden_val,
            dns_sort_order=sort_order_val,
            dns_description=raw_desc,
            is_cdn=is_cdn_val,
            admin_path=raw_admin_path or None,
            status="online",
            last_seen=now_ms(),
        )
        db.set_meta("local_node_id", node["node_id"])
        arg_secret = getattr(args, "secret", None)
        if arg_secret or os.environ.get("MESH_SECRET"):
            db.set_meta("mesh_secret", arg_secret or os.environ["MESH_SECRET"])
        elif not db.get_meta("mesh_secret"):
            db.set_meta("mesh_secret", base64.urlsafe_b64encode(os.urandom(24)).decode("ascii").rstrip("="))
        arg_port = getattr(args, "port", None)
        if arg_port is not None:
            db.set_meta("api_port", str(arg_port))
        _sync_local_node_to_state_env(args, node)
        if getattr(args, "json", False):
            out = dict(node)
            if detected_cc:
                out["detected_country"] = detected_cc
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            cc_note = f" (GeoIP: {detected_cc})" if detected_cc else ""
            print(
                f"[OK] Node initialized: id={node['node_id']} name={node['name']} "
                f"role={node['role']}{cc_note} mesh_ip={node['mesh_ip']} domain={node['base_domain']}"
            )
    return 0


def cmd_join_peer(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        mesh_ip = (args.mesh_ip or "").strip()
        if not mesh_ip and args.peer_url:
            mesh_ip = args.peer_url.strip()
        if not mesh_ip:
            print("[ERR] Either --mesh-ip or --peer-url is required.", file=sys.stderr)
            return 2

        peer = db.upsert_node(
            node_id=args.peer_node_id or None,
            name=args.name or mesh_ip,
            role=args.role,
            public_ip=args.public_ip,
            mesh_ip=mesh_ip,
            base_domain=args.base_domain,
            dns_domain=args.dns_domain,
            xhttp_path=args.xhttp_path,
            ws_path=args.ws_path,
            vless_pub_key=args.vless_pub_key,
            awg_port=args.awg_port,
            wg_pubkey=getattr(args, "wg_pubkey", ""),
            wg_port=getattr(args, "wg_port", 51829),
            ip_spki_pin=getattr(args, "ip_spki_pin", ""),
            custom_dot_port=int(getattr(args, "custom_dot_port", 0) or 0),
            status="online",
            last_seen=now_ms(),
        )
        synced = False
        secret = _resolve_secret(args, db)
        local_node_id = db.get_meta("local_node_id", "")
        if secret and local_node_id and not args.no_sync:
            engine = MeshSyncEngine(
                db,
                local_node_id,
                secret,
                api_port=_resolve_port(args, db),
                xui_db_path=_resolve_xui_db(args),
            )
            stats = engine.sync_with_peer(peer)
            synced = stats is not None

        if getattr(args, "json", False):
            print(json.dumps({"peer": peer, "synced": synced}, ensure_ascii=False, indent=2))
        else:
            print(
                f"[OK] Peer added: id={peer['node_id']} mesh_ip={peer['mesh_ip']} "
                f"role={peer['role']} synced={synced}"
            )
    return 0


def cmd_invite_create(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        secret = _resolve_secret(args, db)
        if not secret:
            print("[ERR] MESH_SECRET is not set. Run init-node first.", file=sys.stderr)
            return 2
        subnet_prefix = (getattr(args, "subnet_prefix", "") or "10.99.0.").strip()
        if not subnet_prefix.endswith("."):
            subnet_prefix += "."
        assigned_ip = (getattr(args, "assign_mesh_ip", "") or "").strip() or db.allocate_next_mesh_ip(
            subnet_prefix
        )
        api_port = _resolve_port(args, db)
        peers = []
        for n in db.list_nodes(include_deleted=False):
            peers.append(
                {
                    "node_id": n["node_id"],
                    "name": n["name"],
                    "role": n["role"],
                    "public_ip": n["public_ip"],
                    "base_domain": n.get("base_domain", ""),
                    "country_code": n.get("country_code", ""),
                    "mesh_ip": n["mesh_ip"],
                    "wg_pubkey": n.get("wg_pubkey", ""),
                    "wg_port": int(n.get("wg_port") or 51829),
                }
            )
        payload = {
            "v": 1,
            "secret": secret,
            "assigned_mesh_ip": assigned_ip,
            "api_port": api_port,
            "peers": peers,
        }
        token = encode_invite_token(payload)
        if getattr(args, "json", False):
            print(json.dumps({"token": token, "payload": payload}, ensure_ascii=False, indent=2))
        else:
            print(token)
    return 0


def cmd_invite_parse(args: argparse.Namespace) -> int:
    try:
        payload = decode_invite_token(args.token)
    except Exception as exc:
        print(f"[ERR] {exc}", file=sys.stderr)
        return 2
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def cmd_node_set_role(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        try:
            node = db.set_node_role(args.node, args.role)
        except (KeyError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1
        if not args.no_sync:
            _push_to_peers_best_effort(db, args)
        if getattr(args, "json", False):
            print(json.dumps(node, ensure_ascii=False, indent=2))
        else:
            print(
                f"[OK] Node role updated (replicates via LWW): "
                f"name={node['name']} id={node['node_id']} role={node['role']}"
            )
    return 0


def cmd_cascade_target(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        local_node_id = db.get_meta("local_node_id", "")
        target = db.select_cascade_exit(local_node_id=local_node_id)
        if getattr(args, "json", False):
            print(json.dumps(target, ensure_ascii=False, indent=2))
        else:
            if target:
                print(
                    f"[OK] Active cascade exit: name={target['name']} "
                    f"mesh_ip={target['mesh_ip']} domain={target['base_domain']}"
                )
            else:
                print("[WARN] No online exit nodes found in cluster.")
    return 0


def cmd_cluster_update(args: argparse.Namespace) -> int:
    """Trigger HMAC-signed POST /mesh/update on every online peer in the cluster."""
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        local_node_id = db.get_meta("local_node_id", "")
        secret = _resolve_secret(args, db)
        if not secret or not local_node_id:
            print("[ERR] Node not initialized or MESH_SECRET missing.", file=sys.stderr)
            return 2
        engine = MeshSyncEngine(
            db,
            local_node_id,
            secret,
            api_port=_resolve_port(args, db),
            request_timeout_sec=5.0,
        )
        peers = [
            n
            for n in db.list_nodes(include_deleted=False)
            if n["node_id"] != local_node_id and n.get("mesh_ip")
        ]
        if not peers:
            print("[INFO] Других нод в кластере пока нет (обновлена только локальная нода).")
            return 0
        results: dict[str, Any] = {}
        for peer in peers:
            name = peer.get("name") or peer["node_id"]
            base_url = engine.resolve_peer_url(peer)
            try:
                resp = engine._signed_request(
                    base_url, "POST", "/mesh/update", {"sender_node_id": local_node_id}
                )
                results[name] = resp
                if not getattr(args, "json", False):
                    st = "OK (обновление запущено)" if resp.get("ok") else f"WARN ({resp.get('error')})"
                    print(f"  - {name} ({peer.get('mesh_ip')}): {st}")
            except Exception as exc:
                results[name] = {"ok": False, "error": str(exc)}
                if not getattr(args, "json", False):
                    print(f"  - {name} ({peer.get('mesh_ip')}): OFFLINE/ERR ({exc})")
        if getattr(args, "json", False):
            print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


def cmd_daemon(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    sdir = _resolve_state_dir(args)
    db = MeshDB(db_path)
    db.ensure_default_external_dns(restore_deleted=False)
    db.ensure_default_dns_rules(state_dir=sdir)
    local_node_id = args.node_id or db.get_meta("local_node_id", "")
    secret = _resolve_secret(args, db)
    port = _resolve_port(args, db)

    if not secret:
        secret = base64.urlsafe_b64encode(os.urandom(24)).decode("ascii").rstrip("=")
        db.set_meta("mesh_secret", secret)

    mesh_bind = args.mesh_bind
    if not mesh_bind and local_node_id:
        local_node = db.get_node(local_node_id)
        if local_node:
            cand = str(local_node.get("mesh_ip") or "").strip()
            if cand and "://" not in cand and ":" not in cand and cand != "127.0.0.1":
                mesh_bind = cand

    engine = MeshSyncEngine(
        db,
        local_node_id,
        secret,
        api_port=port,
        sync_interval_sec=args.sync_interval,
        offline_threshold_sec=args.offline_threshold,
        xui_db_path=_resolve_xui_db(args),
        state_dir=sdir,
    )
    server = MeshAPIServer(
        db,
        local_node_id,
        secret,
        bind_host=args.bind,
        port=port,
        mesh_bind_host=mesh_bind,
        sync_engine=engine,
        state_dir=sdir,
    )

    stop_flag = False

    def _handle_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    server.start()
    engine.start()
    print(
        f"[OK] Combain-Mesh daemon listening on {args.bind}:{server.actual_port}"
        + (f" and {mesh_bind}:{server.actual_port}" if mesh_bind and mesh_bind != args.bind else "")
        + f" (node_id={local_node_id or 'unset'})",
        flush=True,
    )

    try:
        while not stop_flag:
            time.sleep(0.5)
    finally:
        engine.stop()
        server.stop()
        db.close()
    return 0


def cmd_user_add(args: argparse.Namespace) -> int:
    raw_code = (getattr(args, "password", "") or "").strip()
    if raw_code and len(normalize_access_code(raw_code)) < 8:
        print("[ERR] Custom password/code must be at least 8 characters.", file=sys.stderr)
        return 2
    code = raw_code or generate_access_code()

    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        try:
            user = db.create_user(
                username=args.username,
                access_code=code,
                max_devices=args.max_devices,
                days=args.days if args.days > 0 else None,
                note=args.note,
                user_uuid=args.uuid or None,
                sub_token=args.sub_token or None,
            )
        except Exception as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1

        _best_effort_post_write_sync(args, db)
        host, https_base, uri_spki = _resolve_cli_host_and_spki(args, db)
        comb_uri = build_comb_uri(
            host=host,
            username=user["username"],
            access_code=code,
            spki_pin=uri_spki,
        )
        comb_tok_uri = build_comb_uri(host=host, sub_token=user["sub_token"], spki_pin=uri_spki)
        sub_json_url = f"{https_base}/u-json/{user['sub_token']}"
        card = format_telegram_access_card(
            username=user["username"],
            comb_uri=comb_uri,
            sub_json_url=sub_json_url,
            access_code=code,
            server_host=host,
        )

        if getattr(args, "json", False):
            out = dict(user)
            out.pop("scram_verifier", None)
            out["access_code"] = code
            out["comb_uri"] = comb_uri
            out["comb_token_uri"] = comb_tok_uri
            out["sub_json_url"] = sub_json_url
            out["telegram_card"] = card
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(
                f"[OK] User created: username={user['username']} "
                f"code={code} max_devices={user['max_devices']} "
                f"expires={_format_expiry(user['expires_at'])}"
            )
            print("--------------------------------------------------------------------")
            print(card)
            print("--------------------------------------------------------------------")
    return 0


def cmd_user_rotate(args: argparse.Namespace) -> int:
    raw_code = (getattr(args, "password", "") or "").strip()
    if raw_code and len(normalize_access_code(raw_code)) < 8:
        print("[ERR] Custom password/code must be at least 8 characters.", file=sys.stderr)
        return 2

    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        res = db.rotate_user_credentials(
            args.username,
            new_access_code=raw_code or None,
            rotate_uuid=bool(getattr(args, "rotate_uuid", False)),
        )
        if not res:
            print(f"[ERR] User not found: {args.username}", file=sys.stderr)
            return 1
        user, new_code, dev_reset = res
        _best_effort_post_write_sync(args, db)

        host, https_base, uri_spki = _resolve_cli_host_and_spki(args, db)
        comb_uri = build_comb_uri(
            host=host,
            username=user["username"],
            access_code=new_code,
            spki_pin=uri_spki,
        )
        comb_tok_uri = build_comb_uri(host=host, sub_token=user["sub_token"], spki_pin=uri_spki)
        sub_json_url = f"{https_base}/u-json/{user['sub_token']}"
        card = format_telegram_access_card(
            username=user["username"],
            comb_uri=comb_uri,
            sub_json_url=sub_json_url,
            access_code=new_code,
            server_host=host,
        )

        if getattr(args, "json", False):
            out = dict(user)
            out.pop("scram_verifier", None)
            out["access_code"] = new_code
            out["devices_reset"] = dev_reset
            out["comb_uri"] = comb_uri
            out["comb_token_uri"] = comb_tok_uri
            out["sub_json_url"] = sub_json_url
            out["telegram_card"] = card
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(
                f"[OK] Credentials rotated for {user['username']} "
                f"(devices_reset={dev_reset}, new_code={new_code})."
            )
            print("--------------------------------------------------------------------")
            print(card)
            print("--------------------------------------------------------------------")
    return 0


def cmd_user_delete_device(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        user = db.get_user_by_username(args.username) or db.get_user_by_id(args.username)
        if not user:
            print(f"[ERR] User not found: {args.username}", file=sys.stderr)
            return 1
        deleted = db.delete_user_device(user["user_id"], args.hwid)
        if deleted:
            _best_effort_post_write_sync(args, db)
        if getattr(args, "json", False):
            print(
                json.dumps(
                    {"username": user["username"], "hwid": args.hwid, "deleted": deleted},
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            if deleted:
                print(f"[OK] Device {args.hwid} removed for user {user['username']}.")
            else:
                print(f"[WARN] Active device {args.hwid} not found for user {user['username']}.")
    return 0


def cmd_user_list(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        users = db.list_users(include_deleted=args.all)
        enriched = []
        for u in users:
            item = dict(u)
            item.pop("scram_verifier", None)
            item["has_password"] = bool(u.get("scram_verifier"))
            item["used_devices"] = db.count_active_devices(u["user_id"])
            item["devices"] = db.list_user_devices(u["user_id"], include_deleted=False)
            enriched.append(item)
        if getattr(args, "json", False):
            print(json.dumps(enriched, ensure_ascii=False, indent=2))
        else:
            if not enriched:
                print("(no users)")
            else:
                for u in enriched:
                    state = "deleted" if u["deleted"] else ("enabled" if u["enabled"] else "disabled")
                    print(
                        f"{u['username']:<18} state={state:<8} "
                        f"devices={u['used_devices']}/{u['max_devices']} "
                        f"expires={_format_expiry(u['expires_at']):<20} "
                        f"token={u['sub_token']}"
                    )
    return 0


def cmd_user_set_enabled(args: argparse.Namespace, enabled: bool) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        user = db.set_user_enabled(args.username, enabled)
        if not user:
            print(f"[ERR] User not found: {args.username}", file=sys.stderr)
            return 1
        _best_effort_post_write_sync(args, db)
        if getattr(args, "json", False):
            out = dict(user)
            out.pop("scram_verifier", None)
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            action = "enabled" if enabled else "disabled"
            print(f"[OK] User {user['username']} {action}.")
    return 0


def cmd_user_extend(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        user = db.extend_user(args.username, args.days)
        if not user:
            print(f"[ERR] User not found: {args.username}", file=sys.stderr)
            return 1
        _best_effort_post_write_sync(args, db)
        if getattr(args, "json", False):
            out = dict(user)
            out.pop("scram_verifier", None)
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(
                f"[OK] User {user['username']} extended by {args.days}d -> "
                f"expires={_format_expiry(user['expires_at'])}"
            )
    return 0


def cmd_user_reset_devices(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        user = db.get_user_by_username(args.username) or db.get_user_by_id(args.username)
        if not user:
            print(f"[ERR] User not found: {args.username}", file=sys.stderr)
            return 1
        count = db.reset_user_devices(user["user_id"])
        _best_effort_post_write_sync(args, db)
        if getattr(args, "json", False):
            print(json.dumps({"username": user["username"], "devices_reset": count}, indent=2))
        else:
            print(f"[OK] Reset {count} device(s) for user {user['username']}.")
    return 0


def cmd_node_list(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        nodes = db.list_nodes(include_deleted=args.all)
        if getattr(args, "json", False):
            print(json.dumps(nodes, ensure_ascii=False, indent=2))
        else:
            if not nodes:
                print("(no nodes)")
            else:
                for n in nodes:
                    state = "deleted" if n["deleted"] else n["status"]
                    cc = str(n.get("country_code") or "??")
                    lock_s = "locked" if int(n.get("country_locked") or 0) else "auto"
                    vis_s = "hidden" if int(n.get("dns_hidden") or 0) else "visible"
                    print(
                        f"{n['name'] or n['node_id']:<18} role={n['role']:<8} "
                        f"country={cc}({lock_s:<6}) dns={vis_s:<7} order={int(n.get('dns_sort_order') or 100):<4} "
                        f"status={state:<8} domain={n['base_domain']}"
                    )
    return 0


def cmd_node_configure(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        local_nid = db.get_meta("local_node_id", "")
        target = (args.node or "local").strip()
        try:
            node = db.configure_node(
                target,
                name=args.name,
                country_code=args.country,
                country_locked=args.lock_country,
                role=args.role,
                dns_hidden=args.dns_hidden,
                is_cdn=args.is_cdn,
                dns_sort_order=args.sort_order,
                dns_description=args.description,
            )
        except (KeyError, ValueError) as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1

        if local_nid and str(node["node_id"]) == local_nid:
            _sync_local_node_to_state_env(args, node)

        if not args.no_sync:
            _push_to_peers_best_effort(db, args)

        if getattr(args, "json", False):
            print(json.dumps(node, ensure_ascii=False, indent=2))
        else:
            print(
                f"[OK] Node configured: name={node['name']} id={node['node_id']} "
                f"country={node.get('country_code') or '-'} (locked={node.get('country_locked')}) "
                f"role={node['role']} dns_hidden={node.get('dns_hidden')} order={node.get('dns_sort_order')}"
            )
    return 0


def cmd_ext_dns_list(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        entries = db.list_external_dns(include_deleted=args.all)
        allow_auto = db.get_dns_allow_auto()
        if getattr(args, "json", False):
            print(json.dumps(entries, ensure_ascii=False, indent=2))
        else:
            print(f"Auto-select option in client: {'ENABLED' if allow_auto else 'DISABLED'}")
            if not entries:
                print("(no external DNS servers configured)")
            else:
                for idx, e in enumerate(entries, 1):
                    st = "deleted" if e["deleted"] else ("enabled" if e["enabled"] else "disabled")
                    cdn_tag = " [CDN]" if int(e.get("is_cdn") or 0) else ""
                    cc_tag = f"[{e['country_code']}] " if e.get("country_code") else ""
                    print(
                        f"  {idx}) {cc_tag}{e['name']}{cdn_tag} (id={e['dns_id']}, order={e['sort_order']}, {st})\n"
                        f"     DoH: {e['doh_url']}"
                        + (f" | DoT: {e['dot_url']}" if e.get("dot_url") else "")
                        + (f" | IP: {e['ip']}" if e.get("ip") else "")
                        + (f"\n     Описание: {e['description']}" if e.get("description") else "")
                    )
    return 0


def cmd_ext_dns_add(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        try:
            entry = db.upsert_external_dns(
                dns_id=args.dns_id or None,
                name=args.name,
                doh_url=args.doh_url,
                description=args.description,
                country_code=args.country,
                dot_url=args.dot_url,
                ip=args.ip,
                ipv6=args.ipv6,
                is_cdn=args.is_cdn,
                enabled=args.enabled,
                sort_order=args.sort_order,
            )
        except ValueError as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1

        if not args.no_sync:
            _push_to_peers_best_effort(db, args)

        if getattr(args, "json", False):
            print(json.dumps(entry, ensure_ascii=False, indent=2))
        else:
            print(
                f"[OK] External DNS added: id={entry['dns_id']} name={entry['name']} "
                f"doh={entry['doh_url']} order={entry['sort_order']}"
            )
    return 0


def cmd_ext_dns_update(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        try:
            entry = db.update_external_dns(
                args.dns_id,
                name=args.name,
                description=args.description,
                country_code=args.country,
                doh_url=args.doh_url,
                dot_url=args.dot_url,
                ip=args.ip,
                ipv6=args.ipv6,
                is_cdn=args.is_cdn,
                enabled=args.enabled,
                sort_order=args.sort_order,
            )
        except ValueError as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1

        if not entry:
            print(f"[ERR] External DNS not found: {args.dns_id}", file=sys.stderr)
            return 1

        if not args.no_sync:
            _push_to_peers_best_effort(db, args)

        if getattr(args, "json", False):
            print(json.dumps(entry, ensure_ascii=False, indent=2))
        else:
            print(f"[OK] External DNS updated: id={entry['dns_id']} name={entry['name']}")
    return 0


def cmd_ext_dns_delete(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        deleted = db.delete_external_dns(args.dns_id)
        if not deleted:
            print(f"[ERR] External DNS not found: {args.dns_id}", file=sys.stderr)
            return 1
        if not args.no_sync:
            _push_to_peers_best_effort(db, args)
        if getattr(args, "json", False):
            print(json.dumps({"dns_id": args.dns_id, "deleted": True}, ensure_ascii=False, indent=2))
        else:
            print(f"[OK] External DNS deleted: id={args.dns_id}")
    return 0


def cmd_dns_set_auto(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    allow = bool(int(args.allow))
    with MeshDB(db_path) as db:
        row = db.set_dns_allow_auto(allow)
        if not args.no_sync:
            _push_to_peers_best_effort(db, args)
        if getattr(args, "json", False):
            print(json.dumps({"dns_allow_auto": allow, "setting": row}, ensure_ascii=False, indent=2))
        else:
            print(f"[OK] Client 'Auto' DNS option set to: {'enabled' if allow else 'disabled'}")
    return 0


def cmd_sync_now(args: argparse.Namespace) -> int:
    db_path = _resolve_db_path(args)
    with MeshDB(db_path) as db:
        local_node_id = args.node_id or db.get_meta("local_node_id", "")
        secret = _resolve_secret(args, db)
        if not secret:
            print("[ERR] MESH_SECRET (or --secret) is required for sync-now.", file=sys.stderr)
            return 2
        engine = MeshSyncEngine(
            db,
            local_node_id,
            secret,
            api_port=_resolve_port(args, db),
            xui_db_path=_resolve_xui_db(args),
        )
        reconcile_wireguard_peers(db, local_node_id)
        results = engine.sync_all_peers()
        synced_users = engine.sync_xui()
        if getattr(args, "json", False):
            print(
                json.dumps(
                    {"peers": results, "active_xui_users": synced_users},
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            ok_cnt = sum(1 for v in results.values() if v)
            print(
                f"[OK] Sync complete: {ok_cnt}/{len(results)} peer(s) reachable; "
                f"{synced_users} active user(s) synced to 3x-ui."
            )
    return 0


def cmd_wg_tunnel_cli(args: argparse.Namespace) -> int:
    """Manage local multi-engine Bypass (`Opera` / `WG` / `WARP` / `Cluster Peer` / `Custom Proxy`) and reconcile DNS/Xray."""
    from scripts.py_helpers.warp_manager import (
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

    db_path = _resolve_db_path(args)
    sdir = _resolve_state_dir(args) or db_path.parent
    with MeshDB(db_path) as db:
        nid = db.get_meta("local_node_id", "")
        ln = db.get_node(nid) if nid else None
        role = str((ln or {}).get("role") or "exit")
        node_cc = str((ln or {}).get("country_code") or "")
        own_ips = {
            s
            for s in (
                str((ln or {}).get("public_ip") or "").strip(),
                str((ln or {}).get("public_ipv6") or "").strip(),
            )
            if s
        }
        cmd = args.command
        try:
            if cmd == "wg-status":
                cur_st = get_local_wg_state(sdir, role=role, node_country=node_cc)
                if cur_st["mode"] != "off":
                    st, _ = check_wg_tunnel_health(
                        sdir,
                        role=role,
                        node_country=node_cc,
                        db=db,
                        local_node_id=nid,
                        explicit_manual_check=True,
                    )
                else:
                    st = cur_st
            elif cmd == "wg-list-opera":
                disc = discover_opera_servers(
                    sdir,
                    region=getattr(args, "region", ""),
                    role=role,
                    node_country=node_cc,
                )
                if getattr(args, "json", False):
                    print(json.dumps(disc, ensure_ascii=False, indent=2))
                else:
                    print(
                        f"[OK] Opera servers ({disc['region']}, active_ip={disc['current_exit_ip'] or '-'}, "
                        f"pinned={disc['current_override'] or 'auto'}):"
                    )
                    for srv in disc["servers"]:
                        p_str = f"{srv['ping_ms']} ms" if srv["ping_ms"] is not None else "offline"
                        flags = []
                        if srv["is_pinned"]:
                            flags.append("PINNED")
                        if srv["is_active_exit"]:
                            flags.append("ACTIVE")
                        fl_txt = f" [{', '.join(flags)}]" if flags else ""
                        print(f"  - {srv['address']:21s} ({srv['host']}) -> {p_str}{fl_txt}")
                return 0
            elif cmd == "wg-enable-opera":
                st = enable_opera_tunnel(
                    sdir,
                    region=getattr(args, "region", ""),
                    server_override=getattr(args, "server", ""),
                    role=role,
                    node_country=node_cc,
                )
            elif cmd == "wg-enable-warp":
                st = enable_warp_tunnel(
                    sdir,
                    license_key=getattr(args, "license", ""),
                    role=role,
                    node_country=node_cc,
                )
            elif cmd == "wg-set-custom":
                conf_file = Path(args.conf_file)
                if not conf_file.is_file():
                    print(f"[ERR] Файл не найден: {conf_file}", file=sys.stderr)
                    return 1
                st = enable_custom_wg_tunnel(
                    sdir,
                    conf_file.read_text(encoding="utf-8"),
                    role=role,
                    node_country=node_cc,
                    own_ips=own_ips,
                )
            elif cmd == "wg-set-proxy":
                st = enable_custom_proxy_tunnel(
                    sdir,
                    str(getattr(args, "url", "") or ""),
                    role=role,
                    node_country=node_cc,
                    own_ips=own_ips,
                )
            elif cmd == "wg-set-peer":
                peer_query = str(getattr(args, "peer", "") or "").strip()
                peer = None
                for cand in db.list_nodes(include_deleted=False):
                    if cand["node_id"] != nid and (cand["node_id"] == peer_query or cand["name"] == peer_query):
                        peer = cand
                        break
                if not peer:
                    print(f"[ERR] Соседняя нода не найдена: {peer_query}", file=sys.stderr)
                    return 1
                if str(peer.get("role") or "exit") == "ru_relay":
                    print("[ERR] Транзитный РФ-релей нельзя использовать как выход Байпаса.", file=sys.stderr)
                    return 1
                if str(peer.get("wg_mode") or "off") == "mesh_peer":
                    print(f"[ERR] На ноде '{peer.get('name')}' уже включён каскад на другую ноду (петля!).", file=sys.stderr)
                    return 1
                target_ip = str(peer.get("mesh_ip") or peer.get("public_ip") or "").strip()
                if not target_ip:
                    print("[ERR] У выбранной ноды не задан IP в кластере wg-mesh0.", file=sys.stderr)
                    return 1
                st = enable_mesh_peer_tunnel(
                    sdir,
                    peer_node_id=str(peer["node_id"]),
                    peer_name=str(peer.get("name") or peer["node_id"]),
                    peer_target_ip=target_ip,
                    peer_public_ip=str(peer.get("public_ip") or target_ip),
                    peer_country=str(peer.get("country_code") or ""),
                    role=role,
                    node_country=node_cc,
                )
            elif cmd == "wg-set-failover":
                st = set_bypass_failover_policy(
                    sdir,
                    str(getattr(args, "policy", "cluster_then_direct")),
                    role=role,
                    node_country=node_cc,
                )
            elif cmd == "wg-disable":
                st = disable_wg_tunnel(sdir, role=role, node_country=node_cc)
            else:
                return 2
        except Exception as exc:
            print(f"[ERR] {exc}", file=sys.stderr)
            return 1

        if nid:
            db.update_node_wg_telemetry(
                nid,
                wg_mode=st["mode"],
                wg_status=st["status"],
                wg_exit_ip=st["exit_ip"],
                wg_exit_country=st["exit_country"],
            )
        if cmd != "wg-status":
            reconcile_local_dns_routing(db, sdir, local_node_id=nid)
            if not getattr(args, "no_sync", False):
                _best_effort_post_write_sync(args, db)

        if getattr(args, "json", False):
            print(json.dumps(st, ensure_ascii=False, indent=2))
        else:
            extra_lbl = ""
            if st["mode"] == "opera_auto":
                ov_txt = f" server={st.get('opera_server_override') or 'auto'}"
                extra_lbl = f" opera_region={st.get('opera_region')}{ov_txt}"
            elif st["mode"] == "custom_proxy":
                extra_lbl = f" proxy={st.get('masked_proxy_url') or '-'}"
            elif st["mode"] == "mesh_peer":
                extra_lbl = f" peer={st.get('peer_name') or '-'}"
            if st["status"] == "failover_peer" and st.get("failover_peer_name"):
                extra_lbl += f" failover_peer={st['failover_peer_name']}"
            print(
                f"[OK] Bypass: mode={st['mode']} status={st['status']}{extra_lbl} "
                f"exit_ip={st['exit_ip'] or '-'} ({st['exit_country'] or '-'}) "
                f"failover={st.get('failover_policy')} endpoint={st['endpoint'] or '-'}"
            )
            if st.get("last_error"):
                print(f"     Note: {st['last_error']}")
    return 0


def cmd_dns_rules_cli(args: argparse.Namespace) -> int:
    """List or switch 3-way DNS rule group modes on this node and reconcile AdGuard + SNIProxy + Xray."""
    from scripts.py_helpers.warp_manager import (
        _is_linux_root_runtime,
        check_wg_tunnel_health,
        enable_opera_tunnel,
        get_local_wg_state,
        reconcile_local_dns_routing,
    )

    db_path = _resolve_db_path(args)
    sdir = _resolve_state_dir(args) or db_path.parent
    with MeshDB(db_path) as db:
        db.ensure_default_dns_rules(state_dir=sdir)
        nid = db.get_meta("local_node_id", "") or "local"

        def _heal_wg_if_needed() -> None:
            if not _is_linux_root_runtime():
                return
            node = db.get_node(nid) if nid else None
            role = str((node or {}).get("role") or "exit")
            node_cc = str((node or {}).get("country_code") or "")
            if role == "ru_relay":
                return
            local_modes = db.get_node_dns_modes(nid)
            if not any(v == "wg" for v in local_modes.values()):
                return
            cur_wg = get_local_wg_state(sdir, role=role, node_country=node_cc)
            if cur_wg["mode"] == "off":
                st_new = enable_opera_tunnel(sdir, region="", role=role, node_country=node_cc)
            elif cur_wg["status"] not in ("active", "failover_peer"):
                st_new, _ = check_wg_tunnel_health(
                    sdir,
                    role=role,
                    node_country=node_cc,
                    db=db,
                    local_node_id=nid,
                )
            else:
                return
            if nid and db.get_node(nid):
                db.update_node_wg_telemetry(
                    nid,
                    wg_mode=str(st_new.get("mode") or "off"),
                    wg_status=str(st_new.get("status") or "off"),
                    wg_exit_ip=str(st_new.get("exit_ip") or ""),
                    wg_exit_country=str(st_new.get("exit_country") or ""),
                )

        if args.command == "dns-reconcile":
            _heal_wg_if_needed()
            res = reconcile_local_dns_routing(db, sdir, local_node_id=nid)
            if getattr(args, "json", False):
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                wg_st = get_local_wg_state(sdir)
                print(
                    f"[OK] Маршруты DNS применены: adguard={res['adguard_apply']} "
                    f"proxy={res['proxy_domains_count']} wg={res['wg_domains_count']} "
                    f"(WG статус: {wg_st['status']}, IP: {wg_st['exit_ip'] or '-'})"
                )
            return 0

        if args.command == "dns-rules-set-mode":
            try:
                db.set_node_dns_modes(nid, {args.group: args.mode})
            except Exception as exc:
                print(f"[ERR] {exc}", file=sys.stderr)
                return 1
            _heal_wg_if_needed()
            reconcile_local_dns_routing(db, sdir, local_node_id=nid)
            if not getattr(args, "no_sync", False):
                _best_effort_post_write_sync(args, db)
            print(f"[OK] Группа '{args.group}' на этом сервере переведена в режим '{args.mode}'.")
            return 0

        groups = db.list_dns_rule_groups(include_deleted=False)
        modes = db.get_node_dns_modes(nid)
        if getattr(args, "json", False):
            out = [{**g, "local_mode": modes.get(g["group_id"], g["default_mode"])} for g in groups]
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(f"{'GROUP_ID':<20} {'MODE':<8} {'DOMAINS':<8} NAME")
            print("-" * 74)
            for g in groups:
                gid = g["group_id"]
                m = modes.get(gid, g["default_mode"])
                act_cnt = len(g["domains"]) - len(g["disabled_domains"])
                print(f"{gid:<20} {m:<8} {act_cnt:<8} {g['name']}")
    return 0


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default=argparse.SUPPRESS, help="Path to mesh.db SQLite file")
    parser.add_argument(
        "--state-dir", default=argparse.SUPPRESS, help="State directory containing mesh.db"
    )
    parser.add_argument(
        "--secret", default=argparse.SUPPRESS, help="Shared MESH_SECRET for HMAC auth"
    )
    parser.add_argument(
        "--port", type=int, default=argparse.SUPPRESS, help="Mesh HTTP API port (default 22777)"
    )
    parser.add_argument("--xui-db", default=argparse.SUPPRESS, help="Path to local 3x-ui x-ui.db")
    parser.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="Output machine-readable JSON"
    )


def _add_init_node_args(p_init: argparse.ArgumentParser) -> None:
    p_init.add_argument("--node-id", default="", help="Explicit node ID (default: auto UUID)")
    p_init.add_argument("--name", default="node", help="Human-readable node name")
    p_init.add_argument("--role", choices=("auto", "ru_relay", "exit"), default="auto")
    p_init.add_argument("--public-ip", default="")
    p_init.add_argument("--public-ipv6", default="")
    p_init.add_argument("--country", default="")
    p_init.add_argument("--mesh-ip", default="")
    p_init.add_argument("--base-domain", default="")
    p_init.add_argument("--dns-domain", default="")
    p_init.add_argument("--xhttp-path", default="")
    p_init.add_argument("--ws-path", default="")
    p_init.add_argument("--vless-pub-key", default="")
    p_init.add_argument("--awg-port", type=int, default=0)
    p_init.add_argument("--wg-pubkey", default="")
    p_init.add_argument("--wg-port", type=int, default=51829)
    p_init.add_argument("--ip-spki-pin", default="", help="22-char base64url SPKI pin for bare-IP port 8445")
    p_init.add_argument("--custom-dot-port", type=int, default=0, help="Custom DoT/DoQ port")
    p_init.add_argument("--dns-capable", type=int, choices=(0, 1), default=None)
    p_init.add_argument("--country-locked", type=int, choices=(0, 1), default=None)
    p_init.add_argument("--dns-hidden", type=int, choices=(0, 1), default=None)
    p_init.add_argument("--is-cdn", type=int, choices=(0, 1), default=None)
    p_init.add_argument("--sort-order", type=int, default=None)
    p_init.add_argument("--description", default=None)
    p_init.add_argument("--admin-path", default="", help="Secret Web Admin URL slug for 1-click cluster SSO")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    _add_common_args(common)

    parser = argparse.ArgumentParser(
        prog="combain_mesh.py",
        description="Combain-Mesh decentralized P2P control plane CLI",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # init-node & upsert-local-node alias
    p_init = sub.add_parser("init-node", parents=[common], help="Initialize or update local mesh node")
    _add_init_node_args(p_init)

    p_upsert = sub.add_parser("upsert-local-node", parents=[common], help="Alias for init-node")
    _add_init_node_args(p_upsert)

    # join-peer
    p_join = sub.add_parser("join-peer", parents=[common], help="Register a peer node and sync")
    p_join.add_argument("--peer-node-id", default="", help="Known peer node_id (optional)")
    p_join.add_argument("--peer-url", default="", help="Peer URL (e.g. http://10.77.0.2:22777)")
    p_join.add_argument("--mesh-ip", default="", help="Peer WireGuard mesh IP")
    p_join.add_argument("--name", default="")
    p_join.add_argument("--role", choices=("ru_relay", "exit"), default="exit")
    p_join.add_argument("--public-ip", default="")
    p_join.add_argument("--base-domain", default="")
    p_join.add_argument("--dns-domain", default="")
    p_join.add_argument("--xhttp-path", default="")
    p_join.add_argument("--ws-path", default="")
    p_join.add_argument("--vless-pub-key", default="")
    p_join.add_argument("--awg-port", type=int, default=0)
    p_join.add_argument("--wg-pubkey", default="")
    p_join.add_argument("--wg-port", type=int, default=51829)
    p_join.add_argument("--ip-spki-pin", default="")
    p_join.add_argument("--custom-dot-port", type=int, default=0)
    p_join.add_argument("--no-sync", action="store_true", help="Do not sync immediately")

    # invite-create
    p_inv_c = sub.add_parser(
        "invite-create", parents=[common], help="Generate 1-line combain-join:// invite token"
    )
    p_inv_c.add_argument("--subnet-prefix", default="10.99.0.", help="Mesh subnet prefix")
    p_inv_c.add_argument("--assign-mesh-ip", default="", help="Explicit mesh IP to assign (default: auto)")

    # invite-parse
    p_inv_p = sub.add_parser("invite-parse", parents=[common], help="Decode combain-join:// invite token to JSON")
    p_inv_p.add_argument("--token", required=True)

    # node-set-role
    p_role = sub.add_parser(
        "node-set-role", parents=[common], help="Change any cluster node role (exit <-> ru_relay)"
    )
    p_role.add_argument("--node", required=True, help="Node ID or node name")
    p_role.add_argument("--role", choices=("ru_relay", "exit"), required=True)
    p_role.add_argument("--no-sync", action="store_true")

    # cascade-target
    sub.add_parser("cascade-target", parents=[common], help="Show active healthy exit node for RU relay cascade")

    # cluster-update
    sub.add_parser("cluster-update", parents=[common], help="Trigger HMAC-signed stack update on all online peers")

    # daemon
    p_daemon = sub.add_parser("daemon", parents=[common], help="Run P2P sync & HTTP API daemon")
    p_daemon.add_argument("--node-id", default="", help="Override local_node_id")
    p_daemon.add_argument("--bind", default="127.0.0.1", help="Primary HTTP bind host")
    p_daemon.add_argument("--mesh-bind", default="", help="Optional WireGuard mesh IP bind host")
    p_daemon.add_argument(
        "--sync-interval", type=float, default=DEFAULT_SYNC_INTERVAL_SEC, help="Sync period (sec)"
    )
    p_daemon.add_argument(
        "--offline-threshold",
        type=float,
        default=DEFAULT_OFFLINE_THRESHOLD_SEC,
        help="Mark peer offline after N unreachable seconds",
    )

    # user-add
    p_uadd = sub.add_parser("user-add", parents=[common], help="Create a Combain user and access card")
    p_uadd.add_argument("--username", required=True)
    p_uadd.add_argument("--password", "--code", dest="password", default="", help="Custom password/code (>=8 chars)")
    p_uadd.add_argument("--max-devices", type=int, default=3)
    p_uadd.add_argument("--days", type=int, default=0, help="Validity in days (0 = unlimited)")
    p_uadd.add_argument("--note", default="")
    p_uadd.add_argument("--uuid", default="")
    p_uadd.add_argument("--sub-token", default="")
    p_uadd.add_argument("--no-sync", action="store_true")

    # user-rotate
    p_urot = sub.add_parser(
        "user-rotate", parents=[common], help="Re-issue access code + sub_token and reset bound devices"
    )
    p_urot.add_argument("--username", required=True)
    p_urot.add_argument("--password", "--code", dest="password", default="")
    p_urot.add_argument("--rotate-uuid", action="store_true", help="Also rotate VLESS UUID")
    p_urot.add_argument("--no-sync", action="store_true")

    # user-delete-device
    p_uddev = sub.add_parser("user-delete-device", parents=[common], help="Remove a single bound device by HWID")
    p_uddev.add_argument("--username", required=True)
    p_uddev.add_argument("--hwid", required=True)
    p_uddev.add_argument("--no-sync", action="store_true")

    # user-list
    p_ulist = sub.add_parser("user-list", parents=[common], help="List VPN users")
    p_ulist.add_argument("--all", action="store_true", help="Include deleted users")

    # user-disable
    p_udis = sub.add_parser("user-disable", parents=[common], help="Disable a VPN user")
    p_udis.add_argument("--username", required=True)
    p_udis.add_argument("--no-sync", action="store_true")

    # user-enable
    p_uen = sub.add_parser("user-enable", parents=[common], help="Enable a VPN user")
    p_uen.add_argument("--username", required=True)
    p_uen.add_argument("--no-sync", action="store_true")

    # user-extend
    p_uext = sub.add_parser("user-extend", parents=[common], help="Extend user expiration")
    p_uext.add_argument("--username", required=True)
    p_uext.add_argument("--days", type=int, required=True)
    p_uext.add_argument("--no-sync", action="store_true")

    # user-reset-devices
    p_urst = sub.add_parser("user-reset-devices", parents=[common], help="Reset bound HWIDs")
    p_urst.add_argument("--username", required=True)
    p_urst.add_argument("--no-sync", action="store_true")

    # node-list
    p_nlist = sub.add_parser("node-list", parents=[common], help="List mesh nodes")
    p_nlist.add_argument("--all", action="store_true", help="Include deleted nodes")

    # node-configure
    p_ncfg = sub.add_parser(
        "node-configure",
        parents=[common],
        help="Configure node country (with GeoIP lock), role, DNS visibility, CDN flag, and sort order",
    )
    p_ncfg.add_argument("--node", default="local", help="Node ID, node name, or 'local'")
    p_ncfg.add_argument("--name", default=None)
    p_ncfg.add_argument("--country", default=None, help="2-letter ISO country code (e.g. US, DE, NL)")
    p_ncfg.add_argument("--lock-country", type=int, choices=(0, 1), default=None)
    p_ncfg.add_argument("--role", choices=("ru_relay", "exit"), default=None)
    p_ncfg.add_argument("--dns-hidden", type=int, choices=(0, 1), default=None)
    p_ncfg.add_argument("--is-cdn", type=int, choices=(0, 1), default=None)
    p_ncfg.add_argument("--sort-order", type=int, default=None)
    p_ncfg.add_argument("--description", default=None)
    p_ncfg.add_argument("--no-sync", action="store_true")

    # ext-dns-list
    p_edlist = sub.add_parser("ext-dns-list", parents=[common], help="List external/third-party DNS servers")
    p_edlist.add_argument("--all", action="store_true", help="Include deleted entries")

    # ext-dns-add
    p_edadd = sub.add_parser("ext-dns-add", parents=[common], help="Add an external DNS server (DoH/DoT/IP)")
    p_edadd.add_argument("--dns-id", default="")
    p_edadd.add_argument("--name", default="")
    p_edadd.add_argument("--doh-url", "--doh", dest="doh_url", required=True)
    p_edadd.add_argument("--description", default="")
    p_edadd.add_argument("--country", default="")
    p_edadd.add_argument("--dot-url", "--dot", dest="dot_url", default="")
    p_edadd.add_argument("--ip", default="")
    p_edadd.add_argument("--ipv6", default="")
    p_edadd.add_argument("--is-cdn", type=int, choices=(0, 1), default=0)
    p_edadd.add_argument("--enabled", type=int, choices=(0, 1), default=1)
    p_edadd.add_argument("--sort-order", type=int, default=100)
    p_edadd.add_argument("--no-sync", action="store_true")

    # ext-dns-update
    p_edupd = sub.add_parser("ext-dns-update", parents=[common], help="Update an existing external DNS entry")
    p_edupd.add_argument("--dns-id", "--id", dest="dns_id", required=True)
    p_edupd.add_argument("--name", default=None)
    p_edupd.add_argument("--doh-url", "--doh", dest="doh_url", default=None)
    p_edupd.add_argument("--description", default=None)
    p_edupd.add_argument("--country", default=None)
    p_edupd.add_argument("--dot-url", "--dot", dest="dot_url", default=None)
    p_edupd.add_argument("--ip", default=None)
    p_edupd.add_argument("--ipv6", default=None)
    p_edupd.add_argument("--is-cdn", type=int, choices=(0, 1), default=None)
    p_edupd.add_argument("--enabled", type=int, choices=(0, 1), default=None)
    p_edupd.add_argument("--sort-order", type=int, default=None)
    p_edupd.add_argument("--no-sync", action="store_true")

    # ext-dns-delete
    p_eddel = sub.add_parser("ext-dns-delete", parents=[common], help="Tombstone an external DNS entry")
    p_eddel.add_argument("--dns-id", "--id", dest="dns_id", required=True)
    p_eddel.add_argument("--no-sync", action="store_true")

    # dns-set-auto
    p_dauto = sub.add_parser(
        "dns-set-auto",
        parents=[common],
        help="Enable/disable optional 'Auto' pseudo-DNS option in client apps",
    )
    p_dauto.add_argument("--allow", type=int, choices=(0, 1), required=True)
    p_dauto.add_argument("--no-sync", action="store_true")

    # sync-now
    p_sync = sub.add_parser("sync-now", parents=[common], help="Trigger immediate P2P sync")
    p_sync.add_argument("--node-id", default="")

    # Multi-engine Bypass (Opera / WG / WARP / Cluster Peer / Custom Proxy) & 3-mode DNS rules CLI
    sub.add_parser("wg-status", parents=[common], help="Show local Bypass status and run healthcheck")

    p_wglo = sub.add_parser("wg-list-opera", parents=[common], help="List Opera Regional Proxy servers sorted by ping")
    p_wglo.add_argument("--region", default="", help="Opera region: AM, EU, AS, or empty for recommended")

    p_wgeo = sub.add_parser("wg-enable-opera", parents=[common], help="Enable 1-click Opera Regional Proxy (AM/EU/AS)")
    p_wgeo.add_argument("--region", default="", help="Opera region: AM (Americas/US), EU (Europe), AS (Asia), or empty for auto")
    p_wgeo.add_argument("--server", default="", help="Optional manual server IP:port override (or 'auto' for fastest)")
    p_wgeo.add_argument("--no-sync", action="store_true")

    p_wgew = sub.add_parser("wg-enable-warp", parents=[common], help="Enable 1-click Cloudflare WARP bypass")
    p_wgew.add_argument("--license", default="", help="Optional WARP+ license key")
    p_wgew.add_argument("--no-sync", action="store_true")

    p_wgc = sub.add_parser("wg-set-custom", parents=[common], help="Activate custom WireGuard .conf in netns")
    p_wgc.add_argument("--conf-file", required=True, help="Path to WireGuard .conf file")
    p_wgc.add_argument("--no-sync", action="store_true")

    p_wgprx = sub.add_parser("wg-set-proxy", parents=[common], help="Activate custom SOCKS5 or HTTP CONNECT proxy")
    p_wgprx.add_argument("--url", required=True, help="Proxy URL (socks5://user:pass@ip:port or http://ip:port)")
    p_wgprx.add_argument("--no-sync", action="store_true")

    p_wgpeer = sub.add_parser("wg-set-peer", parents=[common], help="Route Bypass groups via a foreign cluster exit peer")
    p_wgpeer.add_argument("--peer", required=True, help="Peer node_id or name")
    p_wgpeer.add_argument("--no-sync", action="store_true")

    p_wgfb = sub.add_parser("wg-set-failover", parents=[common], help="Set automatic failover policy")
    p_wgfb.add_argument("--policy", choices=("cluster_then_direct", "direct_only"), required=True)
    p_wgfb.add_argument("--no-sync", action="store_true")

    p_wgd = sub.add_parser("wg-disable", parents=[common], help="Disable local Bypass engine")
    p_wgd.add_argument("--no-sync", action="store_true")

    sub.add_parser("dns-rules-list", parents=[common], help="List Smart DNS rule groups and local 3-way modes")
    p_drm = sub.add_parser("dns-rules-set-mode", parents=[common], help="Set local 3-way mode for a DNS rule group")
    p_drm.add_argument("--group", required=True, help="Group ID (e.g. google_gemini, openai)")
    p_drm.add_argument("--mode", choices=("direct", "proxy", "wg"), required=True)
    p_drm.add_argument("--no-sync", action="store_true")

    sub.add_parser("dns-reconcile", parents=[common], help="Compile and hot-apply DNS rules to AdGuard + SNIProxy + Xray")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    cmd = args.command
    if cmd in ("init-node", "upsert-local-node"):
        return cmd_init_node(args)
    if cmd in (
        "wg-status",
        "wg-list-opera",
        "wg-enable-opera",
        "wg-enable-warp",
        "wg-set-custom",
        "wg-set-proxy",
        "wg-set-peer",
        "wg-set-failover",
        "wg-disable",
    ):
        return cmd_wg_tunnel_cli(args)
    if cmd in ("dns-rules-list", "dns-rules-set-mode", "dns-reconcile"):
        return cmd_dns_rules_cli(args)
    if cmd == "join-peer":
        return cmd_join_peer(args)
    if cmd == "invite-create":
        return cmd_invite_create(args)
    if cmd == "invite-parse":
        return cmd_invite_parse(args)
    if cmd == "node-set-role":
        return cmd_node_set_role(args)
    if cmd == "node-configure":
        return cmd_node_configure(args)
    if cmd == "ext-dns-list":
        return cmd_ext_dns_list(args)
    if cmd == "ext-dns-add":
        return cmd_ext_dns_add(args)
    if cmd == "ext-dns-update":
        return cmd_ext_dns_update(args)
    if cmd == "ext-dns-delete":
        return cmd_ext_dns_delete(args)
    if cmd == "dns-set-auto":
        return cmd_dns_set_auto(args)
    if cmd == "cascade-target":
        return cmd_cascade_target(args)
    if cmd == "cluster-update":
        return cmd_cluster_update(args)
    if cmd == "daemon":
        return cmd_daemon(args)
    if cmd == "user-add":
        return cmd_user_add(args)
    if cmd == "user-rotate":
        return cmd_user_rotate(args)
    if cmd == "user-delete-device":
        return cmd_user_delete_device(args)
    if cmd == "user-list":
        return cmd_user_list(args)
    if cmd == "user-disable":
        return cmd_user_set_enabled(args, enabled=False)
    if cmd == "user-enable":
        return cmd_user_set_enabled(args, enabled=True)
    if cmd == "user-extend":
        return cmd_user_extend(args)
    if cmd == "user-reset-devices":
        return cmd_user_reset_devices(args)
    if cmd == "node-list":
        return cmd_node_list(args)
    if cmd == "sync-now":
        return cmd_sync_now(args)
    parser.error(f"Unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
