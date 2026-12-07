#!/usr/bin/env bash
# ==============================================================================
# Модуль 04: SNI Proxy — Главный TLS-мультиплексор на порту 443/tcp
# ------------------------------------------------------------------------------
# Назначение:
#   - Генерация /etc/sniproxy.conf на базе templates/sniproxy.conf.tpl
#   - Создание нативного systemd-юнита /etc/systemd/system/sniproxy.service (-f)
#   - Маршрутизация SNI:
#       * DNS_DOMAIN -> 127.0.0.1:${NGINX_INTERNAL_PP_PORT} proxy_protocol (Nginx vhost dns_agh.conf -> AdGuard 8444)
#       * BASE_DOMAIN и *.BASE_DOMAIN -> 127.0.0.1:${NGINX_INTERNAL_PP_PORT} proxy_protocol
#       * Детерминированный псевдо-SNI (c-<16hex>.net) -> 127.0.0.1:${NGINX_IP_AUTH_PP_PORT} proxy_protocol (вход по IP без утечки SAN)
#       * whitelist_sni.list (для VLESS-Reality) -> 127.0.0.1:${XRAY_REALITY_INTERNAL_PORT}
#       * geo_domains.list + кастомные + Google/MS -> *:443 (или ${EXIT_MESH_IP}:443 в каскаде ru_relay)
#   - Инвариант: запрет глобального шаблона `.* *:443` и глобального `fallback`!
# ==============================================================================

_sniproxy_escape_regex() {
    printf '%s' "$1" | sed 's/\./\\./g'
}

# Вычисляет синтетический псевдо-SNI по каноническому IPv4/IPv6 (бит-в-бит как Combain.Shared.Crypto.SynthSni.FromIp)
_sniproxy_compute_synth_sni() {
    local raw_ip="${1:-}"
    [[ -z "$raw_ip" ]] && return 0
    python3 - "$raw_ip" <<'PYEOF' 2>/dev/null || true
import hashlib, ipaddress, sys
raw = sys.argv[1].strip().strip("[]").strip()
if not raw:
    sys.exit(0)
try:
    canon = ipaddress.ip_address(raw).compressed.lower()
except ValueError:
    canon = raw.lower()
h16 = hashlib.sha256(f"combain-sni-v1:{canon}".encode("utf-8")).hexdigest()[:16]
print(f"c-{h16}.net")
PYEOF
}

# Возвращает валидный target (<mesh_ip>:443 или [<mesh_ipv6>]:443) активной exit-ноды для каскада ru_relay
_sniproxy_resolve_ru_cascade_upstream() {
    local role="${MESH_ROLE:-exit}"
    local cascade_json="${STATE_DIR}/mesh_cascade_target.json"
    [[ ! -f "$cascade_json" ]] && return 0

    python3 - "$cascade_json" "$role" <<'PYEOF' 2>/dev/null || true
import ipaddress, json, sys
from pathlib import Path

path = Path(sys.argv[1])
env_role = sys.argv[2].strip().lower()
data = json.loads(path.read_text(encoding="utf-8"))
local_role = str(data.get("local_role") or env_role).strip().lower()
if local_role != "ru_relay" and env_role != "ru_relay":
    sys.exit(0)

exit_obj = data.get("cascade_exit")
if not isinstance(exit_obj, dict):
    sys.exit(0)
raw_mip = str(exit_obj.get("mesh_ip") or "").strip()
if not raw_mip or "://" in raw_mip:
    sys.exit(0)
# Strip CIDR suffix if any
raw_mip = raw_mip.split("/")[0].strip().strip("[]")
ip_obj = ipaddress.ip_address(raw_mip)
if ip_obj.version == 6:
    print(f"[{ip_obj.compressed}]:443")
else:
    print(f"{ip_obj.compressed}:443")
PYEOF
}

# Рендерит файл конфигурации sniproxy с заданным режимом proxy_protocol ("1" или "0")
_sniproxy_render_file() {
    local out_file="$1"
    local use_pp="$2"
    local base_regex="$3"
    local dns_regex="$4"
    local whitelist_rules="$5"
    local geo_rules="$6"
    local ipv6_listener_block="$7"
    shift 7
    local -a synth_snis=("$@")

    local nginx_target_port ip_auth_target_port pp_suffix=""
    if [[ "$use_pp" == "1" ]]; then
        nginx_target_port="${NGINX_INTERNAL_PP_PORT:-8446}"
        ip_auth_target_port="${NGINX_IP_AUTH_PP_PORT:-8447}"
        pp_suffix=" proxy_protocol"
    else
        nginx_target_port="${NGINX_INTERNAL_HTTPS_PORT:-8443}"
        ip_auth_target_port="${NGINX_IP_AUTH_PORT:-8445}"
        pp_suffix=""
    fi

    local dns_rules=""
    if [[ -n "${DNS_DOMAIN:-}" && "${DNS_DOMAIN}" != "${BASE_DOMAIN:-}" ]]; then
        dns_rules="    ^${dns_regex}\$ 127.0.0.1:${nginx_target_port}${pp_suffix}"
    else
        dns_rules="    # Single-domain режим: /dns-query проксируется через Nginx"
    fi

    local synth_rules="" s_dom s_esc
    for s_dom in "${synth_snis[@]}"; do
        [[ -z "$s_dom" ]] && continue
        s_esc="$(_sniproxy_escape_regex "$s_dom")"
        synth_rules+="    ^${s_esc}\$ 127.0.0.1:${ip_auth_target_port}${pp_suffix}"$'\n'
    done
    if [[ -z "$synth_rules" ]]; then
        synth_rules="    # SERVER_IP еще не определен (синтетический псевдо-SNI пропущен)"
    fi

    local warp_rules="${SNIPROXY_WARP_RULES:-    # Направления в режиме «Байпас WG» на этой ноде не активны}"

    python3 - "${PROJECT_ROOT}/templates/sniproxy.conf.tpl" "$out_file" \
        "$base_regex" "$nginx_target_port" "$nginx_target_port" "$pp_suffix" \
        "$dns_rules" "$synth_rules" "$whitelist_rules" "$warp_rules" "$geo_rules" "$ipv6_listener_block" <<'PYEOF'
import sys
from pathlib import Path

(
    tpl_path,
    out_path,
    base_rx,
    nginx_port,
    base_target_port,
    pp_suffix,
    dns_rules,
    synth_rules,
    wl_rules,
    warp_rules,
    geo_rules,
    ipv6_block,
) = sys.argv[1:]

content = Path(tpl_path).read_text(encoding="utf-8")
content = (
    content.replace("${BASE_DOMAIN_REGEX}", base_rx)
    .replace("${NGINX_TARGET_PORT}", nginx_port)
    .replace("${BASE_DOMAIN_TARGET_PORT}", base_target_port)
    .replace("${SNIPROXY_PP_SUFFIX}", pp_suffix)
    .replace("${DNS_DOMAIN_RULES}", dns_rules.rstrip())
    .replace("${SYNTH_IP_AUTH_RULES}", synth_rules.rstrip())
    .replace("${WHITELIST_SNI_RULES}", wl_rules.rstrip())
    .replace("${WARP_DOMAIN_RULES}", warp_rules.rstrip())
    .replace("${GEO_DOMAIN_RULES}", geo_rules.rstrip())
    .replace("${IPV6_LISTENER_BLOCK}", ipv6_block.rstrip())
)
Path(out_path).write_text(content, encoding="utf-8")
PYEOF
}

_sniproxy_install_systemd_unit() {
    local bin_path
    bin_path="$(command -v sniproxy || echo '/usr/sbin/sniproxy')"

    cat > /etc/systemd/system/sniproxy.service <<EOF
[Unit]
Description=SNI Proxy TLS Multiplexer (Server-Combain)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${bin_path} -c /etc/sniproxy.conf -f
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    systemctl unmask sniproxy >/dev/null 2>&1 || true
    systemctl daemon-reload
}

mod_sniproxy_setup() {
    log_step "Модуль 04: Конфигурирование и запуск SNI Proxy на 443/tcp"
    state_load_silent
    _sniproxy_install_systemd_unit
    mod_sniproxy_sync_domains
}

mod_sniproxy_sync_domains() {
    state_ensure_runtime_defaults
    log_info "Генерация /etc/sniproxy.conf из пресетов и шаблона..."

    if [[ ! -f /etc/systemd/system/sniproxy.service ]]; then
        _sniproxy_install_systemd_unit
    fi

    local custom_file="${STATE_DIR}/custom_geo_domains.list"
    local excluded_file="${STATE_DIR}/excluded_geo_domains.list"
    touch "$custom_file" "$excluded_file"

    local base_regex dns_regex
    base_regex="$(_sniproxy_escape_regex "${BASE_DOMAIN}")"
    dns_regex="$(_sniproxy_escape_regex "${DNS_DOMAIN}")"

    # На 443/tcp sniproxy маршрутизирует BASE_DOMAIN напрямую в Nginx (чистый HTTPS 443/tcp: XHTTP + WS + заглушка).
    # Внешние порты VLESS-TLS / Reality по умолчанию отключены (0) ради максимальной маскировки.
    local reality_port="${XRAY_DIRECT_REALITY_PORT:-0}"
    local whitelist_rules=""

    if [[ "$reality_port" != "0" && -n "${REALITY_SNI:-}" && "${REALITY_SNI}" != "${BASE_DOMAIN:-}" ]]; then
        local r_esc
        r_esc="$(_sniproxy_escape_regex "${REALITY_SNI}")"
        whitelist_rules="    .*${r_esc}\$ 127.0.0.1:${reality_port}"
    else
        whitelist_rules="    # Режим максимальной маскировки: снаружи открыт только 443/tcp (Nginx + Direct-XHTTP/WS)"
    fi

    # Определяем целевой апстрим для GEO_DOMAIN_RULES (*:443 на exit-ноде или <EXIT_MESH_IP>:443 в каскаде ru_relay)
    local geo_upstream="*:443"
    local cascade_target=""
    cascade_target="$(_sniproxy_resolve_ru_cascade_upstream)"
    if [[ -n "$cascade_target" ]]; then
        geo_upstream="$cascade_target"
        log_info "Каскад RU-Relay -> Exit активен: домены Smart DNS направляются через wg-mesh0 на ${geo_upstream}."
    elif [[ "${MESH_ROLE:-exit}" == "ru_relay" ]]; then
        log_warn "Роль ноды ru_relay, но активная exit-нода в ${STATE_DIR}/mesh_cascade_target.json не найдена (оставлен *:443)."
    fi

    # Правила обхода геоблокировок: компилируем 3-позиционные режимы (direct / proxy / wg) из mesh.db,
    # либо из базового пресета при первичной установке до инициализации mesh.db (строго без широких .*google\.com$ хвостов!)
    local geo_rules=""
    local warp_rules="    # Направления в режиме «Байпас WG» на этой ноде не активны"
    local mesh_db_file="${STATE_DIR}/mesh.db"
    [[ -f "$mesh_db_file" ]] || mesh_db_file="${STATE_DIR}/mesh/mesh.db"

    if [[ -f "$mesh_db_file" ]]; then
        local compiled_json=""
        compiled_json="$(python3 - "${PROJECT_ROOT}" "${STATE_DIR}" "$mesh_db_file" "${MESH_ROLE:-exit}" <<'PYEOF' 2>/dev/null || true
import json, sys
from pathlib import Path
proj_root, state_dir, db_file, role = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
sys.path.insert(0, str(proj_root))
from scripts.mesh.mesh_db import MeshDB
from scripts.py_helpers.warp_manager import (
    _write_secret_file,
    build_sni_bridge_config,
    get_local_wg_state,
    render_sniproxy_warp_conf,
    resolve_wg_upstream_target,
)
with MeshDB(db_file) as db:
    db.ensure_default_dns_rules(state_dir=state_dir)
    nid = db.get_meta("local_node_id", "")
    node = db.get_node(nid) if nid else None
    node_cc = str((node or {}).get("country_code") or "")
    wg_st = get_local_wg_state(state_dir, role=role, node_country=node_cc)
    wg_act = wg_st["mode"] != "off" and wg_st["status"] in ("active", "failover_peer")
    comp = db.compile_effective_node_routing(nid, wg_tunnel_active=wg_act)
    cfg_wg_doms = comp["wg_domains"] if wg_act else db.compile_effective_node_routing(nid, wg_tunnel_active=True)["wg_domains"]
    warp_dir = state_dir / "warp"
    warp_dir.mkdir(parents=True, exist_ok=True)
    wg_target = resolve_wg_upstream_target(state_dir, wg_st)
    bridge_cfg = build_sni_bridge_config(state_dir, wg_local=wg_st, allowed_domains=cfg_wg_doms)
    _write_secret_file(warp_dir / "sni_bridge.json", json.dumps(bridge_cfg, indent=2, ensure_ascii=False) + "\n")
    use_warp_sni = wg_st["status"] == "active" and wg_st["mode"] in ("warp_auto", "custom_wg")
    (warp_dir / "sniproxy-warp.conf").write_text(render_sniproxy_warp_conf(comp["wg_domains"] if use_warp_sni else []), encoding="utf-8")
    print(json.dumps({"wg": comp["wg_domains"], "proxy": comp["proxy_domains"], "wg_target": wg_target}))
PYEOF
)"
        if [[ -n "$compiled_json" ]]; then
            local wg_doms_txt="" proxy_doms_txt="" wg_target_addr="10.200.99.2:14443"
            wg_doms_txt="$(python3 -c 'import json,sys; print("\n".join(json.loads(sys.argv[1]).get("wg",[])))' "$compiled_json" 2>/dev/null || true)"
            proxy_doms_txt="$(python3 -c 'import json,sys; print("\n".join(json.loads(sys.argv[1]).get("proxy",[])))' "$compiled_json" 2>/dev/null || true)"
            wg_target_addr="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("wg_target","10.200.99.2:14443"))' "$compiled_json" 2>/dev/null || echo '10.200.99.2:14443')"
            if [[ -n "$wg_doms_txt" ]]; then
                warp_rules=""
                while IFS= read -r w_dom; do
                    [[ -z "$w_dom" ]] && continue
                    local w_esc
                    w_esc="$(_sniproxy_escape_regex "$w_dom")"
                    warp_rules+="    ^${w_esc}\$ ${wg_target_addr}"$'\n'
                    warp_rules+="    .*\\.${w_esc}\$ ${wg_target_addr}"$'\n'
                done <<< "$wg_doms_txt"
            fi
            if [[ -n "$proxy_doms_txt" ]]; then
                while IFS= read -r g_dom; do
                    [[ -z "$g_dom" ]] && continue
                    local g_esc
                    g_esc="$(_sniproxy_escape_regex "$g_dom")"
                    geo_rules+="    ^${g_esc}\$ ${geo_upstream}"$'\n'
                    geo_rules+="    .*\\.${g_esc}\$ ${geo_upstream}"$'\n'
                done <<< "$proxy_doms_txt"
            fi
        fi
    fi

    if [[ -z "$geo_rules" && ! -f "$mesh_db_file" ]]; then
        local effective_domains
        effective_domains="$(python3 "${PROJECT_ROOT}/scripts/py_helpers/agh_config_manager.py" list-effective \
            --preset "${PROJECT_ROOT}/config/presets/geo_domains.list" \
            --custom "$custom_file" \
            --excluded "$excluded_file")"

        while IFS= read -r g_dom; do
            [[ -z "$g_dom" ]] && continue
            local g_esc
            g_esc="$(_sniproxy_escape_regex "$g_dom")"
            geo_rules+="    ^${g_esc}\$ ${geo_upstream}"$'\n'
            geo_rules+="    .*\\.${g_esc}\$ ${geo_upstream}"$'\n'
        done <<< "$effective_domains"
    fi
    if [[ -z "$geo_rules" ]]; then
        geo_rules="    # Направления в режиме «Прокси-адрес» пусты"
    fi
    SNIPROXY_WARP_RULES="$warp_rules"

    # Проверяем наличие внешнего IPv6 и при наличии включаем dual-stack слушатель [::]:443
    local srv_ipv4="${SERVER_IP:-}"
    if [[ -z "$srv_ipv4" ]] && declare -f detect_server_ip >/dev/null 2>&1; then
        srv_ipv4="$(detect_server_ip 2>/dev/null || true)"
        [[ -n "$srv_ipv4" ]] && state_set "SERVER_IP" "$srv_ipv4"
    fi
    local srv_ipv6="${SERVER_IPV6:-}"
    if [[ -z "$srv_ipv6" ]] && declare -f detect_server_ipv6 >/dev/null 2>&1; then
        srv_ipv6="$(detect_server_ipv6 || true)"
        [[ -n "$srv_ipv6" ]] && state_set "SERVER_IPV6" "$srv_ipv6"
    fi
    local ipv6_listener_block=""
    if [[ -n "$srv_ipv6" ]]; then
        # Привязываем конкретный глобальный IPv6 (не wildcard [::]:443), чтобы избежать конфликта
        # "bind [::]:443 failed: Address already in use" с 0.0.0.0:443 при net.ipv6.bindv6only=0
        ipv6_listener_block=$'\n'"listener [${srv_ipv6}]:443 {"$'\n'"    proto tls"$'\n'"    table combain_sni"$'\n'"}"
        # Разрешаем 443/tcp и ICMPv6 в ip6tables (без сброса существующих правил)
        if command -v ip6tables >/dev/null 2>&1; then
            ip6tables -C INPUT -p ipv6-icmp -j ACCEPT 2>/dev/null || ip6tables -I INPUT 1 -p ipv6-icmp -j ACCEPT 2>/dev/null || true
            ip6tables -C INPUT -p tcp --dport 443 -j ACCEPT 2>/dev/null || ip6tables -I INPUT 1 -p tcp --dport 443 -j ACCEPT 2>/dev/null || true
        fi
    else
        ipv6_listener_block=$'\n'"# IPv6 не обнаружен на этом сервере (только 0.0.0.0:443)"
    fi

    # Вычисляем детерминированные псевдо-SNI c-<16hex>.net для IPv4 и (при наличии) IPv6
    local -a synth_snis=()
    local s_v4="" s_v6=""
    [[ -n "$srv_ipv4" ]] && s_v4="$(_sniproxy_compute_synth_sni "$srv_ipv4")"
    [[ -n "$srv_ipv6" ]] && s_v6="$(_sniproxy_compute_synth_sni "$srv_ipv6")"
    [[ -n "$s_v4" ]] && synth_snis+=("$s_v4")
    [[ -n "$s_v6" && "$s_v6" != "$s_v4" ]] && synth_snis+=("$s_v6")

    # Рендерим с proxy_protocol и проверяем синтаксис sniproxy -c ... -t (с авто-откатом для старых сборок)
    local cand_pp="/etc/sniproxy.conf.pp_cand"
    local cand_plain="/etc/sniproxy.conf.plain_cand"
    local sniproxy_bin=""
    sniproxy_bin="$(command -v sniproxy 2>/dev/null || true)"

    _sniproxy_render_file "$cand_pp" "1" "$base_regex" "$dns_regex" "$whitelist_rules" "$geo_rules" "$ipv6_listener_block" "${synth_snis[@]}"

    local use_pp_final="1"
    if [[ -n "$sniproxy_bin" && -x "$sniproxy_bin" ]]; then
        if "$sniproxy_bin" -h 2>&1 | grep -q -- '-t'; then
            if ! "$sniproxy_bin" -c "$cand_pp" -t >/dev/null 2>&1; then
                _sniproxy_render_file "$cand_plain" "0" "$base_regex" "$dns_regex" "$whitelist_rules" "$geo_rules" "$ipv6_listener_block" "${synth_snis[@]}"
                if "$sniproxy_bin" -c "$cand_plain" -t >/dev/null 2>&1; then
                    use_pp_final="0"
                    log_warn "Сборка sniproxy не поддерживает proxy_protocol — применен безопасный откат на порты ${NGINX_INTERNAL_HTTPS_PORT:-8443}/${NGINX_IP_AUTH_PORT:-8445}."
                fi
            fi
        elif ! grep -qa 'proxy_protocol' "$sniproxy_bin" 2>/dev/null; then
            _sniproxy_render_file "$cand_plain" "0" "$base_regex" "$dns_regex" "$whitelist_rules" "$geo_rules" "$ipv6_listener_block" "${synth_snis[@]}"
            use_pp_final="0"
            log_warn "Бинарник sniproxy собран без поддержки proxy_protocol — применен безопасный откат на порты ${NGINX_INTERNAL_HTTPS_PORT:-8443}/${NGINX_IP_AUTH_PORT:-8445}."
        fi
    fi

    if [[ "$use_pp_final" == "1" ]]; then
        mv -f "$cand_pp" /etc/sniproxy.conf
        rm -f "$cand_plain"
        state_set "SNIPROXY_PP_ACTIVE" "1"
    else
        mv -f "$cand_plain" /etc/sniproxy.conf
        rm -f "$cand_pp"
        state_set "SNIPROXY_PP_ACTIVE" "0"
    fi
    chmod 644 /etc/sniproxy.conf

    log_info "Применение конфигурации службы sniproxy..."
    systemctl enable sniproxy >/dev/null 2>&1 || true
    if systemctl is-active --quiet sniproxy 2>/dev/null; then
        systemctl reload sniproxy 2>/dev/null || systemctl restart sniproxy
    else
        killall sniproxy 2>/dev/null || true
        systemctl restart sniproxy
    fi
    if systemctl is-active --quiet combain-sniproxy-warp.service 2>/dev/null; then
        systemctl reload combain-sniproxy-warp.service 2>/dev/null || systemctl restart combain-sniproxy-warp.service || true
    fi
    sleep 1

    if ss -tulnp | grep -qE ':443\s'; then
        log_ok "SNI Proxy успешно запущен и слушает порт 443/tcp."
    else
        log_warn "Не удалось подтвердить прослушивание порта 443/tcp! Последние логи sniproxy:"
        journalctl -u sniproxy -n 15 --no-pager || true
    fi
}
