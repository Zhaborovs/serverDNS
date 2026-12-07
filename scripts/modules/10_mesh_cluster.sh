#!/usr/bin/env bash
# ==============================================================================
# Модуль 10: Кластер Combain-Mesh (P2P-сеть, WireGuard wg-mesh0, пользователи)
# ------------------------------------------------------------------------------
# Назначение:
#   - Инициализация ноды кластера Combain-Mesh (роль exit или ru_relay)
#   - Настройка приватной P2P-сети WireGuard (wg-mesh0, 10.99.0.0/24)
#   - Изолированные правила фаервола в цепочке COMBAIN-PROTECT
#   - Установка и запуск systemd-сервиса combain-mesh.service
#   - Подключение соседних нод (join-peer) и синхронизация состояния (sync-now)
#   - Управление пользователями и персональными подписками (/u/, /u-json/, bootstrap)
#   - Генерация шаблона каскада RU-Relay -> Exit поверх wg-mesh0
# ==============================================================================

MESH_IFACE="wg-mesh0"
MESH_WG_CONF="/etc/wireguard/${MESH_IFACE}.conf"
MESH_SERVICE_PATH="/etc/systemd/system/combain-mesh.service"

_mesh_py_bin() {
    echo "${PROJECT_ROOT}/scripts/mesh/combain_mesh.py"
}

_mesh_require_cli() {
    local py_bin
    py_bin="$(_mesh_py_bin)"
    if [[ ! -f "$py_bin" ]]; then
        log_err "Не найден скрипт Combain-Mesh: ${py_bin}"
        return 1
    fi
    return 0
}

_mesh_ensure_dirs() {
    mkdir -p "${STATE_DIR}/mesh" /etc/wireguard
    chmod 700 "${STATE_DIR}/mesh"
}

# Применение правил фаервола строго внутри изолированной цепочки COMBAIN-PROTECT
_mesh_apply_firewall() {
    state_load_silent
    local chain="COMBAIN-PROTECT"
    local wg_port="${MESH_WG_PORT:-51829}"
    local api_port="${MESH_API_PORT:-22777}"

    # Убеждаемся, что цепочка COMBAIN-PROTECT существует и подключена к INPUT
    iptables -N "$chain" 2>/dev/null || true
    if ! iptables -C INPUT -j "$chain" 2>/dev/null; then
        iptables -I INPUT 1 -j "$chain"
    fi
    if ! iptables -C "$chain" -j RETURN 2>/dev/null; then
        iptables -A "$chain" -j RETURN
    fi

    # Вставляем правила в начало цепочки COMBAIN-PROTECT (до -j RETURN) в обратном порядке,
    # чтобы ACCEPT для lo и wg-mesh0 всегда срабатывали раньше DROP для остальных интерфейсов.
    if ! iptables -C "$chain" -p tcp --dport "$api_port" -j DROP 2>/dev/null; then
        iptables -I "$chain" 1 -p tcp --dport "$api_port" -j DROP
    fi
    if ! iptables -C "$chain" -i "$MESH_IFACE" -p tcp --dport "$api_port" -j ACCEPT 2>/dev/null; then
        iptables -I "$chain" 1 -i "$MESH_IFACE" -p tcp --dport "$api_port" -j ACCEPT
    fi
    if ! iptables -C "$chain" -i lo -p tcp --dport "$api_port" -j ACCEPT 2>/dev/null; then
        iptables -I "$chain" 1 -i lo -p tcp --dport "$api_port" -j ACCEPT
    fi
    if ! iptables -C "$chain" -p udp --dport "$wg_port" -j ACCEPT 2>/dev/null; then
        iptables -I "$chain" 1 -p udp --dport "$wg_port" -j ACCEPT
    fi

    if command -v netfilter-persistent &>/dev/null; then
        netfilter-persistent save >/dev/null 2>&1 || true
    fi
    log_ok "Правила фаервола Combain-Mesh применены в ${chain} (${wg_port}/udp открыт, ${api_port}/tcp только на lo и ${MESH_IFACE})."
}

# Установка wireguard-tools при необходимости и генерация ключей wg-mesh0
_mesh_setup_wireguard() {
    state_load_silent
    _mesh_ensure_dirs

    if ! command -v wg &>/dev/null || ! command -v wg-quick &>/dev/null; then
        log_info "Установка wireguard-tools для приватной сети ${MESH_IFACE}..."
        if command -v apt-get &>/dev/null; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools
        else
            log_err "Установите пакет wireguard-tools вручную (команда wg не найдена)."
            return 1
        fi
    fi

    local priv_file="${STATE_DIR}/mesh/wg_private.key"
    local pub_file="${STATE_DIR}/mesh/wg_public.key"

    if [[ ! -f "$priv_file" ]]; then
        umask 077
        wg genkey > "$priv_file"
        chmod 600 "$priv_file"
    fi
    wg pubkey < "$priv_file" > "$pub_file"
    chmod 644 "$pub_file"

    local priv_key
    priv_key="$(tr -d '\r\n' < "$priv_file")"
    local wg_ip="${MESH_WG_IP:-10.99.0.1}"
    local wg_port="${MESH_WG_PORT:-51829}"

    # Сохраняем существующие секции [Peer], если конфиг уже был создан ранее
    local existing_peers=""
    if [[ -f "$MESH_WG_CONF" ]]; then
        existing_peers="$(awk '/^\[Peer\]/{flag=1} flag{print}' "$MESH_WG_CONF" || true)"
    fi

    umask 077
    cat > "$MESH_WG_CONF" <<EOF
[Interface]
Address = ${wg_ip}/24
ListenPort = ${wg_port}
PrivateKey = ${priv_key}
SaveConfig = false
EOF
    if [[ -n "$existing_peers" ]]; then
        printf '\n%s\n' "$existing_peers" >> "$MESH_WG_CONF"
    fi
    chmod 600 "$MESH_WG_CONF"

    if systemctl is-active --quiet "wg-quick@${MESH_IFACE}" 2>/dev/null; then
        wg-quick down "$MESH_IFACE" >/dev/null 2>&1 || true
    fi
    systemctl enable --now "wg-quick@${MESH_IFACE}" >/dev/null 2>&1 || wg-quick up "$MESH_IFACE"
    log_ok "Интерфейс ${MESH_IFACE} поднят (${wg_ip}/24, порт ${wg_port}/udp)."
}

# Идемпотентное добавление WireGuard-пира в wg-mesh0.conf и применение на лету
_mesh_wg_add_peer() {
    local p_wg_pub="$1"
    local p_mesh_ip="$2"
    local p_endpoint="$3"
    [[ -z "$p_wg_pub" || -z "$p_mesh_ip" || -z "$p_endpoint" ]] && return 0

    if [[ -f "$MESH_WG_CONF" ]] && ! grep -qF "$p_wg_pub" "$MESH_WG_CONF"; then
        cat >> "$MESH_WG_CONF" <<EOF

[Peer]
PublicKey = ${p_wg_pub}
Endpoint = ${p_endpoint}
AllowedIPs = ${p_mesh_ip}/32
PersistentKeepalive = 25
EOF
    fi
    wg set "$MESH_IFACE" peer "$p_wg_pub" allowed-ips "${p_mesh_ip}/32" endpoint "$p_endpoint" persistent-keepalive 25 2>/dev/null || {
        wg-quick down "$MESH_IFACE" >/dev/null 2>&1 || true
        wg-quick up "$MESH_IFACE" >/dev/null 2>&1 || true
    }
}

# Установка и запуск systemd-сервиса combain-mesh.service + перезагрузка Nginx
_mesh_install_systemd() {
    state_ensure_runtime_defaults
    local tpl="${PROJECT_ROOT}/templates/combain-mesh.service.tpl"
    if [[ ! -f "$tpl" ]]; then
        log_err "Шаблон systemd не найден: ${tpl}"
        return 1
    fi

    export PROJECT_ROOT STATE_DIR
    export MESH_API_PORT="${MESH_API_PORT:-22777}"
    envsubst '${PROJECT_ROOT} ${STATE_DIR} ${MESH_API_PORT}' < "$tpl" > "$MESH_SERVICE_PATH"
    chmod 644 "$MESH_SERVICE_PATH"

    systemctl daemon-reload
    systemctl enable combain-mesh.service >/dev/null 2>&1 || true
    systemctl restart combain-mesh.service
    log_ok "Сервис combain-mesh.service установлен и активен (порт 127.0.0.1:${MESH_API_PORT})."

    # Обновляем конфигурацию Nginx и автоматически поднимаем combain-nginx, если он был остановлен
    if declare -f mod_ssl_nginx_ensure_running >/dev/null 2>&1 && [[ -n "${BASE_DOMAIN:-}" ]]; then
        mod_ssl_nginx_ensure_running || true
    elif declare -f _render_nginx_conf >/dev/null 2>&1 && [[ -n "${BASE_DOMAIN:-}" ]]; then
        _render_nginx_conf
        if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^combain-nginx$'; then
            docker exec combain-nginx nginx -s reload >/dev/null 2>&1 || docker restart combain-nginx >/dev/null 2>&1 || true
            log_ok "Nginx перезагружен с маршрутами API и Веб-админки пользователей."
        fi
    fi
}

# Формирует дополнительные флаги возможностей ноды (--ip-spki-pin, --custom-dot-port, --country-locked, --dns-hidden) с проверкой поддержки в CLI
_mesh_build_node_extra_args() {
    local py_bin="$1"
    _MESH_EXTRA_ARGS=()
    local help_txt=""
    help_txt="$(python3 "$py_bin" init-node --help 2>&1 || true)"

    if [[ -n "${IP_AUTH_SPKI_PIN:-}" ]] && grep -q -- '--ip-spki-pin' <<< "$help_txt"; then
        _MESH_EXTRA_ARGS+=("--ip-spki-pin=${IP_AUTH_SPKI_PIN}")
    fi
    if [[ -n "${AGH_CUSTOM_DOT_PORT:-}" && "${AGH_CUSTOM_DOT_PORT}" =~ ^[0-9]+$ ]] && grep -q -- '--custom-dot-port' <<< "$help_txt"; then
        _MESH_EXTRA_ARGS+=(--custom-dot-port "${AGH_CUSTOM_DOT_PORT}")
    fi
    if [[ "${SERVER_COUNTRY_LOCKED:-0}" == "1" ]] && grep -q -- '--country-locked' <<< "$help_txt"; then
        _MESH_EXTRA_ARGS+=(--country-locked 1)
    fi
    if [[ "${DNS_NODE_HIDDEN:-}" =~ ^[01]$ ]] && grep -q -- '--dns-hidden' <<< "$help_txt"; then
        _MESH_EXTRA_ARGS+=(--dns-hidden "${DNS_NODE_HIDDEN}")
    fi
    if [[ -n "${USERS_ADMIN_PATH:-}" ]] && grep -q -- '--admin-path' <<< "$help_txt"; then
        _MESH_EXTRA_ARGS+=(--admin-path "${USERS_ADMIN_PATH}")
    fi
}

# Автоматический неинтерактивный подъем локальной БД пользователей и API на одиночном сервере (и при comb update)
mod_mesh_ensure_standalone_ready() {
    state_ensure_runtime_defaults
    _mesh_require_cli || return 1
    _mesh_ensure_dirs

    if declare -f _ensure_ip_auth_cert >/dev/null 2>&1; then
        _ensure_ip_auth_cert
    fi

    [[ -z "${MESH_SECRET:-}" ]]    && state_set "MESH_SECRET" "$(gen_random_str 32)"
    [[ -z "${MESH_API_PORT:-}" ]]  && state_set "MESH_API_PORT" "22777"
    [[ -z "${MESH_WG_PORT:-}" ]]   && state_set "MESH_WG_PORT" "51829"
    [[ -z "${MESH_WG_SUBNET:-}" ]] && state_set "MESH_WG_SUBNET" "10.99.0.0/24"

    local node_name="${MESH_NODE_NAME:-}"
    if [[ -z "$node_name" ]]; then
        node_name="$(hostname -s 2>/dev/null || echo 'node-1')"
        state_set "MESH_NODE_NAME" "$node_name"
    fi

    local pub_ip="${SERVER_IP:-}"
    if [[ -z "$pub_ip" ]] && declare -f detect_server_ip >/dev/null 2>&1; then
        pub_ip="$(detect_server_ip 2>/dev/null || true)"
        [[ -n "$pub_ip" ]] && state_set "SERVER_IP" "$pub_ip"
    fi

    # Закрываем внутренний порт API 22777 снаружи (доступен только на lo и wg-mesh0)
    _mesh_apply_firewall

    # Передаем mesh_ip только если приватный интерфейс wg-mesh0 реально поднят в ядре,
    # иначе оставляем пустым, чтобы демон слушал строго 127.0.0.1:22777 без ошибки bind
    local effective_mesh_ip=""
    if [[ "${MESH_ENABLED:-0}" == "1" ]] && ip link show "$MESH_IFACE" >/dev/null 2>&1; then
        effective_mesh_ip="${MESH_WG_IP:-10.99.0.1}"
    fi

    local role_arg="${MESH_ROLE:-}"
    if [[ "${SERVER_COUNTRY_LOCKED:-0}" == "1" && -n "$role_arg" ]]; then
        # Уважаем жёстко зафиксированную админом роль и локацию
        :
    elif [[ "${MESH_ENABLED:-0}" != "1" ]]; then
        # На одиночном сервере без объединения в кластер роль по умолчанию exit (исключает ложный ru_relay
        # на зарубежных VPS российских хостеров, чьи RIPE-подсети числятся в базе GeoIP как RU)
        role_arg="${role_arg:-exit}"
    elif [[ -z "$role_arg" ]]; then
        if [[ "${SERVER_COUNTRY:-}" == "RU" ]]; then
            role_arg="ru_relay"
        elif [[ -n "${SERVER_COUNTRY:-}" ]]; then
            role_arg="exit"
        else
            role_arg="auto"
        fi
    fi

    local py_bin wg_pub=""
    py_bin="$(_mesh_py_bin)"
    [[ -f "${STATE_DIR}/mesh/wg_public.key" ]] && wg_pub="$(tr -d ' \n\r' < "${STATE_DIR}/mesh/wg_public.key")"

    local init_args=(
        init-node
        --state-dir "${STATE_DIR}"
        --name "${node_name}"
        --role "${role_arg}"
        --public-ip "${pub_ip}"
        --mesh-ip "${effective_mesh_ip}"
        --wg-port "${MESH_WG_PORT:-51829}"
    )
    [[ -n "$wg_pub" ]] && init_args+=(--wg-pubkey "$wg_pub")
    [[ -n "${SERVER_IPV6:-}" ]] && init_args+=(--public-ipv6 "${SERVER_IPV6}")
    [[ -n "${SERVER_COUNTRY:-}" ]] && init_args+=(--country "${SERVER_COUNTRY}")
    [[ -n "${BASE_DOMAIN:-}" ]] && init_args+=(--base-domain "${BASE_DOMAIN}")
    [[ -n "${DNS_DOMAIN:-}" ]]  && init_args+=(--dns-domain "${DNS_DOMAIN}")
    [[ -n "${XHTTP_YA_PATH:-}" ]] && init_args+=(--xhttp-path "${XHTTP_YA_PATH}")
    [[ -n "${WS_YA_PATH:-}" ]]    && init_args+=(--ws-path "${WS_YA_PATH}")
    [[ -n "${REALITY_PUBLIC_KEY:-}" ]] && init_args+=(--vless-pub-key "${REALITY_PUBLIC_KEY}")
    [[ -n "${AWG_PORT:-}" && "${AWG_PORT}" =~ ^[0-9]+$ ]] && init_args+=(--awg-port "${AWG_PORT}")

    _mesh_build_node_extra_args "$py_bin"
    [[ "${#_MESH_EXTRA_ARGS[@]}" -gt 0 ]] && init_args+=("${_MESH_EXTRA_ARGS[@]}")

    local init_json resolved_role
    init_json="$(MESH_SECRET="${MESH_SECRET}" MESH_API_PORT="${MESH_API_PORT:-22777}" python3 "$py_bin" "${init_args[@]}" --json)"
    resolved_role="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('role','exit'))" "$init_json" 2>/dev/null || echo "exit")"
    state_set "MESH_ROLE" "$resolved_role"

    _mesh_install_systemd

    # На чистом сервере без единого пользователя автоматически создаем стартовый профиль owner
    local users_cnt="0"
    users_cnt="$(python3 - "$py_bin" "${STATE_DIR}" <<'PYEOF' 2>/dev/null || echo "0"
import json, subprocess, sys
res = subprocess.run([sys.executable, sys.argv[1], "user-list", "--state-dir", sys.argv[2], "--json"], capture_output=True, text=True)
if res.returncode == 0 and res.stdout.strip():
    data = json.loads(res.stdout)
    print(len(data) if isinstance(data, list) else 0)
else:
    print(0)
PYEOF
)"
    if [[ "$users_cnt" == "0" ]]; then
        local card_out=""
        card_out="$(MESH_SECRET="${MESH_SECRET}" python3 "$py_bin" user-add \
            --state-dir "${STATE_DIR}" \
            --username "owner" \
            --max-devices 5 \
            --days 0 \
            --note "Владелец сервера (автопрофиль)" 2>/dev/null || true)"
        if [[ -n "$card_out" ]]; then
            umask 077
            printf '%s\n' "$card_out" > "${STATE_DIR}/owner_access_card.txt"
            chmod 600 "${STATE_DIR}/owner_access_card.txt"
            log_ok "Создан стартовый профиль пользователя 'owner' (карточка сохранена в ${STATE_DIR}/owner_access_card.txt)."
        fi
    fi

    if [[ "${MESH_ENABLED:-0}" == "1" ]]; then
        MESH_SECRET="${MESH_SECRET}" python3 "$py_bin" sync-now --state-dir "${STATE_DIR}" >/dev/null 2>&1 || true
    fi
}

# Вывод карточки текущей ноды для быстрого подключения на других серверах
mod_mesh_show_node_card() {
    state_load_silent
    local pub_file="${STATE_DIR}/mesh/wg_public.key"
    local wg_pub="не сгенерирован"
    [[ -f "$pub_file" ]] && wg_pub="$(tr -d '\r\n' < "$pub_file")"

    echo ""
    echo -e "${CYAN}====================================================================${NC}"
    echo -e "${BOLD}   Карточка этой ноды Combain-Mesh (для команды Join Peer)${NC}"
    echo -e "${CYAN}====================================================================${NC}"
    echo -e " Имя ноды       : ${GREEN}${MESH_NODE_NAME:-не задано}${NC}"
    echo -e " Роль ноды      : ${GREEN}${MESH_ROLE:-exit}${NC}"
    echo -e " Публичный IP   : ${GREEN}${SERVER_IP:-$(detect_server_ip 2>/dev/null || echo 'не определен')}${NC}"
    echo -e " Домен          : ${GREEN}${BASE_DOMAIN:-не задан}${NC}"
    echo -e " Mesh IP (WG)   : ${GREEN}${MESH_WG_IP:-10.99.0.1}${NC}"
    echo -e " WG Порт (UDP)  : ${GREEN}${MESH_WG_PORT:-51829}${NC}"
    echo -e " WG Public Key  : ${YELLOW}${wg_pub}${NC}"
    echo -e " API Порт (TCP) : ${GREEN}${MESH_API_PORT:-22777}${NC}"
    echo -e " MESH_SECRET    : ${YELLOW}${MESH_SECRET:-не задан}${NC}"
    echo -e "${CYAN}====================================================================${NC}"
}

# 1. Инициализация текущей ноды (интерактивно или через переменные окружения)
mod_mesh_init_node() {
    log_step "Инициализация ноды Combain-Mesh"
    state_load_silent
    _mesh_require_cli || return 1
    _mesh_ensure_dirs

    local default_name
    default_name="${MESH_NODE_NAME:-$(hostname -s 2>/dev/null || echo 'node-1')}"
    local in_role in_name in_ip in_wg_port in_api_port in_secret

    if [[ -t 0 && "${MESH_NONINTERACTIVE:-0}" != "1" ]]; then
        echo ""
        echo "Выберите роль этой ноды в кластере:"
        echo "  0) auto     — определить автоматически по стране IP (RU -> ru_relay, иначе -> exit)"
        echo "  1) exit     — зарубежный выходной сервер (DE / NL / FI и др.)"
        echo "  2) ru_relay — российский ретранслятор (входная точка в РФ -> каскад на exit)"
        read -rp "Роль ноды [0-2, по умолч. 0 (auto)]: " in_role
        case "${in_role:-0}" in
            1|exit)     in_role="exit" ;;
            2|ru_relay) in_role="ru_relay" ;;
            *)          in_role="auto" ;;
        esac

        read -rp "Имя ноды в кластере [${default_name}]: " in_name
        in_name="${in_name:-$default_name}"

        local suggested_ip="${MESH_WG_IP:-10.99.0.1}"
        [[ "$in_role" == "ru_relay" && "$suggested_ip" == "10.99.0.1" ]] && suggested_ip="10.99.0.10"
        read -rp "Внутренний IP в подсети ${MESH_WG_SUBNET:-10.99.0.0/24} [${suggested_ip}]: " in_ip
        in_ip="${in_ip:-$suggested_ip}"

        read -rp "UDP-порт WireGuard wg-mesh0 [${MESH_WG_PORT:-51829}]: " in_wg_port
        in_wg_port="${in_wg_port:-${MESH_WG_PORT:-51829}}"

        read -rp "Порт HTTP API Combain-Mesh [${MESH_API_PORT:-22777}]: " in_api_port
        in_api_port="${in_api_port:-${MESH_API_PORT:-22777}}"

        if [[ -n "${MESH_SECRET:-}" ]]; then
            read -rp "MESH_SECRET (Enter = оставить текущий, или вставьте общий ключ кластера): " in_secret
            in_secret="${in_secret:-$MESH_SECRET}"
        else
            read -rp "MESH_SECRET (Enter = сгенерировать новый для первой ноды, или вставьте с другой ноды): " in_secret
            in_secret="${in_secret:-$(gen_random_str 32)}"
        fi
    else
        in_role="${MESH_ROLE:-exit}"
        in_name="${MESH_NODE_NAME:-$default_name}"
        in_ip="${MESH_WG_IP:-10.99.0.1}"
        in_wg_port="${MESH_WG_PORT:-51829}"
        in_api_port="${MESH_API_PORT:-22777}"
        in_secret="${MESH_SECRET:-$(gen_random_str 32)}"
    fi

    state_set "MESH_ENABLED" "1"
    state_set "MESH_ROLE" "$in_role"
    state_set "MESH_NODE_NAME" "$in_name"
    state_set "MESH_WG_SUBNET" "${MESH_WG_SUBNET:-10.99.0.0/24}"
    state_set "MESH_WG_IP" "$in_ip"
    state_set "MESH_WG_PORT" "$in_wg_port"
    state_set "MESH_API_PORT" "$in_api_port"
    state_set "MESH_SECRET" "$in_secret"

    local pub_ip="${SERVER_IP:-$(detect_server_ip 2>/dev/null || true)}"
    [[ -n "$pub_ip" && -z "${SERVER_IP:-}" ]] && state_set "SERVER_IP" "$pub_ip"

    _mesh_setup_wireguard
    _mesh_apply_firewall

    local py_bin wg_pub=""
    py_bin="$(_mesh_py_bin)"
    [[ -f "${STATE_DIR}/mesh/wg_public.key" ]] && wg_pub="$(tr -d ' \n\r' < "${STATE_DIR}/mesh/wg_public.key")"
    local init_args=(
        init-node
        --state-dir "${STATE_DIR}"
        --name "${in_name}"
        --role "${in_role}"
        --public-ip "${pub_ip}"
        --mesh-ip "${in_ip}"
        --wg-port "${in_wg_port}"
    )
    [[ -n "$wg_pub" ]] && init_args+=(--wg-pubkey "$wg_pub")
    [[ -n "${SERVER_IPV6:-}" ]] && init_args+=(--public-ipv6 "${SERVER_IPV6}")
    [[ -n "${SERVER_COUNTRY:-}" ]] && init_args+=(--country "${SERVER_COUNTRY}")
    [[ -n "${BASE_DOMAIN:-}" ]] && init_args+=(--base-domain "${BASE_DOMAIN}")
    [[ -n "${DNS_DOMAIN:-}" ]]  && init_args+=(--dns-domain "${DNS_DOMAIN}")
    [[ -n "${XHTTP_YA_PATH:-}" ]] && init_args+=(--xhttp-path "${XHTTP_YA_PATH}")
    [[ -n "${WS_YA_PATH:-}" ]]    && init_args+=(--ws-path "${WS_YA_PATH}")
    [[ -n "${REALITY_PUBLIC_KEY:-}" ]] && init_args+=(--vless-pub-key "${REALITY_PUBLIC_KEY}")
    [[ -n "${AWG_PORT:-}" ]]      && init_args+=(--awg-port "${AWG_PORT}")
    _mesh_build_node_extra_args "$py_bin"
    [[ "${#_MESH_EXTRA_ARGS[@]}" -gt 0 ]] && init_args+=("${_MESH_EXTRA_ARGS[@]}")

    local init_json
    init_json="$(python3 "$py_bin" "${init_args[@]}" --json)"
    local resolved_role
    resolved_role="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('role','exit'))" "$init_json" 2>/dev/null || echo "exit")"
    state_set "MESH_ROLE" "$resolved_role"

    _mesh_install_systemd
    mod_mesh_show_node_card
    log_ok "Нода '${in_name}' (роль: ${resolved_role}) успешно инициализирована в Combain-Mesh."
}

# 2. Подключение соседней ноды (WireGuard wg-mesh0 + combain_mesh.py join-peer)
mod_mesh_join_peer() {
    log_step "Подключение соседней ноды (Join Peer)"
    state_load_silent
    _mesh_require_cli || return 1

    if [[ "${MESH_ENABLED:-0}" != "1" ]]; then
        log_warn "Сначала инициализируйте эту ноду (пункт 1)."
        return 1
    fi

    local p_name p_role p_pub_ip p_wg_port p_wg_pub p_mesh_ip p_domain p_secret
    read -rp "Имя соседней ноды (напр. nl-1 или ru-msk-1): " p_name
    read -rp "Роль соседней ноды [exit/ru_relay, по умолч. exit]: " p_role
    p_role="${p_role:-exit}"
    read -rp "Публичный IPv4 соседней ноды: " p_pub_ip
    read -rp "WireGuard UDP-порт соседней ноды [${MESH_WG_PORT:-51829}]: " p_wg_port
    p_wg_port="${p_wg_port:-${MESH_WG_PORT:-51829}}"
    read -rp "WireGuard Public Key соседней ноды: " p_wg_pub
    read -rp "Mesh IP соседней ноды в ${MESH_WG_SUBNET:-10.99.0.0/24} (напр. 10.99.0.2): " p_mesh_ip
    read -rp "Домен соседней ноды (опционально, напр. nl.example.com): " p_domain
    read -rp "MESH_SECRET (Enter = использовать текущий): " p_secret

    if [[ -z "$p_pub_ip" || -z "$p_wg_pub" || -z "$p_mesh_ip" ]]; then
        log_err "Публичный IP, WG Public Key и Mesh IP обязательны."
        return 1
    fi

    if [[ -n "$p_secret" && "$p_secret" != "${MESH_SECRET:-}" ]]; then
        state_set "MESH_SECRET" "$p_secret"
        systemctl restart combain-mesh.service >/dev/null 2>&1 || true
    fi

    # Идемпотентно добавляем [Peer] в /etc/wireguard/wg-mesh0.conf
    if [[ -f "$MESH_WG_CONF" ]] && grep -qF "$p_wg_pub" "$MESH_WG_CONF"; then
        log_info "Пир с ключом ${p_wg_pub:0:12}... уже присутствует в ${MESH_WG_CONF}."
    else
        cat >> "$MESH_WG_CONF" <<EOF

# Peer: ${p_name:-$p_mesh_ip} (${p_role})
[Peer]
PublicKey = ${p_wg_pub}
Endpoint = ${p_pub_ip}:${p_wg_port}
AllowedIPs = ${p_mesh_ip}/32
PersistentKeepalive = 25
EOF
    fi

    # Применяем пир на лету без обрыва текущих соединений
    wg set "$MESH_IFACE" peer "$p_wg_pub" allowed-ips "${p_mesh_ip}/32" endpoint "${p_pub_ip}:${p_wg_port}" persistent-keepalive 25 2>/dev/null || {
        wg-quick down "$MESH_IFACE" >/dev/null 2>&1 || true
        wg-quick up "$MESH_IFACE"
    }

    local py_bin
    py_bin="$(_mesh_py_bin)"
    local join_args=(
        join-peer
        --state-dir "${STATE_DIR}"
        --mesh-ip "${p_mesh_ip}"
        --public-ip "${p_pub_ip}"
        --role "${p_role}"
    )
    [[ -n "$p_name" ]]   && join_args+=(--name "$p_name")
    [[ -n "$p_domain" ]] && join_args+=(--base-domain "$p_domain")

    python3 "$py_bin" "${join_args[@]}"
    python3 "$py_bin" sync-now --state-dir "${STATE_DIR}" || true
    log_ok "Нода '${p_name:-$p_mesh_ip}' (${p_mesh_ip}) подключена! Не забудьте выполнить Join Peer на второй ноде, указав карточку этой ноды."
}

# Интерактивный выбор пользователя по номеру из списка или по имени (записывает результат в _PICKED_USERNAME)
_mesh_pick_user_interactive() {
    local prompt_label="${1:-Выберите пользователя}"
    local py_bin="$2"
    _PICKED_USERNAME=""

    local -a unames=()
    local list_json=""
    list_json="$(python3 "$py_bin" user-list --state-dir "${STATE_DIR}" --json 2>/dev/null || echo '[]')"

    local formatted=""
    formatted="$(python3 - "$list_json" <<'PYEOF' 2>/dev/null || true
import json, sys, time
users = json.loads(sys.argv[1] or "[]")
for idx, u in enumerate(users, 1):
    st = "активен" if u.get("enabled") else "выключен"
    exp = int(u.get("expires_at") or 0)
    exp_s = "бессрочно" if exp <= 0 else time.strftime("%Y-%m-%d", time.gmtime(exp / 1000))
    devs = f"{u.get('used_devices', 0)}/{u.get('max_devices', 0)}"
    print(f"{u['username']}\t  {idx}) {u['username']:<16} [{st:<8}]  устройств: {devs:<6}  срок: {exp_s}")
PYEOF
)"

    if [[ -z "$formatted" ]]; then
        log_warn "Список пользователей пока пуст. Сначала создайте пользователя (пункт 1)."
        return 1
    fi

    echo ""
    echo "Список пользователей:"
    local u_name u_line
    while IFS=$'\t' read -r u_name u_line; do
        [[ -z "$u_name" ]] && continue
        unames+=("$u_name")
        echo "$u_line"
    done <<< "$formatted"

    echo ""
    local raw_sel
    read -rp "${prompt_label} (номер 1-${#unames[@]} или логин, Enter = отмена): " raw_sel
    raw_sel="$(printf '%s' "$raw_sel" | xargs)"
    [[ -z "$raw_sel" ]] && return 1

    if [[ "$raw_sel" =~ ^[0-9]+$ ]] && (( raw_sel >= 1 && raw_sel <= ${#unames[@]} )); then
        _PICKED_USERNAME="${unames[$((raw_sel - 1))]}"
    else
        _PICKED_USERNAME="$raw_sel"
    fi
    return 0
}

# Печать карточки пользователя и QR после user-add / user-rotate
_mesh_print_user_output_and_qr() {
    local uname="$1"
    local out="$2"
    echo "$out"

    local token=""
    token="$(printf '%s' "$out" | python3 -c '
import json, re, sys
raw = sys.stdin.read()
try:
    data = json.loads(raw)
    if isinstance(data, dict) and data.get("sub_token"):
        print(data["sub_token"])
        sys.exit(0)
except Exception:
    pass
m = re.search(r"sub_token[\"'\''\s:=]+([A-Za-z0-9_-]{8,})", raw)
if m:
    print(m.group(1))
' 2>/dev/null || true)"

    if [[ -n "$token" && -n "${BASE_DOMAIN:-}" ]]; then
        local sub_b64="https://${BASE_DOMAIN}/u/${token}"
        local sub_json="https://${BASE_DOMAIN}/u-json/${token}"
        if [[ "$out" != *"comb://"* && "$out" != *"/u-json/"* ]]; then
            local spki_q=""
            [[ -n "${IP_AUTH_SPKI_PIN:-}" ]] && spki_q="?s=${IP_AUTH_SPKI_PIN}"
            echo ""
            echo -e "${GREEN}=== Персональные ссылки для ${uname} ===${NC}"
            echo -e " Ключ Windows (1 клик)               : ${BOLD}comb://tok:${token}@${BASE_DOMAIN}${spki_q}${NC}"
            echo -e " Подписка JSON (v2RayTun + RU-обход) : ${BOLD}${sub_json}${NC}"
            echo -e " Подписка Base64 (универсальная)     : ${BOLD}${sub_b64}${NC}"
        fi
        echo ""
        print_qr_if_available "$sub_json"
    fi
}

# 3. Подменю управления пользователями и подписками
mod_mesh_users_menu() {
    state_ensure_runtime_defaults
    _mesh_require_cli || return 1
    if [[ ! -f "${STATE_DIR}/mesh.db" ]] || ! systemctl is-active --quiet combain-mesh.service 2>/dev/null; then
        mod_mesh_ensure_standalone_ready >/dev/null 2>&1 || true
    fi
    local py_bin
    py_bin="$(_mesh_py_bin)"

    while true; do
        state_load_silent
        echo ""
        echo -e "${CYAN}====================================================================${NC}"
        echo -e "${BOLD}   Управление пользователями Combain (Windows + Мобильные)${NC}"
        echo -e "${CYAN}====================================================================${NC}"
        if [[ -n "${BASE_DOMAIN:-}" && -n "${USERS_ADMIN_PATH:-}" ]]; then
            echo -e " Веб-админка (браузер): ${GREEN}https://${BASE_DOMAIN}/${USERS_ADMIN_PATH}/${NC}"
            echo -e " Логин / Пароль       : ${YELLOW}${PANEL_USER:-${AGH_USER:-admin}}${NC} / ${YELLOW}${PANEL_PASS:-${AGH_PASS:-см. comb info}}${NC}"
        fi
        echo "--------------------------------------------------------------------"
        echo " 1) Создать пользователя (ключ comb:// для Windows + карточка ТГ + QR)"
        echo " 2) Список пользователей и привязанных устройств"
        echo " 3) Продлить срок действия пользователя (по номеру или логину)"
        echo " 4) Сбросить привязанные устройства HWID (по номеру или логину)"
        echo " 5) Перевыпустить код доступа и токен подписки (rotate)"
        echo " 6) Отключить пользователя (disable)"
        echo " 7) Включить пользователя (enable)"
        echo " 0) Назад"
        read -rp "Выберите действие [0-7]: " u_choice

        case "$u_choice" in
            1)
                local uname max_dev days note out
                read -rp "Имя пользователя (напр. mama, alex): " uname
                uname="$(printf '%s' "$uname" | xargs)"
                if [[ -z "$uname" ]]; then
                    log_warn "Имя пользователя не может быть пустым."
                    continue
                fi
                read -rp "Максимум устройств (HWID) [3]: " max_dev
                max_dev="${max_dev:-3}"
                read -rp "Срок действия в днях (0 = бессрочно) [0]: " days
                days="${days:-0}"
                read -rp "Заметка (опционально, напр. телефон + ноутбук): " note

                if out="$(MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-add --state-dir "${STATE_DIR}" \
                    --username "$uname" \
                    --max-devices "$max_dev" \
                    --days "$days" \
                    --note "$note")"; then
                    _mesh_print_user_output_and_qr "$uname" "$out"
                else
                    log_warn "Не удалось создать пользователя '${uname}' (возможно, логин уже занят или некорректен)."
                fi
                ;;
            2)
                python3 "$py_bin" user-list --state-dir "${STATE_DIR}" || log_warn "Не удалось получить список пользователей."
                ;;
            3)
                local days
                if _mesh_pick_user_interactive "Продлить пользователя" "$py_bin"; then
                    read -rp "На сколько дней продлить [30]: " days
                    days="${days:-30}"
                    MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-extend --state-dir "${STATE_DIR}" --username "$_PICKED_USERNAME" --days "$days" || log_warn "Не удалось продлить пользователя."
                fi
                ;;
            4)
                if _mesh_pick_user_interactive "Сбросить устройства у пользователя" "$py_bin"; then
                    MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-reset-devices --state-dir "${STATE_DIR}" --username "$_PICKED_USERNAME" || log_warn "Не удалось сбросить устройства."
                fi
                ;;
            5)
                if _mesh_pick_user_interactive "Перевыпустить код и токен для пользователя" "$py_bin"; then
                    if python3 "$py_bin" --help 2>&1 | grep -q 'user-rotate'; then
                        local rot_out=""
                        if rot_out="$(MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-rotate --state-dir "${STATE_DIR}" --username "$_PICKED_USERNAME")"; then
                            _mesh_print_user_output_and_qr "$_PICKED_USERNAME" "$rot_out"
                        else
                            log_warn "Не удалось перевыпустить доступ для '${_PICKED_USERNAME}'."
                        fi
                    else
                        log_warn "Команда user-rotate не найдена в текущей ревизии combain_mesh.py; выполняю сброс устройств."
                        MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-reset-devices --state-dir "${STATE_DIR}" --username "$_PICKED_USERNAME" || true
                    fi
                fi
                ;;
            6)
                if _mesh_pick_user_interactive "Отключить пользователя" "$py_bin"; then
                    MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-disable --state-dir "${STATE_DIR}" --username "$_PICKED_USERNAME" || log_warn "Не удалось отключить пользователя."
                fi
                ;;
            7)
                if _mesh_pick_user_interactive "Включить пользователя" "$py_bin"; then
                    MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-enable --state-dir "${STATE_DIR}" --username "$_PICKED_USERNAME" || log_warn "Не удалось включить пользователя."
                fi
                ;;
            0) return 0 ;;
            *) log_warn "Неверный выбор." ;;
        esac
    done
}

# Быстрый неинтерактивный CLI: `comb users` | `comb user add <name> [max_devices] [days]` | `comb user reset <name>`
mod_mesh_users_cli() {
    state_ensure_runtime_defaults
    _mesh_require_cli || return 1
    if [[ ! -f "${STATE_DIR}/mesh.db" ]] || ! systemctl is-active --quiet combain-mesh.service 2>/dev/null; then
        mod_mesh_ensure_standalone_ready >/dev/null 2>&1 || true
    fi
    local py_bin
    py_bin="$(_mesh_py_bin)"
    local action="${1:-}"
    local uname="${2:-}"

    if [[ -z "$action" ]]; then
        mod_mesh_users_menu
        return 0
    fi

    case "$action" in
        add|create)
            if [[ -z "$uname" ]]; then
                echo "Использование: comb user add <имя> [макс_устройств=3] [дней=0]"
                return 1
            fi
            local max_dev="${3:-3}"
            local days="${4:-0}"
            local out=""
            out="$(MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-add \
                --state-dir "${STATE_DIR}" \
                --username "$uname" \
                --max-devices "$max_dev" \
                --days "$days")"
            _mesh_print_user_output_and_qr "$uname" "$out"
            ;;
        list|ls)
            python3 "$py_bin" user-list --state-dir "${STATE_DIR}"
            ;;
        reset|reset-devices)
            [[ -z "$uname" ]] && { echo "Использование: comb user reset <имя>"; return 1; }
            MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-reset-devices --state-dir "${STATE_DIR}" --username "$uname"
            ;;
        rotate)
            [[ -z "$uname" ]] && { echo "Использование: comb user rotate <имя>"; return 1; }
            local rot_out=""
            rot_out="$(MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-rotate --state-dir "${STATE_DIR}" --username "$uname")"
            _mesh_print_user_output_and_qr "$uname" "$rot_out"
            ;;
        disable|off)
            [[ -z "$uname" ]] && { echo "Использование: comb user disable <имя>"; return 1; }
            MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-disable --state-dir "${STATE_DIR}" --username "$uname"
            ;;
        enable|on)
            [[ -z "$uname" ]] && { echo "Использование: comb user enable <имя>"; return 1; }
            MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-enable --state-dir "${STATE_DIR}" --username "$uname"
            ;;
        extend)
            [[ -z "$uname" ]] && { echo "Использование: comb user extend <имя> [дней=30]"; return 1; }
            local days="${3:-30}"
            MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" user-extend --state-dir "${STATE_DIR}" --username "$uname" --days "$days"
            ;;
        *)
            echo "Использование: comb user [add <имя> [устр] [дней] | list | reset <имя> | rotate <имя> | extend <имя> [дней] | disable <имя> | enable <имя>]"
            return 1
            ;;
    esac
}

# 4. Статус кластера, нод и WireGuard wg-mesh0
mod_mesh_show_status() {
    state_load_silent
    _mesh_require_cli || return 1
    local py_bin
    py_bin="$(_mesh_py_bin)"

    echo ""
    echo -e "${BOLD}=== Статус сервиса combain-mesh.service ===${NC}"
    SYSTEMD_PAGER=cat systemctl status combain-mesh.service --no-pager -l -n 10 2>/dev/null || log_warn "Сервис combain-mesh.service не активен."

    echo ""
    echo -e "${BOLD}=== Приватная сеть WireGuard (${MESH_IFACE}) ===${NC}"
    wg show "$MESH_IFACE" 2>/dev/null || log_warn "Интерфейс ${MESH_IFACE} не запущен."

    echo ""
    echo -e "${BOLD}=== Ноды кластера Combain-Mesh ===${NC}"
    python3 "$py_bin" node-list --state-dir "${STATE_DIR}" || true
}

# 5. Генерация шаблона и памятки для каскада RU-Relay -> Exit поверх wg-mesh0
mod_mesh_ru_relay_guide() {
    state_load_silent
    _mesh_ensure_dirs
    local cascade_file="${STATE_DIR}/mesh/ru_relay_cascade.json"
    local exit_mesh_ip
    read -rp "Mesh IP основной зарубежной exit-ноды [10.99.0.1]: " exit_mesh_ip
    exit_mesh_ip="${exit_mesh_ip:-10.99.0.1}"

    cat > "$cascade_file" <<EOF
{
  "_comment": "Combain-Mesh RU-Relay -> Exit каскад: клиент подключается к RU-ноде по 443/TCP, далее трафик уходит на exit-ноду через приватный wg-mesh0",
  "outbounds": [
    {
      "tag": "mesh-exit-primary",
      "protocol": "freedom",
      "settings": {
        "redirect": "${exit_mesh_ip}:443"
      }
    },
    {
      "tag": "direct-ru",
      "protocol": "freedom"
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "domain": [
          "domain:gosuslugi.ru",
          "domain:max.ru",
          "domain:oneme.ru",
          "domain:vk.com",
          "domain:sberbank.ru",
          "domain:tbank.ru"
        ],
        "outboundTag": "direct-ru"
      },
      {
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": "mesh-exit-primary"
      }
    ]
  }
}
EOF

    echo ""
    log_ok "Шаблон каскада RU-Relay -> Exit сохранен в: ${cascade_file}"
    echo -e "${BOLD}Как работает каскад RU-Relay -> Exit:${NC}"
    echo "  1. Клиент в РФ подключается к ru_relay по 443 порту (низкий пинг, нет потерь на ТСПУ)."
    echo "  2. Входящий трафик на ru_relay маршрутизируется на зарубежную exit-ноду (${exit_mesh_ip}) поверх зашифрованного туннеля ${MESH_IFACE}."
    echo "  3. При отказе одной exit-ноды Combain-Mesh автоматически помечает её offline (>45 сек) и исключает из клиентских подписок."
    echo "  4. Для прямого проброса TCP 443 на exit-ноду можно использовать Xray Dokodemo-door или Freedom outbound в 3x-ui."
}

# Инвайт-токен в 1 строку для подключения нового сервера к кластеру
mod_mesh_create_invite() {
    state_load_silent
    _mesh_require_cli || return 1
    if [[ "${MESH_ENABLED:-0}" != "1" ]]; then
        log_warn "Сначала инициализируйте эту ноду (пункт 1)."
        return 1
    fi
    local token
    token="$(python3 "$(_mesh_py_bin)" invite-create --state-dir "${STATE_DIR}")" || return 1
    echo ""
    echo -e "${CYAN}====================================================================${NC}"
    echo -e "${BOLD}   Инвайт-токен для нового сервера (вставьте на новом VPS в пункт 3)${NC}"
    echo -e "${CYAN}====================================================================${NC}"
    echo "$token"
    echo -e "${CYAN}====================================================================${NC}"
}

# Подключение нового сервера к кластеру по 1-строчному инвайт-токену (авто-роль + авто-WG)
mod_mesh_join_by_invite() {
    log_step "Подключение этого сервера к кластеру по инвайт-токену"
    state_load_silent
    _mesh_require_cli || return 1
    _mesh_ensure_dirs

    local inv_token
    read -rp "Вставьте строку инвайт-токена (combain-join://...): " inv_token
    if [[ -z "$inv_token" ]]; then
        log_warn "Токен не введен."
        return 1
    fi

    local py_bin parsed_json
    py_bin="$(_mesh_py_bin)"
    parsed_json="$(python3 "$py_bin" invite-parse --token "$inv_token")" || return 1

    local secret assigned_ip api_port
    secret="$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['secret'])" "$parsed_json")"
    assigned_ip="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('assigned_mesh_ip','10.99.0.2'))" "$parsed_json")"
    api_port="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('api_port',22777))" "$parsed_json")"

    local default_name
    default_name="${MESH_NODE_NAME:-$(hostname -s 2>/dev/null || echo 'node-new')}"
    read -rp "Имя этой ноды [${default_name}]: " in_name
    in_name="${in_name:-$default_name}"

    echo "Роль ноды: Enter = определить автоматически по стране IP (RU -> ru_relay, иначе -> exit)"
    read -rp "Роль [auto / exit / ru_relay, по умолч. auto]: " in_role
    in_role="${in_role:-auto}"

    state_set "MESH_ENABLED" "1"
    state_set "MESH_NODE_NAME" "$in_name"
    state_set "MESH_WG_SUBNET" "${MESH_WG_SUBNET:-10.99.0.0/24}"
    state_set "MESH_WG_IP" "$assigned_ip"
    state_set "MESH_WG_PORT" "${MESH_WG_PORT:-51829}"
    state_set "MESH_API_PORT" "$api_port"
    state_set "MESH_SECRET" "$secret"

    local pub_ip="${SERVER_IP:-$(detect_server_ip 2>/dev/null || true)}"
    [[ -n "$pub_ip" && -z "${SERVER_IP:-}" ]] && state_set "SERVER_IP" "$pub_ip"

    _mesh_setup_wireguard
    _mesh_apply_firewall

    local wg_pub=""
    [[ -f "${STATE_DIR}/mesh/wg_public.key" ]] && wg_pub="$(tr -d ' \n\r' < "${STATE_DIR}/mesh/wg_public.key")"
    local init_args=(
        init-node
        --state-dir "${STATE_DIR}"
        --name "${in_name}"
        --role "${in_role}"
        --public-ip "${pub_ip}"
        --mesh-ip "${assigned_ip}"
        --wg-port "${MESH_WG_PORT:-51829}"
    )
    [[ -n "$wg_pub" ]] && init_args+=(--wg-pubkey "$wg_pub")
    [[ -n "${SERVER_IPV6:-}" ]] && init_args+=(--public-ipv6 "${SERVER_IPV6}")
    [[ -n "${SERVER_COUNTRY:-}" ]] && init_args+=(--country "${SERVER_COUNTRY}")
    [[ -n "${BASE_DOMAIN:-}" ]] && init_args+=(--base-domain "${BASE_DOMAIN}")
    [[ -n "${DNS_DOMAIN:-}" ]]  && init_args+=(--dns-domain "${DNS_DOMAIN}")
    [[ -n "${XHTTP_YA_PATH:-}" ]] && init_args+=(--xhttp-path "${XHTTP_YA_PATH}")
    [[ -n "${WS_YA_PATH:-}" ]]    && init_args+=(--ws-path "${WS_YA_PATH}")
    [[ -n "${REALITY_PUBLIC_KEY:-}" ]] && init_args+=(--vless-pub-key "${REALITY_PUBLIC_KEY}")
    [[ -n "${AWG_PORT:-}" ]]      && init_args+=(--awg-port "${AWG_PORT}")
    _mesh_build_node_extra_args "$py_bin"
    [[ "${#_MESH_EXTRA_ARGS[@]}" -gt 0 ]] && init_args+=("${_MESH_EXTRA_ARGS[@]}")

    local init_json resolved_role
    init_json="$(python3 "$py_bin" "${init_args[@]}" --json)"
    resolved_role="$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('role','exit'))" "$init_json" 2>/dev/null || echo "exit")"
    state_set "MESH_ROLE" "$resolved_role"

    # Автоматически добавляем всех существующих пиров из инвайта в wg-mesh0 и mesh.db
    local peers_lines
    peers_lines="$(python3 -c "
import json, sys
for p in json.loads(sys.argv[1]).get('peers', []):
    print('|'.join(str(p.get(k,'')) for k in ('node_id','name','role','public_ip','mesh_ip','wg_port','wg_pubkey','base_domain')))
" "$parsed_json")"
    while IFS='|' read -r p_id p_name p_role p_pubip p_mip p_wgp p_wgpub p_bdom; do
        [[ -z "$p_mip" ]] && continue
        if [[ -n "$p_wgpub" && -n "$p_pubip" ]]; then
            _mesh_wg_add_peer "$p_wgpub" "$p_mip" "${p_pubip}:${p_wgp:-51829}"
        fi
        local jp_args=(
            join-peer
            --state-dir "${STATE_DIR}"
            --peer-node-id "$p_id"
            --name "$p_name"
            --role "${p_role:-exit}"
            --public-ip "$p_pubip"
            --mesh-ip "$p_mip"
            --wg-pubkey "$p_wgpub"
            --wg-port "${p_wgp:-51829}"
            --no-sync
        )
        [[ -n "$p_bdom" ]] && jp_args+=(--base-domain "$p_bdom")
        python3 "$py_bin" "${jp_args[@]}" >/dev/null || true
    done <<< "$peers_lines"

    _mesh_install_systemd
    python3 "$py_bin" sync-now --state-dir "${STATE_DIR}" || true
    log_ok "Нода '${in_name}' (роль: ${resolved_role}, Mesh IP: ${assigned_ip}) двусторонне зарегистрирована в кластере!"
}

# Смена роли любого узла в кластере (exit <-> ru_relay) с любого живого сервера
mod_mesh_set_node_role() {
    state_load_silent
    _mesh_require_cli || return 1
    local py_bin
    py_bin="$(_mesh_py_bin)"
    echo ""
    python3 "$py_bin" node-list --state-dir "${STATE_DIR}"
    echo ""
    local target_node target_role
    read -rp "Введите имя или node_id узла: " target_node
    [[ -z "$target_node" ]] && return 0
    read -rp "Новая роль (exit / ru_relay): " target_role
    python3 "$py_bin" node-set-role --state-dir "${STATE_DIR}" --node "$target_node" --role "$target_role"
    state_load_silent
}

# 10. Управление локацией, ролью этого сервера и общим списком DNS (синхронно с Веб-админкой)
mod_mesh_dns_and_location_menu() {
    state_ensure_runtime_defaults
    _mesh_require_cli || return 1
    if [[ ! -f "${STATE_DIR}/mesh.db" ]]; then
        mod_mesh_ensure_standalone_ready >/dev/null 2>&1 || true
    fi
    local py_bin
    py_bin="$(_mesh_py_bin)"

    while true; do
        state_load_silent
        local cur_vis="показывается"
        [[ "${DNS_NODE_HIDDEN:-0}" == "1" ]] && cur_vis="СКРЫТ"
        local cur_lock="авто GeoIP"
        [[ "${SERVER_COUNTRY_LOCKED:-0}" == "1" ]] && cur_lock="ЗАФИКСИРОВАНА вручную"

        echo ""
        echo -e "${CYAN}====================================================================${NC}"
        echo -e "${BOLD}   Локация, роль этого сервера и список DNS (SSH <-> Веб-админка)${NC}"
        echo -e "${CYAN}====================================================================${NC}"
        echo -e " Имя ноды       : ${GREEN}${MESH_NODE_NAME:-node-1}${NC}"
        echo -e " Страна / Флаг  : ${GREEN}${SERVER_COUNTRY:-не задана}${NC} (${YELLOW}${cur_lock}${NC})"
        echo -e " Роль сервера   : ${GREEN}${MESH_ROLE:-exit}${NC} (exit = зарубежный сервер, ru_relay = релей РФ)"
        echo -e " Свой Smart DNS : ${GREEN}${cur_vis}${NC} (${DNS_DOMAIN:-${BASE_DOMAIN:-?}})"
        echo "--------------------------------------------------------------------"
        echo " 1) Задать страну сервера (US/DE/NL/FI...) и включить замок SERVER_COUNTRY_LOCKED=1"
        echo " 2) Сменить роль ЭТОГО сервера (exit <-> ru_relay) и имя в списке"
        echo " 3) Настроить собственный DNS этого сервера (скрыть/показать, описание, CDN, порядок)"
        echo " 4) Показать полный список DNS (собственные серверы + сторонние DoH)"
        echo " 5) Добавить сторонний DNS-сервер (DoH URL, описание, страна, флаг CDN)"
        echo " 6) Изменить сторонний DNS-сервер (порядок, описание, CDN, вкл/выкл)"
        echo " 7) Удалить сторонний DNS-сервер из списка"
        echo " 8) Переключить показ пункта «⚡ Автоматический выбор» у клиентов"
        echo " 9) 🟣 Байпас WG / Cloudflare WARP и правила маршрутов Smart DNS (3 режима)"
        echo " 0) Назад"
        local dl_choice
        read -rp "Выберите действие [0-9]: " dl_choice

        case "$dl_choice" in
            1)
                local in_cc
                echo "Примеры ISO-кодов: US, NL, DE, FI, FR, GB, SE, KZ, TR, RU"
                read -rp "Введите фактический 2-буквенный код страны этого VPS [${SERVER_COUNTRY:-DE}]: " in_cc
                in_cc="$(echo "${in_cc:-${SERVER_COUNTRY:-DE}}" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')"
                if [[ ! "$in_cc" =~ ^[A-Z]{2}$ ]]; then
                    log_warn "Некорректный код страны (ожидаются 2 латинские буквы, например DE или NL)."
                    continue
                fi
                state_set "SERVER_COUNTRY" "$in_cc"
                state_set "SERVER_COUNTRY_LOCKED" "1"
                MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" node-configure \
                    --state-dir "${STATE_DIR}" \
                    --node local \
                    --country "$in_cc" \
                    --lock-country 1 || log_warn "Не удалось обновить узел в mesh.db."
                if declare -f mod_xray_update_subscription >/dev/null 2>&1; then
                    mod_xray_update_subscription || true
                fi
                log_ok "Страна '${in_cc}' жёстко зафиксирована (SERVER_COUNTRY_LOCKED=1)."
                ;;
            2)
                local in_role in_nname
                read -rp "Роль этого сервера [exit / ru_relay, текущая: ${MESH_ROLE:-exit}]: " in_role
                in_role="${in_role:-${MESH_ROLE:-exit}}"
                if [[ "$in_role" != "exit" && "$in_role" != "ru_relay" ]]; then
                    log_warn "Роль должна быть 'exit' или 'ru_relay'."
                    continue
                fi
                read -rp "Отображаемое имя сервера [${MESH_NODE_NAME:-node-1}]: " in_nname
                in_nname="${in_nname:-${MESH_NODE_NAME:-node-1}}"
                state_set "MESH_ROLE" "$in_role"
                state_set "MESH_NODE_NAME" "$in_nname"
                state_set "SERVER_COUNTRY_LOCKED" "1"
                MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" node-configure \
                    --state-dir "${STATE_DIR}" \
                    --node local \
                    --name "$in_nname" \
                    --role "$in_role" \
                    --lock-country 1 || log_warn "Не удалось обновить роль в mesh.db."
                ;;
            3)
                local in_vis in_cdn in_ord in_desc hid_val="0" cdn_val="0"
                read -rp "Показывать собственный DNS этого сервера в приложении? [Y/n]: " in_vis
                [[ "${in_vis,,}" == "n" ]] && hid_val="1"
                read -rp "Пометить этот DNS как работающий через CDN (скрыт за галочкой)? [y/N]: " in_cdn
                [[ "${in_cdn,,}" == "y" ]] && cdn_val="1"
                read -rp "Порядок сортировки (меньше = выше в списке) [10]: " in_ord
                in_ord="${in_ord:-10}"
                read -rp "Короткое описание для пользователей (Enter = без описания): " in_desc
                state_set "DNS_NODE_HIDDEN" "$hid_val"
                MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" node-configure \
                    --state-dir "${STATE_DIR}" \
                    --node local \
                    --dns-hidden "$hid_val" \
                    --is-cdn "$cdn_val" \
                    --sort-order "$in_ord" \
                    --description "$in_desc" || log_warn "Не удалось обновить настройки DNS ноды."
                ;;
            4)
                echo ""
                echo -e "${BOLD}--- Собственные ноды Combain ---${NC}"
                python3 "$py_bin" node-list --state-dir "${STATE_DIR}" || true
                echo ""
                echo -e "${BOLD}--- Сторонние DNS-серверы ---${NC}"
                python3 "$py_bin" ext-dns-list --state-dir "${STATE_DIR}" || true
                ;;
            5)
                local e_name e_doh e_desc e_cc e_dot e_ip e_cdn e_ord cdn_flag="0"
                read -rp "Ссылка DoH (обязательно, напр. https://dns.comss.one/dns-query): " e_doh
                [[ -z "$e_doh" ]] && { log_warn "DoH URL не может быть пустым."; continue; }
                read -rp "Название в списке (напр. Comss.one DNS): " e_name
                read -rp "Описание (напр. ИИ и зарубежные сайты): " e_desc
                read -rp "Код страны 2 буквы (опционально, напр. NL или DE): " e_cc
                read -rp "Адрес DoT для Android (опционально, напр. tls://dns.comss.one): " e_dot
                read -rp "IPv4 сервера (опционально, можно оставить пустым): " e_ip
                read -rp "Скрыть за галочкой «Резервные DNS через CDN»? [y/N]: " e_cdn
                [[ "${e_cdn,,}" == "y" ]] && cdn_flag="1"
                read -rp "Порядок сортировки [100]: " e_ord
                e_ord="${e_ord:-100}"
                MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" ext-dns-add \
                    --state-dir "${STATE_DIR}" \
                    --name "$e_name" \
                    --doh-url "$e_doh" \
                    --description "$e_desc" \
                    --country "$e_cc" \
                    --dot-url "$e_dot" \
                    --ip "$e_ip" \
                    --is-cdn "$cdn_flag" \
                    --sort-order "$e_ord" || log_warn "Ошибка добавления стороннего DNS."
                ;;
            6)
                python3 "$py_bin" ext-dns-list --state-dir "${STATE_DIR}" || true
                local u_id u_ord u_en u_cdn u_desc upd_args=()
                read -rp "Введите id стороннего DNS для изменения: " u_id
                [[ -z "$u_id" ]] && continue
                upd_args=(ext-dns-update --state-dir "${STATE_DIR}" --dns-id "$u_id")
                read -rp "Новый порядок сортировки (Enter = не менять): " u_ord
                [[ -n "$u_ord" ]] && upd_args+=(--sort-order "$u_ord")
                read -rp "Новое описание (Enter = не менять): " u_desc
                [[ -n "$u_desc" ]] && upd_args+=(--description "$u_desc")
                read -rp "Скрыть за галочкой CDN? [1=да / 0=нет / Enter=не менять]: " u_cdn
                [[ "$u_cdn" == "0" || "$u_cdn" == "1" ]] && upd_args+=(--is-cdn "$u_cdn")
                read -rp "Статус активности [1=вкл / 0=выкл / Enter=не менять]: " u_en
                [[ "$u_en" == "0" || "$u_en" == "1" ]] && upd_args+=(--enabled "$u_en")
                MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" "${upd_args[@]}" || log_warn "Не удалось обновить запись DNS."
                ;;
            7)
                python3 "$py_bin" ext-dns-list --state-dir "${STATE_DIR}" || true
                local d_id
                read -rp "Введите id стороннего DNS для удаления: " d_id
                [[ -z "$d_id" ]] && continue
                MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" ext-dns-delete --state-dir "${STATE_DIR}" --dns-id "$d_id" || log_warn "Не удалось удалить запись DNS."
                ;;
            8)
                local a_ans a_val="0"
                read -rp "Показывать в приложении опциональный пункт «⚡ Автоматический выбор»? [y/N]: " a_ans
                [[ "${a_ans,,}" == "y" ]] && a_val="1"
                MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" dns-set-auto --state-dir "${STATE_DIR}" --allow "$a_val" || log_warn "Не удалось сохранить настройку."
                ;;
            9)
                echo ""
                echo -e "${BOLD}--- Маршрут «Байпас» (Opera / Нода / WG / Proxy — только этот сервер) ---${NC}"
                python3 "$py_bin" wg-status --state-dir "${STATE_DIR}" || true
                echo ""
                echo -e "${BOLD}--- Группы маршрутов Smart DNS & VPN на этом сервере ---${NC}"
                python3 "$py_bin" dns-rules-list --state-dir "${STATE_DIR}" || true
                echo ""
                echo " o1) ⚡ Включить Opera Байпас (авто-регион AM/EU/AS) + пустить Google Gemini в Байпас (1 клик ★)"
                echo " o2) Включить / сменить регион Opera Байпас (AM = Америка/США | EU = Европа | AS = Азия)"
                echo " p1) Выводить Байпас через соседнюю ноду кластера (каскад wg-mesh0)"
                echo " p2) Подключить свой Proxy (socks5://user:pass@ip:port или http://ip:port)"
                echo " w1) Подключить свой конфиг WireGuard (.conf файл, напр. ProtonVPN US-FREE)"
                echo " w2) Включить Авто Cloudflare WARP (с опциональным ключом WARP+)"
                echo " r1) Переключить режим любой группы (direct = Без прокси / proxy = Прокси-адрес / wg = Байпас)"
                echo " f1) Страховка при сбое (cluster_then_direct = Нода -> Прямой | direct_only = Только прямой)"
                echo " w0) Выключить Байпас на этом сервере"
                local wg_act
                read -rp "Действие [o1/o2/p1/p2/w1/w2/r1/f1/w0 или Enter = назад]: " wg_act
                case "$wg_act" in
                    o1)
                        MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" wg-enable-opera --state-dir "${STATE_DIR}" && \
                        MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" dns-rules-set-mode --state-dir "${STATE_DIR}" --group google_gemini --mode wg || \
                        log_warn "Ошибка включения Opera Байпас для Google Gemini."
                        ;;
                    o2)
                        local op_reg=""
                        read -rp "Регион Opera [AM = США / EU = Европа / AS = Азия, Enter = авто по стране сервера]: " op_reg
                        MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" wg-enable-opera --state-dir "${STATE_DIR}" --region "$op_reg" || log_warn "Ошибка включения Opera Байпас."
                        ;;
                    p1)
                        python3 "$py_bin" node-list --state-dir "${STATE_DIR}" || true
                        local p_node=""
                        read -rp "Имя или ID соседней зарубежной ноды кластера: " p_node
                        [[ -n "$p_node" ]] && MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" wg-set-peer --state-dir "${STATE_DIR}" --peer "$p_node" || true
                        ;;
                    p2)
                        local prx_url=""
                        read -rp "URL прокси (socks5://user:pass@ip:port или http://ip:port): " prx_url
                        [[ -n "$prx_url" ]] && MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" wg-set-proxy --state-dir "${STATE_DIR}" --url "$prx_url" || true
                        ;;
                    w1)
                        local w_cf=""
                        read -rp "Путь к файлу WireGuard .conf на сервере: " w_cf
                        [[ -n "$w_cf" ]] && MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" wg-set-custom --state-dir "${STATE_DIR}" --conf-file "$w_cf" || true
                        ;;
                    w2)
                        local w_lic=""
                        read -rp "Ключ WARP+ (необязательно, Enter = бесплатный WARP): " w_lic
                        MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" wg-enable-warp --state-dir "${STATE_DIR}" --license "$w_lic" || log_warn "Ошибка включения WARP."
                        ;;
                    r1|w4)
                        local g_id g_mode
                        read -rp "GROUP_ID (напр. google_gemini, openai, anthropic, ip_checkers): " g_id
                        read -rp "Режим [direct = Без прокси / proxy = Прокси-адрес / wg = Байпас]: " g_mode
                        [[ -n "$g_id" && -n "$g_mode" ]] && MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" dns-rules-set-mode --state-dir "${STATE_DIR}" --group "$g_id" --mode "$g_mode" || true
                        ;;
                    f1)
                        local fb_pol=""
                        read -rp "Политика резерва [cluster_then_direct / direct_only] (Enter = cluster_then_direct): " fb_pol
                        fb_pol="${fb_pol:-cluster_then_direct}"
                        MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" wg-set-failover --state-dir "${STATE_DIR}" --policy "$fb_pol" || true
                        ;;
                    w0)
                        MESH_SECRET="${MESH_SECRET:-}" python3 "$py_bin" wg-disable --state-dir "${STATE_DIR}" || true
                        ;;
                esac
                ;;
            0) return 0 ;;
            *) log_warn "Неверный выбор." ;;
        esac
    done
}

# Главное меню модуля 10 (вызывается из combain.sh пункт 9 и `combain mesh`)
mod_mesh_menu() {
    state_ensure_runtime_defaults
    while true; do
        state_load_silent
        echo ""
        echo -e "${CYAN}====================================================================${NC}"
        echo -e "${BOLD}   Кластер Combain-Mesh (P2P-сеть и управление пользователями)${NC}"
        echo -e "${CYAN}====================================================================${NC}"
        echo -e " Статус кластера: ${GREEN}$([[ "${MESH_ENABLED:-0}" == "1" ]] && echo "КЛАСТЕР ВКЛ (${MESH_NODE_NAME:-?}, роль: ${MESH_ROLE:-exit}, ${MESH_WG_IP:-?})" || echo "ОДИНОЧНЫЙ СЕРВЕР (${MESH_NODE_NAME:-node-1}, API 127.0.0.1:${MESH_API_PORT:-22777})")${NC}"
        if [[ -n "${BASE_DOMAIN:-}" && -n "${USERS_ADMIN_PATH:-}" ]]; then
            echo -e " Веб-админка    : ${GREEN}https://${BASE_DOMAIN}/${USERS_ADMIN_PATH}/${NC}"
        fi
        echo ""
        echo " 1) Инициализировать эту ноду (авто-роль по GeoIP: RU -> ru_relay, иначе -> exit)"
        echo " 2) Выдать инвайт-токен в 1 строку (для подключения нового сервера)"
        echo " 3) Подключиться к кластеру по инвайт-токену (combain-join://...)"
        echo " 4) Сменить роль любого узла в кластере (exit <-> ru_relay с любого сервера)"
        echo " 5) Пользователи и подписки (создать, лимит устройств/дат, сброс HWID)"
        echo " 6) Статус кластера, нод и wg-mesh0 (node-list + cascade-target)"
        echo " 7) Принудительная синхронизация кластера сейчас (sync-now)"
        echo " 8) Ручное подключение пира (Join Peer) / карточка ноды"
        echo " 9) Настройка каскада RU-Relay -> Exit поверх wg-mesh0"
        echo " 10) Локация, роль этого сервера и управление списком DNS"
        echo " 0) Назад"
        read -rp "Выберите действие [0-10]: " mesh_choice

        case "$mesh_choice" in
            1) run_menu_safe mod_mesh_init_node ;;
            2) run_menu_safe mod_mesh_create_invite ;;
            3) run_menu_safe mod_mesh_join_by_invite ;;
            4) run_menu_safe mod_mesh_set_node_role ;;
            5) mod_mesh_users_menu ;;
            6)
                run_menu_safe mod_mesh_show_status
                if _mesh_require_cli; then
                    python3 "$(_mesh_py_bin)" cascade-target --state-dir "${STATE_DIR}" || true
                fi
                ;;
            7)
                if _mesh_require_cli; then
                    python3 "$(_mesh_py_bin)" sync-now --state-dir "${STATE_DIR}" || log_warn "Синхронизация не выполнена."
                fi
                ;;
            8)
                mod_mesh_show_node_card
                read -rp "Добавить пира вручную прямо сейчас? [y/N]: " ans_jp
                if [[ "${ans_jp,,}" == "y" ]]; then
                    run_menu_safe mod_mesh_join_peer
                fi
                ;;
            9) run_menu_safe mod_mesh_ru_relay_guide ;;
            10) mod_mesh_dns_and_location_menu ;;
            0) return 0 ;;
            *) log_warn "Неверный выбор." ;;
        esac
    done
}
