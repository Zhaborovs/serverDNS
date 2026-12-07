#!/usr/bin/env bash
# ==============================================================================
# Server-Combain — Общие утилиты, логирование, определение IP и версий релизов
# ==============================================================================

# Цветовая палитра терминала
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC} $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }
log_step()  { echo -e "\n${BOLD}${BLUE}==> $*${NC}"; }

# Безопасный запуск пункта интерактивного меню: сохраняет строгий `set -Eeuo pipefail`
# внутри шага, но при ошибке не выбрасывает администратора из меню combain в шелл.
run_menu_safe() {
    local rc=0
    ( set -Eeuo pipefail; "$@" ) || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        log_warn "Действие завершилось с кодом ${rc} (возврат в меню)."
    fi
    if declare -f state_load_silent >/dev/null 2>&1; then
        state_load_silent
    fi
    return 0
}

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        log_err "Требуются права суперпользователя (root)."
        exit 1
    fi
}

# Динамическое определение текущего внешнего IPv4 сервера
detect_server_ip() {
    local ip
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1)"
    if [[ -z "$ip" ]]; then
        ip="$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)"
    fi
    echo "$ip"
}

# Генерация случайной безопасной алфавитно-цифровой строки заданной длины
gen_random_str() {
    local length="${1:-16}"
    tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$length" || true
}

# Генерация случайного свободного TCP/UDP порта в заданном диапазоне
gen_random_free_port() {
    local min_port="${1:-10000}"
    local max_port="${2:-60000}"
    local candidate
    for _ in $(seq 1 50); do
        candidate="$(shuf -i "${min_port}-${max_port}" -n 1)"
        if ! ss -tuln | awk '{print $5}' | grep -qE ":${candidate}$"; then
            echo "$candidate"
            return 0
        fi
    done
    echo "$min_port"
}

# Динамическое получение последнего стабильного тега релиза с GitHub API (без хардкода)
fetch_latest_github_release() {
    local repo="$1" # формат: owner/repo
    local fallback="${2:-latest}"
    local tag
    tag="$(curl -fsSL --max-time 10 "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null \
        | jq -r '.tag_name // empty' 2>/dev/null || true)"
    if [[ -n "$tag" ]]; then
        echo "$tag"
    else
        echo "$fallback"
    fi
}

# Проверка, что домен указывает на указанный IPv4
verify_domain_a_record() {
    local domain="$1"
    local expected_ip="$2"
    local resolved_ip
    resolved_ip="$(dig +short A "$domain" @1.1.1.1 2>/dev/null | tail -n1 || true)"
    [[ "$resolved_ip" == "$expected_ip" ]]
}

# Проверка успешности вывода QR-кода в консоль
print_qr_if_available() {
    local payload="$1"
    if command -v qrencode &>/dev/null && [[ -n "$payload" ]]; then
        echo "$payload" | qrencode -t ANSIUTF8
    fi
}

# Определение внешнего глобального IPv6 адреса (если поддерживается хостером)
detect_server_ipv6() {
    local ipv6=""
    for url in "https://api6.ipify.org" "https://ifconfig.co"; do
        ipv6="$(curl -6 -fsSL --max-time 3 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ "$ipv6" == *:* && "$ipv6" != fe80:* && "$ipv6" != "::1" ]]; then
            echo "$ipv6"
            return 0
        fi
    done
    return 0
}

# Определение 2-буквенного ISO-кода страны сервера (US, DE, NL, RU...) для эмодзи флага в подписке
detect_server_country() {
    local cc=""
    for url in "https://ipinfo.io/country" "https://ifconfig.co/country-iso"; do
        cc="$(curl -4 -fsSL --max-time 3 "$url" 2>/dev/null | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]' || true)"
        if [[ "$cc" =~ ^[A-Z]{2}$ ]]; then
            echo "$cc"
            return 0
        fi
    done
    return 0
}

# Самовосстановление демона Docker и плагина `docker compose` (напр. после docker.io от сторонних клиентов)
ensure_docker_compose_ready() {
    if ! command -v docker &>/dev/null; then
        log_warn "Docker не установлен на этом сервере. Запустите bash /opt/server-combain/install.sh."
        return 1
    fi
    systemctl start docker >/dev/null 2>&1 || true
    if docker compose version >/dev/null 2>&1; then
        return 0
    fi
    log_info "Плагин 'docker compose' не найден — автоматическая доустановка Compose v2..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y >/dev/null 2>&1 || true
    apt-get install -y docker-compose-v2 >/dev/null 2>&1 || apt-get install -y docker-compose-plugin >/dev/null 2>&1 || true
    if docker compose version >/dev/null 2>&1; then
        log_ok "Плагин 'docker compose' успешно установлен."
        return 0
    fi
    log_err "Не удалось установить 'docker compose'. Выполните: apt-get install -y docker-compose-v2"
    return 1
}
