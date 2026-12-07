# ==============================================================================
# Server-Combain — Шаблон /etc/sniproxy.conf
# ИНВАРИАНТ 1: Запрещено использовать глобальный шаблон `.* *:443`!
# ИНВАРИАНТ 2: resolver обязан использовать внешний DNS (1.1.1.1),
#              чтобы избежать петли маршрутизации через локальный AdGuard Home!
# ==============================================================================

user daemon

error_log {
    syslog daemon
    priority notice
}

resolver {
    nameserver 1.1.1.1
    nameserver 8.8.8.8
    mode ipv4_only
}

listener 0.0.0.0:443 {
    proto tls
    table combain_sni
}
${IPV6_LISTENER_BLOCK}

table combain_sni {
    # 1. Домен AdGuard Home (через Nginx vhost -> 127.0.0.1:8444, защита от HTTP/2 Coalescing)
${DNS_DOMAIN_RULES}

    # 2. Собственные домены сервера (Self-Steal Reality / заглушка / 3x-ui / CDN origin)
    ^${BASE_DOMAIN_REGEX}$ 127.0.0.1:${BASE_DOMAIN_TARGET_PORT}${SNIPROXY_PP_SUFFIX}
    .*\.${BASE_DOMAIN_REGEX}$ 127.0.0.1:${NGINX_TARGET_PORT}${SNIPROXY_PP_SUFFIX}

    # 3. Синтетический псевдо-SNI для входа по голому IP без утечки BASE_DOMAIN сканерам
${SYNTH_IP_AUTH_RULES}

    # 4. Домены белых списков (маскировка VLESS-Reality) -> Xray Reality
${WHITELIST_SNI_RULES}

    # 5. Домены в режиме «Байпас WG» -> изолированный sniproxy-warp внутри ip netns combain-warp (сырой TLS ClientHello)
${WARP_DOMAIN_RULES}

    # 6. Домены в режиме «Прокси-адрес» -> прозрачный проброс наружу (или каскадом на exit-ноду)
${GEO_DOMAIN_RULES}
}
