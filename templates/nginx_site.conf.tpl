# ==============================================================================
# Server-Combain — Шаблон конфигурации Nginx (127.0.0.1:${NGINX_INTERNAL_HTTPS_PORT} + PROXY protocol)
# Трафик поступает от sniproxy по 443 порту, сертификат берется из Let's Encrypt.
# ==============================================================================

# Безопасный ключ rate-limit: учитывает реальный IP клиента из PROXY protocol,
# но не устраивает глобальный самобан 127.0.0.1 при локальных запросах без PROXY protocol.
map $remote_addr $combain_limit_key {
    127.0.0.1 "";
    ::1       "";
    default   $binary_remote_addr;
}

limit_req_zone $combain_limit_key zone=combain_api_limit:10m rate=10r/s;
limit_req_zone $combain_limit_key zone=combain_login_limit:10m rate=5r/s;

server {
    listen 80 default_server;
    server_name ${BASE_DOMAIN} ${DNS_DOMAIN};
    client_max_body_size 32m;

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    location = /speedtest/sink {
        access_log off;
        return 204;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 127.0.0.1:${NGINX_INTERNAL_HTTPS_PORT} ssl;
    listen 127.0.0.1:${NGINX_INTERNAL_PP_PORT} ssl proxy_protocol;
    http2 on;
    http2_max_concurrent_streams 256;
    keepalive_requests 10000;
    server_name ${BASE_DOMAIN} ${VK_CDN_DOMAIN} ${YA_CDN_DOMAIN};
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    large_client_header_buffers 8 32k;
    tcp_nodelay on;
    keepalive_timeout 300s;

    ssl_certificate     /etc/letsencrypt/live/${BASE_DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${BASE_DOMAIN}/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_session_cache   shared:SSL:10m;
    ssl_session_timeout 10m;

    # Скрытая панель управления 3x-ui
    location ^~ /${SECRET_PANEL_PATH}/ {
        proxy_pass http://127.0.0.1:${XUI_INTERNAL_PORT}/${SECRET_PANEL_PATH}/;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }

    # --- VK Cloud CDN (XHTTP и WebSocket) ---
    location ^~ /${XHTTP_VK_PATH} {
        proxy_pass http://127.0.0.1:${XRAY_VK_XHTTP_PORT};
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        gzip off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        client_max_body_size 0;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location ^~ /${WS_VK_PATH} {
        proxy_pass http://127.0.0.1:${XRAY_VK_WS_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
    }

    # --- Основной скоростной XHTTP (h2c / stream-one + Yandex Cloud CDN) и WebSocket ---
    location ^~ /${XHTTP_YA_PATH} {
        grpc_pass grpc://127.0.0.1:${XRAY_YA_XHTTP_PORT};
        grpc_socket_keepalive on;
        grpc_read_timeout 3600s;
        grpc_send_timeout 3600s;
        grpc_buffer_size 64k;
        client_max_body_size 0;
        client_body_timeout 3600s;
        client_body_buffer_size 512k;
        grpc_set_header Host $host;
        grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location ^~ /${WS_YA_PATH} {
        proxy_pass http://127.0.0.1:${XRAY_YA_WS_PORT};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
    }

    # --- Временный Drag&Drop портал миграции (активен только во время окна в 1 час) ---
    location ^~ /${BACKUP_DROP_PATH}/ {
        proxy_pass http://127.0.0.1:${BACKUP_DROP_INTERNAL_PORT}/;
        proxy_http_version 1.1;
        proxy_request_buffering off;
        client_max_body_size 2G;
        proxy_set_header Host $host;
    }

    # --- Единая подписка для VPN-приложений (Base64 URI + нативный Xray JSON с анти-ТСПУ фрагментацией) ---
    location = /sub/${SUB_TOKEN} {
        access_log off;
        default_type "text/plain; charset=utf-8";
        alias /etc/nginx/conf.d/sub_payload.b64;
        add_header Profile-Title "base64:${SUB_TITLE_B64}" always;
        add_header Profile-Update-Interval "6" always;
        add_header Subscription-Userinfo "upload=0; download=0; total=0; expire=0" always;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
    }

    location = /sub-json/${SUB_TOKEN} {
        access_log off;
        default_type "application/json; charset=utf-8";
        alias /etc/nginx/conf.d/sub_payload.json;
        add_header Profile-Title "base64:${SUB_TITLE_B64}" always;
        add_header Profile-Update-Interval "6" always;
        add_header Subscription-Userinfo "upload=0; download=0; total=0; expire=0" always;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
    }

    location ^~ /sub/ {
        access_log off;
        return 404;
    }

    location ^~ /sub-json/ {
        access_log off;
        return 404;
    }

    # --- Combain-Mesh API, Веб-админка пользователей и персональные подписки (порт 22777 по умолчанию;
    #     используется литерал 22777, т.к. envsubst в 02_ssl_nginx.sh подставляет явный список переменных) ---
    location = /api/v1/client/login {
        access_log off;
        limit_req zone=combain_login_limit burst=10 nodelay;
        proxy_pass http://127.0.0.1:22777;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Combain-Tls-Port "8443";
        proxy_set_header X-Sub-Token $http_x_sub_token;
        proxy_set_header X-HWID $http_x_hwid;
        proxy_set_header X-Device-Name $http_x_device_name;
        proxy_read_timeout 15s;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
    }

    location ^~ /api/v1/client/ {
        access_log off;
        client_max_body_size 4m;
        limit_req zone=combain_api_limit burst=25 nodelay;
        proxy_pass http://127.0.0.1:22777;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Combain-Tls-Port "8443";
        proxy_set_header X-Sub-Token $http_x_sub_token;
        proxy_set_header X-HWID $http_x_hwid;
        proxy_set_header X-Device-Name $http_x_device_name;
        proxy_read_timeout 15s;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
    }

    location = /go {
        access_log off;
        limit_req zone=combain_api_limit burst=20 nodelay;
        proxy_pass http://127.0.0.1:22777;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Combain-Tls-Port "8443";
        proxy_read_timeout 10s;
    }

    location = /${USERS_ADMIN_PATH} {
        access_log off;
        return 301 https://$host/${USERS_ADMIN_PATH}/;
    }

    location ^~ /${USERS_ADMIN_PATH}/ {
        access_log off;
        limit_req zone=combain_api_limit burst=30 nodelay;
        proxy_pass http://127.0.0.1:22777;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Combain-Tls-Port "8443";
        proxy_read_timeout 15s;
    }

    location ^~ /u/ {
        access_log off;
        limit_req zone=combain_api_limit burst=20 nodelay;
        proxy_pass http://127.0.0.1:22777;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Combain-Tls-Port "8443";
        proxy_set_header X-Sub-Token $http_x_sub_token;
        proxy_set_header X-HWID $http_x_hwid;
        proxy_set_header X-Device-Name $http_x_device_name;
        proxy_read_timeout 15s;
    }

    location ^~ /u-json/ {
        access_log off;
        limit_req zone=combain_api_limit burst=20 nodelay;
        proxy_pass http://127.0.0.1:22777;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Combain-Tls-Port "8443";
        proxy_set_header X-Sub-Token $http_x_sub_token;
        proxy_set_header X-HWID $http_x_hwid;
        proxy_set_header X-Device-Name $http_x_device_name;
        proxy_read_timeout 15s;
    }

    # --- Сервис проверки скорости NetPulse (Download / Upload / Ping) ---
    location = /speedtest/ping {
        access_log off;
        add_header Cache-Control "no-store, no-cache, must-revalidate";
        return 204;
    }

    location = /speedtest/down {
        access_log off;
        default_type application/octet-stream;
        alias /usr/share/nginx/decoy/chunks/speedtest_8m.bin;
        add_header Accept-Ranges bytes;
        add_header Cache-Control "no-store, no-cache, must-revalidate";
        add_header X-Content-Type-Options nosniff;
    }

    location = /speedtest/up {
        access_log off;
        client_max_body_size 16m;
        client_body_buffer_size 8m;
        proxy_request_buffering on;
        proxy_pass http://127.0.0.1:80/speedtest/sink;
    }

    # --- Эмуляция медиа-сегментов для длительного теста стабильности 4K-потока ---
    location = /videoplayback {
        access_log off;
        default_type video/mp4;
        alias /usr/share/nginx/decoy/chunks/abr_stream.bin;
        add_header Accept-Ranges bytes;
        add_header Cache-Control "no-store, no-cache, must-revalidate";
        add_header X-Content-Type-Options nosniff;
    }

    # --- Эмуляция синхронизации блока данных ---
    location = /cloud-sync {
        access_log off;
        default_type application/octet-stream;
        alias /usr/share/nginx/decoy/chunks/cloud_blob.bin;
        add_header Accept-Ranges bytes;
        add_header Cache-Control "no-store, no-cache, must-revalidate";
        add_header X-Content-Type-Options nosniff;
    }

    # --- Локальная коллекция видео/анимаций котиков для карт рогалика ---
    location ^~ /cats/ {
        access_log off;
        root /usr/share/nginx/decoy;
        add_header Cache-Control "public, max-age=3600";
    }

    # --- Fallback DoH на основном домене (для режима single domain) ---
    location = /dns-query {
        proxy_pass https://127.0.0.1:${AGH_INTERNAL_HTTPS_PORT}/dns-query;
        proxy_ssl_verify off;
        proxy_ssl_server_name on;
        proxy_ssl_name ${DNS_DOMAIN};
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }

    # --- Сайт-заглушка (NetPulse SpeedTest + карточный рогалик «Лапки и Руны») ---
    location / {
        root /usr/share/nginx/decoy;
        index index.html;
        try_files $uri $uri/ /index.html;
    }
}
