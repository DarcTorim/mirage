#!/usr/bin/env bash
# Установка панели Mirage.
#   sudo ./install-panel.sh ./dist/mirage-linux-amd64 panel.example.com
# Второй аргумент (домен) необязателен: с ним ставится Caddy с автоматическим HTTPS.
set -euo pipefail
BIN="${1:?путь к бинарю mirage-linux-<arch>}"
DOMAIN="${2:-}"
[ "$(id -u)" = 0 ] || { echo "запустите от root"; exit 1; }

install -m 755 "$BIN" /usr/local/bin/mirage
install -d -m 700 /var/lib/mirage/bin
# бинари под другие архитектуры — для установки нод на arm64/amd64
for f in "$(dirname "$BIN")"/mirage-linux-*; do cp -f "$f" /var/lib/mirage/bin/ 2>/dev/null || true; done

LISTEN=":8080"
[ -n "$DOMAIN" ] && LISTEN="127.0.0.1:8080"

cat > /etc/systemd/system/mirage-panel.service <<EOF
[Unit]
Description=Mirage panel
After=network-online.target

[Service]
ExecStart=/usr/local/bin/mirage panel -listen $LISTEN -data /var/lib/mirage
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/mirage
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

if [ -n "$DOMAIN" ]; then
  if ! command -v caddy >/dev/null; then
    apt-get update -qq && apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https curl gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -qq && apt-get install -y -qq caddy
  fi
  cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
	encode zstd gzip
	reverse_proxy 127.0.0.1:8080 {
		header_up X-Real-IP {remote_host}
	}
	header -Server
}
EOF
  systemctl reload caddy || systemctl restart caddy
fi

systemctl daemon-reload
systemctl enable --now mirage-panel
sleep 2
echo
cat /var/lib/mirage/initial-credentials.txt 2>/dev/null || echo "Панель уже была инициализирована. Сброс пароля: mirage reset-admin"
[ -n "$DOMAIN" ] && echo "Адрес: https://$DOMAIN$(grep -oP 'путь:\s+\K\S+' /var/lib/mirage/initial-credentials.txt 2>/dev/null || true)"
