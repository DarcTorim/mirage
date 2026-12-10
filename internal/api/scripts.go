package api

import "text/template"

var nodeScript = template.Must(template.New("node").Parse(`#!/usr/bin/env bash
# Mirage — установка ноды. Сгенерировано панелью.
set -euo pipefail
PANEL="{{.Panel}}"
TOKEN="{{.Token}}"
SB_VER="{{.SingBox}}"

c_ok()  { printf '\033[32m✔ %s\033[0m\n' "$*"; }
c_err() { printf '\033[31m✘ %s\033[0m\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || c_err "запустите от root (sudo)"
command -v systemctl >/dev/null || c_err "нужен systemd"
command -v curl >/dev/null || c_err "нужен curl"

case "$(uname -m)" in
  x86_64|amd64) A=amd64 ;;
  aarch64|arm64) A=arm64 ;;
  *) c_err "архитектура $(uname -m) не поддерживается" ;;
esac

install -d -m 700 /etc/mirage
curl -fsSL "$PANEL/dl/mirage-linux-$A" -o /usr/local/bin/mirage.new
chmod 755 /usr/local/bin/mirage.new && mv /usr/local/bin/mirage.new /usr/local/bin/mirage
c_ok "агент mirage установлен"

if ! /usr/local/bin/sing-box version 2>/dev/null | grep -q "$SB_VER"; then
  TMP=$(mktemp -d)
  curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v$SB_VER/sing-box-$SB_VER-linux-$A.tar.gz" | tar xz -C "$TMP"
  install -m 755 "$TMP/sing-box-$SB_VER-linux-$A/sing-box" /usr/local/bin/sing-box
  rm -rf "$TMP"
fi
c_ok "sing-box $SB_VER установлен"

cat > /etc/mirage/agent.json <<EOF
{"panel":"$PANEL","token":"$TOKEN"}
EOF
chmod 600 /etc/mirage/agent.json

# BBR и сетевые буферы: заметно ускоряет TCP-транспорты на дальних каналах
cat > /etc/sysctl.d/90-mirage.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_mtu_probing = 1
EOF
sysctl --system >/dev/null 2>&1 || true

cat > /etc/systemd/system/mirage-singbox.service <<'EOF'
[Unit]
Description=Mirage sing-box
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sing-box run -c /etc/mirage/sing-box.json
Restart=always
RestartSec=3
LimitNOFILE=1048576
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/etc/mirage
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/mirage-agent.service <<'EOF'
[Unit]
Description=Mirage node agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/mirage agent -config /etc/mirage/agent.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now mirage-agent >/dev/null
systemctl restart mirage-agent
c_ok "нода подключается к панели — через несколько секунд она станет «онлайн»"
`))

var probeScript = template.Must(template.New("probe").Parse(`#!/usr/bin/env bash
# Mirage — установка пробы (ставится ВНУТРИ сети, где работает DPI: домашний сервер, российский VPS).
set -euo pipefail
PANEL="{{.Panel}}"
TOKEN="{{.Token}}"
[ "$(id -u)" = 0 ] || { echo "запустите от root"; exit 1; }
case "$(uname -m)" in x86_64|amd64) A=amd64 ;; aarch64|arm64) A=arm64 ;; *) echo "arch?"; exit 1 ;; esac
install -d -m 700 /etc/mirage
curl -fsSL "$PANEL/dl/mirage-linux-$A" -o /usr/local/bin/mirage.new
chmod 755 /usr/local/bin/mirage.new && mv /usr/local/bin/mirage.new /usr/local/bin/mirage
cat > /etc/mirage/probe.json <<EOF
{"panel":"$PANEL","token":"$TOKEN"}
EOF
chmod 600 /etc/mirage/probe.json
cat > /etc/systemd/system/mirage-probe.service <<'EOF'
[Unit]
Description=Mirage DPI probe
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/mirage probe -config /etc/mirage/probe.json
Restart=always
RestartSec=10
DynamicUser=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now mirage-probe >/dev/null
systemctl restart mirage-probe
echo "✔ проба запущена, первые результаты появятся в панели через минуту"
`))
