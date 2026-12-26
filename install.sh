#!/usr/bin/env bash
set -e

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_NAME="vpn-panel"

echo "=== Config-Panel Installer ==="

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root: sudo bash install.sh"
  exit 1
fi

read -rp "Admin username [admin]: " ADMIN_USER
ADMIN_USER="${ADMIN_USER:-admin}"

read -rsp "Admin password (leave blank to auto-generate): " ADMIN_PASS
echo
if [ -z "$ADMIN_PASS" ]; then
  ADMIN_PASS="$(openssl rand -base64 16 | tr -dc 'A-Za-z0-9' | head -c 16)"
  echo "Generated admin password: $ADMIN_PASS"
fi

read -rp "Secret panel path (e.g. mypanel) [admin]: " PANEL_PATH
PANEL_PATH="${PANEL_PATH:-admin}"
PANEL_PATH="${PANEL_PATH#/}"

DEFAULT_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
read -rp "Server IP or domain [${DEFAULT_IP}]: " SERVER_HOST
SERVER_HOST="${SERVER_HOST:-$DEFAULT_IP}"

read -rp "Panel port [51829]: " PANEL_PORT
PANEL_PORT="${PANEL_PORT:-51829}"

read -rp "Enable COOKIE_SECURE (1 for HTTPS, 0 for HTTP) [0]: " COOKIE_SECURE
COOKIE_SECURE="${COOKIE_SECURE:-0}"

echo "[1/4] Creating .env..."
cat > "$APP_DIR/.env" <<EOF
PANEL_PATH=$PANEL_PATH
ADMIN_USER=$ADMIN_USER
ADMIN_PASS=$ADMIN_PASS
SERVER_HOST=$SERVER_HOST
COOKIE_SECURE=$COOKIE_SECURE
EOF
chmod 600 "$APP_DIR/.env"

echo "[2/4] Setting up Python virtual environment..."
if ! command -v python3 >/dev/null 2>&1; then
  apt-get update && apt-get install -y python3 python3-venv python3-pip
fi

python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --upgrade pip
"$APP_DIR/venv/bin/pip" install -r "$APP_DIR/requirements.txt"

echo "[3/4] Creating systemd service ($SERVICE_NAME)..."
cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=Config-Panel Multi-Protocol VPN Control Panel
After=network.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR
EnvironmentFile=$APP_DIR/.env
ExecStart=$APP_DIR/venv/bin/uvicorn main:app --host 0.0.0.0 --port $PANEL_PORT
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

echo "[4/4] Starting service..."
systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME"

echo ""
echo "=== Done! ==="
echo "URL:      http://${SERVER_HOST}:${PANEL_PORT}/${PANEL_PATH}"
echo "Username: $ADMIN_USER"
echo "Password: $ADMIN_PASS"
echo "Status:   sudo systemctl status $SERVICE_NAME"