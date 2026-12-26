# Config-Panel

A lightweight **FastAPI** web control panel for managing multi-protocol VPN servers (**Xray VLESS Reality**, **WireGuard**, and **Cisco OpenConnect / `ocserv`**) with environment-based configuration and an interactive setup script.

## Features

- **Xray (VLESS Reality)**
  - Create, toggle, reset traffic, and delete users
  - Per-user traffic limits and expiration dates (checked automatically every 60 seconds)
  - Reality key pair & `short_id` regeneration
  - Base64 subscription link (`/sub/{token}`) and VLESS URI generation
- **WireGuard**
  - Add and remove clients
  - Instant QR code generation for mobile clients
- **Cisco OpenConnect (`ocserv`)**
  - Add and remove VPN user accounts
- **Security & Portability**
  - Secret login path (`PANEL_PATH`) and `HttpOnly` session cookies
  - Credentials and server host configured via `.env` (no hardcoded secrets)
  - Runs as a lightweight `systemd` service

## Quick Install

```bash
git clone https://github.com/Ashen-Horseman/Config-Panel.git /opt/my-vpn-panel
cd /opt/my-vpn-panel
sudo bash install.sh
```

During setup, `install.sh` will prompt you for:
- Admin username & password (leave password blank to auto-generate)
- Secret panel URL path
- Server IP or domain
- Panel port (default: `51829`)

## Manual Configuration

If you prefer not to use `install.sh`, copy `.env.example` to `.env` and edit the values:

```env
PANEL_PATH=admin
ADMIN_USER=admin
ADMIN_PASS=change_this_password
SERVER_HOST=YOUR_SERVER_IP
COOKIE_SECURE=0
```

Then create a virtual environment, install dependencies, and run the app:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 51829
```

## Updating Admin Credentials

`ADMIN_USER` and `ADMIN_PASS` are written to `panel.db` on the first startup. To change them later, update `.env`, clear the old entries, and restart the service:

```bash
sqlite3 /opt/my-vpn-panel/panel.db "DELETE FROM settings WHERE key IN ('admin_user', 'admin_pass_hash');"
sudo systemctl restart vpn-panel
```

## Project Structure

```text
├── main.py            # FastAPI routes & background traffic watcher
├── auth.py            # Password hashing & session tokens
├── db.py              # SQLite database helpers
├── xray_mgr.py        # Xray Reality config & traffic polling
├── wg_mgr.py          # WireGuard client & QR management
├── cisco_mgr.py       # Cisco OpenConnect (ocserv) user management
├── panel.html         # Web dashboard UI
├── install.sh         # Interactive systemd installer
├── requirements.txt   # Python dependencies
├── .env.example       # Environment variable template
└── .gitignore
```

## Service Management

```bash
sudo systemctl status vpn-panel
sudo systemctl restart vpn-panel
sudo journalctl -u vpn-panel -f
```
