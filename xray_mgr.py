import json
import os
import re
import secrets
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import quote

import db

XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
XRAY_CONFIG_PATH = Path(os.environ.get("XRAY_CONFIG", "/usr/local/etc/xray/config.json"))
API_PORT = int(os.environ.get("XRAY_API_PORT", "10085"))


def generate_reality_keys():
    out = subprocess.check_output(["/usr/local/bin/xray", "x25519"], text=True, stderr=subprocess.STDOUT)
    priv_m = re.search(r"Private\s*key:\s*(\S+)", out, re.IGNORECASE)
    pub_m = re.search(r"(?:Public\s*key|Password\s*\(PublicKey\)):\s*(\S+)", out, re.IGNORECASE)
    if not priv_m or not pub_m:
        raise RuntimeError(f"Could not parse xray x25519 output:\n{out}")
    return priv_m.group(1), pub_m.group(1)


def ensure_default_settings():
    defaults = {
        "server_host": os.environ.get("SERVER_HOST", "YOUR_SERVER_IP"),
        "inbound_port": "443",
        "sni": "www.microsoft.com",
        "short_id": secrets.token_hex(4),
        "private_key": "",
        "public_key": "",
    }
    for k, v in defaults.items():
        if not db.get_setting(k):
            db.set_setting(k, v)

    if not db.get_setting("private_key") or not db.get_setting("public_key"):
        try:
            priv, pub = generate_reality_keys()
            db.set_setting("private_key", priv)
            db.set_setting("public_key", pub)
        except Exception:
            pass


def build_config() -> dict:
    port = int(db.get_setting("inbound_port", "443"))
    sni = db.get_setting("sni", "www.microsoft.com").strip()
    priv = db.get_setting("private_key", "").strip()
    sid = db.get_setting("short_id", "0123abcd").strip()

    clients = [
        {"id": u["uuid"], "email": u["name"], "flow": "xtls-rprx-vision"}
        for u in db.list_users()
        if u["enabled"] == 1
    ]

    return {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]},
        "policy": {
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
        },
        "inbounds": [
            {
                "tag": "api-in",
                "listen": "127.0.0.1",
                "port": API_PORT,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
            {
                "tag": "vless-reality",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": clients, "decryption": "none"},
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": f"{sni}:443",
                        "xver": 0,
                        "serverNames": [sni],
                        "privateKey": priv,
                        "shortIds": [sid],
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            },
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
            ]
        },
    }


def apply_config() -> dict:
    if not db.get_setting("private_key"):
        priv, pub = generate_reality_keys()
        db.set_setting("private_key", priv)
        db.set_setting("public_key", pub)

    cfg = build_config()
    XRAY_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(cfg, indent=2)

    fd, tmp_path = tempfile.mkstemp(prefix="xray_", suffix=".json", dir=str(XRAY_CONFIG_PATH.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(raw)

        test = subprocess.run([XRAY_BIN, "run", "-test", "-config", tmp_path], capture_output=True, text=True)
        if test.returncode != 0:
            raise RuntimeError(f"Xray config test failed: {(test.stderr or test.stdout).strip()}")

        os.replace(tmp_path, XRAY_CONFIG_PATH)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    res = subprocess.run(["systemctl", "restart", "xray"], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"systemctl restart xray failed: {res.stderr.strip()}")
    return {"status": "applied", "clients": len(cfg["inbounds"][1]["settings"]["clients"])}


def poll_traffic_stats() -> dict[str, int]:
    res = subprocess.run(
        [XRAY_BIN, "api", "statsquery", f"--server=127.0.0.1:{API_PORT}", "-pattern", "user>>>", "-reset"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return {}

    data = json.loads(res.stdout)
    deltas: dict[str, int] = {}
    for item in data.get("stat", []):
        parts = item.get("name", "").split(">>>")
        if len(parts) == 4 and parts[0] == "user" and parts[2] == "traffic":
            email = parts[1]
            deltas[email] = deltas.get(email, 0) + int(item.get("value", 0))
    return deltas


def build_vless_uri(user: dict) -> str:
    host = db.get_setting("server_host", "YOUR_SERVER_IP").strip()
    port = db.get_setting("inbound_port", "443").strip()
    sni = db.get_setting("sni", "www.microsoft.com").strip()
    pbk = db.get_setting("public_key", "").strip()
    sid = db.get_setting("short_id", "").strip()
    label = quote(user["name"])
    return (
        f"vless://{user['uuid']}@{host}:{port}"
        f"?encryption=none&flow=xtls-rprx-vision&security=reality"
        f"&sni={quote(sni)}&fp=chrome&pbk={quote(pbk)}&sid={quote(sid)}"
        f"&type=tcp#{label}"
    )
