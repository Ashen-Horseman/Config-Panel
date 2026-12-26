import json
import threading
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CFG_FILE = BASE_DIR / "notify.json"


def load_config() -> dict:
    if not CFG_FILE.exists():
        return {"discord_webhook": "", "telegram_token": "", "telegram_chat_id": ""}
    try:
        return json.loads(CFG_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"discord_webhook": "", "telegram_token": "", "telegram_chat_id": ""}


def save_config(discord_webhook: str = "", telegram_token: str = "", telegram_chat_id: str = ""):
    data = {
        "discord_webhook": discord_webhook.strip(),
        "telegram_token": telegram_token.strip(),
        "telegram_chat_id": telegram_chat_id.strip(),
    }
    CFG_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _send_sync(text: str):
    cfg = load_config()
    discord_url = cfg.get("discord_webhook", "").strip()
    tg_token = cfg.get("telegram_token", "").strip()
    tg_chat = cfg.get("telegram_chat_id", "").strip()

    if discord_url:
        try:
            body = json.dumps({"content": text}).encode("utf-8")
            req = urllib.request.Request(
                discord_url,
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "VPN-Panel"},
            )
            urllib.request.urlopen(req, timeout=8)
        except Exception as e:
            print(f"[DISCORD NOTIFY ERROR] {e}")

    if tg_token and tg_chat:
        try:
            url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
            body = json.dumps({"chat_id": tg_chat, "text": text}).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req, timeout=8)
        except Exception as e:
            print(f"[TELEGRAM NOTIFY ERROR] {e}")


def notify(text: str):
    threading.Thread(target=_send_sync, args=(text,), daemon=True).start()
