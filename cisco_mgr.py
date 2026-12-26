import notifier
import json
import re
import subprocess
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CISCO_STATE = BASE_DIR / "cisco_users.json"
OCPASSWD = Path("/etc/ocserv/ocpasswd")
CISCO_PORT = 8443


def _load_meta() -> dict[str, dict]:
    if not CISCO_STATE.exists():
        return {}
    return json.loads(CISCO_STATE.read_text(encoding="utf-8"))


def _save_meta(meta: dict[str, dict]):
    CISCO_STATE.write_text(json.dumps(meta, indent=2), encoding="utf-8")


def list_users() -> list[dict]:
    if not OCPASSWD.exists():
        return []
    meta = _load_meta()
    users = []
    for line in OCPASSWD.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        parts = line.split(":")
        username = parts[0]
        locked = len(parts) > 2 and parts[2].startswith("!")
        m = meta.get(username, {})
        users.append({
            "username": username,
            "locked": locked,
            "traffic_used_bytes": m.get("traffic_used_bytes", 0),
            "traffic_limit_bytes": m.get("traffic_limit_bytes", 0),
            "expire_at": m.get("expire_at", 0),
            "max_devices": int(m.get("max_devices", 2)),
            "active_sessions": len(m.get("sessions", {})),
        })
    return users


def add_user(username: str, password: str, limit_gb: float = 0, days: int = 30, max_devices: int = 2):
    username = username.strip()
    if not username or not re.match(r"^[A-Za-z0-9._-]+$", username):
        raise ValueError("Username must use only letters, numbers, dot, dash, underscore")
    if len(password) < 4:
        raise ValueError("Password must be at least 4 characters")
    OCPASSWD.touch(exist_ok=True)
    subprocess.run(
        ["ocpasswd", "-c", str(OCPASSWD), username],
        input=f"{password}\n{password}\n",
        text=True,
        check=True,
    )
    meta = _load_meta()
    meta[username] = {
        "traffic_used_bytes": 0,
        "traffic_limit_bytes": int(limit_gb * (1024 ** 3)) if limit_gb > 0 else 0,
        "expire_at": int(time.time()) + days * 86400 if days > 0 else 0,
        "max_devices": int(max_devices),
        "sessions": {},
    }
    _save_meta(meta)


def toggle_user(username: str) -> bool:
    users = {u["username"]: u for u in list_users()}
    if username not in users:
        raise ValueError("Cisco user not found")
    currently_locked = users[username]["locked"]
    if currently_locked:
        subprocess.run(["ocpasswd", "-c", str(OCPASSWD), "-u", username], check=True)
        return False
    else:
        subprocess.run(["ocpasswd", "-c", str(OCPASSWD), "-l", username], check=True)
        subprocess.run(["occtl", "disconnect", "user", username], check=False, stderr=subprocess.DEVNULL)
        return True


def reset_user(username: str):
    meta = _load_meta()
    m = meta.setdefault(username, {"traffic_used_bytes": 0, "traffic_limit_bytes": 0, "expire_at": 0, "sessions": {}})
    m["traffic_used_bytes"] = 0
    m["sessions"] = {}
    _save_meta(meta)
    subprocess.run(["ocpasswd", "-c", str(OCPASSWD), "-u", username], check=False, stderr=subprocess.DEVNULL)



def set_max_devices(username: str, max_devices: int):
    if max_devices < 0:
        raise ValueError("max_devices must be >= 0")
    meta = _load_meta()
    m = meta.setdefault(username, {"traffic_used_bytes": 0, "traffic_limit_bytes": 0, "expire_at": 0, "sessions": {}})
    m["max_devices"] = int(max_devices)
    _save_meta(meta)

def delete_user(username: str):
    if OCPASSWD.exists():
        subprocess.run(["ocpasswd", "-c", str(OCPASSWD), "-d", username], check=True)
        subprocess.run(["occtl", "disconnect", "user", username], check=False, stderr=subprocess.DEVNULL)
    meta = _load_meta()
    if username in meta:
        meta.pop(username)
        _save_meta(meta)


def poll_and_enforce():
    meta = _load_meta()
    if not meta:
        return
    try:
        out = subprocess.check_output(["occtl", "-j", "show", "users"], text=True, stderr=subprocess.DEVNULL)
        active_sessions = json.loads(out) if out.strip() else []
    except Exception:
        active_sessions = []

    changed = False
    for s in active_sessions:
        username = s.get("Username")
        sid = str(s.get("ID", ""))
        if not username or not sid or username not in meta:
            continue
        rx = int(s.get("RX") or 0)
        tx = int(s.get("TX") or 0)
        total = rx + tx
        m = meta[username]
        sessions = m.setdefault("sessions", {})
        prev = int(sessions.get(sid, 0))
        if total > prev:
            m["traffic_used_bytes"] = int(m.get("traffic_used_bytes", 0)) + (total - prev)
            sessions[sid] = total
            changed = True

    active_ids_by_user = {}
    for s in active_sessions:
        u = s.get("Username")
        if u:
            active_ids_by_user.setdefault(u, set()).add(str(s.get("ID", "")))

    now = int(time.time())
    users_status = {u["username"]: u["locked"] for u in list_users()}
    for username, m in meta.items():
        if "sessions" in m:
            live_ids = active_ids_by_user.get(username, set())
            cleaned = {k: v for k, v in m["sessions"].items() if k in live_ids}
            if len(cleaned) != len(m["sessions"]):
                m["sessions"] = cleaned
                changed = True


        max_dev = int(m.get("max_devices", 0))
        if max_dev > 0:
            user_sessions = [s for s in active_sessions if s.get("Username") == username]
            if len(user_sessions) > max_dev:
                for extra in user_sessions[max_dev:]:
                    sid_extra = str(extra.get("ID", ""))
                    if sid_extra:
                        subprocess.run(["occtl", "disconnect", "id", sid_extra], check=False, stderr=subprocess.DEVNULL)
                notifier.notify(f"[Cisco] User {username} exceeded max_devices ({max_dev}); extra session(s) disconnected.")

        if users_status.get(username) is False:
            limit_b = int(m.get("traffic_limit_bytes", 0))
            used_b = int(m.get("traffic_used_bytes", 0))
            exp = int(m.get("expire_at", 0))
            if (limit_b > 0 and used_b >= limit_b) or (exp > 0 and now >= exp):
                subprocess.run(["ocpasswd", "-c", str(OCPASSWD), "-l", username], check=False)
                subprocess.run(["occtl", "disconnect", "user", username], check=False, stderr=subprocess.DEVNULL)
                reason = "expired" if (exp > 0 and now >= exp) else "limit reached"
                notifier.notify(f"[Cisco] User {username} locked & disconnected ({reason}).")

    if changed:
        _save_meta(meta)
