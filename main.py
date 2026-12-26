import asyncio
import base64
import datetime
import os
import secrets
import subprocess
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

import auth
import cisco_mgr
import db
import notifier
import wg_mgr
import xray_mgr

BASE_DIR = Path(__file__).resolve().parent
PANEL_PATH = os.environ.get("PANEL_PATH", "admin").strip("/")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "")
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"


def _read_cpu_times():
    parts = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
    nums = [int(x) for x in parts[:8]]
    return nums[3] + nums[4], sum(nums)


def _get_system_stats() -> dict:
    i1, t1 = _read_cpu_times()
    time.sleep(0.15)
    i2, t2 = _read_cpu_times()
    dt = max(t2 - t1, 1)
    cpu_pct = round(100.0 * (1.0 - (i2 - i1) / dt), 1)

    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            mem[k.strip()] = int(v.strip().split()[0])
    mem_total = mem.get("MemTotal", 1)
    mem_avail = mem.get("MemAvailable", 0)
    mem_used = mem_total - mem_avail
    mem_pct = round(100.0 * mem_used / max(mem_total, 1), 1)

    rx_bytes = 0
    tx_bytes = 0
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        if ":" not in line:
            continue
        iface, data = line.split(":", 1)
        iface = iface.strip()
        if iface in ("lo", "wg0") or iface.startswith(("vpns", "tun", "docker", "veth")):
            continue
        cols = data.split()
        rx_bytes += int(cols[0])
        tx_bytes += int(cols[8])

    return {
        "cpu_pct": cpu_pct,
        "mem_used_mb": round(mem_used / 1024, 0),
        "mem_total_mb": round(mem_total / 1024, 0),
        "mem_pct": mem_pct,
        "net_rx_gb": round(rx_bytes / (1024 ** 3), 2),
        "net_tx_gb": round(tx_bytes / (1024 ** 3), 2),
    }


async def traffic_watcher_loop():
    while True:
        await asyncio.sleep(60)
        try:
            deltas = xray_mgr.poll_traffic_stats()
            db.add_traffic_bulk(deltas)
            disabled = db.enforce_limits()
            if disabled:
                xray_mgr.apply_config()
                notifier.notify(f"[Xray] Disabled {len(disabled)} user(s) due to limit/expiry.")
        except Exception as e:
            print(f"[XRAY WATCHER ERROR] {e}")
        try:
            wg_mgr.poll_and_enforce()
        except Exception as e:
            print(f"[WG WATCHER ERROR] {e}")
        try:
            cisco_mgr.poll_and_enforce()
        except Exception as e:
            print(f"[CISCO WATCHER ERROR] {e}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    auth.get_secret_key()
    xray_mgr.ensure_default_settings()
    if not db.get_setting("admin_user"):
        db.set_setting("admin_user", ADMIN_USER)
    if not db.get_setting("admin_pass_hash"):
        pwd = ADMIN_PASS or secrets.token_urlsafe(12)
        db.set_setting("admin_pass_hash", auth.hash_password(pwd))
        print(f"[INIT] Admin login: {db.get_setting('admin_user')} / {pwd}")
    task = asyncio.create_task(traffic_watcher_loop())
    yield
    task.cancel()


app = FastAPI(title="Personal VPN Panel", docs_url=None, redoc_url=None, lifespan=lifespan)


def require_auth(request: Request):
    token = request.cookies.get("session", "")
    user = auth.verify_session_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return user


class LoginReq(BaseModel):
    username: str
    password: str


class CreateUserReq(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    limit_gb: float = Field(default=0, ge=0)
    days: int = Field(default=30, ge=0)


class SettingsReq(BaseModel):
    server_host: str = Field(min_length=1)
    inbound_port: int = Field(ge=1, le=65535)
    sni: str = Field(min_length=1)


class NotifyReq(BaseModel):
    discord_webhook: str = ""
    telegram_token: str = ""
    telegram_chat_id: str = ""


class WgCreateReq(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    limit_gb: float = Field(default=0, ge=0)
    days: int = Field(default=30, ge=0)


class CiscoCreateReq(BaseModel):
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=4, max_length=64)
    limit_gb: float = Field(default=0, ge=0)
    days: int = Field(default=30, ge=0)
    max_devices: int = Field(default=2, ge=0)


class CiscoMaxDevReq(BaseModel):
    max_devices: int = Field(ge=0)


@app.get(f"/{PANEL_PATH}", response_class=HTMLResponse)
def serve_panel():
    return (BASE_DIR / "panel.html").read_text(encoding="utf-8")


@app.post("/api/login")
def login(body: LoginReq, response: Response):
    u = db.get_setting("admin_user")
    h = db.get_setting("admin_pass_hash")
    if body.username != u or not auth.verify_password(body.password, h):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = auth.create_session_token(u)
    response.set_cookie(
        "session",
        token,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE,
        max_age=86400 * 7,
    )
    return {"ok": True}


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("session")
    return {"ok": True}


@app.get("/api/system/stats")
def system_stats(_: str = Depends(require_auth)):
    return _get_system_stats()


@app.get("/api/traffic/summary")
def traffic_summary(_: str = Depends(require_auth)):
    host = db.get_setting("server_host", os.getenv("SERVER_HOST", "YOUR_SERVER_IP"))
    x_users = db.list_users()
    w_users = wg_mgr.list_clients(host)
    c_users = cisco_mgr.list_users()

    items = []
    xray_total = 0
    wg_total = 0
    cisco_total = 0

    for u in x_users:
        used = int(u.get("traffic_used_bytes") or 0)
        limit = int(u.get("traffic_limit_bytes") or 0)
        xray_total += used
        items.append({
            "protocol": "Xray",
            "name": u["name"],
            "enabled": bool(u.get("enabled")),
            "used_bytes": used,
            "limit_bytes": limit,
            "expire_at": int(u.get("expire_at") or 0),
        })

    for c in w_users:
        used = int(c.get("traffic_used_bytes") or 0)
        limit = int(c.get("traffic_limit_bytes") or 0)
        wg_total += used
        items.append({
            "protocol": "WireGuard",
            "name": c["name"],
            "enabled": bool(c.get("enabled", True)),
            "used_bytes": used,
            "limit_bytes": limit,
            "expire_at": int(c.get("expire_at") or 0),
        })

    for u in c_users:
        used = int(u.get("traffic_used_bytes") or 0)
        limit = int(u.get("traffic_limit_bytes") or 0)
        cisco_total += used
        items.append({
            "protocol": "Cisco",
            "name": u["username"],
            "enabled": not bool(u.get("locked", False)),
            "used_bytes": used,
            "limit_bytes": limit,
            "expire_at": int(u.get("expire_at") or 0),
        })

    items.sort(key=lambda x: x["used_bytes"], reverse=True)
    return {
        "totals": {
            "xray_bytes": xray_total,
            "wg_bytes": wg_total,
            "cisco_bytes": cisco_total,
            "all_bytes": xray_total + wg_total + cisco_total,
        },
        "counts": {
            "xray": len(x_users),
            "wg": len(w_users),
            "cisco": len(c_users),
            "active": sum(1 for i in items if i["enabled"]),
            "total": len(items),
        },
        "items": items,
    }


@app.get("/api/notify")
def get_notify(_: str = Depends(require_auth)):
    return notifier.load_config()


@app.put("/api/notify")
def set_notify(body: NotifyReq, _: str = Depends(require_auth)):
    notifier.save_config(body.discord_webhook, body.telegram_token, body.telegram_chat_id)
    return {"ok": True}


@app.post("/api/notify/test")
def test_notify(_: str = Depends(require_auth)):
    notifier.notify("[VPN Panel] Test notification OK.")
    return {"ok": True}


@app.get("/api/settings")
def get_settings(_: str = Depends(require_auth)):
    return {
        "server_host": db.get_setting("server_host"),
        "inbound_port": int(db.get_setting("inbound_port", "443")),
        "sni": db.get_setting("sni"),
        "public_key": db.get_setting("public_key"),
        "short_id": db.get_setting("short_id"),
    }


@app.put("/api/settings")
def save_settings(body: SettingsReq, _: str = Depends(require_auth)):
    db.set_setting("server_host", body.server_host.strip())
    db.set_setting("inbound_port", str(body.inbound_port))
    db.set_setting("sni", body.sni.strip())
    return {"ok": True}


@app.post("/api/xray/regen-keys")
def regen_keys(_: str = Depends(require_auth)):
    priv, pub = xray_mgr.generate_reality_keys()
    db.set_setting("private_key", priv)
    db.set_setting("public_key", pub)
    db.set_setting("short_id", secrets.token_hex(4))
    return {"public_key": pub, "short_id": db.get_setting("short_id")}


@app.post("/api/xray/apply")
def apply_xray(_: str = Depends(require_auth)):
    try:
        return xray_mgr.apply_config()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/users")
def list_users(request: Request, _: str = Depends(require_auth)):
    base = str(request.base_url).rstrip("/")
    users = db.list_users()
    for u in users:
        u["vless_uri"] = xray_mgr.build_vless_uri(u)
        u["sub_url"] = f"{base}/sub/{u['sub_token']}"
        u["status_url"] = f"{base}/status/{u['sub_token']}"
    return users


@app.get("/api/users/{user_id}/qr")
def xray_user_qr(user_id: int, _: str = Depends(require_auth)):
    u = db.get_user_by_id(user_id)
    if not u:
        raise HTTPException(status_code=404, detail="Not found")
    uri = xray_mgr.build_vless_uri(u)
    png = subprocess.check_output(["qrencode", "-t", "PNG", "-o", "-"], input=uri.encode("utf-8"))
    return {"qr": "data:image/png;base64," + base64.b64encode(png).decode("ascii"), "name": u["name"]}


@app.post("/api/users")
def add_user(body: CreateUserReq, _: str = Depends(require_auth)):
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Name is required")
    try:
        uid = db.create_user(name, body.limit_gb, body.days)
    except Exception:
        raise HTTPException(status_code=400, detail="User already exists")
    notifier.notify(f"[Xray] New user added: {name} (limit={body.limit_gb}GB, days={body.days})")
    return {"id": uid}


@app.post("/api/users/{user_id}/toggle")
def toggle_user(user_id: int, _: str = Depends(require_auth)):
    u = db.get_user_by_id(user_id)
    if not u:
        raise HTTPException(status_code=404, detail="Not found")
    new_state = not bool(u["enabled"])
    db.update_user_toggle(user_id, new_state)
    return {"enabled": new_state}


@app.post("/api/users/{user_id}/reset")
def reset_user(user_id: int, _: str = Depends(require_auth)):
    db.reset_user_traffic(user_id)
    return {"ok": True}


@app.delete("/api/users/{user_id}")
def remove_user(user_id: int, _: str = Depends(require_auth)):
    db.delete_user(user_id)
    return {"ok": True}


@app.get("/sub/{token}", response_class=PlainTextResponse)
def subscription(token: str):
    u = db.get_user_by_token(token)
    if not u or u["enabled"] != 1:
        raise HTTPException(status_code=404, detail="Subscription unavailable")
    uri = xray_mgr.build_vless_uri(u)
    return base64.b64encode(uri.encode("utf-8")).decode("utf-8")


@app.get("/status/{token}", response_class=HTMLResponse)
def user_status_page(token: str):
    u = db.get_user_by_token(token)
    if not u:
        raise HTTPException(status_code=404, detail="Not found")
    used = (u["traffic_used_bytes"] or 0) / (1024 ** 3)
    lim_b = u["traffic_limit_bytes"] or 0
    lim_str = f"{lim_b / (1024 ** 3):.2f} GB" if lim_b else "Unlimited"
    rem_str = f"{max(0.0, (lim_b - (u['traffic_used_bytes'] or 0)) / (1024 ** 3)):.2f} GB" if lim_b else "Unlimited"
    exp = datetime.datetime.fromtimestamp(u["expire_at"], datetime.timezone.utc).strftime("%Y-%m-%d") if u["expire_at"] else "Never"
    st = "ACTIVE" if u["enabled"] == 1 else "DISABLED"
    color = "#22c55e" if u["enabled"] == 1 else "#f43f5e"
    pct = min(100, int((u["traffic_used_bytes"] or 0) * 100 / lim_b)) if lim_b else 0
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Status - {u['name']}</title>
<style>
  body {{ margin:0; background:radial-gradient(circle at top,#111827,#07090d); color:#e6edf3; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; display:flex; align-items:center; justify-content:center; min-height:100vh; padding:16px; }}
  .card {{ background:rgba(17,22,30,.92); border:1px solid #263041; border-radius:16px; padding:24px; max-width:390px; width:100%; box-shadow:0 20px 50px rgba(0,0,0,.45); }}
  h1 {{ margin:0 0 16px; font-size:18px; letter-spacing:.5px; }}
  .row {{ display:flex; justify-content:space-between; padding:10px 0; border-bottom:1px solid #1f2735; font-size:13px; }}
  .bar {{ background:#0d121a; border-radius:99px; height:9px; overflow:hidden; margin-top:16px; }}
  .fill {{ background:{color}; height:100%; width:{pct}%; transition:width .3s ease; }}
  .badge {{ color:{color}; font-weight:700; }}
</style></head>
<body><div class="card">
  <h1>// {u['name']}</h1>
  <div class="row"><span>Status</span><span class="badge">{st}</span></div>
  <div class="row"><span>Used</span><span>{used:.2f} GB</span></div>
  <div class="row"><span>Limit</span><span>{lim_str}</span></div>
  <div class="row"><span>Remaining</span><span>{rem_str}</span></div>
  <div class="row"><span>Expires</span><span>{exp}</span></div>
  <div class="bar"><div class="fill"></div></div>
</div></body></html>"""


@app.get("/api/wg/clients")
def wg_list(_: str = Depends(require_auth)):
    host = db.get_setting("server_host", os.getenv("SERVER_HOST", "YOUR_SERVER_IP"))
    return {"port": wg_mgr.WG_PORT, "clients": wg_mgr.list_clients(host)}


@app.post("/api/wg/clients")
def wg_add(body: WgCreateReq, _: str = Depends(require_auth)):
    host = db.get_setting("server_host", os.getenv("SERVER_HOST", "YOUR_SERVER_IP"))
    try:
        res = wg_mgr.add_client(body.name, host, body.limit_gb, body.days)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    notifier.notify(f"[WireGuard] New client added: {body.name} (limit={body.limit_gb}GB, days={body.days})")
    return res


@app.post("/api/wg/clients/{name}/toggle")
def wg_toggle(name: str, _: str = Depends(require_auth)):
    try:
        return {"enabled": wg_mgr.toggle_client(name)}
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/wg/clients/{name}/reset")
def wg_reset(name: str, _: str = Depends(require_auth)):
    try:
        wg_mgr.reset_client(name)
        return {"ok": True}
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/api/wg/clients/{name}/qr")
def wg_qr(name: str, _: str = Depends(require_auth)):
    host = db.get_setting("server_host", os.getenv("SERVER_HOST", "YOUR_SERVER_IP"))
    try:
        return {"qr": wg_mgr.get_qr_data_url(name, host)}
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.delete("/api/wg/clients/{name}")
def wg_del(name: str, _: str = Depends(require_auth)):
    try:
        wg_mgr.delete_client(name)
        return {"ok": True}
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/api/cisco/users")
def cisco_list(_: str = Depends(require_auth)):
    host = db.get_setting("server_host", os.getenv("SERVER_HOST", "YOUR_SERVER_IP"))
    return {"server": f"{host}:{cisco_mgr.CISCO_PORT}", "users": cisco_mgr.list_users()}


@app.post("/api/cisco/users")
def cisco_add(body: CiscoCreateReq, _: str = Depends(require_auth)):
    try:
        cisco_mgr.add_user(body.username, body.password, body.limit_gb, body.days, body.max_devices)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    notifier.notify(f"[Cisco] New user added: {body.username} (limit={body.limit_gb}GB, days={body.days}, max={body.max_devices})")
    return {"ok": True}


@app.put("/api/cisco/users/{username}/max-devices")
def cisco_max_devices(username: str, body: CiscoMaxDevReq, _: str = Depends(require_auth)):
    try:
        cisco_mgr.set_max_devices(username, body.max_devices)
        return {"ok": True, "max_devices": body.max_devices}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/cisco/users/{username}/toggle")
def cisco_toggle(username: str, _: str = Depends(require_auth)):
    try:
        return {"locked": cisco_mgr.toggle_user(username)}
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/cisco/users/{username}/reset")
def cisco_reset(username: str, _: str = Depends(require_auth)):
    try:
        cisco_mgr.reset_user(username)
        return {"ok": True}
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.delete("/api/cisco/users/{username}")
def cisco_del(username: str, _: str = Depends(require_auth)):
    try:
        cisco_mgr.delete_user(username)
        return {"ok": True}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
