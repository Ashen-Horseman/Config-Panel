import notifier
import base64
import json
import re
import subprocess
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
WG_STATE = BASE_DIR / "wg_clients.json"
WG_CONF = Path("/etc/wireguard/wg0.conf")
WG_PUB_FILE = Path("/etc/wireguard/server_public.key")
WG_PORT = 51820


def _load_clients() -> list[dict]:
    if not WG_STATE.exists():
        return []
    clients = json.loads(WG_STATE.read_text(encoding="utf-8"))
    for c in clients:
        c.setdefault("enabled", True)
        c.setdefault("traffic_used_bytes", 0)
        c.setdefault("traffic_limit_bytes", 0)
        c.setdefault("expire_at", 0)
        c.setdefault("last_raw_rx", 0)
        c.setdefault("last_raw_tx", 0)
    return clients


def _save_clients(clients: list[dict]):
    WG_STATE.write_text(json.dumps(clients, indent=2), encoding="utf-8")


def _get_interface_section() -> str:
    content = WG_CONF.read_text(encoding="utf-8")
    parts = re.split(r"(?m)^[Peer]", content, maxsplit=1)
    return parts[0].strip()


def _sync_conf(clients: list[dict]):
    iface = _get_interface_section()
    blocks = [iface]
    for c in clients:
        if not c.get("enabled", True):
            continue
        blocks.append(
            f"[Peer]\n"
            f"# {c['name']}\n"
            f"PublicKey = {c['public_key']}\n"
            f"AllowedIPs = {c['ip']}/32"
        )
    WG_CONF.write_text("\n\n".join(blocks) + "\n", encoding="utf-8")
    WG_CONF.chmod(0o600)


def _next_ip(clients: list[dict]) -> str:
    used = {int(c["ip"].split(".")[-1]) for c in clients}
    for i in range(2, 255):
        if i not in used:
            return f"10.10.0.{i}"
    raise RuntimeError("No free IP left in 10.10.0.0/24")


def _server_pub() -> str:
    return WG_PUB_FILE.read_text(encoding="utf-8").strip()


def list_clients(server_host: str) -> list[dict]:
    clients = _load_clients()
    for c in clients:
        c["config"] = build_client_conf(c, server_host)
    return clients


def add_client(name: str, server_host: str, limit_gb: float = 0, days: int = 30) -> dict:
    name = name.strip()
    if not name or not re.match(r"^[A-Za-z0-9._-]+$", name):
        raise ValueError("Name must use only letters, numbers, dot, dash, underscore")
    clients = _load_clients()
    if any(c["name"] == name for c in clients):
        raise ValueError("WireGuard client already exists")

    priv = subprocess.check_output(["wg", "genkey"], text=True).strip()
    pub = subprocess.check_output(["wg", "pubkey"], input=priv, text=True).strip()
    ip = _next_ip(clients)
    limit_bytes = int(limit_gb * (1024 ** 3)) if limit_gb > 0 else 0
    expire_at = int(time.time()) + days * 86400 if days > 0 else 0

    client = {
        "name": name,
        "private_key": priv,
        "public_key": pub,
        "ip": ip,
        "enabled": True,
        "traffic_used_bytes": 0,
        "traffic_limit_bytes": limit_bytes,
        "expire_at": expire_at,
        "last_raw_rx": 0,
        "last_raw_tx": 0,
    }
    clients.append(client)
    _save_clients(clients)
    _sync_conf(clients)
    subprocess.run(["wg", "set", "wg0", "peer", pub, "allowed-ips", f"{ip}/32"], check=True)

    client["config"] = build_client_conf(client, server_host)
    return client


def toggle_client(name: str) -> bool:
    clients = _load_clients()
    target = next((c for c in clients if c["name"] == name), None)
    if not target:
        raise ValueError("WireGuard client not found")
    new_state = not bool(target.get("enabled", True))
    target["enabled"] = new_state
    _save_clients(clients)
    _sync_conf(clients)
    if new_state:
        subprocess.run(["wg", "set", "wg0", "peer", target["public_key"], "allowed-ips", f"{target['ip']}/32"], check=True)
    else:
        subprocess.run(["wg", "set", "wg0", "peer", target["public_key"], "remove"], check=False)
    return new_state


def reset_client(name: str):
    clients = _load_clients()
    target = next((c for c in clients if c["name"] == name), None)
    if not target:
        raise ValueError("WireGuard client not found")
    target["traffic_used_bytes"] = 0
    target["last_raw_rx"] = 0
    target["last_raw_tx"] = 0
    if not target.get("enabled", True):
        target["enabled"] = True
        subprocess.run(["wg", "set", "wg0", "peer", target["public_key"], "allowed-ips", f"{target['ip']}/32"], check=True)
    _save_clients(clients)
    _sync_conf(clients)


def delete_client(name: str):
    clients = _load_clients()
    target = next((c for c in clients if c["name"] == name), None)
    if not target:
        raise ValueError("WireGuard client not found")
    clients = [c for c in clients if c["name"] != name]
    _save_clients(clients)
    _sync_conf(clients)
    subprocess.run(["wg", "set", "wg0", "peer", target["public_key"], "remove"], check=False)


def poll_and_enforce():
    clients = _load_clients()
    if not clients:
        return
    try:
        out = subprocess.check_output(["wg", "show", "wg0", "transfer"], text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return

    transfers = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            transfers[parts[0]] = (int(parts[1]), int(parts[2]))

    now = int(time.time())
    changed = False
    conf_dirty = False
    for c in clients:
        pub = c["public_key"]
        if pub in transfers:
            rx, tx = transfers[pub]
            d_rx = rx - c["last_raw_rx"] if rx >= c["last_raw_rx"] else rx
            d_tx = tx - c["last_raw_tx"] if tx >= c["last_raw_tx"] else tx
            if d_rx > 0 or d_tx > 0:
                c["traffic_used_bytes"] += d_rx + d_tx
                changed = True
            c["last_raw_rx"] = rx
            c["last_raw_tx"] = tx

        if c.get("enabled", True):
            over_limit = c["traffic_limit_bytes"] > 0 and c["traffic_used_bytes"] >= c["traffic_limit_bytes"]
            expired = c["expire_at"] > 0 and now >= c["expire_at"]
            if over_limit or expired:
                c["enabled"] = False
                subprocess.run(["wg", "set", "wg0", "peer", pub, "remove"], check=False)
                reason = "expired" if expired else "limit reached"
                notifier.notify(f"[WireGuard] User {c['name']} disabled ({reason}).")
                changed = True
                conf_dirty = True

    if changed:
        _save_clients(clients)
    if conf_dirty:
        _sync_conf(clients)


def build_client_conf(client: dict, server_host: str) -> str:
    return (
        "[Interface]\n"
        f"PrivateKey = {client['private_key']}\n"
        f"Address = {client['ip']}/32\n"
        "DNS = 1.1.1.1, 8.8.8.8\n\n"
        "[Peer]\n"
        f"PublicKey = {_server_pub()}\n"
        f"Endpoint = {server_host}:{WG_PORT}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "PersistentKeepalive = 25\n"
    )


def get_qr_data_url(name: str, server_host: str) -> str:
    clients = _load_clients()
    target = next((c for c in clients if c["name"] == name), None)
    if not target:
        raise ValueError("WireGuard client not found")
    conf = build_client_conf(target, server_host)
    png = subprocess.check_output(["qrencode", "-t", "PNG", "-o", "-"], input=conf.encode("utf-8"))
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")
