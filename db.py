import os
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager

DB_PATH = os.environ.get("PANEL_DB", "panel.db")


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                uuid TEXT UNIQUE NOT NULL,
                sub_token TEXT UNIQUE NOT NULL,
                traffic_limit_bytes INTEGER NOT NULL DEFAULT 0, -- 0 = نامحدود
                traffic_used_bytes INTEGER NOT NULL DEFAULT 0,
                expire_at INTEGER NOT NULL DEFAULT 0,           -- unix ts, 0 = بدون انقضا
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );
            """
        )


def get_setting(key: str, default: str = "") -> str:
    with get_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default


def set_setting(key: str, value: str):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def list_users() -> list[dict]:
    with get_conn() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM users ORDER BY id DESC").fetchall()]


def get_user_by_id(user_id: int) -> dict | None:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(r) if r else None


def get_user_by_token(token: str) -> dict | None:
    with get_conn() as conn:
        r = conn.execute("SELECT * FROM users WHERE sub_token = ?", (token,)).fetchone()
        return dict(r) if r else None


def create_user(name: str, limit_gb: float, days: int) -> int:
    now = int(time.time())
    limit_bytes = int(limit_gb * (1024 ** 3)) if limit_gb > 0 else 0
    expire_at = now + int(days * 86400) if days > 0 else 0
    user_uuid = str(uuid.uuid4())
    token = secrets.token_urlsafe(16)
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO users (name, uuid, sub_token, traffic_limit_bytes, expire_at, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (name.strip(), user_uuid, token, limit_bytes, expire_at, now),
        )
        return cur.lastrowid


def update_user_toggle(user_id: int, enabled: bool):
    with get_conn() as conn:
        conn.execute("UPDATE users SET enabled = ? WHERE id = ?", (1 if enabled else 0, user_id))


def reset_user_traffic(user_id: int):
    with get_conn() as conn:
        conn.execute("UPDATE users SET traffic_used_bytes = 0 WHERE id = ?", (user_id,))


def delete_user(user_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


def add_traffic_bulk(deltas: dict[str, int]):
    if not deltas:
        return
    with get_conn() as conn:
        for name, delta_bytes in deltas.items():
            if delta_bytes > 0:
                conn.execute(
                    "UPDATE users SET traffic_used_bytes = traffic_used_bytes + ? WHERE name = ?",
                    (delta_bytes, name),
                )


def enforce_limits() -> list[str]:
    now = int(time.time())
    disabled = []
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, name FROM users
            WHERE enabled = 1 AND (
                (traffic_limit_bytes > 0 AND traffic_used_bytes >= traffic_limit_bytes)
                OR (expire_at > 0 AND ? >= expire_at)
            )
            """,
            (now,),
        ).fetchall()
        for r in rows:
            conn.execute("UPDATE users SET enabled = 0 WHERE id = ?", (r["id"],))
            disabled.append(r["name"])
    return disabled
