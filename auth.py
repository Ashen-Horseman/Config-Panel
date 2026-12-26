import base64
import hashlib
import hmac
import os
import secrets
import time

import db


def get_secret_key() -> str:
    env_secret = os.environ.get("PANEL_SECRET")
    if env_secret:
        return env_secret
    stored = db.get_setting("panel_secret")
    if not stored:
        stored = secrets.token_hex(32)
        db.set_setting("panel_secret", stored)
    return stored


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.scrypt(password.encode(), salt=salt.encode(), n=2**14, r=8, p=1)
    return f"{salt}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, expected_b64 = stored.split("$", 1)
        dk = hashlib.scrypt(password.encode(), salt=salt.encode(), n=2**14, r=8, p=1)
        return hmac.compare_digest(base64.b64encode(dk).decode(), expected_b64)
    except Exception:
        return False


def create_session_token(username: str, ttl_seconds: int = 86400 * 7) -> str:
    exp = int(time.time()) + ttl_seconds
    payload = f"{username}:{exp}"
    secret = get_secret_key()
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_session_token(token: str) -> str | None:
    try:
        username, exp_s, sig = token.split(":", 2)
        payload = f"{username}:{exp_s}"
        secret = get_secret_key()
        expected = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        if int(exp_s) < int(time.time()):
            return None
        return username
    except Exception:
        return None
