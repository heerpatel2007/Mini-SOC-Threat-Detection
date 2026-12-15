"""Authentication and Role-Based Access Control (SOC L1 / SOC L2)."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import secrets
from pathlib import Path
from typing import Any, Dict, Optional

from soc.config import settings
from soc.database import db_session

PBKDF2_ITERATIONS = 200_000
TOKEN_TTL_SECONDS = 12 * 3600
SESSION_COOKIE_NAME = "mini_soc_session"


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${salt_bytes.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash in constant time."""
    try:
        scheme, salt_hex, hash_hex = stored_hash.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        salt_bytes = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, PBKDF2_ITERATIONS)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def ensure_default_users(db_path: Optional[Path] = None) -> None:
    """Seed SOC L1 and SOC L2 accounts into SQLite if they do not exist yet."""
    now = _utc_now_iso()
    defaults = [
        (settings.l1_username, settings.l1_display_name, "SOC_L1", settings.l1_password),
        (settings.l2_username, settings.l2_display_name, "SOC_L2", settings.l2_password),
    ]
    with db_session(db_path) as conn:
        for username, display_name, role, password in defaults:
            row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if not row:
                conn.execute(
                    """
                    INSERT INTO users (username, display_name, role, password_hash, is_active, created_at)
                    VALUES (?, ?, ?, ?, 1, ?)
                    """,
                    (username, display_name, role, hash_password(password), now),
                )


def authenticate_user(
    username: str,
    password: str,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Verify analyst credentials and return user record if valid."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        return None
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, display_name, role, password_hash, is_active FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
        if not row or not row["is_active"]:
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        now = _utc_now_iso()
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, row["id"]))
        return {
            "id": row["id"],
            "username": row["username"],
            "display_name": row["display_name"],
            "role": row["role"],
        }


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    padding = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + padding)


def create_session_token(user: Dict[str, Any], ttl_seconds: int = TOKEN_TTL_SECONDS) -> str:
    """Create a signed HMAC-SHA256 session token for an authenticated analyst."""
    now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
    payload = {
        "uid": user["id"],
        "sub": user["username"],
        "name": user["display_name"],
        "role": user["role"],
        "iat": now_ts,
        "exp": now_ts + ttl_seconds,
    }
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(
        settings.session_secret.encode("utf-8"),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_session_token(token: str) -> Optional[Dict[str, Any]]:
    """Validate token signature and expiration, returning user claims or None."""
    if not token or "." not in token:
        return None
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(
            settings.session_secret.encode("utf-8"),
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
        if int(payload.get("exp", 0)) < now_ts:
            return None
        if payload.get("role") not in ("SOC_L1", "SOC_L2"):
            return None
        return {
            "id": payload["uid"],
            "username": payload["sub"],
            "display_name": payload.get("name", payload["sub"]),
            "role": payload["role"],
        }
    except Exception:
        return None
