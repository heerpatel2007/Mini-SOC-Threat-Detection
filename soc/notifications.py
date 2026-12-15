"""Real-time notification manager (Browser, Telegram, Email) with cooldown & deduplication."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import smtplib
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from soc.config import settings
from soc.database import db_session

PRIORITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

DEFAULT_PREFS: Dict[str, Any] = {
    "browser_enabled": True,
    "telegram_enabled": True,
    "email_enabled": True,
    "min_severity": "HIGH",
    "cooldown_sec": settings.notification_cooldown_sec,
}


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def get_notification_settings(db_path: Optional[Path] = None) -> Dict[str, Any]:
    prefs = dict(DEFAULT_PREFS)
    with db_session(db_path) as conn:
        row = conn.execute("SELECT value FROM app_settings WHERE key = 'notifications'").fetchone()
        if row:
            try:
                prefs.update(json.loads(row["value"]))
            except json.JSONDecodeError:
                pass
    prefs["integrations_configured"] = {
        "browser": True,
        "telegram": bool(settings.telegram_bot_token and settings.telegram_chat_id),
        "email": bool(settings.smtp_host and settings.smtp_to),
    }
    return prefs


def save_notification_settings(updates: Dict[str, Any], db_path: Optional[Path] = None) -> Dict[str, Any]:
    current = get_notification_settings(db_path)
    current.pop("integrations_configured", None)
    for k in ("browser_enabled", "telegram_enabled", "email_enabled"):
        if k in updates and updates[k] is not None:
            current[k] = bool(updates[k])
    if updates.get("min_severity") in PRIORITY_RANK:
        current["min_severity"] = updates["min_severity"]
    if isinstance(updates.get("cooldown_sec"), int) and updates["cooldown_sec"] >= 0:
        current["cooldown_sec"] = updates["cooldown_sec"]

    now = _now_iso()
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO app_settings (key, value, updated_at) VALUES ('notifications', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            (json.dumps(current), now),
        )
    return get_notification_settings(db_path)


def _in_cooldown(conn, channel: str, dedup_key: str, cooldown_sec: int) -> bool:
    if cooldown_sec <= 0:
        return False
    row = conn.execute(
        """
        SELECT created_at FROM notification_history
        WHERE channel = ? AND dedup_key = ? AND status IN ('sent', 'queued')
        ORDER BY id DESC LIMIT 1
        """,
        (channel, dedup_key),
    ).fetchone()
    if not row:
        return False
    try:
        prev = dt.datetime.fromisoformat(row["created_at"])
        if prev.tzinfo is None:
            prev = prev.replace(tzinfo=dt.timezone.utc)
        return (dt.datetime.now(dt.timezone.utc) - prev).total_seconds() < cooldown_sec
    except ValueError:
        return False


def _send_telegram(title: str, message: str) -> Optional[str]:
    if not (settings.telegram_bot_token and settings.telegram_chat_id):
        return "Telegram credentials not configured"
    url = f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage"
    try:
        resp = requests.post(
            url,
            json={"chat_id": settings.telegram_chat_id, "text": f"{title}\n\n{message}"},
            timeout=8,
        )
        if resp.status_code != 200:
            return f"Telegram HTTP {resp.status_code}"
        return None
    except requests.RequestException as exc:
        return f"Telegram error: {exc.__class__.__name__}"


def _send_email(title: str, message: str) -> Optional[str]:
    if not (settings.smtp_host and settings.smtp_to):
        return "SMTP email settings not configured"
    msg = EmailMessage()
    msg["Subject"] = title
    msg["From"] = settings.smtp_from or settings.smtp_user or "mini-soc@localhost"
    msg["To"] = settings.smtp_to
    msg.set_content(message)
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
            if settings.smtp_use_tls:
                server.starttls()
            if settings.smtp_user and settings.smtp_password:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
        return None
    except Exception as exc:
        return f"SMTP error: {exc.__class__.__name__}"


def dispatch_alerts(alerts: List[Dict[str, Any]], db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Evaluate new alerts and dispatch prioritized, cooldown-protected notifications."""
    if not alerts:
        return []
    prefs = get_notification_settings(db_path)
    min_rank = PRIORITY_RANK.get(prefs["min_severity"], 3)
    cooldown = int(prefs["cooldown_sec"])
    now = _now_iso()

    ordered = sorted(alerts, key=lambda a: PRIORITY_RANK.get(a.get("severity", "LOW"), 1), reverse=True)
    results: List[Dict[str, Any]] = []

    with db_session(db_path) as conn:
        for al in ordered:
            if al.get("is_simulated"):
                continue
            sev = al.get("severity", "LOW")
            if PRIORITY_RANK.get(sev, 1) < min_rank:
                continue
            dedup_raw = f"{al.get('rule_id')}|{al.get('source_ip')}|{al.get('account')}|{sev}"
            dedup_key = hashlib.sha256(dedup_raw.encode("utf-8")).hexdigest()[:24]
            title = f"[Mini-SOC {sev}] {al.get('rule') or al.get('rule_name')}"
            body = (
                f"Severity: {sev}\n"
                f"MITRE: {al.get('mitre_technique') or al.get('mitre')}\n"
                f"Source IP: {al.get('source_ip', '-')}\n"
                f"Account: {al.get('account', '-')}\n"
                f"Host: {al.get('host', '-')}\n"
                f"Time: {al.get('time', '')}\n"
                f"Details: {al.get('message', '')}"
            )

            channels: List[str] = []
            if prefs["browser_enabled"]:
                channels.append("browser")
            if prefs["telegram_enabled"] and settings.telegram_bot_token and settings.telegram_chat_id:
                channels.append("telegram")
            if prefs["email_enabled"] and settings.smtp_host and settings.smtp_to:
                channels.append("email")

            for ch in channels:
                if _in_cooldown(conn, ch, dedup_key, cooldown):
                    results.append({"channel": ch, "dedup_key": dedup_key, "status": "suppressed_cooldown"})
                    continue
                err = ""
                status = "queued" if ch == "browser" else "sent"
                if ch == "telegram":
                    err_res = _send_telegram(title, body)
                    if err_res:
                        status, err = "failed", err_res
                elif ch == "email":
                    err_res = _send_email(title, body)
                    if err_res:
                        status, err = "failed", err_res

                conn.execute(
                    """
                    INSERT INTO notification_history (channel, severity, title, message, dedup_key, status, error_message, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ch, sev, title, body, dedup_key, status, err, now),
                )
                results.append({"channel": ch, "severity": sev, "title": title, "status": status, "error": err})
    return results


def list_notifications(limit: int = 100, db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    with db_session(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM notification_history ORDER BY id DESC LIMIT ?",
            (min(max(1, limit), 500),),
        ).fetchall()
        return [dict(r) for r in rows]
