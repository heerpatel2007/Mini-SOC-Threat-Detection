"""Multi-host Asset Inventory, heartbeat tracking, and per-host security history."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from soc.database import db_session
from soc.incidents import _refresh_asset_metrics


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def list_assets(search: str = "", status: str = "", db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    now = _now_iso()
    with db_session(db_path) as conn:
        _refresh_asset_metrics(conn, now)
        clauses = ["1=1"]
        params: List[Any] = []
        if search:
            like = f"%{search.strip()}%"
            clauses.append("(hostname LIKE ? OR ip_address LIKE ? OR os_name LIKE ?)")
            params.extend([like] * 3)
        if status:
            clauses.append("status = ?")
            params.append(status)
        rows = conn.execute(
            f"SELECT * FROM assets WHERE {' AND '.join(clauses)} ORDER BY risk_score DESC, total_alerts DESC, hostname ASC",
            params,
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["device_info"] = json.loads(d.pop("device_info_json", "{}") or "{}")
            out.append(d)
        return out


def register_heartbeat(
    *,
    hostname: str,
    ip_address: str = "-",
    os_name: str = "Windows",
    device_info: Optional[Dict[str, Any]] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Record a genuine agent heartbeat from a monitored machine."""
    clean_host = (hostname or "").strip()
    if not clean_host:
        raise ValueError("Hostname is required")
    now = _now_iso()
    info_json = json.dumps(device_info or {})
    with db_session(db_path) as conn:
        existing = conn.execute("SELECT hostname FROM assets WHERE hostname = ?", (clean_host,)).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE assets
                SET ip_address = ?, os_name = ?, device_info_json = ?, status = 'Online',
                    last_heartbeat = ?, last_activity = ?, updated_at = ?
                WHERE hostname = ?
                """,
                (ip_address or "-", os_name or "Windows", info_json, now, now, now, clean_host),
            )
        else:
            conn.execute(
                """
                INSERT INTO assets (
                    hostname, ip_address, os_name, device_info_json, status,
                    last_heartbeat, last_activity, risk_score, total_alerts, total_incidents, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'Online', ?, ?, 0, 0, 0, ?, ?)
                """,
                (clean_host, ip_address or "-", os_name or "Windows", info_json, now, now, now, now),
            )
        _refresh_asset_metrics(conn, now)
        row = conn.execute("SELECT * FROM assets WHERE hostname = ?", (clean_host,)).fetchone()
        d = dict(row)
        d["device_info"] = json.loads(d.pop("device_info_json", "{}") or "{}")
        return d


def get_asset_detail(hostname: str, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    now = _now_iso()
    with db_session(db_path) as conn:
        _refresh_asset_metrics(conn, now)
        row = conn.execute("SELECT * FROM assets WHERE hostname = ?", (hostname,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["device_info"] = json.loads(d.pop("device_info_json", "{}") or "{}")
        d["alerts"] = [
            dict(a)
            for a in conn.execute(
                "SELECT * FROM alerts WHERE host = ? AND is_simulated = 0 ORDER BY ts_epoch DESC LIMIT 100",
                (hostname,),
            ).fetchall()
        ]
        d["incidents"] = [
            dict(i)
            for i in conn.execute(
                "SELECT * FROM incidents WHERE is_simulated = 0 AND affected_hosts_json LIKE ? ORDER BY updated_at DESC LIMIT 50",
                (f'%"{hostname}"%',),
            ).fetchall()
        ]
        d["recent_events"] = [
            dict(e)
            for e in conn.execute(
                "SELECT id, time, event_id, channel, account, source_ip, logon_type, process_name, command_line FROM events WHERE host = ? AND is_simulated = 0 ORDER BY ts_epoch DESC LIMIT 100",
                (hostname,),
            ).fetchall()
        ]
        return d
