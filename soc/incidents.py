"""Persistent event ingestion, incident auto-grouping, and L1->L2 escalation workflows."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from soc import detector
from soc.database import db_session

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
VALID_INCIDENT_STATUSES = ("New", "Investigating", "Resolved", "False Positive")
VALID_ESCALATION_STATUSES = ("Pending Review", "Acknowledged", "Investigating", "Resolved", "Returned to L1")


def clear_telemetry(source_type: Optional[str] = None, db_path: Optional[Path] = None) -> Dict[str, int]:
    """Clear stored telemetry (optionally scoped to a specific source_type like 'demo')."""
    with db_session(db_path) as conn:
        if source_type:
            ev_rows = conn.execute(
                "SELECT id FROM events WHERE source_type = ? AND is_simulated = 0",
                (source_type,),
            ).fetchall()
            ev_ids = {r["id"] for r in ev_rows}
            # Remove alerts whose linked events all came from this source_type, or if source_type == 'demo' clean demo alerts/incidents
            al_del = 0
            inc_del = 0
            if ev_ids:
                all_al = conn.execute("SELECT id, incident_id, event_ids_json FROM alerts WHERE is_simulated = 0").fetchall()
                del_al_ids = []
                cand_inc_ids = set()
                for al in all_al:
                    linked = json.loads(al["event_ids_json"] or "[]")
                    if linked and all(eid in ev_ids for eid in linked):
                        del_al_ids.append(al["id"])
                        if al["incident_id"]:
                            cand_inc_ids.add(al["incident_id"])
                for aid in del_al_ids:
                    conn.execute("DELETE FROM escalations WHERE alert_id = ?", (aid,))
                    conn.execute("DELETE FROM alerts WHERE id = ?", (aid,))
                    al_del += 1
                for iid in cand_inc_ids:
                    rem = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE incident_id = ?", (iid,)).fetchone()["c"]
                    if rem == 0:
                        conn.execute("DELETE FROM escalations WHERE incident_id = ?", (iid,))
                        conn.execute("DELETE FROM incidents WHERE id = ?", (iid,))
                        inc_del += 1
            ev_del = conn.execute("DELETE FROM events WHERE source_type = ? AND is_simulated = 0", (source_type,)).rowcount
            # Re-sync rule counters cleanly from remaining alerts
            conn.execute("UPDATE detection_rules SET hits = 0")
            for r in conn.execute("SELECT rule_id, COUNT(*) AS c FROM alerts WHERE is_simulated = 0 GROUP BY rule_id").fetchall():
                conn.execute("UPDATE detection_rules SET hits = ? WHERE rule_id = ?", (r["c"], r["rule_id"]))
            rem_ev = conn.execute("SELECT COUNT(*) AS c FROM events WHERE is_simulated = 0").fetchone()["c"]
            if rem_ev == 0:
                conn.execute("DELETE FROM assets")
            return {"events_deleted": ev_del, "alerts_deleted": al_del, "incidents_deleted": inc_del}

        c_esc = conn.execute("DELETE FROM escalations").rowcount
        c_al = conn.execute("DELETE FROM alerts WHERE is_simulated = 0").rowcount
        c_inc = conn.execute("DELETE FROM incidents WHERE is_simulated = 0").rowcount
        c_ev = conn.execute("DELETE FROM events WHERE is_simulated = 0").rowcount
        conn.execute("DELETE FROM assets")
        conn.execute("UPDATE detection_rules SET hits = 0, false_positives = 0")
        return {"events_deleted": c_ev, "alerts_deleted": c_al, "incidents_deleted": c_inc, "escalations_deleted": c_esc}


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def sync_detection_rules(db_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Ensure all 14 default detection rules exist in SQLite and return current rule configs."""
    now = _now_iso()
    with db_session(db_path) as conn:
        for rule in detector.DEFAULT_RULES:
            existing = conn.execute(
                "SELECT rule_id FROM detection_rules WHERE rule_id = ?", (rule["rule_id"],)
            ).fetchone()
            if not existing:
                conn.execute(
                    """
                    INSERT INTO detection_rules (
                        rule_id, name, description, severity, mitre_tactic,
                        mitre_technique, enabled, threshold, window_sec, hits, false_positives, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
                    """,
                    (
                        rule["rule_id"],
                        rule["name"],
                        rule["description"],
                        rule["severity"],
                        rule["mitre_tactic"],
                        rule["mitre_technique"],
                        1 if rule["enabled"] else 0,
                        int(rule["threshold"]),
                        int(rule["window_sec"]),
                        now,
                    ),
                )
        rows = conn.execute("SELECT * FROM detection_rules ORDER BY rule_id").fetchall()
        return [dict(r) for r in rows]


def get_rule_overrides(db_path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    """Load rule threshold/enabled overrides from SQLite."""
    rows = sync_detection_rules(db_path)
    return {
        r["rule_id"]: {
            "enabled": bool(r["enabled"]),
            "threshold": int(r["threshold"]),
            "window_sec": int(r["window_sec"]),
            "severity": r["severity"],
            "name": r["name"],
        }
        for r in rows
    }


def _next_incident_code(conn) -> str:
    day = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
    row = conn.execute("SELECT COUNT(*) AS cnt FROM incidents").fetchone()
    seq = (row["cnt"] if row else 0) + 1
    while True:
        code = f"INC-{day}-{seq:04d}"
        exists = conn.execute("SELECT 1 FROM incidents WHERE incident_code = ?", (code,)).fetchone()
        if not exists:
            return code
        seq += 1


def _next_escalation_code(conn) -> str:
    day = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
    row = conn.execute("SELECT COUNT(*) AS cnt FROM escalations").fetchone()
    seq = (row["cnt"] if row else 0) + 1
    while True:
        code = f"ESC-{day}-{seq:04d}"
        exists = conn.execute("SELECT 1 FROM escalations WHERE escalation_code = ?", (code,)).fetchone()
        if not exists:
            return code
        seq += 1


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def _upsert_assets_from_events(conn, events: List[Dict[str, Any]], now: str) -> None:
    """Update observed asset records from ingested events."""
    by_host: Dict[str, Dict[str, Any]] = {}
    for e in events:
        host = (e.get("Host") or "").strip()
        if not host or host == "-":
            continue
        rec = by_host.setdefault(host, {"ip": "-", "last_activity": e["time"], "os": "Windows"})
        if e.get("SourceIP") and e["SourceIP"] != "-" and e.get("EventID") in (4624, 4625):
            # Prefer private/local host IP if present
            if rec["ip"] == "-" or detector.is_private_or_local_ip(e["SourceIP"]):
                rec["ip"] = e["SourceIP"]
        if e["time"] > rec["last_activity"]:
            rec["last_activity"] = e["time"]
        if (e.get("Channel") or "").lower() == "auth.log":
            rec["os"] = "Linux"

    for host, info in by_host.items():
        existing = conn.execute("SELECT * FROM assets WHERE hostname = ?", (host,)).fetchone()
        if existing:
            new_ip = info["ip"] if info["ip"] != "-" else existing["ip_address"]
            last_act = max(existing["last_activity"], info["last_activity"])
            conn.execute(
                """
                UPDATE assets SET ip_address = ?, os_name = ?, last_activity = ?, updated_at = ?
                WHERE hostname = ?
                """,
                (new_ip, info["os"], last_act, now, host),
            )
        else:
            conn.execute(
                """
                INSERT INTO assets (
                    hostname, ip_address, os_name, device_info_json, status,
                    last_heartbeat, last_activity, risk_score, total_alerts, total_incidents, created_at, updated_at
                ) VALUES (?, ?, ?, '{}', 'Observed', NULL, ?, 0, 0, 0, ?, ?)
                """,
                (host, info["ip"], info["os"], info["last_activity"], now, now),
            )


def _refresh_asset_metrics(conn, now: str) -> None:
    """Recompute real alert counts, incident counts, and bounded risk score per host."""
    assets = conn.execute("SELECT hostname, last_heartbeat, status FROM assets").fetchall()
    for asset in assets:
        host = asset["hostname"]
        al_rows = conn.execute(
            "SELECT severity, false_positive FROM alerts WHERE host = ? AND is_simulated = 0",
            (host,),
        ).fetchall()
        active_alerts = [r for r in al_rows if not r["false_positive"]]
        total_alerts = len(active_alerts)
        score = min(
            100,
            sum(
                {"CRITICAL": 35, "HIGH": 18, "MEDIUM": 8, "LOW": 3}.get(r["severity"], 0)
                for r in active_alerts
            ),
        )
        inc_rows = conn.execute(
            "SELECT COUNT(*) AS cnt FROM incidents WHERE is_simulated = 0 AND affected_hosts_json LIKE ?",
            (f'%"{host}"%',),
        ).fetchone()
        total_inc = inc_rows["cnt"] if inc_rows else 0

        # Online/offline status only when heartbeat exists
        status = "Observed"
        if asset["last_heartbeat"]:
            try:
                hb = dt.datetime.fromisoformat(asset["last_heartbeat"])
                if hb.tzinfo is None:
                    hb = hb.replace(tzinfo=dt.timezone.utc)
                age = (dt.datetime.now(dt.timezone.utc) - hb).total_seconds()
                status = "Online" if age <= 120 else "Offline"
            except ValueError:
                status = asset["status"]

        conn.execute(
            """
            UPDATE assets
            SET risk_score = ?, total_alerts = ?, total_incidents = ?, status = ?, updated_at = ?
            WHERE hostname = ?
            """,
            (score, total_alerts, total_inc, status, now, host),
        )


def _group_alert_into_incident(conn, alert_row: Dict[str, Any], event_ids: List[int], now: str) -> int:
    """Attach an alert to an open matching incident or create a new persistent incident."""
    src_ip = alert_row["source_ip"]
    acct = alert_row["account"]
    host = alert_row["host"]
    sim_flag = 1 if alert_row["is_simulated"] else 0

    candidates = conn.execute(
        """
        SELECT * FROM incidents
        WHERE is_simulated = ? AND status IN ('New', 'Investigating')
        ORDER BY updated_at DESC
        """,
        (sim_flag,),
    ).fetchall()

    matched = None
    for inc in candidates:
        ips = json.loads(inc["source_ips_json"])
        accts = json.loads(inc["affected_accounts_json"])
        hosts = json.loads(inc["affected_hosts_json"])
        ip_match = src_ip != "-" and src_ip in ips
        acct_match = acct != "-" and acct in accts
        host_match = host != "-" and host in hosts and (acct_match or ip_match)
        if ip_match or (acct_match and host != "-" and host in hosts) or host_match:
            matched = inc
            break

    if matched:
        ips = sorted(set(json.loads(matched["source_ips_json"])) | ({src_ip} if src_ip != "-" else set()))
        accts = sorted(set(json.loads(matched["affected_accounts_json"])) | ({acct} if acct != "-" else set()))
        hosts = sorted(set(json.loads(matched["affected_hosts_json"])) | ({host} if host != "-" else set()))
        new_sev = _max_severity(matched["severity"], alert_row["severity"])
        new_title = matched["title"]
        if SEVERITY_RANK.get(alert_row["severity"], 0) > SEVERITY_RANK.get(matched["severity"], 0):
            target = acct if acct != "-" else (src_ip if src_ip != "-" else host)
            new_title = f"{alert_row['rule']} on {target}"
        conn.execute(
            """
            UPDATE incidents
            SET title = ?, severity = ?, source_ips_json = ?, affected_accounts_json = ?,
                affected_hosts_json = ?, alert_count = alert_count + 1,
                event_count = event_count + ?, updated_at = ?
            WHERE id = ?
            """,
            (
                new_title,
                new_sev,
                json.dumps(ips),
                json.dumps(accts),
                json.dumps(hosts),
                max(1, len(event_ids)),
                now,
                matched["id"],
            ),
        )
        conn.execute(
            """
            INSERT INTO incident_history (incident_id, actor, actor_role, action, details, created_at)
            VALUES (?, 'Detection Engine', 'SYSTEM', 'Alert Correlated', ?, ?)
            """,
            (matched["id"], f"Added {alert_row['severity']} alert: {alert_row['rule']}", now),
        )
        return int(matched["id"])

    code = _next_incident_code(conn)
    target = acct if acct != "-" else (src_ip if src_ip != "-" else host)
    title = f"{alert_row['rule']} ({target})"
    ips = [src_ip] if src_ip != "-" else []
    accts = [acct] if acct != "-" else []
    hosts = [host] if host != "-" else []
    cur = conn.execute(
        """
        INSERT INTO incidents (
            incident_code, title, severity, status, assigned_to,
            source_ips_json, affected_accounts_json, affected_hosts_json,
            alert_count, event_count, escalated_to_l2, created_at, updated_at, is_simulated
        ) VALUES (?, ?, ?, 'New', 'SOC L1 Queue', ?, ?, ?, 1, ?, 0, ?, ?, ?)
        """,
        (
            code,
            title,
            alert_row["severity"],
            json.dumps(ips),
            json.dumps(accts),
            json.dumps(hosts),
            max(1, len(event_ids)),
            now,
            now,
            sim_flag,
        ),
    )
    inc_id = int(cur.lastrowid)
    conn.execute(
        """
        INSERT INTO incident_history (incident_id, actor, actor_role, action, details, created_at)
        VALUES (?, 'Detection Engine', 'SYSTEM', 'Incident Created', ?, ?)
        """,
        (inc_id, f"Auto-created from {alert_row['severity']} alert: {alert_row['message']}", now),
    )
    return inc_id


def ingest_and_detect(
    events: Iterable[Dict[str, Any]],
    *,
    source_type: str = "upload",
    is_simulated: bool = False,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Persist normalized events, run authoritative detection, and create/update incidents."""
    now = _now_iso()
    ev_list = list(events)
    if is_simulated:
        for e in ev_list:
            e["is_simulated"] = True

    overrides = get_rule_overrides(db_path)
    detected_alerts = detector.detect(ev_list, rule_overrides=overrides, write_outputs=not is_simulated)

    inserted_events = 0
    new_alerts: List[Dict[str, Any]] = []
    affected_incidents: List[int] = []

    with db_session(db_path) as conn:
        hash_to_id: Dict[str, int] = {}
        for e in ev_list:
            eh = e.get("event_hash")
            if not eh:
                continue
            existing_ev = conn.execute("SELECT id FROM events WHERE event_hash = ?", (eh,)).fetchone()
            if existing_ev:
                hash_to_id[eh] = int(existing_ev["id"])
                continue
            raw_clean = {k: v for k, v in e.items() if k != "_t"}
            cur = conn.execute(
                """
                INSERT INTO events (
                    event_hash, time, ts_epoch, event_id, channel, account, source_ip,
                    dest_ip, dest_port, logon_type, host, process_name, command_line,
                    parent_process, service_name, task_name, target_group, target_sid,
                    status, sub_status, dns_query, target_filename, raw_json,
                    source_type, is_simulated, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eh,
                    e["time"],
                    float(e["ts_epoch"]),
                    int(e["EventID"]),
                    e.get("Channel", "Security"),
                    e.get("Account", "-"),
                    e.get("SourceIP", "-"),
                    e.get("DestIP", "-"),
                    int(e.get("DestPort", 0)),
                    int(e.get("LogonType", 0)),
                    e.get("Host", "-"),
                    e.get("ProcessName", ""),
                    e.get("CommandLine", ""),
                    e.get("ParentProcess", ""),
                    e.get("ServiceName", ""),
                    e.get("TaskName", ""),
                    e.get("TargetGroup", ""),
                    e.get("TargetSid", ""),
                    e.get("Status", ""),
                    e.get("SubStatus", ""),
                    e.get("DnsQuery", ""),
                    e.get("TargetFilename", ""),
                    json.dumps(raw_clean),
                    source_type,
                    1 if is_simulated else 0,
                    now,
                ),
            )
            hash_to_id[eh] = int(cur.lastrowid)
            inserted_events += 1

        if not is_simulated:
            _upsert_assets_from_events(conn, ev_list, now)

        for al in detected_alerts:
            existing_al = conn.execute(
                "SELECT id FROM alerts WHERE alert_fingerprint = ?",
                (al["alert_fingerprint"],),
            ).fetchone()
            if existing_al:
                continue

            ev_ids = [hash_to_id[h] for h in al.get("event_hashes", []) if h in hash_to_id]
            inc_id = _group_alert_into_incident(conn, al, ev_ids, now)
            affected_incidents.append(inc_id)

            cur = conn.execute(
                """
                INSERT INTO alerts (
                    alert_fingerprint, time, ts_epoch, severity, rule_id, rule_name,
                    mitre_tactic, mitre_technique, source_ip, account, host,
                    message, explanation, confidence, status, incident_id,
                    is_simulated, false_positive, event_ids_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New', ?, ?, 0, ?, ?)
                """,
                (
                    al["alert_fingerprint"],
                    al["time"],
                    float(al["ts_epoch"]),
                    al["severity"],
                    al["rule_id"],
                    al["rule"],
                    al["mitre_tactic"],
                    al["mitre_technique"],
                    al["source_ip"],
                    al["account"],
                    al["host"],
                    al["message"],
                    al["explanation"],
                    float(al.get("confidence", 0.85)),
                    inc_id,
                    1 if is_simulated else 0,
                    json.dumps(ev_ids),
                    now,
                ),
            )
            al_id = int(cur.lastrowid)
            conn.execute(
                "UPDATE detection_rules SET hits = hits + 1, updated_at = ? WHERE rule_id = ?",
                (now, al["rule_id"]),
            )
            new_alerts.append({**{k: v for k, v in al.items() if k != "_t"}, "id": al_id, "incident_id": inc_id})

        if not is_simulated:
            _refresh_asset_metrics(conn, now)

    return {
        "events_received": len(ev_list),
        "events_inserted": inserted_events,
        "alerts_detected": len(detected_alerts),
        "alerts_inserted": len(new_alerts),
        "new_alerts": new_alerts,
        "all_alerts": [{k: v for k, v in a.items() if k != "_t"} for a in detected_alerts],
        "incident_ids": sorted(set(affected_incidents)),
    }


def _hydrate_incident(row) -> Dict[str, Any]:
    d = dict(row)
    d["source_ips"] = json.loads(d.pop("source_ips_json", "[]"))
    d["affected_accounts"] = json.loads(d.pop("affected_accounts_json", "[]"))
    d["affected_hosts"] = json.loads(d.pop("affected_hosts_json", "[]"))
    d["escalated_to_l2"] = bool(d.get("escalated_to_l2"))
    d["is_simulated"] = bool(d.get("is_simulated"))
    return d


def list_incidents(
    *,
    status: str = "",
    severity: str = "",
    search: str = "",
    sort_by: str = "updated_at",
    sort_dir: str = "desc",
    include_simulated: bool = False,
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Query incidents with filtering, search, and safe sorting."""
    allowed_sort = {
        "updated_at": "updated_at",
        "created_at": "created_at",
        "severity": "CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END",
        "alert_count": "alert_count",
        "status": "status",
    }
    order_expr = allowed_sort.get(sort_by, "updated_at")
    direction = "ASC" if sort_dir.lower() == "asc" else "DESC"

    clauses = ["1=1"]
    params: List[Any] = []
    if not include_simulated:
        clauses.append("is_simulated = 0")
    if status:
        clauses.append("status = ?")
        params.append(status)
    if severity:
        clauses.append("severity = ?")
        params.append(severity.upper())
    if search:
        like = f"%{search.strip()}%"
        clauses.append(
            "(incident_code LIKE ? OR title LIKE ? OR assigned_to LIKE ? OR source_ips_json LIKE ? OR affected_accounts_json LIKE ? OR affected_hosts_json LIKE ?)"
        )
        params.extend([like] * 6)

    sql = f"SELECT * FROM incidents WHERE {' AND '.join(clauses)} ORDER BY {order_expr} {direction}, id DESC"
    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
        return [_hydrate_incident(r) for r in rows]


def get_incident_detail(incident_id: int, db_path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Fetch complete incident details including alerts, events, notes, history, and escalations."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            return None
        inc = _hydrate_incident(row)
        al_rows = conn.execute(
            "SELECT * FROM alerts WHERE incident_id = ? ORDER BY ts_epoch DESC",
            (incident_id,),
        ).fetchall()
        alerts = [dict(a) for a in al_rows]
        ev_ids: List[int] = []
        for a in alerts:
            ev_ids.extend(json.loads(a.get("event_ids_json") or "[]"))
        ev_ids = sorted(set(ev_ids))
        events: List[Dict[str, Any]] = []
        if ev_ids:
            placeholders = ",".join("?" for _ in ev_ids)
            ev_rows = conn.execute(
                f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY ts_epoch ASC",
                ev_ids,
            ).fetchall()
            events = [dict(e) for e in ev_rows]

        notes = [
            dict(n)
            for n in conn.execute(
                "SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id DESC",
                (incident_id,),
            ).fetchall()
        ]
        history = [
            dict(h)
            for h in conn.execute(
                "SELECT * FROM incident_history WHERE incident_id = ? ORDER BY id DESC",
                (incident_id,),
            ).fetchall()
        ]
        escalations = [
            dict(e)
            for e in conn.execute(
                "SELECT * FROM escalations WHERE incident_id = ? ORDER BY id DESC",
                (incident_id,),
            ).fetchall()
        ]
        inc["alerts"] = alerts
        inc["events"] = events
        inc["notes"] = notes
        inc["history"] = history
        inc["escalations"] = escalations
        return inc


def update_incident(
    incident_id: int,
    *,
    actor: str,
    actor_role: str,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    assigned_to: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Update incident status/assignee/severity and append audit history."""
    now = _now_iso()
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            return None
        changes: List[str] = []
        new_status = status if status in VALID_INCIDENT_STATUSES else row["status"]
        if new_status != row["status"]:
            changes.append(f"Status: {row['status']} -> {new_status}")
        new_sev = severity.upper() if severity and severity.upper() in SEVERITY_RANK else row["severity"]
        if new_sev != row["severity"]:
            changes.append(f"Severity: {row['severity']} -> {new_sev}")
        new_assignee = assigned_to.strip() if assigned_to is not None and assigned_to.strip() else row["assigned_to"]
        if new_assignee != row["assigned_to"]:
            changes.append(f"Assignee: {row['assigned_to']} -> {new_assignee}")

        resolved_at = now if new_status in ("Resolved", "False Positive") else row["resolved_at"]
        if new_status in ("New", "Investigating"):
            resolved_at = None

        conn.execute(
            """
            UPDATE incidents
            SET status = ?, severity = ?, assigned_to = ?, updated_at = ?, resolved_at = ?
            WHERE id = ?
            """,
            (new_status, new_sev, new_assignee, now, resolved_at, incident_id),
        )

        # Keep alert false-positive & status aligned when resolved as False Positive
        if new_status == "False Positive" and row["status"] != "False Positive":
            al_rows = conn.execute(
                "SELECT id, rule_id FROM alerts WHERE incident_id = ? AND false_positive = 0",
                (incident_id,),
            ).fetchall()
            conn.execute(
                "UPDATE alerts SET false_positive = 1, status = 'False Positive' WHERE incident_id = ?",
                (incident_id,),
            )
            for al in al_rows:
                conn.execute(
                    "UPDATE detection_rules SET false_positives = false_positives + 1, updated_at = ? WHERE rule_id = ?",
                    (now, al["rule_id"]),
                )
            _refresh_asset_metrics(conn, now)
        elif new_status == "Resolved":
            conn.execute("UPDATE alerts SET status = 'Resolved' WHERE incident_id = ?", (incident_id,))

        if changes:
            conn.execute(
                """
                INSERT INTO incident_history (incident_id, actor, actor_role, action, details, created_at)
                VALUES (?, ?, ?, 'Incident Updated', ?, ?)
                """,
                (incident_id, actor, actor_role, "; ".join(changes), now),
            )
    return get_incident_detail(incident_id, db_path)


def add_incident_note(
    incident_id: int,
    *,
    author: str,
    author_role: str,
    note: str,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Append an analyst investigation note to an incident."""
    clean_note = (note or "").strip()
    if not clean_note:
        raise ValueError("Note cannot be empty")
    now = _now_iso()
    with db_session(db_path) as conn:
        row = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not row:
            return None
        cur = conn.execute(
            """
            INSERT INTO incident_notes (incident_id, author, author_role, note, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (incident_id, author, author_role, clean_note, now),
        )
        conn.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (now, incident_id))
        conn.execute(
            """
            INSERT INTO incident_history (incident_id, actor, actor_role, action, details, created_at)
            VALUES (?, ?, ?, 'Note Added', ?, ?)
            """,
            (incident_id, author, author_role, clean_note[:180], now),
        )
        return dict(conn.execute("SELECT * FROM incident_notes WHERE id = ?", (cur.lastrowid,)).fetchone())


def escalate_to_l2(
    *,
    target_type: str,
    target_id: int,
    reason: str,
    l1_analyst: str,
    l1_role: str,
    severity_override: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Escalate a critical event, alert, or incident from SOC L1 to the SOC L2 queue."""
    clean_reason = (reason or "").strip()
    if not clean_reason:
        raise ValueError("Escalation reason is required")
    if target_type not in ("event", "alert", "incident"):
        raise ValueError("target_type must be 'event', 'alert', or 'incident'")

    now = _now_iso()
    with db_session(db_path) as conn:
        event_id: Optional[int] = None
        alert_id: Optional[int] = None
        incident_id: Optional[int] = None
        title = ""
        sev = "CRITICAL"
        summary = ""

        if target_type == "event":
            ev = conn.execute("SELECT * FROM events WHERE id = ?", (target_id,)).fetchone()
            if not ev:
                raise LookupError(f"Event #{target_id} not found")
            event_id = int(ev["id"])
            title = f"Critical Event {ev['event_id']} on {ev['host']} ({ev['account']})"
            sev = (severity_override or "CRITICAL").upper()
            summary = (
                f"Event {ev['event_id']} at {ev['time']} | Account: {ev['account']} | "
                f"SourceIP: {ev['source_ip']} | Host: {ev['host']}"
            )
            if ev["command_line"]:
                summary += f" | Cmd: {ev['command_line'][:140]}"
        elif target_type == "alert":
            al = conn.execute("SELECT * FROM alerts WHERE id = ?", (target_id,)).fetchone()
            if not al:
                raise LookupError(f"Alert #{target_id} not found")
            alert_id = int(al["id"])
            incident_id = al["incident_id"]
            title = f"Alert: {al['rule_name']} ({al['account']} / {al['source_ip']})"
            sev = (severity_override or al["severity"]).upper()
            summary = f"[{al['mitre_technique']}] {al['message']}"
            conn.execute("UPDATE alerts SET status = 'Escalated to L2' WHERE id = ?", (alert_id,))
        else:
            inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (target_id,)).fetchone()
            if not inc:
                raise LookupError(f"Incident #{target_id} not found")
            incident_id = int(inc["id"])
            title = f"{inc['incident_code']}: {inc['title']}"
            sev = (severity_override or inc["severity"]).upper()
            summary = (
                f"Alerts: {inc['alert_count']} | IPs: {inc['source_ips_json']} | "
                f"Accounts: {inc['affected_accounts_json']}"
            )

        if sev not in SEVERITY_RANK:
            sev = "CRITICAL"

        if incident_id:
            conn.execute(
                "UPDATE incidents SET escalated_to_l2 = 1, updated_at = ? WHERE id = ?",
                (now, incident_id),
            )
            conn.execute(
                """
                INSERT INTO incident_history (incident_id, actor, actor_role, action, details, created_at)
                VALUES (?, ?, ?, 'Escalated to SOC L2', ?, ?)
                """,
                (incident_id, l1_analyst, l1_role, clean_reason, now),
            )

        code = _next_escalation_code(conn)
        cur = conn.execute(
            """
            INSERT INTO escalations (
                escalation_code, target_type, event_id, alert_id, incident_id,
                title, severity, summary, reason, l1_analyst, l2_assignee,
                status, l2_notes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SOC L2 Queue', 'Pending Review', '', ?, ?)
            """,
            (
                code,
                target_type,
                event_id,
                alert_id,
                incident_id,
                title,
                sev,
                summary,
                clean_reason,
                l1_analyst,
                now,
                now,
            ),
        )
        return dict(conn.execute("SELECT * FROM escalations WHERE id = ?", (cur.lastrowid,)).fetchone())


def list_escalations(
    *,
    status: str = "",
    severity: str = "",
    db_path: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Return L1->L2 escalations newest first, enriched with linked event/alert/incident context."""
    clauses = ["1=1"]
    params: List[Any] = []
    if status:
        clauses.append("e.status = ?")
        params.append(status)
    if severity:
        clauses.append("e.severity = ?")
        params.append(severity.upper())

    sql = f"""
        SELECT e.*,
               ev.event_id AS raw_event_id, ev.time AS event_time, ev.account AS event_account,
               ev.source_ip AS event_ip, ev.host AS event_host, ev.command_line AS event_cmd,
               al.rule_name AS alert_rule, al.mitre_technique AS alert_mitre,
               inc.incident_code AS incident_code, inc.status AS incident_status
        FROM escalations e
        LEFT JOIN events ev ON e.event_id = ev.id
        LEFT JOIN alerts al ON e.alert_id = al.id
        LEFT JOIN incidents inc ON e.incident_id = inc.id
        WHERE {' AND '.join(clauses)}
        ORDER BY CASE e.status WHEN 'Pending Review' THEN 0 WHEN 'Acknowledged' THEN 1 WHEN 'Investigating' THEN 2 ELSE 3 END,
                 e.id DESC
    """
    with db_session(db_path) as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def update_escalation(
    escalation_id: int,
    *,
    l2_analyst: str,
    status: Optional[str] = None,
    l2_notes: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Allow SOC L2 analyst to claim, investigate, resolve, or return an escalation."""
    now = _now_iso()
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM escalations WHERE id = ?", (escalation_id,)).fetchone()
        if not row:
            return None
        new_status = status if status in VALID_ESCALATION_STATUSES else row["status"]
        new_notes = l2_notes.strip() if l2_notes is not None else row["l2_notes"]
        resolved_at = now if new_status == "Resolved" else row["resolved_at"]
        if new_status in ("Pending Review", "Acknowledged", "Investigating"):
            resolved_at = None

        conn.execute(
            """
            UPDATE escalations
            SET status = ?, l2_assignee = ?, l2_notes = ?, updated_at = ?, resolved_at = ?
            WHERE id = ?
            """,
            (new_status, l2_analyst, new_notes, now, resolved_at, escalation_id),
        )
        if row["incident_id"]:
            conn.execute(
                """
                INSERT INTO incident_history (incident_id, actor, actor_role, action, details, created_at)
                VALUES (?, ?, 'SOC_L2', 'L2 Escalation Updated', ?, ?)
                """,
                (row["incident_id"], l2_analyst, f"{row['escalation_code']} -> {new_status}: {new_notes[:120]}", now),
            )
        return dict(conn.execute("SELECT * FROM escalations WHERE id = ?", (escalation_id,)).fetchone())
