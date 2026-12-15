"""Event ingestion, security events query, alert management, and CSV export routes."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status

from api.deps import require_auth
from soc import collect_windows, generate_logs, incidents, normalizer, notifications
from soc.config import settings
from soc.database import db_session

router = APIRouter(prefix="/api", tags=["Events & Alerts"])

ALLOWED_EXTENSIONS = {".xml", ".csv", ".json", ".jsonl", ".log", ".txt"}


@router.post("/ingest/demo")
def ingest_demo(user=Depends(require_auth)):
    raw = generate_logs.generate(path=str(settings.base_dir / "data" / "events.jsonl"))
    events = [normalizer.normalize_event(e, source_type="demo") for e in raw]
    events = [e for e in events if e]
    summary = incidents.ingest_and_detect(events, source_type="demo", is_simulated=False)
    notifications.dispatch_alerts(summary["new_alerts"])
    return {
        "source": "demo",
        "label": "Demo attack dataset",
        "events_ingested": summary["events_received"],
        "events_new": summary["events_inserted"],
        "alerts_detected": summary["alerts_detected"],
        "alerts_new": summary["alerts_inserted"],
        "incident_ids": summary["incident_ids"],
    }


@router.post("/ingest/live")
def ingest_live(
    include_sysmon: bool = Query(True),
    limit: int = Query(300, ge=25, le=2000),
    since_hours: int = Query(168, ge=1, le=720),
    keep_demo: bool = Query(False),
    user=Depends(require_auth),
):
    if not keep_demo:
        incidents.clear_telemetry(source_type="demo")
    # Replace prior live snapshot so stale historical batches never accumulate falsely
    incidents.clear_telemetry(source_type="live")
    try:
        res = collect_windows.collect_with_details(
            path=str(settings.base_dir / "data" / "events.jsonl"),
            limit=limit,
            include_sysmon=include_sysmon,
            since_hours=since_hours,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    events = res["events"]
    summary = incidents.ingest_and_detect(events, source_type="live", is_simulated=False)
    notifications.dispatch_alerts(summary["new_alerts"])
    return {
        "source": "live",
        "label": "Live Windows Security & Sysmon logs",
        "sysmon": collect_windows.check_sysmon_status(),
        "channels_ok": res["channels_ok"],
        "warnings": res["warnings"],
        "security_denied": res["security_denied"],
        "events_ingested": summary["events_received"],
        "events_new": summary["events_inserted"],
        "alerts_detected": summary["alerts_detected"],
        "alerts_new": summary["alerts_inserted"],
        "incident_ids": summary["incident_ids"],
    }


@router.post("/ingest/clear")
def clear_ingested_data(user=Depends(require_auth)):
    return incidents.clear_telemetry(source_type=None)


@router.post("/ingest/upload")
async def ingest_upload(file: UploadFile = File(...), user=Depends(require_auth)):
    safe_name = Path(file.filename or "upload.log").name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
        )

    raw_bytes = await file.read(settings.max_upload_bytes + 1)
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size ({settings.max_upload_bytes // (1024 * 1024)} MB).",
        )

    text = raw_bytes.decode("utf-8", errors="replace")
    try:
        events, fmt = normalizer.parse_log_content(text, filename=safe_name, source_type="upload")
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Failed parsing {safe_name}: {exc}") from exc

    if not events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No recognizable security events found in uploaded file.",
        )

    summary = incidents.ingest_and_detect(events, source_type="upload", is_simulated=False)
    notifications.dispatch_alerts(summary["new_alerts"])
    return {
        "source": "upload",
        "filename": safe_name,
        "format": fmt,
        "events_ingested": summary["events_received"],
        "events_new": summary["events_inserted"],
        "alerts_detected": summary["alerts_detected"],
        "alerts_new": summary["alerts_inserted"],
        "incident_ids": summary["incident_ids"],
    }


@router.get("/events")
def list_events(
    event_id: Optional[int] = Query(None),
    source_ip: str = Query(""),
    account: str = Query(""),
    host: str = Query(""),
    search: str = Query(""),
    start_time: str = Query(""),
    end_time: str = Query(""),
    include_simulated: bool = Query(False),
    limit: int = Query(300, ge=1, le=2000),
    user=Depends(require_auth),
):
    clauses = ["1=1"]
    params: List[Any] = []
    if not include_simulated:
        clauses.append("is_simulated = 0")
    if event_id is not None:
        clauses.append("event_id = ?")
        params.append(event_id)
    if source_ip:
        clauses.append("source_ip = ?")
        params.append(source_ip.strip())
    if account:
        clauses.append("account = ?")
        params.append(account.strip())
    if host:
        clauses.append("host = ?")
        params.append(host.strip())
    if start_time:
        clauses.append("time >= ?")
        params.append(start_time.strip())
    if end_time:
        clauses.append("time <= ?")
        params.append(end_time.strip())
    if search:
        like = f"%{search.strip()}%"
        clauses.append(
            "(source_ip LIKE ? OR account LIKE ? OR host LIKE ? OR CAST(event_id AS TEXT) LIKE ? OR process_name LIKE ? OR command_line LIKE ?)"
        )
        params.extend([like] * 6)

    with db_session() as conn:
        total = conn.execute(f"SELECT COUNT(*) AS c FROM events WHERE {' AND '.join(clauses)}", params).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY ts_epoch DESC, id DESC LIMIT ?",
            params + [limit],
        ).fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["event_name"] = normalizer.EVENT_NAMES.get(d["event_id"], f"Event {d['event_id']}")
            d["is_simulated"] = bool(d["is_simulated"])
            items.append(d)
    return {"total": total, "items": items}


@router.get("/alerts")
def list_alerts(
    severity: str = Query(""),
    status_filter: str = Query("", alias="status"),
    rule_id: str = Query(""),
    mitre: str = Query(""),
    search: str = Query(""),
    include_simulated: bool = Query(False),
    limit: int = Query(300, ge=1, le=2000),
    user=Depends(require_auth),
):
    clauses = ["1=1"]
    params: List[Any] = []
    if not include_simulated:
        clauses.append("a.is_simulated = 0")
    if severity:
        clauses.append("a.severity = ?")
        params.append(severity.upper())
    if status_filter:
        clauses.append("a.status = ?")
        params.append(status_filter)
    if rule_id:
        clauses.append("a.rule_id = ?")
        params.append(rule_id)
    if mitre:
        clauses.append("a.mitre_technique = ?")
        params.append(mitre)
    if search:
        like = f"%{search.strip()}%"
        clauses.append(
            "(a.rule_name LIKE ? OR a.source_ip LIKE ? OR a.account LIKE ? OR a.host LIKE ? OR a.message LIKE ?)"
        )
        params.extend([like] * 5)

    sql = f"""
        SELECT a.*, i.incident_code
        FROM alerts a
        LEFT JOIN incidents i ON a.incident_id = i.id
        WHERE {' AND '.join(clauses)}
        ORDER BY a.ts_epoch DESC, a.id DESC
        LIMIT ?
    """
    with db_session() as conn:
        rows = conn.execute(sql, params + [limit]).fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["is_simulated"] = bool(d["is_simulated"])
            d["false_positive"] = bool(d["false_positive"])
            d["event_ids"] = json.loads(d.pop("event_ids_json", "[]"))
            items.append(d)
    return {"total": len(items), "items": items}


@router.post("/alerts/{alert_id}/false-positive")
def mark_alert_false_positive(alert_id: int, user=Depends(require_auth)):
    with db_session() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found")
        new_fp = 0 if row["false_positive"] else 1
        new_status = "False Positive" if new_fp else "New"
        conn.execute(
            "UPDATE alerts SET false_positive = ?, status = ? WHERE id = ?",
            (new_fp, new_status, alert_id),
        )
        delta = 1 if new_fp else -1
        conn.execute(
            "UPDATE detection_rules SET false_positives = MAX(0, false_positives + ?) WHERE rule_id = ?",
            (delta, row["rule_id"]),
        )
        return {"id": alert_id, "false_positive": bool(new_fp), "status": new_status}


@router.get("/export/alerts.csv")
def export_alerts_csv(
    severity: str = Query(""),
    user=Depends(require_auth),
):
    clauses = ["is_simulated = 0"]
    params: List[Any] = []
    if severity:
        clauses.append("severity = ?")
        params.append(severity.upper())

    with db_session() as conn:
        rows = conn.execute(
            f"SELECT time, severity, rule_name, mitre_technique, source_ip, account, host, status, message FROM alerts WHERE {' AND '.join(clauses)} ORDER BY ts_epoch DESC",
            params,
        ).fetchall()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Time", "Severity", "Rule", "MITRE", "Source IP", "Account", "Host", "Status", "Details"])
    for r in rows:
        writer.writerow([r["time"], r["severity"], r["rule_name"], r["mitre_technique"], r["source_ip"], r["account"], r["host"], r["status"], r["message"]])

    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=csv_bytes,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mini_soc_alerts.csv"'},
    )
