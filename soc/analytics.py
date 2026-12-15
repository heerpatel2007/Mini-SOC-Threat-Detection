"""Real database-backed SOC Overview & Advanced Security Analytics."""

from __future__ import annotations

import datetime as dt
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from soc.database import db_session


def _cutoff_iso(time_range: str) -> Optional[float]:
    now_ts = dt.datetime.now(dt.timezone.utc).timestamp()
    mapping = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
    if time_range in mapping:
        return now_ts - mapping[time_range]
    return None


def compute_analytics(
    *,
    time_range: str = "all",
    severity: str = "",
    search: str = "",
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Aggregate real SQLite metrics for Overview Dashboard and Security Analytics."""
    cutoff = _cutoff_iso(time_range)
    ev_clauses = ["is_simulated = 0"]
    al_clauses = ["is_simulated = 0"]
    ev_params: List[Any] = []
    al_params: List[Any] = []

    if cutoff is not None:
        ev_clauses.append("ts_epoch >= ?")
        ev_params.append(cutoff)
        al_clauses.append("ts_epoch >= ?")
        al_params.append(cutoff)
    if severity:
        al_clauses.append("severity = ?")
        al_params.append(severity.upper())
    if search:
        like = f"%{search.strip()}%"
        ev_clauses.append("(source_ip LIKE ? OR account LIKE ? OR host LIKE ?)")
        ev_params.extend([like] * 3)
        al_clauses.append("(source_ip LIKE ? OR account LIKE ? OR host LIKE ? OR rule_name LIKE ?)")
        al_params.extend([like] * 4)

    with db_session(db_path) as conn:
        events = [
            dict(r)
            for r in conn.execute(
                f"SELECT id, time, ts_epoch, event_id, account, source_ip, host FROM events WHERE {' AND '.join(ev_clauses)} ORDER BY ts_epoch ASC",
                ev_params,
            ).fetchall()
        ]
        alerts = [
            dict(r)
            for r in conn.execute(
                f"SELECT id, time, ts_epoch, severity, rule_id, rule_name, mitre_technique, source_ip, account, host, message, status, false_positive FROM alerts WHERE {' AND '.join(al_clauses)} ORDER BY ts_epoch ASC",
                al_params,
            ).fetchall()
        ]
        incidents_rows = [
            dict(r)
            for r in conn.execute("SELECT id, status, severity FROM incidents WHERE is_simulated = 0").fetchall()
        ]
        rules_rows = [
            dict(r)
            for r in conn.execute("SELECT rule_id, name, severity, hits, false_positives, enabled FROM detection_rules ORDER BY hits DESC").fetchall()
        ]
        esc_pending = conn.execute(
            "SELECT COUNT(*) AS c FROM escalations WHERE status IN ('Pending Review', 'Acknowledged', 'Investigating')"
        ).fetchone()["c"]
        esc_total = conn.execute("SELECT COUNT(*) AS c FROM escalations").fetchone()["c"]

    active_alerts = [a for a in alerts if not a["false_positive"]]
    sev_counts = Counter(a["severity"] for a in active_alerts)
    fp_count = sum(1 for a in alerts if a["false_positive"])
    active_incidents = sum(1 for i in incidents_rows if i["status"] in ("New", "Investigating"))
    resolved_incidents = sum(1 for i in incidents_rows if i["status"] == "Resolved")
    fp_incidents = sum(1 for i in incidents_rows if i["status"] == "False Positive")

    failed_logins = [e for e in events if e["event_id"] == 4625]
    success_logins = sum(1 for e in events if e["event_id"] == 4624)

    top_accounts = Counter(a["account"] for a in active_alerts if a["account"] != "-").most_common(8)
    top_ips = Counter(a["source_ip"] for a in active_alerts if a["source_ip"] != "-").most_common(8)
    top_attacks = Counter(a["rule_name"] for a in active_alerts).most_common(8)
    top_hosts = Counter(a["host"] for a in active_alerts if a["host"] != "-").most_common(8)

    # Daily & Weekly attack trends
    daily_buckets: Dict[str, int] = defaultdict(int)
    weekly_buckets: Dict[str, int] = defaultdict(int)
    hourly_heatmap: Dict[str, List[int]] = {}
    for a in active_alerts:
        day = a["time"][:10]
        daily_buckets[day] += 1
        try:
            d_obj = dt.datetime.fromisoformat(a["time"][:19])
            iso_yr, iso_wk, _ = d_obj.isocalendar()
            weekly_buckets[f"{iso_yr}-W{iso_wk:02d}"] += 1
        except ValueError:
            pass
    for e in failed_logins:
        day = e["time"][:10]
        hr = int(e["time"][11:13]) if len(e["time"]) >= 13 and e["time"][11:13].isdigit() else 0
        if day not in hourly_heatmap:
            hourly_heatmap[day] = [0] * 24
        hourly_heatmap[day][hr % 24] += 1

    # Risk score derived strictly from unresolved alerts with realistic category caps
    # (low/medium noise alone cannot falsely produce a Critical 70-100 risk score)
    unresolved = [a for a in active_alerts if a.get("status") not in ("Resolved", "False Positive")]
    u_sev = Counter(a["severity"] for a in unresolved)
    risk_score = min(
        100,
        min(100, u_sev.get("CRITICAL", 0) * 40)
        + min(65, u_sev.get("HIGH", 0) * 15)
        + min(30, u_sev.get("MEDIUM", 0) * 5)
        + min(12, u_sev.get("LOW", 0) * 2),
    )

    rule_perf = []
    for r in rules_rows:
        hits = r["hits"]
        fps = r["false_positives"]
        fp_rate = round((fps / hits) * 100, 1) if hits else 0.0
        rule_perf.append(
            {
                "rule_id": r["rule_id"],
                "name": r["name"],
                "severity": r["severity"],
                "enabled": bool(r["enabled"]),
                "hits": hits,
                "false_positives": fps,
                "false_positive_rate": fp_rate,
            }
        )

    total_hits = sum(r["hits"] for r in rules_rows)
    total_fps = sum(r["false_positives"] for r in rules_rows)

    return {
        "summary": {
            "total_events": len(events),
            "failed_logins": len(failed_logins),
            "successful_logins": success_logins,
            "total_alerts": len(active_alerts),
            "critical_alerts": sev_counts.get("CRITICAL", 0),
            "high_alerts": sev_counts.get("HIGH", 0),
            "medium_alerts": sev_counts.get("MEDIUM", 0),
            "low_alerts": sev_counts.get("LOW", 0),
            "active_incidents": active_incidents,
            "resolved_incidents": resolved_incidents,
            "false_positive_incidents": fp_incidents,
            "pending_l2_escalations": esc_pending,
            "total_l2_escalations": esc_total,
            "risk_score": risk_score,
            "false_positive_alerts": fp_count,
            "overall_fp_rate": round((total_fps / total_hits) * 100, 1) if total_hits else 0.0,
        },
        "severity_distribution": {k: sev_counts.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
        "most_attacked_accounts": [{"label": k, "count": v} for k, v in top_accounts],
        "most_suspicious_ips": [{"label": k, "count": v} for k, v in top_ips],
        "most_common_attacks": [{"label": k, "count": v} for k, v in top_attacks],
        "top_targeted_machines": [{"label": k, "count": v} for k, v in top_hosts],
        "daily_trends": [{"date": k, "count": daily_buckets[k]} for k in sorted(daily_buckets)[-14:]],
        "weekly_trends": [{"week": k, "count": weekly_buckets[k]} for k in sorted(weekly_buckets)[-12:]],
        "failure_heatmap": [{"date": k, "hours": hourly_heatmap[k]} for k in sorted(hourly_heatmap)[-7:]],
        "rule_performance": rule_perf,
        "latest_alerts": list(reversed(active_alerts[-8:])),
    }
