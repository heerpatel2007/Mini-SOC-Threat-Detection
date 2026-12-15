"""Attack timeline builder and multi-stage event sequence correlation."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from soc.database import db_session
from soc.normalizer import EVENT_NAMES


def build_timeline(
    *,
    group_by: str = "chronological",
    ip: str = "",
    account: str = "",
    host: str = "",
    start_time: str = "",
    end_time: str = "",
    include_simulated: bool = False,
    limit: int = 500,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build chronological attack timeline, grouped views, and correlated kill-chain sequences."""
    clauses = ["1=1"]
    params: List[Any] = []
    if not include_simulated:
        clauses.append("e.is_simulated = 0")
    if ip:
        clauses.append("e.source_ip = ?")
        params.append(ip.strip())
    if account:
        clauses.append("e.account = ?")
        params.append(account.strip())
    if host:
        clauses.append("e.host = ?")
        params.append(host.strip())
    if start_time:
        clauses.append("e.time >= ?")
        params.append(start_time.strip())
    if end_time:
        clauses.append("e.time <= ?")
        params.append(end_time.strip())

    sql = f"""
        SELECT e.*
        FROM events e
        WHERE {' AND '.join(clauses)}
        ORDER BY e.ts_epoch ASC, e.id ASC
        LIMIT ?
    """
    params.append(min(max(1, limit), 2000))

    with db_session(db_path) as conn:
        ev_rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        al_rows = [
            dict(r)
            for r in conn.execute(
                f"SELECT * FROM alerts WHERE {'1=1' if include_simulated else 'is_simulated = 0'} ORDER BY ts_epoch ASC"
            ).fetchall()
        ]

    # Map event_id -> linked alerts & incidents
    ev_to_alerts: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for al in al_rows:
        for eid in json.loads(al.get("event_ids_json") or "[]"):
            ev_to_alerts[int(eid)].append(
                {
                    "id": al["id"],
                    "severity": al["severity"],
                    "rule_name": al["rule_name"],
                    "mitre_technique": al["mitre_technique"],
                    "incident_id": al["incident_id"],
                }
            )

    timeline_events: List[Dict[str, Any]] = []
    for ev in ev_rows:
        linked = ev_to_alerts.get(ev["id"], [])
        inc_ids = sorted({a["incident_id"] for a in linked if a.get("incident_id")})
        raw_payload = {}
        try:
            raw_payload = json.loads(ev.get("raw_json") or "{}")
        except json.JSONDecodeError:
            raw_payload = {}
        timeline_events.append(
            {
                "id": ev["id"],
                "time": ev["time"],
                "ts_epoch": ev["ts_epoch"],
                "event_id": ev["event_id"],
                "event_name": EVENT_NAMES.get(ev["event_id"], f"Event {ev['event_id']}"),
                "channel": ev["channel"],
                "account": ev["account"],
                "source_ip": ev["source_ip"],
                "host": ev["host"],
                "logon_type": ev["logon_type"],
                "process_name": ev["process_name"],
                "command_line": ev["command_line"],
                "linked_alerts": linked,
                "incident_ids": inc_ids,
                "raw": raw_payload,
            }
        )

    # Group events if requested
    groups: List[Dict[str, Any]] = []
    if group_by in ("ip", "account", "host"):
        field = {"ip": "source_ip", "account": "account", "host": "host"}[group_by]
        bucket: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for item in timeline_events:
            bucket[item[field] or "-"].append(item)
        for key, items in sorted(bucket.items(), key=lambda kv: len(kv[1]), reverse=True):
            groups.append(
                {
                    "group_key": key,
                    "group_type": group_by,
                    "event_count": len(items),
                    "alert_count": sum(len(x["linked_alerts"]) for x in items),
                    "first_seen": items[0]["time"],
                    "last_seen": items[-1]["time"],
                    "events": items,
                }
            )

    # Correlate suspicious multi-stage attack sequences:
    # Stage 1: Failed logins (4625) -> Stage 2: Lockout (4740) or Success (4624) -> Stage 3: Account/Priv/Persist/Tamper
    sequences = _detect_attack_sequences(timeline_events)

    return {
        "total_events": len(timeline_events),
        "group_by": group_by,
        "events": timeline_events,
        "groups": groups,
        "sequences": sequences,
    }


def _detect_attack_sequences(timeline_events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Identify narrative multi-stage attack chains across IP/account/host."""
    by_actor: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in timeline_events:
        if ev["source_ip"] != "-":
            by_actor[f"ip:{ev['source_ip']}"].append(ev)
        if ev["account"] != "-" and not ev["account"].endswith("$"):
            by_actor[f"acct:{ev['account']}"].append(ev)

    sequences: List[Dict[str, Any]] = []
    seen_sigs = set()

    for key, evs in by_actor.items():
        fails = [e for e in evs if e["event_id"] == 4625]
        lockouts = [e for e in evs if e["event_id"] == 4740]
        oks = [e for e in evs if e["event_id"] == 4624]
        mods = [e for e in evs if e["event_id"] in (4720, 4732, 4728, 4697, 4698, 7045, 1102, 4719)]
        execs = [e for e in evs if e["event_id"] == 1 and e["linked_alerts"]]

        # Sequence A: Failed logins -> Successful login -> (Optional) modification/execution
        if len(fails) >= 3 and oks:
            first_fail = fails[0]
            post_ok = [o for o in oks if o["ts_epoch"] >= first_fail["ts_epoch"] and (o["ts_epoch"] - fails[-1]["ts_epoch"]) <= 1800]
            if post_ok:
                ok_ev = post_ok[0]
                follow_mods = [m for m in (mods + execs) if m["ts_epoch"] >= ok_ev["ts_epoch"] and (m["ts_epoch"] - ok_ev["ts_epoch"]) <= 3600]
                steps = [
                    {"stage": "Credential Attack", "detail": f"{len(fails)} failed logins", "time": first_fail["time"], "event_ids": [f["id"] for f in fails[:5]]},
                ]
                if lockouts:
                    steps.append({"stage": "Account Lockout", "detail": f"{len(lockouts)} lockout event(s)", "time": lockouts[0]["time"], "event_ids": [lockouts[0]["id"]]})
                steps.append({"stage": "Successful Compromise", "detail": f"Logon by '{ok_ev['account']}' from {ok_ev['source_ip']}", "time": ok_ev["time"], "event_ids": [ok_ev["id"]]})
                if follow_mods:
                    steps.append({"stage": "Post-Compromise Action", "detail": f"{len(follow_mods)} suspicious modification/execution event(s)", "time": follow_mods[0]["time"], "event_ids": [m["id"] for m in follow_mods]})
                inc_ids = sorted({iid for e in (fails + [ok_ev] + follow_mods) for iid in e.get("incident_ids", [])})
                sig = (key, first_fail["time"], ok_ev["time"])
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    sequences.append(
                        {
                            "title": f"Brute Force -> Compromise Chain ({key.split(':', 1)[1]})",
                            "severity": "CRITICAL",
                            "actor": key,
                            "incident_ids": inc_ids,
                            "steps": steps,
                        }
                    )

        # Sequence B: Account creation -> Privilege/Persistence modification
        creations = [e for e in evs if e["event_id"] == 4720]
        priv_or_persist = [e for e in evs if e["event_id"] in (4732, 4728, 4697, 4698, 7045)]
        if creations and priv_or_persist:
            c0 = creations[0]
            follows = [p for p in priv_or_persist if 0 <= (p["ts_epoch"] - c0["ts_epoch"]) <= 1800]
            if follows:
                sig = ("persist", c0["host"], c0["account"], c0["time"])
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    inc_ids = sorted({iid for e in ([c0] + follows) for iid in e.get("incident_ids", [])})
                    sequences.append(
                        {
                            "title": f"Account Creation -> Privilege/Persistence ({c0['account']} on {c0['host']})",
                            "severity": "HIGH",
                            "actor": key,
                            "incident_ids": inc_ids,
                            "steps": [
                                {"stage": "Account Created", "detail": f"User '{c0['account']}' created on {c0['host']}", "time": c0["time"], "event_ids": [c0["id"]]},
                                {"stage": "Privilege / Persistence", "detail": f"{follows[0]['event_name']} ({follows[0]['event_id']})", "time": follows[0]["time"], "event_ids": [f["id"] for f in follows]},
                            ],
                        }
                    )

    return sequences
