"""Authoritative Python Threat Detection Engine for Mini-SOC.

Implements sliding-window burst detection, overlapping-window merging,
multi-event correlation, deduplication, and explainable MITRE-mapped alerts.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import ipaddress
import json
import os
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from soc.config import settings
from soc.mitre import get_technique
from soc.normalizer import normalize_event, parse_log_content

PRIVILEGED_GROUPS = {
    "administrators",
    "domain admins",
    "enterprise admins",
    "schema admins",
    "account operators",
    "backup operators",
    "server operators",
    "remote desktop users",
    "sudo",
    "wheel",
}
PRIVILEGED_SIDS = {"S-1-5-32-544", "S-1-5-32-555", "S-1-5-32-551"}

POWERSHELL_INDICATORS = (
    "-enc",
    "-encodedcommand",
    "frombase64string",
    "invoke-expression",
    " iex ",
    "iex(",
    "downloadstring",
    "downloadfile",
    "net.webclient",
    "-w hidden",
    "-windowstyle hidden",
    "-ep bypass",
    "-executionpolicy bypass",
)

LOLBIN_RULES = (
    ("certutil", ("-urlcache", "-decode", "-encode", "http://", "https://")),
    ("mshta", ("http://", "https://", "vbscript:", "javascript:")),
    ("rundll32", ("javascript:", "http://", "https://", "comsvcs.dll")),
    ("regsvr32", ("/s", "/i:", "scrobj.dll", "http://", "https://")),
    ("vssadmin", ("delete shadows", "resize shadowstorage")),
    ("wmic", ("process call create", "/node:")),
)

SUSPICIOUS_PARENT_PROCS = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "w3wp.exe", "sqlservr.exe")
SUSPICIOUS_CHILD_PROCS = ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "whoami.exe", "net.exe", "net1.exe")
SUSPICIOUS_PATH_TOKENS = (
    "\\temp\\",
    "\\tmp\\",
    "\\users\\public\\",
    "/tmp/",
    "/dev/shm/",
    "powershell",
    "pwsh",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "-enc",
    "http://",
    "https://",
)

BENIGN_WINDOWS_ACCOUNTS = {
    "-",
    "system",
    "local service",
    "network service",
    "anonymous logon",
    "iusr",
    "defaultaccount",
}


def _is_system_or_service_account(acct: str) -> bool:
    a = (acct or "").strip().lower()
    if not a or a in BENIGN_WINDOWS_ACCOUNTS:
        return True
    if a.endswith("$") or a.startswith("dwm-") or a.startswith("umfd-") or a.startswith("nt authority\\"):
        return True
    return False

DEFAULT_RULES: List[Dict[str, Any]] = [
    {
        "rule_id": "R01_BRUTE_FORCE",
        "name": "Brute-force attack",
        "description": "Detects repeated failed authentication attempts against the same account from one source IP within a sliding window.",
        "severity": "HIGH",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
        "enabled": True,
        "threshold": settings.brute_force_threshold,
        "window_sec": settings.brute_force_window_sec,
    },
    {
        "rule_id": "R02_PASSWORD_SPRAYING",
        "name": "Password spraying",
        "description": "Detects a single source IP failing authentication against multiple distinct user accounts in a short window.",
        "severity": "HIGH",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.003",
        "enabled": True,
        "threshold": settings.spray_threshold,
        "window_sec": settings.spray_window_sec,
    },
    {
        "rule_id": "R03_DISTRIBUTED_BRUTE_FORCE",
        "name": "Distributed brute-force attempt",
        "description": "Detects multiple distinct source IPs targeting the same user account with failed logins.",
        "severity": "HIGH",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.004",
        "enabled": True,
        "threshold": settings.distributed_brute_threshold,
        "window_sec": settings.distributed_brute_window_sec,
    },
    {
        "rule_id": "R04_SUSPICIOUS_RDP",
        "name": "Suspicious RDP login",
        "description": "Detects Remote Desktop (LogonType 10) authentication from external/public IPs or anomalous contexts.",
        "severity": "MEDIUM",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1021.001",
        "enabled": True,
        "threshold": 1,
        "window_sec": 300,
    },
    {
        "rule_id": "R05_PRIVILEGE_ESCALATION",
        "name": "Privilege escalation / account creation",
        "description": "Detects new account creation (4720) and additions to privileged security groups (4732/4728).",
        "severity": "HIGH",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1098",
        "enabled": True,
        "threshold": 1,
        "window_sec": 300,
    },
    {
        "rule_id": "R06_SUSPICIOUS_POWERSHELL",
        "name": "Suspicious PowerShell execution",
        "description": "Detects encoded, hidden, or download-cradle PowerShell command lines.",
        "severity": "HIGH",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059.001",
        "enabled": True,
        "threshold": 1,
        "window_sec": 300,
    },
    {
        "rule_id": "R07_SUSPICIOUS_SCHEDULED_TASK",
        "name": "Suspicious scheduled task",
        "description": "Detects creation or modification of Windows Scheduled Tasks (4698/4702).",
        "severity": "MEDIUM",
        "mitre_tactic": "Persistence",
        "mitre_technique": "T1053.005",
        "enabled": True,
        "threshold": 1,
        "window_sec": 300,
    },
    {
        "rule_id": "R08_PERSISTENCE_INDICATOR",
        "name": "Persistence chain indicator",
        "description": "Detects correlated account-creation + privilege/task/service chains or autostart file drops.",
        "severity": "HIGH",
        "mitre_tactic": "Persistence",
        "mitre_technique": "T1547",
        "enabled": True,
        "threshold": 2,
        "window_sec": 600,
    },
    {
        "rule_id": "R09_PORT_SCANNING",
        "name": "Port scanning activity",
        "description": "Detects rapid connection attempts from a single IP across many distinct destination ports.",
        "severity": "MEDIUM",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046",
        "enabled": True,
        "threshold": settings.port_scan_threshold,
        "window_sec": settings.port_scan_window_sec,
    },
    {
        "rule_id": "R10_SUSPICIOUS_SERVICE",
        "name": "Suspicious service installation",
        "description": "Detects new Windows service installations (4697/7045), escalating severity for scripting/temp paths.",
        "severity": "MEDIUM",
        "mitre_tactic": "Persistence",
        "mitre_technique": "T1543.003",
        "enabled": True,
        "threshold": 1,
        "window_sec": 300,
    },
    {
        "rule_id": "R11_AUDIT_LOG_CLEARED",
        "name": "Security audit log cleared / policy tampered",
        "description": "Detects clearing of the Windows Security audit log (1102) or audit policy modification (4719).",
        "severity": "CRITICAL",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1070.001",
        "enabled": True,
        "threshold": 1,
        "window_sec": 300,
    },
    {
        "rule_id": "R12_LATERAL_MOVEMENT",
        "name": "Lateral movement across hosts",
        "description": "Detects remote network/RDP logons from one source across multiple internal hosts in a short period.",
        "severity": "HIGH",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1021",
        "enabled": True,
        "threshold": settings.lateral_movement_host_threshold,
        "window_sec": settings.lateral_movement_window_sec,
    },
    {
        "rule_id": "R13_SUSPICIOUS_PROCESS",
        "name": "Suspicious process / LOLBin execution",
        "description": "Detects living-off-the-land binary abuse or suspicious Office/Web parent-child process execution.",
        "severity": "HIGH",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1218",
        "enabled": True,
        "threshold": 1,
        "window_sec": 300,
    },
    {
        "rule_id": "R14_UNUSUAL_LOGIN",
        "name": "Unusual or post-attack login activity",
        "description": "Detects successful logins immediately after brute force (compromise), lockouts (4740), and off-hours interactive logins.",
        "severity": "LOW",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078",
        "enabled": True,
        "threshold": 1,
        "window_sec": 600,
    },
]


_INTERNAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def is_private_or_local_ip(ip: str) -> bool:
    """Return True for RFC1918/loopback/link-local internal addresses or '-'."""
    if not ip or ip == "-":
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _INTERNAL_NETS)
    except ValueError:
        return False


def sliding_window_bursts(
    events: List[Dict[str, Any]],
    window_sec: int,
    threshold: int,
    key_fn: Optional[Callable[[Dict[str, Any]], Any]] = None,
) -> List[List[Dict[str, Any]]]:
    """True sliding-window detector that merges overlapping qualifying windows.

    Unlike naive chunk-jumping (`i = j + 1`), this checks every event position `right`
    with a sliding `deque` so overlapping bursts are never missed, and merges
    contiguous overlapping qualifying windows into one burst cluster to prevent
    duplicate alerts for the same ongoing attack.
    """
    if threshold <= 0 or not events:
        return []
    ordered = sorted(events, key=lambda e: e["_t"])
    q: deque = deque()
    qualifying_spans: List[Tuple[int, int]] = []

    for idx, ev in enumerate(ordered):
        q.append((idx, ev))
        while q and (ev["_t"] - q[0][1]["_t"]) > window_sec:
            q.popleft()
        metric = len({key_fn(item[1]) for item in q}) if key_fn else len(q)
        if metric >= threshold:
            start_idx = q[0][0]
            end_idx = idx
            if qualifying_spans and start_idx <= qualifying_spans[-1][1]:
                prev_start, prev_end = qualifying_spans[-1]
                qualifying_spans[-1] = (prev_start, max(prev_end, end_idx))
            else:
                qualifying_spans.append((start_idx, end_idx))

    return [ordered[s : e + 1] for s, e in qualifying_spans]


def _is_privileged_group_event(ev: Dict[str, Any]) -> Tuple[bool, str]:
    """Verify whether a 4732/4728 group-add event targets a privileged group.

    Returns (is_privileged, group_label). For minimal legacy logs that omit
    TargetGroup/TargetSid, returns (True, 'unspecified group (legacy log)') so
    existing sample logs continue to trigger while real Windows logs with explicit
    non-privileged groups do not cause false positives.
    """
    grp = (ev.get("TargetGroup") or "").strip()
    sid = (ev.get("TargetSid") or "").strip().upper()
    if sid in PRIVILEGED_SIDS or any(sid.endswith(suffix) for suffix in ("-512", "-518", "-519")):
        return True, grp or sid
    if grp:
        grp_lower = grp.lower()
        if any(pg in grp_lower for pg in PRIVILEGED_GROUPS):
            return True, grp
        return False, grp
    return True, "privileged group (unspecified in minimal log)"


def _build_fingerprint(rule_id: str, ev: Dict[str, Any], extra: str = "") -> str:
    raw = "|".join(
        [
            rule_id,
            str(ev.get("event_hash") or ev.get("time")),
            str(ev.get("SourceIP", "-")),
            str(ev.get("Account", "-")),
            str(ev.get("Host", "-")),
            extra,
            "1" if ev.get("is_simulated") else "0",
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def load(path: str = "data/events.jsonl") -> List[Dict[str, Any]]:
    """Load and normalize events from JSONL/XML/JSON/CSV/auth.log file."""
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    events, _ = parse_log_content(text, filename=p.name)
    return events


def _rule_map(rule_overrides: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {r["rule_id"]: dict(r) for r in DEFAULT_RULES}
    if rule_overrides:
        for rid, cfg in rule_overrides.items():
            if rid in merged:
                merged[rid].update(cfg)
    return merged


def detect(
    events: Iterable[Dict[str, Any]],
    *,
    rule_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    write_outputs: bool = True,
) -> List[Dict[str, Any]]:
    """Run all enabled detection rules on normalized events and return deduplicated alerts."""
    rules = _rule_map(rule_overrides)

    # Normalize & sort chronologically
    norm_events: List[Dict[str, Any]] = []
    for raw in events:
        if "_t" in raw and "event_hash" in raw:
            norm_events.append(raw)
        else:
            n = normalize_event(raw)
            if n:
                norm_events.append(n)
    norm_events.sort(key=lambda e: e["_t"])

    alerts: List[Dict[str, Any]] = []
    seen_fps: Set[str] = set()
    seen_off_hours: Set[Tuple[str, str, str]] = set()

    def emit(
        rule_id: str,
        severity: str,
        mitre_technique: str,
        ev: Dict[str, Any],
        message: str,
        explanation: str,
        *,
        confidence: float = 0.85,
        source_events: Optional[List[Dict[str, Any]]] = None,
        extra_fp: str = "",
        custom_rule_name: Optional[str] = None,
    ) -> None:
        rcfg = rules.get(rule_id, {})
        if not rcfg.get("enabled", True):
            return
        fp = _build_fingerprint(rule_id, ev, extra_fp)
        if fp in seen_fps:
            return
        seen_fps.add(fp)
        tech = get_technique(mitre_technique)
        related = source_events or [ev]
        alerts.append(
            {
                "alert_fingerprint": fp,
                "time": ev["time"],
                "_t": ev["_t"],
                "ts_epoch": ev["_t"],
                "severity": severity,
                "rule_id": rule_id,
                "rule": custom_rule_name or rcfg.get("name", rule_id),
                "mitre": mitre_technique,
                "mitre_tactic": tech["tactic"],
                "mitre_technique": mitre_technique,
                "source_ip": ev.get("SourceIP", "-"),
                "account": ev.get("Account", "-"),
                "host": ev.get("Host", "-"),
                "message": message,
                "explanation": explanation,
                "confidence": round(confidence, 2),
                "is_simulated": bool(ev.get("is_simulated", False)),
                "event_hashes": [x.get("event_hash", "") for x in related if x.get("event_hash")],
            }
        )

    fails = [e for e in norm_events if e["EventID"] == 4625]
    successes = [e for e in norm_events if e["EventID"] == 4624]

    # R01: Brute-force (same IP + Account, or local Host + Account when SourceIP == '-') & R14 compromise correlation
    r01 = rules["R01_BRUTE_FORCE"]
    by_ip_acct: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for e in fails:
        user = e["Account"]
        if _is_system_or_service_account(user):
            continue
        ip = e["SourceIP"]
        host_scope = e["Host"] if ip == "-" else ""
        by_ip_acct[(ip, host_scope, user)].append(e)

    compromised_login_hashes: Set[str] = set()
    r01_threshold = int(r01["threshold"])
    r01_window = int(r01["window_sec"])
    for (ip, host_scope, user), grp in by_ip_acct.items():
        src_label = f"local console ({host_scope})" if ip == "-" else ip
        bursts = sliding_window_bursts(grp, r01_window, r01_threshold)
        if not bursts and r01_threshold > 3:
            # Early warning for 3-4 failed attempts within the same window
            early_bursts = sliding_window_bursts(grp, r01_window, 3)
            for b in early_bursts:
                last_ev = b[-1]
                span = max(1, int(last_ev["_t"] - b[0]["_t"]))
                emit(
                    "R14_UNUSUAL_LOGIN",
                    "MEDIUM",
                    "T1110",
                    last_ev,
                    f"Repeated failed logins ({len(b)} attempts) for '{user}' from {src_label} within {span}s",
                    f"Observed {len(b)} Event 4625 failures for '{user}' from {src_label} within {r01_window}s (below full brute-force threshold {r01_threshold}).",
                    confidence=0.78,
                    source_events=b,
                    extra_fp="repeated_failed_logins",
                    custom_rule_name="Repeated failed logins",
                )
        for b in bursts:
            last_ev = b[-1]
            span = max(1, int(last_ev["_t"] - b[0]["_t"]))
            emit(
                "R01_BRUTE_FORCE",
                r01["severity"],
                "T1110.001",
                last_ev,
                f"{len(b)} failed logins for '{user}' from {src_label} within {span}s",
                f"Triggered when {len(b)} Event 4625 failures occurred for '{user}' from {src_label} inside a {r01_window}s sliding window (threshold: {r01_threshold}).",
                confidence=0.92,
                source_events=b,
            )
            # Check R14 post-brute-force compromise within 10 minutes
            for ok in successes:
                same_source = (ok["SourceIP"] == ip) if ip != "-" else (ok["SourceIP"] == "-" and ok["Host"] == host_scope)
                if (
                    same_source
                    and ok["Account"] == user
                    and 0 <= (ok["_t"] - last_ev["_t"]) <= 600
                    and ok["event_hash"] not in compromised_login_hashes
                ):
                    compromised_login_hashes.add(ok["event_hash"])
                    emit(
                        "R14_UNUSUAL_LOGIN",
                        "CRITICAL",
                        "T1078",
                        ok,
                        f"'{user}' logged in from {src_label} right after a {len(b)}-attempt brute force - likely compromised",
                        f"Correlated successful logon (Event 4624) within {int(ok['_t'] - last_ev['_t'])}s after brute-force burst from the same source and account.",
                        confidence=0.98,
                        source_events=b + [ok],
                        extra_fp="post_brute_compromise",
                        custom_rule_name="Successful login after brute force",
                    )
                    break

    # R02: Password spraying (one IP -> many distinct accounts)
    r02 = rules["R02_PASSWORD_SPRAYING"]
    by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in fails:
        if e["SourceIP"] != "-":
            by_ip[e["SourceIP"]].append(e)

    for ip, grp in by_ip.items():
        bursts = sliding_window_bursts(
            grp, int(r02["window_sec"]), int(r02["threshold"]), key_fn=lambda x: x["Account"]
        )
        for b in bursts:
            accts = sorted({x["Account"] for x in b if x["Account"] != "-"})
            if len(accts) < int(r02["threshold"]):
                continue
            emit(
                "R02_PASSWORD_SPRAYING",
                r02["severity"],
                "T1110.003",
                b[-1],
                f"{ip} failed against {len(accts)} distinct accounts ({', '.join(accts[:5])}) in {r02['window_sec'] // 60}m",
                f"Source IP {ip} attempted authentication against {len(accts)} unique accounts within {r02['window_sec']}s (threshold: {r02['threshold']}).",
                confidence=0.9,
                source_events=b,
            )

    # R03: Distributed brute-force (many distinct IPs -> same account)
    r03 = rules["R03_DISTRIBUTED_BRUTE_FORCE"]
    by_acct: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in fails:
        if e["Account"] != "-" and e["SourceIP"] != "-":
            by_acct[e["Account"]].append(e)

    for acct, grp in by_acct.items():
        bursts = sliding_window_bursts(
            grp, int(r03["window_sec"]), int(r03["threshold"]), key_fn=lambda x: x["SourceIP"]
        )
        for b in bursts:
            ips = sorted({x["SourceIP"] for x in b if x["SourceIP"] != "-"})
            if len(ips) < int(r03["threshold"]):
                continue
            emit(
                "R03_DISTRIBUTED_BRUTE_FORCE",
                r03["severity"],
                "T1110.004",
                b[-1],
                f"Account '{acct}' targeted from {len(ips)} distinct IPs ({', '.join(ips[:4])})",
                f"{len(ips)} distinct source IPs failed login for '{acct}' within {r03['window_sec']}s, indicating distributed brute force or credential stuffing.",
                confidence=0.88,
                source_events=b,
            )

    # R09: Port scanning (Sysmon ID 3 or network events across distinct destination ports)
    r09 = rules["R09_PORT_SCANNING"]
    net_by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in norm_events:
        if e["EventID"] == 3 and e.get("DestPort", 0) > 0 and e["SourceIP"] != "-":
            net_by_ip[e["SourceIP"]].append(e)
    for ip, grp in net_by_ip.items():
        bursts = sliding_window_bursts(
            grp, int(r09["window_sec"]), int(r09["threshold"]), key_fn=lambda x: x["DestPort"]
        )
        for b in bursts:
            ports = sorted({x["DestPort"] for x in b})
            emit(
                "R09_PORT_SCANNING",
                r09["severity"],
                "T1046",
                b[-1],
                f"Port scan from {ip}: {len(ports)} distinct ports probed in {r09['window_sec']}s",
                f"Observed {len(b)} network events from {ip} hitting {len(ports)} unique destination ports (sample: {ports[:8]}).",
                confidence=0.87,
                source_events=b,
            )

    # R12: Lateral movement (same IP or account logging into >= N distinct hosts over network/RDP)
    r12 = rules["R12_LATERAL_MOVEMENT"]
    lat_by_actor: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in successes:
        if e["LogonType"] in (3, 10) and e["Host"] != "-" and not _is_system_or_service_account(e["Account"]):
            actor = e["SourceIP"] if e["SourceIP"] != "-" else e["Account"]
            if actor != "-":
                lat_by_actor[actor].append(e)
    for actor, grp in lat_by_actor.items():
        bursts = sliding_window_bursts(
            grp, int(r12["window_sec"]), int(r12["threshold"]), key_fn=lambda x: x["Host"]
        )
        for b in bursts:
            hosts = sorted({x["Host"] for x in b})
            if len(hosts) < int(r12["threshold"]):
                continue
            emit(
                "R12_LATERAL_MOVEMENT",
                r12["severity"],
                "T1021",
                b[-1],
                f"Lateral movement indicator: {actor} logged into {len(hosts)} hosts ({', '.join(hosts[:4])})",
                f"Actor {actor} completed remote logons (LogonType 3/10) across {len(hosts)} distinct hosts within {r12['window_sec']}s.",
                confidence=0.84,
                source_events=b,
            )

    # R08: Persistence correlation chain (4720 + 4732/4728/4697/4698/7045 on same host within 600s)
    r08 = rules["R08_PERSISTENCE_INDICATOR"]
    created_users = [e for e in norm_events if e["EventID"] == 4720]
    follow_pers = [e for e in norm_events if e["EventID"] in (4732, 4728, 4697, 4698, 7045)]
    for cu in created_users:
        matches = [
            f
            for f in follow_pers
            if f["Host"] == cu["Host"] and 0 <= (f["_t"] - cu["_t"]) <= int(r08["window_sec"])
        ]
        if matches:
            emit(
                "R08_PERSISTENCE_INDICATOR",
                "HIGH",
                "T1547",
                matches[-1],
                f"Persistence chain on {cu['Host']}: account '{cu['Account']}' created followed by {len(matches)} privilege/persistence event(s)",
                f"Correlated Event 4720 ('{cu['Account']}') with subsequent Event(s) {[m['EventID'] for m in matches]} on host {cu['Host']} within {r08['window_sec']}s.",
                confidence=0.91,
                source_events=[cu] + matches,
            )

    # Per-event rules (R04, R05, R06, R07, R10, R11, R13, R14)
    for e in norm_events:
        eid = e["EventID"]
        cmd = (e.get("CommandLine") or "").lower()
        proc = (e.get("ProcessName") or "").lower()
        parent = (e.get("ParentProcess") or "").lower()

        if eid == 1102:
            emit(
                "R11_AUDIT_LOG_CLEARED",
                "CRITICAL",
                "T1070.001",
                e,
                f"Windows Security audit log cleared on {e['Host']} by '{e['Account']}'",
                "Event ID 1102 indicates the Security event log was explicitly cleared, a classic anti-forensics technique.",
                confidence=0.99,
            )
        elif eid == 4719:
            # Windows emits 4719 on every boot/GPO refresh under SYSTEM/machine accounts; only alert on non-system actors
            if not _is_system_or_service_account(e["Account"]):
                emit(
                    "R11_AUDIT_LOG_CLEARED",
                    "HIGH",
                    "T1070.001",
                    e,
                    f"System audit policy modified on {e['Host']} by '{e['Account']}'",
                    "Event ID 4719 indicates audit logging settings were changed by a non-system account.",
                    confidence=0.88,
                    extra_fp="audit_policy_4719",
                )
        elif eid == 4720:
            if not _is_system_or_service_account(e["Account"]):
                emit(
                    "R05_PRIVILEGE_ESCALATION",
                    rules["R05_PRIVILEGE_ESCALATION"]["severity"],
                    "T1136.001",
                    e,
                    f"New user account '{e['Account']}' created on {e['Host']}",
                    "Event ID 4720 records local user account creation; verify authorized IT provisioning.",
                    confidence=0.82,
                    extra_fp="new_user_4720",
                    custom_rule_name="New user created",
                )
        elif eid in (4732, 4728):
            is_priv, grp_label = _is_privileged_group_event(e)
            if is_priv and not _is_system_or_service_account(e["Account"]):
                emit(
                    "R05_PRIVILEGE_ESCALATION",
                    rules["R05_PRIVILEGE_ESCALATION"]["severity"],
                    "T1098",
                    e,
                    f"'{e['Account']}' added to {grp_label} on {e['Host']}",
                    f"Event ID {eid} added '{e['Account']}' to privileged group '{grp_label}'.",
                    confidence=0.9 if e.get("TargetGroup") or e.get("TargetSid") else 0.78,
                    extra_fp=f"priv_grp_{eid}",
                    custom_rule_name="User added to privileged group",
                )
        elif eid in (4698, 4702):
            task_name = (e.get("TaskName") or "").lower()
            suspicious_task = any(tok in cmd or tok in task_name for tok in SUSPICIOUS_PATH_TOKENS)
            is_builtin_ms_task = task_name.startswith("\\microsoft\\windows\\")
            # Ignore routine Windows OS scheduled task maintenance unless suspicious payload/path is present
            if suspicious_task or (not is_builtin_ms_task and cmd):
                sev = "HIGH" if suspicious_task else rules["R07_SUSPICIOUS_SCHEDULED_TASK"]["severity"]
                emit(
                    "R07_SUSPICIOUS_SCHEDULED_TASK",
                    sev,
                    "T1053.005",
                    e,
                    f"Scheduled task '{e.get('TaskName') or e['Account']}' {'created' if eid == 4698 else 'updated'} on {e['Host']}",
                    f"Event ID {eid} detected scheduled task activity{' with suspicious script/path indicators' if suspicious_task else ''}.",
                    confidence=0.88 if suspicious_task else 0.72,
                )
        elif eid in (4697, 7045):
            svc = e.get("ServiceName") or e["Account"]
            svc_lower = svc.lower()
            suspicious_svc = any(tok in cmd or tok in proc or tok in svc_lower for tok in SUSPICIOUS_PATH_TOKENS)
            # Only raise alert for service installs with suspicious binaries/interpreters (reduces Windows Update/driver noise)
            if suspicious_svc:
                emit(
                    "R10_SUSPICIOUS_SERVICE",
                    "HIGH",
                    "T1543.003",
                    e,
                    f"Suspicious service '{svc}' installed on {e['Host']}",
                    f"Event ID {eid} recorded new service installation referencing suspicious path/interpreter: {(e.get('CommandLine') or e.get('ProcessName') or svc)[:140]}",
                    confidence=0.9,
                )
        elif eid == 4740:
            emit(
                "R14_UNUSUAL_LOGIN",
                "MEDIUM",
                "T1110",
                e,
                f"Account '{e['Account']}' was locked out on {e['Host']}",
                "Event ID 4740 indicates repeated failed password attempts triggered account lockout.",
                confidence=0.85,
                extra_fp="lockout_4740",
                custom_rule_name="Account lockout",
            )
        elif eid == 4624:
            if (
                e["LogonType"] == 10
                and not is_private_or_local_ip(e["SourceIP"])
                and not _is_system_or_service_account(e["Account"])
                and e["event_hash"] not in compromised_login_hashes
            ):
                emit(
                    "R04_SUSPICIOUS_RDP",
                    "MEDIUM",
                    "T1021.001",
                    e,
                    f"External RDP login for '{e['Account']}' from {e['SourceIP']} on {e['Host']}",
                    "LogonType 10 (RemoteInteractive/RDP) originated from a public/non-private IP address.",
                    confidence=0.82,
                )
            hour = dt.datetime.fromtimestamp(e["_t"]).hour
            # Only flag off-hours remote/interactive logons from a real IP (ignore local console/unlock and Windows system accounts)
            if (
                hour < 5
                and e["LogonType"] in (3, 10)
                and e["SourceIP"] != "-"
                and not _is_system_or_service_account(e["Account"])
                and e["event_hash"] not in compromised_login_hashes
            ):
                oh_key = (e["time"][:10], e["Account"], e["SourceIP"])
                if oh_key not in seen_off_hours:
                    seen_off_hours.add(oh_key)
                    ext = not is_private_or_local_ip(e["SourceIP"])
                    emit(
                        "R14_UNUSUAL_LOGIN",
                        "MEDIUM" if ext else "LOW",
                        "T1078",
                        e,
                        f"Off-hours remote login for '{e['Account']}' at {e['time'][11:16]} from {e['SourceIP']}",
                        f"Remote logon (LogonType {e['LogonType']}) occurred during off-hours (00:00-04:59){' from external IP' if ext else ''}.",
                        confidence=0.72 if ext else 0.6,
                        extra_fp=f"off_hours_{e['time'][:10]}_{e['Account']}_{e['SourceIP']}",
                        custom_rule_name="Off-hours login",
                    )
        elif eid == 4104:
            # Event 4104 (PowerShell ScriptBlock): ignore benign Windows/VSCode/PSReadLine scripts; require high-confidence cradle/obfuscation
            benign_ps_path = any(p in cmd or p in proc for p in ("\\windows\\system32\\", "\\program files\\", "psreadline", "vscode"))
            high_conf_ps = (
                ("frombase64string" in cmd or "encodedcommand" in cmd)
                and ("iex" in cmd or "invoke-expression" in cmd or "downloadstring" in cmd or "webclient" in cmd)
            ) or ("downloadstring" in cmd and "net.webclient" in cmd)
            if high_conf_ps and not benign_ps_path:
                emit(
                    "R06_SUSPICIOUS_POWERSHELL",
                    "HIGH",
                    "T1059.001",
                    e,
                    f"Suspicious PowerShell script block on {e['Host']} by '{e['Account']}'",
                    f"PowerShell ScriptBlock contained high-confidence obfuscation/download cradle: {e.get('CommandLine', '')[:160]}",
                    confidence=0.9,
                )
        elif eid == 1:
            # R06: Suspicious PowerShell process creation
            if ("powershell" in proc or "pwsh" in proc) and any(ind in cmd for ind in POWERSHELL_INDICATORS):
                emit(
                    "R06_SUSPICIOUS_POWERSHELL",
                    "HIGH",
                    "T1059.001",
                    e,
                    f"Suspicious PowerShell command on {e['Host']} by '{e['Account']}'",
                    f"PowerShell executed with obfuscation/download/bypass arguments: {e.get('CommandLine', '')[:160]}",
                    confidence=0.93,
                )
            else:
                # R13: LOLBins or suspicious parent->child
                lolbin_hit = any(lb in proc and any(flag in cmd for flag in flags) for lb, flags in LOLBIN_RULES)
                parent_hit = any(p in parent for p in SUSPICIOUS_PARENT_PROCS) and any(c in proc for c in SUSPICIOUS_CHILD_PROCS)
                if lolbin_hit or parent_hit:
                    emit(
                        "R13_SUSPICIOUS_PROCESS",
                        "HIGH",
                        "T1218",
                        e,
                        f"Suspicious process execution ({os.path.basename(e.get('ProcessName') or 'unknown')}) on {e['Host']}",
                        f"{'Suspicious Office/Web parent process spawned shell/recon binary' if parent_hit else 'LOLBin proxy execution pattern detected'}: {e.get('CommandLine', '')[:160]}",
                        confidence=0.89,
                    )
        elif eid == 11:
            tf = (e.get("TargetFilename") or "").lower()
            if any(p in tf for p in ("\\start menu\\programs\\startup", "\\currentversion\\run", "\\tasks\\")):
                emit(
                    "R08_PERSISTENCE_INDICATOR",
                    "HIGH",
                    "T1547",
                    e,
                    f"Autostart persistence file written on {e['Host']}: {e.get('TargetFilename')}",
                    "Sysmon Event 11 detected file creation in a Windows startup/persistence location.",
                    confidence=0.88,
                    extra_fp="sysmon_file_persist",
                )

    alerts.sort(key=lambda a: a["_t"])

    if write_outputs:
        out_dir = settings.base_dir / "output"
        out_dir.mkdir(parents=True, exist_ok=True)
        serializable = [{k: v for k, v in a.items() if k != "_t"} for a in alerts]
        with open(out_dir / "alerts.json", "w", encoding="utf-8") as f:
            json.dump(serializable, f, indent=2)
        fieldnames = [
            "time",
            "severity",
            "rule",
            "mitre",
            "source_ip",
            "account",
            "host",
            "message",
        ]
        with open(out_dir / "alerts.csv", "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(serializable)

    return alerts
