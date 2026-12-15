"""Accurate MITRE ATT&CK Enterprise mappings and mitigation guidance."""

from __future__ import annotations

from typing import Any, Dict, List

TACTIC_ORDER: List[str] = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Impact",
]

TECHNIQUES: Dict[str, Dict[str, Any]] = {
    "T1110.001": {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "description": "Adversaries repeatedly guess passwords against a single account to gain unauthorized access.",
        "mitigation": "Enforce account lockout policies, MFA, rate-limiting on authentication endpoints, and block offending source IPs.",
    },
    "T1110.003": {
        "id": "T1110.003",
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "description": "Adversaries test a single or few common passwords across many different accounts to evade per-account lockouts.",
        "mitigation": "Enable MFA, monitor cross-account logon failures by source IP, ban weak/breached passwords, and deploy smart lockout.",
    },
    "T1110.004": {
        "id": "T1110.004",
        "name": "Brute Force: Credential Stuffing",
        "tactic": "Credential Access",
        "description": "Adversaries use breached credentials or distributed botnets from multiple source IPs to attack target accounts.",
        "mitigation": "Enforce MFA, correlate authentication failures across multiple source IPs, and require conditional access checks.",
    },
    "T1110": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Repeated authentication failures leading to account lockouts or authentication abuse.",
        "mitigation": "Monitor Event ID 4740 lockouts, verify source hosts, and require MFA for external authentication.",
    },
    "T1078": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "description": "Adversaries obtain and abuse credentials of existing accounts, including post-brute-force or anomalous logons.",
        "mitigation": "Audit privileged account logins, enforce MFA, rotate compromised credentials immediately, and restrict logon hours/locations.",
    },
    "T1021.001": {
        "id": "T1021.001",
        "name": "Remote Services: Remote Desktop Protocol",
        "tactic": "Lateral Movement",
        "description": "Adversaries use RDP (LogonType 10) from external or anomalous hosts to access systems interactively.",
        "mitigation": "Restrict RDP behind VPN/Jump Host, enable Network Level Authentication (NLA), and enforce MFA on RDP.",
    },
    "T1021": {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": "Adversaries authenticate across multiple internal systems using valid credentials over network services.",
        "mitigation": "Segment internal networks, restrict lateral administrative access (SMB/WinRM/RDP), and use tiered administration.",
    },
    "T1136.001": {
        "id": "T1136.001",
        "name": "Create Account: Local Account",
        "tactic": "Persistence",
        "description": "Adversaries create local accounts (Event ID 4720) to maintain persistent access to a compromised host.",
        "mitigation": "Restrict local user creation privileges, alert on unauthorized 4720 events, and audit local SAM accounts regularly.",
    },
    "T1098": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Privilege Escalation",
        "description": "Adversaries add accounts to privileged security groups (Event IDs 4732/4728) to elevate permissions.",
        "mitigation": "Monitor changes to Administrators, Domain Admins, and Remote Desktop Users groups; enforce Privileged Identity Management.",
    },
    "T1059.001": {
        "id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "description": "Adversaries abuse PowerShell with encoded commands, hidden windows, download cradles, or execution policy bypass.",
        "mitigation": "Enable PowerShell Script Block Logging & Constrained Language Mode, block unsigned scripts, and monitor encoded invocations.",
    },
    "T1053.005": {
        "id": "T1053.005",
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence",
        "description": "Adversaries create or modify Windows Scheduled Tasks (Event IDs 4698/4702) for persistence or privileged execution.",
        "mitigation": "Restrict task creation permissions, monitor Event IDs 4698/4702, and audit task actions pointing to user-writable paths.",
    },
    "T1543.003": {
        "id": "T1543.003",
        "name": "Create or Modify System Process: Windows Service",
        "tactic": "Persistence",
        "description": "Adversaries install new Windows services (Event IDs 4697/7045) to persist or execute payloads as SYSTEM.",
        "mitigation": "Monitor service installation events, restrict Service Control Manager permissions, and enforce binary path signing.",
    },
    "T1547": {
        "id": "T1547",
        "name": "Boot or Logon Autostart Execution",
        "tactic": "Persistence",
        "description": "Adversaries configure persistence mechanisms such as startup scripts, services, or scheduled tasks paired with account changes.",
        "mitigation": "Audit autostart locations, scheduled tasks, and services; deploy endpoint application control.",
    },
    "T1046": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries probe multiple ports across target hosts to enumerate listening services.",
        "mitigation": "Use host-based firewalls, micro-segmentation, and monitor rapid outbound/inbound connection attempts across distinct ports.",
    },
    "T1070.001": {
        "id": "T1070.001",
        "name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "description": "Adversaries clear Windows Security event logs (Event ID 1102) or weaken audit policies (4719) to hide tracks.",
        "mitigation": "Forward logs immediately to a central SIEM, restrict SeSecurityPrivilege, and alert immediately on Event ID 1102/4719.",
    },
    "T1218": {
        "id": "T1218",
        "name": "System Binary Proxy Execution",
        "tactic": "Defense Evasion",
        "description": "Adversaries abuse trusted signed Windows binaries (LOLBins like certutil, mshta, rundll32, regsvr32) to proxy execution.",
        "mitigation": "Monitor Sysmon Process Creation (ID 1) for suspicious LOLBin arguments and apply Attack Surface Reduction rules.",
    },
}


def get_technique(technique_id: str) -> Dict[str, Any]:
    """Return metadata for a MITRE ATT&CK technique ID."""
    if technique_id in TECHNIQUES:
        return TECHNIQUES[technique_id]
    base = technique_id.split(".")[0]
    if base in TECHNIQUES:
        return TECHNIQUES[base]
    return {
        "id": technique_id,
        "name": technique_id,
        "tactic": "Unknown",
        "description": "MITRE ATT&CK technique mapped from detection telemetry.",
        "mitigation": "Investigate related events and restrict unnecessary privileges.",
    }


def build_mitre_matrix(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate detected alerts into a visual MITRE ATT&CK tactic/technique coverage matrix."""
    counts: Dict[str, int] = {}
    sev_by_tech: Dict[str, Dict[str, int]] = {}
    alerts_by_tech: Dict[str, List[int]] = {}

    for al in alerts:
        if al.get("false_positive"):
            continue
        tid = al.get("mitre_technique") or al.get("mitre") or ""
        if not tid:
            continue
        counts[tid] = counts.get(tid, 0) + 1
        sev_map = sev_by_tech.setdefault(tid, {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0})
        sev = al.get("severity", "LOW")
        if sev in sev_map:
            sev_map[sev] += 1
        if "id" in al:
            alerts_by_tech.setdefault(tid, []).append(int(al["id"]))

    tactics: List[Dict[str, Any]] = []
    detected_techniques = 0
    for tactic in TACTIC_ORDER:
        tech_list: List[Dict[str, Any]] = []
        for tid, meta in TECHNIQUES.items():
            if meta["tactic"] != tactic:
                continue
            hit_count = counts.get(tid, 0)
            if hit_count > 0:
                detected_techniques += 1
            tech_list.append(
                {
                    **meta,
                    "count": hit_count,
                    "detected": hit_count > 0,
                    "severities": sev_by_tech.get(tid, {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}),
                    "alert_ids": alerts_by_tech.get(tid, []),
                }
            )
        tactics.append(
            {
                "tactic": tactic,
                "detected_count": sum(1 for t in tech_list if t["detected"]),
                "total_hits": sum(t["count"] for t in tech_list),
                "techniques": tech_list,
            }
        )

    return {
        "tactics": tactics,
        "total_techniques": len(TECHNIQUES),
        "detected_techniques": detected_techniques,
        "coverage_percent": round(detected_techniques / max(1, len(TECHNIQUES)) * 100, 1),
    }
