"""Windows Security, System, PowerShell, and Sysmon event log collector."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

from soc.normalizer import parse_windows_xml

SECURITY_IDS = [4624, 4625, 4740, 4720, 4732, 4728, 1102, 4697, 4698, 4702, 4719]
SYSTEM_IDS = [7045]
POWERSHELL_CHANNEL = "Microsoft-Windows-PowerShell/Operational"
POWERSHELL_IDS = [4104]
SYSMON_IDS = [1, 3, 5, 11, 22]
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def check_sysmon_status() -> Dict[str, Any]:
    """Detect whether Sysmon operational log exists and is readable."""
    try:
        res = subprocess.run(
            ["wevtutil", "gl", SYSMON_CHANNEL],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            denied = "denied" in err.lower() or "privilege" in err.lower()
            return {
                "installed": not ("not found" in err.lower() or "could not be found" in err.lower()),
                "accessible": False,
                "reason": "Access denied (run as Administrator)" if denied else (err or "Sysmon log unavailable"),
            }
        enabled = "enabled: true" in (res.stdout or "").lower()
        return {
            "installed": True,
            "accessible": True,
            "enabled": enabled,
            "reason": "Sysmon operational log ready" if enabled else "Sysmon installed but disabled",
        }
    except FileNotFoundError:
        return {"installed": False, "accessible": False, "reason": "wevtutil not available (non-Windows host)"}
    except Exception as exc:
        return {"installed": False, "accessible": False, "reason": str(exc)}


def _query_channel(channel: str, event_ids: List[int], limit: int, since_hours: int = 168) -> List[Dict[str, Any]]:
    id_expr = " or ".join(f"EventID={i}" for i in event_ids)
    queries = []
    if since_hours and since_hours > 0:
        ms = min(int(since_hours) * 3600 * 1000, 2_000_000_000)
        queries.append(f"*[System[({id_expr}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]")
    queries.append(f"*[System[({id_expr})]]")

    out = None
    for q in queries:
        out = subprocess.run(
            ["wevtutil", "qe", channel, f"/q:{q}", f"/c:{limit}", "/rd:true", "/f:xml"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
        )
        if out.returncode == 0:
            break
        err = (out.stderr or out.stdout or "").strip()
        if "denied" in err.lower() or "unauthorized" in err.lower():
            raise PermissionError(f"Access denied reading '{channel}' log (run PowerShell as Administrator): {err}")
    if out is None or out.returncode != 0:
        err = ((out.stderr or out.stdout) if out else "").strip()
        raise RuntimeError(f"Failed reading '{channel}': {err}")
    if not out.stdout or not out.stdout.strip():
        return []
    return parse_windows_xml(out.stdout, source_type="live")


def collect_with_details(
    path: Optional[str] = "data/events.jsonl",
    limit: int = 300,
    include_sysmon: bool = True,
    since_hours: int = 168,
) -> Dict[str, Any]:
    """Collect recent live Windows Security, System, PowerShell, and Sysmon events with channel diagnostics.

    Resilient to standard (non-Administrator) sessions: if Security requires elevation,
    System (7045) and PowerShell Operational logs are still attempted and warnings are returned.
    """
    events: List[Dict[str, Any]] = []
    channels_ok: List[str] = []
    warnings: List[str] = []
    security_denied = False

    # 1. Security channel (requires Admin or Event Log Readers group on Windows)
    try:
        sec_ev = _query_channel("Security", SECURITY_IDS, limit, since_hours=since_hours)
        events.extend(sec_ev)
        channels_ok.append(f"Security ({len(sec_ev)})")
    except FileNotFoundError as exc:
        raise RuntimeError("Live Windows logs require Windows 'wevtutil'. Use demo data or upload a log file.") from exc
    except PermissionError:
        security_denied = True
        warnings.append("Security log requires Administrator (start PowerShell as Administrator or add your user to 'Event Log Readers').")
    except Exception as exc:
        warnings.append(f"Security channel skipped: {exc}")

    # 2. System channel (Event 7045 - often readable without Admin)
    try:
        sys_ev = _query_channel("System", SYSTEM_IDS, min(limit, 200), since_hours=since_hours)
        events.extend(sys_ev)
        channels_ok.append(f"System ({len(sys_ev)})")
    except PermissionError:
        warnings.append("System log access denied.")
    except Exception as exc:
        warnings.append(f"System channel skipped: {exc}")

    # 3. PowerShell Operational channel (Event 4104 - often readable without Admin)
    try:
        ps_ev = _query_channel(POWERSHELL_CHANNEL, POWERSHELL_IDS, min(limit, 150), since_hours=since_hours)
        events.extend(ps_ev)
        channels_ok.append(f"PowerShell ({len(ps_ev)})")
    except Exception:
        pass

    # 4. Optional Sysmon channel
    if include_sysmon:
        sysmon = check_sysmon_status()
        if sysmon.get("installed") and sysmon.get("accessible"):
            try:
                sm_ev = _query_channel(SYSMON_CHANNEL, SYSMON_IDS, min(limit, 300), since_hours=since_hours)
                events.extend(sm_ev)
                channels_ok.append(f"Sysmon ({len(sm_ev)})")
            except Exception as exc:
                warnings.append(f"Sysmon skipped: {exc}")
        elif sysmon.get("installed") and not sysmon.get("accessible"):
            warnings.append(f"Sysmon: {sysmon.get('reason')}")

    if not channels_ok or (security_denied and not events):
        if security_denied:
            raise PermissionError(
                "Access denied reading Windows Security Event Log. Close the app and start PowerShell with 'Run as administrator' "
                "(or export logs via: wevtutil qe Security /f:xml > security.xml and upload)."
            )
        raise RuntimeError("; ".join(warnings) or "No Windows Event Log channels could be read.")

    events.sort(key=lambda e: e["ts_epoch"])
    if path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8") as f:
            for ev in events:
                clean = {k: v for k, v in ev.items() if k != "_t"}
                f.write(json.dumps(clean) + "\n")

    return {
        "events": events,
        "channels_ok": channels_ok,
        "warnings": warnings,
        "security_denied": security_denied,
    }


def collect(
    path: Optional[str] = "data/events.jsonl",
    limit: int = 300,
    include_sysmon: bool = True,
    since_hours: int = 168,
) -> List[Dict[str, Any]]:
    """Backward-compatible wrapper returning normalized live Windows events list."""
    res = collect_with_details(path=path, limit=limit, include_sysmon=include_sysmon, since_hours=since_hours)
    return res["events"]
