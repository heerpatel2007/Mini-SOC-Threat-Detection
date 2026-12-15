"""Unified log parser and event normalizer for Mini-SOC.

Supports Windows Event Viewer XML (EventData & UserData), JSON, JSON Lines,
CSV, and Linux auth.log / syslog, producing a consistent normalized event dict.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterable, List, Optional, Tuple

WIN_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

EVENT_NAMES: Dict[int, str] = {
    4624: "Successful logon",
    4625: "Failed logon",
    4697: "Service installed",
    4698: "Scheduled task created",
    4702: "Scheduled task updated",
    4719: "Audit policy changed",
    4720: "User account created",
    4728: "Added to global security group",
    4732: "Added to local security group",
    4740: "Account locked out",
    1102: "Security audit log cleared",
    7045: "New service installed",
    4104: "PowerShell script block",
    # Sysmon Event IDs
    1: "Sysmon: Process creation",
    3: "Sysmon: Network connection",
    5: "Sysmon: Process terminated",
    11: "Sysmon: File created",
    22: "Sysmon: DNS query",
}

_SYSLOG_RE = re.compile(
    r"^(\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.*)$"
)
_SSH_AUTH_RE = re.compile(
    r"(Failed|Accepted)\s+(?:password|publickey)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)"
)
_SUDO_RE = re.compile(r"^\s*(\S+)\s*:.*COMMAND=(.+)$")
_FRAC_RE = re.compile(r"\.(\d+)")


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _pick(mapping: Dict[str, Any], *names: str) -> Any:
    normed = {_norm_key(str(k)): v for k, v in mapping.items()}
    for name in names:
        val = normed.get(_norm_key(name))
        if val is not None and str(val).strip() != "":
            return val
    return ""


def parse_timestamp(raw_ts: Any) -> Tuple[str, float]:
    """Parse timestamps (Windows SystemTime, ISO-8601, syslog, epoch) into (naive-local/UTC ISO, epoch)."""
    if raw_ts is None or raw_ts == "":
        raise ValueError("Missing timestamp")
    if isinstance(raw_ts, (int, float)):
        t = float(raw_ts)
        iso = dt.datetime.fromtimestamp(t).replace(microsecond=0).isoformat()
        return iso, t

    s = str(raw_ts).strip()
    if s.isdigit():
        t = float(s)
        iso = dt.datetime.fromtimestamp(t).replace(microsecond=0).isoformat()
        return iso, t

    # Normalize Windows 7-digit fractional seconds (.123456700Z -> .123456Z)
    s_clean = _FRAC_RE.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), s)
    if s_clean.endswith("Z"):
        s_clean = s_clean[:-1] + "+00:00"

    try:
        parsed = dt.datetime.fromisoformat(s_clean)
        if parsed.tzinfo is not None:
            parsed_local = parsed.astimezone().replace(tzinfo=None)
            return parsed_local.replace(microsecond=0).isoformat(), parsed.timestamp()
        return parsed.replace(microsecond=0).isoformat(), parsed.timestamp()
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%b %d %H:%M:%S %Y",
        "%b %d %Y %H:%M:%S",
    ):
        try:
            parsed = dt.datetime.strptime(s, fmt)
            return parsed.replace(microsecond=0).isoformat(), parsed.timestamp()
        except ValueError:
            continue

    raise ValueError(f"Unrecognized timestamp format: {s!r}")


def normalize_ip(raw_ip: Any) -> str:
    ip = str(raw_ip or "").strip()
    if ip in ("", "-", "::1", "127.0.0.1", "0.0.0.0", "LOCAL", "N/A", "null", "None"):
        return "-"
    return ip


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        s = str(val).strip()
        if not s or s == "-":
            return default
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(float(s))
    except (ValueError, TypeError):
        return default


def _extract_last(text: str, pattern: str) -> str:
    if not text:
        return ""
    matches = re.findall(pattern, text)
    return matches[-1].strip() if matches else ""


def compute_event_hash(ev: Dict[str, Any]) -> str:
    """Create a deterministic SHA-256 fingerprint for deduplication in SQLite."""
    parts = [
        str(ev.get("ts_epoch", ev.get("time", ""))),
        str(ev.get("EventRecordID", "")),
        str(ev.get("EventID", 0)),
        str(ev.get("Channel", "")),
        str(ev.get("Host", "")),
        str(ev.get("Account", "")),
        str(ev.get("SourceIP", "")),
        str(ev.get("DestIP", "")),
        str(ev.get("DestPort", 0)),
        str(ev.get("LogonType", 0)),
        str(ev.get("ProcessName", "")),
        str(ev.get("CommandLine", "")),
        str(ev.get("ServiceName", "")),
        str(ev.get("TaskName", "")),
        str(ev.get("TargetGroup", "")),
        str(ev.get("DnsQuery", "")),
        str(ev.get("TargetFilename", "")),
        "1" if ev.get("is_simulated") else "0",
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def normalize_event(raw: Dict[str, Any], *, source_type: str = "upload", is_simulated: bool = False) -> Optional[Dict[str, Any]]:
    """Normalize any parsed event dictionary into the canonical Mini-SOC event schema."""
    if not isinstance(raw, dict):
        return None

    ts_raw = _pick(raw, "time", "TimeCreated", "SystemTime", "datetime", "DateAndTime", "timestamp", "UtcTime")
    event_id = _safe_int(_pick(raw, "EventID", "Id", "event_id"), 0)
    if not ts_raw or not event_id:
        return None

    try:
        time_iso, ts_epoch = parse_timestamp(ts_raw)
    except ValueError:
        return None

    msg = str(_pick(raw, "Message", "Details", "Summary") or "")
    channel = str(_pick(raw, "Channel", "LogName", "source") or ("Sysmon" if event_id in (1, 3, 5, 11, 22) else "Security"))

    acct = (
        str(_pick(raw, "Account", "TargetUserName", "User", "Username", "SubjectUserName", "AccountName") or "")
        or _extract_last(msg, r"Account Name:\s+(\S+)")
        or "-"
    )
    source_ip = normalize_ip(
        _pick(raw, "SourceIP", "IpAddress", "SourceNetworkAddress", "SrcIP", "ClientIP", "ip")
        or _extract_last(msg, r"Source Network Address:\s+(\S+)")
    )
    dest_ip = normalize_ip(_pick(raw, "DestIP", "DestinationIp", "DstIP"))
    dest_port = _safe_int(_pick(raw, "DestPort", "DestinationPort", "DstPort"), 0)
    logon_type = _safe_int(_pick(raw, "LogonType"), 0)
    host = str(_pick(raw, "Host", "Computer", "MachineName", "WorkstationName") or "-")

    process_name = str(_pick(raw, "ProcessName", "NewProcessName", "Image", "ImagePath", "CallerProcessName") or "")
    command_line = str(_pick(raw, "CommandLine", "ProcessCommandLine", "ScriptBlockText", "ImagePath") or "")
    parent_process = str(_pick(raw, "ParentProcess", "ParentImage", "ParentProcessName") or "")
    service_name = str(_pick(raw, "ServiceName") or "")
    task_name = str(_pick(raw, "TaskName") or "")
    target_group = str(_pick(raw, "TargetGroup", "GroupName") or "")
    target_sid = str(_pick(raw, "TargetSid") or "")
    # For 4732/4728 Windows XML, TargetUserName is sometimes the group name and MemberName/MemberSid is the added user
    raw_member_name = str(_pick(raw, "MemberName") or "").strip()
    raw_member_sid = str(_pick(raw, "MemberSid") or "").strip()
    member_name = raw_member_sid if raw_member_name in ("", "-") else raw_member_name
    if event_id in (4732, 4728) and member_name and not target_group:
        orig_target = str(_pick(raw, "TargetUserName") or "")
        if orig_target and orig_target != member_name:
            target_group = orig_target
            acct = member_name.split(",")[0].replace("CN=", "").strip() if "CN=" in member_name else member_name

    status = str(_pick(raw, "Status") or "")
    sub_status = str(_pick(raw, "SubStatus") or "")
    dns_query = str(_pick(raw, "DnsQuery", "QueryName") or "")
    target_filename = str(_pick(raw, "TargetFilename") or "")

    sim_flag = bool(is_simulated or raw.get("is_simulated"))
    normalized: Dict[str, Any] = {
        "time": time_iso,
        "_t": ts_epoch,
        "ts_epoch": ts_epoch,
        "EventID": event_id,
        "Channel": channel,
        "Account": acct.strip() or "-",
        "SourceIP": source_ip,
        "DestIP": dest_ip,
        "DestPort": dest_port,
        "LogonType": logon_type,
        "Host": host.strip() or "-",
        "ProcessName": process_name.strip(),
        "CommandLine": command_line.strip(),
        "ParentProcess": parent_process.strip(),
        "ServiceName": service_name.strip(),
        "TaskName": task_name.strip(),
        "TargetGroup": target_group.strip(),
        "TargetSid": target_sid.strip(),
        "Status": status.strip(),
        "SubStatus": sub_status.strip(),
        "DnsQuery": dns_query.strip(),
        "TargetFilename": target_filename.strip(),
        "Message": msg.strip(),
        "EventRecordID": str(_pick(raw, "EventRecordID") or ""),
        "source_type": source_type,
        "is_simulated": sim_flag,
    }
    normalized["event_hash"] = compute_event_hash(normalized)
    return normalized


def _strip_xml_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def parse_windows_xml(text: str, *, source_type: str = "upload", is_simulated: bool = False) -> List[Dict[str, Any]]:
    """Parse Windows Event Viewer XML (<Event> list, handling both EventData and UserData)."""
    # Strip BOM, XML declarations, and illegal XML 1.0 control chars that wevtutil can emit
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", (text or "").lstrip("\ufeff"))
    cleaned = re.sub(r"<\?xml[^>]*\?>", "", cleaned).strip()
    if not cleaned:
        return []
    # Wrap multiple <Event> elements unless already wrapped in <Events>
    if not cleaned.startswith("<Events"):
        wrapped = f"<Events>{cleaned}</Events>"
    else:
        wrapped = cleaned

    root = ET.fromstring(wrapped)
    events: List[Dict[str, Any]] = []
    for ev_node in root.iter():
        if _strip_xml_ns(ev_node.tag) != "Event":
            continue
        raw: Dict[str, Any] = {}
        for child in ev_node:
            cname = _strip_xml_ns(child.tag)
            if cname == "System":
                for sc in child:
                    sname = _strip_xml_ns(sc.tag)
                    if sname == "EventID" and sc.text:
                        raw["EventID"] = sc.text.strip()
                    elif sname == "TimeCreated":
                        raw["TimeCreated"] = sc.attrib.get("SystemTime", "")
                    elif sname == "Computer" and sc.text:
                        raw["Host"] = sc.text.strip()
                    elif sname == "Channel" and sc.text:
                        raw["Channel"] = sc.text.strip()
                    elif sname == "EventRecordID" and sc.text:
                        raw["EventRecordID"] = sc.text.strip()
            elif cname == "EventData":
                for item in child:
                    dname = item.attrib.get("Name")
                    if dname:
                        raw[dname] = (item.text or "").strip()
            elif cname == "UserData":
                for sub in child.iter():
                    tname = _strip_xml_ns(sub.tag)
                    if sub.text and sub.text.strip() and tname not in ("UserData",):
                        raw.setdefault(tname, sub.text.strip())
        norm = normalize_event(raw, source_type=source_type, is_simulated=is_simulated)
        if norm:
            events.append(norm)
    return events


def parse_json_or_jsonl(text: str, *, source_type: str = "upload", is_simulated: bool = False) -> List[Dict[str, Any]]:
    """Parse JSON array, object with events key, or newline-delimited JSON."""
    items: List[Dict[str, Any]] = []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, list):
            items = [x for x in parsed if isinstance(x, dict)]
        elif isinstance(parsed, dict):
            nested = parsed.get("events") or parsed.get("Events")
            if isinstance(nested, list):
                items = [x for x in nested if isinstance(x, dict)]
            else:
                items = [parsed]
    except json.JSONDecodeError:
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            obj = json.loads(s)
            if isinstance(obj, dict):
                items.append(obj)

    out: List[Dict[str, Any]] = []
    for item in items:
        norm = normalize_event(item, source_type=source_type, is_simulated=is_simulated)
        if norm:
            out.append(norm)
    return out


def parse_csv_logs(text: str, *, source_type: str = "upload", is_simulated: bool = False) -> List[Dict[str, Any]]:
    """Parse CSV log exports (including Windows Event Viewer CSV)."""
    reader = csv.DictReader(io.StringIO(text))
    out: List[Dict[str, Any]] = []
    for row in reader:
        norm = normalize_event(dict(row), source_type=source_type, is_simulated=is_simulated)
        if norm:
            out.append(norm)
    return out


def parse_auth_log(text: str, *, source_type: str = "upload", is_simulated: bool = False) -> List[Dict[str, Any]]:
    """Parse Linux /var/log/auth.log SSH and sudo entries into normalized events."""
    year = dt.datetime.now().year
    out: List[Dict[str, Any]] = []
    for line in text.splitlines():
        m = _SYSLOG_RE.match(line)
        if not m:
            continue
        ts_part, host, proc, body = m.groups()
        ssh = _SSH_AUTH_RE.search(body)
        if ssh:
            action, user, ip = ssh.groups()
            eid = 4625 if action == "Failed" else 4624
            norm = normalize_event(
                {
                    "time": f"{ts_part} {year}",
                    "EventID": eid,
                    "Channel": "auth.log",
                    "Account": user,
                    "SourceIP": ip,
                    "LogonType": 10 if "ssh" in proc.lower() else 3,
                    "Host": host,
                    "ProcessName": proc,
                    "Message": body,
                },
                source_type=source_type,
                is_simulated=is_simulated,
            )
            if norm:
                out.append(norm)
            continue

        if "sudo" in proc.lower():
            sm = _SUDO_RE.search(body)
            if sm:
                user, cmd = sm.groups()
                norm = normalize_event(
                    {
                        "time": f"{ts_part} {year}",
                        "EventID": 1,
                        "Channel": "auth.log",
                        "Account": user,
                        "SourceIP": "-",
                        "Host": host,
                        "ProcessName": "sudo",
                        "CommandLine": cmd.strip(),
                        "Message": body,
                    },
                    source_type=source_type,
                    is_simulated=is_simulated,
                )
                if norm:
                    out.append(norm)
    return out


def parse_log_content(
    text: str,
    *,
    filename: str = "",
    source_type: str = "upload",
    is_simulated: bool = False,
) -> Tuple[List[Dict[str, Any]], str]:
    """Auto-detect format (XML, JSON/JSONL, auth.log, CSV) and return sorted normalized events + format label."""
    stripped = (text or "").lstrip("\ufeff \t\r\n")
    if not stripped:
        return [], "Empty"

    if stripped.startswith("<"):
        ev = parse_windows_xml(stripped, source_type=source_type, is_simulated=is_simulated)
        fmt = "Windows XML"
    elif stripped.startswith("{") or stripped.startswith("["):
        ev = parse_json_or_jsonl(stripped, source_type=source_type, is_simulated=is_simulated)
        fmt = "JSON/JSONL"
    elif _SSH_AUTH_RE.search(stripped[:8000]) or filename.lower().endswith(".log"):
        ev = parse_auth_log(stripped, source_type=source_type, is_simulated=is_simulated)
        fmt = "Linux auth.log"
    else:
        ev = parse_csv_logs(stripped, source_type=source_type, is_simulated=is_simulated)
        fmt = "CSV"

    ev.sort(key=lambda e: e["ts_epoch"])
    return ev, fmt
