"""Stage 1 unit tests: database, auth (SOC L1/L2), normalizer, detector fixes, Splunk TLS."""

from __future__ import annotations

import datetime as dt
import ssl
from pathlib import Path

import pytest

from soc import auth, collect_windows, database, detector, normalizer, send_to_splunk


def test_database_and_auth_l1_l2(tmp_path: Path) -> None:
    db_file = tmp_path / "test_soc.db"
    database.init_db(db_file)
    auth.ensure_default_users(db_file)

    l1 = auth.authenticate_user("soc_l1", "SocL1@Monitor2026", db_file)
    l2 = auth.authenticate_user("soc_l2", "SocL2@Responder2026", db_file)
    bad = auth.authenticate_user("soc_l1", "wrong_pass", db_file)

    assert l1 is not None and l1["role"] == "SOC_L1"
    assert l2 is not None and l2["role"] == "SOC_L2"
    assert bad is None

    tok = auth.create_session_token(l1)
    claims = auth.verify_session_token(tok)
    assert claims is not None
    assert claims["username"] == "soc_l1"
    assert claims["role"] == "SOC_L1"
    assert auth.verify_session_token(tok + "tampered") is None


def test_normalizer_sample_logs() -> None:
    repo = Path(__file__).resolve().parent.parent
    xml_ev, fmt1 = normalizer.parse_log_content((repo / "sample_logs/sample_windows_events.xml").read_text(encoding="utf-8"))
    jsonl_ev, fmt2 = normalizer.parse_log_content((repo / "sample_logs/sample_events.jsonl").read_text(encoding="utf-8"))
    auth_ev, fmt3 = normalizer.parse_log_content((repo / "sample_logs/sample_auth.log").read_text(encoding="utf-8"))

    assert fmt1 == "Windows XML" and len(xml_ev) == 61
    assert fmt2 == "JSON/JSONL" and len(jsonl_ev) == 61
    assert fmt3 == "Linux auth.log" and len(auth_ev) == 6


def test_windows_xml_userdata_1102_without_eventdata() -> None:
    xml_1102 = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>1102</EventID>
        <TimeCreated SystemTime="2026-12-10T14:22:10.123456700Z"/>
        <Computer>DC-01</Computer>
      </System>
      <UserData>
        <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
          <SubjectUserName>rogue_admin</SubjectUserName>
        </LogFileCleared>
      </UserData>
    </Event>
    """
    events = normalizer.parse_windows_xml(xml_1102)
    assert len(events) == 1
    assert events[0]["EventID"] == 1102
    assert events[0]["Account"] == "rogue_admin"
    alerts = detector.detect(events, write_outputs=False)
    assert any(a["rule_id"] == "R11_AUDIT_LOG_CLEARED" and a["severity"] == "CRITICAL" for a in alerts)


def test_sliding_window_overlapping_and_no_duplicate_compromise() -> None:
    base = dt.datetime(2026, 12, 10, 10, 0, 0)
    # 7 failures spread across overlapping 300s windows: 0, 70, 140, 210, 280, 350, 420
    # Naive chunk-jump could split or miss overlapping boundary windows; sliding window merges continuously
    events = []
    for idx, sec in enumerate([0, 70, 140, 210, 280, 350, 420]):
        events.append(
            normalizer.normalize_event(
                {
                    "time": (base + dt.timedelta(seconds=sec)).isoformat(),
                    "EventID": 4625,
                    "Account": "admin",
                    "SourceIP": "185.220.101.45",
                    "Host": "SRV-01",
                }
            )
        )
    # Two successful logins right after brute force; first triggers compromise alert once
    events.append(
        normalizer.normalize_event(
            {
                "time": (base + dt.timedelta(seconds=450)).isoformat(),
                "EventID": 4624,
                "Account": "admin",
                "SourceIP": "185.220.101.45",
                "LogonType": 10,
                "Host": "SRV-01",
            }
        )
    )
    # Unsorted order input to detect()
    alerts = detector.detect(list(reversed(events)), write_outputs=False)
    brute = [a for a in alerts if a["rule_id"] == "R01_BRUTE_FORCE"]
    comp = [a for a in alerts if a["rule"] == "Successful login after brute force"]
    assert len(brute) == 1
    assert len(comp) == 1
    assert comp[0]["severity"] == "CRITICAL"


def test_4732_non_privileged_group_reduces_false_positives() -> None:
    ev_benign = normalizer.normalize_event(
        {
            "time": "2026-12-10T11:00:00",
            "EventID": 4732,
            "TargetUserName": "Printer Users",
            "MemberName": "CN=alice,CN=Users,DC=corp,DC=local",
            "Host": "WS-01",
        }
    )
    ev_priv = normalizer.normalize_event(
        {
            "time": "2026-12-10T11:05:00",
            "EventID": 4732,
            "TargetUserName": "Administrators",
            "TargetSid": "S-1-5-32-544",
            "MemberName": "CN=bob,CN=Users,DC=corp,DC=local",
            "Host": "WS-01",
        }
    )
    alerts_benign = detector.detect([ev_benign], write_outputs=False)
    alerts_priv = detector.detect([ev_priv], write_outputs=False)
    assert not any(a["rule_id"] == "R05_PRIVILEGE_ESCALATION" for a in alerts_benign)
    assert any(a["rule_id"] == "R05_PRIVILEGE_ESCALATION" and a["account"] == "bob" for a in alerts_priv)


def test_off_hours_ignores_service_logon_type_5() -> None:
    svc_logon = normalizer.normalize_event(
        {
            "time": "2026-12-10T03:15:00",
            "EventID": 4624,
            "Account": "SYSTEM",
            "SourceIP": "-",
            "LogonType": 5,
            "Host": "SRV-01",
        }
    )
    alerts = detector.detect([svc_logon], write_outputs=False)
    assert alerts == []


def test_splunk_tls_context_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(send_to_splunk.settings, "splunk_verify_tls", True)
    ctx = send_to_splunk._build_ssl_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_sysmon_status_graceful() -> None:
    status = collect_windows.check_sysmon_status()
    assert "installed" in status and "accessible" in status and "reason" in status
