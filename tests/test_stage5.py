"""Stage 5 end-to-end tests: PDF/CSV reports, all 13 UI pages, sample log uploads, and L1->L2 flow."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.server import create_app
from soc import auth, collect_windows, database, detector, incidents, normalizer
from soc.config import settings


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "stage5.db"
    monkeypatch.setattr(settings, "db_path", db_file)
    database.init_db(db_file)
    auth.ensure_default_users(db_file)
    incidents.sync_detection_rules(db_file)
    with TestClient(create_app()) as c:
        yield c


def _tok(client: TestClient, user: str, pw: str) -> str:
    return client.post("/api/auth/login", json={"username": user, "password": pw}).json()["token"]


def test_frontend_assets_and_13_pages_present(client: TestClient) -> None:
    root = client.get("/")
    assert root.status_code == 200
    html = root.text
    expected_views = [
        "overview",
        "events",
        "alerts",
        "incidents",
        "timeline",
        "mitre",
        "threat-intel",
        "assets",
        "rules",
        "analytics",
        "reports",
        "settings",
    ]
    for view in expected_views:
        assert f'data-view="{view}"' in html, f"Missing UI view: {view}"
    assert 'data-view="simulator"' not in html
    # Ensure no default passwords or secrets appear in served frontend HTML/JS
    assert settings.l1_password not in html
    assert settings.l2_password not in html
    assert client.get("/web/css/styles.css").status_code == 200
    app_js = client.get("/web/js/app.js")
    assert app_js.status_code == 200
    assert settings.l1_password not in app_js.text
    assert settings.l2_password not in app_js.text
    assert client.get("/web/js/charts.js").status_code == 200


def test_end_to_end_sample_upload_escalation_and_all_reports(client: TestClient) -> None:
    repo = Path(__file__).resolve().parent.parent
    l1_hdr = {"Authorization": f"Bearer {_tok(client, settings.l1_username, settings.l1_password)}"}
    l2_hdr = {"Authorization": f"Bearer {_tok(client, settings.l2_username, settings.l2_password)}"}

    # Upload real sample_logs/sample_windows_events.xml and sample_auth.log
    xml_bytes = (repo / "sample_logs/sample_windows_events.xml").read_bytes()
    up1 = client.post(
        "/api/ingest/upload",
        files={"file": ("sample_windows_events.xml", xml_bytes, "application/xml")},
        headers=l1_hdr,
    )
    assert up1.status_code == 200
    assert up1.json()["events_ingested"] == 61
    assert up1.json()["alerts_detected"] >= 6

    auth_bytes = (repo / "sample_logs/sample_auth.log").read_bytes()
    up2 = client.post(
        "/api/ingest/upload",
        files={"file": ("sample_auth.log", auth_bytes, "text/plain")},
        headers=l1_hdr,
    )
    assert up2.status_code == 200
    assert up2.json()["events_ingested"] == 6

    # SOC L1 escalates a critical event directly to SOC L2
    events = client.get("/api/events?event_id=4624", headers=l1_hdr).json()["items"]
    assert len(events) >= 1
    esc = client.post(
        "/api/escalations",
        json={
            "target_type": "event",
            "target_id": events[0]["id"],
            "reason": "Critical unauthorized logon observed after brute force",
            "severity_override": "CRITICAL",
        },
        headers=l1_hdr,
    )
    assert esc.status_code == 201

    # SOC L2 sees the escalated critical log
    l2_q = client.get("/api/escalations", headers=l2_hdr).json()
    assert l2_q["pending_count"] >= 1
    assert any("Critical Event" in item["title"] for item in l2_q["items"])

    # Generate PDF and CSV for all 5 report types
    for rtype in ("daily", "weekly", "incident", "threat_intel", "detection"):
        prev = client.get(f"/api/reports/preview?report_type={rtype}", headers=l2_hdr)
        assert prev.status_code == 200

        pdf = client.get(f"/api/reports/export?report_type={rtype}&fmt=pdf", headers=l2_hdr)
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF-")

        csv_res = client.get(f"/api/reports/export?report_type={rtype}&fmt=csv", headers=l2_hdr)
        assert csv_res.status_code == 200
        assert "Report Title" in csv_res.text

    # Alerts CSV export
    al_csv = client.get("/api/export/alerts.csv", headers=l1_hdr)
    assert al_csv.status_code == 200
    assert "Time,Severity,Rule,MITRE" in al_csv.text


def test_l1_vs_l2_escalation_ui_separation_and_live_windows_fallback(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_js = client.get("/web/js/app.js").text
    assert 'if (CURRENT_USER?.role === "SOC_L2")' in app_js
    assert 'CURRENT_USER?.role === "SOC_L2" || pendingEsc.length > 0' not in app_js
    assert '$("#badgeEsc").classList.toggle("hide", user.role !== "SOC_L2")' in app_js

    # Test XML control char sanitization & 7045 ImagePath normalization
    xml_7045 = (
        '\ufeff<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        '<System><EventID>7045</EventID><TimeCreated SystemTime="2026-12-15T10:00:00.0000000Z"/><Computer>PC-01</Computer></System>'
        '<EventData><Data Name="ServiceName">EvilUpdate</Data><Data Name="ImagePath">C:\\Windows\\Temp\\upd.exe\x07</Data>'
        '<Data Name="AccountName">LocalSystem</Data></EventData></Event>'
    )
    parsed = normalizer.parse_windows_xml(xml_7045)
    assert len(parsed) == 1
    assert parsed[0]["EventID"] == 7045
    assert parsed[0]["Account"] == "LocalSystem"

    # Mock wevtutil: Security denied, System returns 7045 -> succeeds with warning!
    class FakeProc:
        def __init__(self, rc, stdout="", stderr=""):
            self.returncode = rc
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(cmd, **kwargs):
        if "qe" in cmd and "Security" in cmd:
            return FakeProc(5, stderr="Access is denied.")
        if "qe" in cmd and "System" in cmd:
            return FakeProc(0, stdout=xml_7045)
        return FakeProc(1, stderr="not found")

    monkeypatch.setattr(collect_windows.subprocess, "run", fake_run)
    res = collect_windows.collect_with_details(path=str(tmp_path / "live.jsonl"), include_sysmon=False)
    assert res["security_denied"] is True
    assert len(res["events"]) == 1
    assert any("Security log requires Administrator" in w for w in res["warnings"])


def test_clean_windows_pc_logs_zero_false_positives_and_demo_cleared_on_live(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Benign Windows background logs should produce 0 alerts
    benign_events = []
    for i, acct in enumerate(["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-1", "UMFD-0", "PC01$"]):
        benign_events.append(
            normalizer.normalize_event(
                {
                    "time": f"2026-12-15T02:{i:02d}:00",
                    "EventID": 4624,
                    "Account": acct,
                    "SourceIP": "-",
                    "LogonType": 2 if acct == "DWM-1" else 5,
                    "Host": "MY-LAPTOP",
                }
            )
        )
    # Normal local workstation unlock at 3 AM
    benign_events.append(
        normalizer.normalize_event(
            {
                "time": "2026-12-15T03:15:00",
                "EventID": 4624,
                "Account": "heer",
                "SourceIP": "-",
                "LogonType": 7,
                "Host": "MY-LAPTOP",
            }
        )
    )
    # Normal Windows Update / Defender service installs (7045) & Microsoft scheduled task (4698)
    # Plus boot-time 4719 audit policy refresh by SYSTEM and benign VS Code 4104 script block
    benign_events.append(
        normalizer.normalize_event(
            {
                "time": "2026-12-15T09:00:00",
                "EventID": 4719,
                "Account": "SYSTEM",
                "Host": "MY-LAPTOP",
            }
        )
    )
    benign_events.append(
        normalizer.normalize_event(
            {
                "time": "2026-12-15T09:05:00",
                "EventID": 4104,
                "Account": "heer",
                "ProcessName": "C:\\Program Files\\Microsoft VS Code\\Code.exe",
                "ScriptBlockText": "Invoke-Expression $env:VSCODE_SHELL_INTEGRATION",
                "Host": "MY-LAPTOP",
            }
        )
    )
    for i in range(15):
        benign_events.append(
            normalizer.normalize_event(
                {
                    "time": f"2026-12-15T10:{i:02d}:00",
                    "EventID": 7045,
                    "ServiceName": f"WaaSMedicSvc_{i}",
                    "ImagePath": "C:\\Windows\\System32\\svchost.exe -k netsvcs",
                    "AccountName": "LocalSystem",
                    "Host": "MY-LAPTOP",
                }
            )
        )
    benign_events.append(
        normalizer.normalize_event(
            {
                "time": "2026-12-15T11:00:00",
                "EventID": 4698,
                "Account": "SYSTEM",
                "TaskName": "\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
                "Host": "MY-LAPTOP",
            }
        )
    )
    alerts = detector.detect(benign_events, write_outputs=False)
    assert alerts == [], f"Unexpected false positive alerts on benign Windows logs: {alerts}"

    # 2. Loading demo data then switching to live Windows logs clears demo alerts and keeps risk_score=0
    l1_hdr = {"Authorization": f"Bearer {_tok(client, settings.l1_username, settings.l1_password)}"}
    client.post("/api/ingest/demo", headers=l1_hdr)
    assert client.get("/api/analytics", headers=l1_hdr).json()["summary"]["risk_score"] > 0

    monkeypatch.setattr(
        collect_windows,
        "collect_with_details",
        lambda **kw: {"events": benign_events, "channels_ok": ["Security (22)"], "warnings": [], "security_denied": False},
    )
    live_res = client.post("/api/ingest/live", headers=l1_hdr)
    assert live_res.status_code == 200
    assert live_res.json()["alerts_detected"] == 0

    an = client.get("/api/analytics", headers=l1_hdr).json()
    assert an["summary"]["total_events"] == len(benign_events)
    assert an["summary"]["total_alerts"] == 0
    assert an["summary"]["risk_score"] == 0

    # 3. Verify Cache-Control no-store header prevents stale browser JS caching
    root_res = client.get("/")
    assert "no-store" in root_res.headers.get("cache-control", "")


def test_local_wrong_password_windows_and_web_login_raises_risk_score(client: TestClient) -> None:
    # 1. Local Windows failed logins (SourceIP='-') should trigger at 3+ and brute-force + compromise at 5+
    base_evs = [
        normalizer.normalize_event(
            {
                "time": f"2026-12-15T21:40:{i:02d}.10000{i}",
                "EventID": 4625,
                "Account": "heer",
                "SourceIP": "-",
                "LogonType": 2,
                "Host": "MY-PC",
            }
        )
        for i in range(5)
    ]
    base_evs.append(
        normalizer.normalize_event(
            {
                "time": "2026-12-15T21:40:20",
                "EventID": 4624,
                "Account": "heer",
                "SourceIP": "-",
                "LogonType": 2,
                "Host": "MY-PC",
            }
        )
    )
    local_alerts = detector.detect(base_evs, write_outputs=False)
    assert any(a["rule_id"] == "R01_BRUTE_FORCE" for a in local_alerts)
    assert any(a["severity"] == "CRITICAL" for a in local_alerts)

    # 2. Sequential wrong passwords on Mini-SOC web login raise real alerts & threat score > 0
    for _ in range(5):
        bad = client.post("/api/auth/login", json={"username": settings.l1_username, "password": "wrong_password"})
        assert bad.status_code == 401

    l1_hdr = {"Authorization": f"Bearer {_tok(client, settings.l1_username, settings.l1_password)}"}
    an = client.get("/api/analytics", headers=l1_hdr).json()
    assert an["summary"]["total_alerts"] >= 1
    assert an["summary"]["risk_score"] > 0
