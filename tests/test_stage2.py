"""Stage 2 API & persistence tests: Auth/RBAC, ingestion, incidents, L1->L2 escalation, timeline, MITRE."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.server import create_app
from soc import auth, database, incidents
from soc.config import settings


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "stage2.db"
    monkeypatch.setattr(settings, "db_path", db_file)
    database.init_db(db_file)
    auth.ensure_default_users(db_file)
    incidents.sync_detection_rules(db_file)
    app = create_app()
    with TestClient(app) as c:
        yield c


def _login(client: TestClient, username: str, password: str) -> str:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return res.json()["token"]


def test_unauthenticated_blocked_and_no_repo_file_leak(client: TestClient) -> None:
    assert client.get("/api/events").status_code == 401
    assert client.get("/api/incidents").status_code == 401
    # Security fix check: repo internal files must NOT be exposed over HTTP
    assert client.get("/soc/config.py").status_code == 404
    assert client.get("/.env.example").status_code == 404


def test_l1_ingest_incident_and_escalate_to_l2(client: TestClient) -> None:
    l1_tok = _login(client, settings.l1_username, settings.l1_password)
    l1_hdr = {"Authorization": f"Bearer {l1_tok}"}

    # Ingest demo attack dataset
    ing = client.post("/api/ingest/demo", headers=l1_hdr)
    assert ing.status_code == 200
    data = ing.json()
    assert data["events_ingested"] > 100
    assert data["alerts_detected"] >= 5

    # Verify incidents created in SQLite
    inc_res = client.get("/api/incidents", headers=l1_hdr)
    assert inc_res.status_code == 200
    inc_list = inc_res.json()["items"]
    assert len(inc_list) >= 1
    first_inc_id = inc_list[0]["id"]

    # Add investigation note as SOC L1
    note_res = client.post(
        f"/api/incidents/{first_inc_id}/notes",
        json={"note": "Verified external brute force IP; escalating to L2."},
        headers=l1_hdr,
    )
    assert note_res.status_code == 200

    # Escalate critical alert/event from L1 to L2
    alerts = client.get("/api/alerts?severity=CRITICAL", headers=l1_hdr).json()["items"]
    assert len(alerts) >= 1
    esc_res = client.post(
        "/api/escalations",
        json={
            "target_type": "alert",
            "target_id": alerts[0]["id"],
            "reason": "Confirmed compromise after brute force on administrator",
        },
        headers=l1_hdr,
    )
    assert esc_res.status_code == 201
    esc_id = esc_res.json()["id"]

    # L1 CANNOT approve/resolve an L2 escalation
    l1_patch = client.patch(
        f"/api/escalations/{esc_id}",
        json={"status": "Resolved"},
        headers=l1_hdr,
    )
    assert l1_patch.status_code == 403

    # L2 logs in, sees the escalation, and resolves it
    l2_tok = _login(client, settings.l2_username, settings.l2_password)
    l2_hdr = {"Authorization": f"Bearer {l2_tok}"}
    q_res = client.get("/api/escalations", headers=l2_hdr)
    assert q_res.status_code == 200
    assert q_res.json()["pending_count"] >= 1

    l2_patch = client.patch(
        f"/api/escalations/{esc_id}",
        json={"status": "Resolved", "l2_notes": "Password reset and IP blocked."},
        headers=l2_hdr,
    )
    assert l2_patch.status_code == 200
    assert l2_patch.json()["status"] == "Resolved"


def test_timeline_correlation_and_mitre_matrix(client: TestClient) -> None:
    l1_tok = _login(client, settings.l1_username, settings.l1_password)
    hdr = {"Authorization": f"Bearer {l1_tok}"}
    client.post("/api/ingest/demo", headers=hdr)

    tl = client.get("/api/timeline?group_by=ip", headers=hdr)
    assert tl.status_code == 200
    tl_json = tl.json()
    assert tl_json["total_events"] > 0
    assert len(tl_json["groups"]) > 0
    assert len(tl_json["sequences"]) >= 1

    mx = client.get("/api/mitre/matrix", headers=hdr)
    assert mx.status_code == 200
    mx_json = mx.json()
    assert mx_json["detected_techniques"] >= 4
    assert mx_json["coverage_percent"] > 0


def test_upload_validation_rejects_bad_extension(client: TestClient) -> None:
    l1_tok = _login(client, settings.l1_username, settings.l1_password)
    hdr = {"Authorization": f"Bearer {l1_tok}"}
    res = client.post(
        "/api/ingest/upload",
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
        headers=hdr,
    )
    assert res.status_code == 400
