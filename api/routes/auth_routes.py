"""Authentication routes for SOC L1 and SOC L2 analysts."""

from __future__ import annotations

import datetime as dt
import json

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from api.deps import get_optional_user, require_auth
from soc import auth, incidents, normalizer, notifications
from soc.config import settings
from soc.database import db_session

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response):
    user = auth.authenticate_user(payload.username, payload.password)
    if not user:
        client_ip = (request.client.host if request.client else "") or "127.0.0.1"
        ev = normalizer.normalize_event(
            {
                "time": dt.datetime.now().isoformat(),
                "EventID": 4625,
                "Channel": "Mini-SOC Auth",
                "Account": payload.username.strip() or "-",
                "SourceIP": client_ip,
                "LogonType": 2,
                "Host": "Mini-SOC-Web",
                "Message": f"Failed web SOC login attempt for '{payload.username.strip()}'",
            },
            source_type="soc_auth",
        )
        if ev:
            # Correlate against recent soc_auth failures in SQLite so sequential wrong passwords trigger sliding-window alerts
            cutoff = ev["ts_epoch"] - max(settings.brute_force_window_sec, settings.spray_window_sec, 600)
            history_evs = []
            with db_session() as conn:
                rows = conn.execute(
                    "SELECT raw_json FROM events WHERE source_type = 'soc_auth' AND event_id = 4625 AND ts_epoch >= ? ORDER BY ts_epoch ASC",
                    (cutoff,),
                ).fetchall()
                for r in rows:
                    try:
                        parsed = normalizer.normalize_event(json.loads(r["raw_json"]), source_type="soc_auth")
                        if parsed:
                            history_evs.append(parsed)
                    except Exception:
                        pass
            res = incidents.ingest_and_detect(history_evs + [ev], source_type="soc_auth", is_simulated=False)
            notifications.dispatch_alerts(res["new_alerts"])
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )
    token = auth.create_session_token(user)
    response.set_cookie(
        key=auth.SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=auth.TOKEN_TTL_SECONDS,
        path="/",
    )
    return {"user": user, "token": token}


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie(key=auth.SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/me")
def me(user=Depends(get_optional_user)):
    if not user:
        return {"authenticated": False, "user": None}
    return {"authenticated": True, "user": user}


@router.get("/roles")
def list_roles(user=Depends(require_auth)):
    return {
        "current_user": user,
        "roles": {
            "SOC_L1": {
                "label": "SOC L1 Analyst",
                "capabilities": [
                    "Monitor events and alerts",
                    "Ingest demo, live Windows, and uploaded log files",
                    "Triage incidents and add investigation notes",
                    "Escalate critical logs, alerts, and incidents to SOC L2",
                ],
            },
            "SOC_L2": {
                "label": "SOC L2 Senior Analyst",
                "capabilities": [
                    "All SOC L1 capabilities",
                    "Review, claim, investigate, and resolve L1 escalations",
                    "Modify detection rule thresholds and enable/disable rules",
                    "Mark false positives and manage system settings/integrations",
                ],
            },
        },
        "configured_usernames": {
            "SOC_L1": settings.l1_username,
            "SOC_L2": settings.l2_username,
        },
    }
