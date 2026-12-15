"""Stage 4 routes: Analytics, Asset Inventory, AI Explainer, Notifications, Settings."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from api.deps import require_auth, require_l2
from soc import ai_explainer, analytics, assets, collect_windows, notifications, send_to_splunk
from soc.config import settings
from soc.database import db_session

router = APIRouter(prefix="/api", tags=["Analytics, Assets, AI & Notifications"])


class HeartbeatRequest(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=128)
    ip_address: str = "-"
    os_name: str = "Windows"
    device_info: Dict[str, Any] = Field(default_factory=dict)


class NotificationSettingsRequest(BaseModel):
    browser_enabled: Optional[bool] = None
    telegram_enabled: Optional[bool] = None
    email_enabled: Optional[bool] = None
    min_severity: Optional[str] = None
    cooldown_sec: Optional[int] = Field(None, ge=0, le=86400)


@router.get("/analytics")
def get_analytics(
    time_range: str = Query("all"),
    severity: str = Query(""),
    search: str = Query(""),
    user=Depends(require_auth),
):
    return analytics.compute_analytics(time_range=time_range, severity=severity, search=search)


@router.get("/assets")
def get_assets(search: str = Query(""), status: str = Query(""), user=Depends(require_auth)):
    items = assets.list_assets(search=search, status=status)
    return {"total": len(items), "items": items}


@router.post("/assets/heartbeat")
def post_asset_heartbeat(payload: HeartbeatRequest, user=Depends(require_auth)):
    try:
        return assets.register_heartbeat(
            hostname=payload.hostname,
            ip_address=payload.ip_address,
            os_name=payload.os_name,
            device_info=payload.device_info,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/assets/{hostname}")
def get_asset(hostname: str, user=Depends(require_auth)):
    detail = assets.get_asset_detail(hostname)
    if not detail:
        raise HTTPException(status_code=404, detail="Asset not found")
    return detail


@router.get("/alerts/{alert_id}/explain")
def explain_alert_endpoint(alert_id: int, user=Depends(require_auth)):
    try:
        return ai_explainer.explain_alert(alert_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/notifications")
def get_notifications(limit: int = Query(50, ge=1, le=200), user=Depends(require_auth)):
    return {"items": notifications.list_notifications(limit=limit)}


@router.get("/notifications/settings")
def get_notif_settings(user=Depends(require_auth)):
    return notifications.get_notification_settings()


@router.put("/notifications/settings")
def update_notif_settings(payload: NotificationSettingsRequest, user=Depends(require_l2)):
    return notifications.save_notification_settings(payload.model_dump())


@router.get("/settings/system")
def get_system_settings(user=Depends(require_auth)):
    return {
        "integrations": settings.integration_status(),
        "sysmon": collect_windows.check_sysmon_status(),
        "thresholds": {
            "brute_force_threshold": settings.brute_force_threshold,
            "brute_force_window_sec": settings.brute_force_window_sec,
            "spray_threshold": settings.spray_threshold,
            "spray_window_sec": settings.spray_window_sec,
            "distributed_brute_threshold": settings.distributed_brute_threshold,
            "port_scan_threshold": settings.port_scan_threshold,
            "lateral_movement_host_threshold": settings.lateral_movement_host_threshold,
        },
        "user": user,
    }


@router.post("/splunk/forward")
def forward_to_splunk(user=Depends(require_l2)):
    with db_session() as conn:
        ev_rows = [dict(r) for r in conn.execute("SELECT time, event_id AS EventID, account AS Account, source_ip AS SourceIP, logon_type AS LogonType, host AS Host FROM events WHERE is_simulated = 0 ORDER BY ts_epoch DESC LIMIT 500").fetchall()]
        al_rows = [dict(r) for r in conn.execute("SELECT time, severity, rule_name AS rule, mitre_technique AS mitre, source_ip, account, host, message FROM alerts WHERE is_simulated = 0 ORDER BY ts_epoch DESC LIMIT 200").fetchall()]
    return send_to_splunk.send(ev_rows, al_rows)
