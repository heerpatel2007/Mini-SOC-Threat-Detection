"""Threat Intelligence, Detection Rules management, and Sysmon status routes."""

from __future__ import annotations

import datetime as dt
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from api.deps import require_auth, require_l2
from soc import collect_windows, incidents, threat_intel
from soc.config import settings
from soc.database import db_session

router = APIRouter(prefix="/api", tags=["Threat Intelligence & Detection Rules"])


class IpLookupRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)
    force_refresh: bool = False


class RulePatchRequest(BaseModel):
    enabled: Optional[bool] = None
    threshold: Optional[int] = Field(None, ge=1, le=1000)
    window_sec: Optional[int] = Field(None, ge=10, le=86400)
    severity: Optional[str] = None


@router.get("/threat-intel")
def get_cached_intel(user=Depends(require_auth)):
    items = threat_intel.list_cached_intel()
    return {
        "virustotal_configured": bool(settings.virustotal_api_key),
        "items": items,
    }


@router.post("/threat-intel/lookup")
def manual_ip_lookup(payload: IpLookupRequest, user=Depends(require_auth)):
    try:
        return threat_intel.lookup_ip(payload.ip_address, force_refresh=payload.force_refresh)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {exc}") from exc


@router.post("/threat-intel/enrich-suspicious")
def enrich_top_suspicious(limit: int = Query(10, ge=1, le=25), user=Depends(require_auth)):
    results = threat_intel.enrich_suspicious_ips(limit=limit)
    return {"enriched": len(results), "items": results}


@router.get("/rules")
def list_rules(user=Depends(require_auth)):
    rules = incidents.sync_detection_rules()
    for r in rules:
        r["enabled"] = bool(r["enabled"])
    return {"total": len(rules), "items": rules}


@router.patch("/rules/{rule_id}")
def update_rule(rule_id: str, payload: RulePatchRequest, user=Depends(require_l2)):
    """SOC L2 analysts can tune rule thresholds, windows, severity, and enablement."""
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    with db_session() as conn:
        row = conn.execute("SELECT * FROM detection_rules WHERE rule_id = ?", (rule_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Detection rule not found")
        enabled = int(payload.enabled) if payload.enabled is not None else row["enabled"]
        threshold = payload.threshold if payload.threshold is not None else row["threshold"]
        window_sec = payload.window_sec if payload.window_sec is not None else row["window_sec"]
        sev = row["severity"]
        if payload.severity and payload.severity.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            sev = payload.severity.upper()

        conn.execute(
            """
            UPDATE detection_rules
            SET enabled = ?, threshold = ?, window_sec = ?, severity = ?, updated_at = ?
            WHERE rule_id = ?
            """,
            (enabled, threshold, window_sec, sev, now, rule_id),
        )
        updated = dict(conn.execute("SELECT * FROM detection_rules WHERE rule_id = ?", (rule_id,)).fetchone())
        updated["enabled"] = bool(updated["enabled"])
        return updated


@router.get("/system/sysmon")
def sysmon_status(user=Depends(require_auth)):
    return collect_windows.check_sysmon_status()
