"""Incident management, SOC L1->L2 escalations, attack timeline, and MITRE ATT&CK routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from api.deps import require_auth, require_l2
from soc import incidents, mitre, timeline
from soc.database import db_session

router = APIRouter(prefix="/api", tags=["Incidents, Escalations, Timeline & MITRE"])


class IncidentPatchRequest(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    assigned_to: Optional[str] = None


class NoteCreateRequest(BaseModel):
    note: str = Field(..., min_length=1, max_length=2000)


class EscalationCreateRequest(BaseModel):
    target_type: str = Field(..., pattern="^(event|alert|incident)$")
    target_id: int = Field(..., ge=1)
    reason: str = Field(..., min_length=3, max_length=1500)
    severity_override: Optional[str] = None


class EscalationPatchRequest(BaseModel):
    status: Optional[str] = None
    l2_notes: Optional[str] = Field(None, max_length=2000)


@router.get("/incidents")
def get_incidents(
    status_filter: str = Query("", alias="status"),
    severity: str = Query(""),
    search: str = Query(""),
    sort_by: str = Query("updated_at"),
    sort_dir: str = Query("desc"),
    include_simulated: bool = Query(False),
    user=Depends(require_auth),
):
    items = incidents.list_incidents(
        status=status_filter,
        severity=severity,
        search=search,
        sort_by=sort_by,
        sort_dir=sort_dir,
        include_simulated=include_simulated,
    )
    return {"total": len(items), "items": items}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, user=Depends(require_auth)):
    detail = incidents.get_incident_detail(incident_id)
    if not detail:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return detail


@router.patch("/incidents/{incident_id}")
def patch_incident(incident_id: int, payload: IncidentPatchRequest, user=Depends(require_auth)):
    updated = incidents.update_incident(
        incident_id,
        actor=user["username"],
        actor_role=user["role"],
        status=payload.status,
        severity=payload.severity,
        assigned_to=payload.assigned_to,
    )
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return updated


@router.post("/incidents/{incident_id}/notes")
def post_incident_note(incident_id: int, payload: NoteCreateRequest, user=Depends(require_auth)):
    try:
        note = incidents.add_incident_note(
            incident_id,
            author=user["display_name"],
            author_role=user["role"],
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not note:
        raise HTTPException(status_code=404, detail="Incident not found")
    return note


@router.get("/escalations")
def get_escalations(
    status_filter: str = Query("", alias="status"),
    severity: str = Query(""),
    user=Depends(require_auth),
):
    items = incidents.list_escalations(status=status_filter, severity=severity)
    if user["role"] == "SOC_L1":
        items = [x for x in items if x.get("l1_analyst") in (user["display_name"], user["username"])]
    pending_count = sum(1 for x in items if x["status"] == "Pending Review")
    return {"total": len(items), "pending_count": pending_count, "viewer_role": user["role"], "items": items}


@router.post("/escalations", status_code=status.HTTP_201_CREATED)
def create_escalation(payload: EscalationCreateRequest, user=Depends(require_auth)):
    try:
        return incidents.escalate_to_l2(
            target_type=payload.target_type,
            target_id=payload.target_id,
            reason=payload.reason,
            l1_analyst=user["display_name"],
            l1_role=user["role"],
            severity_override=payload.severity_override,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.patch("/escalations/{escalation_id}")
def review_escalation(
    escalation_id: int,
    payload: EscalationPatchRequest,
    user=Depends(require_l2),
):
    """Only SOC L2 analysts can update/resolve escalated items from L1."""
    updated = incidents.update_escalation(
        escalation_id,
        l2_analyst=user["display_name"],
        status=payload.status,
        l2_notes=payload.l2_notes,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Escalation not found")
    return updated


@router.get("/timeline")
def get_timeline(
    group_by: str = Query("chronological"),
    ip: str = Query(""),
    account: str = Query(""),
    host: str = Query(""),
    start_time: str = Query(""),
    end_time: str = Query(""),
    include_simulated: bool = Query(False),
    limit: int = Query(500, ge=1, le=2000),
    user=Depends(require_auth),
):
    return timeline.build_timeline(
        group_by=group_by,
        ip=ip,
        account=account,
        host=host,
        start_time=start_time,
        end_time=end_time,
        include_simulated=include_simulated,
        limit=limit,
    )


@router.get("/mitre/matrix")
def get_mitre_matrix(include_simulated: bool = Query(False), user=Depends(require_auth)):
    with db_session() as conn:
        rows = conn.execute(
            f"SELECT id, severity, mitre_technique, false_positive FROM alerts WHERE {'1=1' if include_simulated else 'is_simulated = 0'}"
        ).fetchall()
        alerts = [dict(r) for r in rows]
    return mitre.build_mitre_matrix(alerts)


@router.get("/mitre/techniques/{technique_id}")
def get_mitre_technique(technique_id: str, user=Depends(require_auth)):
    tech = mitre.get_technique(technique_id)
    with db_session() as conn:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE mitre_technique = ? AND is_simulated = 0 ORDER BY ts_epoch DESC",
            (technique_id,),
        ).fetchall()
    return {"technique": tech, "alerts": [dict(r) for r in rows]}
