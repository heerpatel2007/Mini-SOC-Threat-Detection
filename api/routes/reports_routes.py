"""Automated Security Reports routes (preview, PDF, CSV)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from api.deps import require_auth
from soc import reports

router = APIRouter(prefix="/api/reports", tags=["Security Reports"])


@router.get("/preview")
def preview_report(
    report_type: str = Query("daily"),
    incident_id: Optional[int] = Query(None),
    user=Depends(require_auth),
):
    try:
        return reports.build_report_data(report_type, incident_id=incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/export")
def export_report(
    report_type: str = Query("daily"),
    fmt: str = Query("pdf", pattern="^(pdf|csv)$"),
    incident_id: Optional[int] = Query(None),
    user=Depends(require_auth),
):
    try:
        data = reports.build_report_data(report_type, incident_id=incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if fmt == "csv":
        content = reports.render_csv_report(data)
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="mini_soc_{report_type}_report.csv"'},
        )

    pdf_bytes = reports.render_pdf_report(data)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="mini_soc_{report_type}_report.pdf"'},
    )
