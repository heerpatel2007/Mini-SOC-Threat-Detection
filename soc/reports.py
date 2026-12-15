"""Automated Security Reporting Module (PDF via ReportLab and CSV)."""

from __future__ import annotations

import csv
import datetime as dt
import io
from pathlib import Path
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from soc import analytics, incidents, threat_intel
from soc.database import db_session

REPORT_TYPES = {
    "daily": "Daily SOC Operations Report",
    "weekly": "Weekly SOC Operations Report",
    "incident": "Incident Investigation Report",
    "threat_intel": "Threat Intelligence Summary Report",
    "detection": "Detection Rules & Alert Summary Report",
}


def build_report_data(
    report_type: str = "daily",
    *,
    incident_id: Optional[int] = None,
    db_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Assemble structured real-database content for any supported report type."""
    if report_type not in REPORT_TYPES:
        raise ValueError(f"Unsupported report_type '{report_type}'")

    time_range = "24h" if report_type == "daily" else ("7d" if report_type == "weekly" else "all")
    an = analytics.compute_analytics(time_range=time_range, db_path=db_path)
    # Fallback to all-time if daily/weekly window is empty because uploaded logs are historical
    if an["summary"]["total_events"] == 0 and time_range != "all":
        an = analytics.compute_analytics(time_range="all", db_path=db_path)

    inc_list = incidents.list_incidents(include_simulated=False, db_path=db_path)
    if incident_id is not None:
        detail = incidents.get_incident_detail(incident_id, db_path=db_path)
        if detail:
            inc_list = [detail]

    ti_items = threat_intel.list_cached_intel(db_path=db_path)
    with db_session(db_path) as conn:
        esc_rows = [dict(r) for r in conn.execute("SELECT escalation_code, title, severity, status, l1_analyst, created_at FROM escalations ORDER BY id DESC LIMIT 15").fetchall()]

    recommendations = [
        "Block external IPs associated with confirmed brute-force and password-spraying alerts at perimeter firewalls.",
        "Enforce multi-factor authentication (MFA) on all privileged, remote desktop (RDP), and VPN accounts.",
        "Review and verify all newly created accounts (Event 4720) and privileged group additions (4732/4728).",
        "Forward Windows Security and Sysmon logs to central SIEM storage and investigate any 1102 log-clearing events immediately.",
    ]

    return {
        "report_type": report_type,
        "title": REPORT_TYPES[report_type],
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "summary": an["summary"],
        "severity_distribution": an["severity_distribution"],
        "major_incidents": inc_list[:15],
        "top_suspicious_ips": an["most_suspicious_ips"][:10],
        "top_attacked_accounts": an["most_attacked_accounts"][:10],
        "detection_summaries": an["rule_performance"],
        "threat_intel": ti_items[:20],
        "escalations": esc_rows,
        "recommendations": recommendations,
    }


def render_csv_report(data: Dict[str, Any]) -> bytes:
    """Render structured report data to UTF-8 BOM CSV bytes."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Report Title", data["title"]])
    w.writerow(["Generated At (UTC)", data["generated_at"]])
    w.writerow([])
    w.writerow(["Metric", "Value"])
    for k, v in data["summary"].items():
        w.writerow([k, v])
    w.writerow([])

    rtype = data["report_type"]
    if rtype in ("daily", "weekly", "incident"):
        w.writerow(["Incident Code", "Title", "Severity", "Status", "Assignee", "Alerts", "Escalated L2", "Updated At"])
        for inc in data["major_incidents"]:
            w.writerow([
                inc["incident_code"],
                inc["title"],
                inc["severity"],
                inc["status"],
                inc["assigned_to"],
                inc["alert_count"],
                "Yes" if inc.get("escalated_to_l2") else "No",
                inc["updated_at"],
            ])
    elif rtype == "threat_intel":
        w.writerow(["IP Address", "VT Malicious", "VT Suspicious", "Country", "Region", "City", "ISP", "ASN"])
        for ti in data["threat_intel"]:
            vt = ti["virustotal"]
            geo = ti["geolocation"]
            w.writerow([
                ti["ip_address"],
                vt.get("malicious", "-"),
                vt.get("suspicious", "-"),
                geo.get("country", "-"),
                geo.get("region", "-"),
                geo.get("city", "-"),
                geo.get("isp", "-"),
                geo.get("asn", "-"),
            ])
    else:
        w.writerow(["Rule ID", "Rule Name", "Severity", "Enabled", "Hits", "False Positives", "FP Rate %"])
        for r in data["detection_summaries"]:
            w.writerow([r["rule_id"], r["name"], r["severity"], r["enabled"], r["hits"], r["false_positives"], r["false_positive_rate"]])

    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def render_pdf_report(data: Dict[str, Any]) -> bytes:
    """Render a clean executive & technical SOC PDF report using ReportLab."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, title=data["title"], author="Mini-SOC Platform")
    styles = getSampleStyleSheet()
    story: List[Any] = []

    story.append(Paragraph(f"<b>{data['title']}</b>", styles["Title"]))
    story.append(Paragraph(f"Generated: {data['generated_at']} | Mini-SOC Threat Detection Platform", styles["Normal"]))
    story.append(Spacer(1, 12))

    s = data["summary"]
    story.append(Paragraph("<b>1. Executive Summary</b>", styles["Heading2"]))
    summary_rows = [
        ["Total Events", str(s["total_events"]), "Total Alerts", str(s["total_alerts"])],
        ["Critical Alerts", str(s["critical_alerts"]), "High Alerts", str(s["high_alerts"])],
        ["Medium / Low Alerts", f"{s['medium_alerts']} / {s['low_alerts']}", "Risk Score", f"{s['risk_score']} / 100"],
        ["Active Incidents", str(s["active_incidents"]), "Resolved Incidents", str(s["resolved_incidents"])],
        ["Pending L2 Escalations", str(s["pending_l2_escalations"]), "Overall FP Rate", f"{s['overall_fp_rate']}%"],
    ]
    tbl = Table(summary_rows, colWidths=[125, 110, 125, 110])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f4f6fa")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(tbl)
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>2. Top Suspicious Source IPs</b>", styles["Heading2"]))
    if data["top_suspicious_ips"]:
        ip_rows = [["Source IP", "Alert Count"]] + [[item["label"], str(item["count"])] for item in data["top_suspicious_ips"]]
        t_ip = Table(ip_rows, colWidths=[260, 120])
        t_ip.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(t_ip)
    else:
        story.append(Paragraph("No suspicious external IPs recorded in this period.", styles["Normal"]))
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>3. Major Incidents</b>", styles["Heading2"]))
    if data["major_incidents"]:
        inc_rows = [["Code", "Severity", "Status", "Title", "Alerts"]]
        for inc in data["major_incidents"][:10]:
            inc_rows.append([inc["incident_code"], inc["severity"], inc["status"], inc["title"][:45], str(inc["alert_count"])])
        t_inc = Table(inc_rows, colWidths=[95, 65, 75, 195, 45])
        t_inc.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(t_inc)
    else:
        story.append(Paragraph("No active or historical incidents recorded.", styles["Normal"]))
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>4. Detection Rule Summary</b>", styles["Heading2"]))
    rule_rows = [["Rule", "Severity", "Hits", "FP"]]
    for r in data["detection_summaries"][:14]:
        rule_rows.append([r["name"][:44], r["severity"], str(r["hits"]), str(r["false_positives"])])
    t_rule = Table(rule_rows, colWidths=[250, 80, 70, 70])
    t_rule.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t_rule)
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>5. Recommended Defensive Actions</b>", styles["Heading2"]))
    for rec in data["recommendations"]:
        story.append(Paragraph(f"&bull; {rec}", styles["Normal"]))

    doc.build(story)
    return buf.getvalue()
