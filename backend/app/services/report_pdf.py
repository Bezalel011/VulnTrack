"""ReportLab Platypus PDF generator for VulnTrack security assessment reports."""

from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# Dark-navy / slate / cyan enterprise cybersecurity palette
_BRAND_DARK = colors.HexColor("#0f172a")
_BRAND_ACCENT = colors.HexColor("#0891b2")
_BORDER = colors.HexColor("#cbd5e1")
_ROW_ALT = colors.HexColor("#f8fafc")
_TEXT_MUTED = colors.HexColor("#475569")

_SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#be123c"),
    "HIGH": colors.HexColor("#c2410c"),
    "MEDIUM": colors.HexColor("#b45309"),
    "LOW": colors.HexColor("#0369a1"),
    "INFORMATIONAL": colors.HexColor("#475569"),
}


def _hex_color(color: colors.Color) -> str:
    """Format a ReportLab Color as standard #RRGGBB markup."""
    hexval = color.hexval()
    return f"#{hexval[2:]}" if hexval.startswith("0x") else hexval


def _safe(text: Any, fallback: str = "N/A", max_len: int | None = None) -> str:
    """XML-escape untrusted scanner/user text before passing to ReportLab Paragraph."""
    if text is None or str(text).strip() == "":
        return fallback
    raw = str(text).replace("\x00", "")
    if max_len is not None and len(raw) > max_len:
        raw = raw[:max_len] + " [truncated]"
    return escape(raw)


def _wrap_break(text: Any, fallback: str = "N/A", max_len: int = 400) -> str:
    """Insert soft break hints into very long URLs/tokens so tables never overflow."""
    escaped = _safe(text, fallback=fallback, max_len=max_len)
    return escaped.replace("/", "/\u200b").replace("?", "?\u200b").replace("&", "&\u200b")


def build_security_report_pdf(output_path: Path, report_data: dict[str, Any]) -> None:
    """Render a professional multi-section PDF report strictly from database values."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "VTTitle",
        parent=styles["Heading1"],
        fontSize=22,
        leading=26,
        textColor=_BRAND_DARK,
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "VTSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=_BRAND_ACCENT,
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "VTH2",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=_BRAND_DARK,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "VTBody",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor("#1e293b"),
    )
    small_style = ParagraphStyle(
        "VTSmall",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=10,
        textColor=_TEXT_MUTED,
    )
    cell_style = ParagraphStyle(
        "VTCell",
        parent=styles["Normal"],
        fontSize=7.5,
        leading=9.5,
        wordWrap="CJK",
        textColor=colors.HexColor("#0f172a"),
    )
    cell_bold = ParagraphStyle(
        "VTCellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )

    generated_at = _safe(report_data.get("generated_at"))
    report_id = _safe(report_data.get("report_id"))

    def _draw_footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(_TEXT_MUTED)
        canvas.drawString(
            0.65 * inch,
            0.4 * inch,
            f"VulnTrack Security Report  |  ID: {report_id}  |  Generated: {generated_at}",
        )
        canvas.drawRightString(
            letter[0] - 0.65 * inch,
            0.4 * inch,
            f"Page {doc.page}",
        )
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=str(report_data.get("title") or "VulnTrack Security Assessment Report"),
        author="VulnTrack Platform",
    )

    elements: list[Any] = []

    # --- Header / Cover Section ---
    elements.append(Paragraph("VULNTRACK  |  INTELLIGENT VULNERABILITY MANAGEMENT", subtitle_style))
    elements.append(Paragraph(_safe(report_data.get("title"), "Security Assessment Report"), title_style))
    elements.append(
        Paragraph(
            "Authoritative vulnerability assessment report generated directly from live PostgreSQL records. "
            "CVSS scores are reported only when supplied by the scanner or validated via manual assessment.",
            small_style,
        )
    )
    elements.append(Spacer(1, 12))

    # --- Metadata Table ---
    meta_rows = [
        [Paragraph("<b>Report ID</b>", cell_style), Paragraph(report_id, cell_style),
         Paragraph("<b>Report Type</b>", cell_style), Paragraph(_safe(report_data.get("report_type")), cell_style)],
        [Paragraph("<b>Generated At</b>", cell_style), Paragraph(generated_at, cell_style),
         Paragraph("<b>Generated By</b>", cell_style), Paragraph(_safe(report_data.get("generated_by")), cell_style)],
        [Paragraph("<b>Asset Scope</b>", cell_style), Paragraph(_safe(report_data.get("asset_name"), "All Authorized Assets"), cell_style),
         Paragraph("<b>Target URL</b>", cell_style), Paragraph(_wrap_break(report_data.get("target_url"), "Multiple Targets", 160), cell_style)],
    ]
    if report_data.get("scan_info"):
        sc = report_data["scan_info"]
        meta_rows.append([
            Paragraph("<b>Scan ID</b>", cell_style), Paragraph(_safe(sc.get("id")), cell_style),
            Paragraph("<b>Scan Type / Status</b>", cell_style),
            Paragraph(f"{_safe(sc.get('scan_type'))} / {_safe(sc.get('status'))}", cell_style),
        ])

    meta_tbl = Table(meta_rows, colWidths=[1.15 * inch, 2.45 * inch, 1.25 * inch, 2.35 * inch])
    meta_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), _ROW_ALT),
            ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ])
    )
    elements.append(meta_tbl)
    elements.append(Spacer(1, 10))

    # --- Executive Summary & Severity Distribution ---
    counts = report_data.get("severity_counts", {})
    total_vulns = int(counts.get("total", 0))
    elements.append(Paragraph("1. Executive Summary & Severity Distribution", h2_style))
    elements.append(
        Paragraph(
            f"This assessment covers <b>{total_vulns}</b> deduplicated vulnerability finding(s) "
            "within the authorized scope. Findings marked UNVERIFIED reflect automated scanner "
            "output pending analyst validation and should not be assumed exploitable without review.",
            body_style,
        )
    )
    elements.append(Spacer(1, 6))

    sev_rows = [[
        Paragraph("<b>Severity</b>", cell_bold),
        Paragraph("<b>Count</b>", cell_bold),
        Paragraph("<b>Share</b>", cell_bold),
    ]]
    for sev_key in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
        cnt = int(counts.get(sev_key, 0))
        pct = f"{(cnt / total_vulns) * 100:.1f}%" if total_vulns > 0 else "0.0%"
        sev_color = _SEVERITY_COLORS.get(sev_key, colors.black)
        sev_rows.append([
            Paragraph(f"<font color='{_hex_color(sev_color)}'><b>{sev_key}</b></font>", cell_style),
            Paragraph(str(cnt), cell_style),
            Paragraph(pct, cell_style),
        ])
    sev_rows.append([
        Paragraph("<b>TOTAL</b>", cell_bold),
        Paragraph(f"<b>{total_vulns}</b>", cell_bold),
        Paragraph("<b>100.0%</b>" if total_vulns > 0 else "<b>0.0%</b>", cell_bold),
    ])

    sev_tbl = Table(sev_rows, colWidths=[2.5 * inch, 1.5 * inch, 1.5 * inch])
    sev_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), _BRAND_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -2), [colors.white, _ROW_ALT]),
            ("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#e2e8f0")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ])
    )
    elements.append(sev_tbl)
    elements.append(Spacer(1, 10))

    # --- Remediation Overview ---
    rem = report_data.get("remediation_counts", {})
    elements.append(Paragraph("2. Remediation Overview", h2_style))
    rem_rows = [[
        Paragraph("<b>Total Tasks</b>", cell_bold),
        Paragraph("<b>Open</b>", cell_bold),
        Paragraph("<b>In Progress</b>", cell_bold),
        Paragraph("<b>Resolved (Verified)</b>", cell_bold),
        Paragraph("<b>Accepted Risk</b>", cell_bold),
        Paragraph("<b>Overdue</b>", cell_bold),
    ], [
        Paragraph(str(rem.get("total", 0)), cell_style),
        Paragraph(str(rem.get("open", 0)), cell_style),
        Paragraph(str(rem.get("in_progress", 0)), cell_style),
        Paragraph(str(rem.get("resolved", 0)), cell_style),
        Paragraph(str(rem.get("accepted_risk", 0)), cell_style),
        Paragraph(str(rem.get("overdue", 0)), cell_style),
    ]]
    rem_tbl = Table(rem_rows, colWidths=[1.15 * inch, 1.0 * inch, 1.15 * inch, 1.45 * inch, 1.25 * inch, 1.2 * inch])
    rem_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), _BRAND_DARK),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, _BORDER),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(rem_tbl)

    accepted_items = report_data.get("accepted_risk_items", [])
    if accepted_items:
        elements.append(Spacer(1, 6))
        elements.append(Paragraph("<b>Accepted Risk Decisions:</b>", cell_bold))
        for item in accepted_items[:20]:
            elements.append(
                Paragraph(
                    f"• <b>{_safe(item.get('title'))}</b>: {_safe(item.get('reason'), 'Reason documented')}",
                    small_style,
                )
            )

    # --- Vulnerability Details ---
    vulns = report_data.get("vulnerabilities", [])
    elements.append(PageBreak())
    elements.append(Paragraph(f"3. Detailed Vulnerability Findings ({len(vulns)})", h2_style))

    if not vulns:
        elements.append(
            Paragraph("No vulnerability findings were recorded within this report scope.", body_style)
        )
    else:
        header = [
            Paragraph("<b><font color='white'>Finding &amp; Endpoint</font></b>", cell_style),
            Paragraph("<b><font color='white'>Category</font></b>", cell_style),
            Paragraph("<b><font color='white'>Severity</font></b>", cell_style),
            Paragraph("<b><font color='white'>CVSS</font></b>", cell_style),
            Paragraph("<b><font color='white'>Verify / Rem.</font></b>", cell_style),
        ]
        # Limit inline table detail gracefully for huge exports while keeping accurate summary totals
        display_limit = 250
        table_data = [header]
        for v in vulns[:display_limit]:
            cvss_val = v.get("cvss_score")
            cvss_str = f"{float(cvss_val):.1f} ({_safe(v.get('cvss_source'), '')})" if cvss_val is not None else "N/A"
            sev = str(v.get("severity") or "INFORMATIONAL")
            sev_hex = _hex_color(_SEVERITY_COLORS.get(sev, colors.black))
            detail_html = (
                f"<b>{_safe(v.get('title'), max_len=140)}</b><br/>"
                f"<font size='6.5' color='#475569'>{_wrap_break(v.get('affected_url'), max_len=180)}</font>"
            )
            if v.get("description"):
                detail_html += f"<br/><font size='6.5'>Desc: {_safe(v.get('description'), max_len=200)}</font>"
            if v.get("evidence"):
                detail_html += f"<br/><font size='6.5' color='#0f766e'>Evidence: {_safe(v.get('evidence'), max_len=120)}</font>"
            if v.get("remediation"):
                detail_html += f"<br/><font size='6.5' color='#1e40af'>Fix: {_safe(v.get('remediation'), max_len=180)}</font>"

            table_data.append([
                Paragraph(detail_html, cell_style),
                Paragraph(_safe(v.get("category")), cell_style),
                Paragraph(f"<font color='{sev_hex}'><b>{_safe(sev)}</b></font>", cell_style),
                Paragraph(_safe(cvss_str), cell_style),
                Paragraph(
                    f"{_safe(v.get('verification_status'), 'UNVERIFIED')}<br/>"
                    f"<font size='6.5' color='#475569'>Task: {_safe(v.get('remediation_status'), 'None')}</font>",
                    cell_style,
                ),
            ])

        vuln_tbl = Table(
            table_data,
            colWidths=[3.15 * inch, 1.15 * inch, 0.85 * inch, 0.85 * inch, 1.2 * inch],
            repeatRows=1,
        )
        vuln_tbl.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), _BRAND_DARK),
                ("GRID", (0, 0), (-1, -1), 0.4, _BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _ROW_ALT]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ])
        )
        elements.append(vuln_tbl)

        if len(vulns) > display_limit:
            elements.append(Spacer(1, 6))
            elements.append(
                Paragraph(
                    f"<i>Note: Detailed table displays the first {display_limit} prioritized findings out of "
                    f"{len(vulns)} total findings to maintain readability. Executive summary counts include all {len(vulns)} findings.</i>",
                    small_style,
                )
            )

    # --- Recommendations ---
    elements.append(Spacer(1, 14))
    elements.append(Paragraph("4. Security Recommendations", h2_style))
    recs = report_data.get("recommendations", [])
    if not recs:
        recs = [
            "Prioritize triage and analyst verification of CRITICAL and HIGH severity findings first.",
            "Enforce security headers (Content-Security-Policy, X-Content-Type-Options, frame protections).",
            "Re-verify every remediation fix through an authorized OWASP ZAP rescan before closing tasks.",
        ]
    for rec in recs:
        elements.append(Paragraph(f"• {_safe(rec)}", body_style))
        elements.append(Spacer(1, 3))

    doc.build(elements, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
