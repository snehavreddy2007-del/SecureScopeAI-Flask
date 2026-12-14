from io import BytesIO
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def build_scan_pdf(scan, findings) -> BytesIO:
    """Generate a downloadable PDF Security Assessment Report using ReportLab."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"Secure Scope AI Report - {scan.domain}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=20,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        textColor=colors.HexColor("#1E3A8A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyCopy",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1E293B"),
    )

    elements = []
    elements.append(Paragraph("SECURE SCOPE AI — Security Assessment Report", title_style))
    scan_date = (
        scan.created_at.strftime("%Y-%m-%d %H:%M UTC")
        if isinstance(scan.created_at, datetime)
        else str(scan.created_at)
    )
    elements.append(
        Paragraph(
            f"Target Domain: <b>{scan.domain}</b> &nbsp;|&nbsp; Scan Date: {scan_date} &nbsp;|&nbsp; Report ID: #{scan.id}",
            subtitle_style,
        )
    )

    summary_table_data = [
        ["Target URL", scan.final_url],
        ["Security Score", f"{scan.security_score} / 100 ({scan.overall_status})"],
        ["HTTP Status / Latency", f"HTTP {scan.http_status or 'N/A'} / {scan.response_time_ms} ms"],
        [
            "Check Breakdown",
            f"PASS: {scan.passed_count}   |   WARNING: {scan.warning_count}   |   FAIL: {scan.failed_count}",
        ],
    ]
    summary_table = Table(summary_table_data, colWidths=[1.8 * inch, 5.2 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 9.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    elements.append(summary_table)

    if scan.ai_summary:
        elements.append(Paragraph("Executive Security Summary", section_style))
        elements.append(Paragraph(scan.ai_summary.replace("\n", "<br/>"), body_style))

    elements.append(Paragraph("Detailed Security Findings", section_style))

    for idx, finding in enumerate(findings, start=1):
        status_hex = "#16A34A" if finding.status == "PASS" else "#D97706" if finding.status == "WARNING" else "#DC2626"
        header_html = (
            f"<b>{idx}. {finding.title}</b> "
            f"<font color='{status_hex}'><b>[{finding.status}]</b></font> "
            f"(Severity: {finding.severity} | Category: {finding.category})"
        )
        elements.append(Paragraph(header_html, body_style))
        elements.append(Spacer(1, 3))
        elements.append(Paragraph(f"<b>Observation:</b> {finding.description}", body_style))
        if finding.evidence:
            elements.append(Paragraph(f"<b>Evidence:</b> {finding.evidence}", body_style))
        elements.append(Paragraph(f"<b>Recommended Fix:</b> {finding.recommendation}", body_style))
        if finding.ai_explanation:
            elements.append(Paragraph(f"<b>AI Explanation:</b> {finding.ai_explanation}", body_style))
        elements.append(Spacer(1, 10))

    doc.build(elements)
    buffer.seek(0)
    return buffer
