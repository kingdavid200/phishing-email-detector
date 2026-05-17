"""PDF and CSV report generation."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

VERDICT_COLOURS = {
    "Legitimate": colors.HexColor("#16a34a"),
    "Suspicious": colors.HexColor("#d97706"),
    "Phishing": colors.HexColor("#dc2626"),
}


def generate_pdf_report(
    risk_score: Any,
    content_features: dict[str, Any],
    url_results: list[dict[str, Any]],
    header_result: dict[str, Any],
    ml_result: Any,
    email_subject: str = "",
) -> bytes:
    """Return a PDF report as bytes."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )

    styles = getSampleStyleSheet()
    elements = []

    title_style = ParagraphStyle(
        "Title",
        parent=styles["Title"],
        fontSize=22,
        textColor=colors.HexColor("#1e293b"),
        spaceAfter=6,
    )
    heading_style = ParagraphStyle(
        "Heading2",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=14,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#374151"),
        spaceAfter=4,
    )
    verdict_colour = VERDICT_COLOURS.get(risk_score.verdict, colors.black)

    # Header
    elements.append(Paragraph("Phishing Email Detector", title_style))
    elements.append(Paragraph("Threat Analysis Report", styles["Normal"]))
    elements.append(Spacer(1, 0.3 * cm))
    elements.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))
    elements.append(Spacer(1, 0.3 * cm))

    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    meta_data = [
        ["Generated", ts],
        ["Email Subject", email_subject or "(no subject)"],
        ["Sender", header_result.get("from", "N/A")],
        ["Date", header_result.get("date", "N/A")],
    ]
    meta_table = Table(meta_data, colWidths=[4 * cm, 13 * cm])
    meta_table.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#64748b")),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    elements.append(meta_table)
    elements.append(Spacer(1, 0.5 * cm))

    # Verdict
    elements.append(Paragraph("Analysis Verdict", heading_style))
    verdict_data = [
        [Paragraph(f"<font size='18' color='{verdict_colour.hexval()}'><b>{risk_score.verdict}</b></font>",
                   styles["Normal"]),
         Paragraph(f"<font size='28' color='{verdict_colour.hexval()}'><b>{risk_score.score}</b>/100</font>",
                   styles["Normal"])],
    ]
    verdict_table = Table(verdict_data, colWidths=[10 * cm, 7 * cm])
    verdict_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("ROUNDEDCORNERS", [4]),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
    ]))
    elements.append(verdict_table)
    elements.append(Spacer(1, 0.5 * cm))

    # Indicators
    elements.append(Paragraph("Triggered Indicators", heading_style))
    if risk_score.breakdown:
        ind_data = [["Indicator", "Detail", "Weight"]]
        for item in risk_score.breakdown:
            ind_data.append([item["indicator"], item["detail"], str(item["weight"])])

        ind_table = Table(ind_data, colWidths=[5 * cm, 10 * cm, 2 * cm])
        ind_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(ind_table)
    else:
        elements.append(Paragraph("No indicators triggered.", body_style))

    elements.append(Spacer(1, 0.5 * cm))

    # Header analysis
    elements.append(Paragraph("Email Authentication", heading_style))
    auth_data = [
        ["Check", "Result"],
        ["SPF", header_result.get("spf", "unknown").upper()],
        ["DKIM", header_result.get("dkim", "unknown").upper()],
        ["DMARC", header_result.get("dmarc", "unknown").upper()],
        ["Sender Mismatch", "Yes" if header_result.get("sender_mismatch") else "No"],
    ]
    auth_table = Table(auth_data, colWidths=[6 * cm, 11 * cm])
    auth_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))
    elements.append(auth_table)
    elements.append(Spacer(1, 0.5 * cm))

    # URLs
    if url_results:
        elements.append(Paragraph("URL Analysis", heading_style))
        url_data = [["URL", "Domain", "Risk Flags"]]
        for u in url_results[:20]:
            flags = "; ".join(u.get("risk_flags", [])) or "None"
            url_data.append([
                Paragraph(u["url"][:60], body_style),
                u.get("domain", "")[:30],
                Paragraph(flags[:100], body_style),
            ])
        url_table = Table(url_data, colWidths=[6 * cm, 4 * cm, 7 * cm])
        url_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#e2e8f0")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        elements.append(url_table)

    # ML
    elements.append(Spacer(1, 0.5 * cm))
    elements.append(Paragraph("Machine Learning Analysis", heading_style))
    if ml_result.model_available:
        elements.append(Paragraph(
            f"Prediction: <b>{ml_result.prediction.title()}</b> | "
            f"Phishing probability: <b>{ml_result.phishing_probability:.1%}</b> | "
            f"Confidence: <b>{ml_result.confidence:.1%}</b>",
            body_style,
        ))
    else:
        elements.append(Paragraph(
            "ML model not available. Run train_model.py to generate model artifacts.",
            body_style,
        ))

    # Footer
    elements.append(Spacer(1, 1 * cm))
    elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#e2e8f0")))
    elements.append(Paragraph(
        "Generated by Phishing Email Detector — For portfolio and educational purposes only.",
        ParagraphStyle("Footer", parent=styles["Normal"], fontSize=7,
                       textColor=colors.HexColor("#94a3b8")),
    ))

    doc.build(elements)
    return buffer.getvalue()


def generate_csv_report(
    risk_score: Any,
    url_results: list[dict[str, Any]],
    header_result: dict[str, Any],
    ml_result: Any,
) -> str:
    """Return a CSV report as a string."""
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["PHISHING EMAIL DETECTOR — ANALYSIS REPORT"])
    writer.writerow(["Generated", datetime.now().isoformat()])
    writer.writerow([])

    writer.writerow(["VERDICT"])
    writer.writerow(["Risk Score", "Verdict"])
    writer.writerow([risk_score.score, risk_score.verdict])
    writer.writerow([])

    writer.writerow(["TRIGGERED INDICATORS"])
    writer.writerow(["Indicator", "Detail", "Weight"])
    for item in risk_score.breakdown:
        writer.writerow([item["indicator"], item["detail"], item["weight"]])
    writer.writerow([])

    writer.writerow(["EMAIL AUTHENTICATION"])
    writer.writerow(["Check", "Result"])
    writer.writerow(["SPF", header_result.get("spf", "unknown")])
    writer.writerow(["DKIM", header_result.get("dkim", "unknown")])
    writer.writerow(["DMARC", header_result.get("dmarc", "unknown")])
    writer.writerow(["Sender Mismatch", header_result.get("sender_mismatch", False)])
    writer.writerow([])

    if url_results:
        writer.writerow(["URL ANALYSIS"])
        writer.writerow(["URL", "Domain", "Shortened", "IP Based", "Bad TLD", "SSL Valid", "Risk Flags"])
        for u in url_results:
            writer.writerow([
                u["url"],
                u.get("domain", ""),
                u.get("is_shortened", False),
                u.get("is_ip_based", False),
                u.get("has_suspicious_tld", False),
                u.get("ssl_valid", True),
                "; ".join(u.get("risk_flags", [])),
            ])
        writer.writerow([])

    writer.writerow(["ML ANALYSIS"])
    writer.writerow(["Prediction", "Phishing Probability", "Confidence", "Model Available"])
    writer.writerow([
        ml_result.prediction,
        ml_result.phishing_probability,
        ml_result.confidence,
        ml_result.model_available,
    ])

    return output.getvalue()
