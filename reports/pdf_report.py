from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle, HRFlowable
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from datetime import datetime
import os


def generate_pdf_report(state, run_dir):

    file_path = os.path.join(run_dir, "threat_report.pdf")

    doc = SimpleDocTemplate(
        file_path,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        "CustomTitle",
        parent=styles["Title"],
        fontSize=16,
        spaceAfter=6,
        textColor=colors.HexColor("#1a1a2e")
    )

    heading_style = ParagraphStyle(
        "CustomHeading",
        parent=styles["Normal"],
        fontSize=11,
        textColor=colors.HexColor("#ffffff"),
        backColor=colors.HexColor("#1a1a2e"),
        padding=6,
        spaceAfter=4
    )

    normal_style = ParagraphStyle(
        "CustomNormal",
        parent=styles["Normal"],
        fontSize=9,
        spaceAfter=3
    )

    content = []

    # ─── TITLE ───────────────────────────────────────────
    content.append(Paragraph(
        "<b>Intelligent Network Packet Analyzer with Threat Scoring</b>",
        title_style
    ))
    content.append(Paragraph(
        "Real-Time Network Traffic Analysis Report",
        styles["Normal"]
    ))
    content.append(Spacer(1, 6))
    content.append(Paragraph(
        f"<b>Generated on:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        normal_style
    ))
    content.append(HRFlowable(width="100%", thickness=2,
                               color=colors.HexColor("#1a1a2e")))
    content.append(Spacer(1, 12))

    # ─── SUMMARY TABLE ───────────────────────────────────
    total     = len(state)
    malicious  = sum(1 for d in state.values() if d["score"] > 60)
    suspicious = sum(1 for d in state.values() if 30 < d["score"] <= 60)
    safe       = sum(1 for d in state.values() if d["score"] <= 30)

    content.append(Paragraph("<b>Summary</b>", styles["Heading2"]))
    content.append(Spacer(1, 6))

    summary_data = [
        ["Total IPs", "Safe", "Suspicious", "Malicious"],
        [str(total), str(safe), str(suspicious), str(malicious)]
    ]

    summary_table = Table(summary_data, colWidths=[120, 120, 120, 120])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, 0),  colors.HexColor("#1a1a2e")),
        ("TEXTCOLOR",   (0, 0), (-1, 0),  colors.white),
        ("FONTNAME",    (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, -1), 10),
        ("ALIGN",       (0, 0), (-1, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.HexColor("#f0f0f0"), colors.white]),
        ("GRID",        (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING",     (0, 0), (-1, -1), 8),
    ]))
    content.append(summary_table)
    content.append(Spacer(1, 20))

    # ─── PER IP DETAILS ──────────────────────────────────
    content.append(Paragraph("<b>Detailed IP Analysis</b>", styles["Heading2"]))
    content.append(Spacer(1, 8))

    for ip, data in state.items():

        # Threat level + color
        score = int(data.get("score", 0))
        if score <= 30:
            level      = "SAFE"
            level_color = colors.HexColor("#27ae60")  # green
        elif score <= 60:
            level      = "SUSPICIOUS"
            level_color = colors.HexColor("#f39c12")  # orange
        else:
            level      = "MALICIOUS"
            level_color = colors.HexColor("#e74c3c")  # red

        # Format sets nicely
        ports_str     = ", ".join(str(p) for p in data.get("ports",     set())) or "N/A"
        services_str  = ", ".join(str(s) for s in data.get("services",  set())) or "Unknown"
        protocols_str = ", ".join(str(p) for p in data.get("protocols", set())) or "Unknown"
        domain        = data.get("domain", "Unknown")
        confidence    = int(data.get("confidence", 0))
        attack        = data.get("attack", "NONE")

        # IP header row with level color
        ip_header_data = [[
            Paragraph(f"<b>IP: {ip}</b>", ParagraphStyle(
                "IPHead", parent=styles["Normal"],
                textColor=colors.white, fontSize=10
            )),
            Paragraph(f"<b>{level}</b>", ParagraphStyle(
                "LevelHead", parent=styles["Normal"],
                textColor=colors.white, fontSize=10,
                alignment=2  # right align
            ))
        ]]

        ip_header_table = Table(ip_header_data, colWidths=[360, 120])
        ip_header_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), level_color),
            ("PADDING",    (0, 0), (-1, -1), 8),
            ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
        ]))
        content.append(ip_header_table)

        # Details table
        details_data = [
            ["Domain",     domain],
            ["Ports",      ports_str],
            ["Services",   services_str],
            ["Protocols",  protocols_str],
            ["Threat Score", f"{score} / 100"],
            ["Confidence", f"{confidence}%"],
            ["Attack Type", attack],
        ]

        details_table = Table(details_data, colWidths=[120, 360])
        details_table.setStyle(TableStyle([
            ("FONTNAME",   (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE",   (0, 0), (-1, -1), 9),
            ("ROWBACKGROUNDS", (0, 0), (-1, -1),
             [colors.HexColor("#f9f9f9"), colors.white]),
            ("GRID",       (0, 0), (-1, -1), 0.3, colors.HexColor("#cccccc")),
            ("PADDING",    (0, 0), (-1, -1), 6),
            ("VALIGN",     (0, 0), (-1, -1), "TOP"),
        ]))
        content.append(details_table)
        content.append(Spacer(1, 12))

    # ─── GRAPH ───────────────────────────────────────────
    img_path = os.path.join(run_dir, "threat_scores.png")
    if os.path.exists(img_path):
        content.append(HRFlowable(width="100%", thickness=1,
                                   color=colors.grey))
        content.append(Spacer(1, 10))
        content.append(Paragraph(
            "<b>Threat Score Graph</b>", styles["Heading2"]
        ))
        content.append(Spacer(1, 8))
        content.append(Image(img_path, width=480, height=280))

    doc.build(content)
    print(f"[+] PDF report saved: {file_path}")