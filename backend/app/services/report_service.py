import math
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Drawing, Circle, Line, String, Rect
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image as RLImage
from sqlalchemy.orm import Session
from app.config import settings
from app.models import Investigation, SimilarityResult, Website, EvidenceRecord, FraudCampaign, CampaignRelationship
from app.services.complaint_service import find_related_complaints


def _build_network_drawing(domain: str, linked_domains: list[str], indicators: list[str]) -> Drawing:
    """Render Fraud Relationship Network Diagram using ReportLab Drawing."""
    width, height = 460, 175
    d = Drawing(width, height)
    d.add(Rect(0, 0, width, height, fillColor=colors.HexColor("#0b1220"), strokeColor=colors.HexColor("#1e293b"), strokeWidth=1))

    cx, cy = width / 2.0, height / 2.0
    satellites = [(lbl, "site") for lbl in linked_domains[:3]] + [(ind, "ind") for ind in indicators[:4]]
    total = max(len(satellites), 1)

    for idx, (lbl, kind) in enumerate(satellites):
        angle = (2 * math.pi * idx) / total
        sx = cx + math.cos(angle) * 155
        sy = cy + math.sin(angle) * 58
        d.add(Line(cx, cy, sx, sy, strokeColor=colors.HexColor("#38bdf8"), strokeWidth=1.2))
        fill = colors.HexColor("#0ea5e9") if kind == "site" else colors.HexColor("#f59e0b")
        d.add(Circle(sx, sy, 12, fillColor=fill, strokeColor=colors.white, strokeWidth=1))
        short_lbl = lbl[:24] + ("..." if len(lbl) > 24 else "")
        d.add(String(sx - 35, sy - 22, short_lbl, fontSize=7, fillColor=colors.HexColor("#e2e8f0")))

    d.add(Circle(cx, cy, 18, fillColor=colors.HexColor("#ef4444"), strokeColor=colors.white, strokeWidth=1.5))
    d.add(String(cx - 42, cy - 28, domain[:26], fontSize=8, fillColor=colors.white))
    d.add(String(10, height - 14, "Red: Target Website | Blue: Linked Website | Amber: Shared Identifier", fontSize=7.5, fillColor=colors.HexColor("#94a3b8")))
    return d


def generate_investigation_pdf(db: Session, investigation: Investigation) -> Path:
    """Generate ReportLab Investigation Evidence PDF Report."""
    website = investigation.website
    dna = investigation.fingerprint
    officer = investigation.officer

    pdf_filename = f"ScamTrace_Report_{investigation.investigation_code}.pdf"
    pdf_path = settings.reports_dir / pdf_filename

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("STTitle", parent=styles["Heading1"], fontSize=16, textColor=colors.HexColor("#0f172a"), spaceAfter=4)
    sub_style = ParagraphStyle("STSub", parent=styles["Normal"], fontSize=9.5, textColor=colors.HexColor("#475569"), spaceAfter=10)
    h2_style = ParagraphStyle("STH2", parent=styles["Heading2"], fontSize=11.5, textColor=colors.HexColor("#0369a1"), spaceBefore=10, spaceAfter=5)
    body_style = ParagraphStyle("STBody", parent=styles["Normal"], fontSize=9, leading=13, textColor=colors.HexColor("#1e293b"))
    mono_style = ParagraphStyle("STMono", parent=styles["Code"], fontSize=7.5, leading=10, textColor=colors.HexColor("#0f172a"))

    story = []
    story.append(Paragraph("ScamTrace AI - Cyber Patrolling &amp; Digital Intelligence Report", title_style))
    story.append(Paragraph("TN Police Hackathon 2026 | Evidence-Based Cyber Investigation Summary", sub_style))

    # 1-3: Investigation & Website Details
    meta_rows = [
        ["Investigation ID", investigation.investigation_code, "Officer", f"{officer.full_name} ({officer.badge_number})"],
        ["Target Domain", website.domain, "Website Name", website.website_name or "N/A"],
        ["Target URL", website.url, "Category", website.category],
        ["Scan Timestamp", str(investigation.completed_at or investigation.created_at), "Risk Level", f"{investigation.risk_level} ({investigation.risk_score}/100)"],
    ]
    meta_tbl = Table(meta_rows, colWidths=[30 * mm, 62 * mm, 28 * mm, 58 * mm])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("FONTSIZE", (0, 0), (-1, -1), 8.2),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(meta_tbl)

    # 4: Scam DNA Fingerprint
    story.append(Paragraph("1. Scam DNA Digital Fingerprint", h2_style))
    if dna:
        pay = dna.payment_ids_json or {}
        contact = dna.contact_info_json or {}
        tech = dna.technical_info_json or {}
        dna_rows = [
            ["Top Keywords", ", ".join((dna.top_keywords_json or [])[:8]) or "None"],
            ["DOM Structure", f"Forms: {dna.form_count} | Nav Links: {dna.nav_link_count} | Headings: {', '.join((dna.heading_structure_json or [])[:6])}"],
            ["Visual Hashes", f"pHash: {dna.phash_value or 'N/A'} | dHash: {dna.dhash_value or 'N/A'}"],
            ["Payment IDs", f"UPI: {', '.join(pay.get('upi_ids') or []) or 'None'} | Refs: {', '.join(pay.get('payment_refs') or []) or 'None'}"],
            ["Contact Info", f"Phones: {', '.join(contact.get('phones') or []) or 'None'} | Emails: {', '.join(contact.get('emails') or []) or 'None'}"],
            ["Technical Info", tech.get("status_note") or "Unavailable"],
        ]
        dna_tbl = Table(dna_rows, colWidths=[35 * mm, 143 * mm])
        dna_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(dna_tbl)

        if dna.screenshot_path:
            shot_file = settings.screenshots_dir / dna.screenshot_path
            if shot_file.exists():
                story.append(Spacer(1, 4 * mm))
                story.append(Paragraph("Captured Isolated Read-Only Screenshot:", body_style))
                story.append(RLImage(str(shot_file), width=120 * mm, height=75 * mm))
    else:
        story.append(Paragraph("No Scam DNA fingerprint recorded yet for this investigation.", body_style))

    # 5-6: Similarity Results & Matching Identifiers
    story.append(Paragraph("2. Cross-Site Similarity Analysis", h2_style))
    sims = (
        db.query(SimilarityResult)
        .filter(
            (SimilarityResult.website_a_id == website.id) | (SimilarityResult.website_b_id == website.id)
        )
        .order_by(SimilarityResult.overall_score.desc())
        .all()
    )
    sites_map = {w.id: w for w in db.query(Website).all()}
    seen_other = set()
    sim_rows = [["Compared Domain", "Text (25%)", "Struct (20%)", "Visual (20%)", "Pay (20%)", "Contact (10%)", "Tech (5%)", "Overall"]]
    linked_domains: list[str] = []

    for s in sims:
        other_id = s.website_b_id if s.website_a_id == website.id else s.website_a_id
        if other_id in seen_other:
            continue
        seen_other.add(other_id)
        other_site = sites_map.get(other_id)
        other_domain = other_site.domain if other_site else str(other_id)
        if float(s.overall_score) >= 35.0:
            linked_domains.append(other_domain)
        sim_rows.append([
            other_domain,
            f"{s.text_score}%",
            f"{s.structure_score}%",
            f"{s.visual_score}%",
            f"{s.payment_score}%",
            f"{s.contact_score}%",
            f"{s.technical_score}%",
            f"{s.overall_score}%",
        ])

    if len(sim_rows) > 1:
        sim_tbl = Table(sim_rows, colWidths=[38 * mm, 20 * mm, 20 * mm, 20 * mm, 20 * mm, 22 * mm, 18 * mm, 20 * mm])
        sim_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("FONTSIZE", (0, 0), (-1, -1), 7.8),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(sim_tbl)
    else:
        story.append(Paragraph("No cross-website similarity records available yet.", body_style))

    # 7: Related Complaint Records
    story.append(Paragraph("3. Related Citizen Complaint Correlation", h2_style))
    pay_data = (dna.payment_ids_json or {}) if dna else {}
    contact_data = (dna.contact_info_json or {}) if dna else {}
    complaints = find_related_complaints(
        db,
        website.domain,
        pay_data.get("upi_ids") or [],
        contact_data.get("phones") or [],
        contact_data.get("emails") or [],
    )
    if complaints:
        comp_rows = [["Complaint ID", "District", "Category", "Amount (INR)", "Matching Evidence"]]
        for c in complaints:
            comp_rows.append([
                c["complaint_code"],
                c["complainant_district"],
                c["complaint_category"],
                f"Rs. {c['amount_reported_inr']:,.0f}",
                "; ".join(c["matching_evidence"]),
            ])
        comp_tbl = Table(comp_rows, colWidths=[28 * mm, 32 * mm, 34 * mm, 24 * mm, 60 * mm])
        comp_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7c2d12")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(comp_tbl)
    else:
        story.append(Paragraph("No related citizen complaints matched.", body_style))

    # 8: Fraud Network Visualization
    story.append(Paragraph("4. Fraud Network Cluster Visualization", h2_style))
    indicators = (pay_data.get("upi_ids") or []) + (contact_data.get("phones") or [])
    story.append(_build_network_drawing(website.domain, linked_domains, indicators))
    campaigns = db.query(FraudCampaign).all()
    if campaigns:
        for camp in campaigns[:2]:
            story.append(Paragraph(f"Cluster {camp.campaign_code}: {camp.campaign_name} - {camp.summary}", body_style))

    # 9: Risk Assessment
    story.append(Paragraph("5. Explainable Risk Assessment", h2_style))
    story.append(Paragraph(investigation.risk_summary or "Pending risk evaluation.", body_style))
    story.append(Paragraph(f"Recommended Review: {investigation.recommended_action or 'Standard review'}", body_style))

    # 10: SHA-256 Evidence Hashes
    story.append(Paragraph("6. Evidence Integrity &amp; SHA-256 Hashes", h2_style))
    evidences = db.query(EvidenceRecord).filter(EvidenceRecord.investigation_id == investigation.id).all()
    if evidences:
        for ev in evidences:
            story.append(
                Paragraph(
                    f"{ev.evidence_code} | Type: {ev.artifact_type} | Status: {ev.verification_status} | Collected: {ev.collected_at}<br/>SHA-256: {ev.sha256_hash}",
                    mono_style,
                )
            )
    else:
        story.append(Paragraph("No evidence records attached.", body_style))

    # 11: Investigation Notes
    story.append(Paragraph("7. Investigating Officer Notes", h2_style))
    story.append(Paragraph(investigation.notes or "No additional officer notes recorded.", body_style))

    # 12: Disclaimer
    story.append(Paragraph("8. Legal &amp; Investigative Disclaimer", h2_style))
    story.append(
        Paragraph(
            "IMPORTANT DISCLAIMER: Similarity scores, Scam DNA fingerprints, network cluster links, and SHA-256 hashes "
            "generated by ScamTrace AI are investigative leads intended solely to assist authorised human officers. "
            "Similarity or technical linkage does NOT prove common ownership, website authenticity, or criminal liability.",
            body_style,
        )
    )

    doc.build(story)
    return pdf_path
