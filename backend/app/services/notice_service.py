import uuid
from docx import Document
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from sqlalchemy.orm import Session
from app.config import settings
from app.models import (
    Officer,
    Investigation,
    OfficerVerification,
    EvidenceRecord,
    ExtractedIdentifier,
    WebsiteRedFlag,
    DraftNotice,
)
from app.services.complaint_service import find_related_complaints
from app.utils.auth import record_audit_log

JUSTIFICATION_TEMPLATES: dict[str, dict[str, str]] = {
    "Fake government website": {
        "template_name": "Template A: Government Portal Impersonation (Sec. 79(3)(b) IT Act)",
        "justification": (
            "Verified investigative findings indicate unauthorised impersonation of a government/public welfare portal "
            "using deceptive branding and non-official payment/verification channels. Under Section 79(3)(b) of the "
            "Information Technology Act, 2000, this draft requests intermediary review regarding unlawful impersonation "
            "and public deception upon formal officer approval."
        ),
    },
    "Fake banking/financial website": {
        "template_name": "Template B: Banking & KYC Credential Phishing (Sec. 79(3)(b) IT Act)",
        "justification": (
            "Verified investigative findings indicate deceptive impersonation of banking/KYC services designed to "
            "harvest sensitive financial credentials or OTPs. Under Section 79(3)(b) of the Information Technology Act, "
            "2000, this draft documents supporting evidence for intermediary access-disabling review upon officer approval."
        ),
    },
    "Phishing website": {
        "template_name": "Template C: Credential Phishing & Deceptive Capture (Sec. 79(3)(b) IT Act)",
        "justification": (
            "Verified investigative findings indicate deceptive credential-capture forms and misleading domain/content "
            "cues. Draft prepared under Section 79(3)(b) of the Information Technology Act, 2000 for authorised "
            "intermediary notice review."
        ),
    },
    "Fake investment/trading website": {
        "template_name": "Template D: Fraudulent Investment / Assured-Return Scheme (Sec. 79(3)(b) IT Act)",
        "justification": (
            "Verified investigative findings indicate fraudulent high-yield/assured-return investment solicitation linked "
            "to correlated citizen complaints and shared UPI/contact infrastructure. Draft prepared under Section 79(3)(b) "
            "of the Information Technology Act, 2000 for authorised officer review."
        ),
    },
    "Cryptocurrency/virtual-asset scam website": {
        "template_name": "Template E: Virtual-Asset / Crypto Fraud Solicitation (Sec. 79(3)(b) IT Act)",
        "justification": (
            "Verified investigative findings indicate deceptive virtual-asset/cryptocurrency investment solicitation "
            "and look-alike domain indicators. Draft prepared under Section 79(3)(b) of the Information Technology Act, 2000."
        ),
    },
    "Fraudulent payment website": {
        "template_name": "Template F: Unauthorised Payment Collection Link / Gateway (Sec. 79(3)(b) IT Act)",
        "justification": (
            "Verified investigative findings indicate suspicious external payment links or unauthorised payment collection "
            "handles linked to reported cyber-fraud complaints. Draft prepared under Section 79(3)(b) of the IT Act, 2000."
        ),
    },
    "Fake loan website": {
        "template_name": "Template G: Advance-Fee Fake Loan Solicitation (Sec. 79(3)(b) IT Act)",
        "justification": (
            "Verified investigative findings indicate deceptive instant-loan processing fee solicitation linked to reported "
            "citizen complaints. Draft prepared under Section 79(3)(b) of the Information Technology Act, 2000."
        ),
    },
    "Fake job/recruitment website": {
        "template_name": "Template H: Fake Recruitment / Fee Collection Portal (Sec. 79(3)(b) IT Act)",
        "justification": (
            "Verified investigative findings indicate unauthorised recruitment impersonation soliciting registration fees. "
            "Draft prepared under Section 79(3)(b) of the Information Technology Act, 2000."
        ),
    },
}

DEFAULT_TEMPLATE = {
    "template_name": "Template Z: General Cyber-Fraud / Unlawful Content Draft (Sec. 79(3)(b) IT Act)",
    "justification": (
        "Verified investigative findings indicate suspected unlawful cyber-fraud activity supported by preserved digital "
        "evidence. Draft prepared under Section 79(3)(b) of the Information Technology Act, 2000 for authorised officer "
        "review prior to any formal issuance."
    ),
}


def select_justification_template(approved_category: str) -> dict[str, str]:
    """Select category-appropriate Section 79(3)(b) justification template based on officer-approved classification."""
    if approved_category in JUSTIFICATION_TEMPLATES:
        return JUSTIFICATION_TEMPLATES[approved_category]
    low = (approved_category or "").lower()
    if "government" in low:
        return JUSTIFICATION_TEMPLATES["Fake government website"]
    if "bank" in low:
        return JUSTIFICATION_TEMPLATES["Fake banking/financial website"]
    if "phish" in low:
        return JUSTIFICATION_TEMPLATES["Phishing website"]
    if "crypto" in low or "virtual-asset" in low:
        return JUSTIFICATION_TEMPLATES["Cryptocurrency/virtual-asset scam website"]
    if "investment" in low or "trading" in low:
        return JUSTIFICATION_TEMPLATES["Fake investment/trading website"]
    if "payment" in low:
        return JUSTIFICATION_TEMPLATES["Fraudulent payment website"]
    if "loan" in low:
        return JUSTIFICATION_TEMPLATES["Fake loan website"]
    if "job" in low or "recruitment" in low:
        return JUSTIFICATION_TEMPLATES["Fake job/recruitment website"]
    return DEFAULT_TEMPLATE


def generate_draft_notice(
    db: Session,
    officer: Officer,
    investigation: Investigation,
    recipient_placeholder: str = "[INTERMEDIARY / NODAL OFFICER PLACEHOLDER]",
    officer_remarks: str = "",
) -> DraftNotice:
    """Requirement (o): Category-Aware Section 79(3)(b) Draft Notice Generator (Human-Verified Gate)."""
    verification = (
        db.query(OfficerVerification)
        .filter(OfficerVerification.investigation_id == investigation.id)
        .order_by(OfficerVerification.id.desc())
        .first()
    )
    if not verification:
        raise ValueError(
            "Human officer verification is required before generating a Section 79(3)(b) draft notice."
        )
    if verification.decision in ("Rejected", "Benign/False Positive") or verification.final_category == "Benign/legitimate":
        raise ValueError(
            f"Cannot generate draft notice for investigation marked '{verification.decision}' / '{verification.final_category}'."
        )

    site = investigation.website
    template = select_justification_template(verification.final_category)
    legal_context = f"[{template['template_name']}] {template['justification']}"

    # Gather identified URLs, handles & payment identifiers
    idents = db.query(ExtractedIdentifier).filter(ExtractedIdentifier.investigation_id == investigation.id).all()
    handles = sorted({
        f"{i.identifier_type.upper()}: {i.normalized_value or i.identifier_value}"
        for i in idents
        if i.identifier_type in ("telegram", "instagram", "facebook", "whatsapp", "upi", "payment_link", "crypto_wallet")
    })

    # Gather verified/active red flags & correlated complaints
    flags = [
        rf.name for rf in db.query(WebsiteRedFlag).filter(WebsiteRedFlag.investigation_id == investigation.id).all()
        if "Rejected" not in (rf.verification_status or "")
    ]
    dna = investigation.fingerprint
    pay_data = (dna.payment_ids_json or {}) if dna else {}
    contact_data = (dna.contact_info_json or {}) if dna else {}
    complaints = find_related_complaints(
        db, site.domain, pay_data.get("upi_ids") or [], contact_data.get("phones") or [], contact_data.get("emails") or []
    )
    comp_refs = [f"{c['complaint_code']} ({c['complainant_district']})" for c in complaints[:5]]

    evidences = db.query(EvidenceRecord).filter(EvidenceRecord.investigation_id == investigation.id).all()
    ev_refs = [f"{e.evidence_code} (SHA-256: {e.sha256_hash})" for e in evidences]
    if comp_refs:
        ev_refs.append(f"Correlated Complaints: {', '.join(comp_refs)}")
    if flags:
        ev_refs.append(f"Supporting Red Flags: {', '.join(flags[:5])}")

    notice_code = f"NOT-79-3B-{uuid.uuid4().hex[:6].upper()}"
    pdf_name = f"Draft_Notice_{notice_code}.pdf"
    docx_name = f"Draft_Notice_{notice_code}.docx"
    pdf_path = settings.notices_dir / pdf_name
    docx_path = settings.notices_dir / docx_name

    # Build PDF Draft
    doc = SimpleDocTemplate(str(pdf_path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm)
    styles = getSampleStyleSheet()
    banner_style = ParagraphStyle("DraftBanner", parent=styles["Heading2"], fontSize=11, textColor=colors.HexColor("#b91c1c"), spaceAfter=8)
    title_style = ParagraphStyle("NotTitle", parent=styles["Heading1"], fontSize=14, textColor=colors.HexColor("#0f172a"), spaceAfter=6)
    body = ParagraphStyle("NotBody", parent=styles["Normal"], fontSize=9.2, leading=13.5, textColor=colors.HexColor("#1e293b"))

    story = [
        Paragraph("DRAFT — FOR AUTHORISED HUMAN REVIEW ONLY (NOT AN ISSUED NOTICE)", banner_style),
        Paragraph("Section 79(3)(b) Draft Notice Template — Information Technology Act, 2000", title_style),
        Spacer(1, 3 * mm),
        Paragraph(f"<b>Draft Reference:</b> {notice_code} | <b>Investigation ID:</b> {investigation.investigation_code}", body),
        Paragraph(f"<b>Selected Justification Template:</b> {template['template_name']}", body),
        Paragraph(f"<b>To (Placeholder):</b> {recipient_placeholder}", body),
        Paragraph(f"<b>Human-Verified By:</b> {officer.full_name} ([DESIGNATION PLACEHOLDER] / {officer.badge_number})", body),
        Spacer(1, 4 * mm),
    ]

    tbl = Table([
        ["Target Domain", site.domain],
        ["Reported / Inspected URL", investigation.final_url or site.url],
        ["Identified Handles / Payment IDs", "\n".join(handles) or "None extracted"],
        ["Human-Verified Category", f"{verification.final_category} (AI Original: {verification.original_ai_category})"],
        ["Officer Decision & Timestamp", f"{verification.decision} ({verification.created_at})"],
        ["Category Justification", template["justification"]],
        ["Supporting Evidence & Complaints", "\n".join(ev_refs) or "[Attach verified evidence references]"],
        ["Officer Remarks", officer_remarks or verification.remarks or "[Officer remarks placeholder]"],
    ], colWidths=[48 * mm, 126 * mm])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("FONTSIZE", (0, 0), (-1, -1), 8.2),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph(
        "<b>IMPORTANT DRAFT NOTICE DISCLAIMER:</b> This document was generated by an automated draft-assistance tool "
        "within CyberSentry using human-verified classification data. It is NOT a legally issued notice and must NOT be "
        "transmitted without formal review, statutory verification, recipient validation, and signature by an authorised officer.",
        body,
    ))
    doc.build(story)

    # Build DOCX Draft
    docx_doc = Document()
    docx_doc.add_heading("DRAFT — FOR AUTHORISED HUMAN REVIEW ONLY (NOT AN ISSUED NOTICE)", level=2)
    docx_doc.add_heading("Draft Notice under Section 79(3)(b), Information Technology Act, 2000", level=1)
    docx_doc.add_paragraph(f"Draft Reference: {notice_code} | Investigation ID: {investigation.investigation_code}")
    docx_doc.add_paragraph(f"Selected Justification Template: {template['template_name']}")
    docx_doc.add_paragraph(f"To (Placeholder): {recipient_placeholder}")
    docx_doc.add_paragraph(f"Reviewing Officer: {officer.full_name} ([DESIGNATION PLACEHOLDER] / {officer.badge_number})")
    docx_doc.add_paragraph(f"Target Domain: {site.domain}")
    docx_doc.add_paragraph(f"Inspected URL: {investigation.final_url or site.url}")
    docx_doc.add_paragraph(f"Human-Verified Classification: {verification.final_category} (Officer Decision: {verification.decision}; AI Original: {verification.original_ai_category})")
    docx_doc.add_paragraph(f"Category Justification: {template['justification']}")
    docx_doc.add_paragraph("Identified Handles & Payment Identifiers:")
    for h in (handles or ["None extracted"]):
        docx_doc.add_paragraph(h, style="List Bullet")
    docx_doc.add_paragraph("Supporting Evidence, Red Flags & Complaint References:")
    for ref in ev_refs:
        docx_doc.add_paragraph(ref, style="List Bullet")
    docx_doc.add_paragraph(f"Officer Remarks: {officer_remarks or verification.remarks or '[Officer remarks placeholder]'}")
    docx_doc.add_paragraph(
        "DISCLAIMER: Draft generated for authorised human review only. Do not send without formal officer verification and signature."
    )
    docx_doc.save(str(docx_path))

    notice_row = DraftNotice(
        notice_code=notice_code,
        investigation_id=investigation.id,
        website_id=site.id,
        verification_id=verification.id,
        created_by=officer.id,
        recipient_placeholder=recipient_placeholder,
        legal_context=legal_context,
        evidence_refs_json=ev_refs,
        draft_status="Draft - Pending Human Review",
        pdf_path=pdf_name,
        docx_path=docx_name,
        officer_remarks=officer_remarks or verification.remarks,
    )
    db.add(notice_row)
    record_audit_log(db, officer, "draft_notice_created", "draft_notice", notice_code, {
        "domain": site.domain,
        "template": template["template_name"],
        "verified_category": verification.final_category,
    })
    db.commit()
    db.refresh(notice_row)
    return notice_row
