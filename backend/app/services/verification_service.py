from sqlalchemy.orm import Session
from app.models import (
    Officer,
    Investigation,
    WebsiteClassification,
    WebsiteRedFlag,
    OfficerVerification,
    PaymentRiskResult,
)
from app.utils.auth import record_audit_log


def submit_officer_verification(
    db: Session,
    officer: Officer,
    investigation: Investigation,
    decision: str,
    final_category: str,
    remarks: str,
    red_flag_decisions: dict[int, str],
    evidence_refs: list[str],
) -> dict:
    """Requirement (l): Human Verification & Officer Review Panel."""
    cls_row = db.query(WebsiteClassification).filter(
        WebsiteClassification.investigation_id == investigation.id
    ).first()
    original_ai = cls_row.recommended_category if cls_row else investigation.website.category

    # Apply individual red-flag verification decisions
    for rf in db.query(WebsiteRedFlag).filter(WebsiteRedFlag.investigation_id == investigation.id).all():
        if str(rf.id) in red_flag_decisions:
            rf.verification_status = red_flag_decisions[str(rf.id)]
        elif rf.id in red_flag_decisions:
            rf.verification_status = red_flag_decisions[rf.id]
        elif decision in ("Accepted", "Modified"):
            rf.verification_status = "Verified by Officer"
        elif decision == "Benign/False Positive":
            rf.verification_status = "Rejected (False Positive)"

    # Update Payment Risk verification status
    pay_risk = db.query(PaymentRiskResult).filter(
        PaymentRiskResult.investigation_id == investigation.id
    ).first()
    if pay_risk:
        pay_risk.verification_status = f"Officer Reviewed ({decision})"

    # Update Website status if Benign/False Positive
    site = investigation.website
    if decision == "Benign/False Positive" or final_category == "Benign/legitimate":
        site.is_benign_whitelisted = True
        site.intelligence_status = "Whitelisted/Benign"
        site.category = "Benign/legitimate"
    else:
        site.is_benign_whitelisted = False
        site.category = final_category

    ver_row = OfficerVerification(
        website_id=site.id,
        investigation_id=investigation.id,
        officer_id=officer.id,
        original_ai_category=original_ai,
        final_category=final_category,
        decision=decision,
        red_flag_decisions_json=red_flag_decisions,
        remarks=remarks,
        evidence_refs_json=evidence_refs,
    )
    db.add(ver_row)
    db.flush()

    record_audit_log(
        db,
        officer,
        "officer_verification_submitted",
        "investigation",
        investigation.investigation_code,
        {"decision": decision, "original_ai": original_ai, "final_category": final_category},
    )
    db.commit()
    db.refresh(ver_row)

    return {
        "id": ver_row.id,
        "investigation_id": investigation.id,
        "officer_name": officer.full_name,
        "badge_number": officer.badge_number,
        "original_ai_category": ver_row.original_ai_category,
        "final_category": ver_row.final_category,
        "decision": ver_row.decision,
        "remarks": ver_row.remarks,
        "evidence_refs": ver_row.evidence_refs_json or [],
        "created_at": ver_row.created_at.isoformat(),
    }
