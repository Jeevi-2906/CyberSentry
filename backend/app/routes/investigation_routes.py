from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import (
    Officer,
    Investigation,
    DomainIntelligence,
    PaymentIntelligence,
    PaymentRiskResult,
    WebsiteRedFlag,
    WebsiteClassification,
    OfficerVerification,
    BlacklistCheck,
    IntelligenceMatch,
    DraftNotice,
)
from app.schemas import ScanRequest, InvestigationNotesUpdate
from app.services.investigation_service import run_scan_batch, get_sample_website_catalog
from app.services.complaint_service import find_related_complaints
from app.utils.auth import get_current_officer, require_permission

router = APIRouter(prefix="/api/investigations", tags=["Investigations"])


@router.get("/samples")
def list_samples(_: Officer = Depends(get_current_officer)):
    return {"samples": get_sample_website_catalog()}


@router.post("/scan")
def scan_websites(
    payload: ScanRequest,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("scan")),
):
    try:
        targets = [t.model_dump() for t in payload.targets]
        return run_scan_batch(db, officer, targets)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc


@router.get("")
def list_investigations(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(Investigation).order_by(Investigation.id.desc()).all()
    ver_inv_ids = {v.investigation_id for v in db.query(OfficerVerification).all()}
    pay_risks = {p.investigation_id: p for p in db.query(PaymentRiskResult).all()}
    cls_map = {c.investigation_id: c for c in db.query(WebsiteClassification).all()}

    return {
        "investigations": [
            {
                "id": inv.id,
                "investigation_code": inv.investigation_code,
                "website_id": inv.website_id,
                "domain": inv.website.domain,
                "website_name": inv.website.website_name,
                "url": inv.final_url or inv.website.url,
                "category": inv.website.category,
                "intelligence_status": inv.website.intelligence_status,
                "status": inv.status,
                "inspection_status": inv.inspection_status,
                "risk_score": float(inv.risk_score),
                "risk_level": inv.risk_level,
                "red_flag_percentage": float(inv.red_flag_percentage or 0.0),
                "payment_risk_score": float(pay_risks[inv.id].payment_risk_score) if inv.id in pay_risks else 0.0,
                "payment_risk_level": pay_risks[inv.id].payment_risk_level if inv.id in pay_risks else "Low",
                "ai_category": cls_map[inv.id].recommended_category if inv.id in cls_map else inv.website.category,
                "verified": inv.id in ver_inv_ids,
                "risk_summary": inv.risk_summary,
                "recommended_action": inv.recommended_action,
                "notes": inv.notes,
                "scan_duration_ms": inv.scan_duration_ms,
                "created_at": inv.created_at.isoformat(),
                "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
                "screenshot_path": inv.fingerprint.screenshot_path if inv.fingerprint else None,
            }
            for inv in rows
        ]
    }


@router.get("/{investigation_id}")
def get_investigation_detail(
    investigation_id: int,
    db: Session = Depends(get_db),
    _: Officer = Depends(get_current_officer),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    dna = inv.fingerprint
    pay_data = (dna.payment_ids_json or {}) if dna else {}
    contact_data = (dna.contact_info_json or {}) if dna else {}
    related_complaints = find_related_complaints(
        db,
        inv.website.domain,
        pay_data.get("upi_ids") or [],
        contact_data.get("phones") or [],
        contact_data.get("emails") or [],
    )

    dom_intel = db.query(DomainIntelligence).filter(DomainIntelligence.investigation_id == inv.id).first()
    pay_intel = db.query(PaymentIntelligence).filter(PaymentIntelligence.investigation_id == inv.id).first()
    pay_risk = db.query(PaymentRiskResult).filter(PaymentRiskResult.investigation_id == inv.id).first()
    red_flags = db.query(WebsiteRedFlag).filter(WebsiteRedFlag.investigation_id == inv.id).all()
    cls_row = db.query(WebsiteClassification).filter(WebsiteClassification.investigation_id == inv.id).first()
    verifications = db.query(OfficerVerification).filter(OfficerVerification.investigation_id == inv.id).order_by(OfficerVerification.id.desc()).all()
    bl_checks = db.query(BlacklistCheck).filter(BlacklistCheck.investigation_id == inv.id).all()
    corr_matches = db.query(IntelligenceMatch).filter(
        IntelligenceMatch.source_entity_type == "website",
        IntelligenceMatch.source_entity_id == inv.website_id,
    ).order_by(IntelligenceMatch.id.desc()).all()
    notices = db.query(DraftNotice).filter(DraftNotice.investigation_id == inv.id).order_by(DraftNotice.id.desc()).all()

    return {
        "investigation": {
            "id": inv.id,
            "investigation_code": inv.investigation_code,
            "status": inv.status,
            "original_url": inv.original_url or inv.website.url,
            "final_url": inv.final_url or inv.website.url,
            "redirect_history": inv.redirect_history_json or [],
            "http_status": inv.http_status,
            "page_title": inv.page_title,
            "inspection_status": inv.inspection_status,
            "failure_reason": inv.failure_reason,
            "forms_analysis": inv.forms_analysis_json or {},
            "risk_score": float(inv.risk_score),
            "risk_level": inv.risk_level,
            "total_criteria_count": inv.total_criteria_count,
            "red_flag_count": inv.red_flag_count,
            "red_flag_percentage": float(inv.red_flag_percentage or 0.0),
            "evidence_coverage_pct": float(inv.evidence_coverage_pct or 0.0),
            "scoring_version": inv.scoring_version,
            "risk_summary": inv.risk_summary,
            "recommended_action": inv.recommended_action,
            "notes": inv.notes,
            "scan_duration_ms": inv.scan_duration_ms,
            "created_at": inv.created_at.isoformat(),
            "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
            "officer": inv.officer.full_name,
            "website": {
                "id": inv.website.id,
                "domain": inv.website.domain,
                "url": inv.website.url,
                "website_name": inv.website.website_name,
                "category": inv.website.category,
                "intelligence_status": inv.website.intelligence_status,
                "is_sample": inv.website.is_sample,
            },
            "fingerprint": {
                "text_summary": dna.text_summary,
                "top_keywords": dna.top_keywords_json,
                "html_tag_distribution": dna.html_tag_distribution_json,
                "heading_structure": dna.heading_structure_json,
                "form_count": dna.form_count,
                "nav_link_count": dna.nav_link_count,
                "dom_signature": dna.dom_signature,
                "phash_value": dna.phash_value,
                "dhash_value": dna.dhash_value,
                "screenshot_path": dna.screenshot_path,
                "payment_ids": dna.payment_ids_json,
                "contact_info": dna.contact_info_json,
                "technical_info": dna.technical_info_json,
                "evidence_coverage": dna.evidence_coverage_json,
            } if dna else None,
            "domain_intelligence": {
                "registrar": dom_intel.registrar,
                "registration_date": dom_intel.registration_date,
                "expiry_date": dom_intel.expiry_date,
                "abuse_contact": dom_intel.abuse_contact,
                "a_records": dom_intel.a_records_json or [],
                "aaaa_records": dom_intel.aaaa_records_json or [],
                "ns_records": dom_intel.ns_records_json or [],
                "mx_records": dom_intel.mx_records_json or [],
                "resolved_ips": dom_intel.resolved_ips_json or [],
                "hosting_org": dom_intel.hosting_org,
                "asn_info": dom_intel.asn_info,
                "cdn_proxy_indicators": dom_intel.cdn_proxy_indicators_json or [],
                "ssl_issuer": dom_intel.ssl_issuer,
                "ssl_subject": dom_intel.ssl_subject,
                "ssl_not_after": dom_intel.ssl_not_after,
                "data_sources": dom_intel.data_sources_json or [],
                "unavailable_fields": dom_intel.unavailable_fields_json or [],
                "lookup_errors": dom_intel.lookup_errors_json or [],
                "retrieved_at": dom_intel.retrieved_at.isoformat(),
            } if dom_intel else None,
            "payment_intelligence": {
                "payment_methods": pay_intel.payment_methods_json or [],
                "upi_ids": pay_intel.upi_ids_json or [],
                "beneficiary_names": pay_intel.beneficiary_names_json or [],
                "gateway_names": pay_intel.gateway_names_json or [],
                "gateway_domains": pay_intel.gateway_domains_json or [],
                "payment_urls": pay_intel.payment_urls_json or [],
                "qr_indicators": pay_intel.qr_indicators_json or [],
                "red_flags": pay_intel.red_flags_json or [],
                "evidence_locations": pay_intel.evidence_locations_json or [],
            } if pay_intel else None,
            "payment_risk": {
                "payment_risk_score": float(pay_risk.payment_risk_score),
                "payment_risk_level": pay_risk.payment_risk_level,
                "methods_count": pay_risk.methods_count,
                "identifiers_count": pay_risk.identifiers_count,
                "red_flag_count": pay_risk.red_flag_count,
                "breakdown": pay_risk.breakdown_json or [],
                "scoring_version": pay_risk.scoring_version,
                "verification_status": pay_risk.verification_status,
            } if pay_risk else None,
            "red_flags": [
                {
                    "id": rf.id,
                    "name": rf.name,
                    "category": rf.category,
                    "severity": rf.severity,
                    "weight": float(rf.weight),
                    "explanation": rf.explanation,
                    "evidence": rf.evidence,
                    "source": rf.source,
                    "verification_status": rf.verification_status,
                    "detected_at": rf.detected_at.isoformat(),
                }
                for rf in red_flags
            ],
            "classification": {
                "recommended_category": cls_row.recommended_category,
                "confidence": float(cls_row.confidence),
                "reasons": cls_row.reasons_json or [],
                "supporting_evidence": cls_row.supporting_evidence_json or [],
                "is_ai_assisted": cls_row.is_ai_assisted,
                "llm_status": cls_row.llm_status,
            } if cls_row else None,
            "verifications": [
                {
                    "id": v.id,
                    "officer_id": v.officer_id,
                    "original_ai_category": v.original_ai_category,
                    "final_category": v.final_category,
                    "decision": v.decision,
                    "remarks": v.remarks,
                    "evidence_refs": v.evidence_refs_json or [],
                    "created_at": v.created_at.isoformat(),
                }
                for v in verifications
            ],
            "blacklist_checks": [
                {
                    "id": b.id,
                    "matched_indicator": b.matched_indicator,
                    "status": b.status,
                    "source_name": b.source_name,
                    "is_demo_match": b.is_demo_match,
                    "match_reason": b.match_reason,
                    "checked_at": b.checked_at.isoformat(),
                }
                for b in bl_checks
            ],
            "correlation_matches": [
                {
                    "id": m.id,
                    "original_indicator": m.original_indicator,
                    "matched_indicator": m.matched_indicator,
                    "match_type": m.match_type,
                    "similarity_score": float(m.similarity_score),
                    "intelligence_status": m.intelligence_status,
                    "explanation": m.explanation,
                    "match_timestamp": m.created_at.isoformat(),
                }
                for m in corr_matches[:30]
            ],
            "draft_notices": [
                {
                    "id": n.id,
                    "notice_code": n.notice_code,
                    "draft_status": n.draft_status,
                    "created_at": n.created_at.isoformat(),
                }
                for n in notices
            ],
            "related_complaints": related_complaints,
            "evidence_records": [
                {
                    "id": ev.id,
                    "evidence_code": ev.evidence_code,
                    "artifact_type": ev.artifact_type,
                    "sha256_hash": ev.sha256_hash,
                    "verification_status": ev.verification_status,
                    "collected_at": ev.collected_at.isoformat(),
                }
                for ev in inv.evidence_records
            ],
        }
    }


@router.patch("/{investigation_id}/notes")
def update_investigation_notes(
    investigation_id: int,
    payload: InvestigationNotesUpdate,
    db: Session = Depends(get_db),
    _: Officer = Depends(require_permission("verify")),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    inv.notes = payload.notes
    db.commit()
    return {"message": "Investigation notes saved", "notes": inv.notes}
