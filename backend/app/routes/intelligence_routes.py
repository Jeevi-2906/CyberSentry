from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session
from app.algorithms.classification_engine import SUPPORTED_CATEGORIES
from app.config import settings
from app.database import get_db
from app.models import (
    Officer,
    Website,
    Investigation,
    DomainIntelligence,
    BlacklistRecord,
    BlacklistCheck,
    PaymentIntelligence,
    PaymentRiskResult,
    WebsiteRedFlag,
    WebsiteClassification,
    OfficerVerification,
    DraftNotice,
    MonitoringTarget,
    MonitoringHistory,
    AuditLog,
)
from app.schemas import (
    OfficerVerificationRequest,
    DraftNoticeRequest,
    MonitoringCreateRequest,
    BlacklistCreateRequest,
)
from app.services.monitoring_service import run_monitoring_check, export_monitoring_csv, export_monitoring_xlsx
from app.services.notice_service import generate_draft_notice
from app.services.verification_service import submit_officer_verification
from app.utils.auth import get_current_officer, require_permission, record_audit_log

router = APIRouter(prefix="/api", tags=["Intelligence, Verification, Notices & Monitoring"])


@router.get("/domain-intel")
def list_domain_intelligence(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(DomainIntelligence).order_by(DomainIntelligence.id.desc()).all()
    return {
        "records": [
            {
                "id": d.id,
                "website_id": d.website_id,
                "investigation_id": d.investigation_id,
                "domain": d.domain,
                "registrar": d.registrar,
                "registration_date": d.registration_date,
                "expiry_date": d.expiry_date,
                "abuse_contact": d.abuse_contact,
                "a_records": d.a_records_json or [],
                "aaaa_records": d.aaaa_records_json or [],
                "ns_records": d.ns_records_json or [],
                "mx_records": d.mx_records_json or [],
                "resolved_ips": d.resolved_ips_json or [],
                "hosting_org": d.hosting_org,
                "asn_info": d.asn_info,
                "cdn_proxy_indicators": d.cdn_proxy_indicators_json or [],
                "ssl_issuer": d.ssl_issuer,
                "ssl_subject": d.ssl_subject,
                "ssl_not_after": d.ssl_not_after,
                "data_sources": d.data_sources_json or [],
                "unavailable_fields": d.unavailable_fields_json or [],
                "lookup_errors": d.lookup_errors_json or [],
                "retrieved_at": d.retrieved_at.isoformat(),
            }
            for d in rows
        ]
    }


@router.get("/blacklist")
def list_blacklist_and_checks(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    records = db.query(BlacklistRecord).order_by(BlacklistRecord.id.desc()).all()
    checks = db.query(BlacklistCheck).order_by(BlacklistCheck.id.desc()).limit(100).all()
    sites = {w.id: w.domain for w in db.query(Website).all()}
    return {
        "records": [
            {
                "id": r.id,
                "indicator_type": r.indicator_type,
                "indicator_value": r.indicator_value,
                "status": r.status,
                "source_name": r.source_name,
                "source_reliability": r.source_reliability,
                "is_demo_record": bool(r.is_demo_record),
                "reason": r.reason,
                "previous_action": r.previous_action,
                "created_at": r.created_at.isoformat(),
            }
            for r in records
        ],
        "checks": [
            {
                "id": c.id,
                "website_id": c.website_id,
                "domain": sites.get(c.website_id, str(c.website_id)),
                "matched_indicator": c.matched_indicator,
                "status": c.status,
                "source_name": c.source_name,
                "is_demo_match": bool(c.is_demo_match),
                "match_reason": c.match_reason,
                "checked_at": c.checked_at.isoformat(),
            }
            for c in checks
        ],
    }


@router.post("/blacklist")
def add_blacklist_entry(
    payload: BlacklistCreateRequest,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("verify")),
):
    rec = BlacklistRecord(
        indicator_type=payload.indicator_type.lower(),
        indicator_value=payload.indicator_value.strip().lower(),
        status=payload.status,
        source_name=payload.source_name,
        source_reliability="Officer Demo Entry",
        is_demo_record=True,
        reason=payload.reason,
    )
    db.add(rec)
    record_audit_log(db, officer, "blacklist_entry_added", "blacklist", payload.indicator_value)
    db.commit()
    db.refresh(rec)
    return {"id": rec.id, "message": "Demo blacklist entry added"}


@router.get("/payment-intel")
def list_payment_intelligence(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    items = db.query(PaymentIntelligence).order_by(PaymentIntelligence.id.desc()).all()
    risks = {r.investigation_id: r for r in db.query(PaymentRiskResult).all()}
    sites = {w.id: w.domain for w in db.query(Website).all()}
    return {
        "payment_analyses": [
            {
                "id": p.id,
                "website_id": p.website_id,
                "investigation_id": p.investigation_id,
                "domain": sites.get(p.website_id, str(p.website_id)),
                "payment_methods": p.payment_methods_json or [],
                "upi_ids": p.upi_ids_json or [],
                "beneficiary_names": p.beneficiary_names_json or [],
                "gateway_names": p.gateway_names_json or [],
                "gateway_domains": p.gateway_domains_json or [],
                "payment_urls": p.payment_urls_json or [],
                "qr_indicators": p.qr_indicators_json or [],
                "red_flags": p.red_flags_json or [],
                "evidence_locations": p.evidence_locations_json or [],
                "payment_risk": {
                    "score": float(risks[p.investigation_id].payment_risk_score),
                    "level": risks[p.investigation_id].payment_risk_level,
                    "red_flag_count": risks[p.investigation_id].red_flag_count,
                    "breakdown": risks[p.investigation_id].breakdown_json or [],
                    "scoring_version": risks[p.investigation_id].scoring_version,
                    "verification_status": risks[p.investigation_id].verification_status,
                } if p.investigation_id in risks else None,
                "created_at": p.created_at.isoformat(),
            }
            for p in items
        ]
    }


@router.get("/risk-assessments")
def list_risk_and_classification(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    invs = db.query(Investigation).filter(Investigation.status == "completed").order_by(Investigation.id.desc()).all()
    cls_map = {c.investigation_id: c for c in db.query(WebsiteClassification).all()}
    pay_map = {p.investigation_id: p for p in db.query(PaymentRiskResult).all()}
    rf_by_inv: dict[int, list] = {}
    for rf in db.query(WebsiteRedFlag).all():
        rf_by_inv.setdefault(rf.investigation_id, []).append({
            "id": rf.id,
            "name": rf.name,
            "category": rf.category,
            "severity": rf.severity,
            "weight": float(rf.weight),
            "explanation": rf.explanation,
            "evidence": rf.evidence,
            "source": rf.source,
            "verification_status": rf.verification_status,
        })

    return {
        "supported_categories": SUPPORTED_CATEGORIES,
        "assessments": [
            {
                "investigation_id": inv.id,
                "investigation_code": inv.investigation_code,
                "website_id": inv.website_id,
                "domain": inv.website.domain,
                "website_risk_score": float(inv.risk_score),
                "website_risk_level": inv.risk_level,
                "red_flag_percentage": float(inv.red_flag_percentage or 0.0),
                "red_flag_count": inv.red_flag_count,
                "total_criteria_count": inv.total_criteria_count,
                "evidence_coverage_pct": float(inv.evidence_coverage_pct or 0.0),
                "scoring_version": inv.scoring_version,
                "payment_risk_score": float(pay_map[inv.id].payment_risk_score) if inv.id in pay_map else 0.0,
                "payment_risk_level": pay_map[inv.id].payment_risk_level if inv.id in pay_map else "Low",
                "classification": {
                    "recommended_category": cls_map[inv.id].recommended_category,
                    "confidence": float(cls_map[inv.id].confidence),
                    "reasons": cls_map[inv.id].reasons_json or [],
                    "supporting_evidence": cls_map[inv.id].supporting_evidence_json or [],
                    "llm_status": cls_map[inv.id].llm_status,
                } if inv.id in cls_map else None,
                "red_flags": rf_by_inv.get(inv.id, []),
                "risk_summary": inv.risk_summary,
            }
            for inv in invs
        ],
    }


@router.get("/verifications")
def list_verifications(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(OfficerVerification).order_by(OfficerVerification.id.desc()).all()
    sites = {w.id: w.domain for w in db.query(Website).all()}
    officers = {o.id: f"{o.full_name} ({o.badge_number})" for o in db.query(Officer).all()}
    return {
        "supported_categories": SUPPORTED_CATEGORIES,
        "verifications": [
            {
                "id": v.id,
                "investigation_id": v.investigation_id,
                "website_id": v.website_id,
                "domain": sites.get(v.website_id, str(v.website_id)),
                "officer": officers.get(v.officer_id, str(v.officer_id)),
                "original_ai_category": v.original_ai_category,
                "final_category": v.final_category,
                "decision": v.decision,
                "remarks": v.remarks,
                "evidence_refs": v.evidence_refs_json or [],
                "created_at": v.created_at.isoformat(),
            }
            for v in rows
        ],
    }


@router.post("/verifications/{investigation_id}")
def verify_investigation(
    investigation_id: int,
    payload: OfficerVerificationRequest,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("verify")),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return submit_officer_verification(
        db=db,
        officer=officer,
        investigation=inv,
        decision=payload.decision,
        final_category=payload.final_category,
        remarks=payload.remarks,
        red_flag_decisions=payload.red_flag_decisions,
        evidence_refs=payload.evidence_refs,
    )


@router.get("/notices")
def list_draft_notices(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(DraftNotice).order_by(DraftNotice.id.desc()).all()
    sites = {w.id: w.domain for w in db.query(Website).all()}
    return {
        "notices": [
            {
                "id": n.id,
                "notice_code": n.notice_code,
                "investigation_id": n.investigation_id,
                "website_id": n.website_id,
                "domain": sites.get(n.website_id, str(n.website_id)),
                "recipient_placeholder": n.recipient_placeholder,
                "legal_context": n.legal_context,
                "evidence_refs": n.evidence_refs_json or [],
                "draft_status": n.draft_status,
                "officer_remarks": n.officer_remarks,
                "created_at": n.created_at.isoformat(),
            }
            for n in rows
        ]
    }


@router.post("/notices/draft")
def create_draft_notice(
    payload: DraftNoticeRequest,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("draft_notice")),
):
    inv = db.query(Investigation).filter(Investigation.id == payload.investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    try:
        n = generate_draft_notice(db, officer, inv, payload.recipient_placeholder, payload.officer_remarks)
        return {
            "id": n.id,
            "notice_code": n.notice_code,
            "draft_status": n.draft_status,
            "pdf_path": n.pdf_path,
            "docx_path": n.docx_path,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/notices/{notice_id}/approve")
def approve_draft_notice(
    notice_id: int,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("approve_notice")),
):
    n = db.query(DraftNotice).filter(DraftNotice.id == notice_id).first()
    if not n:
        raise HTTPException(status_code=404, detail="Draft notice not found")
    n.draft_status = f"Approved for Filing by {officer.badge_number}"
    record_audit_log(db, officer, "draft_notice_approved", "draft_notice", n.notice_code)
    db.commit()
    return {"id": n.id, "draft_status": n.draft_status}


@router.get("/notices/{notice_id}/download/{fmt}")
def download_draft_notice(
    notice_id: int,
    fmt: str,
    db: Session = Depends(get_db),
    _: Officer = Depends(get_current_officer),
):
    n = db.query(DraftNotice).filter(DraftNotice.id == notice_id).first()
    if not n:
        raise HTTPException(status_code=404, detail="Draft notice not found")
    if fmt == "pdf" and n.pdf_path:
        path = settings.notices_dir / n.pdf_path
        return FileResponse(path=str(path), media_type="application/pdf", filename=n.pdf_path)
    if fmt == "docx" and n.docx_path:
        path = settings.notices_dir / n.docx_path
        return FileResponse(
            path=str(path),
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            filename=n.docx_path,
        )
    raise HTTPException(status_code=400, detail="Unsupported format. Use pdf or docx.")


@router.get("/monitoring")
def list_monitoring(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    targets = db.query(MonitoringTarget).order_by(MonitoringTarget.id.desc()).all()
    history = db.query(MonitoringHistory).order_by(MonitoringHistory.id.desc()).limit(60).all()
    websites = db.query(Website).order_by(Website.domain.asc()).all()
    sites_map = {w.id: w.domain for w in websites}
    return {
        "websites": [{"id": w.id, "domain": w.domain, "url": w.url} for w in websites],
        "targets": [
            {
                "id": t.id,
                "website_id": t.website_id,
                "domain": t.domain,
                "url": t.url,
                "frequency_minutes": t.frequency_minutes,
                "checks_config": t.checks_config_json or {},
                "status": t.status,
                "last_checked_at": t.last_checked_at.isoformat() if t.last_checked_at else None,
                "next_check_at": t.next_check_at.isoformat() if t.next_check_at else None,
                "last_error": t.last_error,
            }
            for t in targets
        ],
        "history": [
            {
                "id": h.id,
                "target_id": h.target_id,
                "domain": sites_map.get(h.website_id, str(h.website_id)),
                "status": h.status,
                "changes_detected": h.changes_detected_json or [],
                "alert_generated": h.alert_generated,
                "error_message": h.error_message,
                "checked_at": h.checked_at.isoformat(),
            }
            for h in history
        ],
    }


@router.post("/monitoring")
def add_monitoring_target(
    payload: MonitoringCreateRequest,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("monitor")),
):
    site = db.query(Website).filter(Website.id == payload.website_id).first()
    if not site:
        raise HTTPException(status_code=404, detail="Website not found")
    existing = db.query(MonitoringTarget).filter(MonitoringTarget.website_id == site.id).first()
    if existing:
        existing.frequency_minutes = payload.frequency_minutes
        existing.checks_config_json = payload.checks_config
        existing.status = "active"
        target = existing
    else:
        target = MonitoringTarget(
            website_id=site.id,
            domain=site.domain,
            url=site.url,
            frequency_minutes=payload.frequency_minutes,
            checks_config_json=payload.checks_config,
            status="active",
            created_by=officer.id,
        )
        db.add(target)
    site.monitoring_enabled = True
    record_audit_log(db, officer, "monitoring_added", "website", site.domain)
    db.commit()
    db.refresh(target)
    hist = run_monitoring_check(db, target)
    return {"id": target.id, "domain": target.domain, "status": target.status, "initial_check_status": hist.status}


@router.post("/monitoring/{target_id}/check")
def trigger_monitoring_check(
    target_id: int,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("monitor")),
):
    target = db.query(MonitoringTarget).filter(MonitoringTarget.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Monitoring target not found")
    hist = run_monitoring_check(db, target)
    record_audit_log(db, officer, "monitoring_manual_check", "monitoring_target", target.domain)
    db.commit()
    return {
        "history_id": hist.id,
        "status": hist.status,
        "changes_detected": hist.changes_detected_json or [],
        "alert_generated": hist.alert_generated,
    }


@router.post("/monitoring/{target_id}/toggle")
def toggle_monitoring_target(
    target_id: int,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("monitor")),
):
    target = db.query(MonitoringTarget).filter(MonitoringTarget.id == target_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Monitoring target not found")
    target.status = "paused" if target.status == "active" else "active"
    site = db.query(Website).filter(Website.id == target.website_id).first()
    if site:
        site.monitoring_enabled = target.status == "active"
    record_audit_log(db, officer, "monitoring_toggled", "monitoring_target", target.domain, {"status": target.status})
    db.commit()
    return {"id": target.id, "status": target.status}


@router.get("/monitoring/export/{fmt}")
def export_monitoring_report(fmt: str, db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    if fmt == "csv":
        return Response(
            content=export_monitoring_csv(db),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="CyberSentry_Monitoring_History.csv"'},
        )
    if fmt == "xlsx":
        return Response(
            content=export_monitoring_xlsx(db),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": 'attachment; filename="CyberSentry_Monitoring_History.xlsx"'},
        )
    raise HTTPException(status_code=400, detail="Unsupported format. Use csv or xlsx.")


@router.get("/audit-logs")
def list_audit_logs(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(100).all()
    officers = {o.id: o.username for o in db.query(Officer).all()}
    return {
        "logs": [
            {
                "id": l.id,
                "officer": officers.get(l.officer_id, "system"),
                "action": l.action,
                "target_type": l.target_type,
                "target_id": l.target_id,
                "details": l.details_json,
                "created_at": l.created_at.isoformat(),
            }
            for l in rows
        ]
    }
