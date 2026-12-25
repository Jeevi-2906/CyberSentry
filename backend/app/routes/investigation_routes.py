from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Officer, Investigation
from app.schemas import ScanRequest, InvestigationNotesUpdate
from app.services.investigation_service import run_scan_batch, get_sample_website_catalog
from app.services.complaint_service import find_related_complaints
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/investigations", tags=["Investigations"])


@router.get("/samples")
def list_samples(_: Officer = Depends(get_current_officer)):
    return {"samples": get_sample_website_catalog()}


@router.post("/scan")
def scan_websites(
    payload: ScanRequest,
    db: Session = Depends(get_db),
    officer: Officer = Depends(get_current_officer),
):
    try:
        targets = [t.model_dump() for t in payload.targets]
        result = run_scan_batch(db, officer, targets)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc


@router.get("")
def list_investigations(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(Investigation).order_by(Investigation.id.desc()).all()
    return {
        "investigations": [
            {
                "id": inv.id,
                "investigation_code": inv.investigation_code,
                "website_id": inv.website_id,
                "domain": inv.website.domain,
                "website_name": inv.website.website_name,
                "url": inv.website.url,
                "category": inv.website.category,
                "status": inv.status,
                "risk_score": float(inv.risk_score),
                "risk_level": inv.risk_level,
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

    return {
        "investigation": {
            "id": inv.id,
            "investigation_code": inv.investigation_code,
            "status": inv.status,
            "risk_score": float(inv.risk_score),
            "risk_level": inv.risk_level,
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
    _: Officer = Depends(get_current_officer),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    inv.notes = payload.notes
    db.commit()
    return {"message": "Investigation notes saved", "notes": inv.notes}
