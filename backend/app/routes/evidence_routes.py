from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Officer, EvidenceRecord, EvidenceVerification
from app.services.evidence_service import verify_evidence_record
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/evidence", tags=["Evidence Vault"])


@router.get("")
def list_evidence(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(EvidenceRecord).order_by(EvidenceRecord.id.desc()).all()
    ver_rows = db.query(EvidenceVerification).order_by(EvidenceVerification.id.desc()).limit(50).all()
    return {
        "evidence": [
            {
                "id": e.id,
                "evidence_code": e.evidence_code,
                "investigation_id": e.investigation_id,
                "investigation_code": e.investigation.investigation_code if e.investigation else None,
                "website_id": e.website_id,
                "domain": e.website.domain if e.website else None,
                "artifact_type": e.artifact_type,
                "artifact_path": e.artifact_path,
                "artifact_payload_json": e.artifact_payload_json,
                "sha256_hash": e.sha256_hash,
                "source_info": e.source_info,
                "collected_at": e.collected_at.isoformat(),
                "last_verified_at": e.last_verified_at.isoformat() if e.last_verified_at else None,
                "verification_status": e.verification_status,
            }
            for e in rows
        ],
        "verification_history": [
            {
                "id": v.id,
                "evidence_id": v.evidence_id,
                "verification_status": v.verification_status,
                "recorded_sha256": v.recorded_sha256,
                "recomputed_sha256": v.recomputed_sha256,
                "verified_at": v.verified_at.isoformat(),
            }
            for v in ver_rows
        ],
    }


@router.post("/{evidence_id}/verify")
def verify_evidence(
    evidence_id: int,
    db: Session = Depends(get_db),
    officer: Officer = Depends(get_current_officer),
):
    record = db.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Evidence record not found")
    return verify_evidence_record(db, record, officer)
