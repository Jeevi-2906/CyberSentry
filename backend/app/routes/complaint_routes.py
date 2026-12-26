import json
import uuid
from datetime import date
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import Response
from sqlalchemy.orm import Session
from app.algorithms.identifier_extractor import extract_comprehensive_indicators
from app.database import get_db
from app.models import Officer, Complaint, ComplaintImport, ExtractedIdentifier, IntelligenceMatch
from app.schemas import ComplaintCreate
from app.services.complaint_service import correlate_all_complaints
from app.services.correlation_service import correlate_indicators_for_entity
from app.services.ncrp_ingestion_service import preview_ncrp_upload, import_ncrp_upload
from app.utils.auth import get_current_officer, require_permission, record_audit_log

router = APIRouter(prefix="/api/complaints", tags=["Complaints & Indicators"])


@router.get("/correlate")
def get_correlated_complaints(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    return {"complaints": correlate_all_complaints(db)}


@router.post("")
def create_demo_complaint(
    payload: ComplaintCreate,
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("ingest")),
):
    code = f"CMP-2026-{uuid.uuid4().hex[:4].upper()}"
    row = Complaint(
        complaint_code=code,
        website_url=payload.website_url,
        reported_domain=payload.reported_domain.lower(),
        reported_phone=payload.reported_phone,
        reported_upi=payload.reported_upi.lower() if payload.reported_upi else None,
        reported_email=payload.reported_email.lower() if payload.reported_email else None,
        complaint_category=payload.complaint_category,
        complainant_district=payload.complainant_district,
        amount_reported_inr=payload.amount_reported_inr,
        crime_additional_info=payload.description,
        description=payload.description,
        source_type="manual",
        complaint_date=date.today(),
        investigation_status="Open",
    )
    db.add(row)
    db.flush()

    text_blob = f"{payload.website_url} {payload.reported_phone or ''} {payload.reported_upi or ''} {payload.reported_email or ''} {payload.description or ''}"
    indicators = extract_comprehensive_indicators(text_blob, source_ref=code)
    for ind in indicators:
        db.add(ExtractedIdentifier(
            complaint_id=row.id,
            identifier_type=ind["identifier_type"],
            identifier_value=ind["identifier_value"],
            normalized_value=ind["normalized_value"],
            extraction_method=ind["extraction_method"],
            confidence=ind["confidence"],
            source_type="complaint",
            source_ref=code,
            context_snippet=ind["context_snippet"],
        ))
    correlate_indicators_for_entity(db, "complaint", row.id, indicators, exclude_complaint_id=row.id)
    record_audit_log(db, officer, "complaint_created", "complaint", code)
    db.commit()
    return {"message": "Complaint recorded", "complaint_code": row.complaint_code, "indicators_extracted": len(indicators)}


@router.post("/ncrp/preview")
async def preview_ncrp_file(
    file: UploadFile = File(...),
    _: Officer = Depends(require_permission("ingest")),
):
    content = await file.read()
    try:
        return preview_ncrp_upload(content, file.filename or "upload.csv")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/ncrp/import")
async def import_ncrp_file(
    file: UploadFile = File(...),
    column_mapping_json: str | None = Form(default=None),
    db: Session = Depends(get_db),
    officer: Officer = Depends(require_permission("ingest")),
):
    content = await file.read()
    mapping = None
    if column_mapping_json:
        try:
            mapping = json.loads(column_mapping_json)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid column_mapping_json") from exc
    try:
        result = import_ncrp_upload(db, officer, content, file.filename or "upload.csv", mapping)
        record_audit_log(db, officer, "ncrp_import", "complaint_import", result["import_code"], {
            "total": result["total_records"],
            "success": result["successful_records"],
            "failed": result["failed_records"],
            "skipped": result["skipped_records"],
        })
        db.commit()
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/imports")
def list_complaint_imports(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(ComplaintImport).order_by(ComplaintImport.id.desc()).all()
    return {
        "imports": [
            {
                "id": r.id,
                "import_code": r.import_code,
                "filename": r.filename,
                "file_type": r.file_type,
                "file_sha256": r.file_sha256,
                "total_records": r.total_records,
                "successful_records": r.successful_records,
                "failed_records": r.failed_records,
                "skipped_records": r.skipped_records,
                "errors": r.errors_json or [],
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.get("/imports/{import_id}/download")
def download_import_summary(import_id: int, db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    imp = db.query(ComplaintImport).filter(ComplaintImport.id == import_id).first()
    if not imp:
        raise HTTPException(status_code=404, detail="Import record not found")
    payload = {
        "import_code": imp.import_code,
        "filename": imp.filename,
        "file_type": imp.file_type,
        "file_sha256": imp.file_sha256,
        "total_records": imp.total_records,
        "successful_records": imp.successful_records,
        "failed_records": imp.failed_records,
        "skipped_records": imp.skipped_records,
        "column_mapping": imp.column_mapping_json,
        "errors": imp.errors_json or [],
        "created_at": imp.created_at.isoformat(),
    }
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{imp.import_code}_summary.json"'},
    )


@router.get("/indicators")
def list_extracted_indicators(
    indicator_type: str | None = None,
    db: Session = Depends(get_db),
    _: Officer = Depends(get_current_officer),
):
    q = db.query(ExtractedIdentifier).order_by(ExtractedIdentifier.id.desc())
    if indicator_type:
        q = q.filter(ExtractedIdentifier.identifier_type == indicator_type)
    rows = q.limit(200).all()
    matches = db.query(IntelligenceMatch).order_by(IntelligenceMatch.id.desc()).limit(150).all()
    return {
        "indicators": [
            {
                "id": r.id,
                "identifier_type": r.identifier_type,
                "identifier_value": r.identifier_value,
                "normalized_value": r.normalized_value or r.identifier_value,
                "extraction_method": r.extraction_method,
                "confidence": float(r.confidence or 0.9),
                "source_type": r.source_type,
                "source_ref": r.source_ref,
                "context_snippet": r.context_snippet,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
        "intelligence_matches": [
            {
                "id": m.id,
                "original_indicator": m.original_indicator,
                "matched_indicator": m.matched_indicator,
                "indicator_type": m.indicator_type,
                "match_type": m.match_type,
                "similarity_score": float(m.similarity_score),
                "source_record": f"{m.source_record_type}:{m.source_record_id}",
                "related_complaint_id": m.related_complaint_id,
                "intelligence_status": m.intelligence_status,
                "explanation": m.explanation,
                "match_timestamp": m.created_at.isoformat(),
            }
            for m in matches
        ],
    }
