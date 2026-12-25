import uuid
from datetime import date
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Officer, Complaint
from app.schemas import ComplaintCreate
from app.services.complaint_service import correlate_all_complaints
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/complaints", tags=["Complaints"])


@router.get("/correlate")
def get_correlated_complaints(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    return {"complaints": correlate_all_complaints(db)}


@router.post("")
def create_demo_complaint(
    payload: ComplaintCreate,
    db: Session = Depends(get_db),
    _: Officer = Depends(get_current_officer),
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
        description=payload.description,
        complaint_date=date.today(),
        investigation_status="Open",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"message": "Complaint recorded", "complaint_code": row.complaint_code}
