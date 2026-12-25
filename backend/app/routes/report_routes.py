from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Officer, Investigation
from app.services.report_service import generate_investigation_pdf
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/reports", tags=["Investigation Reports"])


@router.get("/{investigation_id}/download")
def download_pdf_report(
    investigation_id: int,
    db: Session = Depends(get_db),
    _: Officer = Depends(get_current_officer),
):
    inv = db.query(Investigation).filter(Investigation.id == investigation_id).first()
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    pdf_path = generate_investigation_pdf(db, inv)
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=pdf_path.name,
    )
