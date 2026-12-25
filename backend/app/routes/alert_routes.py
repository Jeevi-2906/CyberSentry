from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Officer, Alert
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get("")
def list_alerts(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(Alert).order_by(Alert.id.desc()).all()
    return {
        "alerts": [
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "investigation_id": a.investigation_id,
                "website_id": a.website_id,
                "website_domain": a.website.domain if a.website else None,
                "related_website_id": a.related_website_id,
                "related_website_domain": a.related_website.domain if a.related_website else None,
                "severity": a.severity,
                "title": a.title,
                "description": a.description,
                "similarity_score": float(a.similarity_score) if a.similarity_score is not None else None,
                "is_acknowledged": bool(a.is_acknowledged),
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ]
    }


@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: int, db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.is_acknowledged = True
    db.commit()
    return {"message": "Alert acknowledged", "id": alert.id}
