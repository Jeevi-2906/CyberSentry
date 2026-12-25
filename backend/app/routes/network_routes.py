from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.algorithms.network_builder import rebuild_fraud_network
from app.database import get_db
from app.models import Officer, FraudCampaign
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/network", tags=["Fraud Network"])


@router.get("/graph")
def get_fraud_network(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    return rebuild_fraud_network(db)


@router.get("/campaigns")
def list_campaigns(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(FraudCampaign).order_by(FraudCampaign.id.asc()).all()
    return {
        "campaigns": [
            {
                "id": c.id,
                "campaign_code": c.campaign_code,
                "campaign_name": c.campaign_name,
                "cluster_risk_level": c.cluster_risk_level,
                "website_count": c.website_count,
                "shared_indicator_count": c.shared_indicator_count,
                "summary": c.summary,
                "relationships": [
                    {
                        "source_node": r.source_node,
                        "target_node": r.target_node,
                        "relationship_type": r.relationship_type,
                        "evidence_label": r.evidence_label,
                    }
                    for r in c.relationships
                ],
            }
            for c in rows
        ]
    }
