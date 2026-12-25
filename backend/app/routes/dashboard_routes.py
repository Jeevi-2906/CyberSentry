from collections import Counter
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import Officer, Website, Investigation, FraudCampaign, SimilarityResult, Alert, Complaint
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats")
def get_dashboard_stats(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    websites = db.query(Website).all()
    investigations = db.query(Investigation).order_by(Investigation.created_at.desc()).all()
    campaigns = db.query(FraudCampaign).all()
    similarities = db.query(SimilarityResult).all()
    alerts = db.query(Alert).order_by(Alert.created_at.desc()).limit(6).all()
    complaints_count = db.query(Complaint).count()

    latest_inv_by_site: dict[int, Investigation] = {}
    for inv in sorted(investigations, key=lambda x: x.id):
        latest_inv_by_site[inv.website_id] = inv

    latest_list = list(latest_inv_by_site.values())
    total_analysed = len([i for i in latest_list if i.status == "completed"])
    suspicious_count = len([i for i in latest_list if float(i.risk_score) >= 30.0])
    high_risk_count = len([i for i in latest_list if i.risk_level in ("High", "Critical")])
    pending_count = len([w for w in websites if w.status == "pending"])

    # Chart 1: Website Risk Distribution
    risk_counts = Counter(i.risk_level for i in latest_list)
    risk_distribution = [
        {"level": lvl, "count": risk_counts.get(lvl, 0)}
        for lvl in ["Critical", "High", "Medium", "Low"]
    ]

    # Chart 2: Websites Analysed Over Time (grouped by date)
    date_counts: Counter[str] = Counter()
    for inv in investigations:
        if inv.completed_at:
            date_counts[inv.completed_at.strftime("%Y-%m-%d")] += 1
    analysed_over_time = [
        {"date": d, "count": c} for d, c in sorted(date_counts.items())
    ]

    # Chart 3: Fraud Campaign Distribution
    campaign_distribution = [
        {
            "name": c.campaign_code,
            "websites": c.website_count,
            "indicators": c.shared_indicator_count,
            "risk_level": c.cluster_risk_level,
        }
        for c in campaigns
    ]

    # Chart 4: Average Detection Factor Contribution across Similarity Results
    if similarities:
        n = len(similarities)
        factor_contribution = [
            {"factor": "Text (25%)", "avg_score": round(sum(float(s.text_score) for s in similarities) / n, 1)},
            {"factor": "Structure (20%)", "avg_score": round(sum(float(s.structure_score) for s in similarities) / n, 1)},
            {"factor": "Visual (20%)", "avg_score": round(sum(float(s.visual_score) for s in similarities) / n, 1)},
            {"factor": "Payment (20%)", "avg_score": round(sum(float(s.payment_score) for s in similarities) / n, 1)},
            {"factor": "Contact (10%)", "avg_score": round(sum(float(s.contact_score) for s in similarities) / n, 1)},
            {"factor": "Technical (5%)", "avg_score": round(sum(float(s.technical_score) for s in similarities) / n, 1)},
        ]
    else:
        factor_contribution = [
            {"factor": "Text (25%)", "avg_score": 0},
            {"factor": "Structure (20%)", "avg_score": 0},
            {"factor": "Visual (20%)", "avg_score": 0},
            {"factor": "Payment (20%)", "avg_score": 0},
            {"factor": "Contact (10%)", "avg_score": 0},
            {"factor": "Technical (5%)", "avg_score": 0},
        ]

    recent_investigations = [
        {
            "id": inv.id,
            "investigation_code": inv.investigation_code,
            "website_id": inv.website_id,
            "domain": inv.website.domain,
            "website_name": inv.website.website_name,
            "risk_score": float(inv.risk_score),
            "risk_level": inv.risk_level,
            "status": inv.status,
            "investigation_date": (inv.completed_at or inv.created_at).isoformat(),
        }
        for inv in investigations[:10]
    ]

    # Include pending sample websites in recent queue if no completed investigations exist yet
    if not recent_investigations:
        for w in websites:
            recent_investigations.append({
                "id": None,
                "investigation_code": "PENDING-SCAN",
                "website_id": w.id,
                "domain": w.domain,
                "website_name": w.website_name,
                "risk_score": 0.0,
                "risk_level": "Pending",
                "status": w.status,
                "investigation_date": w.first_seen_at.isoformat(),
            })

    return {
        "kpis": {
            "total_websites_analysed": total_analysed,
            "suspicious_websites_identified": suspicious_count,
            "fraud_campaigns_discovered": len(campaigns),
            "high_risk_websites": high_risk_count,
            "pending_investigations": pending_count,
            "total_complaints": complaints_count,
        },
        "charts": {
            "risk_distribution": risk_distribution,
            "analysed_over_time": analysed_over_time,
            "campaign_distribution": campaign_distribution,
            "factor_contribution": factor_contribution,
        },
        "recent_investigations": recent_investigations,
        "recent_alerts": [
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "severity": a.severity,
                "title": a.title,
                "similarity_score": float(a.similarity_score) if a.similarity_score is not None else None,
                "is_acknowledged": a.is_acknowledged,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ],
    }
