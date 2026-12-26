from collections import Counter
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.models import (
    Officer,
    Website,
    Investigation,
    FraudCampaign,
    SimilarityResult,
    Alert,
    Complaint,
    ExtractedIdentifier,
    BlacklistCheck,
    MonitoringTarget,
    OfficerVerification,
    IntelligenceMatch,
    PaymentRiskResult,
)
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
    indicators_count = db.query(ExtractedIdentifier).count()
    blacklisted_matches = db.query(BlacklistCheck).filter(
        BlacklistCheck.status.in_(("Confirmed Blacklisted", "Reported", "Suspected"))
    ).count()
    monitoring_active = db.query(MonitoringTarget).filter(MonitoringTarget.status == "active").count()
    payment_risk_alerts = db.query(PaymentRiskResult).filter(
        PaymentRiskResult.payment_risk_level.in_(("High", "Critical"))
    ).count()
    recent_relationships = db.query(IntelligenceMatch).order_by(IntelligenceMatch.id.desc()).limit(6).all()

    latest_inv_by_site: dict[int, Investigation] = {}
    for inv in sorted(investigations, key=lambda x: x.id):
        latest_inv_by_site[inv.website_id] = inv

    latest_list = list(latest_inv_by_site.values())
    total_analysed = len([i for i in latest_list if i.status == "completed"])
    suspicious_count = len([i for i in latest_list if float(i.risk_score) >= 30.0])
    high_risk_count = len([i for i in latest_list if i.risk_level in ("High", "Critical")])
    pending_count = len([w for w in websites if w.status == "pending"])
    previously_reported_domains = len([w for w in websites if w.intelligence_status in ("Previously Reported", "Blacklisted")])

    verified_inv_ids = {v.investigation_id for v in db.query(OfficerVerification).all()}
    pending_verification = len([i for i in latest_list if i.status == "completed" and i.id not in verified_inv_ids])

    risk_counts = Counter(i.risk_level for i in latest_list)
    risk_distribution = [
        {"level": lvl, "count": risk_counts.get(lvl, 0)}
        for lvl in ["Critical", "High", "Medium", "Low"]
    ]

    date_counts: Counter[str] = Counter()
    for inv in investigations:
        if inv.completed_at:
            date_counts[inv.completed_at.strftime("%Y-%m-%d")] += 1
    analysed_over_time = [{"date": d, "count": c} for d, c in sorted(date_counts.items())]

    campaign_distribution = [
        {
            "name": c.campaign_code,
            "websites": c.website_count,
            "indicators": c.shared_indicator_count,
            "risk_level": c.cluster_risk_level,
        }
        for c in campaigns
    ]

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
            "red_flag_percentage": float(inv.red_flag_percentage or 0.0),
            "status": inv.status,
            "verified": inv.id in verified_inv_ids,
            "investigation_date": (inv.completed_at or inv.created_at).isoformat(),
        }
        for inv in investigations[:10]
    ]

    if not recent_investigations:
        for w in websites[:8]:
            recent_investigations.append({
                "id": None,
                "investigation_code": "PENDING-SCAN",
                "website_id": w.id,
                "domain": w.domain,
                "website_name": w.website_name,
                "risk_score": 0.0,
                "risk_level": "Pending",
                "red_flag_percentage": 0.0,
                "status": w.status,
                "verified": False,
                "investigation_date": w.first_seen_at.isoformat(),
            })

    return {
        "kpis": {
            "total_complaints": complaints_count,
            "total_extracted_indicators": indicators_count,
            "total_websites_analysed": total_analysed,
            "suspicious_websites_identified": suspicious_count,
            "previously_reported_domains": previously_reported_domains,
            "blacklisted_matches": blacklisted_matches,
            "websites_under_monitoring": monitoring_active,
            "pending_officer_verification": pending_verification,
            "fraud_campaigns_discovered": len(campaigns),
            "high_risk_websites": high_risk_count,
            "payment_risk_alerts": payment_risk_alerts,
            "pending_investigations": pending_count,
        },
        "charts": {
            "risk_distribution": risk_distribution,
            "analysed_over_time": analysed_over_time,
            "campaign_distribution": campaign_distribution,
            "factor_contribution": factor_contribution,
        },
        "recent_investigations": recent_investigations,
        "recent_relationships": [
            {
                "id": m.id,
                "original_indicator": m.original_indicator,
                "matched_indicator": m.matched_indicator,
                "match_type": m.match_type,
                "intelligence_status": m.intelligence_status,
                "explanation": m.explanation,
                "created_at": m.created_at.isoformat(),
            }
            for m in recent_relationships
        ],
        "recent_alerts": [
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "alert_category": a.alert_category,
                "severity": a.severity,
                "title": a.title,
                "similarity_score": float(a.similarity_score) if a.similarity_score is not None else None,
                "is_acknowledged": a.is_acknowledged,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ],
    }
