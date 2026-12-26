from datetime import datetime, timezone
import httpx
from sqlalchemy.orm import Session
from app.config import settings
from app.models import BlacklistRecord, BlacklistCheck


def run_blacklist_checks(
    db: Session,
    website_id: int,
    investigation_id: int,
    domain: str,
    url: str,
    ips: list[str],
    indicators: list[dict],
) -> dict:
    """Requirement (f): Local Demo Blacklist + Optional External Threat-Intel Check."""
    db.query(BlacklistCheck).filter(BlacklistCheck.investigation_id == investigation_id).delete()

    candidates = {domain.lower(), url.lower()}
    candidates.update(ip.lower() for ip in ips)
    for ind in indicators:
        candidates.add((ind.get("normalized_value") or ind.get("identifier_value") or "").lower())
    candidates.discard("")

    records = db.query(BlacklistRecord).all()
    matches: list[dict] = []
    highest_status = "Not Found"
    priority = {"Confirmed Blacklisted": 4, "Reported": 3, "Suspected": 2, "Not Found": 1, "Unknown": 0}

    for rec in records:
        if rec.indicator_value.lower() in candidates:
            chk = BlacklistCheck(
                website_id=website_id,
                investigation_id=investigation_id,
                matched_record_id=rec.id,
                matched_indicator=rec.indicator_value,
                status=rec.status,
                source_name=rec.source_name,
                is_demo_match=bool(rec.is_demo_record),
                match_reason=rec.reason,
            )
            db.add(chk)
            db.flush()
            if priority.get(rec.status, 0) > priority.get(highest_status, 0):
                highest_status = rec.status
            matches.append({
                "id": chk.id,
                "matched_indicator": rec.indicator_value,
                "indicator_type": rec.indicator_type,
                "status": rec.status,
                "source_name": rec.source_name,
                "source_reliability": rec.source_reliability,
                "is_demo_match": bool(rec.is_demo_record),
                "match_reason": rec.reason,
                "previous_action": rec.previous_action,
                "checked_at": chk.checked_at.isoformat(),
            })

    external_status = "External Threat-Intel Integration: Not configured (optional API key empty)"
    if settings.threat_intel_api_url and settings.threat_intel_api_key:
        try:
            resp = httpx.post(
                settings.threat_intel_api_url,
                headers={"Authorization": f"Bearer {settings.threat_intel_api_key}"},
                json={"domain": domain, "url": url},
                timeout=3.0,
            )
            external_status = f"External Threat-Intel HTTP {resp.status_code} at {datetime.now(timezone.utc).isoformat()}"
        except Exception as exc:
            external_status = f"External Threat-Intel lookup failed: {type(exc).__name__}"

    if not matches:
        chk = BlacklistCheck(
            website_id=website_id,
            investigation_id=investigation_id,
            matched_indicator=domain,
            status="Not Found",
            source_name="CyberSentry Local Demo Blacklist",
            is_demo_match=True,
            match_reason="No matching entries in local demonstration blacklist.",
        )
        db.add(chk)

    db.flush()
    return {
        "overall_status": highest_status,
        "matches": matches,
        "external_integration_status": external_status,
        "disclaimer": "Local demonstration blacklist matches are simulated records and do not represent live police/CERT threat-intel feeds unless external integration is configured.",
    }
