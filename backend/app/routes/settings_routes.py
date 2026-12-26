from fastapi import APIRouter, Depends
from app.algorithms.dna_engine import FACTOR_WEIGHTS
from app.algorithms.llm_adapter import query_local_llm
from app.algorithms.payment_risk_engine import PAYMENT_RISK_RULES, PAYMENT_SCORING_VERSION
from app.algorithms.risk_engine import RISK_CONFIG
from app.config import settings
from app.models import Officer
from app.utils.auth import get_current_officer, get_officer_permissions

router = APIRouter(prefix="/api/settings", tags=["Settings"])


@router.get("/summary")
def get_settings_summary(officer: Officer = Depends(get_current_officer)):
    llm_probe = query_local_llm("ping")
    return {
        "officer": {
            "username": officer.username,
            "full_name": officer.full_name,
            "badge_number": officer.badge_number,
            "role": officer.role,
            "role_code": officer.role_code,
            "permissions": sorted(get_officer_permissions(officer)),
            "department": officer.department,
            "is_demo": bool(officer.is_demo),
        },
        "dna_weights": FACTOR_WEIGHTS,
        "risk_config": RISK_CONFIG,
        "payment_risk_config": {
            "scoring_version": PAYMENT_SCORING_VERSION,
            "rules": PAYMENT_RISK_RULES,
        },
        "integrations": {
            "local_llm_status": llm_probe["status"],
            "external_threat_intel_configured": bool(settings.threat_intel_api_url and settings.threat_intel_api_key),
            "monitoring_scheduler_enabled": settings.monitor_scheduler_enabled,
        },
        "safety_controls": {
            "javascript_enabled": False,
            "accept_downloads": False,
            "form_submission_blocked": True,
            "ssrf_and_redirect_blocking": True,
            "scan_timeout_seconds": settings.scan_timeout_seconds,
            "max_html_bytes": settings.max_html_bytes,
            "max_upload_mb": settings.max_upload_mb,
            "rate_limit_per_minute": settings.rate_limit_per_minute,
            "synthetic_fixtures_prioritized": True,
        },
    }
