from fastapi import APIRouter, Depends
from app.algorithms.dna_engine import FACTOR_WEIGHTS
from app.algorithms.risk_engine import RISK_CONFIG
from app.config import settings
from app.models import Officer
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/settings", tags=["Settings"])


@router.get("/summary")
def get_settings_summary(officer: Officer = Depends(get_current_officer)):
    return {
        "officer": {
            "username": officer.username,
            "full_name": officer.full_name,
            "badge_number": officer.badge_number,
            "role": officer.role,
            "department": officer.department,
            "is_demo": bool(officer.is_demo),
        },
        "dna_weights": FACTOR_WEIGHTS,
        "risk_config": RISK_CONFIG,
        "safety_controls": {
            "javascript_enabled": False,
            "accept_downloads": False,
            "form_submission_blocked": True,
            "ssrf_private_ip_blocking": True,
            "scan_timeout_seconds": settings.scan_timeout_seconds,
            "max_html_bytes": settings.max_html_bytes,
            "synthetic_fixtures_prioritized": True,
        },
    }
