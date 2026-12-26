PAYMENT_RISK_RULES = {
    "personal_upi_commercial_claim": 25.0,
    "unrelated_payment_link_redirect": 25.0,
    "multiple_unrelated_payment_ids": 15.0,
    "unusual_payment_instructions": 15.0,
    "high_risk_payment_channel": 15.0,
    "missing_beneficiary_identity": 5.0,
}
PAYMENT_SCORING_VERSION = "pay-v1.0"


def calculate_payment_risk(payment_intel: dict) -> dict:
    """Requirement (h): Dedicated Configurable Payment Risk Engine (separate from Website Risk)."""
    red_flags = payment_intel.get("red_flags") or []
    breakdown = []
    total_score = 0.0

    for rf in red_flags:
        code = rf.get("code")
        pts = PAYMENT_RISK_RULES.get(code, 10.0)
        total_score += pts
        breakdown.append({
            "rule_code": code,
            "title": rf.get("title"),
            "severity": rf.get("severity"),
            "points_awarded": pts,
            "explanation": rf.get("explanation"),
            "evidence": rf.get("evidence"),
        })

    score = round(min(100.0, total_score), 2)
    level = (
        "Critical" if score >= 75.0
        else "High" if score >= 50.0
        else "Medium" if score >= 25.0
        else "Low"
    )

    methods = payment_intel.get("payment_methods") or []
    identifiers_count = (
        len(payment_intel.get("upi_ids") or [])
        + len(payment_intel.get("payment_refs") or [])
        + len(payment_intel.get("crypto_wallets") or [])
        + len(payment_intel.get("payment_urls") or [])
    )

    return {
        "payment_risk_score": score,
        "payment_risk_level": level,
        "methods_count": len(methods),
        "identifiers_count": identifiers_count,
        "red_flag_count": len(red_flags),
        "breakdown": breakdown,
        "scoring_version": PAYMENT_SCORING_VERSION,
        "verification_status": "Pending Human Review",
    }
