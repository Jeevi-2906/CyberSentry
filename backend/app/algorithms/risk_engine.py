WEBSITE_SCORING_VERSION = "web-v2.0"

RISK_CONFIG = {
    "scoring_version": WEBSITE_SCORING_VERSION,
    "max_similarity_cap": 30.0,
    "red_flag_cap": 35.0,
    "shared_payment_cap": 15.0,
    "shared_contact_cap": 10.0,
    "complaint_match_cap": 10.0,
    "thresholds": {
        "Critical": 80.0,
        "High": 60.0,
        "Medium": 30.0,
        "Low": 0.0,
    },
}


def classify_risk_level(score: float) -> str:
    if score >= RISK_CONFIG["thresholds"]["Critical"]:
        return "Critical"
    if score >= RISK_CONFIG["thresholds"]["High"]:
        return "High"
    if score >= RISK_CONFIG["thresholds"]["Medium"]:
        return "Medium"
    return "Low"


def calculate_risk_assessment(
    max_similarity: float,
    shared_payment_count: int,
    shared_contact_count: int,
    related_complaint_count: int,
    lure_hits: list[str],
    similar_domains: list[str],
    weighted_red_flag_score: float = 0.0,
    red_flag_percentage: float = 0.0,
    evidence_coverage_pct: float = 0.0,
    is_benign_whitelisted: bool = False,
) -> dict:
    """Requirement (j): Transparent Website Risk Score (separate from Payment Risk, Scam DNA & Red-Flag %)."""
    if is_benign_whitelisted and weighted_red_flag_score == 0.0 and related_complaint_count == 0:
        return {
            "risk_score": 0.0,
            "risk_level": "Low",
            "red_flag_percentage": 0.0,
            "evidence_coverage_pct": evidence_coverage_pct,
            "scoring_version": WEBSITE_SCORING_VERSION,
            "contributing_factors": [
                {"factor": "Whitelisted Benign Baseline", "points": 0.0, "max_points": 100.0},
            ],
            "supporting_evidence": ["No red flags, complaints, or suspicious overlaps detected; marked Benign/Whitelisted."],
            "recommended_action": "No enforcement action required; retain benign baseline.",
            "risk_summary": "Website Risk Score 0.0/100 (Low). Separate metrics: Red-Flag % = 0.0%, Evidence Coverage = "
            f"{evidence_coverage_pct}%. Unavailable data is never treated as a risk indicator.",
        }

    sim_pts = round(min(RISK_CONFIG["max_similarity_cap"], (max_similarity / 100.0) * RISK_CONFIG["max_similarity_cap"]), 2)
    rf_pts = round(min(RISK_CONFIG["red_flag_cap"], weighted_red_flag_score * 0.6), 2)
    pay_pts = round(min(RISK_CONFIG["shared_payment_cap"], shared_payment_count * 10.0), 2)
    contact_pts = round(min(RISK_CONFIG["shared_contact_cap"], shared_contact_count * 7.5), 2)
    comp_pts = round(min(RISK_CONFIG["complaint_match_cap"], related_complaint_count * 5.0), 2)

    total_score = round(min(100.0, sim_pts + rf_pts + pay_pts + contact_pts + comp_pts), 2)
    level = classify_risk_level(total_score)

    contributing_factors = [
        {"factor": "Cross-Site Scam DNA Similarity", "points": sim_pts, "max_points": RISK_CONFIG["max_similarity_cap"]},
        {"factor": "Weighted Red-Flag Indicators", "points": rf_pts, "max_points": RISK_CONFIG["red_flag_cap"]},
        {"factor": "Shared Payment Identifiers", "points": pay_pts, "max_points": RISK_CONFIG["shared_payment_cap"]},
        {"factor": "Shared Contact Identifiers", "points": contact_pts, "max_points": RISK_CONFIG["shared_contact_cap"]},
        {"factor": "Citizen Complaint Correlation", "points": comp_pts, "max_points": RISK_CONFIG["complaint_match_cap"]},
    ]

    evidence_lines: list[str] = []
    if max_similarity > 0 and similar_domains:
        evidence_lines.append(f"Peak Scam DNA similarity {max_similarity}% against: {', '.join(similar_domains[:3])}.")
    if weighted_red_flag_score > 0:
        evidence_lines.append(f"Red-flag evaluation: {red_flag_percentage}% criteria triggered (weighted score {weighted_red_flag_score}).")
    if shared_payment_count > 0:
        evidence_lines.append(f"{shared_payment_count} shared payment identifier(s) across investigated domains.")
    if shared_contact_count > 0:
        evidence_lines.append(f"{shared_contact_count} shared contact identifier(s) across investigated domains.")
    if related_complaint_count > 0:
        evidence_lines.append(f"{related_complaint_count} matching citizen complaint record(s) correlated.")
    if lure_hits:
        evidence_lines.append(f"Detected lure phrases: {', '.join(lure_hits[:5])}.")
    if not evidence_lines:
        evidence_lines.append("No cross-site overlaps, red flags, or complaint hits detected.")

    if level in ("Critical", "High"):
        recommended_action = (
            "Submit for Officer Verification Panel review, preserve SHA-256 evidence artifacts, "
            "and prepare draft Section 79(3)(b) notice only after human approval."
        )
    elif level == "Medium":
        recommended_action = "Schedule periodic monitoring and await officer verification."
    else:
        recommended_action = "Retain baseline fingerprint for passive cyber patrolling correlation."

    summary = (
        f"Website Risk Score {total_score}/100 ({level}) [Formula {WEBSITE_SCORING_VERSION}]. "
        f"Red-Flag Coverage: {red_flag_percentage}%. Evidence Coverage: {evidence_coverage_pct}%. "
        "Investigative prioritization metric only — not proof of ownership or criminal liability."
    )

    return {
        "risk_score": total_score,
        "risk_level": level,
        "red_flag_percentage": red_flag_percentage,
        "evidence_coverage_pct": evidence_coverage_pct,
        "scoring_version": WEBSITE_SCORING_VERSION,
        "contributing_factors": contributing_factors,
        "supporting_evidence": evidence_lines,
        "recommended_action": recommended_action,
        "risk_summary": summary,
    }
