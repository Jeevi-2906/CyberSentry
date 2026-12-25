RISK_CONFIG = {
    "max_similarity_cap": 40.0,
    "shared_payment_cap": 25.0,
    "shared_contact_cap": 15.0,
    "complaint_match_cap": 15.0,
    "lure_signal_cap": 5.0,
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
) -> dict:
    """Transparent Configurable Risk Scoring (0-100; investigative lead indicator only)."""
    sim_pts = round(min(RISK_CONFIG["max_similarity_cap"], (max_similarity / 100.0) * 40.0), 2)
    pay_pts = round(min(RISK_CONFIG["shared_payment_cap"], shared_payment_count * 15.0), 2)
    contact_pts = round(min(RISK_CONFIG["shared_contact_cap"], shared_contact_count * 10.0), 2)
    comp_pts = round(min(RISK_CONFIG["complaint_match_cap"], related_complaint_count * 7.5), 2)
    lure_pts = round(min(RISK_CONFIG["lure_signal_cap"], len(lure_hits) * 1.25), 2)

    total_score = round(min(100.0, sim_pts + pay_pts + contact_pts + comp_pts + lure_pts), 2)
    level = classify_risk_level(total_score)

    contributing_factors = [
        {"factor": "Cross-Site Scam DNA Similarity", "points": sim_pts, "max_points": 40.0},
        {"factor": "Shared Payment Identifiers (UPI / Merchant Ref)", "points": pay_pts, "max_points": 25.0},
        {"factor": "Shared Contact Identifiers (Phone / Email)", "points": contact_pts, "max_points": 15.0},
        {"factor": "Citizen Complaint Correlation", "points": comp_pts, "max_points": 15.0},
        {"factor": "High-Return Lure Terminology", "points": lure_pts, "max_points": 5.0},
    ]

    evidence_lines: list[str] = []
    if max_similarity > 0 and similar_domains:
        evidence_lines.append(
            f"Peak Scam DNA similarity of {max_similarity}% observed against: {', '.join(similar_domains[:3])}."
        )
    if shared_payment_count > 0:
        evidence_lines.append(f"{shared_payment_count} shared payment identifier(s) linked across investigated domains.")
    if shared_contact_count > 0:
        evidence_lines.append(f"{shared_contact_count} shared contact identifier(s) linked across investigated domains.")
    if related_complaint_count > 0:
        evidence_lines.append(f"{related_complaint_count} matching citizen complaint record(s) correlated.")
    if lure_hits:
        evidence_lines.append(f"Detected high-return lure phrases: {', '.join(lure_hits[:5])}.")
    if not evidence_lines:
        evidence_lines.append("No cross-site overlaps or complaint hits detected yet; baseline content signals only.")

    if level in ("Critical", "High"):
        recommended_action = (
            "Escalate for authorised human cyber-crime review, preserve SHA-256 evidence artifacts, "
            "and cross-verify shared UPI handles with banking nodal officers."
        )
    elif level == "Medium":
        recommended_action = (
            "Monitor domain activity, verify linked citizen complaints, and compare against newly reported sites."
        )
    else:
        recommended_action = "Retain baseline fingerprint for passive cyber patrolling correlation."

    summary = (
        f"Risk Score {total_score}/100 ({level}). "
        "Note: This score prioritizes investigative review and does not represent a statistical probability of fraud or proof of ownership."
    )

    return {
        "risk_score": total_score,
        "risk_level": level,
        "contributing_factors": contributing_factors,
        "supporting_evidence": evidence_lines,
        "recommended_action": recommended_action,
        "risk_summary": summary,
    }
