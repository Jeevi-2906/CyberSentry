from datetime import datetime, timezone

TOTAL_APPLICABLE_CRITERIA = 12


def evaluate_website_red_flags(
    domain: str,
    clean_text: str,
    forms_analysis: dict,
    domain_intel: dict,
    payment_intel: dict,
    correlation_matches: list[dict],
    blacklist_result: dict,
    complaint_count: int,
    max_dna_similarity: float,
) -> dict:
    """Requirement (i): Structured 4-Category Website Red-Flag Assessment Engine."""
    now_iso = datetime.now(timezone.utc).isoformat()
    text_low = (clean_text or "").lower()
    flags: list[dict] = []

    def _add(name: str, category: str, severity: str, weight: float, explanation: str, evidence: str, source: str):
        flags.append({
            "name": name,
            "category": category,
            "severity": severity,
            "weight": weight,
            "explanation": explanation,
            "evidence": evidence,
            "source": source,
            "verification_status": "Pending Review",
            "detected_at": now_iso,
        })

    # Category 1: Domain and Infrastructure
    lookalikes = [m for m in correlation_matches if m["match_type"] in ("lookalike_homoglyph", "fuzzy_typosquat", "tld_variation")]
    if lookalikes:
        _add(
            "Suspicious Look-alike / Typosquat Domain Variation",
            "Domain and Infrastructure",
            "High",
            12.0,
            lookalikes[0]["explanation"],
            lookalikes[0]["matched_indicator"],
            "Intelligence Correlation Engine",
        )

    reg_date = domain_intel.get("registration_date")
    if reg_date:
        try:
            reg_dt = datetime.fromisoformat(reg_date.replace("Z", "+00:00"))
            age_days = (datetime.now(timezone.utc) - reg_dt).days
            if age_days < 90:
                _add(
                    "Recently Registered Domain (<90 Days)",
                    "Domain and Infrastructure",
                    "Medium",
                    8.0,
                    f"Domain registered {age_days} day(s) ago according to RDAP.",
                    reg_date,
                    "RDAP Intelligence",
                )
        except Exception:
            pass

    # Category 2: Website Content
    govt_cues = [k for k in ("government scheme", "relief benefit", "state citizen relief", "official government") if k in text_low]
    if govt_cues and not domain.endswith(".gov.in") and not domain.endswith(".nic.in"):
        _add(
            "Fake Government Branding Indicators",
            "Website Content",
            "Critical",
            15.0,
            "Non-.gov.in/.nic.in domain claims official government scheme or relief verification.",
            ", ".join(govt_cues),
            "Content Analyzer",
        )

    return_cues = [k for k in ("double your capital", "assured daily", "guaranteed daily", "guaranteed profit", "instant vip withdrawal") if k in text_low]
    if return_cues:
        _add(
            "Unrealistic Guaranteed Return Promises",
            "Website Content",
            "High",
            12.0,
            "Website promises guaranteed high daily financial returns typical of investment scams.",
            ", ".join(return_cues),
            "Content Analyzer",
        )

    urgency_cues = [k for k in ("urgent", "within 30 minutes", "immediately", "priority activation") if k in text_low]
    if urgency_cues:
        _add(
            "Urgent Payment / Action Demand",
            "Website Content",
            "Medium",
            6.0,
            "Page applies artificial urgency to pressure immediate transfer or verification.",
            ", ".join(urgency_cues),
            "Content Analyzer",
        )

    if forms_analysis.get("login_forms", 0) > 0 or forms_analysis.get("payment_forms", 0) > 0:
        if any(f in (forms_analysis.get("input_fields") or []) for f in ("pin", "card_number", "utr_ref", "utr_code")):
            _add(
                "Sensitive Credential / Card / UTR Collection Form",
                "Website Content",
                "High",
                10.0,
                "Passive DOM inspection detected sensitive PIN, card, or UTR collection inputs (forms not submitted).",
                f"Inputs: {', '.join(forms_analysis.get('input_fields') or [])}",
                "Playwright DOM Inspector",
            )

    # Category 3: Payment Infrastructure
    for prf in payment_intel.get("red_flags") or []:
        if prf.get("code") in ("personal_upi_commercial_claim", "unrelated_payment_link_redirect", "unusual_payment_instructions"):
            _add(
                prf["title"],
                "Payment Infrastructure",
                prf["severity"],
                10.0,
                prf["explanation"],
                prf.get("evidence", ""),
                "Payment Intelligence Agent",
            )

    # Category 4: Intelligence Correlation
    if complaint_count > 0:
        _add(
            "Repeated Citizen Complaint Correlation",
            "Intelligence Correlation",
            "High",
            12.0,
            f"Matched {complaint_count} fictional/NCRP complaint record(s) via domain, UPI, phone, or email.",
            f"{complaint_count} complaint(s) linked",
            "Complaint Correlation Engine",
        )

    bl_status = blacklist_result.get("overall_status")
    if bl_status in ("Confirmed Blacklisted", "Reported", "Suspected"):
        _add(
            f"Blacklist Intelligence Match ({bl_status})",
            "Intelligence Correlation",
            "Critical" if bl_status == "Confirmed Blacklisted" else "High",
            15.0 if bl_status == "Confirmed Blacklisted" else 10.0,
            f"Indicator matched local demonstration blacklist with status '{bl_status}'.",
            ", ".join(m["matched_indicator"] for m in (blacklist_result.get("matches") or [])),
            "Blacklist Service",
        )

    if max_dna_similarity >= 40.0:
        _add(
            "High Scam DNA Similarity to Flagged Site",
            "Intelligence Correlation",
            "High",
            10.0,
            f"Cross-site Scam DNA similarity reached {max_dna_similarity}% across text, layout, visual hash, or identifiers.",
            f"Peak similarity: {max_dna_similarity}%",
            "Scam DNA Engine",
        )

    weighted_sum = round(sum(f["weight"] for f in flags), 2)
    red_flag_pct = round(min(100.0, (len(flags) / TOTAL_APPLICABLE_CRITERIA) * 100.0), 2)

    return {
        "total_applicable_criteria": TOTAL_APPLICABLE_CRITERIA,
        "red_flag_count": len(flags),
        "weighted_red_flag_score": weighted_sum,
        "red_flag_percentage": red_flag_pct,
        "red_flags": flags,
    }
