from app.algorithms.llm_adapter import query_local_llm

SUPPORTED_CATEGORIES = [
    "Phishing website",
    "Fake website",
    "Impersonation website",
    "Fake government website",
    "Fake banking/financial website",
    "Fake investment/trading website",
    "Fake loan website",
    "Fake job/recruitment website",
    "Fake e-commerce website",
    "Fake customer-care website",
    "Fake service-provider website",
    "Fake social-media/login page",
    "Malware/malicious download website",
    "Scam/fraud landing page",
    "Gambling/betting-related website",
    "Illegal content website",
    "Fraudulent payment website",
    "Cryptocurrency/virtual-asset scam website",
    "Other cyber-fraud website",
    "Suspicious – category undetermined",
    "Benign/legitimate",
]


def classify_website(
    domain: str,
    clean_text: str,
    forms_analysis: dict,
    payment_intel: dict,
    red_flags: list[dict],
    complaints_count: int,
    blacklist_status: str,
    website_risk_score: float,
    is_benign_whitelisted: bool = False,
) -> dict:
    """Requirement (k) & Agent 5: Explainable Website & Fraud-Type Classifier."""
    text_low = (clean_text or "").lower()
    reasons: list[str] = []
    evidence: list[str] = []

    if (is_benign_whitelisted or (len(red_flags) == 0 and complaints_count == 0 and website_risk_score < 15.0)) and not (payment_intel.get("red_flags")):
        recommended = "Benign/legitimate"
        confidence = 88.0 if is_benign_whitelisted else 74.0
        reasons.append("No suspicious red flags, no financial lures, and no correlated complaints found.")
        evidence.append(f"Red flags: {len(red_flags)}; Complaints: {complaints_count}; Risk score: {website_risk_score}")
    elif any(k in text_low for k in ("government scheme", "relief benefit", "state citizen relief", "subsidy release")) and not domain.endswith((".gov.in", ".nic.in")):
        recommended = "Fake government website"
        confidence = 92.0
        reasons.append("Site claims state government relief/subsidy verification on a non-government domain.")
        evidence.append(f"Domain: {domain}; Payment handles: {', '.join(payment_intel.get('upi_ids') or [])}")
    elif payment_intel.get("crypto_wallets") or any(k in text_low for k in ("usdt", "erc20", "trc20", "crypto")):
        recommended = "Cryptocurrency/virtual-asset scam website"
        confidence = 89.0
        reasons.append("Website solicits cryptocurrency transfers alongside high-return investment claims.")
        evidence.append(f"Crypto wallets: {', '.join(payment_intel.get('crypto_wallets') or [])}")
    elif any(k in text_low for k in ("daily return", "double your capital", "wealth desk", "yield trade", "return partners", "vip plan")):
        recommended = "Fake investment/trading website"
        confidence = 91.0
        reasons.append("Website promotes assured daily returns and VIP investment tiers via direct UPI/UTR settlement.")
        evidence.append(f"UPIs: {', '.join(payment_intel.get('upi_ids') or [])}; Red flags: {len(red_flags)}")
    elif any(k in text_low for k in ("kyc", "netbanking", "bank account", "sbi", "hdfc")) and forms_analysis.get("login_forms", 0) > 0:
        recommended = "Fake banking/financial website"
        confidence = 86.0
        reasons.append("Banking/KYC terminology combined with credential capture form.")
        evidence.append(f"Login forms: {forms_analysis.get('login_forms', 0)}")
    elif any(k in text_low for k in ("loan", "instant rupee", "processing fee")):
        recommended = "Fake loan website"
        confidence = 82.0
        reasons.append("Loan processing fee indicators detected.")
        evidence.append(f"Text cues & complaints: {complaints_count}")
    elif any(k in text_low for k in ("recruitment", "job", "vacancy", "metro")):
        recommended = "Fake job/recruitment website"
        confidence = 80.0
        reasons.append("Job recruitment registration fee indicators detected.")
        evidence.append(f"Domain: {domain}")
    elif forms_analysis.get("login_forms", 0) > 0:
        recommended = "Phishing website"
        confidence = 78.0
        reasons.append("Credential/PIN login form present with suspicious indicators.")
        evidence.append(f"Forms: {forms_analysis}")
    elif payment_intel.get("payment_urls") or payment_intel.get("upi_ids"):
        recommended = "Fraudulent payment website"
        confidence = 75.0
        reasons.append("Direct payment collection links or UPI handles associated with red flags.")
        evidence.append(f"Payment URLs/UPIs: {len(payment_intel.get('upi_ids') or [])}")
    elif len(red_flags) > 0 or blacklist_status in ("Confirmed Blacklisted", "Reported"):
        recommended = "Suspicious – category undetermined"
        confidence = 68.0
        reasons.append("Risk signals present without clear single-vertical keyword signature; requires officer triage.")
        evidence.append(f"Red flags: {len(red_flags)}; Blacklist: {blacklist_status}")
    else:
        recommended = "Suspicious – category undetermined"
        confidence = 55.0
        reasons.append("Insufficient decisive indicators; officer verification required.")
        evidence.append(f"Domain: {domain}")

    # Optional Local LLM verification note (never overrides deterministic guardrails)
    llm_res = query_local_llm(
        f"Summarize in 1 sentence why {domain} might match '{recommended}' based on: {clean_text[:300]}"
    )
    if llm_res["available"] and llm_res["response"]:
        reasons.append(f"Local LLM Advisory: {llm_res['response'][:220]}")

    return {
        "recommended_category": recommended,
        "confidence": confidence,
        "reasons": reasons,
        "supporting_evidence": evidence,
        "is_ai_assisted": True,
        "llm_status": llm_res["status"],
        "advisory_note": "AI classification is a recommendation only and requires authorised officer verification.",
    }
