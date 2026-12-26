import re
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from app.algorithms.identifier_extractor import extract_comprehensive_indicators

PAYMENT_METHOD_PATTERNS = {
    "UPI": [r"\bupi\b", r"@okaxis", r"@ybl", r"@oksbi", r"@okicici", r"@paytm", r"@okhdfcbank"],
    "UPI QR Code": [r"upi\s*qr", r"scan\s*(?:and|&)\s*pay", r"qr\s*code"],
    "Bank Transfer": [r"bank\s*transfer", r"bank\s*account", r"ifsc"],
    "IMPS/NEFT/RTGS": [r"\bimps\b", r"\bneft\b", r"\brtgs\b"],
    "Debit/Credit Cards": [r"debit\s*card", r"credit\s*card", r"card\s*number", r"\bcvv\b"],
    "Net Banking": [r"net\s*banking", r"internet\s*banking"],
    "Payment Gateways": [r"razorpay", r"cashfree", r"payu", r"stripe", r"paypal", r"billdesk"],
    "Wallets": [r"paytm\s*wallet", r"phonepe\s*wallet", r"mobikwik", r"amazon\s*pay"],
    "Cryptocurrency": [r"\busdt\b", r"\btrc20\b", r"\berc20\b", r"\bbitcoin\b", r"\bcrypto\b", r"\b0x[a-f0-9]{40}\b"],
    "Gift Cards": [r"gift\s*card", r"voucher\s*code"],
    "Payment Links": [r"https?://[^\s]*(?:pay|fee|checkout|collect|upi)[^\s]*"],
}

GATEWAY_HINTS = {
    "Razorpay": ["razorpay.com", "rzp.io", "razorpay"],
    "Cashfree": ["cashfree.com", "cashfree"],
    "Paytm": ["paytm.in", "paytm.com", "paytm"],
    "PhonePe": ["phonepe.com", "phonepe"],
    "Stripe": ["stripe.com", "stripe"],
    "PayPal": ["paypal.com", "paypal"],
}

PERSONAL_UPI_REGEX = re.compile(r"^[a-z]+[._]?[a-z]*\d{2,}@(?:ybl|okaxis|okicici|oksbi|okhdfcbank|paytm)$")


def analyze_payment_infrastructure(domain: str, html: str, clean_text: str, website_name: str | None = None) -> dict:
    """Requirement (g) & Agent 4: Passive Payment Infrastructure & Red-Flag Analyzer."""
    text_low = (clean_text or "").lower()
    soup = BeautifulSoup(html or "", "html.parser")
    indicators = extract_comprehensive_indicators(clean_text, source_ref=domain)

    # Detect visible payment methods
    methods_detected = []
    for method_name, patterns in PAYMENT_METHOD_PATTERNS.items():
        if any(re.search(p, text_low) for p in patterns):
            methods_detected.append(method_name)

    upi_ids = sorted({i["normalized_value"] for i in indicators if i["identifier_type"] == "upi"})
    payment_refs = sorted({i["normalized_value"] for i in indicators if i["identifier_type"] == "payment_ref"})
    crypto_wallets = sorted({i["normalized_value"] for i in indicators if i["identifier_type"] == "crypto_wallet"})
    payment_urls = sorted({i["identifier_value"] for i in indicators if i["identifier_type"] == "payment_link"})
    payment_contacts = sorted({i["normalized_value"] for i in indicators if i["identifier_type"] in ("phone", "email")})

    # Extract href payment links too
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("http://", "https://")) and any(k in href.lower() for k in ("pay", "fee", "upi", "checkout", "collect")):
            if href not in payment_urls:
                payment_urls.append(href)
                if "Payment Links" not in methods_detected:
                    methods_detected.append("Payment Links")

    # QR code elements
    qr_indicators = []
    for img in soup.find_all("img"):
        alt = (img.get("alt") or "").lower()
        src = (img.get("src") or "").lower()
        if "qr" in alt or "qr" in src or "upi" in alt:
            qr_indicators.append({"src": img.get("src"), "alt": img.get("alt")})
            if "QR-Based Payments" not in methods_detected:
                methods_detected.append("QR-Based Payments")

    # Gateway detection
    gateway_names = []
    gateway_domains = []
    for gw_name, tokens in GATEWAY_HINTS.items():
        if any(t in text_low for t in tokens):
            gateway_names.append(gw_name)
    for purl in payment_urls:
        h = (urlparse(purl).hostname or "").lower()
        if h:
            gateway_domains.append(h)

    # Beneficiary names (heuristic from explicit labels only)
    beneficiary_names = []
    ben_match = re.findall(r"(?:beneficiary|payee|account\s*name)\s*[:\-]\s*([A-Za-z0-9 .&-]{3,60})", clean_text or "", re.IGNORECASE)
    beneficiary_names = sorted({b.strip() for b in ben_match})

    # Identify Payment Red Flags
    red_flags: list[dict] = []
    evidence_locations: list[dict] = []

    commercial_claim = any(w in text_low for w in ("capital", "sovereign", "government", "relief", "official", "institutional", "partners", "bank"))
    personal_upis = [u for u in upi_ids if PERSONAL_UPI_REGEX.match(u)]
    if personal_upis and commercial_claim:
        red_flags.append({
            "code": "personal_upi_commercial_claim",
            "title": "Personal-Style UPI Handle Used for Commercial/Official Claim",
            "severity": "High",
            "explanation": f"Portal claims institutional or government identity while requesting payment to personal-style UPI handle(s): {', '.join(personal_upis)}.",
            "evidence": ", ".join(personal_upis),
        })

    if len(upi_ids) + len(crypto_wallets) >= 2:
        red_flags.append({
            "code": "multiple_unrelated_payment_ids",
            "title": "Multiple Payment Identifiers Displayed",
            "severity": "Medium",
            "explanation": f"Multiple payment handles/wallets exposed ({len(upi_ids)} UPI, {len(crypto_wallets)} crypto), common in rotating mule accounts.",
            "evidence": ", ".join(upi_ids + crypto_wallets),
        })

    unrelated_links = [u for u in payment_urls if (urlparse(u).hostname or "").lower() != domain.lower()]
    if unrelated_links:
        red_flags.append({
            "code": "unrelated_payment_link_redirect",
            "title": "Payment Link Points to Unrelated External Domain",
            "severity": "High",
            "explanation": f"Payment URL(s) redirect outside '{domain}' to unrelated host(s).",
            "evidence": ", ".join(unrelated_links[:3]),
        })

    unusual_cues = [cue for cue in ("send utr screenshot", "12-digit utr", "verification fee", "processing fee", "instant vip withdrawal", "usdt") if cue in text_low]
    if unusual_cues:
        red_flags.append({
            "code": "unusual_payment_instructions",
            "title": "Unusual Advance Fee / Manual UTR Payment Instructions",
            "severity": "High",
            "explanation": f"Page contains high-risk payment collection instructions ({', '.join(unusual_cues)}).",
            "evidence": ", ".join(unusual_cues),
        })

    if crypto_wallets or "Debit/Credit Cards" in methods_detected:
        red_flags.append({
            "code": "high_risk_payment_channel",
            "title": "Unverified Card Collection or Irreversible Crypto Settlement",
            "severity": "High",
            "explanation": "Site solicits card details directly in HTML form or requests irreversible cryptocurrency transfers.",
            "evidence": ", ".join(crypto_wallets or ["HTML Card Input Form"]),
        })

    if (upi_ids or payment_urls) and not beneficiary_names:
        red_flags.append({
            "code": "missing_beneficiary_identity",
            "title": "Beneficiary / Merchant Legal Name Not Clearly Disclosed",
            "severity": "Low",
            "explanation": "Payment identifiers are presented without a clearly labeled verified payee/beneficiary entity name.",
            "evidence": f"Displayed entity: {website_name or domain}; UPI/Links present without explicit beneficiary label.",
        })

    for u in upi_ids:
        evidence_locations.append({"type": "upi", "value": u, "location": f"Visible page text on {domain}"})
    for p in payment_urls:
        evidence_locations.append({"type": "payment_link", "value": p, "location": f"Link/text on {domain}"})
    for c in crypto_wallets:
        evidence_locations.append({"type": "crypto_wallet", "value": c, "location": f"Visible page text on {domain}"})

    return {
        "payment_methods": sorted(set(methods_detected)),
        "upi_ids": upi_ids,
        "payment_refs": payment_refs,
        "crypto_wallets": crypto_wallets,
        "beneficiary_names": beneficiary_names,
        "gateway_names": sorted(set(gateway_names)),
        "gateway_domains": sorted(set(gateway_domains)),
        "payment_urls": payment_urls,
        "qr_indicators": qr_indicators,
        "payment_contacts": payment_contacts,
        "red_flags": red_flags,
        "evidence_locations": evidence_locations,
    }
