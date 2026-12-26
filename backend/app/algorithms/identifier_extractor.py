import re
import unicodedata
from urllib.parse import urlparse

EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
UPI_REGEX = re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9]{2,}\b")
MERCHANT_REF_REGEX = re.compile(r"\b(?:MERCHANT|PAY|TXN|MID|UTR)-[A-Z0-9-]{4,}\b", re.IGNORECASE)
PHONE_REGEX = re.compile(r"(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b")
URL_REGEX = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
DOMAIN_REGEX = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:in|com|org|net|co|io|xyz|info|biz|top|online|site)\b", re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
CRYPTO_ETH_REGEX = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
CRYPTO_BTC_REGEX = re.compile(r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")

TG_URL_REGEX = re.compile(r"(?:https?://)?(?:t\.me|telegram\.me)/([a-zA-Z0-9_]{3,})", re.IGNORECASE)
TG_CTX_REGEX = re.compile(r"(?:telegram|tg)\s*(?:id|handle|channel|desk|:)?\s*@?([a-zA-Z0-9_]{3,})", re.IGNORECASE)
IG_URL_REGEX = re.compile(r"(?:https?://)?(?:www\.)?instagram\.com/([a-zA-Z0-9._]{2,})", re.IGNORECASE)
IG_CTX_REGEX = re.compile(r"(?:instagram|insta|ig)\s*(?:id|handle|page|:)?\s*@([a-zA-Z0-9._]{2,})", re.IGNORECASE)
FB_URL_REGEX = re.compile(r"(?:https?://)?(?:www\.)?(?:facebook\.com|fb\.com)/([a-zA-Z0-9._/-]{2,})", re.IGNORECASE)
WA_URL_REGEX = re.compile(r"(?:https?://)?(?:wa\.me|chat\.whatsapp\.com|api\.whatsapp\.com)/([a-zA-Z0-9_+?=/-]{4,})", re.IGNORECASE)
WA_CTX_REGEX = re.compile(r"(?:whatsapp|wa)\s*(?:number|no|desk|link|:)?\s*(\+?[\d\s-]{10,16})", re.IGNORECASE)

PAYMENT_LINK_HINTS = ("pay", "upi", "fee", "checkout", "razorpay", "cashfree", "paytm", "phonepe", "collect")
MULTILINGUAL_DIGIT_MAP = str.maketrans("०१२३४५६७८९௦௧௨௩௪௫௬௭௮௯", "01234567890123456789")


def normalize_multilingual_text(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text or "")
    return nfkc.translate(MULTILINGUAL_DIGIT_MAP)


def _normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if len(digits) == 10:
        return f"+91{digits}"
    if len(digits) == 12 and digits.startswith("91"):
        return f"+{digits}"
    return f"+{digits}" if digits else raw


def _snippet(text: str, needle: str) -> str:
    idx = text.lower().find(needle.lower())
    if idx == -1:
        return text[:180]
    start = max(0, idx - 45)
    end = min(len(text), idx + len(needle) + 65)
    return text[start:end].strip()


def extract_identifiers(clean_text: str) -> dict:
    """Backward-compatible Scam DNA Payment & Contact Extractor."""
    text = normalize_multilingual_text(clean_text or "")

    emails = sorted({m.lower() for m in EMAIL_REGEX.findall(text)})
    email_set = set(emails)

    upi_candidates = UPI_REGEX.findall(text)
    upi_ids = sorted({
        cand.lower()
        for cand in upi_candidates
        if cand.lower() not in email_set and "." not in cand.split("@", 1)[1]
    })

    merchant_refs = sorted({m.upper() for m in MERCHANT_REF_REGEX.findall(text)})
    phones = sorted({_normalize_phone(p) for p in PHONE_REGEX.findall(text)})

    return {
        "upi_ids": upi_ids,
        "payment_refs": merchant_refs,
        "phones": phones,
        "emails": emails,
    }


def extract_comprehensive_indicators(raw_text: str, source_ref: str = "") -> list[dict]:
    """Comprehensive Cyber Indicator Extraction (URLs, Domains, IPs, UPI, Payment, Social, Crypto)."""
    text = normalize_multilingual_text(raw_text or "")
    if not text.strip():
        return []

    found: dict[tuple[str, str], dict] = {}

    def _add(itype: str, raw_val: str, norm_val: str, method: str, conf: float, needle: str | None = None):
        if not norm_val or len(norm_val) < 3:
            return
        key = (itype, norm_val)
        if key not in found:
            found[key] = {
                "identifier_type": itype,
                "identifier_value": raw_val.strip(),
                "normalized_value": norm_val.strip(),
                "extraction_method": method,
                "confidence": conf,
                "source_ref": source_ref,
                "context_snippet": _snippet(text, needle or raw_val),
            }

    # 1. URLs & Payment Links
    for url_raw in URL_REGEX.findall(text):
        url_clean = url_raw.rstrip(".,;)")
        parsed = urlparse(url_clean)
        host = (parsed.hostname or "").lower()
        if any(h in url_clean.lower() for h in PAYMENT_LINK_HINTS):
            _add("payment_link", url_clean, url_clean.lower(), "regex", 0.94, url_clean)
        _add("url", url_clean, url_clean.lower(), "regex", 0.98, url_clean)
        if host:
            _add("domain", host, host, "regex", 0.97, host)

    # 2. Emails
    email_set = set()
    for em in EMAIL_REGEX.findall(text):
        em_l = em.lower()
        email_set.add(em_l)
        _add("email", em, em_l, "regex", 0.97, em)

    # 3. UPI IDs (excluding emails and social mentions)
    for cand in UPI_REGEX.findall(text):
        cand_l = cand.lower()
        domain_part = cand_l.split("@", 1)[1]
        if cand_l not in email_set and "." not in domain_part:
            _add("upi", cand, cand_l, "regex", 0.95, cand)

    # 4. Merchant / Payment References
    for mref in MERCHANT_REF_REGEX.findall(text):
        _add("payment_ref", mref.upper(), mref.upper(), "regex", 0.93, mref)

    # 5. Phones
    for ph in PHONE_REGEX.findall(text):
        norm_p = _normalize_phone(ph)
        _add("phone", ph.strip(), norm_p, "regex", 0.94, ph)

    # 6. IPv4 Addresses
    for ip in IPV4_REGEX.findall(text):
        _add("ip_address", ip, ip, "regex", 0.95, ip)

    # 7. Standalone Domains
    email_domains = {e.split("@", 1)[1] for e in email_set}
    for dom in DOMAIN_REGEX.findall(text):
        dom_l = dom.lower()
        if dom_l not in email_domains and not any(dom_l.endswith(s) for s in ("t.me", "wa.me", "fb.com")):
            _add("domain", dom, dom_l, "regex", 0.88, dom)

    # 8. Social Media Handles & URLs (Telegram, Instagram, Facebook, WhatsApp)
    for handle in TG_URL_REGEX.findall(text):
        _add("telegram", f"@{handle}", f"@{handle.lower()}", "regex", 0.95, handle)
    for handle in TG_CTX_REGEX.findall(text):
        _add("telegram", f"@{handle}", f"@{handle.lower()}", "nlp_context", 0.86, handle)

    for handle in IG_URL_REGEX.findall(text):
        _add("instagram", f"@{handle}", f"@{handle.lower()}", "regex", 0.95, handle)
    for handle in IG_CTX_REGEX.findall(text):
        _add("instagram", f"@{handle}", f"@{handle.lower()}", "nlp_context", 0.86, handle)

    for path in FB_URL_REGEX.findall(text):
        clean_fb = path.rstrip(".,;)")
        _add("facebook", f"fb.com/{clean_fb}", f"fb.com/{clean_fb.lower()}", "regex", 0.93, clean_fb)

    for wa in WA_URL_REGEX.findall(text):
        _add("whatsapp", f"wa.me/{wa}", f"wa.me/{wa.lower()}", "regex", 0.94, wa)
        digits = re.sub(r"\D", "", wa)
        if len(digits) >= 10:
            _add("phone", f"+{digits}", _normalize_phone(digits), "nlp_context", 0.88, wa)
    for wa_num in WA_CTX_REGEX.findall(text):
        digits = re.sub(r"\D", "", wa_num)
        if len(digits) >= 10:
            norm_p = _normalize_phone(digits)
            _add("whatsapp", norm_p, norm_p, "nlp_context", 0.87, wa_num)

    # 9. Crypto Wallets
    for eth in CRYPTO_ETH_REGEX.findall(text):
        _add("crypto_wallet", eth, eth.lower(), "regex", 0.96, eth)
    for btc in CRYPTO_BTC_REGEX.findall(text):
        _add("crypto_wallet", btc, btc, "regex", 0.90, btc)

    return list(found.values())


def compute_payment_similarity(pay_a: dict, pay_b: dict) -> dict:
    """Weighted Jaccard Overlap for UPI IDs & Payment References."""
    upi_a = set(pay_a.get("upi_ids") or [])
    upi_b = set(pay_b.get("upi_ids") or [])
    ref_a = set(pay_a.get("payment_refs") or [])
    ref_b = set(pay_b.get("payment_refs") or [])

    if not (upi_a or ref_a) and not (upi_b or ref_b):
        return {"score": 0.0, "available": False, "matched_upis": [], "matched_refs": []}

    if not (upi_a or ref_a) or not (upi_b or ref_b):
        return {"score": 0.0, "available": True, "matched_upis": [], "matched_refs": []}

    matched_upis = sorted(upi_a & upi_b)
    matched_refs = sorted(ref_a & ref_b)

    upi_union = upi_a | upi_b
    ref_union = ref_a | ref_b
    upi_j = (len(matched_upis) / len(upi_union)) if upi_union else 0.0
    ref_j = (len(matched_refs) / len(ref_union)) if ref_union else 0.0

    if upi_union and ref_union:
        score = (0.7 * upi_j) + (0.3 * ref_j)
    elif upi_union:
        score = upi_j
    else:
        score = ref_j

    return {
        "score": round(score * 100.0, 2),
        "available": True,
        "matched_upis": matched_upis,
        "matched_refs": matched_refs,
    }


def compute_contact_similarity(contact_a: dict, contact_b: dict) -> dict:
    """Jaccard Overlap for Phone Numbers & Email Addresses."""
    phones_a = set(contact_a.get("phones") or [])
    phones_b = set(contact_b.get("phones") or [])
    emails_a = set(contact_a.get("emails") or [])
    emails_b = set(contact_b.get("emails") or [])

    set_a = phones_a | emails_a
    set_b = phones_b | emails_b

    if not set_a and not set_b:
        return {"score": 0.0, "available": False, "matched_phones": [], "matched_emails": []}

    if not set_a or not set_b:
        return {"score": 0.0, "available": True, "matched_phones": [], "matched_emails": []}

    matched_phones = sorted(phones_a & phones_b)
    matched_emails = sorted(emails_a & emails_b)
    union_all = set_a | set_b
    score = len(set_a & set_b) / len(union_all) if union_all else 0.0

    return {
        "score": round(score * 100.0, 2),
        "available": True,
        "matched_phones": matched_phones,
        "matched_emails": matched_emails,
    }
