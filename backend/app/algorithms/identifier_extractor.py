import re

EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
UPI_REGEX = re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9]{2,}\b")
MERCHANT_REF_REGEX = re.compile(r"\b(?:MERCHANT|PAY|TXN)-[A-Z0-9-]{4,}\b", re.IGNORECASE)
PHONE_REGEX = re.compile(r"(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b")


def _normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if len(digits) == 10:
        return f"+91{digits}"
    if len(digits) == 12 and digits.startswith("91"):
        return f"+{digits}"
    return f"+{digits}"


def extract_identifiers(clean_text: str) -> dict:
    """Extract Payment (UPI, Merchant Ref) & Contact (Phone, Email) Identifiers."""
    text = clean_text or ""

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

    # Shared UPI ID carries primary payment weight; shared merchant ref reinforces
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
