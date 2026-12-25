import re
from sqlalchemy.orm import Session
from app.models import Complaint, Website, ExtractedIdentifier, Investigation


def _norm_phone(val: str | None) -> str:
    if not val:
        return ""
    digits = re.sub(r"\D", "", val)
    if len(digits) == 10:
        return f"+91{digits}"
    if len(digits) == 12 and digits.startswith("91"):
        return f"+{digits}"
    return f"+{digits}" if digits else ""


def find_related_complaints(
    db: Session,
    domain: str,
    upi_ids: list[str],
    phones: list[str],
    emails: list[str],
) -> list[dict]:
    """Correlate website domain, UPI, phone, and email against complaint records."""
    complaints = db.query(Complaint).order_by(Complaint.complaint_date.desc()).all()
    upi_set = {u.lower() for u in upi_ids}
    phone_set = {_norm_phone(p) for p in phones if p}
    email_set = {e.lower() for e in emails}
    domain_l = domain.lower()

    matches: list[dict] = []
    for comp in complaints:
        evidence: list[str] = []
        if comp.reported_domain and comp.reported_domain.lower() == domain_l:
            evidence.append(f"Reported domain matches ({comp.reported_domain})")
        if comp.reported_upi and comp.reported_upi.lower() in upi_set:
            evidence.append(f"Reported UPI ID matches ({comp.reported_upi})")
        if comp.reported_phone and _norm_phone(comp.reported_phone) in phone_set:
            evidence.append(f"Reported phone matches ({comp.reported_phone})")
        if comp.reported_email and comp.reported_email.lower() in email_set:
            evidence.append(f"Reported email matches ({comp.reported_email})")

        if evidence:
            matches.append({
                "id": comp.id,
                "complaint_code": comp.complaint_code,
                "status_label": "Related complaint identified",
                "website_url": comp.website_url,
                "reported_domain": comp.reported_domain,
                "reported_phone": comp.reported_phone,
                "reported_upi": comp.reported_upi,
                "reported_email": comp.reported_email,
                "complaint_category": comp.complaint_category,
                "complainant_district": comp.complainant_district,
                "amount_reported_inr": float(comp.amount_reported_inr),
                "complaint_date": str(comp.complaint_date),
                "investigation_status": comp.investigation_status,
                "description": comp.description,
                "matching_evidence": evidence,
            })

    return matches


def correlate_all_complaints(db: Session) -> list[dict]:
    """Correlate all stored complaints with latest investigated websites."""
    complaints = db.query(Complaint).order_by(Complaint.complaint_date.desc()).all()
    websites = {w.id: w for w in db.query(Website).all()}

    latest_inv_ids = {}
    for inv in db.query(Investigation).order_by(Investigation.id.asc()).all():
        latest_inv_ids[inv.website_id] = inv.id

    idents_by_site: dict[int, list[ExtractedIdentifier]] = {}
    if latest_inv_ids:
        for row in db.query(ExtractedIdentifier).filter(
            ExtractedIdentifier.investigation_id.in_(set(latest_inv_ids.values()))
        ).all():
            idents_by_site.setdefault(row.website_id, []).append(row)

    results: list[dict] = []
    for comp in complaints:
        linked_sites: list[dict] = []
        for site_id, site in websites.items():
            site_idents = idents_by_site.get(site_id, [])
            site_upis = {i.identifier_value.lower() for i in site_idents if i.identifier_type == "upi"}
            site_phones = {_norm_phone(i.identifier_value) for i in site_idents if i.identifier_type == "phone"}
            site_emails = {i.identifier_value.lower() for i in site_idents if i.identifier_type == "email"}

            reasons: list[str] = []
            if comp.reported_domain.lower() == site.domain.lower():
                reasons.append(f"Domain: {site.domain}")
            if comp.reported_upi and comp.reported_upi.lower() in site_upis:
                reasons.append(f"UPI ID: {comp.reported_upi}")
            if comp.reported_phone and _norm_phone(comp.reported_phone) in site_phones:
                reasons.append(f"Phone: {comp.reported_phone}")
            if comp.reported_email and comp.reported_email.lower() in site_emails:
                reasons.append(f"Email: {comp.reported_email}")

            if reasons:
                linked_sites.append({
                    "website_id": site.id,
                    "domain": site.domain,
                    "matching_evidence": reasons,
                })

        results.append({
            "id": comp.id,
            "complaint_code": comp.complaint_code,
            "website_url": comp.website_url,
            "reported_domain": comp.reported_domain,
            "reported_phone": comp.reported_phone,
            "reported_upi": comp.reported_upi,
            "reported_email": comp.reported_email,
            "complaint_category": comp.complaint_category,
            "complainant_district": comp.complainant_district,
            "amount_reported_inr": float(comp.amount_reported_inr),
            "description": comp.description,
            "complaint_date": str(comp.complaint_date),
            "investigation_status": comp.investigation_status,
            "correlation_status": "Related complaint identified" if linked_sites else "No scanned match yet",
            "linked_websites": linked_sites,
        })

    return results
