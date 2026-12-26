from urllib.parse import urlparse
from rapidfuzz import fuzz
from sqlalchemy.orm import Session
from app.models import (
    Complaint,
    Website,
    ExtractedIdentifier,
    BlacklistRecord,
    IntelligenceMatch,
    MonitoringTarget,
    Investigation,
)

HOMOGLYPH_MAP = str.maketrans({"1": "l", "0": "o", "5": "s", "3": "e", "4": "a", "7": "t"})


def _split_domain(domain: str) -> tuple[str, str]:
    d = domain.lower().strip().lstrip("www.")
    parts = d.split(".")
    if len(parts) >= 2:
        return ".".join(parts[:-1]), parts[-1]
    return d, ""


def _homoglyph_skeleton(label: str) -> str:
    return label.lower().replace("rn", "m").replace("vv", "w").translate(HOMOGLYPH_MAP)


def determine_website_intelligence_status(db: Session, domain: str) -> str:
    """Grounded Intelligence Status from real DB records only."""
    dom_l = domain.lower().strip()
    site = db.query(Website).filter(Website.domain == dom_l).first()
    if site and site.is_benign_whitelisted:
        return "Whitelisted/Benign"

    bl = db.query(BlacklistRecord).filter(
        BlacklistRecord.indicator_type == "domain",
        BlacklistRecord.indicator_value == dom_l,
    ).first()
    if bl and bl.status == "Confirmed Blacklisted":
        return "Blacklisted"

    if site and site.monitoring_enabled:
        return "Under Monitoring"

    mon = db.query(MonitoringTarget).filter(MonitoringTarget.domain == dom_l, MonitoringTarget.status == "active").first()
    if mon:
        return "Under Monitoring"

    comp = db.query(Complaint).filter(Complaint.reported_domain == dom_l).first()
    if comp:
        return "Previously Reported"

    if site and db.query(Investigation).filter(Investigation.website_id == site.id, Investigation.status == "completed").first():
        return "Previously Actioned"

    if bl:
        return "Previously Reported"

    return "New"


def correlate_indicators_for_entity(
    db: Session,
    source_entity_type: str,
    source_entity_id: int,
    indicators: list[dict],
    exclude_complaint_id: int | None = None,
    exclude_website_id: int | None = None,
) -> list[dict]:
    """Agent 2: Centralised Intelligence Correlation Engine (Exact, Fuzzy, Look-alike, TLD, Social, Payment, Blacklist)."""
    existing_complaints = db.query(Complaint).all()
    existing_websites = db.query(Website).all()
    existing_idents = db.query(ExtractedIdentifier).all()
    blacklist_rows = db.query(BlacklistRecord).all()

    matches_out: list[dict] = []
    seen_match_keys: set[tuple] = set()

    def _record_match(
        original: str,
        matched: str,
        itype: str,
        mtype: str,
        score: float,
        src_rec_type: str,
        src_rec_id: str,
        rel_comp_id: int | None,
        intel_status: str,
        explanation: str,
    ):
        dedup_key = (original.lower(), matched.lower(), mtype, src_rec_type, src_rec_id)
        if dedup_key in seen_match_keys:
            return
        seen_match_keys.add(dedup_key)
        row = IntelligenceMatch(
            source_entity_type=source_entity_type,
            source_entity_id=source_entity_id,
            original_indicator=original,
            matched_indicator=matched,
            indicator_type=itype,
            match_type=mtype,
            similarity_score=round(score, 2),
            source_record_type=src_rec_type,
            source_record_id=str(src_rec_id),
            related_complaint_id=rel_comp_id,
            intelligence_status=intel_status,
            explanation=explanation,
        )
        db.add(row)
        db.flush()
        matches_out.append({
            "id": row.id,
            "original_indicator": original,
            "matched_indicator": matched,
            "indicator_type": itype,
            "match_type": mtype,
            "similarity_score": round(score, 2),
            "source_record": f"{src_rec_type}:{src_rec_id}",
            "related_complaint_id": rel_comp_id,
            "intelligence_status": intel_status,
            "explanation": explanation,
            "match_timestamp": row.created_at.isoformat(),
        })

    for ind in indicators:
        itype = ind["identifier_type"]
        ival = ind["identifier_value"]
        inorm = (ind.get("normalized_value") or ival).lower()

        if itype == "url":
            inorm_host = (urlparse(inorm).hostname or "").lower()
        else:
            inorm_host = inorm

        # 1. Blacklist matching
        for bl in blacklist_rows:
            if bl.indicator_value.lower() in (inorm, inorm_host):
                _record_match(
                    ival, bl.indicator_value, itype, "blacklist_exact", 100.0,
                    "blacklist", str(bl.id), None,
                    "Blacklisted" if bl.status == "Confirmed Blacklisted" else "Previously Reported",
                    f"Matched {bl.status} record ({bl.source_name}, Demo={bl.is_demo_record}): {bl.reason}",
                )

        # 2. Complaint exact indicator matching
        for comp in existing_complaints:
            if exclude_complaint_id and comp.id == exclude_complaint_id:
                continue
            comp_vals = [
                ("domain", comp.reported_domain),
                ("upi", comp.reported_upi),
                ("phone", comp.reported_phone),
                ("email", comp.reported_email),
            ]
            for ctype, cval in comp_vals:
                if not cval:
                    continue
                if cval.lower() == inorm or (ctype == "domain" and cval.lower() == inorm_host):
                    mtype = "repeated_payment" if ctype == "upi" else "repeated_contact" if ctype in ("phone", "email") else "exact"
                    _record_match(
                        ival, cval, itype, mtype, 100.0,
                        "complaint", comp.complaint_code, comp.id,
                        "Previously Reported",
                        f"Exact {ctype} match against complaint {comp.complaint_code} ({comp.complainant_district}).",
                    )

        # 3. Domain fuzzy, look-alike, typosquat & TLD variation against known websites
        if itype == "domain" and inorm_host:
            sld_a, tld_a = _split_domain(inorm_host)
            skel_a = _homoglyph_skeleton(sld_a)
            for site in existing_websites:
                if exclude_website_id and site.id == exclude_website_id:
                    continue
                site_dom = site.domain.lower()
                if site_dom == inorm_host:
                    _record_match(
                        ival, site.domain, "domain", "exact", 100.0,
                        "website", site.domain, None,
                        site.intelligence_status or "Previously Reported",
                        f"Exact domain match with stored website {site.domain}.",
                    )
                    continue
                sld_b, tld_b = _split_domain(site_dom)
                skel_b = _homoglyph_skeleton(sld_b)
                if sld_a == sld_b and tld_a != tld_b:
                    _record_match(
                        ival, site.domain, "domain", "tld_variation", 92.0,
                        "website", site.domain, None,
                        "Previously Reported",
                        f"TLD variation detected: '{inorm_host}' shares base domain '{sld_a}' with '{site.domain}'.",
                    )
                elif skel_a == skel_b and sld_a != sld_b:
                    _record_match(
                        ival, site.domain, "domain", "lookalike_homoglyph", 95.0,
                        "website", site.domain, None,
                        "Previously Reported",
                        f"Look-alike/homoglyph domain detected: '{inorm_host}' mimics '{site.domain}'.",
                    )
                else:
                    ratio = fuzz.ratio(sld_a, sld_b)
                    if ratio >= 80.0:
                        _record_match(
                            ival, site.domain, "domain", "fuzzy_typosquat", ratio,
                            "website", site.domain, None,
                            "Previously Reported",
                            f"Fuzzy typographical similarity ({round(ratio, 1)}%) between '{inorm_host}' and '{site.domain}'.",
                        )

        # 4. Extracted identifiers table cross-check (Social handles, UPIs, IPs, Crypto, Contacts)
        for ex in existing_idents:
            if exclude_complaint_id and ex.complaint_id == exclude_complaint_id:
                continue
            if exclude_website_id and ex.website_id == exclude_website_id:
                continue
            ex_norm = (ex.normalized_value or ex.identifier_value).lower()
            if ex.identifier_type == itype and ex_norm == inorm:
                mtype = (
                    "repeated_payment" if itype in ("upi", "payment_ref", "payment_link", "crypto_wallet")
                    else "similar_social" if itype in ("telegram", "instagram", "facebook", "whatsapp")
                    else "repeated_contact" if itype in ("phone", "email")
                    else "exact"
                )
                _record_match(
                    ival, ex.identifier_value, itype, mtype, 100.0,
                    ex.source_type, ex.source_ref or str(ex.id), ex.complaint_id,
                    "Previously Reported",
                    f"Repeated {itype} indicator found in {ex.source_type} ({ex.source_ref or ex.id}).",
                )
            elif itype in ("telegram", "instagram", "facebook") and ex.identifier_type == itype:
                ratio = fuzz.ratio(inorm, ex_norm)
                if 82.0 <= ratio < 100.0:
                    _record_match(
                        ival, ex.identifier_value, itype, "similar_social", ratio,
                        ex.source_type, ex.source_ref or str(ex.id), ex.complaint_id,
                        "Previously Reported",
                        f"Similar {itype} handle ({round(ratio, 1)}%) to {ex.identifier_value} in {ex.source_ref}.",
                    )

    db.commit()
    return matches_out
