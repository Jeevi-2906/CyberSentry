from datetime import datetime
import uuid
from sqlalchemy.orm import Session
from app.algorithms.inspector import inspect_website, normalize_url_and_domain, SAMPLE_FIXTURE_MAP
from app.algorithms.dna_engine import generate_scam_dna, compare_scam_dna
from app.algorithms.risk_engine import calculate_risk_assessment
from app.algorithms.network_builder import rebuild_fraud_network
from app.models import (
    Officer,
    Website,
    Investigation,
    ScamDNAFingerprint,
    SimilarityResult,
    ExtractedIdentifier,
    Alert,
)
from app.services.complaint_service import find_related_complaints
from app.services.evidence_service import store_evidence_record, compute_sha256_bytes
from app.utils.logging_config import logger


def _dna_model_to_dict(dna: ScamDNAFingerprint) -> dict:
    return {
        "clean_text": dna.clean_text or "",
        "text_summary": dna.text_summary or "",
        "top_keywords": dna.top_keywords_json or [],
        "html_tag_distribution": dna.html_tag_distribution_json or {},
        "heading_structure": dna.heading_structure_json or [],
        "form_count": dna.form_count,
        "nav_link_count": dna.nav_link_count,
        "dom_signature": dna.dom_signature or "",
        "phash_value": dna.phash_value,
        "dhash_value": dna.dhash_value,
        "screenshot_path": dna.screenshot_path,
        "payment_ids": dna.payment_ids_json or {},
        "contact_info": dna.contact_info_json or {},
        "technical_info": dna.technical_info_json or {},
        "evidence_coverage": dna.evidence_coverage_json or {},
    }


def _latest_investigations_map(db: Session) -> dict[int, Investigation]:
    latest: dict[int, Investigation] = {}
    for inv in db.query(Investigation).filter(Investigation.status == "completed").order_by(Investigation.id.asc()).all():
        latest[inv.website_id] = inv
    return latest


def _recompute_site_risk(db: Session, inv: Investigation, dna: ScamDNAFingerprint, lure_hits: list[str]) -> None:
    site = inv.website
    sims = (
        db.query(SimilarityResult)
        .filter((SimilarityResult.investigation_a_id == inv.id) | (SimilarityResult.investigation_b_id == inv.id))
        .all()
    )

    max_sim = 0.0
    similar_domains: list[str] = []
    shared_pay_set: set[str] = set()
    shared_contact_set: set[str] = set()
    sites_map = {w.id: w for w in db.query(Website).all()}

    for sim in sims:
        score = float(sim.overall_score)
        other_id = sim.website_b_id if sim.website_a_id == site.id else sim.website_a_id
        other_site = sites_map.get(other_id)
        if score > max_sim:
            max_sim = score
        if score >= 35.0 and other_site:
            similar_domains.append(other_site.domain)

        details = sim.factor_details_json or {}
        pay = details.get("payment") or {}
        contact = details.get("contact") or {}
        shared_pay_set.update(pay.get("matched_upis") or [])
        shared_pay_set.update(pay.get("matched_refs") or [])
        shared_contact_set.update(contact.get("matched_phones") or [])
        shared_contact_set.update(contact.get("matched_emails") or [])

    pay_json = dna.payment_ids_json or {}
    contact_json = dna.contact_info_json or {}
    complaints = find_related_complaints(
        db,
        site.domain,
        pay_json.get("upi_ids") or [],
        contact_json.get("phones") or [],
        contact_json.get("emails") or [],
    )

    assessment = calculate_risk_assessment(
        max_similarity=max_sim,
        shared_payment_count=len(shared_pay_set),
        shared_contact_count=len(shared_contact_set),
        related_complaint_count=len(complaints),
        lure_hits=lure_hits,
        similar_domains=similar_domains,
    )

    inv.risk_score = assessment["risk_score"]
    inv.risk_level = assessment["risk_level"]
    inv.risk_summary = assessment["risk_summary"]
    inv.recommended_action = assessment["recommended_action"]
    site.status = "suspicious" if assessment["risk_score"] >= 30.0 else "monitored"


def run_scan_batch(db: Session, officer: Officer, targets: list[dict]) -> dict:
    """Execute isolated scan, Scam DNA generation, pairwise similarity, risk, alerts, network & evidence."""
    scanned_investigations: list[Investigation] = []
    lure_hits_by_inv: dict[int, list[str]] = {}

    for item in targets:
        raw_url = item["url"]
        inspection = inspect_website(raw_url)

        website = db.query(Website).filter(Website.domain == inspection.domain).first()
        if not website:
            website = Website(
                domain=inspection.domain,
                url=inspection.url,
                website_name=item.get("website_name") or inspection.domain,
                category=item.get("category") or "Fake Investment Portal",
                is_sample=inspection.is_sample,
                status="scanning",
            )
            db.add(website)
            db.flush()
        else:
            website.url = inspection.url
            if item.get("website_name"):
                website.website_name = item["website_name"]
            if item.get("category"):
                website.category = item["category"]
            website.is_sample = inspection.is_sample
            website.last_scanned_at = datetime.utcnow()

        dna_dict = generate_scam_dna(inspection)

        inv_code = f"INV-2026-{uuid.uuid4().hex[:6].upper()}"
        inv = Investigation(
            investigation_code=inv_code,
            website_id=website.id,
            officer_id=officer.id,
            status="completed",
            scan_duration_ms=inspection.duration_ms,
            completed_at=datetime.utcnow(),
        )
        db.add(inv)
        db.flush()

        dna_row = ScamDNAFingerprint(
            investigation_id=inv.id,
            website_id=website.id,
            text_summary=dna_dict["text_summary"],
            top_keywords_json=dna_dict["top_keywords"],
            clean_text=dna_dict["clean_text"],
            html_tag_distribution_json=dna_dict["html_tag_distribution"],
            heading_structure_json=dna_dict["heading_structure"],
            form_count=dna_dict["form_count"],
            nav_link_count=dna_dict["nav_link_count"],
            dom_signature=dna_dict["dom_signature"],
            phash_value=dna_dict["phash_value"],
            dhash_value=dna_dict["dhash_value"],
            screenshot_path=dna_dict["screenshot_path"],
            payment_ids_json=dna_dict["payment_ids"],
            contact_info_json=dna_dict["contact_info"],
            technical_info_json=dna_dict["technical_info"],
            evidence_coverage_json=dna_dict["evidence_coverage"],
        )
        db.add(dna_row)
        db.flush()

        # Store Extracted Identifiers
        for upi in dna_dict["payment_ids"]["upi_ids"]:
            db.add(ExtractedIdentifier(website_id=website.id, investigation_id=inv.id, identifier_type="upi", identifier_value=upi, context_snippet="Payment UPI ID"))
        for pref in dna_dict["payment_ids"]["payment_refs"]:
            db.add(ExtractedIdentifier(website_id=website.id, investigation_id=inv.id, identifier_type="payment_ref", identifier_value=pref, context_snippet="Merchant / Payment Ref"))
        for phone in dna_dict["contact_info"]["phones"]:
            db.add(ExtractedIdentifier(website_id=website.id, investigation_id=inv.id, identifier_type="phone", identifier_value=phone, context_snippet="Contact Phone"))
        for email in dna_dict["contact_info"]["emails"]:
            db.add(ExtractedIdentifier(website_id=website.id, investigation_id=inv.id, identifier_type="email", identifier_value=email, context_snippet="Contact Email"))

        # Record SHA-256 Evidence Artifact
        screenshot_sha256 = compute_sha256_bytes(inspection.screenshot_path.read_bytes()) if inspection.screenshot_path.exists() else None
        evidence_payload = {
            "investigation_code": inv.investigation_code,
            "domain": website.domain,
            "url": website.url,
            "source_mode": inspection.source_mode,
            "phash": dna_dict["phash_value"],
            "dhash": dna_dict["dhash_value"],
            "screenshot_sha256": screenshot_sha256,
            "payment_ids": dna_dict["payment_ids"],
            "contact_info": dna_dict["contact_info"],
            "top_keywords": dna_dict["top_keywords"],
        }
        store_evidence_record(
            db=db,
            investigation_id=inv.id,
            website_id=website.id,
            artifact_type="ScamDNA_Package",
            payload=evidence_payload,
            source_info=f"{inspection.source_mode}:{website.url}",
            artifact_path=dna_dict["screenshot_path"],
        )

        website.last_scanned_at = datetime.utcnow()
        scanned_investigations.append(inv)
        lure_hits_by_inv[inv.id] = dna_dict.get("lure_hits", [])

    db.flush()

    # Pairwise Scam DNA Comparison against all latest completed websites
    latest_invs = _latest_investigations_map(db)
    all_completed_sites = list(latest_invs.values())
    scanned_ids = {inv.id for inv in scanned_investigations}
    compared_pairs: set[tuple[int, int]] = set()
    alerts_created: list[dict] = []

    for inv_a in scanned_investigations:
        dna_a = _dna_model_to_dict(inv_a.fingerprint)
        for inv_b in all_completed_sites:
            if inv_a.website_id == inv_b.website_id or not inv_b.fingerprint:
                continue
            pair_key = (min(inv_a.website_id, inv_b.website_id), max(inv_a.website_id, inv_b.website_id))
            if pair_key in compared_pairs:
                continue
            compared_pairs.add(pair_key)

            dna_b = _dna_model_to_dict(inv_b.fingerprint)
            comp = compare_scam_dna(dna_a, dna_b)

            sim_row = SimilarityResult(
                website_a_id=inv_a.website_id,
                website_b_id=inv_b.website_id,
                investigation_a_id=inv_a.id,
                investigation_b_id=inv_b.id,
                text_score=comp["text_score"],
                structure_score=comp["structure_score"],
                visual_score=comp["visual_score"],
                payment_score=comp["payment_score"],
                contact_score=comp["contact_score"],
                technical_score=comp["technical_score"],
                overall_score=comp["overall_score"],
                coverage_ratio=comp["coverage_ratio"],
                factor_details_json=comp["factor_details"],
                explanation_json=comp["explanation"],
            )
            db.add(sim_row)
            db.flush()

            # Generate High-Risk Similarity Alert when significant overlap found
            pay_matched = comp["factor_details"]["payment"].get("matched_upis") or comp["factor_details"]["payment"].get("matched_refs")
            contact_matched = comp["factor_details"]["contact"].get("matched_phones") or comp["factor_details"]["contact"].get("matched_emails")
            if comp["overall_score"] >= 40.0 or pay_matched or contact_matched:
                severity = "Critical" if comp["overall_score"] >= 65.0 or pay_matched else "High"
                alert_code = f"ALT-{uuid.uuid4().hex[:6].upper()}"
                alert_row = Alert(
                    alert_code=alert_code,
                    investigation_id=inv_a.id,
                    website_id=inv_a.website_id,
                    related_website_id=inv_b.website_id,
                    severity=severity,
                    title=f"High Scam DNA Overlap: {inv_a.website.domain} <-> {inv_b.website.domain}",
                    description=" ".join(comp["explanation"][:2]),
                    similarity_score=comp["overall_score"],
                )
                db.add(alert_row)
                alerts_created.append({
                    "alert_code": alert_code,
                    "severity": severity,
                    "title": alert_row.title,
                    "similarity_score": comp["overall_score"],
                })

    db.flush()

    # Recompute Risk Score for all latest investigations
    for inv in all_completed_sites:
        if inv.fingerprint:
            _recompute_site_risk(db, inv, inv.fingerprint, lure_hits_by_inv.get(inv.id, []))

    db.commit()

    # Rebuild NetworkX Fraud Campaign Graph
    network_data = rebuild_fraud_network(db)
    logger.info("Completed batch scan of %d website(s); campaigns=%d", len(scanned_investigations), len(network_data["campaigns"]))

    return {
        "scanned_count": len(scanned_investigations),
        "investigations": [
            {
                "id": inv.id,
                "investigation_code": inv.investigation_code,
                "website_id": inv.website_id,
                "domain": inv.website.domain,
                "website_name": inv.website.website_name,
                "risk_score": float(inv.risk_score),
                "risk_level": inv.risk_level,
                "scan_duration_ms": inv.scan_duration_ms,
                "screenshot_path": inv.fingerprint.screenshot_path if inv.fingerprint else None,
            }
            for inv in scanned_investigations
        ],
        "alerts_created": alerts_created,
        "campaigns_discovered": len(network_data["campaigns"]),
    }


def get_sample_website_catalog() -> list[dict]:
    return [
        {
            "domain": "invest-example.in",
            "url": "https://invest-example.in",
            "website_name": "Apex Sovereign Capital",
            "category": "Fake Investment Portal",
            "summary": "Synthetic Sample A: Assured wealth scheme with UPI wealthdesk.demo@okaxis, phone +91 98000 11223, emerald-gold 3-card layout.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["invest-example.in"].exists(),
        },
        {
            "domain": "quick-profit-example.in",
            "url": "https://quick-profit-example.in",
            "website_name": "Rapid Yield Trade",
            "category": "Fake Investment Portal",
            "summary": "Synthetic Sample B: Crimson-amber 2-card layout sharing investment copy & UPI wealthdesk.demo@okaxis with Sample A.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["quick-profit-example.in"].exists(),
        },
        {
            "domain": "secure-return-example.in",
            "url": "https://secure-return-example.in",
            "website_name": "Shield Return Partners",
            "category": "Fake Investment Portal",
            "summary": "Synthetic Sample C: Cloned emerald-gold layout & phone +91 98000 11223 overlapping Sample A and merchant ref MERCHANT-DEMO-9901.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["secure-return-example.in"].exists(),
        },
    ]
