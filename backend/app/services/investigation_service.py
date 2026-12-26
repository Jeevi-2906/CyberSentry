from datetime import datetime, timezone
import uuid
from sqlalchemy.orm import Session
from app.algorithms.classification_engine import classify_website
from app.algorithms.dna_engine import generate_scam_dna, compare_scam_dna
from app.algorithms.identifier_extractor import extract_comprehensive_indicators
from app.algorithms.inspector import inspect_website, SAMPLE_FIXTURE_MAP
from app.algorithms.network_builder import rebuild_fraud_network
from app.algorithms.payment_intel import analyze_payment_infrastructure
from app.algorithms.payment_risk_engine import calculate_payment_risk
from app.algorithms.red_flag_engine import evaluate_website_red_flags
from app.algorithms.risk_engine import calculate_risk_assessment
from app.algorithms.technical_inspector import extract_domain_intelligence
from app.models import (
    Officer,
    Website,
    Investigation,
    ScamDNAFingerprint,
    SimilarityResult,
    ExtractedIdentifier,
    DomainIntelligence,
    PaymentIntelligence,
    PaymentRiskResult,
    WebsiteRedFlag,
    WebsiteClassification,
    Alert,
)
from app.services.blacklist_service import run_blacklist_checks
from app.services.complaint_service import find_related_complaints
from app.services.correlation_service import correlate_indicators_for_entity, determine_website_intelligence_status
from app.services.evidence_service import store_evidence_record, compute_sha256_bytes
from app.utils.auth import record_audit_log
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


def _recompute_site_risk_and_classification(
    db: Session,
    inv: Investigation,
    dna: ScamDNAFingerprint,
    lure_hits: list[str],
    dom_intel: dict,
    pay_intel: dict,
    corr_matches: list[dict],
    bl_result: dict,
) -> None:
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

    rf_eval = evaluate_website_red_flags(
        domain=site.domain,
        clean_text=dna.clean_text or "",
        forms_analysis=inv.forms_analysis_json or {},
        domain_intel=dom_intel,
        payment_intel=pay_intel,
        correlation_matches=corr_matches,
        blacklist_result=bl_result,
        complaint_count=len(complaints),
        max_dna_similarity=max_sim,
    )

    db.query(WebsiteRedFlag).filter(WebsiteRedFlag.investigation_id == inv.id).delete()
    for rf in rf_eval["red_flags"]:
        db.add(WebsiteRedFlag(
            website_id=site.id,
            investigation_id=inv.id,
            name=rf["name"],
            category=rf["category"],
            severity=rf["severity"],
            weight=rf["weight"],
            explanation=rf["explanation"],
            evidence=rf["evidence"],
            source=rf["source"],
            verification_status=rf["verification_status"],
        ))

    cov_map = dna.evidence_coverage_json or {}
    available_cnt = sum(1 for v in cov_map.values() if v)
    evidence_cov_pct = round((available_cnt / max(len(cov_map), 1)) * 100.0, 2)

    assessment = calculate_risk_assessment(
        max_similarity=max_sim,
        shared_payment_count=len(shared_pay_set),
        shared_contact_count=len(shared_contact_set),
        related_complaint_count=len(complaints),
        lure_hits=lure_hits,
        similar_domains=similar_domains,
        weighted_red_flag_score=rf_eval["weighted_red_flag_score"],
        red_flag_percentage=rf_eval["red_flag_percentage"],
        evidence_coverage_pct=evidence_cov_pct,
        is_benign_whitelisted=bool(site.is_benign_whitelisted),
    )

    inv.risk_score = assessment["risk_score"]
    inv.risk_level = assessment["risk_level"]
    inv.total_criteria_count = rf_eval["total_applicable_criteria"]
    inv.red_flag_count = rf_eval["red_flag_count"]
    inv.red_flag_percentage = rf_eval["red_flag_percentage"]
    inv.evidence_coverage_pct = evidence_cov_pct
    inv.scoring_version = assessment["scoring_version"]
    inv.risk_summary = assessment["risk_summary"]
    inv.recommended_action = assessment["recommended_action"]
    site.status = "benign" if site.is_benign_whitelisted and assessment["risk_score"] < 15 else ("suspicious" if assessment["risk_score"] >= 30.0 else "monitored")

    cls_res = classify_website(
        domain=site.domain,
        clean_text=dna.clean_text or "",
        forms_analysis=inv.forms_analysis_json or {},
        payment_intel=pay_intel,
        red_flags=rf_eval["red_flags"],
        complaints_count=len(complaints),
        blacklist_status=bl_result.get("overall_status", "Not Found"),
        website_risk_score=assessment["risk_score"],
        is_benign_whitelisted=bool(site.is_benign_whitelisted),
    )

    db.query(WebsiteClassification).filter(WebsiteClassification.investigation_id == inv.id).delete()
    db.add(WebsiteClassification(
        website_id=site.id,
        investigation_id=inv.id,
        recommended_category=cls_res["recommended_category"],
        confidence=cls_res["confidence"],
        reasons_json=cls_res["reasons"],
        supporting_evidence_json=cls_res["supporting_evidence"],
        is_ai_assisted=cls_res["is_ai_assisted"],
        llm_status=cls_res["llm_status"],
    ))


def run_scan_batch(db: Session, officer: Officer, targets: list[dict]) -> dict:
    """Coordinate Agents 2-7 across all target websites in one connected workflow."""
    scanned_investigations: list[Investigation] = []
    lure_hits_by_inv: dict[int, list[str]] = {}
    extra_ctx_by_inv: dict[int, dict] = {}
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    for item in targets:
        raw_url = item["url"]
        inspection = inspect_website(raw_url)

        website = db.query(Website).filter(Website.domain == inspection.domain).first()
        if not website:
            website = Website(
                domain=inspection.domain,
                url=inspection.url,
                website_name=item.get("website_name") or inspection.page_title or inspection.domain,
                category=item.get("category") or "Suspicious – category undetermined",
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
            website.last_scanned_at = now

        dna_dict = generate_scam_dna(inspection)
        dom_intel = extract_domain_intelligence(inspection.domain, inspection.is_sample)

        inv_code = f"INV-2026-{uuid.uuid4().hex[:6].upper()}"
        inv = Investigation(
            investigation_code=inv_code,
            website_id=website.id,
            officer_id=officer.id,
            status="completed",
            original_url=inspection.original_url,
            final_url=inspection.final_url,
            redirect_history_json=inspection.redirect_history,
            http_status=inspection.http_status,
            page_title=inspection.page_title,
            inspection_status=inspection.inspection_status,
            failure_reason=inspection.failure_reason,
            forms_analysis_json=inspection.forms_analysis,
            scan_duration_ms=inspection.duration_ms,
            completed_at=now,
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
            technical_info_json=dom_intel,
            evidence_coverage_json=dna_dict["evidence_coverage"],
        )
        db.add(dna_row)

        db.add(DomainIntelligence(
            website_id=website.id,
            investigation_id=inv.id,
            domain=inspection.domain,
            registrar=dom_intel.get("registrar"),
            registration_date=dom_intel.get("registration_date"),
            expiry_date=dom_intel.get("expiry_date"),
            domain_status_json=dom_intel.get("domain_status"),
            abuse_contact=dom_intel.get("abuse_contact"),
            a_records_json=dom_intel.get("a_records"),
            aaaa_records_json=dom_intel.get("aaaa_records"),
            ns_records_json=dom_intel.get("ns_records"),
            mx_records_json=dom_intel.get("mx_records"),
            resolved_ips_json=dom_intel.get("resolved_ips"),
            hosting_org=dom_intel.get("hosting_org"),
            asn_info=dom_intel.get("asn_info"),
            cdn_proxy_indicators_json=dom_intel.get("cdn_proxy_indicators"),
            ssl_issuer=dom_intel.get("ssl_issuer"),
            ssl_subject=dom_intel.get("ssl_subject"),
            ssl_not_before=dom_intel.get("ssl_not_before"),
            ssl_not_after=dom_intel.get("ssl_not_after"),
            ssl_details_json=dom_intel.get("ssl_details"),
            data_sources_json=dom_intel.get("data_sources"),
            unavailable_fields_json=dom_intel.get("unavailable_fields"),
            lookup_errors_json=dom_intel.get("lookup_errors"),
        ))

        # Comprehensive Cyber Indicator Extraction (Website text + metadata)
        full_ind_text = f"{inspection.final_url} | {dna_dict['clean_text']} | {' '.join(inspection.page_metadata.get('external_links') or [])}"
        indicators = extract_comprehensive_indicators(full_ind_text, source_ref=inv.investigation_code)
        for ind in indicators:
            db.add(ExtractedIdentifier(
                website_id=website.id,
                investigation_id=inv.id,
                identifier_type=ind["identifier_type"],
                identifier_value=ind["identifier_value"],
                normalized_value=ind["normalized_value"],
                extraction_method=ind["extraction_method"],
                confidence=ind["confidence"],
                source_type="website",
                source_ref=inv.investigation_code,
                context_snippet=ind["context_snippet"],
            ))
        db.flush()

        # Agent 2: Intelligence Correlation & Blacklist Check
        corr_matches = correlate_indicators_for_entity(
            db, "website", website.id, indicators, exclude_website_id=website.id
        )
        bl_result = run_blacklist_checks(
            db, website.id, inv.id, inspection.domain, inspection.final_url, dom_intel.get("resolved_ips") or [], indicators
        )
        website.intelligence_status = determine_website_intelligence_status(db, inspection.domain)

        # Agent 4: Payment Infrastructure & Dedicated Payment Risk Score
        pay_intel = analyze_payment_infrastructure(
            inspection.domain, inspection.html, dna_dict["clean_text"], website.website_name
        )
        db.add(PaymentIntelligence(
            website_id=website.id,
            investigation_id=inv.id,
            payment_methods_json=pay_intel["payment_methods"],
            upi_ids_json=pay_intel["upi_ids"],
            beneficiary_names_json=pay_intel["beneficiary_names"],
            gateway_names_json=pay_intel["gateway_names"],
            gateway_domains_json=pay_intel["gateway_domains"],
            payment_urls_json=pay_intel["payment_urls"],
            qr_indicators_json=pay_intel["qr_indicators"],
            payment_contacts_json=pay_intel["payment_contacts"],
            red_flags_json=pay_intel["red_flags"],
            evidence_locations_json=pay_intel["evidence_locations"],
        ))
        pay_risk = calculate_payment_risk(pay_intel)
        db.add(PaymentRiskResult(
            website_id=website.id,
            investigation_id=inv.id,
            payment_risk_score=pay_risk["payment_risk_score"],
            payment_risk_level=pay_risk["payment_risk_level"],
            methods_count=pay_risk["methods_count"],
            identifiers_count=pay_risk["identifiers_count"],
            red_flag_count=pay_risk["red_flag_count"],
            breakdown_json=pay_risk["breakdown"],
            scoring_version=pay_risk["scoring_version"],
            verification_status=pay_risk["verification_status"],
        ))
        if pay_risk["payment_risk_score"] >= 50.0:
            db.add(Alert(
                alert_code=f"ALT-PAY-{uuid.uuid4().hex[:5].upper()}",
                investigation_id=inv.id,
                website_id=website.id,
                alert_category="payment_risk",
                severity=pay_risk["payment_risk_level"],
                title=f"High Payment Risk ({pay_risk['payment_risk_score']}/100): {website.domain}",
                description="; ".join(b["title"] for b in pay_risk["breakdown"][:3]),
                similarity_score=pay_risk["payment_risk_score"],
            ))

        # Agent 7: Rich Evidence Preservation Package with SHA-256
        screenshot_sha256 = compute_sha256_bytes(inspection.screenshot_path.read_bytes()) if inspection.screenshot_path.exists() else None
        evidence_payload = {
            "investigation_code": inv.investigation_code,
            "domain": website.domain,
            "original_url": inspection.original_url,
            "final_url": inspection.final_url,
            "http_status": inspection.http_status,
            "page_title": inspection.page_title,
            "access_timestamp": inspection.access_timestamp,
            "source_mode": inspection.source_mode,
            "text_excerpt": dna_dict["text_summary"],
            "html_metadata": inspection.page_metadata,
            "forms_analysis": inspection.forms_analysis,
            "phash": dna_dict["phash_value"],
            "dhash": dna_dict["dhash_value"],
            "screenshot_sha256": screenshot_sha256,
            "payment_methods": pay_intel["payment_methods"],
            "payment_ids": dna_dict["payment_ids"],
            "gateway_domains": pay_intel["gateway_domains"],
            "qr_indicators": pay_intel["qr_indicators"],
            "contact_info": dna_dict["contact_info"],
            "intelligence_status": website.intelligence_status,
            "blacklist_status": bl_result["overall_status"],
        }
        store_evidence_record(
            db=db,
            investigation_id=inv.id,
            website_id=website.id,
            artifact_type="Investigation_Evidence_Package",
            payload=evidence_payload,
            source_info=f"{inspection.source_mode}:{inspection.final_url}",
            artifact_path=dna_dict["screenshot_path"],
        )

        website.last_scanned_at = now
        scanned_investigations.append(inv)
        lure_hits_by_inv[inv.id] = dna_dict.get("lure_hits", [])
        extra_ctx_by_inv[inv.id] = {
            "dom_intel": dom_intel,
            "pay_intel": pay_intel,
            "corr_matches": corr_matches,
            "bl_result": bl_result,
        }

    db.flush()

    # Pairwise Scam DNA Comparison against all latest completed websites
    latest_invs = _latest_investigations_map(db)
    all_completed_sites = list(latest_invs.values())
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

            db.add(SimilarityResult(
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
            ))
            db.flush()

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
                    alert_category="similarity",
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

    # Recompute Red Flags, Risk Score & Classification for scanned & affected sites
    for inv in all_completed_sites:
        if inv.fingerprint:
            ctx = extra_ctx_by_inv.get(inv.id)
            if not ctx:
                pay_row = db.query(PaymentIntelligence).filter(PaymentIntelligence.investigation_id == inv.id).first()
                dom_row = db.query(DomainIntelligence).filter(DomainIntelligence.investigation_id == inv.id).first()
                ctx = {
                    "dom_intel": {"registration_date": dom_row.registration_date if dom_row else None},
                    "pay_intel": {
                        "upi_ids": pay_row.upi_ids_json if pay_row else [],
                        "crypto_wallets": [],
                        "payment_urls": pay_row.payment_urls_json if pay_row else [],
                        "red_flags": pay_row.red_flags_json if pay_row else [],
                    },
                    "corr_matches": [],
                    "bl_result": {"overall_status": "Not Found", "matches": []},
                }
            _recompute_site_risk_and_classification(
                db, inv, inv.fingerprint, lure_hits_by_inv.get(inv.id, []),
                ctx["dom_intel"], ctx["pay_intel"], ctx["corr_matches"], ctx["bl_result"],
            )

    record_audit_log(db, officer, "website_scan_batch", "investigation_batch", str(len(scanned_investigations)), {
        "domains": [i.website.domain for i in scanned_investigations]
    })
    db.commit()

    # Agent 6: Rebuild Persistent Fraud Network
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
                "red_flag_percentage": float(inv.red_flag_percentage),
                "inspection_status": inv.inspection_status,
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
            "category": "Fake investment/trading website",
            "summary": "Sample A: Assured wealth scheme with UPI wealthdesk.demo@okaxis, phone +91 98000 11223, emerald-gold layout.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["invest-example.in"].exists(),
        },
        {
            "domain": "quick-profit-example.in",
            "url": "https://quick-profit-example.in",
            "website_name": "Rapid Yield Trade",
            "category": "Fake investment/trading website",
            "summary": "Sample B: Crimson-amber layout sharing investment copy & UPI wealthdesk.demo@okaxis with Sample A.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["quick-profit-example.in"].exists(),
        },
        {
            "domain": "secure-return-example.in",
            "url": "https://secure-return-example.in",
            "website_name": "Shield Return Partners",
            "category": "Fake investment/trading website",
            "summary": "Sample C: Cloned layout & phone +91 98000 11223 overlapping Sample A and MERCHANT-DEMO-9901.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["secure-return-example.in"].exists(),
        },
        {
            "domain": "tngov-relief-verify-example.in",
            "url": "https://tngov-relief-verify-example.in",
            "website_name": "State Citizen Relief Desk (Synthetic)",
            "category": "Fake government website",
            "summary": "Sample D: Fake govt relief portal using personal UPI rajesh.kumar99@ybl, external payment link, and credential/card form.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["tngov-relief-verify-example.in"].exists(),
        },
        {
            "domain": "invest-examp1e.in",
            "url": "https://invest-examp1e.in",
            "website_name": "Apex Sovereign Desk (Look-alike)",
            "category": "Cryptocurrency/virtual-asset scam website",
            "summary": "Sample E: Typosquat domain (1 instead of l) requesting USDT wallet & shared UPI wealthdesk.demo@okaxis.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["invest-examp1e.in"].exists(),
        },
        {
            "domain": "chennai-library-benign-example.in",
            "url": "https://chennai-library-benign-example.in",
            "website_name": "Chennai Public Digital Library",
            "category": "Benign/legitimate",
            "summary": "Sample F (Benign Control): Informational library site with zero payment requests, zero lures, and zero complaints.",
            "fixture_exists": SAMPLE_FIXTURE_MAP["chennai-library-benign-example.in"].exists(),
        },
    ]
