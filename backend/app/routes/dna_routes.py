from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.algorithms.dna_engine import compare_scam_dna
from app.database import get_db
from app.models import Officer, Website, Investigation, ScamDNAFingerprint, SimilarityResult
from app.schemas import CompareRequest
from app.utils.auth import get_current_officer

router = APIRouter(prefix="/api/dna", tags=["Scam DNA & Comparison"])


def _latest_dna_for_website(db: Session, website_id: int) -> tuple[Investigation | None, ScamDNAFingerprint | None]:
    inv = (
        db.query(Investigation)
        .filter(Investigation.website_id == website_id, Investigation.status == "completed")
        .order_by(Investigation.id.desc())
        .first()
    )
    if not inv or not inv.fingerprint:
        return inv, None
    return inv, inv.fingerprint


def _dna_payload(site: Website, inv: Investigation, dna: ScamDNAFingerprint) -> dict:
    return {
        "website_id": site.id,
        "domain": site.domain,
        "url": site.url,
        "website_name": site.website_name,
        "category": site.category,
        "investigation_id": inv.id,
        "investigation_code": inv.investigation_code,
        "risk_score": float(inv.risk_score),
        "risk_level": inv.risk_level,
        "text_summary": dna.text_summary,
        "top_keywords": dna.top_keywords_json or [],
        "html_tag_distribution": dna.html_tag_distribution_json or {},
        "heading_structure": dna.heading_structure_json or [],
        "form_count": dna.form_count,
        "nav_link_count": dna.nav_link_count,
        "dom_signature": dna.dom_signature,
        "phash_value": dna.phash_value,
        "dhash_value": dna.dhash_value,
        "screenshot_path": dna.screenshot_path,
        "payment_ids": dna.payment_ids_json or {},
        "contact_info": dna.contact_info_json or {},
        "technical_info": dna.technical_info_json or {},
        "evidence_coverage": dna.evidence_coverage_json or {},
        "created_at": dna.created_at.isoformat(),
    }


@router.get("")
def list_all_fingerprints(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    websites = db.query(Website).all()
    items = []
    for site in websites:
        inv, dna = _latest_dna_for_website(db, site.id)
        if inv and dna:
            items.append(_dna_payload(site, inv, dna))
    return {"fingerprints": items}


@router.get("/comparisons")
def list_comparisons(db: Session = Depends(get_db), _: Officer = Depends(get_current_officer)):
    rows = db.query(SimilarityResult).order_by(SimilarityResult.id.desc()).all()
    sites_map = {w.id: w for w in db.query(Website).all()}
    seen = set()
    items = []
    for r in rows:
        key = (min(r.website_a_id, r.website_b_id), max(r.website_a_id, r.website_b_id))
        if key in seen:
            continue
        seen.add(key)
        site_a = sites_map.get(r.website_a_id)
        site_b = sites_map.get(r.website_b_id)
        if not site_a or not site_b:
            continue
        items.append({
            "id": r.id,
            "website_a_id": site_a.id,
            "website_a_domain": site_a.domain,
            "website_b_id": site_b.id,
            "website_b_domain": site_b.domain,
            "text_score": float(r.text_score),
            "structure_score": float(r.structure_score),
            "visual_score": float(r.visual_score),
            "payment_score": float(r.payment_score),
            "contact_score": float(r.contact_score),
            "technical_score": float(r.technical_score),
            "overall_score": float(r.overall_score),
            "coverage_ratio": float(r.coverage_ratio),
            "explanation": r.explanation_json or [],
        })
    return {"comparisons": items}


@router.post("/compare")
def compare_two_websites(
    payload: CompareRequest,
    db: Session = Depends(get_db),
    _: Officer = Depends(get_current_officer),
):
    if payload.website_a_id == payload.website_b_id:
        raise HTTPException(status_code=400, detail="Select two distinct websites to compare.")

    site_a = db.query(Website).filter(Website.id == payload.website_a_id).first()
    site_b = db.query(Website).filter(Website.id == payload.website_b_id).first()
    if not site_a or not site_b:
        raise HTTPException(status_code=404, detail="Website not found")

    inv_a, dna_a = _latest_dna_for_website(db, site_a.id)
    inv_b, dna_b = _latest_dna_for_website(db, site_b.id)
    if not dna_a or not dna_b:
        raise HTTPException(status_code=400, detail="Both websites must be scanned before comparison.")

    dict_a = {
        "clean_text": dna_a.clean_text or "",
        "html_tag_distribution": dna_a.html_tag_distribution_json or {},
        "heading_structure": dna_a.heading_structure_json or [],
        "form_count": dna_a.form_count,
        "dom_signature": dna_a.dom_signature or "",
        "phash_value": dna_a.phash_value,
        "dhash_value": dna_a.dhash_value,
        "payment_ids": dna_a.payment_ids_json or {},
        "contact_info": dna_a.contact_info_json or {},
        "technical_info": dna_a.technical_info_json or {},
    }
    dict_b = {
        "clean_text": dna_b.clean_text or "",
        "html_tag_distribution": dna_b.html_tag_distribution_json or {},
        "heading_structure": dna_b.heading_structure_json or [],
        "form_count": dna_b.form_count,
        "dom_signature": dna_b.dom_signature or "",
        "phash_value": dna_b.phash_value,
        "dhash_value": dna_b.dhash_value,
        "payment_ids": dna_b.payment_ids_json or {},
        "contact_info": dna_b.contact_info_json or {},
        "technical_info": dna_b.technical_info_json or {},
    }

    result = compare_scam_dna(dict_a, dict_b)
    return {
        "website_a": _dna_payload(site_a, inv_a, dna_a),
        "website_b": _dna_payload(site_b, inv_b, dna_b),
        "comparison": result,
    }
