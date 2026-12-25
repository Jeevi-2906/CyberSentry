from app.algorithms.inspector import InspectionResult
from app.algorithms.text_similarity import extract_text_features, compute_text_similarity
from app.algorithms.structure_similarity import extract_structure_features, compute_structure_similarity
from app.algorithms.visual_similarity import extract_visual_hashes, compute_visual_similarity
from app.algorithms.identifier_extractor import (
    extract_identifiers,
    compute_payment_similarity,
    compute_contact_similarity,
)
from app.algorithms.technical_inspector import extract_technical_info, compute_technical_similarity

FACTOR_WEIGHTS = {
    "text": 0.25,
    "structure": 0.20,
    "visual": 0.20,
    "payment": 0.20,
    "contact": 0.10,
    "technical": 0.05,
}


def generate_scam_dna(inspection: InspectionResult) -> dict:
    """Scam DNA 6-Category Digital Fingerprint Generator."""
    text_feat = extract_text_features(inspection.html)
    struct_feat = extract_structure_features(inspection.html)
    visual_feat = extract_visual_hashes(inspection.screenshot_path)
    ident_feat = extract_identifiers(text_feat["clean_text"])
    tech_feat = extract_technical_info(inspection.domain, inspection.is_sample)

    payment_info = {
        "upi_ids": ident_feat["upi_ids"],
        "payment_refs": ident_feat["payment_refs"],
    }
    contact_info = {
        "phones": ident_feat["phones"],
        "emails": ident_feat["emails"],
    }

    coverage = {
        "text": bool(text_feat["clean_text"]),
        "structure": bool(struct_feat["total_tags"] > 0),
        "visual": bool(visual_feat["available"]),
        "payment": bool(payment_info["upi_ids"] or payment_info["payment_refs"]),
        "contact": bool(contact_info["phones"] or contact_info["emails"]),
        "technical": bool(tech_feat["available"]),
    }

    return {
        "text_summary": text_feat["text_summary"],
        "top_keywords": text_feat["top_keywords"],
        "clean_text": text_feat["clean_text"],
        "lure_hits": text_feat["lure_hits"],
        "html_tag_distribution": struct_feat["tag_distribution"],
        "heading_structure": struct_feat["heading_structure"],
        "form_count": struct_feat["form_count"],
        "nav_link_count": struct_feat["nav_link_count"],
        "dom_signature": struct_feat["dom_signature"],
        "phash_value": visual_feat["phash"],
        "dhash_value": visual_feat["dhash"],
        "screenshot_path": inspection.screenshot_filename,
        "payment_ids": payment_info,
        "contact_info": contact_info,
        "technical_info": tech_feat,
        "evidence_coverage": coverage,
    }


def compare_scam_dna(dna_a: dict, dna_b: dict) -> dict:
    """Weighted 6-Factor Scam DNA Comparison & Explainability Generator."""
    text_res = compute_text_similarity(dna_a.get("clean_text", ""), dna_b.get("clean_text", ""))
    struct_res = compute_structure_similarity(
        {
            "tag_distribution": dna_a.get("html_tag_distribution"),
            "dom_signature": dna_a.get("dom_signature"),
            "heading_structure": dna_a.get("heading_structure"),
            "form_count": dna_a.get("form_count", 0),
        },
        {
            "tag_distribution": dna_b.get("html_tag_distribution"),
            "dom_signature": dna_b.get("dom_signature"),
            "heading_structure": dna_b.get("heading_structure"),
            "form_count": dna_b.get("form_count", 0),
        },
    )
    vis_res = compute_visual_similarity(
        {"phash": dna_a.get("phash_value"), "dhash": dna_a.get("dhash_value")},
        {"phash": dna_b.get("phash_value"), "dhash": dna_b.get("dhash_value")},
    )
    pay_res = compute_payment_similarity(dna_a.get("payment_ids") or {}, dna_b.get("payment_ids") or {})
    contact_res = compute_contact_similarity(dna_a.get("contact_info") or {}, dna_b.get("contact_info") or {})
    tech_res = compute_technical_similarity(dna_a.get("technical_info") or {}, dna_b.get("technical_info") or {})

    overall = (
        text_res["score"] * FACTOR_WEIGHTS["text"]
        + struct_res["score"] * FACTOR_WEIGHTS["structure"]
        + vis_res["score"] * FACTOR_WEIGHTS["visual"]
        + pay_res["score"] * FACTOR_WEIGHTS["payment"]
        + contact_res["score"] * FACTOR_WEIGHTS["contact"]
        + tech_res["score"] * FACTOR_WEIGHTS["technical"]
    )

    availability = {
        "text": text_res["available"],
        "structure": struct_res["available"],
        "visual": vis_res["available"],
        "payment": pay_res["available"],
        "contact": contact_res["available"],
        "technical": tech_res["available"],
    }
    covered_weight = sum(FACTOR_WEIGHTS[k] for k, ok in availability.items() if ok)
    coverage_ratio = round(covered_weight * 100.0, 2)

    explanations: list[str] = []
    if text_res["score"] >= 30.0:
        kw = ", ".join(text_res["matching_keywords"][:5])
        explanations.append(
            f"Both websites share similar investment-related text ({text_res['score']}% TF-IDF similarity; matching terms: {kw})."
        )
    if pay_res["matched_upis"]:
        explanations.append(
            f"Both websites contain identical payment UPI identifier(s): {', '.join(pay_res['matched_upis'])}."
        )
    if pay_res["matched_refs"]:
        explanations.append(
            f"Both websites reference identical merchant/payment code(s): {', '.join(pay_res['matched_refs'])}."
        )
    if struct_res["score"] >= 65.0:
        explanations.append(
            f"Both websites share closely aligned HTML layouts and DOM tag structures ({struct_res['score']}% structural similarity)."
        )
    if vis_res["score"] >= 70.0:
        explanations.append(
            f"Visual screenshots show strong perceptual layout resemblance ({vis_res['score']}% ImageHash similarity)."
        )
    if contact_res["matched_phones"] or contact_res["matched_emails"]:
        matched_c = contact_res["matched_phones"] + contact_res["matched_emails"]
        explanations.append(f"Both websites expose matching contact detail(s): {', '.join(matched_c)}.")

    unavailable_factors = [k for k, ok in availability.items() if not ok]
    if unavailable_factors:
        explanations.append(
            f"Unavailable factor(s) ({', '.join(unavailable_factors)}) were scored at 0% and not treated as matches. Evidence coverage: {coverage_ratio}%."
        )
    if not explanations:
        explanations.append("No strong overlapping indicators exceeded reporting thresholds; review individual factor scores.")

    return {
        "text_score": text_res["score"],
        "structure_score": struct_res["score"],
        "visual_score": vis_res["score"],
        "payment_score": pay_res["score"],
        "contact_score": contact_res["score"],
        "technical_score": tech_res["score"],
        "overall_score": round(overall, 2),
        "coverage_ratio": coverage_ratio,
        "factor_details": {
            "text": text_res,
            "structure": struct_res,
            "visual": vis_res,
            "payment": pay_res,
            "contact": contact_res,
            "technical": tech_res,
            "weights": FACTOR_WEIGHTS,
            "availability": availability,
        },
        "explanation": explanations,
    }
