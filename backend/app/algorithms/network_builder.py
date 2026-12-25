import networkx as nx
from sqlalchemy.orm import Session
from app.models import (
    Website,
    Investigation,
    ExtractedIdentifier,
    SimilarityResult,
    FraudCampaign,
    CampaignRelationship,
)


def rebuild_fraud_network(db: Session) -> dict:
    """NetworkX Fraud Relationship Graph & Connected Component Campaign Clustering."""
    graph = nx.Graph()

    websites = db.query(Website).all()
    site_map = {w.id: w for w in websites}

    latest_inv_by_site: dict[int, Investigation] = {}
    for inv in db.query(Investigation).order_by(Investigation.id.asc()).all():
        latest_inv_by_site[inv.website_id] = inv

    for site in websites:
        inv = latest_inv_by_site.get(site.id)
        node_id = f"site:{site.domain}"
        graph.add_node(
            node_id,
            node_type="website",
            label=site.domain,
            website_id=site.id,
            website_name=site.website_name or site.domain,
            risk_level=inv.risk_level if inv else "Pending",
            risk_score=float(inv.risk_score) if inv else 0.0,
        )

    # Add identifier nodes only for latest investigation per website
    active_inv_ids = {inv.id for inv in latest_inv_by_site.values()}
    ident_rows = (
        db.query(ExtractedIdentifier)
        .filter(ExtractedIdentifier.investigation_id.in_(active_inv_ids))
        .all()
        if active_inv_ids
        else []
    )

    ident_sites: dict[str, set[str]] = {}
    for ident in ident_rows:
        site = site_map.get(ident.website_id)
        if not site:
            continue
        ident_node_id = f"{ident.identifier_type}:{ident.identifier_value}"
        site_node_id = f"site:{site.domain}"

        if not graph.has_node(ident_node_id):
            graph.add_node(
                ident_node_id,
                node_type=ident.identifier_type,
                label=ident.identifier_value,
                identifier_type=ident.identifier_type,
            )
        graph.add_edge(
            site_node_id,
            ident_node_id,
            relationship_type=f"uses_{ident.identifier_type}",
            evidence_label=f"Extracted {ident.identifier_type.upper()}: {ident.identifier_value}",
            weight=1.0,
        )
        ident_sites.setdefault(ident_node_id, set()).add(site.domain)

    # Add direct website-to-website Scam DNA similarity edges (>= 35%)
    sim_rows = db.query(SimilarityResult).all()
    latest_pair_sim: dict[tuple[int, int], SimilarityResult] = {}
    for sim in sim_rows:
        pair = (min(sim.website_a_id, sim.website_b_id), max(sim.website_a_id, sim.website_b_id))
        latest_pair_sim[pair] = sim

    for sim in latest_pair_sim.values():
        score = float(sim.overall_score)
        if score < 35.0:
            continue
        site_a = site_map.get(sim.website_a_id)
        site_b = site_map.get(sim.website_b_id)
        if not site_a or not site_b:
            continue
        node_a = f"site:{site_a.domain}"
        node_b = f"site:{site_b.domain}"

        reasons = []
        if float(sim.payment_score) > 0:
            reasons.append("Shared payment")
        if float(sim.contact_score) > 0:
            reasons.append("Shared contact")
        if float(sim.structure_score) >= 65:
            reasons.append("Similar design")
        if float(sim.text_score) >= 35:
            reasons.append("Similar text")
        label = " & ".join(reasons) if reasons else f"Scam DNA {score}%"

        graph.add_edge(
            node_a,
            node_b,
            relationship_type="dna_similarity",
            evidence_label=f"{label} ({score}%)",
            weight=round(score / 100.0, 2),
        )

    # Clear and rebuild fraud_campaigns + campaign_relationships
    db.query(CampaignRelationship).delete()
    db.query(FraudCampaign).delete()
    db.flush()

    components = list(nx.connected_components(graph))
    cluster_by_node: dict[str, dict] = {}
    campaigns_out: list[dict] = []

    campaign_idx = 1
    for comp in components:
        site_nodes = [n for n in comp if graph.nodes[n].get("node_type") == "website"]
        if len(site_nodes) < 2:
            continue

        shared_indicators = [
            n for n in comp
            if graph.nodes[n].get("node_type") != "website" and graph.degree(n) >= 2
        ]
        max_risk = max((graph.nodes[n].get("risk_score", 0.0) for n in site_nodes), default=0.0)
        cluster_risk = (
            "Critical" if max_risk >= 80 else "High" if max_risk >= 60 else "Medium" if max_risk >= 30 else "Low"
        )
        code = f"CMPG-2026-{campaign_idx:03d}"
        name = f"Suspected Cluster #{campaign_idx} ({len(site_nodes)} Linked Domains)"
        summary = (
            f"Connected cluster of {len(site_nodes)} websites sharing {len(shared_indicators)} overlapping identifier(s) "
            "or high Scam DNA similarity. Correlation indicates investigative lead only, not proven common ownership."
        )

        camp_row = FraudCampaign(
            campaign_code=code,
            campaign_name=name,
            cluster_risk_level=cluster_risk,
            website_count=len(site_nodes),
            shared_indicator_count=len(shared_indicators),
            summary=summary,
        )
        db.add(camp_row)
        db.flush()

        for u, v, data in graph.edges(comp, data=True):
            db.add(
                CampaignRelationship(
                    campaign_id=camp_row.id,
                    source_node=u,
                    target_node=v,
                    relationship_type=data.get("relationship_type", "linked"),
                    evidence_label=data.get("evidence_label", "Similarity link"),
                    weight=data.get("weight", 1.0),
                )
            )

        cluster_info = {"campaign_code": code, "campaign_name": name, "cluster_risk_level": cluster_risk}
        for n in comp:
            cluster_by_node[n] = cluster_info

        campaigns_out.append({
            "id": camp_row.id,
            "campaign_code": code,
            "campaign_name": name,
            "cluster_risk_level": cluster_risk,
            "website_count": len(site_nodes),
            "shared_indicator_count": len(shared_indicators),
            "websites": [graph.nodes[n]["label"] for n in site_nodes],
            "shared_indicators": [graph.nodes[n]["label"] for n in shared_indicators],
            "summary": summary,
        })
        campaign_idx += 1

    db.commit()

    # Deterministic 2D layout for React Flow
    pos = nx.spring_layout(graph, seed=42, k=1.4) if graph.number_of_nodes() > 0 else {}
    nodes_out = []
    for node_id, attrs in graph.nodes(data=True):
        x_val, y_val = pos.get(node_id, (0.0, 0.0))
        c_info = cluster_by_node.get(node_id)
        nodes_out.append({
            "id": node_id,
            "node_type": attrs.get("node_type"),
            "label": attrs.get("label"),
            "risk_level": attrs.get("risk_level"),
            "risk_score": attrs.get("risk_score"),
            "website_name": attrs.get("website_name"),
            "website_id": attrs.get("website_id"),
            "cluster_code": c_info["campaign_code"] if c_info else None,
            "shared_across_sites": sorted(ident_sites.get(node_id, set())),
            "position": {"x": round(float(x_val) * 380 + 420, 1), "y": round(float(y_val) * 260 + 300, 1)},
        })

    edges_out = []
    for idx, (u, v, attrs) in enumerate(graph.edges(data=True), start=1):
        edges_out.append({
            "id": f"e-{idx}",
            "source": u,
            "target": v,
            "relationship_type": attrs.get("relationship_type"),
            "evidence_label": attrs.get("evidence_label"),
            "weight": attrs.get("weight"),
        })

    return {
        "nodes": nodes_out,
        "edges": edges_out,
        "campaigns": campaigns_out,
        "disclaimer": "Graph connections show shared digital indicators and similarity scores as leads for authorised human investigation; they do not establish common ownership or criminal liability.",
    }
