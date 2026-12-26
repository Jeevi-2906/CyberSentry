from datetime import datetime, timezone
import hashlib
from urllib.parse import urlparse
import networkx as nx
from sqlalchemy.orm import Session
from app.models import (
    Website,
    Investigation,
    ExtractedIdentifier,
    SimilarityResult,
    DomainIntelligence,
    PaymentIntelligence,
    Complaint,
    IntelligenceMatch,
    FraudCampaign,
    CampaignRelationship,
)


def rebuild_fraud_network(db: Session) -> dict:
    """Requirement (m) & Agent 6: Persistent NetworkX Infrastructure & Fraud Relationship Graph."""
    now_iso = datetime.now(timezone.utc).isoformat()
    graph = nx.Graph()

    websites = db.query(Website).all()
    site_map = {w.id: w for w in websites}
    domain_to_site = {w.domain.lower(): w for w in websites}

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
            intelligence_status=site.intelligence_status,
        )

    def _add_edge(u: str, v: str, rel_type: str, label: str, conf: str, source: str, weight: float = 1.0):
        if u == v:
            return
        if graph.has_edge(u, v):
            return
        graph.add_edge(
            u,
            v,
            relationship_type=rel_type,
            evidence_label=label,
            confidence=conf,
            source_name=source,
            timestamp=now_iso,
            weight=weight,
        )

    # 1. Extracted Identifiers (UPI, payment_ref, phone, email, social handles, crypto, IPs)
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
        itype = ident.identifier_type
        if itype in ("url", "domain"):
            continue
        node_type = "social" if itype in ("telegram", "instagram", "facebook", "whatsapp") else itype
        ident_node_id = f"{node_type}:{ident.normalized_value or ident.identifier_value}"
        site_node_id = f"site:{site.domain}"

        if not graph.has_node(ident_node_id):
            graph.add_node(
                ident_node_id,
                node_type=node_type,
                label=ident.normalized_value or ident.identifier_value,
                identifier_type=itype,
            )
        rel_type = "shared_payment_identifier" if itype in ("upi", "payment_ref", "crypto_wallet") else "shared_identifier"
        _add_edge(
            site_node_id,
            ident_node_id,
            rel_type,
            f"Extracted {itype.upper()}: {ident.identifier_value}",
            f"Confidence {float(ident.confidence or 0.9):.2f}",
            "Indicator Extraction Agent",
            1.0,
        )
        ident_sites.setdefault(ident_node_id, set()).add(site.domain)

    # 2. Domain & Infrastructure Nodes (IPs, Nameservers, SSL Certs, Hosting)
    for site_id, inv in latest_inv_by_site.items():
        site = site_map.get(site_id)
        if not site:
            continue
        site_node_id = f"site:{site.domain}"
        dom_intel = db.query(DomainIntelligence).filter(DomainIntelligence.investigation_id == inv.id).first()
        if dom_intel:
            for ip in (dom_intel.resolved_ips_json or [])[:3]:
                ip_node = f"ip:{ip}"
                if not graph.has_node(ip_node):
                    graph.add_node(ip_node, node_type="ip_address", label=ip)
                _add_edge(site_node_id, ip_node, "same_ip", f"DNS resolves to IP {ip}", "DNS Lookup", "Domain Intelligence", 0.7)
            for ns in (dom_intel.ns_records_json or [])[:2]:
                ns_node = f"ns:{ns.lower()}"
                if not graph.has_node(ns_node):
                    graph.add_node(ns_node, node_type="nameserver", label=ns.lower())
                _add_edge(site_node_id, ns_node, "shared_nameserver", f"Nameserver {ns}", "DNS NS", "Domain Intelligence", 0.5)
            if dom_intel.ssl_issuer:
                ssl_node = f"ssl:{dom_intel.ssl_issuer}"
                if not graph.has_node(ssl_node):
                    graph.add_node(ssl_node, node_type="ssl_certificate", label=dom_intel.ssl_issuer)
                _add_edge(site_node_id, ssl_node, "shared_ssl_certificate", f"TLS Issuer: {dom_intel.ssl_issuer}", "TLS Cert", "Domain Intelligence", 0.4)
            if dom_intel.hosting_org:
                host_node = f"hosting:{dom_intel.hosting_org}"
                if not graph.has_node(host_node):
                    graph.add_node(host_node, node_type="hosting", label=dom_intel.hosting_org)
                _add_edge(site_node_id, host_node, "shared_infrastructure", f"Hosting Org: {dom_intel.hosting_org}", "RDAP IP", "Domain Intelligence", 0.4)

        # Payment Gateway nodes
        pay_intel = db.query(PaymentIntelligence).filter(PaymentIntelligence.investigation_id == inv.id).first()
        if pay_intel:
            for gw in (pay_intel.gateway_domains_json or []):
                gw_node = f"gateway:{gw}"
                if not graph.has_node(gw_node):
                    graph.add_node(gw_node, node_type="payment_gateway", label=gw)
                _add_edge(site_node_id, gw_node, "shared_payment_identifier", f"Payment link host: {gw}", "HTML/Link Analysis", "Payment Intelligence", 0.9)

        # Redirect relationship
        if inv.final_url:
            final_host = (urlparse(inv.final_url).hostname or "").lower()
            if final_host and final_host != site.domain.lower():
                target_node = f"site:{final_host}"
                if not graph.has_node(target_node):
                    graph.add_node(target_node, node_type="website", label=final_host, risk_level="Pending", risk_score=0.0)
                _add_edge(site_node_id, target_node, "redirect_relationship", f"Redirects to {final_host}", "HTTP Navigation", "Website Inspector", 0.9)

    # 3. Related Complaint Nodes
    for comp in db.query(Complaint).all():
        dom = (comp.reported_domain or "").lower()
        if dom in domain_to_site:
            comp_node = f"complaint:{comp.complaint_code}"
            if not graph.has_node(comp_node):
                graph.add_node(comp_node, node_type="complaint", label=comp.complaint_code, district=comp.complainant_district)
            _add_edge(f"site:{dom}", comp_node, "related_complaint", f"Complaint {comp.complaint_code} ({comp.complainant_district})", "Exact Domain", "Complaint Records", 0.95)
            if comp.reported_upi:
                upi_node = f"upi:{comp.reported_upi.lower()}"
                if graph.has_node(upi_node):
                    _add_edge(comp_node, upi_node, "shared_payment_identifier", f"Reported UPI {comp.reported_upi}", "Complaint Field", "Complaint Records", 0.9)

    # 4. Similar Domain / Look-alike Intelligence Matches
    for m in db.query(IntelligenceMatch).filter(
        IntelligenceMatch.match_type.in_(("lookalike_homoglyph", "fuzzy_typosquat", "tld_variation"))
    ).all():
        a_dom = (urlparse(m.original_indicator).hostname or m.original_indicator).lower()
        b_dom = (urlparse(m.matched_indicator).hostname or m.matched_indicator).lower()
        if f"site:{a_dom}" in graph.nodes and f"site:{b_dom}" in graph.nodes:
            _add_edge(f"site:{a_dom}", f"site:{b_dom}", "similar_domain", m.explanation[:90], f"{m.similarity_score}% Match", "Intelligence Correlation", 0.85)

    # 5. Scam DNA Similarity Edges (>= 35%)
    latest_pair_sim: dict[tuple[int, int], SimilarityResult] = {}
    for sim in db.query(SimilarityResult).all():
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
        _add_edge(
            f"site:{site_a.domain}",
            f"site:{site_b.domain}",
            "similar_website",
            f"Scam DNA Similarity ({score}%)",
            f"Weighted 6-Factor Score {score}%",
            "Scam DNA Engine",
            round(score / 100.0, 2),
        )

    # Persistent Campaign Clustering (only cluster on high-signal links; keep stable campaign_code)
    cluster_graph = nx.Graph()
    for n, attrs in graph.nodes(data=True):
        cluster_graph.add_node(n, **attrs)
    for u, v, attrs in graph.edges(data=True):
        if attrs.get("relationship_type") not in ("shared_infrastructure", "shared_ssl_certificate", "shared_nameserver"):
            cluster_graph.add_edge(u, v, **attrs)

    components = list(nx.connected_components(cluster_graph))
    existing_campaigns = {c.cluster_key: c for c in db.query(FraudCampaign).all() if c.cluster_key}
    next_seq = db.query(FraudCampaign).count() + 1

    cluster_by_node: dict[str, dict] = {}
    campaigns_out: list[dict] = []

    for comp in components:
        site_nodes = sorted([n for n in comp if graph.nodes[n].get("node_type") == "website"])
        if len(site_nodes) < 2:
            continue

        domains_sorted = [graph.nodes[n]["label"].lower() for n in site_nodes]
        cluster_key = hashlib.sha256("|".join(domains_sorted).encode("utf-8")).hexdigest()[:16]

        shared_indicators = [
            n for n in comp
            if graph.nodes[n].get("node_type") not in ("website", "complaint") and cluster_graph.degree(n) >= 2
        ]
        max_risk = max((graph.nodes[n].get("risk_score", 0.0) for n in site_nodes), default=0.0)
        cluster_risk = (
            "Critical" if max_risk >= 80 else "High" if max_risk >= 60 else "Medium" if max_risk >= 30 else "Low"
        )

        camp_row = existing_campaigns.get(cluster_key)
        if not camp_row:
            code = f"CMPG-2026-{next_seq:03d}"
            while db.query(FraudCampaign).filter(FraudCampaign.campaign_code == code).first():
                next_seq += 1
                code = f"CMPG-2026-{next_seq:03d}"
            next_seq += 1
            camp_row = FraudCampaign(
                campaign_code=code,
                cluster_key=cluster_key,
                campaign_name=f"Suspected Cluster {code} ({len(site_nodes)} Linked Domains)",
                cluster_risk_level=cluster_risk,
                website_count=len(site_nodes),
                shared_indicator_count=len(shared_indicators),
            )
            db.add(camp_row)
            db.flush()
            existing_campaigns[cluster_key] = camp_row
        else:
            camp_row.campaign_name = f"Suspected Cluster {camp_row.campaign_code} ({len(site_nodes)} Linked Domains)"
            camp_row.cluster_risk_level = cluster_risk
            camp_row.website_count = len(site_nodes)
            camp_row.shared_indicator_count = len(shared_indicators)

        summary = (
            f"Persistent cluster of {len(site_nodes)} website(s) sharing {len(shared_indicators)} overlapping identifier(s) "
            "or high Scam DNA similarity. Shared hosting/IP/CDN alone never implies common ownership."
        )
        camp_row.summary = summary

        db.query(CampaignRelationship).filter(CampaignRelationship.campaign_id == camp_row.id).delete()
        for u, v, data in graph.edges(comp, data=True):
            db.add(CampaignRelationship(
                campaign_id=camp_row.id,
                source_node=u,
                target_node=v,
                relationship_type=data.get("relationship_type", "linked"),
                evidence_label=data.get("evidence_label", "Similarity link"),
                confidence=data.get("confidence", "Deterministic Match"),
                source_name=data.get("source_name", "CyberSentry Engine"),
                weight=data.get("weight", 1.0),
            ))

        cluster_info = {"campaign_code": camp_row.campaign_code, "campaign_name": camp_row.campaign_name, "cluster_risk_level": cluster_risk}
        for n in comp:
            cluster_by_node[n] = cluster_info

        campaigns_out.append({
            "id": camp_row.id,
            "campaign_code": camp_row.campaign_code,
            "cluster_key": cluster_key,
            "campaign_name": camp_row.campaign_name,
            "cluster_risk_level": cluster_risk,
            "website_count": len(site_nodes),
            "shared_indicator_count": len(shared_indicators),
            "websites": domains_sorted,
            "shared_indicators": [graph.nodes[n]["label"] for n in shared_indicators],
            "summary": summary,
        })

    db.commit()

    pos = nx.spring_layout(graph, seed=42, k=1.6) if graph.number_of_nodes() > 0 else {}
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
            "intelligence_status": attrs.get("intelligence_status"),
            "website_name": attrs.get("website_name"),
            "website_id": attrs.get("website_id"),
            "cluster_code": c_info["campaign_code"] if c_info else None,
            "shared_across_sites": sorted(ident_sites.get(node_id, set())),
            "position": {"x": round(float(x_val) * 440 + 480, 1), "y": round(float(y_val) * 300 + 340, 1)},
        })

    edges_out = []
    for idx, (u, v, attrs) in enumerate(graph.edges(data=True), start=1):
        edges_out.append({
            "id": f"e-{idx}",
            "source": u,
            "target": v,
            "relationship_type": attrs.get("relationship_type"),
            "evidence_label": attrs.get("evidence_label"),
            "confidence": attrs.get("confidence"),
            "source_name": attrs.get("source_name"),
            "timestamp": attrs.get("timestamp"),
            "weight": attrs.get("weight"),
        })

    return {
        "nodes": nodes_out,
        "edges": edges_out,
        "campaigns": campaigns_out,
        "disclaimer": (
            "Graph connections display shared indicators, complaints, and infrastructure leads for authorised human investigation. "
            "Do not infer common ownership solely from shared hosting, IP addresses, SSL issuers, or CDN infrastructure."
        ),
    }
