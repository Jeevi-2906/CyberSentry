from datetime import datetime, timezone
import ssl
import socket
import dns.resolver
import httpx


def extract_domain_intelligence(domain: str, is_sample: bool) -> dict:
    """Comprehensive Domain & Infrastructure Intelligence (RDAP, DNS, SSL/TLS, ASN/CDN) without fabrication."""
    retrieved_at = datetime.now(timezone.utc).isoformat()
    if is_sample:
        return {
            "available": False,
            "domain": domain,
            "registrar": None,
            "registration_date": None,
            "expiry_date": None,
            "domain_status": [],
            "abuse_contact": None,
            "a_records": [],
            "aaaa_records": [],
            "ns_records": [],
            "mx_records": [],
            "resolved_ips": [],
            "hosting_org": None,
            "asn_info": None,
            "cdn_proxy_indicators": [],
            "ssl_issuer": None,
            "ssl_subject": None,
            "ssl_not_before": None,
            "ssl_not_after": None,
            "ssl_details": {},
            "data_sources": ["Synthetic Local Fixture Registry (Live DNS/RDAP/TLS skipped)"],
            "unavailable_fields": [
                "registrar", "registration_date", "expiry_date", "abuse_contact",
                "a_records", "aaaa_records", "ns_records", "mx_records", "hosting_org", "asn_info", "ssl_certificate",
            ],
            "lookup_errors": [],
            "status_note": "Unavailable (synthetic local investigation fixture; live RDAP, DNS, and TLS records are not fabricated).",
            "retrieved_at": retrieved_at,
        }

    a_records: list[str] = []
    aaaa_records: list[str] = []
    ns_records: list[str] = []
    mx_records: list[str] = []
    data_sources: list[str] = []
    lookup_errors: list[str] = []

    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.5
    resolver.lifetime = 3.0

    for rtype, target_list in [("A", a_records), ("AAAA", aaaa_records), ("NS", ns_records), ("MX", mx_records)]:
        try:
            ans = resolver.resolve(domain, rtype)
            for r in ans:
                target_list.append(r.to_text().rstrip("."))
            target_list.sort()
            if "DNS (dnspython)" not in data_sources:
                data_sources.append("DNS (dnspython)")
        except Exception as exc:
            lookup_errors.append(f"DNS {rtype}: {type(exc).__name__}")

    # RDAP Domain Lookup
    registrar = None
    reg_date = None
    exp_date = None
    domain_status: list[str] = []
    abuse_contact = None

    try:
        r = httpx.get(f"https://rdap.org/domain/{domain}", timeout=3.5, follow_redirects=True)
        if r.status_code == 200:
            rdap = r.json()
            data_sources.append("RDAP (rdap.org)")
            domain_status = rdap.get("status") or []
            for ev in rdap.get("events") or []:
                act = ev.get("eventAction")
                if act == "registration":
                    reg_date = ev.get("eventDate")
                elif act == "expiration":
                    exp_date = ev.get("eventDate")
            for ent in rdap.get("entities") or []:
                roles = ent.get("roles") or []
                vcard = ent.get("vcardArray") or []
                if "registrar" in roles and not registrar:
                    if len(vcard) >= 2:
                        for prop in vcard[1]:
                            if prop[0] == "fn":
                                registrar = prop[3]
                if "abuse" in roles or not abuse_contact:
                    if len(vcard) >= 2:
                        for prop in vcard[1]:
                            if prop[0] == "email":
                                abuse_contact = prop[3]
        else:
            lookup_errors.append(f"RDAP Domain HTTP {r.status_code}")
    except Exception as exc:
        lookup_errors.append(f"RDAP Domain: {type(exc).__name__}")

    # RDAP IP / Hosting / ASN Lookup for first A record
    hosting_org = None
    asn_info = None
    if a_records:
        try:
            ir = httpx.get(f"https://rdap.org/ip/{a_records[0]}", timeout=3.0, follow_redirects=True)
            if ir.status_code == 200:
                ip_rdap = ir.json()
                data_sources.append("RDAP IP (rdap.org)")
                hosting_org = ip_rdap.get("name")
                asn_info = ip_rdap.get("handle")
        except Exception as exc:
            lookup_errors.append(f"RDAP IP: {type(exc).__name__}")

    # TLS / SSL Certificate Lookup
    ssl_issuer = None
    ssl_subject = None
    ssl_not_before = None
    ssl_not_after = None
    ssl_details: dict = {}

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    data_sources.append("TLS Socket Handshake (Port 443)")
                    issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                    subject_dict = dict(x[0] for x in cert.get("subject", ()))
                    ssl_issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName")
                    ssl_subject = subject_dict.get("commonName")
                    ssl_not_before = cert.get("notBefore")
                    ssl_not_after = cert.get("notAfter")
                    ssl_details = {
                        "serialNumber": cert.get("serialNumber"),
                        "version": cert.get("version"),
                        "san_count": len(cert.get("subjectAltName") or []),
                    }
    except Exception as exc:
        lookup_errors.append(f"TLS: {type(exc).__name__}")

    # CDN / Proxy Indicators
    cdn_hints = []
    joined_meta = " ".join(ns_records + [hosting_org or "", ssl_issuer or ""]).lower()
    for cdn_name in ("cloudflare", "akamai", "cloudfront", "fastly", "incapsula"):
        if cdn_name in joined_meta:
            cdn_hints.append(cdn_name.title())

    unavailable_fields = []
    for k, v in [
        ("registrar", registrar), ("registration_date", reg_date), ("expiry_date", exp_date),
        ("a_records", a_records), ("ns_records", ns_records), ("mx_records", mx_records),
        ("hosting_org", hosting_org), ("ssl_issuer", ssl_issuer),
    ]:
        if not v:
            unavailable_fields.append(k)

    available = bool(a_records or ns_records or ssl_issuer or registrar)
    return {
        "available": available,
        "domain": domain,
        "registrar": registrar,
        "registration_date": reg_date,
        "expiry_date": exp_date,
        "domain_status": domain_status,
        "abuse_contact": abuse_contact,
        "a_records": a_records,
        "aaaa_records": aaaa_records,
        "ns_records": ns_records,
        "mx_records": mx_records,
        "resolved_ips": a_records + aaaa_records,
        "hosting_org": hosting_org,
        "asn_info": asn_info,
        "cdn_proxy_indicators": cdn_hints,
        "ssl_issuer": ssl_issuer,
        "ssl_subject": ssl_subject,
        "ssl_not_before": ssl_not_before,
        "ssl_not_after": ssl_not_after,
        "ssl_details": ssl_details,
        "data_sources": data_sources,
        "unavailable_fields": unavailable_fields,
        "lookup_errors": lookup_errors,
        "status_note": "Live public RDAP/DNS/TLS metadata collected." if available else "Unavailable (lookups returned no public records).",
        "retrieved_at": retrieved_at,
    }


def extract_technical_info(domain: str, is_sample: bool) -> dict:
    """Backward-compatible Scam DNA Technical Fingerprint wrapper."""
    return extract_domain_intelligence(domain, is_sample)


def compute_technical_similarity(tech_a: dict, tech_b: dict) -> dict:
    """Compare DNS A/NS & SSL Issuer only when available on both targets."""
    if not tech_a.get("available") or not tech_b.get("available"):
        return {
            "score": 0.0,
            "available": False,
            "matched_attributes": [],
            "reason": "Technical DNS/SSL metadata unavailable on one or both websites; treated as unverified (0%).",
        }

    tokens_a = set(tech_a.get("a_records") or []) | set(tech_a.get("ns_records") or [])
    tokens_b = set(tech_b.get("a_records") or []) | set(tech_b.get("ns_records") or [])
    if tech_a.get("ssl_issuer"):
        tokens_a.add(f"ssl:{tech_a['ssl_issuer']}")
    if tech_b.get("ssl_issuer"):
        tokens_b.add(f"ssl:{tech_b['ssl_issuer']}")

    if not tokens_a or not tokens_b:
        return {"score": 0.0, "available": False, "matched_attributes": [], "reason": "Insufficient technical indicators."}

    matched = sorted(tokens_a & tokens_b)
    score = (len(matched) / len(tokens_a | tokens_b)) * 100.0
    return {
        "score": round(score, 2),
        "available": True,
        "matched_attributes": matched,
        "reason": "Compared live DNS A/NS records and TLS certificate issuer.",
    }
