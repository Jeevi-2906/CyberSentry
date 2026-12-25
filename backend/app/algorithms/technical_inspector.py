import ssl
import socket
import dns.resolver


def extract_technical_info(domain: str, is_sample: bool) -> dict:
    """Safe DNS & TLS Certificate Lookup (never invents data when unavailable)."""
    if is_sample:
        return {
            "available": False,
            "status_note": "Unavailable (synthetic local investigation fixture; live DNS and TLS records are not fabricated).",
            "a_records": [],
            "ns_records": [],
            "ssl_issuer": None,
            "ssl_subject": None,
            "ssl_not_after": None,
        }

    a_records: list[str] = []
    ns_records: list[str] = []
    ssl_issuer = None
    ssl_subject = None
    ssl_not_after = None

    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.5
    resolver.lifetime = 3.0

    try:
        a_records = sorted([r.to_text() for r in resolver.resolve(domain, "A")])
    except Exception:
        a_records = []

    try:
        ns_records = sorted([r.to_text().rstrip(".") for r in resolver.resolve(domain, "NS")])
    except Exception:
        ns_records = []

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if cert:
                    issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                    subject_dict = dict(x[0] for x in cert.get("subject", ()))
                    ssl_issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName")
                    ssl_subject = subject_dict.get("commonName")
                    ssl_not_after = cert.get("notAfter")
    except Exception:
        pass

    available = bool(a_records or ns_records or ssl_issuer)
    return {
        "available": available,
        "status_note": "Live public DNS/TLS metadata collected." if available else "Unavailable (DNS/TLS lookup returned no public records).",
        "a_records": a_records,
        "ns_records": ns_records,
        "ssl_issuer": ssl_issuer,
        "ssl_subject": ssl_subject,
        "ssl_not_after": ssl_not_after,
    }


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
