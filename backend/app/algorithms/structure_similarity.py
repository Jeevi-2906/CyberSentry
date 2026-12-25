from collections import Counter
import math
from bs4 import BeautifulSoup

TRACKED_TAGS = [
    "header", "nav", "section", "div", "h1", "h2", "h3", "p",
    "ul", "li", "form", "input", "button", "footer", "a", "strong",
]


def extract_structure_features(html: str) -> dict:
    """HTML DOM Structure, Tag Distribution, Heading & Form Fingerprinting."""
    soup = BeautifulSoup(html or "", "html.parser")
    all_tags = [tag.name for tag in soup.find_all(True) if tag.name not in ("script", "style")]
    total = max(len(all_tags), 1)
    counts = Counter(all_tags)

    tag_distribution = {tag: round(counts.get(tag, 0) / total, 4) for tag in TRACKED_TAGS}
    heading_structure = [tag.name for tag in soup.find_all(["h1", "h2", "h3", "h4"])]
    form_count = len(soup.find_all("form"))
    nav_link_count = sum(len(nav.find_all("a")) for nav in soup.find_all("nav"))

    parent_child_pairs: list[str] = []
    for tag in soup.find_all(True):
        if tag.name in ("script", "style", "head", "meta", "link"):
            continue
        parent_name = tag.parent.name if tag.parent and tag.parent.name else "root"
        parent_child_pairs.append(f"{parent_name}>{tag.name}")

    unique_dom_patterns = sorted(set(parent_child_pairs))
    dom_signature = "|".join(unique_dom_patterns[:40])

    return {
        "tag_distribution": tag_distribution,
        "heading_structure": heading_structure,
        "form_count": form_count,
        "nav_link_count": nav_link_count,
        "dom_patterns": unique_dom_patterns,
        "dom_signature": dom_signature,
        "total_tags": len(all_tags),
    }


def _cosine_dict(vec_a: dict[str, float], vec_b: dict[str, float]) -> float:
    keys = set(vec_a.keys()) | set(vec_b.keys())
    dot = sum(vec_a.get(k, 0.0) * vec_b.get(k, 0.0) for k in keys)
    mag_a = math.sqrt(sum(v * v for v in vec_a.values()))
    mag_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if mag_a == 0 or mag_b == 0:
        return 0.0
    return dot / (mag_a * mag_b)


def compute_structure_similarity(struct_a: dict, struct_b: dict) -> dict:
    """Tag Vector Cosine + DOM Parent-Child Jaccard Similarity."""
    dist_a = struct_a.get("tag_distribution") or {}
    dist_b = struct_b.get("tag_distribution") or {}
    if not dist_a or not dist_b:
        return {"score": 0.0, "available": False, "details": ["HTML structure unavailable."]}

    tag_cos = _cosine_dict(dist_a, dist_b)
    dom_a = set((struct_a.get("dom_signature") or "").split("|")) - {""}
    dom_b = set((struct_b.get("dom_signature") or "").split("|")) - {""}
    dom_jaccard = (len(dom_a & dom_b) / len(dom_a | dom_b)) if (dom_a or dom_b) else 0.0

    head_a = set(struct_a.get("heading_structure") or [])
    head_b = set(struct_b.get("heading_structure") or [])
    head_sim = (len(head_a & head_b) / len(head_a | head_b)) if (head_a or head_b) else 0.0

    combined = (0.55 * tag_cos) + (0.35 * dom_jaccard) + (0.10 * head_sim)
    shared_patterns = sorted(dom_a & dom_b)[:8]

    return {
        "score": round(max(0.0, min(1.0, combined)) * 100.0, 2),
        "available": True,
        "tag_cosine": round(tag_cos * 100.0, 2),
        "dom_jaccard": round(dom_jaccard * 100.0, 2),
        "shared_dom_patterns": shared_patterns,
        "details": [
            f"Tag distribution cosine similarity: {round(tag_cos * 100, 1)}%",
            f"DOM hierarchy pattern overlap: {round(dom_jaccard * 100, 1)}%",
            f"Form counts: {struct_a.get('form_count', 0)} vs {struct_b.get('form_count', 0)} (read-only)",
        ],
    }
