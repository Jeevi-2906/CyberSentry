from pathlib import Path
from PIL import Image
import imagehash


def extract_visual_hashes(screenshot_path: Path) -> dict:
    """Perceptual Image Hashing (pHash + dHash) via ImageHash & Pillow."""
    if not screenshot_path.exists():
        return {"phash": None, "dhash": None, "available": False}

    with Image.open(screenshot_path) as img:
        rgb = img.convert("RGB")
        phash = str(imagehash.phash(rgb, hash_size=8))
        dhash = str(imagehash.dhash(rgb, hash_size=8))

    return {"phash": phash, "dhash": dhash, "available": True}


def compute_visual_similarity(vis_a: dict, vis_b: dict) -> dict:
    """Hamming Distance Visual Similarity over 64-bit pHash & dHash."""
    ph_a, ph_b = vis_a.get("phash"), vis_b.get("phash")
    dh_a, dh_b = vis_a.get("dhash"), vis_b.get("dhash")

    if not ph_a or not ph_b or not dh_a or not dh_b:
        return {
            "score": 0.0,
            "available": False,
            "phash_distance": None,
            "dhash_distance": None,
            "details": ["Screenshot perceptual hashes unavailable for comparison."],
        }

    p_dist = imagehash.hex_to_hash(ph_a) - imagehash.hex_to_hash(ph_b)
    d_dist = imagehash.hex_to_hash(dh_a) - imagehash.hex_to_hash(dh_b)

    p_sim = max(0.0, 1.0 - (p_dist / 64.0))
    d_sim = max(0.0, 1.0 - (d_dist / 64.0))
    combined = (0.6 * p_sim) + (0.4 * d_sim)

    return {
        "score": round(combined * 100.0, 2),
        "available": True,
        "phash_distance": int(p_dist),
        "dhash_distance": int(d_dist),
        "details": [
            f"pHash Hamming distance: {p_dist}/64 bits",
            f"dHash Hamming distance: {d_dist}/64 bits",
        ],
    }
