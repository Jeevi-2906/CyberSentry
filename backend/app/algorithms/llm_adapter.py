import time
import httpx
from app.config import settings

_LLM_CACHE = {"checked_at": 0.0, "available": False}


def query_local_llm(prompt: str) -> dict:
    """Optional Local Ollama LLM Adapter with 60s availability cache and deterministic fallback."""
    base = (settings.ollama_base_url or "").strip().rstrip("/")
    if not base:
        return {
            "available": False,
            "status": "Local LLM not configured; deterministic NLP/rule analysis active.",
            "response": None,
        }

    now = time.time()
    if now - _LLM_CACHE["checked_at"] < 60.0 and not _LLM_CACHE["available"]:
        return {
            "available": False,
            "status": "Local LLM unavailable; deterministic NLP/rule analysis active.",
            "response": None,
        }

    try:
        resp = httpx.post(
            f"{base}/api/generate",
            json={"model": settings.ollama_model, "prompt": prompt, "stream": False},
            timeout=0.6,
        )
        _LLM_CACHE["checked_at"] = now
        if resp.status_code == 200:
            _LLM_CACHE["available"] = True
            data = resp.json()
            return {
                "available": True,
                "status": f"Local LLM ({settings.ollama_model}) active",
                "response": (data.get("response") or "").strip(),
            }
        _LLM_CACHE["available"] = False
        return {
            "available": False,
            "status": f"Local LLM returned HTTP {resp.status_code}; deterministic fallback active.",
            "response": None,
        }
    except Exception:
        _LLM_CACHE["checked_at"] = now
        _LLM_CACHE["available"] = False
        return {
            "available": False,
            "status": "Local LLM unavailable; deterministic NLP/rule analysis active.",
            "response": None,
        }
