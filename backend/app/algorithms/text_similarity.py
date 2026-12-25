import re
from bs4 import BeautifulSoup
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

RISK_LURE_TERMS = {
    "guaranteed", "assured", "double your capital", "daily return", "daily returns",
    "instant vip withdrawal", "minimum deposit", "utr", "vip plan", "profit",
}


def extract_text_features(html: str) -> dict:
    """BeautifulSoup Visible Text Extraction & Preprocessing."""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()

    raw_text = soup.get_text(separator=" ")
    clean_text = re.sub(r"\s+", " ", raw_text).strip()
    sentences = [s.strip() for s in re.split(r"[.!?|]\s+", clean_text) if len(s.strip()) > 20]

    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), max_features=30)
    top_keywords: list[str] = []
    if clean_text:
        try:
            matrix = vectorizer.fit_transform([clean_text])
            scores = matrix.toarray()[0]
            terms = vectorizer.get_feature_names_out()
            ranked = sorted(zip(terms, scores), key=lambda x: x[1], reverse=True)
            top_keywords = [term for term, score in ranked[:12] if score > 0]
        except ValueError:
            top_keywords = []

    lower_text = clean_text.lower()
    lure_hits = [term for term in sorted(RISK_LURE_TERMS) if term in lower_text]

    return {
        "clean_text": clean_text,
        "text_summary": clean_text[:320],
        "top_keywords": top_keywords,
        "sentences": sentences[:20],
        "lure_hits": lure_hits,
    }


def compute_text_similarity(text_a: str, text_b: str) -> dict:
    """TF-IDF Vectorization & Cosine Similarity."""
    a_clean = (text_a or "").strip()
    b_clean = (text_b or "").strip()
    if not a_clean or not b_clean:
        return {
            "score": 0.0,
            "available": False,
            "matching_keywords": [],
            "matching_snippets": [],
            "reason": "Visible text unavailable for one or both websites.",
        }

    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
    try:
        tfidf_matrix = vectorizer.fit_transform([a_clean, b_clean])
        sim = float(cosine_similarity(tfidf_matrix[0:1], tfidf_matrix[1:2])[0][0])
        terms = vectorizer.get_feature_names_out()
        vec_a = tfidf_matrix[0].toarray()[0]
        vec_b = tfidf_matrix[1].toarray()[0]
        shared = [
            (terms[i], float(min(vec_a[i], vec_b[i])))
            for i in range(len(terms))
            if vec_a[i] > 0 and vec_b[i] > 0
        ]
        shared.sort(key=lambda x: x[1], reverse=True)
        matching_keywords = [t for t, _ in shared[:10]]
    except ValueError:
        sim = 0.0
        matching_keywords = []

    sent_a = {s.strip().lower() for s in re.split(r"[.!?|]\s+", a_clean) if len(s.strip()) > 18}
    sent_b = {s.strip().lower() for s in re.split(r"[.!?|]\s+", b_clean) if len(s.strip()) > 18}
    exact_snippets = sorted(sent_a & sent_b)

    if not exact_snippets:
        words_a = set(re.findall(r"[a-z0-9]{4,}", a_clean.lower()))
        words_b = set(re.findall(r"[a-z0-9]{4,}", b_clean.lower()))
        overlap_words = sorted(words_a & words_b)[:10]
        if overlap_words:
            exact_snippets = [f"Shared vocabulary terms: {', '.join(overlap_words)}"]

    return {
        "score": round(max(0.0, min(1.0, sim)) * 100.0, 2),
        "available": True,
        "matching_keywords": matching_keywords,
        "matching_snippets": exact_snippets[:5],
        "reason": "Computed via TF-IDF (unigrams + bigrams) cosine similarity.",
    }
