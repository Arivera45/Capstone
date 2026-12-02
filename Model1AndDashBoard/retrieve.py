"""Build and query a literature index with all-MiniLM-L6-v2.

Each source in catalog.jsonl is chunked, embedded once, and stored beside this
file. A CVE lookup embeds two short queries and returns passages from more than
one source. Cosine similarity only ranks passages.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent
CATALOG = ROOT / "catalog.jsonl"
CHUNKS = ROOT / "chunks.jsonl"
VECTORS = ROOT / "embeddings.npy"
META = ROOT / "meta.json"
MODEL_NAME = "all-MiniLM-L6-v2"
CHUNK_WORDS = 150
CHUNK_OVERLAP = 30


def load_catalog():
    rows = []
    for line in CATALOG.read_text().splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    if len(rows) < 2:
        raise RuntimeError("catalog.jsonl needs more than one literature source")
    return rows


def split_sections(text):
    sections = []
    title = "Overview"
    buf = []
    for line in text.splitlines():
        if line.startswith("# "):
            body = "\n".join(buf).strip()
            if body:
                sections.append((title, body))
            title = line[2:].strip()
            buf = []
        else:
            buf.append(line)
    body = "\n".join(buf).strip()
    if body:
        sections.append((title, body))
    return sections


def word_windows(text, size=CHUNK_WORDS, overlap=CHUNK_OVERLAP):
    words = text.split()
    if not words:
        return []
    if len(words) <= size:
        return [" ".join(words)]
    windows = []
    start = 0
    while start < len(words):
        end = min(start + size, len(words))
        windows.append(" ".join(words[start:end]))
        if end == len(words):
            break
        start = end - overlap
    return windows


def build_chunks():
    chunks = []
    for doc in load_catalog():
        text = (ROOT / doc["path"]).read_text()
        n = 0
        for section, body in split_sections(text):
            for passage in word_windows(body):
                chunks.append({
                    "chunk_id": f"{doc['doc_id']}#{n}",
                    "doc_id": doc["doc_id"],
                    "citation": doc["citation"],
                    "section": section,
                    "passage": passage,
                })
                n += 1
    if len({c["doc_id"] for c in chunks}) < 2:
        raise RuntimeError("chunking produced fewer than two literature sources")
    CHUNKS.write_text("".join(json.dumps(c) + "\n" for c in chunks))
    return chunks


_encoder = None


def _model():
    global _encoder
    if _encoder is None:
        from sentence_transformers import SentenceTransformer
        try:
            _encoder = SentenceTransformer(MODEL_NAME, local_files_only=True)
        except Exception:
            _encoder = SentenceTransformer(MODEL_NAME)
    return _encoder


def build_index():
    chunks = build_chunks()
    vectors = _model().encode(
        [c["passage"] for c in chunks],
        normalize_embeddings=True,
        batch_size=32,
        show_progress_bar=False,
    )
    vectors = np.asarray(vectors, dtype=np.float32)
    np.save(VECTORS, vectors)
    META.write_text(json.dumps({
        "model": MODEL_NAME,
        "dimensions": int(vectors.shape[1]),
        "chunks": int(vectors.shape[0]),
        "sources": sorted({c["doc_id"] for c in chunks}),
        "per_doc_cap": 2,
        "passages_returned": 6,
    }, indent=1))
    return vectors


def _load():
    if not VECTORS.exists() or not CHUNKS.exists() or not META.exists():
        build_index()
    meta = json.loads(META.read_text())
    if meta.get("model") != MODEL_NAME:
        raise RuntimeError(f"Index was built with {meta.get('model')}. Rebuild it with {MODEL_NAME}.")
    chunks = [json.loads(line) for line in CHUNKS.read_text().splitlines() if line.strip()]
    vectors = np.load(VECTORS)
    if len(chunks) != len(vectors):
        build_index()
        chunks = [json.loads(line) for line in CHUNKS.read_text().splitlines() if line.strip()]
        vectors = np.load(VECTORS)
    return chunks, vectors


def _select(scores, chunks, k, per_doc):
    picked = []
    counts = {}
    for i in np.argsort(scores)[::-1]:
        doc = chunks[int(i)]["doc_id"]
        if counts.get(doc, 0) >= per_doc:
            continue
        picked.append(int(i))
        counts[doc] = counts.get(doc, 0) + 1
        if len(picked) >= k:
            break
    return picked


CLASSIFIER_NOTE = "classification-xgboost"


def retrieve(queries, k=6, per_doc=2, exclude_docs=()):
    """Return up to k passages, at most per_doc from any one source."""
    queries = [q.strip() for q in queries if q and q.strip()]
    if not queries:
        raise ValueError("retrieve needs at least one query")
    blocked = set(exclude_docs)
    chunks, vectors = _load()
    encoded = _model().encode(queries, normalize_embeddings=True, show_progress_bar=False)
    encoded = np.asarray(encoded, dtype=np.float32)
    cosine = vectors @ encoded.T
    best = cosine.max(axis=1)
    if blocked:
        for i, chunk in enumerate(chunks):
            if chunk["doc_id"] in blocked:
                best[i] = -1.0
    hits = []
    for i in _select(best, chunks, k=k, per_doc=per_doc):
        row = dict(chunks[i])
        row["cosine"] = round(float(best[i]), 4)
        hits.append(row)
    hits.sort(key=lambda row: row["cosine"], reverse=True)
    return hits


def passages_for_doc(doc_id):
    """Every chunk of one source. Used when a project note must be cited by name."""
    chunks, _ = _load()
    return [dict(chunk) for chunk in chunks if chunk["doc_id"] == doc_id]


def _clip(text, words=120):
    if not text:
        return ""
    return " ".join(str(text).split()[:words])


def retrieve_for_cve(description, cwe=None, attack_vector=None, cvss=None, drivers=None, k=6, per_doc=2):
    """Two queries: the CVE itself, and the method terms behind its drivers."""
    drivers = [d for d in (drivers or []) if d]
    vulnerability = " ".join(
        part for part in (
            f"CWE {cwe}." if cwe else "",
            f"Attack vector {attack_vector}." if attack_vector else "",
            f"CVSS {cvss}." if cvss is not None else "",
            _clip(description),
        ) if part
    )
    method = " ".join([
        "first-day EPSS",
        "CVSS base score exploitability impact",
        "CISA KEV catalog dateAdded",
        "vendor KEV listings",
        "discrete-time hazard 7 30 90 days",
        "SHAP contribution",
        "logistic regression",
        *drivers,
    ])
    return {
        "retriever": MODEL_NAME,
        "per_doc_cap": per_doc,
        "queries": [vulnerability, method],
        "passages": retrieve(
            [vulnerability, method], k=k, per_doc=per_doc, exclude_docs={CLASSIFIER_NOTE}
        ),
        "project_notes": passages_for_doc(CLASSIFIER_NOTE),
    }


if __name__ == "__main__":
    build_index()
    sample = retrieve_for_cve(
        "remote code execution in a network service without authentication",
        cwe="CWE-94",
        attack_vector="NETWORK",
        cvss=9.8,
        drivers=["Vendor's KEV listings, past 2 years", "CVSS base score (first day)"],
    )
    sources = [p["doc_id"] for p in sample["passages"]]
    print(f"chunks={json.loads(META.read_text())['chunks']} sources_in_sample={sources}")
