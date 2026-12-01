"""Retrieval-Augmented Generation: small local knowledge base (CWE / OWASP / best practices) + BM25 retrieval.
Only the top-k relevant entries are put into an agent's prompt, instead of loading whole documents.
Add your own entries to knowledge/kb.json (id, title, roles, keywords, text, optional langs)."""
import json
import math
import os
import re

KB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "knowledge", "kb.json")
STOP = {"in", "for", "if", "not", "the", "def", "return", "is", "and", "or", "of", "to", "a", "an", "as", "with", "from", "import", "print", "self", "else", "elif", "int", "str"}


def _tok(s):
    """Lowercase identifiers; 'os.system' yields 'os.system', 'os' and 'system' so code and keywords both match."""
    out = []
    for w in re.findall(r"[a-z0-9_]+(?:\.[a-z0-9_]+)*", s.lower()):
        parts = [w] + (w.split(".") if "." in w else [])
        out += [p for p in parts if p not in STOP and len(p) > 1]
    return out
_state = {"docs": None}


def _load():
    if _state["docs"] is None:
        docs = json.load(open(KB_PATH, encoding="utf-8")) if os.path.exists(KB_PATH) else []
        for d in docs:
            d["_t"] = _tok(" ".join([d["title"], d.get("keywords", ""), d["text"]]))
        n = max(len(docs), 1)
        df = {}
        for d in docs:
            for w in set(d["_t"]):
                df[w] = df.get(w, 0) + 1
        _state.update(docs=docs, df=df, avg=sum(len(d["_t"]) for d in docs) / n)
    return _state["docs"]


def retrieve(query, role=None, language=None, k=3, min_score=2.0):
    """Top-k knowledge entries for `query` (code + static-analysis messages), filtered by agent role and language."""
    docs, q = _load(), set(_tok(query))
    N, scored = len(docs), []
    for d in docs:
        if role and role not in d.get("roles", []):
            continue
        if d.get("langs") and language and language not in d["langs"]:
            continue
        tf, score = {}, 0.0
        for w in d["_t"]:
            tf[w] = tf.get(w, 0) + 1
        for w in q:
            if w in tf:
                idf = math.log(1 + (N - _state["df"][w] + 0.5) / (_state["df"][w] + 0.5))
                score += idf * tf[w] * 2.5 / (tf[w] + 1.5 * (0.25 + 0.75 * len(d["_t"]) / _state["avg"]))
        if score >= min_score:
            scored.append((score, d))
    scored.sort(key=lambda t: -t[0])
    return [{"id": d["id"], "title": d["title"], "text": d["text"], "score": round(s, 2)} for s, d in scored[:k]]


def format_context(hits):
    return "\n".join(f"- [{h['id']}] {h['title']}: {h['text']}" for h in hits)
