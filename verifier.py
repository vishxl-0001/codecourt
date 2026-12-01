"""Runtime use of the trained verifier: adds a confidence score to each moderator issue (optionally filters weak ones).
Settings in config.py (all optional):  VERIFIER_MODE = "off" | "annotate" (default) | "filter"   VERIFIER_THRESHOLD = None"""
import os

import config
import features as F

PATH = os.path.join(os.getenv("CODECOURT_MODELS", os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")), "verifier.joblib")
_cache = {"loaded": False, "obj": None}


def _load():
    if not _cache["loaded"]:
        _cache["loaded"] = True
        try:
            import joblib
            _cache["obj"] = joblib.load(PATH) if os.path.exists(PATH) else None
        except Exception:
            _cache["obj"] = None
    return _cache["obj"]


def reload():
    _cache["loaded"] = False


def apply(verdict, comments, static):
    mode = getattr(config, "VERIFIER_MODE", "annotate")
    obj = _load()
    if mode == "off" or obj is None or not verdict:
        return verdict
    issues = verdict.get("issues", [])
    cls = F.build(comments, static, issues)
    if not cls:
        return verdict
    probs = obj["model"].predict_proba([k["x"] for k in cls])[:, 1]
    thr = getattr(config, "VERIFIER_THRESHOLD", None) or obj["threshold"]
    kept, dropped = [], []
    for it in issues:
        ln, p = F.as_int(it.get("line")), None
        if ln is not None:
            near = [probs[i] for i, k in enumerate(cls) if k["lo"] - F.TOL <= ln <= k["hi"] + F.TOL]
            p = float(max(near)) if near else None
        it["confidence"] = None if p is None else round(100 * p)
        (dropped if (mode == "filter" and p is not None and p < thr) else kept).append(it)
    verdict["issues"] = kept
    if dropped:
        verdict["dropped_issues"] = dropped
    return verdict
