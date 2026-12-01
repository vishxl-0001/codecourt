"""Turn agent findings into 'candidate issues' (clusters of nearby lines) and numeric features.
The SAME code is used for training (from the database) and at runtime (live reviews), so there is no train/serve skew."""
TOL = 2
SEV = {"suggestion": 1, "warning": 2, "critical": 3}
AGENTS = ["Security", "Performance", "Readability", "JuniorDev"]
FEATURES = ["n_comments", "n_agents"] + ["has_" + a for a in AGENTS] + [
    "max_sev", "mean_sev", "n_independent", "n_discussion", "n_agree", "n_rebut",
    "static_hits", "static_high", "mod_kept", "mod_level"]
HIGH = ("HIGH", "MEDIUM", "ERROR", "FATAL")


def as_int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def vector(k, static, issues, tol=TOL):
    c = k["c"]; lo, hi = k["lo"] - tol, k["hi"] + tol
    sev = [SEV.get(str(x.get("severity", "")).lower(), 1) for x in c] or [0]
    agents = {x.get("agent") for x in c}
    st = [s for s in static if as_int(s.get("line")) is not None and lo <= as_int(s["line"]) <= hi]
    mi = [i for i in issues if as_int(i.get("line")) is not None and lo <= as_int(i["line"]) <= hi]
    lvl = max([SEV.get(str(i.get("level", "")).lower(), 1) for i in mi] or [0])
    return [len(c), len(agents)] + [1 if a in agents else 0 for a in AGENTS] + [
        max(sev), sum(sev) / len(sev),
        sum(1 for x in c if (x.get("round") or 0) == 0), sum(1 for x in c if (x.get("round") or 0) > 0),
        sum(1 for x in c if x.get("stance") == "agree"), sum(1 for x in c if x.get("stance") == "rebut"),
        len(st), 1 if any(str(s.get("severity", "")).upper() in HIGH for s in st) else 0,
        1 if lvl >= 2 else 0, lvl]


def build(comments, static, issues, tol=TOL):
    cs = sorted((c for c in comments if as_int(c.get("line")) is not None), key=lambda c: as_int(c["line"]))
    cl = []
    for c in cs:
        ln = as_int(c["line"])
        if cl and ln - cl[-1]["hi"] <= tol:
            cl[-1]["c"].append(c); cl[-1]["hi"] = ln
        else:
            cl.append({"lo": ln, "hi": ln, "c": [c]})
    for i in issues:
        ln = as_int(i.get("line"))
        if ln is not None and not any(k["lo"] - tol <= ln <= k["hi"] + tol for k in cl):
            cl.append({"lo": ln, "hi": ln, "c": []})
    cl.sort(key=lambda k: k["lo"])
    for k in cl:
        k["line"] = (k["lo"] + k["hi"]) // 2
        k["x"] = vector(k, static, issues, tol)
    return cl


def label(k, bug_lines, tol=TOL):
    return int(any(k["lo"] - tol <= b <= k["hi"] + tol for b in bug_lines))


def match_counts(pred, bugs, tol=TOL):
    left, tp = list(bugs), 0
    for p in pred:
        hit = next((b for b in left if abs(b - p) <= tol), None)
        if hit is not None:
            left.remove(hit); tp += 1
    return tp, len(pred) - tp, len(left)


def score_issues(issues, bugs, tol=TOL):
    """Score moderator/baseline issues against ground truth. Returns tp, fp, fn, hits, sev_ok, sev_n.
    Only 'critical' and 'warning' issues count as predictions. hits = [(bug_type, line, found)]."""
    pred = [(as_int(i.get("line")), i.get("level")) for i in issues if i.get("level") in ("critical", "warning")]
    pred = [(-999 if ln is None else ln, lv) for ln, lv in pred]          # an issue without a line = false alarm
    left, found, tp, sev_ok, sev_n = list(bugs), set(), 0, 0, 0
    for ln, lv in pred:
        hit = next((b for b in left if abs(b["line"] - ln) <= tol), None)
        if hit is not None:
            left.remove(hit); found.add(id(hit)); tp += 1
            if hit.get("severity"):
                sev_n += 1; sev_ok += int(hit["severity"] == lv)
    hits = [(b.get("bug_type") or b.get("type") or "bug", b["line"], int(id(b) in found)) for b in bugs]
    return tp, len(pred) - tp, len(left), hits, sev_ok, sev_n
