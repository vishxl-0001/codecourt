"""Build supervised fine-tuning (SFT) data for the MODERATOR from logged benchmark reviews.

  python sft_data.py            ->  finetune/train.jsonl  val.jsonl  test.jsonl  manifest.json

Each example = what the moderator sees in production (same prompt builder) -> the IDEAL verdict derived from ground truth:
keep only findings backed by a real bug (or by static analysis), drop false positives, correct severity, write the corrected code.
LEAKAGE CONTROL: data is split by bug FAMILY (template), not by row. A sample goes to train/val/test only if ALL of its families
belong to that split; samples that mix families from different splits are DROPPED. The manifest records the overlap check.
HONEST LIMITS: labels come from synthetic ground truth unless you add hand-labeled real samples (datagen.py --import-json)."""
import hashlib
import json
import os
import sys
import time

import datagen
import db
import features as F
import moderator

ROOT = os.path.dirname(os.path.abspath(__file__))
TEXT_BY_TYPE = {t["type"]: datagen.BUG_TEXT[t["id"]] for t in datagen.T}
MAX_PER_SAMPLE = 3


def assign_families(fams):
    order = sorted(fams, key=lambda f: hashlib.md5(f.encode()).hexdigest())
    n, k = len(order), max(1, round(0.15 * len(order)))
    if n < 5:                                              # too few families to hold any out safely
        return {f: "train" for f in order}
    return {f: ("test" if i < k else "val" if i < 2 * k else "train") for i, f in enumerate(order)}


def split_of(grp, assign):
    s = {assign[f] for f in grp.split("+")}
    return next(iter(s)) if len(s) == 1 else None          # mixed families across splits -> drop (prevents leakage)


def ideal_verdict(s, comments, static):
    cls = F.build(comments, static, [])
    bug_lines = [b["line"] for b in s["bugs"]]
    kept = []
    for b in s["bugs"]:
        near = [k for k in cls if k["lo"] - F.TOL <= b["line"] <= k["hi"] + F.TOL]
        static_hit = any(F.as_int(x.get("line")) is not None and abs(F.as_int(x["line"]) - b["line"]) <= F.TOL for x in static)
        if near or static_hit:                             # a moderator cannot invent what nobody (or no tool) reported
            title, expl, fix = TEXT_BY_TYPE.get(b["bug_type"], (b["bug_type"].replace("_", " ").title(), "This construct is a known defect.", "Fix the defect."))
            kept.append({"line": b["line"], "level": b.get("severity") or "warning", "title": title, "explanation": expl, "fix": fix,
                         "raised_by": sorted({c["agent"] for k in near for c in k["c"]})})
    dis = []
    for k in cls:
        if not F.label(k, bug_lines) and k["c"]:
            rebutted = any(c.get("stance") == "rebut" for c in k["c"])
            dis.append({"topic": f"line {k['line']}: {k['c'][0]['message'][:70]}",
                        "resolution": "Dropped: not supported by the code" + (" and rebutted by another reviewer." if rebutted else ".")})
    crit = sum(1 for i in kept if i["level"] == "critical")
    warn = len(kept) - crit
    score = max(0, min(100, 100 - 30 * crit - 15 * warn)) if kept else 95
    merge = "block" if crit else ("request_changes" if warn else "approve")
    summary = (f"{crit} critical and {warn} warning issue(s) confirmed; unsupported findings were removed." if kept else "No confirmed issues; findings raised by reviewers were not supported by the code.")
    return {"issues": kept, "disagreements": dis[:3], "unresolved": [], "score": score, "merge_recommendation": merge, "summary": summary,
            "corrected_code": s.get("fix_code") or s["code"]}


def export(out_dir=os.path.join(ROOT, "finetune")):
    os.makedirs(out_dir, exist_ok=True)
    samples = {s["id"]: s for s in db.get_samples()}
    runs = db.rows("SELECT id, sample_id, static_json FROM runs WHERE system LIKE 'court%' AND error IS NULL ORDER BY id")
    if not runs:
        return {"error": "No court_* reviews logged yet. Run: python benchmark.py --systems court_r1"}
    fams = {f for s in samples.values() for f in s["grp"].split("+")}
    assign, out, seen, per = assign_families(fams), {"train": [], "val": [], "test": []}, set(), {}
    dropped = 0
    for r in runs:
        s = samples.get(r["sample_id"])
        sp = split_of(s["grp"], assign) if s else None
        if sp is None:
            dropped += 1; continue
        if per.get(s["id"], 0) >= MAX_PER_SAMPLE:
            continue
        comments = db.rows("SELECT agent, round, line, severity, message, reply_to, stance FROM findings WHERE run_id=?", (r["id"],))
        static = json.loads(r["static_json"] or "[]")
        user = moderator.build_user_prompt(s["code"], static, comments)
        key = (s["id"], hashlib.md5(user.encode()).hexdigest())
        if key in seen:
            continue
        seen.add(key); per[s["id"]] = per.get(s["id"], 0) + 1
        target = ideal_verdict(s, comments, static)
        out[sp].append({"id": f"run{r['id']}", "sample": s["id"], "group": s["grp"], "messages": [
            {"role": "system", "content": moderator.SYSTEM}, {"role": "user", "content": user}, {"role": "assistant", "content": json.dumps(target)}]})
    fam_by_split = {sp: sorted({f for e in out[sp] for f in e["group"].split("+")}) for sp in out}
    overlap = {f"{a}&{b}": sorted(set(fam_by_split[a]) & set(fam_by_split[b])) for a, b in (("train", "val"), ("train", "test"), ("val", "test"))}
    for sp, rows_ in out.items():
        with open(os.path.join(out_dir, f"{sp}.jsonl"), "w", encoding="utf-8") as f:
            for e in rows_:
                f.write(json.dumps(e) + "\n")
    manifest = {"created": time.time(), "counts": {sp: len(v) for sp, v in out.items()}, "families": fam_by_split, "family_overlap_between_splits": overlap,
                "leakage_free": all(not v for v in overlap.values()), "dropped_mixed_split_samples": dropped,
                "label_source": "synthetic ground truth (templates) unless real samples were imported",
                "note": "Do not claim fine-tuning success until a training run completed and moderator_eval.json compares it with the prompt moderator on test.jsonl."}
    json.dump(manifest, open(os.path.join(out_dir, "manifest.json"), "w"), indent=2)
    return manifest


if __name__ == "__main__":
    m = export()
    print(json.dumps(m, indent=2)[:1500])
    sys.exit(1 if "error" in m else 0)
