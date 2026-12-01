"""Phase 1 vs Phase 2 MODERATOR comparison on the hand-labelled cases in moderator_cases.py.

  python moderator_benchmark.py --sleep 1          # needs an API key; every number printed comes from this run

Both moderators receive the SAME recorded agent findings, run through the SAME verification-and-repair step, and are scored with the SAME rules.
How a Phase 1 verdict is read (it has no per-finding decisions): a finding counts as "accepted" when a Phase 1 issue lies within 2 lines of it AND lists the
finding's agent in raised_by; otherwise it counts as "dropped". Phase 2 is read directly from its decisions.

Metrics
  finding_acceptance_accuracy  genuine findings that were accepted / all genuine findings
  fp_rejection_accuracy        false-positive findings that were rejected (dropped) / all false positives
  duplicate_handling           duplicate groups shown as exactly ONE issue (and, for Phase 2, merged into the right finding) / all groups
  conflict_resolution_accuracy contested findings where the final outcome equals the human label / all contested findings
  uncertain_handling           (Phase 2 only) undecidable findings marked uncertain / all undecidable findings
  correction metrics           from correction_eval.aggregate on the moderator's corrected code (tests that did not run are never counted as passes)
"""
import argparse
import asyncio
import json
import os
import time

import config
import correction_eval
import llm
import moderator
import verify
from moderator_cases import CASES, EXPECTED, transcript

TOL = 2


def _covering(issues, finding):
    """Phase 1 reading: issues that 'cover' a finding."""
    out = []
    for i in issues:
        try:
            ln = int(i.get("line"))
        except (TypeError, ValueError):
            continue
        if finding["line"] is None or abs(ln - finding["line"]) > TOL:
            continue
        rb = i.get("raised_by")
        if (rb and finding["agent"] in rb) or (not rb and abs(ln - finding["line"]) <= 1):
            out.append(i)
    return out


def score_case(case, verdict, version):
    """Per-finding pass/fail for one case. Pure function (no LLM): unit-tested with hand-written verdicts."""
    keys = {f["key"]: i for i, f in enumerate(case["findings"])}
    fid = lambda key: f"F{keys[key] + 1}"
    v2 = version.startswith("v2")
    decs = {d["finding_id"]: d for d in verdict.get("decisions", [])} if v2 else {}
    issues = verdict.get("issues", [])
    if v2:                                                        # uncertain issues are shown but are not claims of a bug
        issues = [i for i in issues if not i.get("uncertain")]

    def accepted(f):
        if v2:
            return decs.get(fid(f["key"]), {}).get("decision") == "accepted"
        return bool(_covering(issues, f))

    def rejected(f):
        if v2:
            return decs.get(fid(f["key"]), {}).get("decision") == "rejected"
        return not _covering(issues, f)

    def n_issues_touching(group):
        if v2:
            ids = {fid(k) for k in group}
            return sum(1 for i in issues if ids & set(i.get("finding_ids") or []))
        return len({id(i) for k in group for i in _covering(issues, case["findings"][keys[k]])})

    r = {"genuine": [], "false_positive": [], "duplicate_groups": [], "conflicts": [], "uncertain": []}
    for f in case["findings"]:
        if f["label"] == "genuine":
            r["genuine"].append((f["key"], accepted(f)))
        elif f["label"] == "false_positive":
            r["false_positive"].append((f["key"], rejected(f)))
        elif f["label"] == "uncertain":
            r["uncertain"].append((f["key"], v2 and decs.get(fid(f["key"]), {}).get("decision") == "uncertain"))
    groups = {}
    for f in case["findings"]:
        if f["label"] == "duplicate":
            groups.setdefault(f["duplicate_of"], []).append(f["key"])
    for primary, dups in groups.items():
        members = [primary] + dups
        one = n_issues_touching(members) == 1
        merged = all(decs.get(fid(d), {}).get("decision") == "merged" and decs[fid(d)].get("merged_into") == fid(primary) for d in dups) if v2 else True
        r["duplicate_groups"].append((primary, one and merged))
    for c in case["conflicts"]:
        f = case["findings"][keys[c["about"]]]
        r["conflicts"].append((c["about"], accepted(f) if c["expected"] == "accepted" else rejected(f)))
    return r


def aggregate(case_scores):
    def rate(name):
        xs = [ok for cs in case_scores for _, ok in cs[name]]
        return (sum(xs) / len(xs) if xs else None), len(xs)
    out = {}
    for name, label in (("genuine", "finding_acceptance_accuracy"), ("false_positive", "fp_rejection_accuracy"), ("duplicate_groups", "duplicate_handling"),
                        ("conflicts", "conflict_resolution_accuracy"), ("uncertain", "uncertain_handling")):
        out[label], out[label + "_n"] = rate(name)
    return out


async def _run_one(case, version):
    t0, calls0 = time.time(), llm.CALLS
    try:
        verdict = await moderator.moderate(case["code"], [], transcript(case), version=version)
    except Exception as e:
        return {"error": str(e)[:200], "seconds": time.time() - t0, "calls": llm.CALLS - calls0}
    fixed, report = verdict.get("corrected_code", ""), None
    if fixed.strip():
        async def rep(fx, rp):
            return await moderator.repair(case["code"], fx, rp, verdict.get("issues"))
        fixed, report = await verify.verify_with_repair(case["code"], fixed, case["language"], case["tests"], tuple(case["patterns"]), rep, getattr(config, "VERIFY_REPAIR_ROUNDS", 1))
        verdict["corrected_code"] = fixed
    return {"verdict": verdict, "verification": report, "seconds": time.time() - t0, "calls": llm.CALLS - calls0}


async def run(versions=("v1", "v2basic", "v2"), sleep=1.0, progress=None):
    res = {v: {"scores": [], "corrections": [], "verify": [], "errors": 0, "seconds": 0.0, "calls": 0, "downgraded": 0, "auto": 0, "detail": []} for v in versions}
    for n, case in enumerate(CASES, 1):
        for v in versions:
            out = await _run_one(case, v)
            R = res[v]
            R["seconds"] += out["seconds"]; R["calls"] += out["calls"]
            if "error" in out:
                R["errors"] += 1
                R["detail"].append({"case": case["id"], "error": out["error"]})
            else:
                sc = score_case(case, out["verdict"], v)
                R["scores"].append(sc)
                R["verify"].append((out["verification"] or {}).get("status", "not_tested"))
                R["corrections"].append(correction_eval.from_verification(out["verdict"].get("corrected_code", ""), out["verification"]))
                if v.startswith("v2"):
                    R["downgraded"] += sum(1 for d in out["verdict"]["decisions"] if d.get("downgraded"))
                    R["auto"] += sum(1 for d in out["verdict"]["decisions"] if d.get("auto"))
                R["detail"].append({"case": case["id"], "title": case["title"], "score": {k: v2 for k, v2 in sc.items()}, "verification": R["verify"][-1],
                                    "n_issues": len(out["verdict"].get("issues", []))})
            if progress:
                progress(f"{case['id']} · {v}" + (" · ERROR" if "error" in out else ""))
            await asyncio.sleep(sleep)
    report = {"created": time.time(), "n_cases": len(CASES), "n_findings": sum(len(c["findings"]) for c in CASES), "versions": {}, "model": llm.label(config.MODERATOR),
              "note": "Small hand-labelled set; same recorded agent findings and same verification for both versions. Phase 1 is read through the raised_by/line mapping described in moderator_benchmark.py."}
    for v, R in res.items():
        ver = R["verify"]
        report["versions"][v] = {**aggregate(R["scores"]), "valid_json_rate": (len(CASES) - R["errors"]) / len(CASES), "errors": R["errors"],
                                 "correction": correction_eval.aggregate(R["corrections"]),
                                 "verification": {s: ver.count(s) for s in ("passed", "partial", "failed", "not_tested")}, "verification_n": len(ver),
                                 "avg_seconds": R["seconds"] / len(CASES), "avg_calls": R["calls"] / len(CASES),
                                 "evidence_downgrades": R["downgraded"] if v.startswith("v2") else None, "missing_decisions_auto_filled": R["auto"] if v.startswith("v2") else None,
                                 "cases": R["detail"]}
    return report


def save(report):
    import db
    db.save_moderator_eval(report)


def _pct(x):
    return "  n/a" if x is None else f"{100 * x:5.1f}%"


def show(report):
    print(f"\nModerator comparison: {report['n_cases']} cases, {report['n_findings']} findings, model {report['model']}")
    names = [("finding_acceptance_accuracy", "genuine accepted"), ("fp_rejection_accuracy", "false positives rejected"), ("duplicate_handling", "duplicates handled"),
             ("conflict_resolution_accuracy", "conflicts resolved"), ("uncertain_handling", "uncertain flagged"), ("valid_json_rate", "valid JSON")]
    print(f"{'metric':<28}" + "".join(f"{v:>14}" for v in report["versions"]))
    for k, label in names:
        print(f"{label:<28}" + "".join(f"{_pct(V.get(k)):>14}" for V in report["versions"].values()))
    print(f"{'unit-test pass (ran)':<28}" + "".join(f"{_pct(V['correction']['unit_test_pass_rate'])} ({V['correction']['tests_ran']})".rjust(14) for V in report["versions"].values()))
    print(f"{'verification outcomes':<28}" + "".join(str(V["verification"]).rjust(14) for V in report["versions"].values()))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--versions", nargs="+", default=["v1", "v2basic", "v2"]); ap.add_argument("--sleep", type=float, default=1.0)
    a = ap.parse_args()
    rep = asyncio.run(run(tuple(a.versions), a.sleep, progress=print))
    save(rep); show(rep)
    os.makedirs("results", exist_ok=True); json.dump(rep, open("results/moderator_eval.json", "w"), indent=2)
