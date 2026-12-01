"""Corrected-code evaluation (Phase 2). Answers: "does the code the system PROPOSED as a fix actually work?"

Detection metrics (precision/recall/F1) only say whether a bug was FOUND. These metrics say whether the FIX is good.
Every number comes from verify.py running real checks (syntax, security-warning count, known-bug pattern, unit tests in the sandbox).

Rules that keep the numbers honest
  * a check that was skipped or could not run is NEVER counted as a pass, and it is left out of that metric's denominator;
  * the unit-test rate only counts corrections whose tests really executed (sandbox available and tests supplied);
  * the system that produced the correction does not choose the tests: they come from the dataset's ground truth.

Metrics (per system)
  syntax_pass_rate          = syntax pass / (syntax pass + syntax fail)
  unit_test_pass_rate       = tests pass  / (tests pass + tests fail)            <- "Correction Test Pass Rate"
  bug_removal_rate          = known-bug pattern gone / (gone + still present)
  security_improvement_rate = warnings went DOWN / samples that had warnings before (needs bandit)
  correction_success_rate   = no check failed AND at least one bug-specific check (tests or pattern) really passed
                              / corrections where at least one such check ran
"""
import re


def _status(checks, name):
    c = checks.get(name)
    if c is None:
        return None
    return c["status"] if c["status"] in ("pass", "fail") else "skip"


def from_verification(fixed, verification):
    """Turn one verify.verify() report into a flat row. `fixed` empty -> the system produced no correction."""
    if not (fixed or "").strip():
        return {"has_code": 0, "syntax": None, "tests": None, "pattern": None, "security": None, "sec_before": None, "sec_after": None,
                "status": "not_tested", "success": None, "attempts": 0, "sandbox": None}
    checks = {c["name"]: c for c in (verification or {}).get("checks", [])}
    syntax, tests, pattern, security = (_status(checks, n) for n in ("syntax", "unit tests", "known bug pattern removed", "security warnings"))
    before = after = None
    m = re.match(r"\s*(\d+)\s*->\s*(\d+)", (checks.get("security warnings") or {}).get("detail") or "")
    if m:
        before, after = int(m.group(1)), int(m.group(2))
    decisive = [x for x in (tests, pattern) if x in ("pass", "fail")]
    failed = any(x == "fail" for x in (syntax, tests, pattern, security))
    return {"has_code": 1, "syntax": syntax, "tests": tests, "pattern": pattern, "security": security, "sec_before": before, "sec_after": after,
            "status": (verification or {}).get("status", "not_tested"), "success": None if not decisive else int(not failed and "pass" in decisive),
            "attempts": (verification or {}).get("attempts", 0), "sandbox": (verification or {}).get("sandbox")}


def _rate(num, den):
    return None if not den else num / den


def aggregate(rows):
    """rows: dicts from from_verification (buggy samples only). Returns the metric block shown on the dashboard."""
    have = [r for r in rows if r.get("has_code")]
    cnt = lambda key, v: sum(1 for r in have if r.get(key) == v)
    with_sec = [r for r in have if r.get("sec_before") is not None and r["sec_before"] > 0]
    sec_known = [r for r in have if r.get("sec_before") is not None]
    decisive = [r for r in have if r.get("success") is not None]
    return {"n_buggy_runs": len(rows), "n_corrections": len(have), "n_no_correction": len(rows) - len(have),
            "syntax_pass_rate": _rate(cnt("syntax", "pass"), cnt("syntax", "pass") + cnt("syntax", "fail")),
            "unit_test_pass_rate": _rate(cnt("tests", "pass"), cnt("tests", "pass") + cnt("tests", "fail")),
            "tests_ran": cnt("tests", "pass") + cnt("tests", "fail"), "tests_skipped": cnt("tests", "skip"),
            "bug_removal_rate": _rate(cnt("pattern", "pass"), cnt("pattern", "pass") + cnt("pattern", "fail")),
            "security_improvement_rate": _rate(sum(1 for r in with_sec if r["sec_after"] < r["sec_before"]), len(with_sec)),
            "security_no_regression_rate": _rate(sum(1 for r in sec_known if r["sec_after"] <= r["sec_before"]), len(sec_known)),
            "security_applicable": len(with_sec),
            "correction_success_rate": _rate(sum(r["success"] for r in decisive), len(decisive)), "success_applicable": len(decisive),
            "avg_repair_attempts": (sum(r.get("attempts") or 0 for r in have) / len(have)) if have else None}


def selfcheck(samples):
    """No LLM needed: run the dataset's OWN fixes and bugs through the harness.
    fix_fail must be 0 (the known-good fix must pass its tests, otherwise the tests are unfair).
    bug_pass lists samples whose tests the UNFIXED code also passes: for those the unit test only guards behaviour (e.g. slow-but-correct code, swallowed
    exceptions), so a passing test does not prove the bug is gone. The known-bug-pattern check covers them. Reported openly as `weak_tests`."""
    import verify
    out = {"fix_pass": 0, "fix_fail": 0, "bug_fail": 0, "bug_pass": 0, "no_tests": 0, "sandbox": None, "failures": [], "weak_tests": []}
    for s in samples:
        if s["is_clean"] or not s.get("tests") or s["language"] != "python":
            out["no_tests"] += 1 if not s["is_clean"] else 0
            continue
        pats = [b["pattern"] for b in s["bugs"] if b.get("pattern")]
        good = verify.verify(s["code"], s["fix_code"], s["language"], s["tests"], pats)
        bad = verify.verify(s["code"], s["code"], s["language"], s["tests"], pats)
        out["sandbox"] = good.get("sandbox") or out["sandbox"]
        t = lambda r: next((c["status"] for c in r["checks"] if c["name"] == "unit tests"), None)
        if t(good) == "pass": out["fix_pass"] += 1
        elif t(good) == "fail": out["fix_fail"] += 1; out["failures"].append(s["id"] + ": reference fix failed its own tests")
        if t(bad) == "fail": out["bug_fail"] += 1
        elif t(bad) == "pass": out["bug_pass"] += 1; out["weak_tests"].append(s["id"])
    return out


if __name__ == "__main__":
    import json
    import db
    print(json.dumps(selfcheck(db.get_samples()), indent=2))
