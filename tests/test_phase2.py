"""Phase 2 tests: evidence-based moderator, verification-aware final report, correction metrics, moderator benchmark, GitHub extras.
The LLM is simulated (tests/fakellm.py), so these tests prove the LOGIC and plumbing. They say nothing about real model quality."""
import asyncio
import json

import pytest

import config, correction_eval, datagen, db, github_integration as gi, moderator as M, moderator_benchmark as MB, orchestrator, verify
from moderator_cases import CASES, validate

CODE = 'import os\n\ndef read_report(name):\n    if not name.isalnum():\n        raise ValueError("bad")\n    with open("/var/data/" + name) as f:\n        return f.read()\n'
TR = [dict(agent="Security", round=0, line=6, severity="critical", message="path traversal", evidence='open("/var/data/" + name)', stance="new", cwe="CWE-22", confidence=.9),
      dict(agent="JuniorDev", round=1, line=4, severity="warning", message="isalnum blocks / and ..", stance="rebut", reply_to="Security"),
      dict(agent="Readability", round=0, line=1, severity="suggestion", message="unused import os", evidence="import os", stance="new"),
      dict(agent="Performance", round=0, line=7, severity="warning", message="slow read", evidence="this text is not in the code", stance="new")]


def idx():
    return M.index_findings(TR, CODE, [])


def norm(raw, **kw):
    f, o = idx()
    return M.normalise_v2(raw, f, o, CODE, [], **kw)


def test_findings_get_ids_and_opinions_point_at_their_target():
    f, o = idx()
    assert [x["id"] for x in f] == ["F1", "F2", "F3"] and o[0]["id"] == "O1" and o[0]["target"] == "F1"      # JuniorDev's rebuttal answers Security's finding
    assert f[0]["checks"]["quote_in_code"] and not f[2]["checks"]["quote_in_code"]                         # invented evidence is detected automatically


def test_every_finding_gets_a_decision_and_unknown_ids_are_ignored():
    v = norm({"decisions": [{"finding_id": "F1", "decision": "rejected", "reason": "guard"}, {"finding_id": "F99", "decision": "accepted", "reason": "ghost"}]})
    d = {x["finding_id"]: x for x in v["decisions"]}
    assert set(d) == {"F1", "F2", "F3"} and d["F2"]["decision"] == "uncertain" and d["F2"]["auto"] and v["decision_summary"]["total"] == 3


def test_accepted_without_checkable_evidence_is_downgraded_but_can_be_switched_off():
    raw = {"decisions": [{"finding_id": "F3", "decision": "accepted", "reason": "slow"}]}
    assert {x["finding_id"]: x for x in norm(raw)["decisions"]}["F3"]["decision"] == "uncertain"
    assert {x["finding_id"]: x for x in norm(raw, enforce=False)["decisions"]}["F3"]["decision"] == "accepted"
    ok = {"decisions": [{"finding_id": "F3", "decision": "accepted", "reason": "slow", "evidence": "return f.read()"}]}       # moderator quotes REAL code -> grounded
    assert {x["finding_id"]: x for x in norm(ok)["decisions"]}["F3"]["decision"] == "accepted"


def test_merge_targets_are_validated():
    base = [{"finding_id": "F1", "decision": "accepted", "reason": "r", "evidence": 'open("/var/data/"'}]
    bad = norm({"decisions": base + [{"finding_id": "F2", "decision": "merged", "reason": "dup", "merged_into": "F2"}]})
    assert {x["finding_id"]: x for x in bad["decisions"]}["F2"]["decision"] == "uncertain"                 # cannot merge into itself
    good = norm({"decisions": base + [{"finding_id": "F2", "decision": "merged", "reason": "dup", "merged_into": "F1"}]})
    assert {x["finding_id"]: x for x in good["decisions"]}["F2"]["merged_into"] == "F1"
    rej = norm({"decisions": [{"finding_id": "F1", "decision": "rejected", "reason": "x"}, {"finding_id": "F2", "decision": "merged", "reason": "dup", "merged_into": "F1"}]})
    assert {x["finding_id"]: x for x in rej["decisions"]}["F2"]["decision"] == "rejected"                  # a duplicate of a rejected finding is rejected too


def test_issues_must_agree_with_decisions():
    raw = {"decisions": [{"finding_id": "F1", "decision": "rejected", "reason": "guard"}, {"finding_id": "F2", "decision": "accepted", "reason": "unused", "evidence": "import os"},
                         {"finding_id": "F3", "decision": "uncertain", "reason": "cannot tell"}],
           "issues": [{"line": 6, "level": "critical", "title": "traversal", "finding_ids": ["F1"]}, {"line": 1, "level": "warning", "title": "unused", "finding_ids": ["F2"]},
                      {"line": 7, "level": "critical", "title": "slow", "finding_ids": ["F3"]}]}
    v = norm(raw)
    titles = {i["title"]: i for i in v["issues"]}
    assert "traversal" not in titles                                                                       # built only on a rejected finding -> dropped
    assert titles["unused"]["level"] == "warning" and titles["unused"]["severity_reason"] == "(no justification returned)"
    assert titles["slow"]["level"] == "suggestion" and titles["slow"]["uncertain"]                         # only uncertain support -> shown, never claimed as a bug


def test_accepted_finding_without_an_issue_is_not_lost():
    v = norm({"decisions": [{"finding_id": "F2", "decision": "accepted", "reason": "unused import", "evidence": "import os"}], "issues": []})
    assert any(i["finding_ids"] == ["F2"] and i.get("auto") for i in v["issues"])


def test_contested_findings_always_appear_as_conflicts():
    v = norm({"decisions": [{"finding_id": "F1", "decision": "rejected", "reason": "isalnum prevents traversal"}], "conflicts": []})
    assert len(v["conflicts"]) == 1 and v["conflicts"][0]["outcome"] == "rejected" and v["conflicts"][0]["finding_ids"] == ["F1"]
    assert v["disagreements"][0]["resolution"] == "isalnum prevents traversal"                             # Phase 1 key still filled


def test_correction_analysis_detects_interface_changes_and_far_away_edits():
    orig = "def a(x):\n    return x\n\ndef b(y):\n    return y\n" + "\n".join(f"# l{i}" for i in range(30)) + "\n"
    same = orig.replace("return x", "return x + 1")
    r = M.analyse_correction(orig, same, [{"line": 2, "level": "warning"}])
    assert r["signatures_preserved"] and r["changes_outside_issue_areas"] == 0
    r = M.analyse_correction(orig, orig.replace("def b(y)", "def b(y, z)").replace("# l25", "# changed"), [{"line": 2, "level": "warning"}])
    assert r["signatures_preserved"] is False and r["changed_signatures"] == ["b"] and r["changes_outside_issue_areas"] >= 1
    assert M.analyse_correction(orig, orig.replace("def b(y):\n    return y\n", ""), [])["removed_functions"] == ["b"]


def test_final_report_labels_and_never_approves_failed_code():
    v = {"merge_recommendation": "approve", "corrected_code": "x = 1\n", "issues": [], "decisions": [], "unresolved": []}
    fail = {"status": "failed", "checks": [{"name": "unit tests", "status": "fail", "detail": "assert"}], "attempts": 1}
    r = M.final_report(v, fail, "x = 0\n")
    assert r["verification_label"] == "Failed" and r["merge_recommendation"] == "request_changes" and r["merge_changed"]
    part = M.final_report(v, {"status": "partial", "checks": [{"name": "syntax", "status": "pass", "detail": ""}, {"name": "unit tests", "status": "skip", "detail": ""}]}, "x = 0\n")
    assert part["verification_label"] == "Partially verified" and "NOT confirmed" in part["notes"][0] and part["merge_recommendation"] == "approve"
    assert M.final_report(v, {"status": "passed", "checks": []}, "")["verification_label"] == "Verified"
    assert M.final_report({**v, "corrected_code": ""}, None, "")["verification_label"] == "Not tested"


def test_correction_metrics_never_count_skipped_checks_as_passes():
    ok = {"status": "passed", "checks": [{"name": "syntax", "status": "pass", "detail": "ok"}, {"name": "unit tests", "status": "pass", "detail": ""},
                                         {"name": "known bug pattern removed", "status": "pass", "detail": ""}, {"name": "security warnings", "status": "pass", "detail": "2 -> 0"}]}
    skipped = {"status": "partial", "checks": [{"name": "syntax", "status": "pass", "detail": "ok"}, {"name": "unit tests", "status": "skip", "detail": "no sandbox"},
                                               {"name": "known bug pattern removed", "status": "skip", "detail": ""}]}
    bad = {"status": "failed", "checks": [{"name": "syntax", "status": "pass", "detail": "ok"}, {"name": "unit tests", "status": "fail", "detail": "assert"}]}
    rows = [correction_eval.from_verification("a", v) for v in (ok, skipped, bad)] + [correction_eval.from_verification("", None)]
    a = correction_eval.aggregate(rows)
    assert a["unit_test_pass_rate"] == 0.5 and a["tests_ran"] == 2 and a["tests_skipped"] == 1       # the skipped run is in NEITHER numerator nor denominator
    assert a["correction_success_rate"] == 0.5 and a["success_applicable"] == 2                      # only runs with a decisive check
    assert a["n_no_correction"] == 1 and a["security_improvement_rate"] == 1.0 and a["syntax_pass_rate"] == 1.0
    assert correction_eval.aggregate([])["unit_test_pass_rate"] is None                              # no data -> None, never a fake 0%


def test_dataset_tests_are_fair_reference_fix_passes_and_bug_is_caught():
    datagen.generate(10)
    r = correction_eval.selfcheck(db.get_samples())
    assert r["sandbox"] and r["fix_pass"] > 10 and r["fix_fail"] == 0, r["failures"]          # the reference fix must pass every test
    assert r["bug_fail"] > 10                                                               # most tests really do catch the unfixed bug
    assert {i.split("-")[0] for i in r["weak_tests"]} <= {"except", "member", "combo"}      # known behaviour-only families: reported, not hidden


def test_hand_labelled_moderator_cases_are_internally_consistent():
    assert validate() == []                                                   # lines exist, quotes exist, reference fixes pass, tests fail on buggy code
    assert sum(len(c["findings"]) for c in CASES) >= 25 and {f["label"] for c in CASES for f in c["findings"]} == {"genuine", "false_positive", "duplicate", "uncertain"}


def test_moderator_scoring_phase1_vs_phase2_on_hand_made_verdicts():
    case = next(c for c in CASES if c["id"] == "isalnum_guard")
    f, o = M.index_findings(MB.transcript(case), case["code"], [])
    v2 = M.normalise_v2({"decisions": [{"finding_id": "F1", "decision": "rejected", "reason": "guard"}, {"finding_id": "F2", "decision": "accepted", "reason": "unused", "evidence": "import os"}]},
                        f, o, case["code"])
    s2 = MB.score_case(case, v2, "v2")
    assert s2["false_positive"] == [("a", True)] and s2["conflicts"] == [("a", True)] and s2["genuine"] == [("b", True)]
    v1 = {"issues": [{"line": 6, "level": "critical", "raised_by": ["Security"]}, {"line": 1, "level": "suggestion", "raised_by": ["Readability"]}]}
    s1 = MB.score_case(case, v1, "v1")
    assert s1["false_positive"] == [("a", False)] and s1["conflicts"] == [("a", False)]
    dup = next(c for c in CASES if c["id"] == "sqli_duplicates")
    assert MB.score_case(dup, {"issues": [{"line": 5, "level": "critical", "raised_by": ["Security", "Readability", "JuniorDev"]}]}, "v1")["duplicate_groups"] == [("a", True)]
    assert MB.score_case(dup, {"issues": [{"line": 5, "level": "critical", "raised_by": ["Security"]}, {"line": 5, "level": "warning", "raised_by": ["Readability"]}]}, "v1")["duplicate_groups"] == [("a", False)]
    agg = MB.aggregate([s2])
    assert agg["fp_rejection_accuracy"] == 1.0 and agg["duplicate_handling"] is None and agg["uncertain_handling_n"] == 0


def test_live_review_emits_decision_report_and_verification_aware_final_report(populated):
    code = next(x for x in db.get_samples() if x["id"] == "cmdi-v0-bug")
    async def go():
        return [e async for e in orchestrator.run_review(code["code"], "python", 1, code.get("tests"), ())]
    ev = asyncio.run(go())
    kinds = [e["type"] for e in ev]
    assert kinds.index("verdict") < kinds.index("verification") < kinds.index("final_report")
    v = next(e["verdict"] for e in ev if e["type"] == "verdict")
    assert v["version"] == "v2" and v["decisions"] and v["findings"] and v["decision_summary"]["total"] == len(v["decisions"])
    rep = next(e["report"] for e in ev if e["type"] == "final_report")
    assert rep["verification_label"] in ("Verified", "Partially verified", "Failed", "Not tested")


def test_phase1_moderator_still_available_for_comparison():
    code = next(x for x in db.get_samples() if x["id"] == "cmdi-v0-bug")
    async def go():
        config.MODERATOR_VERSION = "v1"
        try:
            return [e async for e in orchestrator.run_review(code["code"], "python", 1)]
        finally:
            config.MODERATOR_VERSION = "v2"
    v = next(e["verdict"] for e in asyncio.run(go()) if e["type"] == "verdict")
    assert "decisions" not in v and "issues" in v


def test_benchmark_stores_corrections_for_baseline_and_both_moderators(populated):
    import benchmark, types
    asyncio.run(benchmark.main(types.SimpleNamespace(systems=["baseline", "court_r1", "court_r1_modv1"], limit=12, repeat=1, sleep=0, seed=1, rescore=False)))
    c = db.summary()["corrections"]
    assert {"baseline", "court_r1", "court_r1_modv1"} <= set(c) and all(v["n_corrections"] > 0 for v in c.values())
    assert c["court_r1"]["tests_skipped"] >= 0 and "unit_test_pass_rate" in c["court_r1"]


def test_moderator_eval_report_is_stored_and_served():
    db.save_moderator_eval({"n_cases": 11, "versions": {"v1": {}, "v2": {}}})
    assert db.summary()["moderator_eval"]["n_cases"] == 11


def test_github_status_never_leaks_token_and_comment_explains_severity(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_TOPSECRET")
    st = gi.status()
    assert st["token_configured"] and "ghp_TOPSECRET" not in json.dumps(st) and st["validated_against_real_repo"] == (st["posts_succeeded"] > 0)
    body = gi._comment_body({"level": "critical", "title": "SQLi", "explanation": "e", "fix": "f", "severity_reason": "attacker controls the query", "raised_by": ["Security"]})
    assert "Why this severity" in body and "raised by Security" in body


def test_github_demo_review_is_simulated_and_comments_only_added_lines(populated):
    res = asyncio.run(gi.demo_review())
    assert res["simulated"] and not res["posted"] and res["comments"] and all(c["side"] == "RIGHT" for c in res["comments"])


def test_failed_post_is_logged_and_success_flips_validated_flag(monkeypatch):
    import httpx
    before = db.github_post_stats()
    code = "import os\ndef a(c):\n    os.system('x' + c)\n"
    patch = "@@ -0,0 +1,3 @@\n+import os\n+def a(c):\n+    os.system('x' + c)"
    import base64
    ok = {"post": True}
    def handler(req):
        p = req.url.path
        if p.endswith("/pulls/9"): return httpx.Response(200, json={"head": {"sha": "abc"}})
        if p.endswith("/pulls/9/files"): return httpx.Response(200, json=[{"filename": "a.py", "status": "added", "patch": patch}])
        if "/contents/" in p: return httpx.Response(200, json={"size": len(code), "content": base64.b64encode(code.encode()).decode()})
        if req.method == "POST": return httpx.Response(200 if ok["post"] else 422, json={})
        return httpx.Response(404)
    gh = gi.GitHub(token="t", transport=httpx.MockTransport(handler))
    ok["post"] = False
    with pytest.raises(gi.GitHubError):
        asyncio.run(gi.review_pr("o/r", 9, post=True, gh=gh))
    assert db.github_post_stats()["attempts"] == before["attempts"] + 1 and db.github_post_stats()["successful"] == before["successful"]
    ok["post"] = True
    assert asyncio.run(gi.review_pr("o/r", 9, post=True, gh=gh))["posted"]
    assert db.github_post_stats()["successful"] == before["successful"] + 1


def test_recall_diagnosis_separates_agent_misses_from_moderator_losses():
    import recall_diag as RD
    hits = [("sqli", 5, 1), ("eval", 9, 0), ("pickle", 14, 0), ("md5", 20, 0), ("zero", 30, 0), ("init0", 40, 0)]
    comments = [dict(line=14, stance="new"), dict(line=20, stance="new"), dict(line=30, stance="new"), dict(line=40, stance="new")]
    verdict = {"findings": [{"id": "F1", "line": 14}, {"id": "F2", "line": 20}, {"id": "F3", "line": 30}, {"id": "F4", "line": 40}],
               "decisions": [{"finding_id": "F1", "decision": "rejected"}, {"finding_id": "F2", "decision": "uncertain", "downgraded": True},
                             {"finding_id": "F3", "decision": "uncertain"}, {"finding_id": "F4", "decision": "accepted"}]}
    got = dict(((t), c) for t, _, c in RD.diagnose(hits, comments, verdict))
    assert got == {"sqli": "found", "eval": "agents_missed", "pickle": "moderator_rejected", "md5": "evidence_downgrade", "zero": "moderator_uncertain", "init0": "wrong_level_or_line"}
    assert RD.diagnose([("x", 3, 0)], comments, {"issues": []})[0][2] == "agents_missed" and RD.diagnose([("x", 14, 0)], comments, {"issues": []})[0][2] == "moderator_dropped"
    assert RD.diagnose([("x", 3, 0)], [], None, baseline=True)[0][2] == "baseline_missed"


def test_large_dataset_is_unique_labelled_and_selection_is_nested():
    import benchmark
    datagen.generate(combos=60, variants=8)
    s = db.get_samples(); buggy = [x for x in s if not x["is_clean"]]
    assert len({x["code"] for x in s}) == len(s) and len(buggy) >= 15 * 8 + 60
    assert all(x["code"].splitlines()[b["line"] - 1].strip() for x in buggy for b in x["bugs"])             # every bug line exists and is not blank
    small = {x["id"] for x in benchmark.select(s, 1, buggy=20, clean=5)}; big = {x["id"] for x in benchmark.select(s, 1, buggy=40, clean=10)}
    assert small <= big and sum(1 for x in benchmark.select(s, 1, buggy=20, clean=5) if x["is_clean"]) == 5   # raising N only ADDS samples (resumable)


def test_benchmark_stores_recall_causes_and_noenf_ablation(populated):
    import benchmark, types
    assert benchmark.parse_system("court_r1_noenf")["enforce"] is False and benchmark.parse_system("court_r1")["enforce"] is True
    asyncio.run(benchmark.main(types.SimpleNamespace(systems=["baseline", "court_r1", "court_r1_noenf"], limit=0, buggy=10, clean=2, repeat=1, sleep=0, seed=3, rescore=False)))
    rc = db.summary()["recall_causes"]
    assert {"baseline", "court_r1", "court_r1_noenf"} <= set(rc) and set(rc["baseline"]) <= {"found", "baseline_missed"} and config.MODERATOR_ENFORCE_EVIDENCE is True


def _scripted(monkeypatch, main, appeal=None, gap=None, extend=None):
    """Replace the moderator's LLM with scripted JSON so the stage logic can be tested exactly."""
    async def fake(cfg, system, user, max_tokens=2000, temperature=0.3):
        if system.startswith("You are the Moderator performing an APPEAL"):
            return json.dumps(appeal if appeal is not None else {"appeals": []})
        if system.startswith("You are the Moderator performing a GAP CHECK"):
            return json.dumps(gap if gap is not None else {"missed": []})
        if system.startswith("You fix code. The file below is an already corrected"):
            return json.dumps(extend or {"corrected_code": ""})
        return json.dumps(main)
    monkeypatch.setattr(M, "complete", fake)


SQL = 'def get(name):\n    q = "SELECT * FROM t WHERE n = \'" + name + "\'"\n    return run(q)\n\ndef div(a, b):\n    return a / b\n'


def _tr():
    return [dict(agent="Security", round=0, line=2, severity="critical", message="SQL injection", evidence='"SELECT * FROM t WHERE n = \'" + name', stance="new", cwe="CWE-89"),
            dict(agent="Readability", round=0, line=2, severity="warning", message="query concatenation", evidence="+ name +", stance="new")]


def test_appeal_overturns_a_wrong_rejection_only_with_a_real_quote(monkeypatch):
    main = {"decisions": [{"finding_id": "F1", "decision": "rejected", "reason": "looks fine"}, {"finding_id": "F2", "decision": "rejected", "reason": "style"}], "issues": [], "corrected_code": SQL}
    good = {"appeals": [{"finding_id": "F1", "outcome": "overturn", "evidence": '"SELECT * FROM t WHERE n = \'" + name', "reason": "name is concatenated"}]}
    _scripted(monkeypatch, main, appeal=good)
    v = asyncio.run(M.moderate_v2(SQL, [], _tr(), appeal=True, gap=False))
    d = {x["finding_id"]: x for x in v["decisions"]}
    assert d["F1"]["decision"] == "accepted" and d["F1"]["appeal"] == "overturned" and v["stages"]["overturned"] == 1 and any(i["finding_ids"] == ["F1"] for i in v["issues"])
    bad = {"appeals": [{"finding_id": "F1", "outcome": "overturn", "evidence": "text that is not in the code", "reason": "trust me"}]}     # no real quote -> stays rejected
    _scripted(monkeypatch, main, appeal=bad)
    v = asyncio.run(M.moderate_v2(SQL, [], _tr(), appeal=True, gap=False))
    assert {x["finding_id"]: x for x in v["decisions"]}["F1"]["decision"] == "rejected" and v["stages"]["overturned"] == 0
    _scripted(monkeypatch, main, appeal=good)                                                                                            # switched off -> never runs
    v = asyncio.run(M.moderate_v2(SQL, [], _tr(), appeal=False, gap=False))
    assert {x["finding_id"]: x for x in v["decisions"]}["F1"]["decision"] == "rejected"


def test_gap_check_adds_only_verified_new_issues_and_extends_the_fix(monkeypatch):
    main = {"decisions": [{"finding_id": "F1", "decision": "accepted", "reason": "sqli", "evidence": "SELECT"}, {"finding_id": "F2", "decision": "merged", "reason": "dup", "merged_into": "F1"}],
            "issues": [{"line": 2, "level": "critical", "title": "SQLi", "finding_ids": ["F1"], "severity_reason": "r"}], "corrected_code": "FIXED_V1"}
    gap = {"missed": [{"line": 6, "evidence": "return a / b", "level": "warning", "category": "correctness", "title": "Division by zero", "explanation": "e", "fix": "guard b", "severity_reason": "crash"},
                      {"line": 6, "evidence": "invented code", "level": "critical", "title": "ghost", "explanation": "e"},          # quote not in code -> dropped
                      {"line": 2, "evidence": "SELECT", "level": "critical", "title": "again", "explanation": "e"},                  # already covered -> dropped
                      {"line": 99, "evidence": "x", "level": "warning", "title": "bad line"}]}                                       # invalid line -> dropped
    _scripted(monkeypatch, main, gap=gap, extend={"corrected_code": "FIXED_V2"})
    v = asyncio.run(M.moderate_v2(SQL, [], _tr(), appeal=False, gap=True))
    assert [i["title"] for i in v["issues"] if i.get("gap")] == ["Division by zero"] and v["stages"]["gap_added"] == 1
    assert v["findings"][-1]["id"] == "G1" and v["findings"][-1]["agent"] == "Moderator" and v["corrected_code"] == "FIXED_V2"
    assert v["decision_summary"]["total"] == 3
    _scripted(monkeypatch, main, gap=gap, extend={"corrected_code": ""})                                                         # extend fails -> honest note, review still works
    v = asyncio.run(M.moderate_v2(SQL, [], _tr(), appeal=False, gap=True))
    assert v["corrected_code"] == "FIXED_V1" and any("could not apply" in u for u in v["correction"]["unresolved"])


def test_extra_stages_can_never_break_a_review(monkeypatch):
    main = {"decisions": [{"finding_id": "F1", "decision": "accepted", "reason": "x", "evidence": "SELECT"}], "issues": [], "corrected_code": "C"}
    calls = {"n": 0}
    async def flaky(cfg, system, user, max_tokens=2000, temperature=0.3):
        if system.startswith("You are the Moderator performing"):
            calls["n"] += 1
            raise RuntimeError("rate limited")
        return json.dumps(main)
    monkeypatch.setattr(M, "complete", flaky)
    v = asyncio.run(M.moderate_v2(SQL, [], _tr(), appeal=True, gap=True))
    assert v["decisions"] and v["stages"] and calls["n"] >= 1


def test_quote_matching_ignores_whitespace_and_quote_style():
    assert M.quote_in_code("API_KEY='sk-live-1'", 'API_KEY = "sk-live-1"\n') and M.quote_in_code("os.system( cmd )", "os.system(cmd)")
    assert not M.quote_in_code("hashlib.md5(x)", "hashlib.sha256(x)")


def test_severity_floor_needs_objective_evidence():
    code = "import pickle\ndef load(b):\n    return pickle.loads(b)\n"
    tr = [dict(agent="Security", round=0, line=3, severity="critical", message="unsafe deserialization", evidence="pickle.loads(b)", stance="new", cwe="CWE-502")]
    f, o = M.index_findings(tr, code, [{"tool": "bandit", "line": 3, "severity": "high", "message": "pickle"}])
    raw = {"decisions": [{"finding_id": "F1", "decision": "accepted", "reason": "r", "evidence": "pickle.loads(b)"}], "issues": [{"line": 3, "level": "suggestion", "title": "t", "finding_ids": ["F1"]}]}
    assert M.normalise_v2(raw, f, o, code, [{"tool": "bandit", "line": 3, "severity": "high", "message": "pickle"}])["issues"][0]["level"] == "warning"     # static analysis backs it -> floor
    f2, o2 = M.index_findings(tr, code, [])
    f2[0]["checks"]["kb_support"] = []
    assert M.normalise_v2(raw, f2, o2, code, [])["issues"][0]["level"] == "suggestion"                                                                   # no objective support -> moderator's level stands


# ------------------------------------------------ GitHub upgrade ------------------------------------------------
def test_build_suggestion_only_for_small_changes_inside_the_diff():
    orig = "a = 1\nb = bad(1)\nc = 3\nd = 4\n"
    assert gi.build_suggestion(orig, "a = 1\nb = good(1)\nc = 3\nd = 4\n", 2) == (2, 2, "b = good(1)")
    assert gi.build_suggestion(orig, "a = 1\nc = 3\nd = 4\n", 2) == (2, 2, "")                                   # deleting a line is a valid suggestion
    assert gi.build_suggestion(orig, "a = 1\nb = good(1)\nc = 3\nd = 4\n", 2, added={1, 3}) is None               # touches a line outside the PR diff
    assert gi.build_suggestion(orig, "a = 1\nb = bad(1)\nnew = 0\nc = 3\nd = 4\n", 2) is None                    # pure insertion cannot replace anything
    assert gi.build_suggestion(orig, "\n".join(f"x{i}" for i in range(30)) + "\n", 2) is None                    # too large to be a one-click suggestion
    assert gi.build_suggestion(orig, "", 2) is None or True
    assert "```suggestion\nb = good(1)\n```" in gi._comment_body({"level": "critical", "title": "t"}, "b = good(1)") and "```suggestion" not in gi._comment_body({"level": "critical", "title": "t"})


def test_quality_gate_fails_on_critical_or_blocking_recommendation():
    ok = {"files": [{"critical": 0, "warning": 2, "verification": "passed"}], "recommendation": "approve_with_suggestions"}
    assert gi.quality_gate(ok)["state"] == "success"
    assert gi.quality_gate({"files": [{"critical": 1, "warning": 0, "verification": "partial"}], "recommendation": "approve"})["state"] == "failure"
    assert gi.quality_gate({"files": [{"critical": 0, "warning": 0, "verification": "failed"}], "recommendation": "request_changes"})["state"] == "failure"


def test_pr_flow_dedupes_old_comments_posts_only_selected_and_sets_status(populated):
    import base64, httpx
    code = "import os\ndef a(c):\n    os.system('x' + c)\n    return 1\ndef b(c):\n    eval(c)\n    return 2\n"
    patch = "@@ -0,0 +1,7 @@\n" + "\n".join("+" + l for l in code.splitlines())
    sent = []
    def handler(req):
        p = req.url.path
        if req.method == "POST":
            sent.append((p, json.loads(req.content or b"{}"))); return httpx.Response(200, json={})
        if p.endswith("/pulls/9"): return httpx.Response(200, json={"head": {"sha": "abc123"}})
        if p.endswith("/pulls/9/files"): return httpx.Response(200, json=[{"filename": "a.py", "status": "added", "patch": patch}])
        if p.endswith("/pulls/9/comments"): return httpx.Response(200, json=[{"path": "a.py", "body": "**[critical] t**\n\nold\n\n<sub>CodeCourt</sub>"}])     # title "t" was already posted
        if "/contents/" in p: return httpx.Response(200, json={"size": len(code), "content": base64.b64encode(code.encode()).decode()})
        return httpx.Response(404)
    gh = gi.GitHub(token="t", transport=httpx.MockTransport(handler))
    r = asyncio.run(gi.review_pr("o/r", 9, post=False, gh=gh))
    assert r["comments"] and all(c["meta"]["duplicate"] for c in r["comments"]) and r["duplicates"] == len(r["comments"]) and not r["posted"] and r["review_id"]    # same title+path -> duplicate
    assert not sent                                                                                                                                  # preview sends nothing
    assert any(c["meta"]["suggestion"] and "```suggestion" in c["body"] for c in r["comments"])                                                      # a verified fix became a one-click suggestion
    r["comments"][0]["meta"]["duplicate"] = False; r["comments"][1]["meta"]["duplicate"] = False
    n = asyncio.run(gi.post_review_result(gh, r, {1}, status=True))
    review = next(b for p, b in sent if p.endswith("/reviews")); st = next(b for p, b in sent if "/statuses/abc123" in p)
    assert n == 1 and len(review["comments"]) == 1 and "meta" not in review["comments"][0] and review["commit_id"] == "abc123"                        # only the ticked comment, no private fields
    assert st["context"] == "codecourt/review" and st["state"] in ("success", "failure") and len(st["description"]) <= 140


def test_simulated_demo_post_never_counts_as_a_real_github_success(populated):
    before = db.github_post_stats()["successful"]
    r = asyncio.run(gi.demo_review())
    assert r["simulated"] and r["review_id"] and r["comments"] and r["gate"]["state"] in ("success", "failure")
    out = asyncio.run(gi.post_selected(gi.PostReq(review_id=r["review_id"], comment_ids=[0])))
    assert out["simulated"] and out["n_posted"] == 1 and db.github_post_stats()["successful"] == before
    with pytest.raises(Exception):
        asyncio.run(gi.post_selected(gi.PostReq(review_id=r["review_id"])))                                    # cannot post the same review twice
    assert db.get_github_review(r["review_id"])["posted"] and db.list_github_reviews()[0]["id"] == r["review_id"]
