import asyncio, types
import pytest
import benchmark, datagen, db, features as F, rag, languages, verify, sft_data, train_verifier


def test_score_issues_matches_within_tolerance_and_scores_severity():
    bugs = [{"line": 10, "bug_type": "sqli", "severity": "critical"}, {"line": 30, "bug_type": "x", "severity": "warning"}]
    tp, fp, fn, hits, so, sn = F.score_issues([{"line": 11, "level": "critical"}, {"line": 99, "level": "warning"}, {"line": 5, "level": "suggestion"}], bugs)
    assert (tp, fp, fn, so, sn) == (1, 1, 1, 1, 1) and hits == [("sqli", 10, 1), ("x", 30, 0)]


def test_datagen_lines_and_fix_codes():
    datagen.generate(10)
    s = {x["id"]: x for x in db.get_samples()}
    b = s["cmdi-v0-bug"]
    assert "os.system" in b["code"].splitlines()[b["bugs"][0]["line"] - 1] and b["bugs"][0]["severity"] == "critical"
    assert s["cmdi-v0-fix"]["bugs"] == [] and b["fix_code"] == s["cmdi-v0-fix"]["code"]


def test_parse_system():
    o = benchmark.parse_system("court_r1_norag_ft")
    assert (o["kind"], o["rounds"], o["rag"], o["ft"], o["verify"], o["mod"], o["enforce"], o["appeal"], o["gap"]) == ("court", 1, False, True, True, "v2", True, True, True)
    assert benchmark.parse_system("court_r1_basic")["appeal"] is False and benchmark.parse_system("court_r1_basic")["gap"] is False
    assert benchmark.parse_system("court_r1_nogap")["gap"] is False and benchmark.parse_system("court_r1_nogap")["appeal"] is True
    assert benchmark.parse_system("court_r1_modv1")["mod"] == "v1"
    with pytest.raises(ValueError):
        benchmark.parse_system("court_r9")


def test_regenerating_dataset_does_not_orphan_results(populated):      # the bug seen in the screenshot
    before = len(db.summary()["recall_by_type"])
    assert before > 0
    datagen.generate(55)
    assert len(db.summary()["recall_by_type"]) >= before


def test_benchmark_is_resumable_and_stats_present(populated):
    ns = types.SimpleNamespace(systems=["baseline", "court_r1"], limit=150, repeat=1, sleep=0, seed=1, rescore=False)
    asyncio.run(benchmark.main(ns))
    n = db.rows("SELECT COUNT(*) n FROM runs")[0]["n"]
    asyncio.run(benchmark.main(ns))
    assert db.rows("SELECT COUNT(*) n FROM runs")[0]["n"] == n
    s = db.summary()
    assert all(x["ci"] for x in s["systems"]) and any(p["a"] == "baseline" and p["b"] == "court_r1" and p["n"] >= 5 for p in s["paired"])
    assert any(x["verify"] for x in s["systems"] if x["system"] == "court_r1")


def test_rag_retrieves_relevant_and_nothing_for_unrelated():
    assert rag.retrieve('os.system("ping " + host)', "Security", "python")[0]["id"] == "CWE-78"
    assert rag.retrieve("pickle.loads(blob)", "Security", "python")[0]["id"] == "CWE-502"
    assert rag.retrieve("print('hello world')", "Security", "python") == []


def test_languages_syntax():
    assert languages.syntax("x = 1\n", "python")[0] is True and languages.syntax("def f(:\n", "python")[0] is False
    assert languages.detect("a/b/Main.java") == "java" and languages.detect("x.unknown") is None
    import shutil
    if shutil.which("node"):
        assert languages.syntax("let a = ;", "javascript")[0] is False and languages.syntax("let a = 1;", "javascript")[0] is True
    assert languages.syntax("anything", "cobol")[0] is None                       # unsupported -> no checker, never faked


def test_verification_statuses_and_sandbox_flags():
    bad, good = "def avg(n):\n    return sum(n)/len(n)\n", "def avg(n):\n    if not n:\n        return 0\n    return sum(n)/len(n)\n"
    t = "assert avg([]) == 0\nassert avg([2, 4]) == 3"
    assert verify.verify(bad, good, "python", t)["status"] == "passed"
    assert verify.verify(bad, bad, "python", t)["status"] == "failed"           # tests catch an unfixed bug
    assert verify.verify(bad, "def f(:\n", "python", t)["status"] == "failed"
    assert verify.verify(bad, "", "python", t)["status"] == "not_tested"
    cmd = " ".join(verify.docker_command("n"))
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "--user 65534:65534", "--pids-limit", "--memory", "no-new-privileges"):
        assert flag in cmd


def test_repair_loop_fixes_a_failing_verification():
    bad, broken = "def avg(n):\n    return sum(n)/len(n)\n", "def avg(n):\n    return 1/0\n"
    t = "assert avg([2, 4]) == 3"
    async def repair(fx, report): return "def avg(n):\n    return sum(n)/len(n)\n"
    fixed, rep = asyncio.run(verify.verify_with_repair(bad, broken, "python", t, [], repair, 1))
    assert rep["status"] == "passed" and rep["attempts"] == 1


def test_sft_export_is_leakage_free(populated, tmp_path):
    m = sft_data.export(str(tmp_path))
    assert m["leakage_free"] and m["counts"]["train"] > 0 and m["counts"]["test"] > 0
    assert all(not v for v in m["family_overlap_between_splits"].values())
    assert sft_data.split_of("sqli+eval", {"sqli": "train", "eval": "test"}) is None      # mixed samples are dropped


def test_verifier_training_and_live_confidence(populated):
    logs = []
    rep = train_verifier.main(log=logs.append)
    assert rep and rep["learning_curve"] and any("Learning curve" in l for l in logs) and 0 <= rep["cv"][rep["name"]]["roc_auc"] <= 1
    import config, orchestrator, verifier
    verifier.reload(); config.VERIFIER_MODE = "annotate"
    code = next(x for x in db.get_samples() if x["id"] == "sqli-v0-bug")["code"]
    async def live():
        return [e async for e in orchestrator.run_review(code, "python", 1)]
    ev = asyncio.run(live())
    kinds = [e["type"] for e in ev]
    assert "verdict" in kinds and "verification" in kinds
    assert all(c["comment"]["line"] != 9999 for c in ev if c["type"] == "comment")         # hallucinated lines are dropped
