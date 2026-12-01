import json, time
from fastapi.testclient import TestClient
import main, db

c = TestClient(main.app)


def events(resp): return [json.loads(l[6:]) for l in resp.text.splitlines() if l.startswith("data: ")]


def test_health_config_and_pages():
    assert c.get("/health").json()["status"] == "ok"
    assert c.get("/config").json()["features"]["rag"] in (True, False)
    for p in ("/", "/lab", "/benchmark"): assert c.get(p).status_code == 200


def test_review_validation():
    assert c.post("/review", json={"code": "x=1", "language": "cobol"}).status_code == 422
    assert c.post("/review", json={"code": ""}).status_code == 422
    assert c.post("/review", json={"code": "x" * 200_001}).status_code == 422
    assert c.post("/review", json={"code": "x=1", "rounds": 5}).status_code == 422


def test_review_stream_history_and_privacy():
    code = 'import os\n\ndef run(cmd):\n    os.system("ping " + cmd)\n'
    ev = events(c.post("/review", json={"code": code, "language": "python", "rounds": 1}))
    kinds = [e["type"] for e in ev]
    assert kinds[0] == "static" and "verdict" in kinds and "verification" in kinds and kinds[-1] == "done"
    h = c.get("/api/history").json()
    assert h and h[0]["source"] == "web" and "code" not in h[0]                      # code is not stored by default
    assert db.rows("SELECT code FROM reviews ORDER BY id DESC LIMIT 1")[0]["code"] is None
    assert c.post("/api/history/purge", json={"days": 0}).json()["deleted"] >= 1


def test_lab_flow_background_jobs_and_status(populated):
    with TestClient(main.app) as cc:
        assert cc.post("/api/lab/generate", json={"combos": 5}).json()["written"] > 0
        assert cc.post("/api/lab/benchmark/start", json={"systems": ["baseline"], "limit": 8, "sleep": 0}).json()["started"]
        for _ in range(100):
            st = cc.get("/api/lab/status").json()
            if not st["bench"]["running"]: break
            time.sleep(0.2)
        assert not st["bench"]["running"] and st["bench"]["done"] == st["bench"]["total"] > 0
        assert cc.post("/api/lab/benchmark/start", json={"systems": ["nope"]}).status_code == 422
        assert cc.post("/api/lab/train/start").json()["started"]
        for _ in range(150):
            st = cc.get("/api/lab/status").json()
            if not st["train"]["running"]: break
            time.sleep(0.2)
        assert not st["train"]["running"] and not st["train"]["error"] and st["model"] and st["model"]["learning_curve"]
        assert st["sft"]["adapter"] == "not trained"                                  # honest: nothing was fine-tuned here
        assert cc.post("/api/lab/clear-runs", json={}).status_code == 400


def test_results_page_endpoints_exist(populated):          # the Results page reads these; they were missing once
    s = c.get("/api/benchmark/summary").json()
    assert s["systems"] and s["dataset"]["samples"] > 0 and s["reviewed_samples"] > 0 and "paired" in s
    assert len(c.get("/api/benchmark/runs?limit=5").json()) == 5


def test_phase2_endpoints_platform_rag_github_and_review_with_tests(populated):
    p = c.get("/api/platform").json()
    assert p["moderator"]["version"] == "v2" and p["sandbox"]["mode"] and "entries" in p["rag"] and "token" not in json.dumps(p["github"]).replace("token_configured", "")
    assert c.get("/api/rag/search", params={"q": 'os.system("ping " + host)', "role": "Security"}).json()["hits"][0]["id"] == "CWE-78"
    assert "validated_against_real_repo" in c.get("/api/github/status").json()
    demo = c.post("/api/github/demo").json()
    assert demo["simulated"] and demo["posted"] is False
    code = "def average(nums):\n    total = sum(nums)\n    return total / len(nums)\n"
    ev = events(c.post("/review", json={"code": code, "language": "python", "rounds": 1, "tests": "assert average([2, 4]) == 3"}))
    kinds = [e["type"] for e in ev]
    assert "final_report" in kinds and next(e for e in ev if e["type"] == "verdict")["verdict"]["version"] == "v2"
    assert c.post("/review", json={"code": "x=1", "tests": "t" * 50_001}).status_code == 422             # tests are size-limited too


def test_lab_selfcheck_and_moderator_eval_endpoints(populated):
    with TestClient(main.app) as cc:
        r = cc.post("/api/lab/correction-selfcheck").json()
        assert r["fix_fail"] == 0 and "weak_tests" in r
        assert cc.post("/api/lab/moderator-eval/start", json={"sleep": 0}).json()["started"]
        for _ in range(150):
            st = cc.get("/api/lab/status").json()
            if not st["modeval"]["running"]: break
            time.sleep(0.2)
        assert not st["modeval"]["running"] and not st["modeval"]["error"] and st["modeval"]["done"] == st["modeval"]["total"] > 0
        assert cc.get("/api/benchmark/summary").json()["moderator_eval"]["n_cases"] == 11
