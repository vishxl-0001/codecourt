import base64, hashlib, hmac, json, asyncio
import httpx, pytest
from fastapi.testclient import TestClient
import main, security, github_integration as gi, deps

c = TestClient(main.app)


def sign(secret, body): return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_signature_verification():
    b = b'{"a":1}'
    assert gi.verify_signature("s", b, sign("s", b)) and not gi.verify_signature("s", b, sign("x", b))
    assert not gi.verify_signature("", b, sign("s", b)) and not gi.verify_signature("s", b, None) and not gi.verify_signature("s", b, "md5=abc")


def test_api_key_auth(monkeypatch):
    monkeypatch.setenv("CODECOURT_API_KEYS", "k1,k2")
    assert c.get("/api/tools").status_code == 401
    assert c.get("/api/tools", headers={"X-API-Key": "wrong"}).status_code == 401
    assert c.get("/api/tools", headers={"X-API-Key": "k2"}).status_code == 200
    assert c.get("/health").status_code == 200                                    # health stays open for orchestrators


def test_rate_limit(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MIN", "2"); security._hits.clear()
    codes = [c.get("/api/tools").status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_webhook_rules(monkeypatch):
    body = json.dumps({"action": "opened", "repository": {"full_name": "o/r"}, "pull_request": {"number": 1, "head": {"sha": "abc"}}}).encode()
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    assert c.post("/api/github/webhook", content=body).status_code == 503
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "topsecret")
    assert c.post("/api/github/webhook", content=body, headers={"X-Hub-Signature-256": "sha256=bad", "X-GitHub-Event": "pull_request"}).status_code == 401
    h = {"X-Hub-Signature-256": sign("topsecret", body), "X-GitHub-Event": "pull_request"}
    assert "disabled" in c.post("/api/github/webhook", content=body, headers=h).json()["ignored"]      # auto review is opt-in
    assert c.post("/api/github/webhook", content=b"{}", headers={"X-Hub-Signature-256": sign("topsecret", b"{}"), "X-GitHub-Event": "ping"}).json() == {"pong": True}


def test_parse_added_lines():
    patch = "@@ -1,3 +1,5 @@\n import os\n def a(c):\n     os.system('x' + c)\n+def b(c):\n+    os.system('y' + c)\n@@ -20,2 +22,3 @@\n x\n-y\n+z\n w"
    assert gi.parse_added_lines(patch) == {4, 5, 23}


def test_pr_review_only_comments_on_changed_lines_never_merges_and_hides_token(monkeypatch):
    code = "import os\ndef a(c):\n    os.system('x' + c)\ndef b(c):\n    os.system('y' + c)\n"
    patch = "@@ -1,3 +1,5 @@\n import os\n def a(c):\n     os.system('x' + c)\n+def b(c):\n+    os.system('y' + c)"
    posted = []
    def handler(req):
        p = req.url.path
        assert req.headers["authorization"] == "Bearer ghp_SECRET"
        if p.endswith("/pulls/7"): return httpx.Response(200, json={"head": {"sha": "abc123"}})
        if p.endswith("/pulls/7/files"): return httpx.Response(200, json=[{"filename": "app.py", "status": "modified", "patch": patch}, {"filename": "README.md", "status": "modified"}])
        if "/contents/" in p: return httpx.Response(200, json={"size": len(code), "content": base64.b64encode(code.encode()).decode()})
        if req.method == "POST" and p.endswith("/reviews"): posted.append(json.loads(req.content)); return httpx.Response(200, json={"id": 1})
        return httpx.Response(404)
    gh = gi.GitHub(token="ghp_SECRET", transport=httpx.MockTransport(handler))
    res = asyncio.run(gi.review_pr("o/r", 7, post=True, gh=gh))
    assert res["posted"] and posted[0]["event"] == "COMMENT" and posted[0]["commit_id"] == "abc123"
    assert all(cm["line"] in (4, 5) and cm["side"] == "RIGHT" for cm in posted[0]["comments"])           # unchanged line 3 is never commented
    assert [f["file"] for f in res["files"]] == ["app.py"] and "ghp_SECRET" not in json.dumps(res)
    assert gi.choose_event("block") == "COMMENT" and gi.choose_event("approve") == "COMMENT"              # no auto-approve / auto-block by default


def test_github_endpoints_validate_input(monkeypatch):
    assert c.post("/api/github/review-pr", json={"repo": "not a repo", "number": 1}).status_code == 422
    monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "o/allowed")
    assert c.post("/api/github/review-pr", json={"repo": "o/other", "number": 1}).status_code == 403
    monkeypatch.delenv("GITHUB_TOKEN", raising=False); monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "o/r")
    assert c.post("/api/github/review-pr", json={"repo": "o/r", "number": 1}).status_code == 502


def test_dependency_check_with_mock_osv():
    assert deps.parse_requirements("django==3.0\nflask>=2  # unpinned\n# c\nrequests==2.31.0") == [("django", "3.0"), ("requests", "2.31.0")]
    assert deps.parse_package_json('{"dependencies":{"lodash":"4.17.20","x":"^1.2.3","y":"*"}}') == [("lodash", "4.17.20"), ("x", "1.2.3")]
    h = lambda r: httpx.Response(200, json={"vulns": [{"id": "GHSA-1", "summary": "bad"}] if json.loads(r.content)["package"]["name"] == "django" else []})
    out = asyncio.run(deps.check([("django", "3.0"), ("requests", "2.31.0")], "PyPI", transport=httpx.MockTransport(h)))
    assert out[0]["vulns"][0]["id"] == "GHSA-1" and out[1]["vulns"] == []
