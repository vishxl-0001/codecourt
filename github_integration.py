"""GitHub integration: review pull requests, commits and selected files. NEVER merges anything.

Auth:  GITHUB_TOKEN (fine-grained personal access token or a GitHub App installation token). Least privilege needed:
       Contents: read, Pull requests: read & write, Metadata: read. OAuth login / GitHub App JWT exchange are on the roadmap (README).
Webhook: POST /api/github/webhook, verified with GITHUB_WEBHOOK_SECRET (HMAC-SHA256). Automatic reviews only if GITHUB_AUTO_REVIEW=1.
Optional: GITHUB_ALLOWED_REPOS=owner/a,owner/b  GITHUB_REVIEW_EVENT=COMMENT|REQUEST_CHANGES  GITHUB_ALLOW_APPROVE=1
Tokens are never returned by any endpoint and never logged."""
import asyncio
import base64
import difflib
import hashlib
import hmac
import logging
import os
import re
import time
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

import config
import db
import languages
from features import as_int
from orchestrator import run_review
from security import PROTECTED, rate_limit

log = logging.getLogger("codecourt.github")
router = APIRouter(prefix="/api/github", dependencies=PROTECTED)
webhook_router = APIRouter(prefix="/api/github", dependencies=[Depends(rate_limit)])
MAX_FILES, MAX_FILE_BYTES, MAX_INLINE = 15, 300_000, 30
REPO_RE = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")
_seen = {}                                                     # (repo, number, sha) -> time, to ignore duplicate webhook deliveries
RANK = {"approve": 0, "approve_with_suggestions": 1, "request_changes": 2, "block": 3}


class GitHubError(Exception):
    pass


def verify_signature(secret, body, header):
    """Constant-time check of the X-Hub-Signature-256 header."""
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


def parse_added_lines(patch):
    """Line numbers (in the NEW file) of lines added by a unified-diff patch; these are the only lines inline comments may target."""
    added, cur = set(), None
    for ln in (patch or "").splitlines():
        if ln.startswith("@@"):
            m = re.search(r"\+(\d+)", ln)
            cur = int(m.group(1)) if m else None
        elif cur is None or ln.startswith("\\"):
            continue
        elif ln.startswith("+") and not ln.startswith("+++"):
            added.add(cur); cur += 1
        elif ln.startswith("-") and not ln.startswith("---"):
            continue
        else:
            cur += 1
    return added


class GitHub:
    def __init__(self, token=None, transport=None):
        self.token = token if token is not None else os.getenv("GITHUB_TOKEN", "")
        self.base = os.getenv("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        self.transport = transport

    async def _req(self, method, path, **kw):
        if not self.token:
            raise GitHubError("GITHUB_TOKEN is not configured on the server")
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        async with httpx.AsyncClient(base_url=self.base, timeout=30, transport=self.transport, headers=headers) as c:
            r = await c.request(method, path, **kw)
        if r.status_code >= 400:
            raise GitHubError(f"GitHub API returned {r.status_code} for {method} {path.split('?')[0]}")   # never echo headers or the token
        return r.json()

    async def repos(self):
        return [{"full_name": r["full_name"], "default_branch": r.get("default_branch"), "private": r.get("private")}
                for r in await self._req("GET", "/user/repos", params={"per_page": 100, "sort": "updated"})]

    async def tree(self, repo, branch):
        t = await self._req("GET", f"/repos/{repo}/git/trees/{quote(branch, safe='')}", params={"recursive": 1})
        return [{"path": x["path"], "size": x.get("size", 0), "language": languages.detect(x["path"])} for x in t.get("tree", [])
                if x["type"] == "blob" and languages.detect(x["path"])]

    async def file_content(self, repo, path, ref):
        j = await self._req("GET", f"/repos/{repo}/contents/{quote(path)}", params={"ref": ref})
        if j.get("size", 0) > MAX_FILE_BYTES:
            raise GitHubError("file too large")
        return base64.b64decode(j.get("content", "")).decode("utf-8", errors="replace")

    async def pr(self, repo, number):
        return await self._req("GET", f"/repos/{repo}/pulls/{number}")

    async def pr_files(self, repo, number):
        out = []
        for page in (1, 2, 3):
            chunk = await self._req("GET", f"/repos/{repo}/pulls/{number}/files", params={"per_page": 100, "page": page})
            out += chunk
            if len(chunk) < 100:
                break
        return out

    async def commit_files(self, repo, sha):
        return (await self._req("GET", f"/repos/{repo}/commits/{quote(sha, safe='')}")).get("files", [])

    async def pulls(self, repo):
        return [{"number": p["number"], "title": p["title"], "author": (p.get("user") or {}).get("login"), "head_sha": p["head"]["sha"], "draft": p.get("draft", False),
                 "updated": p.get("updated_at"), "branch": p["head"].get("ref")} for p in await self._req("GET", f"/repos/{repo}/pulls", params={"state": "open", "per_page": 30})]

    async def existing_comments(self, repo, number):
        """(path, title) of CodeCourt comments already on the PR, so a re-review after a new commit does not repeat itself."""
        out = set()
        for c in await self._req("GET", f"/repos/{repo}/pulls/{number}/comments", params={"per_page": 100}):
            m = re.search(r"\*\*\[\w+\] (.+?)\*\*", c.get("body") or "")
            if m and "CodeCourt" in (c.get("body") or ""):
                out.add((c.get("path"), m.group(1)))
        return out

    async def post_status(self, repo, sha, state, description):
        """Commit status = the quality gate shown next to the PR checks (needs the Commit statuses: write permission)."""
        return await self._req("POST", f"/repos/{repo}/statuses/{sha}", json={"state": state, "description": description[:140], "context": "codecourt/review"})

    async def post_review(self, repo, number, commit_sha, body, comments, event):
        return await self._req("POST", f"/repos/{repo}/pulls/{number}/reviews",
                               json={"commit_id": commit_sha, "body": body, "event": event, "comments": comments})


async def _review_code(code, lang):
    verdict, verification, t0 = None, None, time.time()
    async for ev in run_review(code, lang, config.DEBATE_ROUNDS):
        if ev["type"] == "verdict": verdict = ev["verdict"]
        elif ev["type"] == "fix_update" and verdict: verdict["corrected_code"] = ev["corrected_code"]
        elif ev["type"] == "verification": verification = ev["result"]
    return verdict, verification, time.time() - t0


def build_suggestion(original, fixed, line, added=None, max_span=8):
    """Turn the moderator's corrected file into a GitHub one-click suggestion for the lines around `line`.
    Returns (start_line, end_line, replacement) or None when the change is too big, outside the PR diff, or only an insertion."""
    a, b = original.splitlines(), (fixed or "").splitlines()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("equal", "insert") or not (i1 + 1 <= line <= i2):
            continue
        if i2 - i1 > max_span or j2 - j1 > max_span:
            return None
        if added is not None and not all(n in added for n in range(i1 + 1, i2 + 1)):
            return None
        return i1 + 1, i2, "\n".join(b[j1:j2])
    return None


def _comment_body(i, suggestion=None):
    conf = f" · confidence {i['confidence']}%" if i.get("confidence") is not None else ""
    why = f"\n\n*Why this severity:* {i['severity_reason']}" if i.get("severity_reason") and not i["severity_reason"].startswith("(") else ""
    by = f" · raised by {', '.join(i['raised_by'])}" if i.get("raised_by") else ""
    sug = f"\n\n```suggestion\n{suggestion}\n```\n" if suggestion is not None else "\n\n"
    return f"**[{i.get('level', 'warning')}] {i.get('title', 'Issue')}**\n\n{i.get('explanation', '')}{why}\n\n*Suggested fix:* {i.get('fix', '')}{sug}<sub>CodeCourt{by}{conf}</sub>"


def choose_event(recommendation):
    """Never merges. COMMENT by default; REQUEST_CHANGES / APPROVE only when explicitly enabled by the operator."""
    if recommendation in ("block", "request_changes") and os.getenv("GITHUB_REVIEW_EVENT", "COMMENT") == "REQUEST_CHANGES":
        return "REQUEST_CHANGES"
    if recommendation == "approve" and os.getenv("GITHUB_ALLOW_APPROVE") == "1":
        return "APPROVE"
    return "COMMENT"


def _api_comment(c):
    """Only the fields GitHub accepts; our own 'meta' never leaves the server."""
    return {k: c[k] for k in ("path", "line", "side", "body", "start_line", "start_side") if k in c}


def quality_gate(result):
    crit, warn = sum(f.get("critical", 0) for f in result["files"]), sum(f.get("warning", 0) for f in result["files"])
    bad = crit > 0 or result["recommendation"] in ("block", "request_changes")
    ver = [f.get("verification") for f in result["files"]]
    desc = f"{crit} critical, {warn} warning issue(s); fixes: " + ("verified" if ver and all(v == "passed" for v in ver) else "failed verification" if "failed" in ver else "partly verified")
    return {"state": "failure" if bad else "success", "description": desc, "critical": crit, "warning": warn}


async def review_changed_files(gh, repo, ref, files, source, existing=None):
    comments, per_file, notes, worst, outside, dup = [], [], [], "approve", 0, 0
    existing = existing or set()
    todo = [f for f in files if f.get("status") != "removed" and languages.detect(f["filename"])]
    if len(todo) > MAX_FILES:
        notes.append(f"Only the first {MAX_FILES} of {len(todo)} reviewable files were analysed.")
    for f in todo[:MAX_FILES]:
        lang = languages.detect(f["filename"])
        try:
            code = await gh.file_content(repo, f["filename"], ref)
        except GitHubError as e:
            notes.append(f"{f['filename']}: skipped ({e})"); continue
        verdict, verification, secs = await _review_code(code, lang)
        if not verdict:
            notes.append(f"{f['filename']}: review failed"); continue
        added = parse_added_lines(f["patch"]) if f.get("patch") else None        # None = no diff available: every line is in scope
        vstatus, fixed = (verification or {}).get("status"), verdict.get("corrected_code", "")
        uncertain = n_sug = 0
        for i in verdict.get("issues", []):
            ln = as_int(i.get("line"))
            if i.get("uncertain"):                                   # the moderator could not confirm it: do not post it as a review comment
                uncertain += 1
            elif ln is not None and (added is None or ln in added):
                sug = build_suggestion(code, fixed, ln, added) if fixed.strip() and vstatus != "failed" else None      # never suggest code that failed verification
                c = {"path": f["filename"], "line": ln, "side": "RIGHT", "body": _comment_body(i, sug[2] if sug else None)}
                if sug:
                    c["line"] = sug[1]
                    if sug[0] < sug[1]:
                        c.update(start_line=sug[0], start_side="RIGHT")
                    n_sug += 1
                src = code.splitlines()
                c["meta"] = {"level": i.get("level"), "title": i.get("title"), "category": i.get("category"), "raised_by": i.get("raised_by"), "suggestion": bool(sug),
                             "duplicate": (f["filename"], i.get("title")) in existing, "why": i.get("severity_reason"), "explanation": i.get("explanation"), "fix": i.get("fix"),
                             "code": src[ln - 1] if 1 <= ln <= len(src) else "", "old": "\n".join(src[sug[0] - 1: sug[1]]) if sug else None, "new": sug[2] if sug else None,
                             "start": sug[0] if sug else ln, "end": sug[1] if sug else ln}
                dup += c["meta"]["duplicate"]
                comments.append(c)
            else:
                outside += 1
        rec = verdict.get("merge_recommendation", "request_changes")
        if vstatus == "failed" and RANK.get(rec, 2) < 2:
            rec = "request_changes"                                   # corrected code failed verification: never recommend approving
        worst = rec if RANK.get(rec, 2) > RANK[worst] else worst
        iss = verdict.get("issues", [])
        per_file.append({"file": f["filename"], "language": lang, "score": verdict.get("score"), "recommendation": rec, "verification": vstatus,
                         "decisions": verdict.get("decision_summary"), "uncertain_not_posted": uncertain, "suggestions": n_sug,
                         "critical": sum(1 for i in iss if i.get("level") == "critical" and not i.get("uncertain")), "warning": sum(1 for i in iss if i.get("level") == "warning" and not i.get("uncertain")),
                         "stages": verdict.get("stages")})
        try:
            db.log_review(lang, f"{source}:{f['filename']}", code, verdict, vstatus, secs)
        except Exception:
            pass
    for n, c in enumerate(comments[:MAX_INLINE]):
        c["meta"]["id"] = n
    comments = comments[:MAX_INLINE]
    result = {"files": per_file, "comments": comments, "recommendation": worst, "event": choose_event(worst), "notes": notes, "outside": outside, "duplicates": dup}
    result["gate"] = quality_gate(result)
    new = [c for c in comments if not c["meta"]["duplicate"]]
    lines = [f"### CodeCourt review · quality gate: **{'PASS' if result['gate']['state'] == 'success' else 'FAIL'}**", "",
             f"**Recommendation: {worst.replace('_', ' ')}** · {len(new)} new inline comment(s), {sum(1 for c in new if c['meta']['suggestion'])} with one-click suggestions"
             + (f" · {dup} already commented earlier" if dup else "") + (f" · {outside} finding(s) on unchanged lines not posted" if outside else ""), "",
             "| File | Score | Findings (accepted / rejected / merged / uncertain) | Fix verification |", "|---|---|---|---|"]
    for p in per_file:
        d = p.get("decisions") or {}
        lines.append(f"| `{p['file']}` | {p['score']}/100 | {d.get('accepted', 0)} / {d.get('rejected', 0)} / {d.get('merged', 0)} / {d.get('uncertain', 0)} | {p['verification'] or 'not tested'} |")
    lines += [""] + [f"> {n}" for n in notes] + ["", "_Automated review by CodeCourt. AI findings can be wrong: verify before acting. Suggestions are only offered for fixes that passed verification. CodeCourt never merges._"]
    result["summary"] = "\n".join(lines)
    return result


async def _set_status(gh, repo, sha, state, desc, notes):
    try:
        await gh.post_status(repo, sha, state, desc)
        return True
    except GitHubError as e:
        notes.append(f"Commit status not set ({e}). The token needs the Commit statuses: write permission.")
        return False


async def post_review_result(gh, result, comment_ids=None, status=False):
    """Post a stored review (optionally only some comments). Never posts duplicates. Returns the number of comments posted."""
    send = [c for c in result["comments"] if not c["meta"]["duplicate"] and (comment_ids is None or c["meta"]["id"] in comment_ids)]
    repo, number, sha = result["repo"], result["number"], result["head_sha"]
    try:
        await gh.post_review(repo, number, sha, result["summary"], [_api_comment(c) for c in send], result["event"])
    except Exception as e:
        db.log_github_post(repo, number, len(send), False, str(e))
        raise
    db.log_github_post(repo, number, len(send), True, result["event"])
    result["posted"], result["n_posted"] = True, len(send)
    if status:
        result["status_set"] = await _set_status(gh, repo, sha, result["gate"]["state"], "CodeCourt: " + result["gate"]["description"], result["notes"])
    return len(send)


async def review_pr(repo, number, post=False, gh=None, status=False):
    gh = gh or GitHub()
    pr, files = await gh.pr(repo, number), await gh.pr_files(repo, number)
    sha = pr["head"]["sha"]
    try:
        existing = await gh.existing_comments(repo, number)
    except GitHubError:
        existing = set()
    notes0 = []
    if post and status:
        await _set_status(gh, repo, sha, "pending", "CodeCourt review in progress", notes0)
    result = await review_changed_files(gh, repo, sha, files, f"github:{repo}#{number}", existing)
    result.update(repo=repo, number=number, head_sha=sha, posted=False, n_posted=0)
    result["notes"] += notes0
    if post and result["files"]:
        await post_review_result(gh, result, None, status)
    result["review_id"] = db.save_github_review(result)
    return result


def _allowed(repo):
    allow = [r.strip() for r in os.getenv("GITHUB_ALLOWED_REPOS", "").split(",") if r.strip()]
    return not allow or repo in allow


class RepoReq(BaseModel):
    repo: str

    @field_validator("repo")
    @classmethod
    def _repo(cls, v):
        if not REPO_RE.match(v):
            raise ValueError("repo must look like owner/name")
        return v


class PRReq(RepoReq):
    number: int = Field(ge=1)
    post: bool = False                                   # default = dry-run preview
    status: bool = False                                 # also set the commit status (quality gate) next to the PR checks


class CommitReq(RepoReq):
    sha: str = Field(pattern=r"^[0-9a-fA-F]{7,40}$")


class FilesReq(RepoReq):
    branch: str = Field(min_length=1, max_length=200)
    paths: list[str] = Field(min_length=1, max_length=MAX_FILES)


def _user_token(request):
    """Optional 'bring your own token': the person's own GitHub token, sent per request in X-GitHub-Token. Never stored or logged."""
    if request is None:
        return None
    t = (request.headers.get("x-github-token") or "").strip()
    return t if 20 <= len(t) <= 255 and t.isprintable() and " " not in t else None


def _gh(request):
    return GitHub(token=_user_token(request))


def _guard(repo, request=None):
    # The allow-list protects the SERVER token. A person's own token is limited by what that token can already access on GitHub.
    if request is not None and _user_token(request):
        return
    if not _allowed(repo):
        raise HTTPException(403, "Repository is not in GITHUB_ALLOWED_REPOS")


async def _call(coro):
    try:
        return await coro
    except GitHubError as e:
        raise HTTPException(502, str(e))


DEMO_CODE = ('import sqlite3\n\ndef get_user(name):\n    conn = sqlite3.connect("app.db")\n    query = "SELECT * FROM users WHERE name = \'" + name + "\'"\n    return conn.execute(query).fetchall()\n\n'
             'def sum_values(nums):\n    total = 0\n    for i in range(1, len(nums)):\n        total += nums[i]\n    return total\n')


class DemoGitHub:
    """Stand-in for GitHub used by the demo. The review is real (agents + moderator); only the repository is simulated and nothing is ever sent to GitHub."""
    async def file_content(self, repo, path, ref):
        return DEMO_CODE


def status():
    """What the server is configured for. Never returns the token."""
    st = db.github_post_stats()
    return {"token_configured": bool(os.getenv("GITHUB_TOKEN")), "webhook_secret_configured": bool(os.getenv("GITHUB_WEBHOOK_SECRET")),
            "auto_review": os.getenv("GITHUB_AUTO_REVIEW") == "1", "allowed_repos": [r for r in os.getenv("GITHUB_ALLOWED_REPOS", "").split(",") if r.strip()],
            "review_event": os.getenv("GITHUB_REVIEW_EVENT", "COMMENT"), "posts_attempted": st["attempts"], "posts_succeeded": st["successful"], "last_successful_post": st["last_success"],
            "validated_against_real_repo": st["successful"] > 0}


@router.get("/status")
async def status_endpoint(request: Request):
    st = status()
    st["server_token_configured"] = st["token_configured"]
    if _user_token(request):
        st["token_configured"], st["using_own_token"] = True, True
    return st


@router.post("/demo")
async def demo_review():
    n = DEMO_CODE.count("\n")
    files = [{"filename": "app/users.py", "status": "added", "patch": f"@@ -0,0 +1,{n} @@\n" + "\n".join("+" + ln for ln in DEMO_CODE.splitlines())}]
    res = await review_changed_files(DemoGitHub(), "demo/codecourt-demo", "demo", files, "github:demo")
    res.update(repo="demo/codecourt-demo", number=7, head_sha="demo", posted=False, n_posted=0, simulated=True, note="Simulated repository: the review is real, but no GitHub API call is made.")
    res["review_id"] = db.save_github_review(res)
    return res


@router.get("/pulls")
async def pulls(repo: str, request: Request):
    if not REPO_RE.match(repo):
        raise HTTPException(422, "repo must look like owner/name")
    _guard(repo, request)
    return await _call(_gh(request).pulls(repo))


@router.get("/reviews")
async def reviews():
    return db.list_github_reviews()


@router.get("/reviews/{review_id}")
async def review_detail(review_id: int):
    r = db.get_github_review(review_id)
    if not r:
        raise HTTPException(404, "review not found")
    return r


class PostReq(BaseModel):
    review_id: int
    comment_ids: list[int] | None = Field(default=None, max_length=MAX_INLINE)     # None = every new comment
    status: bool = False


@router.post("/post-selected")
async def post_selected(req: PostReq, request: Request = None):
    """Post a stored preview (all comments, or only the ones the person ticked). Nothing is regenerated, so no extra model cost and no surprises."""
    r = db.get_github_review(req.review_id)
    if not r:
        raise HTTPException(404, "review not found")
    if r.get("posted"):
        raise HTTPException(409, "This review was already posted. Run a new review.")
    if r.get("simulated"):                                                 # demo: pretend to post, count nothing as a real success
        ids = None if req.comment_ids is None else set(req.comment_ids)
        sent = [c for c in r["comments"] if not c["meta"]["duplicate"] and (ids is None or c["meta"]["id"] in ids)]
        db.mark_github_posted(req.review_id, len(sent))
        return {"posted": True, "simulated": True, "n_posted": len(sent), "status_set": bool(req.status), "gate": r["gate"]}
    _guard(r["repo"], request)
    gh = _gh(request)
    pr = await _call(gh.pr(r["repo"], r["number"]))
    if pr["head"]["sha"] != r["head_sha"]:
        raise HTTPException(409, "The pull request has new commits since this preview. Run the review again.")
    ids = None if req.comment_ids is None else set(req.comment_ids)
    n = await _call(post_review_result(gh, r, ids, req.status))
    db.mark_github_posted(req.review_id, n)
    return {"posted": True, "simulated": False, "n_posted": n, "status_set": r.get("status_set", False), "gate": r["gate"]}


@router.get("/repos")
async def repos(request: Request):
    return await _call(_gh(request).repos())


@router.get("/tree")
async def tree(request: Request, repo: str, branch: str = "main"):
    RepoReq(repo=repo); _guard(repo, request)
    return await _call(_gh(request).tree(repo, branch))


@router.post("/review-pr")
async def review_pr_endpoint(req: PRReq, request: Request):
    _guard(req.repo, request)
    return await _call(review_pr(req.repo, req.number, req.post, gh=_gh(request), status=req.status))


@router.post("/review-commit")
async def review_commit(req: CommitReq, request: Request):
    _guard(req.repo, request)
    gh = _gh(request)
    return await _call(review_changed_files(gh, req.repo, req.sha, await _call(gh.commit_files(req.repo, req.sha)), f"github:{req.repo}@{req.sha[:7]}"))


@router.post("/review-files")
async def review_files(req: FilesReq, request: Request):
    _guard(req.repo, request)
    if any(".." in p or p.startswith("/") for p in req.paths):
        raise HTTPException(422, "invalid path")
    gh = _gh(request)
    return await _call(review_changed_files(gh, req.repo, req.branch, [{"filename": p, "status": "modified"} for p in req.paths], f"github:{req.repo}"))


@router.get("/history")
async def gh_history():
    return [r for r in db.review_history(500) if (r["source"] or "").startswith("github")]


async def _auto_review(repo, number):
    try:
        res = await review_pr(repo, number, post=True, status=os.getenv("GITHUB_POST_STATUS") == "1")
        log.info("auto review %s#%s posted=%s files=%d", repo, number, res["posted"], len(res["files"]))
    except Exception as e:
        log.warning("auto review failed for %s#%s: %s", repo, number, type(e).__name__)


@webhook_router.post("/webhook")
async def webhook(request: Request, x_hub_signature_256: str | None = Header(default=None), x_github_event: str | None = Header(default=None)):
    secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
    if not secret:
        raise HTTPException(503, "GITHUB_WEBHOOK_SECRET is not configured")
    body = await request.body()
    if not verify_signature(secret, body, x_hub_signature_256):
        raise HTTPException(401, "invalid signature")
    if x_github_event == "ping":
        return {"pong": True}
    if x_github_event != "pull_request":
        return {"ignored": x_github_event}
    import json
    p = json.loads(body)
    if p.get("action") not in ("opened", "synchronize", "reopened", "ready_for_review"):
        return {"ignored": p.get("action")}
    repo, number = p["repository"]["full_name"], p["pull_request"]["number"]
    if not _allowed(repo):
        return {"ignored": "repository not allowed"}
    if os.getenv("GITHUB_AUTO_REVIEW") != "1":
        return {"ignored": "automatic reviews are disabled (set GITHUB_AUTO_REVIEW=1)"}
    key = (repo, number, p["pull_request"]["head"]["sha"])
    if time.time() - _seen.get(key, 0) < 600:
        return {"ignored": "duplicate delivery"}
    _seen[key] = time.time()
    asyncio.create_task(_auto_review(repo, number))
    return {"accepted": True}
