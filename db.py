"""SQLite storage: samples, ground truth, benchmark runs, findings, verdicts, verification results, live review history, models.
Standard library only. The schema is plain SQL, so moving to PostgreSQL later means swapping this one module."""
import hashlib
import json
import os
import random
import sqlite3
import time
from contextlib import contextmanager

import correction_eval
import features as F

DB_PATH = os.getenv("CODECOURT_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "codecourt.db"))
SCHEMA = """
CREATE TABLE IF NOT EXISTS samples(id TEXT PRIMARY KEY, grp TEXT, language TEXT, source TEXT, code TEXT, is_clean INTEGER, fix_code TEXT, tests TEXT);
CREATE TABLE IF NOT EXISTS bugs(id INTEGER PRIMARY KEY AUTOINCREMENT, sample_id TEXT, line INTEGER, bug_type TEXT, pattern TEXT, severity TEXT);
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY AUTOINCREMENT, sample_id TEXT, system TEXT, rep INTEGER, model TEXT,
  started REAL, seconds REAL, api_calls INTEGER, error TEXT, static_json TEXT, tp INTEGER, fp INTEGER, fn INTEGER, sev_ok INTEGER, sev_n INTEGER);
CREATE INDEX IF NOT EXISTS idx_runs ON runs(sample_id, system, rep);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, agent TEXT, round INTEGER,
  line INTEGER, severity TEXT, message TEXT, reply_to TEXT, stance TEXT);
CREATE INDEX IF NOT EXISTS idx_findings ON findings(run_id);
CREATE TABLE IF NOT EXISTS verdicts(run_id INTEGER PRIMARY KEY, score INTEGER, merge TEXT, issues_json TEXT, corrected_code TEXT,
  fix_ok INTEGER, fix_note TEXT, verify_status TEXT, verify_json TEXT);
CREATE TABLE IF NOT EXISTS bug_hits(run_id INTEGER, bug_type TEXT, line INTEGER, found INTEGER);
CREATE TABLE IF NOT EXISTS miss_causes(run_id INTEGER, bug_type TEXT, line INTEGER, cause TEXT);
CREATE INDEX IF NOT EXISTS idx_miss ON miss_causes(run_id);
CREATE TABLE IF NOT EXISTS models(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, created REAL, metrics_json TEXT, path TEXT);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, language TEXT, source TEXT, code_hash TEXT,
  code_lines INTEGER, n_issues INTEGER, n_critical INTEGER, score INTEGER, merge TEXT, verify_status TEXT, seconds REAL, code TEXT);
CREATE TABLE IF NOT EXISTS corrections(run_id INTEGER PRIMARY KEY, sample_id TEXT, system TEXT, has_code INTEGER, syntax TEXT, tests TEXT, pattern TEXT, security TEXT,
  sec_before INTEGER, sec_after INTEGER, status TEXT, success INTEGER, attempts INTEGER, sandbox TEXT);
CREATE TABLE IF NOT EXISTS moderator_evals(id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, n_cases INTEGER, json TEXT);
CREATE TABLE IF NOT EXISTS github_reviews(id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, repo TEXT, number INTEGER, head_sha TEXT, recommendation TEXT, gate TEXT,
  n_comments INTEGER, n_suggestions INTEGER, n_posted INTEGER DEFAULT 0, posted INTEGER DEFAULT 0, simulated INTEGER DEFAULT 0, json TEXT);
CREATE TABLE IF NOT EXISTS github_posts(id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, repo TEXT, number INTEGER, n_comments INTEGER, ok INTEGER, note TEXT);
"""
MIGRATIONS = [("samples", "fix_code", "TEXT"), ("samples", "tests", "TEXT"), ("bugs", "severity", "TEXT"), ("runs", "sev_ok", "INTEGER"),
              ("runs", "sev_n", "INTEGER"), ("verdicts", "verify_status", "TEXT"), ("verdicts", "verify_json", "TEXT")]


@contextmanager
def conn():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    try:
        yield c
        c.commit()
    finally:
        c.close()


def init():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    with conn() as c:
        c.executescript(SCHEMA)
        for t, col, decl in MIGRATIONS:                       # upgrade databases created by older versions
            try:
                c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {decl}")
            except sqlite3.OperationalError:
                pass
        need = c.execute("SELECT (SELECT COUNT(*) FROM bug_hits)=0 AND (SELECT COUNT(*) FROM runs)>0").fetchone()[0]
    if need:
        rescore_all()                                         # one-time repair of runs logged by older versions


def rows(sql, args=()):
    with conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def add_samples(items):
    """items: dicts with id, grp, code, bugs, is_clean, [language, source, fix_code, tests]. One transaction (fast for thousands)."""
    with conn() as c:
        for s in items:
            c.execute("INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?)", (s["id"], s["grp"], s.get("language", "python"),
                      s.get("source", "synthetic"), s["code"], int(s["is_clean"]), s.get("fix_code"), s.get("tests")))
            c.execute("DELETE FROM bugs WHERE sample_id=?", (s["id"],))
            c.executemany("INSERT INTO bugs(sample_id,line,bug_type,pattern,severity) VALUES(?,?,?,?,?)",
                          [(s["id"], b["line"], b.get("type", "bug"), b.get("pattern"), b.get("severity")) for b in s.get("bugs", [])])


def add_sample(sid, grp, code, bugs, is_clean, language="python", source="synthetic", fix_code=None, tests=None):
    add_samples([dict(id=sid, grp=grp, code=code, bugs=bugs, is_clean=is_clean, language=language, source=source, fix_code=fix_code, tests=tests)])


def get_samples():
    out = rows("SELECT * FROM samples ORDER BY id")
    by = {}
    for b in rows("SELECT id, sample_id, line, bug_type, pattern, severity FROM bugs"):
        by.setdefault(b["sample_id"], []).append(b)
    for s in out:
        s["bugs"] = by.get(s["id"], [])
    return out


def done(sample_id, system, rep):
    return bool(rows("SELECT 1 FROM runs WHERE sample_id=? AND system=? AND rep=? AND error IS NULL", (sample_id, system, rep)))


def save_run(sample_id, system, rep, model, started, seconds, calls, error, static, score, findings=(), verdict=None, verification=None, correction=None, causes=None):
    """score = (tp, fp, fn, hits, sev_ok, sev_n) from features.score_issues."""
    tp, fp, fn, hits, sev_ok, sev_n = score
    with conn() as c:
        rid = c.execute("INSERT INTO runs(sample_id,system,rep,model,started,seconds,api_calls,error,static_json,tp,fp,fn,sev_ok,sev_n) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (sample_id, system, rep, model, started, seconds, calls, error,
                        json.dumps(static or []), tp, fp, fn, sev_ok, sev_n)).lastrowid
        c.executemany("INSERT INTO findings(run_id,agent,round,line,severity,message,reply_to,stance) VALUES(?,?,?,?,?,?,?,?)",
                      [(rid, f.get("agent"), f.get("round"), f.get("line"), f.get("severity"), f.get("message"), f.get("reply_to"),
                        f.get("stance")) for f in findings])
        if verdict is not None:
            vs = (verification or {}).get("status")
            c.execute("INSERT INTO verdicts VALUES(?,?,?,?,?,?,?,?,?)", (rid, verdict.get("score"), verdict.get("merge_recommendation"),
                      json.dumps(verdict.get("issues", [])), verdict.get("corrected_code", ""), None if vs is None else int(vs == "passed"),
                      None, vs, json.dumps(verification) if verification else None))
        c.executemany("INSERT INTO bug_hits VALUES(?,?,?,?)", [(rid, t, l, f) for t, l, f in hits])
        if causes:
            c.executemany("INSERT INTO miss_causes VALUES(?,?,?,?)", [(rid, t, l, cause) for t, l, cause in causes])
        if correction:
            k = correction
            c.execute("INSERT OR REPLACE INTO corrections VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (rid, sample_id, system, k["has_code"], k["syntax"], k["tests"], k["pattern"], k["security"],
                      k["sec_before"], k["sec_after"], k["status"], k["success"], k["attempts"], k["sandbox"]))
    return rid


def rescore_all():
    """Recompute tp/fp/fn and per-bug hits for every stored run from its stored verdict and the CURRENT ground truth."""
    bugs = {}
    for b in rows("SELECT sample_id, line, bug_type, severity FROM bugs"):
        bugs.setdefault(b["sample_id"], []).append(b)
    runs = rows("SELECT r.id, r.sample_id, v.issues_json FROM runs r LEFT JOIN verdicts v ON v.run_id=r.id WHERE r.error IS NULL")
    with conn() as c:
        c.execute("DELETE FROM bug_hits")
        for r in runs:
            issues = json.loads(r["issues_json"]) if r["issues_json"] else []
            tp, fp, fn, hits, so, sn = F.score_issues(issues, bugs.get(r["sample_id"], []))
            c.execute("UPDATE runs SET tp=?, fp=?, fn=?, sev_ok=?, sev_n=? WHERE id=?", (tp, fp, fn, so, sn, r["id"]))
            c.executemany("INSERT INTO bug_hits VALUES(?,?,?,?)", [(r["id"], t, l, f) for t, l, f in hits])
    return len(runs)


def clear_runs():
    with conn() as c:
        for t in ("runs", "findings", "verdicts", "bug_hits", "models", "corrections", "miss_causes", "github_reviews"):
            c.execute(f"DELETE FROM {t}")


def save_model(name, metrics, path):
    with conn() as c:
        c.execute("INSERT INTO models(name,created,metrics_json,path) VALUES(?,?,?,?)", (name, time.time(), json.dumps(metrics), path))


def latest_model():
    m = rows("SELECT metrics_json FROM models ORDER BY id DESC LIMIT 1")
    return json.loads(m[0]["metrics_json"]) if m else None


def model_history():
    out = []
    for m in rows("SELECT id, created, metrics_json FROM models ORDER BY id"):
        j = json.loads(m["metrics_json"]); sl = j.get("system_level", {})
        out.append({"id": m["id"], "created": m["created"], "name": j.get("name"), "n_runs": j.get("n_runs"), "n_candidates": j.get("n_candidates"),
                    "roc_auc": j.get("cv", {}).get(j.get("name"), {}).get("roc_auc"), "pr_auc": j.get("cv", {}).get(j.get("name"), {}).get("pr_auc"),
                    "f1_moderator": sl.get("moderator_only", {}).get("f1"), "f1_verifier": sl.get("moderator_verifier", {}).get("f1")})
    return out


# ---------------- live review history (privacy: source code is NOT stored unless STORE_CODE=1) ----------------
def log_review(language, source, code, verdict, verify_status, seconds):
    keep = os.getenv("STORE_CODE", "0") == "1"
    issues = (verdict or {}).get("issues", [])
    with conn() as c:
        c.execute("INSERT INTO reviews(created,language,source,code_hash,code_lines,n_issues,n_critical,score,merge,verify_status,seconds,code) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (time.time(), language, source, hashlib.sha256(code.encode()).hexdigest()[:16], code.count("\n") + 1,
                  len(issues), sum(1 for i in issues if i.get("level") == "critical"), (verdict or {}).get("score"),
                  (verdict or {}).get("merge_recommendation"), verify_status, seconds, code if keep else None))


def review_history(limit=50):
    return rows("SELECT id, created, language, source, code_lines, n_issues, n_critical, score, merge, verify_status, seconds FROM reviews ORDER BY id DESC LIMIT ?", (limit,))


def purge_reviews(older_than_days):
    with conn() as c:
        return c.execute("DELETE FROM reviews WHERE created < ?", (time.time() - older_than_days * 86400,)).rowcount


# ---------------- statistics ----------------
def _prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def _pct(v):
    v = sorted(v)
    return [v[int(0.025 * (len(v) - 1))], v[int(0.975 * (len(v) - 1))]]


def _boot(items, B, rng):
    out = ([], [], [])
    for _ in range(B):
        tp = fp = fn = 0
        for a, b, c in rng.choices(items, k=len(items)):
            tp += a; fp += b; fn += c
        for lst, val in zip(out, _prf(tp, fp, fn)):
            lst.append(val)
    return [_pct(v) for v in out]


def _paired(by_sys, rng, B=300):
    out = []
    for a, b in (("baseline", "court_r0"), ("baseline", "court_r1"), ("baseline", "court_r2"), ("court_r0", "court_r1"), ("court_r1", "court_r2"),
                 ("court_r1", "court_r1_norag"), ("court_r1", "court_r1_ft"), ("court_r1_modv1", "court_r1"), ("court_r1", "court_r1_noenf"), ("court_r1_basic", "court_r1"), ("court_r1_modv1", "court_r1_basic")):
        if a not in by_sys or b not in by_sys:
            continue
        common = [s for s in by_sys[a] if s in by_sys[b]]
        if len(common) < 5:
            continue
        tot = lambda sysn, ids: [sum(by_sys[sysn][s][i] for s in ids) for i in range(3)]
        point = _prf(*tot(b, common))[2] - _prf(*tot(a, common))[2]
        diffs = []
        for _ in range(B):
            pick = rng.choices(common, k=len(common))
            diffs.append(_prf(*tot(b, pick))[2] - _prf(*tot(a, pick))[2])
        ci = _pct(diffs)
        out.append({"a": a, "b": b, "n": len(common), "diff": point, "ci": ci, "p_better": sum(d > 0 for d in diffs) / B})
    return out


def dataset_stats():
    ds = rows("SELECT COUNT(*) n, COALESCE(SUM(is_clean),0) clean FROM samples")[0]
    return {"samples": ds["n"], "clean": ds["clean"], "buggy": ds["n"] - ds["clean"], "bugs": rows("SELECT COUNT(*) n FROM bugs")[0]["n"],
            "reviewed": {r["system"]: {"samples": r["n"], "runs": r["runs"]} for r in rows(
                "SELECT system, COUNT(DISTINCT sample_id) n, COUNT(*) runs FROM runs WHERE error IS NULL GROUP BY system")}}


def recall_causes():
    """Per system: how many labelled bugs were found, and for the missed ones, WHY (see recall_diag.py)."""
    out = {}
    for r in rows("SELECT r.system, m.cause, COUNT(*) n FROM miss_causes m JOIN runs r ON r.id=m.run_id WHERE r.error IS NULL GROUP BY r.system, m.cause"):
        out.setdefault(r["system"], {})[r["cause"]] = r["n"]
    return out


def miss_examples(system, cause, limit=6):
    """Real examples for the dashboard: the code around a bug that ended up in this category."""
    out = []
    for r in rows("""SELECT m.bug_type, m.line, r.sample_id, s.code FROM miss_causes m JOIN runs r ON r.id=m.run_id JOIN samples s ON s.id=r.sample_id
                     WHERE r.error IS NULL AND r.system=? AND m.cause=? ORDER BY r.id DESC LIMIT ?""", (system, cause, max(1, min(limit, 20)))):
        lines = r["code"].splitlines(); a = max(0, r["line"] - 3)
        out.append({"sample": r["sample_id"], "bug_type": r["bug_type"], "line": r["line"], "start": a + 1, "snippet": lines[a: r["line"] + 2]})
    return out


def correction_summary():
    by = {}
    for r in rows("SELECT c.* FROM corrections c JOIN runs r ON r.id=c.run_id WHERE r.error IS NULL"):
        by.setdefault(r["system"], []).append(r)
    return {sy: correction_eval.aggregate(v) for sy, v in sorted(by.items())}


def save_moderator_eval(report):
    with conn() as c:
        c.execute("INSERT INTO moderator_evals(created,n_cases,json) VALUES(?,?,?)", (time.time(), report.get("n_cases"), json.dumps(report)))


def latest_moderator_eval():
    r = rows("SELECT json FROM moderator_evals ORDER BY id DESC LIMIT 1")
    return json.loads(r[0]["json"]) if r else None


def log_github_post(repo, number, n_comments, ok, note=""):
    with conn() as c:
        c.execute("INSERT INTO github_posts(created,repo,number,n_comments,ok,note) VALUES(?,?,?,?,?,?)", (time.time(), repo, number, n_comments, int(ok), note[:200]))


def save_github_review(r):
    meta = [c.get("meta", {}) for c in r.get("comments", [])]
    with conn() as c:
        cur = c.execute("INSERT INTO github_reviews(created,repo,number,head_sha,recommendation,gate,n_comments,n_suggestions,n_posted,posted,simulated,json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (time.time(), r.get("repo"), r.get("number"), r.get("head_sha"), r.get("recommendation"), (r.get("gate") or {}).get("state"), len(meta),
                         sum(1 for m in meta if m.get("suggestion")), r.get("n_posted", 0), int(bool(r.get("posted"))), int(bool(r.get("simulated"))), json.dumps(r)))
        return cur.lastrowid


def get_github_review(rid):
    r = rows("SELECT * FROM github_reviews WHERE id=?", (rid,))
    if not r:
        return None
    out = json.loads(r[0]["json"]); out.update(review_id=r[0]["id"], created=r[0]["created"], posted=bool(r[0]["posted"]), n_posted=r[0]["n_posted"])
    return out


def mark_github_posted(rid, n_posted):
    with conn() as c:
        c.execute("UPDATE github_reviews SET posted=1, n_posted=? WHERE id=?", (n_posted, rid))


def list_github_reviews(limit=30):
    return rows("SELECT id,created,repo,number,head_sha,recommendation,gate,n_comments,n_suggestions,n_posted,posted,simulated FROM github_reviews ORDER BY id DESC LIMIT ?", (limit,))


def github_post_stats():
    r = rows("SELECT COUNT(*) n, COALESCE(SUM(ok),0) ok, MAX(CASE WHEN ok=1 THEN created END) last_ok FROM github_posts")[0]
    return {"attempts": r["n"], "successful": r["ok"], "last_success": r["last_ok"]}


def summary():
    rng = random.Random(0)
    ds = dataset_stats()
    per = rows("SELECT r.system, r.sample_id, r.tp, r.fp, r.fn FROM runs r WHERE r.error IS NULL")
    by_sys, items = {}, {}
    for r in per:
        items.setdefault(r["system"], []).append((r["tp"] or 0, r["fp"] or 0, r["fn"] or 0))
        d = by_sys.setdefault(r["system"], {}).setdefault(r["sample_id"], [0, 0, 0])
        d[0] += r["tp"] or 0; d[1] += r["fp"] or 0; d[2] += r["fn"] or 0
    agg = rows("""SELECT r.system, COUNT(*) runs, COUNT(DISTINCT r.sample_id) samples, SUM(r.tp) tp, SUM(r.fp) fp, SUM(r.fn) fn, AVG(r.seconds) sec,
        AVG(r.api_calls) calls, SUM(r.sev_ok) sev_ok, SUM(r.sev_n) sev_n,
        SUM(CASE WHEN s.is_clean=1 AND r.fp>0 THEN 1 ELSE 0 END) alarm, SUM(s.is_clean) clean_runs,
        SUM(CASE WHEN v.verify_status='passed' THEN 1 ELSE 0 END) vp, SUM(CASE WHEN v.verify_status='partial' THEN 1 ELSE 0 END) vpart,
        SUM(CASE WHEN v.verify_status='failed' THEN 1 ELSE 0 END) vf, SUM(CASE WHEN v.verify_status IS NOT NULL THEN 1 ELSE 0 END) vn
        FROM runs r JOIN samples s ON s.id=r.sample_id LEFT JOIN verdicts v ON v.run_id=r.id
        WHERE r.error IS NULL GROUP BY r.system ORDER BY r.system""")
    systems = []
    for r in agg:
        p, rc, f1 = _prf(r["tp"] or 0, r["fp"] or 0, r["fn"] or 0)
        B = 300 if r["runs"] <= 1500 else 100
        ci = _boot(items[r["system"]], B, rng) if r["runs"] >= 2 else None
        vn = r["vn"] or 0
        systems.append({"system": r["system"], "runs": r["runs"], "samples": r["samples"], "precision": p, "recall": rc, "f1": f1,
                        "ci": {"precision": ci[0], "recall": ci[1], "f1": ci[2]} if ci else None,
                        "false_alarm": (r["alarm"] / r["clean_runs"]) if r["clean_runs"] else None,
                        "severity_acc": (r["sev_ok"] / r["sev_n"]) if r["sev_n"] else None,
                        "verify": {"passed": r["vp"] / vn, "partial": r["vpart"] / vn, "failed": r["vf"] / vn, "n": vn} if vn else None,
                        "avg_seconds": r["sec"], "avg_calls": r["calls"]})
    cat = rows("""SELECT r.system, h.bug_type, COUNT(*) n, SUM(h.found) found FROM bug_hits h JOIN runs r ON r.id=h.run_id
        WHERE r.error IS NULL GROUP BY r.system, h.bug_type""")
    recall = {}
    for c in cat:
        recall.setdefault(c["bug_type"], {})[c["system"]] = c["found"] / c["n"] if c["n"] else None
    return {"dataset": {k: ds[k] for k in ("samples", "clean", "buggy", "bugs")}, "reviewed_samples": rows(
        "SELECT COUNT(DISTINCT sample_id) n FROM runs WHERE error IS NULL")[0]["n"], "runs": sum(s["runs"] for s in systems),
        "systems": systems, "paired": _paired(by_sys, rng), "recall_by_type": recall, "verifier": latest_model(),
        "corrections": correction_summary(), "recall_causes": recall_causes(), "moderator_eval": latest_moderator_eval()}


init()
