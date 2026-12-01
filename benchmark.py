"""Run the benchmark and log EVERYTHING to the database (resumable, rate-limit friendly).

  python benchmark.py --systems baseline court_r1 --limit 40 --sleep 2

Systems (all scored on the SAME samples with the SAME scoring rule):
  baseline            single model, single pass
  court_r0            4 agents, NO debate (independent review, then moderator)
  court_r1_basic      Phase 2 adjudication only (no appeal, no gap check)    court_r1_noappeal / court_r1_nogap: one extra stage off
  court_r1 / court_r2 4 agents with 1 / 2 discussion rounds (prompt-based moderator, RAG on, verification on)
  court_r1_filter     CodeCourt + trained verifier filtering weak issues (needs models/verifier.joblib; train on samples NOT used for testing)
  suffixes: _norag (RAG off)   _ft (fine-tuned moderator, needs FT_MODERATOR_URL)   _noverify (no verification)
  e.g. court_r1_norag, court_r1_ft
Runs already stored are skipped, so you can stop and continue later (free API quotas!)."""
import argparse
import asyncio
import random
import re
import time

import config
import correction_eval
import db
import features as F
import recall_diag
import llm
import verify
from orchestrator import run_review
from schemas import numbered, parse_json

BASE = ("You are a code reviewer. Report real bugs, security vulnerabilities and performance problems, then return the complete corrected file "
        "(same function names and signatures, no markdown fences). Respond with ONLY valid JSON: "
        '{"issues":[{"line":int|null,"level":"critical|warning|suggestion","title":str}],"corrected_code":str}')
_FLAGS = {"norag", "ft", "noverify", "modv1", "noenf", "noappeal", "nogap", "basic", "filter"}              # modv1 = Phase 1 moderator (for the Phase 1 vs Phase 2 comparison)


def parse_system(name):
    if name == "baseline":
        return {"kind": "baseline"}
    m = re.fullmatch(r"court_r([0-2])((?:_[a-z0-9]+)*)", name)
    flags = {f for f in (m.group(2).split("_") if m else []) if f}
    if not m or flags - _FLAGS:
        raise ValueError(f"unknown system {name!r}")
    return {"kind": "court", "rounds": int(m.group(1)), "rag": "norag" not in flags, "ft": "ft" in flags, "verify": "noverify" not in flags, "mod": "v1" if "modv1" in flags else "v2", "enforce": "noenf" not in flags,
            "appeal": not ({"noappeal", "basic"} & flags), "gap": not ({"nogap", "basic"} & flags), "filter": "filter" in flags}


async def run_baseline(code):
    """Single LLM, single pass, same model as the agents. Returns {'issues': [...], 'corrected_code': str}."""
    data = parse_json(await llm.complete(config.PRIMARY, BASE, numbered(code), max_tokens=4000))
    return {"issues": data.get("issues", []), "corrected_code": str(data.get("corrected_code") or "").strip()}


async def run_court(s, opts):
    comments, static, verdict, verification, errors = [], [], None, None, []
    patterns = tuple(b["pattern"] for b in s["bugs"] if b["pattern"])
    async for ev in run_review(s["code"], s["language"], opts["rounds"], s.get("tests"), patterns):
        t = ev["type"]
        if t == "static": static = ev["results"]
        elif t == "comment": comments.append(ev["comment"])
        elif t == "verdict": verdict = ev["verdict"]
        elif t == "fix_update" and verdict: verdict["corrected_code"] = ev["corrected_code"]
        elif t == "verification": verification = ev["result"]
        elif t == "error": errors.append(f'{ev.get("agent")}: {ev["message"]}')
    return comments, static, verdict, verification, errors


async def one(s, system, rep):
    """Run one sample on one system, store everything, return a short result dict."""
    opts, calls0, t0 = parse_system(system), llm.CALLS, time.time()
    keys = ("RAG_ENABLED", "MODERATOR_BACKEND", "VERIFY_ENABLED", "VERIFIER_MODE", "MODERATOR_VERSION", "MODERATOR_ENFORCE_EVIDENCE", "MODERATOR_APPEAL", "MODERATOR_GAP_SCAN")
    saved = {k: getattr(config, k) for k in keys if hasattr(config, k)}
    comments, static, verdict, verification, err, corr = [], [], None, None, None, None
    try:
        config.VERIFIER_MODE = "off"                      # log the RAW moderator output (the verifier is trained/evaluated on it)
        if opts["kind"] == "baseline":
            verdict = await run_baseline(s["code"])
            if not s["is_clean"]:                          # the baseline's fix is checked by the SAME verifier (no repair loop: it is a single pass)
                patterns = tuple(b["pattern"] for b in s["bugs"] if b["pattern"])
                verification = await verify.verify_async(s["code"], verdict["corrected_code"], s["language"], s.get("tests"), patterns) if verdict["corrected_code"] else None
                corr = correction_eval.from_verification(verdict["corrected_code"], verification)
        else:
            config.RAG_ENABLED, config.MODERATOR_BACKEND, config.MODERATOR_VERSION = opts["rag"], ("finetuned" if opts["ft"] else "prompt"), opts["mod"]
            config.MODERATOR_ENFORCE_EVIDENCE, config.MODERATOR_APPEAL, config.MODERATOR_GAP_SCAN = opts["enforce"], opts["appeal"], opts["gap"]
            config.VERIFY_ENABLED = opts["verify"] and not s["is_clean"]           # verification is only meaningful for buggy samples
            comments, static, verdict, verification, errors = await run_court(s, opts)
            if errors or verdict is None:
                raise RuntimeError("; ".join(errors) or "no verdict")
            if opts["filter"]:                              # trained confidence verifier drops low-confidence (likely false-alarm) issues
                import verifier
                config.VERIFIER_MODE = "filter"
                verdict = verifier.apply(verdict, comments, static)
            if not s["is_clean"] and opts["verify"]:
                corr = correction_eval.from_verification(verdict.get("corrected_code", ""), verification)
    except Exception as e:
        err, verdict = str(e)[:300], None
    finally:
        for k in keys:
            setattr(config, k, saved[k]) if k in saved else (delattr(config, k) if hasattr(config, k) else None)
    score = F.score_issues((verdict or {}).get("issues", []), s["bugs"])
    causes = recall_diag.diagnose(score[3], comments, verdict, baseline=opts["kind"] == "baseline") if err is None else None
    secs = time.time() - t0
    db.save_run(s["id"], system, rep, f"{llm.label(config.PRIMARY)} | moderator {llm.label(config.MODERATOR)}", t0, secs, llm.CALLS - calls0,
                err, static, score, comments, verdict, verification, corr, causes)
    return {"sample": s["id"], "system": system, "rep": rep, "tp": score[0], "fp": score[1], "fn": score[2], "sec": secs, "err": err,
            "verify": (verification or {}).get("status")}


def fmt(r):
    return (f"{r['sample']:<22}{r['system']:<16}rep{r['rep']}  TP={r['tp']} FP={r['fp']} FN={r['fn']}  {r['sec']:5.1f}s"
            + (f"  verify={r['verify']}" if r["verify"] else "") + (f"  ERROR: {r['err']}" if r["err"] else ""))


def table():
    pct = lambda x: "  -  " if x is None else f"{100*x:5.1f}%"
    sm = db.summary()
    print("\nSYSTEM              reviews  precision recall   F1     false-alarm  verified  sec    calls")
    for r in sm["systems"]:
        v = r["verify"]
        print(f"{r['system']:<20}{r['runs']:>5}   {pct(r['precision'])}   {pct(r['recall'])}  {r['f1']:.2f}   {pct(r['false_alarm'])}      "
              f"{pct(v['passed']) if v else '  -  '}   {r['avg_seconds']:5.1f}  {r['avg_calls']:.1f}")
    print("\nRECALL: found vs why-missed (labelled bugs)")
    for sy, c in sm["recall_causes"].items():
        tot = sum(c.values()) or 1
        print(f"{sy:<20}" + "  ".join(f"{k}={v} ({100*v/tot:.0f}%)" for k, v in sorted(c.items(), key=lambda kv: -kv[1])))
    print("\nCORRECTED CODE      fixes  syntax   unit-tests (ran)   bug-removed  security-better  success")
    for sy, c in sm["corrections"].items():
        print(f"{sy:<20}{c['n_corrections']:>4}  {pct(c['syntax_pass_rate'])}   {pct(c['unit_test_pass_rate'])} ({c['tests_ran']:>3})      {pct(c['bug_removal_rate'])}      "
              f"{pct(c['security_improvement_rate'])}        {pct(c['correction_success_rate'])}")


def select(samples, seed=1, limit=0, buggy=None, clean=None):
    """Deterministic sample choice. Same seed => the first N buggy samples are always the same, so raising N later only ADDS samples (resumable).
    buggy/clean given: that many buggy and that many clean samples. Otherwise `limit` random samples (0 = all)."""
    samples = list(samples)
    random.Random(seed).shuffle(samples)
    if buggy is None and clean is None:
        return samples[: limit or None]
    b = [x for x in samples if not x["is_clean"]][: buggy if buggy is not None else 0]
    c = [x for x in samples if x["is_clean"]][: clean if clean is not None else 0]
    return b + c


async def main(a):
    if a.rescore:
        print(db.rescore_all(), "runs re-scored against the current ground truth"); table(); return
    for system in a.systems:
        parse_system(system)                              # fail fast on typos
    for s in select(db.get_samples(), a.seed, a.limit, getattr(a, "buggy", None), getattr(a, "clean", None)):
        for system in a.systems:
            for rep in range(a.repeat):
                if not db.done(s["id"], system, rep):
                    print(fmt(await one(s, system, rep)))
                    await asyncio.sleep(a.sleep)
    table()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--systems", nargs="+", default=["baseline", "court_r1"])
    ap.add_argument("--limit", type=int, default=0); ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--sleep", type=float, default=1.0); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--buggy", type=int, default=None, help="use this many buggy samples (e.g. 400)"); ap.add_argument("--clean", type=int, default=None, help="and this many clean samples (false-alarm rate)")
    ap.add_argument("--rescore", action="store_true", help="recompute stored scores from stored verdicts (no API calls)")
    asyncio.run(main(ap.parse_args()))
