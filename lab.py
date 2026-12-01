"""CodeCourt Lab: run experiments and train models from a separate web page (/lab), with live progress and logs.
Jobs run in the background of the server process; state is polled by the page every second or two."""
import asyncio
import json
import os
import random
import shutil
import time
from collections import deque

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

import benchmark
import config
import datagen
import db
import llm
from security import PROTECTED

router = APIRouter(prefix="/api/lab", dependencies=PROTECTED)
ROOT = os.path.dirname(os.path.abspath(__file__))
FT_DIR = os.path.join(ROOT, "finetune")
SYSTEMS = ("baseline", "court_r0", "court_r1", "court_r2", "court_r1_norag", "court_r1_ft", "court_r1_modv1", "court_r1_basic", "court_r1_noenf", "court_r1_filter")
JOB = {"bench": {"running": False, "stop": False, "done": 0, "total": 0, "current": "", "errors": 0, "log": deque(maxlen=60), "started": None, "finished": None, "message": ""},
       "train": {"running": False, "log": deque(maxlen=80), "error": None, "started": None, "finished": None},
       "modeval": {"running": False, "log": deque(maxlen=40), "error": None, "started": None, "finished": None, "done": 0, "total": 0}}
_cache = {"key": None, "val": None}


def _view(j):
    return {k: (list(v) if isinstance(v, deque) else v) for k, v in j.items()}


def readiness():
    k = db.rows("SELECT COUNT(*) n, COALESCE(MAX(id),0) m FROM runs WHERE system LIKE 'court%' AND error IS NULL")[0]
    key = (k["n"], k["m"])
    if _cache["key"] != key:
        try:
            import train_verifier
            cands, infos = train_verifier.load()
            pos = sum(c["y"] for c in cands)
            _cache.update(key=key, val={"available": True, "court_reviews": len(infos), "candidates": len(cands), "positives": pos,
                                        "negatives": len(cands) - pos, "families": len({c["grp"] for c in cands})})
        except ImportError:
            _cache.update(key=key, val={"available": False, "message": "Install scikit-learn: pip install -r requirements.txt"})
    v = dict(_cache["val"])
    if v.get("available"):
        v["ready"] = v["families"] >= 3 and v["positives"] >= 10 and v["negatives"] >= 10
        v["message"] = "Ready to train." if v["ready"] else "Not enough reviews yet: need at least 3 bug families and 10 real + 10 false-alarm candidates. Run court_r1 on more samples."
    return v


def sft_status():
    counts = {}
    for sp in ("train", "val", "test"):
        p = os.path.join(FT_DIR, f"{sp}.jsonl")
        counts[sp] = sum(1 for _ in open(p, encoding="utf-8")) if os.path.exists(p) else 0
    rep = os.path.join(FT_DIR, "training_report.json")
    adapter = "serving" if os.getenv("FT_MODERATOR_URL") and os.getenv("FT_MODERATOR_MODEL") else ("trained" if os.path.exists(rep) else "not trained")
    ev = os.path.join(FT_DIR, "moderator_eval.json")
    mf = os.path.join(FT_DIR, "manifest.json")
    return {"counts": counts, "adapter": adapter, "manifest": json.load(open(mf)) if os.path.exists(mf) else None, "training_report": json.load(open(rep)) if os.path.exists(rep) else None,
            "eval": json.load(open(ev)) if os.path.exists(ev) else None}


@router.get("/status")
async def status():
    return {"dataset": db.dataset_stats(), "key_ok": any(llm.is_configured(p) for p in config.PROVIDERS), "bench": _view(JOB["bench"]), "train": _view(JOB["train"]), "modeval": _view(JOB["modeval"]),
            "ready": readiness(), "model": db.latest_model(), "history": db.model_history(), "sft": sft_status(),
            "sandbox": {"docker": bool(shutil.which("docker")), "mode": os.getenv("CODECOURT_SANDBOX", "auto")}}


class GenReq(BaseModel):
    combos: int = Field(default=200, ge=0, le=5000)
    variants: int = Field(default=14, ge=3, le=60)


@router.post("/generate")
async def generate(req: GenReq):
    n = await asyncio.to_thread(datagen.generate, req.combos, 7, req.variants)
    return {"written": n, "dataset": db.dataset_stats()}


class BenchReq(BaseModel):
    systems: list[str]
    limit: int = Field(default=30, ge=0, le=10000)
    buggy: int | None = Field(default=None, ge=0, le=10000)      # e.g. 400 buggy samples ...
    clean: int | None = Field(default=None, ge=0, le=10000)      # ... plus 100 clean ones (false-alarm rate)
    repeat: int = Field(default=1, ge=1, le=5)
    sleep: float = Field(default=1.0, ge=0, le=60)


async def _bench_job(req):
    st = JOB["bench"]
    try:
        samples = benchmark.select(db.get_samples(), 1, req.limit, req.buggy, req.clean)
        tasks = [(s, sy, r) for s in samples for sy in req.systems for r in range(req.repeat)]
        st.update(total=len(tasks), done=0, errors=0, message="")
        for s, sy, r in tasks:
            if st["stop"]:
                st["log"].append("Stopped by user."); break
            if db.done(s["id"], sy, r):
                st["done"] += 1; continue
            st["current"] = f"{s['id']} · {sy}"
            res = await benchmark.one(s, sy, r)
            st["done"] += 1
            st["errors"] += 1 if res["err"] else 0
            st["log"].append(benchmark.fmt(res))
            await asyncio.sleep(req.sleep)
    except Exception as e:
        st["message"] = str(e)[:200]
    finally:
        st.update(running=False, finished=time.time(), current="")


@router.post("/benchmark/start")
async def bench_start(req: BenchReq):
    st = JOB["bench"]
    if st["running"]:
        raise HTTPException(409, "A benchmark is already running")
    bad = [s for s in req.systems if s not in SYSTEMS]
    if bad or not req.systems:
        raise HTTPException(422, f"Unknown systems: {bad}. Allowed: {list(SYSTEMS)}")
    if not any(llm.is_configured(p) for p in config.PROVIDERS):
        raise HTTPException(400, "No API key configured in config.py")
    st.update(running=True, stop=False, started=time.time(), finished=None, log=deque(maxlen=60), message="")
    asyncio.create_task(_bench_job(req))
    return {"started": True}


class ModEvalReq(BaseModel):
    sleep: float = Field(default=1.0, ge=0, le=30)


async def _modeval_job(req):
    st = JOB["modeval"]
    try:
        import moderator_benchmark as mb
        st["total"] = 3 * len(mb.CASES)
        def prog(msg):
            st["done"] += 1; st["log"].append(msg)
        report = await mb.run(("v1", "v2basic", "v2"), req.sleep, progress=prog)
        mb.save(report)
    except Exception as e:
        st["error"] = str(e)[:300]
    finally:
        st.update(running=False, finished=time.time())


@router.post("/moderator-eval/start")
async def modeval_start(req: ModEvalReq):
    """Run the Phase 1 vs Phase 2 moderator comparison on the hand-labelled cases (needs an API key; results are stored in the database)."""
    st = JOB["modeval"]
    if st["running"]:
        raise HTTPException(409, "Already running")
    if not any(llm.is_configured(p) for p in config.PROVIDERS):
        raise HTTPException(400, "No API key configured in config.py")
    st.update(running=True, error=None, started=time.time(), finished=None, done=0, log=deque(maxlen=40))
    asyncio.create_task(_modeval_job(req))
    return {"started": True}


@router.post("/correction-selfcheck")
async def correction_selfcheck():
    """No API key needed: runs the dataset's own reference fixes and buggy originals through the test harness to show the tests are fair."""
    import correction_eval
    return await asyncio.to_thread(correction_eval.selfcheck, db.get_samples())


@router.post("/benchmark/stop")
async def bench_stop():
    JOB["bench"]["stop"] = True
    return {"stopping": True}


def _train_thread():
    st = JOB["train"]
    try:
        import train_verifier
        import verifier
        rep = train_verifier.main(log=lambda m: st["log"].append(m))
        if rep is None:
            st["error"] = "Training did not run (see log)."
        verifier.reload()                                  # live reviews start using the new model immediately
    except Exception as e:
        st["error"] = str(e)[:300]
    finally:
        st.update(running=False, finished=time.time())
        _cache["key"] = None


@router.post("/train/start")
async def train_start():
    st = JOB["train"]
    if st["running"]:
        raise HTTPException(409, "Training is already running")
    r = readiness()
    if not r.get("available"):
        raise HTTPException(400, r["message"])
    st.update(running=True, error=None, started=time.time(), finished=None, log=deque(maxlen=80))
    asyncio.get_running_loop().run_in_executor(None, _train_thread)
    return {"started": True}


@router.post("/sft/export")
async def sft_export():
    import sft_data
    return await asyncio.to_thread(sft_data.export, FT_DIR)


class ClearReq(BaseModel):
    confirm: bool = False


@router.post("/clear-runs")
async def clear_runs(req: ClearReq):
    if not req.confirm:
        raise HTTPException(400, "Send {\"confirm\": true}")
    if JOB["bench"]["running"] or JOB["train"]["running"]:
        raise HTTPException(409, "Stop running jobs first")
    db.clear_runs(); _cache["key"] = None
    return {"cleared": True}
