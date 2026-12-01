"""
CodeCourt API server (v2).

  pip install -r requirements.txt     (set API keys in config.py or environment variables)
  python main.py                      ->  http://localhost:8000

Pages:      /  main app      /benchmark  results      /lab  experiments, training, fine-tuning status
Endpoints:  POST /review (SSE stream)   GET /health   GET /config   GET /api/history   GET /api/tools
            /api/lab/*  /api/github/*  /api/deps/check   (see README.md)
Auth and rate limiting are optional and configured only through environment variables (security.py)."""
import asyncio
import json
import logging
import os
import shutil
import time
from pathlib import Path

import uvicorn
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field

import config
import db
import deps
import github_integration
import lab
import languages
from agents import AGENT_NAMES
from llm import is_configured, label
from orchestrator import run_review
from schemas import ReviewRequest
from security import PROTECTED, auth_enabled

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("codecourt")
BASE = Path(__file__).parent
app = FastAPI(title="CodeCourt", version="2.0")
_default_origins = ["http://localhost:8000", "http://127.0.0.1:8000"]
if os.getenv("RENDER_EXTERNAL_URL"):
    _default_origins.append(os.getenv("RENDER_EXTERNAL_URL").rstrip("/"))
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS_ORIGINS", ",".join(_default_origins)).split(","),
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type", "X-API-Key", "X-GitHub-Token"])
app.include_router(lab.router)
app.include_router(github_integration.router)
app.include_router(github_integration.webhook_router)
app.include_router(deps.router)


def _page(name):
    async def page():
        return FileResponse(BASE / "static" / name)
    return page


for route, f in (("/", "index.html"), ("/benchmark", "benchmark.html"), ("/lab", "lab.html")):
    app.get(route, include_in_schema=False)(_page(f))


@app.get("/health")
async def health():
    try:
        db.rows("SELECT 1")
        ok = True
    except Exception:
        ok = False
    return {"status": "ok" if ok else "degraded", "database": ok, "providers_configured": sum(is_configured(p) for p in config.PROVIDERS),
            "auth_enabled": auth_enabled(), "version": "2.0"}


@app.get("/config")
async def get_config():
    agents = [{"name": n, "model": label(config.agent_model(n))} for n in AGENT_NAMES] + [{"name": "Moderator", "model": label(config.MODERATOR)}]
    return {"ready": any(is_configured(p) for p in config.PROVIDERS), "mode": config.MODE, "rounds": config.DEBATE_ROUNDS, "agents": agents,
            "features": {"rag": getattr(config, "RAG_ENABLED", True), "verification": getattr(config, "VERIFY_ENABLED", True),
                         "moderator_backend": getattr(config, "MODERATOR_BACKEND", "prompt"), "auth": auth_enabled()}}


@app.get("/api/platform", dependencies=PROTECTED)
async def platform():
    """One status page for every CodeCourt 2.0 capability. Reports what is actually installed/configured, never what is merely in the code."""
    import rag
    tools = languages.available_tools()
    mode = os.getenv("CODECOURT_SANDBOX", "auto")
    docker = bool(shutil.which("docker"))
    sandbox = ("docker" if docker and mode in ("auto", "docker") else "local (NOT isolated)" if mode == "local" else "off" if mode == "off" else "unavailable")
    ds = db.dataset_stats()
    return {"version": "2.0", "moderator": {"version": getattr(config, "MODERATOR_VERSION", "v2"), "backend": getattr(config, "MODERATOR_BACKEND", "prompt"),
                                              "evidence_enforcement": getattr(config, "MODERATOR_ENFORCE_EVIDENCE", True), "model": label(config.MODERATOR)},
            "sandbox": {"mode": sandbox, "unit_tests_run": sandbox in ("docker", "local (NOT isolated)")},
            "languages": [{"language": k, "tools_installed": v["installed"]} for k, v in tools.items()],
            "rag": {"enabled": getattr(config, "RAG_ENABLED", True), "method": "BM25 keyword retrieval", "entries": len(rag._load())},
            "database": {"path_set": bool(os.getenv("CODECOURT_DB")), "reviews_logged": db.rows("SELECT COUNT(*) n FROM reviews")[0]["n"], "dataset": {k: ds[k] for k in ("samples", "buggy", "clean")},
                         "benchmark_runs": db.rows("SELECT COUNT(*) n FROM runs WHERE error IS NULL")[0]["n"]},
            "github": github_integration.status(), "api_security": {"api_keys": auth_enabled(), "rate_limit_per_min": int(os.getenv("RATE_LIMIT_PER_MIN", "60")), "input_limit_chars": 200000},
            "dependency_scanner": {"source": "OSV.dev (needs internet)", "endpoint": "/api/deps/check"}}


@app.get("/api/rag/search", dependencies=PROTECTED)
async def rag_search(q: str, role: str | None = None, k: int = 3):
    import rag
    return {"query": q[:200], "method": "BM25", "hits": rag.retrieve(q[:5000], role=role, k=max(1, min(k, 8)))}


@app.get("/api/tools", dependencies=PROTECTED)
async def tools():
    return languages.available_tools()


@app.post("/review", dependencies=PROTECTED)
async def review(req: ReviewRequest):
    async def stream():
        t0, verdict, vstatus = time.time(), None, None
        log.info("review started language=%s lines=%d", req.language, req.code.count("\n") + 1)       # never log the code itself
        next_ev = None
        try:
            it = run_review(req.code, req.language, req.rounds, req.tests).__aiter__()
            next_ev = asyncio.create_task(it.__anext__())
            while True:
                done, _ = await asyncio.wait({next_ev}, timeout=15.0)
                if not done:
                    yield ": keepalive\n\n"
                    continue
                try:
                    event = next_ev.result()
                except StopAsyncIteration:
                    next_ev = None
                    break
                if event["type"] == "verdict": verdict = event["verdict"]
                if event["type"] == "fix_update" and verdict: verdict["corrected_code"] = event["corrected_code"]
                if event["type"] == "verification": vstatus = event["result"]["status"]
                yield f"data: {json.dumps(event)}\n\n"
                next_ev = asyncio.create_task(it.__anext__())
        except Exception as e:  # e.g. no API key configured
            log.warning("review failed: %s", type(e).__name__)
            yield f"data: {json.dumps({'type': 'error', 'agent': 'System', 'message': str(e)})}\n\n"
        finally:
            if next_ev is not None and not next_ev.done():
                next_ev.cancel()
        if verdict is not None:
            try:
                db.log_review(req.language, "web", req.code, verdict, vstatus, time.time() - t0)
            except Exception:
                log.warning("could not save review history")
        yield 'data: {"type": "done"}\n\n'

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/benchmark/summary", dependencies=PROTECTED)
async def benchmark_summary():
    return db.summary()


@app.get("/api/benchmark/misses", dependencies=PROTECTED)
async def benchmark_misses(system: str, cause: str, limit: int = 6):
    import recall_diag
    if cause not in recall_diag.CAUSES:
        raise HTTPException(422, "unknown cause")
    return db.miss_examples(system, cause, limit)


@app.get("/api/benchmark/runs", dependencies=PROTECTED)
async def benchmark_runs(limit: int = 50):
    return db.rows("SELECT id, sample_id, system, rep, seconds, api_calls, tp, fp, fn, error FROM runs ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),))


@app.get("/api/history", dependencies=PROTECTED)
async def history(limit: int = 50):
    return db.review_history(max(1, min(limit, 500)))


class PurgeReq(BaseModel):
    days: int = Field(ge=0, le=3650)


@app.post("/api/history/purge", dependencies=PROTECTED)
async def purge(req: PurgeReq):
    """Retention control: delete stored review history older than N days (source code is not stored unless STORE_CODE=1)."""
    return {"deleted": db.purge_reviews(req.days)}


if __name__ == "__main__":
    uvicorn.run("main:app", host=config.HOST, port=config.PORT)
