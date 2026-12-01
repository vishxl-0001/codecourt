"""Pipeline orchestration: static analysis -> independent review -> debate -> verdict -> verification (+ controlled repair).

run_review() is an async generator that yields JSON-serialisable events, so the same code drives the web UI (SSE), the CLI,
the benchmark and the GitHub integration. The Orchestrator coordinates; the Moderator alone decides the verdict."""
import asyncio
from typing import AsyncIterator

import config
import languages
import moderator
import verify
from agents import AGENT_NAMES, agent_turn
from llm import label
from moderator import moderate
from schemas import Comment
from static_analysis import static_analysis


async def _run_agent(name, code, static, snapshot, round_no, language):
    try:
        return name, await agent_turn(name, code, static, snapshot, round_no, language), None
    except Exception as e:  # one failing agent must not kill the whole review
        return name, [], str(e)


async def run_review(code: str, language: str = "python", rounds: int | None = None, tests: str | None = None,
                     patterns: tuple = ()) -> AsyncIterator[dict]:
    rounds = config.DEBATE_ROUNDS if rounds is None else rounds
    rounds = max(0, min(2, rounds))                           # 0 = independent review only (used for ablations)

    static = await static_analysis(code, language)
    yield {"type": "static", "results": static, "tools": languages.available_tools(language).get(language, {}).get("installed", [])}

    transcript: list[Comment] = []
    for round_no in range(rounds + 1):                        # round 0 = independent review
        label_text = "Independent review" if round_no == 0 else f"Debate round {round_no}"
        yield {"type": "round_start", "round": round_no, "label": label_text}
        snapshot = list(transcript)                           # everyone sees the same prior state
        for name in AGENT_NAMES:
            yield {"type": "agent_start", "agent": name, "model": label(config.agent_model(name))}
        tasks = [asyncio.create_task(_run_agent(n, code, static, snapshot, round_no, language)) for n in AGENT_NAMES]
        for fut in asyncio.as_completed(tasks):               # stream as each agent finishes
            name, comments, error = await fut
            if error:
                yield {"type": "error", "agent": name, "message": error}
            transcript.extend(comments)
            for c in comments:
                yield {"type": "comment", "comment": c.model_dump()}
            yield {"type": "agent_done", "agent": name}

    yield {"type": "moderator_start", "model": label(config.MODERATOR)}
    try:
        verdict = await moderate(code, static, transcript)
        try:                                                  # optional learned verifier (experimental; off unless a model file exists)
            import verifier
            verdict = verifier.apply(verdict, [c.model_dump() for c in transcript], static)
        except Exception:
            pass
        yield {"type": "verdict", "verdict": verdict}
    except Exception as e:
        yield {"type": "error", "agent": "Moderator", "message": str(e)}
        return

    fixed, report = verdict.get("corrected_code", ""), None
    if fixed.strip() and getattr(config, "VERIFY_ENABLED", True):
        async def repair(fx, rep):
            return await moderator.repair(code, fx, rep, verdict.get("issues"))
        new_fixed, report = await verify.verify_with_repair(code, fixed, language, tests, patterns, repair, getattr(config, "VERIFY_REPAIR_ROUNDS", 1))
        if new_fixed != fixed:
            verdict["corrected_code"] = new_fixed
            yield {"type": "fix_update", "corrected_code": new_fixed}
        yield {"type": "verification", "result": report}
    try:                                                      # verification-aware final report (Verified / Partially verified / Failed / Not tested)
        yield {"type": "final_report", "report": moderator.final_report(verdict, report, code, language)}
    except Exception as e:
        yield {"type": "error", "agent": "Moderator", "message": f"final report failed: {e}"}
