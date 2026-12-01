# CodeCourt 2.0: multi-agent AI code review

Four specialist reviewers (Security, Performance, Readability, JuniorDev) review code independently, debate with evidence, and a Moderator
issues one verdict. The corrected code is then **verified** (syntax, security-warning delta, unit tests in a sandbox) instead of trusted.

## Run
```
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
export GROQ_API_KEY=...            # or paste it in config.py (never commit it)
python main.py                      # http://localhost:8000
```
Pages: `/` app · `/lab` experiments, training, fine-tuning status · `/benchmark` results with confidence intervals.  Tests: `pip install -r requirements-dev.txt && pytest -q`

## Feature status (honest)
| Area | Status |
|---|---|
| 4 agents + moderator + orchestrator, structured output (line, evidence, CWE, confidence), hallucinated-line removal, evidence-based debate | Implemented, tested with a **simulated** LLM. Real-model quality not measured yet |
| RAG (36 curated CWE/OWASP/best-practice entries, BM25) | Implemented. Effect on accuracy **unmeasured**: use the `court_r1_norag` ablation |
| Verification engine + repair loop | Implemented and tested (local sandbox). The **Docker** sandbox command is built and checked but **not run** (no Docker here) |
| Learned verifier (trained classifier, grouped CV, learning curve) | Implemented and tested on simulated data. Real numbers need real benchmark runs |
| Moderator fine-tuning | Data builder (leakage-free split), Colab QLoRA notebook, evaluation harness, serving client: **written. No training run has happened. The adapter does not exist yet** |
| GitHub: PR / commit / file review, webhook with signature check, inline comments on changed lines | Implemented, tested against a **mock** GitHub only. Token auth only; OAuth / GitHub App JWT **not implemented**. Never merges |
| Languages: Python, JS, TS, C, C++, Java, Go, PHP | Tool runners for each; only the tools installed on your machine run, others are reported as skipped. Python/JS/TS/C verified here; Java/Go/PHP runners untested; Checkstyle, SpotBugs, golangci-lint, clang-tidy not integrated |
| Dependency vulnerabilities (OSV.dev) | Implemented, tested with a mock |
| Database | SQLite (`db.py`). **PostgreSQL / users / repositories tables not implemented** (db.py is the only module to port) |
| Auth + rate limiting, input validation, health check, logging, retention (`/api/history/purge`, code not stored unless `STORE_CODE=1`) | Implemented, tested |
| Docker, Compose, GitHub Actions CI | Files written, **not run here** |
| Dashboard redesign (dark mode, search/filter, export, repo picker) | **Not done**: the main app was extended (verification status, confidence), plus the new Lab and Results pages |

## Workflow
1. `python datagen.py --generate --combos 100` then add real bugs with `--import-json`.
2. Lab page or `python benchmark.py --systems baseline court_r0 court_r1 court_r2 court_r1_norag --limit 100 --sleep 2`
3. `python train_verifier.py` (or Lab > Train). 4. `python sft_data.py`, run `notebooks/finetune_moderator.ipynb` in Colab, serve the model, set `FT_MODERATOR_URL/MODEL`, run `python eval_moderator.py` and `--systems court_r1 court_r1_ft`.
Set `MODERATOR = PRIMARY` in config.py for a fair comparison. See `.env.example` for every environment variable, `docs/` for the roadmap and panel Q&A.

## GitHub setup
Create a fine-grained token (Contents: read, Pull requests: read+write). Set `GITHUB_TOKEN`. Try a dry run first:
`curl -X POST localhost:8000/api/github/review-pr -H 'Content-Type: application/json' -d '{"repo":"owner/name","number":1}'` (nothing is posted unless `"post": true`).
For webhooks set `GITHUB_WEBHOOK_SECRET`, point the repo webhook (pull_request events) to `/api/github/webhook`, and enable `GITHUB_AUTO_REVIEW=1`.

## Security notes
Keys come from the environment. Webhooks are HMAC-verified. Submitted code is never executed outside a sandbox; with no Docker, tests are skipped (`CODECOURT_SANDBOX=local` is NOT isolated: trusted code only). Tokens are never logged or returned.


## Phase 2 (evidence-based Moderator, correction evaluation, GitHub UI)
See docs/PHASE2_VIVA.md for status, run order, the Phase 1 vs Phase 2 table and viva Q&A.
New: moderator.py (v2), correction_eval.py, moderator_cases.py, moderator_benchmark.py, tests/test_phase2.py; endpoints /api/platform, /api/rag/search, /api/github/status, /api/github/demo, /api/lab/moderator-eval/start, /api/lab/correction-selfcheck.
Switch back to the Phase 1 moderator with MODERATOR_VERSION=v1.

Phase 2.1: moderator appeal + gap-check stages (MODERATOR_APPEAL, MODERATOR_GAP_SCAN), GitHub review desk (suggestions, quality gate, selective posting), redesigned Results page, trimmed Lab. See docs/PHASE2_VIVA.md sections 7-8.
