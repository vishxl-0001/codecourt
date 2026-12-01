# Panel Q&A (answers match what the code really does)
**Why a trained verifier AND a fine-tuned moderator?** The verifier is a small classifier on agent-agreement features (cheap, calibrated, explainable). Fine-tuning teaches a language model the moderator's whole job. We compare both against the prompt moderator on unseen data.
**How do you avoid train/test leakage?** Splits are by bug family; a sample enters a split only if all its families are in it; the manifest records the overlap check (`sft_data.py`). The verifier uses grouped cross-validation.
**Is the fine-tuning done?** Only if `finetune/training_report.json` exists and `moderator_eval.json` shows a held-out comparison. Otherwise say: data, notebook and evaluation are ready, training is pending.
**Are labels trustworthy?** They come from synthetic templates with known bug lines, plus any real samples we add by hand. State this limitation.
**Is corrected code correct?** It is verified, not trusted: syntax, security warnings not increased, bug pattern gone, unit tests in a Docker sandbox (no network, no root, read-only, limits). Without Docker it is "partially verified".
**Why SQLite?** Zero setup for the demo; db.py isolates all SQL so PostgreSQL is a contained port.
**GitHub security?** Least-privilege token, HMAC-verified webhooks, dry-run default, automatic reviews opt-in, allow-list of repos, comments only on changed lines, never merges, tokens never returned or logged.
**Does debate/RAG help?** Measured by ablations (court_r0 vs r1/r2, court_r1 vs court_r1_norag) with confidence intervals and paired bootstrap. Report inconclusive results as inconclusive.
