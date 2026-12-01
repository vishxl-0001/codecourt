# Audit and 14-day plan
**Audit of the starting point:** done = pipeline, streaming UI, static analysis (Python), evaluation script. Partial = benchmark (synthetic only), moderator (prompt only). Missing = verification, RAG, GitHub, multi-language, auth, tests, deployment files.
**Now built (see README table).** Priority for the remaining days, in order:
| Days | Task | Owner |
|---|---|---|
| 1-2 | Install Docker, run the full test suite, set keys, generate dataset, add 15-20 REAL bugs (BugsInPy / PySecDB) | M1 |
| 2-6 | Benchmark nightly: baseline, court_r0, court_r1, court_r2, court_r1_norag (100+ samples each) | M5 |
| 3-7 | Prompt tuning from benchmark errors; mixed-model experiment | M2 |
| 6-8 | Train verifier on real runs; read the learning curve; ablation write-up | M3 |
| 7-9 | **Fine-tune in Colab** (sft_data.py, notebook), serve, `eval_moderator.py`, `court_r1_ft` | M3 + M2 |
| 8-10 | Real GitHub dry run on a test repo, then webhook demo | M4 |
| 10-12 | Report, slides, demo rehearsal, backup screen recording | all |
Cut if time runs out: PostgreSQL, OAuth, extra languages. Never cut: honest evaluation and the fine-tuning run itself.
