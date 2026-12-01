# CodeCourt 2.0 Phase 2: what was built, how to run it, how to defend it

## 1. Honest status (read first)
| Item | Status |
|---|---|
| Evidence-based Moderator (`moderator.py`) | Implemented; logic covered by unit tests with a simulated LLM. **Not yet measured with a real model.** |
| Moderator Decision Report (main page, tab 3) | Implemented; rendered and checked in a real browser with real moderator output. |
| Verification-aware final report | Implemented (`moderator.final_report`), tested. |
| Correction metrics (`correction_eval.py`) | Implemented and wired into the benchmark; skipped checks are never counted as passes. |
| Moderator benchmark (`moderator_cases.py`, `moderator_benchmark.py`) | 11 hand-labelled cases, 27 findings. Labels are validated by execution. **Run it yourself for real numbers.** |
| GitHub: preview, post, status, simulated demo, post log | Implemented and tested against a mocked GitHub API. **Not validated on a real repository until you post once** (the UI shows "not yet validated" until a real post succeeds). |
| Docker sandbox | The Compose file still does not give the app container Docker access. Run `python main.py` on a machine with Docker, or unit tests are reported as *skipped*. |
| Fine-tuned moderator / learned verifier | Not trained. Moved under "Experimental" in the Lab. |
| Every benchmark number | None are stored in the ZIP. They appear only after you run the Lab. |

## 2. Run order (about 20 minutes plus API time)
1. `pip install -r requirements.txt -r requirements-dev.txt` then `pytest -q` (all tests must pass).
2. Put an API key in `config.py` (or env). For a fair benchmark set `MODERATOR = PRIMARY` there.
3. `python main.py` on a machine with Docker installed (sandboxed tests) and open http://localhost:8000
4. **Lab** (`/lab`): Generate dataset -> "Check the unit tests are fair" -> run benchmark with *baseline* and *court_r1* (and *court_r1_modv1*) on ~40 samples -> run the moderator comparison.
5. **Results** (`/benchmark`) now shows detection metrics, corrected-code metrics and the Phase 1 vs Phase 2 moderator table.
6. GitHub: set `GITHUB_TOKEN` (fine-grained: Contents read, Pull requests read+write) and use a *test* repository. Preview first, then Post once. Keep a screenshot: that is your proof.

## 3. Phase 1 vs Phase 2 Moderator
| Phase 1 | Phase 2 (where in code) |
|---|---|
| Consolidates agent findings | Every finding gets an id and its own decision: accepted / rejected / merged / uncertain + reason (`SYSTEM_V2`, `normalise_v2`) |
| Removes duplicates | Explicit `merged_into`, validated (no self-merge, no merge into a rejected finding) |
| Resolves disagreements | Rebuttals are attached to the finding they answer; **every contested finding is forced into the conflict list** even if the model forgot it |
| Assigns severity | `severity_reason` and `category` per issue |
| Generates corrected code | Explained change list + deterministic diff check: lines changed, changes far from any issue, function signatures kept (`analyse_correction`) |
| AI health score | Labelled as an opinion; measured metrics live separately on the Results page |
| Verification separate | Final report = Verified / Partially verified / Failed / Not tested; a failed fix can never stay "approve" (`final_report`) |

Key idea for the panel: **the LLM proposes, plain Python audits.** Code checks that every finding has a decision, that "accepted" has evidence we can verify (quote found in the code or a static-analysis hit), that issues agree with decisions, and that merges are valid.

## 4. Metrics in one place
* Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1 = 2PR/(P+R) (`features.score_issues`, `db._prf`). TP = a critical/warning issue within 2 lines of a labelled bug. False-alarm rate = clean samples where the system reported anything.
* Correction test pass rate = corrections passing tests / corrections whose tests actually ran (`correction_eval.aggregate`). Skipped tests are in neither number.
* Correction success = no check failed AND tests or the bug-pattern check really passed.
* Moderator metrics are defined at the top of `moderator_benchmark.py`.

## 5. Likely viva questions
**Why not just trust the model's confidence?** One correct agent can be right against three wrong ones. The moderator is told to test rebuttals against the code, and Python verifies evidence independently.
**What stops the moderator inventing evidence?** `quote_in_code` and static-analysis checks; ungrounded "accepted" is downgraded to uncertain (switch: `MODERATOR_ENFORCE_EVIDENCE`).
**Does passing syntax mean the fix is correct?** No. The report says "Partially verified" and names what did not run.
**Is the comparison fair?** Same model for baseline and agents (`MODERATOR = PRIMARY`), same samples, same verifier. The baseline gets one attempt and no repair loop; say this openly.
**Why are some bug families judged by pattern only?** Their behaviour cannot be unit-tested without extra packages. The self-check lists tests that cannot tell buggy from fixed (`weak_tests`).
**Only 11 moderator cases?** Yes, deliberately small so each label is defensible; differences of one case are not significant. Add cases in `moderator_cases.py`.
**Is the sandbox safe?** Docker mode: no network, 256 MB, 0.5 CPU, read-only, non-root, no capabilities. `local` mode is not isolated and is for trusted code only.
**Was GitHub tested?** Against a mocked API in the test-suite; the UI shows whether a real post has succeeded.
**Why no vector RAG / fine-tuning?** Out of scope by design; BM25 over 20 CWE/OWASP entries is explainable and sufficient.

## 6. Final benchmark protocol (400+ buggy samples) and how to conclude
Dataset: Lab step 1 with **14 variants and 200 two-bug files** gives 410 buggy + 410 clean samples (610 labelled bugs). Variants change names only, so say "consistency across 410 files", not "410 different bug types". The self-check (Lab, no API key) executed on this set: reference fixes passed 192 of 192 tests; tests caught the unfixed bug in 159; 33 behaviour-only tests (`except`, `member`, some combos) cannot tell buggy from fixed; 218 samples have no unit test and are judged by the bug-pattern check.

Run (resumable; raising the numbers later only adds samples):
```
python datagen.py --generate --variants 14 --combos 200
python benchmark.py --systems baseline court_r1 court_r1_modv1 court_r1_noenf --buggy 400 --clean 100 --sleep 1
python moderator_benchmark.py
```
Cost: each CodeCourt review is about 10 LLM calls, so 500 samples x 3 CodeCourt systems is roughly 15,000 calls (baseline 500). Free tiers rate-limit: run in batches (`--buggy 100`, then 200, then 400) and set `MODERATOR = PRIMARY` for fairness.

How to read the result (Results page, "Why was recall lost?"):
| If you see | Conclusion |
|---|---|
| `agents_missed` is the biggest share | Recall is limited by the four reviewers, not the moderator. Improve agent prompts/RAG, or accept it. |
| `evidence_downgrade` large, and `court_r1_noenf` has clearly higher recall | The Phase 2 safeguard costs recall. Report the precision/recall trade-off, or relax the rule. |
| `moderator_rejected` large | The moderator is too strict; compare with `court_r1_modv1`. |
| `court_r1` and `court_r1_modv1` close | Phase 2's gain is explainability and fix quality, not detection. Say so. |
Use the 95% intervals and the paired comparison: a difference is real only if the interval excludes 0.

## 7. Moderator methodology upgrade (same model, no training)
Phase 2 now judges in three stages, all with the same 120b model through the API:
1. **Adjudication**: every finding gets accepted / rejected / merged / uncertain with a reason. Findings carry objective signals (quote found in the code, static-analysis hit, CWE/OWASP knowledge-base match on the code line, other agents at the same place, agree/rebut). Quote matching ignores whitespace and quote style, which removes a source of wrongful downgrades.
2. **Appeal**: rejected or uncertain findings that have independent support are re-examined once. An overturn is accepted only if the moderator quotes code that really exists.
3. **Gap check**: the moderator looks for real problems no agent reported. Each needs a line number and a quote that exists at that line; findings near an already reported issue are discarded. If new issues are added the corrected code is extended and re-verified.
Plus a **severity floor**: a serious finding backed by static analysis or the knowledge base cannot be reduced to a mere suggestion.
Every stage is wrapped so a failure falls back to the earlier result; a review never breaks because an extra stage failed.
Ablations to run: `court_r1_modv1` (Phase 1) vs `court_r1_basic` (stage 1 only) vs `court_r1` (all stages) vs `court_r1_noenf` (evidence rule off). These are hypotheses until measured: the logic is unit-tested with scripted model output, not proven to raise recall.

## 8. GitHub review desk
Paste a PR link or load open PRs -> Review (nothing is posted) -> read every comment as GitHub would show it -> untick any -> Post. Features: one-click ```suggestion``` blocks (only for fixes that passed verification and only inside the PR diff), quality-gate commit status (needs the Commit statuses: write permission), skipping comments already left on earlier commits, stored review history, `post-selected` refuses if the PR has new commits. The simulated demo never counts as a real GitHub success. Token permissions: Contents read, Pull requests read+write, Commit statuses write.
