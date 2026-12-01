"""Compare the PROMPT-based moderator with the FINE-TUNED moderator on the held-out test set (finetune/test.jsonl).

  python eval_moderator.py --limit 60 --sleep 1

Both see exactly the same inputs. The fine-tuned backend is evaluated only if FT_MODERATOR_URL and FT_MODERATOR_MODEL are set.
Metrics: JSON validity, issue precision/recall/F1 (line match +-2), severity accuracy, verdict accuracy, duplicate rate,
corrected-code verification status. Results -> finetune/moderator_eval.json (shown on the Lab page). Nothing is estimated or invented."""
import argparse
import asyncio
import json
import os
import time

import config
import db
import features as F
import ft_client
import llm
import moderator
import verify
from schemas import parse_json

ROOT = os.path.dirname(os.path.abspath(__file__))


async def _generate(backend, system, user):
    if backend == "finetuned":
        return await ft_client.complete(system, user)
    return await llm.complete(config.MODERATOR, system, user, max_tokens=6000)


def score_one(pred, target, sample):
    t_lines = [{"line": i["line"], "severity": i["level"]} for i in target["issues"]]
    tp, fp, fn, _, so, sn = F.score_issues(pred.get("issues", []), t_lines)
    lines = sorted(F.as_int(i.get("line")) for i in pred.get("issues", []) if F.as_int(i.get("line")) is not None)
    dup = sum(1 for a, b in zip(lines, lines[1:]) if b - a <= 1)
    patterns = [b["pattern"] for b in sample["bugs"] if b["pattern"]]
    v = verify.verify(sample["code"], pred.get("corrected_code", ""), sample["language"], sample.get("tests"), patterns)["status"] if not sample["is_clean"] else None
    return {"tp": tp, "fp": fp, "fn": fn, "sev_ok": so, "sev_n": sn, "verdict_ok": int(pred.get("merge_recommendation") == target["merge_recommendation"]),
            "dup": dup, "n_pred": len(lines), "verify": v}


def aggregate(rows, n_total):
    tp, fp, fn = (sum(r[k] for r in rows) for k in ("tp", "fp", "fn"))
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    ver = [x["verify"] for x in rows if x["verify"]]
    sn = sum(x["sev_n"] for x in rows)
    return {"n": n_total, "json_valid_rate": len(rows) / n_total if n_total else 0, "precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
            "severity_acc": sum(x["sev_ok"] for x in rows) / sn if sn else None, "verdict_acc": sum(x["verdict_ok"] for x in rows) / len(rows) if rows else 0,
            "duplicate_rate": sum(x["dup"] for x in rows) / max(1, sum(x["n_pred"] for x in rows)),
            "verify": {s: ver.count(s) / len(ver) for s in ("passed", "partial", "failed", "not_tested")} if ver else None}


async def run(limit=0, sleep=0.0, out_dir=os.path.join(ROOT, "finetune")):
    path = os.path.join(out_dir, "test.jsonl")
    if not os.path.exists(path):
        return {"error": "finetune/test.jsonl not found. Run: python sft_data.py"}
    test = [json.loads(l) for l in open(path, encoding="utf-8")][: limit or None]
    samples = {s["id"]: s for s in db.get_samples()}
    backends = ["prompt"] + (["finetuned"] if ft_client.configured() else [])
    res = {}
    for b in backends:
        rows = []
        for ex in test:
            sysm, usr, tgt = (m["content"] for m in ex["messages"])
            try:
                pred = moderator.normalise(parse_json(await _generate(b, sysm, usr)))
            except Exception:
                continue                                    # invalid JSON / backend error counts against json_valid_rate
            rows.append(score_one(pred, json.loads(tgt), samples[ex["sample"]]))
            await asyncio.sleep(sleep)
        res[b] = aggregate(rows, len(test))
    report = {"created": time.time(), "n_test": len(test), "backends": res, "finetuned_evaluated": "finetuned" in res,
              "note": "finetuned is only evaluated when FT_MODERATOR_URL/FT_MODERATOR_MODEL are set; otherwise the adapter has not been tested."}
    json.dump(report, open(os.path.join(out_dir, "moderator_eval.json"), "w"), indent=2)
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--limit", type=int, default=0); ap.add_argument("--sleep", type=float, default=1.0)
    a = ap.parse_args()
    print(json.dumps(asyncio.run(run(a.limit, a.sleep)), indent=2))
