"""
Benchmark: single-agent baseline vs full CodeCourt pipeline.

    python evaluate.py sample_dataset.json

A reported issue counts as a true positive if its line is within +/-2 lines of an
unmatched labeled bug. Only 'critical' and 'warning' issues are scored.
Precision = TP/(TP+FP), Recall = TP/(TP+FN). Results are saved to results.json.
Tip: free tiers are rate limited, so run a few samples at a time.
"""
import asyncio
import json
import sys

import config
from llm import complete
from orchestrator import run_review
from schemas import numbered, parse_json

TOL = 2
SYSTEM = ("You are a code reviewer. Report real bugs, security vulnerabilities and "
          "performance problems. Respond with ONLY valid JSON: "
          '{"issues":[{"line":int|null,"level":"critical|warning|suggestion","title":str}]}')


async def baseline(code):
    return parse_json(await complete(config.PRIMARY, SYSTEM, numbered(code))).get("issues", [])


async def codecourt(code, lang):
    async for ev in run_review(code, lang):
        if ev["type"] == "verdict":
            return ev["verdict"]["issues"]
    return []


def score(pred, bugs):
    pred = [p for p in pred if p.get("level") in ("critical", "warning")]
    left, tp = list(bugs), 0
    for p in pred:
        ln = p.get("line")
        hit = next((b for b in left if isinstance(ln, int) and abs(b["line"] - ln) <= TOL), None)
        if hit:
            left.remove(hit)
            tp += 1
    return tp, len(pred) - tp, len(left)


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


async def main(path):
    samples = json.load(open(path, encoding="utf-8"))
    tot = {"baseline": [0, 0, 0], "codecourt": [0, 0, 0]}
    for s in samples:
        for name, fn in (("baseline", lambda: baseline(s["code"])),
                         ("codecourt", lambda: codecourt(s["code"], s.get("language", "python")))):
            tp, fp, fn_ = score(await fn(), s["bugs"])
            tot[name] = [a + b for a, b in zip(tot[name], (tp, fp, fn_))]
            print(f"{s['id']:<20}{name:<11}TP={tp} FP={fp} FN={fn_}")
    print(f"\n{'system':<11}{'precision':>10}{'recall':>9}{'F1':>7}")
    out = {}
    for name, (tp, fp, fn_) in tot.items():
        p, r, f1 = prf(tp, fp, fn_)
        out[name] = {"tp": tp, "fp": fp, "fn": fn_, "precision": p, "recall": r, "f1": f1}
        print(f"{name:<11}{p:>10.2f}{r:>9.2f}{f1:>7.2f}")
    json.dump(out, open("results.json", "w"), indent=2)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "sample_dataset.json"))
