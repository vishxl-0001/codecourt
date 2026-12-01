"""Simulated reviewers/moderator for plumbing tests ONLY. The numbers it produces are NOT results."""
import json, random, re
DANGER = ["os.system","pickle.loads","eval(","hashlib.md5","yaml.load(",'API_KEY = "sk','query = "SELECT','open("/var/data/"',"range(1, len(","best = 0","return total / len(","bucket=[]","f = open(","except:","if item not in seen"]
SEC = ["os.system","pickle.loads","eval(","md5","yaml.load(","API_KEY","SELECT"]
rnd = random.Random(3)
def parse_code(u): return {int(m.group(1)): m.group(2) for m in re.finditer(r"^\s*(\d+): (.*)$", u.split("STATIC")[0], re.M)}
def danger_lines(code): return {n for n, l in code.items() if any(d in l for d in DANGER)}
async def fake(cfg, system, user, max_tokens=2000, temperature=0.3):
    import llm; llm.CALLS += 1
    code = parse_code(user); danger = [n for n, l in code.items() if any(d in l for d in DANGER)]
    if system.startswith("You are the Moderator performing an APPEAL"):
        items = json.loads(user.split("FINDINGS TO RE-EXAMINE:\n")[1]); code = parse_code(user)
        return json.dumps({"appeals": [{"finding_id": i["finding_id"], "outcome": "overturn" if i["line"] in danger_lines(code) else "uphold", "evidence": code.get(i["line"], "").strip(), "reason": "simulated"} for i in items]})
    if system.startswith("You are the Moderator performing a GAP CHECK"):
        code = parse_code(user); rep = json.loads(user.split("REPORTED:\n")[1]); have = [r["line"] for r in rep if r["line"] is not None]
        miss = [{"line": n, "evidence": l.strip(), "level": "warning", "category": "security", "title": "missed", "explanation": "e", "fix": "f", "severity_reason": "simulated"}
                for n, l in sorted(code.items()) if any(d in l for d in DANGER) and all(abs(n - h) > 2 for h in have)]
        return json.dumps({"missed": miss[:4]})
    if system.startswith("You fix code. The file below is an already corrected version"):
        return json.dumps({"corrected_code": user.split("ALREADY CORRECTED FILE:\n")[1].split("\n\nADDITIONAL FIXES")[0]})
    if system.startswith("You fix code"):
        return json.dumps({"corrected_code": "\n".join(l for n, l in sorted(code.items()) if not any(d in l for d in DANGER)) or "x = 1"})
    if "Moderator of a code review panel" in system and "FINDINGS (to adjudicate)" in user:        # Phase 2 moderator (simulated adjudication)
        finds = json.loads(user.split("FINDINGS (to adjudicate):\n")[1].split("\n\nOPINIONS")[0]); decisions, issues, first = [], [], {}
        for f in finds:
            real = f["line"] in danger
            if real and f["line"] in first:
                decisions.append({"finding_id": f["id"], "decision": "merged", "reason": "same line, same cause", "evidence": "", "merged_into": first[f["line"]]})
            elif real:
                first[f["line"]] = f["id"]
                decisions.append({"finding_id": f["id"], "decision": "accepted", "reason": "dangerous pattern on this line", "evidence": code.get(f["line"], "")[:60], "merged_into": None})
                issues.append({"line": f["line"], "level": "critical", "category": "security", "title": "t", "explanation": "e", "fix": "f", "severity_reason": "simulated",
                               "finding_ids": [f["id"]], "raised_by": [f["agent"]]})
            else:
                decisions.append({"finding_id": f["id"], "decision": "rejected", "reason": "no evidence in code", "evidence": "", "merged_into": None})
        fixed = "\n".join(l for n, l in sorted(code.items()) if not any(d in l for d in DANGER))
        return json.dumps({"decisions": decisions, "issues": issues, "conflicts": [], "unresolved": [], "score": 50, "merge_recommendation": "request_changes", "summary": "s",
                           "correction": {"changes": [], "preserved": True, "preservation_note": "", "unresolved": []}, "corrected_code": fixed})
    if "Moderator of a code review panel" in system:
        disc = json.loads(user.split("FULL DISCUSSION:\n")[1]); by = {}
        for c in disc:
            if c["line"] is not None: by.setdefault(c["line"], set()).add(c["agent"])
        issues = [{"line": ln, "level": "critical" if len(a) >= 3 else "warning", "title": "t", "explanation": "e", "fix": "f", "raised_by": sorted(a)} for ln, a in sorted(by.items()) if len(a) >= 2 or rnd.random() < .25]
        fixed = "\n".join(l for n, l in sorted(code.items()) if not any(d in l for d in DANGER))
        return json.dumps({"issues": issues, "disagreements": [], "unresolved": [], "score": 50, "merge_recommendation": "request_changes", "summary": "s", "corrected_code": fixed})
    if "debate round" in system:
        me = re.search(r"You are the (\w+) reviewer", system).group(1); disc = json.loads(user.split("DISCUSSION SO FAR:\n")[1]); out = []
        for c in disc:
            if c["agent"] != me and c["line"] is not None and rnd.random() < .5:
                out.append({"line": c["line"], "severity": "warning", "message": "m", "evidence": "x", "confidence": .7, "reply_to": c["agent"], "stance": "agree" if c["line"] in danger else "rebut"})
        return json.dumps({"comments": out[:2]})
    if "reviewer on a code review panel" in system:
        out = [{"line": ln, "severity": rnd.choice(["critical", "warning"]), "message": "m", "evidence": "x", "cwe": "CWE-89", "confidence": .8, "reply_to": None, "stance": "new"} for ln in danger if rnd.random() < .7]
        if rnd.random() < .5 and code: out.append({"line": rnd.choice(list(code)), "severity": "suggestion", "message": "noise", "reply_to": None, "stance": "new"})
        if rnd.random() < .2: out.append({"line": 9999, "severity": "warning", "message": "hallucinated line", "reply_to": None, "stance": "new"})
        return json.dumps({"comments": out})
    out = [{"line": ln, "level": "warning", "title": "t"} for ln in danger if rnd.random() < .6]
    return json.dumps({"issues": out, "corrected_code": "\n".join(l for n, l in sorted(code.items()) if not any(d in l for d in DANGER))})
async def fake_static(code, language):
    return [{"tool": "bandit", "line": n, "severity": "HIGH", "message": "x"} for n, l in enumerate(code.splitlines(), 1) if any(d in l for d in SEC)]
def install():
    import agents, moderator, llm, orchestrator
    agents.complete = moderator.complete = llm.complete = fake; orchestrator.static_analysis = fake_static
