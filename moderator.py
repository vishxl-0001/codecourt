"""Stage 5: the Moderator resolves disagreements and issues the final verdict.
Two interchangeable backends behind the same interface:  "prompt" (a general LLM + this system prompt, default)  and
"finetuned" (your LoRA-fine-tuned model served via ft_client). Select with config.MODERATOR_BACKEND."""
import ast
import difflib
import json
import re

import config
import ft_client
from llm import complete
from schemas import numbered, parse_json

MERGE_OPTIONS = ("approve", "approve_with_suggestions", "request_changes", "block")

SYSTEM_V1 = (
    "You are the Moderator of a code review panel (Security, Performance, Readability, JuniorDev). Read the full discussion. Resolve disagreements "
    "using evidence from the code and the static analysis, drop unsupported or false-positive findings, merge duplicates, and produce ONE prioritized "
    "verdict (at most 8 issues, each explanation under 30 words). Assign severity by real impact and prioritize security and correctness issues. "
    "Give a code health score from 0 (dangerous) to 100 (excellent). "
    f"merge_recommendation must be one of: {', '.join(MERGE_OPTIONS)}. List genuinely unresolved disagreements in 'unresolved'. "
    "corrected_code must be the COMPLETE corrected source file (not a diff, no line-number prefixes, no markdown fences) with every critical and "
    "warning issue fixed, existing behaviour otherwise preserved, and function names and signatures UNCHANGED. "
    "Respond with ONLY valid JSON. Schema: "
    '{"issues":[{"line":int|null,"level":"critical|warning|suggestion","title":str,"explanation":str,"fix":str,"raised_by":[str]}],'
    '"disagreements":[{"topic":str,"resolution":str}],"unresolved":[{"topic":str,"positions":str}],'
    '"score":int,"merge_recommendation":str,"summary":str,"corrected_code":str}'
)


SYSTEM = SYSTEM_V1          # name kept for sft_data.py (fine-tuning examples use the Phase 1 format)


def _d(c):
    return c if isinstance(c, dict) else c.model_dump()


def build_user_prompt(code, static, transcript):
    """The moderator's input. Also used to build fine-tuning examples, so training and production prompts are identical."""
    disc = [{"agent": c["agent"], "round": c["round"], "line": c["line"], "severity": c["severity"], "message": c["message"],
             "reply_to": c.get("reply_to"), "stance": c.get("stance")} for c in map(_d, transcript)]
    return f"CODE:\n{numbered(code)}\n\nSTATIC ANALYSIS:\n{json.dumps(static[:15])}\n\nFULL DISCUSSION:\n{json.dumps(disc)}"


def normalise(data):
    for issue in data.get("issues", []):
        if issue.get("level") not in ("critical", "warning", "suggestion"):
            issue["level"] = "suggestion"
    if data.get("merge_recommendation") not in MERGE_OPTIONS:
        data["merge_recommendation"] = "request_changes"
    try:
        data["score"] = max(0, min(100, int(data.get("score", 50))))
    except (TypeError, ValueError):
        data["score"] = 50
    for k in ("issues", "disagreements", "unresolved"):
        data.setdefault(k, [])
    data.setdefault("summary", "")
    code = str(data.get("corrected_code") or "").strip()
    data["corrected_code"] = re.sub(r"^```[a-zA-Z]*\n|\n```$", "", code)
    return data


async def _call(system, user, backend):
    if backend == "finetuned":
        try:
            return await ft_client.complete(system, user)
        except Exception:
            if not getattr(config, "MODERATOR_FALLBACK", True):
                raise
    return await complete(config.MODERATOR, system, user, max_tokens=6000)


# =====================================================================================================================
# PHASE 2: Evidence-Based Moderator (v2)
# Phase 1 asked the model for one consolidated verdict. v2 makes the moderator adjudicate EVERY finding individually
# (accepted / rejected / merged / uncertain, with a reason), and then plain Python code checks the model's answer:
#   - every finding gets a decision (missing ones become "uncertain"),          - merge targets must exist,
#   - "accepted" needs evidence we can verify (quote found in the code OR a static-analysis hit nearby),
#   - issues are consistent with decisions (an issue built only on rejected findings is dropped),
#   - every contested finding appears in the conflict list,                     - the corrected code is diffed and its signatures checked.
# The LLM proposes, the code audits. That is what makes the decisions "evidence-based" and testable without an LLM.
# =====================================================================================================================
DECISIONS = ("accepted", "rejected", "merged", "uncertain")
CATEGORIES = ("security", "correctness", "performance", "readability")
TOL = 2
VERIFICATION_LABELS = {"passed": "Verified", "partial": "Partially verified", "failed": "Failed", "not_tested": "Not tested"}

SYSTEM_V2 = (
    "You are the Moderator of a code review panel (Security, Performance, Readability, JuniorDev). You are a judge, not a summariser. "
    "You receive the numbered CODE, objective STATIC ANALYSIS, every FINDING (each has an id such as F3) and the OPINIONS (agree / rebut) agents gave about them. "
    "Each finding carries automatic 'checks': whether its quoted evidence really appears in the code and whether static analysis points at the same lines. "
    "STEP 1 - decide EVERY finding id exactly once: accepted (genuinely present in the code and supported by evidence), rejected (not present, exaggerated, "
    "or prevented by the code itself), merged (same root cause as another finding: set merged_into to the id of the finding that is kept) or uncertain "
    "(cannot be decided from this code, e.g. it depends on code you cannot see). Always give a short reason that points at the actual code. "
    "The checks also list objective signals: static_support, kb_support (the code line matches a CWE/OWASP entry), agents_same_place and agree/rebut. A finding with such support must not be rejected without naming the exact code that refutes it. "
    "NEVER decide by counting agents or trusting 'confidence': one correct agent beats three wrong ones. When an agent rebuts a finding by saying the code is "
    "protected (for example by a validation check), read that code and test whether the protection truly blocks the attack or failure; accept or reject on that evidence. "
    "STEP 2 - write one issue per distinct root cause (at most 10) from the accepted findings. Set level (critical|warning|suggestion) by real impact: potential damage, "
    "exploitability for security problems, effect on program correctness; give category (security|correctness|performance|readability) and severity_reason (one sentence "
    "explaining WHY this level). List the finding ids it covers in finding_ids. "
    "STEP 3 - for every disagreement between agents, add a conflicts entry (topic, finding_ids, positions, resolution, outcome = accepted|rejected|uncertain, evidence). "
    "STEP 4 - corrected_code must be the COMPLETE corrected source file (no diff, no line-number prefixes, no markdown fences) fixing every critical and warning issue, "
    "changing as little unrelated code as possible, keeping function names, parameters and return behaviour UNCHANGED. Explain it in correction: "
    "changes = [{issue, change, reason}], preserved (true only if existing functions and interfaces are intact), preservation_note, unresolved (list of strings). "
    "Give score 0-100 (an opinion about code health, not a measured accuracy) and merge_recommendation, one of: " + ", ".join(MERGE_OPTIONS) + ". "
    "Respond with ONLY valid JSON. Schema: "
    '{"decisions":[{"finding_id":str,"decision":"accepted|rejected|merged|uncertain","reason":str,"evidence":str,"merged_into":str|null}],'
    '"issues":[{"line":int|null,"level":"critical|warning|suggestion","category":str,"title":str,"explanation":str,"fix":str,"severity_reason":str,"finding_ids":[str],"raised_by":[str]}],'
    '"conflicts":[{"topic":str,"finding_ids":[str],"positions":str,"resolution":str,"outcome":"accepted|rejected|uncertain","evidence":str}],'
    '"unresolved":[{"topic":str,"positions":str}],"score":int,"merge_recommendation":str,"summary":str,'
    '"correction":{"changes":[{"issue":str,"change":str,"reason":str}],"preserved":bool,"preservation_note":str,"unresolved":[str]},"corrected_code":str}'
)


def _norm(s):
    """Compare code ignoring whitespace, quote style and case: agents often quote x = "a" as x='a'."""
    return re.sub(r"[\s'\"`]+", "", str(s or "")).lower()


def quote_in_code(quote, code):
    q = _norm(quote)
    return len(q) >= 4 and q in _norm(code)


def quote_near_line(quote, code, line, tol=1):
    q, lines = _norm(quote), code.splitlines()
    if len(q) < 4 or line is None or not (1 <= line <= len(lines)):
        return False
    return q in _norm(" ".join(lines[max(0, line - 1 - tol): line + tol]))


def _kb_support(code, line):
    """Knowledge-base support: does the CODE LINE ITSELF match a CWE/OWASP entry (BM25, existing rag.py)? Uses only the code, never the agent's wording,
    so a hallucinated claim ("MD5 is used") cannot be supported by a line that does not contain it."""
    try:
        import rag
        lines = code.splitlines()
        if line is None or not (1 <= line <= len(lines)):
            return []
        return [h["id"] for h in rag.retrieve(lines[line - 1], k=2)]
    except Exception:
        return []


def _static_near(static, line, tol=TOL):
    if line is None:
        return []
    out = []
    for s in static or []:
        try:
            ln = int(s.get("line"))
        except (TypeError, ValueError):
            continue
        if abs(ln - line) <= tol:
            out.append(f'{s.get("tool", "?")}: {str(s.get("message", ""))[:80]}')
    return out


def index_findings(transcript, code="", static=()):
    """Give every comment an id. stance 'new' = a FINDING to adjudicate (F1, F2...). 'agree'/'rebut' = an OPINION (O1...) about a finding."""
    findings, opinions = [], []
    for c in map(_d, transcript):
        if (c.get("stance") or "new") == "new":
            f = dict(c, id=f"F{len(findings) + 1}")
            f["checks"] = {"quote_in_code": quote_in_code(c.get("evidence"), code), "quote_near_line": quote_near_line(c.get("evidence"), code, c.get("line")),
                           "static_support": _static_near(static, c.get("line")), "kb_support": _kb_support(code, c.get("line"))}
            findings.append(f)
        else:
            opinions.append(dict(c, id=f"O{len(opinions) + 1}"))
    for f in findings:                                       # how many OTHER agents independently reported the same place?
        same = {g["agent"] for g in findings if g is not f and g["agent"] != f["agent"] and f.get("line") is not None and g.get("line") is not None and abs(g["line"] - f["line"]) <= TOL}
        f["checks"]["agents_same_place"] = sorted(same)
    for o in opinions:                                       # which finding is this opinion about?
        cands = [f for f in findings if f["agent"] == o.get("reply_to")]
        if o.get("line") is not None:
            near = [f for f in cands if f.get("line") is not None and abs(f["line"] - o["line"]) <= TOL]
            cands = sorted(near, key=lambda f: abs(f["line"] - o["line"])) or ([] if len(cands) != 1 else cands)
        o["target"] = cands[0]["id"] if cands else None
    for f in findings:
        f["checks"]["agree"] = sorted({o["agent"] for o in opinions if o["target"] == f["id"] and o["stance"] == "agree"})
        f["checks"]["rebut"] = sorted({o["agent"] for o in opinions if o["target"] == f["id"] and o["stance"] == "rebut"})
    return findings, opinions


def build_user_prompt_v2(code, static, findings, opinions):
    keep = ("id", "agent", "round", "line", "severity", "message", "cwe", "confidence", "evidence", "checks")
    fl = [{k: f.get(k) for k in keep} for f in findings]
    ol = [{"id": o["id"], "agent": o["agent"], "stance": o["stance"], "about": o["target"], "line": o.get("line"), "message": o["message"]} for o in opinions]
    return (f"CODE:\n{numbered(code)}\n\nSTATIC ANALYSIS:\n{json.dumps((static or [])[:15])}\n\n"
            f"FINDINGS (to adjudicate):\n{json.dumps(fl)}\n\nOPINIONS (agents agreeing or rebutting findings):\n{json.dumps(ol)}")


def _follow_merge(fid, decs):
    seen = set()
    while fid in decs and decs[fid]["decision"] == "merged" and fid not in seen:
        seen.add(fid)
        fid = decs[fid]["merged_into"]
    return fid if fid in decs and decs[fid]["decision"] != "merged" else None


def normalise_v2(data, findings, opinions, code, static=(), enforce=True):
    """Audit the model's answer. Returns a verdict dict that still has Phase 1 keys (issues, disagreements...) plus the Phase 2 report fields."""
    data = normalise(dict(data))                              # copy: never mutate the caller's dict
    by_id = {f["id"]: f for f in findings}
    decs = {}
    for d in data.get("decisions") or []:
        if not isinstance(d, dict):
            continue
        fid = str(d.get("finding_id", "")).strip().upper()
        if fid in by_id and fid not in decs:
            dec = str(d.get("decision", "")).strip().lower()
            decs[fid] = {"finding_id": fid, "decision": dec if dec in DECISIONS else "uncertain", "reason": str(d.get("reason") or "").strip() or "(no reason given)",
                         "evidence": str(d.get("evidence") or "")[:200], "merged_into": str(d.get("merged_into") or "").strip().upper() or None, "auto": False, "downgraded": False, "appeal": str(d.get("appeal") or "")}
    for fid in by_id:                                         # rule 1: nothing is silently dropped
        decs.setdefault(fid, {"finding_id": fid, "decision": "uncertain", "reason": "The moderator returned no decision for this finding.", "evidence": "",
                              "merged_into": None, "auto": True, "downgraded": False, "appeal": ""})
    for fid, d in decs.items():                               # rule 2: 'accepted' needs evidence we can check ourselves
        f = by_id[fid]
        d["grounded"] = bool(f["checks"]["quote_in_code"] or f["checks"]["static_support"] or quote_in_code(d["evidence"], code))   # kb_support informs but never grounds on its own
        if enforce and d["decision"] == "accepted" and not d["grounded"]:
            d.update(decision="uncertain", downgraded=True, reason=d["reason"] + " [Downgraded automatically: no quoted code or static-analysis hit supports this finding.]")
    for fid, d in decs.items():                               # rule 3: merges must point at a real, kept finding
        if d["decision"] != "merged":
            d["merged_into"] = None
            continue
        root = _follow_merge(d["merged_into"], decs) if d["merged_into"] != fid else None
        if root is None:
            d.update(decision="uncertain", merged_into=None, reason=d["reason"] + " [Merge target invalid, so the finding was kept as uncertain.]")
        elif decs[root]["decision"] == "rejected":
            d.update(decision="rejected", merged_into=None, reason=d["reason"] + f" [Duplicate of {root}, which was rejected.]")
        else:
            d["merged_into"] = root
    decisions = [decs[k] for k in sorted(decs, key=lambda x: int(x[1:]))]

    live = lambda fid: decs[fid]["decision"] in ("accepted", "merged")
    kept, used = [], set()
    for it in data.get("issues") or []:                       # rule 4: issues must agree with decisions
        if not isinstance(it, dict):
            continue
        ids = [str(x).strip().upper() for x in (it.get("finding_ids") or []) if str(x).strip().upper() in by_id]
        ln = _to_int(it.get("line"))
        if not ids and ln is not None:
            ids = [fid for fid, f in by_id.items() if f.get("line") is not None and abs(f["line"] - ln) <= TOL and live(fid)]
        states = {decs[i]["decision"] for i in ids}
        if ids and states <= {"rejected"}:
            continue                                          # built only on rejected findings
        it = dict(it, finding_ids=ids)
        if ids and not any(live(i) for i in ids):
            it.update(level="suggestion", uncertain=True)      # only uncertain support: shown, but not claimed as a bug
        objective = any(by_id[i]["checks"]["static_support"] or by_id[i]["checks"].get("kb_support") for i in ids if live(i))
        serious = any(by_id[i].get("severity") in ("critical", "warning") for i in ids if live(i))
        if it.get("level") == "suggestion" and not it.get("uncertain") and objective and serious:
            it["level"] = "warning"                           # severity floor: static analysis / knowledge base back a serious finding
            it["severity_reason"] = (str(it.get("severity_reason") or "") + " [Raised to warning: objective evidence (static analysis or knowledge base) supports a serious finding.]").strip()
        it["category"] = it.get("category") if it.get("category") in CATEGORIES else "correctness"
        it["severity_reason"] = str(it.get("severity_reason") or "").strip() or "(no justification returned)"
        it["raised_by"] = it.get("raised_by") or sorted({by_id[i]["agent"] for i in ids})
        used.update(i for i in ids if live(i))
        kept.append(it)
    covered = {i for it in kept for i in it["finding_ids"]}
    for fid in by_id:                                         # accepted findings never vanish
        root = decs[fid]["decision"] == "accepted"
        if root and fid not in covered and not any(decs[m]["merged_into"] == fid and m in covered for m in decs):
            f = by_id[fid]
            kept.append({"line": f.get("line"), "level": f.get("severity") if f.get("severity") in ("critical", "warning", "suggestion") else "suggestion",
                         "category": "security" if f.get("cwe") else "correctness", "title": str(f["message"])[:70], "explanation": decs[fid]["reason"], "fix": "",
                         "severity_reason": f"Taken from the {f['agent']} finding because the moderator accepted it but wrote no issue for it.", "finding_ids": [fid],
                         "raised_by": [f["agent"]], "auto": True})
    data["issues"] = kept[:12]

    contested = {}
    for o in opinions:
        if o["target"] and o["stance"] == "rebut":
            contested.setdefault(o["target"], []).append(o)
    conflicts, have = [], set()
    for c in data.get("conflicts") or []:
        if isinstance(c, dict):
            ids = [str(x).strip().upper() for x in (c.get("finding_ids") or []) if str(x).strip().upper() in by_id]
            out = str(c.get("outcome", "")).lower()
            conflicts.append({"topic": str(c.get("topic") or "Disagreement"), "finding_ids": ids, "positions": str(c.get("positions") or ""), "resolution": str(c.get("resolution") or ""),
                              "outcome": out if out in ("accepted", "rejected", "uncertain") else "uncertain", "evidence": str(c.get("evidence") or "")[:200]})
            have.update(ids)
    for fid, rebuttals in contested.items():                  # rule 5: every contested finding is reported as a conflict
        if fid not in have:
            f, d = by_id[fid], decs[fid]
            pos = f'{f["agent"]}: {f["message"]} | ' + " | ".join(f'{r["agent"]} rebuts: {r["message"]}' for r in rebuttals)
            conflicts.append({"topic": str(f["message"])[:80], "finding_ids": [fid], "positions": pos, "resolution": d["reason"],
                              "outcome": "uncertain" if d["decision"] == "merged" else d["decision"], "evidence": d["evidence"], "auto": True})
    data["conflicts"] = conflicts
    data["disagreements"] = [{"topic": c["topic"], "resolution": c["resolution"]} for c in conflicts]      # Phase 1 key, kept for old clients

    corr = data.get("correction") if isinstance(data.get("correction"), dict) else {}
    data["correction"] = {"changes": [x for x in (corr.get("changes") or []) if isinstance(x, dict)], "preserved": corr.get("preserved") if isinstance(corr.get("preserved"), bool) else None,
                          "preservation_note": str(corr.get("preservation_note") or ""), "unresolved": [str(u) for u in (corr.get("unresolved") or [])]}
    data["decisions"], data["findings"], data["opinions"] = decisions, findings, opinions
    data["decision_summary"] = {k: sum(1 for d in decisions if d["decision"] == k) for k in DECISIONS} | {"total": len(decisions)}
    data["version"] = "v2"
    return data


def _to_int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def _py_signatures(code):
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None
    return {n.name: [a.arg for a in n.args.args] for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def analyse_correction(original, fixed, issues, language="python"):
    """Deterministic facts about the correction (does not trust the model's own claim): size of the change, changes far from any accepted issue, signatures kept."""
    a, b = original.splitlines(), (fixed or "").splitlines()
    ops = [o for o in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if o[0] != "equal"]
    targets = [_to_int(i.get("line")) for i in issues if _to_int(i.get("line")) is not None and i.get("level") in ("critical", "warning") and not i.get("uncertain")]
    changed = sum(max(i2 - i1, j2 - j1) for _, i1, i2, j1, j2 in ops)
    outside = sum(max(i2 - i1, j2 - j1) for _, i1, i2, j1, j2 in ops if not any(i1 + 1 - 3 <= t <= max(i2, i1 + 1) + 3 for t in targets))
    out = {"changed_lines": changed, "changes_outside_issue_areas": outside, "signatures_preserved": None, "removed_functions": [], "changed_signatures": []}
    if language == "python" and fixed:
        old, new = _py_signatures(original), _py_signatures(fixed)
        if old is not None and new is not None:
            out["removed_functions"] = sorted(set(old) - set(new))
            out["changed_signatures"] = sorted(n for n in old if n in new and old[n] != new[n])
            out["signatures_preserved"] = not out["removed_functions"] and not out["changed_signatures"]
    return out


def final_report(verdict, verification, original="", language="python"):
    """Verification-aware final decision. Separates what the AI said from what was actually checked."""
    status = (verification or {}).get("status") or "not_tested"
    checks = (verification or {}).get("checks") or []
    ran = {c["name"]: c["status"] for c in checks}
    rec = verdict.get("merge_recommendation", "request_changes")
    notes, changed = [], False
    if status == "passed":
        notes.append("Syntax, security-count and the supplied unit tests passed. The tests only prove what they assert; they are not a proof of full correctness.")
    elif status == "partial":
        what = [n for n, s in ran.items() if s == "pass"]
        notes.append("Only these checks passed: " + (", ".join(what) or "none") + ". Unit tests did not run (none supplied or no sandbox), so behaviour is NOT confirmed. Passing syntax alone does not mean the code is correct.")
    elif status == "failed":
        bad = [f'{c["name"]} ({c["detail"]})' if c.get("detail") else c["name"] for c in checks if c["status"] == "fail"]
        notes.append("Verification FAILED: " + "; ".join(bad) + (f" after {verification.get('attempts')} repair attempt(s)." if (verification or {}).get("attempts") else "."))
        if rec in ("approve", "approve_with_suggestions"):
            rec, changed = "request_changes", True
            notes.append("Merge recommendation lowered because the corrected code did not pass verification.")
    else:
        notes.append("The corrected code was not verified.")
    fixed = verdict.get("corrected_code", "")
    corr = analyse_correction(original, fixed, verdict.get("issues", []), language) if fixed.strip() else None
    if corr and corr["signatures_preserved"] is False:
        notes.append("Interface check: function signatures changed or functions were removed: " + ", ".join(corr["removed_functions"] + corr["changed_signatures"]) + ".")
    unresolved = [u for u in verdict.get("unresolved", [])] + [d for d in verdict.get("decisions", []) if d["decision"] == "uncertain"]
    return {"verification_status": status, "verification_label": VERIFICATION_LABELS.get(status, status), "notes": notes, "merge_recommendation": rec, "merge_changed": changed,
            "correction_check": corr, "unresolved_count": len(unresolved), "attempts": (verification or {}).get("attempts", 0)}


async def moderate_v1(code, static, transcript):
    """Phase 1 moderator (unchanged behaviour). Kept so the benchmark can compare Phase 1 against Phase 2 on identical input."""
    user, backend, data = build_user_prompt(code, static, transcript), getattr(config, "MODERATOR_BACKEND", "prompt"), {}
    for attempt in range(2):
        raw = await _call(SYSTEM_V1, user, backend)
        try:
            data = parse_json(raw)
            break
        except ValueError:
            if attempt == 1:
                raise RuntimeError("Moderator returned malformed JSON twice.")
    return normalise(data)


SYSTEM_APPEAL = (
    "You are the Moderator performing an APPEAL REVIEW. Earlier you rejected, or left uncertain, the findings below, yet each has independent support "
    "(other agents, static analysis or the CWE/OWASP knowledge base). Re-read the numbered CODE and decide each one: overturn (the problem IS present in the code) or uphold "
    "(your earlier decision stands). To overturn you must quote the exact code (evidence) that shows the problem. To uphold, say which exact code prevents or refutes it. "
    "Never overturn merely because several agents agree: only the code decides. "
    'Respond with ONLY valid JSON: {"appeals":[{"finding_id":str,"outcome":"overturn|uphold","evidence":str,"reason":str}]}'
)
SYSTEM_GAP = (
    "You are the Moderator performing a GAP CHECK. The panel has already adjudicated the issues listed under REPORTED. Read the numbered CODE once more and list real problems "
    "(security vulnerabilities, bugs that make the program give wrong results or crash, serious performance problems) that are NOT covered by REPORTED. Be strict: every item needs "
    "the exact line number and an exact quote of that line of code; do not repeat or rephrase reported issues; no style opinions; at most 4 items; return an empty list if nothing is missing. "
    'Respond with ONLY valid JSON: {"missed":[{"line":int,"evidence":str,"level":"critical|warning","category":"security|correctness|performance","title":str,"explanation":str,"fix":str,"severity_reason":str}]}'
)
SYSTEM_EXTEND = ("You fix code. The file below is an already corrected version. Apply ONLY the additional fixes listed, keep everything else exactly as it is, and keep function names and "
                 'signatures unchanged. Respond with ONLY valid JSON: {"corrected_code": str}')


async def _llm_json(system, user, max_tokens):
    for _ in range(2):
        try:
            return parse_json(await complete(config.MODERATOR, system, user, max_tokens=max_tokens))
        except Exception:
            continue
    return None


def _appeal_candidates(data, findings, limit=6):
    """Rejected / uncertain findings that have INDEPENDENT support: static analysis, knowledge base, another agent at the same place, or an agent that agreed."""
    by_id = {f["id"]: f for f in findings}
    out = []
    for d in data["decisions"]:
        if d["decision"] not in ("rejected", "uncertain"):
            continue
        c = by_id[d["finding_id"]]["checks"]
        score = (2 if c["static_support"] else 0) + (1 if c.get("kb_support") else 0) + len(c.get("agents_same_place", [])) + len(c.get("agree", [])) + (1 if c["quote_in_code"] else 0)
        if (c["static_support"] or c.get("kb_support") or c.get("agents_same_place") or c.get("agree")) and score >= 2:
            out.append((score, d))
    return [d for _, d in sorted(out, key=lambda t: -t[0])[:limit]]


async def _appeal(raw, data, findings, code):
    cands = _appeal_candidates(data, findings)
    if not cands:
        return raw, 0
    by_id = {f["id"]: f for f in findings}
    items = [{"finding_id": d["finding_id"], "agent": by_id[d["finding_id"]]["agent"], "line": by_id[d["finding_id"]].get("line"), "claim": by_id[d["finding_id"]]["message"],
              "your_earlier_decision": d["decision"], "your_earlier_reason": d["reason"][:200],
              "independent_support": {"static_analysis": by_id[d["finding_id"]]["checks"]["static_support"][:2], "knowledge_base": by_id[d["finding_id"]]["checks"].get("kb_support"),
                                      "other_agents_same_place": by_id[d["finding_id"]]["checks"].get("agents_same_place"), "agents_who_agreed": by_id[d["finding_id"]]["checks"].get("agree")}} for d in cands]
    res = await _llm_json(SYSTEM_APPEAL, f"CODE:\n{numbered(code)}\n\nFINDINGS TO RE-EXAMINE:\n{json.dumps(items)}", 3000)
    changed = 0
    decisions = {str(d.get("finding_id", "")).upper(): d for d in raw.get("decisions", []) if isinstance(d, dict)}
    for a in (res or {}).get("appeals", []) if isinstance(res, dict) else []:
        fid = str(a.get("finding_id", "")).strip().upper()
        if fid not in {d["finding_id"] for d in cands}:
            continue
        if str(a.get("outcome", "")).lower() == "overturn" and quote_in_code(a.get("evidence"), code):          # an overturn must be backed by a real quote
            d = decisions.get(fid) or {"finding_id": fid}
            d.update(decision="accepted", reason="Appeal: " + str(a.get("reason") or "present in the code"), evidence=str(a.get("evidence"))[:200], merged_into=None, appeal="overturned")
            decisions[fid] = d; changed += 1
        else:
            d = decisions.get(fid)
            if d is not None:
                d["appeal"] = "upheld"
    raw = dict(raw, decisions=list(decisions.values()))
    return raw, changed


async def _gap_check(data, code):
    """Let the moderator look for what the four agents missed. Every claim is verified in Python before it is accepted."""
    live = [{"line": i.get("line"), "title": i.get("title")} for i in data["issues"] if not i.get("uncertain")]
    res = await _llm_json(SYSTEM_GAP, f"CODE:\n{numbered(code)}\n\nREPORTED:\n{json.dumps(live)}", 3000)
    added, n = [], len(code.splitlines())
    taken = [_to_int(i.get("line")) for i in data["issues"] if _to_int(i.get("line")) is not None]
    for m in (res or {}).get("missed", []) if isinstance(res, dict) else []:
        if not isinstance(m, dict):
            continue
        ln = _to_int(m.get("line"))
        if ln is None or not (1 <= ln <= n) or any(abs(ln - t) <= TOL for t in taken):
            continue                                          # invalid line, or already covered
        if not (quote_near_line(m.get("evidence"), code, ln, tol=1) or quote_in_code(m.get("evidence"), code)):
            continue                                          # no verifiable quote: dropped
        level = m.get("level") if m.get("level") in ("critical", "warning") else "warning"
        gid = f"G{len(added) + 1}"
        data["findings"].append({"id": gid, "agent": "Moderator", "round": 9, "line": ln, "severity": level, "message": str(m.get("title") or "Missed issue")[:120], "evidence": str(m.get("evidence"))[:200],
                                 "cwe": None, "confidence": None, "stance": "new", "source": "gap_check",
                                 "checks": {"quote_in_code": True, "quote_near_line": True, "static_support": [], "kb_support": [], "agents_same_place": [], "agree": [], "rebut": []}})
        data["decisions"].append({"finding_id": gid, "decision": "accepted", "reason": "Found by the moderator's gap check; the quoted code is present at this line.", "evidence": str(m.get("evidence"))[:200],
                                  "merged_into": None, "auto": False, "downgraded": False, "appeal": "", "grounded": True})
        data["issues"].append({"line": ln, "level": level, "category": m.get("category") if m.get("category") in CATEGORIES else "correctness", "title": str(m.get("title") or "Missed issue")[:120],
                               "explanation": str(m.get("explanation") or ""), "fix": str(m.get("fix") or ""), "severity_reason": str(m.get("severity_reason") or "(no justification returned)"),
                               "finding_ids": [gid], "raised_by": ["Moderator"], "gap": True})
        taken.append(ln); added.append(gid)
    if added:
        data["decision_summary"] = {k: sum(1 for d in data["decisions"] if d["decision"] == k) for k in DECISIONS} | {"total": len(data["decisions"])}
    return added


async def _extend_fix(data, code, new_issues):
    todo = "; ".join(f'line {i["line"]}: {i["title"]} (fix: {i.get("fix") or "see title"})' for i in new_issues)
    res = await _llm_json(SYSTEM_EXTEND, f"ORIGINAL:\n{code}\n\nALREADY CORRECTED FILE:\n{data['corrected_code']}\n\nADDITIONAL FIXES TO APPLY: {todo}", 4000)
    fixed = normalise({"corrected_code": (res or {}).get("corrected_code")})["corrected_code"] if isinstance(res, dict) else ""
    if fixed.strip():
        data["corrected_code"] = fixed
        return True
    data.setdefault("correction", {}).setdefault("unresolved", []).append("The moderator's gap check found extra issues but could not apply their fixes to the corrected code.")
    return False


async def moderate_v2(code, static, transcript, appeal=None, gap=None):
    appeal = getattr(config, "MODERATOR_APPEAL", True) if appeal is None else appeal
    gap = getattr(config, "MODERATOR_GAP_SCAN", True) if gap is None else gap
    enforce = getattr(config, "MODERATOR_ENFORCE_EVIDENCE", True)
    findings, opinions = index_findings(transcript, code, static)
    user, raw = build_user_prompt_v2(code, static, findings, opinions), {}
    for attempt in range(2):
        out = await complete(config.MODERATOR, SYSTEM_V2, user, max_tokens=8000)
        try:
            raw = parse_json(out)
            break
        except ValueError:
            if attempt == 1:
                raise RuntimeError("Moderator returned malformed JSON twice.")
    data = normalise_v2(raw, findings, opinions, code, static, enforce=enforce)
    stages = {"appealed": 0, "overturned": 0, "gap_added": 0}
    try:
        if appeal:                                            # stage 2: second look at rejected findings that have independent support
            raw2, changed = await _appeal(raw, data, findings, code)
            stages["appealed"] = len(_appeal_candidates(data, findings))
            if changed:
                data = normalise_v2(raw2, findings, opinions, code, static, enforce=enforce)
                stages["overturned"] = changed
            else:                                             # keep the 'upheld' marks
                up = {d["finding_id"]: d.get("appeal") for d in raw2.get("decisions", []) if isinstance(d, dict) and d.get("appeal")}
                for d in data["decisions"]:
                    d["appeal"] = up.get(d["finding_id"], d.get("appeal", ""))
        if gap:                                               # stage 3: what did all four agents miss?
            added = await _gap_check(data, code)
            stages["gap_added"] = len(added)
            if added:
                await _extend_fix(data, code, [i for i in data["issues"] if i.get("gap")])
    except Exception:
        pass                                                  # extra stages must never break a review
    data["stages"] = stages
    return data


async def moderate(code, static, transcript, version=None):
    """version: v1 (Phase 1) | v2basic (adjudication only) | v2 (adjudication + appeal + gap check, flags from config)."""
    version = version or getattr(config, "MODERATOR_VERSION", "v2")
    if version == "v1" or getattr(config, "MODERATOR_BACKEND", "prompt") == "finetuned":
        return await moderate_v1(code, static, transcript)
    if version == "v2basic":
        return await moderate_v2(code, static, transcript, appeal=False, gap=False)
    return await moderate_v2(code, static, transcript)


async def repair(original, fixed, report, issues=None):
    """Controlled correction-and-retest cycle: ask for a better fix after verification FAILED. Returns new code or None. The caller re-verifies the result."""
    failing = "; ".join(f'{c["name"]}: {c["detail"]}' for c in report.get("checks", []) if c["status"] == "fail")
    todo = "; ".join(f'line {i.get("line")}: {i.get("title")}' for i in (issues or []) if i.get("level") in ("critical", "warning") and not i.get("uncertain"))
    system = ("You fix code. A previous corrected version FAILED automated verification. Return a corrected COMPLETE file that fixes the original "
              "problems AND passes the failed checks. Keep function names and signatures unchanged and do not touch unrelated code. "
              'Respond with ONLY valid JSON: {"corrected_code": str}')
    user = f"ORIGINAL:\n{original}\n\nFAILED VERSION:\n{fixed}\n\nFAILED CHECKS: {failing}" + (f"\n\nISSUES THAT MUST BE FIXED: {todo}" if todo else "")
    try:
        raw = await complete(config.MODERATOR, system, user, max_tokens=4000)
        return normalise({"corrected_code": parse_json(raw).get("corrected_code")})["corrected_code"] or None
    except Exception:
        return None
