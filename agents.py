"""Stages 3-4: the four specialist agents (independent review + evidence-based debate turns).
Improvements over v1: structured output with exact line, evidence quote, CWE id and confidence; validation that drops hallucinated
line numbers; retrieval-augmented context (rag.py); debate turns that must CHALLENGE unsupported findings."""
import json
import re

import config
import rag
from llm import complete
from schemas import Comment, numbered, parse_json

PERSONAS = {
    "Security": ("You are a paranoid application-security engineer. You hunt for injection, hardcoded secrets, unsafe deserialization, weak crypto, "
                 "path traversal, missing auth/validation and unsafe eval/exec/subprocess use. When a CWE clearly applies, give its id (and the OWASP "
                 "Top 10 2021 category in the message if relevant)."),
    "Performance": ("You are a performance engineer. You hunt for inefficient loops, repeated work, N+1 queries, needless copies, blocking I/O, "
                    "memory growth and poor complexity. State the complexity problem concretely."),
    "Readability": ("You are a maintainability reviewer. You care about naming, function size, duplication, dead code, unused variables, magic numbers, "
                    "error handling and consistent style. Also flag correctness traps such as mutable defaults."),
    "JuniorDev": ("You are a junior developer new to this codebase. Flag any logic, naming or control flow you find unclear or confusing, ask honest "
                  "questions, and say what needs a comment. Never pretend to understand something you don't."),
}
AGENT_NAMES = list(PERSONAS)
JSON_RULE = "Respond with ONLY valid JSON. No markdown fences, no commentary."
SCHEMA = ('{"comments":[{"line":int|null,"severity":"critical|warning|suggestion","message":str,"evidence":str,"cwe":"CWE-123"|null,'
          '"confidence":0.0-1.0,"reply_to":str|null,"stance":"new|agree|rebut"}]}. reply_to must be the name of ANOTHER panel member, never yourself, or null.')
RULES = ("Every finding MUST cite an exact line number from the numbered code and quote the relevant code in 'evidence' (max 80 characters). "
         "Do not report a problem you cannot point to. Set 'confidence' honestly (0.0-1.0) and lower it when unsure. Do not repeat a point already made.")


def _reference(name, code, static, language):
    if not getattr(config, "RAG_ENABLED", True):
        return ""
    query = code + " " + " ".join(str(s.get("message", "")) for s in static[:15])
    hits = rag.retrieve(query, role=name, language=language, k=3)
    return ("\n\nREFERENCE KNOWLEDGE (retrieved; use only if it truly applies to this code):\n" + rag.format_context(hits)) if hits else ""


def _build_prompts(name, code, static, transcript, round_no, language="python"):
    context = (f"LANGUAGE: {language}\nCODE (with line numbers):\n{numbered(code)}\n\n"
               f"STATIC ANALYSIS (objective evidence; may contain false positives):\n{json.dumps(static[:15])}" + _reference(name, code, static, language))
    if round_no == 0:
        system = (f"You are the {name} reviewer on a code review panel. {PERSONAS[name]} Review independently and stay within your specialty. {RULES} "
                  f"Report real issues only (max 4 comments, each message under 25 words). {JSON_RULE} Schema: {SCHEMA}")
        return system, context
    system = (f"You are the {name} reviewer in debate round {round_no}. {PERSONAS[name]} You can now see every panel member's comments. "
              "CHALLENGE questionable findings: rebut any finding that lacks evidence in the code, is exaggerated, or misreads the code "
              "(stance=rebut, reply_to=agent name, say what evidence is missing). SUPPORT valid findings from other specialties with specific "
              f"evidence (stance=agree). Raise only NEW issues the discussion revealed (stance=new). {RULES} Max 2 comments, each under 25 words. "
              f"{JSON_RULE} Schema: {SCHEMA}")
    discussion = json.dumps([{"agent": c.agent, "line": c.line, "severity": c.severity, "message": c.message, "cwe": c.cwe} for c in transcript])
    return system, f"{context}\n\nDISCUSSION SO FAR:\n{discussion}"


def _clean(c, name, round_no, n_lines):
    """Validate one raw comment from the model. Returns a Comment or None."""
    sev = str(c.get("severity", "suggestion")).lower()
    stance = str(c.get("stance", "new")).lower()
    reply = c.get("reply_to")
    if reply not in AGENT_NAMES or reply == name:
        reply, stance = None, "new"
    try:
        line = int(c["line"]) if c.get("line") is not None else None
    except (TypeError, ValueError):
        line = None
    if line is not None and not (1 <= line <= n_lines):
        line = None                                           # hallucinated line number
    try:
        conf = min(1.0, max(0.0, float(c.get("confidence"))))
    except (TypeError, ValueError):
        conf = None
    cwe = c.get("cwe") if isinstance(c.get("cwe"), str) and re.fullmatch(r"CWE-\d{1,5}", c["cwe"].strip()) else None
    msg = str(c.get("message", "")).strip()
    if not msg:
        return None
    return Comment(agent=name, round=round_no, line=line, severity=sev if sev in ("critical", "warning", "suggestion") else "suggestion",
                   message=msg, reply_to=reply, stance=stance if stance in ("new", "agree", "rebut") else "new", confidence=conf, cwe=cwe,
                   evidence=(str(c["evidence"])[:200] if c.get("evidence") else None))


async def agent_turn(name, code, static, transcript, round_no, language="python"):
    cfg = config.agent_model(name)
    system, user = _build_prompts(name, code, static, transcript, round_no, language)
    data = {}
    for attempt in range(2):                                  # one retry if the JSON is malformed
        raw = await complete(cfg, system, user, max_tokens=1500)
        try:
            data = parse_json(raw)
            break
        except ValueError:
            if attempt == 1:
                return []
    n_lines, out = len(code.splitlines()), []
    for c in data.get("comments", []):
        try:
            cm = _clean(c, name, round_no, n_lines)
        except Exception:
            continue                                          # skip a malformed comment, keep the rest
        if cm:
            out.append(cm)
    return out
