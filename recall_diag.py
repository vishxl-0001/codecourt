"""Why was a known bug NOT counted as found? (recall diagnosis)

Low recall can have three very different causes, and they need different fixes:
  agents_missed        no agent reported anything near the bug line          -> a reviewer/prompt problem
  evidence_downgrade   an agent reported it, the moderator accepted it, but our evidence rule downgraded it to 'uncertain'  -> the Phase 2 safeguard cost recall
  moderator_uncertain  the moderator itself marked it uncertain
  moderator_rejected   the moderator rejected every finding near the bug      -> a moderator judgement problem
  moderator_dropped    (Phase 1 / no decisions) agents reported it but the final issue list lacks it
  wrong_level_or_line  accepted, but the final issue was only a 'suggestion' or sits more than 2 lines away
  baseline_missed      the single-model baseline did not report it
Counted per labelled bug, using the SAME 2-line tolerance as the scoring rule. Pure function: no LLM, unit-tested."""
from features import as_int

TOL = 2
CAUSES = ("found", "agents_missed", "evidence_downgrade", "moderator_uncertain", "moderator_rejected", "moderator_dropped", "wrong_level_or_line", "baseline_missed")


def diagnose(hits, comments, verdict, baseline=False, tol=TOL):
    """hits: [(bug_type, line, found)] from features.score_issues. Returns [(bug_type, line, cause)]."""
    comments = [c for c in comments if as_int(c.get("line")) is not None]
    findings = (verdict or {}).get("findings") or []
    decs = {d["finding_id"]: d for d in (verdict or {}).get("decisions", [])}
    out = []
    for typ, line, found in hits:
        if found:
            out.append((typ, line, "found")); continue
        if baseline:
            out.append((typ, line, "baseline_missed")); continue
        near = [c for c in comments if abs(as_int(c["line"]) - line) <= tol and (c.get("stance") or "new") == "new"]
        if not near:
            out.append((typ, line, "agents_missed")); continue
        if not decs:
            out.append((typ, line, "moderator_dropped")); continue
        ds = [decs[f["id"]] for f in findings if f.get("line") is not None and abs(f["line"] - line) <= tol and f["id"] in decs]
        if any(d["decision"] in ("accepted", "merged") for d in ds):
            cause = "wrong_level_or_line"
        elif any(d.get("downgraded") for d in ds):
            cause = "evidence_downgrade"
        elif any(d["decision"] == "uncertain" for d in ds):
            cause = "moderator_uncertain"
        else:
            cause = "moderator_rejected"
        out.append((typ, line, cause))
    return out
