"""Stage 2: objective static analysis (built-in syntax check + Bandit + Pylint)."""

import ast
import asyncio
import json
import os
import subprocess
import sys
import tempfile


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def _analyze(code: str, language: str) -> list[dict]:
    if language != "python":
        return []  # extend here: ESLint for JS/TS (npx eslint -f json)
    results: list[dict] = []
    try:
        ast.parse(code)
    except SyntaxError as e:
        results.append({"tool": "python-ast", "line": e.lineno, "severity": "HIGH",
                        "message": f"SyntaxError: {e.msg}"})
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "target.py")
        with open(path, "w", encoding="utf-8") as f:
            f.write(code)
        try:
            out = _run([sys.executable, "-m", "bandit", "-f", "json", "-q", path])
            for r in (json.loads(out).get("results", []) if out else []):
                results.append({"tool": "bandit", "line": r["line_number"],
                                "severity": r["issue_severity"],
                                "message": f'{r["test_id"]}: {r["issue_text"]}'})
            out = _run([sys.executable, "-m", "pylint", "--output-format=json",
                        "--disable=C0114,C0115,C0116", path])
            for r in (json.loads(out) if out else []):
                results.append({"tool": "pylint", "line": r["line"],
                                "severity": r["type"],
                                "message": f'{r["symbol"]}: {r["message"]}'})
        except (json.JSONDecodeError, KeyError):
            pass  # a linter producing odd output must never break the review
    return results


def _analyze_any(code: str, language: str) -> list[dict]:
    import languages
    if language == "python":
        return _analyze(code, language) + languages.analyze(code, "python", only={"ruff"})[0]     # ruff only if installed
    return languages.analyze(code, language)[0]                                                   # never apply Python tools to other languages


async def static_analysis(code: str, language: str) -> list[dict]:
    return await asyncio.to_thread(_analyze_any, code, language)
