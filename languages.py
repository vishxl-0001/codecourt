"""Language-specific analysis. Every tool is OPTIONAL: if it is not installed it is skipped and reported, never faked.
Languages: python, java, javascript, typescript, c, cpp, go, php. Python-only tools are never applied to other languages."""
import ast
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

EXT = {".py": "python", ".java": "java", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".ts": "typescript", ".tsx": "typescript",
       ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".go": "go", ".php": "php"}
FILE_EXT = {"python": ".py", "java": ".java", "javascript": ".js", "typescript": ".ts", "c": ".c", "cpp": ".cpp", "go": ".go", "php": ".php"}
SUPPORTED = list(FILE_EXT)


def detect(filename):
    return EXT.get(os.path.splitext(filename.lower())[1])


def _run(cmd, cwd=None, timeout=60):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None, "", ""


def _f(tool, line, sev, msg):
    return {"tool": tool, "line": line, "severity": sev, "message": msg}


# ---- runners: each returns a list of findings, or None when the tool is not available ----
def _ast(path, d):
    try:
        ast.parse(open(path, encoding="utf-8").read())
        return []
    except SyntaxError as e:
        return [_f("python-ast", e.lineno, "error", "SyntaxError: " + str(e.msg))]


def _bandit(path, d):
    rc, out, _ = _run([sys.executable, "-m", "bandit", "-f", "json", "-q", path])
    try:
        return [_f("bandit", r["line_number"], r["issue_severity"], f'{r["test_id"]}: {r["issue_text"]}') for r in json.loads(out).get("results", [])]
    except (ValueError, KeyError, TypeError):
        return None


def _pylint(path, d):
    rc, out, _ = _run([sys.executable, "-m", "pylint", "--output-format=json", "--disable=C0114,C0115,C0116", path])
    try:
        return [_f("pylint", r["line"], r["type"], f'{r["symbol"]}: {r["message"]}') for r in json.loads(out)]
    except (ValueError, KeyError, TypeError):
        return None


def _ruff(path, d):
    if not shutil.which("ruff"):
        return None
    rc, out, _ = _run(["ruff", "check", "--output-format", "json", path])
    try:
        return [_f("ruff", r["location"]["row"], "warning", f'{r["code"]}: {r["message"]}') for r in json.loads(out or "[]")]
    except (ValueError, KeyError, TypeError):
        return None


def _gcc_style(tool, cmd, path, d, pat=r":(\d+):(?:\d+:)? (error|warning|fatal error): (.*)"):
    rc, out, err = _run(cmd, cwd=d)
    if rc is None:
        return None
    return [_f(tool, int(m.group(1)), "error" if "error" in m.group(2) else "warning", m.group(3)) for m in re.finditer(pat, err + out)]


def _node(path, d):
    if not shutil.which("node"):
        return None
    rc, out, err = _run(["node", "--check", path])
    if rc in (None, 0):
        return [] if rc == 0 else None
    m = re.search(r":(\d+)\b", err)
    msg = next((l for l in err.splitlines() if l.startswith(("SyntaxError", "Error"))), (err.strip().splitlines() or ["syntax error"])[0])
    return [_f("node", int(m.group(1)) if m else None, "error", msg[:200])]


def _eslint(path, d):
    if not shutil.which("eslint"):
        return None
    rc, out, _ = _run(["eslint", "--no-config-lookup", "-f", "json", "--rule", "no-eval:error", "--rule", "no-unused-vars:warn", "--rule", "no-undef:error", path])
    try:
        return [_f("eslint", m["line"], "error" if m["severity"] == 2 else "warning", f'{m.get("ruleId")}: {m["message"]}') for r in json.loads(out) for m in r["messages"]]
    except (ValueError, KeyError, TypeError):
        return None


def _tsc(path, d):
    exe = shutil.which("tsc")
    if not exe:
        return None
    rc, out, err = _run([exe, "--noEmit", "--pretty", "false", "--target", "es2020", path])
    if rc is None:
        return None
    return [_f("tsc", int(m.group(1)), m.group(2), f"{m.group(3)}: {m.group(4)}") for m in re.finditer(r"\((\d+),\d+\): (error|warning) (TS\d+): (.*)", out + err)]


def _javac(path, d):
    exe = shutil.which("javac")
    return None if not exe else _gcc_style("javac", [exe, "-Xlint:all", "-d", d, path], path, d, r":(\d+): (error|warning): (.*)")


def _cppcheck(path, d):
    exe = shutil.which("cppcheck")
    if not exe:
        return None
    rc, out, err = _run([exe, "--enable=warning,style", "--template={line}|{severity}|{id}|{message}", path])
    return [_f("cppcheck", int(a), "error" if b == "error" else "warning", f"{c}: {m}") for a, b, c, m in re.findall(r"^(\d+)\|(\w+)\|([^|]+)\|(.*)$", err, re.M)]


def _cc(lang):
    def run(path, d):
        exe = next((shutil.which(x) for x in (("g++", "clang++") if lang == "cpp" else ("gcc", "clang", "cc")) if shutil.which(x)), None)
        return None if not exe else _gcc_style("cc", [exe, "-fsyntax-only", "-Wall", "-Wextra", path], path, d)
    return run


def _go(path, d):
    exe = shutil.which("gofmt")
    if not exe:
        return None
    rc, out, err = _run([exe, "-e", path])
    return [_f("gofmt", int(m.group(1)), "error", m.group(2)) for m in re.finditer(r":(\d+):\d+: (.*)", err)] if rc is not None else None


def _govet(path, d):
    exe = shutil.which("go")
    if not exe:
        return None
    rc, out, err = _run([exe, "vet", path], cwd=d)
    return [_f("go vet", int(m.group(1)), "warning", m.group(2)) for m in re.finditer(r":(\d+):\d+: (.*)", err)] if rc is not None else None


def _php(path, d):
    exe = shutil.which("php")
    if not exe:
        return None
    rc, out, err = _run([exe, "-l", path])
    if rc in (None, 0):
        return [] if rc == 0 else None
    m = re.search(r"on line (\d+)", out + err)
    return [_f("php -l", int(m.group(1)) if m else None, "error", (out + err).strip().splitlines()[0][:200])]


RUNNERS = {
    "python": [("ast", _ast), ("bandit", _bandit), ("pylint", _pylint), ("ruff", _ruff)],
    "javascript": [("node", _node), ("eslint", _eslint)],
    "typescript": [("tsc", _tsc), ("eslint", _eslint)],
    "java": [("javac", _javac)],
    "c": [("cc", _cc("c")), ("cppcheck", _cppcheck)],
    "cpp": [("cc", _cc("cpp")), ("cppcheck", _cppcheck)],
    "go": [("gofmt", _go), ("go vet", _govet)],
    "php": [("php -l", _php)],
}
SYNTAX_TOOLS = {"python": {"ast"}, "javascript": {"node"}, "typescript": {"tsc"}, "java": {"javac"}, "c": {"cc"}, "cpp": {"cc"}, "go": {"gofmt"}, "php": {"php -l"}}
SECURITY_TOOLS = {"python": {"bandit"}}          # elsewhere: count error-level findings of the available tools
OPTIONAL = {"java": ["checkstyle", "spotbugs"], "c": ["clang-tidy"], "cpp": ["clang-tidy"], "go": ["golangci-lint"]}


def _java_name(code):
    m = re.search(r"public\s+(?:final\s+)?(?:class|interface|enum)\s+(\w+)", code)
    return m.group(1) if m else "Main"


def analyze(code, language, only=None):
    """Return (findings, meta). meta = {'ran': [...], 'skipped': [...]}; skipped tools are simply not installed."""
    if language not in RUNNERS:
        return [], {"ran": [], "skipped": []}
    findings, ran, skipped = [], [], []
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, (_java_name(code) if language == "java" else "target") + FILE_EXT[language])
        open(path, "w", encoding="utf-8").write(code)
        for tool, fn in RUNNERS[language]:
            if only is not None and tool not in only:
                continue
            res = fn(path, d)
            (skipped if res is None else ran).append(tool)
            findings += res or []
    return findings, {"ran": ran, "skipped": skipped + [t for t in OPTIONAL.get(language, []) if not shutil.which(t)]}


def available_tools(language=None):
    out = {}
    for lang, rs in RUNNERS.items():
        if language and lang != language:
            continue
        out[lang] = {"builtin": [t for t, _ in rs if t in ("ast",)], "installed": [t for t, _ in rs if t == "ast" or _installed(t)]}
    return out


@functools.lru_cache(maxsize=None)
def _installed(tool):
    if tool in ("bandit", "pylint"):
        return subprocess.run([sys.executable, "-c", f"import {tool}"], capture_output=True).returncode == 0
    return bool(shutil.which({"cc": "gcc", "go vet": "go", "gofmt": "gofmt", "php -l": "php"}.get(tool, tool))) or (tool == "cc" and bool(shutil.which("clang")))


def syntax(code, language):
    """(True|False|None, detail): None means no syntax tool is available for this language."""
    f, meta = analyze(code, language, only=SYNTAX_TOOLS.get(language, set()))
    if not meta["ran"]:
        return None, "no syntax checker installed for " + language
    errs = [x for x in f if x["severity"] == "error"]
    return (not errs), (f'line {errs[0]["line"]}: {errs[0]["message"]}' if errs else "ok")


def security_count(code, language):
    """Number of security-relevant findings (None when no tool could run)."""
    only = SECURITY_TOOLS.get(language)
    f, meta = analyze(code, language, only=only)
    if not meta["ran"]:
        return None
    if only:
        return sum(1 for x in f if str(x.get("severity", "")).upper() in ("MEDIUM", "HIGH", "CRITICAL", "ERROR"))
    return sum(1 for x in f if x["severity"] == "error")
