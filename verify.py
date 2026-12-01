"""Automated verification of corrected code. NEVER trusts the model's fix.

Checks (each reports pass / fail / skip):  1 syntax   2 security warnings did not increase   3 known bug pattern is gone
                                           4 unit tests, executed ONLY inside an isolated sandbox
Overall status:  passed (tests ran and everything passed) | partial (some checks passed, tests could not run)
                 failed (any check failed) | not_tested

Sandbox (env CODECOURT_SANDBOX):  auto (default) = Docker if installed, otherwise tests are skipped
                                  docker = require Docker       local = NOT isolated, only for code you trust (resource limits only)
                                  off    = never run tests"""
import asyncio
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid

import languages

IMAGE = os.getenv("CODECOURT_SANDBOX_IMAGE", "python:3.12-slim")


def docker_command(name, image=IMAGE):
    """The exact isolation flags: no network, tiny memory/CPU/process budget, read-only root, non-root user, no capabilities."""
    return ["docker", "run", "--rm", "-i", "--name", name, "--network", "none", "--memory", "256m", "--cpus", "0.5", "--pids-limit", "64",
            "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "65534:65534", "-e", "PYTHONDONTWRITEBYTECODE=1", image, "python", "-I", "-"]


def _local(source, timeout):
    def limits():
        import resource
        for res, val in ((resource.RLIMIT_CPU, timeout), (resource.RLIMIT_FSIZE, 1 << 20), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_AS, 512 << 20)):
            try:
                resource.setrlimit(res, (val, val))
            except (ValueError, OSError):
                pass
    with tempfile.TemporaryDirectory() as d:
        try:
            p = subprocess.run([sys.executable, "-I", "-c", source], cwd=d, env={"PATH": os.environ.get("PATH", "")}, capture_output=True,
                               text=True, timeout=timeout, preexec_fn=limits)
        except subprocess.TimeoutExpired:
            return {"status": "fail", "detail": "timeout", "sandbox": "local (NOT isolated)"}
    return {"status": "pass" if p.returncode == 0 else "fail", "detail": (p.stderr or p.stdout)[-300:].strip(), "sandbox": "local (NOT isolated)"}


def run_tests(source, timeout=10):
    mode = os.getenv("CODECOURT_SANDBOX", "auto")
    if mode == "off":
        return {"status": "skip", "detail": "sandbox disabled", "sandbox": None}
    if mode in ("auto", "docker") and shutil.which("docker"):
        name = "cc-" + uuid.uuid4().hex[:10]
        try:
            p = subprocess.run(docker_command(name), input=source, capture_output=True, text=True, timeout=timeout + 25)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "kill", name], capture_output=True)
            return {"status": "fail", "detail": "timeout (container killed)", "sandbox": "docker"}
        return {"status": "pass" if p.returncode == 0 else "fail", "detail": (p.stderr or p.stdout)[-300:].strip(), "sandbox": "docker"}
    if mode == "local":
        return _local(source, timeout)
    return {"status": "skip", "detail": "no isolated sandbox: install Docker (or set CODECOURT_SANDBOX=local for trusted code only)", "sandbox": None}


def verify(original, fixed, language="python", tests=None, patterns=()):
    checks = []
    add = lambda name, status, detail="": checks.append({"name": name, "status": status, "detail": detail})
    if not fixed or not fixed.strip():
        return {"status": "not_tested", "checks": [{"name": "corrected code", "status": "skip", "detail": "none provided"}], "sandbox": None}
    ok, det = languages.syntax(fixed, language)
    add("syntax", "skip" if ok is None else ("pass" if ok else "fail"), det)
    sandbox = None
    if ok is not False:
        before, after = languages.security_count(original, language), languages.security_count(fixed, language)
        if before is None or after is None:
            add("security warnings", "skip", "no analyzer installed")
        else:
            add("security warnings", "fail" if after > before else "pass", f"{before} -> {after}")
        bad = [p for p in patterns if p and re.search(p, fixed)]
        add("known bug pattern removed", "skip" if not [p for p in patterns if p] else ("fail" if bad else "pass"), ("still contains /" + bad[0] + "/") if bad else "")
        if tests and language == "python":
            r = run_tests(fixed + "\n\n" + tests)
            sandbox = r.get("sandbox")
            add("unit tests", r["status"], f'{r["detail"]} [{r["sandbox"] or "no sandbox"}]'.strip())
        else:
            add("unit tests", "skip", "no tests available for this code")
    if any(c["status"] == "fail" for c in checks):
        status = "failed"
    elif any(c["name"] == "unit tests" and c["status"] == "pass" for c in checks):
        status = "passed"
    elif any(c["status"] == "pass" for c in checks):
        status = "partial"
    else:
        status = "not_tested"
    return {"status": status, "checks": checks, "sandbox": sandbox}


async def verify_async(*a, **kw):
    return await asyncio.to_thread(verify, *a, **kw)


async def verify_with_repair(original, fixed, language, tests, patterns, repair, max_rounds=1):
    """Controlled correction-and-retest cycle: if verification FAILS, ask `repair(fixed, report)` for a new version and re-verify."""
    attempts, report = 0, await verify_async(original, fixed, language, tests, patterns)
    while report["status"] == "failed" and attempts < max_rounds:
        attempts += 1
        new = await repair(fixed, report)
        if not new or new.strip() == (fixed or "").strip():
            break
        fixed = new
        report = await verify_async(original, fixed, language, tests, patterns)
    report["attempts"] = attempts
    return fixed, report
