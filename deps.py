"""Dependency vulnerability check using the public OSV.dev database (needs internet). Reads requirements.txt or package.json text."""
import asyncio
import json
import os
import re

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from security import PROTECTED

router = APIRouter(prefix="/api/deps", dependencies=PROTECTED)
MAX_PACKAGES = 40


def parse_requirements(text):
    out = []
    for line in text.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)", line.split("#")[0])
        if m:
            out.append((m.group(1), m.group(2)))
    return out


def parse_package_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for sect in ("dependencies", "devDependencies"):
        for name, ver in (data.get(sect) or {}).items():
            v = re.sub(r"^[\^~=v]+", "", str(ver))
            if re.fullmatch(r"\d+\.\d+\.\d+", v):          # only exact versions can be checked reliably
                out.append((name, v))
    return out


async def check(packages, ecosystem, transport=None):
    base = os.getenv("OSV_API_URL", "https://api.osv.dev").rstrip("/")
    sem = asyncio.Semaphore(8)
    async with httpx.AsyncClient(base_url=base, timeout=20, transport=transport) as c:
        async def one(name, ver):
            async with sem:
                r = await c.post("/v1/query", json={"package": {"name": name, "ecosystem": ecosystem}, "version": ver})
            if r.status_code >= 400:
                return {"package": name, "version": ver, "error": f"OSV HTTP {r.status_code}", "vulns": []}
            return {"package": name, "version": ver, "vulns": [{"id": v.get("id"), "summary": (v.get("summary") or "")[:160]} for v in r.json().get("vulns", [])]}
        return await asyncio.gather(*(one(n, v) for n, v in packages[:MAX_PACKAGES]))


class DepsReq(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)
    kind: str = "requirements"                              # requirements | package.json


@router.post("/check")
async def check_endpoint(req: DepsReq):
    if req.kind == "requirements":
        pk, eco = parse_requirements(req.text), "PyPI"
    elif req.kind == "package.json":
        pk, eco = parse_package_json(req.text), "npm"
    else:
        raise HTTPException(422, "kind must be 'requirements' or 'package.json'")
    if not pk:
        return {"checked": 0, "results": [], "note": "No pinned versions (name==1.2.3 / exact versions) found."}
    res = await check(pk, eco)
    return {"checked": len(res), "vulnerable": sum(1 for r in res if r["vulns"]), "results": res}
