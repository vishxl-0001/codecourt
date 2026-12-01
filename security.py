"""API authentication and rate limiting. Both are optional and configured ONLY through environment variables.
  CODECOURT_API_KEYS=key1,key2   -> every protected endpoint requires header  X-API-Key  (unset = local development, open)
  RATE_LIMIT_PER_MIN=60          -> per API key / client address (0 = off)
Keys are compared in constant time and are never logged or returned."""
import hmac
import os
import time
from collections import defaultdict, deque

from fastapi import Depends, Header, HTTPException, Request

_hits = defaultdict(deque)


def auth_enabled():
    return bool([k for k in os.getenv("CODECOURT_API_KEYS", "").split(",") if k.strip()])


async def require_api_key(x_api_key: str | None = Header(default=None)):
    keys = [k.strip() for k in os.getenv("CODECOURT_API_KEYS", "").split(",") if k.strip()]
    if not keys:
        return
    if not x_api_key or not any(hmac.compare_digest(x_api_key.encode(), k.encode()) for k in keys):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


async def rate_limit(request: Request):
    limit = int(os.getenv("RATE_LIMIT_PER_MIN", "60"))
    if limit <= 0:
        return
    who = request.headers.get("x-api-key") or (request.client.host if request.client else "unknown")
    now, q = time.time(), _hits[who]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail="Rate limit exceeded", headers={"Retry-After": "30"})
    q.append(now)


PROTECTED = [Depends(require_api_key), Depends(rate_limit)]
