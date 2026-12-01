"""Provider-agnostic LLM client (OpenAI-compatible chat API over httpx)
with retries, rate-limit backoff and self-healing model selection."""

import asyncio
import random

import httpx

import config

_semaphores: dict[str, asyncio.Semaphore] = {}
_healed: dict[tuple[str, str], str] = {}      # (provider, requested model) -> working model
CALLS = 0   # number of LLM calls made (used by the benchmark to count API cost)
_NOT_CHAT = ("whisper", "tts", "guard", "compound", "embed", "orpheus",
             "playai", "moderation", "safeguard", "image", "vision-preview")


def is_configured(provider: str) -> bool:
    key = config.PROVIDERS.get(provider, {}).get("api_key", "")
    return bool(key) and not key.startswith("PASTE")


def _requested(cfg: dict) -> tuple[str, str]:
    if is_configured(cfg["provider"]):
        return cfg["provider"], cfg["model"]
    for name in config.PROVIDERS:
        if is_configured(name):
            return name, config.DEFAULT_MODELS[name]
    raise RuntimeError("No API key found. Open config.py and paste at least one key.")


def resolve(cfg: dict) -> tuple[str, str]:
    """(provider, model) actually used, after key fallback and model healing."""
    provider, model = _requested(cfg)
    return provider, _healed.get((provider, model), model)


def label(cfg: dict) -> str:
    try:
        provider, model = resolve(cfg)
        return f"{provider}/{model}"
    except RuntimeError:
        return "no-key"


async def _heal(client: httpx.AsyncClient, provider: str, headers: dict, bad: str) -> str | None:
    """Ask the provider which models are active and pick a chat model."""
    base = config.PROVIDERS[provider]["base_url"].rstrip("/")
    try:
        r = await client.get(base + "/models", headers=headers)
        ids = [m["id"] for m in r.json().get("data", [])]
    except Exception:
        return None
    for pref in config.PREFERRED_MODELS.get(provider, []):
        if pref in ids and pref != bad:
            return pref
    for i in ids:
        if i != bad and not any(x in i.lower() for x in _NOT_CHAT):
            return i
    return None


async def complete(cfg: dict, system: str, user: str,
                   max_tokens: int = 2000, temperature: float = 0.3) -> str:
    global CALLS
    CALLS += 1
    provider, requested = _requested(cfg)
    model = _healed.get((provider, requested), requested)
    pc = config.PROVIDERS[provider]
    url = pc["base_url"].rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {pc['api_key']}"}

    def make_body() -> dict:
        body = {"model": model,
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}],
                "max_tokens": max_tokens, "temperature": temperature}
        if config.REASONING_EFFORT and "gpt-oss" in model:
            body["reasoning_effort"] = config.REASONING_EFFORT
        return body

    body = make_body()
    sem = _semaphores.setdefault(provider, asyncio.Semaphore(config.MAX_CONCURRENT_PER_PROVIDER))
    last_error, healed_once = "unknown error", False
    async with sem:
        async with httpx.AsyncClient(timeout=config.REQUEST_TIMEOUT) as client:
            for attempt in range(config.MAX_RETRIES + 2):
                try:
                    r = await client.post(url, json=body, headers=headers)
                except httpx.TransportError as e:
                    last_error = f"network error: {e}"
                    await asyncio.sleep(2 ** min(attempt, 4) + random.random())
                    continue
                if r.status_code in (429, 500, 502, 503, 504):
                    last_error = f"{provider} {r.status_code} (rate limited / busy)"
                    print(f"[CodeCourt] {last_error} model={model} attempt={attempt+1}: {r.text[:160]}", flush=True)
                    try:
                        wait = float(r.headers.get("retry-after", 2 ** min(attempt, 4) * 2))
                    except ValueError:
                        wait = 2 ** min(attempt, 4) * 2
                    await asyncio.sleep(min(wait, 30) + random.random())
                    continue
                if r.status_code >= 400:
                    text = r.text.lower()
                    if r.status_code == 400 and "reasoning" in text and "reasoning_effort" in body:
                        body.pop("reasoning_effort")         # provider doesn't support it
                        continue
                    gone = any(k in text for k in ("not found", "does not exist",
                                                   "decommissioned", "no access"))
                    if config.AUTO_MODEL and not healed_once and r.status_code in (400, 403, 404) and gone:
                        healed_once = True
                        new = await _heal(client, provider, headers, model)
                        if new:
                            print(f"[CodeCourt] model '{model}' unavailable -> using '{new}'")
                            _healed[(provider, requested)] = new
                            model = new
                            body = make_body()
                            continue
                    raise RuntimeError(f"{provider} {r.status_code}: {r.text[:200]}")
                return r.json()["choices"][0]["message"]["content"] or ""
    raise RuntimeError(f"LLM call failed after retries: {last_error}")
