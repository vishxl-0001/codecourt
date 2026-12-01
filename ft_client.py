"""Client for the FINE-TUNED moderator, hosted separately from this app behind an OpenAI-compatible API
(vLLM, TGI, Ollama, a Hugging Face Inference Endpoint, ...). Training stays in notebooks/; production only calls this interface.
Env:  FT_MODERATOR_URL (e.g. http://host:8000/v1)   FT_MODERATOR_MODEL   FT_MODERATOR_KEY (optional)"""
import os

import httpx


def configured():
    return bool(os.getenv("FT_MODERATOR_URL") and os.getenv("FT_MODERATOR_MODEL"))


async def complete(system, user, max_tokens=4000, temperature=0.1):
    if not configured():
        raise RuntimeError("Fine-tuned moderator is not configured (set FT_MODERATOR_URL and FT_MODERATOR_MODEL)")
    headers = {"Authorization": "Bearer " + os.getenv("FT_MODERATOR_KEY", "none")}
    body = {"model": os.environ["FT_MODERATOR_MODEL"], "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": max_tokens, "temperature": temperature}
    async with httpx.AsyncClient(timeout=float(os.getenv("FT_MODERATOR_TIMEOUT", "120"))) as c:
        r = await c.post(os.environ["FT_MODERATOR_URL"].rstrip("/") + "/chat/completions", json=body, headers=headers)
    if r.status_code >= 400:
        raise RuntimeError(f"fine-tuned moderator HTTP {r.status_code}")      # never echo headers/keys
    return r.json()["choices"][0]["message"]["content"] or ""
