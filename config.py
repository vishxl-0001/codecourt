"""
CodeCourt configuration  -  THE ONLY FILE YOU NEED TO EDIT.

1. Paste at least ONE API key below (replace the PASTE_... text, keep the quotes).
2. Run:  python main.py      then open  http://localhost:8000

All providers use the same OpenAI-compatible chat API, so adding another one
is just one more entry in PROVIDERS. Any provider whose key is still a
placeholder is skipped automatically (agents fall back to a provider that has a key).

Free-tier model names change often. With AUTO_MODEL = True the app asks the
provider which models are active and switches to a working one by itself
if the configured model is missing, so a stale name will not break your demo.
"""

import os

# ---------------------------------------------------------------------------
# 1) API KEYS  (free keys: console.groq.com, aistudio.google.com)
#    Never share this file or upload it to GitHub with real keys inside.
# ---------------------------------------------------------------------------
PROVIDERS = {
    "groq":       {"api_key": os.getenv("GROQ_API_KEY", "PASTE_GROQ_API_KEY_HERE"),
                   "base_url": "https://api.groq.com/openai/v1"},
    "gemini":     {"api_key": os.getenv("GEMINI_API_KEY", "PASTE_GEMINI_API_KEY_HERE"),
                   "base_url": "https://generativelanguage.googleapis.com/v1beta/openai"},
    "openrouter": {"api_key": os.getenv("OPENROUTER_API_KEY", "PASTE_OPENROUTER_API_KEY_HERE"),
                   "base_url": "https://openrouter.ai/api/v1"},
    "cerebras":   {"api_key": os.getenv("CEREBRAS_API_KEY", "PASTE_CEREBRAS_API_KEY_HERE"),
                   "base_url": "https://api.cerebras.ai/v1"},
}

# Model used for a provider when an agent has to fall back to it.
DEFAULT_MODELS = {
    "groq": "openai/gpt-oss-20b",
    "gemini": "gemini-flash-latest",
    "openrouter": "meta-llama/llama-3.3-70b-instruct:free",
    "cerebras": "gpt-oss-120b",
}

# ---------------------------------------------------------------------------
# 2) WHICH MODEL RUNS WHICH AGENT
# ---------------------------------------------------------------------------
# "single": all agents (and the baseline) use PRIMARY -> cleanest evaluation,
#           the only difference between agents is persona + debate.
# "mixed" : every agent uses its own model from MIXED -> model diversity.
MODE = "single"

# Fast model for the 4 reviewers (and the single-agent baseline in evaluate.py)
PRIMARY = {"provider": "groq", "model": "openai/gpt-oss-20b"}
# Stronger model for the Moderator, who writes the verdict and the corrected code.
# For a strictly fair benchmark, set MODERATOR = PRIMARY.
MODERATOR = {"provider": "groq", "model": "openai/gpt-oss-120b"}

MIXED = {
    "Security":    {"provider": "groq",       "model": "openai/gpt-oss-120b"},
    "Performance": {"provider": "gemini",     "model": "gemini-flash-latest"},
    "Readability": {"provider": "groq",       "model": "openai/gpt-oss-20b"},
    "JuniorDev":   {"provider": "groq",       "model": "openai/gpt-oss-20b"},
}


def agent_model(agent_name: str) -> dict:
    return PRIMARY if MODE == "single" else MIXED[agent_name]


# ---------------------------------------------------------------------------
# 3) SELF-HEALING MODEL SELECTION
# ---------------------------------------------------------------------------
AUTO_MODEL = True                 # switch to a working model if the configured one is gone
PREFERRED_MODELS = {              # tried in this order when healing
    "groq": ["openai/gpt-oss-120b", "openai/gpt-oss-20b",
             "llama-3.3-70b-versatile", "llama-3.1-8b-instant"],
    "gemini": ["gemini-flash-latest", "gemini-2.5-flash", "gemini-flash-lite-latest"],
    "openrouter": ["meta-llama/llama-3.3-70b-instruct:free"],
    "cerebras": ["gpt-oss-120b", "llama-3.3-70b", "llama3.1-8b"],
}
REASONING_EFFORT = "low"          # for gpt-oss models: keeps answers fast and JSON-clean

# ---------------------------------------------------------------------------
# 4) TUNING
# ---------------------------------------------------------------------------
DEBATE_ROUNDS = 1                 # discussion rounds after the independent review (1 = fast, 2 = deeper)
MAX_CONCURRENT_PER_PROVIDER = 1   # all 4 reviewers run at once; lower it if you hit rate limits
REQUEST_TIMEOUT = 90              # seconds
MAX_RETRIES = 15                   # retries on 429 / 5xx with backoff
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8000"))


# ---------------------------------------------------------------------------
# 5) CodeCourt 2.0 switches (all optional; environment variables override)
# ---------------------------------------------------------------------------
RAG_ENABLED = os.getenv("RAG_ENABLED", "1") == "1"              # retrieval-augmented agent prompts (knowledge/kb.json)
VERIFY_ENABLED = os.getenv("VERIFY_ENABLED", "1") == "1"        # verify the moderator's corrected code
VERIFY_REPAIR_ROUNDS = int(os.getenv("VERIFY_REPAIR_ROUNDS", "1"))   # controlled correction-and-retest cycles
MODERATOR_BACKEND = os.getenv("MODERATOR_BACKEND", "prompt")    # "prompt" or "finetuned" (needs FT_MODERATOR_URL / FT_MODERATOR_MODEL)
MODERATOR_FALLBACK = True                                        # fall back to the prompt moderator if the fine-tuned endpoint fails
VERIFIER_MODE = os.getenv("VERIFIER_MODE", "annotate")          # "off" | "annotate" | "filter"

# ---- Phase 2 Moderator ----
MODERATOR_VERSION = os.getenv("MODERATOR_VERSION", "v2")            # "v2" = evidence-based adjudication (default), "v1" = Phase 1 moderator (for comparison)
MODERATOR_APPEAL = os.getenv("MODERATOR_APPEAL", "1") == "1"            # stage 2: second look at rejected findings that have independent support
MODERATOR_GAP_SCAN = os.getenv("MODERATOR_GAP_SCAN", "1") == "1"        # stage 3: moderator looks for issues all four agents missed (every claim is verified in code)
MODERATOR_ENFORCE_EVIDENCE = os.getenv("MODERATOR_ENFORCE_EVIDENCE", "1") == "1"   # downgrade 'accepted' findings that have no checkable evidence
