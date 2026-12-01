"""Data models and small helpers shared across modules."""

import json
import re

from pydantic import BaseModel, Field, field_validator


class Comment(BaseModel):
    agent: str
    round: int
    line: int | None = None
    severity: str = "suggestion"      # critical | warning | suggestion
    message: str = ""
    reply_to: str | None = None       # agent being answered (debate rounds)
    stance: str = "new"               # new | agree | rebut
    confidence: float | None = None   # 0..1, the agent's own estimate
    cwe: str | None = None            # e.g. "CWE-89"
    evidence: str | None = None       # quoted code that supports the finding


class ReviewRequest(BaseModel):
    code: str = Field(min_length=1, max_length=200_000)          # input validation: bounded size
    language: str = "python"
    rounds: int | None = Field(default=None, ge=0, le=2)         # None -> config.DEBATE_ROUNDS
    tests: str | None = Field(default=None, max_length=50_000)   # optional unit tests (Python): run against the corrected code in the sandbox

    @field_validator("language")
    @classmethod
    def _lang(cls, v):
        from languages import SUPPORTED
        if v not in SUPPORTED + ["other"]:
            raise ValueError(f"language must be one of {SUPPORTED + ['other']}")
        return v


def parse_json(raw: str) -> dict:
    """Tolerant JSON extraction: ignores <think> blocks, fences and chatter."""
    raw = re.sub(r"<think>.*?</think>", "", raw, flags=re.S)
    start, end = raw.find("{"), raw.rfind("}")
    return json.loads(raw[start:end + 1])


def numbered(code: str) -> str:
    return "\n".join(f"{i:>4}: {line}" for i, line in enumerate(code.splitlines(), 1))
