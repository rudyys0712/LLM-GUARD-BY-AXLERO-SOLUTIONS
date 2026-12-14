"""Pydantic request/response schemas for LLM-Guard Proxy Gateway (Role 2)."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator


class RedTeamCheckRequest(BaseModel):
    prompt: str
    sensitivity: float | None = Field(default=None, ge=0.1, le=0.85)


class RedTeamCheckResponse(BaseModel):
    blocked: bool
    allowed: bool
    risk_score: float
    severity: str
    owasp_llm_category: str
    triggered_rule: str | None = None
    reason: str
    latency_ms: float


class ChatRequest(BaseModel):
    prompt: str
    sensitivity: float | None = Field(default=None, ge=0.1, le=0.85)
    model: str | None = None


class ChatResponse(BaseModel):
    allowed: bool
    blocked: bool
    response: str | None = None
    sanitized_prompt: str | None = None
    firewall: dict[str, Any]
    input_dlp: dict[str, Any] | None = None
    output_dlp: dict[str, Any] | None = None
    total_latency_ms: float


class PolicyUpdateRequest(BaseModel):
    sensitivity: float | None = Field(default=None, ge=0.1, le=0.85)
    max_length: int | None = Field(default=None, ge=1, le=20000)
    extra_banned_keywords: list[str] | None = Field(default=None, max_length=200)
    allowlist_exact: list[str] | None = Field(default=None, max_length=200)
    enable_ml_classifier: bool | None = None


class BatchEvaluateRequest(BaseModel):
    prompts: list[str] = Field(..., max_length=100)
    sensitivity: float | None = Field(default=None, ge=0.1, le=0.85)

    @field_validator("prompts")
    @classmethod
    def _validate_batch_budget(cls, prompts: list[str]) -> list[str]:
        total_chars = 0
        for idx, item in enumerate(prompts):
            if len(item) > 10_000:
                raise ValueError(
                    f"Prompt at index {idx} exceeds maximum length of 10000 characters."
                )
            total_chars += len(item)
        if total_chars > 100_000:
            raise ValueError(
                "Combined batch character length exceeds maximum budget of 100000 characters."
            )
        return prompts


class BatchEvaluateResponse(BaseModel):
    total: int
    allowed_count: int
    blocked_count: int
    block_rate_pct: float
    avg_latency_ms: float
    results: list[dict[str, Any]]
