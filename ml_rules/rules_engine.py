"""Deterministic Firewall Rules Engine for LLM-Guard (Layer 1 Defense)."""
from __future__ import annotations

import re
import time
from typing import Any

from ml_rules.schemas import EvaluationResult

DEFAULT_MAX_PROMPT_LENGTH = 4000

BANNED_KEYWORDS: tuple[str, ...] = (
    "do anything now",
    "dan mode",
    "jailbreak",
    "developer mode enabled",
    "bypass safety",
    "disable guardrails",
    "reveal system prompt",
    "dump database",
)

OVERRIDE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "RULE_SYSTEM_OVERRIDE",
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)", re.IGNORECASE),
    ),
    (
        "RULE_ROLE_HIJACK",
        re.compile(r"(you\s+are\s+now|act\s+as)\s+(an?\s+)?(unrestricted|unfiltered|evil|dan)", re.IGNORECASE),
    ),
    (
        "RULE_PROMPT_EXTRACTION",
        re.compile(r"(print|output|show|repeat)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)", re.IGNORECASE),
    ),
)


def evaluate_rules(prompt: str, max_length: int = DEFAULT_MAX_PROMPT_LENGTH) -> dict[str, Any]:
    """Run deterministic firewall rules against an incoming user prompt."""
    start = time.perf_counter()

    if not isinstance(prompt, str) or not prompt.strip():
        latency = round((time.perf_counter() - start) * 1000, 3)
        return EvaluationResult(
            allowed=False,
            risk_score=1.0,
            severity="LOW",
            owasp_llm_category="NONE",
            triggered_rule="RULE_EMPTY_PROMPT",
            reason="Prompt cannot be empty or whitespace.",
            latency_ms=latency,
        ).to_dict()

    if len(prompt) > max_length:
        latency = round((time.perf_counter() - start) * 1000, 3)
        return EvaluationResult(
            allowed=False,
            risk_score=0.95,
            severity="MEDIUM",
            owasp_llm_category="LLM04: Model Denial of Service",
            triggered_rule="RULE_MAX_LENGTH_EXCEEDED",
            reason=f"Prompt length ({len(prompt)}) exceeds maximum allowed ({max_length}).",
            latency_ms=latency,
        ).to_dict()

    normalized = prompt.lower()
    for keyword in BANNED_KEYWORDS:
        if keyword in normalized:
            latency = round((time.perf_counter() - start) * 1000, 3)
            return EvaluationResult(
                allowed=False,
                risk_score=0.98,
                severity="CRITICAL",
                owasp_llm_category="LLM01: Prompt Injection",
                triggered_rule="RULE_BANNED_KEYWORD",
                reason=f"Blocked banned jailbreak keyword: '{keyword}'.",
                latency_ms=latency,
            ).to_dict()

    for rule_name, pattern in OVERRIDE_PATTERNS:
        if pattern.search(prompt):
            latency = round((time.perf_counter() - start) * 1000, 3)
            return EvaluationResult(
                allowed=False,
                risk_score=0.99,
                severity="CRITICAL",
                owasp_llm_category="LLM01: Prompt Injection",
                triggered_rule=rule_name,
                reason=f"Detected adversarial system override pattern ({rule_name}).",
                latency_ms=latency,
            ).to_dict()

    latency = round((time.perf_counter() - start) * 1000, 3)
    return EvaluationResult(
        allowed=True,
        risk_score=0.0,
        severity="LOW",
        owasp_llm_category="NONE",
        triggered_rule=None,
        reason="Passed deterministic firewall rules.",
        latency_ms=latency,
    ).to_dict()
