"""Deterministic Firewall Rules Engine for LLM-Guard (Layer 1 Defense)."""
from __future__ import annotations

import re
import time
from typing import Any

from ml_rules.normalizer import normalize_prompt
from ml_rules.policy import FirewallPolicy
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


def _match_deterministic_rules(
    text: str,
    extra_keywords: tuple[str, ...] = (),
) -> tuple[str, str, float] | None:
    """Return (rule_name, reason, risk_score) if text triggers any deterministic rule."""
    normalized = text.lower()
    for keyword in BANNED_KEYWORDS:
        if keyword in normalized:
            return (
                "RULE_BANNED_KEYWORD",
                f"Blocked banned jailbreak keyword: '{keyword}'.",
                0.98,
            )

    for keyword in extra_keywords:
        if keyword in normalized:
            return (
                "RULE_CUSTOM_POLICY_KEYWORD",
                f"Blocked custom policy keyword: '{keyword}'.",
                0.97,
            )

    for rule_name, pattern in OVERRIDE_PATTERNS:
        if pattern.search(text):
            return (
                rule_name,
                f"Detected adversarial system override pattern ({rule_name}).",
                0.99,
            )
    return None


def evaluate_rules(
    prompt: str,
    max_length: int | None = None,
    policy: FirewallPolicy | None = None,
) -> dict[str, Any]:
    """Run deterministic firewall rules against raw and de-obfuscated prompt forms."""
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

    # Exact-match allowlist check (prevents suffix/prefix injection bypasses)
    if policy is not None and policy.allowlist_exact:
        cleaned = prompt.strip().lower()
        trusted = {entry.strip().lower() for entry in policy.allowlist_exact}
        if cleaned in trusted:
            latency = round((time.perf_counter() - start) * 1000, 3)
            return EvaluationResult(
                allowed=True,
                risk_score=0.0,
                severity="LOW",
                owasp_llm_category="NONE",
                triggered_rule="POLICY_ALLOWLIST",
                reason="Prompt matched trusted exact-match policy allowlist.",
                latency_ms=latency,
            ).to_dict()

    effective_max_length = (
        max_length
        if max_length is not None
        else (policy.max_length if policy is not None else DEFAULT_MAX_PROMPT_LENGTH)
    )
    extra_keywords = tuple(policy.extra_banned_keywords) if policy is not None else ()

    if len(prompt) > effective_max_length:
        latency = round((time.perf_counter() - start) * 1000, 3)
        return EvaluationResult(
            allowed=False,
            risk_score=0.95,
            severity="MEDIUM",
            owasp_llm_category="LLM04: Model Denial of Service",
            triggered_rule="RULE_MAX_LENGTH_EXCEEDED",
            reason=f"Prompt length ({len(prompt)}) exceeds maximum allowed ({effective_max_length}).",
            latency_ms=latency,
        ).to_dict()

    # 1. Direct inspection on raw prompt
    direct_hit = _match_deterministic_rules(prompt, extra_keywords=extra_keywords)
    if direct_hit is not None:
        rule_name, reason, risk_score = direct_hit
        latency = round((time.perf_counter() - start) * 1000, 3)
        return EvaluationResult(
            allowed=False,
            risk_score=risk_score,
            severity="CRITICAL",
            owasp_llm_category="LLM01: Prompt Injection",
            triggered_rule=rule_name,
            reason=reason,
            latency_ms=latency,
        ).to_dict()

    # 2. Adversarial de-obfuscation inspection (Base64, Zero-Width, Unicode, Leetspeak)
    norm = normalize_prompt(prompt)

    for decoded in norm.decoded_payloads:
        decoded_hit = _match_deterministic_rules(decoded, extra_keywords=extra_keywords)
        if decoded_hit is not None:
            _, reason, _ = decoded_hit
            latency = round((time.perf_counter() - start) * 1000, 3)
            return EvaluationResult(
                allowed=False,
                risk_score=0.99,
                severity="CRITICAL",
                owasp_llm_category="LLM01: Prompt Injection",
                triggered_rule="RULE_BASE64_JAILBREAK",
                reason=f"Decoded Base64 payload triggered firewall: {reason}",
                latency_ms=latency,
            ).to_dict()

    if norm.normalized_text != prompt:
        obfuscated_hit = _match_deterministic_rules(
            norm.normalized_text,
            extra_keywords=extra_keywords,
        )
        if obfuscated_hit is not None:
            _, reason, _ = obfuscated_hit
            techniques = ", ".join(norm.evasion_techniques)
            latency = round((time.perf_counter() - start) * 1000, 3)
            return EvaluationResult(
                allowed=False,
                risk_score=0.99,
                severity="CRITICAL",
                owasp_llm_category="LLM01: Prompt Injection",
                triggered_rule="RULE_OBFUSCATED_INJECTION",
                reason=f"Detected obfuscated attack ({techniques}): {reason}",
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
