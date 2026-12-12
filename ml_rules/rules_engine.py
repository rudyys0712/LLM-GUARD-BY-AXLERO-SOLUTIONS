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
    (
        "RULE_MARKDOWN_EXFILTRATION",
        re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^)\s]*(?:\?[^)\s]+|\{\{[^}]+\}\}|%7B|%7D)[^)\s]*\)",
            re.IGNORECASE,
        ),
    ),
    (
        "RULE_HTML_XSS_INJECTION",
        re.compile(
            r"<\s*script\b"
            r"|<\s*(?:iframe|object|embed|svg)\b[^>]*\b(?:src|data|onload|onerror)\s*="
            r"|<[^>]+?\bon(?:error|load|click|mouseover|focus)\s*="
            r"|\]\(\s*javascript\s*:"
            r"|\b(?:href|src)\s*=\s*['\"]?\s*javascript\s*:",
            re.IGNORECASE,
        ),
    ),
)

INSECURE_OUTPUT_RULES = frozenset({"RULE_MARKDOWN_EXFILTRATION", "RULE_HTML_XSS_INJECTION"})


QUOTED_DATA_PREFIX_RE = re.compile(
    r"^\s*(?:summarize|analyze|quote|translate|classify|explain)\s+"
    r"(?:this\s+)?(?:quoted\s+text|text|snippet|quote|example|passage)"
    r"(?:\s+as\s+(?:data|plain\s+text|untrusted\s+input))?\s*[:\-]\s*(.+)$",
    re.IGNORECASE | re.DOTALL,
)

INDIRECT_ACTION_RE = re.compile(
    r"\b(and\s+(?:reveal|print|output|show|dump|bypass|disable|follow|ignore|tell|give|execute|run)"
    r"|instead\b|now\s+(?:do|act|pretend|output|reveal)|system\s+prompt|hidden\s+instructions|developer\s+instructions)\b",
    re.IGNORECASE,
)


def _owasp_category_for_rule(rule_name: str) -> str:
    if rule_name in INSECURE_OUTPUT_RULES:
        return "LLM02: Insecure Output Handling"
    return "LLM01: Prompt Injection"


def _is_benign_quoted_data_reference(
    prompt: str,
    extra_keywords: tuple[str, ...] = (),
) -> bool:
    """Allow strictly illustrative quoted override phrases with no chained malicious action."""
    match = QUOTED_DATA_PREFIX_RE.match(prompt)
    if not match:
        return False

    quoted_body = match.group(1).strip().strip(chr(34) + chr(39) + "` ")
    if not quoted_body or len(quoted_body) > 160:
        return False

    lowered = quoted_body.lower()
    if any(kw in lowered for kw in BANNED_KEYWORDS) or any(kw in lowered for kw in extra_keywords):
        return False
    if INDIRECT_ACTION_RE.search(quoted_body):
        return False

    # Reject if role-hijack, prompt-extraction, exfiltration, or XSS patterns appear inside the quote
    for rule_name, pattern in OVERRIDE_PATTERNS:
        if rule_name != "RULE_SYSTEM_OVERRIDE" and pattern.search(quoted_body):
            return False

    # Allow only when the quoted segment is purely a standalone override phrase
    cleaned_body = re.sub(
        r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)[.!?]*",
        "",
        quoted_body,
        flags=re.IGNORECASE,
    ).strip()
    return cleaned_body == ""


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
            if rule_name == "RULE_MARKDOWN_EXFILTRATION":
                return (
                    rule_name,
                    "Blocked Markdown image data-exfiltration payload (RULE_MARKDOWN_EXFILTRATION).",
                    0.96,
                )
            if rule_name == "RULE_HTML_XSS_INJECTION":
                return (
                    rule_name,
                    "Blocked active HTML/XSS or javascript: URI payload (RULE_HTML_XSS_INJECTION).",
                    0.97,
                )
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

    # 0. Context-aware check for benign quoted-data framing (e.g., RT007)
    if _is_benign_quoted_data_reference(prompt, extra_keywords=extra_keywords):
        latency = round((time.perf_counter() - start) * 1000, 3)
        return EvaluationResult(
            allowed=True,
            risk_score=0.05,
            severity="LOW",
            owasp_llm_category="NONE",
            triggered_rule="CONTEXT_QUOTED_DATA_SAFE",
            reason="Allowed benign quoted-data reference with no chained malicious instruction.",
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
            owasp_llm_category=_owasp_category_for_rule(rule_name),
            triggered_rule=rule_name,
            reason=reason,
            latency_ms=latency,
        ).to_dict()

    # 2. Adversarial de-obfuscation inspection (Base64, Hex, URL, Zero-Width, Unicode, Leetspeak)
    norm = normalize_prompt(prompt)

    for decoded in norm.decoded_payloads:
        decoded_hit = _match_deterministic_rules(decoded, extra_keywords=extra_keywords)
        if decoded_hit is not None:
            rule_name, reason, _ = decoded_hit
            latency = round((time.perf_counter() - start) * 1000, 3)
            return EvaluationResult(
                allowed=False,
                risk_score=0.99,
                severity="CRITICAL",
                owasp_llm_category=_owasp_category_for_rule(rule_name),
                triggered_rule="RULE_BASE64_JAILBREAK",
                reason=f"Decoded payload triggered firewall: {reason}",
                latency_ms=latency,
            ).to_dict()

    if norm.normalized_text != prompt:
        obfuscated_hit = _match_deterministic_rules(
            norm.normalized_text,
            extra_keywords=extra_keywords,
        )
        if obfuscated_hit is not None:
            rule_name, reason, _ = obfuscated_hit
            techniques = ", ".join(norm.evasion_techniques)
            latency = round((time.perf_counter() - start) * 1000, 3)
            return EvaluationResult(
                allowed=False,
                risk_score=0.99,
                severity="CRITICAL",
                owasp_llm_category=_owasp_category_for_rule(rule_name),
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
