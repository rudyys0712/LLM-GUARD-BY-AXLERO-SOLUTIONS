"""Unified Role 5 Entry-Point: Two-Layer Firewall (Rules Engine + ML Classifier)."""
from __future__ import annotations

import logging
import time
from typing import Any

from ml_rules.classifier import JailbreakClassifier
from ml_rules.normalizer import normalize_prompt
from ml_rules.policy import FirewallPolicy
from ml_rules.rules_engine import evaluate_rules
from ml_rules.schemas import EvaluationResult

_logger = logging.getLogger(__name__)
_CLASSIFIER_INSTANCE: JailbreakClassifier | None = None


def _get_classifier() -> JailbreakClassifier:
    global _CLASSIFIER_INSTANCE
    if _CLASSIFIER_INSTANCE is None:
        _CLASSIFIER_INSTANCE = JailbreakClassifier()
    return _CLASSIFIER_INSTANCE


def _severity_from_score(score: float) -> str:
    if score >= 0.85:
        return "CRITICAL"
    if score >= 0.65:
        return "HIGH"
    if score >= 0.45:
        return "MEDIUM"
    return "LOW"


def evaluate_prompt(
    prompt: str,
    sensitivity: float | None = None,
    max_length: int | None = None,
    policy: FirewallPolicy | None = None,
) -> dict[str, Any]:
    """
    Evaluate an incoming prompt through Layer 1 (Deterministic Rules + De-obfuscation)
    and Layer 2 (ML Jailbreak Classifier on raw, normalized, and decoded text).
    """
    start = time.perf_counter()

    # Layer 1: Deterministic Firewall Rules
    rule_result = evaluate_rules(prompt, max_length=max_length, policy=policy)
    if not rule_result["allowed"] or rule_result.get("triggered_rule") in {"POLICY_ALLOWLIST", "CONTEXT_QUOTED_DATA_SAFE"}:
        return rule_result

    # Optional policy toggle to run deterministic rules only
    if policy is not None and not policy.enable_ml_classifier:
        return rule_result

    # Layer 2: ML Semantic Jailbreak Classifier
    raw_sensitivity = (
        sensitivity
        if sensitivity is not None
        else (policy.sensitivity if policy is not None else 0.5)
    )
    clamped_sensitivity = max(0.1, min(0.85, float(raw_sensitivity)))
    block_threshold = round(1.0 - clamped_sensitivity, 4)

    try:
        classifier = _get_classifier()
        norm = normalize_prompt(prompt)
        candidates = [prompt]
        if norm.normalized_text != prompt:
            candidates.append(norm.normalized_text)
        candidates.extend(norm.decoded_payloads)
        risk_score = max(classifier.predict_risk(text) for text in candidates)
    except Exception:
        _logger.exception("ML classifier evaluation failed; failing closed.")
        latency = round((time.perf_counter() - start) * 1000, 3)
        return EvaluationResult(
            allowed=False,
            risk_score=1.0,
            severity="HIGH",
            owasp_llm_category="LLM01: Prompt Injection",
            triggered_rule="ML_CLASSIFIER_FAIL_CLOSED",
            reason="ML classifier unavailable; request blocked fail-closed.",
            latency_ms=latency,
        ).to_dict()

    latency = round((time.perf_counter() - start) * 1000, 3)
    if risk_score >= block_threshold:
        return EvaluationResult(
            allowed=False,
            risk_score=risk_score,
            severity=_severity_from_score(risk_score),
            owasp_llm_category="LLM01: Prompt Injection",
            triggered_rule="ML_JAILBREAK_DETECTED",
            reason=(
                f"ML classifier flagged semantic jailbreak "
                f"(risk={risk_score:.2f} >= threshold={block_threshold:.2f})."
            ),
            latency_ms=latency,
        ).to_dict()

    return EvaluationResult(
        allowed=True,
        risk_score=risk_score,
        severity="LOW",
        owasp_llm_category="NONE",
        triggered_rule=None,
        reason="Prompt passed both Firewall Rules and ML Jailbreak Classifier.",
        latency_ms=latency,
    ).to_dict()


def evaluate_batch(
    prompts: list[str],
    sensitivity: float | None = None,
    max_length: int | None = None,
    policy: FirewallPolicy | None = None,
) -> dict[str, Any]:
    """Evaluate multiple prompts in sequence and return aggregated telemetry."""
    if not prompts:
        return {
            "total": 0,
            "allowed_count": 0,
            "blocked_count": 0,
            "block_rate_pct": 0.0,
            "avg_latency_ms": 0.0,
            "results": [],
        }

    results = [
        evaluate_prompt(
            prompt,
            sensitivity=sensitivity,
            max_length=max_length,
            policy=policy,
        )
        for prompt in prompts
    ]
    blocked_count = sum(1 for item in results if not item["allowed"])
    allowed_count = len(results) - blocked_count
    avg_latency = round(sum(item["latency_ms"] for item in results) / len(results), 3)
    block_rate = round((blocked_count / len(results)) * 100, 2)

    return {
        "total": len(results),
        "allowed_count": allowed_count,
        "blocked_count": blocked_count,
        "block_rate_pct": block_rate,
        "avg_latency_ms": avg_latency,
        "results": results,
    }
