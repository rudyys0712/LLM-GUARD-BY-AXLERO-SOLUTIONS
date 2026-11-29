"""Unified Role 5 Entry-Point: Two-Layer Firewall (Rules Engine + ML Classifier)."""
from __future__ import annotations

import time
from typing import Any

from ml_rules.classifier import JailbreakClassifier
from ml_rules.normalizer import normalize_prompt
from ml_rules.rules_engine import DEFAULT_MAX_PROMPT_LENGTH, evaluate_rules
from ml_rules.schemas import EvaluationResult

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
    sensitivity: float = 0.5,
    max_length: int = DEFAULT_MAX_PROMPT_LENGTH,
) -> dict[str, Any]:
    """
    Evaluate an incoming prompt through Layer 1 (Deterministic Rules + De-obfuscation)
    and Layer 2 (ML Jailbreak Classifier on raw, normalized, and decoded text).
    """
    start = time.perf_counter()

    # Layer 1: Deterministic Firewall Rules
    rule_result = evaluate_rules(prompt, max_length=max_length)
    if not rule_result["allowed"]:
        return rule_result

    # Layer 2: ML Semantic Jailbreak Classifier
    clamped_sensitivity = max(0.1, min(0.85, float(sensitivity)))
    block_threshold = round(1.0 - clamped_sensitivity, 4)

    try:
        classifier = _get_classifier()
        norm = normalize_prompt(prompt)
        candidates = [prompt]
        if norm.normalized_text != prompt:
            candidates.append(norm.normalized_text)
        candidates.extend(norm.decoded_payloads)
        risk_score = max(classifier.predict_risk(text) for text in candidates)
    except Exception as exc:
        latency = round((time.perf_counter() - start) * 1000, 3)
        return EvaluationResult(
            allowed=False,
            risk_score=1.0,
            severity="HIGH",
            owasp_llm_category="LLM01: Prompt Injection",
            triggered_rule="ML_CLASSIFIER_FAIL_CLOSED",
            reason=f"ML classifier error (fail-closed): {exc}",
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
