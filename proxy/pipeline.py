"""Unified Security Pipeline: Role 5 (ml_rules) -> Role 4 (Input DLP) -> LLM -> Role 4 (Output DLP)."""
from __future__ import annotations

import time
from typing import Any, Callable

from dlp import sanitize_input, validate_output
from ml_rules import FirewallPolicy, evaluate_prompt
from proxy.llm_client import call_upstream_llm

LLMCallable = Callable[[str, str | None], str]


def run_security_pipeline(
    prompt: str,
    policy: FirewallPolicy | None = None,
    sensitivity: float | None = None,
    model: str | None = None,
    llm_fn: LLMCallable = call_upstream_llm,
) -> dict[str, Any]:
    """Execute the full LLM-Guard request/response security pipeline."""
    start = time.perf_counter()

    # Step 1: Role 5 — Firewall Rules & ML Jailbreak Classifier (Fail-Fast)
    firewall_result = evaluate_prompt(
        prompt,
        sensitivity=sensitivity,
        policy=policy,
    )
    if not firewall_result["allowed"]:
        total_latency = round((time.perf_counter() - start) * 1000, 3)
        return {
            "allowed": False,
            "blocked": True,
            "response": None,
            "sanitized_prompt": None,
            "firewall": firewall_result,
            "input_dlp": None,
            "output_dlp": None,
            "total_latency_ms": total_latency,
        }

    # Step 2: Role 4 — Input DLP Sanitization (PII & Secrets Masking)
    input_dlp_result = sanitize_input(prompt)
    sanitized_prompt = input_dlp_result["sanitized_text"]

    # Step 3: Forward sanitized prompt to Upstream LLM
    raw_llm_output = llm_fn(sanitized_prompt, model)

    # Step 4: Role 4 — Output DLP Validation (Leak Redaction)
    output_dlp_result = validate_output(raw_llm_output)
    safe_response = output_dlp_result["sanitized_text"]

    total_latency = round((time.perf_counter() - start) * 1000, 3)
    return {
        "allowed": True,
        "blocked": False,
        "response": safe_response,
        "sanitized_prompt": sanitized_prompt,
        "firewall": firewall_result,
        "input_dlp": input_dlp_result,
        "output_dlp": output_dlp_result,
        "total_latency_ms": total_latency,
    }
