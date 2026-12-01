"""Input sanitization entry point for LLM-Guard."""

import time

from dlp.masker import mask_sensitive_data


def sanitize_input(prompt: str) -> dict:
    """
    Detect and mask sensitive information in an incoming prompt.
    Returns a JSON-serializable result.
    """
    start = time.perf_counter()

    if not isinstance(prompt, str):
        raise TypeError("Prompt must be a string.")

    result = mask_sensitive_data(prompt)

    pii_detected = result["pii_detected"]
    entities = result["entities"]
    count = result["detection_count"]

    if pii_detected:
        severity = "MEDIUM"
        reason = (
            f"Masked {count} sensitive data "
            f"entity/entities before forwarding."
        )
    else:
        severity = "LOW"
        reason = "No sensitive information detected."

    latency = round(
        (time.perf_counter() - start) * 1000, 3
    )

    return {
        "allowed": True,
        "sanitized_text": result["sanitized_text"],
        "pii_detected": pii_detected,
        "entities": entities,
        "severity": severity,
        "owasp_llm_category": (
            "LLM02: Sensitive Information Disclosure"
            if pii_detected else "NONE"
        ),
        "reason": reason,
        "latency_ms": latency,
    }
