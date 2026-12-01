"""Output validation entry point for LLM-Guard."""

import time

from dlp.masker import mask_sensitive_data


def validate_output(response: str) -> dict:
    """
    Detect and redact sensitive information in an LLM response.
    """
    start = time.perf_counter()

    if not isinstance(response, str):
        raise TypeError("Response must be a string.")

    result = mask_sensitive_data(response)

    pii_detected = result["pii_detected"]
    entities = result["entities"]
    count = result["detection_count"]

    if pii_detected:
        severity = "HIGH"
        reason = (
            f"Redacted {count} sensitive data "
            f"entity/entities from the LLM response."
        )
    else:
        severity = "LOW"
        reason = "No sensitive information detected in the response."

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
