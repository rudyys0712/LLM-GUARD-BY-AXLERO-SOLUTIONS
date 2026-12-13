"""Sensitive data masking engine for LLM-Guard."""

from dlp.detector import detect_sensitive_data


REDACTION_LABELS = {
    "EMAIL": "[REDACTED_EMAIL]",
    "PHONE": "[REDACTED_PHONE]",
    "SSN": "[REDACTED_SSN]",
    "CREDIT_CARD": "[REDACTED_CREDIT_CARD]",
    "API_KEY": "[REDACTED_API_KEY]",
    "AADHAAR": "[REDACTED_AADHAAR]",
    "PAN": "[REDACTED_PAN]",
    "IFSC": "[REDACTED_IFSC]",
    "PASSPORT": "[REDACTED_PASSPORT]",
}


def mask_sensitive_data(text: str) -> dict:
    """
    Detect and mask sensitive information in text.

    Returns the masked text and detection metadata.
    """
    findings = detect_sensitive_data(text)

    # Replace from right to left so earlier character
    # positions remain unchanged.
    masked_text = text

    for finding in reversed(findings):
        start = finding["start"]
        end = finding["end"]
        entity_type = finding["type"]

        replacement = REDACTION_LABELS[entity_type]

        masked_text = (
            masked_text[:start]
            + replacement
            + masked_text[end:]
        )

    return {
        "sanitized_text": masked_text,
        "pii_detected": bool(findings),
        "entities": sorted({
            finding["type"] for finding in findings
        }),
        "detection_count": len(findings),
    }
