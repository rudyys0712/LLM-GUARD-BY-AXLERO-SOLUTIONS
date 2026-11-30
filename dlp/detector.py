"""Sensitive information detection engine for LLM-Guard."""

import re


# Email addresses
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# Phone numbers (international and Indian formats)
PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?"
    r"(?:\d[-.\s]?){9,13}\d(?!\w)"
)

# Potential US Social Security Numbers
SSN_PATTERN = re.compile(
    r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"
)

# Common API key formats
API_KEY_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key)"
        r"\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{12,})"
    ),
]

# Credit card candidate numbers
CARD_PATTERN = re.compile(
    r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
)


def _passes_luhn(number: str) -> bool:
    """Validate a card number using the Luhn algorithm."""
    digits = [int(char) for char in number]

    if not 13 <= len(digits) <= 19:
        return False

    checksum = 0

    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit

    return checksum % 10 == 0


def detect_sensitive_data(text: str) -> list[dict]:
    """
    Detect sensitive information in text.

    Returns a list containing entity type, matched value,
    and character positions.
    """
    if not isinstance(text, str):
        raise TypeError("Input must be a string.")

    findings = []

    def add_matches(pattern, entity_type, group=0):
        for match in pattern.finditer(text):
            start, end = match.span(group)
            value = match.group(group)

            if value:
                findings.append({
                    "type": entity_type,
                    "value": value,
                    "start": start,
                    "end": end,
                })

    # Detect API keys first
    for pattern in API_KEY_PATTERNS:
        group = 1 if pattern.groups else 0
        add_matches(pattern, "API_KEY", group)

    add_matches(EMAIL_PATTERN, "EMAIL")
    add_matches(SSN_PATTERN, "SSN")

    # Credit cards must pass the Luhn checksum
    for match in CARD_PATTERN.finditer(text):
        value = match.group()
        digits = re.sub(r"\D", "", value)

        if _passes_luhn(digits):
            findings.append({
                "type": "CREDIT_CARD",
                "value": value,
                "start": match.start(),
                "end": match.end(),
            })

    add_matches(PHONE_PATTERN, "PHONE")

    # Sort findings and remove overlapping lower-priority matches
    priority = {
        "API_KEY": 0,
        "CREDIT_CARD": 1,
        "SSN": 2,
        "EMAIL": 3,
        "PHONE": 4,
    }

    findings.sort(
        key=lambda item: (item["start"], priority[item["type"]])
    )

    filtered = []

    for finding in findings:
        overlaps = any(
            finding["start"] < existing["end"]
            and finding["end"] > existing["start"]
            for existing in filtered
        )

        if not overlaps:
            filtered.append(finding)

    return filtered
