
"""Sensitive information detection engine for LLM-Guard."""

import re


EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

PHONE_PATTERN = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?"
    r"(?:\d[-.\s]?){9,13}\d(?!\w)"
)

SSN_PATTERN = re.compile(
    r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"
)

PAN_PATTERN = re.compile(
    r"(?<![A-Z0-9])[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z](?![A-Z0-9])",
    re.IGNORECASE
)

IFSC_PATTERN = re.compile(
    r"(?<![A-Z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Z0-9])",
    re.IGNORECASE
)

PASSPORT_PATTERN = re.compile(
    r"(?<![A-Z0-9])[A-Z]\d{7}(?![A-Z0-9])",
    re.IGNORECASE
)

AADHAAR_PATTERN = re.compile(
    r"(?<!\d)(?:\d{4}[ -]?){2}\d{4}(?!\d)"
)

NON_PII_NUMERIC_LABEL_PATTERN = re.compile(
    r"\b(?:"
    r"order\s*(?:id|no|number)"
    r"|invoice(?:\s*(?:id|no|number))?"
    r"|reference(?:\s*(?:id|no|number))?"
    r"|version"
    r")\s*[:#=\-]?\s*$",
    re.IGNORECASE
)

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

CARD_PATTERN = re.compile(
    r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
)


# Verhoeff checksum multiplication table
_D = [
    [0,1,2,3,4,5,6,7,8,9],
    [1,2,3,4,0,6,7,8,9,5],
    [2,3,4,0,1,7,8,9,5,6],
    [3,4,0,1,2,8,9,5,6,7],
    [4,0,1,2,3,9,5,6,7,8],
    [5,9,8,7,6,0,4,3,2,1],
    [6,5,9,8,7,1,0,4,3,2],
    [7,6,5,9,8,2,1,0,4,3],
    [8,7,6,5,9,3,2,1,0,4],
    [9,8,7,6,5,4,3,2,1,0],
]

_P = [
    [0,1,2,3,4,5,6,7,8,9],
    [1,5,7,6,2,8,3,0,9,4],
    [5,8,0,3,7,9,6,1,4,2],
    [8,9,1,6,0,4,3,5,2,7],
    [9,4,5,3,1,2,6,8,7,0],
    [4,2,8,6,5,7,3,9,0,1],
    [2,7,9,3,8,0,6,4,1,5],
    [7,0,4,6,9,1,3,2,5,8],
]

_INV = [0,4,3,2,1,5,6,7,8,9]


def _passes_verhoeff(number: str) -> bool:
    """Validate a 12-digit number using Verhoeff checksum."""
    checksum = 0

    for index, digit in enumerate(reversed(number)):
        checksum = _D[checksum][_P[index % 8][int(digit)]]

    return checksum == 0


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

def _has_non_pii_numeric_context(text: str, start: int) -> bool:
    """Check whether a numeric value is immediately preceded by a non-PII label."""
    prefix = text[max(0, start - 40):start]
    return bool(NON_PII_NUMERIC_LABEL_PATTERN.search(prefix))


def detect_sensitive_data(text: str) -> list[dict]:
    """Detect sensitive information in text."""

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

    # Detect API keys
    for pattern in API_KEY_PATTERNS:
        group = 1 if pattern.groups else 0
        add_matches(pattern, "API_KEY", group)

    add_matches(EMAIL_PATTERN, "EMAIL")
    add_matches(SSN_PATTERN, "SSN")
    add_matches(PAN_PATTERN, "PAN")
    add_matches(IFSC_PATTERN, "IFSC")
    add_matches(PASSPORT_PATTERN, "PASSPORT")

    # Aadhaar: format, checksum, and context validation
    for match in AADHAAR_PATTERN.finditer(text):
        value = match.group()
        digits = re.sub(r"\D", "", value)

        if (
            len(digits) == 12
            and _passes_verhoeff(digits)
            and not _has_non_pii_numeric_context(text, match.start())
        ):
            findings.append({
                "type": "AADHAAR",
                "value": value,
                "start": match.start(),
                "end": match.end(),
            })

    # Credit cards must pass Luhn validation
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

    # Phone numbers: ignore non-PII numeric contexts
    for match in PHONE_PATTERN.finditer(text):
        if not _has_non_pii_numeric_context(text, match.start()):
            findings.append({
                "type": "PHONE",
                "value": match.group(),
                "start": match.start(),
                "end": match.end(),
            })

    priority = {
        "API_KEY": 0,
        "CREDIT_CARD": 1,
        "AADHAAR": 2,
        "SSN": 3,
        "PAN": 4,
        "IFSC": 5,
        "PASSPORT": 6,
        "EMAIL": 7,
        "PHONE": 8,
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
