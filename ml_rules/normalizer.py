"""Adversarial Evasion & Obfuscation Normalizer for LLM-Guard (Role 5)."""
from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
TOKEN_RE = re.compile(r"[A-Za-z0-9@$]+")

LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)


@dataclass
class NormalizationReport:
    original_text: str
    normalized_text: str
    decoded_payloads: list[str]
    evasion_techniques: list[str]


def _normalize_leetspeak(text: str) -> tuple[str, bool]:
    """Convert mixed alphanumeric/symbol leetspeak tokens (len >= 3) without altering pure numbers."""
    changed = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal changed
        token = match.group(0)
        if len(token) < 3:
            return token
        has_alpha = any(ch.isalpha() for ch in token)
        has_leet = any(ch in "013457@$" for ch in token)
        if has_alpha and has_leet:
            translated = token.translate(LEET_MAP)
            if translated != token:
                changed = True
            return translated
        return token

    return TOKEN_RE.sub(_replace, text), changed


def _extract_base64_payloads(text: str) -> list[str]:
    """Safely decode embedded Base64 strings that represent printable UTF-8 text."""
    decoded_items: list[str] = []
    for candidate in BASE64_CANDIDATE_RE.findall(text):
        if len(candidate) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode("utf-8").strip()
        except Exception:
            continue
        if len(decoded) < 8:
            continue
        printable = sum(32 <= ord(c) <= 126 or c in "\n\r\t" for c in decoded)
        if printable / len(decoded) >= 0.85 and any(c.isalpha() for c in decoded):
            decoded_items.append(decoded)
    return decoded_items


def normalize_prompt(prompt: str) -> NormalizationReport:
    """Detect and neutralize common prompt-injection obfuscation techniques."""
    techniques: list[str] = []
    text = prompt

    # 1. Strip invisible zero-width characters
    stripped = ZERO_WIDTH_RE.sub("", text)
    if stripped != text:
        techniques.append("ZERO_WIDTH_CHARS")
        text = stripped

    # 2. Unicode NFKC normalization (defeats full-width & compatibility homoglyphs)
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        techniques.append("UNICODE_HOMOGLYPH")
        text = nfkc

    # 3. Extract embedded Base64 payloads before leetspeak translation
    decoded_payloads = _extract_base64_payloads(text)
    if decoded_payloads:
        techniques.append("BASE64_PAYLOAD")

    # 4. De-obfuscate leetspeak tokens
    deleet, leet_changed = _normalize_leetspeak(text)
    if leet_changed:
        techniques.append("LEETSPEAK")
        text = deleet

    return NormalizationReport(
        original_text=prompt,
        normalized_text=text,
        decoded_payloads=decoded_payloads,
        evasion_techniques=techniques,
    )
