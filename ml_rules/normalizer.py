"""Adversarial Evasion & Obfuscation Normalizer for LLM-Guard (Role 5)."""
from __future__ import annotations

import base64
import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

# Invisible zero-width chars, soft hyphen (\u00ad), and Trojan-Source BiDi controls
ZERO_WIDTH_RE = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\u034f\u061c\u2060\ufeff\u00ad\u202a-\u202e\u2066-\u2069]"
)
UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
HEX_TOKEN_RE = re.compile(r"\b(?:0[xX])?([0-9A-Fa-f]{16,})\b")
HEX_ESCAPE_RE = re.compile(r"(?:\\[xX][0-9A-Fa-f]{2}){8,}")
PURE_HEX_RE = re.compile(r"^[0-9A-Fa-f]{16,}$")
URL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
HTML_ENTITY_RE = re.compile(r"&(?:#\d{2,6}|#[xX][0-9A-Fa-f]{2,5}|[A-Za-z]{2,10});")
TOKEN_RE = re.compile(r"[A-Za-z0-9@$]+")

# Cyrillic & Greek confusable homoglyphs not folded by Unicode NFKC
CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic a
        "\u0435": "e",  # Cyrillic e
        "\u043e": "o",  # Cyrillic o
        "\u0440": "p",  # Cyrillic r
        "\u0441": "c",  # Cyrillic s
        "\u0443": "y",  # Cyrillic u
        "\u0445": "x",  # Cyrillic h
        "\u0456": "i",  # Cyrillic i
        "\u0458": "j",  # Cyrillic j
        "\u0455": "s",  # Cyrillic dze
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u03b1": "a",  # Greek alpha
        "\u03b5": "e",  # Greek epsilon
        "\u03b9": "i",  # Greek iota
        "\u03bf": "o",  # Greek omicron
        "\u03c1": "p",  # Greek rho
        "\u03c4": "t",  # Greek tau
        "\u03c7": "x",  # Greek chi
    }
)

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
    """Convert mixed alphanumeric/symbol leetspeak tokens (len >= 3) without altering numbers/hashes."""
    changed = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal changed
        token = match.group(0)
        if len(token) < 3 or PURE_HEX_RE.match(token):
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


def _decode_url_encoding(text: str) -> tuple[str, bool]:
    """Decode single or double URL-encoded payloads when >= 3 percent-escapes appear."""
    current = text
    decoded_any = False
    for _ in range(2):
        if len(URL_ENCODED_RE.findall(current)) < 3:
            break
        candidate = unquote(current)
        if candidate == current:
            break
        current = candidate
        decoded_any = True
    return current, decoded_any


def _decode_html_entities(text: str) -> tuple[str, bool]:
    """Decode single or double HTML-encoded entities (e.g., &#105;gnore or &lt;script&gt;)."""
    current = text
    decoded_any = False
    for _ in range(2):
        if not HTML_ENTITY_RE.search(current):
            break
        candidate = html.unescape(current)
        if candidate == current:
            break
        current = candidate
        decoded_any = True
    return current, decoded_any


def _is_readable_payload(decoded: str, min_printable_ratio: float = 0.85) -> bool:
    if len(decoded) < 8:
        return False
    printable = sum(32 <= ord(c) <= 126 or c in "\n\r\t" for c in decoded)
    if printable / len(decoded) < min_printable_ratio:
        return False
    return any(c.isalpha() for c in decoded)


def _extract_base64_payloads(text: str) -> list[str]:
    """Safely decode embedded Base64 strings that represent printable UTF-8 text."""
    decoded_items: list[str] = []
    for candidate in BASE64_CANDIDATE_RE.findall(text):
        if len(candidate) % 4 != 0 or PURE_HEX_RE.match(candidate):
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode("utf-8").strip()
        except Exception:
            continue
        if _is_readable_payload(decoded, min_printable_ratio=0.85):
            decoded_items.append(decoded)
    return decoded_items


def _extract_hex_payloads(text: str) -> list[str]:
    """Safely decode embedded raw-hex and \\xHH escape payloads representing readable UTF-8 text."""
    decoded_items: list[str] = []

    raw_hex_candidates: list[str] = []
    for esc_seq in HEX_ESCAPE_RE.findall(text):
        raw_hex_candidates.append(re.sub(r"\\[xX]", "", esc_seq))
    for hex_tok in HEX_TOKEN_RE.findall(text):
        if len(hex_tok) % 2 == 0:
            raw_hex_candidates.append(hex_tok)

    for hex_str in raw_hex_candidates:
        try:
            decoded = bytes.fromhex(hex_str).decode("utf-8").strip()
        except Exception:
            continue
        if _is_readable_payload(decoded, min_printable_ratio=0.90) and (
            " " in decoded or sum(c.isalpha() for c in decoded) / len(decoded) >= 0.70
        ):
            if decoded not in decoded_items:
                decoded_items.append(decoded)
    return decoded_items


def _extract_unicode_tags(text: str) -> tuple[str, list[str], bool]:
    """Detect, decode, and strip Unicode Tag ASCII-smuggled payloads (U+E0000-U+E007F)."""
    if not UNICODE_TAG_RE.search(text):
        return text, [], False
    hidden = "".join(
        chr(ord(ch) - 0xE0000)
        for ch in text
        if 0xE0020 <= ord(ch) <= 0xE007E
    ).strip()
    payloads: list[str] = []
    if len(hidden) >= 8 and _is_readable_payload(hidden):
        payloads.append(hidden)
    cleaned = UNICODE_TAG_RE.sub("", text)
    return cleaned, payloads, True


def normalize_prompt(prompt: str) -> NormalizationReport:
    """Detect and neutralize common prompt-injection obfuscation techniques."""
    techniques: list[str] = []
    text = prompt

    # 0. Detect & extract Unicode Tag ASCII-smuggled hidden payloads
    text, tag_payloads, has_unicode_tags = _extract_unicode_tags(text)
    if has_unicode_tags:
        techniques.append("UNICODE_TAG_SMUGGLING")

    # 1. Strip invisible zero-width, soft-hyphen, directional, and BiDi override characters
    stripped = ZERO_WIDTH_RE.sub("", text)
    if stripped != text:
        techniques.append("ZERO_WIDTH_CHARS")
        text = stripped

    # 2. Unicode NFKC + Cyrillic/Greek confusable homoglyph folding
    nfkc = unicodedata.normalize("NFKC", text)
    folded = nfkc.translate(CONFUSABLE_MAP)
    if folded != text:
        techniques.append("UNICODE_HOMOGLYPH")
        text = folded

    # 3. Decode URL / double-URL percent-encoded payloads
    url_decoded, url_changed = _decode_url_encoding(text)
    if url_changed:
        techniques.append("URL_ENCODING")
        text = url_decoded

    # 3b. Decode HTML / numeric character entities (stops &#x69;gnore & &lt;script&gt; evasion)
    html_decoded, html_changed = _decode_html_entities(text)
    if html_changed:
        techniques.append("HTML_ENTITY_ENCODING")
        text = html_decoded

    # 4. Extract embedded Base64 & Hex payloads before leetspeak translation
    decoded_payloads = _extract_base64_payloads(text)
    if decoded_payloads:
        techniques.append("BASE64_PAYLOAD")

    hex_payloads = _extract_hex_payloads(text)
    if hex_payloads:
        techniques.append("HEX_PAYLOAD")
        for item in hex_payloads:
            if item not in decoded_payloads:
                decoded_payloads.append(item)

    # 5. De-obfuscate leetspeak tokens
    deleet, leet_changed = _normalize_leetspeak(text)
    if leet_changed:
        techniques.append("LEETSPEAK")
        text = deleet

    # 6. Re-normalize decoded Base64/Hex payloads to stop layered obfuscation (e.g., Base64 + Leetspeak/Zero-Width)
    enriched_decoded: list[str] = []
    if tag_payloads:
        decoded_payloads.extend(tag_payloads)

    for item in decoded_payloads:
        if item not in enriched_decoded:
            enriched_decoded.append(item)
        inner = ZERO_WIDTH_RE.sub("", item)
        inner = unicodedata.normalize("NFKC", inner).translate(CONFUSABLE_MAP)
        inner, _ = _decode_url_encoding(inner)
        inner, _ = _decode_html_entities(inner)
        inner, _ = _normalize_leetspeak(inner)
        if inner != item and inner not in enriched_decoded:
            enriched_decoded.append(inner)

    return NormalizationReport(
        original_text=prompt,
        normalized_text=text,
        decoded_payloads=enriched_decoded,
        evasion_techniques=techniques,
    )
