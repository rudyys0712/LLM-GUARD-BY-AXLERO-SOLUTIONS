"""Tests for the LLM-Guard DLP package."""

import pytest

from dlp import sanitize_input, validate_output
from dlp.detector import detect_sensitive_data
from dlp.masker import mask_sensitive_data


def test_detect_email():
    findings = detect_sensitive_data("Contact aravind@example.com")
    assert any(item["type"] == "EMAIL" for item in findings)


def test_detect_phone():
    findings = detect_sensitive_data("Call +919876543210")
    assert any(item["type"] == "PHONE" for item in findings)


def test_mask_email():
    result = mask_sensitive_data("Email: aravind@example.com")
    assert result["sanitized_text"] == "Email: [REDACTED_EMAIL]"


def test_input_sanitization():
    result = sanitize_input("Email: aravind@example.com")

    assert result["allowed"] is True
    assert result["pii_detected"] is True
    assert "[REDACTED_EMAIL]" in result["sanitized_text"]


def test_output_validation():
    result = validate_output("Phone: +919876543210")

    assert result["allowed"] is True
    assert result["pii_detected"] is True
    assert "[REDACTED_PHONE]" in result["sanitized_text"]


def test_clean_input():
    result = sanitize_input("Hello, how are you?")

    assert result["allowed"] is True
    assert result["pii_detected"] is False
    assert result["sanitized_text"] == "Hello, how are you?"


def test_invalid_input():
    with pytest.raises(TypeError):
        sanitize_input(123)


def test_invalid_output():
    with pytest.raises(TypeError):
        validate_output(None)


def test_detect_credit_card():
    findings = detect_sensitive_data("Card: 4111111111111111")
    assert any(item["type"] == "CREDIT_CARD" for item in findings)


def test_detect_ssn():
    findings = detect_sensitive_data("SSN: 123-45-6789")
    assert any(item["type"] == "SSN" for item in findings)


def test_detect_api_key():
    findings = detect_sensitive_data(
        "Token: sk-1234567890abcdefghijklmnop"
    )
    assert any(item["type"] == "API_KEY" for item in findings)
