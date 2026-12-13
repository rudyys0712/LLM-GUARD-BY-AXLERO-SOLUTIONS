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


def test_detect_aadhaar():
    # Synthetic number with a valid Verhoeff checksum.
    findings = detect_sensitive_data("ID: 123456789010")

    assert any(item["type"] == "AADHAAR" for item in findings)


def test_reject_invalid_aadhaar_checksum():
    findings = detect_sensitive_data("ID: 123456789011")

    assert not any(item["type"] == "AADHAAR" for item in findings)


def test_detect_pan():
    findings = detect_sensitive_data("PAN: ABCPA1234F")

    assert any(item["type"] == "PAN" for item in findings)


def test_reject_invalid_pan_format():
    findings = detect_sensitive_data("PAN: ABC123")

    assert not any(item["type"] == "PAN" for item in findings)

def test_reject_invalid_pan_category():
    findings = detect_sensitive_data("PAN: ABCDE1234F")

    assert not any(item["type"] == "PAN" for item in findings)


def test_detect_valid_pan_categories():
    valid_pans = [
    "ABCPA1234F",  # P - Individual
    "ABCCA1234F",  # C - Company
    "ABCHA1234F",  # H - HUF
    "ABCFA1234F",  # F - Firm
    "ABCAA1234F",  # A - Association of Persons
    "ABCTA1234F",  # T - Trust
    "ABCBA1234F",  # B - Body of Individuals
    "ABCLA1234F",  # L - Local Authority
    "ABCJA1234F",  # J - Artificial Juridical Person
    "ABCGA1234F",  # G - Government
    ]

    for pan in valid_pans:
        findings = detect_sensitive_data(f"PAN: {pan}")

        assert any(
            item["type"] == "PAN" and item["value"] == pan
            for item in findings
        )


def test_detect_lowercase_pan():
    findings = detect_sensitive_data("PAN: abcpa1234f")

    assert any(item["type"] == "PAN" for item in findings)


def test_mask_aadhaar_and_pan():
    result = mask_sensitive_data(
        "Aadhaar: 123456789010, PAN: ABCPA1234F"
    )

    assert "[REDACTED_AADHAAR]" in result["sanitized_text"]
    assert "[REDACTED_PAN]" in result["sanitized_text"]

    assert "123456789010" not in result["sanitized_text"]
    assert "ABCPA1234F" not in result["sanitized_text"]

def test_detect_valid_ifsc():
    findings = detect_sensitive_data("Bank IFSC: HDFC0123456")

    assert any(
        item["type"] == "IFSC"
        and item["value"] == "HDFC0123456"
        for item in findings
    )


def test_detect_lowercase_ifsc():
    findings = detect_sensitive_data("Bank IFSC: hdfc0123456")

    assert any(
        item["type"] == "IFSC"
        for item in findings
    )


def test_reject_invalid_ifsc():
    invalid_codes = [
        "HDFC1123456",  # Fifth character must be zero
        "12340123456",  # First four characters must be letters
        "HDFC012345",   # Too short
        "HDFC01234567", # Too long
    ]

    for code in invalid_codes:
        findings = detect_sensitive_data(f"IFSC: {code}")

        assert not any(
            item["type"] == "IFSC"
            for item in findings
        )


def test_mask_ifsc():
    result = mask_sensitive_data("Bank IFSC: HDFC0123456")

    assert result["sanitized_text"] == (
        "Bank IFSC: [REDACTED_IFSC]"
    )
    assert "IFSC" in result["entities"]


def test_detect_valid_passport():
    findings = detect_sensitive_data("Passport: A1234567")

    assert any(
        item["type"] == "PASSPORT"
        and item["value"] == "A1234567"
        for item in findings
    )


def test_detect_lowercase_passport():
    findings = detect_sensitive_data("Passport: a1234567")

    assert any(
        item["type"] == "PASSPORT"
        for item in findings
    )


def test_reject_invalid_passport():
    invalid_numbers = [
        "12345678",   # Must start with a letter
        "AB123456",   # Must start with exactly one letter
        "A123456",    # Too short
        "A12345678",  # Too long
        "A123456B",   # Must end with a digit
    ]

    for number in invalid_numbers:
        findings = detect_sensitive_data(f"Passport: {number}")

        assert not any(
            item["type"] == "PASSPORT"
            for item in findings
        )


def test_reject_passport_inside_longer_identifier():
    findings = detect_sensitive_data("Passport: XA12345678")

    assert not any(
        item["type"] == "PASSPORT"
        for item in findings
    )


def test_mask_passport():
    result = mask_sensitive_data("Passport: A1234567")

    assert result["sanitized_text"] == (
        "Passport: [REDACTED_PASSPORT]"
    )
    assert "PASSPORT" in result["entities"]


def test_ignore_phone_like_order_id():
    findings = detect_sensitive_data("Order ID: 1234567890")

    assert not any(item["type"] == "PHONE" for item in findings)


def test_ignore_phone_like_reference_number():
    findings = detect_sensitive_data("Reference: 9876543210123")

    assert not any(item["type"] == "PHONE" for item in findings)


def test_ignore_phone_like_version_number():
    findings = detect_sensitive_data("Version: 123456789012")

    assert not any(item["type"] == "PHONE" for item in findings)


def test_ignore_invoice_number_as_aadhaar():
    findings = detect_sensitive_data("Invoice: 202612130001")

    assert not any(item["type"] == "AADHAAR" for item in findings)


def test_retain_phone_detection_with_context():
    findings = detect_sensitive_data("Mobile: +919876543210")

    assert any(item["type"] == "PHONE" for item in findings)
