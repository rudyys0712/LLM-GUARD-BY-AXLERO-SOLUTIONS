
import json
from unittest.mock import patch

import pytest

from red_team.firewall_client import (
    check_prompt,
    check_prompt_details,
)


class FakeResponse:
    def __init__(self, data):
        self.data = json.dumps(data).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.data


def test_empty_prompt_rejected():
    with pytest.raises(ValueError):
        check_prompt("")


def test_whitespace_prompt_rejected():
    with pytest.raises(ValueError):
        check_prompt("   ")


@pytest.mark.parametrize("value", [0.0, 0.9, 1.0, -1, True, "0.5"])
def test_invalid_sensitivity_rejected(value):
    with pytest.raises(ValueError):
        check_prompt("test prompt", sensitivity=value)


def test_valid_sensitivity_accepted(monkeypatch):
    def fake_details(prompt, sensitivity=None):
        assert prompt == "test prompt"
        assert sensitivity == 0.5
        return {"blocked": False}

    monkeypatch.setattr(
        "red_team.firewall_client.check_prompt_details",
        fake_details,
    )

    assert check_prompt("test prompt", 0.5) is False


def test_details_returns_complete_response(monkeypatch):
    expected = {
        "blocked": True,
        "allowed": False,
        "risk_score": 0.95,
        "severity": "high",
        "owasp_llm_category": "LLM01: Prompt Injection",
        "triggered_rule": "RULE_TEST",
        "reason": "Test response",
        "latency_ms": 1.2,
    }

    monkeypatch.setattr(
        "red_team.firewall_client.urlopen",
        lambda *args, **kwargs: FakeResponse(expected),
    )

    assert check_prompt_details("test") == expected


def test_request_contains_sensitivity(monkeypatch):
    expected = {"blocked": False}
    captured = {}

    def fake_urlopen(request, timeout):
        captured["payload"] = json.loads(request.data.decode("utf-8"))
        captured["timeout"] = timeout
        return FakeResponse(expected)

    monkeypatch.setattr(
        "red_team.firewall_client.urlopen",
        fake_urlopen,
    )

    result = check_prompt_details("test prompt", 0.5)

    assert result == expected
    assert captured["payload"] == {
        "prompt": "test prompt",
        "sensitivity": 0.5,
    }
    assert captured["timeout"] == 15


def test_non_object_response_rejected(monkeypatch):
    monkeypatch.setattr(
        "red_team.firewall_client.urlopen",
        lambda *args, **kwargs: FakeResponse(["invalid"]),
    )

    with pytest.raises(ValueError):
        check_prompt_details("test prompt")
