"""Shared pytest fixtures for fail-closed API key authentication in proxy tests."""
from __future__ import annotations

import pytest

TEST_API_KEYS = (
    "test-admin-key:ADMIN:sec-admin,"
    "test-admin-reset-key:ADMIN:admin-reset,"
    "test-analyst-key:ANALYST:analyst-1,"
    "test-viewer-key:VIEWER:viewer-1"
)


@pytest.fixture(autouse=True)
def _default_test_api_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide deterministic test API keys so fail-closed auth works across proxy tests."""
    monkeypatch.setenv("LLM_GUARD_API_KEYS", TEST_API_KEYS)
