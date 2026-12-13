"""Upstream LLM Client with OpenAI-compatible HTTP support and safe local mock fallback."""
from __future__ import annotations

import os
from urllib.parse import urlparse

import httpx


def _validate_upstream_url(api_url: str) -> str:
    parsed = urlparse(api_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("LLM_API_URL must use http or https scheme with a valid host.")
    return api_url


def call_upstream_llm(prompt: str, model: str | None = None) -> str:
    """
    Forward a sanitized prompt to an OpenAI-compatible upstream LLM endpoint.
    Falls back to a deterministic local mock response when LLM_API_URL / LLM_API_KEY
    are not configured, enabling zero-cost local demos and automated testing.
    """
    api_url = os.getenv("LLM_API_URL", "").strip()
    api_key = os.getenv("LLM_API_KEY", "").strip()
    target_model = model or os.getenv("LLM_MODEL", "gpt-4o-mini")

    if api_url and api_key:
        safe_url = _validate_upstream_url(api_url)
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": target_model,
            "messages": [{"role": "user", "content": prompt}],
        }
        with httpx.Client(timeout=20.0) as client:
            resp = client.post(safe_url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            try:
                content = data["choices"][0]["message"]["content"]
            except (KeyError, IndexError, TypeError) as exc:
                raise RuntimeError("Upstream LLM returned an unexpected response format.") from exc
            return str(content)

    preview = prompt.strip()[:200]
    return f"[LLM-Guard Mock LLM ({target_model})] Safe response generated for: {preview}"
