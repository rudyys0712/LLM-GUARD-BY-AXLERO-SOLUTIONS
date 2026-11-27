"""Shared output contract for LLM-Guard Role 5 (ml_rules)."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class EvaluationResult:
    allowed: bool
    risk_score: float
    severity: str
    owasp_llm_category: str
    triggered_rule: str | None
    reason: str
    latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
