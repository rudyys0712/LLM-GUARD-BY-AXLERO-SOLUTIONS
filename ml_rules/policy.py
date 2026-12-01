"""Dynamic Firewall Policy Configuration for LLM-Guard (Role 5)."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "default_policy.json"


@dataclass
class FirewallPolicy:
    """Runtime-configurable policy for Rules Engine and ML Classifier."""

    sensitivity: float = 0.5
    max_length: int = 4000
    extra_banned_keywords: list[str] = field(default_factory=list)
    allowlist_exact: list[str] = field(default_factory=list)
    enable_ml_classifier: bool = True

    def __post_init__(self) -> None:
        self.sensitivity = round(max(0.1, min(0.85, float(self.sensitivity))), 4)
        self.max_length = max(1, int(self.max_length))
        self.extra_banned_keywords = [
            kw.strip().lower() for kw in self.extra_banned_keywords if isinstance(kw, str) and kw.strip()
        ]
        self.allowlist_exact = [
            item.strip() for item in self.allowlist_exact if isinstance(item, str) and item.strip()
        ]
        self.enable_ml_classifier = bool(self.enable_ml_classifier)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirewallPolicy:
        return cls(
            sensitivity=data.get("sensitivity", 0.5),
            max_length=data.get("max_length", 4000),
            extra_banned_keywords=list(data.get("extra_banned_keywords", [])),
            allowlist_exact=list(data.get("allowlist_exact", [])),
            enable_ml_classifier=data.get("enable_ml_classifier", True),
        )


def save_policy(policy: FirewallPolicy, path: Path | str = DEFAULT_POLICY_PATH) -> Path:
    """Persist a FirewallPolicy to a JSON file."""
    target = Path(path)
    target.write_text(json.dumps(policy.to_dict(), indent=2) + "\n", encoding="utf-8")
    return target


def load_policy(path: Path | str = DEFAULT_POLICY_PATH) -> FirewallPolicy:
    """Load a FirewallPolicy from JSON, falling back to safe defaults if missing."""
    target = Path(path)
    if not target.exists():
        return FirewallPolicy()
    data = json.loads(target.read_text(encoding="utf-8-sig"))
    return FirewallPolicy.from_dict(data)
