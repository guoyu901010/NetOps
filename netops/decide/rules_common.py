from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

CONF_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Draft:
    diagnosis: str
    confidence: str
    evidence: list[str] = field(default_factory=list)
    params_hint: dict[str, Any] = field(default_factory=dict)
    source: str = ""


def higher_confidence(a: str, b: str) -> str:
    return a if CONF_RANK.get(a, 0) >= CONF_RANK.get(b, 0) else b
