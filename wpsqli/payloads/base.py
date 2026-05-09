"""
Base payload generator. Every technique-specific module subclasses this.
"""
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Payload:
    raw: str
    technique: str           # union | boolean | time | error | stacked
    description: str = ""
    expected_marker: Optional[str] = None  # what to look for in the response
    delay_seconds: int = 0   # for time-based payloads


@dataclass
class PayloadSet:
    technique: str
    items: List[Payload] = field(default_factory=list)

    def __iter__(self):
        return iter(self.items)


class BasePayloadFactory:
    """Subclasses implement .build() and return a PayloadSet."""
    technique = "base"

    def build(self, **ctx) -> PayloadSet:
        raise NotImplementedError
