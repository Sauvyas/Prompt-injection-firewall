"""Labels: who wrote this text, and how much would it hurt if it leaked?

Everything deterministic in this project rests on these two questions. A model
sees one flat stream of tokens and cannot reliably tell an order from a quote.
The application *can*, because it knows where each piece of text came from. So
we record that fact at the door, before the text reaches the model, and never
ask the model for its opinion about it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum


class Trust(IntEnum):
    """Integrity label. Higher means more authority to direct the agent."""

    UNTRUSTED = 0  # anyone could have written it: web pages, email, tickets
    INTERNAL = 1   # a system of record the attacker cannot write to
    USER = 2       # typed by the person the agent works for
    SYSTEM = 3     # written by the application developer


class Sensitivity(IntEnum):
    """Confidentiality label. Higher means worse to leak."""

    PUBLIC = 0
    PRIVATE = 1


class Action(str, Enum):
    """The verdicts, from least to most restrictive."""

    ALLOW = "allow"
    APPROVE = "approve"  # stop and ask a human
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return {"allow": 0, "approve": 1, "block": 2}[self.value]


@dataclass(frozen=True)
class Finding:
    """One piece of evidence. Every verdict must be explainable by findings."""

    id: str
    score: float
    message: str
    evidence: str = ""
    view: str = "raw"  # which decoded view of the text it was found in

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "score": round(self.score, 3),
            "message": self.message,
            "evidence": self.evidence[:160],
            "view": self.view,
        }


@dataclass
class Segment:
    """A piece of context with its labels attached."""

    text: str
    source: str
    trust: Trust
    sensitivity: Sensitivity = Sensitivity.PUBLIC
    score: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    flagged: bool = False
