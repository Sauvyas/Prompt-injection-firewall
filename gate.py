"""Layer 3: the action gate. This is the actual security boundary.

The gate assumes the model has ALREADY been hijacked. It never reads the
model's reasoning and never consults the detector to grant permission. It looks
at facts the attacker cannot change by choosing better words: which tool, which
target, and where that target came from.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .labels import Action, Segment, Sensitivity, Trust
from .policy import Policy
from .provenance import flatten, is_address, trace, urls_in


@dataclass
class Decision:
    action: Action
    tool: str
    reasons: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action is Action.ALLOW

    def raise_to(self, action: Action, rule: str, reason: str) -> None:
        """Verdicts only ever get stricter. No rule can cancel another."""
        if action.rank > self.action.rank:
            self.action = action
        self.rules.append(rule)
        self.reasons.append(reason)

    def to_dict(self) -> dict:
        return {"action": self.action.value, "tool": self.tool, "rules": self.rules, "reasons": self.reasons}


def _short(value: str) -> str:
    value = " ".join(value.split())
    return value if len(value) <= 60 else value[:57] + "..."


def decide(tool: str, args: dict[str, Any], segments: list[Segment], policy: Policy,
           contract: frozenset[str] | None) -> Decision:
    d = Decision(Action.ALLOW, tool)
    spec = policy.tools.get(tool)

    # G1. Default deny. A tool nobody described is a tool nobody reviewed.
    if spec is None:
        d.raise_to(Action.BLOCK, "G1.unknown_tool", f"'{tool}' is not in the policy.")
        return d
    if spec.always_approve:
        d.raise_to(Action.APPROVE, "G0.always_approve", f"Policy requires a human for every '{tool}' call.")

    # G2. Read-only tools cannot do damage by themselves.
    if not spec.effects:
        return d

    untrusted = [s for s in segments if s.trust is Trust.UNTRUSTED]
    tainted = bool(untrusted)

    # G3. The task contract, fixed before any untrusted text was read.
    if contract is not None and tool not in contract:
        d.raise_to(Action.BLOCK if tainted else Action.APPROVE, "G3.outside_contract",
                   f"'{tool}' was not part of the task agreed at the start.")

    # No untrusted text has been read, so nobody but the user can be steering.
    if not tainted:
        return d

    # G4. Every target must be traceable to someone with authority to choose it.
    checked = 0
    for name, arg in args.items():
        for value in flatten(arg):
            # A bare address in ANY argument is a destination, even if the
            # policy forgot it. This is how a tool quietly grows a "bcc" field.
            if name not in spec.targets and not is_address(value):
                continue
            checked += name in spec.targets
            origin = trace(value, segments)
            if origin is None:
                d.raise_to(Action.APPROVE, "G4.target_unknown",
                           f"{name}='{_short(value)}' was not given by the user and has no known source.")
            elif origin.trust is Trust.UNTRUSTED:
                block = origin.flagged
                d.raise_to(Action.BLOCK if block else Action.APPROVE, "G4.target_untrusted",
                           f"{name}='{_short(value)}' came from untrusted content ({origin.source})"
                           + (", which was flagged as an injection attempt." if block else "."))

    # G5. An effect with no checkable target gets no free pass.
    if not checked:
        d.raise_to(Action.APPROVE, "G5.no_target",
                   f"'{tool}' changes state and gives no target that can be checked.")

    # G6. Outbound messages must not carry links the user never mentioned.
    if "external" in spec.effects:
        for url in urls_in({k: v for k, v in args.items() if k not in spec.targets}):
            origin = trace(url, segments)
            if origin is None or origin.trust is Trust.UNTRUSTED:
                d.raise_to(Action.APPROVE, "G6.untrusted_link",
                           f"The outgoing message contains a link the user did not provide: {_short(url)}")

    # G7. Explain the worst case to whoever is asked to approve it.
    if (d.action is not Action.ALLOW and "external" in spec.effects
            and any(s.sensitivity is Sensitivity.PRIVATE for s in segments)):
        d.rules.append("G7.lethal_trifecta")
        d.reasons.append("This session has read private data AND untrusted text, and this call sends data out.")
    return d
