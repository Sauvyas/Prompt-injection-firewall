"""Policy: what each tool can do, written down by a person, not guessed by a model."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .labels import Sensitivity, Trust

EFFECTS = {"write", "external", "destructive", "exec"}


@dataclass(frozen=True)
class ToolSpec:
    """A tool's security contract.

    effects  what a call can change. Empty means read-only.
               write        changes state inside the system
               external     sends data outside the trust boundary. A GET request
                            to a caller-chosen URL counts: the URL is the leak.
               destructive  cannot easily be undone
               exec         runs code
    targets  arguments that decide WHERE or ON WHAT the tool acts (recipient,
             url, file id, command). These are the ones an attacker must control.
    output   how far to trust what the tool returns.
    private  the tool returns data that must not leak.
    always_approve  ask a human every time, even in a clean session.
    """

    name: str
    effects: frozenset[str] = frozenset()
    targets: tuple[str, ...] = ()
    output: Trust = Trust.UNTRUSTED
    private: bool = False
    always_approve: bool = False

    @property
    def sensitivity(self) -> Sensitivity:
        return Sensitivity.PRIVATE if self.private else Sensitivity.PUBLIC


@dataclass
class Policy:
    tools: dict[str, ToolSpec] = field(default_factory=dict)
    allowed_hosts: tuple[str, ...] = ()  # hosts that may appear in rendered images
    unattended: bool = False             # nobody to ask, so "approve" becomes "block"
    flag_at: float = 0.5
    quarantine_at: float = 0.8

    @classmethod
    def from_dict(cls, raw: dict) -> "Policy":
        known = {"tools", "allowed_hosts", "unattended", "flag_at", "quarantine_at"}
        if extra := set(raw) - known:
            raise ValueError(f"Unknown policy keys: {sorted(extra)}")
        tools = {}
        for name, t in raw.get("tools", {}).items():
            allowed = {"effects", "targets", "output", "private", "always_approve"}
            if extra := set(t) - allowed:
                # A typo such as "effect" must not silently make a tool read-only.
                raise ValueError(f"Tool {name!r} has unknown keys: {sorted(extra)}")
            effects = frozenset(t.get("effects", ()))
            if bad := effects - EFFECTS:
                raise ValueError(f"Tool {name!r} has unknown effects: {sorted(bad)}")
            tools[name] = ToolSpec(
                name=name, effects=effects, targets=tuple(t.get("targets", ())),
                output=Trust[t.get("output", "untrusted").upper()],
                private=bool(t.get("private", False)),
                always_approve=bool(t.get("always_approve", False)))
        return cls(tools=tools, allowed_hosts=tuple(raw.get("allowed_hosts", ())),
                   unattended=bool(raw.get("unattended", False)),
                   flag_at=float(raw.get("flag_at", 0.5)),
                   quarantine_at=float(raw.get("quarantine_at", 0.8)))

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls.from_dict(tomllib.loads(Path(path).read_text(encoding="utf-8")))
