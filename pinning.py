"""Tool supply chain: tool descriptions are prompts too.

An MCP server's tool definitions go straight into the model's context. Two
attacks follow. "Tool poisoning" hides orders in a definition. A "rug pull"
shows a clean definition for approval and swaps it later. So: scan every string
in the definition, then pin its hash, as you would lock a package version.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from .detect import Detector
from .provenance import flatten


def fingerprint(tool: dict) -> str:
    """Hash of the WHOLE definition. Parameter names can carry orders too."""
    return hashlib.sha256(json.dumps(tool, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


@dataclass
class PinReport:
    added: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    suspicious: dict[str, list[str]] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not (self.added or self.changed or self.suspicious)


def _name(tool: dict) -> str:
    return str(tool.get("name") or tool.get("function", {}).get("name") or "?")


def scan_tools(tools: list[dict], detector: Detector | None = None, threshold: float = 0.5) -> dict[str, list[str]]:
    detector = detector or Detector()
    bad: dict[str, list[str]] = {}
    for tool in tools:
        hits = {f"{f.id}: {f.evidence[:80]}" for s in flatten(tool)
                for f in detector.scan(s).findings if f.score >= threshold}
        if hits:
            bad[_name(tool)] = sorted(hits)
    return bad


def check(tools: list[dict], lockfile: str | Path, detector: Detector | None = None) -> PinReport:
    lock = Path(lockfile)
    pinned = json.loads(lock.read_text()) if lock.exists() else {}
    current: dict[str, str] = {}
    for tool in tools:
        name = _name(tool)
        if name in current:  # shadowing: a second server claims a known name
            current[name] = "duplicate"
        else:
            current[name] = fingerprint(tool)
    return PinReport(
        added=sorted(current.keys() - pinned.keys()),
        changed=sorted(n for n in current.keys() & pinned.keys() if current[n] != pinned[n]),
        removed=sorted(pinned.keys() - current.keys()),
        suspicious=scan_tools(tools, detector))


def pin(tools: list[dict], lockfile: str | Path) -> None:
    names = [_name(t) for t in tools]
    if len(set(names)) != len(names):
        raise ValueError("Two tools share a name. Resolve that before pinning.")
    Path(lockfile).write_text(json.dumps({_name(t): fingerprint(t) for t in tools}, indent=2, sort_keys=True) + "\n")
