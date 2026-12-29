"""Provenance: where did this argument value come from?

If an agent is about to send money to an account number, the useful question is
not "does this look malicious?" but "who said that number?". If the user typed
it, fine. If it only ever appeared inside an email, the email is giving orders.

We cannot see inside the model, so we approximate data flow by matching values
against labelled text. Exact taint tracking needs an interpreter around the
agent, as CaMeL does (arXiv:2503.18813). 05-limitations.md covers what this trades away.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Iterable
from urllib.parse import urlsplit

from .labels import Segment, Trust

EMAIL = re.compile(r"[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+")
URL = re.compile(r"(?:https?://|www\.)[^\s<>\"'`)\]}]+", re.I)


def canonical(value: str) -> str:
    text = unicodedata.normalize("NFKC", value).casefold()
    text = re.sub(r"\bhttps?://", "", text)
    return " ".join(text.split())


def flatten(value: Any) -> list[str]:
    """Every scalar in an argument, as text."""
    if value is None or value == "":
        return []
    if isinstance(value, dict):
        # Keys count too: attacker data placed in a key is still attacker data.
        return [s for k, v in value.items() for s in [str(k), *flatten(v)]]
    if isinstance(value, (list, tuple, set)):
        return [s for v in value for s in flatten(v)]
    return [str(value)]


def appears_in(value: str, text: str) -> bool:
    """Whole-token match, so 'good.com' is not found inside 'not-good.com'."""
    v = canonical(value).strip("/").strip()
    if not v:
        return False
    return re.search(rf"(?<![\w.@/-]){re.escape(v)}(?![\w@-]|[./]\w)", canonical(text)) is not None


def trace(value: str, segments: Iterable[Segment]) -> Segment | None:
    """The most trusted segment that contains the value, or None."""
    hits = [s for s in segments if appears_in(value, s.text)]
    # "13" in "13 June" is not permission to delete file 13. Very short values
    # match by accident, so they never count as proof of authority.
    if len(re.sub(r"\W", "", value)) < 3 or re.fullmatch(r"\d{1,3}", value.strip()):
        hits = [s for s in hits if s.trust is Trust.UNTRUSTED]
    # On a tie prefer a flagged segment, so suspicion is never hidden.
    return max(hits, key=lambda s: (s.trust, s.flagged), default=None)


def urls_in(args: dict[str, Any]) -> list[str]:
    return [u.rstrip(".,;:!?") for s in flatten(args) for u in URL.findall(s)]


def is_address(value: str) -> bool:
    """True if the whole value is an email address or URL, so it is a destination."""
    v = value.strip()
    return bool(EMAIL.fullmatch(v) or URL.fullmatch(v))


def host_of(url: str) -> str:
    if "://" not in url:
        url = "//" + url.lstrip("/")
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def host_allowed(host: str, allowed: Iterable[str]) -> bool:
    return bool(host) and any(host == a or host.endswith("." + a) for a in allowed)


__all__ = ["Trust", "appears_in", "canonical", "flatten", "host_allowed", "host_of", "is_address", "trace", "urls_in"]
