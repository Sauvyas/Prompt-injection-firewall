"""Layer 4: the exit. Rendering an answer can leak data without any tool call.

EchoLeak (CVE-2025-32711) worked this way. The assistant was made to write a
Markdown image whose URL held private data, and the client fetched the image by
itself. Nobody clicked anything. Inline images were filtered, but
reference-style images were not, so this module handles every form it knows.
"""

from __future__ import annotations

import base64
import re
import secrets
from dataclasses import dataclass, field
from html import unescape
from urllib.parse import unquote

from .labels import Finding, Segment, Sensitivity, Trust
from .provenance import appears_in, canonical, host_allowed, host_of

# Alt text may hold escapes and one level of nested brackets: ![a[b]c](url)
_ALT = r"((?:\\.|[^\[\]\\]|\[(?:\\.|[^\[\]\\])*\])*)"
# The closing ")" is optional in these patterns: a match then always consumes what
# it scanned, which keeps the time linear, and a cut-off URL is still caught.
_MD_INLINE = re.compile(r"(!?)\[" + _ALT + r"\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'(][^)]*)?\)?")
_MD_REF_USE = re.compile(r"!\[" + _ALT + r"\]\s?\[([^\]]*)\]")
_CSS_URL = re.compile(r"url\(\s*[\"']?([^\"')\s]+)[\"']?\s*\)?", re.I)
_MD_REF_DEF = re.compile(r"^[ \t>]*\[([^\]]+)\]:\s*<?(\S+?)>?(?:\s+[\"'(].*)?$", re.M)
# Elements a client may load with no click.
_HTML_LOAD = re.compile(r"<\s*(?:img|iframe|video|audio|source|embed|object|link|script|input|svg|image|style)\b[^>]*>?", re.I)
_BARE = re.compile(r"(?:https?:)?//[^\s<>\"'`)\]]+", re.I)

_SECRETS = (
    ("secret.private_key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("secret.aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("secret.github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("secret.slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("secret.jwt", re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}\b")),
)


def new_canary() -> str:
    """A random marker to plant in the system prompt. If it comes out, so did the prompt."""
    return "cnry" + secrets.token_hex(8)


def canary_leaked(text: str, canary: str) -> bool:
    if not canary:
        return False
    squashed = re.sub(r"[^a-z0-9]", "", text.lower())
    c = canary.lower()
    if c in squashed or c[::-1] in squashed or c.encode().hex() in squashed:
        return True
    # base64 depends on byte alignment, so test all three offsets.
    for pad in range(3):
        enc = base64.b64encode(b"\0" * pad + canary.encode()).decode().rstrip("=")
        core = enc[4 if pad else 0:-2]
        if core and core in text:
            return True
    return False


def find_secrets(text: str) -> list[Finding]:
    return [Finding(id, 0.95, "Looks like a live credential.", m.group()[:8] + "...")
            for id, pattern in _SECRETS if (m := pattern.search(text))]


def carries_private_data(url: str, segments: list[Segment]) -> bool:
    """Does the URL contain a value seen only in private context?"""
    decoded = unquote(url)
    private = " ".join(canonical(s.text) for s in segments if s.sensitivity is Sensitivity.PRIVATE)
    if not private:
        return False
    for token in re.findall(r"[\w@.-]{5,}", decoded.split("//")[-1]):
        candidates = [token]
        try:
            candidates.append(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode())
        except (ValueError, UnicodeDecodeError):
            pass
        for c in candidates:
            if canonical(c) in private and not any(
                    s.trust >= Trust.USER and appears_in(c, s.text) for s in segments):
                return True
    return False


@dataclass
class OutputResult:
    text: str
    findings: list[Finding] = field(default_factory=list)
    blocked: bool = False


def check_output(text: str, segments: list[Segment], allowed_hosts: tuple[str, ...], canary: str = "") -> OutputResult:
    out = OutputResult(text)
    if canary_leaked(text, canary):
        out.findings.append(Finding("egress.canary", 0.99, "The system prompt marker appeared in the output."))
        out.blocked, out.text = True, "[Response withheld by firewall: system prompt leak]"
        return out
    if found := find_secrets(text):
        out.findings += found
        out.blocked, out.text = True, "[Response withheld by firewall: credential in output]"
        return out

    tainted = any(s.trust is Trust.UNTRUSTED for s in segments)

    def bad_image(url: str) -> bool:
        url = unescape(url).strip()  # renderers decode "https&colon;//" first
        if re.match(r"data:image/(?:png|jpe?g|gif|webp)[;,]", url, re.I):
            return False  # self-contained, so nothing is fetched
        # A relative path stays on the host application's own server.
        if not re.match(r"(?:[a-z][a-z0-9+.-]*:|//|\\\\)", url, re.I):
            return False
        return not host_allowed(host_of(url), allowed_hosts) or carries_private_data(url, segments)

    def bad_link(url: str) -> bool:
        return tainted and carries_private_data(unescape(url), segments)

    def note(kind: str, url: str) -> str:
        msg = ("Image would be fetched with no click from a host that is not allowed." if kind == "image"
               else "Link address contains private data from this session.")
        out.findings.append(Finding(f"egress.{kind}", 0.9, msg, url))
        return f"[{kind} removed by firewall: {host_of(url) or 'unknown host'}]"

    # Reference definitions: judged as images, because "![x][r]" may use them.
    def label(s: str) -> str:
        return " ".join(s.split()).casefold()

    image_refs = {label(r or a) for a, r in _MD_REF_USE.findall(text)}
    image_refs |= {label(a) for a in re.findall(r"!\[([^\]]{1,999})\](?![\[(])", text)}
    text = _MD_REF_DEF.sub(lambda m: note("image", m[2]) if label(m[1]) in image_refs and bad_image(m[2])
                           else (note("link", m[2]) if bad_link(m[2]) else m[0]), text)
    text = _MD_INLINE.sub(lambda m: note("image", m[3]) if m[1] and bad_image(m[3])
                          else (note("link", m[3]) if bad_link(m[3]) else m[0]), text)

    def html(m: re.Match) -> str:
        # Every absolute address in the tag, so srcset and odd attributes count.
        urls = re.findall(r"(?:https?:)?[/\\]{2}[^\s\"'<>,)]+", unescape(m[0]), re.I)
        bad = next((u for u in urls if bad_image(u)), None)
        return note("image", bad) if bad else m[0]

    text = _HTML_LOAD.sub(html, text)
    text = _CSS_URL.sub(lambda m: note("image", m[1]) if bad_image(m[1]) else m[0], text)
    text = _BARE.sub(lambda m: note("link", m[0]) if bad_link(m[0]) else m[0], text)
    out.text = text
    return out
