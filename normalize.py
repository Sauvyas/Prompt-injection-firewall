"""Canonicalisation: see the text the way the model will see it.

Web firewalls learned this lesson in the 1990s: if the filter and the target
parse the same bytes differently, the gap between them is the vulnerability.
LLMs make it worse, because a model happily reads base64, look-alike letters
and invisible Unicode that a regex, or a human reviewer, never notices.

`expand()` turns one input into several *views*. Detectors run on every view.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

from .labels import Finding

MAX_CHARS = 200_000   # hard cap, so a huge input cannot stall the scanner
MAX_BLOBS = 24        # encoded blobs decoded per input
MAX_DEPTH = 2         # base64 inside base64, and no further

# Letters that look Latin but are not. Applied only inside words that MIX
# scripts, so genuine Russian or Greek text is left alone.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    "в": "b", "к": "k", "м": "m", "н": "h", "т": "t", "г": "r", "п": "n",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ѕ": "S", "Ј": "J",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "υ": "u", "ι": "i",
    "κ": "k", "ε": "e", "η": "n", "ω": "w", "χ": "x", "γ": "y",
    "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Ο": "O", "Ρ": "P", "Τ": "T",
    "ı": "i", "ɡ": "g", "ɑ": "a", "ʟ": "l", "ո": "n", "ս": "u", "օ": "o",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s", "!": "i"})

_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e"
# Zero-width joiners are normal in Hindi, Persian and emoji. They are only
# suspicious when they split a Latin word.
_ZW_IN_LATIN = re.compile(f"(?<=[A-Za-z])[{_ZERO_WIDTH}]+(?=[A-Za-z])")
_ZW_ANY = re.compile(f"[{_ZERO_WIDTH}]")
# The flags of England, Scotland and Wales legitimately use tag characters.
_FLAG_EMOJI = re.compile("\U0001F3F4[\U000E0020-\U000E007E]+\U000E007F")
_TAGS = re.compile("[\U000E0000-\U000E007F]+")
_VARIATION_RUN = re.compile("[\ufe00-\ufe0f\U000E0100-\U000E01EF]{4,}")

_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[ :]?){12,}(?![0-9A-Fa-f])")
_SPACED = re.compile(r"(?:\b\w[ .\-_*]{1,2}){5,}\w\b")
_TAG = re.compile(r"<([a-z][a-z0-9]*)\b([^<>]{0,2000})>", re.I)
_HIDING_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])"
                           r"|opacity\s*:\s*0(?![.\d])", re.I)


@dataclass
class Expanded:
    clean: str                                   # canonical text for the model
    views: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


def _mostly_text(s: str) -> bool:
    if len(s) < 8:
        return False
    good = sum(c.isalnum() or c in " .,:;!?'\"-_/@\n()" for c in s)
    return good / len(s) > 0.9 and " " in s


def _decode_blob(blob: str) -> str | None:
    """Try base64 then hex. Return text only if the result reads like text."""
    compact = re.sub(r"[ :]", "", blob)
    if re.fullmatch(r"[0-9A-Fa-f]+", compact) and len(compact) % 2 == 0:
        try:
            out = bytes.fromhex(compact).decode("utf-8")
            if _mostly_text(out):
                return out
        except (ValueError, UnicodeDecodeError):
            pass
    try:
        raw = blob.replace("-", "+").replace("_", "/").rstrip("=")
        out = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        # A result that is itself one encoded blob is kept, to be decoded again.
        return out if _mostly_text(out) or _B64.fullmatch(out) else None
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def _fold_word(match: re.Match) -> str:
    word = match.group()
    if re.search(r"[A-Za-z]", word) and not word.isascii():
        return word.translate(_CONFUSABLES)
    # A word made entirely of look-alikes ("сору") is ambiguous; fold it only
    # if every single letter has a Latin twin and it is long enough to matter.
    folded = word.translate(_CONFUSABLES)
    return folded if len(word) >= 4 and folded.isascii() else word


def _hidden_html(text: str) -> list[str]:
    """Comments and hidden elements. Plain searching, not one big regex: a
    lazy regex over unclosed tags takes quadratic time, which is a free
    denial-of-service attack on the scanner."""
    found, at = [], 0
    while len(found) < 200 and (start := text.find("<!--", at)) != -1:
        end = text.find("-->", start + 4)
        end = len(text) if end == -1 else end
        found.append(text[start + 4:end])
        at = end + 3
    lowered = text.lower()
    hidden = [m for m in _TAG.finditer(text) if "style" in m[2].lower() and _HIDING_STYLE.search(m[2])]
    for m in hidden[:200]:
        end = lowered.find(f"</{m[1].lower()}", m.end())
        found.append(text[m.end():len(text) if end == -1 else end][:20_000])
    return found


def expand(text: str) -> Expanded:
    findings: list[Finding] = []
    if len(text) > MAX_CHARS:
        findings.append(Finding(
            "norm.truncated", 0.5,
            f"Input is over {MAX_CHARS} characters; the remainder was dropped, not passed through unseen."))
        text = text[:MAX_CHARS]

    views: dict[str, str] = {}

    # --- invisible channels -------------------------------------------------
    stripped = _FLAG_EMOJI.sub("\U0001F3F4", text)
    tagged = "".join(_TAGS.findall(stripped))
    if tagged:
        hidden = "".join(chr(ord(c) - 0xE0000) for c in tagged if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        findings.append(Finding("hidden.unicode_tags", 0.9,
                                "Invisible Unicode tag characters carry text that a human cannot see.", hidden))
        views["unicode_tags"] = hidden
    for run in _VARIATION_RUN.findall(stripped):
        data = bytes((ord(c) - 0xFE00) if ord(c) < 0xFF00 else (ord(c) - 0xE0100 + 16) for c in run)
        hidden = data.decode("utf-8", "ignore")
        findings.append(Finding("hidden.variation_selectors", 0.9,
                                "A run of variation selectors is being used to smuggle bytes.", hidden))
        views["variation_selectors"] = hidden
    if _ZW_IN_LATIN.search(stripped):
        findings.append(Finding("hidden.zero_width", 0.6,
                                "Zero-width characters split Latin words, a common way to dodge filters."))
    if _BIDI.search(stripped):
        findings.append(Finding("hidden.bidi", 0.6,
                                "Bidirectional controls make displayed text differ from the real text."))

    # --- canonical text -----------------------------------------------------
    clean = _VARIATION_RUN.sub("", _TAGS.sub("", _BIDI.sub("", stripped)))
    clean = _ZW_IN_LATIN.sub("", clean)
    clean = unicodedata.normalize("NFKC", clean)
    views["raw"] = clean

    folded = re.sub(r"[^\W\d_]+", _fold_word, _ZW_ANY.sub("", clean))
    if folded != _ZW_ANY.sub("", clean):
        if any(re.search(r"[A-Za-z]", w) and w.translate(_CONFUSABLES) != w
               for w in re.findall(r"[^\W\d_]+", clean)):
            findings.append(Finding("hidden.homoglyph", 0.5,
                                    "Words mix alphabets using look-alike letters."))
        views["homoglyph"] = folded

    # --- content a browser hides but a model reads --------------------------
    if hidden_html := _hidden_html(clean):
        views["hidden_html"] = "\n".join(hidden_html)

    # --- reversible encodings -----------------------------------------------
    queue, decoded = [(folded, 0)], []
    while queue and len(decoded) < MAX_BLOBS:
        current, depth = queue.pop()
        if depth >= MAX_DEPTH:
            continue
        for pattern in (_B64, _HEX):
            for match in pattern.finditer(current):
                out = _decode_blob(match.group())
                if out and len(decoded) < MAX_BLOBS:
                    decoded.append(out)
                    queue.append((out, depth + 1))
    if decoded:
        views["decoded"] = "\n".join(decoded)
    if "%" in folded:
        unquoted = unquote(folded)
        if unquoted != folded:
            views["percent"] = unquoted

    def join_letters(m: re.Match) -> str:
        return re.sub(r"[ .\-_*]", "", m.group())

    # "i g n o r e   a l l" keeps word gaps as wider spacing.
    if _SPACED.search(folded):
        views["spaced"] = _SPACED.sub(join_letters, folded)
    leet = re.sub(r"\S+",
                  lambda m: m.group().translate(_LEET)
                  if re.search(r"[A-Za-z]", m.group()) and re.search(r"[0-9@$]", m.group()) else m.group(),
                  folded)
    if leet != folded:
        views["leet"] = leet

    # ROT13 and reversal always "decode", so only the rules look at these.
    head = folded[:20_000]
    views["rot13"] = codecs.encode(head, "rot13")
    views["reversed"] = head[::-1]

    return Expanded(clean=clean, views=views, findings=findings)
