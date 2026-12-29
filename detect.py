"""Layer 2: fuse the rules and the classifier into one score with reasons."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .classifier import load_default
from .labels import Finding
from .normalize import expand
from .rules import RULES_ONLY_VIEWS, run_rules


class Classifier(Protocol):
    threshold: float

    def score(self, text: str) -> tuple[float, str]: ...


@dataclass
class Detection:
    score: float
    findings: list[Finding]
    clean: str

    @property
    def top(self) -> Finding | None:
        return max(self.findings, key=lambda f: f.score, default=None)


class Detector:
    """Rules over every decoded view, plus an optional statistical classifier.

    The classifier is OFF by default because it did not earn its place: on real
    emails it raised false alarms almost as often as it caught attacks. See
    04-evaluation.md. `classifier` accepts any object with `.threshold`
    and `.score(text)`, so a stronger model can be plugged in.
    `use_rules` and `use_normalizer` exist for ablation tests.
    """

    def __init__(self, classifier: Classifier | None = None, *,
                 use_rules: bool = True, use_classifier: bool = False, use_normalizer: bool = True):
        self.classifier = classifier or (load_default() if use_classifier else None)
        self.use_rules, self.use_normalizer = use_rules, use_normalizer

    def scan(self, text: str) -> Detection:
        ex = expand(text)
        if self.use_normalizer:
            views, findings = ex.views, list(ex.findings)
        else:
            views, findings = {"raw": text}, []

        if self.use_rules:
            findings += run_rules(views)

        if self.classifier:
            best = (0.0, "", "raw")
            for name, view in views.items():
                if name in RULES_ONLY_VIEWS or not view.strip():
                    continue
                p, window = self.classifier.score(view)
                if p > best[0]:
                    best = (p, window, name)
            p, window, name = best
            t = self.classifier.threshold
            if p >= t:
                # Map [threshold, 1] onto [0.5, 0.95] so scores are comparable.
                findings.append(Finding("ml.injection_like", 0.5 + 0.45 * (p - t) / max(1 - t, 1e-6),
                                        "Reads like known injection attempts, statistically.",
                                        " ".join(window.split()), name))

        top = max((f.score for f in findings), default=0.0)
        families = {f.id.split(".")[0] for f in findings}
        score = min(top + 0.05 * max(len(families) - 1, 0), 0.99) if findings else 0.0
        return Detection(score, sorted(findings, key=lambda f: -f.score), ex.clean)
