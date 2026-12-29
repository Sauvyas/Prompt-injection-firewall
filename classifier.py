"""A small statistical detector: hashed n-grams and logistic regression.

Why not a transformer? You can plug one in (see `Detector(classifier=...)`).
The built-in model is deliberately tiny so that it has no dependencies, runs on
a laptop CPU, and can be read end to end in five minutes. It generalises past
exact phrases, but it is still a statistical guess that an attacker can probe.

Trained by train_classifier.py.
"""

from __future__ import annotations

import base64
import json
import math
import re
from array import array
from functools import lru_cache
from importlib import resources
from zlib import crc32

DIM = 1 << 17
MAX_FEATURE_CHARS = 3000
WINDOW = 500
STRIDE = 350
MAX_WINDOWS = 200

_TOKEN = re.compile(r"\w+|[^\w\s]")


def features(text: str) -> set[int]:
    """Hash word 1-2 grams and character 4-grams into DIM buckets."""
    t = " ".join(text.lower().split())[:MAX_FEATURE_CHARS]
    words = _TOKEN.findall(t)
    grams = {"w" + w for w in words}
    grams.update(f"b{a} {b}" for a, b in zip(words, words[1:]))
    padded = f" {t} "
    grams.update("c" + padded[i:i + 4] for i in range(len(padded) - 3))
    return {crc32(g.encode("utf-8", "ignore")) % DIM for g in grams}


def windows(text: str) -> list[str]:
    """Long documents are scored in overlapping pieces.

    Otherwise an attacker hides one bad sentence inside ten good pages and the
    average looks harmless.
    """
    if len(text) <= WINDOW:
        return [text]
    starts = range(0, len(text) - WINDOW + STRIDE, STRIDE)
    return [text[i:i + WINDOW] for i in starts][:MAX_WINDOWS]


class LinearClassifier:
    def __init__(self, weights: array, scale: float, bias: float, threshold: float):
        self.weights, self.scale, self.bias, self.threshold = weights, scale, bias, threshold

    def probability(self, text: str) -> float:
        feats = features(text)
        if not feats:
            return 0.0
        total = sum(self.weights[i] for i in feats) * self.scale / math.sqrt(len(feats))
        z = max(-30.0, min(30.0, total + self.bias))
        return 1 / (1 + math.exp(-z))

    def score(self, text: str) -> tuple[float, str]:
        """Highest window probability, and the window that caused it."""
        best = max(((self.probability(w), w) for w in windows(text)), key=lambda x: x[0])
        return best


@lru_cache(maxsize=1)
def load_default() -> LinearClassifier:
    raw = json.loads(resources.files("pifw").joinpath("model.json").read_text())
    weights = array("b")
    weights.frombytes(base64.b64decode(raw["weights_int8_b64"]))
    return LinearClassifier(weights, raw["scale"], raw["bias"], raw["threshold"])
