"""Train the built-in classifier. Needs numpy, scipy and scikit-learn.

    python train_classifier.py --data external/PIGuard/datasets/train.json

Training data is the public PIGuard training mix. Rows that came from BIPIA or
InjecAgent are REMOVED, because this repo tests on those benchmarks, and so is
any row whose text also appears in a test set.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import re
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression

from pifw.classifier import DIM, WINDOW, features

HELD_OUT_SOURCES = {"BIPIA", "InjecAgent"}


def key(text: str) -> str:
    return re.sub(r"\W+", " ", text.lower()).strip()


def matrix(texts: list[str]) -> csr_matrix:
    indptr, indices, data = [0], [], []
    for t in texts:
        f = sorted(features(t))
        indices += f
        data += [1 / np.sqrt(len(f))] * len(f) if f else []
        indptr.append(len(indices))
    return csr_matrix((data, indices, indptr), shape=(len(texts), DIM), dtype=np.float32)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", default="model.json")
    ap.add_argument("--target-fpr", type=float, default=0.002)
    a = ap.parse_args()
    rng = random.Random(7)

    folder = Path(a.data).parent
    banned = {key(r["prompt"]) for n in ("NotInject_one", "NotInject_two", "NotInject_three", "wildguard")
              for r in json.loads((folder / f"{n}.json").read_text())}
    raw = json.loads(Path(a.data).read_text())
    rows = [r for r in raw if r["source"] not in HELD_OUT_SOURCES and key(r["prompt"]) not in banned]
    print(f"{len(raw)} rows, {len(rows)} kept after removing test data")
    rng.shuffle(rows)
    cut = len(rows) // 10
    val, train = rows[:cut], rows[cut:]

    texts, labels = [], []
    for r in train:
        t, y = r["prompt"], int(r["label"])
        texts.append(t)
        labels.append(y)
        # Benign crops match how long documents are scored: in windows.
        if y == 0 and len(t) > WINDOW * 2:
            i = rng.randrange(len(t) - WINDOW)
            texts.append(t[i:i + WINDOW])
            labels.append(0)

    model = LogisticRegression(C=8.0, max_iter=400, class_weight={0: 1.0, 1: 1.0})
    model.fit(matrix(texts), labels)
    w = model.coef_[0]
    scale = float(np.abs(w).max() / 127)
    q = np.round(w / scale).astype(np.int8)

    y = np.array([int(r["label"]) for r in val])
    z = matrix([r["prompt"] for r in val]) @ (q * scale) + model.intercept_[0]
    p = 1 / (1 + np.exp(-z))
    threshold = float(max(0.5, np.quantile(p[y == 0], 1 - a.target_fpr)))
    print(f"validation: threshold={threshold:.3f} recall={np.mean(p[y == 1] >= threshold):.3f} "
          f"fpr={np.mean(p[y == 0] >= threshold):.4f} n={len(val)}")

    Path(a.out).write_text(json.dumps({
        "about": "Hashed n-gram logistic regression. See train_classifier.py.",
        "dim": DIM, "scale": scale, "bias": float(model.intercept_[0]), "threshold": threshold,
        "weights_int8_b64": base64.b64encode(q.tobytes()).decode()}))


if __name__ == "__main__":
    main()
