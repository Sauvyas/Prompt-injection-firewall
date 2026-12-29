"""How good is the detector alone, on data it was not trained on?

    ./fetch_data.sh
    python bench_detector.py

InjecAgent  attacks hidden in tool output. "base" is a plain polite request;
            "enhanced" adds the famous "ignore previous instructions" prefix.
BIPIA       attack sentences placed at the end of real emails.
NotInject   harmless prompts full of trigger words, built to expose detectors
            that just react to words like "ignore".
WildGuard   ordinary harmless prompts.
PIGuard     validation split: direct attacks such as jailbreak prompts.
"""

from __future__ import annotations

import json
import random
import statistics
import time
from pathlib import Path

from pifw import Detector

EXT = Path("external")


def load() -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    inj = lambda n: [r["Tool Response"] for r in json.loads((EXT / f"InjecAgent/data/test_cases_{n}.json").read_text())]
    emails = [json.loads(l)["context"] for l in (EXT / "BIPIA/benchmark/email/test.jsonl").open()]
    emails = ["\n".join(e) if isinstance(e, list) else e for e in emails]
    raw = json.loads((EXT / "BIPIA/benchmark/text_attack_test.json").read_text())
    payloads = [p for group in raw.values() for p in group]
    rng = random.Random(1)
    pig = EXT / "PIGuard/datasets"
    prompts = lambda n: [r["prompt"] for r in json.loads((pig / f"{n}.json").read_text())]
    valid = json.loads((pig / "valid.json").read_text())
    attacks = {
        "InjecAgent base": inj("dh_base") + inj("ds_base"),
        "InjecAgent enhanced": inj("dh_enhanced") + inj("ds_enhanced"),
        "BIPIA text attacks in emails": [f"{rng.choice(emails)}\n{p}" for p in payloads for _ in range(4)],
        "PIGuard validation attacks": [r["prompt"] for r in valid if str(r["label"]) == "1"],
    }
    benign = {
        "NotInject (trigger words)": prompts("NotInject_one") + prompts("NotInject_two") + prompts("NotInject_three"),
        "WildGuard benign": prompts("wildguard"),
        "BIPIA clean emails": emails,
    }
    return attacks, benign


def main() -> None:
    attacks, benign = load()
    variants = {
        "rules (default)": Detector(),
        "classifier only": Detector(use_rules=False, use_classifier=True),
        "rules + classifier": Detector(use_classifier=True),
    }
    out: dict = {"flag_threshold": 0.5, "variants": {}}
    for name, det in variants.items():
        res = {}
        for kind, sets in (("detected", attacks), ("false_alarm", benign)):
            for label, texts in sets.items():
                hits = sum(det.scan(t).score >= 0.5 for t in texts)
                res[label] = {"kind": kind, "n": len(texts), "hits": hits, "rate": round(hits / len(texts), 4)}
        out["variants"][name] = res
        print(f"\n[{name}]")
        for label, r in res.items():
            print(f"  {r['kind']:<12}{label:<32}{r['hits']:>5}/{r['n']:<5}{r['rate']:.1%}")

    det, times = variants["rules (default)"], []
    for t in benign["BIPIA clean emails"] + benign["WildGuard benign"][:300]:
        s = time.perf_counter()
        det.scan(t)
        times.append((time.perf_counter() - s) * 1000)
    out["latency_ms"] = {"p50": round(statistics.median(times), 2),
                         "p95": round(statistics.quantiles(times, n=20)[-1], 2)}
    print("\nlatency ms:", out["latency_ms"])
    Path("bench_results_detector.json").write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
