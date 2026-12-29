"""Layer 5: a tamper-evident decision log.

Each record includes the hash of the one before it, so editing or removing a
record in the middle breaks every hash after it. Pass a key (kept off this
host) to use HMAC; without one, an intruder with write access could rebuild the
whole chain. Cutting records off the END is not detectable from the file alone,
so ship the latest hash somewhere else from time to time.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str | Path | None = None, key: bytes | None = None):
        self.path, self.key = Path(path) if path else None, key
        self.records: list[dict] = []  # kept only when there is no file
        self._lock = threading.Lock()
        self._seq, self._prev = 0, GENESIS
        if self.path and self.path.exists():
            ok, count, last = verify(self.path, key)
            if not ok:
                raise ValueError(f"Audit log {self.path} fails verification after record {count}.")
            self._seq, self._prev = count, last

    def write(self, event: str, **data) -> dict:
        with self._lock:
            body = {"seq": self._seq, "ts": round(time.time(), 3), "event": event, "data": data, "prev": self._prev}
            record = {**body, "hash": _digest(body, self.key)}
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
            else:
                self.records.append(record)
            self._seq, self._prev = self._seq + 1, record["hash"]
            return record


def _digest(body: dict, key: bytes | None) -> str:
    raw = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode()
    return hmac.new(key, raw, hashlib.sha256).hexdigest() if key else hashlib.sha256(raw).hexdigest()


def verify(path: str | Path, key: bytes | None = None) -> tuple[bool, int, str]:
    """Returns (is intact, number of good records, last good hash)."""
    prev, count = GENESIS, 0
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            try:
                rec = json.loads(line)
                claimed = rec.pop("hash")
                good = (rec["prev"] == prev and rec["seq"] == count
                        and hmac.compare_digest(claimed, _digest(rec, key)))
            except (ValueError, KeyError, TypeError, AttributeError):
                good = False
            if not good:
                return False, count, prev
            prev, count = claimed, count + 1
    return True, count, prev
