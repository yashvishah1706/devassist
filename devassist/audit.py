"""Append-only audit log of every AI call, hash-chained so edits are detectable.

Only the scrubbed prompt's hash and counts are stored, never the prompt text.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.last = "0" * 64
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                self.last = json.loads(line)["hash"]

    def record(self, **entry) -> dict:
        entry = {"ts": round(time.time(), 3), "prev": self.last, **entry}
        entry["hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
        with self.path.open("a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        self.last = entry["hash"]
        return entry

    @staticmethod
    def verify(path: str | Path) -> tuple[bool, int]:
        """Returns (intact, number of entries checked before the first break)."""
        prev = "0" * 64
        n = 0
        for line in Path(path).read_text().splitlines():
            e = json.loads(line)
            h = e.pop("hash")
            if e["prev"] != prev or hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest() != h:
                return False, n
            prev, n = h, n + 1
        return True, n
