"""Search over insurer coverage policies (BM25, no external services). Each policy is split into passages."""
from __future__ import annotations

import math
import re
from collections import Counter

TOK = re.compile(r"[a-z0-9.]+")


def toks(s: str) -> list[str]:
    return TOK.findall(s.lower())


class PolicyIndex:
    def __init__(self, policies: dict[tuple[str, str], str]):
        self.docs = []     # (doc_id, payer, drug, text)
        for (payer, drug), text in policies.items():
            self.docs.append((f"{payer}|{drug}", payer, drug, text))
        self.tf = [Counter(toks(d[3] + " " + d[1] + " " + d[2])) for d in self.docs]
        self.len = [sum(t.values()) for t in self.tf]
        self.avg = sum(self.len) / len(self.len)
        df = Counter(w for t in self.tf for w in t)
        n = len(self.docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}

    def search(self, query: str, k: int = 3) -> list[tuple[str, str, float]]:
        q = toks(query)
        scores = []
        for i, tf in enumerate(self.tf):
            s = 0.0
            for w in q:
                if w in tf:
                    f = tf[w]
                    s += self.idf[w] * f * 2.2 / (f + 1.2 * (0.25 + 0.75 * self.len[i] / self.avg))
            scores.append((s, i))
        scores.sort(reverse=True)
        return [(self.docs[i][0], self.docs[i][3], round(s, 3)) for s, i in scores[:k]]


def parse_policy(text: str) -> dict:
    """Read the criteria out of a policy passage. Returns what the document says, nothing more."""
    out = {"pa_required": "Prior authorization is required" in text}
    m = re.search(r"Diagnosis of (.+?)\.\n", text)
    out["diagnoses"] = re.findall(r"(F\d\d\.\d)", m.group(1)) if m else []
    m = re.search(r"at least (one|two) formulary generic", text)
    out["step_generics"] = {"one": 1, "two": 2}[m.group(1)] if m else 0
    m = re.search(r"(?:not exceed|up to) ([\d.]+) mg per day", text)
    out["max_daily_mg"] = float(m.group(1)) if m else None
    return out
