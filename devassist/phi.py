"""Privacy guard: remove member health information before text reaches an AI model.

Each value is swapped for a stable token (same value -> same token within one
request), so the model can still reason about "member A" vs "member B", and
the tokens can be put back in the model's answer for the developer.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

PATTERNS = [
    ("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("MEMBER_ID", re.compile(r"\b[A-Z]{3}\d{9}\b")),
    ("CLAIM_ID", re.compile(r"\bCLM-\d{4}-\d{6,8}\b")),
    ("DOB", re.compile(r"\b(?:0[1-9]|1[0-2])/(?:0[1-9]|[12]\d|3[01])/(?:19|20)\d{2}\b|\b(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b")),
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+1[ -]?)?\(?\d{3}\)?[ -.]\d{3}[ -.]\d{4}(?!\d)")),
    ("ICD10", re.compile(r"\b[A-TV-Z]\d{2}\.\d{1,4}\b")),  # diagnosis codes reveal conditions
]
NAME_HINT = re.compile(r"\b(?:patient|member|subscriber|name)\s*[:=]\s*[\"']?([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})")


@dataclass
class Scrubbed:
    text: str
    found: dict[str, int] = field(default_factory=dict)
    mapping: dict[str, str] = field(default_factory=dict)  # token -> original, kept locally only

    def restore(self, answer: str) -> str:
        for tok, val in self.mapping.items():
            answer = answer.replace(tok, val)
        return answer


def scrub(text: str, salt: str = "") -> Scrubbed:
    out = Scrubbed(text=text)
    seen: dict[str, str] = {}

    def token(kind: str, value: str) -> str:
        if value not in seen:
            h = hashlib.sha256((salt + value).encode()).hexdigest()[:6]
            seen[value] = f"<{kind}_{h}>"
            out.mapping[seen[value]] = value
            out.found[kind] = out.found.get(kind, 0) + 1
        return seen[value]

    t = text
    for kind, rx in PATTERNS:
        t = rx.sub(lambda m, k=kind: token(k, m.group(0)), t)
    t = NAME_HINT.sub(lambda m: m.group(0).replace(m.group(1), token("NAME", m.group(1))), t)
    out.text = t
    return out


def leaks(text: str) -> list[str]:
    """Anything that still looks like health information."""
    return [k for k, rx in PATTERNS if rx.search(text)]
