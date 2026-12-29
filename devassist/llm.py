"""The only path from developer tools to an AI model.

Every call: scrub health information -> refuse if anything still looks like
PHI -> write an audit entry -> call the provider -> put tokens back.
Providers are swappable: Anthropic (when ANTHROPIC_API_KEY is set) or an
offline reviewer used in tests and CI so builds never depend on a network.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.request
from typing import Protocol

from .audit import AuditLog
from .phi import leaks, scrub


class Provider(Protocol):
    name: str

    def complete(self, system: str, prompt: str) -> str: ...


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model: str | None = None):
        self.key = os.environ["ANTHROPIC_API_KEY"]
        self.model = model or os.environ.get("DEVASSIST_MODEL", "claude-sonnet-4-5")

    def complete(self, system: str, prompt: str) -> str:
        body = json.dumps({"model": self.model, "max_tokens": 800, "system": system,
                           "messages": [{"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=body, headers={
            "x-api-key": self.key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)["content"][0]["text"]


class OfflineProvider:
    """Deterministic stand-in: summarizes a diff from its structure."""
    name = "offline"

    def complete(self, system: str, prompt: str) -> str:
        added = [l[1:] for l in prompt.splitlines() if l.startswith("+") and not l.startswith("+++")]
        funcs = re.findall(r"def (\w+)\(", "\n".join(added))
        files = re.findall(r"^\+\+\+ b/(\S+)", prompt, re.M)
        return json.dumps({
            "summary": f"Changes {len(added)} added lines in {', '.join(files) or 'one file'}"
                       + (f"; touches {', '.join(funcs)}" if funcs else ""),
            "questions": ["Are business rules for the changed functions covered by tests?"] if funcs else [],
        })


def default_provider() -> Provider:
    return AnthropicProvider() if os.environ.get("ANTHROPIC_API_KEY") else OfflineProvider()


class PHIBlocked(Exception):
    pass


def ask(system: str, prompt: str, purpose: str, provider: Provider | None = None,
        audit: AuditLog | None = None) -> str:
    provider = provider or default_provider()
    s = scrub(prompt)
    left = leaks(s.text)
    if left:
        raise PHIBlocked(f"refusing to send: still looks like {left}")
    if audit:
        audit.record(purpose=purpose, provider=provider.name, prompt_sha256=hashlib.sha256(s.text.encode()).hexdigest(),
                     redacted=s.found, chars=len(s.text))
    return s.restore(provider.complete(system, s.text))
