"""Pull-request reviewer: checks each added line against the team's security
and data standards, then asks the AI model (through the privacy guard) for a
summary. Blocking findings fail the build.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from . import llm
from .audit import AuditLog
from .phi import PATTERNS as PHI_PATTERNS

PHI_WORDS = r"(member_id|memberid|ssn|social|dob|birth|diagnos\w*|icd\w*|patient_name|member_name|subscriber_name|address)"


@dataclass
class Finding:
    code: str
    file: str
    line: int
    text: str
    why: str
    blocking: bool = True


CHECKS = [
    ("PHI_IN_LOG", re.compile(r"\b(log(ger|ging)?\.\w+|print)\s*\(.*" + PHI_WORDS, re.I),
     "member health information written to logs, which HIPAA treats as a disclosure"),
    ("HARDCODED_SECRET", re.compile(r"\b\w*(password|passwd|secret|api_key|apikey|token)\s*=\s*[\"'][^\"'\s]{6,}[\"']", re.I),
     "credential committed to source control"),
    ("SQL_CONCAT", re.compile(r"\.execute\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(\+|%)\s*)", re.I),
     "query built from strings, open to SQL injection; pass parameters instead"),
    ("TLS_OFF", re.compile(r"verify\s*=\s*False|ssl\._create_unverified_context|CERT_NONE"),
     "turns off certificate checks for data in transit"),
    ("SWALLOWED_ERROR", re.compile(r"except(\s+Exception)?\s*:\s*pass\b"),
     "hides failures, which makes break-fix work much harder"),
]


def parse_diff(diff: str):
    """Yield (file, new_line_no, text) for each added line."""
    file, ln = None, 0
    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            file = raw[6:] if raw.startswith("+++ b/") else raw[4:]
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            ln = int(m.group(1)) - 1 if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            ln += 1
            yield file, ln, raw[1:]
        elif not raw.startswith("-"):
            ln += 1


def check(diff: str) -> list[Finding]:
    out: list[Finding] = []
    changed_code, changed_tests = set(), False
    for file, ln, text in parse_diff(diff):
        code_part = text.split("#", 1)[0]
        for code, rx, why in CHECKS:
            if rx.search(code_part):
                out.append(Finding(code, file, ln, text.strip(), why))
        if not (file or "").startswith("tests/"):
            for kind, rx in PHI_PATTERNS:
                if kind in ("SSN", "MEMBER_ID", "DOB") and rx.search(text):
                    out.append(Finding("PHI_LITERAL", file, ln, text.strip(), f"real-looking {kind} in source"))
                    break
        if file and file.startswith("tests/"):
            changed_tests = True
        elif file and file.endswith(".py") and re.match(r"\s*def \w+\(", text):
            changed_code.add(file)
    if changed_code and not changed_tests:
        out.append(Finding("NO_TESTS", sorted(changed_code)[0], 0, "", "new or changed functions without test changes", blocking=False))
    return out


SYSTEM = ("You review pull requests for a health insurer. Summarize the change in two sentences and list "
          "risks a reviewer should check. Values like <MEMBER_ID_ab12cd> are redacted placeholders.")


def review(diff: str, provider=None, audit: AuditLog | None = None) -> dict:
    findings = check(diff)
    try:
        ai = json.loads(llm.ask(SYSTEM, diff, "pr_review", provider, audit))
    except llm.PHIBlocked as e:
        ai = {"summary": f"AI review skipped: {e}", "questions": []}
    except (ValueError, KeyError):
        ai = {"summary": "AI review returned an unreadable answer", "questions": []}
    return {"blocking": sum(f.blocking for f in findings), "findings": [f.__dict__ for f in findings], "ai": ai}


def to_markdown(r: dict) -> str:
    lines = ["## DevAssist review", "", r["ai"].get("summary", ""), ""]
    if not r["findings"]:
        lines.append("No standards issues found.")
    for f in r["findings"]:
        tag = "BLOCKING" if f["blocking"] else "note"
        lines.append(f"- **{tag} {f['code']}** `{f['file']}:{f['line']}`: {f['why']}")
    for q in r["ai"].get("questions", []):
        lines.append(f"- Question: {q}")
    return "\n".join(lines)
