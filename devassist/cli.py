"""devassist review <diff> | testgen <module:function> <out_dir> | verify-audit <log>"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

from .audit import AuditLog
from .review import review, to_markdown
from .testgen import generate, plan


def main(argv=None) -> int:
    a = argv or sys.argv[1:]
    if a[:1] == ["review"]:
        diff = Path(a[1]).read_text() if len(a) > 1 and a[1] != "-" else sys.stdin.read()
        r = review(diff, audit=AuditLog(".devassist/audit.jsonl"))
        print(to_markdown(r))
        return 1 if r["blocking"] else 0
    if a[:1] == ["testgen"]:
        mod, fn = a[1].split(":")
        f = getattr(importlib.import_module(mod), fn)
        out = Path(a[2])
        out.mkdir(parents=True, exist_ok=True)
        (out / f"test_gen_{fn}.py").write_text(generate(f))
        (out / f"TEST_PLAN_{fn}.md").write_text(plan(f))
        print(f"wrote {out}/test_gen_{fn}.py and TEST_PLAN_{fn}.md")
        return 0
    if a[:1] == ["verify-audit"]:
        ok, n = AuditLog.verify(a[1])
        print(("intact" if ok else "TAMPERED"), n, "entries")
        return 0 if ok else 2
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
