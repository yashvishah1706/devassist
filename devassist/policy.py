"""Runtime guard: refuse writes that would put sensitive data where policy forbids,
plus automatic fixes for SQL jobs that leak.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

import sqlglot
from sqlglot import exp

from .datasec import RISKY

# Which kinds of sensitive data each kind of destination may hold in raw form.
ALLOWED = {
    "source": {"*"}, "warehouse": {"*"}, "restricted_store": {"*"},
    "public_dashboard": set(), "log": set(), "partner_export": set(), "ml_feature": {"IPV4"},
}


class PolicyViolation(Exception):
    pass


@dataclass
class Guard:
    """Knows each table's destination kind and each column's label, and checks
    writes before they happen. Labels come from DataTrace's scan."""
    sinks: dict[str, str]
    labels: dict[str, str]          # "table.column" -> kind of sensitive data
    blocked: int = 0
    allowed: int = 0

    def check(self, table: str, row: dict, lineage: dict[str, str] | None = None):
        """lineage: output column -> source column it was copied from (raw)."""
        sink = self.sinks.get(table, "warehouse")
        ok = ALLOWED.get(sink, set())
        if "*" in ok:
            self.allowed += 1
            return
        for col in row:
            src = (lineage or {}).get(col, f"{table}.{col}")
            kind = self.labels.get(src)
            if kind and kind not in ok:
                self.blocked += 1
                raise PolicyViolation(f"{src} ({kind}) may not be written raw to {table} ({sink})")
        self.allowed += 1


def fix_sql(sql: str, leaking_outputs: set[str]) -> str:
    """Rewrite an INSERT ... SELECT so each leaking output column is hashed.
    leaking_outputs: output column names (as aliased in the SELECT)."""
    tree = sqlglot.parse_one(sql)
    select = tree.find(exp.Select)
    new = []
    for proj in select.expressions:
        if proj.alias_or_name in leaking_outputs:
            inner = proj.this if isinstance(proj, exp.Alias) else proj
            new.append(exp.alias_(exp.Anonymous(this="sha2", expressions=[inner.copy(), exp.Literal.number(256)]), proj.alias_or_name))
        else:
            new.append(proj)
    select.set("expressions", new)
    return tree.sql()
