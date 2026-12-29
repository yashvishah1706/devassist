"""Data tracing and exposure detection.

Given a catalog of tables (with sample values) and the SQL jobs that move data
between them, it:
  1. classifies each source column as sensitive or not (values + name hints)
  2. traces column-level lineage through every job (sqlglot parse)
  3. carries the sensitive label downstream, except through functions that
     protect the value (hashing, masking, tokenizing) or collapse it (COUNT)
  4. reports every sensitive column that reaches a risky place (public
     dashboard, log table, partner export), with the full path as evidence
  5. computes one data-security score: share of sensitive columns in risky
     places that are protected
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp

from .phi import PATTERNS

RISKY = {"public_dashboard", "log", "partner_export"}
PROTECT = {"sha2", "sha256", "md5", "mask", "tokenize", "hash", "redact"}
COLLAPSE = {"count", "approx_distinct", "count_distinct"}
EXTRA = [("CARD", re.compile(r"\b(?:\d[ -]?){13,16}\b")), ("IPV4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"))]
NAME_HINTS = re.compile(r"(^|_)(email|phone|ssn|dob|birth|address|first_name|last_name|full_name|ip|card|passport|salary)(_|$)")


def luhn(s: str) -> bool:
    d = [int(c) for c in re.sub(r"\D", "", s)][::-1]
    return len(d) >= 13 and sum(x if i % 2 == 0 else (x * 2 - 9 if x * 2 > 9 else x * 2) for i, x in enumerate(d)) % 10 == 0


def classify_column(name: str, samples: list[str]) -> str | None:
    """Return the kind of sensitive data, or None. A column counts when at
    least 30% of non-empty samples match a pattern; the name is only a tie-breaker."""
    vals = [s for s in samples if s]
    if vals:
        for kind, rx in PATTERNS + EXTRA:
            hits = sum(1 for v in vals if rx.search(v) and (kind != "CARD" or luhn(v)))
            if hits / len(vals) >= 0.3:
                return kind
    if NAME_HINTS.search(name.lower()) and vals and all(len(v) > 3 for v in vals[:5]):
        return "NAME_HINT"
    return None


@dataclass
class Edge:
    src: str        # table.column
    dst: str
    job: str
    protected: bool


@dataclass
class Exposure:
    column: str
    sink: str
    kind: str
    path: list[str]
    jobs: list[str]


@dataclass
class Report:
    sensitive_sources: dict[str, str] = field(default_factory=dict)
    edges: int = 0
    exposures: list[Exposure] = field(default_factory=list)
    protected_in_risky: int = 0
    sensitive_in_risky: int = 0
    unparsed_jobs: list[str] = field(default_factory=list)

    @property
    def score(self) -> float:
        return 1.0 if not self.sensitive_in_risky else self.protected_in_risky / self.sensitive_in_risky


def _protected(node: exp.Expression) -> bool | None:
    """True if wrapped in a protecting function, 'collapse' if aggregated away."""
    for f in node.find_all(exp.Func):
        name = (f.sql_name() if not isinstance(f, exp.Anonymous) else f.name).lower()
        if name in PROTECT or isinstance(f, (exp.SHA2, exp.MD5)) or "sha" in name:
            return True
        if name in COLLAPSE or isinstance(f, exp.Count):
            return None
    return False


def lineage(job_id: str, sql: str) -> list[Edge]:
    tree = sqlglot.parse_one(sql)
    ins = tree.find(exp.Insert)
    target = ins.this.this.name if isinstance(ins.this, exp.Schema) else ins.this.name
    target_cols = [c.name for c in ins.this.expressions] if isinstance(ins.this, exp.Schema) else None
    select = tree.find(exp.Select)
    alias = {}
    for t in select.find_all(exp.Table):
        alias[t.alias_or_name] = t.name
    out = []
    for i, proj in enumerate(select.expressions):
        dst_col = target_cols[i] if target_cols and i < len(target_cols) else proj.alias_or_name
        prot = _protected(proj)
        if prot is None:  # count(...) and the like: no values survive
            continue
        for c in proj.find_all(exp.Column):
            src_table = alias.get(c.table, c.table) if c.table else next(iter(alias.values()))
            out.append(Edge(f"{src_table}.{c.name}", f"{target}.{dst_col}", job_id, bool(prot)))
    return out


def scan(tables: dict[str, dict], jobs: dict[str, str]) -> Report:
    """tables: name -> {"sink": kind, "columns": {col: [sample values]}}"""
    rep = Report()
    for t, info in tables.items():
        for col, samples in info["columns"].items():
            if (kind := classify_column(col, samples)):
                rep.sensitive_sources[f"{t}.{col}"] = kind
    edges, bad = _parse_chunk(list(jobs.items()))
    return _propagate(tables, [e for es in edges.values() for e in es], bad, rep)


def _propagate(tables, all_edges, unparsed, rep: Report | None = None) -> Report:
    if rep is None:
        rep = Report()
        for t, info in tables.items():
            for col, samples in info["columns"].items():
                if (kind := classify_column(col, samples)):
                    rep.sensitive_sources[f"{t}.{col}"] = kind
    rep.unparsed_jobs = list(unparsed)
    graph = defaultdict(list)
    for e in all_edges:
        graph[e.src].append(e)
        rep.edges += 1
    # Breadth-first from each sensitive column; stop at protecting functions.
    reached: dict[str, tuple[list[str], list[str], str]] = {}
    protected_hits: set[str] = set()
    for src, kind in rep.sensitive_sources.items():
        q = deque([(src, [src], [])])
        seen = {src}
        while q:
            node, path, js = q.popleft()
            for e in graph.get(node, []):
                if e.dst in seen:
                    continue
                seen.add(e.dst)
                if e.protected:
                    protected_hits.add(e.dst)
                    continue
                reached.setdefault(e.dst, (path + [e.dst], js + [e.job], kind))
                q.append((e.dst, path + [e.dst], js + [e.job]))
    for col, (path, js, kind) in reached.items():
        sink = tables.get(col.split(".")[0], {}).get("sink", "warehouse")
        if sink in RISKY:
            rep.exposures.append(Exposure(col, sink, kind, path, js))
    rep.sensitive_in_risky = len(rep.exposures) + sum(1 for c in protected_hits if tables.get(c.split(".")[0], {}).get("sink") in RISKY and c not in reached)
    rep.protected_in_risky = rep.sensitive_in_risky - len(rep.exposures)
    return rep


# ---------- incremental, parallel tracing ----------
import hashlib
from concurrent.futures import ProcessPoolExecutor


def _parse_chunk(items):
    out, bad = {}, []
    for jid, sql in items:
        try:
            out[jid] = lineage(jid, sql)
        except Exception:
            bad.append(jid)
    return out, bad


class Tracer:
    """Keeps each job's lineage keyed by a hash of its SQL, so a re-scan only
    parses jobs that changed. Parsing can be spread over worker processes."""

    def __init__(self):
        self.cache: dict[str, tuple[str, list[Edge]]] = {}
        self.unparsed: set[str] = set()

    def update(self, jobs: dict[str, str], workers: int = 1) -> int:
        todo = [(j, s) for j, s in jobs.items() if self.cache.get(j, ("",))[0] != hashlib.sha1(s.encode()).hexdigest()]
        for gone in set(self.cache) - set(jobs):
            del self.cache[gone]
        if workers > 1 and len(todo) > 2000:
            size = len(todo) // (workers * 4) + 1
            chunks = [todo[i:i + size] for i in range(0, len(todo), size)]
            with ProcessPoolExecutor(workers) as ex:
                results = list(ex.map(_parse_chunk, chunks))
        else:
            results = [_parse_chunk(todo)]
        sqls = dict(todo)
        for edges, bad in results:
            for j, e in edges.items():
                self.cache[j] = (hashlib.sha1(sqls[j].encode()).hexdigest(), e)
                self.unparsed.discard(j)
            self.unparsed.update(bad)
        return len(todo)

    def report(self, tables: dict[str, dict]) -> Report:
        jobs_edges = [e for _, es in self.cache.values() for e in es]
        return _propagate(tables, jobs_edges, sorted(self.unparsed))
