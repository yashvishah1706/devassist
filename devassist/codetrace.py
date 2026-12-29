"""Trace sensitive data through Python application code (taint analysis).

Sources: reads of sensitive fields (user.email, row["ssn"], get_phone(...)).
Propagation: assignments, f-strings, concatenation, format(), containers,
function arguments into local helpers (one level, by name).
Sanitizers: hash/mask/redact/tokenize calls stop the taint.
Sinks: logging and print calls, HTTP responses (return of jsonify/JSONResponse,
response.write), and writes to analytics/partner clients.
Each finding carries the line where the data was read and where it leaked.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass

SENSITIVE_FIELD = re.compile(r"(^|_)(email|phone|ssn|dob|birth|address|ip_address|card_number|passport)($|_)", re.I)
# Fields about a sensitive value that are not the value itself.
NOT_VALUE = re.compile(r"_(count|verified|enabled|opt_in|id|exists|present|domain_count|valid)$", re.I)


def sensitive_name(name: str) -> bool:
    return bool(SENSITIVE_FIELD.search(name)) and not NOT_VALUE.search(name)
SANITIZERS = {"hash_value", "sha256", "mask", "mask_email", "redact", "tokenize", "hashlib.sha256", "anonymize"}
LOG_SINKS = {"print", "info", "debug", "warning", "error", "exception", "critical", "log"}
HTTP_SINKS = {"jsonify", "JSONResponse", "make_response", "Response", "write"}
EXPORT_SINKS = {"track", "send_event", "upload", "export"}


@dataclass
class CodeFinding:
    file: str
    sink_line: int
    sink: str
    source_line: int
    source: str
    code: str


def _name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


def _full(node) -> str:
    if isinstance(node, ast.Attribute):
        return _full(node.value) + "." + node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


class _Fn(ast.NodeVisitor):
    def __init__(self, file, lines, tainted_params=None):
        self.file, self.lines = file, lines
        self.taint: dict[str, tuple[int, str]] = dict(tainted_params or {})
        self.findings: list[CodeFinding] = []

    def source_of(self, node) -> tuple[int, str] | None:
        """Is this expression tainted? Return where the sensitive value came from."""
        if node is None:
            return None
        if isinstance(node, ast.Call):
            fn = _full(node.func) or _name(node.func)
            if fn in SANITIZERS or _name(node.func) in SANITIZERS:
                return None
            if sensitive_name(_name(node.func) or "") and _name(node.func).startswith("get"):
                return (node.lineno, fn)
            for a in list(node.args) + [k.value for k in node.keywords]:
                if (s := self.source_of(a)):
                    return s
            if isinstance(node.func, ast.Attribute):  # "{}".format(x), x.lower()
                return self.source_of(node.func.value)
            return None
        if isinstance(node, ast.Attribute) and sensitive_name(node.attr):
            return (node.lineno, _full(node))
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str) \
                and sensitive_name(node.slice.value):
            return (node.lineno, f"[{node.slice.value!r}]")
        if isinstance(node, ast.Name) and node.id in self.taint:
            return self.taint[node.id]
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.expr, ast.keyword, ast.FormattedValue)):
                if (s := self.source_of(child if not isinstance(child, ast.keyword) else child.value)):
                    return s
        return None

    def visit_Assign(self, node):
        s = self.source_of(node.value)
        for t in node.targets:
            for n in ast.walk(t):
                if isinstance(n, ast.Name):
                    if s:
                        self.taint[n.id] = s
                    else:
                        self.taint.pop(n.id, None)  # overwritten with a clean value
        self.generic_visit(node)

    visit_AnnAssign = lambda self, node: self.visit_Assign(ast.Assign(targets=[node.target], value=node.value, lineno=node.lineno)) if node.value else None

    def _report(self, node, sink):
        for a in list(node.args) + [k.value for k in node.keywords]:
            if (s := self.source_of(a)):
                self.findings.append(CodeFinding(self.file, node.lineno, sink, s[0], s[1], self.lines[node.lineno - 1].strip()))
                return

    def visit_Call(self, node):
        n = _name(node.func)
        full = _full(node.func)
        if n == "print" or (n in LOG_SINKS and any(p in full for p in ("log", "logger", "logging"))):
            self._report(node, "log")
        elif n in HTTP_SINKS:
            self._report(node, "http_response")
        elif n in EXPORT_SINKS and any(p in full.lower() for p in ("analytics", "partner", "segment", "vendor")):
            self._report(node, "third_party")
        self.generic_visit(node)

    def visit_Return(self, node):
        if isinstance(node.value, ast.Dict) and (s := self.source_of(node.value)):
            self.findings.append(CodeFinding(self.file, node.lineno, "http_response", s[0], s[1], self.lines[node.lineno - 1].strip()))
        self.generic_visit(node)


def scan_source(src: str, file: str = "<code>") -> list[CodeFinding]:
    tree = ast.parse(src)
    lines = src.splitlines()
    funcs = {f.name: f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)}
    findings = []
    # First pass: each function on its own; remember which calls pass tainted values to local helpers.
    calls_with_taint: dict[str, dict[int, tuple[int, str]]] = {}
    for f in funcs.values():
        v = _Fn(file, lines)
        v.visit(f)
        findings += v.findings
        for c in ast.walk(f):
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id in funcs:
                for i, a in enumerate(c.args):
                    if (s := v.source_of(a)):
                        calls_with_taint.setdefault(c.func.id, {})[i] = s
    # Second pass: helpers that received sensitive arguments (one level deep).
    for name, args in calls_with_taint.items():
        f = funcs[name]
        params = {f.args.args[i].arg: s for i, s in args.items() if i < len(f.args.args)}
        v = _Fn(file, lines, params)
        v.visit(f)
        findings += [x for x in v.findings if (x.sink_line, x.source_line) not in {(y.sink_line, y.source_line) for y in findings}]
    return findings
