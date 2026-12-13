#!/usr/bin/env python3
"""Static security scan of Odoo addons (Python AST and QWeb XML). No Odoo import, so it also runs in CI:

    python3 static_scan.py path/to/addons [more paths] [--json] [--fail-on high]

Exit code 1 when a finding at or above --fail-on (default: high) is found.

Rules
  COD-001  SQL built with %, +, .format() or an f-string passed to cr.execute()       critical
  COD-002  auth='public' or auth='none' route that calls sudo()                       high
  COD-003  csrf=False on a route that accepts POST                                    medium
  COD-004  t-raw in QWeb, or Markup() around a formatted string                       medium
  COD-005  eval() or exec() builtins                                                  high
  COD-006  hardcoded secret: a password, token, secret or API key assigned a literal  high
"""
import ast
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

SEVERITY = {"COD-001": "critical", "COD-002": "high", "COD-003": "medium", "COD-004": "medium", "COD-005": "high",
            "COD-006": "high"}
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SECRET_NAME = re.compile(r"(passw(or)?d|secret|api_?key|access_?key|token|private_?key)$", re.I)
PLACEHOLDER = re.compile(r"^(x+|\*+|changeme|password|secret|your[_-].*|<.*>|\$\{.*\}|test.*|dummy.*|example.*)$", re.I)
SKIP_DIRS = {"tests", "test", "__pycache__", "node_modules", "migrations", ".git", "static"}


def _is_dynamic_string(node):
    """True for strings assembled at runtime: 'a %s' % x, 'a' + x, 'a {}'.format(x), f'a {x}'."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return _has_str(node.left) or _has_str(node.right) or _is_dynamic_string(node.left)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _has_str(node.func.value)
    return False


def _has_str(node):
    return (isinstance(node, ast.Constant) and isinstance(node.value, str)) or isinstance(node, ast.JoinedStr) \
        or _is_dynamic_string(node)


def _kw(call, name):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _const(node):
    return node.value if isinstance(node, ast.Constant) else None


class _Visitor(ast.NodeVisitor):
    def __init__(self, path, rel):
        self.path, self.rel, self.out = path, rel, []
        self._assigned = {}  # name -> dynamic string node, for "query = '...' % x; cr.execute(query)"

    def add(self, rule, node, message):
        self.out.append({"rule": rule, "severity": SEVERITY[rule], "file": self.rel, "line": node.lineno,
                         "message": message})

    def visit_FunctionDef(self, node):
        self._assigned = {}
        self._route(node)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        for t in node.targets:
            if isinstance(t, ast.Name):
                if _is_dynamic_string(node.value):
                    self._assigned[t.id] = node.value
                else:
                    self._assigned.pop(t.id, None)
            name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else None
            val = _const(node.value)
            if name and SECRET_NAME.search(name) and isinstance(val, str) and len(val) >= 8 \
                    and not PLACEHOLDER.match(val) and " " not in val:
                self.add("COD-006", node, f"'{name}' is assigned a literal value ({len(val)} characters)")
        self.generic_visit(node)

    def visit_Call(self, node):
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr == "execute" and node.args:
            q = node.args[0]
            dyn = _is_dynamic_string(q) or (isinstance(q, ast.Name) and q.id in self._assigned)
            if dyn:
                self.add("COD-001", node, "SQL query built by string formatting is passed to execute(); "
                                          "pass the values as parameters instead")
        if isinstance(f, ast.Name) and f.id in ("eval", "exec"):
            self.add("COD-005", node, f"{f.id}() runs arbitrary code; use odoo.tools.safe_eval or a data structure")
        if isinstance(f, ast.Name) and f.id == "Markup" and node.args and _is_dynamic_string(node.args[0]):
            self.add("COD-004", node, "Markup() around a formatted string skips HTML escaping of the inserted values")
        self.generic_visit(node)

    def _route(self, fn):
        for dec in fn.decorator_list:
            if not (isinstance(dec, ast.Call) and getattr(dec.func, "attr", getattr(dec.func, "id", "")) == "route"):
                continue
            auth = _const(_kw(dec, "auth")) or "user"
            csrf = _kw(dec, "csrf")
            methods = _kw(dec, "methods")
            meths = {(_const(e) or "").upper() for e in methods.elts} if isinstance(methods, (ast.List, ast.Tuple)) \
                else set()
            rtype = _const(_kw(dec, "type")) or "http"
            if auth in ("public", "none"):
                for sub in ast.walk(fn):
                    if isinstance(sub, ast.Call) and getattr(sub.func, "attr", None) == "sudo":
                        self.add("COD-002", sub, f"route '{fn.name}' (auth='{auth}') calls sudo(): anyone on the "
                                                 "internet reaches code that bypasses access rights")
                        break
            if csrf is not None and _const(csrf) is False and rtype == "http" and (not meths or "POST" in meths):
                self.add("COD-003", dec, f"route '{fn.name}' accepts POST with csrf=False")


def scan_python(path, rel):
    try:
        tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
    except (SyntaxError, UnicodeDecodeError, ValueError):
        return []
    v = _Visitor(path, rel)
    v.visit(tree)
    return v.out


def scan_xml(path, rel):
    out = []
    try:
        text = open(path, encoding="utf-8").read()
    except (UnicodeDecodeError, OSError):
        return out
    if "t-raw" not in text:
        return out
    try:
        ET.fromstring(text.encode())
    except ET.ParseError:
        return out
    for no, line in enumerate(text.splitlines(), 1):
        if re.search(r"\bt-raw\s*=", line):
            out.append({"rule": "COD-004", "severity": SEVERITY["COD-004"], "file": rel, "line": no,
                        "message": "t-raw renders unescaped HTML; use t-out with a Markup value"})
    return out


def scan_paths(paths):
    """Scan addon directories (or a directory of addons). Returns findings sorted by severity, file and line."""
    findings = []
    for root_path in paths:
        root_path = os.path.abspath(root_path)
        base = os.path.dirname(root_path)
        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, base)
                if fn.endswith(".py"):
                    findings += scan_python(full, rel)
                elif fn.endswith(".xml"):
                    findings += scan_xml(full, rel)
    return sorted(findings, key=lambda f: (RANK[f["severity"]], f["file"], f["line"]))


def main(argv):
    as_json = "--json" in argv
    fail_on = "high"
    if "--fail-on" in argv:
        fail_on = argv[argv.index("--fail-on") + 1]
    paths = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--fail-on")]
    if not paths:
        print(__doc__)
        return 2
    res = scan_paths(paths)
    if as_json:
        print(json.dumps(res, indent=1))
    else:
        for f in res:
            print(f"{f['severity'].upper():8} {f['rule']}  {f['file']}:{f['line']}  {f['message']}")
        print(f"\n{len(res)} finding(s)")
    return 1 if any(RANK[f["severity"]] <= RANK[fail_on] for f in res) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
