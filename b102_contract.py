"""Syntactic audit of the pinned B102 declarations.

The audited file is Apache-2.0, Copyright 2014 Hewlett-Packard Development
Company, L.P. This module does not copy that source. It parses caller-supplied
bytes and never imports, executes, or searches a path.
"""

import ast
import hashlib
import json

PIN = "92ae8b82fb422a639f0ed8d99e96cea769594e08"
PINNED_SHA256 = "e64a2c4a6808f18d9733867fe61c08abb5914e67697c333913bb97613686c60a"
SOURCE_NAME = "bandit/plugins/exec.py"
PASS = {
    "snapshot": PIN,
    "test_id": "B102",
    "event": "Call",
    "qualified_name": "exec",
    "severity": "MEDIUM",
    "confidence": "HIGH",
    "cwe": "OS_COMMAND_INJECTION",
    "status": "pass",
}
_EXPECTED_DECORATORS = (
    (("test", "checks"), ("Call",)),
    (("test", "test_id"), ("B102",)),
)
_ISSUE_ATTRS = {
    "severity": ("bandit", "MEDIUM"),
    "confidence": ("bandit", "HIGH"),
    "cwe": ("issue", "Cwe", "OS_COMMAND_INJECTION"),
}


def dumps(payload):
    return json.dumps(payload, separators=(",", ":"))


def production_entry(candidate, pinned_blob):
    """Reject any bytes other than the pinned blob before parsing."""
    if (
        type(candidate) is not bytes
        or type(pinned_blob) is not bytes
        or candidate != pinned_blob
    ):
        return ({"reason": "bytes_differ_from_pinned_blob", "status": "error"}, [], 2)
    return analyze(candidate)


def analyze(source):
    if type(source) is not bytes:
        return _error("altered", "type")
    try:
        text = source.decode("utf-8")
    except UnicodeDecodeError:
        return _error("unparsable", "unparsable")
    try:
        tree = ast.parse(text, filename="<contract>")
    except SyntaxError as exc:
        line = exc.lineno if isinstance(exc.lineno, int) else None
        return _error("unparsable", "unparsable", line)
    functions = _functions(tree)
    used = [item for item in functions if item[0].name == "exec_used"]
    issue = [item for item in functions if item[0].name == "exec_issue"]
    marked = [item for item in functions if _is_b102(item[0])]
    if len(used) > 1 or len(issue) > 1 or len(marked) > 1:
        nodes = [item[0] for item in used + issue + marked]
        return _error("duplicate", "duplicate_function", nodes=nodes)
    if len(used) != 1 or len(issue) != 1:
        return _error("missing", "missing_function", nodes=[item[0] for item in used + issue])
    if marked and marked[0][0] is not used[0][0]:
        return _error("ambiguous", "test_id", nodes=[marked[0][0], used[0][0]])
    for node, parent in (used[0], issue[0]):
        if isinstance(node, ast.AsyncFunctionDef) or not isinstance(parent, ast.Module):
            return _error("ambiguous", "function_scope", node.lineno)
    failed = _check_used(used[0][0]) or _check_issue(issue[0][0])
    if failed:
        return failed
    if hashlib.sha256(source).hexdigest() != PINNED_SHA256:
        # Syntax can match a synthetic copy. Only the pinned bytes are a pass.
        return _error("altered", "not_pinned_snapshot")
    return (dict(PASS), [], 0)


def _functions(tree):
    found = []

    def walk(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found.append((child, node))
            walk(child)

    walk(tree)
    return found


def _is_b102(node):
    for decorator in node.decorator_list:
        if _simple_call(decorator) == _EXPECTED_DECORATORS[1]:
            return True
    return False


def _check_used(node):
    if not _plain_args(node, ["context"]):
        return _error("altered", "signature", node.lineno)
    decorators = _decorators(node)
    if decorators == "ambiguous":
        return _error("ambiguous", "decorator", node.lineno)
    if decorators != _EXPECTED_DECORATORS:
        return _decorator_mismatch(node, decorators)
    if len(node.body) != 1 or not isinstance(node.body[0], ast.If):
        kind = "ambiguous" if len(node.body) > 1 else "altered"
        return _error(kind, "body", node.lineno)
    statement = node.body[0]
    if statement.orelse:
        return _error("altered", "body", statement.lineno)
    predicate = _predicate(statement.test)
    if predicate:
        return _error(predicate[0], predicate[1], getattr(statement.test, "lineno", statement.lineno))
    if len(statement.body) != 1 or not _returns_exec_issue(statement.body[0]):
        return _error("altered", "return_call", statement.lineno)
    return None


def _check_issue(node):
    if node.decorator_list:
        return _error("altered", "decorator", node.lineno)
    if not _plain_args(node, []):
        return _error("altered", "signature", node.lineno)
    if len(node.body) != 1 or not isinstance(node.body[0], ast.Return):
        return _error("altered", "return_call", node.lineno)
    call = node.body[0].value
    if not isinstance(call, ast.Call) or _dotted(call.func) != ("bandit", "Issue"):
        return _error("altered", "issue_ctor", node.lineno)
    if call.args or any(item.arg is None for item in call.keywords):
        return _error("ambiguous", "issue_keywords", getattr(call, "lineno", node.lineno))
    names = [item.arg for item in call.keywords]
    if len(names) != len(set(names)):
        return _error("ambiguous", "issue_keywords", call.lineno)
    expected = ["severity", "confidence", "cwe", "text"]
    if names != expected:
        missing = [name for name in expected if name not in names]
        if missing:
            return _error("missing", missing[0], call.lineno)
        return _error("altered", "issue_keywords", call.lineno)
    values = {item.arg: item.value for item in call.keywords}
    for name, chain in _ISSUE_ATTRS.items():
        got = _dotted(values[name])
        if got is None:
            return _error("ambiguous", name, getattr(values[name], "lineno", call.lineno))
        if got != chain:
            return _error("altered", name, values[name].lineno)
    text = values["text"]
    if not isinstance(text, ast.Constant) or type(text.value) is not str:
        return _error("ambiguous", "text", getattr(text, "lineno", call.lineno))
    if text.value != "Use of exec detected.":
        return _error("altered", "text", text.lineno)
    return None


def _decorator_mismatch(node, decorators):
    checks = [item for item in decorators if item[0] == ("test", "checks")]
    test_ids = [item for item in decorators if item[0] == ("test", "test_id")]
    if not checks or not test_ids:
        return _error("missing", "decorator", node.lineno)
    if checks[0][1] != ("Call",):
        return _error("altered", "event", node.lineno)
    if test_ids[0][1] != ("B102",):
        return _error("altered", "test_id", node.lineno)
    return _error("altered", "decorator", node.lineno)


def _decorators(node):
    found = []
    for decorator in node.decorator_list:
        shape = _simple_call(decorator)
        if shape in (None, "ambiguous"):
            return "ambiguous"
        found.append(shape)
    return tuple(found)


def _predicate(test):
    if not isinstance(test, ast.Compare):
        return ("altered", "predicate")
    if len(test.ops) != 1 or len(test.comparators) != 1:
        return ("ambiguous", "predicate")
    if not isinstance(test.ops[0], ast.Eq):
        return ("altered", "predicate")
    if _dotted(test.left) != ("context", "call_function_name_qual"):
        return ("altered", "predicate")
    comparator = test.comparators[0]
    if not isinstance(comparator, ast.Constant) or type(comparator.value) is not str:
        return ("ambiguous", "predicate")
    if comparator.value != "exec":
        return ("altered", "qualified_name")
    return None


def _returns_exec_issue(statement):
    if not isinstance(statement, ast.Return) or not isinstance(statement.value, ast.Call):
        return False
    call = statement.value
    return not call.args and not call.keywords and _dotted(call.func) == ("exec_issue",)


def _plain_args(node, names):
    args = node.args
    if args.posonlyargs or args.vararg or args.kwonlyargs or args.kwarg or args.defaults:
        return False
    if any(item.annotation is not None for item in args.args):
        return False
    return [item.arg for item in args.args] == names


def _simple_call(node):
    if not isinstance(node, ast.Call) or node.keywords or any(
        isinstance(arg, ast.Starred) for arg in node.args
    ):
        return "ambiguous"
    name = _dotted(node.func)
    if name is None:
        return "ambiguous"
    values = []
    for arg in node.args:
        if not isinstance(arg, ast.Constant) or type(arg.value) is not str:
            return "ambiguous"
        values.append(arg.value)
    return (name, tuple(values))


def _dotted(node):
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        if prefix is None:
            return None
        return prefix + (node.attr,)
    return None


def _error(reason, invariant, line=None, nodes=None):
    payload = {"invariant": invariant, "reason": reason, "status": "error"}
    evidence = []
    seen = set()
    if nodes:
        for node in nodes:
            point = _point(getattr(node, "lineno", None), invariant)
            key = (point.get("line"), point["code"])
            if key not in seen:
                seen.add(key)
                evidence.append(point)
    else:
        evidence.append(_point(line, invariant))
    return (payload, evidence, 2)


def _point(line, code):
    item = {"file": SOURCE_NAME, "code": code}
    if isinstance(line, int):
        item = {"file": SOURCE_NAME, "line": line, "code": code}
    return item
