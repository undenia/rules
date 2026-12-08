# SPDX-License-Identifier: Apache-2.0
"""Reference evaluator for Undenia detection rules.

This module defines the exact semantics of the rule format documented in
docs/FORMAT.md. It is deliberately small, dependency-free and strict: the
production engine must give the same answer on every test in tests/.

An *evaluation record* is an Undenia event (SPEC.md section 3) with three
optional, engine-provided objects next to it:

- ``process``: the process identified by ``data.pid`` (``name``, ``path``, ``argv``);
- ``parent``: its parent process (``name``, ``path``);
- ``context``: deployment settings (workspace, allow-lists...).

These objects are never part of the hashed event. For ``process.exec`` events
the evaluator derives ``process`` from ``data`` itself (see :func:`enrich`).
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

# --- Constants -----------------------------------------------------------------

#: Event kinds defined in SPEC.md section 6.
SPEC_KINDS: frozenset[str] = frozenset(
    {
        "process.exec",
        "process.exit",
        "file.open",
        "file.write",
        "file.delete",
        "file.rename",
        "net.connect",
        "llm.request",
        "llm.response",
        "mcp.call",
        "mcp.result",
        "approval.requested",
        "approval.decided",
        "sensor.started",
        "sensor.stopped",
        "sensor.key_rotated",
        "sensor.gap",
        "sensor.health",
    }
)

#: Minimum ``data`` members per kind (SPEC.md section 6). Members that are only
#: present when known (``dst_host``) or only for renames (``new_path``) are
#: handled separately.
SPEC_DATA_MEMBERS: dict[str, frozenset[str]] = {
    "process.exec": frozenset({"pid", "ppid", "path", "argv", "uid", "cwd"}),
    "process.exit": frozenset({"pid", "code"}),
    "file.open": frozenset({"pid", "path"}),
    "file.write": frozenset({"pid", "path"}),
    "file.delete": frozenset({"pid", "path"}),
    "file.rename": frozenset({"pid", "path", "new_path"}),
    "net.connect": frozenset({"pid", "proto", "dst_ip", "dst_port"}),
    "llm.request": frozenset(
        {"provider", "model", "request_id", "body_sha256", "tokens_in", "tokens_out"}
    ),
    "llm.response": frozenset(
        {"provider", "model", "request_id", "body_sha256", "tokens_in", "tokens_out"}
    ),
    "mcp.call": frozenset({"server", "tool", "call_id", "args_sha256"}),
    "mcp.result": frozenset({"server", "tool", "call_id", "result_sha256"}),
    "approval.requested": frozenset({"request_id", "action"}),
    "approval.decided": frozenset({"request_id", "action", "approver", "decision"}),
    "sensor.started": frozenset({"version", "host", "os"}),
    "sensor.stopped": frozenset({"version", "host", "os"}),
    "sensor.key_rotated": frozenset({"old_key", "new_key", "sig_by_old"}),
    "sensor.gap": frozenset({"from_seq", "to_seq", "reason"}),
    "sensor.health": frozenset({"cpu_pct_x100", "rss_bytes", "buffer_bytes", "send_lag_ms"}),
}

#: Roots a field path may start with.
FIELD_ROOTS: tuple[str, ...] = ("kind", "agent", "data", "process", "parent", "context")

#: Value modifiers, Sigma-inspired.
MODIFIERS: frozenset[str] = frozenset(
    {
        "contains",
        "startswith",
        "endswith",
        "re",
        "all",
        "cased",
        "cidr",
        "gt",
        "gte",
        "lt",
        "lte",
        "exists",
        "fieldref",
    }
)

_STRING_OPS = {"contains", "startswith", "endswith", "re"}
_NUMERIC_OPS = {"gt", "gte", "lt", "lte"}
_EXCLUSIVE_OPS = _STRING_OPS | _NUMERIC_OPS | {"cidr", "exists"}

#: Longest string compared by the evaluator; SPEC.md truncates data strings at 64 KiB.
MAX_STRING = 64 * 1024

#: Regex features outside the portable subset (RE2 / Rust regex): lookaround,
#: backreferences, atomic groups and possessive quantifiers.
_NON_PORTABLE_RE = re.compile(r"\(\?(=|!|<=|<!|P=|>)|\\[1-9]|[*+?}]\+")

_TIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{9})Z$",
)
_TIMESPAN_RE = re.compile(r"^([1-9][0-9]{0,5})(s|m|h|d)$")
_TIMESPAN_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class RuleError(ValueError):
    """A rule is malformed (bad field, modifier or condition)."""


# --- Field keys ----------------------------------------------------------------


@dataclass(frozen=True)
class FieldKey:
    """A detection key such as ``data.path|endswith|cased``."""

    path: str
    modifiers: tuple[str, ...]

    @classmethod
    def parse(cls, key: str) -> FieldKey:
        parts = key.split("|")
        path, modifiers = parts[0], tuple(parts[1:])
        root = path.split(".", 1)[0]
        if root not in FIELD_ROOTS or not re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)*", path):
            raise RuleError(f"invalid field path: {path!r}")
        if root in ("agent", "data", "process", "parent", "context") and "." not in path:
            raise RuleError(f"field path {path!r} must name a member of {root!r}")
        unknown = [m for m in modifiers if m not in MODIFIERS]
        if unknown:
            raise RuleError(f"unknown modifier(s) {unknown} in {key!r}")
        if len(set(modifiers)) != len(modifiers):
            raise RuleError(f"repeated modifier in {key!r}")
        exclusive = [m for m in modifiers if m in _EXCLUSIVE_OPS]
        if len(exclusive) > 1:
            raise RuleError(f"modifiers {exclusive} cannot be combined in {key!r}")
        if "exists" in modifiers and len(modifiers) > 1:
            raise RuleError(f"'exists' cannot be combined with other modifiers in {key!r}")
        if "cased" in modifiers and exclusive and exclusive[0] not in _STRING_OPS:
            raise RuleError(f"'cased' only applies to string comparisons in {key!r}")
        return cls(path, modifiers)

    @property
    def op(self) -> str:
        for m in self.modifiers:
            if m in _EXCLUSIVE_OPS:
                return m
        return "equals"


def resolve(record: dict[str, Any], path: str) -> Any:
    """Return the value at a dotted path, or None when any part is missing."""
    current: Any = record
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _compare(op: str, actual: Any, expected: Any, cased: bool) -> bool:
    if op == "equals":
        if expected is None:
            return actual is None
        if isinstance(expected, str):
            if not isinstance(actual, str):
                return False
            return actual == expected if cased else actual.casefold() == expected.casefold()
        if isinstance(expected, bool) or isinstance(actual, bool):
            return isinstance(actual, bool) and isinstance(expected, bool) and actual == expected
        return _is_int(actual) and _is_int(expected) and actual == expected
    if op in _STRING_OPS:
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        text = actual[:MAX_STRING]
        if op == "re":
            return re.search(expected, text, 0 if cased else re.IGNORECASE) is not None
        if not cased:
            text, expected = text.casefold(), expected.casefold()
        if op == "contains":
            return expected in text
        if op == "startswith":
            return text.startswith(expected)
        return text.endswith(expected)
    if op in _NUMERIC_OPS:
        if not (_is_int(actual) and _is_int(expected)):
            return False
        return {
            "gt": actual > expected,
            "gte": actual >= expected,
            "lt": actual < expected,
            "lte": actual <= expected,
        }[op]
    if op == "cidr":
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        try:
            return ipaddress.ip_address(actual) in ipaddress.ip_network(expected, strict=False)
        except ValueError:
            return False
    raise RuleError(f"unsupported operator {op!r}")


def match_field(record: dict[str, Any], key: str, expected: Any) -> bool:
    """Evaluate one ``key: value(s)`` pair of a selection against a record."""
    field = FieldKey.parse(key)
    actual = resolve(record, field.path)
    if field.op == "exists":
        if not isinstance(expected, bool):
            raise RuleError(f"{key!r} expects true or false")
        return (actual is not None) == expected

    values = _as_list(expected)
    if "fieldref" in field.modifiers:
        referenced: list[Any] = []
        for ref in values:
            if not isinstance(ref, str):
                raise RuleError(f"{key!r}: fieldref values must be field paths")
            FieldKey.parse(ref)
            target = resolve(record, ref)
            if target is not None:
                referenced.extend(_as_list(target))
        if not referenced:
            # Nothing to compare with: a reference to missing context never matches.
            return False
        values = referenced

    actuals = _as_list(actual)
    cased = "cased" in field.modifiers

    def one(value: Any) -> bool:
        if value is None and field.op == "equals":
            return actual is None
        if actual is None:
            return False
        return any(_compare(field.op, a, value, cased) for a in actuals)

    if "all" in field.modifiers:
        return all(one(v) for v in values)
    return any(one(v) for v in values)


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


def enrich(record: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of ``record`` with derived process fields.

    - For ``process.exec``, ``process`` describes the new process: ``name``
      (basename of ``data.path``), ``path``, ``argv`` and ``command_line``.
    - Whenever ``process.argv`` is known, ``process.command_line`` is the argv
      joined with single spaces, and ``process.name`` defaults to the basename
      of ``process.path``.
    """
    out = dict(record)
    process = dict(out.get("process") or {})
    data = out.get("data") if isinstance(out.get("data"), dict) else {}
    if out.get("kind") == "process.exec":
        if isinstance(data.get("path"), str):
            process.setdefault("path", data["path"])
        if isinstance(data.get("argv"), list):
            process.setdefault("argv", data["argv"])
    if isinstance(process.get("path"), str):
        process.setdefault("name", _basename(process["path"]))
    argv = process.get("argv")
    if isinstance(argv, list) and all(isinstance(a, str) for a in argv):
        process.setdefault("command_line", " ".join(argv))
    if process:
        out["process"] = process
    return out


def match_selection(record: dict[str, Any], selection: Any) -> bool:
    """A mapping is an AND of its keys; a list of mappings is an OR."""
    if isinstance(selection, dict):
        return all(match_field(record, k, v) for k, v in selection.items())
    if isinstance(selection, list):
        return any(match_selection(record, item) for item in selection)
    raise RuleError("a selection must be a mapping or a list of mappings")


# --- Conditions ----------------------------------------------------------------

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    condition = condition.strip()
    while pos < len(condition):
        m = _TOKEN_RE.match(condition, pos)
        if not m:
            raise RuleError(f"unexpected character in condition at {pos}: {condition!r}")
        tokens.append(m.group(1))
        pos = m.end()
        while pos < len(condition) and condition[pos].isspace():
            pos += 1
    return tokens


class Condition:
    """Parsed condition: ``and``, ``or``, ``not``, parentheses, ``1 of x*``,
    ``all of x*``, ``1 of them`` and ``all of them``."""

    def __init__(self, text: str, selections: set[str]) -> None:
        self.text = text
        self.selections = selections
        self.referenced: set[str] = set()
        self._tokens = _tokenize(text)
        if not self._tokens:
            raise RuleError("empty condition")
        self._pos = 0
        self._tree = self._parse_or()
        if self._pos != len(self._tokens):
            raise RuleError(f"unexpected token {self._tokens[self._pos]!r} in condition")

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _take(self, expected: str | None = None) -> str:
        token = self._peek()
        if token is None or (expected is not None and token != expected):
            raise RuleError(f"expected {expected or 'a token'} in condition {self.text!r}")
        self._pos += 1
        return token

    def _parse_or(self) -> tuple:
        node = self._parse_and()
        while self._peek() == "or":
            self._take()
            node = ("or", node, self._parse_and())
        return node

    def _parse_and(self) -> tuple:
        node = self._parse_not()
        while self._peek() == "and":
            self._take()
            node = ("and", node, self._parse_not())
        return node

    def _parse_not(self) -> tuple:
        if self._peek() == "not":
            self._take()
            return ("not", self._parse_not())
        return self._parse_atom()

    def _expand(self, pattern: str) -> list[str]:
        if pattern == "them":
            names = sorted(self.selections)
        elif pattern.endswith("*") and "*" not in pattern[:-1]:
            names = sorted(s for s in self.selections if s.startswith(pattern[:-1]))
        elif "*" in pattern:
            raise RuleError(f"only a trailing '*' is allowed: {pattern!r}")
        else:
            names = [pattern] if pattern in self.selections else []
        if not names:
            raise RuleError(f"{pattern!r} matches no selection")
        self.referenced.update(names)
        return names

    def _parse_atom(self) -> tuple:
        token = self._take()
        if token == "(":
            node = self._parse_or()
            self._take(")")
            return node
        if token in ("1", "all") and self._peek() == "of":
            self._take("of")
            names = self._expand(self._take())
            return ("any" if token == "1" else "all", names)
        if token in ("and", "or", "not", "of", ")") or "*" in token:
            raise RuleError(f"unexpected {token!r} in condition {self.text!r}")
        if token not in self.selections:
            raise RuleError(f"condition uses undefined selection {token!r}")
        self.referenced.add(token)
        return ("sel", token)

    def evaluate(self, results: dict[str, bool]) -> bool:
        def ev(node: tuple) -> bool:
            kind = node[0]
            if kind == "sel":
                return results[node[1]]
            if kind == "not":
                return not ev(node[1])
            if kind == "and":
                return ev(node[1]) and ev(node[2])
            if kind == "or":
                return ev(node[1]) or ev(node[2])
            if kind == "any":
                return any(results[n] for n in node[1])
            return all(results[n] for n in node[1])

        return ev(self._tree)


# --- Rules -----------------------------------------------------------------------


def parse_time_ns(value: Any) -> int:
    """Parse a SPEC.md timestamp (RFC 3339 UTC, 9 fractional digits) to ns."""
    import calendar

    if not isinstance(value, str):
        raise RuleError("event time must be a string")
    m = _TIME_RE.match(value)
    if not m:
        raise RuleError(f"invalid event time {value!r}")
    y, mo, d, h, mi, s, frac = (int(x) for x in m.groups())
    seconds = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    return seconds * 1_000_000_000 + frac


def parse_timespan(value: str) -> int:
    m = _TIMESPAN_RE.match(value)
    if not m:
        raise RuleError(f"invalid timespan {value!r}")
    return int(m.group(1)) * _TIMESPAN_UNITS[m.group(2)] * 1_000_000_000


class Rule:
    """A validated rule, ready to evaluate records."""

    def __init__(self, doc: dict[str, Any]) -> None:
        self.doc = doc
        self.id: str = doc["id"]
        self.kinds: frozenset[str] = frozenset(doc["logsource"]["kinds"])
        detection = dict(doc["detection"])
        condition = detection.pop("condition")
        self.selections: dict[str, Any] = detection
        for name, selection in self.selections.items():
            self._check_selection(name, selection)
        self.condition = Condition(condition, set(self.selections))
        unused = set(self.selections) - self.condition.referenced
        if unused:
            raise RuleError(f"selections never used by the condition: {sorted(unused)}")
        self.correlation: dict[str, Any] | None = doc.get("correlation")
        if self.correlation:
            self.timespan_ns = parse_timespan(self.correlation["timespan"])
            for path in self.correlation.get("group_by", []):
                FieldKey.parse(path)
            for path in _as_list(self.correlation.get("field", [])):
                FieldKey.parse(path)

    @staticmethod
    def _check_selection(name: str, selection: Any) -> None:
        items = selection if isinstance(selection, list) else [selection]
        if not items:
            raise RuleError(f"selection {name!r} is empty")
        for item in items:
            if not isinstance(item, dict) or not item:
                raise RuleError(f"selection {name!r} must be a non-empty mapping")
            for key, value in item.items():
                field = FieldKey.parse(key)
                values = _as_list(value)
                if field.op == "exists" and not isinstance(value, bool):
                    raise RuleError(f"{name}.{key}: 'exists' expects true or false")
                for v in values:
                    if field.op == "re" and isinstance(v, str):
                        if _NON_PORTABLE_RE.search(v):
                            raise RuleError(
                                f"{name}.{key}: regex {v!r} uses lookaround, backreferences "
                                "or possessive quantifiers, which the production engine "
                                "does not support"
                            )
                        try:
                            re.compile(v)
                        except re.error as exc:
                            raise RuleError(f"{name}.{key}: invalid regex {v!r}: {exc}") from exc
                    if field.op == "cidr" and "fieldref" not in field.modifiers:
                        try:
                            ipaddress.ip_network(v, strict=False)
                        except (TypeError, ValueError) as exc:
                            raise RuleError(f"{name}.{key}: invalid network {v!r}") from exc
                    if field.op in _NUMERIC_OPS and not _is_int(v):
                        raise RuleError(f"{name}.{key}: numeric comparison needs integers")
                    if "fieldref" in field.modifiers:
                        if not isinstance(v, str):
                            raise RuleError(f"{name}.{key}: fieldref needs a field path")
                        FieldKey.parse(v)

    def matches_event(self, record: dict[str, Any]) -> bool:
        """True when a single record satisfies the kind filter and the condition."""
        if record.get("kind") not in self.kinds:
            return False
        results = {name: match_selection(record, sel) for name, sel in self.selections.items()}
        return self.condition.evaluate(results)

    def matches(self, records: list[dict[str, Any]]) -> bool:
        """Evaluate a sequence of records (one record for non-correlation rules)."""
        hits = [r for r in (enrich(rec) for rec in records) if self.matches_event(r)]
        if not self.correlation:
            return bool(hits)
        return self._correlate(hits)

    def _correlate(self, hits: list[dict[str, Any]]) -> bool:
        corr = self.correlation or {}
        groups: dict[tuple, list[tuple[int, dict[str, Any]]]] = defaultdict(list)
        for record in hits:
            key = tuple(resolve(record, p) for p in corr.get("group_by", []))
            if any(k is None or isinstance(k, (dict, list)) for k in key):
                continue
            groups[key].append((parse_time_ns(record.get("time")), record))
        threshold = corr["condition"]
        op, limit = next(iter(threshold.items()))
        fields = _as_list(corr.get("field", []))
        for events in groups.values():
            events.sort(key=lambda item: item[0])
            start = 0
            for end in range(len(events)):
                while events[end][0] - events[start][0] > self.timespan_ns:
                    start += 1
                window = [r for _, r in events[start : end + 1]]
                value = self._aggregate(corr["type"], window, fields)
                if (op == "gte" and value >= limit) or (op == "gt" and value > limit):
                    return True
        return False

    @staticmethod
    def _aggregate(kind: str, window: list[dict[str, Any]], fields: list[str]) -> int:
        if kind == "event_count":
            return len(window)
        if kind == "value_count":
            seen = set()
            for record in window:
                value = resolve(record, fields[0])
                if value is not None and not isinstance(value, (dict, list)):
                    seen.add(value)
            return len(seen)
        if kind == "value_sum":
            total = 0
            for record in window:
                for path in fields:
                    value = resolve(record, path)
                    if _is_int(value):
                        total += value
            return total
        raise RuleError(f"unknown correlation type {kind!r}")
