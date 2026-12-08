#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Validate every detection rule and run its tests.

Checks, for each rule file:
  1. it parses as YAML (safe loader, size-limited) and matches schema/rule.schema.json;
  2. it follows the repository conventions (unique id, file name, directory);
  3. its detection is well formed (fields, modifiers, condition) for the
     reference evaluator in undenia_rules.py;
  4. it has a test file under tests/ with at least one case that must match and
     one that must not, every test event carries the minimum data members of
     its kind (SPEC.md section 6), and every case gives the expected result.

Exit status is 0 when everything passes, 1 otherwise.

Usage: python tools/validate.py [--root PATH] [-v]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))

from undenia_rules import (
    SPEC_DATA_MEMBERS,
    SPEC_KINDS,
    Rule,
    RuleError,
)

RULE_DIRS = {
    "agents": "agent_",
    "linux": "linux_",
    "windows": "windows_",
    "macos": "macos_",
}
MAX_FILE_BYTES = 256 * 1024
LEVELS = ("informational", "low", "medium", "high", "critical")


class _Loader(yaml.SafeLoader):
    """Safe loader that keeps dates as strings (``date: 2026-12-08``)."""


_Loader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


class Report:
    def __init__(self, verbose: bool) -> None:
        self.errors: list[str] = []
        self.verbose = verbose

    def error(self, where: Path | str, message: str) -> None:
        self.errors.append(f"{where}: {message}")

    def info(self, message: str) -> None:
        if self.verbose:
            print(message)


def load_yaml(path: Path, report: Report) -> Any:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        report.error(path, f"file is larger than {MAX_FILE_BYTES} bytes")
        return None
    try:
        with path.open(encoding="utf-8") as handle:
            return yaml.load(handle, Loader=_Loader)  # noqa: S506 - SafeLoader subclass
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        report.error(path, f"invalid YAML: {exc}")
        return None


def schema_errors(validator: Draft202012Validator, doc: Any) -> list[str]:
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}" for e in errors]


def check_test_record(record: dict[str, Any]) -> list[str]:
    """Test events must look like real events: minimum data members per kind."""
    problems = []
    kind = record["kind"]
    required = SPEC_DATA_MEMBERS.get(kind, frozenset())
    missing = sorted(required - set(record["data"]))
    if missing:
        problems.append(f"{kind} event lacks data members required by SPEC.md: {missing}")
    for name, value in record["data"].items():
        if isinstance(value, float):
            problems.append(f"data.{name} is a float; SPEC.md requires integers or strings")
    return problems


def run_tests(
    rule: Rule,
    rule_path: Path,
    test_file: Path,
    root: Path,
    test_validator,
    report: Report,
) -> None:
    test_path = test_file.relative_to(root)
    doc = load_yaml(test_file, report)
    if doc is None:
        return
    errors = schema_errors(test_validator, doc)
    if errors:
        for err in errors:
            report.error(test_path, err)
        return
    if doc["rule"] != rule.id:
        report.error(test_path, f"rule id {doc['rule']} does not match {rule_path} ({rule.id})")
        return
    expectations = {case["expect"] for case in doc["cases"]}
    if expectations != {"match", "no_match"}:
        report.error(test_path, "needs at least one 'match' and one 'no_match' case")
    for index, case in enumerate(doc["cases"]):
        label = f"case {index} ({case['name']})"
        records = case.get("events") or [case["event"]]
        if rule.correlation is None and "events" in case:
            report.error(test_path, f"{label}: single-event rule cases use 'event'")
            continue
        if rule.correlation is not None and "event" in case:
            report.error(test_path, f"{label}: correlation rule cases use 'events'")
            continue
        bad = False
        for record in records:
            for problem in check_test_record(record):
                report.error(test_path, f"{label}: {problem}")
                bad = True
            if rule.correlation is not None and "time" not in record:
                report.error(test_path, f"{label}: correlation events need a 'time'")
                bad = True
        if bad:
            continue
        context = case.get("context")
        prepared = [dict(r, context=context) if context is not None else r for r in records]
        try:
            matched = rule.matches(prepared)
        except RuleError as exc:
            report.error(test_path, f"{label}: {exc}")
            continue
        expected = case["expect"] == "match"
        if matched != expected:
            report.error(
                test_path,
                f"{label}: expected {'a match' if expected else 'no match'}, got the opposite",
            )
        else:
            report.info(f"  ok  {test_path.name}: {case['name']}")


def validate(root: Path, verbose: bool) -> int:
    report = Report(verbose)
    rule_schema = json.loads((root / "schema/rule.schema.json").read_text(encoding="utf-8"))
    test_schema = json.loads((root / "schema/test.schema.json").read_text(encoding="utf-8"))
    rule_validator = Draft202012Validator(rule_schema)
    test_validator = Draft202012Validator(test_schema)

    schema_kinds = set(
        rule_schema["properties"]["logsource"]["properties"]["kinds"]["items"]["enum"]
    )
    if schema_kinds != SPEC_KINDS:
        report.error("schema/rule.schema.json", "kinds enum differs from SPEC.md section 6")

    seen_ids: dict[str, Path] = {}
    seen_titles: dict[str, Path] = {}
    rule_files = sorted(p for d in RULE_DIRS for p in (root / d).glob("*.y*ml"))
    test_files = {p.stem: p for p in (root / "tests").glob("*.y*ml")}
    used_tests: set[str] = set()
    counts = dict.fromkeys(LEVELS, 0)

    for path in rule_files:
        rel = path.relative_to(root)
        if path.suffix != ".yml":
            report.error(rel, "rule files use the .yml extension")
        prefix = RULE_DIRS[path.parent.name]
        if not path.stem.startswith(prefix) or path.stem != path.stem.lower():
            report.error(rel, f"file name must be lowercase and start with {prefix!r}")
        doc = load_yaml(path, report)
        if doc is None:
            continue
        errors = schema_errors(rule_validator, doc)
        if errors:
            for err in errors:
                report.error(rel, err)
            continue
        if doc["id"] in seen_ids:
            report.error(rel, f"duplicate id, already used by {seen_ids[doc['id']]}")
        seen_ids[doc["id"]] = rel
        if doc["title"].casefold() in seen_titles:
            report.error(
                rel,
                f"duplicate title, already used by {seen_titles[doc['title'].casefold()]}",
            )
        seen_titles[doc["title"].casefold()] = rel
        if "modified" in doc and doc["modified"] < doc["date"]:
            report.error(rel, "'modified' is earlier than 'date'")
        platforms = doc["logsource"].get("platforms", [])
        if path.parent.name != "agents" and platforms != [path.parent.name]:
            report.error(
                rel,
                f"rules in {path.parent.name}/ must set platforms: [{path.parent.name}]",
            )
        try:
            rule = Rule(doc)
        except RuleError as exc:
            report.error(rel, str(exc))
            continue
        counts[doc["level"]] += 1
        test_path = test_files.get(path.stem)
        if test_path is None:
            report.error(rel, f"missing test file tests/{path.stem}.yml")
            continue
        used_tests.add(path.stem)
        report.info(f"{rel}")
        run_tests(rule, rel, test_path, root, test_validator, report)

    for stem, path in sorted(test_files.items()):
        if stem not in used_tests and not any(p.stem == stem for p in rule_files):
            report.error(path.relative_to(root), "test file without a matching rule")

    if report.errors:
        for err in report.errors:
            print(f"error: {err}", file=sys.stderr)
        print(
            f"\n{len(report.errors)} error(s) in {len(rule_files)} rule(s).",
            file=sys.stderr,
        )
        return 1
    summary = ", ".join(f"{n} {lvl}" for lvl, n in counts.items() if n)
    print(f"{len(rule_files)} rule(s) valid, all tests pass ({summary}).")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate Undenia detection rules.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    sys.exit(validate(args.root.resolve(), args.verbose))


if __name__ == "__main__":
    main()
