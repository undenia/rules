# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the reference evaluator and the validator.

Run with: python -m unittest discover -s tools -v
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

sys.path.insert(0, str(Path(__file__).resolve().parent))

from undenia_rules import (
    Condition,
    FieldKey,
    Rule,
    RuleError,
    enrich,
    match_field,
    parse_time_ns,
)

ROOT = Path(__file__).resolve().parent.parent


def rule(detection: dict, kinds: list[str] | None = None, correlation: dict | None = None) -> Rule:
    doc = {
        "id": "00000000-0000-4000-8000-000000000000",
        "logsource": {"product": "undenia", "kinds": kinds or ["file.open"]},
        "detection": detection,
    }
    if correlation:
        doc["correlation"] = correlation
    return Rule(doc)


def file_open(path: str, **extra) -> dict:
    record = {
        "kind": "file.open",
        "agent": {"id": "a", "name": "n"},
        "data": {"pid": 1, "path": path},
    }
    record.update(extra)
    return record


class FieldKeyTests(unittest.TestCase):
    def test_parses_path_and_modifiers(self):
        key = FieldKey.parse("data.path|endswith|cased")
        self.assertEqual(key.path, "data.path")
        self.assertEqual(key.op, "endswith")

    def test_rejects_unknown_root_and_modifier(self):
        for bad in (
            "event.path",
            "data",
            "data.path|wildcard",
            "data.path|contains|contains",
        ):
            with self.subTest(bad=bad), self.assertRaises(RuleError):
                FieldKey.parse(bad)

    def test_rejects_conflicting_operators(self):
        for bad in (
            "data.path|contains|startswith",
            "data.pid|gt|lt",
            "data.x|exists|all",
        ):
            with self.subTest(bad=bad), self.assertRaises(RuleError):
                FieldKey.parse(bad)


class MatchFieldTests(unittest.TestCase):
    record: ClassVar[dict] = {
        "kind": "process.exec",
        "agent": {"id": "a", "name": "Agent"},
        "data": {
            "pid": 7,
            "path": "/usr/bin/Curl",
            "argv": ["curl", "-T", "x"],
            "uid": 0,
        },
        "context": {"workspace": ["/w/"], "hosts": "example.com"},
    }

    def test_equality_is_case_insensitive_unless_cased(self):
        self.assertTrue(match_field(self.record, "data.path", "/usr/bin/curl"))
        self.assertFalse(match_field(self.record, "data.path|cased", "/usr/bin/curl"))

    def test_string_operators(self):
        self.assertTrue(match_field(self.record, "data.path|endswith", "/curl"))
        self.assertTrue(match_field(self.record, "data.path|startswith", "/USR"))
        self.assertTrue(match_field(self.record, "data.path|contains", "bin"))
        self.assertTrue(match_field(self.record, "data.path|re", r"bin/c.rl$"))
        self.assertFalse(match_field(self.record, "data.path|re|cased", r"bin/curl$"))

    def test_lists_are_or_unless_all(self):
        self.assertTrue(match_field(self.record, "data.argv", ["-X", "-T"]))
        self.assertFalse(match_field(self.record, "data.argv|all", ["-X", "-T"]))
        self.assertTrue(match_field(self.record, "data.argv|all", ["curl", "-T"]))

    def test_numbers_and_types(self):
        self.assertTrue(match_field(self.record, "data.uid", 0))
        self.assertFalse(match_field(self.record, "data.uid", "0"))
        self.assertFalse(match_field(self.record, "data.uid", False))
        self.assertTrue(match_field(self.record, "data.pid|gte", 7))
        self.assertFalse(match_field(self.record, "data.pid|gt", 7))
        self.assertFalse(match_field(self.record, "data.path|gt", 1))

    def test_missing_fields(self):
        self.assertFalse(match_field(self.record, "data.dst_host", "x"))
        self.assertTrue(match_field(self.record, "data.dst_host", None))
        self.assertTrue(match_field(self.record, "data.dst_host|exists", False))
        self.assertTrue(match_field(self.record, "data.path|exists", True))

    def test_cidr(self):
        rec = {"data": {"dst_ip": "10.1.2.3"}, "kind": "net.connect"}
        self.assertTrue(match_field(rec, "data.dst_ip|cidr", ["192.168.0.0/16", "10.0.0.0/8"]))
        self.assertFalse(match_field(rec, "data.dst_ip|cidr", "172.16.0.0/12"))
        self.assertFalse(
            match_field({"data": {"dst_ip": "nope"}}, "data.dst_ip|cidr", "10.0.0.0/8")
        )

    def test_fieldref(self):
        rec = dict(self.record, data={"path": "/w/src/a.rs"})
        self.assertTrue(match_field(rec, "data.path|startswith|fieldref", "context.workspace"))
        self.assertFalse(match_field(rec, "data.path|startswith|fieldref", "context.missing"))
        self.assertFalse(match_field(rec, "data.path|fieldref", "context.hosts"))


class ConditionTests(unittest.TestCase):
    sels: ClassVar[set[str]] = {"sel_a", "sel_b", "filter"}

    def test_precedence_and_parentheses(self):
        cond = Condition("sel_a or sel_b and not filter", self.sels)
        self.assertTrue(cond.evaluate({"sel_a": True, "sel_b": False, "filter": True}))
        cond = Condition("(sel_a or sel_b) and not filter", self.sels)
        self.assertFalse(cond.evaluate({"sel_a": True, "sel_b": False, "filter": True}))

    def test_of_patterns(self):
        cond = Condition("1 of sel_* and not filter", self.sels)
        self.assertTrue(cond.evaluate({"sel_a": False, "sel_b": True, "filter": False}))
        cond = Condition("all of sel_*", self.sels)
        self.assertFalse(cond.evaluate({"sel_a": False, "sel_b": True, "filter": False}))
        cond = Condition("all of them", self.sels)
        self.assertTrue(cond.evaluate(dict.fromkeys(self.sels, True)))

    def test_errors(self):
        for bad in (
            "",
            "sel_a and",
            "sel_a or or sel_b",
            "unknown",
            "(sel_a",
            "1 of x*",
            "sel_a; rm",
        ):
            with self.subTest(bad=bad), self.assertRaises(RuleError):
                Condition(bad, self.sels)


class RuleTests(unittest.TestCase):
    def test_kind_filter_and_unused_selection(self):
        r = rule({"sel": {"data.path|endswith": "/.env"}, "condition": "sel"})
        self.assertTrue(r.matches([file_open("/a/.env")]))
        self.assertFalse(r.matches([dict(file_open("/a/.env"), kind="file.write")]))
        with self.assertRaises(RuleError):
            rule(
                {
                    "sel": {"kind": "file.open"},
                    "other": {"kind": "x"},
                    "condition": "sel",
                }
            )

    def test_rejects_non_portable_and_invalid_regex(self):
        for pattern in ("(?!x)a", r"(a)\1", "a++", "(unclosed"):
            with self.subTest(pattern=pattern), self.assertRaises(RuleError):
                rule({"sel": {"data.path|re": pattern}, "condition": "sel"})

    def test_list_of_maps_is_or(self):
        r = rule({"sel": [{"data.path": "/a"}, {"data.path": "/b"}], "condition": "sel"})
        self.assertTrue(r.matches([file_open("/b")]))
        self.assertFalse(r.matches([file_open("/c")]))

    def test_enrich_process_exec(self):
        rec = enrich(
            {
                "kind": "process.exec",
                "data": {"path": r"C:\x\Tool.EXE", "argv": ["tool", "-a"]},
            }
        )
        self.assertEqual(rec["process"]["name"], "Tool.EXE")
        self.assertEqual(rec["process"]["command_line"], "tool -a")

    def test_correlation_window(self):
        r = rule(
            {"sel": {"kind": "file.open"}, "condition": "sel"},
            correlation={
                "type": "event_count",
                "group_by": ["agent.id"],
                "timespan": "1m",
                "condition": {"gte": 3},
            },
        )

        def at(sec, agent="a"):
            return dict(
                file_open("/x"),
                agent={"id": agent, "name": ""},
                time=f"2026-12-08T10:00:{sec:02d}.000000000Z",
            )

        self.assertTrue(r.matches([at(0), at(30), at(59)]))
        self.assertFalse(r.matches([at(0), at(30), at(59, agent="b")]))

    def test_value_sum_and_count(self):
        def resp(minute, tin, body="A"):
            return {
                "kind": "llm.response",
                "agent": {"id": "a", "name": ""},
                "time": f"2026-12-08T10:{minute:02d}:00.000000000Z",
                "data": {"tokens_in": tin, "tokens_out": 1, "body_sha256": body},
            }

        s = rule(
            {"sel": {"kind": "llm.response"}, "condition": "sel"},
            kinds=["llm.response"],
            correlation={
                "type": "value_sum",
                "field": ["data.tokens_in", "data.tokens_out"],
                "group_by": ["agent.id"],
                "timespan": "5m",
                "condition": {"gt": 100},
            },
        )
        self.assertTrue(s.matches([resp(0, 50), resp(4, 50)]))
        self.assertFalse(s.matches([resp(0, 50), resp(9, 50)]))
        c = rule(
            {"sel": {"kind": "llm.response"}, "condition": "sel"},
            kinds=["llm.response"],
            correlation={
                "type": "value_count",
                "field": "data.body_sha256",
                "group_by": ["agent.id"],
                "timespan": "5m",
                "condition": {"gte": 2},
            },
        )
        self.assertTrue(c.matches([resp(0, 1, "A"), resp(1, 1, "B")]))
        self.assertFalse(c.matches([resp(0, 1, "A"), resp(1, 1, "A")]))

    def test_time_parsing(self):
        self.assertEqual(parse_time_ns("1970-01-01T00:00:01.000000005Z"), 1_000_000_005)
        for bad in ("2026-12-08T10:00:00Z", "2026-12-08 10:00:00.000000000Z", 5):
            with self.subTest(bad=bad), self.assertRaises(RuleError):
                parse_time_ns(bad)


class ValidatorTests(unittest.TestCase):
    """The validator must fail when a rule or a test is wrong."""

    def run_validator(self, root: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(ROOT / "tools" / "validate.py"), "--root", str(root)],
            capture_output=True,
            text=True,
            check=False,
        )

    def copy_repo(self) -> Path:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name in ("agents", "linux", "windows", "macos", "tests", "schema"):
            shutil.copytree(ROOT / name, tmp / name)
        return tmp

    def test_repository_is_valid(self):
        result = self.run_validator(ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_flipped_expectation_is_reported(self):
        tmp = self.copy_repo()
        test = tmp / "tests" / "agent_reads_dotenv_file.yml"
        test.write_text(test.read_text().replace("expect: no_match", "expect: match", 1))
        result = self.run_validator(tmp)
        self.assertEqual(result.returncode, 1)
        self.assertIn("expected a match", result.stderr)

    def test_missing_test_file_is_reported(self):
        tmp = self.copy_repo()
        (tmp / "tests" / "agent_reads_dotenv_file.yml").unlink()
        result = self.run_validator(tmp)
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing test file", result.stderr)

    def test_unknown_kind_is_reported(self):
        tmp = self.copy_repo()
        path = tmp / "agents" / "agent_reads_dotenv_file.yml"
        path.write_text(path.read_text().replace("kinds: [file.open]", "kinds: [file.read]"))
        result = self.run_validator(tmp)
        self.assertEqual(result.returncode, 1)
        self.assertIn("file.read", result.stderr)

    def test_event_without_spec_members_is_reported(self):
        tmp = self.copy_repo()
        path = tmp / "tests" / "agent_reads_dotenv_file.yml"
        path.write_text(
            path.read_text().replace(
                "{pid: 60, path: /home/dev/app/.env}", "{path: /home/dev/app/.env}"
            )
        )
        result = self.run_validator(tmp)
        self.assertEqual(result.returncode, 1)
        self.assertIn("lacks data members", result.stderr)

    def test_duplicate_id_is_reported(self):
        tmp = self.copy_repo()
        src = tmp / "agents" / "agent_reads_dotenv_file.yml"
        shutil.copy(src, tmp / "agents" / "agent_reads_dotenv_copy.yml")
        shutil.copy(
            tmp / "tests" / "agent_reads_dotenv_file.yml",
            tmp / "tests" / "agent_reads_dotenv_copy.yml",
        )
        result = self.run_validator(tmp)
        self.assertEqual(result.returncode, 1)
        self.assertIn("duplicate id", result.stderr)


if __name__ == "__main__":
    unittest.main()
