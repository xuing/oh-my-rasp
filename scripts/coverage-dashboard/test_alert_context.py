"""Descriptions of logged operations are independent of any protection decision."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import alert_context


def git(command, **fields):
    details = dict(command=command, process_operation="ProcessImpl.start", argument_count=str(len(command.split())))
    return dict(algorithm="java17_command_execution_exploit_primitive", hook="ProcessBuilder.start",
                action="log", details={**details, **fields})


class ContextTest(unittest.TestCase):
    def test_commands_are_recognized_by_operation_not_application_or_prefix(self):
        for command, expected in [("/usr/bin/git --version", "git-version"),
                                  ("git branch --show-current", "git-branch"),
                                  ("git config --system --show-origin --list -z", "git-config"),
                                  ("git -C /repo/path rev-parse --git-common-dir", "git-directory"),
                                  ("git --version extra", None), ("other/git --version", None),
                                  ("git -C /repo/path rev-parse HEAD", None)]:
            self.assertEqual(expected, alert_context.operation(git(command)))
        event = git("git --version")
        self.assertIsNone(alert_context.operation(git("git --version", argument_count="1")))
        for changes in (dict(hook="other"), dict(action="block"), dict(algorithm="other"), dict(details=None)):
            self.assertIsNone(alert_context.operation({**event, **changes}))

    def test_lookups_require_matching_endpoint_and_basis(self):
        record = dict(algorithm="java11_jndi_remote_lookup", action="log", hook="InitialContext.lookup")
        def observed(name, basis="jmx_connector_lookup"):
            return alert_context.operation(dict(record, details=dict(lookup=name, decision_basis=basis)))
        for host in ("127.0.0.1", "localhost", "[::1]"):
            self.assertEqual("local-jmx", observed("rmi://" + host + ":1243/jmxrmi"))
        self.assertIsNone(observed("rmi://localhost.invalid:1243/jmxrmi"))
        self.assertIsNone(observed("rmi://localhost:1243/jmxrmi", basis="other"))

    def test_compile_write_and_parse_keep_their_distinct_meanings(self):
        examples = [
            ("java8_java_compile_runtime_execution", "JavaCompiler.getTask", dict(source="javac Example"), "compiler"),
            ("java8_file_script_write", "FileOutputStream.open",
             dict(path="Example.class", decision_basis="deployment_artifact"), "class-file"),
            ("java8_file_script_write", "FileOutputStream.open",
             dict(path="example.war", decision_basis="deployment_artifact"), "war-file"),
            ("file_script_write", "FileOutputStream.open",
             dict(path="Example.JAR", decision_basis="deployment_artifact"), "jar-file"),
            ("java11_xxe_external_entity_protocol", "XMLEntityManager.setupCurrentEntity",
             dict(decision_basis="local_entity"), "local-entity"),
        ]
        for rule, hook, details, expected in examples:
            row = dict(algorithm=rule, hook=hook, details=details, action="log")
            self.assertEqual(expected, alert_context.operation(row))
            for change in (dict(details={}), dict(hook="unknown"), dict(action="monitor")):
                self.assertIsNone(alert_context.operation({**row, **change}))

    def test_deployment_observations_require_both_a_known_extension_and_recorded_basis(self):
        row = dict(algorithm="java8_file_script_write", action="log", hook="FileOutputStream.open")
        for name, basis in (("test.war.part", "deployment_artifact"), ("test.jar", "source_webroot"),
                            ("test.zip", "deployment_artifact"), ("war", "deployment_artifact")):
            self.assertIsNone(alert_context.operation(dict(row, details=dict(path=name, decision_basis=basis))))

    def test_only_bound_events_are_counted_and_no_details_are_retained(self):
        record = git("git -C /PRIVATE/path rev-parse --git-common-dir")
        row = dict(event_line=2, rule=record["algorithm"], action="log", status="ambiguous")
        raw = b"\n" + json.dumps(record).encode() + b"\n"
        digest = hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_bytes(raw)
            def result(token=digest):
                return alert_context.summarize(path, token, [row], {record["algorithm"]: "process"})
            self.assertEqual([dict(rule="process", operation="git-directory", count=1, located=0, suites=0, tests=0)],
                             result())
            with self.assertRaises(ValueError):
                result("a" * 64)
            row["event_line"] = 3
            with self.assertRaises(ValueError):
                result()

    def test_a_recorded_condition_is_not_inferred_from_repeated_git_calls(self):
        records = [git("git --version", decision_basis=value) for value in
                   ("script_evaluation", "jmx_connector_lookup", "PRIVATE", None, ["script_evaluation"])]
        records.append(dict(records[0], algorithm="command_execution_exploit_primitive"))
        raw = b"".join(json.dumps(record).encode() + b"\n" for record in records)
        rows = [dict(event_line=i, rule=rec["algorithm"], action="log", status="ambiguous")
                for i, rec in enumerate(records, 1)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_bytes(raw)
            aliases = {rec["algorithm"]: "command_execution_exploit_primitive" for rec in records}
            group, = alert_context.summarize(path, hashlib.sha256(raw).hexdigest(), rows, aliases)
        self.assertEqual(len(records), group["count"])
        self.assertEqual({"script_evaluation": 1}, group["bases"])
        self.assertNotIn("PRIVATE", json.dumps(group))
