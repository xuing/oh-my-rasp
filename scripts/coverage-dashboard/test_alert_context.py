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


def present(rule, hook, **details):
    """An event as the agent writes it now: the rule group in `hook`, no Java version in the rule id."""
    return dict(kind="detection", algorithm=rule, hook=hook, action="log", details=details)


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

    def test_the_present_agent_records_the_same_operations(self):
        process = dict(command="git --version", process_operation="ProcessImpl.start", argument_count=2)
        for event, expected in (
            (present("script_runtime", "groovy", decision_basis="script_evaluation", **process), "git-version"),
            (present("java_compile_runtime", "java_compile", source="class A {}", compiler="javac"), "compiler"),
            (present("jndi_disable_all", "jndi", name="rmi://localhost:1243/jmxrmi", decision_basis="jmx_connector_lookup"), "local-jmx"),
            (present("fileUpload_multipart_html", "fileUpload", filename="PRIVATE"), "upload-name"),
            (present("writeFile_script", "writeFile", path="/PRIVATE/webapp/example.jsp", decision_basis="source_webroot"), "webapp-write"),
            (present("xxe_protocol", "xxe", name="a", systemId="PRIVATE", decision_basis="parser_url_open"), "entity-url"),
            (present("xxe_protocol", "xxe", name="a", systemId="PRIVATE", decision_basis="local_entity"), "local-entity"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(expected, alert_context.operation(event))
                for change in (dict(details={}), dict(action="block"), dict(algorithm="other"), dict(kind="observation")):
                    self.assertIsNone(alert_context.operation({**event, **change}))
        # The agent reports an FTP address without saying whether a connection was opened.
        self.assertIsNone(alert_context.operation(present("ssrf_protocol", "ssrf", url="ftp://example.test/a")))

    def test_the_reason_of_a_present_alert_is_counted_under_its_own_rule(self):
        event = present("script_runtime", "groovy", decision_basis="script_evaluation", command="git --version",
                        process_operation="ProcessImpl.start", argument_count=2)
        raw = json.dumps(event).encode()
        row = dict(event_line=1, rule="script_runtime", action="log", status="ambiguous")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_bytes(raw)
            group, = alert_context.summarize(path, hashlib.sha256(raw).hexdigest(), [row], {"script_runtime": "script_runtime"})
        self.assertEqual({"script_evaluation": 1}, group["bases"])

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

    def test_primary_artifact_is_a_logged_attempt_with_no_inferred_origin(self):
        member = "org/PRIVATE/html/Report.class"
        details = dict(path="/cache/" + member, decision_basis="deployment_artifact",
                       member=member, file_operation="JarFile.getInputStream")
        event = dict(kind="detection", action="log", algorithm="writeFile_script", hook="writeFile",
                     evidence_scope="background", confidence=90, details=details,
                     request=dict(method="", uri="", query="", parameters={}, headers={}))
        self.assertEqual(alert_context.operation(event), "class-file")
        for extension in ("class", "jar", "war"):
            for extra in ({}, dict(file_operation="Files.copy")):
                plain = dict(path="Example." + extension, decision_basis="deployment_artifact", **extra)
                self.assertEqual(alert_context.operation(dict(event, details=plain)), extension + "-file")

        raw = json.dumps(event).encode()
        row = dict(event_line=1, rule="writeFile_script", action="log", status="no-output-match")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.jsonl"
            path.write_bytes(raw)
            group, = alert_context.summarize(path, hashlib.sha256(raw).hexdigest(), [row],
                                             {"writeFile_script": "writeFile_script"})
        self.assertEqual(group, dict(rule="writeFile_script", operation="class-file", count=1,
                                     located=0, suites=0, tests=0, bases={"deployment_artifact": 1}))
        self.assertNotIn("PRIVATE", json.dumps(group))

        for change in (dict(kind="observation"), dict(action="observe"), dict(action="block"), dict(confidence=1),
                       dict(evidence_scope="request"), dict(evidence_scope=None), dict(hook="FileOutputStream.open"),
                       dict(request=dict(event["request"], method="GET")), dict(algorithm="java17_writeFile_script")):
            self.assertIsNone(alert_context.operation(dict(event, **change)))
        for change in (dict(member=member.lower()), dict(path=details["path"].lower()), dict(member=None),
                       dict(file_operation="Files.copy"), dict(file_operation="other"), dict(unknown=True),
                       dict(decision_basis="module_cache_class")):
            self.assertIsNone(alert_context.operation(dict(event, details=dict(details, **change))))

    def test_a_present_event_is_not_taken_for_a_background_write_of_an_older_agent(self):
        event = dict(kind="detection", action="log", algorithm="write_runnable", hook="writeFile", confidence=95,
                     details=dict(path="/srv/app/lib/Example.jar", decided="/srv/app/lib/Example.jar",
                                  decision_basis="known_attack"),
                     request=dict(method="", uri="", query="", parameters={}, headers={}))
        self.assertIsNone(alert_context.operation(event))

    def test_http_operation_is_known_without_claiming_a_request_or_test_owner(self):
        examples = [
            ("java8_request_default_credential", "HttpServlet.service",
             dict(input_field="PRIVATE", input_value="PRIVATE", operand="PRIVATE"), "servlet-auth"),
            ("fileUpload_multipart_html", "MultipartUpload.filename", dict(filename="PRIVATE"), "upload-name"),
            ("fileUpload_multipart_html", "MultipartUpload.filename", dict(operand="PRIVATE"), "upload-name"),
            ("java17_ssrf_protocol", "FTP.connect", dict(url="PRIVATE"), "ftp-connect"),
            ("java17_file_script_write", "FileOutputStream.open",
             dict(path="/PRIVATE/webapp/example.jsp", decision_basis="source_webroot"), "webapp-write"),
            ("java17_xxe_external_entity_protocol", "XMLEntityManager.setupCurrentEntity",
             dict(entity="PRIVATE", decision_basis="parser_url_open"), "entity-url"),
        ]
        events, rows, aliases = [], [], {}
        for i, (rule, hook, details, operation) in enumerate(examples, 1):
            event = dict(algorithm=rule, hook=hook, action="log", details=details)
            self.assertEqual(alert_context.operation(event), operation)
            for replacement in (dict(details={}), dict(algorithm="different"), dict(hook="other"), dict(action="block")):
                self.assertIsNone(alert_context.operation({**event, **replacement}))
            events.append(event)
            rows.append(dict(event_line=i, rule=rule, action="log", status="no-output-match", locations=[]))
            aliases[rule] = {"webapp-write": "writeFile_script", "entity-url": "xxe_protocol"}.get(operation, rule)
        with tempfile.TemporaryDirectory() as temp:
            stream = Path(temp) / "events.jsonl"
            raw = b"".join(json.dumps(event).encode() + b"\n" for event in events)
            stream.write_bytes(raw)
            contexts = alert_context.summarize(stream, hashlib.sha256(raw).hexdigest(), rows, aliases)
        by_kind = {item["operation"]: item for item in contexts}
        self.assertEqual(len(by_kind), 5)
        self.assertEqual(by_kind["upload-name"]["count"], 2)
        self.assertEqual(by_kind["webapp-write"]["bases"], {"source_webroot": 1})
        self.assertEqual(by_kind["entity-url"]["bases"], {"parser_url_open": 1})
        self.assertNotIn("bases", by_kind["ftp-connect"])
        self.assertTrue(all(not (item["located"] or item["tests"] or item["suites"]) for item in contexts))
        self.assertNotIn("PRIVATE", json.dumps(contexts))

    def test_unknown_or_conflicting_record_shapes_remain_unclassified(self):
        for rule, hook, details in [
            ("fileUpload_multipart_html", "MultipartUpload.filename", {"filename": "name", "operand": "other"}),
            ("request_default_credential", "HttpServlet.service", {"mechanism": "basic"}),
            ("java8_ssrf_protocol", "URL.openConnection", {"url": "unused"}),
            ("java17_file_script_write", "FileOutputStream.open", {"path": "webapps/file.jsp", "decision_basis": "source_webroot"}),
            ("java17_file_script_write", "FileOutputStream.open", {"path": "webapp/file.jar", "decision_basis": "source_webroot"}),
            ("xxe_external_entity_protocol", "XMLEntityManager.setupCurrentEntity", {"decision_basis": "parser_url_open"}),
        ]:
            self.assertIsNone(alert_context.operation(dict(algorithm=rule, action="log", hook=hook, details=details)))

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
