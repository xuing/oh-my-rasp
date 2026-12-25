from base64 import b64encode
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from vulhub_evidence import build_report

spec = importlib.util.spec_from_file_location("check_decisions", SCRIPTS / "check-vulhub-event-decisions.py")
decisions = importlib.util.module_from_spec(spec)
spec.loader.exec_module(decisions)


class EvidenceTest(unittest.TestCase):
    def test_catalog_relations_and_logs_are_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / "logs"
            run = logs / "vulhub-example-protected"
            run.mkdir(parents=True)
            (root / "environments.toml").write_text(
                '[[environment]]\npath="app/one"\ncve=["CVE-2000-0001"]\n'
                '[[environment]]\npath="app/two"\ncve=["CVE-2000-0001"]\n')
            scripts = root / "acceptance"
            (scripts / "vulhub" / "app").mkdir(parents=True)
            name = "vulhub/app/example-java8.sh"
            (scripts / name).write_text('# path app/one\nprotected_dir="logs/vulhub-example-protected"\n')
            (run / "events.jsonl").write_text(
                '{"hook":"example","algorithm":"test","action":"block","details":{"path":"PRIVATE-VALUE"}}\n'
                '{"hook":"http","algorithm":"latency","action":"observe","kind":"telemetry"}\ninvalid\n')
            inventory = build_report(root, {"app"}, [(7, f"CVE-2000-0001 `acceptance/{name}`")], scripts, logs)
            a, b = inventory["environments"]
            self.assertEqual(a["exact_path_script_references"], [name])
            self.assertEqual(b["exact_path_script_references"], [])
            self.assertEqual(a["ledger_rows_sharing_identifier"], b["ledger_rows_sharing_identifier"])
            summary, = inventory["historical_logs"].values()
            self.assertEqual(summary["invalid_records"], 1)
            self.assertEqual(len(summary["decisions"]), 1)
            self.assertNotIn("PRIVATE-VALUE", json.dumps(inventory))

    def test_service_header_requires_two_unambiguous_recorded_fields(self):
        self.assertEqual(decisions.identity_arguments("user-agent=report client uri=/reports/health"),
                         "report client\0/reports/health")
        for raw in ("user-agent=client uri=/one uri=/two", "user-agent=report... uri=/ok",
                    "user-agent=one\0two uri=/ok", "user-agent=report uri=/path?private",
                    "user-agent=report uri=relative", "user-agent=report uri=/" + "📊" * 600):
            self.assertIsNone(decisions.identity_arguments(raw))
        self.assertEqual(decisions.older_source("HttpServlet.service", "request_internal_identity"),
                         ("requestIdentity", "request"))
        self.assertIsNone(decisions.older_source("HttpServlet.service", "request_default_credential"))

    def test_job_descriptors_do_not_establish_submit_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "vulhub-fixture-protected"
            case.mkdir()
            records = [{"event": "ohmyrasp-java8-agent-start"}]
            for hook, details in (("SparkRest.handleSubmit", {"submission": "Spark REST http jar descriptorHash=f00"}),
                                  ("SparkRest.handleSubmit", {"decision_basis": "required_submit_role_denied"}),
                                  ("RMWebServices.submitApplication", {"submission": "YARN commands=1 commandHash=f00"}),
                                  ("RMWebServices.submitApplication", {"decision_basis": "required_submit_role_denied"})):
                records.append({"hook": hook, "action": "block",
                                "algorithm": "java8_request_remote_job_submission", "details": details})
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, issues, _ = decisions.collect(root)
            self.assertFalse(cases)
            self.assertFalse(issues)
            self.assertTrue(all(r["status"] == "authorization evidence required" for r in rows))

    def test_jndi_display_and_routing_operand_require_different_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "vulhub-fixture-protected"
            case.mkdir()
            name = "ldap://reports.invalid/weekly"
            records = [{"event": "ohmyrasp-java8-agent-start"}]
            for hook, basis in (("InitialContext.lookup", None), ("InitialContext.lookup", "lookup_name_only"),
                                ("InitialContext.lookupLink", "url_scheme_selection"),
                                ("URLContext.lookup", "provider_root_lookup"),
                                ("URLContext.lookup", "url_scheme_selection")):
                details = {"lookup": name}
                if basis:
                    details["decision_basis"] = basis
                records.append({"hook": hook, "action": "block", "algorithm": "java8_jndi_remote_lookup",
                                "details": details})
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, issues, _ = decisions.collect(root)
            self.assertFalse(issues)
            self.assertEqual([(method, value) for _, method, value in cases],
                             [("jndiRoute", hook + "\0" + name) for hook in (
                                 "InitialContext.lookup", "InitialContext.lookup", "InitialContext.lookupLink",
                                 "URLContext.lookup")])
            self.assertEqual([row.get("name_only", False) for row in rows], [True, True, False, False, False])
            self.assertEqual(rows[-1]["status"], "source evidence required")

    def test_codebase_display_cannot_identify_loader_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / "vulhub-codebase-protected"
            case.mkdir()
            records = [{"event": "ohmyrasp-java8-agent-start"}]
            for hook, basis in (("RMIClassLoader", None), ("URLClassLoader", None),
                                ("RMIClassLoader", "rmi_codebase_loader_selection"),
                                ("URLClassLoader", "classloader_url_configuration"), ("URLClassLoader", "url_class_definition")):
                details = {"codebase": hook + " https https://reports.invalid/catalog/"}
                if basis:
                    details["decision_basis"] = basis
                records.append({"hook": hook, "action": "block", "algorithm": "java8_classloader_remote_codebase",
                                "details": details})
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, _, _ = decisions.collect(case.parent)
            self.assertEqual([r["status"] for r in rows[:2]], ["source evidence required"] * 2)
            self.assertEqual(rows[3]["status"], "source evidence required")
            self.assertEqual([method for _, method, _ in cases], ["beforeRmiCodebaseLoader", "onClassDefinitionSource"])

    def test_spring_initialization_stack_cannot_replay_the_dispatch(self):
        rule = "command_execution_exploit_primitive"
        old = decisions.process_evidence_limit("ProcessBuilder.start", rule, "11",
                                                "Spring bean initialization reached a Java 11 process sink", {})
        current = decisions.process_evidence_limit("Spring.initMethod", rule, "11", "",
                                                    {"decision_basis": "remote_bean_init_dispatch"})
        self.assertEqual(old[0], "source evidence required")
        self.assertIn("frames", old[1])
        self.assertIn("receiver", current[1])

    def test_hessian_wire_name_and_allocation_name_do_not_reconstruct_the_class(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / "vulhub-hessian-protected"
            case.mkdir()
            records = [{"event": "ohmyrasp-java11-agent-start"}]
            for hook in ("Hessian.SerializerFactory.getDeserializer", "Hessian.allocate"):
                records.append({"action": "block", "algorithm": "java11_deserialization_hessian_type",
                                "hook": hook, "details": {"class": "reports.Monthly"}})
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, _, _ = decisions.collect(case.parent)
            self.assertEqual([r["status"] for r in rows], ["source evidence required"] * 2)
            self.assertFalse(cases)

    def test_openwire_class_name_does_not_recreate_the_resolved_constructor(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / "vulhub-types-protected"
            case.mkdir()
            records = [{"event": "ohmyrasp-java11-agent-start"},
                       {"action": "block", "algorithm": "java11_deserialization_protocol_class",
                        "hook": "OpenWire.createThrowable", "details": {"class": "reports.Value",
                                                                      "decision_basis": "non_throwable_constructor"}}]
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, _, _ = decisions.collect(case.parent)
            self.assertEqual(rows[0]["status"], "source evidence required")
            self.assertFalse(cases)

    def test_jaas_configuration_does_not_prove_login(self):
        rule = "java8_jaas_jndi_remote_provider"
        url = "ldap://reports.invalid/empty"
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / "vulhub-login-protected"
            case.mkdir()
            records = [{"event": "ohmyrasp-java8-agent-start"}]
            for hook, details in (("AppConfigurationEntry.<init>", {"config": url}),
                                  ("JndiLoginModule.lookup", {"lookup": url}),
                                  ("JndiLoginModule.lookup", {"lookup": url, "decision_basis": "url_scheme_selection"})):
                records.append({"hook": hook, "action": "block", "algorithm": rule, "details": details})
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, _, _ = decisions.collect(case.parent)
            self.assertEqual([r["status"] for r in rows[:2]], ["source evidence required"] * 2)
            self.assertEqual([(method, value) for _, method, value in cases],
                             [("jndiRoute", "JndiLoginModule.lookup\0" + url)])

    def test_verifier_diagnostic_cannot_establish_filter_continuation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "vulhub-fixture-protected"
            case.mkdir()
            records = [{"event": "ohmyrasp-java17-agent-start"}]
            for hook in ("com.auth0.jwt.JWTVerifier.verify", "FilterChain.doFilter"):
                records.append({"action": "block", "algorithm": "java17_request_jwt_verification_failure",
                                "hook": hook, "details": {"exception": "SignatureVerificationException"}})
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, _, _ = decisions.collect(root)
            self.assertEqual([r["status"] for r in rows], ["source evidence required"] * 2)
            self.assertFalse(cases)

    def test_sql_identifier_summary_does_not_stand_in_for_original_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "vulhub-fixture-protected"
            case.mkdir()
            summary = "source=ReportDAO parameter=title reason=sql-comment valueLength=19"
            def event(hook, detail):
                return {"action": "block", "algorithm": "java8_sql_identifier_injection",
                        "hook": hook, "details": detail}
            records = [{"event": "ohmyrasp-java8-agent-start"}, event("SQL.identifier", {"identifier": summary}),
                       event("MyBatis.BoundSql", {"identifier": summary}),
                       event("SQL.identifier", {"identifier": summary, "other": "additional data"})]
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, _, _ = decisions.collect(root)
            self.assertEqual([row["status"] for row in rows],
                             ["argument evidence required", "source evidence required", "no offline adapter"])
            self.assertFalse(cases)

    def test_archive_descriptor_cannot_be_recreated_from_its_resolved_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "vulhub-fixture-protected"
            case.mkdir()
            member = "/reports/weekly.txt"
            details = {"entry": member + " -> " + member, "decision_basis": "archive_descriptor_open"}
            event = {"action": "block", "algorithm": "java8_archive_entry_traversal_write",
                     "hook": "ArchiveEntry.write", "details": details}
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, [
                {"event": "ohmyrasp-java8-agent-start"}, event])))
            _, rows, cases, _, _ = decisions.collect(root)
            self.assertEqual(rows[0]["status"], "filesystem evidence required")
            self.assertFalse(cases)

    def test_missing_context_and_multi_argument_commands_are_not_invented(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "vulhub-fixture-protected"
            case.mkdir()
            rows = [
                {"action":"block", "algorithm":"java8_file_sensitive_read", "hook":"FileInputStream.open"},
                {"event":"ohmyrasp-java8-agent-start"},
                {"action":"block", "algorithm":"java8_file_sensitive_read", "hook":"FileInputStream.open",
                 "details":{"path":"[redacted]"}},
                {"action":"block", "algorithm":"java8_command_execution_shell_meta", "hook":"ProcessBuilder.start",
                 "details":{"command":"two arguments"}},
            ]
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, rows)))
            _, records, cases, issues, _ = decisions.collect(root)
            self.assertEqual([r["status"] for r in records],
                             ["unknown or inconsistent agent", "argument unavailable", "argument evidence required"])
            self.assertFalse(cases)
            self.assertFalse(issues)


    def test_historical_read_inputs_do_not_resolve_against_the_probe_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local = root / "visible"
            local.mkdir()
            (local / "report").touch()
            (root / "elsewhere").symlink_to(local, target_is_directory=True)
            case = root / "vulhub-fixture-protected"
            case.mkdir()
            source = case / "events.jsonl"
            def record(path, basis=None, hook="FileInputStream.open"):
                details = {"path": path}
                if basis:
                    details["decision_basis"] = basis
                return {"action": "block", "algorithm": "java8_file_sensitive_read", "hook": hook, "details": details}
            inputs = [record(str(root / "elsewhere" / ".." / "visible" / "report")),
                      record("report"), record("/etc/./hosts"),
                      record("/etc/passwd", "resolved_request_file", "UnixChannelFactory.open"),
                      record("/etc/issue", "normalized_read_location"), record("/etc/issue"),
                      record("/etc", "selected_directory_walk", "DirectoryStream.open")]
            source.write_text("\n".join(map(json.dumps, [{"event": "ohmyrasp-java8-agent-start"}, *inputs])))
            for _ in range(2):
                _, rows, cases, issues, _ = decisions.collect(root)
                self.assertEqual([row.get("status") for row in rows],
                                 ["filesystem evidence required", "filesystem evidence required",
                                  "source evidence required", "source evidence required",
                                  "filesystem evidence required", None, "source evidence required"])
                self.assertEqual([value for _, _, value in cases], ["/etc/issue"])
                self.assertFalse(issues)
                (root / "elsewhere").unlink(missing_ok=True)

    def test_process_source_and_argument_boundaries_are_independent(self):
        rule = "command_execution_exploit_primitive"
        plain = "Suspicious command execution reached a Java 8 process sink"
        self.assertIsNone(decisions.process_evidence_limit("Runtime.exec(String)", rule, "8", plain, {}))
        for hook in ("ProcessBuilder.start", "Runtime.exec(String[])", "ProcessBuilder.startPipeline"):
            self.assertEqual(decisions.process_evidence_limit(hook, rule, "8", plain, {})[0],
                             "argument evidence required")
            status, reason = decisions.process_evidence_limit(hook, rule, "8", "", {"decision_basis":"database_stack"})
            self.assertEqual(status, "source evidence required")
            self.assertIn("argument boundaries", reason)
        self.assertEqual(decisions.process_evidence_limit("Runtime.exec(String)", rule, "8",
                         "Dynamic expression evaluation reached a Java 8 process sink", {})[0],
                         "source evidence required")

    def test_archive_authorization_is_not_inferred_from_a_name_or_an_emitted_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "vulhub-fixture-protected"
            case.mkdir()
            rows = [{"event":"ohmyrasp-java8-agent-start"}]
            for basis in (None, "required_role_denied", "archive_upload_denied"):
                details = {"filename":"weekly.jar"}
                if basis:
                    details["decision_basis"] = basis
                rows.append({"action":"block", "hook":"MultipartUpload.filename",
                             "algorithm":"fileUpload_java_archive", "details":details})
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, rows)))
            _, records, cases, issues, _ = decisions.collect(root)
            self.assertFalse(issues)
            self.assertFalse(cases)
            self.assertEqual([r["status"] for r in records], ["authorization evidence required"] * 3)
            self.assertEqual(records[-1]["historical_decision_basis"], "archive_upload_denied")

    def test_a_block_of_an_older_agent_matches_when_its_operand_is_still_blocked(self):
        found = {"kind": "detection", "algorithm": "readFile_unwanted", "action": "block", "details": {}}
        for blocked, events, expected in ((True, [found], "matched"),
                                          (False, [dict(found, action="log")], "mismatch"), (False, [], "mismatch")):
            row = {"hook": "FileInputStream.open", "algorithm": "java8_file_sensitive_read"}
            decisions.record_probe_result(row, blocked, events)
            self.assertEqual(row["status"], expected)
            self.assertEqual(row["observed"], [(e["algorithm"], e["action"]) for e in events])

    def test_a_block_in_the_present_shape_must_come_out_with_its_rule_and_details(self):
        recorded = {"path": "/etc/issue", "decision_basis": "path"}
        found = {"kind": "detection", "algorithm": "readFile_unwanted", "action": "block", "details": recorded}
        for blocked, events, expected in (
                (True, [found], "matched"),
                (True, [dict(found, details=dict(recorded, more="new detail"))], "matched"),
                (True, [dict(found, details={"path": "/etc/issue"})], "mismatch"),
                (True, [dict(found, details=dict(recorded, decision_basis="other"))], "mismatch"),
                (True, [dict(found, algorithm="readFile_userinput")], "mismatch"),
                (True, [found, found], "mismatch"), (False, [found], "mismatch")):
            row = {"hook": "readFile", "algorithm": "readFile_unwanted", "_details": recorded}
            decisions.record_probe_result(row, blocked, events)
            self.assertEqual(row["status"], expected, events)
            self.assertNotIn("_details", row)

    def test_an_ordinary_operand_must_raise_nothing(self):
        for blocked, events, expected in ((False, [], "matched"),
                                          (False, [{"kind": "detection", "action": "log"}], "mismatch"),
                                          (True, [], "mismatch")):
            control = {"probe": "beforeFileRead"}
            decisions.record_probe_result(control, blocked, events)
            self.assertEqual(control["status"], expected)

    def test_the_probe_must_answer_every_operand(self):
        finding = {"kind": "detection", "algorithm": "readFile_unwanted", "action": "block"}
        answer = "true\t" + b64encode(b"\n".join(json.dumps(e).encode() for e in ({"kind": "telemetry"}, finding))).decode()
        with tempfile.TemporaryDirectory() as tmp:
            java = Path(tmp) / "java"
            def replay(*lines):
                java.write_text("#!/bin/sh\ncat > /dev/null\nprintf '%s\\n' " + " ".join(f"'{line}'" for line in lines) + "\n")
                java.chmod(0o755)
                return decisions.evidence_probe.replay(java, "agent.jar", [("beforeFileRead", "/a"), ("beforeFileRead", "/b")], tmp)
            self.assertEqual(replay(answer, "false\t"), [(True, [finding]), (False, [])])
            for lines in ((answer,), (answer, "false\t", "false\t"), (answer, "maybe\t")):
                with self.assertRaises(ValueError):
                    replay(*lines)

    def test_the_present_shape_gives_back_whole_operands_only(self):
        def block(rule, **details):
            return {"kind": "detection", "hook": "group", "algorithm": rule, "action": "block", "details": details}
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / "vulhub-fixture-protected"
            case.mkdir()
            records = [
                {"kind": "lifecycle", "event": "ohmyrasp-java21-agent-start", "java_version": "1.8.0"},
                block("writeFile_script", path="/srv/app/a.jsp"),
                block("jndi_disable_all", name="ldap://reports.invalid/a", operation="InitialContext.lookup",
                      decision_basis="url_scheme_selection"),
                block("classloader_remote", mechanism="URLClassLoader", scheme="http", url="http://reports.invalid/a.jar",
                      decision_basis="url_class_definition"),
                block("classloader_remote", mechanism="URLClassLoader", scheme="http", url="http://reports.invalid/a.jar"),
                block("javascript_runtime", engine="javascript", expression="a script that was cut..."),
                block("writeFile_script", operand="writeFile, 12 chars"),
                block("command_common", command="cat /etc/passwd"),
                block("sql_userinput", query="select 1"),
            ]
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, issues, _ = decisions.collect(Path(tmp))
        self.assertFalse(issues)
        self.assertEqual([(method, value) for _, method, value in cases], [
            ("beforeFileWrite", "/srv/app/a.jsp"),
            ("jndiRoute", "InitialContext.lookup\0ldap://reports.invalid/a"),
            ("onClassDefinitionSource", "URLClassLoader http http://reports.invalid/a.jar")])
        self.assertEqual([row.get("status") for row in rows],
                         [None, None, None, "source evidence required", "argument unavailable", "argument unavailable",
                          "argument evidence required", "no offline adapter"])

    def test_a_path_that_came_from_the_query_string_is_not_replayed(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / "vulhub-fixture-protected"
            case.mkdir()
            uris = ["/static -> /web-inf/web.xml", "/%2e/WEB-INF/web.xml -> /WEB-INF/web.xml",
                    "/admin/%0atest -> /admin/\ntest"]
            records = [{"event": "ohmyrasp-java8-agent-start"}] + [
                {"action": "block", "hook": "HttpServlet.service", "algorithm": "java8_request_path_confusion",
                 "details": {"uri": uri}} for uri in uris]
            (case / "events.jsonl").write_text("\n".join(map(json.dumps, records)))
            _, rows, cases, _, _ = decisions.collect(Path(tmp))
        self.assertEqual([row.get("status") for row in rows], ["argument unavailable", None, None])
        self.assertEqual([value for _, _, value in cases], ["/%2e/WEB-INF/web.xml", "/admin/%0atest"])

    def test_every_entry_point_has_an_ordinary_operand(self):
        used = ({spec[0] for spec in decisions.OPERANDS.values()} | {spec[0] for spec in decisions.OLDER_OPERANDS.values()}
                | {spec[0] for spec in decisions.CODEBASES.values()} | {"requestPath", "requestIdentity"})
        self.assertEqual(set(decisions.ORDINARY), used)

    def test_stream_type_policy_is_separate_from_a_replayed_decision(self):
        for hook in ("ObjectInputStream.resolveClass", "ObjectInputStream.resolveProxyClass"):
            self.assertEqual(decisions.older_source(hook, "deserialization_gadget_class"), ("streamTypeName", "class"))
            self.assertIsNone(decisions.older_source(hook, "other_rule"))
        for blocked, expected in ((True, "name policy matched"), (False, "name policy mismatch")):
            row = {"algorithm": "deserialization_gadget", "name_only": True}
            decisions.record_probe_result(row, blocked, [])
            self.assertEqual(row, {"algorithm": "deserialization_gadget", "status": expected})
        def report(status):
            return {"corpus_sha256": "a", "issues": [], "historical_blocks": [
                {"file": "a", "line": 1, "status": status}]}
        change, = decisions.changed_decisions(report("matched"), report("name policy matched"))
        self.assertEqual(change["kind"], "evidence availability")
        change, = decisions.changed_decisions(report("name policy matched"), report("name policy mismatch"))
        self.assertEqual(change["kind"], "name policy")

    def test_compare_preserves_visible_mismatches_and_checks_input_identity(self):
        record = {"file": "a", "line": 2, "status": "mismatch", "observed": []}
        before = {"corpus_sha256": "a", "historical_blocks": [record], "issues": []}
        self.assertEqual(decisions.changed_decisions(before, before), [])
        annotated = dict(before, historical_blocks=[dict(record, evidence_limit="transport unknown")])
        self.assertEqual(decisions.changed_decisions(before, annotated), [])
        changed_verdict = dict(before, historical_blocks=[dict(record, observed=[["example", "log"]])])
        change, = decisions.changed_decisions(before, changed_verdict)
        self.assertEqual(change["kind"], "detector outcome")
        unavailable = dict(before, historical_blocks=[dict(record, status="source evidence required")])
        change, = decisions.changed_decisions(before, unavailable)
        self.assertEqual(change["kind"], "evidence availability")
        changed = dict(before, historical_blocks=[dict(record, status="matched")])
        self.assertEqual(len(decisions.changed_decisions(before, changed)), 1)
        with self.assertRaises(ValueError):
            decisions.changed_decisions(before, dict(before, corpus_sha256="b"))
