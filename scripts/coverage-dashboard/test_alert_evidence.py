"""A control can explain an alert only for the original run and matching isolated observations."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

import alert_evidence as evidence


def digest(data):
    return sha256(data).hexdigest()


def encoded(row):
    return json.dumps(row).encode()


class ControlTest(unittest.TestCase):
    def fixture(self, uploads=True, comparison_alert=False, enabled=True):
        self.folder = Path("control")
        self.files = {}
        def store(name, data):
            self.files[self.folder / name] = data
            return digest(data)

        self.build = "a" * 64
        run = "20261219T000000Z-123456789abc"
        app = "struts" if uploads else "tomcat9"
        self.meta = dict(apps_sha256="f" * 64, phases={
            app + "/" + arm: dict(files_sha256=str(i) * 64) for i, arm in enumerate(evidence.ARMS)})
        plan = store("plan.json", encoded(dict(build=self.build, run=run, workload=self.meta["apps_sha256"])))
        if uploads:
            values = ["private.html", "private2.htm"] * 3
            events = [dict(event="ohmyrasp-detection", algorithm="fileUpload_multipart_html", action="log",
                           hook="MultipartUpload.filename", details=dict(filename=v)) for v in values]
            names = ("testMultipleAccept", "testUnacceptedNumberOfFiles")
        else:
            events = [dict(event="ohmyrasp-detection", algorithm="java8_xxe_external_entity_protocol", action="log",
                           hook="XMLEntityManager.setupCurrentEntity", details=dict(decision_basis="local_entity",
                           entity="[dtd] file:/work/src/output/classes/javax/servlet/resources/XMLSchema.dtd"))]
            names = ("TestXmlValidationUsingContext", "TestWithoutClustering")
        self.stream = b"\n".join(map(encoded, events))
        self.row = dict(kind="form-html" if uploads else "servlet-schema", scope="components",
                        run=run, stream=digest(self.stream), alerts=len(events))
        self.doc = dict(build=self.build, run=run, app=app, stream=digest(self.stream), plan=plan,
                        phases={a: self.meta["phases"][app + "/" + a]["files_sha256"] for a in evidence.ARMS},
                        observed=evidence.control_fields(self.stream, uploads))
        for group, name in zip(("primary", "comparison"), names):
            self.doc[group] = {}
            for arm in evidence.ARMS:
                path = Path(name) / arm
                recording = store(path / "run.jfr", str(path).encode())
                files = {"run.jfr": recording}
                active = arm == "block"
                observed = self.doc["observed"] if group == "primary" and active else {}
                if active:
                    boot = dict(event="test-agent-start", mode="premain",
                                startup_mode="block" if enabled else "monitor",
                                upload_hook="installed", xxe_hook="installed")
                    output = self.stream if observed or comparison_alert else b""
                    files["events.jsonl"] = store(path / "events.jsonl", encoded(boot) + b"\n" + output)
                item = dict(arm=arm, plan=plan, exit=0, files=files, method=name,
                            cls="org.apache.catalina.startup." + name)
                self.doc[group][arm] = dict(
                    passed=1 if uploads or group == "primary" else 6, starts=int(active),
                    events=sum(observed.values()), inputs=observed,
                    recording=recording, record=store(path / "receipt.json", encoded(item)))

    def read(self):
        data = encoded(self.doc)
        self.row["receipt"] = digest(data)
        self.files[self.folder / ("verified-" + digest(data) + ".json")] = data
        return evidence.control_metrics(self.folder, self.row, self.files.__getitem__, self.build, self.meta, self.stream)

    def test_only_aggregate_counts_leave_the_reader(self):
        self.fixture()
        self.assertEqual(dict(names=2, repeats=3), self.read())
        self.fixture(uploads=False)
        self.assertEqual(dict(comparison=6), self.read())

    def test_another_run_or_missing_recording_cannot_explain_the_original(self):
        self.fixture()
        self.doc["run"] = "20261219T000001Z-123456789abc"
        with self.assertRaises(ValueError):
            self.read()
        self.fixture()
        path = self.folder / "testMultipleAccept/block/run.jfr"
        self.files[path] = b"different"
        with self.assertRaises(ValueError):
            self.read()
        del self.files[path]
        with self.assertRaises(KeyError):
            self.read()

    def test_detection_in_comparison_or_wrong_mode_is_not_a_match(self):
        for uploads in (False, True):
            for change in (dict(comparison_alert=True), dict(enabled=False)):
                self.fixture(uploads=uploads, **change)
                with self.assertRaises(ValueError):
                    self.read()

    def test_same_number_of_events_with_different_values_is_not_a_match(self):
        self.fixture()
        self.stream = self.stream.replace(b"private.html", b"other.html")
        self.doc["stream"] = self.row["stream"] = digest(self.stream)
        with self.assertRaises(ValueError):
            self.read()
