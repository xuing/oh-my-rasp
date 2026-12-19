"""A control can explain an alert only for the original run and matching isolated observations."""
from hashlib import sha256
import io
import json
from pathlib import Path
import unittest
import zipfile

import alert_evidence as evidence


def digest(data):
    return sha256(data).hexdigest()


def encoded(row):
    return json.dumps(row).encode()


class XhtmlSchemasTest(unittest.TestCase):
    def fixture(self):
        self.files = {}
        self.phases = {}
        folder = "org/eclipse/jetty/toolchain/xhtml/"
        self.path = "/maven/cache/jetty-xhtml-schemas-1.4.jar"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as package:
            package.writestr(folder + "elements.mod", b"demo")
            package.writestr(folder + "symbols.ent", b"sample")
        h = digest(buf.getvalue())
        self.jar = Path("jvm-evidence/objects") / h[:2] / h[2:]
        self.files[self.jar] = buf.getvalue()
        for arm in evidence.ARMS:
            content = encoded(dict(entries={self.path: dict(status="jar", sha256=h)}))
            self.phases[arm] = {"classpath.json": digest(content)}
            self.files[Path(arm) / "classpath.json"] = content
        self.row = dict(scope="components", library=h, alerts=3)
        self.events = [dict(event="ohmyrasp-detection", algorithm="java17_xxe_external_entity_protocol",
                       action="log", hook="XMLEntityManager.setupCurrentEntity",
                       details=dict(decision_basis="local_entity", entity="%local jar:file:" + self.path + "!/" + folder + name))
                       for name in ("elements.mod", "symbols.ent", "elements.mod")]

    def read(self):
        stream = b"\n".join(map(encoded, self.events))
        self.files[Path("block/events.jsonl")] = stream
        self.row["stream"] = digest(stream)
        return evidence.xhtml_metrics(Path("."), Path("."), self.phases, self.files.__getitem__, self.row)

    def test_distinct_resources_do_not_replace_raw_counts(self):
        self.fixture()
        self.assertEqual(self.read(), dict(resources=2))
        self.events.pop()
        with self.assertRaises(ValueError):
            self.read()

    def test_changed_reference_archive_or_classpath_is_rejected(self):
        for before, after in (("symbols.ent", "other.ent"), ("cache", "outside")):
            self.fixture()
            details = self.events[1]["details"]
            details["entity"] = details["entity"].replace(before, after)
            with self.assertRaises(ValueError):
                self.read()
        self.fixture()
        self.files[self.jar] += b"changed"
        with self.assertRaises(ValueError):
            self.read()
        self.fixture()
        self.files[Path("baseline/classpath.json")] = b'{"entries":{}}'
        self.phases["baseline"]["classpath.json"] = digest(b'{"entries":{}}')
        with self.assertRaises(ValueError):
            self.read()
        self.fixture()
        self.events[0]["action"] = "block"
        with self.assertRaises(ValueError):
            self.read()


class CompilerOutputsTest(unittest.TestCase):
    def fixture(self):
        self.files = {}
        def store(name, data):
            self.files[Path(name)] = data
            return digest(data)

        def stream(paths):
            return b"\n".join(encoded(dict(event="ohmyrasp-detection", action="log",
                algorithm="java17_file_script_write", hook="FileOutputStream.open",
                details=dict(path=p, decision_basis="deployment_artifact"))) for p in paths)

        self.build = "d" * 64
        run = "20261219T000000Z-123456789abc"
        source, profile = b"source", b"settings"
        plan = dict(agent=self.build, parent=run, manifest="manifest", image="jdk17",
                    source=digest(source), profile=digest(profile))
        key = digest(encoded(plan))
        self.root = Path("checks/compiler-outputs") / key
        store(self.root / "plan.json", encoded(plan))
        store(self.root / "CompilerOutputs.java", source)
        store(self.root / "write.jfc", profile)
        driver = store(self.root / "CompilerOutputs.class", b"driver")
        outputs = ("target/classes/org/example/model/Report.class", "target/classes/org/example/webapp/Report.class",
                   "target/test-classes/org/example/webapp/Report.class",
                   "copy/target/classes/org/example/webapp/Report.class", "webapps/demo/org/example/model/Report.class",
                   "webapps/demo/org/example/webapp/Report.class")
        self.phases, controls = {}, {}
        for arm in evidence.ARMS:
            runtime = store("jetty/" + arm + "/container.json", encoded(dict(image_id="jdk17", image_manifest="manifest")))
            self.phases[arm] = {"container.json": runtime}
            folder = self.root / arm
            files = {name:store(folder / name, b"model" if "/model/" in name else b"webapp") for name in outputs}
            files["run.jfr"] = store(folder / "run.jfr", b"recording")
            if arm == "block":
                start = encoded(dict(event="ohmyrasp-java17-agent-start", mode="premain",
                                     startup_mode="block", file_hook="installed"))
                files["events.jsonl"] = store(folder / "events.jsonl", start + b"\n" + stream("/work/" + p for p in outputs[1:]))
            receipt = dict(plan=key, driver=driver, arm=arm, files=files, exit=0)
            controls[arm] = store(folder / "receipt.json", encoded(receipt))
        result = dict(build=self.build, parent=run, plan=key, phases=controls, compiler_outputs=4, copies=2,
                      byte_identical=6, alerts=dict(ordinary_package=0, package_named_webapp=2, manual_copy=1, deployment=2))
        h = digest(encoded(result))
        store(self.root / ("verified-" + h + ".json"), encoded(result))
        self.path = Path("jetty/block/events.jsonl")
        self.row = dict(scope="components", alerts=2, main=1, test=1, compiler=dict(plan=key, receipt=h),
                        stream=store(self.path, stream("/work/" + p for p in outputs[1:3])))

    def read(self):
        return evidence.compiler_metrics(Path("checks"), Path("jetty"), self.phases, self.row,
                                         self.files.__getitem__, self.build)

    def test_compiler_control_does_not_add_alerts_to_the_original_run(self):
        self.fixture()
        self.assertEqual(self.read(), dict(package_alerts=2, deployment_alerts=2))

    def test_changed_recording_or_class_is_rejected(self):
        for name in ("block/target/classes/org/example/webapp/Report.class", "block/run.jfr",
                     "baseline/run.jfr", "block/events.jsonl", "CompilerOutputs.class"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.fixture()
                self.files[self.root / name] += b"changed"
                self.read()

    def test_unrelated_writes_and_different_image_do_not_get_the_explanation(self):
        for old, new in ((b"/webapp/", b"/other/"), (b"/work/", b"/webapps/demo/"),
                         (b"/test-classes/", b"/classes/"), (b'"log"', b'"block"')):
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.fixture()
                self.files[self.path] = self.files[self.path].replace(old, new)
                self.row["stream"] = digest(self.files[self.path])
                self.read()
        self.fixture()
        path = Path("jetty/block/container.json")
        self.files[path] = self.files[path].replace(b"jdk17", b"jdk21")
        self.phases["block"]["container.json"] = digest(self.files[path])
        with self.assertRaises(ValueError):
            self.read()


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
