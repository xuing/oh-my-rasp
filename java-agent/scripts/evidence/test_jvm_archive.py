"""Local JVM evidence must remain usable after the original checkout and container disappear."""
from collections import Counter
import contextlib
import errno
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

HERE = Path(__file__).resolve().parents[2] / "acceptance" / "corpus"
sys.path.insert(0, str(HERE))
import evidence
import evidence_index
import run as corpus


class JvmArchiveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "store"
        self.root.mkdir()
        self.src = self.base / "src"
        self.src.mkdir()
        self.home = self.base / "home"
        self.home.mkdir()
        self.jar = self.base / "candidate.jar"
        self.jar.write_bytes(b"fixture")
        self.manifest = self.base / "apps.toml"
        self.manifest.write_text('[[app]]\nname="sample"\nwhat="reports"\nrepo="local"\nref="' + '1'*40
                                 + '"\nimage="image"\njava=8\ntest="check"\nmin_tests=1\n')

    def test_fresh_handle_after_snapshot_read_error_keeps_the_complete_metadata(self):
        original = Path.read_bytes
        retried = set()

        def interrupted_once(path):
            if path.name == "open-archives.nul" and not retried:
                retried.add(path)
                raise OSError(errno.EBADF, "invalidated file handle", path)
            return original(path)

        name = "/work/home/lib/normal.jar"
        with patch.object(Path, "read_bytes", interrupted_once):
            archive = self.capture(open_paths={"123-42": [name]})
        self.assertEqual(1, len(retried))
        for arm in ("baseline", "block"):
            metadata = archive.path / "sample" / arm / "classpath.json"
            item = json.loads(metadata.read_bytes())["open_archives"][name]
            self.assertEqual(item["processes"], ["123-42"])

    def test_persistent_io_errors_and_replaced_paths_are_not_accepted(self):
        file = self.home / "classpath.nul"
        file.write_bytes(b"first")
        for error, attempts in ((errno.EBADF, 2), (errno.ESTALE, 2), (errno.EACCES, 1)):
            with patch.object(Path, "read_bytes", side_effect=OSError(error, "failure")) as read:
                with self.assertRaises(OSError):
                    evidence.read_jvm_metadata(self.home, file)
                self.assertEqual(attempts, read.call_count)

        def replace_on_error():
            file.unlink()
            file.symlink_to(self.jar)
            raise OSError(errno.ESTALE, "replaced file")

        with patch.object(Path, "read_bytes", side_effect=replace_on_error) as read:
            with self.assertRaisesRegex(ValueError, "invalid evidence file"):
                evidence.read_jvm_metadata(self.home, file)
            self.assertEqual(1, read.call_count)

    def capture(self, source_trees=None, fixture=None, open_paths=None, empty_baseline=False, extra_classpath=""):
        archive = evidence.Archive(self.root, self.manifest, self.jar, ["sample"], ["baseline", "block"])
        classdir = self.src / "target/classes/example"
        classdir.mkdir(parents=True)
        (classdir / "Report.class").write_bytes(bytes.fromhex("cafebabe00000034"))
        xml = self.src / "report.xml"
        for arm in ("baseline", "block"):
            out = self.base / arm
            out.mkdir()
            if open_paths:
                for proc, paths in open_paths.items():
                    proc_dir = out / "jvm" / proc
                    proc_dir.mkdir(parents=True)
                    (proc_dir / "executable").write_text("/jdk/bin/java\n")
                    (proc_dir / "open-archives.nul").write_bytes(b"\0".join(path.encode() for path in paths) + b"\0")
            xml.write_text(f'<testsuite hostname="corpus-{arm}"><properties><property name="user.dir" value="/work/src"/>'
                           f'<property name="java.class.path" value="target/classes:/unavailable{extra_classpath}"/></properties>'
                           '<testcase classname="Example" name="report"/></testsuite>')
            reports = [] if empty_baseline and arm == "baseline" else [xml]
            totals, statuses, counts = corpus.parse_reports(reports, arm, self.src)
            events = out / "events.jsonl"
            if arm == "block":
                events.write_text(json.dumps({"event": "ohmyrasp-java8-agent-start", "java_version": "1.8.0_472",
                                               "startup_mode": "block", "timestamp": 1700000000000}) + '\n')
            parsed = corpus.parse_events(events)
            detections = parsed.pop("detections")
            parsed.update(start_failed=0, skipped=0, launcher_samples=[])
            summary = {"app":"sample", "arm":arm, "tests":{**totals, **counts, "report_files":len(reports)}, "image":"image",
                       "ref":"1"*40, "command":"check", "seconds":1.0, "timed_out":False, "exit_code":0,
                       "image_id":"same-image", "agent":parsed, "detections":detections,
                       "identity":{"sha256":evidence.sha256(self.jar)} if arm == "block" else None}
            if fixture is not None:
                evidence.write_json(out / "initial-fixture.json", fixture)
            if source_trees:
                summary["source_tree"] = source_trees[arm]
                evidence.write_json(out / "source-tree.json", source_trees[arm])
            evidence.write_json(out / "summary.json", summary)
            evidence.write_json(out / "tests.json", statuses)
            (out / "test.console.log").write_text("ordinary report\n")
            archive.capture("sample", arm, out, reports, self.src, self.home)
        archive.finish("complete")
        return archive

    def test_tracked_source_patch_can_be_rechecked_after_checkout_changes(self):
        def git(*args):
            subprocess.run(["git", "-c", "user.name=Corpus", "-c", "user.email=corpus@example.org", *args],
                           cwd=self.src, check=True, stdout=subprocess.DEVNULL)

        self.assertEqual(evidence.tracked_source(self.src, self.root)["state"], "unavailable")
        git("init", "-q")
        pom = self.src / "pom.xml"
        pom.write_text("<reuseForks>false</reuseForks>")
        git("add", "pom.xml")
        git("commit", "-qm", "upstream")
        clean = evidence.tracked_source(self.src, self.root)
        pom.write_text("<reuseForks>true</reuseForks>")
        git("add", "pom.xml")
        changed = evidence.tracked_source(self.src, self.root)
        self.assertIsNone(clean["patch_sha256"])
        self.assertEqual(clean["commit"], changed["commit"])
        blob = evidence.object_path(self.root, changed["patch_sha256"])
        self.assertIn(b"+<reuseForks>true", blob.read_bytes())
        self.assertEqual(changed, evidence.tracked_source(self.src, self.root))
        archive = self.capture({"baseline": clean, "block": changed})
        pom.unlink()
        result = evidence.offline(archive.path, ["sample"], None)
        self.assertEqual(result["comparisons"][0]["verdict"], "different-source-tree")
        self.assertTrue(result["recomputed_from"]["sample/block"]["agreement"]["source_tree_matches"])
        blob.write_text("altered after capture")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            evidence.offline(archive.path, ["sample"], None)

    def test_child_loader_archive_is_retained_without_becoming_a_declared_classpath(self):
        name = "monthly:accounts report.jar"
        entry = "/work/home/" + name
        with zipfile.ZipFile(self.home / name, "w") as jar:
            jar.writestr("billing/Report.class", bytes.fromhex("cafebabe00000034"))
        outside = self.base / "private.jar"
        outside.write_bytes((self.home / name).read_bytes())
        (self.home / "escape.jar").symlink_to(outside)
        raw = {"42-203": [entry, entry, "/private.jar", "/work/home/../private.jar", "/work/home/escape.jar"],
               "63-840": [entry]}
        archived = self.capture(open_paths=raw)
        inventory = json.loads((archived.path / "sample/block/classpath.json").read_bytes())
        self.assertNotIn(entry, inventory["entries"])
        opened = inventory["open_archives"]
        self.assertEqual(set(opened), {entry, "/work/home/escape.jar"})
        self.assertEqual(opened["/work/home/escape.jar"]["status"], "unresolved")
        self.assertEqual(opened[entry]["processes"], ["42-203", "63-840"])
        digest = evidence.sha256(self.home / name)
        self.assertEqual(opened[entry]["sha256"], digest)
        (self.home / name).unlink()
        result = evidence.offline(archived.path, ["sample"], None, class_name="billing.Report")
        block, = [r for r in result["comparisons"] if r["arm"] == "block"]
        self.assertEqual({"matching": 1, "matching_outcomes": {"passed": 1},
                          "baseline_only": 0, "observed_only": 0}, block["xml_occurrences"])
        provider, = result["class_lookup"]["providers_in_saved_artifacts"]["sample/block"]
        self.assertFalse(provider["on_observed_classpath"])
        self.assertEqual(provider["observed_open_by"], ["42-203", "63-840"])
        counts = evidence_index.refresh(self.root)
        self.assertEqual(counts["open_archives"], 6)
        with contextlib.closing(sqlite3.connect(self.root / "index.sqlite3")) as db:
            rows = db.execute("SELECT process_key, sha256 FROM open_archives WHERE arm='block' AND location=? "
                              "ORDER BY process_key", (entry,)).fetchall()
        self.assertEqual(rows, [("42-203", digest), ("63-840", digest)])
        evidence.object_path(self.root, digest).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            evidence.offline(archived.path, ["sample"], None)

    def test_index_retries_only_local_space_errors_and_removes_partial_work(self):
        self.capture()
        first_attempt = []
        original = evidence_index.build_snapshot

        def quota_once(root, path, manifests, cached):
            if not first_attempt:
                path.write_bytes(b"incomplete local snapshot")
                first_attempt.append(path)
                raise OSError(errno.EDQUOT, "temporary filesystem quota")
            self.assertFalse(first_attempt[0].exists())
            self.assertEqual(path.parent.parent, Path("/var/tmp"))
            return original(root, path, manifests, cached)

        with patch.object(tempfile, "tempdir", str(self.base)), patch.object(evidence_index, "build_snapshot", quota_once):
            counts = evidence_index.rebuild(self.root)
        self.assertEqual(counts["runs"], 1)
        saved = evidence.sha256(self.root / "index.sqlite3")
        with patch.object(evidence_index, "build_snapshot", side_effect=OSError(errno.EIO, "read failed")) as build:
            with self.assertRaises(OSError):
                evidence_index.rebuild(self.root)
            build.assert_called_once()
        self.assertEqual(saved, evidence.sha256(self.root / "index.sqlite3"))

    def test_saved_test_bytecode_and_its_fingerprint_survive_checkout_removal(self):
        locations = ("target/test-classes", "build/classes/kotlin/integrationTest")
        expected = {}
        member = "example/ReportTest$Inner.class"
        for location in locations:
            directory = self.src / location / "example"
            directory.mkdir(parents=True)
            target = directory / "ReportTest$Inner.class"
            target.write_bytes(bytes.fromhex("cafebabe00000034") + location.encode())
            expected["/work/src/" + location] = evidence.sha256(target)
            (directory / "private.properties").write_text("exclude")
            (directory / "Link.class").symlink_to(self.jar)
        archive = self.capture(extra_classpath="".join(":" + path for path in locations))
        for location in locations:
            (self.src / location / member).unlink()
        lookup = evidence.offline(archive.path, ["sample"], None, "example.ReportTest$Inner")["class_lookup"]
        self.assertEqual({"sample/" + arm: expected for arm in ("baseline", "block")},
                         lookup["fingerprints_in_test_outputs"])
        objects = {}
        for arm in ("baseline", "block"):
            providers = lookup["providers_in_saved_artifacts"]["sample/" + arm]
            self.assertEqual(set(expected), {row["location"] for row in providers})
            inventory = json.loads((archive.path / "sample" / arm / "classpath.json").read_bytes())
            for row in providers:
                location = row["location"]
                entry = inventory["entries"][location]
                self.assertEqual("test-class-directory", entry["status"])
                self.assertEqual({member: expected[location]}, entry["test_class_sha256"])
                self.assertEqual(entry["sha256"], row["sha256"])
                self.assertEqual(objects.setdefault(location, row["sha256"]), row["sha256"])
                with zipfile.ZipFile(evidence.object_path(self.root, entry["sha256"])) as saved:
                    self.assertEqual([member], saved.namelist())
                    self.assertEqual(bytes.fromhex("cafebabe00000034") + location.removeprefix("/work/src/").encode(),
                                     saved.read(member))
        self.assertEqual(2, len(set(objects.values())))
        evidence.object_path(self.root, next(iter(objects.values()))).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            evidence.offline(archive.path, ["sample"], None)

    def test_earlier_fingerprints_do_not_turn_into_available_class_files(self):
        directory = self.src / "target/test-classes"
        directory.mkdir(parents=True)
        target = directory / "ReportTest.class"
        target.write_bytes(bytes.fromhex("cafebabe00000034"))
        expected = evidence.sha256(target)
        capture = evidence.capture_classpaths

        def earlier(*args):
            data = capture(*args)
            for entry in data["entries"].values():
                if entry["status"] == "test-class-directory":
                    entry.pop("sha256")
                    entry["status"] = "metadata-only"
            return data

        with patch.object(evidence, "capture_classpaths", earlier):
            archive = self.capture(extra_classpath=":target/test-classes")
        target.unlink()
        lookup = evidence.offline(archive.path, ["sample"], None, "ReportTest")["class_lookup"]
        self.assertEqual({}, lookup["providers_in_saved_artifacts"])
        self.assertEqual({"sample/" + arm: {"/work/src/target/test-classes": expected} for arm in ("baseline", "block")},
                         lookup["fingerprints_in_test_outputs"])

    def test_changed_test_fingerprint_cannot_reuse_a_verified_archive(self):
        target = self.src / "target/test-classes/ReportTest.class"
        target.parent.mkdir(parents=True)
        target.write_bytes(bytes.fromhex("cafebabe00000034"))
        capture = evidence.capture_classpaths
        arms = iter(("baseline", "block"))

        def mismatched(*args):
            data = capture(*args)
            if next(arms) == "block":
                data["entries"]["/work/src/target/test-classes"]["test_class_sha256"]["ReportTest.class"] = "0" * 64
            return data

        with patch.object(evidence, "capture_classpaths", mismatched):
            archive = self.capture(extra_classpath=":target/test-classes")
        with self.assertRaisesRegex(ValueError, "Conflicting test class fingerprints"):
            evidence.offline(archive.path, ["sample"], None)

    def test_class_archive_rejects_unsafe_or_repeated_members_and_mismatched_bytes(self):
        member = "safe/Report.class"
        for invalid in ("../Report.class", "/Report.class", "x\\Report.class", "private.key", "./Report.class"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                evidence.archive_classes(self.root, [(invalid, b"data")])
        with self.assertRaises(ValueError):
            evidence.archive_classes(self.root, [(member, b"old"), (member, b"new")])
        digest, hashes = evidence.archive_classes(self.root, [(member, b"one")])
        saved = evidence.object_path(self.root, digest)
        self.assertEqual(hashes, evidence.class_fingerprints(saved))
        with self.assertRaisesRegex(ValueError, "test class"):
            evidence.verify_test_classes(saved, {member: "0"*64})
        with self.assertRaisesRegex(ValueError, "test class"):
            evidence.verify_test_classes(saved, {})
        self.assertEqual([], list(self.root.glob(".classes-*")))

    def test_occurrence_counts_preserve_repetitions_report_location_and_outcome(self):
        old = ("module/TEST.xml", "suite", "Report", "read", "passed")
        failed = (*old[:-1], "failed")
        moved = ("elsewhere/TEST.xml", *old[1:])
        result = evidence.xml_occurrence_comparison(Counter({old: 3, failed: 1}), Counter({old: 1, failed: 2, moved: 1}))
        self.assertEqual({"matching": 2, "matching_outcomes": {"passed": 1, "failed": 1},
                          "baseline_only": 2, "observed_only": 2}, result)

    def test_offline_occurrences_require_two_nonempty_xml_archives(self):
        archive = self.capture(empty_baseline=True)
        row = evidence.offline(archive.path, ["sample"], None)["comparisons"][0]
        self.assertNotIn("xml_occurrences", row)

    def test_generated_archives_use_store_when_system_temp_is_unavailable(self):
        (self.src / "Report.class").write_bytes(b"report")
        with patch.object(tempfile, "tempdir", str(self.base / "unavailable")):
            digest = evidence.class_directory(self.root, self.src)
            self.assertEqual(evidence.class_directory(self.root, self.src), digest)
            fixture = corpus.fixture_receipt(self.src, "*.class", self.root)
            self.assertTrue(evidence.verify_fixture(self.root, fixture).is_file())
            obj = evidence.object_path(self.root, digest)
            with zipfile.ZipFile(obj) as archive:
                self.assertEqual(archive.read("Report.class"), b"report")
            obj.write_bytes(b"incomplete")
            with self.assertRaisesRegex(ValueError, "Stored archive checksum mismatch"):
                evidence.class_directory(self.root, self.src)
        self.assertEqual(list(self.root.glob(".classes-*")), [])
        self.assertEqual(list(self.root.glob(".fixture-*")), [])

    def test_prepared_input_zip_survives_checkout_removal_and_reuses_bytes(self):
        data = self.src / "seed"
        table = data / "nested" / "table.bin"
        table.parent.mkdir(parents=True)
        table.write_bytes(b"real database pages")
        (data / "table.bin").write_bytes(b"another table")
        (self.src / "outside.txt").write_bytes(b"not part of input")
        before = corpus.fixture_receipt(self.src, "seed")
        saved = corpus.fixture_receipt(self.src, "seed", self.root)
        self.assertEqual({k: saved[k] for k in before}, before)
        table.touch()
        self.assertEqual(corpus.fixture_receipt(self.src, "seed", self.root), saved)
        archive = self.capture(fixture=saved)
        table.unlink()
        result = evidence.offline(archive.path, ["sample"], None)
        entry = result["initial_fixtures"]["sample/block"]
        obj = self.root / entry["zip_path"]
        self.assertTrue(result["recomputed_from"]["sample/block"]["agreement"]["fixture_zip_matches"])
        with zipfile.ZipFile(obj) as z:
            self.assertEqual(z.namelist(), ["nested/table.bin", "table.bin"])
            self.assertEqual(z.read("nested/table.bin"), b"real database pages")
        with self.assertRaisesRegex(ValueError, "content differs"):
            evidence.verify_fixture(self.root, dict(saved, sha256="0"*64))
        obj.write_bytes(b"after capture")
        with self.assertRaisesRegex(ValueError, "ZIP checksum mismatch"):
            evidence.offline(archive.path, ["sample"], None)

    def test_literal_compiled_fixture_keeps_only_the_named_file(self):
        name = "module/target/classes/Report$Input.class"
        f = self.src / name
        f.parent.mkdir(parents=True)
        f.write_bytes(b"compiled report input")
        (f.parent / "Report.class").write_bytes(b"unrelated")
        receipt = corpus.fixture_receipt(self.src, name, self.root)
        with zipfile.ZipFile(evidence.verify_fixture(self.root, receipt)) as z:
            self.assertEqual(z.namelist(), [name])
            self.assertEqual(z.read(name), f.read_bytes())
        f.unlink()
        f.symlink_to(self.jar)
        with self.assertRaises(SystemExit):
            corpus.fixture_receipt(self.src, name, self.root)

    def test_compiled_file_glob_keeps_module_paths(self):
        f = self.src / "module/target/classes/pkg/Example.class"
        f.parent.mkdir(parents=True)
        f.write_bytes(b"example")
        (self.src / "outside.class").write_bytes(b"outside")
        receipt = corpus.fixture_receipt(self.src, "**/target/**/*.class", self.root)
        with zipfile.ZipFile(evidence.verify_fixture(self.root, receipt)) as z:
            self.assertEqual(z.namelist(), ["module/target/classes/pkg/Example.class"])

    def test_distinct_exports_of_same_platform_are_read_by_their_receipt(self):
        platform = "sha256:" + "a"*64
        def store_export(root, image_id, payload):
            directory = root / "images" / platform[7:]
            directory.mkdir(parents=True)
            tar = directory / "image.tar"
            tar.write_bytes(payload)
            evidence.write_json(directory / "image.json", {"image_id":image_id, "platform_manifest":platform,
                                "bytes":len(payload), "sha256":evidence.sha256(tar)})
            return evidence.sha256(directory / "image.json")

        first = store_export(self.root, "sha256:"+"1"*64, b"first export")
        source = self.base / "other-engine"
        second = store_export(source, "sha256:"+"2"*64, b"second export")
        selected = evidence.import_runtime_image(source, self.root, platform, second)
        self.assertEqual(selected.name, second)
        self.assertEqual(evidence.import_runtime_image(source, self.root, platform, second), selected)
        primary, _ = evidence.runtime_image_receipt(self.root, platform, first)
        self.assertEqual((self.root / primary / "image.tar").read_bytes(), b"first export")
        a = self.capture()
        a.meta["runtime_images"] = {platform:second}
        a.finish("complete")
        replay = evidence.offline(a.path, [], None)
        self.assertEqual(replay["verified_runtime_images"][platform], evidence.sha256(selected / "image.tar"))
        evidence_index.rebuild(self.root)
        with contextlib.closing(sqlite3.connect(self.root / "index.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT image_id,bytes FROM runtime_images").fetchone(),
                             ("sha256:"+"2"*64, len(b"second export")))
        (selected / "image.tar").write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            evidence.import_runtime_image(source, self.root, platform, second)
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            evidence.offline(a.path, [], None)

    def test_recheck_class_and_sqlite_without_original_files(self):
        a = self.capture()
        (self.src / "report.xml").unlink()
        (self.src / "target/classes/example/Report.class").unlink()
        self.jar.unlink()
        with contextlib.redirect_stdout(io.StringIO()):
            result = evidence.offline(a.path, [], True, "example.Report")
        self.assertEqual(result["comparisons"][0]["verdict"], "clean")
        self.assertEqual(result["verified_classpath_objects"], 1)
        for side in ("baseline", "block"):
            key = "sample/" + side
            self.assertEqual(result["recomputed_from"][key]["tests"], "JUnit XML")
            headers = result["class_lookup"]["providers_in_saved_artifacts"][key][0]["classes"]
            self.assertEqual(headers[0]["major"], 52)
            self.assertTrue(all(result["recomputed_from"][key]["agreement"].values()))
        counts = evidence_index.refresh(self.root)
        self.assertEqual((counts["phases"], counts["test_cases"], counts["events"]), (2, 2, 1))
        self.assertEqual(evidence_index.refresh(self.root), counts)
        with self.assertRaises(sqlite3.Error):
            evidence_index.query(self.root, "DELETE FROM phases")
        (self.root / "index.sqlite3").unlink()
        self.assertEqual(evidence_index.rebuild(self.root), counts)

    def test_altered_source_is_detected_and_previous_catalog_survives(self):
        a = self.capture()
        evidence_index.rebuild(self.root)
        catalog = evidence.sha256(self.root / "index.sqlite3")
        (a.path / "sample/block/events.jsonl").write_text("{}\n")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            evidence.offline(a.path, ["sample"], True)
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            evidence_index.rebuild(self.root)
        self.assertEqual(evidence.sha256(self.root / "index.sqlite3"), catalog)

    def test_incomplete_run_and_immutable_phase(self):
        a = self.capture()
        with self.assertRaises(FileExistsError):
            a.capture("sample", "block", self.base / "block")
        b = evidence.Archive(self.root, self.manifest, self.jar, ["sample"], ["baseline", "block"])
        b.capture("sample", "baseline", self.base / "baseline")
        b.finish("interrupted")
        with contextlib.redirect_stdout(io.StringIO()):
            result = evidence.offline(b.path, [], True)
        self.assertEqual(result["missing_phases"], ["sample/block"])
        self.assertEqual(result["recomputed_from"]["sample/baseline"]["tests"], "saved statuses")
        self.assertEqual(result["comparisons"][0]["verdict"], "not-run")
        with self.assertRaises(ValueError):
            evidence.safe_file(a.path, "../outside")

    def test_published_receipt_binds_completed_pair_while_another_app_is_unfinished(self):
        spec = self.manifest.read_text()
        self.manifest.write_text(spec + spec.replace('name="sample"', 'name="later"'))
        a = self.capture()
        a.meta["selected_apps"].append("later")
        a.finish("collecting")
        receipt = evidence.publish_pair(a.path, "sample")
        self.assertEqual(receipt["replay_status"], "consistent")
        self.assertEqual(receipt["result"]["archive_state"], "collecting")
        self.assertEqual(receipt["result"]["comparisons"][0]["verdict"], "clean")
        self.assertEqual(receipt["workload_sha256"], evidence.sha256(a.path / "apps.toml"))
        self.assertEqual(receipt["candidate_sha256"], evidence.sha256(a.path / "agent.jar"))
        for side in ("baseline", "block"):
            self.assertEqual(receipt["phase_sha256"][side], evidence.sha256(a.path / "sample" / side / "files.json"))
        path = a.path / "sample/verification.json"
        version = evidence.verifier_sha256()
        self.assertEqual(json.loads(path.read_bytes()), receipt)
        self.assertEqual((path.parent / ("verification." + version + ".json")).read_bytes(), path.read_bytes())
        a.finish("interrupted")
        command = [sys.executable, str(HERE / "evidence.py"), str(a.path), "--require-clean"]
        self.assertEqual(subprocess.run(command + ["--app", "sample"], capture_output=True).returncode, 0)
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        with self.assertRaisesRegex(ValueError, "measured baseline and block"):
            evidence.publish_pair(a.path, "later")
        (a.path / "sample/block/events.jsonl").write_text("changed")
        with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
            evidence.publish_pair(a.path, "sample")
        self.assertEqual(json.loads(path.read_bytes()), receipt)

    def test_verifier_update_retries_only_the_offline_check(self):
        archive = self.capture()
        with patch.object(evidence, "verifier_sha256", side_effect=["1"*64, "2"*64]):
            with self.assertRaises(evidence.VerifierChanged):
                evidence.publish_pair(archive.path, "sample")
        self.assertFalse((archive.path / "sample/verification.json").exists())
        for codes in ([corpus.os.EX_TEMPFAIL, 0], [2], [1], [corpus.os.EX_TEMPFAIL]*3):
            with patch.object(corpus.subprocess, "run", side_effect=[
                    subprocess.CompletedProcess([], code) for code in codes]) as invoke:
                self.assertEqual(corpus.verify_pair_receipt(archive.path, "sample"), codes[-1])
                self.assertEqual(invoke.call_count, len(codes))
                self.assertIn("--write-receipt", invoke.call_args.args[0])

    def test_receipt_distinguishes_parser_disagreement_from_a_test_verdict(self):
        a = self.capture()
        phase = a.path / "sample/block"
        original = json.loads((phase / "summary.json").read_bytes())
        original["tests"]["passed"] = 0
        evidence.write_json(phase / "summary.json", original)
        files = json.loads((phase / "files.json").read_bytes())
        files["summary.json"] = evidence.sha256(phase / "summary.json")
        evidence.write_json(phase / "files.json", files)
        a.meta["phases"]["sample/block"]["files_sha256"] = evidence.sha256(phase / "files.json")
        a.finish("complete")
        r = evidence.publish_pair(a.path, "sample")
        self.assertEqual(r["replay_status"], "parser-disagreement")
        self.assertFalse(r["result"]["recomputed_from"]["sample/block"]["agreement"]["test_counts_match"])
        self.assertEqual(r["result"]["comparisons"][0]["verdict"], "clean")

    def test_recording_settings_cannot_be_mixed_in_a_comparison(self):
        archive = self.capture()
        p = archive.path / "sample/block/summary.json"
        sample = json.loads(p.read_bytes())
        sample["jvm_capture"] = "jfr"
        evidence.write_json(p, sample)
        with patch.object(corpus, "RESULTS", archive.path), patch.object(corpus, "MANIFEST", self.manifest):
            self.assertEqual(corpus.compare(corpus.load_apps()["sample"], "block")["verdict"], "different-jvm-capture")

    def test_failed_fork_diagnostics_are_preserved_without_copying_stale_outputs(self):
        archive = evidence.Archive(self.root, self.manifest, None, ["sample"], ["baseline"])
        folder = self.src / "module/target/surefire-reports"
        folder.mkdir(parents=True)
        (folder / "previous.dumpstream").write_text("older arm")
        output = folder / "Suite-output.txt"
        output.write_text("previous log")
        before = evidence.maven_diagnostics(self.src)
        output.write_text("current arm")
        (folder / "current.dump").write_text("fork exited")
        archive.capture("sample", "baseline", self.base / "out", [], self.src, self.home,
                        diagnostics_before=before)
        with zipfile.ZipFile(archive.path / "sample/baseline/maven-diagnostics.zip") as z:
            self.assertEqual(z.namelist(), ["module/target/surefire-reports/Suite-output.txt",
                                           "module/target/surefire-reports/current.dump"])
            self.assertEqual(z.read(z.namelist()[0]), b"current arm")

    def test_partial_gradle_binary_data_is_archived_without_counting_it_as_xml(self):
        archive = self.capture(empty_baseline=True)
        data = evidence.offline(archive.path, ["sample"], None)
        baseline = data["recomputed_from"]["sample/baseline"]
        self.assertEqual(baseline["tests"], "empty JUnit archive")
        self.assertTrue(baseline["agreement"]["test_counts_match"])
        self.assertEqual(data["comparisons"][0]["verdict"], "baseline-too-small")
        self.assertEqual(data["recomputed_from"]["sample/block"]["tests"], "JUnit XML")

        archive = evidence.Archive(self.root, self.manifest, None, ["sample"], ["baseline"])
        folder = self.src / "module/build/test-results/test/binary"
        folder.mkdir(parents=True)
        (folder / "results.bin").write_bytes(b"older execution")
        before = evidence.gradle_test_results(self.src)
        (folder / "in-progress-results-generic.bin").write_bytes(b"partial results")
        (folder / "output.bin.idx").write_bytes(b"current index")
        archive.capture("sample", "baseline", self.base / "baseline", [], self.src, self.home, gradle_before=before)
        with zipfile.ZipFile(archive.path / "sample/baseline/gradle-test-results.zip") as z:
            self.assertEqual([Path(p).name for p in z.namelist()], ["in-progress-results-generic.bin", "output.bin.idx"])
            self.assertEqual(z.read(z.namelist()[0]), b"partial results")

    def test_platform_index_is_derived_from_raw_complete_plans(self):
        import base64
        import platform_ids
        archive = evidence.Archive(self.root, self.manifest, None, ["sample"], ["baseline"])
        out = self.base / "measure"
        folder = out / "junit-platform"
        folder.mkdir(parents=True)
        def b64(s):
            return base64.b64encode(s.encode()).decode()
        (folder / "platform-full.tsv").write_text(
            f"plan\t1\t{b64('baseline')}\t{b64(':mod:test')}\n"
            f"event\t{b64('case')}\ttest\tSUCCESSFUL\t{b64('name')}\nend\t1\n")
        platform_ids.pack(out)
        archive.capture("sample", "baseline", out)
        archive.finish("complete")
        counts = evidence_index.rebuild(self.root)
        self.assertEqual((counts["platform_receipts"], counts["platform_cases"]), (1, 1))
        with contextlib.closing(sqlite3.connect(self.root / "index.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT task,test_id,outcome,occurrences FROM platform_cases").fetchone(),
                             (":mod:test", "case", "SUCCESSFUL", 1))
            db.execute("PRAGMA user_version=99")
        with self.assertRaisesRegex(ValueError, "newer than this indexer"):
            evidence_index.rebuild(self.root)

    def test_multi_release_class_artifact_is_passive(self):
        lib = self.base / "versions.jar"
        with zipfile.ZipFile(lib, "w") as f:
            f.writestr("example/R.class", bytes.fromhex("cafebabe00000034"))
            f.writestr("META-INF/versions/17/example/R.class", bytes.fromhex("cafebabe0000003d"))
        rows = evidence.class_headers(lib, "example.R")
        self.assertEqual([(v["major"], v["versioned_directory"]) for v in rows], [(52,None),(61,"17")])
