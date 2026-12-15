"""Project one saved Gradle comparison onto its two sealed application arms."""

from collections import Counter
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile

SIDES = ("baseline", "block")
TOKEN = re.compile(r"[0-9][A-Za-z0-9.+-]{0,39}")


def require(ok):
    if not ok:
        raise ValueError("Unbound Gradle identity report")


def project(path, archive, track):
    # These functions only read the original files. The native reader was run by
    # the producer; the dashboard neither launches it nor invokes Gradle tasks.
    import gradle_identities as native
    from offline_acceptance import GRADLE_IDENTITY_SCHEMA, sha

    def read(file):
        track(file)
        require(
            not file.is_symlink()
            and (
                file.resolve().is_relative_to(archive.resolve())
                or file.parent.resolve() == Path(__file__).parent.resolve()
            )
        )
        return file.read_bytes()

    candidate = path.parents[3]
    app, run = path.parent.name, path.stem
    require(
        native.KEY.fullmatch(app)
        and native.RUN.fullmatch(run)
        and path.resolve().is_relative_to(candidate.resolve())
    )
    report = json.loads(read(path))
    agent = sha(read(candidate / "ohmyrasp-agent-all.jar"))
    require(
        candidate.name == "sha256-" + agent
        and type(report["schema"]) is int
        and report["schema"] == GRADLE_IDENTITY_SCHEMA
        and (report["candidate_sha256"], report["app"], report["run"])
        == (agent, app, run)
    )
    require(
        report["matcher_sha256"] == sha(read(Path(native.__file__)))
        and report["reader_sha256"]
        == sha(read(Path(__file__).with_name("NativeGradleResults.java")))
    )
    directory = archive / "jvm-evidence" / run
    require(directory.resolve().is_relative_to((archive / "jvm-evidence").resolve()))
    meta = json.loads(read(directory / "run.json"))
    require(
        app in meta["selected_apps"]
        and set(SIDES) <= set(meta["selected_arms"])
        and meta["agent_sha256"] == agent
        and sha(read(directory / "agent.jar")) == agent
    )
    version = report["reader_gradle_version"]
    reader_hash = report["reader_jar_sha256"]
    require(TOKEN.fullmatch(version) and re.fullmatch(r"[0-9a-f]{64}", reader_hash))
    arms = {}
    tasks_confirmed = True
    versions_match = True
    successful = True
    xml = {}
    statuses = {}
    with TemporaryDirectory() as tmp:
        stores = {}
        for arm in SIDES:
            phase = app + "/" + arm
            folder = directory / phase
            require(folder.resolve().is_relative_to(directory.resolve()))
            declared = report["arms"][arm]
            seal = meta["phases"][phase]["files_sha256"]
            index = read(folder / "files.json")
            require(sha(index) == seal == declared["phase_sha256"])
            files = json.loads(index)
            for name in (
                "summary.json",
                "junit.zip",
                "gradle-test-results.zip",
                "test.console.log",
                "classpath.json",
            ):
                if name in files:
                    track(folder / name)
            try:
                counts, proof, console = native.inputs(
                    directory, app, arm, meta, Path(tmp), stores
                )
            except (BadZipFile, ParseError) as error:
                raise ValueError("Invalid archived test results") from error
            require(all(declared[k] == v for k, v in proof.items()))
            reported = declared["test_tasks"]
            require(set(reported) <= set(proof["native_store_sha256"]))
            executed = 0
            for item in reported.values():
                require(item["states"] == sorted(console.get(item["task"], ())))
                executed += item["states"] == ["executed"]
            total = len(proof["native_store_sha256"])
            tasks_confirmed &= total > 0 and executed == total
            writers = proof["writer_versions"]
            require(all(TOKEN.fullmatch(v) for v in writers))
            versions_match &= writers == [version] and proof["writer_reader_jars"] in (
                [],
                [reader_hash],
            )
            successful &= proof["command_exit"] == 0 and not any(
                (
                    proof["timed_out"],
                    proof["test_fork_crashed"],
                    proof["gradle_worker_exits"],
                    proof["xml_suite_reports_failure"],
                    any(code != 0 for code in proof["step_exits"] or []),
                )
            )
            arms[arm] = dict(
                tests=sum(counts.values()),
                writers=writers,
                tasks=total,
                executed=executed,
            )
            outcomes = Counter()
            for key, n in counts.items():
                outcomes[key[-1]] += n
            statuses[arm] = dict(outcomes)
            xml[arm] = counts
    require(
        report["executed_tasks_confirmed"] is tasks_confirmed
        and report["matching_gradle_version"] is versions_match
    )
    pack_case = None
    if "output_pack" in report:
        name = Path(report["output_pack"]).name
        require(re.fullmatch(r"[a-f0-9]{64}\.json", name))
        raw = read(candidate / "checks/offline-acceptance" / name)
        require(sha(raw) == Path(name).stem)
        pack = json.loads(raw)
        pack_case = pack["cases"]["app/" + app]
        require(
            pack["schema"] == 1
            and pack["reference_sha256"] == agent
            and pack_case["run"] == run
            and pack_case["paired"] is True
            and pack_case["tests"] == arms["block"]["tests"]
            and (
                pack_case.get("phase_sha256")
                or pack_case.get("worker_options", {}).get("phase_sha256")
            )
            == {s: report["arms"][s]["phase_sha256"] for s in SIDES}
            and pack_case["gradle_identities"]
            == {k: v for k, v in report.items() if k not in ("seconds", "output_pack")}
        )
    matched = changed = None
    status = report["status"]
    require(
        status
        in {
            "equal",
            "different-display-labels",
            "different-native-outcomes",
            "failed-native-container",
            "nonpassing-native-container",
            "ambiguous-or-nonpassing-display",
            "unconfirmed-writer-or-task",
            "unlinked-xml",
            "missing-native-name",
        }
    )
    require(
        ("occurrences" in report)
        == (status not in {"missing-native-name", "unlinked-xml"})
    )
    if "occurrences" in report:
        require(
            report["outcome_counts"] == statuses
            and report["occurrences"] == {s: arms[s]["tests"] for s in SIDES}
        )
        matched = report["matching_native_occurrences"]
        require(
            type(matched) is int
            and 0 <= matched <= min(arms[s]["tests"] for s in SIDES)
            and all(matched + report[s + "_only"] == arms[s]["tests"] for s in SIDES)
        )
        labels = report["changed_labels"]
        require(isinstance(labels, list))
        changed = len(labels)
        if status == "different-display-labels":
            require(
                changed > 0
                and changed <= matched
                and all(r["uniquely_passing"] is True for r in labels)
                and not any(report["leaves_with_nonpassing_ancestors"].values())
                and not (report["baseline_only"] or report["block_only"])
                and xml["baseline"] != xml["block"]
            )
    # Only the sealed pack can tie a broader raw XML verdict to the exact changed outcome map.
    explains = (
        status == "different-display-labels"
        and successful
        and versions_match
        and tasks_confirmed
        and pack_case is not None
        and pack_case.get("blocked") == 0
        and (not pack_case.get("worker_options")
             or all(pack_case["worker_options"][side]["mismatched_workers"] == 0 for side in SIDES))
        and (
            pack_case["status"] == "matched-tests-different-labels"
            or pack_case["status"]
            in {"uncompared-tests", "different-outcomes", "differs", "detections"}
            and all(statuses[s] == {"SUCCESS": pack_case["tests"]} for s in SIDES)
            and bool(pack_case.get("outcome_changes"))
            and report.get("xml_outcome_changes_sha256")
            == sha(native.encode(pack_case["outcome_changes"]))
        )
    )
    return (agent, run, app), dict(
        arms=arms,
        reader=version,
        writerMatches=versions_match,
        tasksConfirmed=tasks_confirmed,
        commandsPassed=successful,
        matched=matched,
        changed=changed,
        status=status,
        explains=explains,
    )
