"""Combine independent offline observations without inferring missing application behavior."""
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess

from cohort_audit import digest, encode
import archive_reads
import detector_replay
import jetty_fixture
import junit_inputs
import layer_view
import project_storage
import request_rule_controls
import servlet_controls

HERE = Path(__file__).resolve().parent


def layer(sources, changed, rules, unknown=False):
    n = sum(sources.values())
    if not 0 <= changed <= n:
        raise ValueError("Invalid layer comparison count")
    status = "changed" if changed else "unknown-rule" if unknown else "equal" if n else "no-input"
    return dict(status=status, comparisons=n, differences=changed, rules=sorted(set(rules)), sources=dict(sources))


def combine(results, changes, classifier, servlet):
    for name, row in results.items():
        count = row["comparisons"]
        # A finding present in both sources exercises only one set of policy conditions.
        direct = 8 * len(row.get("runner_findings", {}))
        if direct > count:
            raise ValueError("More runner observations than selected policy inputs")
        policy_sources = {k: n for k, n in (("runner-finding", direct), ("finding", count - direct)) if n}
        policy = layer(policy_sources, sum(len(changes[k]) for k in row["changed_pairs"]),
                       row["rules"], bool(row.get("unknown_pairs")))
        measured = classifier.get(name, {})
        sources = Counter(measured.get("sources", {}))
        labels = list(measured.get("rules", []))
        changed = len(measured.get("changed", []))
        failures = Counter(measured.get("failed_sources", {}))
        row["gaps"] = measured.get("gaps", {})
        if measured:
            row["classifier_changed_inputs"] = measured["changed"]
            row["archived_event_occurrences"] = measured["occurrences"]
            if measured.get("compiler_controls"):
                row["compiler_controls"] = True
        smoke = row.get("credential_classifier", {})
        if smoke.get("comparisons"):
            sources["smoke"] = smoke["comparisons"]
            changed += smoke["changed"]
            failures["smoke"] += smoke["changed"]
            labels.append("request_default_credential")
        controls = row.get("request_rule_controls")
        if controls:
            sources["rule-control"] = sum(sum(counts.values()) for counts in controls["rules"].values())
            labels.extend(controls["rules"])
            changed += len(controls["failed"])
            failures["rule-control"] += len(controls["failed"])
        detector = layer(sources, changed, labels)
        if changed and sum(failures.values()) == changed:
            detector["failedSources"] = {k: n for k, n in failures.items() if n}
        sources, labels, changed = {}, [], 0
        reads = row.get("archive_read_hook")
        if reads:
            source = "resource-path" if reads.get("source") == "test-resource" else "archive-path"
            sources[source] = reads["comparisons"]
            labels.append(reads["rule"])
            changed += len(reads["differences"])
        writes = row.get("fixture_write_hook")
        if writes:
            sources["fixture-write"] = writes["comparisons"] + 1
            labels.append(writes["rule"])
            changed += len(writes["differences"]) + (writes["expected_events"] != writes["candidate_events"])
        if name in servlet:
            row["servlet_controls"] = servlet[name]
            for key, result in servlet[name]["namespaces"].items():
                category = ("uri-policy" if key.endswith("-route") else
                            "form-encoding" if key.endswith("-encoding") else "servlet")
                sources[category] = sources.get(category, 0) + result["comparisons"]
                changed += len(result["differences"])
            if name == servlet_controls.FORM:
                labels.append(servlet_controls.RULE)
            if "uri-policy" in sources:
                labels.append(servlet_controls.ROUTE_RULE)
            if "form-encoding" in sources:
                labels.append(servlet_controls.ENCODING_RULE)
        hook = layer(sources, changed, labels)
        row["layers"] = dict(policy=policy, detector=detector, hook=hook)
        # A derived negative control does not supply the missing historical finding.
        if any(item["differences"] for item in row["layers"].values()):
            row["replay_status"] = "changed"
        elif row["replay_status"] == "no-input" and (hook["comparisons"] or detector["sources"].get("archived-event")):
            row["replay_status"] = "equal"


def gate(results, name):
    """Strict, independent gates. A changed covered comparison always fails the batch."""
    if any(v["replay_status"] == "changed" for v in results.values()):
        return 1
    if name == "rule-controls":
        return 0 if all(row.get("request_rule_controls") for row in results.values()) else 2
    if name in ("detector", "hook"):
        for row in results.values():
            summary = row["layers"][name]
            if summary["status"] != "equal" or row.get("unknown_pairs"):
                return 2
            if name == "detector" and (row["gaps"] or not (summary["sources"].keys() - {"control", "test-class", "rule-control"})):
                return 2
        return 0
    return None


def for_rule(fixture, rule):
    matches = detector_replay.select(fixture, rule)
    selected = {name for name, item in fixture.get("detectors", {}).get("cases", {}).items()
                if any(matches(check[1]) for check in item["checks"]) or any(matches(gap[0]) for gap in item["gaps"])}
    selected.update(name for name, profile in fixture.get("archive_reads", {}).items()
                    if archive_reads.matches(profile, rule))
    for scope, label in ((servlet_controls.FORM, servlet_controls.RULE), (servlet_controls.HEALTH, servlet_controls.ROUTE_RULE),
                         (junit_inputs.FORM, servlet_controls.ENCODING_RULE)):
        if rule == label and scope in fixture.get("servlet", {}).get("cases", {}):
            selected.add(scope)
    if fixture.get("request_controls"):
        selected.update(v[0] for v in request_rule_controls.selection(fixture["cases"], rule).values())
    return selected


def changed_files(base):
    def git(*args):
        return subprocess.check_output(["git", "-C", HERE.parents[1], *args], text=True, timeout=5)
    revision = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").strip()
    paths = git("diff", "--no-renames", "-z", "--name-only", revision, "--")
    paths += git("ls-files", "-z", "--others", "--exclude-standard")
    return revision, sorted(set(paths.split("\0")) - {""})


def impact(fixture, paths):
    """Rank likely affected rows. These hints never exclude another case from the gate."""
    names = set()
    for path in paths:
        filename = Path(path).name
        if path.startswith("java-agent/rules/cases/") and filename.endswith(".toml"):
            rule = Path(filename).stem
            names.update(for_rule(fixture, rule))
            matches = detector_replay.select(fixture, rule)
            names.update(name for name, row in fixture["cases"].items()
                         if any(matches(key.partition("|")[0]) for key in row["observations"]))
        elif filename in ("StreamTypeNames.java", "BeanShellTypes.java"):
            names.update(for_rule(fixture, "deserialization_gadget_class"))
        elif filename in ("HostReadPath.java", "HostFileSystem.java", "FileAccessDetector.java",
                          "BackportFileHooks.java", "FileHooks.java", "ArchiveReadHooks.java"):
            names.update(for_rule(fixture, "file_sensitive_read"))
            names.update(for_rule(fixture, "readFile_unwanted"))
        elif filename in ("ScriptFileWrite.java", "ContainerDeployment.java"):
            names.update(for_rule(fixture, "writeFile_script"))
            names.add(jetty_fixture.CASE)
        elif "Servlet" in filename or filename in ("RequestHooks.java", "BackportRequestHooks.java", "AccessorReceivers.java"):
            names.update(fixture.get("servlet", {}).get("cases", {}))
            names.add(jetty_fixture.CASE)
    return sorted(names.intersection(fixture["cases"]))


def publish(report, jar, data, *, current=True):
    """Only a full check against a sealed candidate may update the dashboard pointer."""
    from recover_advisory_inputs import save
    if (report["selection"] != "all" or json.loads(data) != report or jar.name != "ohmyrasp-agent-all.jar"
            or jar.parent.name != "sha256-" + report["candidate_sha256"]
            or project_storage.file_digest(jar) != report["candidate_sha256"]):
        raise ValueError("Publication requires a full check of a content-addressed candidate")
    folder = jar.parent / "checks/offline-acceptance"
    project_storage.guard_output(folder, "candidates")
    reference = jar.parent.parent / ("sha256-" + report["reference_sha256"]) / "checks/offline-acceptance"
    pack = reference / (report["pack_sha256"] + ".json")
    if project_storage.file_digest(pack) != report["pack_sha256"]:
        raise ValueError("Missing or corrupt dashboard evidence pack")
    if "measurements_sha256" in report:
        measured = report["measurements_sha256"]
        if project_storage.file_digest(folder / (measured + ".json")) != measured:
            raise ValueError("Missing or corrupt application measurements")
    if "comparison" in report:
        previous = report["comparison"]
        folder_name = "sha256-" + previous["previous_candidate_sha256"]
        prior = jar.parent.parent / folder_name / "checks/offline-acceptance"
        expected = previous["previous_report_sha256"]
        if project_storage.file_digest(prior / ("layers-" + expected + ".json")) != expected:
            raise ValueError("Missing or corrupt sealed comparison reference")
    checksum = digest(data)
    save(folder / ("layers-" + checksum + ".json"), data)
    if current:
        save(folder / "latest-layers.json", encode(dict(schema=1, report_sha256=checksum)))
        selection = jar.parent.parent / layer_view.CURRENT
        project_storage.guard_output(selection, "candidates")
        if selection.is_symlink():
            raise ValueError("Refusing redirected publication")
        record = dict(schema=1, candidate_sha256=report["candidate_sha256"], report_sha256=checksum)
        if selection.is_file():
            try:
                previous = json.loads(selection.read_bytes())
                layer_view.selected_build(previous)
                if all(previous.get(k) == v for k, v in record.items()):
                    return
            except ValueError:
                pass
        save(selection, encode(dict(record, published_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))))


def summary(report):
    """Display rule and case IDs only. The immutable report carries the evidence details."""
    rows = report["cases"]
    view = {key: report[key] for key in ("gate", "candidate_sha256", "pack_sha256", "seconds", "layer_counts",
                                        "behavior_counts", "replay_counts", "timings")}
    view["cases"] = len(rows)
    if "stage" in report:
        view.update(stage=report["stage"], stage_counts=report["stage_counts"])
    view["classifier_inputs"] = report["classifiers"].get("distinct_inputs", 0)
    additional = [sample for row in rows.values() for sample in row.get("measured_samples", {}).values()]
    if additional:
        view["supplemental_behavior_counts"] = dict(Counter(sample["behavior"] for sample in additional))
        view["supplemental_only_applications"] = sum(
            row["behavior"] == "unverified" and any(s["behavior"] != "unverified" for s in row.get("measured_samples", {}).values())
            for row in rows.values())
    prints = [row["runner_findings"] for row in rows.values() if row.get("runner_findings")]
    if prints:
        view["historical_runner_findings"] = dict(
            cases=len(prints), records=sum(sum(v.values()) for item in prints for v in item.values()))
    controls = [row["request_rule_controls"] for row in rows.values() if "request_rule_controls" in row]
    if controls:
        view["independent_rule_tests"] = {
            "positive": sum(rule["positive"] for c in controls for rule in c["rules"].values()),
            "benign": sum(rule["benign"] for c in controls for rule in c["rules"].values()),
            "failed": sum(len(c["failed"]) for c in controls),
        }
    if "measurements_sha256" in report:
        view["measurements_sha256"] = report["measurements_sha256"]
    view["differences"] = {k: {name: layer["differences"] for name, layer in row["layers"].items()
                               if layer["differences"]} for k, row in rows.items() if row["replay_status"] == "changed"}
    view["cases_with_classifier_gaps"] = sum(bool(row["gaps"]) for row in rows.values())
    if "unassigned" in report["classifiers"]:
        item = report["classifiers"]["unassigned"]
        view["unassigned"] = {key: item[key] for key in ("comparisons", "differences", "sources")}
    if "comparison" in report:
        view["comparison"] = report["comparison"]
    if "impact" in report:
        view["impact"] = report["impact"]
    return view
