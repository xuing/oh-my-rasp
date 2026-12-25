#!/usr/bin/env python3
"""Freeze verified local corpus receipts, then check candidate decision code without starting target applications."""

import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

import acceptance_diff
import acceptance_layers
import analysis_catalogue
import application_measurements
import archive_reads
import cohort_audit
import detector_replay
import servlet_controls
import jetty_fixture
from coverage_data import KEY, RUN, workloads
import policy_comparison
import project_storage
import request_rule_controls
import runner_findings
import stages
import verification_plan
import worker_options

HERE = Path(__file__).resolve().parent
DEADLINE = 50
GRADLE_IDENTITY_SCHEMA = application_measurements.GRADLE_IDENTITY_SCHEMA
MATCHED = stages.MATCHED


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_bound(path, expected):
    data = path.read_bytes()
    if sha(data) != expected:
        raise ValueError(f"Digest mismatch for {path.name}")
    return data


def policy_key(rule, basis):
    if not policy_comparison.TOKEN.fullmatch(rule) or (basis and not policy_comparison.TOKEN.fullmatch(basis)):
        raise ValueError("Invalid normalized rule observation")
    return rule + "|" + (basis or "")


def invoke(java, jar, keys, mode, classes=None):
    """`classes` holds a compiled OfflinePolicy, for a Java version that cannot run a source file."""
    records = "".join(key.replace("|", "\t") + "\n" for key in keys)
    program = ([os.pathsep.join((str(classes), str(jar))), "OfflinePolicy"] if classes
               else [str(jar), str(HERE / "OfflinePolicy.java")])
    result = subprocess.run([java, "-cp", *program, str(jar), mode],
                            input=records, text=True, capture_output=True, timeout=40)
    if result.returncode:
        raise ValueError(f"Packaged {mode} replay failed: " + result.stderr[-600:])
    return result.stdout.splitlines()


def policy_table(java, jar, keys, classes=None):
    if not keys:
        return {}
    return parse_policy_table(invoke(java, jar, sorted(keys), "policy", classes), keys)


def parse_policy_table(lines, keys):
    table = {key: {} for key in keys}
    for line in lines:
        rule, basis, index, known, canonical, outcome = line.split("\t")
        key = policy_key(rule, basis)
        if key not in table or index in table[key] or known not in ("true", "false"):
            raise ValueError("Invalid or duplicate policy result")
        value = [known == "true", canonical, outcome]
        policy_comparison.decision(value)
        table[key][index] = value
    for key, rows in table.items():
        if set(rows) != set(policy_comparison.SCENARIOS):
            raise ValueError("Incomplete policy result for " + key)
    return table


def application(ref, original, name, row, reviewed, verifier, digest, worker_java=None):
    record = {"status": row["verdict"], "observations": [], "paired": False}
    if not reviewed or row.get("batch_state") != "complete":
        record["status"] = "not-run" if not row.get("run") else "incomplete"
        return record
    rid = row["run"]
    if not RUN.fullmatch(rid) or reviewed["run"] != rid or not KEY.fullmatch(name):
        raise ValueError("Invalid formal application selection")
    run = ref.parents[1] / "jvm-evidence" / rid
    meta = json.loads((run / "run.json").read_bytes())
    recipe = workloads(read_bound(run / "apps.toml", meta["apps_sha256"]))
    if recipe[name] != original or meta["agent_sha256"] != digest or meta["state"] != "complete":
        raise ValueError("Application workload or candidate changed: " + name)
    phase = run / name / "block"
    key = cohort_audit.group_key(meta, digest, verifier, run, [name])
    if key != reviewed["input_sha256"]:
        raise ValueError("Stale replay key: " + name)
    receipt = ref.parents[2] / "operations/cohort-audits" / ref.name / "groups" / (key + ".json")
    receipt_bytes = receipt.read_bytes()
    saved = json.loads(receipt_bytes)
    result = saved["result"]
    if (saved["key"] != key or sha(cohort_audit.encode(result)) != saved["result_sha256"]
            or result["agent_sha256"] != digest or result["verified_phase_sha256"] != reviewed["phase_sha256"]):
        raise ValueError("Invalid replay receipt: " + name)
    verified = cohort_audit.summarize(result, [name], digest)[name]
    if verified["verdict"] != row["verdict"]:
        raise ValueError("Ledger and archived verdict differ: " + name)
    for arm in ("baseline", "block"):
        key = name + "/" + arm
        if reviewed["phase_sha256"][key] != meta["phases"][key]["files_sha256"]:
            raise ValueError("Reviewed phase mismatch: " + key)
    files = json.loads(read_bound(phase / "files.json", reviewed["phase_sha256"][name + "/block"]))
    summary = json.loads(read_bound(phase / "summary.json", files["summary.json"]))
    pairs = {policy_key(rule, event.get("decision_basis")) for event in summary["detections"]
             for rule in (event.get("algorithms") or [event["rule"]])}
    record.update(run=rid, receipt_sha256=sha(receipt_bytes), observations=sorted(pairs),
                  phase_sha256={arm: reviewed["phase_sha256"][name + "/" + arm] for arm in ("baseline", "block")},
                  tests=verified.get("tests"), blocked=verified.get("blocked"), paired=verified["raw_junit_both"],
                  outcome_changes=verified.get("outcome_changes", {}), new_failures=verified.get("new_failures", []))
    if "xml_occurrences" in verified:
        record["xml_occurrences"] = verified["xml_occurrences"]
    if worker_java:
        record["worker_options"] = worker_options.inspect(worker_java, run, name, meta, reviewed["phase_sha256"])
    return record


def sample_records(ref, cohort, originals, ledger, digest, worker_java):
    """Recheck completed supplemental pairs under their recorded recipe and the original upstream revision."""
    store = ref.parents[1] / "jvm-evidence"
    cache = ref.parents[2] / "operations/cohort-audits" / ref.name
    audit = cohort_audit.CohortAudit(ref, cohort, store, cache)
    verifier = cohort_audit.evidence.verifier_sha256()
    samples = {}
    for name, formal in ledger["applications"].items():
        for attempt in formal.get("attempts", []):
            if attempt.get("state") != "complete" or attempt.get("reason") != "different-workload":
                continue
            run = attempt["run"]
            if not RUN.fullmatch(run) or not KEY.fullmatch(name):
                raise ValueError("Invalid supplemental run selection")
            directory = store / run
            meta = json.loads((directory / "run.json").read_bytes())
            definition = workloads(read_bound(directory / "apps.toml", meta["apps_sha256"]))[name]
            if (definition == originals[name] or meta["agent_sha256"] != digest or meta["state"] != "complete"
                    or name not in meta["selected_apps"]):
                raise ValueError("Supplemental run changed: " + run)
            if (not {"baseline", "block"}.issubset(meta["selected_arms"])
                    or any(definition.get(k) != originals[name].get(k) for k in ("repo", "ref"))):
                continue
            key = cohort_audit.group_key(meta, digest, verifier, directory, [name])
            result, _ = audit.reviewed(run, [name], key, {"candidate": digest})
            summary = cohort_audit.summarize(result, [name], digest)[name]
            selection = dict(run=run, input_sha256=key, phase_sha256=result["verified_phase_sha256"])
            record = application(ref, definition, name, dict(summary, run=run, batch_state="complete"),
                                 selection, verifier, digest, worker_java)
            record.update(application=name, workload_sha256=meta["apps_sha256"],
                          selection_sha256=stages.workload_identity(definition, meta), description=definition["what"])
            samples[f"sample/{name}/{run}"] = record
    return samples


def smoke_inputs(ref, app, digest):
    """Recover only URI inputs associated with the independently attributed public smoke-test fixtures."""
    path = ref / "checks/spring-boot-credential-observations/source-fixtures.json"
    if not path.is_file() or not app.get("paired"):
        return {}
    saved = json.loads(path.read_bytes())
    if saved["candidate_sha256"] != digest or saved["source_run"] != app["run"]:
        return {}
    phase = ref.parents[1] / "jvm-evidence" / app["run"] / "spring-boot/block"
    manifest = json.loads((phase.parents[1] / "run.json").read_bytes())
    files = json.loads(read_bound(phase / "files.json", manifest["phases"]["spring-boot/block"]["files_sha256"]))
    if files["events.jsonl"] != saved["event_stream_sha256"]:
        raise ValueError("Spring Boot observations refer to a different event stream")
    events = read_bound(phase / "events.jsonl", saved["event_stream_sha256"]).splitlines()
    inputs = {}
    for line, sources in saved["matched_fixture_lines_by_event_line"].items():
        if not sources or not (1 <= int(line) <= len(events)):
            raise ValueError("Unattributed smoke fixture")
        event = json.loads(events[int(line) - 1])
        if (event["algorithm"] != "request_default_credential" or event["details"]["mechanism"] != "basic"
                or event["details"]["credentialId"] != "activemq-admin-default"):
            raise ValueError("Unsupported smoke fixture")
        uri = base64.b64encode(event["request"]["uri"].encode()).decode()
        inputs[uri + "|basic"] = event["details"]["credentialId"]
        inputs[uri + "|empty"] = "-"
    return inputs


def classify_smoke(java, jar, inputs):
    if not inputs:
        return {}
    keys = sorted(inputs)
    return dict(zip(keys, invoke(java, jar, keys, "smoke"), strict=True))


def freeze(args):
    ref = args.reference.resolve(strict=True)
    jar = ref / "ohmyrasp-agent-all.jar"
    digest = sha(jar.read_bytes())
    checks = ref / "checks"
    ledger_raw = (checks / "application-set.json").read_bytes()
    ledger = json.loads(ledger_raw)
    if digest != ledger["candidate_sha256"]:
        raise ValueError("Application ledger belongs to a different JAR")
    recipe = workloads(read_bound(checks / "complete-applications/workloads.toml", ledger["workload_manifest_sha256"]))
    cohort = json.loads(read_bound(args.cohort, ledger["cohort_source_sha256"]))
    names = [row["app"] for row in cohort["applications"]]
    if len(names) != len(set(names)) or set(names) != set(ledger["applications"]) or not set(names) <= recipe.keys():
        raise ValueError("Incomplete application inventory")
    review = ledger["offline_review"]
    cases = {}
    for name, row in ledger["applications"].items():
        reviewed = review["rows"].get(name)
        cases["app/" + name] = application(ref, recipe[name], name, row, reviewed, review["verifier_sha256"], digest,
                                            args.java if args.inspect_workers else None)
    path = checks / "retained-policy-comparison/comparison.json"
    policy_sha, info = policy_comparison.read(path, lambda n: n, set(), {})
    if policy_sha != digest:
        raise ValueError("Advisory reference belongs to a different JAR")
    document = json.loads(read_bound(path, info["reportSha"]))
    runner_cases = policy_comparison.recovery(path, document)
    for name, case in document["cohort"].items():
        observations = case["observations"]
        cases["advisory/" + name] = {
            "status": case["original_runner_status"], "shared_sources": any(x["shared"] for x in observations),
            "observations": sorted({policy_key(x["rule"], x["basis"]) for x in observations}),
        }
        if name in runner_cases:
            cases["advisory/" + name]["historical_runner"] = {
                "jar_sha256": document["archived_jar_sha256"], "fingerprint": runner_cases[name]["fingerprint"],
                "setup_output_verified": "setup_output_sha256" in runner_cases[name],
            }
    samples = {}
    if args.include_samples:
        samples = sample_records(ref, args.cohort, recipe, ledger, digest, args.java if args.inspect_workers else None)
    keys = {key for group in (cases, samples) for record in group.values() for key in record["observations"]}
    expected = policy_table(args.java, jar, keys)
    for row in document["policy_comparisons"]:
        index = 4 + 2 * row["request"] + row["host_outside_blocks"]
        if (row["engine"] == "primary"
                and expected[policy_key(row["rule"], row["basis"])][str(index)] != row["candidate"]):
            raise ValueError("Reference policy differs from retained policy receipt")
    smoke = smoke_inputs(ref, cases.get("app/spring-boot", {}), digest)
    if classify_smoke(args.java, jar, smoke) != smoke:
        raise ValueError("Reference classifier differs from retained Spring Boot observations")
    jetty = None
    if args.jetty_history:
        if "jetty" not in recipe or jetty_fixture.CASE not in cases:
            raise ValueError("Jetty is missing from the original application roster")
        jetty = jetty_fixture.freeze(args.jetty_history, jar, args.java, recipe["jetty"]["ref"])
    if sha(jar.read_bytes()) != digest:
        raise ValueError("Reference JAR changed while freezing evidence")
    data = cohort_audit.encode(dict(schema=1, reference_sha256=digest, application_ledger_sha256=sha(ledger_raw),
                                    advisory_report_sha256=info["reportSha"], cases=cases, samples=samples, expected=expected, smoke=smoke, jetty=jetty))
    folder = args.output_dir or checks / "offline-acceptance"
    project_storage.guard_output(folder, "candidates")
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / (sha(data) + ".json")
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
        tmp.write(data)
    os.replace(tmp.name, target)
    print(target)


def run_checks(checks):
    """Run independent readers in parallel, keeping the selection and output order fixed."""
    def timed(check):
        start = time.monotonic()
        result = check()
        return result, round(time.monotonic() - start, 3)

    # The servlet reader can use two JVMs. Keep the total to four, including
    # during a full replay. Each reader owns its own temporary files.
    results, timings = {}, {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {name: pool.submit(timed, check) for name, check in checks.items()}
        for name, future in futures.items():
            results[name], timings[name] = future.result()
    return results, timings


def check(args, *, return_report=False):
    start = time.monotonic()
    reader = acceptance_diff.environment(args.java)
    fixture = json.loads(read_bound(args.pack, args.pack.stem))
    if fixture["schema"] != 1:
        raise ValueError("Unsupported evidence pack version")
    jar = args.jar.resolve(strict=True)
    digest = sha(jar.read_bytes())
    same = digest == fixture["reference_sha256"]
    measured, supplemental = {}, {}
    snapshot = getattr(args, "measurements", None)
    if snapshot:
        # One alias can exercise multiple JARs. A receipt is useful only to its exact measured artifact.
        evidence = json.loads(read_bound(snapshot, snapshot.stem))
        if evidence["reference_sha256"] == digest:
            measured = application_measurements.validate(evidence, fixture, digest)
            supplemental = application_measurements.supplemental_rows(evidence, digest)
    printed = runner_findings.validate(fixture)
    samples = fixture.get("samples", {})
    cases = dict(fixture["cases"])
    stage = getattr(args, "stage", None)
    examples = stage in (None, "examples")
    recordings = stage in (None, "recordings")
    components = stage in (None, "components")
    group = getattr(args, "group", None)
    if group:
        prefix = "app/" if group == "applications" else "advisory/"
        cases = {key: record for key, record in cases.items() if key.startswith(prefix)}
    revision, paths, priority = None, [], []
    if getattr(args, "changed", False):
        revision, paths = acceptance_layers.changed_files(args.base)
        priority = acceptance_layers.impact(fixture, paths)
    if args.case:
        available = {**cases, **samples}
        cases = {key: available[key] for key in args.case}
    jetty = fixture.get("jetty")
    check_jetty = (jetty and jetty_fixture.CASE in cases
                   and args.rule in (None, jetty_fixture.RULE, jetty_fixture.RECORDED, "file_script_write"))
    if args.rule:
        extended = acceptance_layers.for_rule(fixture, args.rule)
        matching = {k for k, outcomes in fixture["expected"].items()
                    if k.partition("|")[0] == args.rule or outcomes[policy_comparison.SCENARIOS[0]][1] == args.rule}
        cases = {name: dict(case, observations=[k for k in case["observations"] if k in matching])
                 for name, case in cases.items() if matching.intersection(case["observations"])
                 or name in extended or (check_jetty and name == jetty_fixture.CASE)}
        if not cases:
            raise ValueError("No retained observation for the requested rule")
    if not cases:
        raise ValueError("No selected cases")
    compare = getattr(args, "compare_to", None)
    if compare and (args.case or args.rule or group or stage):
        raise ValueError("Cross-build comparison requires the complete pack")
    previous = acceptance_diff.previous(compare) if compare else None
    publish = getattr(args, "publish", False)
    store_report = publish or getattr(args, "seal", False)
    if store_report and (args.case or args.rule or group or stage or "detectors" not in fixture):
        raise ValueError("Only a full layered check can be published")
    if not recordings:
        cases = {name: dict(row, observations=[]) for name, row in cases.items()}
    store = getattr(args, "jvm_store", None)
    if store is None:
        pack_folder = args.pack.resolve().parent
        store = pack_folder.parent.parent.parent.parent / "jvm-evidence"
    smoke = fixture["smoke"] if recordings and "app/spring-boot" in cases else {}
    if args.rule and args.rule != "request_default_credential":
        smoke = {}
    checks = {}
    if components:
        if fixture.get("servlet") and cases.keys() & fixture["servlet"]["cases"].keys():
            checks["servlet"] = partial(servlet_controls.replay, args.java, jar, fixture["servlet"], store, cases, args.rule)
        checks["archive_reads"] = partial(archive_reads.replay, args.java, jar, fixture, cases, args.rule)
    if examples:
        checks["request_controls"] = partial(request_rule_controls.replay, args.java, jar, store, fixture, cases, args.rule)
    if examples or recordings:
        checks["classifier"] = partial(
            detector_replay.replay, args.java, jar, fixture, cases, args.rule,
            include_unassigned=not args.case and not group, sources=stages.classifier_sources(stage))
    if recordings:
        keys = {key for case in cases.values() for key in case["observations"]}
        checks["policy"] = partial(policy_table, args.java, jar, keys)
    if smoke:
        checks["smoke"] = partial(classify_smoke, args.java, jar, smoke)
    if components and check_jetty:
        checks["jetty"] = partial(jetty_fixture.replay, args.java, jar, jetty)

    values, timings = run_checks(checks)
    servlet = values.get("servlet", {})
    archive_hooks = values.get("archive_reads", {})
    controls = values.get("request_controls", {})
    classifiers, details = values.get("classifier", ({}, {}))
    current = values.get("policy", {})
    observed = values.get("smoke", {})
    classifier_changes = {key: {"reference": expected, "candidate": observed[key]}
                          for key, expected in smoke.items() if observed[key] != expected}
    hook_differences = []
    hook_events_changed = False
    if "jetty" in values:
        outcomes, emitted = values["jetty"]
        hook_events_changed = jetty_fixture.differ(jetty["expected_events"], emitted)
        for i, (expected, actual) in enumerate(zip(jetty["expected"], outcomes, strict=True)):
            if actual != expected:
                hook_differences.append(dict(write=i + 1, expected=expected, candidate=actual))
    if sha(jar.read_bytes()) != digest:
        raise ValueError("Candidate JAR changed during replay")
    changes = {key: {i: {"reference": fixture["expected"][key][i], "candidate": v}
                     for i, v in states.items() if fixture["expected"][key][i] != v}
               for key, states in current.items()}
    unknown = {key for key, states in current.items() if any(not value[0] for value in states.values())}
    results = {}
    for name, record in cases.items():
        pairs = record["observations"]
        observation = measured.get(name)
        if observation is None and same and name.startswith(("app/", "sample/")):
            observation = record
        behavior = application_measurements.behavior(observation, digest)
        gradle = record.get("gradle_identities")
        workers = record.get("worker_options")
        changed = [key for key in pairs if changes[key]]
        policy = "changed" if changed else ("equal" if pairs else "no-input")
        results[name] = dict(policy=policy, behavior=behavior, reference_status=record["status"],
                             reference_run=record.get("run"), rules=sorted({k.partition("|")[0] for k in pairs}),
                             comparisons=len(policy_comparison.SCENARIOS) * len(pairs), changed_pairs=changed,
                             shared_sources=record.get("shared_sources", False))
        if name in printed:
            found = printed[name]["decisions"]
            results[name]["runner_findings"] = {key: found[key] for key in pairs if key in found}
        # Application outcomes cannot answer a question about one particular rule.
        if name in supplemental and not args.rule:
            results[name]["measured_samples"] = supplemental[name]
        if name in measured and observation["paired"]:
            results[name].update(measured_run=observation["run"], measured_tests=observation["tests"],
                                 measured_blocks=observation["blocked"], measured_status=observation["status"])
        unknown_pairs = sorted(unknown.intersection(pairs))
        if unknown_pairs:
            results[name]["unknown_pairs"] = unknown_pairs
        results[name]["replay_status"] = "unknown-rule" if unknown_pairs and not changed else policy
        if name.startswith("sample/"):
            results[name].update(scope="supplemental", workload_sha256=record["workload_sha256"],
                                 description=record["description"])
        elif name.startswith("app/") and samples:
            related = {k: dict(tests=v.get("tests"), verdict=v["status"]) for k, v in samples.items()
                       if v["application"] == name.removeprefix("app/")}
            if related:
                results[name]["reference_supplemental_runs"] = related
        if gradle:
            results[name]["reference_gradle_identities"] = gradle
        if workers:
            results[name]["reference_worker_options"] = workers
        if "historical_application" in record:
            archived = record["historical_application"]
            results[name]["historical_application"] = dict(
                archived, findings={k: v for k, v in archived["findings"].items() if k in pairs})
            results[name]["reference_observations"] = sorted(set(record["reference_observations"]).intersection(pairs))
        if "historical_runner" in record:
            results[name]["historical_runner"] = record["historical_runner"]
        if record.get("paired"):
            results[name].update(reference_tests=record["tests"], reference_blocks=record["blocked"])
            if "xml_occurrences" in record:
                results[name]["reference_xml_occurrences"] = record["xml_occurrences"]
            if "outcome_changes" in record:
                results[name].update(reference_outcome_changes=record["outcome_changes"],
                                     reference_new_failures=record["new_failures"])
    if "app/spring-boot" in results:
        row = results["app/spring-boot"]
        row["credential_classifier"] = dict(comparisons=len(smoke), changed=len(classifier_changes),
                                           differences=classifier_changes)
        if classifier_changes:
            row["replay_status"] = "changed"
        elif smoke and row["replay_status"] == "no-input":
            row["replay_status"] = "equal"
    if "jetty" in values:
        row = results[jetty_fixture.CASE]
        if hook_differences or hook_events_changed:
            row["replay_status"] = "changed"
        elif jetty["expected"] and row["replay_status"] == "no-input":
            row["replay_status"] = "equal"
        row["fixture_write_hook"] = dict(
            rule=jetty_fixture.RULE, comparisons=len(jetty["expected"]), differences=hook_differences,
            expected_events=jetty["expected_events"], candidate_events=emitted,
            driver_sha256=sha(jetty_fixture.DRIVER.read_bytes()))
    for name, receipt in archive_hooks.items():
        results[name]["archive_read_hook"] = receipt
    for name, receipt in controls.items():
        results[name]["request_rule_controls"] = receipt
    acceptance_layers.combine(results, changes, classifiers, servlet)
    replay_counts = Counter(row["replay_status"] for row in results.values())
    report = dict(replay_counts=dict(replay_counts), gate=args.gate, candidate_sha256=digest, reference_sha256=fixture["reference_sha256"],
                  harness_sha256=sha((HERE / "OfflinePolicy.java").read_bytes()),
                  pack_sha256=args.pack.stem, seconds=round(time.monotonic() - start, 3),
                  distinct_comparisons=len(current) * len(policy_comparison.SCENARIOS), policy_counts=dict(Counter(v["policy"] for v in results.values())),
                  behavior_counts=dict(Counter(v["behavior"] for v in results.values())),
                  changes={k: v for k, v in changes.items() if v}, cases=results)
    if measured:
        report["measurements_sha256"] = snapshot.stem
    if "application_history_archive_sha256" in fixture:
        report["application_history_archive_sha256"] = fixture["application_history_archive_sha256"]
    if acceptance_diff.environment(args.java) != reader:
        raise ValueError("Offline readers changed during replay")
    report.update(layers_schema=1, reader_sha256=reader, timings=timings, classifiers=details,
                  selection="rule" if args.rule else "case" if args.case else group or "all",
                  layer_counts={name: dict(Counter(v["layers"][name]["status"] for v in results.values()))
                                for name in ("policy", "detector", "hook")})
    if stage:
        report.update(stage=stage, selection="stage", stage_counts=stages.counts(results, stage))
    if revision:
        report["impact"] = dict(base=revision, changed_files=len(paths), priority=priority, checked=len(results))
    if previous:
        checksum, before = previous
        report["comparison"] = dict(acceptance_diff.compare(before, report), previous_report_sha256=checksum)
    if return_report:
        return report
    data = cohort_audit.encode(report)
    if store_report:
        acceptance_layers.publish(report, jar, data, current=publish)
    if getattr(args, "summary", False):
        summary = acceptance_layers.summary(report)
        if store_report:
            summary["report_sha256"] = sha(data)
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(data.decode(), end="")
    if details.get("changes"):
        return 1
    if stage:
        return stages.exit_code(report["stage_counts"])
    status = acceptance_layers.gate(results, args.gate)
    if status is not None:
        return status
    if args.gate == "replay":
        return 2 if replay_counts["no-input"] or replay_counts["unknown-rule"] else 0
    if any(stages.sample_status(v.get("measured_samples", {})) == "changed" for v in results.values()):
        return 1
    return stages.exit_code(stages.counts(results, "full"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("freeze", help="Prepare an immutable local pack from one reference archive")
    make.add_argument("reference", type=Path)
    make.add_argument("--jetty-history", type=Path, metavar="CORPUS_TAR_ZST",
                      help="Verify and freeze Devin's Jetty lifecycle regression with the reference JAR")
    make.add_argument("--cohort", required=True, type=Path, help="Original application roster pinned by the audit")
    make.add_argument("--output-dir", type=Path)
    make.add_argument("--include-samples", action="store_true", help="Include separately selectable, verified supplemental application runs")
    make.add_argument("--inspect-workers", action="store_true", help="Verify recorded Surefire and Gradle test-worker launch options")
    measure = sub.add_parser("measure", help="Seal paired application results separately from fixed replay inputs")
    measure.add_argument("pack", type=Path, help="Immutable comparison pack in the reference archive")
    measure.add_argument("candidate", type=Path, help="Directory of a sealed JAR and its reviewed application ledger")
    measure.add_argument("--cohort", type=Path, help="Verify and include same-revision supplemental pairs from this cohort")
    measure.add_argument("--reuse", type=Path, help="Reuse worker and Gradle evidence for unchanged verified phases")
    run = sub.add_parser("check", help="Check all rows or selected case IDs within one wall-clock deadline",
                         epilog=f"Wall-clock budget {DEADLINE}s per invocation. Exit 0 = selected gate passed, "
                                "1 = changed projection or failing measured behavior, 2 = insufficient evidence "
                                "for the selected gate, 3 = invalid input, timeout or unavailable harness.")
    run.add_argument("pack", type=Path)
    run.add_argument("--jar", type=Path, default=HERE.parents[1] / "java-agent/agents/all/build/libs/ohmyrasp-agent-all.jar",
                     help="Agent JAR to test (default: the local build output, no rebuild)")
    run.add_argument("--summary", action="store_true", help="Print a compact summary without raw case data")
    run.add_argument("--measurements", type=Path, help="Use this sealed behavior snapshot only for its measured JAR")
    run.add_argument("--compare-to", type=Path, help="Highlight differences from a sealed full report or latest-layers.json")
    output = run.add_mutually_exclusive_group()
    output.add_argument("--publish", action="store_true", help="Save the full report and update the local dashboard")
    output.add_argument("--seal", action="store_true", help="Save an immutable comparison reference without changing the dashboard")
    run.add_argument("--jvm-store", type=Path, help="Retained JVM object store for servlet API dependencies")
    run.add_argument("--base", default="HEAD", help="Compare the worktree to this revision for --changed")
    focus = run.add_mutually_exclusive_group()
    focus.add_argument("--verify", choices=verification_plan.QUESTIONS,
                       help="Start with small checks and stop when the selected question is answered")
    run.add_argument("--record", action="store_true", help="Save this selective verification in the local history")
    focus.add_argument("--stage", choices=stages.STAGES,
                       help="Check one stage. Full reads existing measured results without launching applications")
    focus.add_argument("--gate", choices=("behavior", "replay", "detector", "hook", "rule-controls"), default="behavior",
                     help="Require measured behavior (default), replayable inputs, complete detector inputs, hook evidence or independent request assertions")
    selection = run.add_mutually_exclusive_group()
    selection.add_argument("--all", action="store_true", help="Check every formal case (default)")
    selection.add_argument("--group", choices=("applications", "advisories"), help="Check a single cohort")
    selection.add_argument("--changed", action="store_true", help="Identify likely affected cases and check the full set")
    selection.add_argument("--rule", help="Select comparisons for one observed rule or canonical ID")
    selection.add_argument("--case", action="append",
                           help="CVE, bulletin number, dashboard ID, app/NAME, advisory/NAME or sample/APP/RUN (repeatable)")
    for cmd in (make, measure, run):
        cmd.add_argument("--java", default="java", help="JDK java executable with source-file launch support")
    args = parser.parse_args()
    if args.command == "freeze":
        freeze(args)
        return 0
    if args.command == "measure":
        application_measurements.freeze(args, application, read_bound, sample_records)
        return 0
    args.case = analysis_catalogue.resolve_cases(args.case, HERE.parents[1])
    if args.verify:
        return verification_plan.verify(args, check, read_bound)
    if args.record:
        parser.error("--record requires --verify")
    return check(args)


def bounded_command(argv, seconds):
    proc = subprocess.Popen(argv, start_new_session=True)
    try:
        return proc.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        print(json.dumps({"status": "timeout", "seconds": seconds}), flush=True)
        return 3


if __name__ == "__main__":
    try:
        if sys.argv[1:2] == ["check"]:
            sys.exit(bounded_command([sys.executable, __file__, "_check", *sys.argv[2:]], DEADLINE))
        if sys.argv[1:2] == ["_check"]:
            sys.argv[1] = "check"
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as exc:
        print(f"Offline acceptance unavailable: {exc}", file=sys.stderr)
        sys.exit(3)
