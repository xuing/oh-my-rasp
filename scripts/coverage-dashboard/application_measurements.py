"""Bind independently measured application behavior to a fixed comparison cohort."""
import json

import cohort_audit
from coverage_data import RUN, VERDICTS, valid_sha
import worker_options

GRADLE_IDENTITY_SCHEMA = 1


def behavior(record, digest):
    """A verdict derives only from the original pair for the JAR under test."""
    if not record or record.get("paired") is not True or record["status"] == "incomplete":
        return "unverified"
    workers = record.get("worker_options")
    if workers and any(workers[arm]["mismatched_workers"] for arm in worker_options.ARMS):
        return "worker-options-mismatch"
    gradle = record.get("gradle_identities")
    if (gradle and record.get("blocked") == 0
            and record["status"] in {"uncompared-tests", "different-outcomes", "differs", "detections"}
            and gradle.get("schema") == GRADLE_IDENTITY_SCHEMA and gradle["status"] == "different-display-labels"
            and gradle.get("matching_gradle_version") and gradle.get("executed_tasks_confirmed")
            and record.get("outcome_changes")
            and gradle.get("xml_outcome_changes_sha256") == cohort_audit.digest(cohort_audit.encode(record["outcome_changes"]))
            and gradle["candidate_sha256"] == digest and gradle["run"] == record["run"]
            and gradle["outcome_counts"] == {arm: {"SUCCESS": record["tests"]} for arm in worker_options.ARMS}):
        return "matched-tests-different-labels"
    return record["status"]


def validate(snapshot, fixture, digest):
    names = {name for name in fixture["cases"] if name.startswith("app/")}
    if (snapshot["schema"] != 1 or snapshot["reference_sha256"] != digest
            or not valid_sha(snapshot["basis_ledger_sha256"])
            or snapshot["basis_ledger_sha256"] != fixture["application_ledger_sha256"]
            or not valid_sha(snapshot["application_ledger_sha256"])
            or set(snapshot["cases"]) != names):
        raise ValueError("Application measurements do not belong to this JAR and comparison cohort")
    rows = dict(snapshot["cases"])
    for key, item in snapshot.get("samples", {}).items():
        name = item["application"]
        if (key != f"sample/{name}/{item['run']}" or "app/" + name not in names
                or not valid_sha(item["workload_sha256"]) or key in rows
                or ("selection_sha256" in item and not valid_sha(item["selection_sha256"]))
                or item["run"] == rows["app/" + name].get("run")):
            raise ValueError("Unbound supplemental application run")
        rows[key] = item
    for name, record in rows.items():
        if record["status"] not in VERDICTS:
            raise ValueError("Invalid measured application verdict")
        if record["paired"] is False:
            if record["status"] not in {"incomplete", "not-run"}:
                raise ValueError("Unpaired application result: " + name)
            continue
        phases = record["phase_sha256"]
        if (record["paired"] is not True or not RUN.fullmatch(record["run"])
                or not valid_sha(record["receipt_sha256"]) or set(phases) != set(worker_options.ARMS)
                or not all(valid_sha(value) for value in phases.values())
                or any(type(record[k]) is not int or record[k] < 0 for k in ("tests", "blocked"))
                or record["worker_options"]["phase_sha256"] != phases):
            raise ValueError("Unbound application phases: " + name)
        gradle = record.get("gradle_identities")
        if gradle and (gradle["app"] != name[4:] or gradle["candidate_sha256"] != digest
                       or gradle["run"] != record["run"] or gradle["occurrences"]["block"] != record["tests"]
                       or any(gradle["arms"][arm]["phase_sha256"] != phases[arm] for arm in phases)):
            raise ValueError("Unbound Gradle identity: " + name)
    return snapshot["cases"]


def supplemental_rows(snapshot, digest):
    """Keep each supplemental pair separate, even if its verdict is better than the original."""
    results = {}
    for record in snapshot.get("samples", {}).values():
        if not record["paired"]:
            continue
        name = "app/" + record["application"]
        item = dict(
            workload_sha256=record["workload_sha256"], tests=record["tests"], blocked=record["blocked"],
            behavior=behavior(record, digest))
        if "selection_sha256" in record:
            item["selection_sha256"] = record["selection_sha256"]
        results.setdefault(name, {})[record["run"]] = item
    return results


def reference_ledger(checks, checksum):
    """An audit can advance the live ledger after its original bytes have been sealed."""
    if not valid_sha(checksum):
        raise ValueError("Invalid frozen application ledger digest")
    for file in (checks / "application-set.json", checks / "cohort-history" / ("application-set-" + checksum + ".json")):
        if file.is_symlink() or not file.resolve().is_relative_to(checks.resolve()):
            raise ValueError("Redirected application ledger")
        try:
            raw = file.read_bytes()
        except FileNotFoundError:
            continue
        if cohort_audit.digest(raw) == checksum:
            return json.loads(raw)
    raise ValueError("Missing or changed frozen application ledger")


def freeze(args, application, read_bound, sample_records):
    """Read the two ledgers once, then verify candidate receipts against the original recipe."""
    pack = args.pack.resolve(strict=True)
    fixture = json.loads(read_bound(pack, pack.stem))
    basis = fixture["application_ledger_sha256"]
    original = reference_ledger(pack.parents[1], basis)
    target = args.candidate.resolve(strict=True)
    checks = target / "checks"
    jar = target / "ohmyrasp-agent-all.jar"
    digest = cohort_audit.digest(jar.read_bytes())
    ledger_file = checks / "application-set.json"
    ledger_bytes = ledger_file.read_bytes()
    ledger = json.loads(ledger_bytes)
    review = ledger["offline_review"]
    verifier = cohort_audit.evidence.verifier_sha256()
    if (target.name != "sha256-" + digest or ledger["candidate_sha256"] != digest
            or original["candidate_sha256"] != fixture["reference_sha256"]
            or review["verifier_sha256"] != verifier
            or set(ledger["applications"]) != set(original["applications"])
            or any(ledger[k] != original[k] for k in ("cohort_source_sha256", "workload_manifest_sha256"))):
        raise ValueError("Incompatible ledger, cohort, workload manifest or verifier")
    recipe = cohort_audit.workloads(read_bound(checks / "complete-applications/workloads.toml",
                                               ledger["workload_manifest_sha256"]))
    prior = {}
    if args.reuse:
        old_snapshot = json.loads(read_bound(args.reuse, args.reuse.stem))
        prior = validate(old_snapshot, fixture, digest) | old_snapshot.get("samples", {})
    cases = {}
    for name, row in ledger["applications"].items():
        cases["app/" + name] = application(target, recipe[name], name, row, review["rows"].get(name), verifier, digest)
    samples = {}
    if args.cohort:
        read_bound(args.cohort, ledger["cohort_source_sha256"])
        samples = sample_records(target, args.cohort, recipe, ledger, digest, None)
    reader = worker_options.reader_digest()
    for key, record in (cases | samples).items():
        if not record["paired"]:
            continue
        old = prior.get(key, {})
        previous_pair = (old.get("receipt_sha256") == record["receipt_sha256"] and old.get("run") == record["run"]
                         and old["phase_sha256"] == record["phase_sha256"])
        if previous_pair:
            if "gradle_identities" in old:
                record["gradle_identities"] = old["gradle_identities"]
        if previous_pair and old["worker_options"]["reader_sha256"] == reader:
            record["worker_options"] = old["worker_options"]
        else:
            name = key.split("/")[1]
            run = target.parents[1] / "jvm-evidence" / record["run"]
            meta = json.loads((run / "run.json").read_bytes())
            phases = {name + "/" + arm: value for arm, value in record["phase_sha256"].items()}
            record["worker_options"] = worker_options.inspect(args.java, run, name, meta, phases)
    if worker_options.reader_digest() != reader:
        raise ValueError("Worker analysis changed during collection")
    snapshot = dict(schema=1, reference_sha256=digest, basis_ledger_sha256=basis,
                    application_ledger_sha256=cohort_audit.digest(ledger_bytes), cases=cases, samples=samples)
    validate(snapshot, fixture, digest)
    read_bound(ledger_file, snapshot["application_ledger_sha256"])
    read_bound(jar, digest)
    data = cohort_audit.encode(snapshot)
    path = checks / "offline-acceptance" / (cohort_audit.digest(data) + ".json")
    if path.exists():
        read_bound(path, path.stem)
    else:
        cohort_audit.publish(path, data, "candidates")
    print(path)
