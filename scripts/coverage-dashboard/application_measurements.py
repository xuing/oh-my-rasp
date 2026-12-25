"""Bind independently measured application behavior to a fixed comparison cohort."""
import cohort_audit
from coverage_data import RUN, VERDICTS, valid_sha

GRADLE_IDENTITY_SCHEMA = 1
ARMS = ("baseline", "block")


def behavior(record, digest):
    """A verdict derives only from the original pair for the JAR under test."""
    if not record or record.get("paired") is not True or record["status"] == "incomplete":
        return "unverified"
    workers = record.get("worker_options")
    if workers and any(workers[arm]["mismatched_workers"] for arm in ARMS):
        return "worker-options-mismatch"
    gradle = record.get("gradle_identities")
    if (gradle and record.get("blocked") == 0
            and record["status"] in {"uncompared-tests", "different-outcomes", "differs", "detections"}
            and gradle.get("schema") == GRADLE_IDENTITY_SCHEMA and gradle["status"] == "different-display-labels"
            and gradle.get("matching_gradle_version") and gradle.get("executed_tasks_confirmed")
            and record.get("outcome_changes")
            and gradle.get("xml_outcome_changes_sha256") == cohort_audit.digest(cohort_audit.encode(record["outcome_changes"]))
            and gradle["candidate_sha256"] == digest and gradle["run"] == record["run"]
            and gradle["outcome_counts"] == {arm: {"SUCCESS": record["tests"]} for arm in ARMS}):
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
                or not valid_sha(record["receipt_sha256"]) or set(phases) != set(ARMS)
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
