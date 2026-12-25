"""Compare full quick checks under the same inputs and readers, without changing either verdict."""
from collections import defaultdict
import json
from pathlib import Path
import shutil

from cohort_audit import digest, encode
from coverage_data import valid_sha

HERE = Path(__file__).resolve().parent
READERS = ("analysis_catalogue.py", "verification_plan.py", "stages.py", "protection_result.py", "runner_findings.py",
           "request_rule_controls.py", "RequestRuleControls.java", "application_measurements.py", "junit_inputs.py",
           "archive_reads.py", "offline_acceptance.py", "acceptance_layers.py", "acceptance_diff.py", "detector_replay.py",
           "jetty_fixture.py", "servlet_controls.py", "OfflinePolicy.java", "JettyFixtureWrites.java",
           "ServletControls.java", "detector_fields.py", "detector_operands.py", "protocol_types.py", "ProtocolTypes.java",
           "../../java-agent/scripts/evidence/evidence_probe.py", "../../java-agent/scripts/evidence/EvidenceProbe.java")


def environment(java):
    files = {name: digest((HERE / name).read_bytes()) for name in READERS}
    executable = shutil.which(java)
    if executable:
        release = Path(executable).resolve().parents[1] / "release"
        if release.is_file():
            files["jdk-release"] = digest(release.read_bytes())
    return digest(encode(files))


def previous(path):
    if path.name == "latest-layers.json":
        pointer = json.loads(path.read_bytes())
        if pointer["schema"] != 1 or not valid_sha(pointer["report_sha256"]):
            raise ValueError("Invalid comparison pointer")
        path = path.with_name("layers-" + pointer["report_sha256"] + ".json")
    checksum = path.stem.removeprefix("layers-")
    data = path.read_bytes()
    if not valid_sha(checksum) or digest(data) != checksum:
        raise ValueError("Invalid comparison report digest")
    return checksum, json.loads(data)


def signature(report, row, layer):
    """Distinguish different failures of the same case even when their counts are equal."""
    if layer == "policy":
        return {k: report["changes"][k] for k in row["changed_pairs"]}
    if layer == "detector":
        return [row.get("request_rule_controls", {}).get("failed", []),
                row.get("credential_classifier", {}).get("differences", {}),
                {k: report["classifiers"]["changes"][k] for k in row.get("classifier_changed_inputs", [])}]
    return [row.get("archive_read_hook"), row.get("fixture_write_hook"), row.get("servlet_controls")]


def compare(prior, current):
    if (prior["selection"] != "all" or current["selection"] != "all"
            or not valid_sha(prior["candidate_sha256"])
            or prior["cases"].keys() != current["cases"].keys()
            or any(prior[k] != current[k] for k in ("layers_schema", "pack_sha256", "reference_sha256", "reader_sha256"))):
        raise ValueError("Comparison requires the same complete pack, readers and JDK release")
    outcome = defaultdict(list)
    for case, after in current["cases"].items():
        before = prior["cases"][case]
        for layer in ("policy", "detector", "hook"):
            prior_layer, current_layer = before["layers"][layer], after["layers"][layer]
            if any(prior_layer[k] != current_layer[k] for k in ("comparisons", "sources", "rules")):
                raise ValueError("Comparison scope changed for " + case)
            old, new = prior_layer["status"], current_layer["status"]
            if new == old == "changed":
                same = signature(prior, before, layer) == signature(current, after, layer)
                key = "persistent" if same else "different_failure"
            elif old == new:
                continue
            elif new == "changed":
                key = "new_failure"
            elif new != "equal":
                key = "inconclusive"
            else:
                key = "fixed" if old == "changed" else "new_evidence"
            outcome[key].append(dict(case=case, layer=layer, before=prior_layer["differences"],
                                     after=current_layer["differences"]))
    return dict(previous_candidate_sha256=prior["candidate_sha256"], transitions=dict(outcome))
