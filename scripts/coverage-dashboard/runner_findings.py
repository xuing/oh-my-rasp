"""Recover only normalized decisions printed by the exact archived handoff runs."""
from collections import Counter, defaultdict
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile

from cohort_audit import digest, encode
from coverage_data import valid_sha
import policy_comparison
import project_storage

ACTIONS = {"block", "log", "monitor"}


def detections(raw):
    """A failure handler can print a record twice. Yield each original event once."""
    seen = set()
    for line in raw.splitlines():
        try:
            row = json.loads(line)
        except (UnicodeError, ValueError):
            continue
        if not isinstance(row, dict) or (row.get("event") != "ohmyrasp-detection" and row.get("kind") != "detection"):
            continue
        token = digest(encode(row))
        if token in seen:
            continue
        seen.add(token)
        details = row.get("details", {})
        if not isinstance(details, dict) or row.get("action") not in ACTIONS or not row.get("hook"):
            raise ValueError("Invalid runner detection")
        yield row


def observations(raw):
    """Never reconstruct missing fields or export payloads."""
    counts = defaultdict(Counter)
    for row in detections(raw):
        rule, basis = policy_comparison.pair(dict(rule=row.get("algorithm"), basis=row.get("details", {}).get("decision_basis")))
        counts[rule + "|" + (basis or "")][row["action"]] += 1
    return {key: dict(value) for key, value in counts.items()}


def archive_members(path, checksum):
    """Read summaries and logs as data only, never extracting an archive path to the filesystem."""
    path = Path(path)
    if not valid_sha(checksum) or project_storage.file_digest(path) != checksum:
        raise ValueError("Runner archive checksum mismatch")
    blobs = {}
    remaining = 128 << 20
    with subprocess.Popen(["zstd", "-dcq", "--", path], stdout=subprocess.PIPE) as proc:
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as stream:
                for item in stream:
                    if not item.isfile() or not item.name.endswith(("/summary.json", ".log")):
                        continue
                    name = PurePosixPath(item.name)
                    if name.is_absolute() or ".." in name.parts or name in blobs or not 0 <= item.size <= remaining:
                        raise ValueError("Ambiguous or oversized archived runner output")
                    remaining -= item.size
                    blobs[name] = stream.extractfile(item).read()
            while proc.stdout.read(1 << 20):
                pass
        except BaseException:
            proc.kill()
            raise
    if proc.returncode or project_storage.file_digest(path) != checksum:
        raise ValueError("Unreadable or changed runner archive")
    return blobs


def collect(blobs, shards, recovery, fixture):
    """Match the full shard set, exact script/build fingerprints, statuses and each declared sibling log."""
    summaries = set()
    outputs = set()
    found = {}
    for path, raw in blobs.items():
        if path.name != "summary.json" or (key := digest(raw)) not in shards:
            continue
        if key in summaries:
            raise ValueError("Duplicate handoff summary")
        summaries.add(key)
        for item in json.loads(raw)["results"]:
            name = item["script"]
            case = "advisory/" + name
            saved = recovery["cases"][name]
            historical = fixture["cases"][case]["historical_runner"]
            expected = path.parent / "logs" / (name.replace("/", "__") + ".log")
            if (case in found or expected in outputs or item["log_file"] != "/" + str(expected)
                    or expected not in blobs or saved["shard_sha256"] != key
                    or item["fingerprint"] != historical["fingerprint"] or saved["fingerprint"] != item["fingerprint"]
                    or item["status"] != fixture["cases"][case]["status"]
                    or historical["jar_sha256"] != recovery["historical_jar_sha256"]):
                raise ValueError("Unbound archived runner output for " + name)
            outputs.add(expected)
            log = blobs[expected]
            if historical.get("setup_output_verified") and digest(log) != saved["setup_output_sha256"]:
                raise ValueError("Setup boundary log changed")
            found[case] = dict(summary_sha256=key, log_sha256=digest(log), fingerprint=item["fingerprint"],
                               status=item["status"], decisions=observations(log))
    if summaries != set(shards) or found.keys() != {n for n in fixture["cases"] if n.startswith("advisory/")}:
        raise ValueError("Incomplete original runner inventory")
    return found


def validate(fixture):
    proof = fixture.get("runner_findings")
    if proof is None:
        return {}
    names = {n for n in fixture["cases"] if n.startswith("advisory/")}
    if (proof["schema"] != 1 or not valid_sha(proof["archive_sha256"]) or not valid_sha(proof["jar_sha256"])
            or set(proof["cases"]) != names or not all(valid_sha(h) for h in proof["shards"])
            or {row["summary_sha256"] for row in proof["cases"].values()} != set(proof["shards"])):
        raise ValueError("Incomplete archived runner proof")
    for name, row in proof["cases"].items():
        original = fixture["cases"][name]
        runner = original["historical_runner"]
        if (runner["jar_sha256"] != proof["jar_sha256"] or runner["fingerprint"] != row["fingerprint"]
                or row["status"] != original["status"] or not valid_sha(row["log_sha256"])
                or set(row["decisions"]) - set(original["observations"])):
            raise ValueError("Archived runner identity changed")
        for key, actions in row["decisions"].items():
            if (key not in fixture["expected"] or not actions or not actions.keys() <= ACTIONS
                    or any(type(n) is not int or n < 1 for n in actions.values())):
                raise ValueError("Invalid archived decision count")
    return proof["cases"]


def attach(fixture, checks, archive, checksum, java, handoff):
    from offline_acceptance import policy_table, read_bound

    source = checks / "retained-policy-comparison/comparison.json"
    doc = json.loads(read_bound(source, fixture["advisory_report_sha256"]))
    recovery_hash = doc["recovery_sha256"]
    if not valid_sha(recovery_hash):
        raise ValueError("Invalid recovery digest")
    recovery = json.loads(read_bound(checks / "advisory-observations" / (recovery_hash + ".json"), recovery_hash))
    if project_storage.file_digest(handoff) != recovery["historical_jar_sha256"]:
        raise ValueError("Wrong handoff JAR")
    rows = collect(archive_members(archive, checksum), doc["shard_sha256"], recovery, fixture)
    pairs = {key for row in rows.values() for key in row["decisions"]}
    expected = policy_table(java, handoff, pairs)
    ref = checks.parent / "ohmyrasp-agent-all.jar"
    if (expected != policy_table(java, ref, pairs) or project_storage.file_digest(ref) != fixture["reference_sha256"]
            or project_storage.file_digest(handoff) != recovery["historical_jar_sha256"]):
        raise ValueError("Check the historical and reference decisions before extending this comparison")
    for key, value in expected.items():
        if fixture["expected"].setdefault(key, value) != value:
            raise ValueError("Conflicting historical policy")
    for name, receipt in rows.items():
        original = fixture["cases"][name]
        original["observations"] = sorted(set(original["observations"]) | receipt["decisions"].keys())
    fixture["runner_findings"] = dict(schema=1, archive_sha256=checksum, jar_sha256=recovery["historical_jar_sha256"],
                                      shards=doc["shard_sha256"], cases=rows)
    validate(fixture)
