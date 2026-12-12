#!/usr/bin/env python3
"""Recover abstract rule observations from existing historical files. No scenario script is evaluated."""
import argparse
from collections import Counter, defaultdict
import fcntl
import json
from pathlib import Path
import re
import subprocess
import tempfile

from offline_acceptance import policy_key, policy_table, read_bound, sha
import policy_comparison
import project_storage

NAMES = [f"ohmyrasp-agent-java{line}.jar" for line in (8, 11, 17, 21)]
CASE = re.compile(r"[\w.-]+/[\w.-]+\.sh")
LITERAL_DIR = re.compile(r"""\blogs/(vulhub-[\w.-]+-protected)(?=["'/\s])""")


SETUP_MARKERS = {
    "confluence/setup-boundaries.sh": "vulhub Confluence setup/license boundary probes passed",
    "jira/11581-setup-boundary-java8.sh": "vulhub Jira CVE-2019-11581 Java8 setup boundary passed",
}


def setup_output(archive, summary, row):
    """Read the historical runner output without extracting files or interpreting the text as commands."""
    log = Path(row["log_file"])
    if log.parent != summary.resolve().parent / "logs":
        raise ValueError("Unexpected runner log location")
    def member(path):
        return subprocess.check_output(["tar", "--zstd", "-xOf", archive, path.as_posix().lstrip("/")], timeout=30)
    if member(summary.resolve()) != summary.read_bytes():
        raise ValueError("Handoff and retained summary bytes differ")
    data = member(log)
    marker = SETUP_MARKERS[row["script"]].encode()
    if marker not in data.splitlines() or row["status"] != "passed":
        raise ValueError("Archived setup boundary did not report success")
    return sha(data)


def streams(text):
    """Recognize the literal paths and closed, positional directory templates used in the archived cohort."""
    out = {("logs", p + "/events.jsonl") for p in LITERAL_DIR.findall(text)}
    default = re.search(r'^work_dir="\$\{\w+:-/tmp/(ohmyrasp-[\w.-]+)\}"$', text, re.M)
    if (default and 'protected_logs="${work_dir}/protected-logs"' in text
            and 'protected_log="${protected_logs}/events.jsonl"' in text):
        out.add(("temporary", default[1] + "/protected-logs/events.jsonl"))
    if 'protected_log="${protected_dir}/events.jsonl"' not in text:
        return sorted(out)
    # Only literal first arguments of calls to the function that binds this variable are usable.
    function = re.search(r"^run_case\s*\(\)\s*\{(.*?)^\}", text, re.M | re.S)
    if not function:
        return sorted(out)
    body = function[1]
    values = re.findall(r'^run_case\s+"?([\w.-]+)"?(?=\s|$)', text.replace("\\\n", " "), re.M)
    for var in ("version", "slug", "suffix"):
        if f'local {var}="$1"' not in body:
            continue
        pattern = r'local protected_dir="logs/(vulhub-[\w.-]+-\$\{' + var + r'\}-[\w.-]+-protected)"'
        template = re.search(pattern, body)
        if template:
            out.update(("logs", template[1].replace("${" + var + "}", v) + "/events.jsonl") for v in values)
        elif (var == "suffix" and 'base_dir="logs/vulhub-opentsdb-java8"' in text
              and 'local protected_name="ohmyrasp-vulhub-opentsdb-${suffix}-protected"' in body
              and 'local protected_dir="${base_dir}/${protected_name}"' in body):
            out.update(("inventory", f"vulhub-opentsdb-java8/ohmyrasp-vulhub-opentsdb-{v}-protected/events.jsonl")
                       for v in values)
    return sorted(out)


def decisions(data):
    counts = Counter()
    for line in data.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("event") != "ohmyrasp-detection" and row.get("kind") != "detection":
            continue
        rule, basis, action = row["algorithm"], (row.get("details") or {}).get("decision_basis"), row["action"]
        policy_key(rule, basis)
        if action not in ("log", "block", "monitor"):
            raise ValueError("Invalid detection action")
        counts[rule, basis or "", action] += 1
    return [dict(algorithm=rule, decision_basis=basis or None, action=action, count=v)
            for (rule, basis, action), v in sorted(counts.items())]


def fingerprint(script, jars):
    # The historical runner binds the script contents and all four build outputs to a 96-bit prefix.
    suffix = "".join(f"{n}={jars[n]}\n" for n in NAMES).encode()
    return sha(script + b"\0" + suffix)[:24]


def save(path, data):
    if path.is_file() and path.read_bytes() == data:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(data)
    Path(stream.name).replace(path)


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def extend(args, directory):
    comparison = directory / "comparison.json"
    live = comparison.read_bytes()
    old = json.loads(live).get("original_report_sha256")
    original = read_bound(directory / ("original-" + old + ".json"), old) if old else live
    doc = json.loads(original)
    ref = args.candidate / "ohmyrasp-agent-all.jar"
    archived = args.historical_jars / ref.name
    if sha(ref.read_bytes()) != doc["candidate_sha256"] or sha(archived.read_bytes()) != doc["archived_jar_sha256"]:
        raise ValueError("Candidate or historical universal JAR mismatch")
    base_jars = {n: sha((args.historical_jars / n).read_bytes()) for n in NAMES}
    current_jars = {n: sha((args.candidate / "jars" / n).read_bytes()) for n in NAMES}
    inventory = json.loads(read_bound(args.inventory, doc["inventory_sha256"]))["historical_logs"]
    summaries = {sha(data): (p, json.loads(data)) for p in args.summary for data in [p.read_bytes()]}
    if sorted(summaries) != sorted(doc["shard_sha256"]):
        raise ValueError("Different original cohort shards")
    owners = defaultdict(set)
    cases = {}
    commit = subprocess.check_output(["git", "-C", args.repository, "rev-parse", "--verify", args.revision + "^{commit}"],
                                     text=True).strip()
    for digest, (summary_path, shard) in summaries.items():
        for row in shard["results"]:
            name = row["script"]
            if name in cases or not CASE.fullmatch(name) or name not in doc["cohort"]:
                raise ValueError("Unexpected original case")
            script = subprocess.check_output(["git", "-C", args.repository, "show",
                                              f"{commit}:java-agent/acceptance/vulhub/{name}"])
            if (fingerprint(script, base_jars) != row["fingerprint"]
                    or row["status"] != doc["cohort"][name]["original_runner_status"]):
                raise ValueError("Original runner fingerprint or status mismatch: " + name)
            cases[name] = dict(script_sha256=sha(script), fingerprint=row["fingerprint"], shard_sha256=digest,
                               matches_candidate=fingerprint(script, current_jars) == row["fingerprint"])
            if args.handoff and name in SETUP_MARKERS:
                cases[name]["setup_output_sha256"] = setup_output(args.handoff, summary_path, row)
            for location in streams(script.decode()):
                owners[location].add(name)
    if set(cases) != set(doc["cohort"]):
        raise ValueError("Missing original cases")
    needing = {n for n, case in doc["cohort"].items() if not case["observations"]}
    sources = []
    out = directory.parent / "advisory-observations"
    project_storage.guard_output(out, "candidates")
    for (kind, path), names in sorted(owners.items()):
        if not names.intersection(needing):
            continue
        if kind == "inventory":
            if path not in inventory:
                continue
            raw = encode(inventory[path])
            rows = inventory[path]["decisions"]
        else:
            root = args.logs if kind == "logs" else args.temporary
            source = root / path
            if not source.is_file():
                continue
            if not source.resolve().is_relative_to(root.resolve()):
                raise ValueError("Source outside evidence root")
            raw = source.read_bytes()
            rows = decisions(raw)
        content = sha(raw)
        target = out / "objects" / content
        if target.exists():
            read_bound(target, content)
        else:
            save(target, raw)
        sources.append(dict(kind=kind, path=path, sha256=content, owners=sorted(names), decision_groups=len(rows)))
        for row in rows:
            rule, basis = row["algorithm"], row.get("decision_basis")
            policy_key(rule, basis)
            if row["action"] not in ("log","block","monitor") or type(row["count"]) is not int or row["count"] <= 0:
                raise ValueError("Invalid retained decision")
            for name in names.intersection(needing):
                doc["cohort"][name]["observations"].append(dict(rule=rule, basis=basis, count=row["count"],
                    archived_action=row["action"], source=kind+"/"+path, shared=len(names)>1))
    pairs = {policy_key(x["rule"], x["basis"]) for case in doc["cohort"].values() for x in case["observations"]}
    before = policy_table(args.java, archived.resolve(), pairs)
    after = policy_table(args.java, ref.resolve(), pairs)
    for row in doc["policy_comparisons"]:
        key = policy_key(row["rule"], row["basis"])
        i = str(4*(row["engine"]=="primary") + 2*row["request"] + row["host_outside_blocks"])
        if (row["archived"], row["candidate"]) != (before[key][i], after[key][i]):
            raise ValueError("An existing reference comparison did not reproduce")
    table = []
    for key in sorted(pairs):
        rule, _, basis = key.partition("|")
        for i in range(8):
            table.append(dict(rule=rule, basis=basis or None, engine="primary" if i & 4 else "backport",
                              request=bool(i & 2), host_outside_blocks=bool(i & 1),
                              archived=before[key][str(i)], candidate=after[key][str(i)]))
    recovered = sorted(n for n in needing if doc["cohort"][n]["observations"])
    for name in recovered:
        cases[name]["observations_sha256"] = sha(encode(doc["cohort"][name]["observations"]))
    build = json.loads((args.candidate / "build.json").read_bytes())
    if any(build["package_sha256"].get(n) != h for n, h in current_jars.items()):
        raise ValueError("Candidate line JARs differ from the build manifest")
    if sha(ref.read_bytes()) != doc["candidate_sha256"] or sha(archived.read_bytes()) != doc["archived_jar_sha256"]:
        raise ValueError("Packaged implementation changed during comparison")
    evidence = encode(dict(historical_jar_sha256=doc["archived_jar_sha256"], candidate_sha256=doc["candidate_sha256"],
                           source_revision=commit, original_report_sha256=sha(original), cases=cases, streams=sources,
                           recovered_cases=recovered, missing_cases=sorted(needing.difference(recovered)),
                           historical_packages=base_jars, candidate_packages=current_jars,
                           scope="Runner fingerprints bind original script and build outputs. Stored streams are assigned by declared paths; their originating build and run may differ."))
    receipt = out / (sha(evidence) + ".json")
    save(receipt, evidence)
    doc.update(recovery_sha256=sha(evidence), original_report_sha256=sha(original), policy_comparisons=table,
               recovery_tool_sha256=sha(Path(__file__).read_bytes()))
    doc["counts"].update(cases_with_stored_rule_actions=sum(bool(v["observations"]) for v in doc["cohort"].values()),
                         observed_rule_basis_pairs=len(pairs), projected_comparisons=len(table),
                         changed_comparisons=sum(r["archived"] != r["candidate"] for r in table),
                         unknown_rule_pairs_in_candidate=sum(not after[k]["0"][0] for k in pairs))
    # Validate against the existing dashboard reader before atomically replacing the live report.
    if not old:
        save(directory / ("original-" + sha(original) + ".json"), original)
    with tempfile.NamedTemporaryFile(dir=directory, suffix=".json") as check:
        check.write(encode(doc))
        check.flush()
        policy_comparison.read(Path(check.name), lambda n: n, set(), {})
    if comparison.read_bytes() != live:
        raise ValueError("Reference changed during recovery")
    save(comparison, encode(doc))
    print(json.dumps(dict(counts=doc["counts"], recovered=len(recovered), receipt=str(receipt))))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "historical-jars", "repository", "inventory", "logs", "temporary"):
        p.add_argument("--"+name, required=True, type=Path)
    p.add_argument("--revision", required=True)
    p.add_argument("--summary", required=True, action="append", type=Path)
    p.add_argument("--java", default="java")
    p.add_argument("--handoff", type=Path, help="Original runner summary and output tar.zst for setup-only cases")
    args = p.parse_args()
    directory = args.candidate / "checks/retained-policy-comparison"
    project_storage.guard_output(directory, "candidates")
    with (directory / "recovery.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        extend(args, directory)


if __name__ == "__main__":
    main()
