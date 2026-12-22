#!/usr/bin/env python3
"""Compare a clean starting revision with a candidate using retained runner receipts and normalized policy inputs."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess

from coverage_data import runner_summaries
from archive_ci_summaries import archived_summaries
from offline_acceptance import policy_table, policy_key, read_bound
import cohort_audit
import policy_comparison
from recover_advisory_inputs import CASE, NAMES, fingerprint


def packages(folder):
    build = json.loads((folder / "build.json").read_bytes())
    for name in (*NAMES, "ohmyrasp-agent-all.jar"):
        path = folder / name if name == "ohmyrasp-agent-all.jar" else folder / "jars" / name
        read_bound(path, build["package_sha256"][name])
    return build


def historical_rows(files, cases):
    sources = {}
    seen = set()
    for path in files:
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        report = json.loads(data)
        for item in report["results"]:
            name = item["script"].removeprefix("java-agent/acceptance/").removeprefix("vulhub/")
            if name not in cases:
                continue
            case = cases[name]
            for variant, value in case["fingerprints"].items():
                if value == item.get("fingerprint"):
                    case["matches"][variant].append(dict(summary_sha256=digest, run=report["meta"]["run_id"],
                                                         status=item["status"], exit_code=item.get("exit_code")))
                    sources[digest] = str(path)
    return len(seen), sources


def hosted_cohort(files, cases, commit):
    """Require exactly one fingerprint-matched outcome per original script across a complete shard set."""
    outcomes = {}
    indices = set()
    totals = set()
    for path in files:
        report = json.loads(path.read_bytes())
        index, total = map(int, report["meta"]["shard"].split("/"))
        if index in indices or not commit.startswith(report["meta"]["git_head"]):
            raise ValueError("Repeated shard or different baseline commit")
        indices.add(index)
        totals.add(total)
        for row in report["results"]:
            name = row["script"].removeprefix("java-agent/acceptance/").removeprefix("vulhub/")
            if (name in outcomes or name not in cases or row.get("fingerprint") != cases[name]["fingerprints"]["starting_revision"]
                    or row["status"] not in ("passed", "failed")):
                raise ValueError("Duplicate, unbound or unfinished baseline case: " + name)
            outcomes[name] = row["status"]
    if len(totals) != 1 or indices != set(range(1, max(totals) + 1)) or outcomes.keys() != cases.keys():
        raise ValueError("Hosted shards do not cover the complete original roster")
    return dict(shards=len(indices), cases=len(outcomes), statuses=dict(Counter(outcomes.values())))


def compare(args):
    original = packages(args.reference)
    current = packages(args.candidate)
    path = args.candidate / "checks/retained-policy-comparison/comparison.json"
    digest, meta = policy_comparison.read(path, lambda n: n, set(), {})
    if digest != current["package_sha256"]["ohmyrasp-agent-all.jar"]:
        raise ValueError("Policy corpus and candidate differ")
    doc = json.loads(read_bound(path, meta["reportSha"]))
    recovery_sha = doc["recovery_sha256"]
    recovery = json.loads(read_bound(path.parent.parent / "advisory-observations" / (recovery_sha + ".json"), recovery_sha))
    commit = original["git_commit"]
    if commit != recovery["source_revision"]:
        raise ValueError("Select the clean Git revision of the original handoff scripts")
    variants = {"starting_revision": original["package_sha256"], "handoff": recovery["historical_packages"],
                "candidate": current["package_sha256"]}
    cases = {}
    for name, observations in doc["cohort"].items():
        if not CASE.fullmatch(name):
            raise ValueError("Unexpected script identifier")
        script = subprocess.check_output(["git", "-C", args.repository, "show", commit + ":java-agent/acceptance/vulhub/" + name])
        script_sha = hashlib.sha256(script).hexdigest()
        fingerprints = {k: fingerprint(script, jars) for k, jars in variants.items()}
        saved = recovery["cases"][name]
        if saved["script_sha256"] != script_sha or saved["fingerprint"] != fingerprints["handoff"]:
            raise ValueError("Original script or package set no longer matches the handoff")
        cases[name] = dict(script_sha256=script_sha, fingerprints=fingerprints, matches={k: [] for k in variants},
                           original_runner_status=observations["original_runner_status"])
    archive = args.candidate.parents[1]
    hosted = None
    if args.actions_run is not None:
        history = archive.parent / "history"
        files = archived_summaries(history, args.actions_run)
        hosted = hosted_cohort(files, cases, commit)
        snapshots = [json.loads(p.read_bytes()) for p in
                     (history / "github-actions" / str(args.actions_run)).glob("attempt-*.json")]
        if not snapshots or any(s["id"] != args.actions_run or s["head_sha"] != commit for s in snapshots):
            raise ValueError("Missing matching Actions run metadata")
        hosted.update(run=args.actions_run, url=snapshots[0]["html_url"], single_attempt=max(s["run_attempt"] for s in snapshots) == 1)
    else:
        files = runner_summaries(archive, args.runs_dir)
    scanned, sources = historical_rows(files, cases)
    counts = {}
    for variant in variants:
        matches = [r["matches"][variant] for r in cases.values() if r["matches"][variant]]
        counts[variant] = dict(distinct_cases=len(matches),
                               statuses=dict(Counter(x["status"] for group in matches for x in group)))
    status_pairs = Counter()
    for row in cases.values():
        statuses = sorted({r["status"] for r in row["matches"]["starting_revision"]})
        status_pairs[("+".join(statuses) or "no-matching-receipt") + " -> " + row["original_runner_status"]] += 1
    keys = {policy_key(v["rule"], v["basis"]) for row in doc["cohort"].values() for v in row["observations"]}
    before = policy_table(args.java, (args.reference / "ohmyrasp-agent-all.jar").resolve(), keys)
    after = policy_table(args.java, (args.candidate / "ohmyrasp-agent-all.jar").resolve(), keys)
    differences = {}
    for key, table in before.items():
        changed = {i: {"starting_revision": outcome, "candidate": after[key][i]}
                   for i, outcome in table.items() if outcome != after[key][i]}
        if changed:
            differences[key] = changed
    return dict(reference_revision=commit, hosted_cohort=hosted, packages=variants, advisory_report_sha256=meta["reportSha"], recovery_sha256=recovery_sha, cases=cases,
                unique_summaries_scanned=scanned, matched_summaries=sources, fingerprints=counts,
                starting_revision_to_handoff=dict(status_pairs), projected_policy_scenarios=8 * len(keys),
                changed_policy_scenarios=sum(len(row) for row in differences.values()), differences=differences)


def attach_to_pack(path, result):
    """Attach verified historical baseline statuses without changing the measured candidate outcomes."""
    pack = json.loads(read_bound(path, path.stem))
    hosted = result["hosted_cohort"]
    names = {k.removeprefix("advisory/") for k in pack["cases"] if k.startswith("advisory/")}
    if (not hosted or not hosted["single_attempt"] or pack["schema"] != 1
            or pack["reference_sha256"] != result["packages"]["candidate"]["ohmyrasp-agent-all.jar"]
            or pack["advisory_report_sha256"] != result["advisory_report_sha256"]
            or names != result["cases"].keys() or len(names) != hosted["cases"]):
        raise ValueError("The baseline must cover this pack and its complete original cohort in a single hosted attempt")
    for name, case in result["cases"].items():
        item = pack["cases"]["advisory/" + name]
        historical = item["historical_runner"]
        if historical["fingerprint"] != case["fingerprints"]["handoff"] or item["status"] != case["original_runner_status"]:
            raise ValueError("Handoff identity differs from the frozen row: " + name)
        hit, = case["matches"]["starting_revision"]
        historical["starting_revision"] = dict(commit=result["reference_revision"], actions_run=hosted["run"],
                                               fingerprint=case["fingerprints"]["starting_revision"],
                                               summary_sha256=hit["summary_sha256"], status=hit["status"])
    pack["hosted_baseline"] = dict(hosted, commit=result["reference_revision"],
                                   status_transitions=result["starting_revision_to_handoff"])
    data = cohort_audit.encode(pack)
    target = path.with_name(hashlib.sha256(data).hexdigest() + ".json")
    if target.is_file():
        read_bound(target, target.stem)
    else:
        cohort_audit.publish(target, data, "candidates")
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, type=Path, help="Sealed build of the original clean revision")
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--repository", type=Path, default=Path(__file__).resolve().parents[2])
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--actions-run", type=int, help="Require a complete, fingerprint-matched imported CI run")
    selection.add_argument("--runs-dir", type=Path, action="append", help="Search a particular runner runs directory (repeatable)")
    parser.add_argument("--java", default="java")
    parser.add_argument("--attach-to-pack", type=Path,
                        help="Publish a new content-addressed pack with these historical results and print its path")
    args = parser.parse_args()
    if args.attach_to_pack and args.actions_run is None:
        parser.error("--attach-to-pack requires --actions-run")
    result = compare(args)
    if args.attach_to_pack:
        print(attach_to_pack(args.attach_to_pack, result))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
