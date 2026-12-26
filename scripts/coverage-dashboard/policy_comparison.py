"""Read candidate-bound offline policy comparisons and expose aggregate evidence."""

from collections import defaultdict
import hashlib
import json
import re

SHA = re.compile(r"[0-9a-f]{64}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_]{1,160}\Z")
# A decision is recorded for 4 situations, numbered 4 + 2 (inside a request) + 1 (the host lets the agent block outside
# requests). Recordings from before 25 December 2026 also hold 0 to 3, the decisions of an agent for older Java versions.
SCENARIOS = "4567"


def require(condition):
    if not condition:
        raise ValueError("Invalid retained policy comparison")


def pair(row):
    rule, basis = row["rule"], row["basis"]
    require(isinstance(rule, str) and TOKEN.fullmatch(rule))
    require(basis is None or isinstance(basis, str) and TOKEN.fullmatch(basis))
    return rule, basis


def decision(value):
    require(isinstance(value, list) and len(value) == 3)
    known, canonical, outcome = value
    require(type(known) is bool and isinstance(canonical, str))
    require(canonical == "" or TOKEN.fullmatch(canonical))
    require(outcome in ("BLOCK", "LOG", "MONITOR", "SUPPRESS"))
    return tuple(value)


def recovery(path, doc):
    if "recovery_sha256" not in doc:
        require("original_report_sha256" not in doc)
        return {}
    prior, receipt = doc["original_report_sha256"], doc["recovery_sha256"]
    require(SHA.fullmatch(prior) and SHA.fullmatch(receipt))
    def bound(file, expected):
        require(file.resolve().is_relative_to(path.parents[2].resolve()))
        raw = file.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == expected)
        return json.loads(raw)
    original = bound(path.parent / ("original-" + prior + ".json"), prior)
    observed = bound(path.parent.parent / "advisory-observations" / (receipt + ".json"), receipt)
    require(observed["original_report_sha256"] == prior)
    for key in ("candidate_sha256", "archived_jar_sha256", "shard_sha256"):
        require(doc[key] == original[key])
    require(observed["candidate_sha256"] == doc["candidate_sha256"]
            and observed["historical_jar_sha256"] == doc["archived_jar_sha256"])
    require(set(doc["cohort"]) == set(original["cohort"]) == set(observed["cases"]))
    recovered = set()
    for name, row in original["cohort"].items():
        final = doc["cohort"][name]
        require(final["original_runner_status"] == row["original_runner_status"])
        if not row["observations"] and final["observations"]:
            recovered.add(name)
            raw = (json.dumps(final["observations"], indent=2, sort_keys=True) + "\n").encode()
            require(hashlib.sha256(raw).hexdigest() == observed["cases"][name]["observations_sha256"])
        else:
            require(row["observations"] == final["observations"])
        proof = observed["cases"][name]
        require(proof["shard_sha256"] in doc["shard_sha256"] and SHA.fullmatch(proof["script_sha256"])
                and re.fullmatch("[0-9a-f]{24}", proof["fingerprint"]))
        if "setup_output_sha256" in proof:
            require(SHA.fullmatch(proof["setup_output_sha256"]))
    require(recovered == set(observed["recovered_cases"]))
    require({n for n,r in doc["cohort"].items() if not r["observations"]} == set(observed["missing_cases"]))
    return observed["cases"]


def read(path, scenario_id, known_cases, aliases):
    folder = path.parents[2]
    build_path, jar = folder / "build.json", folder / "ohmyrasp-agent-all.jar"
    for file in (path, build_path, jar):
        require(file.resolve().is_relative_to(folder.resolve()))
    raw, build_raw = path.read_bytes(), build_path.read_bytes()
    doc, build = json.loads(raw), json.loads(build_raw)
    sha, archived = doc["candidate_sha256"], doc["archived_jar_sha256"]
    require(all(isinstance(v, str) and SHA.fullmatch(v) for v in (sha, archived)))
    if folder.name.startswith("sha256-"):
        require(folder.name == "sha256-" + sha)
    require(hashlib.sha256(build_raw).hexdigest() == doc["build_manifest_sha256"])
    require(
        build["package_sha256"][jar.name] == sha
        and build["git_commit"] == doc["commit"]
    )
    with jar.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == sha)
    require(doc["decision_columns"] == ["known_rule", "canonical_id", "outcome"])

    runner_cases = recovery(path, doc)
    decisions = defaultdict(dict)
    unknown = set()
    for row in doc["policy_comparisons"]:
        key = pair(row)
        engine, request, outside = (
            row["engine"],
            row["request"],
            row["host_outside_blocks"],
        )
        require(
            engine in ("primary", "backport")
            and type(request) is bool
            and type(outside) is bool
        )
        scenario = (engine, request, outside)
        require(scenario not in decisions[key])
        before, after = decision(row["archived"]), decision(row["candidate"])
        decisions[key][scenario] = before != after
        if not after[0]:
            unknown.add(key)
    for table in decisions.values():
        # Reports from before 25 December 2026 also hold a "backport" engine, an agent for older Java versions.
        engines = {engine for engine, _, _ in table}
        require("primary" in engines and len(table) == len(SCENARIOS) * len(engines))
    total_cases = len(doc["cohort"])
    covered, observed, cases = set(), 0, {}
    for name, case in doc["cohort"].items():
        keys = set()
        shared = False
        for obs in case["observations"]:
            key = pair(obs)
            require(
                key in decisions
                and obs["archived_action"] in ("block", "log", "monitor")
            )
            require(
                type(obs["count"]) is int
                and obs["count"] > 0
                and type(obs["shared"]) is bool
            )
            keys.add(key)
            shared |= obs["shared"]
        observed += bool(keys)
        covered.update(keys)
        # Match the existing ledger's scenario IDs; the origin filenames, observed
        # event data and decision inputs stay in the private archive.
        ident = scenario_id(name)
        if ident in known_cases:
            cases[ident] = {
                "rules": sorted({aliases[k[0]] for k in keys if k[0] in aliases}),
                "pairs": len(keys),
                "comparisons": sum(len(decisions[k]) for k in keys),
                "changed": sum(sum(decisions[k].values()) for k in keys),
                "shared": shared,
            }
    require(covered == set(decisions))
    counts = dict(
        cohort_cases=total_cases,
        cases_with_stored_rule_actions=observed,
        observed_rule_basis_pairs=len(covered),
        projected_comparisons=sum(len(v) for v in decisions.values()),
        changed_comparisons=sum(sum(v.values()) for v in decisions.values()),
        unknown_rule_pairs_in_candidate=len(unknown),
    )
    require(
        all(
            type(doc["counts"].get(k)) is int and doc["counts"][k] == v
            for k, v in counts.items()
        )
    )
    rules = {}
    for key, results in decisions.items():
        if key[0] in aliases:
            row = rules.setdefault(
                aliases[key[0]], {"pairs": 0, "comparisons": 0, "changed": 0}
            )
            row["pairs"] += 1
            row["comparisons"] += len(results)
            row["changed"] += sum(results.values())
    return sha, {
        "archivedSha": archived,
        "reportSha": hashlib.sha256(raw).hexdigest(),
        "fingerprintedCases": len(runner_cases),
        "total": total_cases,
        "observed": observed,
        "pairs": len(covered),
        "comparisons": counts["projected_comparisons"],
        "changed": counts["changed_comparisons"],
        "unknownPairs": len(unknown),
        "cases": cases,
        "rules": rules,
    }
