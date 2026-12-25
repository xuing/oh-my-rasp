"""Read an immutable layered acceptance report; publish only coverage metadata."""

from collections import Counter
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import json
import re

import stages
import policy_comparison
from policy_comparison import SCENARIOS

DIGEST = re.compile(r"[0-9a-f]{64}\Z")
CURRENT = "current-layers.json"
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,127}\Z")
SOURCES = {
    "policy": {"finding", "runner-finding"},
    "detector": {"archived-event", "archive-read", "test-class", "test-resource", "compiler-source", "smoke", "control", "rule-control"},
    "hook": {"fixture-write", "servlet", "uri-policy", "archive-path", "resource-path", "form-encoding"},
}
GAPS = {"unsupported", "incomplete", "mismatch", "missing", "shared"}
STATES = {"equal", "changed", "unknown-rule", "no-input"}


def require(ok):
    if not ok:
        raise ValueError("Unbound layered acceptance report")


def alert_times(workers):
    timing = workers.get("alert_timing")
    if timing is not None:
        require(isinstance(timing, dict) and set(timing) == {"before", "later", "unknown", "first_worker_ms"}
                and all(type(n) is int and 0 <= n <= 2**53 - 1 for n in timing.values())
                and timing["first_worker_ms"] == workers["block"]["first_worker_ms"] > 0
                and not workers["block"]["mismatched_workers"])
    return timing


def counts(values, allowed):
    require(isinstance(values, dict) and values.keys() <= allowed)
    require(all(type(n) is int and n >= 0 for n in values.values()))
    return {k: n for k, n in values.items() if n}


def layer(record, name):
    status, n, differences = (
        record["status"],
        record["comparisons"],
        record["differences"],
    )
    require(
        status in STATES
        and type(n) is int
        and type(differences) is int
        and 0 <= differences <= n
    )
    source = counts(record["sources"], SOURCES[name])
    require(sum(source.values()) == n)
    require(
        (status != "no-input" or n == 0)
        and (status != "equal" or (n > 0 and not differences))
        and (status != "changed" or differences > 0)
    )
    extra = {}
    if name == "detector" and "failedSources" in record:
        by_source = counts(record["failedSources"], source.keys())
        require(sum(by_source.values()) == differences and all(n <= source[k] for k, n in by_source.items()))
        extra["failedSources"] = by_source
    rules = record["rules"]
    require(
        isinstance(rules, list)
        and all(isinstance(k, str) and TOKEN.fullmatch(k) for k in rules)
    )
    return dict(
        status=status,
        comparisons=n,
        differences=differences,
        sources=source,
        rules=sorted(set(rules)),
        **extra,
    )


def health_reads(row):
    """Only expose call counts when every observed health check has the same discrepancy."""
    runs = row.get("servlet_controls", {}).get("namespaces", {})
    counts = set()
    for namespace, run in runs.items():
        if namespace.endswith("-route"):
            continue
        changes = [v for v in run["differences"] if v.get("label") == "health"]
        if len(changes) != 1:
            return None
        expected, actual = changes[0]["expected"], changes[0]["candidate"]
        if (not isinstance(expected, list) or not isinstance(actual, list)
                or len(expected) != 3 or len(actual) != 3
                or any(type(n) is not int or n < 0 for n in (expected[1], actual[1]))
                or expected[1] == actual[1]):
            return None
        counts.add((expected[1], actual[1]))
    if len(counts) == 1:
        expected, actual = counts.pop()
        return dict(expected=expected, actual=actual)


def input_rules(reference, case, detector):
    """Use per-check labels from the bound input pack, never every rule in a mixed layer."""
    total = detector["sources"].get("archived-event", 0)
    inventory = reference.get("detectors")
    # Older packs can contain only application inputs or detached controls.
    # Preserve the check total but leave these scenarios unassigned.
    if not total or not inventory or case not in inventory.get("cases", {}):
        return {}
    bindings = Counter()
    for key, rule, source, digest, occurrences in inventory["cases"][case]["checks"]:
        if source != "archived-event":
            continue
        require(key in inventory["inputs"] and DIGEST.fullmatch(key) and DIGEST.fullmatch(digest)
                and type(occurrences) is int and occurrences > 0 and rule in detector["rules"])
        # One check can represent several equivalent observations.
        bindings[rule] += 1
    require(sum(bindings.values()) == total)
    return dict(bindings)


def policy_actions(seed, expected, row, changes):
    """Show only the actions actually checked for an unchanged, complete set of inputs."""
    observations = seed.get("observations", [])
    policy = row["layers"]["policy"]
    if not observations or policy["status"] != "equal":
        return {}
    require(not policy["differences"] and policy["comparisons"] == len(observations) * len(SCENARIOS))
    require(len(set(observations)) == len(observations))
    require(set(policy["rules"]) == {s.partition("|")[0] for s in observations})
    actions = {}
    for key in observations:
        require(key not in changes and key in expected and set(SCENARIOS) <= set(expected[key]))
        rule = key.partition("|")[0]
        grouped = actions.setdefault(rule, {"request": {}, "background": {}})
        for index in SCENARIOS:
            known, _, action = policy_comparison.decision(expected[key][index])
            require(known)
            group = grouped["request" if int(index) & 2 else "background"]
            group[action] = group.get(action, 0) + 1
    return actions


def selected_build(document):
    require(isinstance(document, dict) and type(document.get("schema")) is int and document["schema"] == 1)
    build = document.get("candidate_sha256")
    published = document.get("published_at")
    require(isinstance(build, str) and DIGEST.fullmatch(build))
    require(isinstance(published, str) and datetime.fromisoformat(published).tzinfo is not None)
    return build, published


def select(pointers, archive, preferred):
    """Old archives without a publication record need an unambiguous build."""
    if not pointers:
        return None, None, None, None
    if len(pointers) > 1:
        pointers = [p for p in pointers if p.parents[2].name == "sha256-" + (preferred or "")]
        if len(pointers) != 1:
            raise ValueError("Multiple builds found. Publish one complete report or select its build explicitly.")
    pointer, = pointers
    if pointer.name == CURRENT:
        require(not pointer.is_symlink() and pointer.resolve().is_relative_to(archive.resolve()))
        build, published = selected_build(json.loads(pointer.read_bytes()))
        return pointer, pointer.parent / ("sha256-" + build), build, published
    candidate = pointer.parents[2]
    build = candidate.name.removeprefix("sha256-")
    require(DIGEST.fullmatch(build))
    return pointer, candidate, build, None


def read(pointer, archive, track, *, app_states, run_states):

    def raw(path):
        track(path)
        require(
            not path.is_symlink() and path.resolve().is_relative_to(archive.resolve())
        )
        return path.read_bytes()

    def bound(path, digest):
        data = raw(path)
        require(sha256(data).hexdigest() == digest)
        return json.loads(data)

    ptr = json.loads(raw(pointer))
    if pointer.name == CURRENT:
        build, _ = selected_build(ptr)
        candidate = pointer.parent / ("sha256-" + build)
        folder = candidate / "checks/offline-acceptance"
    else:
        folder = pointer.parent
        candidate = folder.parents[1]
    report_hash = ptr["report_sha256"]
    require(
        type(ptr["schema"]) is int
        and ptr["schema"] == 1
        and DIGEST.fullmatch(report_hash)
    )
    report = bound(folder / ("layers-" + report_hash + ".json"), report_hash)
    current, ref, pack = (
        report[k] for k in ("candidate_sha256", "reference_sha256", "pack_sha256")
    )
    require(all(DIGEST.fullmatch(v) for v in (current, ref, pack)))
    require(
        candidate.name == "sha256-" + current
        and sha256(raw(candidate / "ohmyrasp-agent-all.jar")).hexdigest() == current
    )
    require(
        type(report["layers_schema"]) is int
        and report["layers_schema"] == 1
        and report["selection"] == "all"
    )
    seconds = report["seconds"]
    require(type(seconds) in (int, float) and 0 <= seconds <= 50)
    ref_folder = (
        folder
        if ref == current
        else candidate.parent / ("sha256-" + ref) / "checks/offline-acceptance"
    )
    reference = bound(ref_folder / (pack + ".json"), pack)
    require(
        type(reference["schema"]) is int
        and reference["schema"] == 1
        and reference["reference_sha256"] == ref
    )
    rows = report["cases"]
    require(isinstance(rows, dict) and rows and set(rows) == set(reference["cases"]))
    measured, samples = {}, {}
    sampled = {}
    if "measurements_sha256" in report:
        import application_measurements

        checksum = report["measurements_sha256"]
        require(DIGEST.fullmatch(checksum))
        snapshot = bound(folder / (checksum + ".json"), checksum)
        measured = application_measurements.validate(snapshot, reference, current)
        samples = application_measurements.supplemental_rows(snapshot, current)
        for key, item in (measured | snapshot.get("samples", {})).items():
            if not item["paired"]:
                continue
            worker = item["worker_options"]["block"]
            if worker.get("hook_samples") and not worker["mismatched_workers"]:
                counts_by_hook = worker["hook_samples"]
                require(all(TOKEN.fullmatch(k) and type(n) is int and n > 0 for k, n in counts_by_hook.items()))
                sampled.setdefault("app/" + key.split("/")[1], {})[item["run"]] = counts_by_hook
    import runner_findings

    printed = runner_findings.validate(reference)
    control_profile = reference.get("request_controls")
    if control_profile is not None:
        import request_rule_controls

        require(control_profile == request_rule_controls.profile(reference))
    checked = {}
    unavailable_reviews = 0
    driver = Path(__file__).with_name("OfflinePolicy.java")
    track(driver)
    same_policy_reader = report.get("harness_sha256") == sha256(driver.read_bytes()).hexdigest()
    for case, row in rows.items():
        kind, _, name = case.partition("/")
        require(
            kind in {"app", "advisory"}
            and (kind != "app" or TOKEN.fullmatch(name))
            and name
            and len(name) <= 180
            and all(TOKEN.fullmatch(part) for part in name.split("/"))
        )
        seed = reference["cases"][case]
        status, behavior, replay = (
            row["reference_status"],
            row["behavior"],
            row["replay_status"],
        )
        require(
            status == seed["status"]
            and status in (app_states if kind == "app" else run_states)
        )
        if case in measured:
            observation = measured[case]
            require(behavior == application_measurements.behavior(observation, current))
            require(observation["status"] in app_states)
            if observation["paired"]:
                require(all(row["measured_" + key] == observation[field] for key, field in
                            (("run", "run"), ("tests", "tests"), ("blocks", "blocked"), ("status", "status"))))
        elif behavior != "unverified":
            from application_measurements import behavior as paired_behavior

            require(kind == "app" and current == ref and behavior == paired_behavior(seed, current))
        require(
            replay in STATES
            and type(row["shared_sources"]) is bool
            and row["shared_sources"] is seed.get("shared_sources", False)
        )
        require(set(row["layers"]) == set(SOURCES))
        checked[case] = dict(
            behavior=behavior,
            referenceStatus=status,
            priorCollection=stages.capture(case, seed),
            replayStatus=replay,
            setupOnly=(kind == "advisory" and not seed.get("observations")
                       and seed.get("historical_runner", {}).get("setup_output_verified") is True),
            shared=row["shared_sources"],
            gaps=counts(row["gaps"], GAPS),
            layers={k: layer(row["layers"][k], k) for k in SOURCES},
        )
        require(row.get("measured_samples", {}) == samples.get(case, {}))
        if case in sampled:
            checked[case]["samplesByRun"] = sampled[case]
        if case in samples:
            times = {}
            for run in samples[case]:
                sample = snapshot["samples"]["sample/" + case.split("/", 1)[1] + "/" + run]
                timing = alert_times(sample["worker_options"])
                if timing:
                    times[run] = timing
            if times:
                checked[case]["sampleAlertTiming"] = times
            checked[case]["supplemental"] = [
                dict(behavior=v["behavior"], tests=v["tests"], blocked=v["blocked"])
                for v in samples[case].values()
            ]
        if case in measured and measured[case]["paired"]:
            tests, blocks = row["measured_tests"], row["measured_blocks"]
            require(all(type(n) is int and n >= 0 for n in (tests, blocks)))
            checked[case].update(measuredTests=tests, measuredBlocks=blocks)
            if case in reference.get("compiler_sources", {}).get("cases", {}):
                import compiler_inputs

                try:
                    alerts = compiler_inputs.current_alerts(reference, case, measured[case], archive / "jvm-evidence", raw)
                except (OSError, ValueError, TypeError, KeyError, AttributeError):
                    unavailable_reviews += 1
                else:
                    if alerts:
                        checked[case]["compilerAlerts"] = alerts
            timing = alert_times(measured[case]["worker_options"])
            if timing:
                checked[case]["alertTiming"] = dict(run=measured[case]["run"], **timing)
        policy = checked[case]["layers"]["policy"]
        if same_policy_reader:
            checked[case]["actions"] = policy_actions(seed, reference["expected"], row, report["changes"])
        if case in printed or "runner-finding" in policy["sources"] or "runner_findings" in row:
            require(case in printed and row["runner_findings"] == printed[case]["decisions"])
            decisions = printed[case]["decisions"]
            # Reports from before 25 December 2026 hold eight decisions for each observation.
            each = 8 if policy["comparisons"] == 8 * len(seed["observations"]) else len(SCENARIOS)
            require(policy["sources"].get("runner-finding", 0) == each * len(decisions)
                    and policy["comparisons"] == each * len(seed["observations"])
                    and policy["rules"] == sorted({k.partition("|")[0] for k in seed["observations"]}))
            if decisions:
                checked[case]["printed"] = {
                    "rules": sorted({k.partition("|")[0] for k in decisions}),
                    "actions": {action: sum(v.get(action, 0) for v in decisions.values())
                                for action in sorted(runner_findings.ACTIONS)},
                }
        detector = checked[case]["layers"]["detector"]
        if kind == "advisory" and (tested := input_rules(reference, case, detector)):
            checked[case]["inputRules"] = tested
        if "rule-control" in detector["sources"] or "request_rule_controls" in row or (
                control_profile and case in control_profile["setup"]):
            require(control_profile and case in control_profile["setup"] and checked[case]["setupOnly"])
            tests = request_rule_controls.selection([case])
            proof = row["request_rule_controls"]
            failures = proof["failed"]
            require(isinstance(failures, list) and len(set(failures)) == len(failures) and set(failures) <= tests.keys())
            lines = (key + ("\tFAILED" if key in failures else "\tSUCCESSFUL") for key in tests)
            expected = request_rule_controls.summarize(tests, lines)[case]
            require(proof == expected and detector["sources"] == {"rule-control": len(tests)}
                    and detector["differences"] == len(failures) and detector["rules"] == sorted(proof["rules"])
                    and replay == ("changed" if failures else "no-input"))
            checked[case]["ruleControls"] = {
                key: sum(v[key] for v in proof["rules"].values()) for key in ("positive", "benign")
            }
        hook = checked[case]["layers"]["hook"]
        profile = reference.get("archive_reads", {}).get(case)
        if profile or {"archive-path", "resource-path"}.intersection(hook["sources"]):
            import archive_reads

            require(profile and kind == "app")
            receipt = row["archive_read_hook"]
            keys = archive_reads.selected_paths(reference["detectors"], case, profile, seed)
            is_resource = profile.get("source") == "test-resource"
            category = "resource-path" if is_resource else "archive-path"
            require(receipt["source_java"] == profile["java"]
                    and receipt["rule"] in archive_reads.receipt_rules(profile["java"]) and receipt["rule"] in hook["rules"]
                    and receipt["comparisons"] == len(keys) == hook["sources"][category]
                    and set(receipt["differences"]) <= keys.keys()
                    and len(receipt["differences"]) <= hook["differences"])
            if is_resource:
                proof = seed["historical_application"]["argument_proof"]
                require(proof["archive"] == reference["application_history_archive_sha256"])
        if "form-encoding" in hook["sources"]:
            from servlet_controls import encoding_rows

            proof = seed["historical_application"]["argument_proof"]
            entries = encoding_rows(reference["servlet"]["cases"][case], seed)
            require(case == "app/keycloak" and proof["archive"] == reference["application_history_archive_sha256"]
                    and hook["sources"]["form-encoding"] == (len(entries) + 1) * len(reference["servlet"]["apis"]))
        if "uri-policy" in hook["sources"]:
            runs = row["servlet_controls"]["namespaces"]
            route = {k: v for k, v in runs.items() if k.endswith("-route")}
            n = hook["sources"]["uri-policy"]
            changed = sum(len(v["differences"]) for v in route.values())
            require(case == "app/cxf" and set(route) == {s + "-route" for s in reference["servlet"]["apis"]}
                    and sum(v["comparisons"] for v in route.values()) == n
                    and changed <= min(n, hook["differences"]))
            hook["uriDifferences"] = changed
        if case == "app/cxf" and hook["differences"]:
            checked[case]["uriReads"] = health_reads(row)
    previous_sha = None
    if "comparison" in report:
        from acceptance_diff import compare

        comparison = report["comparison"]
        previous_sha = comparison["previous_candidate_sha256"]
        prior_hash = comparison["previous_report_sha256"]
        require(DIGEST.fullmatch(previous_sha) and DIGEST.fullmatch(prior_hash))
        parent = candidate.parent / ("sha256-" + previous_sha)
        prior = bound(parent / "checks/offline-acceptance" / ("layers-" + prior_hash + ".json"), prior_hash)
        require(prior["candidate_sha256"] == previous_sha)
        require(sha256(raw(parent / "ohmyrasp-agent-all.jar")).hexdigest() == previous_sha)
        transitions = compare(prior, report)["transitions"]
        require(transitions == comparison["transitions"])
        for state, entries in transitions.items():
            for item in entries:
                before = item["before"]
                require(type(before) is int and before >= 0)
                checked[item["case"]]["layers"][item["layer"]].update(transition=state, priorDifferences=before)

    extra = reference.get("detectors", {}).get("unassigned")
    standalone = None
    isolated = report.get("classifiers", {}).get("unassigned")
    if extra or isolated:
        require(extra and isolated)
        size = len(extra["checks"])
        changed = isolated["differences"]
        require(isolated["comparisons"] == size and type(changed) is int and 0 <= changed <= size)
        require(changed == sum(binding[0] in report["classifiers"]["changes"] for binding in extra["checks"]))
        standalone = dict(comparisons=size, differences=changed)

    # These are timings for the complete publication, not a case's runtime.
    timings = {
        k: n
        for k, n in report.get("timings", {}).items()
        if k in {"classifier", "policy", "smoke", "servlet", "jetty", "archive_reads", "request_controls"}
    }
    require(all(type(n) in (int, float) and 0 <= n <= 50 for n in timings.values()))
    return current, dict(
        reportSha=report_hash,
        unavailableReviews=unavailable_reviews,
        readerSha=report.get("reader_sha256"),
        measurementsSha=report.get("measurements_sha256"),
        measuredSamples=samples,
        measuredRuns={k: v["run"] for k, v in measured.items() if v["paired"]},
        previousSha=previous_sha,
        standalone=standalone,
        referenceSha=ref,
        packSha=pack,
        seconds=seconds,
        timings=timings,
        rows=checked,
    )


def project(report, apps, cases, aliases, scenario_id):
    """Use the public ledger's catalogue, never private case names or unchecked labels."""
    public = {}
    for case, record in report["rows"].items():
        kind, name = case.split("/", 1)
        if kind == "app":
            require(name in apps)
            ident = "app-" + name
            label = name
            targets = []
        else:
            sid = scenario_id(name)
            ident = "advisory-" + sid
            known = cases.get(sid, {})
            label = known.get("product") or "公告场景"
            targets = sorted(
                t
                for t in known.get("targets", [])
                if re.fullmatch(r"CVE-\d{4}-\d{4,}", t)
            )
        layers = {}
        for k, v in record["layers"].items():
            form = (
                k == "hook"
                and case == "app/spring-boot"
                and v["sources"].get("servlet", 0) > 0
                and "report_label" in v["rules"]
            )
            route = k == "hook" and case == "app/cxf" and v["sources"].get("uri-policy") and "report_route" in v["rules"]
            encoding = k == "hook" and case == "app/keycloak" and v["sources"].get("form-encoding") and "report_encoding" in v["rules"]
            layers[k] = {
                **v,
                "rules": sorted({aliases[r] for r in v["rules"] if r in aliases}),
                "outsideCatalogue": sum(
                    r not in aliases and not (form and r == "report_label") and not (route and r == "report_route")
                    and not (encoding and r == "report_encoding")
                    for r in v["rules"]
                ),
                **({"syntheticForm": True} if form else {}),
                **({"syntheticRoute": True} if route else {}),
                **({"syntheticEncoding": True} if encoding else {}),
            }
        if "inputRules" in record:
            mapped = Counter()
            for rule, n in record["inputRules"].items():
                if rule in aliases:
                    mapped[aliases[rule]] += n
            record = dict(record, inputRules=dict(mapped))
        if "printed" in record:
            found = record["printed"]
            record = dict(record, printed=dict(found, rules=sorted({aliases[k] for k in found["rules"] if k in aliases})))
        if "actions" in record:
            actions = {}
            for rule, contexts in record["actions"].items():
                if rule not in aliases:
                    continue
                merged = actions.setdefault(aliases[rule], {"request": {}, "background": {}})
                for context, values in contexts.items():
                    for action, n in values.items():
                        merged[context][action] = merged[context].get(action, 0) + n
            record = dict(record, actions=actions)
        require(ident not in public)
        public[ident] = {
            **record,
            "kind": kind,
            "label": label,
            "targets": targets,
            "layers": layers,
        }
    return {key: report.get(key) for key in ("reportSha", "seconds", "timings", "standalone")} | {"rows": public}
