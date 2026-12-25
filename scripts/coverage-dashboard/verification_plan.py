"""Choose how much context a regression check needs. Full results must come from a real measurement."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import time

import acceptance_diff
import acceptance_layers
from cohort_audit import digest, encode, publish
from policy_comparison import SCENARIOS
import protection_result
import stages

PROTECTION = ("detection", "prevention")
QUESTIONS = ("rule", "decision", "component", "behavior", *PROTECTION)


def sufficient(question, stage, row):
    """A negative example alone cannot establish that a detector still catches positive inputs."""
    if question == "rule":
        if stage == "examples":
            if row.get("compiler_controls"):
                return True
            rules = row.get("request_rule_controls", {}).get("rules", {})
            return bool(rules) and all(r.get("positive") and r.get("benign") for r in rules.values())
        if stage == "recordings":
            return bool(row["layers"]["detector"]["sources"].get("archived-event")) and not row.get("gaps")
    if question == "decision":
        return stage == "recordings" and row["layers"]["policy"]["status"] == "equal"
    if question == "component":
        return stage == "components" and stages.status(row, stage) == "equal"
    if question in PROTECTION:
        return stage == "full" and bool(row.get("measurement"))
    return question == "behavior" and stage == "full" and row["behavior"] in stages.MATCHED


def exercise(cases, question, execute):
    """Stop a case on any difference or once its specific question has been answered."""
    results = {k: dict(steps=[], status="needs_evidence") for k in cases}
    pending = set(cases)
    if question == "behavior" or question in PROTECTION:
        for key in cases:
            if question == "behavior" and cases[key] == "partial":
                continue
            if cases[key] != "collected":
                results[key]["status"] = "collect_first"
                pending.remove(key)
    for stage in stages.STAGES:
        if not pending:
            break
        if stage == "full" and question not in ("behavior", *PROTECTION):
            break
        if stage == "components" and question in {"rule", "decision"}:
            break
        report = execute(stage, sorted(pending))
        if set(report) != pending:
            raise ValueError("A test stage changed the requested scope")
        for key, row in report.items():
            result = results[key]
            state = stages.status(row, stage)
            if stage == "full" and question in PROTECTION:
                actual = row.get("measurement", {}).get("action")
                state = "no-input"
                if actual in ("block", "log", "miss"):
                    passed = actual == "block" or (question == "detection" and actual == "log")
                    state = "equal" if passed else "changed"
                    result["measurement"] = row["measurement"]
            result["steps"].append(dict(stage=stage, status=state))
            if state == "changed" or row.get("replay_status") == "changed":
                result["status"] = "changed"
                pending.remove(key)
            elif question == "behavior" and cases[key] == "partial" and stage == "components":
                # A failing subset can disprove compatibility. Success still requires the original workload.
                pending.remove(key)
            elif state == "equal" and sufficient(question, stage, row):
                result["status"] = "passed"
                pending.remove(key)
    return results


def verify(args, run_check, read_bound):
    """Run selected checks in batches so each stage needs at most one JVM group."""
    from application_measurements import behavior, supplemental_rows, validate

    start = time.monotonic()
    if args.compare_to or args.seal or args.publish or args.changed:
        raise ValueError("Selective verification cannot publish, compare builds or act as a complete check")
    if args.verify == "rule" and not args.rule:
        raise ValueError("Select the rule whose classifier is under test with --rule")
    if args.verify in ("behavior", *PROTECTION) and args.rule:
        raise ValueError("Select a complete scenario for a behavior check")
    pack = json.loads(read_bound(args.pack, args.pack.stem))
    jar = args.jar.resolve(strict=True)
    build = digest(jar.read_bytes())
    reader = acceptance_diff.environment(args.java)
    measurements, samples = {}, {}
    if args.measurements:
        current = json.loads(read_bound(args.measurements, args.measurements.stem))
        if current["reference_sha256"] == build:
            measurements = validate(current, pack, build)
            samples = supplemental_rows(current, build)
    names = set(pack["cases"])
    if args.verify in PROTECTION:
        names = {name for name in names if name.startswith("advisory/")}
    if args.group:
        prefix = "app/" if args.group == "applications" else "advisory/"
        names = {n for n in names if n.startswith(prefix)}
    if args.rule:
        names &= acceptance_layers.for_rule(pack, args.rule) | {
            k for k, row in pack["cases"].items() if any(
                part.partition("|")[0] == args.rule or pack["expected"][part][SCENARIOS[0]][1] == args.rule
                for part in row["observations"])}
    if args.case:
        if not set(args.case) <= names:
            raise ValueError("The selected scenario is outside this test plan")
        names = set(args.case)
    if not names:
        raise ValueError("Nothing in this test plan covers the selection")
    initial = {k: "collected" if stages.capture(k, measurements.get(k, {})) == "collected"
               else stages.capture(k, pack["cases"][k]) for k in sorted(names)}
    # A historical pair permits replay. Only a pair for this build can take a subset past the component step.
    for name in names & samples.keys():
        if behavior(measurements[name], build) == "unverified":
            initial[name] = "partial"
    actions = {}
    if args.verify in PROTECTION:
        actions = protection_result.current(args.pack, build, names)
        initial.update({name: "collected" for name in actions})
    timings = {}

    def execute(stage, selected):
        step = argparse.Namespace(**{**vars(args), "verify": None, "stage": stage, "case": selected,
                                    "group": None, "summary": False})
        report = run_check(step, return_report=True)
        if (report["reader_sha256"] != reader or report["candidate_sha256"] != build
                or report["pack_sha256"] != args.pack.stem):
            raise ValueError("Inputs changed between stages")
        timings[stage] = report["seconds"]
        if stage == "full":
            for name in set(selected) & actions.keys():
                report["cases"][name]["measurement"] = actions[name]
        return report["cases"]

    results = exercise(initial, args.verify, execute)
    if args.verify in PROTECTION and protection_result.current(args.pack, build, names) != actions:
        raise ValueError("Scenario observations changed during verification")
    if digest(jar.read_bytes()) != build or acceptance_diff.environment(args.java) != reader:
        raise ValueError("The implementation changed during verification")
    counts = Counter(v["status"] for v in results.values())
    report = dict(schema=1, checked_utc=datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                  candidate_sha256=build, reader_sha256=reader, pack_sha256=args.pack.stem,
                  measurements_sha256=args.measurements.stem if measurements else None,
                  question=args.verify, rule=args.rule, cases=results, counts=dict(counts),
                  seconds=round(time.monotonic() - start, 3), timings=timings)
    if args.verify in PROTECTION:
        report["observations"] = {k: v["digest"] for k, v in actions.items()}
    if args.record:
        # A partial run is kept separately and can never replace the full publication.
        folder = args.pack.resolve().parents[3] / ("sha256-" + build)
        if not (folder / "ohmyrasp-agent-all.jar").is_file() or digest((folder / "ohmyrasp-agent-all.jar").read_bytes()) != build:
            raise ValueError("Cannot record a check without its archived build")
        data = encode(report)
        publish(folder / "checks/verification-history" / (digest(data) + ".json"), data, "candidates")
    if args.summary:
        report["cases"] = len(results)
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return 1 if counts["changed"] else 2 if counts["needs_evidence"] or counts["collect_first"] else 0
