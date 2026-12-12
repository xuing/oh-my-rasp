"""Read an immutable layered acceptance report; publish only coverage metadata."""

from hashlib import sha256
import json
import re

DIGEST = re.compile(r"[0-9a-f]{64}\Z")
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,127}\Z")
SOURCES = {
    "policy": {"finding"},
    "detector": {"archived-event", "archive-read", "test-class", "smoke", "control"},
    "hook": {"fixture-write", "servlet"},
}
GAPS = {"unsupported", "incomplete", "mismatch", "missing", "shared"}
STATES = {"equal", "changed", "unknown-rule", "no-input"}


def require(ok):
    if not ok:
        raise ValueError("Unbound layered acceptance report")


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
    )


def health_reads(row):
    """Only expose call counts when every observed health check has the same discrepancy."""
    runs = row.get("servlet_controls", {}).get("namespaces", {})
    counts = set()
    for run in runs.values():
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


def read(pointer, archive, track, *, app_states, run_states):
    folder = pointer.parent
    candidate = folder.parents[1]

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
    checked = {}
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
        require(
            behavior == "unverified"
            or kind == "app"
            and current == ref
            and seed.get("paired") is True
            and behavior in app_states | {"worker-options-mismatch"}
        )
        if behavior != "unverified" and behavior != status:
            require(
                (
                    behavior == "matched-tests-different-labels"
                    and status
                    in {
                        "uncompared-tests",
                        "different-outcomes",
                        "differs",
                        "detections",
                    }
                    and seed.get("gradle_identities")
                )
                or (
                    behavior == "worker-options-mismatch" and seed.get("worker_options")
                )
            )
        require(
            replay in STATES
            and type(row["shared_sources"]) is bool
            and row["shared_sources"] is seed.get("shared_sources", False)
        )
        require(set(row["layers"]) == set(SOURCES))
        checked[case] = dict(
            behavior=behavior,
            referenceStatus=status,
            replayStatus=replay,
            shared=row["shared_sources"],
            gaps=counts(row["gaps"], GAPS),
            layers={k: layer(row["layers"][k], k) for k in SOURCES},
        )
        if case == "app/cxf" and checked[case]["layers"]["hook"]["differences"]:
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
        if k in {"classifier", "policy", "smoke", "servlet", "jetty"}
    }
    require(all(type(n) in (int, float) and 0 <= n <= 50 for n in timings.values()))
    return current, dict(
        reportSha=report_hash,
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
            layers[k] = {
                **v,
                "rules": sorted({aliases[r] for r in v["rules"] if r in aliases}),
                "outsideCatalogue": sum(
                    r not in aliases and not (form and r == "report_label")
                    for r in v["rules"]
                ),
                **({"syntheticForm": True} if form else {}),
            }
        require(ident not in public)
        public[ident] = {
            **record,
            "kind": kind,
            "label": label,
            "targets": targets,
            "layers": layers,
        }
    return {key: report[key] for key in ("reportSha", "seconds", "timings", "standalone")} | {"rows": public}
