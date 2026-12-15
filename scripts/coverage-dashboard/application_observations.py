"""Project hash-bound output locations and recording capabilities for one measured arm."""

from collections import Counter, defaultdict
import hashlib
import json
import zipfile

import alert_context


def require(test):
    if not test:
        raise ValueError("Observation does not match its measured phase")


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fixture_matches(proof, report, report_hash, tree):
    """Check a recorded comparison with fixed test inputs. A suite does not identify a request."""
    require(proof["candidate_sha256"] == report["candidate_sha256"]
            and proof["source_run"] == report["run"]
            and proof["event_stream_sha256"] == report["events_sha256"]
            and proof["output_locations_sha256"] == report_hash
            and tree["state"] == "observed" and tree["patch_sha256"] is None
            and tree["commit"] == proof["source_commit"]
            and type(proof["empty_authorization_matches"]) is int and proof["empty_authorization_matches"] == 0)
    by_line = proof["matched_fixture_lines_by_event_line"]
    require(isinstance(by_line, dict) and type(proof["events"]) is int
            and proof["events"] == len(report["rows"]) == len(by_line)
            and set(by_line) == {str(row["event_line"]) for row in report["rows"]})
    matched = 0
    for row in report["rows"]:
        require(row["rule"] == "request_default_credential" and row["action"] == "log"
                and row["status"] == "one-output-location")
        location, = row["locations"]
        require(location["scope"] == "testsuite")
        lines = proof["suite_fixture_sources"][location["java_name"]]["fixture_lines"]
        found = by_line[str(row["event_line"])]
        require(isinstance(found, list) and all(type(n) is int and n > 0 and n in lines for n in found))
        matched += bool(found)
    require(type(proof["events_with_matching_fixture"]) is int and matched == proof["events_with_matching_fixture"])
    return matched


def junit_view(report, directory, app, arm, aliases):
    # The trusted reader only parses retained files. Compare complete event records
    # and their location lists before discarding names, report IDs and line numbers.
    from evidence import safe_file
    import report_events

    raw = report_events.inspect(directory, app, arm)
    keys = (
        "run",
        "candidate_sha256",
        "application",
        "arm",
        "phase_manifest_sha256",
        "events_sha256",
        "junit_zip_sha256",
        "reports",
        "unreadable_reports",
        "foreign_reports",
    )
    require(all(raw[k] == report[k] for k in keys))
    included = {r["rule"] for r in report["rows"]}
    rows = [r for r in raw["rows"] if r["rule"] in included]
    require(
        rows == report["rows"]
        and Counter(r["status"] for r in rows) == report["counts"]
    )
    groups = defaultdict(list)
    for row in rows:
        groups[aliases.get(row["rule"]), row["action"]].append(row)
    result = []
    for (rule, action), events in groups.items():
        counts = Counter(r["status"] for r in events)
        owners = defaultdict(set)
        hits = Counter()
        for r in events:
            if r["status"] == "one-output-location":
                loc = r["locations"][0]
                scope, stream = loc["scope"], loc["stream"]
                owners[scope, stream].add((loc["report_path_sha256"], loc["ordinal"]))
                hits[scope, stream] += 1
        result.append(
            dict(
                rule=rule,
                action=action,
                events=len(events),
                unique=counts["one-output-location"],
                ambiguous=counts["ambiguous"],
                unmatched=counts["no-output-match"],
                locations=[
                    dict(scope=k[0], stream=k[1], events=hits[k], owners=len(v))
                    for k, v in sorted(owners.items())
                ],
            )
        )
    return {
        "rules": result,
        "contexts": alert_context.summarize(safe_file(directory / app / arm, "events.jsonl"),
                                            raw["events_sha256"], rows, aliases),
        "reports": raw["reports"],
        "unreadable": raw["unreadable_reports"],
        "foreign": raw["foreign_reports"],
    }


def recording_view(report, root, files):
    # The trusted producer inspected JFR metadata. Bind its sanitized statement
    # to every sealed recording; the dashboard does not invoke JVM tools.
    from evidence import safe_file
    from process_events import read_detections

    require(
        report["measured_agent_verified"] is True
        and report["events_file_present"] is True
    )
    original = read_detections(root / "events.jsonl")
    keys = ("line", "algorithm", "action", "timestamp_ms", "command_sha256")
    require(
        [{k: r[k] for k in keys} for r in report["rows"]]
        == [{k: r[k] for k in keys} for r in original]
    )
    recordings = report["recordings"]
    names = {k for k in files if k.startswith("jvm/jfr/") and k.endswith(".jfr")}
    require(
        len(recordings) == len(names) == report["recordings_read"]
        and {r["source"] for r in recordings} == names
    )
    kinds = Counter()
    starts = 0
    for recording in recordings:
        name = recording["source"]
        require(recording["sha256"] == files[name] == file_hash(safe_file(root, name)))
        declared = recording["declares_process_start"]
        require(declared is None or type(declared) is bool)
        n = recording["process_starts"]
        require(type(n) is int and n >= 0 and (declared is not False or n == 0))
        starts += n
        kinds[declared] += 1
    require(
        type(report["process_starts_read"]) is int
        and report["process_starts_read"] == starts
    )
    return dict(
        events=len(original),
        starts=starts,
        recordings=len(recordings),
        declared=kinds[True],
        absent=kinds[False],
        unknown=kinds[None],
    )


class Observations:
    def __init__(self):
        self.cache = {}
        self.watched = set()

    def attach(self, paths, archive, collections, aliases, stamp):
        if not paths:
            self.cache.clear()
            self.watched.clear()
            return 0
        from evidence import safe_file

        rows = {
            (sha, r["run"], r["measurement"], r["protectedArm"]): r
            for builds in collections
            for sha, apps in builds.items()
            for attempts in apps.values()
            for r in attempts
            if r["candidateMatched"]
        }
        cache, watched, invalid = {}, set(), 0
        for source in paths:
            try:
                require(
                    not source.is_symlink()
                    and source.resolve().is_relative_to(source.parents[2].resolve())
                )
                report = json.loads(source.read_bytes())
                junit = source.parent.name == "junit-output-observations"
                kind = "junitOutput" if junit else "processRecordings"
                candidate, run, app, arm = (
                    report["candidate_sha256"],
                    report["run"],
                    report["application" if junit else "app"],
                    report["arm"],
                )
                require(
                    source.stem == app
                    and (
                        source.parents[2].name == "sha256-" + candidate
                        or not source.parents[2].name.startswith("sha256-")
                    )
                )
                row = rows.get((candidate, run, app, arm))
                if row is None:
                    continue
                run_dir = archive / run
                root = run_dir / app / arm
                require(
                    not run_dir.is_symlink()
                    and root.resolve().is_relative_to(run_dir.resolve())
                )
                manifest = json.loads(safe_file(run_dir, "run.json").read_bytes())
                require(
                    manifest["agent_sha256"] == candidate
                    and app in manifest["selected_apps"]
                    and arm in manifest["selected_arms"]
                    and arm in ("block", "monitor")
                )
                seal = manifest["phases"][app + "/" + arm]["files_sha256"]
                require(report["phase_manifest_sha256"] == seal)
                index = safe_file(root, "files.json").read_bytes()
                require(hashlib.sha256(index).hexdigest() == seal)
                files = json.loads(index)
                require(report["events_sha256"] == files["events.jsonl"])
                artifacts = {"summary.json", "events.jsonl"}
                if junit:
                    require(report["junit_zip_sha256"] == files["junit.zip"])
                    artifacts.add("junit.zip")
                else:
                    artifacts.update(
                        k
                        for k in files
                        if k.startswith("jvm/jfr/") and k.endswith(".jfr")
                    )
                deps = [
                    source,
                    source.parents[2] / "ohmyrasp-agent-all.jar",
                    run_dir / "agent.jar",
                    root / "files.json",
                    *(root / k for k in sorted(artifacts)),
                ]
                fixtures = None
                if junit and app == "spring-boot" and arm == "block":
                    fixtures = source.parents[1] / "spring-boot-credential-observations/source-fixtures.json"
                    deps.extend((fixtures, root / "source-tree.json"))
                require(
                    all(
                        (root / k).resolve().is_relative_to(root.resolve())
                        for k in artifacts
                    )
                )
                watched.update(deps)
                catalogue = (
                    tuple(
                        sorted(
                            {
                                (row["rule"], aliases.get(row["rule"]))
                                for row in report["rows"]
                            }
                        )
                    )
                    if junit
                    else ()
                )
                key = (seal, catalogue, tuple(stamp(p) for p in deps))
                if source in self.cache and self.cache[source][0] == key:
                    payload = self.cache[source][1]
                else:
                    require(
                        file_hash(
                            safe_file(source.parents[2], "ohmyrasp-agent-all.jar")
                        )
                        == candidate
                    )
                    if junit:
                        payload = junit_view(report, run_dir, app, arm, aliases)
                        if fixtures and fixtures.is_file():
                            try:
                                require(not fixtures.is_symlink() and fixtures.resolve().is_relative_to(source.parents[1].resolve()))
                                tree = safe_file(root, "source-tree.json")
                                raw = tree.read_bytes()
                                require(hashlib.sha256(raw).hexdigest() == files[tree.name])
                                payload["fixtureMatches"] = fixture_matches(
                                    json.loads(fixtures.read_bytes()), report, file_hash(source), json.loads(raw))
                            except (KeyError, TypeError, ValueError, OSError):
                                # The independently verified test output is still usable.
                                payload["fixtureMatches"] = None
                    else:
                        require(file_hash(safe_file(run_dir, "agent.jar")) == candidate)
                        for name in ("summary.json", "events.jsonl"):
                            require(file_hash(safe_file(root, name)) == files[name])
                        summary = json.loads((root / "summary.json").read_bytes())
                        require(
                            summary["app"] == app
                            and summary["arm"] == arm
                            and summary["identity"]["sha256"] == candidate
                            and not summary.get("agent_changed")
                        )
                        payload = recording_view(report, root, files)
                    require(key[-1] == tuple(stamp(p) for p in deps))
                    current = json.loads(safe_file(run_dir, "run.json").read_bytes())
                    require(
                        current["agent_sha256"] == candidate
                        and current["phases"][app + "/" + arm]["files_sha256"] == seal
                    )
                cache[source] = (key, payload)
                if payload.get("fixtureMatches", 0) is None:
                    invalid += 1
                    row[kind] = {k: v for k, v in payload.items() if k != "fixtureMatches"}
                else:
                    row[kind] = payload
            except (
                KeyError,
                ValueError,
                TypeError,
                AttributeError,
                OSError,
                zipfile.BadZipFile,
            ):
                invalid += 1
        self.cache, self.watched = cache, watched
        return invalid
