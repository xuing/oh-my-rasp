"""Match Gradle 8 output to archived test methods. Never execute an application or return its log text."""
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
from xml.etree import ElementTree as ET
import zipfile

ARMS = ("baseline", "block")
SHA = re.compile("[0-9a-f]{64}")
DRIVER = Path(__file__).with_name("GradleOutput.java")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok):
    if not ok:
        raise ValueError("Unbound Gradle test output")


def read_reports(junit, binaries, suites, arm, work=None):
    """Read the exact JUnit reports and corresponding stores. Only the collector needs an output directory."""
    def member(z, name):
        info, = [item for item in z.infolist() if item.filename == name]
        require(not info.is_dir() and info.file_size < 8 * 2**20)
        return z.read(info)

    def token(text):
        return digest(text.encode())

    locations, displays, stores = {}, {}, {}
    tasks = set()
    try:
        with zipfile.ZipFile(io.BytesIO(junit)) as z:
            for label in suites:
                path, = [name for name in z.namelist() if name.endswith("/TEST-" + label + ".xml")]
                task = PurePosixPath(path).parent
                require(not task.is_absolute() and ".." not in task.parts
                        and task.parts[-3:] == ("build", "test-results", "test"))
                data = member(z, path)
                require(b"<!DOCTYPE" not in data and b"<!ENTITY" not in data)
                suite = ET.fromstring(data)
                require(suite.get("name") == label and suite.get("hostname") == "corpus-" + arm)
                entries = list(suite.iter("testcase"))
                require(entries and len(entries) == int(suite.get("tests")) and all(
                    tc.get("classname") == label and tc.get("name")
                    and not any(v.tag in ("failure", "error", "skipped") for v in tc) for tc in entries))
                key = token(label)
                tasks.add(task)
                locations[key] = dict(task=token(str(task)), report=token(path), xml=digest(data))
                displays[key] = {token(tc.get("name")): tc.get("name") for tc in entries}
                require(len(displays[key]) == len(entries))
        with zipfile.ZipFile(io.BytesIO(binaries)) as z:
            for task in sorted(tasks):
                key = token(str(task))
                stores[key] = {}
                if work:
                    (work / arm / key).mkdir(parents=True)
                for name in ("results.bin", "output.bin", "output.bin.idx"):
                    data = member(z, str(task / "binary" / name))
                    stores[key][name] = digest(data)
                    if work:
                        (work / arm / key / name).write_bytes(data)
    except (ET.ParseError, zipfile.BadZipFile, RuntimeError) as exc:
        raise ValueError("Invalid Gradle test archive") from exc
    return locations, displays, stores


def ownership(lines, tasks, owners, xml, events):
    """Require one Gradle output owner, matching suite output, unambiguous timing and two passing outcomes."""
    tests = {}
    found = defaultdict(list)
    arm = task = None
    stores = 0
    for line in lines:
        fields = line.split("\t")
        if fields[0] == "STORE":
            require(len(fields) == 2 and fields[1] == str(stores) and stores < len(tasks))
            arm, task = tasks[stores]
            stores += 1
            continue
        require(task is not None and len(fields) >= 4)
        action, label, key = fields[:3]
        require(SHA.fullmatch(label) and (key == "-" or SHA.fullmatch(key)))
        if action == "TEST":
            display, state, left, right = fields[3:]
            require(SHA.fullmatch(display) and state in ("SUCCESS", "FAILURE", "SKIPPED")
                    and left.isdecimal() and right.isdecimal() and 0 < int(left) <= int(right))
            if label not in xml[arm]:
                continue
            require(owners[arm][label]["task"] == task and state == "SUCCESS" and display in xml[arm][label])
            require((arm, label, key) not in tests and key != "-")
            tests[arm, label, key] = (display, int(left), int(right))
        else:
            require(action in ("METHOD", "SUITE") and arm == "block" and len(fields) == 4 and fields[-1] in events)
            require(owners[arm][label]["task"] == task and label == events[fields[-1]]["suite"])
            require((key == "-") == (action == "SUITE"))
            found[fields[-1]].append((action, label, key))
    require(stores == len(tasks) == len(set(tasks)) and set(found) == set(events))
    for arm in ARMS:
        for label, names in xml[arm].items():
            rows = [v[0] for (a, k, _), v in tests.items() if a == arm and k == label]
            require(Counter(rows) == Counter(names.keys()))
    by_arm = {a: {(k, m): v[0] for (side, k, m), v in tests.items() if side == a} for a in ARMS}
    require(by_arm["baseline"] == by_arm["block"])
    links = {}
    for token, pairs in found.items():
        require(len(pairs) == 2 and {row[0] for row in pairs} == {"SUITE", "METHOD"})
        _, suite, method = next(row for row in pairs if row[0] == "METHOD")
        displayed, left, right = tests["block", suite, method]
        timestamp = events[token]["time_us"]
        # Gradle stores milliseconds. Include the end millisecond, but reject
        # collisions with any other method, including those on the same tick.
        possible = [key for (a, label, key), (_, first, last) in tests.items()
                    if a == "block" and label == suite and first * 1000 <= timestamp < (last + 1) * 1000]
        require(possible == [method])
        links[token] = dict(suite=suite, method=method, display=displayed, start_ms=left, end_ms=right)
    return links


def summary(doc, stream, rule, xml):
    """Validate the per-event bindings before reducing them to displayable numbers."""
    tests = doc["tests"]
    seen, methods, rows = set(), set(), set()
    lines = stream.splitlines()
    operations, direct = Counter(), Counter()
    alerts = {}
    for entry in doc["events"]:
        number, method = entry["line"], entry["method"]
        require(type(number) is int and 0 < number <= len(lines) and number not in rows and method in tests)
        raw = lines[number - 1]
        require(entry["event"] == digest(raw) and entry["event"] not in seen)
        event = json.loads(raw)
        require(event.get("kind") == "detection" and event["action"] == "log" and event["algorithm"] == rule
                and event["details"]["mechanism"] == "basic" and event["request"]["method"] == "GET")
        instant = datetime.fromisoformat(event["timestamp"])
        require(instant.utcoffset() is not None and round(instant.timestamp() * 1000000) == entry["time_us"])
        require(entry["start_ms"] * 1000 <= entry["time_us"] < (entry["end_ms"] + 1) * 1000)
        require(entry["observation"] in ("error-path", "matched-target", "method-only"))
        require((entry["observation"] == "error-path") == event["request"]["uri"].endswith("/error"))
        operations[entry["observation"]] += 1
        if entry["observation"] != "error-path":
            direct[method] += 1
        alerts[entry["event"]] = dict(suite=tests[method]["klass"], time_us=entry["time_us"])
        methods.add(method)
        seen.add(entry["event"])
        rows.add(number)
    require(methods == set(tests) and rows and rows == {
        i for i, line in enumerate(lines, 1) if line.strip() and json.loads(line).get("algorithm") == rule})
    inputs = doc["inputs"]
    tasks = [(arm, task) for arm in ARMS for task in sorted(inputs["stores"][arm])]
    links = ownership(doc["rows"], tasks, inputs["xml"], xml, alerts)
    for entry in doc["events"]:
        link = links[entry["event"]]
        require(link["method"] == tests[entry["method"]]["method"]
                and all(link[k] == entry[k] for k in ("start_ms", "end_ms")))
    statuses = Counter()
    for key, record in tests.items():
        require(SHA.fullmatch(key) and key == digest((record["klass"] + record["method"]).encode()))
        categories = record["response_checks"]
        require(set(categories) <= {"OK", "NOT_FOUND", "not-asserted"} and
                all(type(n) is int and n > 0 for n in categories.values()))
        require(type(record["direct_calls"]) is int and record["direct_calls"] == direct[key] > 0
                and sum(categories.values()) == record["direct_calls"])
        statuses.update(categories)
    calls = sum(statuses.values())
    require(calls == operations["matched-target"] + operations["method-only"])
    return dict(methods=len(methods), alerts=len(rows), error_paths=operations["error-path"],
                calls=calls, matched=operations["matched-target"], ok=statuses["OK"],
                not_found=statuses["NOT_FOUND"], unchecked=statuses["not-asserted"])


def verified_metrics(row, checks, archive, manifest, raw):
    """Bind the private reader receipt to this exact archive and both indexed test phases."""
    require(row["rule"] == "request_default_credential" and SHA.fullmatch(row["source"]) and SHA.fullmatch(row["receipt"]))
    folder = checks / "spring-boot-credential-observations"
    body = raw(folder / "method-output" / (row["source"] + ".json"))
    require(digest(body) == row["receipt"])
    doc = json.loads(body)
    inputs = doc["inputs"]
    require(digest((json.dumps(inputs, sort_keys=True, indent=2) + "\n").encode()) == row["source"])
    fixtures = raw(folder / "source-fixtures.json")
    require(inputs["schema"] == 1 and inputs["build"] == manifest["agent_sha256"] == row["build"]
            and inputs["run"] == row["run"] and inputs["phases"] == row["phases"]
            and SHA.fullmatch(row["dispatch_proof"]) and SHA.fullmatch(row["reader"])
            and inputs["driver"] == digest(DRIVER.read_bytes())
            and inputs["fixtures_sha256"] == digest(fixtures))
    suites = json.loads(fixtures)["suite_fixture_sources"]
    xml = {}
    for arm in ARMS:
        name = "spring-boot/" + arm
        phase = archive / "jvm-evidence" / row["run"] / name
        files = raw(phase / "files.json")
        require(digest(files) == manifest["phases"][name]["files_sha256"] == inputs["phases"][arm])
        index = json.loads(files)
        reports = []
        for key in ("junit.zip", "gradle-test-results.zip"):
            reports.append(raw(phase / key))
            require(digest(reports[-1]) == index[key])
        owners, xml[arm], stores = read_reports(*reports, suites, arm)
        require(owners == inputs["xml"][arm] and stores == inputs["stores"][arm])
        if arm == "block":
            stream = raw(phase / "events.jsonl")
            require(digest(stream) == index["events.jsonl"])
    metrics = summary(doc, stream, row["rule"], xml)
    require(all(metrics[k] == row[k] for k in ("methods", "alerts", "calls"))
            and row["tests_matched"] == metrics["methods"]
            and row["observations"] == Counter(entry["observation"] for entry in doc["events"])
            and row["assertions"] == {k: metrics[v] for k, v in (
                ("OK", "ok"), ("NOT_FOUND", "not_found"), ("not-asserted", "unchecked")) if metrics[v]})
    return metrics
