"""Bind the historical Jetty JSP fixture to an offline replay of the Java 17 request and write hooks."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

DRIVER = Path(__file__).with_name("JettyFixtureWrites.java")
RULE = "java17_file_script_write"
CASE = "app/jetty"
SUITE = "org.eclipse.jetty.ee10.webapp.ForcedServletTest"


def replay(java, jar, fixture):
    steps = fixture["steps"]
    with tempfile.TemporaryDirectory(prefix="rasp-jetty-hook-") as work:
        log = Path(work) / "events.jsonl"
        cmd = [java, "-Dohmyrasp.standalone=true", "-Dohmyrasp.mode=block", "-Dohmyrasp.log.sync=true",
               "-Dohmyrasp.log=" + str(log), "-cp", str(jar), str(DRIVER), str(jar)]
        proc = subprocess.run(cmd, input="\n".join([fixture["path"], *steps, ""]), text=True,
                              capture_output=True, timeout=20)
        if proc.returncode:
            raise ValueError("Jetty hook replay failed: " + proc.stderr[-600:])
        outcomes = []
        for line in proc.stdout.splitlines():
            marker, action, basis = line.split("\t")
            if marker != "FIXTURE" or action not in ("allow", "block"):
                raise ValueError("Unexpected hook response")
            outcomes.append([action, basis])
        if len(outcomes) != steps.count("write"):
            raise ValueError("Incomplete Jetty fixture replay")
        records = []
        for line in log.read_bytes().splitlines():
            event = json.loads(line)
            details = event.get("details", {})
            if event.get("algorithm") == RULE and details.get("path") == fixture["path"]:
                records.append([event["action"], details.get("decision_basis")])
        return outcomes, records


def freeze(archive, historical_jar, candidate, java, commit):
    def member(name):
        return subprocess.check_output(["tar", "--zstd", "-xOf", str(archive), "logs/corpus/jetty/block/" + name],
                                       timeout=30)

    summary = json.loads(member("summary.json"))
    historical_sha = hashlib.sha256(historical_jar.read_bytes()).hexdigest()
    if summary["ref"] != commit or summary["identity"]["sha256"] != historical_sha:
        raise ValueError("Historical Jetty artifact or source revision mismatch")
    events = member("events.jsonl")
    rows = []
    for line in events.splitlines():
        event = json.loads(line)
        path = event.get("details", {}).get("path", "")
        if event.get("algorithm") == RULE and path.endswith(SUITE + "/webapp/hello.jsp"):
            rows.append(event)
    if not rows or [r["action"] for r in rows] != ["log", "block", "block", "block"]:
        raise ValueError("Expected the original pre-dispatch write and three rejected setup writes")
    path, = {r["details"]["path"] for r in rows}
    fixture = dict(path=path, steps=["write", "dispatch", *(["write"] * (len(rows) - 1))],
                   historical_jar_sha256=historical_sha, events_sha256=hashlib.sha256(events).hexdigest(),
                   upstream_commit=commit)
    archived = [["allow" if r["action"] == "log" else "block", r["details"]["decision_basis"]] for r in rows]
    historical, historical_events = replay(java, historical_jar, fixture)
    archived_events = [[r["action"], r["details"]["decision_basis"]] for r in rows]
    if historical != archived or historical_events != archived_events:
        raise ValueError("Historical hook output differs from the measured file-write events")
    expected, expected_events = replay(java, candidate, fixture)
    if not expected_events or any(action != "log" for action, _ in expected_events):
        raise ValueError("Reference file-write events differ from the expected log-only behavior")
    if any(action != "allow" for action, _ in expected):
        raise ValueError("Reference agent blocks an ordinary JSP fixture write")
    fixture.update(historical=archived, expected=expected, expected_events=expected_events)
    return fixture
