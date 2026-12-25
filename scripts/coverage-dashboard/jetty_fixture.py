"""Bind the historical Jetty JSP fixture to an offline replay of the agent's request and write hooks."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

DRIVER = Path(__file__).with_name("JettyFixtureWrites.java")
RULE = "writeFile_script"
RECORDED = "java17_file_script_write"  # the rule's name in the archived run, which an older agent watched
CASE = "app/jetty"
SUITE = "org.eclipse.jetty.ee10.webapp.ForcedServletTest"


def replay(java, jar, fixture):
    steps = fixture["steps"]
    with tempfile.TemporaryDirectory(prefix="rasp-jetty-hook-") as work:
        log = Path(work) / "events.jsonl"
        cmd = [java, f"-javaagent:{Path(jar).resolve()}", "-Dohmyrasp.mode=block", "-Dohmyrasp.log.sync=true",
               "-Dohmyrasp.log=" + str(log), "-Dohmyrasp.control=none", str(DRIVER)]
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
            # The agent writes the path in lower case.
            if event.get("algorithm") == RULE and details.get("path", "").lower() == fixture["path"].lower():
                records.append([event["action"], details.get("decision_basis")])
        return outcomes, records


def differ(expected, observed):
    """What the agent says about the writes counts, not how often: older agents logged a repeated write once."""
    return {tuple(event) for event in expected} != {tuple(event) for event in observed}


def freeze(archive, candidate, java, commit):
    def member(name):
        return subprocess.check_output(["tar", "--zstd", "-xOf", str(archive), "logs/corpus/jetty/block/" + name],
                                       timeout=30)

    summary = json.loads(member("summary.json"))
    if summary["ref"] != commit:
        raise ValueError("Historical Jetty source revision mismatch")
    events = member("events.jsonl")
    rows = []
    for line in events.splitlines():
        event = json.loads(line)
        path = event.get("details", {}).get("path", "")
        if event.get("algorithm") == RECORDED and path.endswith(SUITE + "/webapp/hello.jsp"):
            rows.append(event)
    if not rows or [r["action"] for r in rows] != ["log", "block", "block", "block"]:
        raise ValueError("Expected the original pre-dispatch write and three rejected setup writes")
    path, = {r["details"]["path"] for r in rows}
    fixture = dict(path=path, steps=["write", "dispatch", *(["write"] * (len(rows) - 1))],
                   historical_jar_sha256=summary["identity"]["sha256"],
                   events_sha256=hashlib.sha256(events).hexdigest(), upstream_commit=commit)
    archived = [["allow" if r["action"] == "log" else "block", r["details"]["decision_basis"]] for r in rows]
    expected, expected_events = replay(java, candidate, fixture)
    if not expected_events or any(action != "log" for action, _ in expected_events):
        raise ValueError("Reference file-write events differ from the expected log-only behavior")
    if any(action != "allow" for action, _ in expected):
        raise ValueError("Reference agent blocks an ordinary JSP fixture write")
    fixture.update(historical=archived, expected=expected, expected_events=expected_events)
    return fixture
