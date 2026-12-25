"""Hand recorded operands to the agent's hooks, in a JVM of their own, and return what the agent did with each.

EvidenceProbe.java lists the operations. Every operand is data: nothing is opened, loaded, started or contacted.
"""
import base64
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

SOURCE = Path(__file__).with_name("EvidenceProbe.java")
# The number in the present agent's start event, whatever Java version it runs on. Older agents had 8, 11 and 17
# there and in front of their rule ids.
PRESENT = "21"


def compile_probe(java, classes):
    """With the javac of the same JDK, into class files for every Java version that the agent runs on."""
    executable = shutil.which(java)
    if not executable:
        raise ValueError("expected a JDK with java and javac")
    result = subprocess.run([Path(executable).resolve().with_name("javac"), "--release", "8", "-nowarn", "-Xlint:-options",
                             "-proc:none", "-encoding", "UTF-8", "-d", classes, SOURCE],
                            text=True, capture_output=True, timeout=60)
    if result.returncode:
        raise ValueError("the probe does not compile: " + result.stderr.strip()[-300:])


def replay(java, jar, operands, classes=None, timeout=90):
    """[(blocked, findings)] for every (operation, value), each inside a request of its own.

    The findings are the detections and the observations, such as a submitted HTML document name, that the agent logged.
    `classes` holds a probe that is already compiled, for a Java version whose own javac cannot do it.
    """
    operands = list(operands)
    with tempfile.TemporaryDirectory(prefix="rasp-replay-") as scratch:
        if classes is None:
            classes = scratch
            compile_probe(java, classes)
        log = Path(scratch) / "events.jsonl"
        log.touch()
        command = [java, "-Xmx256m", f"-javaagent:{Path(jar).resolve()}", "-Dohmyrasp.mode=block", f"-Dohmyrasp.log={log}",
                   "-Dohmyrasp.log.sync=true", "-Dohmyrasp.control=none", "-cp", str(classes), SOURCE.stem, str(log)]
        text = "".join(operation + "\t" + base64.b64encode(value.encode()).decode() + "\n"
                       for operation, value in operands)
        result = subprocess.run(command, input=text, text=True, capture_output=True, cwd=scratch, timeout=timeout)
    lines = result.stdout.splitlines()
    if result.returncode or len(lines) != len(operands):
        raise ValueError(f"the probe did not return one result per input (exit {result.returncode}): "
                         + result.stderr.strip()[-300:])
    answers = []
    for line in lines:
        blocked, encoded = line.split("\t")
        if blocked not in ("true", "false"):
            raise ValueError("the probe returned an invalid block receipt")
        events = [json.loads(row) for row in base64.b64decode(encoded, validate=True).splitlines()]
        answers.append((blocked == "true", [event for event in events if event.get("kind") in ("detection", "observation")]))
    return answers
