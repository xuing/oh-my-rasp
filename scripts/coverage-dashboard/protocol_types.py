"""Check recorded exception types in a separate JVM, without initializing application classes."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from cohort_audit import digest, encode, evidence
import project_storage

DRIVER = Path(__file__).with_name("ProtocolTypes.java")
RULE = "deserialization_protocol_class"
RECORDED = "java11_" + RULE  # the name in recordings of the older agent for Java 11, the only ones with such types
KIND = "protocol-type"
CONTROL = "org.springframework.context.ApplicationContextException"
PUBLIC = {"java.lang.String", "java.lang.IllegalArgumentException"}
NAME = re.compile(r"org\.springframework\.context\.(?:[a-zA-Z_][a-zA-Z_0-9]*\.)*[a-zA-Z_][a-zA-Z_0-9]*")
# Spring Framework 5.3.39, which runs on Java 11. The archive cannot
# select a library, class path or network location. Only use these exact bytes.
LIBRARIES = {
    "aop": "aa706e4f749982c0bae5fa637433c44c24f0fff5d16dc41deea6d30c3dfa7c85",
    "beans": "b6697a5d8facb81aa75e5a46d959d4256da9ce3b40d33f3b5bbd42a8b1ed5722",
    "context": "9e644fc33bece9a9cb82538167a1b9640ae7b7d80252e893d89b8926a2f81633",
    "core": "3a1ddcf05420a9181bd9cacb6062a3edc493e14d555961ad50e1a6360eb1e75f",
    "expression": "d5337774d889fcdc9c08b0c8b8aaa1018d4c95b9b441db0118f7ae4d328f2810",
}


def literal(event):
    data = event.get("details") or {}
    name = data.get("class")
    if (event.get("algorithm") == RECORDED and event.get("action") == "block"
            and event.get("hook") == "OpenWire.createThrowable" and data.get("decision_basis") == "non_throwable_constructor"
            and isinstance(name, str) and len(name) < 256 and NAME.fullmatch(name) and name != CONTROL
            and "operand" not in data):
        return "11", KIND, name, CONTROL
    return None


def stage(folder):
    store = project_storage.project_path("jvm")
    for module, key in LIBRARIES.items():
        source = evidence.object_path(store, key)
        if source.resolve() != source or source.stat().st_size > 8 << 20:
            raise ValueError("Invalid protocol comparison library")
        data = source.read_bytes()
        if digest(data) != key:
            raise ValueError("Protocol comparison library checksum mismatch")
        (folder / (module + ".jar")).write_bytes(data)


def results(inputs, lines, events, initialization):
    if (not initialization or b"Initializing " not in initialization
            or re.search(rb"Initializing [^\n]*org[./]springframework", initialization)):
        raise ValueError("Missing initialization evidence or an application class was initialized")
    pending = set(inputs)
    observed = {}
    for line in lines:
        key, status = line.split("\t")
        if key not in pending or status not in ("-", "block"):
            raise ValueError("Unknown or repeated protocol comparison")
        pending.remove(key)
        observed[key] = RULE if status == "block" else "-"
    if pending:
        raise ValueError("Missing protocol comparison")
    blocked = {inputs[key][2] for key, rule in observed.items() if rule == RULE}
    for text in events:
        event = json.loads(text)
        if event.get("kind") != "detection":
            continue
        details = event.get("details") or {}
        name = details.get("class")
        if (event.get("algorithm") != RULE or event.get("action") != "block" or name not in blocked
                or details.get("decision_basis") != "non_throwable_constructor"):
            raise ValueError("Wrong event for rejected protocol type")
        blocked.remove(name)
    if blocked:
        raise ValueError("Missing protocol denial event")
    return observed


def run(java, jar, inputs):
    if not inputs:
        return {}
    for key, row in inputs.items():
        if (row[:2] != ["11", KIND] or key != digest(encode(row[:3]))
                or row[3] not in ("-", RECORDED) or not isinstance(row[2], str) or len(row[2]) >= 256
                or (row[2] not in PUBLIC and not NAME.fullmatch(row[2]))):
            raise ValueError("Invalid protocol type comparison")
    executable = Path(shutil.which(java)).resolve()
    jar = Path(jar).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="protocol-types-") as tmp:
        folder = Path(tmp)
        if any(row[2] not in PUBLIC for row in inputs.values()):
            stage(folder)
        compile_result = subprocess.run([executable.with_name("javac"), "-proc:none", "-d", folder, DRIVER],
                                        cwd=folder, capture_output=True, timeout=12)
        if compile_result.returncode:
            raise ValueError("Incompatible packaged type hook")
        cmd = [executable, "-Xmx192m", "-Xlog:class+init=info:file=init.log", f"-javaagent:{jar}",
               "-Dohmyrasp.mode=block", "-Dohmyrasp.log.sync=true", "-Dohmyrasp.log=" + str(folder / "events.jsonl"),
               "-Dohmyrasp.control=none", "-cp", folder, DRIVER.stem]
        stdin = "".join(key + "\t" + row[2] + "\n" for key, row in sorted(inputs.items()))
        child = subprocess.run(cmd, input=stdin, cwd=folder, text=True, capture_output=True, timeout=12)
        if child.returncode:
            raise ValueError("Packaged type hook could not check the selected types")
        log = folder / "events.jsonl"
        return results(inputs, child.stdout.splitlines(), log.read_bytes().splitlines() if log.exists() else [],
                       (folder / "init.log").read_bytes())
