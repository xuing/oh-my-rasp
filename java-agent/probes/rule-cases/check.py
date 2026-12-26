#!/usr/bin/env python3
"""Run every rule case in java-agent/rules/cases on the packaged agent and compare its answer and its rule.

A case counts only when the agent started in its JVM: the driver reports the state the launcher published
(system property ohmyrasp.agent.state), which must be installed, and the agent's own start line must be in the
JVM's output, or the case is broken. The events a case is judged on are the ones written between the driver's
marks around the operation, not everything in the event file.

Each case JVM also logs class loading (-verbose:class on Java 8, -Xlog:class+load on 9 and later), and the
driver loads a marker class at each end of the operation. A class of the agent (io.ohmyrasp.agent.) that
loads between the marks loaded inside a hook or a transformer, inside the JDK call the hook instruments,
where loading a class can re-enter the hook: the case fails and names the class, since the agent loads at start,
from the list in its JAR, what its hooks use. A lambda's hidden class (Foo$$Lambda/0x...) cannot be on a list,
because it does not exist until its call site first runs. The probe counts these per source class and fails a case
that links one during the operation.

A case with a request body is also broken when an event carries text of that body other than the one input field
the event names as matched (its input_field and input_value details). The texts looked for are every key and value of
the body (of a JSON body, a form body, or the body's text when it is neither) of three characters or more, and the
canary password the JSON cases carry, each as is, lower- and upper-cased, percent-encoded and percent-decoded,
JSON-escaped and JSON-unescaped; and every three-character piece of each value longer than four characters, ignoring
case (any longer substring contains one). A text that the case's request line or headers also contain is not looked
for: an event may show those. Not searched, because they hold only fixed vocabulary: the rule id, hook and action,
the details of a rule's own constants (BodyEvidence.RULE_CONSTANTS), an operand shown as "<kind>, <n> chars", and the
fixed message of an event built from structured evidence (BodyEvidence.fixedMessage, mirrored in FIXED_MESSAGE). The
three-character pieces are looked for only in events built from structured evidence: an event made before the
application read the body carries the rule's own wording, whose words share three-letter pieces with many values.

Known gaps of the class-load check: hooks reached while the driver sets up, before its first mark (the
listener socket, the stub JDBC driver), are not checked; and no case exercises the completion of
HttpClient.sendAsync, the restoration of a nested servlet dispatch, MyBatis mapper substitution or the
RocketMQ filter-server attribution, so a class first loaded on those paths would pass. The preload list
(every class of the module and of :shared) covers them all the same.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus

HERE = Path(__file__).resolve().parent
COMMON = HERE.parent / "common"
sys.path.insert(0, str(COMMON))
import agent_jvm  # noqa: E402
import rule_cases  # noqa: E402
from servlet_fixture import api_jar  # noqa: E402

TIMEOUT = 90
AGENT_PACKAGE = "io.ohmyrasp.agent."
# The class name in a class-load line: "[Loaded <name> from <source>]" (Java 8 -verbose:class) or
# "[<uptime>][<tid>][<level>][class,load] <name> source: <source>" (Java 9 and later, with the decorations
# class_load_options asks for). The thread id and the source are kept to say where a late load happened.
LOADED = re.compile(r"^\[Loaded (\S+) from |\[class,load\]\s+(\S+)")
LOAD_THREAD = re.compile(r"^\[[^\]]*\]\[(\d+)\]")
LOAD_SOURCE = re.compile(r"(?: from | source: )(.*?)\]?$")
MARKS = ("RuleCaseDriver$OperationStart", "RuleCaseDriver$OperationEnd")
# The class that calls the library of an operation, by the library or by the operation. The Java sources are in library/.
LIBRARY_CLASSES = {"commons-text": "CommonsText", "fastjson": "Fastjson", "freemarker": "Freemarker", "groovy": "Groovy", "h2": "H2",
                   "commons-jxpath": "JxPath", "log4j-core": "Log4j", "ognl": "Ognl", "rhino": "Rhino", "snakeyaml": "SnakeYaml",
                   "spring-expression": "Spel", "unboundid-ldapsdk": "UnboundId", "velocity-engine-core": "Velocity", "velocity.merge": "VelocityTemplate", "xstream": "Xstream"}
# A named class of the agent that loads during the operation is a class missing from the agent's preload list. A
# lambda's hidden class is reported separately. A lambda linked at startup does not count as a load during the operation.
HIDDEN = re.compile(r"^(.*)\$\$Lambda(\$\d+)?/(0x[0-9a-f]+|\d+)$")


# Detail keys whose values are a rule's own constants (BodyEvidence.RULE_CONSTANTS): not request text.
RULE_CONSTANTS = {"decision_basis", "policy_basis", "process_operation", "argument_count", "multipart_source",
                  "archive_policy_sha256", "kind"}
ALLOWED = ("input_field", "input_value")
OPERAND = re.compile(r"^[A-Za-z_.]+, \d+ chars$")
# BodyEvidence.fixedMessage: the message of an event built from structured evidence.
FIXED_MESSAGE = "Rule {} matched a request that has a body; its operands are withheld"
PLACEHOLDER = re.compile(r"\{\w+\}")
MIN_TEXT = 3
PIECE = 3


def body_parts(body: str, content_type: str) -> tuple[list[str], list[str]]:
    """The keys and values of a request body (see the module docstring)."""
    keys, values = [], [rule_cases.CANARY]
    try:
        document = json.loads(body)
    except ValueError:
        document = None
    if document is not None and not isinstance(document, (str, int, float, bool)):
        def walk(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    keys.append(str(key))
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)
            elif isinstance(value, str):
                values.append(value)
        walk(document)
    elif "x-www-form-urlencoded" in content_type.lower():
        for key, value in parse_qsl(body.strip(), keep_blank_values=True):
            keys.append(key)
            values.append(value)
    else:
        values.append(body.strip())
    # A text with a placeholder the driver fills ({port}) is looked for by its literal pieces.
    def literal(texts):
        out = []
        for text in texts:
            out += [part for part in PLACEHOLDER.split(text) if len(part) >= MIN_TEXT]
        return out
    return literal(keys), literal(values)


def transformations(text: str) -> set[str]:
    """The text as is, case-changed, percent-encoded and -decoded, JSON-escaped and -unescaped."""
    out = {text, text.lower(), text.upper(), quote(text, safe=""), quote_plus(text, safe=""), unquote(text),
           unquote_plus(text), json.dumps(text)[1:-1], json.dumps(text, ensure_ascii=False)[1:-1]}
    try:
        out.add(json.loads('"' + text + '"'))
    except ValueError:
        pass
    return {item for item in out if len(item) >= MIN_TEXT}


def pieces(values: list[str]) -> set[str]:
    """Every three-character piece, lower-cased, of each value longer than four characters."""
    out = set()
    for value in values:
        if len(value) > 4:
            lowered = value.lower()
            out.update(lowered[i:i + PIECE] for i in range(len(lowered) - PIECE + 1))
    return out


def event_texts(event: dict) -> tuple[list[tuple[str, str]], bool]:
    """The (where, text) pairs of an event that are searched, and whether it is built from structured evidence."""
    algorithm = str(event.get("algorithm", ""))
    message = str(event.get("message", ""))
    structured = message == FIXED_MESSAGE.format(algorithm)
    details = event.get("details") or {}
    allowed = [str(details[key]) for key in ALLOWED if isinstance(details.get(key), str) and details.get(key)]
    out = [] if structured else [("message", message)]
    for key, value in details.items():
        if key in RULE_CONSTANTS or key in ALLOWED or not isinstance(value, str):
            continue
        if key == "operand" and OPERAND.match(value):
            continue
        out.append((f"details.{key}", value))
    request = event.get("request") or {}
    if isinstance(request, dict):
        for key in ("uri", "query", "body"):
            if isinstance(request.get(key), str):
                out.append((f"request.{key}", request[key]))
        for group in ("parameters", "headers"):
            items = request.get(group) or {}
            if isinstance(items, dict):
                for name, value in items.items():
                    out.append((f"request.{group}", str(name)))
                    for item in value if isinstance(value, list) else [value]:
                        out.append((f"request.{group}.{name}", str(item)))
    # The matched field's own name and value may be shown: taken out of every searched text.
    cleaned = []
    for where, text in out:
        for shown in allowed:
            text = text.replace(shown, " ")
        cleaned.append((where, text))
    return cleaned, structured


def body_text_in_events(case: rule_cases.Case, events: list[dict]) -> str | None:
    """The first body text an event carries, as 'rule: where carries text', or None."""
    sent = rule_cases.sent(case.request) if case.request is not None else None
    if sent is None or sent.body is None:
        return None
    content_type = next((v for k, v in sent.headers if k.lower() == "content-type"), "")
    keys, values = body_parts(case.request.get("body", sent.body), content_type)
    # What the case's request line and headers hold is not the body's: an event may show it.
    own = " ".join([sent.method, sent.uri, sent.query or ""] + [f"{k} {v}" for k, v in sent.headers]).lower()
    whole = set()
    for text in keys + values:
        whole |= transformations(text)
    whole = {text.lower() for text in whole if text.lower() not in own}
    short = {piece for piece in pieces(values) if piece not in own}
    for event in events:
        details = event.get("details") or {}
        allowed = " ".join(str(details.get(key, "")) for key in ALLOWED).lower()
        texts, structured = event_texts(event)
        for where, text in texts:
            lowered = text.lower()
            for needle in whole:
                if needle in allowed:
                    continue
                if needle in lowered:
                    return f"{event.get('algorithm')}: {where} carries {needle[:24]!r}"
            if structured:
                for piece in short:
                    if piece not in allowed and piece in lowered:
                        return f"{event.get('algorithm')}: {where} carries the piece {piece!r} of a body value"
    return None


def class_load_options(major: int, tmp: Path) -> list[str]:
    """JVM options that log class loading: to standard output on Java 8; on 9 and later to one file per case, with
    the loading thread's id, and never rotated (a rotated file would lose the start of the case)."""
    if major <= 8:
        return ["-verbose:class"]
    return [f"-Xlog:class+load:file={tmp / 'class-load.log'}:uptime,tid,level,tags:filecount=0"]


@dataclass
class LateLoads:
    named: tuple[str, ...]    # named agent classes loaded between the marks, in order
    hidden: tuple[str, ...]   # the source class of each hidden lambda class loaded between them
    where: dict               # named class -> "thread T, from SOURCE", for the reader of a failure


def late_agent_classes(text: str) -> LateLoads | None:
    """The agent classes the log shows loading between the driver's two marks. None unless the log holds exactly
    one start mark and one end mark, the start first: a missing, repeated or reversed mark leaves no window to
    judge, and the case is broken rather than passed. A load on a thread other than the one that loaded the marks
    (the driver's) is still a late load, and its thread says so."""
    loads = []
    for line in text.splitlines():
        m = LOADED.search(line)
        if m:
            thread = LOAD_THREAD.search(line)
            source = LOAD_SOURCE.search(line)
            loads.append((m.group(1) or m.group(2), thread.group(1) if thread else None,
                          source.group(1) if source else ""))
    names = [name for name, _, _ in loads]
    if names.count(MARKS[0]) != 1 or names.count(MARKS[1]) != 1:
        return None
    start, end = names.index(MARKS[0]), names.index(MARKS[1])
    if start > end:
        return None
    driver = loads[start][1]
    between = [load for load in loads[start + 1:end] if load[0].startswith(AGENT_PACKAGE)]
    # A lambda's class name carries a counter and an address that differ between runs: keep its source class.
    named, hidden, where = [], [], {}
    for name, thread, source in between:
        lambda_class = HIDDEN.match(name)
        if lambda_class:
            hidden.append(lambda_class.group(1))
            continue
        named.append(name)
        on = "thread unknown" if thread is None else f"thread {thread}" + (
            "" if thread == driver else " (not the driver's)")
        where.setdefault(name, f"{on}, from {source or 'unknown source'}")
    return LateLoads(tuple(named), tuple(hidden), where)


@dataclass
class Actual:
    effect: str            # block | log | none, or broken
    rule: str | None
    also: tuple[str, ...]
    note: str               # how the operation ended, for the reader
    late: tuple[str, ...] = ()  # named agent classes that loaded during the operation
    late_where: dict = None     # named class -> where it loaded (thread, source), for the failure message
    hidden: tuple[str, ...] = ()  # source class of each hidden lambda class that loaded during the operation


def spec_lines(case: rule_cases.Case, tmp: Path, classes: Path) -> str:
    pairs: list[tuple[str, str]] = [("tmp", str(tmp)), ("classes", str(classes))]
    if case.op:
        pairs.append(("op", case.op))
    if case.op in rule_cases.LIBRARIES:
        pairs.append(("library", LIBRARY_CLASSES.get(case.op) or LIBRARY_CLASSES[rule_cases.LIBRARIES[case.op]]))
    for key, value in case.args.items():
        pairs += [(f"{key}.{i}", v) for i, v in enumerate(value)] if isinstance(value, list) else [(key, value)]
    if case.completes_with:
        pairs.append(("completes_with", ",".join(case.completes_with)))
    sent = rule_cases.sent(case.request) if case.request is not None else None
    if sent:
        pairs += [("request.method", sent.method), ("request.uri", sent.uri),
                  ("request.address", case.request.get("address", "203.0.113.9"))]
        if sent.query is not None:
            pairs.append(("request.query", sent.query))
        if sent.body is not None:
            pairs.append(("request.body", sent.body))
        if "body_api" in case.request:
            pairs.append(("request.reader", ""))
        if "body_chunk" in case.request:
            pairs.append(("request.chunk", str(case.request["body_chunk"])))
        if case.request.get("client") == "let-in":
            pairs.append(("request.let-in", ""))
        if case.request.get("client") == "stranger":
            pairs.append(("login", "org.springframework.security.core.context.SecurityContextHolder"))
        attributes = list(case.request.get("attributes", {}).items())
        for prefix, entries in (("param", sent.params), ("header", sent.headers), ("attribute", attributes)):
            for i, (name, value) in enumerate(entries):
                pairs += [(f"{prefix}.{i}.name", name), (f"{prefix}.{i}.value", value)]
    body = sent.body if sent and sent.body else ""
    fill = lambda text: text.replace("{body}", body).replace("{tmp}", str(tmp)).replace("{classes}", str(classes))  # noqa: E731
    return "".join(f"{key}={fill(value).encode().hex()}\n" for key, value in pairs)


def run_case(case, agent, classpath, libraries, classes, work, major) -> tuple[Actual, str]:
    tmp = work / "cases" / f"{case.rule}--{case.name}"
    tmp.mkdir(mode=0o700)
    for name in case.setup.get("files", []):
        path = Path(name.replace("{tmp}", str(tmp)))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("rule case fixture\n")
    if case.op in rule_cases.LIBRARIES:
        jars = sorted((libraries / rule_cases.LIBRARIES[case.op]).glob("*.jar"))
        classpath = os.pathsep.join((classpath, *map(str, jars)))
    if case.request and case.request.get("client") == "stranger":
        classpath = os.pathsep.join((classpath, str(work / "stranger")))
    if case.stubs:
        stub_dir = tmp / "stubs"
        sources = []
        for name in case.stubs:
            package, _, simple = name.rpartition(".")
            source = stub_dir / "src" / f"{simple}.java"
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(f"package {package};\n/** A stand-in with the listed name; it does nothing. */\n"
                              f"public class {simple} implements java.io.Serializable {{\n"
                              "  private static final long serialVersionUID = 1L;\n}\n")
            sources.append(str(source))
        compiled = subprocess.run(["javac", "-d", str(stub_dir), *sources], capture_output=True, text=True)
        if compiled.returncode:
            return Actual("broken", None, (), "stub classes did not compile"), compiled.stdout + compiled.stderr
        classpath = os.pathsep.join((classpath, str(stub_dir)))
    log = tmp / "events.jsonl"
    props = [f"-D{k}={str(v).replace('{tmp}', str(tmp))}" for k, v in case.properties.items()]
    # The driver's report is a file, not a line of standard output: on Java 8 the class-load log shares
    # standard output and can split a line printed there.
    report = tmp / "rulecase-report.txt"
    if case.control:
        # Daemon-managed: the agent reads the control document at start, as it reads the daemon's.
        control = tmp / "control.json"
        members = {"mode": "block", **case.control}
        # The document carries the policy as the text that the control plane signed for.
        if "policy" in members:
            members["policy"] = json.dumps(members["policy"])
        control.write_text(json.dumps(members, indent=2) + "\n")
        control.chmod(0o600)
        settings = ["-Dohmyrasp.standalone=false", f"-Dohmyrasp.control={control}"]
    else:
        settings = ["-Dohmyrasp.standalone=true", "-Dohmyrasp.mode=block", "-Dohmyrasp.control=none"]
    command = ["java", "-Xverify:all", f"-javaagent:{agent}", *settings,
               "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={log}", *props,
               *class_load_options(major, tmp), f"-Drulecase.report={report}",
               "-cp", classpath, "RuleCaseDriver"]
    try:
        run = subprocess.run(command, input=spec_lines(case, tmp, classes), capture_output=True, text=True,
                             timeout=TIMEOUT, cwd=tmp)
    except subprocess.TimeoutExpired:
        return Actual("broken", None, (), f"driver did not finish in {TIMEOUT}s"), ""
    output = run.stdout + run.stderr
    reported = report.read_text() if report.exists() else ""
    result_lines = [line for line in reported.splitlines() if line.startswith("RULECASE\t")]
    if run.returncode or not result_lines:
        return Actual("broken", None, (), f"driver exited {run.returncode}"), output
    result = dict(part.split("=", 1) for part in result_lines[-1].split("\t")[1:])
    not_started = agent_not_started(result, output)
    if not_started:
        return Actual("broken", None, (), not_started), output
    logged = log.read_bytes() if log.exists() else b""
    events = []
    # Only what the operation wrote: an event from before the driver marked its start (the agent's startup, a
    # class the JVM loaded on the way) belongs to nothing the case did.
    start, end = int(result["log_start"]), int(result["log_end"])
    for line in logged[start:end].decode().splitlines():
        event = json.loads(line)
        if event.get("kind") == "detection":
            events.append(event)
    actual = classify(case, result, [(e["algorithm"], e["action"]) for e in events])
    if failures := agent_jvm.own_failures(log):
        actual = Actual("broken", actual.rule, actual.also, "the agent itself failed: " + "; ".join(failures))
    leak = body_text_in_events(case, events)
    if leak:
        actual = Actual("broken", actual.rule, actual.also, f"an event carries request-body text ({leak})")
    load_log = tmp / "class-load.log"
    late = late_agent_classes(load_log.read_text(errors="replace") if load_log.exists() else run.stdout)
    if late is None:
        return Actual("broken", None, (), "the class-load log does not hold one start and one end mark, in order"), \
            output
    actual.late, actual.hidden, actual.late_where = late.named, late.hidden, late.where
    return actual, output


def agent_not_started(result: dict, output: str) -> str | None:
    """Why the agent did not start in this JVM, or None when it did. A JVM without the agent lets everything
    through, so a case that expects "none" would otherwise pass on a launcher that skipped or failed."""
    if result.get("agent_state") != "installed":
        return f"the agent did not start: the launcher published ohmyrasp.agent.state='{result.get('agent_state', '')}'"
    if not agent_jvm.starts(output):
        return "the launcher published that the agent is installed, but the agent's start line is not in the JVM's output"
    return None


def classify(case, result: dict, events: list[tuple[str, str]]) -> Actual:
    actual = effect_of(case, result, events)
    if case.rule_events is not None and actual.effect in ("block", "log"):
        count = sum(1 for rule, _ in events if rule == actual.rule)
        if count != case.rule_events:
            return Actual("broken", actual.rule, actual.also,
                          f"{count} events of {actual.rule}, the case expects {case.rule_events} ({actual.note})")
    return actual


def effect_of(case, result: dict, events: list[tuple[str, str]]) -> Actual:
    entry, handler, op, ending = result.get("entry"), result.get("handler"), result.get("op"), result.get("ending", "")
    if case.request is None:
        outcome, note = op, ending
    elif handler == "yes" and result.get("body", "").startswith("blocked"):
        # The agent's exception ended the application's own read of the body: the read decided the body.
        outcome, note = "blocked", f"in the handler, while it read the body ({result['body']})"
    elif handler == "yes" and op == "not-run" and entry == "blocked":
        outcome, note = "blocked", f"in the handler, while it asked for the parameters ({result.get('entry_ending', '')})"
    elif handler == "yes":
        outcome, note = ("ran", "handler ran") if case.op is None else (op, f"in the handler: {ending}")
        if "body" in result:
            note += f", body {result['body']}"
    elif entry in ("blocked", "blocked-redirect"):
        outcome = "blocked"
        note = f"at request entry ({'redirected to ' + result.get('redirect', '') if entry == 'blocked-redirect' else result.get('entry_ending', '')})"
    else:
        outcome, note = "error", f"handler did not run; entry {entry}: {result.get('entry_ending', '')}"
    rules = list(dict.fromkeys(rule for rule, _ in events))
    blocks = list(dict.fromkeys(rule for rule, action in events if action == "block"))
    # Every case runs in block mode: an event says block or log, and anything else (monitor, a missing action)
    # means the agent did not run as the case declares, not a "log".
    unexpected = sorted({f"{rule}={action}" for rule, action in events if action not in ("block", "log")})
    if unexpected:
        return Actual("broken", None, tuple(rules), f"an event's action is neither block nor log: {', '.join(unexpected)}")
    if outcome == "error" or outcome not in ("ran", "blocked"):
        return Actual("broken", None, tuple(rules), f"the operation failed without the agent: {note}")
    # The witness is a file-system observation after the operation (see RuleCaseDriver.perform), not of the launch.
    witness, witness_path = result.get("witness"), case.args.get("witness", "")
    if witness_path and witness not in ("present", "absent"):
        return Actual("broken", None, tuple(rules), f"the case names the witness {witness_path} but the driver "
                      f"reported no observation of it ({note})")
    if witness == "present" and outcome == "blocked":
        return Actual("broken", None, tuple(rules), f"blocked, but the operation ran: {witness_path} exists ({note})")
    if witness == "absent" and outcome == "ran":
        return Actual("broken", None, tuple(rules), f"the operation did not happen: no {witness_path} ({note})")
    if outcome == "blocked":
        if not blocks:
            return Actual("broken", None, tuple(rules), f"blocked, but no event says block: {note}")
        return Actual("block", blocks[-1], tuple(r for r in rules if r != blocks[-1]), note)
    if blocks:
        return Actual("broken", blocks[0], tuple(rules), f"an event says block, but the operation ran: {note}")
    if rules:
        return Actual("log", rules[0], tuple(rules[1:]), note)
    return Actual("none", None, (), note)


def matches(case: rule_cases.Case, actual: Actual) -> bool:
    if actual.effect != case.effect or set(case.rules) != ({actual.rule, *actual.also} if actual.rule else set()):
        return False
    # Only one rule can stop an operation. Of rules that record it, any may come first.
    return case.effect != "block" or actual.rule == case.rule


def describe(effect: str, rules: tuple[str, ...]) -> str:
    return " ".join((effect, ", ".join(rules))).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--api-dir", type=Path, help="directory holding the staged servlet API JAR")
    parser.add_argument("--libraries", type=Path, required=True, help="directory holding the staged libraries, each in its own directory")
    parser.add_argument("--file", action="append", default=[], help="run only the cases of this rule; repeatable")
    parser.add_argument("--case", action="append", default=[], help="run only cases with this name; repeatable")
    parser.add_argument("--print-actual", action="store_true",
                        help="print what the agent answered to each case, tab-separated, and do not fail")
    parser.add_argument("--benign-only", action="store_true", help="only replay normal application cases")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 4, help="driver JVMs at once")
    parser.add_argument("--cases-dir", type=Path, default=rule_cases.CASES, help=argparse.SUPPRESS)
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    cases = rule_cases.load(args.cases_dir)
    if args.benign_only:
        cases = [c for c in cases if c.kind == "benign"]
    known_files = {c.rule for c in cases}
    unknown = [f for f in args.file if f not in known_files]
    if unknown:
        raise SystemExit(f"no case file {', '.join(unknown)} in {args.cases_dir}")
    cases = [c for c in cases if (not args.file or c.rule in args.file) and (not args.case or c.name in args.case)]
    if not cases:
        raise SystemExit("no case selected")
    major = agent_jvm.java_major()
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="rule-cases-") as directory:
        work = Path(directory)
        # The control reader rejects any group-writable ancestor, including one
        # implicitly created by mkdir(parents=True) under a shared umask.
        (work / "cases").mkdir(mode=0o700)
        classes, remote = work / "classes", work / "remote"
        api = api_jar("javax", work, args.api_dir)
        jars = os.pathsep.join(map(str, [api, *args.libraries.glob("*/*.jar")]))
        for output, sources, options in ((classes, [*HERE.glob("*.java"), *HERE.glob("library/*.java"), *HERE.glob("fixture/ldap/*.java"), *HERE.glob("fixture/server/*.java")], ["-cp", jars]),
                                         (remote, [HERE / "remote/RemoteGreeting.java"], []),
                                         (work / "stranger", HERE.glob("fixture/stranger/*.java"), [])):
            output.mkdir()
            compiled = subprocess.run(["javac", "-nowarn", "-proc:none", *options, "-d", str(output), *map(str, sources)], capture_output=True, text=True)
            if compiled.returncode:
                raise SystemExit(compiled.stdout + compiled.stderr)
        classpath = os.pathsep.join((str(classes), str(api)))
        with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
            results = list(pool.map(lambda c: run_case(c, agent, classpath, args.libraries.resolve(), remote, work, major), cases))
        failures = 0
        late_failures = 0
        late_by_class: dict[str, list[str]] = {}
        hidden_by_source: dict[str, list[int]] = {}   # per source class, how many hidden classes each case loaded
        hidden_cases: dict[str, list[str]] = {}
        for case, (actual, output) in zip(cases, results):
            if args.print_actual:
                print(case.id, case.kind, describe(actual.effect, (actual.rule, *actual.also) if actual.rule else ()), actual.note, sep="\t")
                continue
            late = list(dict.fromkeys(actual.late))
            for name in late:
                late_by_class.setdefault(name, []).append(case.id)
            for source in dict.fromkeys(actual.hidden):
                hidden_by_source.setdefault(source, []).append(actual.hidden.count(source))
                hidden_cases.setdefault(source, []).append(case.id)
            if late:
                late_failures += 1
                where = actual.late_where or {}
                print(f"LATE {case.id}: agent classes loaded during the operation: "
                      + ", ".join(f"{name} ({where[name]})" if name in where else name for name in late))
            if actual.hidden:
                late_failures += 1
                print(f"HIDDEN {case.id}: lambda classes created during the operation, from: "
                      f"{', '.join(dict.fromkeys(actual.hidden))}")
            if not matches(case, actual):
                failures += 1
                print(f"FAIL {case.id} ({case.kind})\n  expected: {describe(case.effect, case.rules)}\n"
                      f"  answered: {describe(actual.effect, (actual.rule, *actual.also) if actual.rule else ())}\n  ended:    {actual.note}")
                if actual.effect == "broken" and output.strip():
                    print("  driver output:\n    " + "\n    ".join(output.strip().splitlines()[-15:]))
    elapsed = time.monotonic() - started
    if args.print_actual:
        print(f"# {len(cases)} case(s) in {elapsed:.1f}s")
        return
    print(f"{len(cases) - failures}/{len(cases)} rule case(s) matched in {elapsed:.1f}s ({args.jobs} at once)")
    affected = len({case_id for ids in late_by_class.values() for case_id in ids})
    print(f"{len(late_by_class)} agent class(es) loaded during an operation, in {affected} of {len(cases)} case(s)")
    for name, ids in sorted(late_by_class.items()):
        print(f"  late {name}: {len(ids)} case(s), first {ids[0]}")
    # The most hidden classes one case loaded from a source class is the least number of lambda sites it has that
    # the cases reach; the same class from two cases may be two sites or one.
    sites = {source: max(counts) for source, counts in hidden_by_source.items()}
    print(f"{sum(sites.values())} hidden lambda class(es) at least, from {len(sites)} source class(es), created during "
          "an operation")
    for source, count in sorted(sites.items()):
        print(f"  hidden {source}: {count} lambda class(es) in one case, {len(hidden_cases[source])} case(s), "
              f"first {hidden_cases[source][0]}")
    if failures or late_failures:
        raise SystemExit(f"{failures} rule case(s) differ from what their file declares; "
                         f"{late_failures} loaded an agent class during the operation")


if __name__ == "__main__":
    main()
