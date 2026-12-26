"""The rule cases: loads java-agent/rules/cases/*.toml and says what is wrong with them.

One file for each rule holds attacks that the rule stops and look-alikes that it lets pass:

    [[case]]
    name = "address-goes-on-with-a-command"   # unique in the file
    kind = "attack"                           # or "benign"
    op = "process.exec"                       # what the program does; see OPS. Without one, only the request is judged
    args = { argv = ["sh", "-c", "echo 127.0.0.1; id"] }
    request = { params = { host = "127.0.0.1; id" } }   # without one, the program does it by itself

What the agent answers, when it is not to block the attack or to let the look-alike pass:

    expect = "log"                            # block | log | none
    why = "..."                               # needed when an attack is not blocked
    also = ["write_code"]                     # other rules that report the same input

The request:

    method, uri                               GET, or POST with a body or a form; /app
    params = { file = "a.txt" }               in the query, or in the form that a POST sends
    query = "a=1&a=2"                         instead of params, as it is written
    json = { file = "a.txt" }                 the body. The probe adds a password, which must not turn up in an event
    body = "<order/>"                         the body as it is written, with its Content-Type in headers
    body_api = "reader"                       the program reads it with getReader()
    body_chunk = 7                            the server hands out no more bytes than this at once
    body_repeat = 3                           the body is this often what is written
    headers = { "X-Api-Version" = "1" }
    attributes = { "name" = "value" }         what the server says about the request
    address = "10.0.0.7"                      where the client is; somewhere on the internet
    client = "let-in"                         the program's login let the client in; "stranger": it did not. Without this
                                              the program has no login that the agent can read

How the case is run:

    completes_with = ["NamingException"]      exceptions that end the operation when the agent lets it through, by their
                                              simple names or those of a superclass
    setup = { files = ["{tmp}/a/b.txt"] }     files that are there before
    stubs = ["org.example.Gadget"]            empty serializable classes with these names
    properties = { "app.ping" = "sh -c echo" }    more system properties. They are the program's settings for the agent. It
                                              records a command that matters and that neither code nor settings nor a
                                              request holds, and the args of a case are in none of them
    control = { outside_request = "log" }     members of a control document, as the daemon writes it. The agent then runs
                                              under the daemon and not alone
    rule_events = 1                           how many events of the rule a block or a log writes

In every text {tmp} is a directory of the case's own, {port} a server on this machine that answers everything, {classes}
the directory of the class that this server hands out, and {body} the body of the request.

java-agent/scripts/test_rule_cases.py compares the files with the list of rules, and the rule-cases probe runs them.
"""
from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

CASES = Path(__file__).resolve().parents[2] / "rules" / "cases"
UNCOVERED = "uncovered.toml"
KINDS = {"attack": "block", "benign": "none"}   # and what the agent answers unless the case says otherwise
EFFECTS = ("block", "log", "none")
# A value in the bodies that no rule matches: an event that shows it leaks what people typed.
CANARY = "hunter2-Secret"
# The operations that call a library, and the directory with its JARs. Each takes one text.
LIBRARIES = {
    "commons-text.replace": "commons-text", "fastjson.parse": "fastjson", "freemarker.render": "freemarker",
    "groovy.evaluate": "groovy", "h2.execute": "h2", "jxpath.evaluate": "commons-jxpath", "ldap.filter": "unboundid-ldapsdk", "log4j.replace": "log4j-core",
    "ognl.evaluate": "ognl", "rhino.evaluate": "rhino", "snakeyaml.parse": "snakeyaml",
    "spel.evaluate": "spring-expression", "velocity.merge": "velocity-engine-core", "velocity.render": "velocity-engine-core", "xstream.parse": "xstream",
}
# Operation -> what it needs, and what it takes besides.
OPS = {
    "process.exec": ({"argv"}, {"api", "env"}),
    "script.run": ({"path", "content", "argv"}, set()),       # writes the file and then starts the command
    "script.fetch": ({"url"}, set()),                         # starts the script that a server answers with
    "registry.register": (set(), set()),
    "jmx.invoke": ({"operation", "argument"}, set()),
    "jaas.directory": ({"operation"}, {"url"}),
    "file.read": ({"path"}, {"api"}),
    "file.write": ({"path"}, {"api", "content"}),
    "page.save": ({"path", "content"}, set()),                # by code that knows how pages end
    "file.list": ({"path"}, {"api"}),
    "file.delete": ({"path"}, {"api"}),
    "file.rename": ({"source", "destination"}, {"api"}),
    "file.link": ({"source", "destination"}, {"type"}),
    "request.forward": ({"path"}, set()),
    # type is text/html, and an empty one means that the program names none. pieces: how many letters it writes at once.
    "page.show": ({"page"}, {"type", "disposition", "pieces"}),
    "jndi.lookup": ({"name"}, set()),
    "net.open": ({"url"}, set()),
    "net.socket": ({"address"}, set()),                       # a host and a port, for a program that speaks its own protocol
    "memory.dump": ({"path"}, set()),
    "classloader.remote": ({"url", "class"}, set()),
    "library.load": ({"path"}, set()),
    "deserialize": ({"class"}, set()),
    "xml.parse": ({"document"}, set()),
    "archive.extract": ({"entry", "path"}, set()),
    "base64.decode": ({"input"}, {"api"}),
    "jdbc.connect": ({"url"}, set()),
    "sql.execute": ({"sql"}, set()),
    # witness: a file that the document creates. It must be there afterwards exactly when the agent let the document pass.
    # returns: the first object as text. A hook that lost an argument on the way shows here.
    "beans.decode": ({"document"}, {"witness", "returns"}),
    "java.compile": ({"source"}, {"api"}),
    "xpath.evaluate": ({"expression"}, set()),
    "token.check": ({"secret"}, set()),                       # whether the bearer token of the request is signed with it
    **{op: ({"text"}, set()) for op in LIBRARIES},
}
LISTS = ("argv", "env")
CASE_KEYS = {"name", "kind", "op", "args", "request", "expect", "why", "also", "completes_with", "setup", "stubs",
             "properties", "control", "rule_events"}
REQUEST_KEYS = {"method", "uri", "params", "query", "json", "body", "body_api", "body_chunk", "body_repeat", "headers",
                "attributes", "address", "client"}


@dataclass(frozen=True)
class Case:
    rule: str            # the rule that the file is named for
    name: str
    kind: str
    effect: str
    why: str = ""
    also: tuple[str, ...] = ()
    op: str | None = None
    args: dict = field(default_factory=dict)
    request: dict | None = None
    completes_with: tuple[str, ...] = ()
    setup: dict = field(default_factory=dict)
    stubs: tuple[str, ...] = ()
    properties: dict = field(default_factory=dict)
    control: dict = field(default_factory=dict)
    rule_events: int | None = None

    @property
    def id(self) -> str:
        return f"{self.rule}::{self.name}"

    @property
    def rules(self) -> tuple[str, ...]:
        """The rules whose events the case expects."""
        return () if self.effect == "none" else (self.rule, *self.also)


@dataclass(frozen=True)
class Sent:
    """What the server is sent for a case."""
    method: str
    uri: str
    query: str | None
    params: list[tuple[str, str]]
    headers: list[tuple[str, str]]
    body: str | None


class SchemaError(Exception):
    pass


def _pairs(table: dict) -> list[tuple[str, str]]:
    return [(name, value) for name, values in table.items() for value in ([values] if isinstance(values, str) else values)]


def sent(request: dict) -> Sent:
    params, headers = _pairs(request.get("params", {})), _pairs(request.get("headers", {}))
    query, body = request.get("query"), request.get("body")
    method = request.get("method") or ("POST" if body is not None or "json" in request else "GET")
    named = {name.lower() for name, _ in headers}
    kind = None
    if "json" in request:
        body, kind = json.dumps({**request["json"], "password": CANARY}, ensure_ascii=False), "application/json"
    elif body is None and params and method == "POST":
        body, kind = urlencode(params), "application/x-www-form-urlencoded"
    elif params and query is None:
        query = urlencode(params)
    if query and not params:
        params = parse_qsl(query, keep_blank_values=True)
    if kind and "content-type" not in named:
        headers.append(("Content-Type", kind))
    if "user-agent" not in named:
        headers.append(("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"))
    return Sent(method, request.get("uri", "/app"), query, params, headers,
                None if body is None else body * request.get("body_repeat", 1))


def _texts(value) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(v, str) for v in value)


def _table(value) -> bool:
    return isinstance(value, dict) and all(isinstance(v, str) or _texts(v) for v in value.values())


def _operation_problems(op, args) -> list[str]:
    if op is None:
        return ["args need an op"] if args else []
    if op not in OPS:
        return [f"op must be one of {', '.join(OPS)}"]
    required, optional = OPS[op]
    problems = []
    if missing := required - set(args):
        problems.append(f"{op} needs args {', '.join(sorted(missing))}")
    if unknown := set(args) - required - optional:
        problems.append(f"{op} takes no args {', '.join(sorted(unknown))}")
    return problems + [f"arg {key} is a {'list of strings' if key in LISTS else 'string'}" for key, value in args.items()
                       if not (_texts(value) if key in LISTS else isinstance(value, str))]


def _request_problems(request) -> list[str]:
    if not isinstance(request, dict):
        return ["request is a table"]
    problems = [f"request has no key {key}" for key in request if key not in REQUEST_KEYS]
    problems += [f"request {key} is a string" for key in ("method", "uri", "query", "body", "address")
                 if not isinstance(request.get(key, ""), str)]
    problems += [f"request {key} maps names to a string or a list of strings" for key in ("params", "headers", "attributes")
                 if not _table(request.get(key, {}))]
    if not isinstance(request.get("json", {}), dict):
        problems.append("request json is a table")
    if sum(key in request for key in ("json", "body")) > 1 or sum(key in request for key in ("params", "query")) > 1:
        problems.append("request has json or body, and params or query")
    if request.get("client", "let-in") not in ("let-in", "stranger"):
        problems.append("request client is let-in or stranger")
    if request.get("body_api", "reader") != "reader":
        problems.append("request body_api is reader")
    problems += [f"request {key} is a positive number" for key in ("body_chunk", "body_repeat")
                 if type(request.get(key, 1)) is not int or request.get(key, 1) < 1]
    return problems


def _problems(raw: dict) -> list[str]:
    problems = [f"unknown key {key}" for key in raw if key not in CASE_KEYS]
    name, kind, op, args = raw.get("name"), raw.get("kind"), raw.get("op"), raw.get("args", {})
    if not isinstance(name, str) or not name.replace("-", "").isalnum() or name != name.lower():
        problems.append("name is lower-case words joined by hyphens")
    if kind not in KINDS:
        problems.append("kind must be attack or benign")
    problems += _operation_problems(op, args)
    if "request" in raw:
        problems += _request_problems(raw["request"])
    elif op is None:
        problems.append("a case has an op, a request or both")
    effect = raw.get("expect", KINDS.get(kind))
    if effect not in EFFECTS:
        problems.append(f"expect must be one of {', '.join(EFFECTS)}")
    if kind == "attack" and effect != "block" and not str(raw.get("why", "")).strip():
        problems.append(f"an attack that is answered with {effect} says why")
    if kind == "benign" and effect != "none":
        problems.append("a benign case expects none")
    if effect == "none" and raw.get("also"):
        problems.append("a case that expects none names no other rules")
    problems += [f"{key} is a list of strings" for key in ("also", "completes_with", "stubs") if key in raw and not _texts(raw[key])]
    problems += [f"{key} is a table" for key in ("properties", "control", "setup") if not isinstance(raw.get(key, {}), dict)]
    if "mode" in raw.get("control", {}):
        problems.append("the probe writes the mode")
    if not all(isinstance(f, str) and f.startswith("{tmp}/") for f in raw.get("setup", {}).get("files", [])):
        problems.append("setup files are below {tmp}/")
    if type(raw.get("rule_events", 1)) is not int or raw.get("rule_events", 1) < 1:
        problems.append("rule_events is a positive number")
    return problems


def parse(rule: str, text: str) -> tuple[list[Case], list[str]]:
    """The cases of one file, and everything that is wrong with it."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [], [f"{rule}: {error}"]
    errors = [f"{rule}: a case file holds [[case]] entries and no {key}" for key in data if key != "case"]
    if not data.get("case"):
        errors.append(f"{rule}: holds no [[case]]")
    cases, names = [], set()
    for number, raw in enumerate(data.get("case", []), 1):
        problems = _problems(raw)
        if raw.get("name") in names:
            problems.append("name repeated in the file")
        names.add(raw.get("name"))
        errors += [f"{rule}::{raw.get('name', f'#{number}')}: {problem}" for problem in problems]
        if not problems:
            values = {key: tuple(value) if key in ("also", "completes_with", "stubs") else value
                      for key, value in raw.items() if key != "expect"}
            cases.append(Case(rule=rule, effect=raw.get("expect", KINDS[raw["kind"]]), **values))
    return cases, errors


def case_files(directory: Path = CASES) -> list[Path]:
    return sorted(p for p in directory.glob("*.toml") if p.name != UNCOVERED)


def load(directory: Path = CASES) -> list[Case]:
    """Every case; SchemaError lists every problem when any file is invalid."""
    cases, errors = [], []
    for path in case_files(directory):
        found, problems = parse(path.stem, path.read_text(encoding="utf-8"))
        cases += found
        errors += problems
    if errors:
        raise SchemaError("\n".join(errors))
    return cases


def load_uncovered(directory: Path = CASES) -> dict[str, str]:
    """Rule -> why no case shows it."""
    result: dict[str, str] = {}
    for group in tomllib.loads((directory / UNCOVERED).read_text(encoding="utf-8")).get("uncovered", []):
        for rule in group["ids"]:
            if rule in result:
                raise SchemaError(f"{UNCOVERED}: {rule} is listed twice")
            result[rule] = group["reason"]
    return result


def covered(cases: list[Case]) -> set[str]:
    """The rules with a file that shows an attack caught and a look-alike spared."""
    spared = {case.rule for case in cases if case.kind == "benign"}
    return {case.rule for case in cases if case.kind == "attack" and case.effect != "none"} & spared
