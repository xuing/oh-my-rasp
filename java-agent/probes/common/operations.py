"""Asks an OperationServer for the same things without the agent and with it.

An ordinary request gets the same answer and leaves the same files behind. An attack has an effect without the agent: its
answer shows something, a file changes, or a host of the attacker is visited. With the agent a rule stops it, and nothing
of that happens.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import threading
import time
from urllib.parse import quote, urlencode

from agent_jvm import java_major
from web_server import WebServer

COMMON = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Case:
    name: str
    operation: str
    values: dict[str, str] = field(default_factory=dict)  # {here} is the directory of the server, {attacker} an address
    rule: str | None = None  # the rule that stops it, for an attack
    shows: str | None = None  # what the answer has when an attack works. Without it, files or visits tell
    body: bytes | None = None  # sent as it is, with the values in the query
    kind: str = "application/octet-stream"
    java: tuple[int, int] = (8, 99)  # an attack that Java itself stops elsewhere shows nothing there
    windows: bool | None = None  # only there, or only elsewhere


class Attacker:
    """A host on this machine that belongs to the attacker. It counts the visits and serves files."""

    def __init__(self, files: Callable[[str], dict[str, bytes]]):
        attacker = self
        self.visits = 0

        class Handler(BaseHTTPRequestHandler):
            timeout = 0.3  # hang up on a client that speaks something else and waits for us

            def do_GET(self):
                content = attacker.files.get(self.path)
                self.send_response(200 if content is not None else 404)
                self.end_headers()
                self.wfile.write(content or b"")

            def log_message(self, *message):
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def verify_request(self, *connection):
                attacker.visits += 1
                return True

            def handle_error(self, *connection):  # a client that speaks something else
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        self.address = f"127.0.0.1:{self.server.server_port}"
        self.files = files(self.address)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def files_below(directory: Path) -> dict[str, bytes]:
    """The files that the application has, without what the server and the JVM keep for themselves."""
    return {str(file.relative_to(directory)): file.read_bytes() for file in sorted(directory.rglob("*"))
            if file.is_file() and file.relative_to(directory).parts[0] not in ("tomcat", "events.jsonl", "stderr.txt")}


def compile_java(sources: list[Path], libraries: str, classes: Path):
    classes.mkdir()
    run = subprocess.run(["javac", "-nowarn", "-encoding", "UTF-8", "-cp", libraries, "-d", classes, *sources], capture_output=True, text=True)
    if run.returncode:
        raise SystemExit(f"the application does not compile:\n{run.stdout}{run.stderr}")


def check(cases: list[Case], command: list[str], agent: Path, work: Path, files: dict[str, bytes],
          attacker_files: Callable[[str], dict[str, bytes]] = lambda address: {}):
    """`files` are those that the application starts with. The server prepares nothing else."""
    java, windows = java_major(), os.name == "nt"
    attacker = Attacker(attacker_files)
    wrong, skipped, ordinary, attacks = [], [], 0, 0
    with WebServer(work / "alone", command, None, files) as alone, WebServer(work / "guarded", command, agent, files) as guarded:
        for case in cases:
            if not case.java[0] <= java <= case.java[1] or case.windows not in (None, windows):
                skipped.append(case.name)
                continue
            seen = []
            for server in (alone, guarded):
                directory = work / server.name
                target = "/" + quote(case.operation)
                before, visits = files_below(directory), attacker.visits
                values = {name: value.replace("{here}", str(directory)).replace("{attacker}", attacker.address) for name, value in case.values.items()}
                try:
                    if case.body is None:
                        answer = server.ask("POST", target, urlencode(values))
                    else:
                        query = "?" + "&".join(f"{quote(name)}={quote(value, safe='')}" for name, value in values.items()) if values else ""
                        answer = server.ask("POST", target + query, case.body.replace(b"{attacker}", attacker.address.encode()), case.kind)
                except TimeoutError:
                    raise SystemExit(f"{case.name}: no answer from the server {server.name}")
                after = settled(directory, before, case.rule is not None and case.shows is None and server is alone, attacker, visits)
                changed = {name for name in {*before, *after} if before.get(name) != after.get(name)}
                works = case.shows in answer.body if case.shows else bool(changed) or attacker.visits > visits
                seen.append((answer, {name: after.get(name) for name in changed}, works))
                if case.rule:  # the next case starts from the same files
                    restore(directory, before, changed)
            (before, left, worked), (after, left_guarded, works) = seen
            if case.rule is None:
                ordinary += 1
                same = (before.status, before.body, left) == (after.status, after.body, left_guarded) and before.body.startswith("done")
                problem = None if same and not after.findings else "does not work, or gets another answer with the agent, or a finding"
            else:
                attacks += 1
                problem = ("has no effect without the agent" if not worked else "has its effect with the agent" if works
                           else None if after.blocked_by(case.rule) else f"is not stopped by {case.rule}")
            if problem:
                wrong.append(f"{case.name}: {problem}\n    /{case.operation} {case.values} {(case.body or b'')[:300]!r}\n    alone: {before}\n"
                             f"      files: {sorted(left)}\n    guarded: {after}\n      files: {sorted(left_guarded)}")
    print("\n".join(wrong))
    print(f"{ordinary} ordinary requests and {attacks} attacks" + (f"; not on this Java or system: {', '.join(skipped)}" if skipped else ""))
    if wrong:
        raise SystemExit(f"{len(wrong)} case(s) failed")


def settled(directory: Path, before: dict[str, bytes], expected: bool, attacker: Attacker, visits: int) -> dict[str, bytes]:
    """The files after a request. A program that an attack started may need a moment for its own."""
    after = files_below(directory)
    if expected:
        for _ in range(100):
            if after != before or attacker.visits > visits:
                break
            time.sleep(0.02)
            after = files_below(directory)
    return after


def restore(directory: Path, before: dict[str, bytes], changed: set[str]):
    for name in changed:
        file = directory / name
        if name in before:
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(before[name])
        else:
            file.unlink()
