"""A web server in a JVM of its own, so that a probe can send it the same requests with the agent and without it."""
from __future__ import annotations

from dataclasses import dataclass
import html
import http.client
import json
from pathlib import Path
import re
import subprocess
import threading

from agent_jvm import own_failures

SECONDS = 60  # for a server to start, and for one answer


FORM = "application/x-www-form-urlencoded"


@dataclass(frozen=True)
class Answer:
    status: int
    body: str
    findings: list[dict]  # what the agent logged while the server worked on the request

    def blocked_by(self, rule: str) -> bool:
        return any(f["action"] == "block" and f["algorithm"] == rule for f in self.findings)

    def __str__(self) -> str:
        text = " ".join(html.unescape(re.sub(r"(?s)<style.*?</style>|<[^>]*>", " ", self.body)).split())
        findings = "".join(f"\n        {f['action']} {f['algorithm']} {json.dumps(f['details'], ensure_ascii=False)}" for f in self.findings)
        return f"{self.status} {text[:500]}\n      findings: {findings or 'none'}"


class WebServer:
    """
    Runs `java ... command`. The program prints `port N` when it listens, and ends when its input does. Two servers
    start at the same time when both are made before either is asked for something.
    """

    def __init__(self, directory: Path, command: list[str], agent: Path | None = None, files: dict[str, bytes] | None = None,
                 control: dict | None = None):
        directory.mkdir()
        for name, content in (files or {}).items():
            (directory / name).parent.mkdir(parents=True, exist_ok=True)
            (directory / name).write_bytes(content)
        self.name = directory.name
        self.log = directory / "events.jsonl"
        self.errors = directory / "stderr.txt"
        self.read = 0
        self.listening = None
        settings = ["-Dohmyrasp.standalone=true", "-Dohmyrasp.control=none"]
        if control is not None:  # what an operator sets
            (directory / "control.json").write_text(json.dumps(control))
            settings = [f"-Dohmyrasp.control={directory / 'control.json'}"]
        flags = [] if agent is None else [
            "-Xverify:all", f"-javaagent:{agent}", *settings,
            "-Dohmyrasp.mode=block", "-Dohmyrasp.log.sync=true", f"-Dohmyrasp.log={self.log}"]
        with self.errors.open("w") as errors:
            self.process = subprocess.Popen(["java", *flags, *command], cwd=directory, text=True,
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)

    def __enter__(self) -> WebServer:
        return self

    def __exit__(self, failure, *more):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()
        if failure is None and (failures := own_failures(self.log)):
            raise SystemExit(f"{self.name}: the agent itself failed: " + "; ".join(failures))

    def port(self) -> int:
        if self.listening is None:
            late = threading.Timer(SECONDS, self.process.kill)
            late.start()
            said = []
            for line in self.process.stdout:
                said.append(line)
                if line.startswith("port "):
                    self.listening = int(line[5:])
                    break
            late.cancel()
            if self.listening is None:
                raise SystemExit(f"{self.name} did not start:\n{''.join(said)}{self.errors.read_text()[-3000:]}")
        return self.listening

    def ask(self, method: str, target: str, body: str | bytes | None = None, kind: str = FORM, more: dict[str, str] | None = None) -> Answer:
        # The client is outside, and a server in front of this one says so.
        headers = {"Connection": "close", "X-Forwarded-For": "203.0.113.9", **(more or {})}
        if body is not None:
            headers["Content-Type"] = kind
        connection = http.client.HTTPConnection("127.0.0.1", self.port(), timeout=SECONDS)
        try:
            connection.request(method, target, body, headers)
            response = connection.getresponse()
            received = b""
            try:
                while piece := response.read1(1 << 16):
                    received += piece
            except (http.client.IncompleteRead, ConnectionError):
                pass  # the server broke off, and this is what a browser has of the page
        finally:
            connection.close()
        return Answer(response.status, received.decode("utf-8", "replace"), self.findings())

    def findings(self) -> list[dict]:
        """What the agent found since the last call. It logs a finding before the program can go on."""
        if not self.log.exists():
            return []
        with self.log.open(encoding="utf-8") as log:
            log.seek(self.read)
            lines = log.readlines()
            self.read = log.tell()
        return [event for line in lines if (event := json.loads(line)).get("kind") == "detection"]
