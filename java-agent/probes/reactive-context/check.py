"""Send requests to a server without servlets, which does the work for them in other threads.

One thread reads all requests there. An ordinary request gets the same answer with the agent as without it, and an attack
is stopped wherever the work is done, with its own request in the event. When Reactor takes values from thread to thread,
the agent also knows for whom a thread works when the operation does not show it, so an operator can have a rule about one
request only.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import quote
from urllib.request import urlopen

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
from web_server import SECONDS, WebServer  # noqa: E402

FILES = {"data/report.txt": b"weekly report\n"}
PRIVATE = "/etc/passwd"
WAYS = {
    "/here": "the thread that read the request",
    "/worker": "another thread",
    "/retry": "another thread, the second time",
    "/timeout": "the thread of a clock",
}
RULE = "one-request-only"
CONTROL = {"mode": "block", "custom_rules": [{
    "id": RULE, "hook": "command", "action": "log", "arg_contains": "printf",
    "when": [{"field": "request.param.name", "op": "equals", "value": "alpha"}]}]}


def fetch(server: WebServer, target: str) -> str:
    with urlopen(f"http://127.0.0.1:{server.port()}{target}", timeout=SECONDS) as answer:
        return answer.read().decode()


def check(mode: str, alone: WebServer, guarded: WebServer) -> list[str]:
    wrong = []
    for path, where in WAYS.items():
        before, after = (server.ask("GET", f"{path}?name=report.txt") for server in (alone, guarded))
        if before.body != "weekly report\n" or (after.status, after.body) != (200, before.body) or after.findings:
            wrong.append(f"{mode}: a report read by {where} gets another answer with the agent, or a finding\n    alone: {before}\n    guarded: {after}")
        before, after = (server.ask("GET", f"{path}?name={quote(PRIVATE)}") for server in (alone, guarded))
        asked = {finding["request"]["uri"] for finding in after.findings}
        if "root:" not in before.body or "root:" in after.body or not after.blocked_by("read_private") or asked != {path}:
            wrong.append(f"{mode}: a private file read by {where} is not stopped, or another request is blamed\n    alone: {before}\n    guarded: {after}")
    for server in alone, guarded:
        with ThreadPoolExecutor(2) as pool:
            answers = list(pool.map(lambda name: fetch(server, f"/both?name={name}"), ("alpha", "beta")))
        if answers != ["alpha", "beta"]:
            wrong.append(f"{mode}: two requests at once get {answers} from {server.name}")
    found = [(finding["algorithm"], finding["request"]["query"], finding["details"].get("payload")) for finding in guarded.findings()]
    # Without the library nobody says for whom the other thread works, so a rule about a request finds nothing there.
    if found != ([(RULE, "name=alpha", "printf %s alpha")] if mode == "carried" else []):
        wrong.append(f"{mode}: the rule about one of two requests found {found}")
    return wrong


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--libs", type=Path, required=True)
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    jars = sorted(args.libs.resolve(strict=True).glob("*.jar"))
    wrong = []
    with tempfile.TemporaryDirectory(prefix="webflux-") as tmp:
        work = Path(tmp)
        classes = work / "classes"
        path = os.pathsep.join(map(str, [classes, *jars]))
        subprocess.run(["javac", "-cp", path, "-d", classes, Path(__file__).with_name("ReactiveReports.java")], check=True)
        for mode in "carried", "alone":
            libraries = [jar for jar in jars if mode == "carried" or not jar.name.startswith("context-propagation-")]
            command = ["-cp", os.pathsep.join(map(str, [classes, *libraries])), "ReactiveReports", mode]
            with WebServer(work / f"{mode}-alone", command, files=FILES) as alone, \
                    WebServer(work / f"{mode}-guarded", command, agent, files=FILES, control=CONTROL) as guarded:
                faults = check(mode, alone, guarded)
                print("\n".join(faults) or f"{mode}: {len(WAYS)} ordinary requests get the same answer, {len(WAYS)} attacks are stopped", flush=True)
                wrong += faults
    if wrong:
        raise SystemExit(f"{len(wrong)} case(s) failed")


if __name__ == "__main__":
    main()
