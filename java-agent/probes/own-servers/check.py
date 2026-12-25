"""Send ordinary messages and attacks to servers that have no servlets, and compare the answers with and without the packaged agent.

The servers are those of the platform, over HTTP and HTTPS, and one with a protocol of its own, which Netty speaks too
when its libraries are given. All of them do the work in another thread. An ordinary message gets the same answer with the agent as without it, and an attack that works
without the agent is stopped by the rule named here.
"""
import argparse
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from urllib.parse import quote
from urllib.request import Request, urlopen

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
from web_server import SECONDS, WebServer  # noqa: E402

# What the message says to do, the value it brings, and the rule that stops an attack.
CASES = {
    "read a file": ("read", "report.txt"),
    "say a word": ("run", "hello"),
    "say a sentence": ("run", "that is all for today"),
    "look up a name": ("look up", "java:comp/env/jdbc/shop"),
    "fill in a script": ("write a report", "march"),
    "climb": ("read", "../" * 16 + "etc/passwd", "read_private"),
    "add a command": ("run", "hello; id", "command_grammar"),
    "put in a command": ("run", "$(id)", "command_grammar"),
    "send a script": ("run a job", "echo today; id", "run_script"),
    "load an object": ("look up", "ldap://127.0.0.1:1/shop", "load_code"),
    "ask a server on this machine": ("fetch", "http://localhost:1/stop", "connect_inside"),
    "name a server on this machine": ("connect", "localhost:{port}", "connect_inside"),
}
# A program on this machine can go there itself, so this counts only for a request over HTTP. A server in front may have sent that.
ONLY_HTTP = {"ask a server on this machine", "name a server on this machine"}
# Products are told where their mail server is. The program says there what it says to every server. That works, and is noted under the rule.
NOTED = {"name a server on this machine"}


def in_query(port: int, scheme: str, what: str, value: str) -> str:
    return get(Request(f"{scheme}://127.0.0.1:{port}/{quote(what)}?value={quote(value, safe='')}"))


def in_document(port: int, scheme: str, what: str, value: str) -> str:
    body = json.dumps({"value": value}).replace("/", "\\/").encode()
    return get(Request(f"{scheme}://127.0.0.1:{port}/{quote(what)}", body, {"Content-Type": "application/json"}))


def get(request: Request) -> str:
    trusting = ssl.create_default_context()
    trusting.check_hostname = False
    trusting.verify_mode = ssl.CERT_NONE
    with urlopen(request, timeout=SECONDS, context=trusting) as answer:
        return answer.read().decode()


def in_own_protocol(port: int, scheme: str, what: str, value: str) -> str:
    with socket.create_connection(("127.0.0.1", port), timeout=SECONDS) as server:
        for text in (what, value):
            server.sendall(struct.pack(">H", len(text)) + text.encode())
        answer = b""
        while more := server.recv(4096):
            answer += more
    return answer[2:].decode()


SERVERS = {"http": (in_query, in_document), "https": (in_query, in_document), "own protocol": (in_own_protocol,)}
NETTY = {"netty": (in_own_protocol,), "netty past the platform, with epoll": (in_own_protocol,)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--netty", type=Path, help="a directory with one directory of JARs for each version of Netty")
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    failures = 0
    with tempfile.TemporaryDirectory(prefix="own-servers-") as tmp:
        work = Path(tmp)
        subprocess.run(["javac", "-nowarn", "-d", work, Path(__file__).with_name("OwnServers.java")], check=True)
        keys = work / "keys.p12"
        subprocess.run(["keytool", "-genkeypair", "-keyalg", "RSA", "-alias", "server", "-dname", "CN=localhost", "-storetype", "PKCS12",
                        "-storepass", "changeit", "-keypass", "changeit", "-keystore", keys], check=True, capture_output=True)
        servers = [(name, ways, ["-cp", str(work), "OwnServers", name, str(keys)]) for name, ways in SERVERS.items()]
        for version in sorted(args.netty.iterdir()) if args.netty else []:
            path = f"{work / version.name}:{work}:{version.resolve()}/*"
            (work / version.name).mkdir()
            subprocess.run(["javac", "-nowarn", "-d", work / version.name, "-cp", path, Path(__file__).with_name("NettyServer.java")], check=True, capture_output=True)
            servers += [(f"{version.name} {name}", ways, ["-cp", path, "NettyServer", name]) for name, ways in NETTY.items()]
        for name, ways, command in servers:
            with WebServer(work / f"{name}-alone", command) as alone, WebServer(work / f"{name}-guarded", command, agent) as guarded:
                for server in (alone, guarded):
                    (server.log.parent / "files").mkdir()
                    (server.log.parent / "files/report.txt").write_text("weekly report\n")
                for case, (what, value, *rule) in CASES.items():
                    for way in ways:
                        before = way(alone.port(), name, what, value.replace("{port}", str(alone.port())))
                        after = way(guarded.port(), name, what, value.replace("{port}", str(guarded.port())))
                        findings = guarded.findings()
                        blocked = {finding["algorithm"] for finding in findings if finding["action"] == "block"}
                        noted = {finding["algorithm"] for finding in findings if finding["action"] == "log"}
                        if not before.startswith("done"):
                            problem = "does not work without the agent"
                        elif rule and not (case in ONLY_HTTP and way is in_own_protocol):
                            if case in NOTED:
                                problem = None if before == after and noted == set(rule) and not blocked else f"does not work, or is not noted under {rule[0]}"
                            else:
                                problem = None if blocked == set(rule) and after.startswith("failed") else f"is not stopped by {rule[0]}"
                        else:
                            problem = None if before == after and not findings else "gets another answer with the agent, or a finding"
                        if problem:
                            failures += 1
                            print(f"{name}: {case} {way.__name__}: {problem}\n    alone: {before}\n    guarded: {after}\n    findings: {findings}")
            if not failures:
                print(f"{name}: ordinary messages get the same answer, attacks are stopped", flush=True)
    if failures:
        raise SystemExit(f"{failures} case(s) failed")


if __name__ == "__main__":
    main()
