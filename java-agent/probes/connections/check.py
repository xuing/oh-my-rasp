"""Fetch a page of this machine with eleven HTTP and socket clients: the configured address works, one from a request is stopped.

A servlet fetches a page with the client that the request names. Without an address in the request it goes to its own
configured one, which is on this machine. With one it goes where the request says, and the agent must stop it, however
the address is written. A client may refuse to parse some of the ways; then it fails without the agent too.
"""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from urllib.parse import quote

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
from agent_jvm import java_major  # noqa: E402
from web_server import Answer, WebServer  # noqa: E402

RULE = "connect_inside"
PAGE = "only for this machine"
# The addresses are written here and not in the Java sources; Clients.java says why.
CONFIGURED = "127.0.0.1"
NAME, WORD = "inside.example", "insider"  # local_names() makes them names of this machine
PERCENT = "%6cocalhost"
WIDE = "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54"  # localhost in the letters of a Chinese keyboard
WAYS = (CONFIGURED, "localhost", "127.1", "2130706433", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "0.0.0.0", NAME, NAME.upper(), WORD,
        PERCENT, WIDE)
# Every client, and the ways that it refuses to parse, with the agent or without it.
CLIENTS = {
    "HttpURLConnection": (PERCENT, WIDE),
    "HttpClient": ("127.1", PERCENT, WIDE),
    "Apache-3": (PERCENT, WIDE),
    "Apache-4": (WIDE,),
    "Apache-5": (PERCENT,),
    "OkHttp": (),
    "Socket": (PERCENT, WIDE),
    "SocketChannel": (PERCENT, WIDE),
    "Socket of a SocketChannel": (PERCENT, WIDE),
    "AsynchronousSocketChannel": (PERCENT, WIDE),
    "Netty with epoll": (PERCENT, WIDE),
}
SINCE_JAVA_11 = "HttpClient"
# It connects in a thread of its own, where only the address tells for whom. The program may go to its configured address
# without being asked, so an attack on that one looks the same. The attack goes to another port.
IN_ITS_OWN_THREAD = "Netty with epoll"


def was_fetched(answer: Answer) -> bool:
    return answer.status == 200 and answer.body == PAGE


def local_names(java: int, work: Path, classes: Path) -> list[str]:
    """
    JVM options that make NAME a name of this machine, without a change to the machine. The machine's own name is there
    too: Java looks it up when it is told to go to 0.0.0.0.
    """
    if java > 8:
        hosts = work / "hosts"
        hosts.write_text(f"127.0.0.1 localhost {NAME} {NAME.upper()} {WORD} {socket.gethostname()}\n")
        return [f"-Djdk.net.hosts.file={hosts}"]
    services = classes / "META-INF" / "services"
    services.mkdir(parents=True)
    (services / "sun.net.spi.nameservice.NameServiceDescriptor").write_text("LocalName\n")
    return ["-Dsun.net.spi.nameservice.provider.1=probe,name"]


def check(client: str, alone: WebServer, guarded: WebServer) -> tuple[str, list[str]]:
    """One line about the client, and what is wrong with it."""
    wrong = []
    refused = CLIENTS[client]
    for way in (None, *WAYS):
        requests = []
        for server, other in ((alone, guarded), (guarded, alone)):
            # A piece of the address in another parameter says nothing about where to go.
            port = (other if client == IN_ITS_OWN_THREAD else server).port()
            url = "" if way is None else "&url=" + quote(f"http://{way}:{port}/inside", safe="")
            requests.append(f"/fetch?client={quote(client)}&page=127{url}")
        before, after = alone.ask("GET", requests[0]), guarded.ask("GET", requests[1])
        if was_fetched(before) == (way in refused):
            problem = "is listed as refused by the client and works" if way in refused else "does not work without the agent"
        elif way is None:
            problem = None if was_fetched(after) and not after.findings else "does not work with the agent, or there is a finding"
        elif way in refused:
            problem = "works only with the agent" if was_fetched(after) else None
        else:
            problem = None if after.blocked_by(RULE) and not was_fetched(after) else f"is not stopped by {RULE}"
        if problem:
            wrong.append(f"{client}: {way or 'the configured address'} {problem}\n    GET {requests[1]}\n    alone: {before}\n    guarded: {after}")
    return (f"{client}: the configured address works, {len(WAYS) - len(refused)} ways to write it in a request are stopped"
            + (f"; it refuses by itself: {', '.join(refused)}" if refused else "")), wrong


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--clients", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    java = java_major()
    here = Path(__file__).parent
    later = [SINCE_JAVA_11] if java >= 11 else []
    clients = [client for client in CLIENTS if client != SINCE_JAVA_11 or later]
    sources = ["Fetch", "Clients", *later, *(["LocalName"] if java == 8 else [])]
    failures = []
    with tempfile.TemporaryDirectory(prefix="connections-") as tmp:
        work = Path(tmp)
        classes = work / "classes"
        classes.mkdir()
        path = os.pathsep.join((str(classes), str(args.server.resolve(strict=True) / "*"), str(args.clients.resolve(strict=True) / "*")))
        internal = ["-XDignore.symbol.file"] if java == 8 else []  # LocalName is written against a package that javac hides
        run = subprocess.run(["javac", "-nowarn", *internal, "-cp", path, "-d", classes, *(here / (s + ".java") for s in sources)],
                             capture_output=True, text=True)
        if run.returncode:
            raise SystemExit(run.stdout + run.stderr)
        command = [*local_names(java, work, classes), "-cp", path, "Fetch", CONFIGURED, *later]
        with WebServer(work / "alone", command) as alone, WebServer(work / "guarded", command, agent) as guarded:
            for client in clients:
                line, wrong = check(client, alone, guarded)
                print("\n".join(wrong) or line, flush=True)
                failures += wrong
    if not later:
        print(f"{SINCE_JAVA_11}: skipped, it needs Java 11")
    if failures:
        raise SystemExit(f"{len(failures)} case(s) failed")


if __name__ == "__main__":
    main()
