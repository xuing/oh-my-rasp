"""Send ordinary messages and attacks to servers that have no servlets, and compare the answers with and without the packaged agent.

The servers are those of the platform, over HTTP and HTTPS, and one with a protocol of its own. When their libraries are
given, Netty and Tomcat take the same messages over HTTP/2 and WebSocket too, through each of their transports and each
engine for TLS. All of them do the work in another thread. An ordinary message gets the same answer with the agent as
without it, and an attack that works without the agent is stopped by the rule named here.
"""
import argparse
import errno
import itertools
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import zlib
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
    "add a command": ("run", "hello {number}; id", "command_grammar"),
    "put in a command": ("run", "{number} $(id)", "command_grammar"),
    "send a script": ("run a job", "echo {number}; id", "run_script"),
    "load an object": ("look up", "ldap://127.0.0.1:1/shop{number}", "load_code"),
    "ask a server on this machine": ("fetch", "http://localhost:{number}/stop", "connect_inside"),
    "name a server on this machine": ("connect", "localhost:{open}", "connect_inside"),
}
# A program on this machine can go there itself, so this counts only for a request over HTTP, which a server in front passed on.
ONLY_HTTP = {"ask a server on this machine", "name a server on this machine"}
# Products are told where their mail server is. The program says there what it says to every server. That works, and is noted under the rule.
NOTED = {"name a server on this machine"}
# The members of a cluster hand each other whole scripts over a protocol of their own. That works, too, and is noted.
NOTED_AMONG_SERVERS = {"send a script"}


# Each message has a number of its own, by which a finding shows that it is about this one and not about one before it. It is
# in the values of most attacks too, because a protocol of its own has no headers.
NUMBER = "X-Number"
# What a server in front says, for a client that is somewhere else.
FROM = "X-Forwarded-For"
ELSEWHERE = "192.0.2.7"

TRUSTING = ssl.create_default_context()
TRUSTING.check_hostname = False
TRUSTING.verify_mode = ssl.CERT_NONE


def in_query(port: int, scheme: str, what: str, value: str, number: str) -> str:
    return get(Request(f"{scheme}://127.0.0.1:{port}/{quote(what)}?value={quote(value, safe='')}", headers={NUMBER: number, FROM: ELSEWHERE}))


def in_document(port: int, scheme: str, what: str, value: str, number: str) -> str:
    return get(Request(f"{scheme}://127.0.0.1:{port}/{quote(what)}", document(value).encode(), {"Content-Type": "application/json", NUMBER: number, FROM: ELSEWHERE}))


def document(value: str) -> str:
    return json.dumps({"value": value}).replace("/", "\\/")


def get(request: Request) -> str:
    with urlopen(request, timeout=SECONDS, context=TRUSTING) as answer:
        return answer.read().decode()


def in_query_2(port: int, scheme: str, what: str, value: str, number: str) -> str:
    return curl(scheme, f"{port}/{quote(what)}?value={quote(value, safe='')}", "-H", f"{NUMBER}: {number}")


def in_document_2(port: int, scheme: str, what: str, value: str, number: str) -> str:
    return curl(scheme, f"{port}/{quote(what)}", "-H", f"{NUMBER}: {number}", "-H", "Content-Type: application/json", "--data-raw", document(value))


def curl(scheme: str, address: str, *more: str) -> str:
    """Over HTTP/2."""
    how = "--http2" if scheme == "https" else "--http2-prior-knowledge"
    said = subprocess.run(["curl", "-sSk", how, "-H", f"{FROM}: {ELSEWHERE}", "-w", "\n%{http_version}", *more, f"{scheme}://127.0.0.1:{address}"], check=True, capture_output=True, text=True, timeout=SECONDS)
    answer, version = said.stdout.rsplit("\n", 1)
    if version != "2":
        raise SystemExit(f"curl spoke HTTP {version} with {scheme}://127.0.0.1:{address}")
    return answer


def in_message(port: int, scheme: str, what: str, value: str, number: str) -> str:
    return over_socket(port, scheme, what, number, frame(0x81, document(value).encode()))


def in_pieces(port: int, scheme: str, what: str, value: str, number: str) -> str:
    said = document(value).encode()
    third = len(said) // 3
    return over_socket(port, scheme, what, number, frame(0x01, said[:third]), frame(0x89, b"are you there?"), frame(0x00, said[third:2 * third]), frame(0x80, said[2 * third:]))


def in_packed(port: int, scheme: str, what: str, value: str, number: str) -> str:
    packer = zlib.compressobj(wbits=-15)
    said = packer.compress(document(value).encode()) + packer.flush(zlib.Z_SYNC_FLUSH)
    return over_socket(port, scheme, what, number, frame(0xC1, said[:-4]), extension="Sec-WebSocket-Extensions: permessage-deflate\r\n")


def frame(first: int, content: bytes) -> bytes:
    key = os.urandom(4)
    length = bytes([128 | len(content)]) if len(content) < 126 else struct.pack(">BH", 254, len(content))
    return bytes([first]) + length + key + bytes(letter ^ key[i % 4] for i, letter in enumerate(content))


def over_socket(port: int, scheme: str, what: str, number: str, *frames: bytes, extension: str = "") -> str:
    """Opens a WebSocket, and says the frames one by one."""
    with socket.create_connection(("127.0.0.1", port), timeout=SECONDS) as plain, (TRUSTING.wrap_socket(plain) if scheme == "https" else plain) as server:
        server.sendall((f"GET /{quote(what)} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{NUMBER}: {number}\r\n{FROM}: {ELSEWHERE}\r\n{extension}\r\n").encode())
        with server.makefile("rb") as answers:
            status = answers.readline()
            headers = b"".join(iter(answers.readline, b"\r\n")).lower()
            if b" 101 " not in status or (b"permessage-deflate" in headers) != bool(extension):
                raise SystemExit(f"the server does not open a WebSocket: {status} {headers}")
            for each in frames:
                server.sendall(each)
            while True:
                first, length = answers.read(2)
                if length >= 126:
                    length = struct.unpack(">H", answers.read(2))[0]
                content = answers.read(length)
                if first & 15 == 1:
                    return (zlib.decompressobj(-15).decompress(content) if first & 64 else content).decode()


def in_own_protocol(port: int, scheme: str, what: str, value: str, number: str, own: int = 0) -> str:
    """@param own the port to come from, or 0 for any"""
    with socket.create_connection(("127.0.0.1", port), timeout=SECONDS, source_address=("127.0.0.1", own)) as server:
        for text in (what, value):
            server.sendall(struct.pack(">H", len(text)) + text.encode())
        answer = b""
        while more := server.recv(4096):
            answer += more
    return answer[2:].decode()


SERVERS = {"http": (in_query, in_document), "https": (in_query, in_document), "own protocol": (in_own_protocol,)}
# The doors of a server, and what is said there.
SOCKET = (in_message, in_pieces, in_packed)
PLAIN = (in_own_protocol, in_query_2, in_document_2, *SOCKET)
NETTY = {"nio": PLAIN, "epoll": PLAIN}
NETTY_TLS = {"jdk": (in_query, in_query_2, in_document_2), "openssl": (in_query, in_query_2, in_document_2),
             "conscrypt": (in_query, in_message), "bouncycastle": (in_query, in_message), "wildfly": (in_query, in_message)}
TOMCAT = {"nio": (in_document_2, *SOCKET), "nio2": (in_query, in_document, in_document_2, *SOCKET), "nio2 tls": (in_query, in_document, in_message)}
ENCRYPTED = {"https", "nio2 tls", "nio ffm", *NETTY_TLS}


# They serve as ports too, at which nobody listens.
NUMBERS = itertools.count(1100)
# The ports of servers that a message named. The agent notes only once that the program goes to one of them.
NAMED = set()


def listen() -> socket.socket:
    """Listens at a port that no message has named yet."""
    while (listening := socket.create_server(("127.0.0.1", 0))).getsockname()[1] in NAMED:
        listening.close()
    NAMED.add(listening.getsockname()[1])
    return listening


def problem_of(case: str, way, number: str, before: str, after: str, findings: list[dict]) -> str | None:
    rule = set(CASES[case][2:])
    blocked = {finding["algorithm"] for finding in findings if finding["action"] == "block"}
    noted = {finding["algorithm"] for finding in findings if finding["action"] == "log"}
    if not before.startswith("done"):
        return "does not work without the agent"
    if any(finding["request"]["headers"].get(NUMBER.lower()) != (None if way is in_own_protocol else number) for finding in findings):
        return f"is taken for another message than {number}"
    if not rule or case in ONLY_HTTP and way is in_own_protocol:
        return None if before == after and not findings else "gets another answer with the agent, or a finding"
    if case in NOTED or case in NOTED_AMONG_SERVERS and way is in_own_protocol:
        return None if before == after and noted == rule and not blocked else f"does not work, or is not noted under {rule}"
    return None if blocked == rule and after.startswith("failed") else f"is not stopped by {rule}"


def port_before(port: int) -> int:
    """The port from which the program connected to somebody just now. It is free again."""
    ends = time.monotonic() + SECONDS
    while True:
        with listen() as listening:
            in_own_protocol(port, "", "connect", f"127.0.0.1:{listening.getsockname()[1]}", "")
            connection, (_, own) = listening.accept()
            # Otherwise the platform keeps the port for a while.
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            connection.close()
        # The program may close its end only after it has answered. And the platform may have given the port to two at the same time.
        for _ in range(100):
            with socket.socket() as trying:
                try:
                    trying.bind(("127.0.0.1", own))
                    return own
                except OSError as taken:
                    if taken.errno != errno.EADDRINUSE or time.monotonic() > ends:
                        raise
            time.sleep(0.01)


def compare(name: str, work: Path, agent: Path, command: list[str], doors: dict) -> int:
    """Says the same to the server without the agent and with it. @return how many cases failed"""
    failures = 0
    with WebServer(work / f"{name}-alone", command) as alone, WebServer(work / f"{name}-guarded", command, agent) as guarded:
        for server in (alone, guarded):
            (server.log.parent / "files").mkdir()
            (server.log.parent / "files/report.txt").write_text("weekly report\n")
        for door, ways in doors.items():
            scheme = "https" if door in ENCRYPTED else "http"
            ports = [server.port() for server in (alone, guarded)]
            if len(doors) > 1:
                ports = [next(iter(doors.values()))[0](port, "http", "where is", door, "")[5:] for port in ports]
                if ports == ["null", "null"]:
                    print(f"{name}, {door}: left out, because this machine does not let a program use it", flush=True)
                    continue
            failed = 0
            for case, (what, value, *_) in CASES.items():
                for way in ways:
                    number = next(NUMBERS)
                    with listen() as listening:
                        given = value.replace("{number}", str(number)).replace("{open}", str(listening.getsockname()[1]))
                        before, after = (way(port, scheme, what, given, str(number)) for port in ports)
                    findings = guarded.findings()
                    if problem := problem_of(case, way, str(number), before, after, findings):
                        failed += 1
                        print(f"{name}, {door}: {case} {way.__name__}: {problem}\n    alone: {before}\n    guarded: {after}\n    findings: {findings}")
            if in_own_protocol in ways:
                # Whoever gets a port that the program had is not the program. This attack has no word in common with one before it.
                number = next(NUMBERS)
                answer = in_own_protocol(ports[1], scheme, "run", f"{number}; {number}", "", port_before(ports[1]))
                guarded.findings()
                if not answer.startswith("failed"):
                    failed += 1
                    print(f"{name}, {door}: an attack from a port that the program had: is not stopped\n    guarded: {answer}")
            if not failed:
                print(f"{name}, {door}: ordinary messages get the same answer, attacks are stopped", flush=True)
            failures += failed
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--libraries", type=Path, help="a directory with one directory of JARs for Tomcat and for each version of Netty")
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    java = int(re.search(r'version "(?:1\.)?(\d+)', subprocess.run(["java", "-version"], check=True, capture_output=True, text=True).stderr)[1])
    failures = 0
    with tempfile.TemporaryDirectory(prefix="own-servers-") as tmp:
        work = Path(tmp)
        sources = Path(__file__).parent
        subprocess.run(["javac", "-nowarn", "-d", work, sources / "OwnServers.java"], check=True)
        keys = work / "keys.p12"
        subprocess.run(["keytool", "-genkeypair", "-keyalg", "RSA", "-alias", "server", "-dname", "CN=localhost", "-storetype", "PKCS12",
                        "-storepass", "changeit", "-keypass", "changeit", "-keystore", keys], check=True, capture_output=True)
        # Two of the engines are looking for OpenSSL under the names that only a package for developers brings.
        (work / "lib").mkdir()
        for library in ("libssl", "libcrypto"):
            (work / f"lib/{library}.so").symlink_to(f"/usr/lib/x86_64-linux-gnu/{library}.so.3")
        os.environ["LD_LIBRARY_PATH"] = str(work / "lib")
        for name, ways in SERVERS.items():
            failures += compare(name, work, agent, ["-cp", str(work), "OwnServers", name, str(keys)], {name: ways})
        for library in sorted(args.libraries.iterdir()) if args.libraries else []:
            program, doors = ("TomcatServer", dict(TOMCAT)) if library.name == "tomcat" else ("NettyServer", dict(NETTY))
            if program == "TomcatServer" and java >= 22:
                doors["nio ffm"] = (in_query, in_document_2)
            if library.name == "netty-4.2":
                doors |= {"io_uring": PLAIN, **NETTY_TLS}
                if java < 11:
                    del doors["wildfly"]
            path = f"{work / library.name}:{work}:{library.resolve()}/*"
            (work / library.name).mkdir()
            subprocess.run(["javac", "-nowarn", "-d", work / library.name, "-cp", path, sources / f"{program}.java"], check=True, capture_output=True)
            failures += compare(library.name, work, agent, ["-cp", path, program, str(keys), *doors], doors)
    if failures:
        raise SystemExit(f"{failures} case(s) failed")


if __name__ == "__main__":
    main()
