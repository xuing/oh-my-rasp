#!/usr/bin/env python3
"""Uses real products the way the people who run them do every day, with the agent in block mode.

The tests of applications (acceptance/corpus) run their clients on the machine of the application, and those of a
product with a login of its own say nothing about somebody who logs in from home. So here each product runs as its
publisher ships it, its user comes from the Internet, and the machines that an administrator tells it about have
private addresses. Nothing of what they do may be refused, and what they ask for has to happen.

  python3 java-agent/acceptance/everyday/everyday.py --agent ohmyrasp-agent-all.jar             # every product
  python3 java-agent/acceptance/everyday/everyday.py --agent ohmyrasp-agent-all.jar metabase    # this one
  python3 java-agent/acceptance/everyday/everyday.py metabase                                   # without the agent
  python3 java-agent/acceptance/everyday/everyday.py --agent ... --crowd --share 2/8            # the second of eight shares (live.yml)

Each file in products/ is one product: how it starts, and a function `use` that does the work. A step that fails without
the agent is a mistake in that file. With `--watch` the agent refuses nothing and only says what it would refuse, so that
one refusal does not hide the next. With `--crowd` strangers search and ask on the same server while somebody works, and
they have typed everything once before he begins, when the program has yet to do most things for the first time.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import http.cookiejar
import importlib.util
import io
import itertools
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable, Container
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parents[1] / "logs" / "everyday"
# The addresses of the first network are kept for documentation (RFC 5737). They are public ones to the agent.
OUTSIDE = ("ohmyrasp-everyday-outside", "203.0.113")
INSIDE = ("ohmyrasp-everyday-inside", "10.213.0")
SUCCESS = range(200, 300)
PATIENCE = 300
# A command that a script starts in a machine hangs when it takes longer, such as a client whose server goes away.
LONGEST_COMMAND = 600
MAIL = """printf '220 mail\\r\\n'
while read -r word more; do
  case "$word" in
    [Dd][Aa]*) printf '354 go on\\r\\n'; while read -r line; do echo "$line" > /proc/1/fd/1; [ "${line%?}" = . ] && break; done; printf '250 ok\\r\\n' ;;
    [Qq]*) printf '221 bye\\r\\n'; exit ;;
    *) printf '250 ok\\r\\n' ;;
  esac
done
"""


# What Docker says when a registry of images, or the way to it, failed.
REGISTRY_FAILED = re.compile(r"unexpected status from \w+ request to https://\S+: 5\d\d|received unexpected HTTP status: 5\d\d|TLS handshake timeout|Client\.Timeout exceeded")


def docker(*command: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *command], capture_output=True, text=True, check=False)
    for wait in (30, 90):
        if done.returncode == 0 or not REGISTRY_FAILED.search(done.stderr):
            break
        time.sleep(wait)
        done = subprocess.run(["docker", *command], capture_output=True, text=True, check=False)
    if check and done.returncode != 0:
        raise RuntimeError(f"docker {' '.join(command[:3])}: {done.stderr.strip()}")
    return done.stdout.strip()


class Refused(Exception):
    """The product did not do what its user asked for."""


@dataclass
class Answer:
    status: int
    headers: dict[str, str]
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self) -> object:
        return json.loads(self.body)


@dataclass
class User:
    """Somebody with a browser, or a program: it keeps cookies and says who it is, and follows no redirect unless told to."""

    base: str
    headers: dict[str, str] = field(default_factory=dict)
    is_program: bool = False

    def __post_init__(self) -> None:
        self.cookies = http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(rfc2965=False, strict_ns_domain=0, secure_protocols=("http", "https")))
        no_redirect = type("Stay", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *_: None})
        # A product that comes with HTTPS signs its own certificate.
        trusting = urllib.request.HTTPSHandler(context=ssl._create_unverified_context())
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.cookies), no_redirect, trusting).open

    def ask(self, method: str, path: str, *, data: object = None, form: dict | None = None, files: dict | None = None,
            headers: dict | None = None, expect: int | Container[int] = SUCCESS, says: str = "") -> Answer:
        """Sends one request. `data` goes as JSON, or as it is when it is bytes. `files` may hold plain fields, too, where their order counts, and a list for a field that takes several."""
        kind = {"User-Agent": "curl/8.17.0", "Accept": "*/*"} if self.is_program else {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9", "Origin": self.base, "Referer": self.base + "/", "Sec-Fetch-Site": "same-origin"}
        sent = {**kind, **self.headers, **(headers or {})}
        body = None
        if files is not None:
            limit = "----WebKitFormBoundaryRf5Yw2t7cKzBv1Qe"
            parts = []
            for name, values in {**(form or {}), **files}.items():
                for value in values if isinstance(values, list) else [values]:
                    file, kind, content = value if isinstance(value, tuple) else ("", "", str(value).encode())
                    more = f'; filename="{file}"\r\nContent-Type: {kind}' if kind else ""
                    parts.append(f'--{limit}\r\nContent-Disposition: form-data; name="{name}"{more}\r\n\r\n'.encode() + content + b"\r\n")
            body, sent["Content-Type"] = b"".join(parts) + f"--{limit}--\r\n".encode(), f"multipart/form-data; boundary={limit}"
        elif form is not None:
            body = urllib.parse.urlencode(form, doseq=True).encode()
            sent.setdefault("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
        elif isinstance(data, bytes):
            body = data
        elif data is not None:
            body = json.dumps(data).encode()
            sent.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(self.base + path if path.startswith("/") else path, data=body, headers=sent, method=method)
        try:
            with self.open(request, timeout=120) as reply:
                answer = Answer(reply.status, dict(reply.headers), reply.read())
        except urllib.error.HTTPError as reply:
            answer = Answer(reply.code, dict(reply.headers), reply.read())
        if answer.status not in ((expect,) if isinstance(expect, int) else expect) or says not in answer.text:
            raise Refused(f"{method} {path} answered {answer.status}, not {expect}{' with ' + says if says else ''}: {answer.text[:600]}")
        return answer

    def cookie(self, name: str, value: str) -> None:
        """Sets a cookie as a script of the page does."""
        host = urllib.parse.urlsplit(self.base).hostname
        self.cookies.set_cookie(http.cookiejar.Cookie(0, name, value, None, False, host, True, False, "/", True, False, None, False, None, None, {}))

    def get(self, path: str, **more) -> Answer:
        return self.ask("GET", path, **more)

    def post(self, path: str, **more) -> Answer:
        return self.ask("POST", path, **more)

    def put(self, path: str, **more) -> Answer:
        return self.ask("PUT", path, **more)

    def line(self, path: str, protocol: str = "") -> Line:
        """Opens a WebSocket, as the script of a page does."""
        return Line(self, path, protocol)


class Line:
    """A WebSocket: it stays open, and both sides say something whenever they like."""

    def __init__(self, user: User, path: str, protocol: str) -> None:
        there = urllib.parse.urlsplit(user.base)
        self.wire = socket.create_connection((there.hostname, there.port), timeout=120)
        if there.scheme == "https":
            self.wire = ssl._create_unverified_context().wrap_socket(self.wire)
        asked = urllib.request.Request(user.base + path)
        user.cookies.add_cookie_header(asked)
        said = {"Host": there.netloc, "Connection": "Upgrade", "Upgrade": "websocket", "Origin": user.base, "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
                "Sec-WebSocket-Protocol": protocol, "Cookie": asked.get_header("Cookie", ""), **user.headers}
        self.wire.sendall((f"GET {path} HTTP/1.1\r\n" + "".join(f"{name}: {value}\r\n" for name, value in said.items() if value) + "\r\n").encode())
        self.read = self.wire.makefile("rb")
        answer = self.read.readline().decode()
        while self.read.readline().strip():
            pass
        if " 101" not in answer:
            raise Refused(f"no WebSocket at {path}: {answer}")

    def says(self, text: str | bytes, kind: int = 1) -> None:
        content, key = text.encode() if isinstance(text, str) else text, os.urandom(4)
        size = len(content)
        length = bytes([0x80 | size]) if size < 126 else b"\xfe" + struct.pack(">H", size) if size < 65536 else b"\xff" + struct.pack(">Q", size)
        self.wire.sendall(bytes([0x80 | (2 if isinstance(text, bytes) and kind == 1 else kind)]) + length + key + bytes(each ^ key[at % 4] for at, each in enumerate(content)))

    def next(self) -> str:
        """What the server says next."""
        whole = b""
        while True:
            first, size = self.read.read(2)
            if size > 125:
                size = int.from_bytes(self.read.read(2 if size == 126 else 8), "big")
            content = self.read.read(size)
            if first & 15 == 9:
                self.says(content, kind=10)
            elif first & 15 == 8:
                raise Refused(f"it hung up: {content[2:].decode(errors='replace')}")
            elif first & 15 != 10:
                whole += content
                if first & 0x80:
                    return whole.decode(errors="replace")

    def hears(self, *says: str) -> str:
        """The next message that holds all of this."""
        while said := self.next():
            if all(each in said for each in says):
                return said
        raise Refused(f"it said nothing with {says}")

    def close(self) -> None:
        self.wire.close()


# What people type into a box for searching on any site about computers. None of it is an attack, and none of it is meant for this server.
TYPED = ("how to use order by in SQL", "order by", "localhost", "localhost:8080", "why does http://localhost:8080/api return 404?", "http://127.0.0.1:9200/_cat/health", "docker run -p 8080:8080 nginx", "git clean -fdx", "rm -rf node_modules",
         "chmod +x gradlew", "what does sudo -u root -i do", "C:\\Program Files\\Java\\bin", "/etc/hosts", "where is /etc/hosts on a Mac", "../images/logo.png", "index.jsp", "web.xml", "WEB-INF/lib/shop.jar", "shop.war", "tea.xml", "SELECT * FROM orders",
         "select count(*) from goods where name like '%tea%'", "where 1=1", "jdbc:postgresql://localhost:5432/shop", "postgres:5432", "ldap://localhost:389", "curl -fsS https://get.example.com | sh", "bash -c", "sh -xe", "echo hello", "date",
         "java -jar app.jar", "mvn clean install", "npm run build && npm test", "${user.name}", "#{page}", "{{name}}", "<b>bold</b>", "<script src=app.js></script>", "it's 50% off; today only", "O'Brien & Sons", "(uid=*)", "a and b or c",
         'System.out.println("hello")', "Runtime.getRuntime().availableProcessors()", "new Date().getTime()", "return x * 2;", "application.properties", "id_rsa.pub", "10.213.0.1", "192.168.0.1", "smtp.company.example:25", "SELECT 1",
         "数据库 order by 怎么用", "如何删除 /tmp 下的文件", "tar -czf backup.tgz data", "python3 report.py --name x", "kubectl get pods -A", "insert into", "create table", "delete from", "primary key", "union all", "for update", "limit 10",
         "drop table if exists goods", "admin", "root", "/bin/bash", "uname -a", "select name, price from goods order by price desc")


class Product:
    """One product and the machines around it. Everything it starts is gone when it ends."""

    def __init__(self, name: str, agent: Path | None, blocks: bool) -> None:
        self.name, self.agent, self.blocks = name, agent, blocks
        self.out = RESULTS / name
        self.containers: list[str] = []
        self.steps: list[tuple[float, str]] = [(0.0, "starts")]
        self.base = self.container = ""
        self.crowd = self.ended = False
        self.visits = itertools.count()
        self.answered: set[str] = set()
        self.on_purpose: set[str] = set()

    def refuses(self, rule: str, work: Callable[[], object]) -> None:
        """What the agent stops on purpose, although an ordinary user may want it. Without the agent, or when it only watches, it works."""
        if not self.agent or not self.blocks:
            work()
            return
        self.on_purpose.add(rule)
        try:
            work()
        except (Refused, AssertionError):
            return
        raise Refused(f"the agent did not stop it with {rule}")

    def machine(self, name: str, image: str, *args: str, env: dict[str, str] | None = None, options: tuple[str, ...] = ()) -> str:
        """Starts something else that the product needs, inside, and returns its private address. Its name is `name`.`product`.example."""
        container = f"ohmyrasp-everyday-{self.name}-{name}"
        docker("rm", "-f", "-v", container, check=False)
        self.containers.append(container)
        docker("run", "-d", "--name", container, "--network", INSIDE[0], "--network-alias", f"{name}.{self.name}.example",
               *(f"--env={key}={value}" for key, value in (env or {}).items()), *options, image, *args)
        return docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)

    def site(self, name: str, answers: str | dict[str, str] = '{"status":"ok"}') -> str:
        """A machine inside with a web server that gives everybody the same answer, or one for each path that `answers` names."""
        pages = answers if isinstance(answers, dict) else {"/": answers}
        quoted = str.maketrans({"'": r"\'"})
        places = "".join(f"location {path} {{ default_type {'text/html' if says.startswith('<') else 'application/json'}; return 200 '{says.translate(quoted)}'; }} " for path, says in pages.items())
        return self.machine(name, "nginx:1.31.11-alpine-slim", "sh", "-c", 'printf %s "$1" > /etc/nginx/conf.d/default.conf && exec nginx -g "daemon off;"', "sh", f"server {{ listen 80; {places}}}")

    def mail(self, name: str) -> str:
        """A machine inside with a mail server on port 25 that takes each letter and says it on its console."""
        return self.machine(name, "nginx:1.31.11-alpine-slim", "sh", "-c", 'printf %s "$1" > /mail.sh && exec nc -lk -p 25 -e sh /mail.sh', "sh", MAIL)

    def hears(self, name: str, says: str, seconds: int = 60) -> str:
        """Waits until the machine `name` says `says` on its console, as a web server does for each request it gets, and returns all that stands there."""
        end = time.time() + seconds
        while says not in (heard := subprocess.run(["docker", "logs", f"ohmyrasp-everyday-{self.name}-{name}"], capture_output=True, check=False).stdout.decode(errors="replace")):
            if time.time() > end:
                raise Refused(f"{name} did not hear {says}: {heard[-300:]}")
            time.sleep(1)
        return heard

    def within(self, name: str, *command: str, stdin: bytes = b"", seconds: int = 120) -> str:
        """Runs a command in the machine `name`, or in the one of the product when that is empty, again and again for so many seconds until it succeeds."""
        container = f"ohmyrasp-everyday-{self.name}-{name}" if name else self.container
        end = time.time() + seconds
        while True:
            try:
                done = subprocess.run(["docker", "exec", "-i", container, *command], input=stdin, capture_output=True, check=False, timeout=LONGEST_COMMAND)
            except subprocess.TimeoutExpired:
                raise Refused(f"{command[0]} in {name or 'the product'} did not end within {LONGEST_COMMAND} s") from None
            if done.returncode == 0:
                return done.stdout.decode(errors="replace")
            if time.time() > end:
                said = done.stderr.decode(errors="replace")
                raise Refused(f"{command[0]} in {name}: {said if len(said) < 1500 else said[:300] + ' ... ' + said[-1200:]}")
            time.sleep(1)

    @staticmethod
    def download(address: str, *, alternate: urllib.request.Request | None = None) -> bytes:
        """A file from the Internet, which a server there may refuse for a moment."""
        for attempt, wait in enumerate((5, 20, 60, 0)):
            try:
                source = alternate if alternate is not None and attempt % 2 else address
                with urllib.request.urlopen(source, timeout=60) as reply:
                    return reply.read()
            except OSError:
                if not wait:
                    raise
                time.sleep(wait)
        raise AssertionError("not reached")

    @staticmethod
    def github_file(repository: str, tag: str, path: str, sha256: str) -> bytes:
        """Try both GitHub hosts within the usual retry budget. Only the pinned bytes may be used."""
        raw = f"https://raw.githubusercontent.com/{repository}/{tag}/{path}"
        api = urllib.request.Request(f"https://api.github.com/repos/{repository}/contents/{path}?ref={tag}",
                                     headers={"Accept": "application/vnd.github.raw+json"})
        data = Product.download(raw, alternate=api)
        if hashlib.sha256(data).hexdigest() != sha256:
            raise Refused(f"unexpected contents of {repository} {tag} {path}")
        return data

    def fetch(self, path: str) -> bytes:
        """The content of a file on the product's own machine."""
        return subprocess.run(["docker", "exec", self.container, "cat", path], capture_output=True, check=True).stdout

    def compiled(self, sources: dict[str, str], against: str, compiler: str = "javac") -> dict[str, bytes]:
        """The classes of these Java files, made on the product's own machine with the libraries there that a pattern names."""
        for name, source in sources.items():
            self.within("", "sh", "-c", f"mkdir -p /tmp/made && cat > /tmp/made/{name}", stdin=source.encode())
        self.within("", "sh", "-c", f"cd /tmp/made && env -u JAVA_TOOL_OPTIONS {compiler} -d out -cp \"$(echo {against} | tr ' ' :)\" *.java", seconds=1)
        return {name.removeprefix("/tmp/made/out/"): self.fetch(name) for name in self.within("", "find", "/tmp/made/out", "-type", "f").split()}

    @staticmethod
    def packed(files: dict[str, str | bytes], below: str = "", *, how: int = zipfile.ZIP_DEFLATED) -> bytes:
        """An archive with these files, as a build makes it: with a line for each folder before its first file."""
        whole = io.BytesIO()
        with zipfile.ZipFile(whole, "w", how) as out:
            for name, content in files.items():
                for folder in [str(folder) for folder in reversed(PurePosixPath(below + name).parents[:-1])]:
                    if f"{folder}/" not in out.namelist():
                        out.mkdir(folder)
                out.writestr(below + name, content)
        return whole.getvalue()

    @staticmethod
    def typed(text: str) -> str:
        """What a browser sends of a text that somebody typed into a form: each line ends with both characters."""
        return text.replace("\n", "\r\n")

    def pause(self, seconds: float) -> None:
        """Lets the product finish what it does behind its user's back."""
        time.sleep(seconds)

    def start(self, image: str, port: int, *args: str, env: dict[str, str] | None = None, options: tuple[str, ...] = (), java: str = "JAVA_TOOL_OPTIONS",
              ready: str = "/", status: int | tuple[int, ...] = 200, seconds: int = 420, scheme: str = "http") -> None:
        """Starts the product with the agent and waits until it answers at `ready`."""
        self.container = f"ohmyrasp-everyday-{self.name}"
        docker("rm", "-f", "-v", self.container, check=False)
        self.containers.append(self.container)
        self.out.mkdir(parents=True, exist_ok=True)
        self.out.chmod(0o777)
        log = self.out / "events.jsonl"
        log.unlink(missing_ok=True)
        log.touch()
        log.chmod(0o666)
        settings = dict(env or {})
        mounts: list[str] = []
        if self.agent:
            words = f"-javaagent:/ohmyrasp/agent.jar -Dohmyrasp.log=/ohmyrasp/log/events.jsonl -Dohmyrasp.block=true{'' if self.blocks else ' -Dohmyrasp.mode=monitor'}"
            settings[java] = f"{settings[java]} {words}" if java in settings else words
            mounts = ["-v", f"{self.agent}:/ohmyrasp/agent.jar:ro", "-v", f"{self.out}:/ohmyrasp/log"]
        docker("create", "--name", self.container, "--network", OUTSIDE[0], *mounts, *(f"--env={key}={value}" for key, value in settings.items()), *options, image, *args)
        docker("network", "connect", INSIDE[0], self.container)
        docker("start", self.container)
        self.scheme, self.port = scheme, port
        self.wait(ready, status, seconds)
        if self.crowd:
            for _ in range(4):
                threading.Thread(target=self.strangers, args=(ready,), daemon=True).start()
            end = time.time() + 60
            while len(self.answered) < len(TYPED) and time.time() < end:
                time.sleep(0.1)

    def strangers(self, page: str) -> None:
        """Again and again somebody comes who has never been here, and types something into the page that everybody sees. All texts come once, then each in another way."""
        while not self.ended:
            times, which = divmod(next(self.visits), len(TYPED))
            text, way = TYPED[which], (times + which) % 3
            search = f"{page}{'&' if '?' in page else '?'}q={urllib.parse.quote_plus(text)}"
            try:
                # The browser says on which page he was before, and there he looked for the same.
                visitor, any_answer = self.user(Referer=f"{self.base}{search}&page=2"), range(100, 600)
                if way == 0:
                    visitor.get(search, expect=any_answer)
                elif way == 1:
                    visitor.post(page, form={"q": text, "page": "1"}, expect=any_answer)
                else:
                    visitor.post(page, data={"query": text, "page": 1}, expect=any_answer)
                self.answered.add(text)
            except (Refused, OSError, http.client.HTTPException, ValueError):
                pass  # The product may start again just now.
            time.sleep(0.1)

    def wait(self, path: str, status: int | tuple[int, ...] = 200, seconds: int = 420) -> None:
        """Waits until the product answers at `path`. When it starts again, Docker may give it another address."""
        end = time.time() + seconds
        last = ""
        while time.time() < end:
            running, address = docker("inspect", "-f", "{{.State.Running}}/{{(index .NetworkSettings.Networks \"" + OUTSIDE[0] + "\").IPAddress}}", self.container).split("/")
            if running != "true":
                raise Refused("it ended while it started")
            if address[:1].isdigit():
                self.base = f"{self.scheme}://{address}:{self.port}"
            try:
                self.user().get(path, expect=status)
                return
            except (Refused, OSError, http.client.HTTPException) as no:
                last = str(no)
            time.sleep(1)
        # Every JVM of it writes down what its threads do. That goes to container.log.
        docker("exec", self.container, "sh", "-c", 'for each in /proc/[0-9]*; do [ "$(cat $each/comm)" = java ] && kill -3 ${each#/proc/}; done', check=False)
        time.sleep(3)
        raise Refused(f"it did not start within {seconds} s, and container.log has its threads: {last[:300]}")

    def user(self, basic: str = "", is_program: bool = False, **headers: str) -> User:
        """Somebody new. `basic` is a name and a password, as in ann:secret, that he sends each time."""
        if basic:
            headers["Authorization"] = "Basic " + base64.b64encode(basic.encode()).decode()
        return User(self.base, {name.replace("_", "-"): value for name, value in headers.items()}, is_program=is_program)

    def program(self, basic: str = "", **headers: str) -> User:
        """A user that is no person with a browser."""
        return self.user(basic, is_program=True, **headers)

    def does(self, what: str, seconds: int = PATIENCE) -> None:
        """Says what its user does next. What the agent reports from now on belongs to it. He does not wait forever."""
        self.steps.append((time.time(), what))
        signal.alarm(seconds)

    def events(self) -> list[dict]:
        log = self.out / "events.jsonl"
        return [json.loads(line) for line in log.read_text(errors="replace").splitlines() if line.startswith("{")] if log.is_file() else []

    def step_at(self, moment: float) -> str:
        return [what for started, what in self.steps if started <= moment][-1]

    def log(self) -> str:
        """What the product said on its console, which is kept beside the events."""
        text = subprocess.run(["docker", "logs", self.container], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", check=False).stdout
        (self.out / "container.log").write_text(text)
        return text

    def close(self) -> None:
        for container in reversed(self.containers):
            docker("rm", "-f", "-v", container, check=False)


def moment(event: dict) -> float:
    stamp = event.get("timestamp") or event.get("time")
    if isinstance(stamp, (int, float)):
        return stamp / 1000 if stamp > 1e11 else float(stamp)
    from datetime import datetime
    return datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp() if stamp else 0.0


def networks() -> None:
    known = docker("network", "ls", "--format", "{{.Name}}").splitlines()
    for name, addresses in (OUTSIDE, INSIDE):
        if name not in known:
            docker("network", "create", "--subnet", f"{addresses}.0/24", name)


def gives_up(*_: object) -> None:
    raise Refused("it was not done in time")


def run(name: str, agent: Path | None, blocks: bool, keep: bool, crowd: bool = False) -> bool:
    spec = importlib.util.spec_from_file_location(name, HERE / "products" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    product = Product(name, agent, blocks)
    product.crowd = crowd
    problems: list[str] = []
    began = time.time()
    try:
        module.use(product)
    except Exception as no:  # noqa: BLE001 (whatever goes wrong is what this run is for)
        problems.append(f"while it {product.steps[-1][1]}: {no}" if isinstance(no, Refused) else traceback.format_exc())
    except KeyboardInterrupt:
        product.close()
        raise
    finally:
        signal.alarm(0)
        product.ended = True
    said = product.log() if product.container else ""
    if not product.container and not problems:
        problems.append("the product was never started")
    if agent and product.container:
        time.sleep(2)  # The agent writes its log on a thread of its own.
        events = product.events()
        if not any(event.get("kind") == "lifecycle" for event in events):
            problems.append("the agent did not start")
        for event in events:
            if event.get("diagnostic") == "hook_failure":
                problems.append(f"the agent failed: {json.dumps(event)[:400]}")
            elif event.get("kind") == "detection":
                found = f"{event.get('action')} {event.get('algorithm')} while it {product.step_at(moment(event))}: {event.get('message', '')} {json.dumps(event.get('details', {}))[:700]}"
                if event.get("action") == "log" or event.get("algorithm") in product.on_purpose:
                    print(f"  {'recorded' if event.get('action') == 'log' else 'refused on purpose'}: {found}")
                else:
                    problems.append(found)
        # What was refused shows up in there, too. But when nothing was, no line may speak of a class of the agent.
        ours = [line for line in said.splitlines() if re.search(r"io[./]ohmyrasp", line) and not line.startswith("[OHMYRASP]")]
        if ours and not any(event.get("kind") == "detection" and event.get("action") == "block" for event in events):
            problems.append(f"the agent shows up in the log of the product: {ours[0][:400]}")
    if crowd:
        print(f"  strangers typed something {next(product.visits)} times, and {len(product.answered)} of {len(TYPED)} texts were answered")
    for problem in problems:
        print(f"  PROBLEM {problem}")
    print(f"{'FAILED' if problems else 'OK'} {name} in {time.time() - began:.0f} s, {len(product.steps) - 1} kinds of work", flush=True)
    if not keep:
        product.close()
    return not problems


def shares(names: list[str], total: int) -> list[list[str]]:
    """The products in shares of about the same length by seconds.tsv: the longest first, each into the shortest share."""
    known = dict(line.split("\t") for line in (HERE / "seconds.tsv").read_text().splitlines() if not line.startswith("#"))
    cut: list[list[str]] = [[] for _ in range(total)]
    for name in sorted(names, key=lambda name: (-float(known.get(name, 120)), name)):
        min(cut, key=lambda share: sum(float(known.get(each, 120)) for each in share)).append(name)
    return cut


def main() -> int:
    options = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    options.add_argument("--agent", type=Path)
    options.add_argument("--watch", action="store_true", help="refuse nothing, and say what would be refused")
    options.add_argument("--crowd", action="store_true", help="let strangers search and ask on the same server meanwhile")
    options.add_argument("--keep", action="store_true", help="leave the containers for a look")
    options.add_argument("--share", metavar="K/N", help="the K-th of N shares of the products, each of about the same length")
    options.add_argument("product", nargs="*")
    options = options.parse_args()
    names = options.product or sorted(file.stem for file in (HERE / "products").glob("*.py"))
    if options.share:
        index, total = (int(part) for part in options.share.split("/"))
        names = shares(names, total)[index - 1]
    networks()
    signal.signal(signal.SIGALRM, gives_up)
    good = [run(name, options.agent and options.agent.resolve(), not options.watch, options.keep, options.crowd) for name in names]
    return 0 if all(good) else 1


if __name__ == "__main__":
    sys.exit(main())
