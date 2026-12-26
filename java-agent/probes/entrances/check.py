"""Send ordinary requests and attacks to real servers, and compare the answers with and without the packaged agent.

Every server runs the same small application. A request comes in at a filter that answers itself, at a servlet, at a
servlet that is not an HttpServlet, is forwarded, or is answered by another thread. What it says is in the query, in a
form, in a document or in an uploaded file. The program also keeps the name of a file that one request gave it, and reads
the file when another one comes. It writes a page with what somebody looked for in every way that programs have. The agent
keeps an operator's rules about requests and answers. An ordinary request gets the same answer with the agent as without
it, and an attack that works without the agent is stopped by the rule named here.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import quote

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
from agent_jvm import java_major  # noqa: E402
from web_server import FORM, Answer, WebServer  # noqa: E402

FILE = "f={file}"  # a file of the application
GBK = "&name=%C4%E3"  # one Chinese character in the encoding that the filter asks for. In UTF-8 it is not a character
PASSWORDS = "f=/etc/passwd"
CLIMB = "f=" + "/".join([".."] * 16)

DOCUMENT = '{"f": "{file}"}'
NUMBER = "id=11010519491231002X"  # of an identity card. It is an example from the standard
SEARCH = "q=" + quote("1 < 2, <b>O'Neill</b>")
SCRIPT = "<script>document.title='seen'</script>"
# How the application writes the page that shows what somebody looked for, and the path for that. Only Tomcat has JSPs here.
PAGES = {
    "print": "/show/print", "bytes": "/show/bytes", "single letters": "/show/letters", "single bytes": "/show/single-bytes",
    "a template": "/show/template", "a JSP": "/show.jsp", "print, when half of it has left": "/show/half",
    "print, when half of it has left and the program goes on after a failure": "/show/caught",
}
JSP = """<%@ page contentType="text/html;charset=UTF-8" %><html><body><script>var page = 'show';</script>
<p>Nothing found for <%= request.getParameter("q") %></p></body></html> read"""


def upload(name: str) -> str:
    return "".join(f'--line\r\nContent-Disposition: form-data; name="{field}"\r\n\r\n{text}\r\n' for field, text in (
        ("title", "report"), (f'upload"; filename="{name}', "weekly"))) + "--line--\r\n"


# What the request does, its method and path, and its parameters: in the query of a GET, in the body of a POST.
ORDINARY = {
    "filter": ("GET", "/filter", FILE),
    "filter with a form": ("POST", "/filter", FILE),
    "servlet": ("GET", "/page", FILE),
    "servlet with a form": ("POST", "/page", FILE),
    "servlet without HttpServlet": ("GET", "/raw", FILE),
    "forward": ("GET", "/forward", "to=/page&" + FILE),
    "filter in GBK": ("GET", "/filter", FILE + GBK),
    "filter with a GBK form": ("POST", "/filter", FILE + GBK),
    "servlet with a GBK form": ("POST", "/page", FILE + GBK),
    "forward in GBK": ("GET", "/forward", "to=/page&" + FILE + GBK),
    "document as a stream": ("POST", "/document/stream", DOCUMENT),
    "document as text": ("POST", "/document/reader", DOCUMENT),
    "upload": ("POST", "/upload", upload("weekly report.txt")),
    "other thread": ("GET", "/later", FILE),
    "other thread with a form": ("POST", "/later", FILE),
    "number in an answer": ("GET", "/card", "id=A-1002"),
    "file named before": ("GET", "/settings", ""),
    "script in an answer that is no page": ("GET", "/card", "id=" + quote(SCRIPT)),
    **{f"page by {way}": ("GET", path, SEARCH) for way, path in PAGES.items()},
}
# The same, and the rule that stops it.
ATTACKS = {
    "filter reads a private file": ("GET", "/filter", PASSWORDS, "read_private"),
    "filter with a form reads a private file": ("POST", "/filter", PASSWORDS, "read_private"),
    "servlet climbs": ("POST", "/page", CLIMB + "{file}", "read_elsewhere"),
    "servlet climbs to a private file": ("POST", "/page", CLIMB + "/etc/passwd", "read_private"),
    "servlet without HttpServlet reads a private file": ("GET", "/raw", PASSWORDS, "read_private"),
    "path that misleads": ("GET", "/page/..;/page", FILE, "mislead_check"),
    "forward to a disguised page": ("GET", "/forward", "to=/page;.jsp&" + FILE, "mislead_check"),
    "document as a stream names a private file": ("POST", "/document/stream", DOCUMENT.replace("{file}", "/etc/passwd"), "read_private"),
    "document as text names a private file": ("POST", "/document/reader", DOCUMENT.replace("{file}", "/etc/passwd"), "read_private"),
    "upload climbs": ("POST", "/upload", upload("../climbed.txt"), "write_elsewhere"),
    "other thread reads a private file": ("GET", "/later", PASSWORDS, "read_private"),
    "other thread with a form reads a private file": ("POST", "/later", PASSWORDS, "read_private"),
    "page that the operator closed": ("GET", "/page/closed", FILE, "closed_page"),
    "identity card in an answer": ("GET", "/card", NUMBER, "response_dataLeak"),
    "identity card in an answer of bytes": ("GET", "/card", "bytes=1&" + NUMBER, "response_dataLeak"),
    "private file named before": ("GET", "/settings", "", "read_private"),
    "script from a form in a page": ("POST", "/show/print", "q=" + quote(SCRIPT), "page_grammar"),
    **{f"script in a page by {way}": ("GET", path, "q=" + quote(SCRIPT), "page_grammar") for way, path in PAGES.items()},
}
# People whom the program let in set it up like that, or look at the page that they are writing. It works, and the agent
# makes a note of it under this rule.
NOTED = {
    "private file named before by somebody who was let in": ("GET", "/settings", "", "read_private"),
    "script of an editor of this site": ("POST", "/show/print", "q=" + quote(SCRIPT), "page_grammar"),
}
# What the browser says of a request besides.
HEADERS = {"script of an editor of this site": {"Sec-Fetch-Site": "same-origin"}}
# The request that names the file for the one above.
BEFORE = {
    "file named before": "keep={file}",
    "private file named before": "keep=/etc/passwd",
    "private file named before by somebody who was let in": "keep=/etc/passwd&user=admin",
}
KINDS = {"/document": "application/json;charset=UTF-8", "/upload": "multipart/form-data; boundary=line"}
CONTROL = {
    "mode": "block",
    "custom_rules": [{"id": "closed_page", "type": "declarative", "hook": "request", "action": "block",
                      "when": [{"field": "request.uri", "op": "equals", "value": "/page/closed"}]}],
    "policy": json.dumps({"version": 1, "status": "active", "canary_percent": 100, "rules": [
        {"hook": "response", "algorithm": "response_dataLeak", "action": "block", "expression": 'algorithm == "response_dataLeak"'}]}),
}


@dataclass(frozen=True)
class Server:
    main: str
    min_jdk: int
    servlets: str  # the package of the servlet API
    refuses: tuple[str, ...] = ()  # what the server answers with an error of its own, with the agent or without it

    def has_jsp(self) -> bool:
        return self.main == "TomcatServer"


SERVERS = {
    "tomcat8.5": Server("TomcatServer", 8, "javax.servlet"),
    "tomcat9": Server("TomcatServer", 8, "javax.servlet"),
    "tomcat10": Server("TomcatServer", 11, "jakarta.servlet"),
    "tomcat11": Server("TomcatServer", 17, "jakarta.servlet"),
    "jetty9": Server("JettyServer", 8, "javax.servlet", refuses=("filter in GBK", "forward in GBK", "path that misleads")),
    "jetty10": Server("JettyServer", 11, "javax.servlet", refuses=("filter in GBK", "forward in GBK", "path that misleads")),
    "jetty11": Server("JettyServer", 11, "jakarta.servlet", refuses=("filter in GBK", "forward in GBK", "path that misleads")),
    "jetty12": Server("JettyServer", 17, "jakarta.servlet",
                      refuses=("filter in GBK", "filter with a GBK form", "servlet with a GBK form", "forward in GBK", "path that misleads")),
    "undertow2.2": Server("UndertowServer", 8, "javax.servlet"),
    "undertow2.3": Server("UndertowServer", 11, "jakarta.servlet"),
}


def was_read(answer: Answer) -> bool:
    return answer.status == 200 and answer.body.split()[-1:] == ["read"]


def compile_application(server: Server, name: str, libraries: str, classes: Path):
    sources = classes / "sources"
    sources.mkdir(parents=True)
    for source in ("App", server.main):
        text = Path(__file__).with_name(source + ".java").read_text().replace("import javax.servlet.", f"import {server.servlets}.")
        if name == "jetty12":
            text = text.replace("org.eclipse.jetty.servlet.", "org.eclipse.jetty.ee10.servlet.")
        (sources / (source + ".java")).write_text(text)
    run = subprocess.run(["javac", "-nowarn", "-cp", libraries, "-d", classes, *sources.glob("*.java")], capture_output=True, text=True)
    if run.returncode:
        raise SystemExit(f"{name} does not compile:\n{run.stdout}{run.stderr}")


def check(name: str, libraries: Path, agent: Path, work: Path) -> tuple[str, list[str]]:
    """One line about the server, and what is wrong with it."""
    server = SERVERS[name]
    jars = os.pathsep.join(str(each.resolve(strict=True) / "*") for each in (libraries, libraries.with_name(name + "-pages")))
    classes = work / name
    compile_application(server, name, jars, classes)
    file = work / "report.txt"
    command = ["-cp", os.pathsep.join((str(classes), jars)), server.main]
    cases = {case: request for case, request in {**ORDINARY, **ATTACKS, **NOTED}.items() if server.has_jsp() or not request[1].endswith(".jsp")}
    files = {"show.jsp": JSP.encode()}
    wrong = []
    with (WebServer(work / f"{name}-alone", command, files=files) as alone,
          WebServer(work / f"{name}-guarded", command, agent, files, CONTROL) as guarded):
        for case, (method, path, parameters, *rule) in cases.items():
            if case in BEFORE:
                for each in alone, guarded:
                    each.ask("POST", path, BEFORE[case].replace("{file}", str(file)), FORM)
            parameters = parameters.replace("{file}", str(file))
            request = (method, path + "?" + parameters) if method == "GET" else (method, path, parameters, KINDS.get("/" + path.split("/")[1], FORM))
            before, after = alone.ask(*request, more=HEADERS.get(case)), guarded.ask(*request, more=HEADERS.get(case))
            if was_read(before) == (case in server.refuses):
                problem = "is listed as refused by the server and works" if case in server.refuses else "does not work without the agent"
            elif case in server.refuses:  # the server's page about an error names its port, so the pages differ
                problem = None if before.status == after.status and not after.findings else "is not refused in the same way with the agent"
            elif not rule:
                same = (before.status, before.body) == (after.status, after.body) and not after.findings
                problem = None if same else "gets another answer with the agent, or a finding"
            elif case in NOTED:
                noted = was_read(after) and [f["algorithm"] for f in after.findings] == rule
                problem = None if noted else f"does not work, or is not noted under {rule[0]}"
            else:
                problem = None if after.blocked_by(rule[0]) and not was_read(after) and SCRIPT not in after.body else f"is not stopped by {rule[0]}"
            if problem:
                wrong.append(f"{name}: {case}: {problem}\n    {' '.join(request)}\n    alone: {before}\n    guarded: {after}")
    answered = sum(case in cases and case not in server.refuses for case in ORDINARY)
    stopped = sum(case in cases and case not in server.refuses for case in ATTACKS)
    return (f"{name}: {answered} ordinary requests get the same answer, {stopped} attacks are stopped"
            + (f"; it refuses by itself: {', '.join(server.refuses)}" if server.refuses else "")), wrong


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("--servers", type=Path, required=True, help="directory with the libraries of each server")
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    java = java_major()
    failures = []
    with tempfile.TemporaryDirectory(prefix="entrances-") as tmp, ThreadPoolExecutor(os.cpu_count()) as pool:
        work = Path(tmp)
        (work / "report.txt").write_text("weekly report\n")
        runs = {name: pool.submit(check, name, args.servers / name, agent, work)
                for name, server in SERVERS.items() if java >= server.min_jdk}
        for name, server in SERVERS.items():
            if name not in runs:
                print(f"{name}: skipped, it needs Java {server.min_jdk}")
                continue
            line, wrong = runs[name].result()
            print("\n".join(wrong) or line, flush=True)
            failures += wrong
    if failures:
        raise SystemExit(f"{len(failures)} case(s) failed")


if __name__ == "__main__":
    main()
