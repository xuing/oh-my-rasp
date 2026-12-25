"""Send the playground's requests to Tomcat with and without the agent. Started by tomcat.sh, which builds both."""
import argparse
import http.client
import json
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlencode, urlsplit

TOMCATS = {
    8: ("8.5", "9.0", "10.0"),
    11: ("9.0", "10.1"),
    17: ("9.0", "10.1", "11.0"),
    21: ("9.0", "10.1", "11.0"),
    25: ("9.0", "10.1", "11.0"),
}
LOG = "/usr/local/tomcat/temp/events.jsonl"
AGENT = (f"-javaagent:/ohmyrasp-agent.jar -Dohmyrasp.standalone=true -Dohmyrasp.mode=block -Dohmyrasp.control=none "
         f"-Dohmyrasp.log.sync=true -Dohmyrasp.log={LOG}")


def docker(*arguments: str) -> str:
    return subprocess.run(["docker", *arguments], check=True, capture_output=True, text=True).stdout.strip()


class Tomcat:
    """One container. It goes away with everything in it."""

    def __init__(self, image: str, war: Path, agent: Path | None):
        options = ["-v", f"{agent}:/ohmyrasp-agent.jar:ro", "-e", f"CATALINA_OPTS={AGENT}"] if agent else []
        self.id = docker("run", "-d", "--rm", "-p", "127.0.0.1::8080", "-v", f"{war}:/usr/local/tomcat/webapps/ROOT.war:ro",
                         *options, image)
        self.port = int(docker("port", self.id, "8080/tcp").splitlines()[0].rsplit(":", 1)[1])

    def __enter__(self):
        return self

    def __exit__(self, *_):
        subprocess.run(["docker", "rm", "-f", self.id], capture_output=True)

    def wait(self) -> None:
        for _ in range(180):
            try:
                if self.ask("GET", "/rasp/health").status == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(1)
        raise RuntimeError("Tomcat does not answer:\n" + subprocess.run(
            ["docker", "logs", "--tail", "40", self.id], capture_output=True, text=True).stderr)

    def ask(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            response.text = response.read().decode("utf-8", "replace")
            return response
        finally:
            connection.close()

    def send(self, case: dict, text: str | None):
        if case["path"] == "/rasp/upload":
            body = (f'--line\r\nContent-Disposition: form-data; name="{case["parameter"]}"; filename="{text}"\r\n'
                    f'Content-Type: text/plain\r\n\r\nhello\r\n--line--\r\n')
            return self.ask("POST", case["path"], body.encode(), {"Content-Type": "multipart/form-data; boundary=line"})
        return self.ask("GET", case["path"] + ("" if text is None else "?" + urlencode({case["parameter"]: text})))

    def events(self) -> list[dict]:
        lines = [json.loads(line) for line in docker("exec", self.id, "cat", LOG).splitlines()]
        return [line for line in lines if "algorithm" in line]


def stopped_by(response) -> str | None:
    target = urlsplit(response.headers.get("Location") or "")
    return parse_qs(target.query).get("algorithm", [None])[0] if target.path == "/rasp/blocked" else None


def check(cases: list[dict], bare: Tomcat, guarded: Tomcat) -> list[str]:
    wrong = []

    def ordinary(when: str) -> None:
        for case in cases:
            before, after = bare.send(case, case["ordinary"]), guarded.send(case, case["ordinary"])
            if before.status != 200 or case["shows"] in before.text:
                wrong.append(f"{case['name']}: the ordinary request does not work without the agent: {before.status} {before.text[:200]}")
            if (after.status, after.text) != (before.status, before.text):
                wrong.append(f"{case['name']}: {when} the ordinary request gets {after.status} {after.headers.get('Location')} {after.text[:200]}")

    ordinary("before the attacks")
    for event in guarded.events():
        wrong.append(f"an ordinary request is reported: {event['algorithm']} {event.get('message')}")
    for case in cases:
        open_ = bare.send(case, case["attack"])
        if case["shows"] not in open_.text:
            wrong.append(f"{case['name']}: the attack does not work without the agent: {open_.status} {open_.text[:300]}")
        seen = len(guarded.events())
        response = guarded.send(case, case["attack"])
        blocks = [event["algorithm"] for event in guarded.events()[seen:] if event.get("action") == "block"]
        if stopped_by(response) != case["rule"] or case["rule"] not in blocks:
            wrong.append(f"{case['name']}: expected {case['rule']}, got {response.status} {stopped_by(response)}, events {blocks}: {response.text[:200]}")
    ordinary("after the attacks")
    return wrong


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--playgrounds", type=Path, required=True)
    parser.add_argument("java", type=int, nargs="*", choices=[*TOMCATS, []], help="default: all")
    options = parser.parse_args()
    cases = json.loads((options.playgrounds / "javax/src/main/webapp/cases.json").read_text())
    failed = 0
    for java in options.java or TOMCATS:
        for tomcat in TOMCATS[java]:
            kind = "javax" if tomcat in ("8.5", "9.0") else "jakarta"
            war = options.playgrounds / kind / "build/libs" / f"playground-{kind}.war"
            image = f"tomcat:{tomcat}-jdk{java}"
            with Tomcat(image, war, None) as bare, Tomcat(image, war, options.agent) as guarded:
                bare.wait()
                guarded.wait()
                wrong = check(cases, bare, guarded)
            print(f"{'FAIL' if wrong else 'ok  '} Java {java}, Tomcat {tomcat}: {len(cases)} attacks", flush=True)
            for line in wrong:
                print("     " + line, flush=True)
            failed += bool(wrong)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
