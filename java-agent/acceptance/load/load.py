#!/usr/bin/env python3
"""What the agent costs a server that is busy: load.py --agent JAR [PROGRAM...]

Several hundred people look at the pages of a shop, first without the agent and then with it. What counts is the processor
time that the server takes for one page. On a machine that has other things to do it takes more, so the least of a few
measurements counts. A server that takes more than MOST times as much with the agent fails, and so does one in which the agent
finds anything.

The work of a page is next to nothing here: two questions to a database in memory, one to another server, a page of three
lines. An order is a document of a kilobyte with the signs that people write, and the server puts it into a table, and each of its
five items into another. Real pages take longer, and the agent does the same for them. So this is about the worst that it does to anybody.

Java compiles what is used most again and again for minutes. Here it does so once, or a run would take a quarter of an hour.
So the numbers say how much there is to do, and not how fast a server is that has been up for a while.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "logs" / "load"
MOST = 2.5
PARTS = 4
JAVA = "eclipse-temurin:25"
TOMCAT = "tomcat:10.1.63-jdk21-temurin-noble"
H2 = ("https://repo1.maven.org/maven2/com/h2database/h2/2.3.232/h2-2.3.232.jar", "8dae62d22db8982c3dcb3826edb9c727c5d302063a67eef7d63d82de401f07d3")
NAME = "ohmyrasp-load"
SHOP = {HERE / "pages": "/usr/local/tomcat/webapps/ROOT", "h2.jar": "/usr/local/tomcat/lib/h2.jar"}
# Each program with its image, what it is started with, where it finds things, and what people do there.
PROGRAMS = {
    "pages": (TOMCAT, [], SHOP, []),
    "orders": (TOMCAT, [], SHOP, ["orders"]),
    "workers": (JAVA, ["java", "-cp", "/h2.jar", "/Workers.java"], {HERE / "Workers.java": "/Workers.java", "h2.jar": "/h2.jar"}, []),
}


def docker(*words: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *words], capture_output=True, text=True)
    if check and done.returncode:
        raise SystemExit(f"docker {' '.join(words)}: {done.stderr.strip()[-600:]}")
    return done.stdout.strip()


def database() -> Path:
    jar = OUT / "h2.jar"
    address, checksum = H2
    if not jar.is_file():
        with urllib.request.urlopen(address, timeout=60) as answer:
            jar.write_bytes(answer.read())
    if hashlib.sha256(jar.read_bytes()).hexdigest() != checksum:
        jar.unlink()
        raise SystemExit(f"{address} does not have the checksum {checksum}")
    return jar


def browse(seconds: int, *work: str) -> int:
    return int(docker("run", "--rm", "--network", NAME, "-v", f"{HERE}/Clients.java:/Clients.java:ro", JAVA, "java", "/Clients.java", f"http://{NAME}-shop:8080", str(seconds), *work))


def used() -> int:
    """The processor time that the shop has taken so far, in microseconds."""
    return int(docker("exec", f"{NAME}-shop", "cat", "/sys/fs/cgroup/cpu.stat").split()[1])


def page(program: str, agent: Path | None, warm: int, seconds: int) -> float:
    """How many microseconds of a processor one page takes."""
    image, command, files, work = PROGRAMS[program]
    log = OUT / f"{program}.jsonl"
    log.write_text("")
    log.chmod(0o666)
    options = "-Xmx1g -XX:TieredStopAtLevel=1" + (" -javaagent:/agent.jar -Dohmyrasp.log=/events.jsonl -Dohmyrasp.mode=block" if agent else "")
    mounts = {**files, log: "/events.jsonl", **({agent: "/agent.jar"} if agent else {})}
    volumes = [word for here, there in mounts.items() for word in ("-v", f"{OUT / here if isinstance(here, str) else here}:{there}{'' if here == log else ':ro'}")]
    docker("run", "-d", "--name", f"{NAME}-shop", "--network", NAME, "--cpus", "2", "-e", f"JAVA_TOOL_OPTIONS={options}", "-e", f"STOCK=http://{NAME}-stock:9000", *volumes, image, *command)
    try:
        for _ in range(120):
            if docker("run", "--rm", "--network", f"container:{NAME}-shop", JAVA, "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && echo open", check=False) == "open":
                break
            time.sleep(1)
        browse(warm, *work)
        times = []
        for _ in range(PARTS):
            before = used()
            pages = browse(seconds, *work)
            if not pages:
                raise SystemExit(f"{program}: nobody got a page\n{docker('logs', f'{NAME}-shop', check=False)[-2000:]}")
            times.append((used() - before) / pages)
        found = [line for line in log.read_text().splitlines() if '"kind":"detection"' in line or "hook_failure" in line]
        if agent and "agent-start" not in log.read_text():
            raise SystemExit(f"{program}: the agent did not start\n{docker('logs', f'{NAME}-shop', check=False)[-2000:]}")
        if found:
            raise SystemExit(f"{program}: the agent found something in ordinary work: {json.loads(found[0])}")
        return min(times)
    finally:
        docker("rm", "-f", f"{NAME}-shop", check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--warm", type=int, default=20, help="seconds in which the server gets used to the work")
    parser.add_argument("--seconds", type=int, default=5, help="seconds of each measurement")
    parser.add_argument("program", nargs="*", help=", ".join(PROGRAMS))
    options = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    database()
    docker("rm", "-f", f"{NAME}-shop", f"{NAME}-stock", check=False)
    docker("network", "rm", NAME, check=False)
    docker("network", "create", NAME)
    dear = 0
    try:
        docker("run", "-d", "--name", f"{NAME}-stock", "--network", NAME, "-v", f"{HERE}/Clients.java:/Clients.java:ro", JAVA, "java", "/Clients.java", "stock")
        print(f"{'program':9} {'without':>9} {'with the agent':>15} {'times':>6}   microseconds of a processor for each page", flush=True)
        for program in options.program or PROGRAMS:
            without = page(program, None, options.warm, options.seconds)
            guarded = page(program, options.agent.resolve(), options.warm, options.seconds)
            dear += guarded > MOST * without
            print(f"{program:9} {without:9.0f} {guarded:15.0f} {guarded / without:6.2f}{f'   more than {MOST:g} times' if guarded > MOST * without else ''}", flush=True)
    finally:
        docker("rm", "-f", f"{NAME}-stock", check=False)
        docker("network", "rm", NAME, check=False)
    return 1 if dear else 0


if __name__ == "__main__":
    sys.exit(main())
