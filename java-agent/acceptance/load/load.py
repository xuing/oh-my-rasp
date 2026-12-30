#!/usr/bin/env python3
"""What the agent costs a server that is busy.

    load.py --agent JAR [PROGRAM...]                                 # the check of CI: each program once without the agent and once with it
    load.py --agent JAR --rounds 5 --state fresh [--against JAR] orders   # a number to write down, or why there is none

Several hundred people look at the pages of a shop, first without the agent and then with it. What counts is the processor
time that the server takes for one page. On a machine that has other things to do it takes more, so the least of a few
measurements counts. A server that takes more than MOST times as much with the agent fails, and so does one in which the agent
finds anything.

The work of a page is next to nothing here: two questions to a database in memory, one to another server, a page of three
lines. An order is a document of a kilobyte with the signs that people write, and the server puts it into a table, and each of its
five items into another. Real pages take longer, and the agent does the same for them. So this is about the worst that it does to anybody.

Java compiles what is used most again and again for minutes, and a run that waits for the end of that would take a quarter of an
hour. So each server is measured twice, and both times Java stops at a step on the way. "settled" compiles everything once, which says
how much there is to do. "starting" is the step before the last: there Java counts each branch and each call, and all threads count in
the same place. A loop with a branch for each letter costs next to nothing once a server has settled, and can make an order several
times as dear in the first minutes, because every processor waits for the others. With very many processors that happens to the server
by itself, too, so both run on four.

One measurement is enough for a limit that is far away, and not for a number in a document. The same one gave 2.3 ms once and 3.3 ms
the next time, and six servers side by side gave ninety times where one alone gives seven. With --rounds one server runs at a time, the
two sides take turns, and what is printed is the middle of all rounds and how far they lie apart. It says which side is dearer only after
five rounds of each, when chance would hardly give that, and when the server and nothing else was the limit. A request that fails ends
the run. "fresh" is a server as people start it: all compilers, no time to get used to anything, and two processors' time on all that
the machine has.
"""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time
from typing import NamedTuple
import urllib.request

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "logs" / "load"
MOST = 2.5
# Each state with the last step to which Java compiles, how many times as long as asked it takes to get used to the work, and how many measurements follow.
STATES = {"settled": (1, 1, 4), "starting": (3, 0.5, 2), "fresh": (4, 0, 1)}
CHECKED = ("settled", "starting")
# So many rounds of each side it takes before anybody says that one is dearer, and so rarely may chance alone give that.
ROUNDS = 5
CHANCE = 0.05
# A server that has more left than this waited for something else, and then its number says nothing.
BUSY = 0.8
PROCESSORS = f"0-{min(4, os.cpu_count() or 1) - 1}"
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


def log_of_shop() -> str:
    """The end of what the server said, most of it as an error."""
    return subprocess.run(["docker", "logs", "--tail", "40", f"{NAME}-shop"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout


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


class Cost(NamedTuple):
    """How many microseconds of a processor one page took, how many pages there were, and how much of its two processors the server used."""
    each: float
    pages: int
    busy: float


def page(program: str, agent: Path | None, state: str, warm: int, seconds: int) -> Cost:
    """What one page takes: the least of the measurements of one server."""
    image, command, files, work = PROGRAMS[program]
    step, part, times_measured = STATES[state]
    log = OUT / f"{program}.jsonl"
    log.write_text("")
    log.chmod(0o666)
    options = f"-Xmx1g -XX:TieredStopAtLevel={step}" + (" -javaagent:/agent.jar -Dohmyrasp.log=/events.jsonl -Dohmyrasp.mode=block" if agent else "")
    mounts = {**files, log: "/events.jsonl", **({agent: "/agent.jar"} if agent else {})}
    volumes = [word for here, there in mounts.items() for word in ("-v", f"{OUT / here if isinstance(here, str) else here}:{there}{'' if here == log else ':ro'}")]
    docker("run", "-d", "--name", f"{NAME}-shop", "--network", NAME, "--cpus", "2", *(("--cpuset-cpus", PROCESSORS) if state in CHECKED else ()), "-e", f"JAVA_TOOL_OPTIONS={options}", "-e", f"STOCK=http://{NAME}-stock:9000", *volumes, image, *command)
    try:
        for _ in range(120):
            if docker("run", "--rm", "--network", f"container:{NAME}-shop", JAVA, "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && echo open", check=False) == "open":
                break
            time.sleep(1)
        if part:
            browse(max(1, int(warm * part)), *work)
        costs = []
        for _ in range(times_measured):
            before = used()
            pages = browse(seconds, *work)
            if not pages:
                raise SystemExit(f"{program}: nobody got a page\n{log_of_shop()}")
            taken = used() - before
            costs.append(Cost(taken / pages, pages, taken / (seconds * 2_000_000)))
        found = [line for line in log.read_text().splitlines() if '"kind":"detection"' in line or "hook_failure" in line]
        if agent and "agent-start" not in log.read_text():
            raise SystemExit(f"{program}: the agent did not start\n{log_of_shop()}")
        if found:
            raise SystemExit(f"{program}: the agent found something in ordinary work: {json.loads(found[0])}")
        return min(costs)
    finally:
        docker("rm", "-f", f"{NAME}-shop", check=False)


def chance(one: list[float], other: list[float]) -> float:
    """How often chance alone would part the two at least this far (the rank-sum test, counted out)."""
    together = sorted(one + other)
    ranks = [together.index(value) + (together.count(value) - 1) / 2 for value in one + other]
    middle = sum(ranks) * len(one) / len(ranks)
    apart = abs(sum(ranks[:len(one)]) - middle)
    sums = [abs(sum(chosen) - middle) for chosen in itertools.combinations(ranks, len(one))]
    return sum(each >= apart - 1e-9 for each in sums) / len(sums)


def verdict(names: tuple[str, str], sides: tuple[list[Cost], list[Cost]]) -> tuple[str, bool]:
    """The sentence to write down, and whether it says anything."""
    costs = [[cost.each for cost in side] for side in sides]
    middles = [statistics.median(side) for side in costs]
    said = "; ".join(f"{name} {middle:,.0f} us ({min(side):,.0f} to {max(side):,.0f})" for name, middle, side in zip(names, middles, costs))
    rounds = min(map(len, sides))
    idle = min(statistics.median(cost.busy for cost in side) for side in sides)
    counted = f"middle of {rounds} rounds each, in turn; {sum(cost.pages for side in sides for cost in side):,} answers, none failed; the server used at least {idle:.0%} of its processors"
    if rounds < ROUNDS:
        return f"no verdict: {rounds} rounds of each are too few, it takes {ROUNDS}. {said}; {counted}", False
    if idle < BUSY:
        return f"no verdict: the server had time left, so something else was the limit. {said}; {counted}", False
    if chance(*costs) > CHANCE:
        return f"no difference that can be measured: {said}; {counted}", True
    return f"{names[1]} takes {middles[1] / middles[0]:.2f} times as much as {names[0]}: {said}; {counted}", True


def compare(program: str, state: str, sides: dict[str, Path | None], options: argparse.Namespace) -> bool:
    costs: dict[str, list[Cost]] = {name: [] for name in sides}
    for round_ in range(options.rounds):
        # Whoever goes first finds the machine as the one before left it, so they take turns with that as well.
        for name in list(sides)[::1 if round_ % 2 == 0 else -1]:
            costs[name].append(page(program, sides[name], state, options.warm, options.seconds))
            print(f"{program:9} {state:9} round {round_ + 1}  {name:22} {costs[name][-1].each:9,.0f}", flush=True)
    said, good = verdict(tuple(sides), tuple(costs.values()))
    print(f"\n{program}, {state}: {said}. Load of the machine now: {os.getloadavg()[0]:.1f} on {os.cpu_count()} processors", flush=True)
    return good


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--warm", type=int, default=20, help="seconds in which the server gets used to the work")
    parser.add_argument("--seconds", type=int, default=5, help="seconds of each measurement")
    parser.add_argument("--rounds", type=int, help=f"compare two sides in turn, so many times each; it takes {ROUNDS} for a verdict")
    parser.add_argument("--state", choices=STATES, default="fresh", help="with --rounds: the server that is measured (default: fresh)")
    parser.add_argument("--against", type=Path, metavar="JAR", help="with --rounds: another agent in place of none")
    parser.add_argument("program", nargs="*", help=", ".join(PROGRAMS))
    options = parser.parse_args()
    if options.rounds is not None and (options.rounds < 1 or len(options.program) != 1):
        parser.error("--rounds needs a number and one program")
    OUT.mkdir(parents=True, exist_ok=True)
    database()
    docker("rm", "-f", f"{NAME}-shop", f"{NAME}-stock", check=False)
    docker("network", "rm", NAME, check=False)
    docker("network", "create", NAME)
    dear = 0
    try:
        docker("run", "-d", "--name", f"{NAME}-stock", "--network", NAME, "-v", f"{HERE}/Clients.java:/Clients.java:ro", JAVA, "java", "/Clients.java", "stock")
        if options.rounds:
            sides = {options.against.stem: options.against.resolve(), options.agent.stem: options.agent.resolve()} if options.against else {"without the agent": None, "with it": options.agent.resolve()}
            return 0 if compare(options.program[0], options.state, sides, options) else 1
        print(f"{'program':9} {'server':9} {'without':>9} {'with the agent':>15} {'times':>6}   microseconds of a processor for each page", flush=True)
        for program in options.program or PROGRAMS:
            for state in CHECKED:
                without, guarded = (page(program, agent, state, options.warm, options.seconds).each for agent in (None, options.agent.resolve()))
                dear += guarded > MOST * without
                print(f"{program:9} {state:9} {without:9.0f} {guarded:15.0f} {guarded / without:6.2f}{f'   more than {MOST:g} times' if guarded > MOST * without else ''}", flush=True)
    finally:
        docker("rm", "-f", f"{NAME}-stock", check=False)
        docker("network", "rm", NAME, check=False)
    return 1 if dear else 0


if __name__ == "__main__":
    sys.exit(main())
