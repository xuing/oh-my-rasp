#!/usr/bin/env python3
"""One share of the live check, on the one agent JAR in block mode, and the table that says what it showed.

The live check is the part of the regression that needs running programs: every attack scenario of
acceptance/vulhub, and the chosen test classes (corpus/classes/<app>.txt) of every application of
corpus/apps.toml. What the judgement says of the operations these programs do is tested without them, by
CorpusTest in core; here the question is whether the agent still captures them in a real JVM, stops the attack,
and leaves the application's tests as they are. docs/development/regression.md has the whole picture.

  python3 java-agent/acceptance/live.py --applications 3/16 --agent ohmyrasp-agent-all.jar
  python3 java-agent/acceptance/live.py --applications 3/16 --all-classes  # full workload in block mode
  python3 java-agent/acceptance/live.py --applications 1/1 --app flink --app nacos     # these two, here
                                                         # (--skip-prepare when they are prepared already)
                                                         # (--fetch: with what an earlier run on GitHub prepared)
  python3 java-agent/acceptance/live.py --attacks 2/8
  python3 java-agent/acceptance/live.py --plan 16        # which application runs in which share, and the seconds
                                                         # (with --complete 1/1: the shares of the weekly run)
  python3 java-agent/acceptance/live.py --complete 5/16  # the weekly run: complete suites with the recorder
  python3 java-agent/acceptance/live.py --measured RUN   # writes the seconds that a run on GitHub took into seconds.tsv

An application fails its share when the agent blocked or recorded something in it, when a test fails with the
agent that passes without it (the failed classes run once more without the agent, and those that pass then once
more with it), or when it did not run or did not end. The tests of some applications attack them. What the agent has to say
there is in corpus/expected.toml, and an application fails as well when the agent does not say it.
An attack fails when its script does: the exploit got through, or the application broke.

--complete runs the whole suite of each application with the recording JAR instead (nothing is blocked), and
chooses the test classes again from what it recorded (`gradle :core:choose`). Its table says how many kinds of
operation the list of chosen classes lacked, and it fails when one of them had a request, content or a choice in
it. The lists it changed and the recordings are what to commit and to make the corpus from.

The shares are cut from corpus/seconds.tsv: how long it took the last time somebody measured to get an application
ready, to run its chosen classes, and to run its complete suite. An application that is not in the file counts as
ten minutes. One whose chosen classes take longer than LONGEST is cut into parts that run in different shares.
An application is stopped at one and a half times its estimate plus five minutes. Measure the actual end-to-end
time separately, including preparation, the queue and retries.
vulhub/seconds.tsv says the same of the attack scenarios.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from collections import Counter
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESULTS = HERE.parent / "logs" / "corpus"
SECONDS = HERE / "corpus" / "seconds.tsv"
CHOSEN = HERE / "corpus" / "classes"
ATTACK_SECONDS = HERE / "vulhub" / "seconds.tsv"
UNMEASURED = 600
# An application that takes longer than this is cut into parts, which run in different shares. Each part gets the
# application ready again and starts its build tool again, which takes START before the first test runs.
LONGEST = 780
START = 30

sys.path.insert(0, str(HERE / "corpus"))
import suite_parts  # noqa: E402
import prepared  # noqa: E402  (what earlier runs got ready)
import run  # noqa: E402  (the runner of one application, beside this file's corpus directory)

sys.path.insert(0, str(ROOT / "scripts"))
import vulhub_runner  # noqa: E402  (the runner of the attack scenarios)


def measured() -> dict[str, list[int]]:
    """seconds.tsv: for each application the seconds to get it ready, of its chosen classes, and of its complete suite."""
    rows = [line.split("\t") for line in SECONDS.read_text().splitlines() if line and not line.startswith("#")]
    return {row[0]: [int(cell) for cell in row[1:4]] for row in rows}


def measure(number: str) -> None:
    """Takes the seconds from the tables of a run on GitHub. What did not run there to its end keeps its old ones."""
    log = subprocess.run(["gh", "run", "view", number, "--log"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    seconds = measured()
    for (name, column), times in table_seconds(log).items():
        row = seconds.setdefault(name, [0, UNMEASURED, UNMEASURED])
        row[0] = max(ready for ready, _ in times)
        row[column] = sum(tests for _, tests in times) - START * (len(times) - 1)
    header = [line for line in SECONDS.read_text().splitlines() if line.startswith("#")]
    SECONDS.write_text("\n".join(header + ["\t".join(map(str, [name, *row])) for name, row in sorted(seconds.items())]) + "\n")
    if attacks := {**attack_seconds(), **{script: float(took) for script, took in re.findall(r"\] [A-Z]+ (\S+\.sh) in ([\d.]+)s", log)}}:
        ATTACK_SECONDS.write_text("".join(f"{script}\t{took:.0f}\n" for script, took in sorted(attacks.items())))


def table_seconds(log: str) -> dict[tuple[str, int], list[tuple[int, int]]]:
    """(seconds to get it ready, seconds of its tests) of every part, by application and column of seconds.tsv."""
    found: dict[tuple[str, int], dict[str, tuple[int, int]]] = {}
    parts: dict[tuple[str, int], int] = {}
    column = 1
    for line in log.splitlines():
        if header := re.search(r"\| application \| (chosen )?classes", line):
            column = 1 if header.group(1) else 2
        row = re.search(r"\| ([\w.-]+)(?: (\d+)/(\d+))? \|(.*)\| (\d+) \+ (\d+)[^|]*\|$", line)
        if row and not re.search(r"did not run \(|timed out|no test ran|incomplete run|verify all parts together", row.group(4)):
            found.setdefault((row.group(1), column), {})[row.group(2) or "1"] = (int(row.group(5)), int(row.group(6)))
            parts[row.group(1), column] = int(row.group(3) or 1)
    return {key: list(times.values()) for key, times in found.items() if len(times) == parts[key]}


def attack_seconds() -> dict[str, float]:
    """vulhub/seconds.tsv: what each attack scenario took."""
    rows = [line.split("\t") for line in ATTACK_SECONDS.read_text().splitlines()] if ATTACK_SECONDS.is_file() else []
    return {script: float(took) for script, took in rows}


def units(names: list[str], complete: bool) -> dict[str, float]:
    """What the shares are cut from, with its seconds: an application, or `name I/K` for one part of a long one."""
    seconds = measured()
    units: dict[str, float] = {}
    for name in names:
        ready, chosen, whole = seconds.get(name, [0, UNMEASURED, UNMEASURED])
        full = complete or not (CHOSEN / f"{name}.txt").is_file()
        fixed, tests = ready + START, (whole if full else chosen) - START
        parts = 1 if full else max(1, -(-tests // max(60, LONGEST - fixed)))
        for index in range(1, parts + 1):
            units[name if parts == 1 else f"{name} {index}/{parts}"] = fixed + tests / parts
    return units


def shares(names: list[str], total: int, complete: bool = False) -> list[list[str]]:
    """The applications in `total` shares of about the same length: the longest first, each into the shortest share."""
    return place(units(names, complete), total)


def place(seconds: dict[str, float], total: int) -> list[list[str]]:
    cut: list[list[str]] = [[] for _ in range(total)]
    length = [0.0] * total
    owners: dict[str, set[int]] = {}
    for unit in sorted(seconds, key=lambda unit: (-seconds[unit], unit)):
        name, _, part = unit.partition(" ")
        if part:
            used = owners.setdefault(name, set())
            # A local daily check can request fewer workers than its fixed parts.
            if len(used) == total:
                used.clear()
            shortest = min((i for i in range(total) if i not in used), key=length.__getitem__)
            used.add(shortest)
        else:
            shortest = length.index(min(length))
        cut[shortest].append(unit)
        length[shortest] += seconds[unit]
    return cut


def balanced(names: list[str], total: int, profiles: dict[str, dict[str, float]],
             observed: dict[str, float] | None = None) -> dict[str, float]:
    """Split a full workload only if the longest share gets shorter, including additional starts."""
    seconds = units(names, True)
    if not profiles:
        return seconds
    timings = measured()
    # A local baseline can be slower than the last measurement on a CI machine.
    for name, elapsed in (observed or {}).items():
        seconds[name] = max(seconds[name], timings.get(name, [0])[0] + elapsed)

    def longest(plan):
        return max(sum(plan[unit] for unit in group) for group in place(plan, total))

    # Two apps can tie for the longest share. Consider a tie while trying the next
    # one, but never pay the extra startup cost unless the whole plan improves.
    best = seconds
    best_time = longest(best)
    for name in sorted(profiles, key=lambda item: (-seconds[item], item)):
        weights = profiles[name]
        weight = sum(weights.values())
        if total < 2 or len(weights) < 2 or not weight:
            continue
        fixed = timings.get(name, [0])[0] + START
        work = seconds[name] - fixed
        # One class cannot span workers. Stop when either that class or the
        # cost of starting another worker outweighs an average part.
        limit = min(total, len(weights), math.ceil(work / max(fixed, max(weights.values()))))
        candidate = None
        for count in range(2, limit + 1):
            trial = seconds.copy()
            del trial[name]
            for index, group in enumerate(suite_parts.divide(weights, count), 1):
                estimate = work * sum(weights[key] for key in group) / weight
                trial[f"{name} {index}/{count}"] = fixed + max(estimate, max(weights[key] for key in group))
            elapsed = longest(trial)
            if elapsed <= best_time and (candidate is None or elapsed < candidate[0]):
                candidate = elapsed, trial
        if candidate is not None:
            elapsed, seconds = candidate
            if elapsed < best_time:
                best, best_time = seconds, elapsed
    return best


def full_plan(names: list[str], total: int, folders: list[Path]) -> tuple[dict[str, float], dict[str, Path]]:
    apps = run.load_apps()
    sources = {}
    profiles = {}
    observed = {}
    for folder in folders:
        data = suite_parts.reference(folder)
        name = data["app"]
        if name not in names or name in sources:
            raise ValueError(f"{folder}: need one baseline per selected application")
        if folder.resolve().is_relative_to(RESULTS.resolve()):
            raise ValueError(f"copy the baseline outside {RESULTS} before distributing it")
        profiles[name] = suite_parts.profile(folder, apps[name])
        observed[name] = data["seconds"]
        sources[name] = folder.resolve()
    return balanced(names, total, profiles, observed), sources


def share_of(spec: str, names: list[str], complete: bool = False) -> list[str]:
    index, total = suite_parts.fraction(spec)
    return shares(names, total, complete)[index - 1]


def runner(name: str, options: argparse.Namespace, *more: str) -> list[str]:
    """The command that runs one application. What an earlier run got ready is unpacked here."""
    fetched = not options.skip_prepare and options.fetch and prepared.fetch(run.load_apps()[name])
    # That holds every library, so Maven has nothing to ask a repository for. One that takes the connection and says nothing holds it up for half an hour.
    return [sys.executable, str(HERE / "corpus" / "run.py"), "--no-archive", "--app", name, "--agent", str(options.agent.resolve()),
            *more, *(["--skip-prepare"] if options.skip_prepare or fetched else []), *(["--offline"] if fetched else [])]


def purge(name: str) -> None:
    """Removes what an application needed here. It may run twice, so this is not for run.py to do."""
    for part in prepared.parts({"name": name}):
        shutil.rmtree(run.CACHE / part, ignore_errors=True)


def incomplete_run(summary: dict, arm: str) -> list[str]:
    return ["incomplete run: " + reason for reason in suite_parts.problems(summary, arm)]


def missing_classes(name: str, ran: set[str], part: str = "1/1") -> list[str]:
    """A complete recording must also contain the classes that the previous run selected."""
    wanted = set(run.chosen_classes({"name": name}, part) or [])
    # A class that Hibernate has changed calls itself "Enhanced:" and its name without the package.
    absent = {each for each in wanted - ran if not any(other.endswith(":" + each.split(".")[-1]) for other in ran)}
    if absent:
        return [f"incomplete run: {len(absent)} chosen classes did not run: " + ", ".join(sorted(absent)[:3])]
    return []


def update_selection(name: str, record: Path, row: dict) -> None:
    """Leave full workloads unfiltered and keep the previous list if the selector fails."""
    target = CHOSEN / f"{name}.txt"
    if not any(record.glob("operations-*.jsonl.gz")):
        row["problems"].append("incomplete run: no operation recordings")
        return
    if not target.is_file():
        row["choice"] = "complete workload (no class list)"
        return
    with tempfile.TemporaryDirectory(dir=CHOSEN) as tmp:
        candidate = Path(tmp) / target.name
        shutil.copyfile(target, candidate)
        # Gradle sees java-agent/ at /workspace, not at the host checkout path.
        chosen = subprocess.run(
            ["bash", "-c", 'source acceptance/lib/agent-build.sh && ohmyrasp_build -q :core:choose "$@"',
             "choose", f"-Precording={record.relative_to(HERE.parent)}", f"-Pchosen={candidate.relative_to(HERE.parent)}"],
            cwd=HERE.parent, capture_output=True, text=True, check=False)
        choice = [line.split(": ", 1)[1] for line in chosen.stdout.splitlines() if line.startswith(name + ": ")]
        if chosen.returncode or not choice:
            why = next((line for line in chosen.stderr.splitlines() if "Exception" in line), "")
            row["problems"].append(f"the classes could not be chosen (exit {chosen.returncode}) {why}".rstrip())
            return
        candidate.replace(target)
    row["choice"] = "; ".join(choice)
    # A kind in which only the caller differs comes and goes with the order in which classes load.
    lacked = re.search(r"lacked \d+ kinds that the complete suite shows, (\d+) of them", row["choice"])
    if lacked and int(lacked.group(1)):
        row["problems"].append(f"the choice lacked {lacked.group(1)} kinds with somebody but the program in them")


def complete_suite(name: str, options: argparse.Namespace) -> dict:
    """Records the complete suite of one application and chooses its test classes again."""
    started = time.time()
    exit_code = run_anew(name, runner(name, options, "--arm", "record", "--recheck"), "record")
    seconds = time.time() - started
    record = RESULTS / name / "record"
    row = {"name": name, "problems": []}
    if exit_code != 0 or not (record / "summary.json").is_file():
        row["problems"].append(f"did not run (run.py exit {exit_code})")
    else:
        ran = classes_of(record)
        row["classes"] = len(ran)
        summary = json.loads((record / "summary.json").read_text())
        row["tests"] = summary["tests"]["total"]
        row["problems"] += incomplete_run(summary, "record")
        row["problems"] += missing_classes(name, ran)
        row["problems"] += [f"would be: {each}" for each in said(name, record, ran)]
        row["problems"] += broken(name, "record")[0]
    if not row["problems"]:
        update_selection(name, record, row)
    row["seconds"] = took(name, seconds, "record", "baseline", "again")
    return row


def run_anew(name: str, command: list[str], arm: str) -> int:
    """Runs one application without what an earlier run left of its results."""
    for stale in (arm, "baseline", "again"):
        for file in ("summary.json", "tests.json"):
            (RESULTS / name / stale / file).unlink(missing_ok=True)
    return subprocess.run(command, cwd=ROOT, check=False).returncode


# What Maven and Gradle say when a repository does not hand out a file.
NO_ANSWER = re.compile(r"status code[: ]+(?:429|5\d\d)|Too Many Requests|Could not (?:transfer artifact|GET )|Failed to collect dependencies|in offline mode")


def is_without_libraries(arm: Path) -> bool:
    """Whether no test ran because a repository in the Internet did not answer. That says nothing about the agent."""
    summary = arm / "summary.json"
    if summary.is_file() and json.loads(summary.read_text())["tests"]["total"]:
        return False
    return any(NO_ANSWER.search(log.read_text(errors="replace")) for log in arm.glob("*.console.log"))


def classes_of(arm: Path) -> set[str]:
    return {line.split("\t")[0] for line in (arm / "classes.tsv").read_text().splitlines()}


def broken(name: str, arm: str) -> tuple[list[str], int]:
    """What the agent broke, and how many tests failed for another reason."""
    results = {each: json.loads(file.read_text()) if (file := RESULTS / name / each / "tests.json").is_file() else {} for each in (arm, "baseline", "again")}
    failed = {test for test, status in results[arm].items() if status == "failed"}
    # What passes without the agent has to fail with it twice: some tests fetch something from the Internet.
    known = run.may_fail(name)
    tests = sorted(test for test in failed if results["baseline"].get(test) != "failed"
                   and results["again"].get(test, "failed") == "failed" and not known(test))
    return [f"{len(tests)} tests fail only with the agent: " + ", ".join(tests[:3])] if tests else [], len(failed) - len(tests)


def took(name: str, seconds: float, arm: str, *more: str) -> str:
    """How long an application took, as `getting ready + its tests`, and what ran again because tests failed."""
    tests, *again = [json.loads(file.read_text())["seconds"] if (file := RESULTS / name / each / "summary.json").is_file() else 0 for each in (arm, *more)]
    return f"{seconds - tests - sum(again):.0f} + {tests:.0f}" + (f", and {sum(again):.0f} for what failed" if any(again) else "")


def complete_table(rows: list[dict]) -> list[str]:
    lines = ["| application | classes | tests | what the choice of classes says | to look at | seconds: ready + tests |", "|---|---:|---:|---|---|---:|"]
    for row in rows:
        lines.append(f"| {row['name']} | {row.get('classes', '')} | {row.get('tests', '')} | {row.get('choice', '')} | "
                     f"{'; '.join(row['problems']) or 'nothing'} | {row['seconds']} |")
    return lines


def is_event(line: str) -> bool:
    return line.startswith("{") and '"kind":"detection"' in line


def said(name: str, arm: Path, ran: set[str]) -> list[str]:
    """What the agent said in one arm that it should not have, or did not say although it should."""
    expected = [each for each in tomllib.loads(run.EXPECTED.read_text())["expected"] if each["app"] == name]
    lines = (arm / "events.jsonl").read_text(errors="replace").splitlines() if (arm / "events.jsonl").is_file() else []
    events = [json.loads(line) for line in lines if is_event(line)]
    heard: set[int] = set()
    others: Counter = Counter()
    samples: dict[tuple[str, str], str] = {}
    for event in events:
        details = json.dumps(event.get("details", {}))
        known = [at for at, each in enumerate(expected) if each.get("rule") == event["algorithm"] and re.search(each["details"], details)]
        if known:
            heard.update(known)
            continue
        others[event["action"], event["algorithm"]] += 1
        samples.setdefault((event["action"], event["algorithm"]), details[:200])
    problems = [f"{action} {rule} x{count}: {samples[action, rule]}" for (action, rule), count in others.items()]
    # What the program did there went on, and nobody checked it.
    failures = {(event["hook"], event["exception"], event["at"]) for line in lines if '"diagnostic":"hook_failure"' in line and (event := json.loads(line))}
    problems += [f"the agent itself failed in {hook}: {exception} at {at}" for hook, exception, at in sorted(failures)]
    for at, each in enumerate(expected):
        if "rule" in each and at not in heard and ran & {test.split("#")[0] for test in each.get("tests", [])}:
            problems.append(f"the agent no longer says {each['rule']} here: {each['why']}")
    return problems


def application(unit: str, options: argparse.Namespace, *, all_classes: bool = False,
                baseline: Path | None = None, estimate: float | None = None) -> dict:
    """Runs a full workload, the chosen classes, or one part of those classes in block mode."""
    started = time.time()
    name, _, part = unit.partition(" ")
    split = all_classes and bool(part)
    if split and baseline is None:
        raise ValueError("a selected-class part cannot represent a complete suite")
    seconds = estimate if estimate is not None else units([name], all_classes).get(unit, UNMEASURED)
    limit = round(1.5 * seconds + 300)
    selection = ["--recheck"]
    result = name
    if split:
        selection = ["--split-from", str(baseline), "--part", part]
        result = str(suite_parts.output(Path(), part) / name)
    elif not all_classes:
        selection += ["--chosen", "--part", part or "1/1"]
    command = runner(name, options, "--arm", "block", *selection, "--limit", str(limit))
    block = RESULTS / result / "block"
    exit_code = run_anew(result, command, "block")
    if is_without_libraries(block):
        print(f"{unit}: a library is missing, once more in a minute", flush=True)
        prepared.forget_failures(name)
        time.sleep(60)
        exit_code = run_anew(result, [each for each in command if each != "--offline"], "block")
    row = {"name": unit, "seconds": took(result, time.time() - started, "block", "baseline", "again"), "problems": []}
    if exit_code != 0 or not (block / "summary.json").is_file():
        row["problems"].append(f"did not run (run.py exit {exit_code})")
        return row
    summary = json.loads((block / "summary.json").read_text())
    ran = classes_of(block)
    row["classes"] = len(ran)
    row["tests"] = summary["tests"]["total"]
    if split:
        row["needs_comparison"] = True
        row["problems"] += incomplete_run(summary, "block")
        row["problems"] += said(name, block, ran)
        if summary.get("part") != part or summary.get("selected_classes") != suite_parts.select(baseline, run.load_apps()[name], part):
            row["problems"].append("incomplete run: the worker used different selectors")
        if summary["tests"]["failed"]:
            row["problems"].append("a test failed in the partition")
        return row
    if all_classes and summary.get("selected_classes", []) is not None:
        row["problems"].append("incomplete run: no evidence of an unfiltered workload")
    row["problems"] += missing_classes(name, ran, part or "1/1")
    row["problems"] += incomplete_run(summary, "block")
    row["problems"] += said(name, block, ran)
    problems, row["failed_anyway"] = broken(name, "block")
    row["problems"] += problems
    return row


def one_by_one(runs: Callable[[str, argparse.Namespace], dict], units: list[str], options: argparse.Namespace) -> list[dict]:
    """Runs each unit, and leaves nothing of it behind where the disk is small."""
    rows = []
    for unit in units:
        rows.append(runs(unit, options))
        if options.purge:
            purge(unit.partition(" ")[0])
    return rows


def applications_table(rows: list[dict], *, all_classes: bool = False) -> list[str]:
    column = "classes" if all_classes else "chosen classes"
    lines = [f"| application | {column} | tests | wrongly blocked, recorded or broken by the agent | seconds: ready + tests |", "|---|---:|---:|---|---:|"]
    for row in rows:
        problems = "; ".join(row["problems"]) or ("none" + (f" ({row['failed_anyway']} tests fail for another reason)" if row.get("failed_anyway") else ""))
        if row.get("needs_comparison"):
            problems += " (verify all parts together)"
        lines.append(f"| {row['name']} | {row.get('classes', '')} | {row.get('tests', '')} | {problems} | {row['seconds']} |")
    return lines


def attacks(spec: str, cache: Path, more: list[str]) -> tuple[list[str], bool]:
    """Runs one shard of the attack scenarios with scripts/vulhub_runner.py and reads its report."""
    started = time.time()
    if not vulhub_runner.verified_state_path(cache).is_file():
        # The runner cuts its shards from what the scenarios took before on this machine. A new machine has to be told.
        vulhub_runner.save_verified_state(cache, {script: {"duration_sec": seconds} for script, seconds in attack_seconds().items()})
    subprocess.run([sys.executable, str(ROOT / "scripts" / "vulhub_runner.py"), "--shard", spec, "--skip-build", "--cache-dir", str(cache), *more],
                   cwd=ROOT, check=False)
    reports = sorted((cache / "runs").glob("*/summary.json"))
    if not reports:
        return ["The attack runner left no report."], False
    results = json.loads(reports[-1].read_text())["results"]
    through = [result for result in results if result["status"] != "passed"]
    lines = ["| attack scenarios | stopped | not stopped, or the application broke | seconds |", "|---:|---:|---|---:|",
             f"| {len(results)} | {sum(result['status'] == 'passed' for result in results)} | "
             f"{', '.join(result['script'] + ' (' + result['status'] + ')' for result in through) or 'none'} | {round(time.time() - started)} |"]
    return lines, not through and bool(results)


def attacks_done(reports: Path) -> tuple[list[str], bool]:
    """Whether the reports of all shards together say of every attack scenario that it was stopped. A share that leaves one out is no failure of its own.
    When a shard ran again, what it said last counts. The number of the attempt stands in the name of its report."""
    said: dict[str, set[str]] = {}
    attempts: dict[int, dict[str, set[str]]] = {}
    for report in reports.rglob("summary.json"):
        attempt = re.search(r"-attempt-(\d+)", str(report.relative_to(reports)))
        for result in json.loads(report.read_text())["results"]:
            attempts.setdefault(int(attempt[1]) if attempt else 1, {}).setdefault(result["script"], set()).add(result["status"])
    for _, results in sorted(attempts.items()):
        said.update(results)
    wanted = set(vulhub_runner.discover_scripts(skip_legacy=True))
    missing = sorted(wanted - said.keys())
    other = sorted(f"{script} ({', '.join(sorted(status))})" for script, status in said.items() if status != {"passed"})
    return [f"{len(wanted) - len(missing) - len(other)} of {len(wanted)} attack scenarios were stopped.", *(f"- nobody tried {script}" for script in missing), *(f"- {each}" for each in other)], bool(wanted) and not missing and not other


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--all-classes", action="store_true", help="with --applications or --plan, use each full apps.toml workload in block mode")
    parser.add_argument("--balance-with", type=Path, action="append", default=[], metavar="BASELINE",
                        help="with --all-classes, use this unfiltered baseline to plan parts. Repeat per application")
    parser.add_argument("--applications", metavar="INDEX/TOTAL", help="run this share of the applications")
    parser.add_argument("--attacks", metavar="INDEX/TOTAL", help="run this shard of the attack scenarios")
    parser.add_argument("--attacks-done", type=Path, metavar="REPORTS", help="check that the reports below this directory have every attack scenario, and stop")
    parser.add_argument("--complete", metavar="INDEX/TOTAL", help="record the complete suites of this share and choose their classes again")
    parser.add_argument("--plan", type=int, metavar="TOTAL", help="print the shares of the applications and stop")
    parser.add_argument("--measured", metavar="RUN", help="write the seconds of this run on GitHub into seconds.tsv and stop")
    parser.add_argument("--app", action="append", default=[], help="with --applications: only these (default: all of apps.toml)")
    parser.add_argument("--agent", type=Path, default=HERE.parent / "agents" / "all" / "build" / "libs" / "ohmyrasp-agent-all.jar")
    parser.add_argument("--purge", action="store_true", help="remove each application's checkout and home after it (a runner's disk is small)")
    preparation = parser.add_mutually_exclusive_group()
    preparation.add_argument("--skip-prepare", action="store_true", help="use the checkouts that an earlier run prepared here")
    preparation.add_argument("--fetch", action="store_true", help="use what an earlier run on GitHub prepared (corpus/prepared.py), where it is kept")
    parser.add_argument("--cache-dir", type=Path, default=Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "ohmyrasp-vulhub")
    options, more = parser.parse_known_args()
    if options.balance_with and not options.all_classes:
        parser.error("--balance-with needs --all-classes")
    if options.all_classes and (not (options.applications or options.plan) or options.complete or options.attacks or options.measured):
        parser.error("--all-classes needs --applications or --plan")
    if options.plan is not None and options.plan < 1:
        parser.error("--plan needs at least one share")
    if options.applications or options.complete or options.plan:
        if len(options.app) != len(set(options.app)) or set(options.app) - run.load_apps().keys():
            parser.error("select each application of apps.toml at most once")
        for spec in (options.applications, options.complete):
            if spec is not None:
                try:
                    suite_parts.fraction(spec)
                except ValueError as error:
                    parser.error(str(error))
    if more and not options.attacks:
        parser.error("unknown arguments: " + " ".join(more))
    names = options.app or list(run.load_apps())
    if options.measured:
        measure(options.measured)
        return
    sources = {}
    if options.all_classes:
        total = options.plan or suite_parts.fraction(options.applications)[1]
        try:
            seconds, sources = full_plan(names, total, options.balance_with)
        except (KeyError, ValueError, OSError) as error:
            parser.error(str(error))
    if options.plan:
        if not options.all_classes:
            seconds = units(names, bool(options.complete))
        for index, share in enumerate(place(seconds, options.plan), 1):
            print(f"{index:2}/{options.plan}  {sum(seconds[unit] for unit in share):5.0f} s  {', '.join(share)}")
        return
    if options.attacks_done:
        lines, good = attacks_done(options.attacks_done)
    elif options.attacks:
        lines, good = attacks(options.attacks, options.cache_dir, more)
    elif options.complete:
        rows = one_by_one(complete_suite, share_of(options.complete, names, True), options)
        lines, good = complete_table(rows), not any(row["problems"] for row in rows)
    elif options.applications:
        if not options.all_classes:
            seconds = units(names, False)
        index, total = suite_parts.fraction(options.applications)
        selected = place(seconds, total)[index - 1]

        def execute(unit, args):
            return application(unit, args, all_classes=options.all_classes,
                               baseline=sources.get(unit.partition(" ")[0]), estimate=seconds[unit])

        rows = one_by_one(execute, selected, options)
        lines, good = applications_table(rows, all_classes=options.all_classes), not any(row["problems"] for row in rows)
    else:
        parser.error("one of --applications, --attacks, --attacks-done, --complete, --plan or --measured")
    print("\n".join(lines))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write("\n".join(lines) + "\n")
    raise SystemExit(0 if good else 1)


if __name__ == "__main__":
    main()
