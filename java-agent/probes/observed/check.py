"""Use libraries as their documentation shows, and compare what the agent saw with what they did.

The agent can only judge what it is shown. Every use runs with ordinary input under the agent that writes down all
operations, and says itself which of them should be there: the kind, the text, and the content that asked for it. The
libraries and their versions are in libraries.toml.
"""
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
from urllib.parse import unquote_plus
import urllib.request
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
from agent_jvm import java_major, own_failures  # noqa: E402

SECONDS = 300


@dataclass(frozen=True)
class Use:
    library: str
    type: str  # the class that uses it, inside the class of its family

    @property
    def family(self) -> str:
        return self.type.split("$")[0]

    @property
    def module(self) -> str:
        return re.sub(r"-[0-9.]+$", "", self.library)

    @property
    def name(self) -> str:
        return f"{self.library}-{self.type.split('$')[1]}"


def uses_on(java: int) -> list[Use]:
    libraries = tomllib.loads((HERE / "libraries.toml").read_text())["library"]
    return [Use(each["name"], type) for each in libraries if each.get("since", 8) <= java <= each.get("until", 99) for type in each["uses"]]


def programs(uses: list[Use]) -> list[list[Use]]:
    """The recorder writes an operation once when the same class does it again, so a program has one version of a library."""
    found = []
    for use in uses:
        for program in found:
            if not any(each.type == use.type or each.module == use.module and each.library != use.library for each in program):
                program.append(use)
                break
        else:
            found.append([use])
    return found


def compile_uses(family: str, uses: list[Use], stage: Path, classes: Path):
    """The first version of a library that is listed is the one that its uses are compiled with."""
    classes.mkdir()
    jars = [str(stage / library / "*") for library in dict.fromkeys(each.library for each in uses)]
    sources = [HERE / f"{name}.java" for name in ("Observed", family)]
    run = subprocess.run(["javac", "-nowarn", "-proc:none", "-encoding", "UTF-8", "-cp", os.pathsep.join(jars), "-sourcepath", HERE,
                          "-d", classes, *sources], capture_output=True, text=True)
    shutil.copytree(HERE / "META-INF", classes / "META-INF")
    if run.returncode:
        raise SystemExit(f"{family} does not compile:\n{run.stdout}{run.stderr}")


def make_key(keys: Path) -> list[str]:
    """A key for servers on this machine, and what makes Java trust it."""
    subprocess.run(["keytool", "-genkeypair", "-alias", "here", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=localhost", "-ext", "san=dns:localhost,ip:127.0.0.1",
                    "-storetype", "PKCS12", "-keystore", keys, "-storepass", "not a secret", "-keypass", "not a secret"], check=True, capture_output=True)
    return [f"-Djavax.net.ssl.trustStore={keys}", "-Djavax.net.ssl.trustStorePassword=not a secret"]


def recorded(file: Path) -> dict[str, list[dict]]:
    """What the agent saw in each use. A use begins where the program wrote its first file."""
    found, current = defaultdict(list), None
    try:
        with gzip.open(file, "rt", encoding="ascii") as lines:
            for line in lines:
                seen = json.loads(line)
                if seen["operation"] == "UseFile" and seen["texts"][0].endswith("/begin"):
                    current = Path(seen["texts"][0]).parent.name
                elif current:
                    found[current].append(seen)
    except (EOFError, zlib.error):  # the program ends without closing it
        pass
    return found


def place_of(url: str) -> str:
    """Where a page is, as a connection to that place."""
    parts = urllib.parse.urlsplit(url)
    return f"tcp://{parts.hostname}:{parts.port}"


def is_it(seen: dict, operation: str, detail: str | None, text: str, by: str | None, content: str | None) -> bool:
    asked = seen["content"] or {"kind": None, "text": None}
    # A connection for a page that the same thread is asking for is told with that page, and with the address that it goes to.
    if operation == "Connect" and text.startswith("tcp:") and seen["operation"] == operation and seen["texts"][0].startswith("http") and seen["detail"]:
        return not seen["detail"].startswith("REDIRECTED") and place_of(seen["texts"][0]) == text
    # The address of a file has one slash or three.
    return (seen["operation"] == operation and (seen["detail"] or "").startswith(detail or "") and seen["texts"][0].replace("file:///", "file:/") == text
            and asked["kind"] == by and (content is None or asked["text"] == content))


def shown(seen: dict) -> str:
    content = seen["content"]
    return (f"{seen['operation']} {seen['detail'] or ''} {seen['texts'][0]!r}" + (f" for {content['kind']} {content['text']!r}" if content else "")
            + f"  at {next((frame for frame in seen['stack'] if not frame.startswith('jdk ')), '')}")


def answered(lines):
    """The lines that a program writes. When it waits for a visitor at a port, it gets one."""
    for line in lines:
        if line.startswith("visit "):
            with urllib.request.urlopen(f"http://127.0.0.1:{line.split()[1]}/visit", timeout=20) as page:
                page.read()
        yield line


def run_program(uses: list[Use], classes: Path, recording: Path, stage: Path, options: list[str], work: Path) -> list[tuple[str, list, list, list, bool, str]]:
    """For each use what it says must be seen and what must not, what was seen, whether it worked, and what the program wrote to its error stream."""
    places = work / "uses"
    places.mkdir(parents=True)
    log = work / "operations.jsonl.gz"
    # The checks of the class loader find what the agent adds to a class in the wrong way.
    command = ["java", "-Xverify:all", f"-javaagent:{recording}", "-Dohmyrasp.standalone=true", "-Dohmyrasp.control=none", "-Dohmyrasp.mode=monitor",
               f"-Dohmyrasp.log={work / 'events.jsonl'}", f"-Dohmyrasp.record={log}", *options, "-cp", classes, "Observed", places]
    for each in uses:
        command += [each.name, each.type, stage / each.library]
    said, never, current = defaultdict(list), defaultdict(list), None
    with open(work / "errors", "w+") as errors, subprocess.Popen(command, cwd=work, stdout=subprocess.PIPE, stderr=errors, text=True) as run:
        end = threading.Timer(SECONDS, run.kill)
        end.start()
        lines = [line.rstrip("\n") for line in answered(run.stdout)]
        end.cancel()
        errors.seek(0)
        wrong = errors.read()
    for line in lines:
        if line.startswith("use "):
            current = line[4:]
        elif current and re.fullmatch(r"seen( (-|=\S*)){5}", line):
            said[current].append(tuple(None if word == "-" else unquote_plus(word[1:]) for word in line.split()[1:]))
        elif current and re.fullmatch(r"never =\S+ =\S+", line):
            never[current].append(tuple(unquote_plus(word[1:]) for word in line.split()[1:]))
        elif current and line == "failed":
            said[current].append(None)
    if failures := own_failures(work / "events.jsonl"):
        raise SystemExit("the agent itself failed: " + "; ".join(failures))
    found = recorded(log)
    return [(each.name, [step for step in said[each.name] if step], never[each.name], found[each.name],
             each.name in said and None not in said[each.name], wrong) for each in uses]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path, help="not used: the recording agent is this one with a recorder in it")
    parser.add_argument("--recording", type=Path, required=True, help="the agent that writes down what it sees")
    parser.add_argument("--libraries", type=Path, required=True, help="directory with a directory for each library")
    parser.add_argument("--only", default="", help="a regular expression for the family and the name of a use")
    parser.add_argument("--show", action="store_true", help="print every operation that was seen")
    args = parser.parse_args()
    families, every = defaultdict(list), uses_on(java_major())
    for each in every:
        if re.search(args.only, f"{each.family} {each.name}"):
            families[each.family].append(each)
    failed = steps = 0
    with tempfile.TemporaryDirectory(prefix="observed-") as tmp, ThreadPoolExecutor(4) as pool:
        work = Path(tmp).resolve()
        recording, stage = args.recording.resolve(strict=True), args.libraries.resolve(strict=True)
        classes = {family: work / family for family in families}
        for compiled in [pool.submit(compile_uses, family, [each for each in every if each.family == family], stage, classes[family]) for family in families]:
            compiled.result()
        options = make_key(work / "keys")
        runs = [(family, pool.submit(run_program, program, classes[family], recording, stage, options, work / f"{family}-{i}"))
                for family, uses in families.items() for i, program in enumerate(programs(uses))]
        for family, running in runs:
            for name, said, never, found, worked, errors in running.result():
                missing = [step for step in said if not any(is_it(seen, *step) for seen in found)]
                steps += len(said)
                mistaken = [seen for seen in found if (seen["operation"], seen["texts"][0]) in never]
                good = worked and said and not missing and not mistaken
                failed += not good
                print(f"{'ok  ' if good else 'FAIL'} {family} {name}: {len(said) - len(missing)} of {len(said)} operations", flush=True)
                if not worked:
                    print(f"    it does not work:\n{errors[errors.find(name + ' failed'):][:1500]}")
                kinds = {step[0] for step in missing}
                for step in missing:
                    print(f"    not seen: {step[0]} {step[1] or ''} {step[2]!r}" + (f" for {step[3]} {step[4]!r}" if step[3] else ""))
                for seen in mistaken:
                    print(f"    mistaken: {shown(seen)}")
                for seen in found:
                    if args.show or seen["operation"] in kinds and seen["texts"][0].startswith((str(work), "http", "tcp")) or seen["operation"] in kinds - {"UseFile"}:
                        print(f"      seen: {shown(seen)[:4000]}")
    print(f"{sum(map(len, families.values()))} uses, {steps} operations")
    if failed:
        raise SystemExit(f"{failed} use(s) failed")


if __name__ == "__main__":
    main()
