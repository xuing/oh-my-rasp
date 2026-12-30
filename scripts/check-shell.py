#!/usr/bin/env python3
"""Fail where a shell script lets a reader that leaves early decide what a pipe says.

    docker logs "$name" | grep -q ready        # wrong now and then under `set -o pipefail`

`grep -q` leaves at the first match, the writer is killed when it goes on, and pipefail makes that the result: "found"
turns into "not found", or the script ends with 141 and no word. It depends on how busy the machine is. A scenario once
took a leak for none that way. So no pipe may end in grep -q, grep -m, head, or a sed or awk that quits. Instead:

    ohmyrasp_running "$name"                   # does this container run? (java-agent/acceptance/lib/containers.sh)
    grep -q ready file                         # the reader alone
    grep -q ready <(docker logs "$name")       # the writer's end does not count
    [[ "$(curl -s "$url")" == ok ]]            # all of a short answer
    sed -n '/id=/{s/.*id=//p;q}' file          # the first line that matches

It also fails where a script starts a listener on this machine and does not wait for it with `ohmyrasp_listening "$port"`: an attack that
comes before is refused, and the scenario fails or, worse, takes the refusal for a block.

A script counts when it sets pipefail, and so does a library, because whoever sources it may. The steps of the workflows
that set it count as well.

Run: python3 scripts/check-shell.py [FILE...]
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
READER = re.compile(r"\s*(?:command\s+)?(?P<name>[ef]?grep|head|sed|awk)\b(?P<rest>.*)", re.S)
SHELL_IN_SHELL = re.compile(r"\b(?:ba|da)?sh\s+(?:-\w+\s+)*-\w*c\s*$")


def shell_of(statement: str) -> str:
    """The statement with everything blanked that this shell does not run: comments, quoted text and what another shell gets."""
    out = list(statement)
    # Each level is a quote, a command substitution, or the text of another shell.
    levels: list[str] = []
    i = 0
    while i < len(statement):
        c = statement[i]
        top = levels[-1] if levels else ""
        hidden = top in ("'", '"', "other")
        if top == "'":
            if c == "'":
                levels.pop()
        elif c == "\\":
            out[i] = " "
            i += 1
        elif statement.startswith("$(", i) and "other" not in levels:
            levels.append("(")
            i += 1
        elif c == '"':
            if top in ('"', "other"):
                levels.pop()
            else:
                levels.append("other" if SHELL_IN_SHELL.search(statement[:i]) else '"')
            hidden = True
        elif c == "'" and top not in ('"', "other"):
            levels.append("'")
        elif c == "(" and not hidden:
            levels.append("(")
        elif c == ")" and top == "(":
            levels.pop()
        elif c == "#" and not hidden and (i == 0 or statement[i - 1].isspace()):
            out[i:] = " " * (len(statement) - i)
            break
        if hidden and i < len(out):
            out[i] = " "
        i += 1
    return "".join(out)


def leaves_early(name: str, rest: str) -> bool:
    if name == "head":
        return True
    if name.endswith("grep"):
        for word in rest.split():
            if not word.startswith("-") or word == "--":
                return False
            if word in ("--quiet", "--silent") or word.startswith("--max-count") or not word.startswith("--") and re.search("[qm]", word):
                return True
        return False
    if name == "sed":
        return bool(re.match(r"\s+(?:-\w+\s+)*(['\"])(?:(?!\1).)*[;{}\d/$\s]q\s*[;}]?\s*\1", rest)) or bool(re.match(r"\s+(?:-\w+\s+)*\d*q\b", rest))
    return bool(re.search(r"\bexit\b", re.sub(r"\bEND\s*\{[^}]*\}", "", rest)))


def statements(text: str):
    """(first line number, text) of each statement, with continued lines and pipes in one."""
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        first, statement = i, lines[i]
        while i + 1 < len(lines) and (statement.endswith("\\") or re.search(r"(?<!\|)\|\s*$", statement)):
            i += 1
            statement = statement.removesuffix("\\") + " " + lines[i]
        yield first + 1, statement
        i += 1


def problems(text: str) -> list[tuple[int, str]]:
    found = []
    for number, statement in statements(text):
        run = shell_of(statement)
        for pipe in re.finditer(r"(?<!\|)\|&?(?!\|)", run):
            reader = READER.match(statement, pipe.end())
            if reader and leaves_early(reader["name"], reader["rest"]):
                found.append((number, " ".join(statement[pipe.start():pipe.start() + 40].split())))
    return found


def races(text: str) -> bool:
    """Whether a script starts a listener of its own on this machine and goes on before it listens."""
    return ".listen(" in text and bool(re.search(r"^\s*python3 -u ", text, re.M)) and "ohmyrasp_listening " not in text


def parts(path: Path):
    """(line before the first, text) of each script in the file that may run with pipefail."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".sh":
        if "pipefail" in text or not re.search(r"^\s*set -", text, re.M):
            yield 0, text
        return
    for step in re.finditer(r"^( *)(?:- )?run: [|>]-?\n((?:\1  .*\n|\s*\n)+)", text, re.M):
        if "pipefail" in step[2]:
            yield text.count("\n", 0, step.start(2)), step[2]


def main(arguments: list[str]) -> int:
    listed = arguments or subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "*.sh", ".github/workflows/*.yml"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.splitlines()
    failures = 0
    for name in listed:
        path = ROOT / name
        if not path.is_file():
            continue
        if path.suffix == ".sh" and races(path.read_text(encoding="utf-8", errors="replace")):
            print(f"{name}: starts a listener and does not wait for it. Call `ohmyrasp_listening \"$port\"` after it (java-agent/acceptance/lib/containers.sh)", file=sys.stderr)
            failures += 1
        for before, text in parts(path):
            for number, what in problems(text):
                print(f"{name}:{before + number}: `{what}` ends the writer early, and pipefail makes that the answer. Use ohmyrasp_running for a container, "
                      f"or let the reader read alone: `grep -q … <(command)`; scripts/check-shell.py shows each way", file=sys.stderr)
                failures += 1
    if failures:
        return 1
    print(f"shell check passed: {len(listed)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
