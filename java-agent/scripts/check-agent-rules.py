#!/usr/bin/env python3
"""Fail when the Java agent layout rules in java-agent/AGENTS.md are broken.

Checked here, with comments and string literals masked out so examples in prose never count:

  - AgentLauncher uses only java.* imports, names no io.ohmyrasp class outside its package
    declaration, and has no lambda or method reference;
  - preloaded static initialisers do not construct JDK objects that freeze runtime settings;
  - OhMyRaspHooks methods do nothing while the agent is inactive, and otherwise only pass on;
  - acceptance scripts live in the directories the coverage tooling scans.

Run: python3 java-agent/scripts/check-agent-rules.py
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = Path("shared/src/main/java/io/ohmyrasp/agent/launch/AgentLauncher.java")
HOOKS = Path("agents/java21/src/main/java/io/ohmyrasp/agent/hook/OhMyRaspHooks.java")
# Methods of OhMyRaspHooks that no injected code calls.
NOT_HOOKS = frozenset({"installPolicy", "currentRequest", "blockingEnabled"})
# The sources of the classes the agent loads before the application starts.
PRELOADED_SOURCES = ("shared/src/main", "shared/src/jdk9", "agents/java21/src/main")


@dataclass(frozen=True)
class Violation:
    path: Path
    line: int
    message: str


def mask_java(text: str) -> str:
    """Java source with comments and string/character literals blanked, preserving line positions."""
    out = list(text)
    i = 0
    state = "code"
    quote = ""

    def blank(start: int, end: int) -> None:
        for j in range(start, end):
            if out[j] != "\n":
                out[j] = " "

    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                end = text.find("\n", i)
                end = len(text) if end < 0 else end
                blank(i, end)
                i = end
            elif ch == "/" and nxt == "*":
                end = text.find("*/", i + 2)
                end = len(text) if end < 0 else end + 2
                blank(i, end)
                i = end
            elif text.startswith('\"\"\"', i):
                end = text.find('\"\"\"', i + 3)
                end = len(text) if end < 0 else end + 3
                blank(i, end)
                i = end
            elif ch in "\"'":
                quote = ch
                state = "string"
                blank(i, i + 1)
                i += 1
            else:
                i += 1
        elif state == "string":
            if ch == "\\":
                blank(i, min(i + 2, len(text)))
                i += 2
            elif ch == quote:
                blank(i, i + 1)
                state = "code"
                i += 1
            else:
                blank(i, i + 1)
                i += 1
    return "".join(out)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def matching_brace(text: str, opening: int) -> int:
    depth = 0
    for i in range(opening, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def statement_end(text: str, start: int) -> int:
    """Index just past the semicolon ending an initializer, ignoring nested constructs."""
    paren = bracket = brace = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(0, paren - 1)
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket = max(0, bracket - 1)
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace = max(0, brace - 1)
        elif ch == ";" and not paren and not bracket and not brace:
            return i + 1
    return len(text)


def check_launcher(root: Path) -> list[Violation]:
    path = root / LAUNCHER
    text = path.read_text(encoding="utf-8")
    masked = mask_java(text)
    found: list[Violation] = []
    for match in re.finditer(r"\bimport\s+(?:static\s+)?([\w.]+)\s*;", masked):
        if not match.group(1).startswith("java."):
            found.append(Violation(LAUNCHER, line_of(masked, match.start()),
                                   f"AgentLauncher imports {match.group(1)}; it may import only java.*"))
    without_package = re.sub(r"(?m)^\s*package\s+io\.ohmyrasp\.agent\.launch\s*;", lambda m: " " * len(m.group(0)), masked, count=1)
    for pattern, message in (
        (r"io\.ohmyrasp\.", "AgentLauncher names io.ohmyrasp; it must load no class of ours before it has claimed the start"),
        (r"->", "AgentLauncher uses a lambda; keep it plain Java 8 without lambdas"),
        (r"::", "AgentLauncher uses a method reference; keep it plain Java 8"),
    ):
        for match in re.finditer(pattern, without_package):
            found.append(Violation(LAUNCHER, line_of(masked, match.start()), message))
    return found


FORBIDDEN_STATIC_APIS = (
    (re.compile(r"\b(?:[\w$]+\.)*InetAddress\s*\.\s*get[\w$]*\s*\("), "InetAddress.get*"),
    (re.compile(r"\b(?:[\w$]+\.)*TimeZone\s*\.\s*getDefault\s*\("), "TimeZone.getDefault"),
    (re.compile(r"\b(?:[\w$]+\.)*Locale\s*\.\s*getDefault\s*\("), "Locale.getDefault"),
    (re.compile(r"\b(?:[\w$]+\.)*Logger\s*\.\s*getLogger\s*\("), "Logger.getLogger"),
    (re.compile(r"\b(?:[\w$]+\.)*Security\s*\.\s*getProvider\s*\("), "Security.getProvider"),
    (re.compile(r"\bnew\s+(?:java\.security\.)?SecureRandom\s*\("), "new SecureRandom"),
)

FIELD_START = re.compile(
    r"\b((?:(?:public|protected|private|final|volatile|transient|static)\s+)+)"
    r"[A-Za-z_$][\w$.]*(?:\s*<[^;=(){}]*>)?(?:\s*\[\s*\]\s*)*\s+[A-Za-z_$][\w$]*\s*="
)


def static_regions(masked: str) -> list[tuple[int, int]]:
    """(start, end) character ranges of static blocks and static field initializers."""
    regions: list[tuple[int, int]] = []
    for match in re.finditer(r"\bstatic\s*\{", masked):
        opening = masked.find("{", match.start())
        regions.append((opening + 1, matching_brace(masked, opening)))
    for match in FIELD_START.finditer(masked):
        if "static" not in match.group(1).split():
            continue
        equals = masked.find("=", match.start(), match.end())
        regions.append((equals + 1, statement_end(masked, equals + 1)))
    return regions


def preloaded_files(root: Path) -> list[Path]:
    return sorted(path for start in PRELOADED_SOURCES for path in (root / start).rglob("*.java"))


def check_static_initializers(root: Path) -> list[Violation]:
    found: list[Violation] = []
    for path in preloaded_files(root):
        masked = mask_java(path.read_text(encoding="utf-8"))
        for start, end in static_regions(masked):
            region = masked[start:end]
            for pattern, api in FORBIDDEN_STATIC_APIS:
                for match in pattern.finditer(region):
                    rel = path.relative_to(root)
                    found.append(Violation(rel, line_of(masked, start + match.start()),
                                           f"static initializer calls {api}, which freezes JDK settings; "
                                           "keep such values as plain constants"))
    return found


METHOD_START = re.compile(
    r"\bpublic\s+static\s+[^;{}]*?\b([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?:throws\s+[^{;]+)?\{"
)
# What the body of a hook may be: one statement that asks first whether the agent is active, and then calls or answers.
# ignoresAnswers() is that question for the hooks of answers, so it has to ask inactive() first itself.
ASKS = r"!(?:inactive|ignoresAnswers)\(\)"
HOOK_BODIES = tuple(re.compile(body) for body in (
    rf"if \({ASKS}[^;{{}}]*\) [\w$.]+\([^;{{}}]*\);",
    rf"return {ASKS} && [^;{{}}]*;",
    r"return inactive\(\) \? \w+ : [^;{}]*;",
))
# The end of something that another hook began. That hook gave out no token if the agent was inactive.
END_BODIES = tuple(re.compile(body) for body in (
    r"if \(\w+ != null[^;{}]*\) [\w$.]+\([^;{}]*\);",
    r"return \w+ == [\w$.]+;",
))
ANSWERS_HELPER = re.compile(r"\bboolean ignoresAnswers\(\) \{ return inactive\(\) \|\| ")


def check_hooks_facade(root: Path) -> list[Violation]:
    masked = mask_java((root / HOOKS).read_text(encoding="utf-8"))
    found: list[Violation] = []
    for match in METHOD_START.finditer(masked):
        name = match.group(1)
        opening = masked.find("{", match.start(), match.end())
        body = " ".join(masked[opening + 1:matching_brace(masked, opening)].split())
        if not body or name in NOT_HOOKS:
            continue
        allowed = HOOK_BODIES + (END_BODIES if name.startswith(("after", "exit", "is")) else ())
        if not any(shape.fullmatch(body) for shape in allowed):
            found.append(Violation(HOOKS, line_of(masked, match.start()),
                                   f"OhMyRaspHooks.{name} must be one statement that asks `inactive()` first and then only "
                                   "passes on (the end of something may ask for its token instead), so that injected calls "
                                   "do nothing while the agent is off and every decision is made elsewhere"))
    if "ignoresAnswers()" in masked and not ANSWERS_HELPER.search(" ".join(masked.split())):
        found.append(Violation(HOOKS, 1, "OhMyRaspHooks.ignoresAnswers must begin with `return inactive() ||`"))
    return found


def acceptance_layout_ok(relative: str) -> bool:
    parts = relative.split("/")
    if len(parts) == 2 and parts[0] in ("runtime", "benign", "lib"):
        return True
    if len(parts) == 3 and parts[0] == "vulhub":
        return True
    return len(parts) >= 2 and parts[0] == "corpus"


def check_acceptance_layout(root: Path) -> list[Violation]:
    start = root / "acceptance"
    found: list[Violation] = []
    if not start.is_dir():
        return found
    for path in sorted(start.rglob("*.sh")):
        relative = path.relative_to(start).as_posix()
        if not acceptance_layout_ok(relative):
            found.append(Violation(Path("acceptance") / relative, 1,
                                   "acceptance scripts must live in runtime/, vulhub/<component>/, benign/, lib/, or corpus/"))
    return found


def check_tree(root: Path = ROOT) -> list[Violation]:
    return (check_launcher(root) + check_static_initializers(root) + check_hooks_facade(root) +
            check_acceptance_layout(root))


def main(argv: list[str] | None = None) -> int:
    root = ROOT
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "--root":
        root = Path(argv[1]).resolve()
    found = check_tree(root)
    for violation in found:
        print(f"java-agent/{violation.path.as_posix()}:{violation.line}: {violation.message}", file=sys.stderr)
    if found:
        print(f"{len(found)} Java agent rule problem(s)", file=sys.stderr)
        return 1
    print("Java agent rules check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
