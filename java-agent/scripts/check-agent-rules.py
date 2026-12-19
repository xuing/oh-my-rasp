#!/usr/bin/env python3
"""Fail when the Java agent layout rules in java-agent/AGENTS.md are broken.

Checked here, with comments and string literals masked out so examples in prose never count:

  - AgentLauncher uses only java.* imports, names no io.ohmyrasp class outside its package
    declaration, and has no lambda or method reference;
  - preloaded static initialisers do not construct JDK objects that freeze runtime settings;
  - Java<N>RaspHooks methods are one-statement delegations to BackportHooks;
  - a test held in one backport line's own src/test starts with its reason;
  - DetectorEngine exposes only the HTTP request-chain methods;
  - BackportHooks and OhMyRaspHooks methods start inert and stay thin dispatch facades;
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
DETECTOR_ENGINE = Path("agents/java21/src/main/java/io/ohmyrasp/agent/detect/DetectorEngine.java")
BACKPORT_HOOKS = Path("shared/src/main/java/io/ohmyrasp/agent/backport/BackportHooks.java")
PRIMARY_HOOKS = Path("agents/java21/src/main/java/io/ohmyrasp/agent/hook/OhMyRaspHooks.java")
PRIMARY_HOOKS_NON_HOOK_EXEMPT = frozenset({
    "installPolicy",
    "currentRequest",
    "isDangerousDeserialization",
    "blockingEnabled",
})
BACKPORT_LINES = ("8", "11", "17")
AGENT_LINES = ("8", "11", "17", "21")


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
        (r"io\.ohmyrasp\.", "AgentLauncher names io.ohmyrasp before choosing a line"),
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
    starts = [root / "shared" / "src" / "main"]
    starts += [root / "agents" / f"java{line}" / "src" / "main" for line in AGENT_LINES]
    return sorted(path for start in starts if start.is_dir() for path in start.rglob("*.java"))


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


def check_hook_delegation(root: Path) -> list[Violation]:
    found: list[Violation] = []
    for line in BACKPORT_LINES:
        rel = Path(f"agents/java{line}/src/main/java/io/ohmyrasp/agent/java{line}/Java{line}RaspHooks.java")
        path = root / rel
        if not path.is_file():
            continue
        masked = mask_java(path.read_text(encoding="utf-8"))
        methods = list(METHOD_START.finditer(masked))
        if not methods:
            found.append(Violation(rel, 1, f"Java{line}RaspHooks has no public static delegation methods"))
            continue
        for match in methods:
            name = match.group(1)
            opening = masked.find("{", match.start(), match.end())
            closing = matching_brace(masked, opening)
            body = masked[opening + 1:closing].strip()
            expected = "rethrowIfBlock" if re.fullmatch(rf"rethrowIfJava{line}RaspBlock", name) else name
            delegation = re.compile(rf"^(?:return\s+)?BackportHooks\.{re.escape(expected)}\s*\([^;]*\)\s*;$", re.S)
            if not delegation.fullmatch(body):
                found.append(Violation(rel, line_of(masked, match.start()),
                                       f"public static method {name} must be one statement delegating to "
                                       f"BackportHooks.{expected}(...)"))
    return found


INACTIVE_GUARD = re.compile(
    r"^if\s*\(\s*(?:HookActivation\s*\.\s*)?inactive\s*\(\s*\)\s*\)\s*(?:\{\s*return\b[^;]*;\s*\}|return\b[^;]*;)"
)
PRIMARY_INACTIVE_GUARD = re.compile(
    r"^if\s*\(\s*(?:HookActivation\s*\.\s*)?inactive\s*\(\s*\)(?:\s*\|\|\s*respOff\s*\(\s*\))?\s*\)\s*(?:\{\s*return\b[^;]*;\s*\}|return\b[^;]*;)"
)
TOKEN_EXIT_GUARD = re.compile(
    r"^if\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*==\s*null\s*\)\s*(?:\{\s*return\b[^;]*;\s*\}|return\b[^;]*;)"
)
CONTROL_FLOW = re.compile(r"\b(?:if|for|while|try|switch)\b")


def top_level_statement_count(text: str) -> int:
    """Semicolon-terminated statements at nesting depth zero in already-masked Java source."""
    paren = bracket = brace = 0
    count = 0
    for ch in text:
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
            count += 1
    return count


def _check_hooks_facade(
    root: Path,
    rel: Path,
    class_name: str,
    exempt: frozenset[str],
    guard_pattern: re.Pattern[str],
) -> list[Violation]:
    masked = mask_java((root / rel).read_text(encoding="utf-8"))
    found: list[Violation] = []
    for match in METHOD_START.finditer(masked):
        name = match.group(1)
        opening = masked.find("{", match.start(), match.end())
        closing = matching_brace(masked, opening)
        body = masked[opening + 1:closing].strip()
        if not body or name in exempt:
            continue
        guard = guard_pattern.match(body)
        if not guard and name.startswith(("after", "exit")):
            guard = TOKEN_EXIT_GUARD.match(body)
        if not guard:
            found.append(Violation(rel, line_of(masked, match.start()),
                                   f"{class_name}.{name} must start with `if (inactive()) return ...;` "
                                   "(or a null-token guard on scope exits) so injected calls stay inert while hooks are off"))
            continue
        remainder = body[guard.end():].strip()
        statements = top_level_statement_count(remainder)
        if CONTROL_FLOW.search(remainder) or statements > 1 or (remainder and statements == 0):
            found.append(Violation(rel, line_of(masked, match.start()),
                                   f"{class_name}.{name} must stay a thin dispatch facade: at most one top-level "
                                   "statement after the inactive guard, with classification logic in a family helper"))
    return found


def check_backport_hooks_facade(root: Path) -> list[Violation]:
    """Every non-empty BackportHooks entry starts inert and remains a thin dispatch facade."""
    return _check_hooks_facade(root, BACKPORT_HOOKS, "BackportHooks", frozenset({"initialise"}), INACTIVE_GUARD)


def check_primary_hooks_facade(root: Path) -> list[Violation]:
    """Every non-empty OhMyRaspHooks entry starts inert and remains a thin dispatch facade."""
    return _check_hooks_facade(root, PRIMARY_HOOKS, "OhMyRaspHooks", PRIMARY_HOOKS_NON_HOOK_EXEMPT, PRIMARY_INACTIVE_GUARD)


def check_per_line_tests(root: Path) -> list[Violation]:
    found: list[Violation] = []
    for line in BACKPORT_LINES:
        start = root / "agents" / f"java{line}" / "src" / "test"
        if not start.is_dir():
            continue
        for path in sorted(start.rglob("*.java")):
            first = path.read_text(encoding="utf-8").split("\n", 1)[0].strip()
            comment = first.startswith("//") or first.startswith("/*")
            explains = bool(re.search(r"[A-Za-z]", first[2:].strip())) if comment else False
            if not explains:
                rel = path.relative_to(root)
                found.append(Violation(rel, 1, "a test kept in one line's src/test must start with a comment "
                                               f"explaining why it only runs on java{line}; shared tests belong in backport-tests/"))
    return found


PUBLIC_METHOD = re.compile(
    r"\bpublic\s+(?!class\b|interface\b|enum\b|record\b)[^;{}]*?"
    r"\b([A-Za-z_$][\w$]*)\s*\([^;{}]*\)\s*(?:throws\s+[^{;]+)?\{"
)


def brace_depth_before(text: str, index: int) -> int:
    return text.count("{", 0, index) - text.count("}", 0, index)


def check_detector_engine(root: Path) -> list[Violation]:
    rel = DETECTOR_ENGINE
    text = (root / rel).read_text(encoding="utf-8")
    masked = mask_java(text)
    class_match = re.search(r"\bclass\s+DetectorEngine\b[^{]*\{", masked)
    if not class_match:
        return [Violation(rel, 1, "DetectorEngine class not found")]
    class_open = masked.find("{", class_match.start())
    class_close = matching_brace(masked, class_open)
    allowed = {"detectRequest", "detectRequestEntryChain", "requestChainFindings", "alertOnly", "detectScannerUserAgent"}
    found: list[Violation] = []
    for match in PUBLIC_METHOD.finditer(masked, class_open + 1, class_close):
        if brace_depth_before(masked, match.start()) != 1:
            continue
        name = match.group(1)
        if name not in allowed:
            found.append(Violation(rel, line_of(masked, match.start()),
                                   f"DetectorEngine public method {name} is outside the HTTP request chain; "
                                   "put non-request detector families in <Family>Detector"))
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
    return (check_launcher(root) + check_static_initializers(root) + check_hook_delegation(root) +
            check_backport_hooks_facade(root) + check_primary_hooks_facade(root) + check_per_line_tests(root) +
            check_detector_engine(root) + check_acceptance_layout(root))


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
