#!/usr/bin/env python3
"""Fail when the Java agent layout rules in java-agent/AGENTS.md are broken.

Checked here, with comments and string literals masked out so examples in prose never count:

  - AgentLauncher uses only java.* imports, names no io.ohmyrasp class outside its package
    declaration, and has no lambda or method reference;
  - preloaded static initialisers do not construct JDK objects that freeze runtime settings;
  - OhMyRaspHooks methods do nothing while the agent is inactive, and otherwise only pass on;
  - every method of OhMyRaspHooks that a table or a module in asm/ calls exists with those types;
  - only a few classes have code of the program run or ask one of its class loaders;
  - nothing stays wrong for good when a thread uses up its stack: marks, locks, maps and handlers;
  - core uses only Java, names products only in the classes made for it, and stays small;
  - acceptance scripts live in the directories the coverage tooling scans.

Run: python3 java-agent/scripts/check-agent-rules.py
"""
from __future__ import annotations

import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = Path("shared/src/main/java/io/ohmyrasp/agent/launch/AgentLauncher.java")
HOOKS = Path("agents/java21/src/main/java/io/ohmyrasp/agent/hook/OhMyRaspHooks.java")
TABLES = Path("agents/java21/src/main/java/io/ohmyrasp/agent/asm")
CORE = Path("core/src/main/java/io/ohmyrasp/agent/core")
# The classes of core that hold knowledge about programs, databases, attackers and the platform. The judgement itself is
# the same for every product. Start knows variables such as GIT_SSH, and Address the names that clouds give to metadata.
CORE_KNOWS_PRODUCTS = frozenset({
    "CommandLine", "Places", "Database", "KnownAttack", "Query", "Platform", "WebPath", "Start", "Address"})
# So much one person can still read in a day. Most of it says how things are written: requests, paths, addresses, languages and pages.
# The lines with the package and the imports do not count. They say nothing about how much there is to understand.
CORE_MAX_LINES = 5700
# Methods of OhMyRaspHooks that no injected code calls.
NOT_HOOKS = frozenset({"currentRequest", "blockingEnabled"})
# The sources of the classes the agent loads before the application starts.
PRELOADED_SOURCES = ("shared/src/main", "shared/src/jdk9", "agents/java21/src/main")


@dataclass(frozen=True)
class Violation:
    path: Path
    line: int
    message: str


def mask_java(text: str, literals: bool = True) -> str:
    """Java source with comments and, unless told otherwise, string/character literals blanked. Positions stay the same."""
    out = list(text)
    i = 0
    state = "code"
    quote = ""

    def blank(start: int, end: int, literal: bool = False) -> None:
        if literal and not literals:
            return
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
                blank(i, end, True)
                i = end
            elif ch in "\"'":
                quote = ch
                state = "string"
                blank(i, i + 1, True)
                i += 1
            else:
                i += 1
        elif state == "string":
            if ch == "\\":
                blank(i, min(i + 2, len(text)), True)
                i += 2
            elif ch == quote:
                blank(i, i + 1, True)
                state = "code"
                i += 1
            else:
                blank(i, i + 1, True)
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


STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
IMPORT = re.compile(r"(?m)^import (?:static )?([\w.]+)(?:\.\*)?;")
PRIMITIVES = {"boolean": "Z", "byte": "B", "char": "C", "short": "S", "int": "I", "long": "J", "float": "F", "double": "D", "void": "V"}
FACADE_METHOD = re.compile(r"\bpublic\s+static\s+([\w.<>?, \[\]]+?)\s+(\w+)\s*\(([^)]*)\)")
# How a table or a module names a hook, and which argument of that call it is.
HOOK_ARGUMENT = {"before": 1, "after": 1, "given": 0, "invokeHook": 0}
HOOK_CALL = re.compile(r"(?<![\w.])(before|after|given|invokeHook)\(")
DIRECT_CALL = re.compile(r'invokeStatic\(HOOKS, new Method\("(\w+)", "([^"]+)"\)\)')
HOOK = re.compile(r"\w+\([\w/$;\[]*\)\[*(?:[ZBCSIJFDV]|L[\w/$]+;)")


def descriptor(java_type: str, imports: dict[str, str]) -> str:
    name = re.sub(r"<.*>", "", java_type).replace(" ", "")
    arrays = name.count("[]")
    name = name.replace("[]", "")
    if name not in PRIMITIVES and "." not in name:
        name = imports.get(name, "java.lang." + name)
    return "[" * arrays + PRIMITIVES.get(name, "L" + name.replace(".", "/") + ";")


def facade_methods(root: Path) -> set[str]:
    """The public methods of the facade, written as the tables write them."""
    text = mask_java((root / HOOKS).read_text(encoding="utf-8"))
    imports = {name.rsplit(".", 1)[-1]: name for name in IMPORT.findall(text)}
    found = set()
    for returned, name, parameters in FACADE_METHOD.findall(text):
        types = [each.rsplit(None, 1)[0] for each in re.sub(r"<[^>]*>", "", parameters).split(",") if each.strip()]
        found.add(f"{name}({''.join(descriptor(each, imports) for each in types)}){descriptor(returned, imports)}")
    return found


def call_arguments(text: str, masked: str, opening: int) -> list[str]:
    """The arguments of the call whose parenthesis is at ``opening``. ``masked`` has no text in its strings."""
    found, depth, start = [], 0, opening + 1
    for i in range(opening, len(masked)):
        if masked[i] in "([{":
            depth += 1
        elif masked[i] in ")]}":
            depth -= 1
        if depth == 0 or depth == 1 and masked[i] == ",":
            found.append(text[start:i].strip())
            start = i + 1
        if depth == 0:
            break
    return found


def texts_of(expression: str, constants: dict[str, str], depth: int = 0) -> list[str]:
    """What a text put together from literals and constants can be. Both sides of a choice count."""
    if "?" in STRING.sub("", expression):
        # A question mark or a colon inside a literal would split here; descriptors have neither.
        _, _, choice = expression.partition("?")
        return [text for side in choice.split(" : ") for text in texts_of(side.strip(), constants, depth)]
    whole = ""
    for part in re.split(r"\s*\+\s*", expression):
        literal = STRING.fullmatch(part)
        if literal:
            whole += literal.group(1)
        elif part in constants and depth < 5:
            whole += "".join(texts_of(constants[part], constants, depth + 1)[:1])
        else:
            return []
    return [whole]


def check_table_hooks(root: Path) -> list[Violation]:
    known = facade_methods(root)
    found: list[Violation] = []
    for path in sorted((root / TABLES).glob("*.java")):
        rel = path.relative_to(root)
        # HookTable and EntryAdvice pass on what the tables wrote.
        if path.name in ("HookTable.java", "EntryAdvice.java"):
            continue
        text = path.read_text(encoding="utf-8")
        masked = mask_java(text)
        constants = {name: value.strip() for name, value in re.findall(r"\bString (\w+) =\s*([^\n]+?);\s*\n", text)}
        named: list[tuple[int, str]] = [(m.start(), m.group(1) + m.group(2)) for m in DIRECT_CALL.finditer(text)]
        for call in HOOK_CALL.finditer(masked):
            arguments = call_arguments(text, masked, call.end() - 1)
            index = HOOK_ARGUMENT[call.group(1)]
            hooks = texts_of(arguments[index], constants) if index < len(arguments) else []
            if not hooks:
                found.append(Violation(rel, line_of(text, call.start()),
                                       "names its hook in a way that this check cannot read; write it as a text or a constant of the class"))
            named += [(call.start(), hook) for hook in hooks]
        for at, hook in named:
            if not HOOK.fullmatch(hook) or hook not in known:
                found.append(Violation(rel, line_of(text, at), f"calls OhMyRaspHooks.{hook}, which does not exist"))
    return found


# How the agent has code of the program run, or asks one of its class loaders.
QUESTION = re.compile(r"\.\s*(?:invoke|newInstance|loadClass|getResource|getResources|getResourceAsStream)\s*\(|\bClass\s*\.\s*forName\s*\(")
MAY_ASK = frozenset({"Ask", "Code", "HookEmission", "Login", "ReactorWork"})
WATCHING = ("agents/java21/src/main/java/io/ohmyrasp/agent/hook", "agents/java21/src/main/java/io/ohmyrasp/agent/observe")


def check_questions(root: Path) -> list[Violation]:
    """A thread that loads a class holds locks, and the answer may need a class that another thread is loading and that waits
    for them. Operations.judge leaves a class loader at work alone for that reason. A new place that asks has to be seen."""
    found: list[Violation] = []
    for path in sorted(path for start in WATCHING for path in (root / start).rglob("*.java")):
        if path.stem in MAY_ASK:
            continue
        masked = mask_java(path.read_text(encoding="utf-8"))
        for match in QUESTION.finditer(masked):
            found.append(Violation(path.relative_to(root), line_of(masked, match.start()),
                                   f"asks the program or a class loader; use {', '.join(sorted(MAY_ASK))}, or add the class to that list when no "
                                   "thread can get there that is loading a class"))
    return found


# What stays wrong for good when a thread uses up its stack in the middle of it.
JDK_LOCK = re.compile(r"\bjava\.util\.concurrent\.locks\.|\b\w*Blocking(?:Queue|Deque)\b|\bReferenceQueue\b|\b(?:Semaphore|CountDownLatch)\b")
UNSAFE_MAP = re.compile(r"\bConcurrent(?:Hash|SkipList)?Map\b")
HOLDS_A_PLACE = re.compile(r"\.\s*(?:computeIfAbsent|computeIfPresent|compute|merge)\s*\(")
MARK = re.compile(r"\bThreadLocal\s*<\s*(?:Boolean|Integer)\s*>")
SWALLOWS = re.compile(r"\bcatch\s*\((?:final\s+)?[\w.| ]*\b(?:Throwable|Error|StackOverflowError|VirtualMachineError)\b[\w.| ]*\)\s*\{")
PASSES_ON = re.compile(r"\bpassOn\w*\(|\bquiet\(|\bfailed\(|\bthrow\b")
# Here the program has been refused already, or the thread is ours.
MAY_SWALLOW = frozenset({"HookEmission", "Warmup"})


def check_used_up(root: Path) -> list[Violation]:
    """A client decides how much of the stack is left, and every call may be the one that fails, one that cleans up as well."""
    found: list[Violation] = []
    for path in preloaded_files(root):
        rel, masked = path.relative_to(root), mask_java(path.read_text(encoding="utf-8"))
        problems: list[tuple[int, str]] = []
        lock = JDK_LOCK.search(masked)
        if lock and "NotOurs.needRoom()" not in masked:
            problems.append((lock.start(), "has a lock in it that a call gives back; call NotOurs.needRoom() before it is taken, or use `synchronized`"))
        if UNSAFE_MAP.search(masked):
            problems += [(match.start(), "keeps a place in the map while it works, and nobody frees it after a failure; work the value out and use putIfAbsent")
                         for match in HOLDS_A_PLACE.finditer(masked)]
        problems += [(match.start(), "is a mark that a call takes back; use ThreadMark, where that is a field") for match in MARK.finditer(masked)]
        if any(rel.is_relative_to(start) for start in WATCHING) and path.stem not in MAY_SWALLOW:
            for match in SWALLOWS.finditer(masked):
                opening = match.end() - 1
                if not PASSES_ON.search(masked, opening, matching_brace(masked, opening)):
                    problems.append((match.start(), "lets the program go on without a check when its stack is used up; begin with NotOurs.passOn(...) or HookEmission.quiet(...)"))
        found += [Violation(rel, line_of(masked, at), message) for at, message in problems]
    return found


# Calls that make a pattern out of a text each time. Java divides a text at a single sign without one.
MAKES_A_PATTERN = re.compile(r"\.\s*(matches|replaceAll|replaceFirst|split)\s*\(|\bPattern\s*\.\s*(compile|matches)\s*\(")
ONE_SIGN = re.compile(r'"(?:[^.$|()\[{^?*+\\]|\\[ntr0]|\\\\[^\w\s])"')
JUDGING = WATCHING + (str(CORE), "shared/src/main/java/io/ohmyrasp/agent/http")


def check_patterns(root: Path) -> list[Violation]:
    """Where the stack ends, Java says that a pattern is wrong when it has no room to read it, and nobody can tell that from a mistake."""
    found: list[Violation] = []
    for path in sorted(path for start in JUDGING for path in (root / start).rglob("*.java")):
        text = path.read_text(encoding="utf-8")
        masked = mask_java(text)
        regions = static_regions(masked)
        for match in MAKES_A_PATTERN.finditer(masked):
            call, arguments = match.group(1), [each for each in call_arguments(text, masked, match.end() - 1) if each]
            # A Matcher has methods of these names that take less.
            ordinary = call in ("replaceAll", "replaceFirst") and len(arguments) < 2 or call == "matches" and not arguments
            divides = call == "split" and (not arguments or not arguments[0].startswith('"') or bool(ONE_SIGN.fullmatch(arguments[0])))
            if not ordinary and not divides and not any(start <= match.start() < end for start, end in regions):
                found.append(Violation(path.relative_to(root), line_of(masked, match.start()), "makes a pattern while the program waits; keep it in a constant"))
    return found


# Methods newer than Java 8 for which agents/all/src/standins has nothing. Collectors.toList() and Files.readAllBytes() are old.
NOT_IN_JAVA_8 = re.compile(r"(?<!Collectors)(?<!\bFiles)\.(toList|mapMulti|takeWhile|dropWhile|formatted|stripIndent|translateEscapes|readAllBytes|readNBytes|transferTo|toArray\((?=\w+\[\]::new))\b")


def check_library(root: Path) -> list[Violation]:
    """The build refuses such a call too, but only after it has lowered everything."""
    found: list[Violation] = []
    for start in ("core/src/main", "agents/java21/src/main"):
        for path in sorted((root / start).rglob("*.java")):
            masked = mask_java(path.read_text(encoding="utf-8"))
            for match in NOT_IN_JAVA_8.finditer(masked):
                found.append(Violation(path.relative_to(root), line_of(masked, match.start()), f"Java 8 has no {match.group(1)}(), and agents/all/src/standins has nothing in its place"))
    return found


# The name of a class or a package, or of a program or product that people install.
PRODUCT = re.compile(
    r"\b(?:org|com|net|io|javax?|jakarta|sun|jdk)[./][a-z]\w*"
    r"|(?i:apache|tomcat|jetty|undertow|weblogic|websphere|jboss|spring|struts|hibernate|mybatis|jackson|fastjson|xstream|log4j"
    r"|velocity|freemarker|thymeleaf|groovy|ognl|mvel|jexl|nacos|dubbo|shiro|druid|solr|elastic|kafka|activemq|hadoop|spark|flink"
    r"|jenkins|confluence|ofbiz|geoserver|mysql|mariadb|postgres|oracle|sqlite|derby|mongo|redis|powershell|bash|python|perl|ruby"
    r"|php|node_|git_|curl|wget|gnuplot|google|amazon|aliyun|azure|ec2)")


def check_core(root: Path) -> list[Violation]:
    found: list[Violation] = []
    lines = 0
    for path in sorted((root / CORE).rglob("*.java")):
        rel = path.relative_to(root)
        text = mask_java(path.read_text(encoding="utf-8"), literals=False)
        masked = mask_java(text)
        lines += sum(1 for line in text.splitlines() if line.strip() and not line.startswith(("package ", "import ")))
        for match in IMPORT.finditer(masked):
            if not match.group(1).startswith(("java.", "io.ohmyrasp.agent.core.")):
                found.append(Violation(rel, line_of(masked, match.start()), f"core imports {match.group(1)}; it needs nothing but Java"))
        if path.stem in CORE_KNOWS_PRODUCTS:
            continue
        # What the two differ in is the text of literals.
        only_literals = "".join(a if a != b or a == "\n" else " " for a, b in zip(text, masked))
        for match in PRODUCT.finditer(only_literals):
            found.append(Violation(rel, line_of(text, match.start()), f'core names a product or a library in a text ("{match.group()}"); '
                                   f"only {', '.join(sorted(CORE_KNOWS_PRODUCTS))} may"))
    if lines > CORE_MAX_LINES:
        found.append(Violation(CORE, 1, f"core has {lines} lines of code, more than {CORE_MAX_LINES}; make it simpler"))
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


SUBMITS = re.compile(r"\.\s*submit\s*\(")


def check_futures(root: Path) -> list[Violation]:
    """What fails in a task that is handed to `submit` is in its Future and nowhere else. Who drops that never hears of it."""
    found: list[Violation] = []
    for path in sorted(path for path in root.rglob("*.java") if not {"build", "logs"} & set(path.relative_to(root).parts)):
        masked = mask_java(path.read_text(encoding="utf-8"))
        for match in SUBMITS.finditer(masked):
            depth, end = 0, match.end() - 1
            while end < len(masked):
                depth += {"(": 1, ")": -1}.get(masked[end], 0)
                end += 1
                if depth == 0:
                    break
            before = masked[max(masked.rfind(sign, 0, match.start()) for sign in ";{}") + 1:match.start()]
            if masked[end:].lstrip().startswith(";") and re.fullmatch(r"\s*[\w.]+\s*", before):
                found.append(Violation(path.relative_to(root), line_of(masked, match.start()), "drops the Future of submit(), and with it whatever fails in there; keep it and call get(), or use execute()"))
    return found


def checks() -> list[Callable[[Path], list[Violation]]]:
    """Every function here whose name begins with check_, so that nobody can write one and forget to call it."""
    return [each for name, each in sorted(globals().items()) if name.startswith("check_") and name != "check_tree"]


def check_tree(root: Path = ROOT) -> list[Violation]:
    return [violation for check in checks() for violation in check(root)]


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
