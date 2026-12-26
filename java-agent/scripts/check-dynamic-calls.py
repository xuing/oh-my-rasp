#!/usr/bin/env python3
"""Find invokedynamic call sites in the agent JAR; the JAR may hold none.

Why: the agent JAR sits on the bootstrap class path and its hook methods run inside
JDK classes (FileInputStream, URL, ProcessImpl, Base64$Decoder, ...). An invokedynamic
call site (a lambda or method reference, a record's toString/equals/hashCode, a
pattern-matching switch, string concatenation compiled with --release 9 or later) is
linked on its first execution. Linking loads and spins classes and can read files, which
can re-enter the hooked API or fail during early startup.

The source may use all of these. The build removes them (agents/all): the lowering turns
records and pattern switches into plain code and every lambda into a plain class, and the
sources compile with -XDstringConcat=inline. So a call site in the JAR means a class
reached it without being lowered, or the compiler flag is gone. This script is the check.

  check-dynamic-calls.py                 every call site: class, method, bootstrap method
  check-dynamic-calls.py --summary       counts per bootstrap kind, and the classes
  check-dynamic-calls.py --check         fail when the JAR holds a call site

The JAR is java-agent/agents/all/build/libs/ohmyrasp-agent-all.jar; build it first (see
java-agent/AGENTS.md). Standard library only; no JDK needed.
"""
from __future__ import annotations

import argparse
import struct
import sys
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
JAR = "ohmyrasp-agent-all.jar"
SHADED_PREFIX = "io/ohmyrasp/agent/shaded/"

LAMBDA, CONCAT, RECORD, SWITCH, OTHER = "lambda", "string-concat", "record", "switch", "other"
KINDS = (LAMBDA, CONCAT, RECORD, SWITCH, OTHER)
BOOTSTRAP_KIND = {
    "java/lang/invoke/LambdaMetafactory": LAMBDA,
    "java/lang/invoke/StringConcatFactory": CONCAT,
    "java/lang/runtime/ObjectMethods": RECORD,
    "java/lang/runtime/SwitchBootstraps": SWITCH,
}
KIND_WORDS = {
    LAMBDA: "a lambda or method reference",
    RECORD: "a record's generated toString/equals/hashCode",
    SWITCH: "a pattern-matching or enum-class switch (SwitchBootstraps)",
    OTHER: "an invokedynamic or dynamic constant with a bootstrap method of its own",
    CONCAT: "string concatenation (StringConcatFactory)",
}

# Fixed instruction lengths by opcode; tableswitch, lookupswitch and wide are handled apart.
_LENGTH = {op: 1 for op in range(0xCA)}
_LENGTH.update({0x10: 2, 0x11: 3, 0x12: 2, 0x13: 3, 0x14: 3, 0x84: 3, 0xA9: 2, 0xBC: 2, 0xC5: 4,
                0xB9: 5, 0xBA: 5, 0xC8: 5, 0xC9: 5})
_LENGTH.update({op: 2 for op in (*range(0x15, 0x1A), *range(0x36, 0x3B))})
_LENGTH.update({op: 3 for op in (*range(0x99, 0xA9), *range(0xB2, 0xB9), 0xBB, 0xBD, 0xC0, 0xC1, 0xC6, 0xC7)})
INVOKEDYNAMIC, LDC, LDC_W, LDC2_W, TABLESWITCH, LOOKUPSWITCH, WIDE = 0xBA, 0x12, 0x13, 0x14, 0xAA, 0xAB, 0xC4


@dataclass(frozen=True)
class Site:
    cls: str       # internal name, e.g. io/ohmyrasp/agent/Foo
    method: str    # name + descriptor of the method that holds the call site
    bootstrap: str  # owner.name of the bootstrap method, e.g. java/lang/invoke/LambdaMetafactory.metafactory

    @property
    def kind(self) -> str:
        return BOOTSTRAP_KIND.get(self.bootstrap.rpartition(".")[0], OTHER)


class ClassFormatError(Exception):
    pass


def parse_class(data: bytes) -> tuple[str, list[tuple[str, str]]]:
    """Return (internal class name, [(method name+descriptor, 'owner.name')]) for every dynamic call site."""
    pos = 0

    def take(fmt: str):
        nonlocal pos
        size = struct.calcsize(fmt)
        if pos + size > len(data):
            raise ClassFormatError("truncated class file")
        values = struct.unpack_from(fmt, data, pos)
        pos += size
        return values if len(values) > 1 else values[0]

    if take(">I") != 0xCAFEBABE:
        raise ClassFormatError("bad magic")
    take(">HH")
    count = take(">H")
    pool: list[tuple | None] = [None] * count
    index = 1
    while index < count:
        tag = take(">B")
        if tag == 1:
            length = take(">H")
            pool[index] = (1, data[pos:pos + length].decode("utf-8", "replace"))
            pos += length
        elif tag in (3, 4):
            pos += 4
        elif tag in (5, 6):
            pos += 8
            index += 1  # long and double take two slots
        elif tag in (7, 8, 16, 19, 20):
            pool[index] = (tag, take(">H"))
        elif tag in (9, 10, 11, 12, 17, 18):
            pool[index] = (tag, *take(">HH"))
        elif tag == 15:
            pool[index] = (15, *take(">BH"))
        else:
            raise ClassFormatError(f"unknown constant pool tag {tag}")
        index += 1

    def utf8(i: int) -> str:
        return pool[i][1]

    def class_name(i: int) -> str:
        return utf8(pool[i][1])

    take(">H")  # access flags
    this_class = class_name(take(">H"))
    take(">H")
    interfaces = take(">H")
    pos += 2 * interfaces

    def read_attributes() -> list[tuple[str, int, int]]:
        nonlocal pos
        found = []
        for _ in range(take(">H")):
            name = utf8(take(">H"))
            length = take(">I")
            found.append((name, pos, length))
            pos += length
        return found

    for _ in range(take(">H")):  # fields
        take(">HHH")
        read_attributes()
    raw: list[tuple[str, int]] = []  # (method, constant pool index of the call site), resolved after the class attributes
    for _ in range(take(">H")):  # methods
        take(">H")
        method = utf8(take(">H")) + utf8(take(">H"))
        for name, start, length in read_attributes():
            if name == "Code":
                code_length = struct.unpack_from(">I", data, start + 4)[0]
                raw.extend((method, ref) for ref in _dynamic_refs(data, start + 8, code_length, pool))

    bootstraps: list[str] = []
    for name, start, length in read_attributes():
        if name == "BootstrapMethods":
            at = start + 2
            for _ in range(struct.unpack_from(">H", data, start)[0]):
                handle, nargs = struct.unpack_from(">HH", data, at)
                at += 4 + 2 * nargs
                _, _, ref = pool[handle]
                _, owner, nat = pool[ref]
                bootstraps.append(f"{class_name(owner)}.{utf8(pool[nat][1])}")
    return this_class, [(method, bootstraps[pool[ref][1]]) for method, ref in raw]


def _dynamic_refs(data: bytes, start: int, length: int, pool) -> list[int]:
    """Constant pool indexes of every invokedynamic and ldc of a CONSTANT_Dynamic in a code array."""
    refs, at, end = [], start, start + length
    while at < end:
        op = data[at]
        if op == INVOKEDYNAMIC:
            refs.append(struct.unpack_from(">H", data, at + 1)[0])
        elif op in (LDC, LDC_W, LDC2_W):
            ref = data[at + 1] if op == LDC else struct.unpack_from(">H", data, at + 1)[0]
            if pool[ref] is not None and pool[ref][0] == 17:
                refs.append(ref)
        if op == TABLESWITCH:
            base = start + ((at - start + 4) & ~3)  # padding aligns to the code array, not the file
            low, high = struct.unpack_from(">ii", data, base + 4)
            at = base + 12 + 4 * (high - low + 1)
        elif op == LOOKUPSWITCH:
            base = start + ((at - start + 4) & ~3)  # padding aligns to the code array, not the file
            at = base + 8 + 8 * struct.unpack_from(">i", data, base + 4)[0]
        elif op == WIDE:
            at += 6 if data[at + 1] == 0x84 else 4
        else:
            at += _LENGTH[op]
    return refs


def scan_jar(jar: Path) -> list[Site]:
    sites = []
    with zipfile.ZipFile(jar) as archive:
        for entry in sorted(archive.namelist()):
            # Shaded classes are scanned too: ASM runs in the transformers, inside class definition.
            if not entry.endswith(".class"):
                continue
            try:
                name, found = parse_class(archive.read(entry))
            except (ClassFormatError, IndexError, struct.error, TypeError) as error:
                raise SystemExit(f"{jar}: cannot parse {entry}: {error}") from error
            prefix = entry[:entry.rindex("/") + 1] if entry.startswith("META-INF/") else ""
            sites.extend(Site(prefix + name, method, bootstrap) for method, bootstrap in found)
    return sites


def summarize(sites: list[Site]) -> dict[str, dict[str, int]]:
    """{class: {kind: count}} with zero kinds left out and keys sorted."""
    table: dict[str, Counter] = defaultdict(Counter)
    for site in sites:
        table[site.cls][site.kind] += 1
    return {cls: {k: table[cls][k] for k in KINDS if table[cls][k]} for cls in sorted(table)}


def describe(sites: list[Site]) -> list[str]:
    """One message per call site."""
    return [f"{site.cls}.{site.method} holds {KIND_WORDS[site.kind]}: {site.bootstrap}" for site in sites]


FIX = """\
A call site like this is linked the first time it runs. Linking loads and generates classes and can
read files, which can re-enter a hooked JDK API or fail during early startup, and this agent's
hook methods run inside those APIs. The build removes every one of them from the agent's classes:
  - A lambda, a method reference, a record's methods or a pattern-matching switch left in a class of
    agents/java21 means the class did not go through the lowering (agents/all/build.gradle.kts).
  - In :shared, which is Java 8 source and is not lowered, write a named or anonymous class instead
    of a lambda.
  - String concatenation through StringConcatFactory: compile with -XDstringConcat=inline, as
    agents/java21 and shared's jdk9 source set do."""


def jar_path(java_agent: Path, build_root: Path | None) -> Path:
    if build_root is not None:
        return build_root / "agents" / "all" / "libs" / JAR
    return java_agent / "agents" / "all" / "build" / "libs" / JAR


def print_summary(sites: list[Site]) -> None:
    table = summarize(sites)
    count: Counter = Counter()
    for kinds in table.values():
        count.update(kinds)
    print(f"{sum(count.values())} sites in {len(table)} classes; " + ", ".join(f"{k}={count[k]}" for k in KINDS))
    for cls, kinds in table.items():
        print(f"    {sum(kinds.values()):4d}  {cls}  " + " ".join(f"{k}={n}" for k, n in kinds.items()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("java_agent", nargs="?", type=Path, default=HERE.parent,
                        help="the java-agent directory (default: this script's parent's parent)")
    parser.add_argument("--build-root", type=Path,
                        help="Gradle build root when build directories are redirected (as for probes/run.py)")
    parser.add_argument("--jar", type=Path, help="read this JAR instead of the built one")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="fail when the JAR holds a call site")
    mode.add_argument("--summary", action="store_true", help="counts per kind, and the classes")
    args = parser.parse_args(argv)

    jar = args.jar or jar_path(args.java_agent.resolve(), args.build_root)
    if not jar.is_file():
        print(f"missing JAR, build it first (`gradle :agents:all:agentAllJar`):\n  {jar}", file=sys.stderr)
        return 2
    sites = scan_jar(jar)

    if args.summary:
        print_summary(sites)
        return 0
    if not args.check:
        for site in sites:
            print(f"{site.cls}\t{site.method}\t{site.bootstrap}")
        return 0

    failures = describe(sites)
    count = Counter(site.kind for site in sites)
    print(f"{jar.name}: {'FAIL' if failures else 'ok'}; sites " + ", ".join(f"{k}={count[k]}" for k in KINDS))
    if failures:
        print("\ninvokedynamic check failed:\n", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        print("\n" + FIX, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
