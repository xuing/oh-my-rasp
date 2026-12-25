#!/usr/bin/env python3
"""Write java-agent/docs/RULE-CASES.md from the rule cases in java-agent/rules/cases/.

  python3 java-agent/scripts/gen-rule-cases.py           rewrite the summary
  python3 java-agent/scripts/gen-rule-cases.py --check   exit non-zero when the summary is stale

It reads the case files, uncovered.toml and the catalogue's not_wired ids only, so it needs no agent build and no Docker. The
rule-cases probe (java-agent/probes/rule-cases) is what checks that the agent still does what the
files declare.
"""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path

JAVA_AGENT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(JAVA_AGENT / "probes" / "common"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_cases  # noqa: E402
import rule_catalogue  # noqa: E402

OUTPUT = JAVA_AGENT / "docs" / "RULE-CASES.md"
EFFECT_ORDER = ("block", "log", "none", "unreachable")


def render(cases: list[rule_cases.Case], uncovered: dict[str, str]) -> str:
    out = [
        "# Rule cases",
        "",
        "> **Generated** by `java-agent/scripts/gen-rule-cases.py` from `java-agent/rules/cases/*.toml`; do not edit.",
        "> `--check` fails `scripts/check-docs.py` when this file is stale.",
        "",
        "Each case is one input, the path that carries it into the agent, and what the agent does with it today.",
        "The `rule-cases` probe runs every case on every Java version the agent is tested on and fails when the",
        "agent does something else. How to run and add cases:",
        "[probes/common/rule_cases.py](../probes/common/rule_cases.py).",
        "",
        "Effects: **block** the agent stopped the operation and its event says block; **log** an event",
        "names the rule and the operation ran; **none** no event and the operation ran; **unreachable**",
        "this path cannot reach a rule for this input.",
        "",
    ]
    out += ["## Case files", "",
            "One file per rule id. Effects count the file's attack cases; rules are the ids those cases name.", "",
            "| Case file | Attack | Benign | Effects | Rules |",
            "|---|---:|---:|---|---|"]
    by_file: dict[str, list] = defaultdict(list)
    for case in cases:
        by_file[case.file].append(case)
    for name in sorted(by_file, key=str.lower):
        group = by_file[name]
        attacks = [c for c in group if c.kind == "attack"]
        effects = Counter(c.expect.effect for c in attacks)
        rules = dict.fromkeys(r for c in attacks for r in c.expect.ids())
        out.append("| " + " | ".join([
            f"[{name}](../rules/cases/{name}.toml)", str(len(attacks)), str(len(group) - len(attacks)),
            ", ".join(f"{e} {effects[e]}" for e in EFFECT_ORDER if effects[e]) or "-",
            ", ".join(f"`{r}`" for r in rules) or "-"]) + " |")
    out.append("")

    declared: dict[str, list] = defaultdict(list)
    files_of: dict[str, set[str]] = defaultdict(set)
    for case in cases:
        for rule in case.expect.ids():
            files_of[rule].add(case.file)
            if case.kind == "attack":
                declared[rule].append(case.expect.effect if rule == case.expect.rule else f"{case.expect.effect} (also)")
    benign = Counter(case.file for case in cases if case.kind == "benign")
    out += ["## Rule ids", "", "Each id that some case names: the attack cases that name it, the benign "
            "cases in the same files, and the effects those attack cases declare.", "",
            "| Rule id | Attack cases | Benign cases | Declared effects | Case files |",
            "|---|---:|---:|---|---|"]
    for rule in sorted(files_of, key=str.lower):
        effects = Counter(declared[rule])
        listed = ", ".join(f"{effect} {effects[effect]}" for effect in
                           sorted(effects, key=lambda e: (EFFECT_ORDER.index(e.split()[0]), e)))
        files = ", ".join(f"[{f}](../rules/cases/{f}.toml)" for f in sorted(files_of[rule]))
        out.append(f"| `{rule}` | {len(declared[rule])} | {sum(benign[f] for f in files_of[rule])} | "
                   f"{listed or '-'} | {files} |")
    out.append("")
    if uncovered:
        out += ["Not covered, from [uncovered.toml](../rules/cases/uncovered.toml) and, for the ids marked "
                "`not wired`, from the `not_wired` object of the [catalogue](../rules/general.json):", ""]
        groups: dict[str, list[str]] = defaultdict(list)
        for rule, reason in uncovered.items():
            groups[reason].append(rule)
        for reason, rules in groups.items():
            out.append(f"- {reason}: {', '.join(f'`{r}`' for r in sorted(rules, key=str.lower))}")
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    text = render(rule_cases.load(), rule_catalogue.with_not_wired(rule_cases.load_uncovered()))
    if "--check" in sys.argv[1:]:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != text:
            print(f"{OUTPUT.relative_to(JAVA_AGENT.parent)} is stale; run python3 java-agent/scripts/gen-rule-cases.py",
                  file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(JAVA_AGENT.parent)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
