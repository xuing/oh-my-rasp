#!/usr/bin/env python3
"""Write java-agent/docs/RULE-CASES.md from the rule cases in java-agent/rules/cases/.

  python3 java-agent/scripts/gen-rule-cases.py           rewrite the page
  python3 java-agent/scripts/gen-rule-cases.py --check   exit non-zero when the page is stale

It reads the case files only, so it needs no agent. The rule-cases probe (java-agent/probes/rule-cases) checks that the
agent does what the files say.
"""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path

JAVA_AGENT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(JAVA_AGENT / "probes" / "common"))
import rule_cases  # noqa: E402

OUTPUT = JAVA_AGENT / "docs" / "RULE-CASES.md"
def render(cases: list[rule_cases.Case], uncovered: dict[str, str]) -> str:
    out = [
        "# Rule cases",
        "",
        "> **Generated** by `java-agent/scripts/gen-rule-cases.py` from `java-agent/rules/cases/*.toml`; do not edit.",
        "> `--check` fails `scripts/check-docs.py` when this file is stale.",
        "",
        "Each case is one thing that a program does, mostly for a request, and what the agent answers. An attack is stopped,",
        "or recorded where this page says why. An ordinary use that looks like it passes and leaves no event. The `rule-cases`",
        "probe runs every case on every Java version that the agent is tested on. How to run and write them:",
        "[probes/common/rule_cases.py](../probes/common/rule_cases.py).",
        "",
        "| Rule | Attacks | Stopped | Recorded | Ordinary uses |",
        "|---|---:|---:|---:|---:|",
    ]
    of_rule: dict[str, list[rule_cases.Case]] = defaultdict(list)
    for case in cases:
        of_rule[case.rule].append(case)
    for rule, group in sorted(of_rule.items()):
        answers = Counter(case.effect for case in group if case.kind == "attack")
        benign = sum(case.kind == "benign" for case in group)
        out.append(f"| [{rule}](../rules/cases/{rule}.toml) | {answers.total()} | {answers['block']} | {answers['log']} | {benign} |")
    out += ["", "## Attacks that are not stopped", ""]
    out += [f"- `{case.id}`: {case.why}" for case in cases if case.kind == "attack" and case.effect != "block"]
    if uncovered:
        out += ["", "## Rules without a case", "", "From [uncovered.toml](../rules/cases/uncovered.toml).", ""]
        groups: dict[str, list[str]] = defaultdict(list)
        for rule, reason in uncovered.items():
            groups[reason].append(rule)
        out += [f"- {', '.join(f'`{rule}`' for rule in sorted(rules, key=str.lower))}: {reason}" for reason, rules in groups.items()]
    return "\n".join(out) + "\n"


def main() -> int:
    text = render(rule_cases.load(), rule_cases.load_uncovered())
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
