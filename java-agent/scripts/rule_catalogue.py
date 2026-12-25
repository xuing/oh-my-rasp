"""Rule ids, and what it means for a script to assert one.

The catalogue (rules/general.json and rules/product.json) describes every rule id of the agent, in its "primary"
section. Its "backports" section describes the ids that released agents for Java 8, 11 and 17 reported, most of them
with the Java version in front (java8_file_script_write), from before one agent ran on every Java. Copies of those
agents are still deployed, so rules/registry.json keeps every id they send as an alias.

A rule id the agent can never report, because nothing the packaged agent runs reaches the code that would, is listed
under "not_wired" beside the two sections, with the reason, in the file where its description lives. Counts of what the
agent detects leave those ids out. test_rule_cases.py (WiringTest) checks the list against the sources, in both
directions.

A script asserts an id when the id appears in it as a whole token: not as part of a longer word, a
file name, a path or a `key:value` pair.
gen-detection-coverage.py builds its acceptance lists with this definition and scripts/check-docs.py
checks the ledger claims with it.
"""
from __future__ import annotations

import functools
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # java-agent/
RULES = ROOT / "rules"
# What stands in front of most ids of the older agents, joined with an underscore.
OLDER_PREFIXES = ("java8", "java11", "java17")
# A word that stands alone: not part of a dotted name, a path, a hyphenated slug or a `key:value` pair
# (java8.sh loops over `jmx_file_write:/rasp/java8/jmx-file-write` routes and writes `jmx_file_write.response`).
TOKEN = re.compile(r"(?<![\w./-])\w+(?![\w/-]|[.:][\w/])")


@functools.cache
def _catalogue(section: str) -> frozenset[str]:
    return frozenset(key for name in ("general.json", "product.json")
                     for key in json.loads((RULES / name).read_text(encoding="utf-8"))[section])


def not_wired() -> dict[str, str]:
    """Rule id -> why no hook can report it. An id is described in one file and marked in the same one."""
    found: dict[str, str] = {}
    for name in ("general.json", "product.json"):
        data = json.loads((RULES / name).read_text(encoding="utf-8"))
        for rule, reason in data.get("not_wired", {}).items():
            if rule not in data["primary"]:
                raise ValueError(f"{name}: not_wired names {rule}, which is not one of its rule ids")
            if not reason.strip():
                raise ValueError(f"{name}: not_wired {rule} needs a reason")
            found[rule] = reason
    return found


def wired_ids() -> frozenset[str]:
    """Rule ids a hook can report: every rule id less the not wired ones."""
    return rule_ids() - not_wired().keys()


def with_not_wired(uncovered: dict[str, str]) -> dict[str, str]:
    """The ids of rules/cases/uncovered.toml plus the not wired ones, each with its reason.

    The reason of a not wired id has one home, the catalogue; listing the id in uncovered.toml too is an error.
    """
    merged = dict(uncovered)
    for rule, reason in not_wired().items():
        if rule in merged:
            raise ValueError(f"uncovered.toml lists {rule}, which the catalogue marks not wired: "
                             "take it off uncovered.toml, its reason is in rules/general.json")
        merged[rule] = f"not wired: {reason.rstrip('.')}"
    return merged


def descriptions() -> dict[str, str]:
    """Rule id, or id of the older agents without its prefix -> the sentence that describes it.

    An id described more than once takes the general sentence before the product-specific one, and the
    agent's before the older agents'.
    """
    found: dict[str, str] = {}
    for section in ("primary", "backports"):
        for name in ("general.json", "product.json"):
            for rule, text in json.loads((RULES / name).read_text(encoding="utf-8"))[section].items():
                found.setdefault(rule, text)
    return found


def rule_ids() -> frozenset[str]:
    """Every rule id of the agent."""
    return _catalogue("primary")


def older_ids() -> frozenset[str]:
    """Every id the older agents reported, without the Java version in front."""
    return _catalogue("backports")


def catalogue_ids() -> frozenset[str]:
    """Every id the catalogue describes.

    scripts/check-docs.py treats a backticked word on a ledger row as a claim exactly when it is one of these.
    """
    return rule_ids() | older_ids()


def tokens(text: str) -> set[str]:
    return set(TOKEN.findall(text))


def asserted(text: str) -> set[str]:
    """The rule ids that appear in a script as whole tokens."""
    return tokens(text) & rule_ids()
