"""The rule ids: the ones the agent reports now, and the old ones that stored data still names.

rules/general.json and rules/product.json describe every rule in their "primary" section. Their "backports"
section describes the ids that released agents for Java 8, 11 and 17 reported, most of them with the Java
version in front (java8_file_script_write). rules/registry.json says for every old id which rule covers it now.

Text names a rule when an id of it, old or new, appears as a whole token: not as part of a longer word, a
file name, a path or a `key:value` pair. gen-detection-coverage.py builds its acceptance lists with this
definition and scripts/check-docs.py checks the ledger claims with it.
"""
from __future__ import annotations

import functools
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # java-agent/
RULES = ROOT / "rules"
AGENT_HOOKS = ROOT / "agents" / "java21" / "src" / "main" / "java" / "io" / "ohmyrasp" / "agent" / "hook"
CHOICES = ROOT / "core" / "src" / "main" / "java" / "io" / "ohmyrasp" / "agent" / "core" / "Choice.java"
# What stands in front of most ids of the older agents, joined with an underscore.
OLDER_PREFIXES = ("java8", "java11", "java17")
# A word that stands alone: not part of a dotted name, a path, a hyphenated slug or a `key:value` pair
# (java8.sh loops over `jmx_file_write:/rasp/java8/jmx-file-write` routes and writes `jmx_file_write.response`).
TOKEN = re.compile(r"(?<![\w./-])\w+(?![\w/-]|[.:][\w/])")


@functools.cache
def _catalogue(section: str) -> frozenset[str]:
    return frozenset(key for name in ("general.json", "product.json")
                     for key in json.loads((RULES / name).read_text(encoding="utf-8"))[section])


def rule_ids() -> frozenset[str]:
    """Every rule of the agent."""
    return _catalogue("primary")


def older_ids() -> frozenset[str]:
    """Every id the older agents reported, without the Java version in front."""
    return _catalogue("backports")


@functools.cache
def names() -> dict[str, str]:
    """Every id, old or new, without the Java version in front -> the rule that it means now."""
    rules = json.loads((RULES / "registry.json").read_text(encoding="utf-8"))["rules"]
    return {name: rule["canonical_id"] for rule in rules for name in (rule["canonical_id"], *rule["aliases"])
            if name.split("_")[0] not in OLDER_PREFIXES}


def reported_ids() -> set[str]:
    """Every id that the agent's sources can put into an event: one for each Choice, and what the hooks name themselves."""
    choices = re.findall(r"^  ([A-Z_]+)\(Content\.", CHOICES.read_text(encoding="utf-8"), re.M)
    hooks = "\n".join(path.read_text(encoding="utf-8") for path in sorted(AGENT_HOOKS.glob("*.java")))
    return {choice.lower() for choice in choices} | (set(re.findall(r'"(\w+)"', hooks)) & names().keys())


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


def tokens(text: str) -> set[str]:
    return set(TOKEN.findall(text))


def asserted(text: str) -> set[str]:
    """The rules that a text names, by whatever id."""
    return {names()[token] for token in tokens(text) & names().keys()}
