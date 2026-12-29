"""Summarize the offline judge by population. Never infer labels from a rule's current answer."""

from __future__ import annotations

import json
import re

PREFIX = "DECISIONS-v1\t"
NEGATIVES = ("searches", "ordinary_controls")
POSITIVES = ("positive_recordings", "reference_blocks", "submitted_writes")
# The query stress tests still track decision changes, but have no uniform ground truth.
STRESS = ("other_searches", "submitted_reads")
OPERATIONS = ("ordinary_operations", "everyday_operations")
MIXED = STRESS + OPERATIONS
GROUPS = NEGATIVES + POSITIVES + MIXED


def summarize(name: str, total: int, population: str, blocked: list[int], recorded: list[int]) -> dict:
    if type(total) is not int or total <= 0:
        raise ValueError(f"{name}: expected a nonempty population")
    if not isinstance(blocked, list) or not isinstance(recorded, list):
        raise ValueError(f"{name}: expected lists of case IDs")
    ids = blocked + recorded
    if not isinstance(population, str) or not re.fullmatch("[0-9a-f]{64}", population):
        raise ValueError(f"{name}: invalid fingerprint")
    if any(type(i) is not int or not 1 <= i <= total for i in ids) or len(set(ids)) != len(ids):
        raise ValueError(f"{name}: inconsistent or repeated decisions")
    row = {"total": total, "population": population, "blocked_ids": blocked, "recorded_ids": recorded,
           "blocks": len(blocked), "records": len(recorded), "allows": total - len(ids)}
    if name in NEGATIVES:
        row.update(false_positives=len(blocked), false_positive_rate=len(blocked) / total,
                   signal_rate=len(ids) / total)
    elif name in POSITIVES:
        # A log is a signal but does not prevent the operation.
        row.update(not_blocked=total - len(blocked), not_blocked_rate=(total - len(blocked)) / total,
                   false_negatives=total - len(ids), false_negative_rate=(total - len(ids)) / total)
    return row


def parse(output: str) -> dict:
    """Read only the reporter's protocol. Gradle may print other lines before or after it."""
    result = {}
    for line in output.splitlines():
        if not line.startswith(PREFIX):
            continue
        _, name, total, population, blocks, records = line.split("\t")
        if name not in GROUPS or name in result:
            raise ValueError(f"unknown or repeated group: {name}")
        result[name] = summarize(name, int(total), population, json.loads(blocks), json.loads(records))
    if set(result) != set(GROUPS):
        raise ValueError("missing groups: " + ", ".join(sorted(set(GROUPS) - result.keys())))
    return result


def failures(groups: dict, refusal_ceiling: int) -> list[str]:
    """Invariants with explicit labels, even when no previous run is available."""
    problems = []
    if blocked := groups["ordinary_controls"]["blocks"]:
        problems.append(f"ordinary_controls: {blocked} false blocks")
    for name in ("submitted_writes", "reference_blocks"):
        if missing := groups[name]["not_blocked"]:
            problems.append(f"{name}: {missing} required blocks lost")
    # The refusal ledger includes every query, including those only present in positive recordings.
    refused = groups["searches"]["blocks"] + groups["other_searches"]["blocks"]
    if refused > refusal_ceiling:
        problems.append(f"refused_phrases: {refused} blocks exceed the ceiling of {refusal_ceiling}")
    return problems


def compare(previous: dict, current: dict) -> list[dict]:
    """Flag a newly wrong case even if another improvement kept the total level."""
    if not isinstance(previous, dict) or not isinstance(current, dict):
        raise ValueError("both scorecards need offline measurements")
    if set(previous) != set(GROUPS) or set(current) != set(GROUPS):
        raise ValueError("the measured groups differ")
    changes = []
    for name in GROUPS:
        old, new = previous[name], current[name]
        for row in (old, new):
            if not isinstance(row, dict) or row != summarize(name, row.get("total"), row.get("population"),
                                                           row.get("blocked_ids"), row.get("recorded_ids")):
                raise ValueError(f"{name}: inconsistent summary")
        if old["total"] != new["total"] or old["population"] != new["population"]:
            raise ValueError(f"{name}: different inputs. Measure both revisions on the same fixtures")
        if name in OPERATIONS:
            continue
        before, after = set(old["blocked_ids"]), set(new["blocked_ids"])
        for channel in ("block", "signal"):
            if channel == "signal":
                before.update(old["recorded_ids"])
                after.update(new["recorded_ids"])
            if name in NEGATIVES or name == "other_searches":
                added, removed = after - before, before - after
            else:
                added, removed = before - after, after - before
            changes.append({
                "metric": name + "." + channel, "prev": len(before), "curr": len(after),
                "delta": len(after) - len(before), "new_errors": sorted(added), "resolved": sorted(removed),
                "status": "REGRESSED" if added else "IMPROVED" if removed else "HELD",
            })
    return changes
