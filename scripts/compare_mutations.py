#!/usr/bin/env python3
"""Compare all mutation shares to a complete, unsharded report for the same sources."""
from __future__ import annotations

import argparse
from pathlib import Path


def read_reports(paths: list[Path]) -> dict[str, tuple[str, str]]:
    results = {}
    for path in paths:
        before = len(results)
        pending = ""
        with path.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                # A mutation name can span source lines. Only the last line carries the two evidence columns.
                if "\t" not in line:
                    pending += line
                    continue
                fields = line.removesuffix("\n").split("\t")
                if len(fields) != 3 or not line.endswith("\n"):
                    raise ValueError(f"{path}:{number}: incomplete or ambiguous mutation row")
                name = pending + fields[0]
                pending = ""
                if not name.strip() or name in results:
                    raise ValueError(f"{path}:{number}: empty or repeated mutation name {name!r}")
                results[name] = (fields[1], fields[2])
        if pending or len(results) == before:
            raise ValueError(f"{path}: truncated or empty report")
    return results


def compare(reference: Path, reports: list[Path]) -> bool:
    expected = read_reports([reference])
    actual = read_reports(reports)
    common = expected.keys() & actual.keys()
    changed = {name for name in common if any(expected[name]) != any(actual[name])}
    evidence = {name for name in common if name not in changed and expected[name] != actual[name]}
    print(f"{len(actual)} mutations in {len(reports)} report(s), {sum(not any(v) for v in actual.values())} unnoticed")
    print(f"{len(evidence)} different first tests or recordings with the same outcome")
    differences = {"missing": expected.keys() - actual.keys(), "extra": actual.keys() - expected.keys(), "changed": changed}
    for issue, names in differences.items():
        for name in sorted(names):
            print(f"{issue}: {name!r}  {expected.get(name)!r} -> {actual.get(name)!r}")
    return not any(differences.values())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("reports", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        raise SystemExit(0 if compare(args.reference, args.reports) else 1)
    except (OSError, ValueError) as error:
        parser.error(str(error))
