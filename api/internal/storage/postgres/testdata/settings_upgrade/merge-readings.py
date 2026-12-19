#!/usr/bin/env python3
"""merge-readings.py <dir> <target>: adds the Java agent's and the daemon's readings of every
recorded policy (java-readings.jsonl, daemon-readings.jsonl in <dir>) to <dir>/golden.json and writes <target>."""
import json, pathlib

import sys

here = pathlib.Path(sys.argv[1])
target = pathlib.Path(sys.argv[2])
cases = json.load(open(here / "golden.json"))
def readings(name):
    return {r["id"]: r for r in map(json.loads, open(here / name))}
java, daemon = readings("java-readings.jsonl"), readings("daemon-readings.jsonl")
for i, case in enumerate(cases):
    case["agents"] = {}
    for scope in ("application", "environment"):
        key = f"{i}/{scope}"
        case["agents"][scope] = {"java": java[key]["java"], "daemon": daemon[key]["daemon"]}
# One case a line: the file is generated, and a line is the unit a regeneration changes.
lines = ",\n".join(json.dumps(case, ensure_ascii=False, separators=(",", ":")) for case in cases)
target.write_text("[\n" + lines + "\n]\n")
