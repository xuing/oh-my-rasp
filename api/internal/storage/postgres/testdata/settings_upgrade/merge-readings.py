#!/usr/bin/env python3
"""merge-readings.py <dir> <target>: adds the Java agent's and the daemon's readings of every
recorded policy (java-readings.jsonl, daemon-readings.jsonl in <dir>) to <dir>/golden.json and writes <target>."""
import json, pathlib, re

import sys

here = pathlib.Path(sys.argv[1])
target = pathlib.Path(sys.argv[2])
# A case's legacy rows keep every number as it is spelled: whether a release
# could have stored a number depends on its exact value, which a Python float
# would round. Numbers pass through as marked strings (JSONB text can hold no
# NUL) and are written back as they were.
RAW = "\u0000number:"
raw_number = lambda text: RAW + text
cases = json.load(open(here / "golden.json"), parse_int=raw_number, parse_float=raw_number)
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
lines = re.sub(r'"\\u0000number:([^"]*)"', r"\1", lines)
target.write_text("[\n" + lines + "\n]\n")
