#!/bin/sh
# Verify that a built OhMyRASP agent/upatch JAR carries non-empty preload lists
# (META-INF/ohmyrasp/preload/<module>.txt) for each line it can start, and that every
# listed class exists inside the JAR. Mirrors Gradle's verifyPreloadLists task so
# standalone Shirudo package builds enforce the same invariant before staging.
#
# Usage: deploy/shirudo/lib/verify-preload.sh <jar-path> <module> [module...]

set -eu

if [ $# -lt 2 ]; then
	echo "usage: $0 <jar-path> <module> [module...]" >&2
	exit 2
fi

jar_path=$1
shift

[ -f "$jar_path" ] || { echo "verify-preload: missing jar: $jar_path" >&2; exit 1; }

python3 - "$jar_path" "$@" <<'PY'
import re
import sys
import zipfile

BINARY_CLASS_NAME_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$")

jar_path = sys.argv[1]
modules = sys.argv[2:]

with zipfile.ZipFile(jar_path, "r") as zf:
    entries = {info.filename: info for info in zf.infolist()}
    for module in modules:
        list_entry = f"META-INF/ohmyrasp/preload/{module}.txt"
        if list_entry not in entries or entries[list_entry].is_dir():
            print(
                f"verify-preload: {jar_path} can start {module} and has no {list_entry}",
                file=sys.stderr,
            )
            sys.exit(1)
        raw = zf.read(list_entry).decode("utf-8")
        names = []
        invalid = []
        for line in raw.splitlines():
            if line == "":
                continue
            if not BINARY_CLASS_NAME_RE.match(line):
                invalid.append(line)
                continue
            names.append(line)
        if invalid:
            print(
                f"verify-preload: {jar_path}: {list_entry} contains invalid class name entries: {invalid[:10]!r}",
                file=sys.stderr,
            )
            sys.exit(1)
        if not names:
            print(
                f"verify-preload: {jar_path}: {list_entry} is empty",
                file=sys.stderr,
            )
            sys.exit(1)
        missing = [
            name
            for name in names
            if (name.replace(".", "/") + ".class") not in entries
            or entries[name.replace(".", "/") + ".class"].is_dir()
        ]
        if missing:
            print(
                f"verify-preload: {jar_path}: {list_entry} names classes missing from JAR: {missing[:10]}",
                file=sys.stderr,
            )
            sys.exit(1)
print(f"OK preload lists: {jar_path} ({', '.join(modules)})")
PY
