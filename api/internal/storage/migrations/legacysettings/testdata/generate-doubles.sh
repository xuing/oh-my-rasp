#!/usr/bin/env bash
# Regenerates java_double_strings.tsv: every number text make-doubles.py
# writes, with what the Java agents hold for it (NumberReadings.java, run on
# the JDK java-agent/Dockerfile builds with). Needs Docker.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
jdk=$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' "$repo/java-agent/Dockerfile")
work=$(mktemp -d "${TMPDIR:-/tmp}/java-doubles.XXXXXX")
trap 'rm -rf "$work"' EXIT
python3 "$here/make-doubles.py" > "$work/doubles.txt"
cp "$here/NumberReadings.java" "$work/"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$work":/h -w /h "$jdk" \
  bash -c 'javac -d out NumberReadings.java && java -cp out NumberReadings < doubles.txt' > "$work/readings.tsv"
mv "$work/readings.tsv" "$here/java_double_strings.tsv"
