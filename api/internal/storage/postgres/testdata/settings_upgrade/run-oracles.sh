#!/usr/bin/env bash
# Run the real Java agent and the real daemon over a policies.jsonl and write
# java-readings.jsonl and daemon-readings.jsonl next to it. The repository is
# not touched: the Java harness compiles against the agent's sources mounted
# read-only, the daemon is compiled from a copy with the oracle test added.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
work=${WORK:-${TMPDIR:-/tmp}/settings-upgrade-golden}
policies=$(realpath "${1:?policies.jsonl}")
out=$(dirname "$policies")
jdk=$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' "$repo/java-agent/Dockerfile")
rust=$(awk '$1 == "FROM" && $2 ~ /^rust:/ { print $2; exit }' "$repo/daemon/Dockerfile" 2>/dev/null || true)
rust=${rust:-rust:1-slim}

mkdir -p "$work/java" && cp "$here/GoldenReadings.java" "$here/probes.txt" "$work/java/"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$repo/java-agent":/java-agent:ro -v "$work/java":/h -v "$policies":/policies.jsonl:ro -w /h "$jdk" \
  bash -c 'rm -rf out && mkdir out && javac -d out -sourcepath /java-agent/agents/java21/src/main/java:/java-agent/shared/src/main/java GoldenReadings.java \
    && java -cp out io.ohmyrasp.agent.policy.GoldenReadings probes.txt < /policies.jsonl' > "$out/java-readings.jsonl"

# The daemon at the repository's head, plus the oracle.
rm -rf "$work/rust/daemon" && mkdir -p "$work/rust/daemon" "$work/rust/api/internal/httpapi/testdata" "$work/cargo-home"
git -C "$repo" archive HEAD daemon | tar -x -C "$work/rust"
git -C "$repo" show HEAD:api/internal/httpapi/testdata/case_export_redaction.json > "$work/rust/api/internal/httpapi/testdata/case_export_redaction.json"
cp "$here/golden_oracle.rs" "$work/rust/daemon/src/decision/golden_oracle.rs"
sed -i 's/^mod tests;$/mod tests;\n#[cfg(test)]\nmod golden_oracle;/' "$work/rust/daemon/src/decision.rs"
grep -q 'mod golden_oracle' "$work/rust/daemon/src/decision.rs"
cp "$policies" "$work/rust/policies.jsonl"
docker run --rm --network host --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/cargo \
  -e GOLDEN_IN=/work/policies.jsonl -e GOLDEN_OUT=/work/daemon-readings.jsonl \
  -v "$work/cargo-home":/cargo -v "$work/rust":/work -w /work/daemon "$rust" \
  cargo test golden_readings -- --exact decision::golden_oracle::golden_readings
cp "$work/rust/daemon-readings.jsonl" "$out/daemon-readings.jsonl"
