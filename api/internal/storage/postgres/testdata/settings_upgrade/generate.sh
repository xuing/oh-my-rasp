#!/usr/bin/env bash
# Regenerate ../settings_upgrade_golden.json from the API before the settings
# slice and from the real agents. Needs Docker (JDK and Rust images are
# pulled), a throwaway Postgres for the generator test, and a Go toolchain:
#   GO_TEST='go test' OHMYRASP_POSTGRES_TEST_DSN=... ./generate.sh
# (GO_TEST may be any command that runs `go test <args>` in a directory given
# by GO_TEST_DIR, for instance a container wrapper.)
#
#   1. Export the api tree at the base commit, run the generator test there
#      against a scratch schema: golden.json holds each case's legacy rows and
#      the agent configs the old API generated from them, policies.jsonl the
#      same configs as the policy documents agents received.
#   2. run-oracles.sh reads those policies with the real Java agent
#      (AgentPolicy, the JDK java-agent/Dockerfile builds with) and the real
#      daemon (decision broker).
#   3. merge-readings.py adds both readings to every case.
# make-doubles.py and NumberReadings.java produce ../java_double_strings.tsv:
#   ./make-doubles.py > doubles.txt, then run NumberReadings on the JDK image
#   (see run-oracles.sh for the invocation) with doubles.txt on stdin.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
# The parent of the first commit of the settings slice.
base=${BASE:-aad5950f}
work=${WORK:-${TMPDIR:-/tmp}/settings-upgrade-golden}
export_dir=$work/base-tree
rm -rf "$export_dir" && mkdir -p "$export_dir"
git -C "$repo" archive "$base" api | tar -x -C "$export_dir"
cp "$here/zz_settings_golden_generate_test.go" "$export_dir/api/internal/storage/postgres/"
cp "$here/cases.json" "$export_dir/cases.json"
(cd "$export_dir/api" && ${GO_TEST:-go test} -count=1 -run TestGenerateSettingsUpgradeGolden ./internal/storage/postgres/)
mkdir -p "$work/out"
cp "$export_dir/golden.json" "$work/out/golden.json"
cp "$export_dir/policies.jsonl" "$work/out/policies.jsonl"
WORK=$work "$here/run-oracles.sh" "$work/out/policies.jsonl"
python3 "$here/merge-readings.py" "$work/out" "$here/../settings_upgrade_golden.json"
