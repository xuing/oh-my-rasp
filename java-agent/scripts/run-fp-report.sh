#!/usr/bin/env bash
# Regenerate or verify docs/FALSE-POSITIVE-REPORT.md by running the FP harness
# against the real detector classes inside the JDK 25 build image. Requires Docker.
set -euo pipefail

CHECK=false
if [[ "${1:-}" == "--check" ]]; then
  CHECK=true
elif [[ $# -gt 0 ]]; then
  echo "usage: $0 [--check]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/docs/FALSE-POSITIVE-REPORT.md"
default_image="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' "$ROOT/Dockerfile")"
IMAGE="${GRADLE_IMAGE:-$default_image}"

TMP_OUT="$(mktemp "${OUT}.tmp.XXXXXX")"
TMP_ERR="$(mktemp "${TMPDIR:-/tmp}/ohmyrasp-fp-report.err.XXXXXX")"
cleanup() {
  rm -f "$TMP_OUT" "$TMP_ERR"
}
trap cleanup EXIT

cd "$ROOT"
FP_FLAGS=""
if [[ "$CHECK" == "true" ]]; then
  FP_FLAGS="--check"
fi

if ! docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$ROOT":/workspace -w /workspace "$IMAGE" bash -c "
  set -euo pipefail
  gradle --no-daemon -g /tmp/gh --project-cache-dir /tmp/pc :agents:java21:agentJava21Jar >&2
  mkdir -p /tmp/fp
  javac -cp agents/java21/build/libs/ohmyrasp-agent-java21.jar -d /tmp/fp scripts/FpReport.java >&2
  java -cp 'agents/java21/build/libs/ohmyrasp-agent-java21.jar:/tmp/fp' FpReport ${FP_FLAGS}
" > "$TMP_OUT" 2> "$TMP_ERR"; then
  cat "$TMP_ERR" >&2
  exit 1
fi

if [[ "$CHECK" == "true" ]]; then
  diff -u "$OUT" "$TMP_OUT"
  echo "FP report matches $OUT (0 false positives)"
else
  mv "$TMP_OUT" "$OUT"
  echo "wrote $OUT"
fi
