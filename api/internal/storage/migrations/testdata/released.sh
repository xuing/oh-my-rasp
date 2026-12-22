#!/usr/bin/env bash
# Writes released.sha256: the checksum of every migration a release shipped,
# read from the release's tag and not from the working tree, so a released
# migration edited afterwards fails released_test.go.
#   testdata/released.sh <tag>
set -euo pipefail
tag=$1
cd "$(dirname "$0")/.."
for dialect in postgres clickhouse; do
  git ls-tree --name-only "$tag" "$dialect/" | sort | while read -r file; do
    # The migrator checksums the text it runs: the file without surrounding space.
    sum=$(git show "$tag:./$file" | python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.read().strip().encode()).hexdigest())')
    echo "$dialect $(basename "$file") $sum"
  done
done > testdata/released.sha256
