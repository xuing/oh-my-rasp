#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Build the shirudo Java agent jar, then the package into the current
# directory:
#   upatches/java-agent/build.sh [--jar-only] <version> [bpm build options...]
#
# Needs a JDK of release 9 or newer (javac and jar on PATH). Everything
# is compiled for release 8, so that the agent runs on every JVM the
# shields run on. ShirudoHooks rides alone in a nested hooks.jar, which
# the stub appends to the bootstrap class path; it is never in the jar's
# top level, where the agent's own loader would define a second copy.

set -eu

jar_only=0
if [ "${1:-}" = --jar-only ]; then jar_only=1; shift; fi
if [ "$jar_only" -eq 0 ]; then
	[ $# -ge 1 ] || { echo "usage: $0 [--jar-only] <version> [bpm build options...]" >&2; exit 2; }
	version=$1
	shift
fi
pkg=$(cd "$(dirname "$0")" && pwd)
start=$PWD

cd "$pkg"
rm -rf target
mkdir -p target/hooks target/classes target/stage
javac --release 8 -Xlint:-options -d target/hooks hooks/com/shirudo/agent/hooks/v1/ShirudoHooks.java
jar cf target/stage/hooks.jar -C target/hooks .
javac --release 8 -Xlint:-options -cp target/hooks -d target/classes \
	src/com/shirudo/agent/*.java \
	src/com/shirudo/agent/api/v1/*.java \
	src/com/shirudo/agent/impl/*.java
cp -r target/classes/com target/stage/
cat > target/MANIFEST.MF <<'MF'
Manifest-Version: 1.0
Premain-Class: com.shirudo.agent.Stub
Agent-Class: com.shirudo.agent.Stub
Can-Retransform-Classes: true
Shirudo-Agent-Version: 2
MF
jar cfm java-agent.jar target/MANIFEST.MF -C target/stage .

[ "$jar_only" -eq 0 ] || exit 0
cd "$start"
exec shirudo bpm build "$pkg" --version "$version" "$@"
