#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Build the Base64 guard shield jar, then the package into the current
# directory:
#   upatches/java-base64/build.sh [--jar-only] <version> [bpm build options...]
#
# Needs a JDK of release 24 or newer for the Class-File API (javac and
# jar on PATH). The java-agent upatch runs the shield: the jar holds the
# shield's classes alone, compiled against the shield API of
# upatches/java-agent, which the agent provides at run time.

set -eu

# The oldest Java the shield runs on: the agent skips it on an older JVM.
release=24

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
mkdir -p target/api target/classes
javac --release 8 -Xlint:-options -d target/api ../java-agent/src/com/shirudo/agent/api/v1/*.java
javac --release "$release" -cp target/api -d target/classes src/com/shirudo/base64guard/*.java
cat > target/MANIFEST.MF <<MF
Manifest-Version: 1.0
Shirudo-Shield-Class: com.shirudo.base64guard.Base64Guard
Shirudo-Shield-Affects: $release..
Shirudo-Agent-Version: 2
MF
jar cfm java-base64.jar target/MANIFEST.MF -C target/classes .

[ "$jar_only" -eq 0 ] || exit 0
cd "$start"
exec shirudo bpm build "$pkg" --version "$version" "$@"
