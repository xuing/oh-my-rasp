#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# upatches/java-pqc-tls/build.sh -- build the shield's jar, then the package
# into the current directory.
#
#   upatches/java-pqc-tls/build.sh [--jar-only] <version> [bpm build options...]
#
# Needs a JDK 24 or newer (javac and jar on PATH) and the libraries that
# libs.sha256 pins, in LIBS (target/libs by default): run fetch-libs.sh
# first. The jar runs on a JVM of release 8 or newer: the rewrite with the
# Class-File API, under src24, is compiled for release 24 and loaded only
# on a JVM that has it.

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
libs=${LIBS:-$pkg/target/libs}

cd "$pkg"
# The jars are the ones the digests name, or there is no build.
while read -r sum file; do
	[ -f "$libs/$file" ] || { echo "build: $libs/$file is missing; run fetch-libs.sh" >&2; exit 1; }
	[ "$(shasum -a 256 "$libs/$file" | cut -d' ' -f1)" = "$sum" ] ||
		{ echo "build: $libs/$file does not match libs.sha256" >&2; exit 1; }
done < libs.sha256

bcprov=$libs/bcprov-jdk18on-1.87.jar
bcutil=$libs/bcutil-jdk18on-1.87.jar
bctls=$libs/bctls-jdk18on-1.87.jar
asm=$libs/asm-9.11.1.jar

rm -rf target/api target/classes target/stage
mkdir -p target/api target/classes/impl target/classes/shield target/stage/com/shirudo/pqctls/lib

# The shield API java-agent gives its shields, to compile against: the
# agent, not this jar, holds it at run time.
javac --release 8 -Xlint:-options -d target/api ../java-agent/src/com/shirudo/agent/api/v1/*.java
javac --release 8 -Xlint:-options -cp "target/api:$asm:$bcprov:$bcutil:$bctls" -d target/classes/impl \
	src/com/shirudo/pqctls/impl/*.java
javac --release 24 -cp target/api:target/classes/impl -d target/classes/impl src24/com/shirudo/pqctls/impl/*.java
javac --release 8 -Xlint:-options -cp target/api -d target/classes/shield src/com/shirudo/pqctls/PqcTls.java

lib=target/stage/com/shirudo/pqctls/lib
jar cf $lib/impl.jar -C target/classes/impl .
cp "$asm" $lib/asm.jar
cp "$bcprov" $lib/bcprov.jar
cp "$bcutil" $lib/bcutil.jar
cp "$bctls" $lib/bctls.jar
cp -r target/classes/shield/com target/stage/

cat > target/MANIFEST.MF <<'MF'
Manifest-Version: 1.0
Shirudo-Shield-Class: com.shirudo.pqctls.PqcTls
Shirudo-Shield-Required: true
Shirudo-Agent-Version: 2
MF
jar cfm java-pqc-tls.jar target/MANIFEST.MF -C target/stage .

[ "$jar_only" -eq 0 ] || exit 0
cd "$start"
exec shirudo bpm build "$pkg" --version "$version" "$@"
