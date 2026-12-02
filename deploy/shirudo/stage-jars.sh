#!/bin/sh
# Stage the Gradle build outputs for packaging (the universal package and one per line) and check the JDK 21 download aliases.
set -eu
cd "$(dirname "$0")/../.."

cp java-agent/agents/all/build/libs/ohmyrasp.jar deploy/shirudo/ohmyrasp/

for track in java8 java11 java17 java25; do
    cp "java-agent/agents/${track}/build/libs/ohmyrasp-${track}.jar" "deploy/shirudo/ohmyrasp-${track}/"
done

primary=java-agent/agents/java25/build
cmp "$primary/libs/ohmyrasp-agent-java25.jar" "$primary/java21/ohmyrasp-agent-java21.jar"
cmp "$primary/libs/ohmyrasp-java25.jar" "$primary/java21/ohmyrasp-java21.jar"
cp "$primary/java21/ohmyrasp-java21.jar" deploy/shirudo/ohmyrasp-java21/

mkdir -p dist/java21
cp "$primary/java21/"*.jar dist/java21/
tar -chzf dist/java21/ohmyrasp-java21-shirudo.tar.gz -C deploy/shirudo \
    ohmyrasp-java21/Beefile ohmyrasp-java21/README.md ohmyrasp-java21/build.sh ohmyrasp-java21/ohmyrasp-java21.jar
