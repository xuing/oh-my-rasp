#!/bin/sh
# Stage the Gradle build outputs for packaging (the universal package and one per line).
set -eu
cd "$(dirname "$0")/../.."

cp java-agent/agents/all/build/libs/ohmyrasp.jar deploy/shirudo/ohmyrasp/

for track in java8 java11 java17 java21; do
    cp "java-agent/agents/${track}/build/libs/ohmyrasp-${track}.jar" "deploy/shirudo/ohmyrasp-${track}/"
done
