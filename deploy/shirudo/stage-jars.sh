#!/bin/sh
# Copy the standalone agent JAR that Gradle built into the package directory.
set -eu
cd "$(dirname "$0")/../.."

cp java-agent/agents/all/build/libs/ohmyrasp.jar deploy/shirudo/ohmyrasp/
