#!/usr/bin/env bash
# The same public controls run locally and on the JAR that CI has just built.
set -euo pipefail
cd "$(dirname "$0")/../.."
source java-agent/acceptance/lib/agent-build.sh
ohmyrasp_build :agents:all:agentAllJar :stageServletProbe
jar="$(ohmyrasp_agent_jar "$PWD/java-agent/agents/all/build/libs/ohmyrasp-agent-all.jar")"
test -f "$jar"
test -d java-agent/build/servlet-probe
docker run --rm --pull never --network none --read-only --tmpfs /tmp:rw,exec,size=512m \
  -u "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$PWD/scripts:/repo/scripts:ro" \
  -v "$PWD/java-agent/acceptance/corpus:/repo/java-agent/acceptance/corpus:ro" \
  -v "$PWD/java-agent/probes/common:/repo/java-agent/probes/common:ro" \
  -v "$PWD/java-agent/scripts/evidence:/repo/java-agent/scripts/evidence:ro" \
  -v "$PWD/java-agent/build/servlet-probe:/apis:ro" -v "$jar:/candidate.jar:ro" \
  -w /repo "$(ohmyrasp_gradle_image)" python3 -B scripts/coverage-dashboard/check_packaged_readers.py /candidate.jar /apis
