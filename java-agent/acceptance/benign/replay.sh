#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
case "${1:-}" in
  ""|--spring-only) ;;
  *) echo "usage: $0 [--spring-only]" >&2; exit 2 ;;
esac
source acceptance/lib/agent-build.sh
ohmyrasp_build :acceptance:benign:installDist :agents:java21:agentJava21Jar :agents:all:agentAllJar
agent=$(ohmyrasp_agent_jar "$PWD/agents/java21/build/libs/ohmyrasp-agent-java21.jar")
mkdir -p logs/benign
docker run --rm --network none -u "$(id -u):$(id -g)" \
  -v "$PWD/acceptance/benign:/replay:ro" -v "$agent:/agent.jar:ro" -v "$PWD/logs/benign:/results" \
  "$(ohmyrasp_gradle_image)" python3 /replay/replay.py
if [[ "${1:-}" == --spring-only ]]; then exit 0; fi
python3 acceptance/benign/petclinic.py \
  --agent "$(ohmyrasp_agent_jar "$PWD/agents/all/build/libs/ohmyrasp-agent-all.jar")" \
  --client-image "$(ohmyrasp_gradle_image)" --out logs/benign/petclinic.json
