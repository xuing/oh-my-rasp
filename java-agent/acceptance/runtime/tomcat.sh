#!/usr/bin/env bash
# Runs the playground on every Tomcat line that a Java version supports, without the agent and with it:
#
#   acceptance/runtime/tomcat.sh            # Java 8, 11, 17, 21 and 25
#   acceptance/runtime/tomcat.sh 8 25
#
# Without the agent every attack of the playground works. With it, each is stopped by the rule that
# playgrounds/javax/src/main/webapp/cases.json names, and ordinary requests are answered as before.
set -euo pipefail

cd "$(dirname "$0")/../.."
# shellcheck source=acceptance/lib/agent-build.sh
source acceptance/lib/agent-build.sh

agent_jar="$(ohmyrasp_agent_jar "$(pwd)/agents/all/build/libs/ohmyrasp-agent-all.jar")"
ohmyrasp_build :agents:all:agentAllJar
# The playground is built also when somebody else's agent is tested.
OHMYRASP_AGENT_JAR="" ohmyrasp_build :playgrounds:javax:war :playgrounds:jakarta:war

python3 acceptance/runtime/tomcat.py --agent "$agent_jar" --playgrounds "$(pwd)/playgrounds" "$@"
