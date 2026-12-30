#!/usr/bin/env bash
# Exercise each dependency through the servlet, with an ordinary request and a known answer.
set -euo pipefail
cd "$(dirname "$0")/.."
source acceptance/lib/agent-build.sh
tasks=(:playgrounds:javax:war :playgrounds:jakarta:war)
if [[ -z "${OHMYRASP_AGENT_JAR:-}" ]]; then tasks+=(:agents:all:agentAllJar); fi
OHMYRASP_AGENT_JAR="" ohmyrasp_build "${tasks[@]}"
agent=$(ohmyrasp_agent_jar "$PWD/agents/all/build/libs/ohmyrasp-agent-all.jar")

check_war() (
  set -euo pipefail
  local image=$1 war="$PWD/playgrounds/$2/build/libs/playground-$2${3:-}.war" id base
  echo "Checking ${war##*/} on $image"
  id=$(docker run -d -p 127.0.0.1::8080 \
    -v "$war:/usr/local/tomcat/webapps/ROOT.war:ro" -v "$agent:/agent.jar:ro" \
    -e 'CATALINA_OPTS=-javaagent:/agent.jar -Dohmyrasp.standalone=true -Dohmyrasp.mode=block -Dohmyrasp.control=none' "$image")
  trap 'if (( $? )); then docker logs --tail 80 "$id" >&2; fi; docker rm -fv "$id" >/dev/null' EXIT
  base="http://$(docker port "$id" 8080/tcp)/rasp"
  expect() {
    local answer
    answer=$(curl --noproxy '*' -fsS --max-time 10 "$base/$1")
    if [[ "$answer" != "$2" ]]; then
      echo "$image/$1 returned '$answer', expected '$2'" >&2
      exit 1
    fi
  }
  for _ in {1..60}; do
    if [[ "$(curl --noproxy '*' -fs --max-time 2 "$base/health")" == ok ]]; then break; fi
    sleep 1
  done
  expect health ok
  expect sql 'rows=1'
  expect expression 5
  expect template 'Dear Alice, Best regards'
)

check_war tomcat:9.0-jdk25 javax -jdk25
check_war tomcat:10.1-jdk25 jakarta -jdk25
check_war tomcat:11.0-jdk25 jakarta -jdk25
check_war tomcat:8.5-jdk8 javax
check_war tomcat:10.0-jdk8 jakarta
