#!/usr/bin/env bash
# The console of ActiveMQ shows by what its list of queues is filtered, as the address says it: once in the text of the page
# and once in a field. Vulhub has no ActiveMQ with this filter, so the image is another one, of the release before last
# with the fault.
set -euo pipefail

cd "$(dirname "$0")/../../.."

# shellcheck source=acceptance/lib/agent-build.sh
source acceptance/lib/agent-build.sh
# shellcheck source=acceptance/lib/events.sh
source acceptance/lib/events.sh
host_agent_jar="$(ohmyrasp_agent_jar "$(pwd)/agents/all/build/libs/ohmyrasp-agent-all.jar")"

ohmyrasp_build :agents:all:agentAllJar

image="${OHMYRASP_VULHUB_ACTIVEMQ_8006_IMAGE:-rmohr/activemq:5.15.4}"
baseline_name="${OHMYRASP_VULHUB_ACTIVEMQ_8006_BASELINE_NAME:-ohmyrasp-vulhub-activemq8006-baseline}"
protected_name="${OHMYRASP_VULHUB_ACTIVEMQ_8006_PROTECTED_NAME:-ohmyrasp-vulhub-activemq8006-protected}"
baseline_port="${OHMYRASP_VULHUB_ACTIVEMQ_8006_BASELINE_PORT:-19294}"
protected_port="${OHMYRASP_VULHUB_ACTIVEMQ_8006_PROTECTED_PORT:-19295}"
baseline_dir="logs/vulhub-activemq-8006-java8-baseline"
protected_dir="logs/vulhub-activemq-8006-java8-protected"
protected_log="${protected_dir}/events.jsonl"
# The agent records a login with the shipped admin:admin.
console_password="ohmyrasp-changed-password"
script_tag="<script>document.title='seen'</script>"
handler="\" autofocus onfocus=\"document.title='seen'"

cleanup() {
  docker logs "$baseline_name" > "${baseline_dir}/container.log" 2>&1 || true
  docker logs "$protected_name" > "${protected_dir}/container.log" 2>&1 || true
  docker rm -f "$baseline_name" "$protected_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

start() {
  local name="$1" port="$2"
  shift 2
  docker run -d --name "$name" -p "127.0.0.1:${port}:8161" \
    -v "$(pwd)/${baseline_dir}/jetty-realm.properties:/opt/activemq/conf/jetty-realm.properties:ro" \
    "$@" "$image" >/dev/null
}

# Asks for the list of queues with a filter, writes the page to a file, and prints the status.
queues() {
  curl -sS -u "admin:${console_password}" -G --data-urlencode "QueueFilter=$2" -o "$3" -w '%{http_code}' \
    "http://127.0.0.1:$1/admin/queues.jsp" 2>/dev/null || true
}

# The list with a filter that nobody means badly. It has to look the same with the agent.
expect_page() {
  local name="$1" port="$2" page="$3" filter="$4" status
  status="$(queues "$port" "$filter" "$page")"
  if [[ "$status" != 200 ]] || ! grep -Fq "(filter='${filter}')" "$page"; then
    cat "$page" >&2 || true
    echo "${name} answered ${status} to the filter ${filter}" >&2
    exit 1
  fi
}

wait_for() {
  local name="$1" port="$2" dir="$3"
  for _ in $(seq 1 150); do
    [[ "$(queues "$port" "" "${dir}/ready.html")" == 200 ]] && return
    sleep 1
  done
  docker logs "$name" >&2 || true
  echo "${name} did not show its queues at ${port}" >&2
  exit 1
}

rm -rf "$baseline_dir" "$protected_dir"
mkdir -p "$baseline_dir" "$protected_dir"
chmod 777 "$protected_dir" # ActiveMQ does not run as root here
printf 'admin: %s, admin\n' "$console_password" > "${baseline_dir}/jetty-realm.properties"
docker rm -f "$baseline_name" "$protected_name" >/dev/null 2>&1 || true

start "$baseline_name" "$baseline_port"
start "$protected_name" "$protected_port" \
  -v "${host_agent_jar}:/opt/ohmyrasp/ohmyrasp-agent-all.jar:ro" \
  -v "$(pwd)/${protected_dir}:/opt/ohmyrasp/logs" \
  -e "JAVA_TOOL_OPTIONS=-javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar -Dohmyrasp.log=/opt/ohmyrasp/logs/events.jsonl -Dohmyrasp.block=true"
wait_for "$baseline_name" "$baseline_port" "$baseline_dir"
wait_for "$protected_name" "$protected_port" "$protected_dir"

expect_page baseline "$baseline_port" "${baseline_dir}/ordinary.html" "orders < 5"
expect_page protected "$protected_port" "${protected_dir}/ordinary.html" "orders < 5"
if ! ohmyrasp_agent_started "$protected_log" || grep -q '"kind":"detection"' "$protected_log"; then
  cat "$protected_log" >&2 || true
  echo "the agent did not start in ActiveMQ 5.15.4, or found something before the attack" >&2
  exit 1
fi

for attack in script_tag handler; do
  expect_page baseline "$baseline_port" "${baseline_dir}/${attack}.html" "${!attack}"
  queues "$protected_port" "${!attack}" "${protected_dir}/${attack}.html" > "${protected_dir}/${attack}.status"
  if grep -Fq "${!attack}" "${protected_dir}/${attack}.html"; then
    cat "${protected_dir}/${attack}.html" >&2
    echo "ActiveMQ CVE-2018-8006 showed ${!attack} despite the agent" >&2
    exit 1
  fi
done
OHMYRASP_EVENT_TEXT="<script>" ohmyrasp_expect_block "$protected_log" "ActiveMQ CVE-2018-8006, a tag in the text" page_grammar
OHMYRASP_EVENT_TEXT="onfocus" ohmyrasp_expect_block "$protected_log" "ActiveMQ CVE-2018-8006, a handler in a field" page_grammar
expect_page protected "$protected_port" "${protected_dir}/ordinary-after.html" "orders"

echo "vulhub ActiveMQ CVE-2018-8006 Java8 acceptance passed"
