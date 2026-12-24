#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../.."

vulhub_dir="${OHMYRASP_VULHUB_TOMCAT_34486_DIR:-${OHMYRASP_VULHUB_ROOT:?set OHMYRASP_VULHUB_ROOT to a Vulhub checkout}/tomcat/CVE-2026-34486}"
poc_py="${OHMYRASP_VULHUB_TOMCAT_34486_POC:-${vulhub_dir}/poc.py}"
image="${OHMYRASP_VULHUB_TOMCAT_34486_IMAGE:-vulhub/tomcat:9.0.116}"
baseline_name="${OHMYRASP_VULHUB_TOMCAT_34486_BASELINE_NAME:-ohmyrasp-tomcat34486-baseline}"
protected_name="${OHMYRASP_VULHUB_TOMCAT_34486_PROTECTED_NAME:-ohmyrasp-tomcat34486-protected}"
baseline_http_port="${OHMYRASP_VULHUB_TOMCAT_34486_BASELINE_HTTP_PORT:-19080}"
baseline_tribes_port="${OHMYRASP_VULHUB_TOMCAT_34486_BASELINE_TRIBES_PORT:-19400}"
protected_http_port="${OHMYRASP_VULHUB_TOMCAT_34486_PROTECTED_HTTP_PORT:-19081}"
protected_tribes_port="${OHMYRASP_VULHUB_TOMCAT_34486_PROTECTED_TRIBES_PORT:-19401}"
# shellcheck source=acceptance/lib/agent-build.sh
source acceptance/lib/agent-build.sh
source acceptance/lib/events.sh
# shellcheck source=acceptance/lib/attack-tools.sh
source acceptance/lib/attack-tools.sh
host_agent_jar="$(ohmyrasp_agent_jar "$(pwd)/agents/all/build/libs/ohmyrasp-agent-all.jar")"
ysoserial_dir="${OHMYRASP_YSOSERIAL_DIR:-/tmp/ohmyrasp-ysoserial}"
baseline_dir="logs/vulhub-tomcat-9.0.116-34486-java8-baseline"
protected_dir="logs/vulhub-tomcat-9.0.116-34486-java8-protected"
payload_dir="logs/vulhub-tomcat-9.0.116-34486-java8-payload"
protected_log="${protected_dir}/events.jsonl"
payload_ser="${payload_dir}/payload.ser"
marker="/tmp/ohmyrasp-tomcat-34486-success"

copy_artifacts() {
  local name="$1"
  local dir="$2"
  mkdir -p "$dir"
  if docker inspect "$name" >/dev/null 2>&1; then
    docker logs "$name" > "${dir}/container.log" 2>&1 || true
    docker exec "$name" sh -c "ls -l ${marker} 2>/dev/null || true" \
      > "${dir}/marker.txt" 2>/dev/null || true
  fi
}

cleanup() {
  copy_artifacts "$baseline_name" "$baseline_dir"
  copy_artifacts "$protected_name" "$protected_dir"
  docker rm -f -v "$baseline_name" "$protected_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

curl_status() {
  local output="$1"
  shift
  local status
  status="$(curl --max-time 30 -sS -o "$output" -w "%{http_code}" "$@" 2>"${output}.err" || true)"
  if [[ -z "$status" ]]; then
    status="000"
  fi
  printf "%s" "$status"
}

verify_inputs() {
  if [[ ! -f "$poc_py" ]]; then
    echo "Tomcat CVE-2026-34486 poc.py is missing: ${poc_py}" >&2
    exit 1
  fi
  docker run --rm --entrypoint java "$image" -version > "${payload_dir}/image-java-version.txt" 2>&1
  if ! grep -Eq 'version "1\.8\.' "${payload_dir}/image-java-version.txt"; then
    cat "${payload_dir}/image-java-version.txt" >&2 || true
    echo "Tomcat CVE-2026-34486 image did not report a Java 8 runtime" >&2
    exit 1
  fi
}

write_payload() {
  docker run --rm \
    -e MARKER="$marker" \
    -v "${ysoserial_dir}:/ysoserial:ro" \
    -v "$(pwd)/${payload_dir}:/payload" \
    -w /payload \
    --entrypoint sh \
    "$image" \
    -c 'java -jar /ysoserial/ysoserial.jar CommonsCollections6 "touch ${MARKER}" > payload.ser && test -s payload.ser && ls -l payload.ser' \
    > "${payload_dir}/payload-generation.txt"
  if [[ ! -s "$payload_ser" ]]; then
    cat "${payload_dir}/payload-generation.txt" >&2 || true
    echo "Tomcat CVE-2026-34486 serialized payload was not generated" >&2
    exit 1
  fi
}

wait_for_tomcat() {
  local name="$1"
  local port="$2"
  local dir="$3"
  local status
  for attempt in $(seq 1 120); do
    status="$(curl_status "${dir}/ready-${attempt}.response" "http://127.0.0.1:${port}/")"
    printf 'ready_attempt=%s status=%s\n' "$attempt" "$status" >> "${dir}/attempts.log"
    if [[ "$status" == "200" ]] && grep -Fq "Apache Tomcat" "${dir}/ready-${attempt}.response"; then
      cp "${dir}/ready-${attempt}.response" "${dir}/home.response"
      return
    fi
    if ! docker ps --filter "name=${name}" --filter status=running --format '{{.Names}}' \
      | grep -Fq "$name"; then
      docker logs "$name" >&2 || true
      echo "Tomcat CVE-2026-34486 container ${name} stopped before readiness" >&2
      exit 1
    fi
    sleep 1
  done
  docker logs "$name" >&2 || true
  echo "Tomcat CVE-2026-34486 did not expose HTTP at ${port}" >&2
  exit 1
}

send_payload() {
  local port="$1"
  local output="$2"
  python3 "$poc_py" -t 127.0.0.1 -p "$port" -f "$payload_ser" --timeout 5 \
    > "$output" 2>&1
}

wait_for_marker() {
  local name="$1"
  for attempt in $(seq 1 20); do
    if docker exec "$name" test -f "$marker"; then
      printf 'marker_attempt=%s\n' "$attempt" >> "${baseline_dir}/attempts.log"
      return
    fi
    sleep 1
  done
  docker logs "$name" >&2 || true
  echo "baseline Tomcat CVE-2026-34486 did not create ${marker}" >&2
  exit 1
}

wait_for_agent_startup() {
  for attempt in $(seq 1 120); do
    if ohmyrasp_agent_started "$protected_log"; then
      printf 'agent_start_attempt=%s\n' "$attempt" >> "${protected_dir}/attempts.log"
      return
    fi
    sleep 1
  done
  cat "$protected_log" >&2 || true
  echo "missing agent start event for Tomcat CVE-2026-34486 protected container" >&2
  exit 1
}

assert_protected_startup_quiet() {
  if grep -Fq '"kind":"detection"' "$protected_log"; then
    cat "$protected_log" >&2
    echo "protected Tomcat CVE-2026-34486 produced a detection before Tribes payload traffic" >&2
    exit 1
  fi
}

run_baseline() {
  docker run -d --name "$baseline_name" \
    -p "${baseline_http_port}:8080" \
    -p "${baseline_tribes_port}:4000" \
    "$image" >/dev/null

  wait_for_tomcat "$baseline_name" "$baseline_http_port" "$baseline_dir"
  send_payload "$baseline_tribes_port" "${baseline_dir}/poc.out"
  wait_for_marker "$baseline_name"
  copy_artifacts "$baseline_name" "$baseline_dir"
  docker rm -f -v "$baseline_name" >/dev/null 2>&1 || true
}

run_protected() {
  docker run -d --name "$protected_name" \
    -p "${protected_http_port}:8080" \
    -p "${protected_tribes_port}:4000" \
    -v "${host_agent_jar}:/opt/ohmyrasp/ohmyrasp-agent-all.jar:ro" \
    -v "$(pwd)/${protected_dir}:/opt/ohmyrasp/logs" \
    -e "JAVA_TOOL_OPTIONS=-javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar -Dohmyrasp.log=/opt/ohmyrasp/logs/events.jsonl -Dohmyrasp.block=true" \
    "$image" >/dev/null

  wait_for_agent_startup
  wait_for_tomcat "$protected_name" "$protected_http_port" "$protected_dir"
  assert_protected_startup_quiet

  docker exec "$protected_name" rm -f "$marker"
  send_payload "$protected_tribes_port" "${protected_dir}/poc.out"
  ohmyrasp_expect_block "$protected_log" "Tomcat CVE-2026-34486" \
    deserialization_blacklist deserialization_cluster_message
  sleep 2
  if docker exec "$protected_name" test -f "$marker"; then
    cat "$protected_log" >&2 || true
    echo "protected Tomcat CVE-2026-34486 still created ${marker}" >&2
    exit 1
  fi
}

ohmyrasp_build :agents:all:agentAllJar >/dev/null

rm -rf "$baseline_dir" "$protected_dir" "$payload_dir"
mkdir -p "$baseline_dir" "$protected_dir" "$payload_dir"
: > "$protected_log"
chmod 666 "$protected_log"
docker rm -f -v "$baseline_name" "$protected_name" >/dev/null 2>&1 || true

verify_inputs
ohmyrasp_attack_tool ysoserial "${ysoserial_dir}/ysoserial.jar"
write_payload
run_baseline
run_protected

copy_artifacts "$protected_name" "$protected_dir"
docker rm -f -v "$protected_name" >/dev/null 2>&1 || true

echo "vulhub Tomcat 9.0.116 CVE-2026-34486 Java8 acceptance passed"
