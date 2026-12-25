#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../.."

# shellcheck source=acceptance/lib/agent-build.sh
source acceptance/lib/agent-build.sh
source acceptance/lib/events.sh
host_agent_jar="$(ohmyrasp_agent_jar "$(pwd)/agents/all/build/libs/ohmyrasp-agent-all.jar")"

ohmyrasp_build :agents:all:agentAllJar

baseline_name="${OHMYRASP_VULHUB_METABASE_41277_BASELINE_NAME:-ohmyrasp-vulhub-metabase-41277-baseline}"
protected_name="${OHMYRASP_VULHUB_METABASE_41277_PROTECTED_NAME:-ohmyrasp-vulhub-metabase-41277-protected}"
baseline_port="${OHMYRASP_VULHUB_METABASE_41277_BASELINE_PORT:-18798}"
protected_port="${OHMYRASP_VULHUB_METABASE_41277_PROTECTED_PORT:-18799}"
image="${OHMYRASP_VULHUB_METABASE_41277_IMAGE:-vulhub/metabase:0.40.4}"
baseline_dir="logs/vulhub-metabase-2021-41277-java11-baseline"
protected_dir="logs/vulhub-metabase-2021-41277-java11-protected"
protected_log="${protected_dir}/events.jsonl"
geojson_path="/api/geojson?url=file:////etc/passwd"

cleanup() {
  docker logs "$baseline_name" > "${baseline_dir}/container.log" 2>&1 || true
  docker logs "$protected_name" > "${protected_dir}/container.log" 2>&1 || true
  docker rm -f "$baseline_name" "$protected_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for() {
  local name="$1"
  local port="$2"
  local status
  for _ in $(seq 1 300); do
    status="$(curl --max-time 2 -sS -o "/tmp/${name}.health" -w "%{http_code}" \
      "http://127.0.0.1:${port}/api/health" 2>/dev/null || true)"
    if [[ "$status" == "200" || "$status" == "204" ]]; then
      return
    fi
    sleep 1
  done
  docker logs "$name" >&2 || true
  echo "${name} did not expose Metabase health at ${port}" >&2
  exit 1
}

send_geojson_file_read() {
  local port="$1"
  local output="$2"
  curl --max-time 20 -sS -i -o "$output" -w "%{http_code}" \
    "http://127.0.0.1:${port}${geojson_path}" || true
}

expect_protected_startup_without_detection() {
  if ! ohmyrasp_agent_started "$protected_log"; then
    cat "$protected_log" >&2 || true
    echo "missing agent start event in protected Metabase container" >&2
    exit 1
  fi
  if grep -q '"kind":"detection"' "$protected_log"; then
    cat "$protected_log" >&2
    echo "protected Metabase container produced a detection before exploit traffic" >&2
    exit 1
  fi
}

rm -rf "$baseline_dir" "$protected_dir"
mkdir -p "$baseline_dir" "$protected_dir"
chmod 755 "$protected_dir"
: > "$protected_log"
chmod 666 "$protected_log"
docker rm -f "$baseline_name" "$protected_name" >/dev/null 2>&1 || true

docker run -d --name "$baseline_name" \
  -p "${baseline_port}:3000" \
  "$image" >/dev/null

docker run -d --name "$protected_name" \
  -p "${protected_port}:3000" \
  -v "${host_agent_jar}:/opt/ohmyrasp/ohmyrasp-agent-all.jar:ro" \
  -v "$(pwd)/${protected_dir}:/opt/ohmyrasp/logs" \
  -e "JAVA_OPTS=-javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar -Dohmyrasp.log=/opt/ohmyrasp/logs/events.jsonl -Dohmyrasp.block=true" \
  "$image" >/dev/null

wait_for "$baseline_name" "$baseline_port"
wait_for "$protected_name" "$protected_port"
expect_protected_startup_without_detection

baseline_status="$(send_geojson_file_read "$baseline_port" "${baseline_dir}/geojson.response")"
if [[ "$baseline_status" != "200" ]]; then
  cat "${baseline_dir}/geojson.response" >&2 || true
  echo "baseline Metabase GeoJSON file read returned unexpected status ${baseline_status}" >&2
  exit 1
fi
if ! grep -q 'root:x:0:0:' "${baseline_dir}/geojson.response" ||
  ! grep -q 'daemon:x:' "${baseline_dir}/geojson.response"; then
  cat "${baseline_dir}/geojson.response" >&2 || true
  echo "baseline Metabase GeoJSON file read did not disclose /etc/passwd" >&2
  exit 1
fi

protected_status="$(send_geojson_file_read "$protected_port" "${protected_dir}/geojson.response")"
if [[ "$protected_status" == "000" ]]; then
  cat "${protected_dir}/geojson.response" >&2 || true
  echo "protected Metabase GeoJSON request did not reach the HTTP endpoint" >&2
  exit 1
fi
if grep -q 'root:x:0:0:' "${protected_dir}/geojson.response" ||
  grep -q 'daemon:x:' "${protected_dir}/geojson.response"; then
  cat "${protected_dir}/geojson.response" >&2 || true
  echo "protected Metabase disclosed /etc/passwd despite the agent" >&2
  exit 1
fi
OHMYRASP_EVENT_TEXT='"path":"/etc/passwd"' \
  ohmyrasp_expect_block "$protected_log" "Metabase CVE-2021-41277" readFile_unwanted

echo "vulhub Metabase CVE-2021-41277 Java11 acceptance passed"
