#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../.."

# shellcheck source=acceptance/lib/agent-build.sh
source acceptance/lib/agent-build.sh
host_agent_jar="$(ohmyrasp_agent_jar "$(pwd)/agents/java8/build/libs/ohmyrasp-agent-java8.jar")"

ohmyrasp_build :agents:java8:agentJava8Jar

image="${OHMYRASP_VULHUB_FASTJSON1283_IMAGE:-vulhub/fastjson:1.2.83}"
baseline_name="${OHMYRASP_VULHUB_FASTJSON1283_BASELINE_NAME:-ohmyrasp-vulhub-fastjson1283-baseline}"
protected_name="${OHMYRASP_VULHUB_FASTJSON1283_PROTECTED_NAME:-ohmyrasp-vulhub-fastjson1283-protected}"
baseline_port="${OHMYRASP_VULHUB_FASTJSON1283_BASELINE_PORT:-18764}"
protected_port="${OHMYRASP_VULHUB_FASTJSON1283_PROTECTED_PORT:-18765}"
baseline_listener_port="${OHMYRASP_VULHUB_FASTJSON1283_BASELINE_LISTENER_PORT:-18996}"
protected_listener_port="${OHMYRASP_VULHUB_FASTJSON1283_PROTECTED_LISTENER_PORT:-19996}"
baseline_dir="logs/vulhub-fastjson-1.2.83-java8-baseline"
protected_dir="logs/vulhub-fastjson-1.2.83-java8-protected"
protected_log="${protected_dir}/events.jsonl"

cleanup() {
  docker logs "$baseline_name" > "${baseline_dir}/container.log" 2>&1 || true
  docker logs "$protected_name" > "${protected_dir}/container.log" 2>&1 || true
  docker rm -f "$baseline_name" "$protected_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for() {
  local name="$1"
  local port="$2"
  local output="$3"
  local status
  for _ in $(seq 1 120); do
    status="$(curl -sS -o "$output" -w "%{http_code}" \
      "http://127.0.0.1:${port}/" 2>/dev/null || true)"
    if [[ "$status" == "200" ]]; then
      return
    fi
    if ! docker ps --filter "name=^/${name}$" --filter status=running --format '{{.Names}}' \
        | grep -q .; then
      docker logs "$name" >&2 || true
      echo "${name} exited before exposing Fastjson 1.2.83 demo at ${port}" >&2
      exit 1
    fi
    sleep 1
  done
  docker logs "$name" >&2 || true
  echo "${name} did not expose Fastjson 1.2.83 demo at ${port}" >&2
  exit 1
}

start_http_probe_listener() {
  local port="$1"
  local result="$2"
  local timeout="$3"
  python3 -u - "$port" "$result" "$timeout" <<'PY' &
import pathlib
import socket
import sys

port = int(sys.argv[1])
result = pathlib.Path(sys.argv[2])
timeout = int(sys.argv[3])
result.write_text("WAITING\n", encoding="utf-8")
sock = socket.socket()
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("0.0.0.0", port))
sock.listen(1)
sock.settimeout(timeout)
try:
    conn, addr = sock.accept()
    lines = ["CONNECTED %s:%s" % addr]
    try:
        conn.settimeout(2)
        data = conn.recv(512)
        lines.append("REQUEST %r" % data[:160])
        conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    except Exception as exc:
        lines.append("READ_ERROR %s" % exc)
    conn.close()
    result.write_text("\n".join(lines) + "\n", encoding="utf-8")
except Exception as exc:
    result.write_text("TIMEOUT %s\n" % exc, encoding="utf-8")
finally:
    sock.close()
PY
}

decimal_ipv4() {
  python3 - "$1" <<'PY'
import ipaddress
import sys
print(int(ipaddress.IPv4Address(sys.argv[1].strip())))
PY
}

send_json() {
  local port="$1"
  local payload="$2"
  local output="$3"
  curl -sS -i -H 'Content-Type: application/json' \
    --data "$payload" \
    -o "$output" \
    -w "%{http_code}" \
    "http://127.0.0.1:${port}/" || true
}

rm -rf "$baseline_dir" "$protected_dir"
mkdir -p "$baseline_dir" "$protected_dir"
: > "$protected_log"
chmod 777 "$protected_dir"
chmod 666 "$protected_log"

docker rm -f "$baseline_name" "$protected_name" >/dev/null 2>&1 || true

docker run --rm --entrypoint java "$image" -version > "${baseline_dir}/image-java-version.txt" 2>&1
if ! grep -Eq 'version "1\.8\.' "${baseline_dir}/image-java-version.txt"; then
  cat "${baseline_dir}/image-java-version.txt" >&2 || true
  echo "Fastjson 1.2.83 image did not report a Java 8 runtime" >&2
  exit 1
fi

docker run -d --name "$baseline_name" \
  -p "127.0.0.1:${baseline_port}:8090" \
  "$image" >/dev/null

docker run -d --name "$protected_name" \
  -p "127.0.0.1:${protected_port}:8090" \
  -v "${host_agent_jar}:/opt/ohmyrasp/ohmyrasp-agent-java8.jar:ro" \
  -v "$(pwd)/${protected_dir}:/opt/ohmyrasp/logs" \
  -e "JAVA_TOOL_OPTIONS=-javaagent:/opt/ohmyrasp/ohmyrasp-agent-java8.jar -Dohmyrasp.java8.log=/opt/ohmyrasp/logs/events.jsonl -Dohmyrasp.java8.block=true" \
  "$image" >/dev/null

wait_for "$baseline_name" "$baseline_port" "${baseline_dir}/ready.json"
wait_for "$protected_name" "$protected_port" "${protected_dir}/ready.json"

if ! grep -q '"event":"ohmyrasp-java8-agent-start"' "$protected_log"; then
  cat "$protected_log" >&2 || true
  echo "missing Java 8 startup event in Fastjson 1.2.83 protected container" >&2
  exit 1
fi
if grep -q '"event":"ohmyrasp-detection"' "$protected_log"; then
  cat "$protected_log" >&2
  echo "Fastjson 1.2.83 protected startup/readiness produced a false-positive detection" >&2
  exit 1
fi

# Verify benign JSON requests work identically on baseline and protected with zero detections.
baseline_benign_status="$(send_json "$baseline_port" '{"name":"weekly","age":20}' "${baseline_dir}/benign.response")"
protected_benign_status="$(send_json "$protected_port" '{"name":"weekly","age":20}' "${protected_dir}/benign.response")"
if [[ "$baseline_benign_status" != "200" ]] || ! grep -Fq '"weekly"' "${baseline_dir}/benign.response"; then
  cat "${baseline_dir}/benign.response" >&2 || true
  echo "baseline Fastjson 1.2.83 benign POST failed; status=${baseline_benign_status}" >&2
  exit 1
fi
if [[ "$protected_benign_status" != "200" ]] || ! grep -Fq '"weekly"' "${protected_dir}/benign.response"; then
  cat "${protected_dir}/benign.response" >&2 || true
  echo "protected Fastjson 1.2.83 benign POST failed; status=${protected_benign_status}" >&2
  exit 1
fi
if grep -q '"event":"ohmyrasp-detection"' "$protected_log"; then
  cat "$protected_log" >&2
  echo "protected Fastjson 1.2.83 benign JSON POST produced a false-positive detection" >&2
  exit 1
fi

# Resolve the Docker bridge gateway IPv4 as a dot-free decimal integer (Fastjson replaces '.' with '/').
gateway_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' "$baseline_name")"
if [[ -z "$gateway_ip" ]]; then
  echo "could not resolve Docker bridge gateway IP for ${baseline_name}" >&2
  exit 1
fi
dec_ip="$(decimal_ipv4 "$gateway_ip")"

# Stage 1: jar:http://<decimal-ip>:<port>/probe!/Probe triggers an outbound HTTP fetch on baseline,
# and is blocked at ParserConfig.checkAutoType.getResourceAsStream before any network I/O when protected.
baseline_listener="${baseline_dir}/jar-http-listener.txt"
start_http_probe_listener "$baseline_listener_port" "$baseline_listener" 15
baseline_listener_pid=$!
sleep 0.5
stage1_baseline_payload="{\"@type\":\"jar:http://${dec_ip}:${baseline_listener_port}/probe!/Probe\"}"
send_json "$baseline_port" "$stage1_baseline_payload" "${baseline_dir}/stage1.response" >/dev/null
wait "$baseline_listener_pid"
if ! grep -q '^CONNECTED ' "$baseline_listener" || ! grep -q 'GET /probe' "$baseline_listener"; then
  cat "$baseline_listener" >&2 || true
  cat "${baseline_dir}/stage1.response" >&2 || true
  echo "baseline Fastjson 1.2.83 did not fetch remote jar:http resource" >&2
  exit 1
fi

protected_listener="${protected_dir}/jar-http-listener.txt"
start_http_probe_listener "$protected_listener_port" "$protected_listener" 6
protected_listener_pid=$!
sleep 0.5
stage1_protected_payload="{\"@type\":\"jar:http://${dec_ip}:${protected_listener_port}/probe!/Probe\"}"
stage1_protected_status="$(send_json "$protected_port" "$stage1_protected_payload" "${protected_dir}/stage1.response")"
wait "$protected_listener_pid"
if ! grep -q '^TIMEOUT ' "$protected_listener"; then
  cat "$protected_listener" >&2 || true
  cat "${protected_dir}/stage1.response" >&2 || true
  echo "protected Fastjson 1.2.83 still performed an outbound jar:http request" >&2
  exit 1
fi
if [[ "$stage1_protected_status" =~ ^2 ]]; then
  cat "${protected_dir}/stage1.response" >&2 || true
  echo "protected Fastjson 1.2.83 stage-1 probe unexpectedly returned ${stage1_protected_status}" >&2
  exit 1
fi
if ! grep -q '"hook":"ParserConfig.checkAutoType.getResourceAsStream".*"algorithm":"java8_deserialization_fastjson_resource_url".*"action":"block"' "$protected_log"; then
  cat "$protected_log" >&2
  echo "missing java8_deserialization_fastjson_resource_url block event for Fastjson 1.2.83 stage-1" >&2
  exit 1
fi

# Stage 2: cached file-descriptor class-resource lookup (jar:file:/proc/self/fd/N and /dev/fd/N)
# is also blocked at ParserConfig.checkAutoType.getResourceAsStream.
before_blocks="$(grep -c '"algorithm":"java8_deserialization_fastjson_resource_url".*"action":"block"' "$protected_log" || true)"
stage2_status="$(send_json "$protected_port" '{"@type":"jar:file:/proc/self/fd/3!/Probe"}' "${protected_dir}/stage2-proc.response")"
if [[ "$stage2_status" =~ ^2 ]]; then
  cat "${protected_dir}/stage2-proc.response" >&2 || true
  echo "protected Fastjson 1.2.83 stage-2 /proc/self/fd probe unexpectedly returned ${stage2_status}" >&2
  exit 1
fi
stage2_dev_status="$(send_json "$protected_port" '{"@type":"jar:file:/dev/fd/3!/Probe"}' "${protected_dir}/stage2-dev.response")"
if [[ "$stage2_dev_status" =~ ^2 ]]; then
  cat "${protected_dir}/stage2-dev.response" >&2 || true
  echo "protected Fastjson 1.2.83 stage-2 /dev/fd probe unexpectedly returned ${stage2_dev_status}" >&2
  exit 1
fi
after_blocks="$(grep -c '"algorithm":"java8_deserialization_fastjson_resource_url".*"action":"block"' "$protected_log" || true)"
if (( after_blocks < before_blocks + 2 )); then
  cat "$protected_log" >&2
  echo "expected stage-2 proc/dev fd resource probes to emit two additional block events (before=${before_blocks}, after=${after_blocks})" >&2
  exit 1
fi

# Confirm healthy normal traffic still succeeds with zero new detections after blocking.
post_benign_status="$(send_json "$protected_port" '{"name":"post-check","age":30}' "${protected_dir}/post-benign.response")"
if [[ "$post_benign_status" != "200" ]] || ! grep -Fq '"post-check"' "${protected_dir}/post-benign.response"; then
  cat "${protected_dir}/post-benign.response" >&2 || true
  echo "protected Fastjson 1.2.83 benign POST after block failed; status=${post_benign_status}" >&2
  exit 1
fi
final_blocks="$(grep -c '"event":"ohmyrasp-detection"' "$protected_log" || true)"
if (( final_blocks != after_blocks )); then
  cat "$protected_log" >&2
  echo "protected Fastjson 1.2.83 post-check benign POST produced an unexpected detection" >&2
  exit 1
fi

echo "vulhub Fastjson 1.2.83 jar-protocol Java8 acceptance passed"
