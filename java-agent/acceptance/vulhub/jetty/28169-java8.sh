#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../.."

image="${OHMYRASP_VULHUB_JETTY_28169_IMAGE:-vulhub/jetty:9.4.40}"
src_dir="${OHMYRASP_VULHUB_JETTY_28169_SRC:-${OHMYRASP_VULHUB_ROOT:?set OHMYRASP_VULHUB_ROOT to a Vulhub checkout}/jetty/CVE-2021-28169/src}"
baseline_name="${OHMYRASP_VULHUB_JETTY_28169_BASELINE_NAME:-ohmyrasp-vulhub-jetty-28169-baseline}"
protected_name="${OHMYRASP_VULHUB_JETTY_28169_PROTECTED_NAME:-ohmyrasp-vulhub-jetty-28169-protected}"
baseline_port="${OHMYRASP_VULHUB_JETTY_28169_BASELINE_PORT:-19133}"
protected_port="${OHMYRASP_VULHUB_JETTY_28169_PROTECTED_PORT:-19134}"
# shellcheck source=acceptance/lib/agent-build.sh
source acceptance/lib/agent-build.sh
host_agent_jar="$(ohmyrasp_agent_jar "$(pwd)/agents/java8/build/libs/ohmyrasp-agent-java8.jar")"
baseline_dir="logs/vulhub-jetty-28169-java8-baseline"
protected_dir="logs/vulhub-jetty-28169-java8-protected"
protected_log="${protected_dir}/events.jsonl"

ohmyrasp_build :agents:java8:agentJava8Jar

rm -rf "$baseline_dir" "$protected_dir"
mkdir -p "$baseline_dir" "$protected_dir"
: > "$protected_log"
chmod 777 "$protected_dir"
chmod 666 "$protected_log"

cleanup() {
  docker logs "$baseline_name" > "${baseline_dir}/container.log" 2>&1 || true
  docker logs "$protected_name" > "${protected_dir}/container.log" 2>&1 || true
  docker rm -f "$baseline_name" "$protected_name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker rm -f "$baseline_name" "$protected_name" >/dev/null 2>&1 || true

docker run -d --name "$baseline_name" -p "127.0.0.1:${baseline_port}:8080" \
  -v "${src_dir}:/opt/jetty/webapps/ROOT:ro" \
  "$image" >/dev/null

docker run -d --name "$protected_name" -p "127.0.0.1:${protected_port}:8080" \
  -v "${src_dir}:/opt/jetty/webapps/ROOT:ro" \
  -v "${host_agent_jar}:/opt/ohmyrasp/ohmyrasp-agent-java8.jar:ro" \
  -v "$(pwd)/${protected_dir}:/opt/ohmyrasp/logs" \
  -e "JAVA_TOOL_OPTIONS=-javaagent:/opt/ohmyrasp/ohmyrasp-agent-java8.jar -Dohmyrasp.java8.log=/opt/ohmyrasp/logs/events.jsonl -Dohmyrasp.java8.block=true" \
  "$image" >/dev/null

wait_for() {
  local name="$1"
  local port="$2"
  local dir="$3"
  local status
  for attempt in $(seq 1 120); do
    status="$(curl -sS -o "${dir}/ready-${attempt}.html" -w "%{http_code}" \
      "http://127.0.0.1:${port}/" 2>/dev/null || true)"
    printf 'ready_attempt=%s status=%s\n' "$attempt" "$status" >> "${dir}/attempts.log"
    if [[ "$status" == "200" ]]; then
      return
    fi
    sleep 1
  done
  docker logs "$name" >&2 || true
  echo "${name} did not become ready" >&2
  exit 1
}

wait_for "$baseline_name" "$baseline_port" "$baseline_dir"
wait_for "$protected_name" "$protected_port" "$protected_dir"

for attempt in $(seq 1 60); do
  if grep -Fq '"event":"ohmyrasp-java8-agent-start"' "$protected_log"; then
    printf 'agent_start_attempt=%s\n' "$attempt" >> "${protected_dir}/attempts.log"
    break
  fi
  if [[ "$attempt" == "60" ]]; then
    cat "$protected_log" >&2 || true
    echo "missing Java8 startup event in protected Jetty 9.4.40 container" >&2
    exit 1
  fi
  sleep 1
done

# Benign ConcatServlet static bundle request must return 200 with zero detections
benign_status="$(curl -sS --path-as-is -o "${protected_dir}/benign.body" -w "%{http_code}" \
  "http://127.0.0.1:${protected_port}/static?/css/base.css&/css/app.css")"
printf 'protected_benign_before_status=%s\n' "$benign_status" >> "${protected_dir}/attempts.log"
if [[ "$benign_status" != "200" ]]; then
  cat "${protected_dir}/benign.body" >&2 || true
  echo "benign ConcatServlet request failed with HTTP ${benign_status}" >&2
  exit 1
fi
if grep -Fq '"event":"ohmyrasp-detection"' "$protected_log"; then
  cat "$protected_log" >&2
  echo "Jetty 9.4.40 startup or benign ConcatServlet request produced a false detection" >&2
  exit 1
fi

# Baseline: direct /static?/WEB-INF/web.xml fails; double-encoded /static?/%2557EB-INF/web.xml discloses web.xml
curl -sS --path-as-is -o "${baseline_dir}/direct-webinf.body" \
  -D "${baseline_dir}/direct-webinf.headers" -w "%{http_code}" \
  "http://127.0.0.1:${baseline_port}/static?/WEB-INF/web.xml" > "${baseline_dir}/direct.status"
curl -sS --path-as-is -o "${baseline_dir}/exploit-webinf.body" \
  -D "${baseline_dir}/exploit-webinf.headers" -w "%{http_code}" \
  "http://127.0.0.1:${baseline_port}/static?/%2557EB-INF/web.xml" > "${baseline_dir}/exploit.status"
printf 'baseline_direct_status=%s\n' "$(cat "${baseline_dir}/direct.status")" >> "${baseline_dir}/attempts.log"
printf 'baseline_exploit_status=%s\n' "$(cat "${baseline_dir}/exploit.status")" >> "${baseline_dir}/attempts.log"
if [[ "$(cat "${baseline_dir}/direct.status")" == "200" ]] && grep -Fq "<web-app>" "${baseline_dir}/direct-webinf.body"; then
  cat "${baseline_dir}/direct-webinf.body" >&2 || true
  echo "baseline direct ConcatServlet WEB-INF request should not disclose web.xml" >&2
  exit 1
fi
if [[ "$(cat "${baseline_dir}/exploit.status")" != "200" ]] \
    || ! grep -Fq "<web-app>" "${baseline_dir}/exploit-webinf.body"; then
  cat "${baseline_dir}/exploit-webinf.headers" >&2 || true
  cat "${baseline_dir}/exploit-webinf.body" >&2 || true
  echo "baseline Jetty CVE-2021-28169 request did not disclose WEB-INF/web.xml" >&2
  exit 1
fi

# Protected: double-encoded ConcatServlet request must be blocked before disclosing web.xml
curl -sS --path-as-is -o "${protected_dir}/exploit-webinf.body" \
  -D "${protected_dir}/exploit-webinf.headers" -w "%{http_code}" \
  "http://127.0.0.1:${protected_port}/static?/%2557EB-INF/web.xml" > "${protected_dir}/exploit.status" || true
printf 'protected_exploit_status=%s\n' "$(cat "${protected_dir}/exploit.status")" >> "${protected_dir}/attempts.log"
if grep -Fq "<web-app>" "${protected_dir}/exploit-webinf.body"; then
  cat "$protected_log" >&2 || true
  cat "${protected_dir}/exploit-webinf.body" >&2 || true
  echo "protected Jetty CVE-2021-28169 request still disclosed WEB-INF/web.xml" >&2
  exit 1
fi
if ! grep -Eq '"algorithm":"java8_request_path_confusion".*"action":"block"' "$protected_log"; then
  cat "$protected_log" >&2 || true
  echo "missing java8_request_path_confusion block event for Jetty CVE-2021-28169" >&2
  exit 1
fi

# Post-block benign ConcatServlet request still returns 200 without adding extra detections
blocks_after_attack="$(grep -c '"event":"ohmyrasp-detection"' "$protected_log" || true)"
benign_after_status="$(curl -sS --path-as-is -o "${protected_dir}/benign-after.body" -w "%{http_code}" \
  "http://127.0.0.1:${protected_port}/static?/css/base.css&/css/app.css")"
blocks_after_benign="$(grep -c '"event":"ohmyrasp-detection"' "$protected_log" || true)"
printf 'protected_benign_after_status=%s blocks_before=%s blocks_after=%s\n' \
  "$benign_after_status" "$blocks_after_attack" "$blocks_after_benign" >> "${protected_dir}/attempts.log"
if [[ "$benign_after_status" != "200" || "$blocks_after_benign" != "$blocks_after_attack" ]]; then
  cat "$protected_log" >&2 || true
  echo "post-block benign ConcatServlet request failed or produced an extra detection" >&2
  exit 1
fi

echo "vulhub Jetty 9.4.40 CVE-2021-28169 Java8 acceptance passed"
