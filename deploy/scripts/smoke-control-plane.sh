#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [[ -f "$REPO_ROOT/.env" ]]; then
  set -a
  # shellcheck source=/dev/null
  source "$REPO_ROOT/.env"
  set +a
fi

API_URL="${API_URL:-http://localhost:${API_PORT:-18090}}"
WEB_URL="${WEB_URL:-http://localhost:${WEB_PORT:-18091}}"
ADMIN_EMAIL="${ADMIN_EMAIL:-${OHMYRASP_BOOTSTRAP_ADMIN_EMAIL:-admin@ohmyrasp.local}}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-${OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD:-change-me}}"

# A server with a scrape token answers /metrics to nobody else.
metrics_auth=()
if [[ -n "${OHMYRASP_METRICS_TOKEN:-}" ]]; then
  metrics_auth=(-H "Authorization: Bearer $OHMYRASP_METRICS_TOKEN")
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

json_get() {
  local file="$1"
  local expr="$2"
  python3 - "$file" "$expr" <<'PY'
import json
import sys

path = sys.argv[2].split(".")
with open(sys.argv[1], encoding="utf-8") as handle:
    value = json.load(handle)
for part in path:
    if part.isdigit():
        value = value[int(part)]
    else:
        value = value[part]
if isinstance(value, (dict, list)):
    print(json.dumps(value, separators=(",", ":")))
else:
    print(value)
PY
}

request_json() {
  local method="$1"
  local path="$2"
  local output="$3"
  local body=""
  shift 3
  if [[ $# -gt 0 ]]; then
    body="$1"
    shift
  fi

  if [[ -n "$body" ]]; then
    curl -fsS -X "$method" "$API_URL$path" \
      -H "Accept: application/json" \
      -H "Content-Type: application/json" \
      "$@" \
      --data "$body" \
      > "$output"
  else
    curl -fsS -X "$method" "$API_URL$path" \
      -H "Accept: application/json" \
      "$@" \
      > "$output"
  fi
}

require_non_empty() {
  local label="$1"
  local value="$2"
  if [[ -z "$value" || "$value" == "null" ]]; then
    echo "missing $label" >&2
    exit 1
  fi
}

wait_for_url() {
  local label="$1"
  local url="$2"
  local output="$3"

  for attempt in {1..60}; do
    if curl -fsS "$url" > "$output"; then
      return 0
    fi
    sleep 2
  done

  echo "timed out waiting for $label at $url" >&2
  return 1
}

wait_for_url_matching() {
  local label="$1"
  local url="$2"
  local pattern="$3"
  local output="$4"
  shift 4

  for attempt in {1..60}; do
    if curl -fsS "$@" "$url" > "$output" && grep -Eq "$pattern" "$output"; then
      return 0
    fi
    sleep 2
  done

  echo "timed out waiting for $label at $url to match: $pattern" >&2
  if [[ -s "$output" ]]; then
    echo "last response from $label:" >&2
    sed -n '1,40p' "$output" >&2 || true
  fi
  return 1
}

echo "Checking health endpoints"
wait_for_url "API health" "$API_URL/healthz" "$tmp_dir/health.json"
wait_for_url "API readiness" "$API_URL/readyz" "$tmp_dir/ready.json"
wait_for_url_matching "API metrics" "$API_URL/metrics" "ohmyrasp_api_up 1" "$tmp_dir/metrics-ready.txt" "${metrics_auth[@]}"
wait_for_url_matching "web console" "$WEB_URL/" "<title>OhMyRASP" "$tmp_dir/web.html"

echo "Logging in"
request_json POST /api/v1/auth/login "$tmp_dir/login.json" "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\"}"
token="$(json_get "$tmp_dir/login.json" session.token)"
require_non_empty "session token" "$token"
auth=(-H "Authorization: Bearer $token")

request_json GET /api/v1/me "$tmp_dir/me.json" "" "${auth[@]}"
require_non_empty "current user" "$(json_get "$tmp_dir/me.json" user.email)"
# The settings and the audit log are the installation's own: read them, never
# change them, so the script is safe against an installation in use. Signing in
# above wrote an auth.login entry, so the log is never empty.
request_json GET /api/v1/system-settings "$tmp_dir/system-settings.json" "" "${auth[@]}"
if ! python3 -c 'import json, sys; sys.exit(0 if isinstance(json.load(open(sys.argv[1])), dict) else 1)' "$tmp_dir/system-settings.json"; then
  echo "system settings are not a JSON object" >&2
  exit 1
fi
request_json GET "/api/v1/audit-logs?action=auth.login&limit=1" "$tmp_dir/audit-logins.json" "" "${auth[@]}"
audit_entry_id="$(json_get "$tmp_dir/audit-logins.json" items.0.id)"
require_non_empty "sign-in audit entry" "$audit_entry_id"
request_json GET "/api/v1/audit-logs/$audit_entry_id" "$tmp_dir/audit-entry.json" "" "${auth[@]}"
if [[ "$(json_get "$tmp_dir/audit-entry.json" id)" != "$audit_entry_id" ]]; then
  echo "audit entry $audit_entry_id did not open by its id" >&2
  exit 1
fi

suffix="$(date -u +%Y%m%d%H%M%S)"
app_name="Smoke App $suffix"

echo "Creating application, environment, policy, and Agent"
request_json POST /api/v1/applications "$tmp_dir/app.json" "{\"name\":\"$app_name\",\"description\":\"Disposable smoke-test application\"}" "${auth[@]}"
app_id="$(json_get "$tmp_dir/app.json" application.id)"
app_secret="$(json_get "$tmp_dir/app.json" secret)"
require_non_empty "application id" "$app_id"
require_non_empty "application secret" "$app_secret"

request_json POST "/api/v1/applications/$app_id/environments" "$tmp_dir/env.json" '{"name":"smoke","kind":"test"}' "${auth[@]}"
env_id="$(json_get "$tmp_dir/env.json" id)"
require_non_empty "environment id" "$env_id"

request_json POST "/api/v1/applications/$app_id/secret/rotate" "$tmp_dir/app-secret.json" '{"expected_secret_version":1}' "${auth[@]}"
app_secret="$(json_get "$tmp_dir/app-secret.json" secret)"
require_non_empty "rotated application secret" "$app_secret"
app_auth=(-H "X-OhMyRasp-App-ID: $app_id" -H "X-OhMyRasp-App-Secret: $app_secret")

request_json POST /api/v1/policies "$tmp_dir/policy.json" "{\"name\":\"Smoke Policy $suffix\",\"description\":\"Disposable smoke-test policy\",\"rules\":[{\"name\":\"Block SQL smoke\",\"hook\":\"sql\",\"algorithm\":\"sql_userinput\",\"action\":\"block\",\"severity\":\"high\",\"expression\":\"' OR '1'='1\",\"tags\":[\"smoke\"],\"description\":\"Smoke test rule\"}]}" "${auth[@]}"
policy_id="$(json_get "$tmp_dir/policy.json" id)"
require_non_empty "policy id" "$policy_id"

# Versions are immutable: an edit is a new version, assigned to take effect.
request_json POST "/api/v1/policies/$policy_id/versions" "$tmp_dir/policy-version.json" '{"based_on_latest":1,"rules":[{"name":"Block SQL smoke edited","hook":"sql","algorithm":"sql_userinput","action":"block","severity":"high","expression":"'\'' OR '\''1'\''='\''1","tags":["smoke","edited"],"description":"Smoke test edited rule"}],"note":"Smoke edit"}' "${auth[@]}"
policy_version="$(json_get "$tmp_dir/policy-version.json" version)"
if [[ "$policy_version" != "2" ]]; then
  echo "editing the policy's rules did not create version 2 (got $policy_version)" >&2
  exit 1
fi
request_json GET "/api/v1/policy-assignments?application_id=$app_id" "$tmp_dir/assignments.json" "" "${auth[@]}"
assignment_revision="$(json_get "$tmp_dir/assignments.json" revision)"
request_json POST /api/v1/policy-assignments "$tmp_dir/assignment.json" '{"scope":{"kind":"application","application_id":"'"$app_id"'"},"action":"assign","policy_id":"'"$policy_id"'","version":'"$policy_version"',"expected_revision":'"$assignment_revision"'}' "${auth[@]}"

request_json POST /api/v1/agents/register "$tmp_dir/agent.json" '{"environment_id":"'"$env_id"'","hostname":"smoke-agent-1","runtime":"java","version":"1.0.0"}' \
  -H "X-OhMyRasp-App-ID: $app_id" \
  -H "X-OhMyRasp-App-Secret: $app_secret"
agent_id="$(json_get "$tmp_dir/agent.json" id)"
require_non_empty "agent id" "$agent_id"

request_json POST "/api/v1/agents/$agent_id/heartbeat" "$tmp_dir/heartbeat.json" '{"status":"online"}' "${app_auth[@]}"
request_json GET "/api/v1/agents/$agent_id/policy" "$tmp_dir/agent-policy.json" "" "${app_auth[@]}"
if [[ "$(json_get "$tmp_dir/agent-policy.json" policy_id)" != "$policy_id" || "$(json_get "$tmp_dir/agent-policy.json" version)" != "$policy_version" ]]; then
  echo "the agent did not pull the assigned policy version" >&2
  exit 1
fi

echo "Ingesting event and dependency telemetry"
request_json POST /api/v1/events/attack "$tmp_dir/event.json" '{"application_id":"'"$app_id"'","environment_id":"'"$env_id"'","agent_id":"'"$agent_id"'","policy_id":"'"$policy_id"'","policy_version":'"$policy_version"',"hook":"sql","algorithm":"sql_userinput","severity":"critical","message":"Smoke SQL tautology blocked","attributes":{"path":"/smoke"}}' "${app_auth[@]}"
request_json POST /api/v1/events/hook "$tmp_dir/hook-event.json" '{"application_id":"'"$app_id"'","environment_id":"'"$env_id"'","agent_id":"'"$agent_id"'","policy_id":"'"$policy_id"'","policy_version":'"$policy_version"',"hook":"servlet","algorithm":"request_trace","severity":"low","message":"Smoke Hook event","attributes":{"latency_us":1200}}' "${app_auth[@]}"
request_json POST /api/v1/events/performance "$tmp_dir/performance-event.json" '{"application_id":"'"$app_id"'","environment_id":"'"$env_id"'","agent_id":"'"$agent_id"'","policy_id":"'"$policy_id"'","policy_version":'"$policy_version"',"hook":"sql","algorithm":"overhead_sample","severity":"low","message":"Smoke performance sample","attributes":{"cpu_overhead_pct":1.2}}' "${app_auth[@]}"
request_json POST /api/v1/events/crash "$tmp_dir/crash-event.json" '{"application_id":"'"$app_id"'","environment_id":"'"$env_id"'","agent_id":"'"$agent_id"'","policy_id":"'"$policy_id"'","policy_version":'"$policy_version"',"hook":"transform","algorithm":"crash_report","severity":"high","message":"Smoke crash report","attributes":{"exception":"SmokeException"}}' "${app_auth[@]}"
# Each event is read back by the id its ingestion answered, and must carry
# the policy version the agent pulled.
for event in attack:event hook:hook-event performance:performance-event crash:crash-event; do
  event_type="${event%%:*}"
  ingested="$tmp_dir/${event#*:}.json"
  event_id="$(json_get "$ingested" id)"
  require_non_empty "$event_type event id" "$event_id"
  request_json GET "/api/v1/events/$event_id" "$tmp_dir/$event_type-read.json" "" "${auth[@]}"
  if [[ "$(json_get "$tmp_dir/$event_type-read.json" type)" != "$event_type" \
    || "$(json_get "$tmp_dir/$event_type-read.json" policy.policy_id)" != "$policy_id" \
    || "$(json_get "$tmp_dir/$event_type-read.json" policy.version)" != "$policy_version" ]]; then
    echo "the $event_type event $event_id was not stored as a $event_type event of policy $policy_id version $policy_version" >&2
    exit 1
  fi
done
attack_event_id="$(json_get "$tmp_dir/event.json" id)"
request_json POST /api/v1/events/recycle-bin/delete "$tmp_dir/event-recycle-delete.json" '{"ids":["'"$attack_event_id"'"]}' "${auth[@]}"
if [[ "$(json_get "$tmp_dir/event-recycle-delete.json" ids.0)" != "$attack_event_id" ]]; then
  echo "event recycle delete did not report the deleted event" >&2
  exit 1
fi
request_json GET "/api/v1/events?deleted=true&type=attack&application_id=$app_id&limit=1" "$tmp_dir/event-recycle-bin.json" "" "${auth[@]}"
if [[ "$(json_get "$tmp_dir/event-recycle-bin.json" items.0.id)" != "$attack_event_id" ]]; then
  echo "event recycle bin did not contain deleted event" >&2
  exit 1
fi
request_json POST /api/v1/events/recycle-bin/restore "$tmp_dir/event-recycle-restore.json" '{"ids":["'"$attack_event_id"'"]}' "${auth[@]}"
if [[ "$(json_get "$tmp_dir/event-recycle-restore.json" ids.0)" != "$attack_event_id" ]]; then
  echo "event recycle restore did not report the restored event" >&2
  exit 1
fi
request_json GET "/api/v1/events/facets?application_id=$app_id" "$tmp_dir/event-facets.json" "" "${auth[@]}"
if [[ "$(json_get "$tmp_dir/event-facets.json" total)" != "4" ]]; then
  echo "event facets did not count the four ingested events" >&2
  exit 1
fi
request_json POST /api/v1/dependencies "$tmp_dir/dependency.json" '{"application_id":"'"$app_id"'","agent_id":"'"$agent_id"'","name":"smoke-lib","version":"1.0.0","ecosystem":"maven","package_path":"com/example/smoke-lib/1.0.0/smoke-lib-1.0.0.jar","licenses":["Apache-2.0"],"vulnerabilities":[{"id":"CVE-2026-SMOKE","severity":"critical","cvss":9.1,"known_exploited":true,"fixed_version":"1.0.1"}]}' "${app_auth[@]}"
request_json GET "/api/v1/dependencies?application_id=$app_id&environment_id=$env_id&q=smoke-lib&ecosystem=maven&min_severity=critical&limit=1" "$tmp_dir/dependency-filtered.json" "" "${auth[@]}"
require_non_empty "filtered dependency" "$(json_get "$tmp_dir/dependency-filtered.json" items.0.id)"
require_non_empty "filtered dependency package path" "$(json_get "$tmp_dir/dependency-filtered.json" items.0.package_path)"
require_non_empty "filtered dependency vulnerability" "$(json_get "$tmp_dir/dependency-filtered.json" items.0.vulnerabilities.0.id)"
request_json POST /api/v1/baseline-findings "$tmp_dir/baseline.json" '{"application_id":"'"$app_id"'","environment_id":"'"$env_id"'","agent_id":"'"$agent_id"'","check_id":"jvm.security_manager","title":"JVM security manager disabled","category":"runtime","severity":"medium","status":"warning","resource":"'"$agent_id"'","remediation":"Enable explicit policy controls before production rollout.","attributes":{"runtime":"java"}}' "${app_auth[@]}"
request_json GET "/api/v1/baseline-findings?application_id=$app_id&environment_id=$env_id&severity=medium&status=warning&q=jvm.security&limit=1" "$tmp_dir/baseline-filtered.json" "" "${auth[@]}"
require_non_empty "filtered baseline finding" "$(json_get "$tmp_dir/baseline-filtered.json" items.0.id)"
require_non_empty "filtered baseline check" "$(json_get "$tmp_dir/baseline-filtered.json" items.0.check_id)"
request_json GET "/api/v1/baseline-checks?application_id=$app_id&environment_id=$env_id" "$tmp_dir/baseline-checks.json" "" "${auth[@]}"
if [[ "$(json_get "$tmp_dir/baseline-checks.json" items.0.warning)" != "1" ]]; then
  echo "baseline checks did not count the ingested warning" >&2
  exit 1
fi
request_json GET "/api/v1/analytics/observability?application_id=$app_id&environment_id=$env_id" "$tmp_dir/observability-filtered.json" "" "${auth[@]}"
request_json POST /api/v1/maintenance/cleanup "$tmp_dir/maintenance-cleanup-preview.json" '{"scope":"application","classes":["events","dependencies","baseline_findings","alert_deliveries"],"application_id":"'"$app_id"'","before":"1970-01-01T00:00:00Z","dry_run":true}' "${auth[@]}"
if [[ "$(json_get "$tmp_dir/maintenance-cleanup-preview.json" dry_run)" != "True" && "$(json_get "$tmp_dir/maintenance-cleanup-preview.json" dry_run)" != "true" ]]; then
  echo "maintenance cleanup preview did not run in dry-run mode" >&2
  exit 1
fi
request_json POST /api/v1/maintenance/cleanup "$tmp_dir/maintenance-cleanup-apply.json" '{"scope":"application","classes":["events","dependencies","baseline_findings","alert_deliveries"],"application_id":"'"$app_id"'","before":"1970-01-01T00:00:00Z","dry_run":false,"confirmation":"DELETE"}' "${auth[@]}"

echo "Checking authenticated read routes"
for route in \
  /api/v1/applications \
  /api/v1/agents \
  /api/v1/policies \
  /api/v1/events \
  /api/v1/events/facets \
  /api/v1/dependencies \
  /api/v1/baseline-findings \
  /api/v1/analytics/overview \
  /api/v1/analytics/observability \
  /api/v1/system-settings \
  /api/v1/alert-rules \
  /api/v1/alert-deliveries \
  /api/v1/audit-logs \
  /api/v1/users
do
  request_json GET "$route" "$tmp_dir/$(echo "$route" | tr / _).json" "" "${auth[@]}"
done

echo "Checking operational metrics"
curl -fsS "${metrics_auth[@]}" "$API_URL/metrics" > "$tmp_dir/metrics.txt"
grep -q "ohmyrasp_agents_total" "$tmp_dir/metrics.txt"
grep -q "ohmyrasp_agent_last_seen_timestamp_seconds" "$tmp_dir/metrics.txt"
grep -q "ohmyrasp_event_ingest_lag_seconds" "$tmp_dir/metrics.txt"
grep -q "ohmyrasp_policy_pull_latency_seconds_count" "$tmp_dir/metrics.txt"

echo "Smoke test passed"
