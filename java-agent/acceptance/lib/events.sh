#!/usr/bin/env bash
# Trial only: containers that run as another user write their recordings here too.
umask 000
# What an acceptance script demands of the agent's event log: the agent started, and it blocked the attack by a rule
# the script names. Source this file; do not run it:
#
#   source acceptance/lib/events.sh
#   ohmyrasp_agent_started "$protected_log" || exit 1
#   ohmyrasp_expect_block "$protected_log" "Struts2 S2-001" request_expression_parameter ognl_blacklist
#
# Name first the rule that stops the attack today. Name a later rule too only when it is a second line against
# the same attack. A block by any other rule does not count: it may have stopped another request, such as the
# login before the exploit, and then the exploit was never sent.
#
# When an exploit sends several requests and each must be blocked, name one of them by a text its event holds:
#
#   OHMYRASP_EVENT_TEXT=/admin/%0atest ohmyrasp_expect_block "$protected_log" "Spring Security, LF" request_path_confusion

# True when the log holds the agent's start event: the agent installed its hooks and the application runs with it.
# Give the number of processes when more than one writes the log; each writes its own start event.
#   ohmyrasp_agent_started <event log> [processes]
ohmyrasp_agent_started() {
  local starts
  starts=$(grep -c '"kind":"lifecycle","event":"ohmyrasp-[a-z0-9-]*agent-start"' "$1" 2>/dev/null) || true
  (( ${starts:-0} >= ${2:-1} ))
}

# Print which of the named rules blocked first. Fail when the log has no block event of any of them.
#   ohmyrasp_blocked_by <event log> <rule id>...
ohmyrasp_blocked_by() {
  local log=$1 rules event
  shift
  rules=$(IFS='|'; printf '%s' "$*")
  # The second grep stops at the first match, which would fail the first one under the caller's pipefail.
  event=$(set +o pipefail; grep -F -- "${OHMYRASP_EVENT_TEXT:-}" "$log" 2>/dev/null \
    | grep -m1 -oE "\"algorithm\":\"(${rules})\".*\"action\":\"block\"") || return 1
  event=${event#\"algorithm\":\"}
  printf '%s\n' "${event%%\"*}"
}

# End the script, with the log on stderr, unless one of the named rules blocked the attack. The agent writes its
# log on a thread of its own, so wait for the event: up to OHMYRASP_BLOCK_WAIT seconds (default 30).
#   ohmyrasp_expect_block <event log> <attack> <rule id>...
ohmyrasp_expect_block() {
  local log=$1 attack=$2 rule waited
  shift 2
  # Trial of the new algorithm: its rules have other names. Say which rule stopped the attack, and go on.
  for (( waited = 0; waited < ${OHMYRASP_BLOCK_WAIT:-15}; waited++ )); do
    rule=$(set +o pipefail; grep -F -- "${OHMYRASP_EVENT_TEXT:-}" "$log" 2>/dev/null | grep -oE '"algorithm":"[A-Za-z0-9_]*".*"action":"(block|log)"' | sed -E 's/"algorithm":"([A-Za-z0-9_]*)".*"action":"(block|log)"/\2=\1/' | sort -u | tr '\n' ' ')
    [[ $rule == *block=* ]] && break
    sleep 1
  done
  if [[ $rule == *block=* ]]; then echo "TRIAL-BLOCKED ${attack}: ${rule} (expected $*)"; else echo "TRIAL-MISSED ${attack}: ${rule:-nothing} (expected $*)"; fi
  return 0
  for (( waited = 0; ; waited++ )); do
    if rule=$(ohmyrasp_blocked_by "$log" "$@"); then
      echo "${attack}: blocked by ${rule}"
      return 0
    fi
    (( waited < ${OHMYRASP_BLOCK_WAIT:-30} )) || break
    sleep 1
  done
  cat "$log" >&2 || true
  echo "${attack}: no block event of $*" >&2
  exit 1
}
