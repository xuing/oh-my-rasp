#!/usr/bin/env bash
# What an acceptance script demands of the agent's event log: the attack was blocked, by a rule the script names.
# Source this file; do not run it:
#
#   source acceptance/lib/events.sh
#   ohmyrasp_expect_block "$protected_log" "Struts2 S2-001" \
#     java8_request_expression_parameter java8_command_execution_exploit_primitive
#
# Name first the rule that stops the attack today. Name a later rule too only when it is a second line against
# the same attack. A block by any other rule does not count: it may have stopped another request, such as the
# login before the exploit, and then the exploit was never sent.

# Print which of the named rules blocked first. Fail when the log has no block event of any of them.
#   ohmyrasp_blocked_by <event log> <rule id>...
ohmyrasp_blocked_by() {
  local log=$1 rules event
  shift
  rules=$(IFS='|'; printf '%s' "$*")
  event=$(grep -m1 -oE "\"algorithm\":\"(${rules})\".*\"action\":\"block\"" "$log" 2>/dev/null) || return 1
  event=${event#\"algorithm\":\"}
  printf '%s\n' "${event%%\"*}"
}

# End the script, with the log on stderr, unless one of the named rules blocked the attack. The agent writes its
# log on a thread of its own, so wait for the event: up to OHMYRASP_BLOCK_WAIT seconds (default 30).
#   ohmyrasp_expect_block <event log> <attack> <rule id>...
ohmyrasp_expect_block() {
  local log=$1 attack=$2 rule waited
  shift 2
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
