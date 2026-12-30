#!/usr/bin/env bash
# Questions about containers and ports. Source this file; do not run it:
#
#   source acceptance/lib/containers.sh
#   ohmyrasp_running "$name" || { docker logs "$name" >&2; exit 1; }

# True while the container of exactly this name runs.
#   ohmyrasp_running <container>
ohmyrasp_running() {
  [[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" == true ]]
}

# Waits until something on this machine listens on the port. Call it after a listener was started in the background: an attack
# that comes before is refused, which looks like a program that is not vulnerable. It leaves $! alone.
#   ohmyrasp_listening <port>
ohmyrasp_listening() {
  local listens
  printf -v listens ':%04X 00000000:0000 0A' "$1"
  for _ in {1..100}; do
    if grep -q "$listens" /proc/net/tcp; then return; fi
    sleep 0.1
  done
  echo "nobody listens on port $1" >&2
  return 1
}
