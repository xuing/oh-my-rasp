#!/usr/bin/env bash
# Questions about containers. Source this file; do not run it:
#
#   source acceptance/lib/containers.sh
#   ohmyrasp_running "$name" || { docker logs "$name" >&2; exit 1; }

# True while the container of exactly this name runs.
#   ohmyrasp_running <container>
ohmyrasp_running() {
  [[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" == true ]]
}
