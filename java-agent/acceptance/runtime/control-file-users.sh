#!/usr/bin/env bash
# Whether the agent blocks as the daemon says, for the users that the two may run as and with the default files in /tmp.
# A small program decodes the input of Java2Shell (docs/tutorial-block-java2shell.md) under a daemon in block mode.
#
#   java-agent/acceptance/runtime/control-file-users.sh
set -euo pipefail

cd "$(dirname "$0")/../.."

# shellcheck source=acceptance/lib/agent-build.sh
source acceptance/lib/agent-build.sh
agent_jar="$(ohmyrasp_agent_jar "$(pwd)/agents/all/build/libs/ohmyrasp-agent-all.jar")"
ohmyrasp_build :agents:all:agentAllJar
java_image="$(ohmyrasp_gradle_image)"
daemon_image=ohmyrasp-daemon:users-check
docker build -q -t "$daemon_image" ../daemon >/dev/null

work="$(mktemp -d)"
name="ohmyrasp-users-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm -f "$name-tmp" "$name-own" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

chmod 755 "$work"
cat > "$work/Decode.java" <<'JAVA'
public class Decode {
  public static void main(String[] args) {
    try {
      java.util.Base64.getDecoder().decode("A".repeat(65) + "=");
    } catch (RuntimeException refused) {
      System.out.println("answer: " + refused.getClass().getSimpleName());
    }
  }
}
JAVA

application=1001:1001
failed=0

# try <what> <user of the daemon> <control file> <blocked|recorded> [setting of the daemon]
try() {
  local what=$1 user=$2 control=$3 expected=$4 setting=${5:-OHMYRASP_UNUSED=} output answer
  docker volume create "$name-tmp" >/dev/null
  docker volume create "$name-own" >/dev/null
  # A file that an earlier release left behind: nobody but its owner can read it.
  docker run --rm --user 0 --entrypoint sh -v "$name-tmp:/tmp" -v "$name-own:/own" "$daemon_image" -c \
    "chmod 1777 /tmp && chown $user /own && chmod 755 /own && umask 077 && echo '{\"mode\":\"block\"}' > $control && chown $user $control"
  docker run -d --name "$name" --user "$user" --network none -v "$name-tmp:/tmp" -v "$name-own:/own" -e "$setting" \
    "$daemon_image" --control "$control" --default-mode block --decision-bind none >/dev/null
  for _ in {1..100}; do
    # The daemon has written the file again once its backup is there.
    if docker exec --user 0 "$name" test -f "$control.bak"; then break; fi
    sleep 0.1
  done
  output="$(docker run --rm --user "$application" --network none -v "$name-tmp:/tmp" -v "$name-own:/own" \
    -v "$agent_jar:/agent.jar:ro" -v "$work:/work:ro" "$java_image" \
    java -javaagent:/agent.jar "-Dohmyrasp.control=$control" /work/Decode.java 2>&1)"
  answer=recorded
  if [[ "$output" == *"answer: OhMyRaspBlockException"* ]]; then answer=blocked; fi
  if [[ "$output" != *"answer: "* || "$answer" != "$expected" ]]; then
    printf 'FAILED %s: %s, expected %s\n%s\n' "$what" "$answer" "$expected" "$output" >&2
    docker logs "$name" >&2
    failed=1
  else
    printf 'ok     %s: %s\n' "$what" "$answer"
  fi
  docker rm -f "$name" >/dev/null
  docker volume rm "$name-tmp" "$name-own" >/dev/null
}

try "daemon as root" 0:0 /tmp/ohmyrasp-control.json blocked
try "daemon as root, in a directory of its own" 0:0 /own/control.json blocked
try "daemon as the user of the application" "$application" /tmp/ohmyrasp-control.json blocked
try "daemon as another user, in a directory of its own" 10001:10001 /own/control.json blocked OHMYRASP_DAEMON_CONTROL_FILE_MODE=0644
# Whoever can write into /tmp could have put the file there, so this has to stay as it is.
try "daemon as another user, in /tmp" 10001:10001 /tmp/ohmyrasp-control.json recorded OHMYRASP_DAEMON_CONTROL_FILE_MODE=0644
exit "$failed"
