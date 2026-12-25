#!/usr/bin/env bash
# Incremental check of the agent against the current checkout: the unit tests,
# the dynamic-call check and the benign corpus, once, on the build JDK; then
# packaged probes on each Java version named. Java versions and probes come from
# java-agent/probes/.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
registry="$root/probes/run.py"

usage() {
  cat <<USAGE
Usage: $0 [--line LINE[,LINE...]] [--tests GRADLE-TEST-FILTER] [PROBE|all [probe options]]

  --line   the Java versions to run the probes on, as java-agent/probes/lines.toml
           names them: java8, java11, java17, java21, java25 (default java25)
  --tests  run only the unit tests of the agent module that match this filter, for
           example '*FileAccessDetectorTest'
  PROBE    one packaged probe, or "all" for every probe that applies to the Java
           version. Without one, only the unit tests, the dynamic-call check and the
           benign corpus run, all on the build JDK.
           Options after PROBE go to the probe. A probe that records its result
           (--update) writes under \$PROBE_UPDATE_ROOT, and this script copies what
           it wrote into java-agent/ only when the whole run succeeds.

Probes:
USAGE
  python3 "$registry" list | sed 's/^/  /'
}

lines=java25
tests=""
while [[ "${1:-}" == -* ]]; do
  case "$1" in
    --line) lines=${2:?--line needs a value}; shift 2 ;;
    --tests) tests=${2:?--tests needs a value}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done
probe=${1:-}
if (( $# )); then shift; fi
selection=()
if [[ -n "$probe" && "$probe" != all ]]; then selection=("$probe"); fi
# Fail on an unknown Java version or probe before any container starts.
IFS=, read -r -a line_ids <<<"$lines"
for line in "${line_ids[@]}"; do
  python3 "$registry" plan --line "$line" "${selection[@]}" >/dev/null
done

gradle_image=$(awk '$1 == "FROM" && $2 ~ /^gradle:/ {print $2; exit}' "$root/Dockerfile")
image=ohmyrasp/probes:$(cat "$root/probes/Dockerfile" <(printf '%s' "$gradle_image") | sha256sum | cut -c1-12)
docker build -q --build-arg "GRADLE_IMAGE=$gradle_image" -t "$image" "$root/probes" >/dev/null

uid=$(id -u)
runtime_dir=${XDG_RUNTIME_DIR:-/run/user/$uid}
if [[ -d "$runtime_dir" && -O "$runtime_dir" && -w "$runtime_dir" ]]; then
  cache_base="$runtime_dir/ohmyrasp-agent-check"
else
  cache_base="${XDG_CACHE_HOME:-$HOME/.cache}/ohmyrasp-agent-check"
fi
checkout=$(printf '%s' "$root" | sha256sum | cut -c1-16)
state="${RASP_AGENT_CACHE:-$cache_base}/$checkout"
umask 077
mkdir -p "$state"
state=$(cd "$state" && pwd -P)
echo "Agent build cache: $state"
cache_relative=""
if [[ "$state" == "$root/"* ]]; then
  cache_relative=${state#"$root"/}
  cache_relative=${cache_relative%/*}
fi

# Keep this checkout's published jars stable while a probe is reading them.
exec 9>"$state/check.lock"
flock 9
# The checkout is read-only in the container. A probe that records its result writes it here,
# under the path it has in java-agent/, and it is copied back after a run that succeeded.
updates="$state/probe-updates"
rm -rf "$updates"
mkdir -p "$updates"
copy_probe_updates() {
  local status=$?
  [[ -n "$(ls -A "$updates")" ]] || return 0
  if (( status != 0 )); then
    # A failed run may be failing because it rejected the very result it staged (another result on
    # another JDK, a guard failing): that result must not replace the recorded baseline.
    echo "The run failed (exit $status), so nothing a probe recorded was copied into java-agent/." >&2
    echo "Staged, not copied: $updates" >&2
    (cd "$updates" && find . -type f | sed 's|^\./|  |') >&2
    return 0
  fi
  chmod -R u=rwX,go=rX "$updates"
  (umask 022; cp -R "$updates/." "$root/")
  (cd "$updates" && find . -type f | sed 's|^\./|Probe wrote java-agent/|')
}
trap copy_probe_updates EXIT
# The JDK's operating-system login asks for the name of the user it runs as. The image names its own users only, and
# a CI host's user id is not among them.
docker run --rm "$image" cat /etc/passwd >"$state/passwd"
if ! cut -d: -f3 "$state/passwd" | grep -qx "$uid"; then
  echo "probe:x:$uid:$(id -g):probe:/tmp:/bin/sh" >>"$state/passwd"
fi
container=(docker run --rm -i --read-only --tmpfs /tmp:rw,exec -u "$uid:$(id -g)"
  -e GRADLE_USER_HOME=/state/gradle -e PYTHONDONTWRITEBYTECODE=1 -e PROBE_UPDATE_ROOT=/probe-updates
  -e "CACHE_RELATIVE=$cache_relative" -e "TEST_FILTER=$tests" -e "LINES=$lines" -e "PROBE=$probe"
  -v "$root:/workspace:ro" -v "$state:/state" -v "$updates:/probe-updates"
  -v "$state/passwd:/etc/passwd:ro" -w /workspace)

"${container[@]}" "$image" bash -s -- "$@" <<'CONTAINER'
set -euo pipefail
# Gradle requires writable project directories. Stage source in memory while
# keeping persistent task outputs and dependency caches outside the checkout.
mkdir /tmp/project
exclude_state=()
if [[ -n "$CACHE_RELATIVE" ]]; then exclude_state=(--exclude="./$CACHE_RELATIVE"); fi
tar --format=posix --anchored --no-wildcards "${exclude_state[@]}" \
  --exclude=./build --exclude=./.gradle --exclude=./logs \
  --wildcards --no-wildcards-match-slash --exclude='./*/build' --exclude='./*/.gradle' \
  --exclude='./agents/*/build' --exclude='./agents/*/.gradle' --exclude='./playgrounds/*/build' --exclude='./playgrounds/*/.gradle' \
  -cf - . | tar -C /tmp/project -xf -
cd /tmp/project
cat >/tmp/build-output.gradle <<'GRADLE'
gradle.beforeProject { project ->
    def rel = project == project.rootProject ? project.name : project.path.replaceFirst(/^:/, "").replace(":", "/")
    project.layout.buildDirectory.set(new File("/state/build", rel))
}
GRADLE

registry=(python3 probes/run.py)
selection=()
if [[ -n "$PROBE" && "$PROBE" != all ]]; then selection=("$PROBE"); fi
IFS=, read -r -a line_ids <<<"$LINES"

if [[ -n "$TEST_FILTER" ]]; then
  # Gradle fails a test task in which the filter matches nothing, so it goes to the agent module only.
  tasks=(:agents:java21:test --tests "$TEST_FILTER")
else
  tasks=(:shared:test :agents:java21:test :agents:all:test)
fi
tasks+=(:agents:all:agentAllJar :agents:all:compileFpReport)
if [[ -n "$PROBE" ]]; then
  read -r -a probe_tasks < <("${registry[@]}" gradle-tasks --line "$LINES" "${selection[@]}")
  tasks+=("${probe_tasks[@]}")
fi
gradle --no-daemon --no-problems-report --configuration-cache \
  --project-cache-dir /state/project -I /tmp/build-output.gradle "${tasks[@]}"

python3 scripts/check-dynamic-calls.py --check --build-root /state/build
output=/state/build/agents/all
java -cp "$output/libs/ohmyrasp-agent-all.jar:$output/classes/fpReport" FpReport --check >/tmp/fp-report.md
grep -F '| **Overall**' /tmp/fp-report.md
if [[ -n "$PROBE" ]]; then
  "${registry[@]}" stage --build-root /state/build "${selection[@]}"
  for line in "${line_ids[@]}"; do
    jdk=${line#java}
    JAVA_HOME=/opt/jdk/$jdk PATH=/opt/jdk/$jdk/bin:$PATH \
      "${registry[@]}" run --line "$line" --build-root /state/build --keep-going "${selection[@]}" -- "$@"
  done
fi
CONTAINER

# Probes marked isolated run again in a container without network, as CI runs them.
if [[ -n "$probe" ]]; then
  for line in "${line_ids[@]}"; do
    if ! python3 "$registry" plan --line "$line" --isolated "${selection[@]}" | grep -qv '^#'; then continue; fi
    jdk=${line#java}
    "${container[@]}" --network none --hostname localhost \
      -e "JAVA_HOME=/opt/jdk/$jdk" -e "PATH=/opt/jdk/$jdk/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
      "$image" python3 probes/run.py run --line "$line" --build-root /state/build --isolated --keep-going "${selection[@]}" -- "$@" </dev/null
  done
fi
if [[ -n "$probe" ]]; then
  echo "Agent check passed: unit tests, dynamic-call check and benign corpus on the build JDK, probe=$probe on $lines"
else
  echo "Agent check passed: unit tests, dynamic-call check and benign corpus on the build JDK. Name a probe (or all) to run the packaged JAR on the Java versions of --line."
fi
