#!/bin/sh
# Real-JVM Docker smoke test for the OhMyRASP shirudo Java upatch JAR, on Temurin 8, 11, 17, 21 and 25:
#   - the JAR is mounted read-only under /run/shirudo-java/ and named in JAVA_TOOL_OPTIONS without agent
#     arguments, the way shirudo sets it
#   - a hostile /tmp/ohmyrasp-control.json containing {"mode":"off"} changes nothing
#   - the agent starts: ohmyrasp.agent.state is "installed", and no control or writer thread runs
#   - a benign file read succeeds
#   - InitialContext.lookup("ldap://127.0.0.1:1389/a"), FileInputStream("/etc/passwd") and a Base64
#     tail-underflow input throw a BlockException, although no HTTP request is served
#   - stderr contains a detection with "action":"block" for each of the three, and NO "hook_latency"
#   - /tmp/ohmyrasp-events.jsonl does NOT exist
# Cases on each JDK:
#   - package: the JAR alone
#   - twice: the same JAR under two names. The first copy starts; the second is refused as "already-active", and
#     its line shows that both options reached the JVM.
# A control on Java 8: with a JAVA_TOOL_OPTIONS of 1024 bytes the JVM starts without the agent and without an
# error, which is the limit the README warns about.

set -eu

filter=""

usage() {
	echo "usage: $0 [--target <image-or-case>]" >&2
}

while [ $# -gt 0 ]; do
	case "$1" in
	--target)
		[ $# -ge 2 ] || { usage; exit 2; }
		filter=$2
		shift 2
		;;
	--target=*)
		filter=${1#--target=}
		shift
		;;
	-h|--help)
		usage
		exit 0
		;;
	*)
		echo "unknown argument: $1" >&2
		usage
		exit 2
		;;
	esac
done

root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
jar="$root/ohmyrasp/ohmyrasp.jar"
if [ ! -f "$jar" ]; then
	echo "FAIL: missing $jar (run ./deploy/shirudo/ohmyrasp/build.sh --jar-only first)" >&2
	exit 1
fi
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
ran=0

cat > "$tmp_dir/Probe.java" <<'JAVA'
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.regex.Pattern;
import javax.naming.InitialContext;

public final class Probe {
  private static final Pattern FORBIDDEN_THREAD = Pattern.compile("ohmyrasp-(control-poller|event-writer).*");

  public static void main(String[] args) throws Exception {
    checkNoDaemonThreads();
    checkBenignRead();
    expectBlock("InitialContext.lookup", () -> new InitialContext().lookup("ldap://127.0.0.1:1389/a"));
    expectBlock("FileInputStream(/etc/passwd)", () -> new FileInputStream("/etc/passwd"));
    StringBuilder underflow = new StringBuilder(67);
    for (int i = 0; i < 65; i++) {
      underflow.append('A');
    }
    underflow.append("==");
    expectBlock("Base64 tail underflow", () -> Base64.getDecoder().decode(underflow.toString()));
    checkNoDaemonThreads();
    System.out.println("AGENT_STATE=" + System.getProperty("ohmyrasp.agent.state"));
    System.out.println("PROBE_OK");
  }

  private static void checkNoDaemonThreads() {
    List<String> bad = new ArrayList<String>();
    for (Thread t : Thread.getAllStackTraces().keySet()) {
      String name = t.getName();
      if (name != null && FORBIDDEN_THREAD.matcher(name).matches()) {
        bad.add(name);
      }
    }
    if (!bad.isEmpty()) {
      throw new AssertionError("Forbidden background threads detected: " + bad);
    }
  }

  private static void checkBenignRead() throws Exception {
    FileInputStream in = new FileInputStream("/tmp/benign.txt");
    try {
      ByteArrayOutputStream buf = new ByteArrayOutputStream();
      byte[] chunk = new byte[256];
      int n;
      while ((n = in.read(chunk)) != -1) {
        buf.write(chunk, 0, n);
      }
      String text = new String(buf.toByteArray(), "UTF-8").trim();
      if (!"hello-shirudo".equals(text)) {
        throw new AssertionError("Unexpected benign file content: " + text);
      }
    } finally {
      in.close();
    }
  }

  private static void expectBlock(String what, Callable<?> call) {
    try {
      call.call();
    } catch (Throwable thrown) {
      for (Throwable t = thrown; t != null; t = t.getCause()) {
        if (t.getClass().getName().endsWith("BlockException")) {
          return;
        }
      }
      throw new AssertionError("Expected *BlockException for " + what + ", got " + thrown, thrown);
    }
    throw new AssertionError("Expected *BlockException for " + what + ", but the call returned");
  }
}
JAVA

# selected <image> <case>: whether --target asks for this case.
selected() {
	case "$1:$2" in
	*"$filter"*) ran=$((ran + 1)) ;;
	*) return 1 ;;
	esac
}

# run_case <image> <case> <jar-name>...
#   The package's JAR is mounted under each name, and JAVA_TOOL_OPTIONS names them in the order given.
run_case() {
	image=$1
	label=$2
	shift 2
	selected "$image" "$label" || return 0

	mounts=""
	options=""
	for name in "$@"; do
		mounts="$mounts -v $jar:/run/shirudo-java/$name:ro"
		options="${options:+$options }-javaagent:/run/shirudo-java/$name"
	done

	echo "==> smoke-testing $image, case $label"
	stdout_file="$tmp_dir/${image##*:}-${label}.out"
	stderr_file="$tmp_dir/${image##*:}-${label}.err"

	# shellcheck disable=SC2086 # $mounts is a list of -v arguments without spaces inside them
	if ! docker run --rm \
		$mounts \
		-v "$tmp_dir/Probe.java:/tmp/Probe.java:ro" \
		"$image" \
		sh -eu -c '
			printf "{\"mode\":\"off\"}\n" > /tmp/ohmyrasp-control.json
			printf "hello-shirudo\n" > /tmp/benign.txt
			mkdir -p /tmp/probe
			env -u JAVA_TOOL_OPTIONS javac -d /tmp/probe /tmp/Probe.java
			export JAVA_TOOL_OPTIONS="'"$options"'"
			java -cp /tmp/probe Probe
			if [ -e /tmp/ohmyrasp-events.jsonl ]; then
				echo "FAIL: /tmp/ohmyrasp-events.jsonl must not exist" >&2
				exit 1
			fi
		' >"$stdout_file" 2>"$stderr_file"; then
		echo "FAIL: container probe failed for $image ($label)" >&2
		cat "$stdout_file" >&2 || true
		cat "$stderr_file" >&2 || true
		exit 1
	fi

	for expected in "AGENT_STATE=installed" "PROBE_OK"; do
		if ! grep -qx "$expected" "$stdout_file"; then
			echo "FAIL: missing $expected for $image ($label)" >&2
			cat "$stdout_file" >&2
			cat "$stderr_file" >&2
			exit 1
		fi
	done

	python3 - "$stderr_file" "$image ($label)" "$#" <<'PY'
import json
import sys

stderr_path, case, jars = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(stderr_path, "r", encoding="utf-8", errors="replace") as fh:
    text = fh.read()


def fail(message):
    print(f"FAIL: {case} {message}; stderr:\n{text}", file=sys.stderr)
    sys.exit(1)


if "hook_latency" in text:
    fail("emitted hook_latency")

starts = []
refused = []
detections = []
for raw in text.splitlines():
    line = raw.strip()
    if line.startswith("[OHMYRASP] agent started"):
        starts.append(line)
        continue
    if line.startswith("[OHMYRASP]"):
        line = line[len("[OHMYRASP]"):].strip()
    if not line.startswith("{"):
        continue
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        continue
    if obj.get("kind") == "detection":
        detections.append(obj)
    elif obj.get("event") == "ohmyrasp-agent-skipped":
        refused.append(obj.get("reason"))
    elif obj.get("event") == "ohmyrasp-agent-start-failed":
        fail("the agent failed to start")

if len(starts) != 1:
    fail(f"expected exactly one start line, got {len(starts)}")
# One line for every JAR in JAVA_TOOL_OPTIONS: an option that never reached the JVM would leave fewer.
if refused != ["already-active"] * (jars - 1):
    fail(f"expected {jars - 1} refused as already-active, got {refused}")
blocked = {d.get("hook") for d in detections if d.get("action") == "block"}
missing = {"jndi", "readFile", "base64"} - blocked
if missing:
    fail(f"has no block event for {', '.join(sorted(missing))}")

print(f"OK smoke: {case}: {starts[0]}; {len(refused)} refused; {len(detections)} detections, all three attacks blocked")
PY
}

# OpenJDK 8 loses a JAVA_TOOL_OPTIONS of 1024 bytes or more without an error (JDK-8288483).
run_java8_limit_control() {
	selected "eclipse-temurin:8" "limit" || return 0

	option="-javaagent:/run/shirudo-java/ohmyrasp.jar"
	pad_bytes=$((1024 - $(printf %s "$option" | wc -c) - 7))
	padded="-Dpad=$(head -c "$pad_bytes" /dev/zero | tr '\0' x) $option"
	padded_bytes=$(printf %s "$padded" | wc -c)
	echo "==> smoke-testing eclipse-temurin:8, case limit (JAVA_TOOL_OPTIONS of $padded_bytes bytes)"
	output=$(docker run --rm -v "$jar:/run/shirudo-java/ohmyrasp.jar:ro" eclipse-temurin:8 \
		sh -c "JAVA_TOOL_OPTIONS='$padded' java -version" 2>&1)
	if ! printf '%s\n' "$output" | grep -q '^openjdk version' || printf '%s\n' "$output" | grep -q 'agent started'; then
		echo "FAIL: Java 8 with a $padded_bytes-byte JAVA_TOOL_OPTIONS should start without the agent; it wrote:" >&2
		printf '%s\n' "$output" >&2
		echo "      If OpenJDK 8 changed, review the Java 8 limit text in deploy/shirudo/gen-readmes.py." >&2
		exit 1
	fi
	echo "OK smoke: eclipse-temurin:8 (limit): the JVM started without the agent at $padded_bytes bytes"
}

for java in 8 11 17 21 25; do
	run_case "eclipse-temurin:$java" package ohmyrasp.jar
	run_case "eclipse-temurin:$java" twice ohmyrasp.jar ohmyrasp-copy.jar
done
run_java8_limit_control

if [ "$ran" -eq 0 ]; then
	echo "FAIL: --target $filter matches no case" >&2
	exit 2
fi
echo "ALL SMOKE TESTS PASSED"
