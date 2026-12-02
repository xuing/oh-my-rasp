# OhMyRASP Java Agent

OhMyRASP is a Java-native Runtime Application Self-Protection agent. It uses ASM class transformation in a `-javaagent` to intercept risky runtime behavior, evaluates detections in-process with JVM request and stack context, blocks active attacks synchronously, and writes local NDJSON events asynchronously (or directly to `stderr` in standalone locked mode).

The runtime tracks below ship from this directory with ASM relocated to `io.ohmyrasp.agent.shaded.asm`:

- `agents/all`: the universal JARs (`ohmyrasp-agent-all.jar`, `ohmyrasp.jar`), every track in one file; start here
- `agents/java25`: primary JDK 21 and 25 track, compiled with `--release 21` (`ohmyrasp-agent-java25.jar`, `ohmyrasp-java25.jar`; `:agents:java25:java21Jars` copies them to `build/java21/ohmyrasp-agent-java21.jar` and `build/java21/ohmyrasp-java21.jar`)
- `agents/java17`: Java 17 track (`ohmyrasp-agent-java17.jar`, `ohmyrasp-java17.jar`)
- `agents/java11`: Java 11 track (`ohmyrasp-agent-java11.jar`, `ohmyrasp-java11.jar`)
- `agents/java8`: Java 8 track (`ohmyrasp-agent-java8.jar`, `ohmyrasp-java8.jar`)

Use the universal JAR on any supported Java: its launcher starts the track that fits the running JVM. Any agent JAR on a JVM it does not fit, a second OhMyRASP JAR in the same JVM, and a track that fails while starting each print one JSON line to `stderr` and let the application start; [`../docs/agent.md`](../docs/agent.md#which-jar-to-attach) lists the lines and the version ranges.

See [`../docs/agent.md`](../docs/agent.md) for full architecture, runtime modes, and configuration keys, [`../docs/detection.md`](../docs/detection.md) for the detection pipeline, [`../daemon/README.md`](../daemon/README.md) for the companion host daemon, and [`../deploy/shirudo/README.md`](../deploy/shirudo/README.md) for daemonless Shirudo Java upatch packaging.

## What it detects

Coverage is generated from source into [`docs/DETECTION-COVERAGE.md`](docs/DETECTION-COVERAGE.md), which holds the current counts and tables:

- hook families (`HookRegistry` modules in `agents/java25`; ASM transformers per backport track)
- detector capabilities (public `detect*` entry points, listed by the detector class that owns them), including the Fastjson 1.2.83 class-resource boundary, standalone JDBC `Statement` SQLi, and the CVE-2026-114938 `Base64$Decoder.decode0` AVX-512 tail-underflow guard
- algorithm signatures verified end-to-end by acceptance tests
- vulnerability acceptance scenarios, grouped by JDK line
- false-positive results over the curated benign corpus, in [`docs/FALSE-POSITIVE-REPORT.md`](docs/FALSE-POSITIVE-REPORT.md)

Regenerate or check ledgers after changing hooks, detectors, or acceptance scripts:

```bash
python3 scripts/gen-detection-coverage.py          # writes docs/DETECTION-COVERAGE.md
python3 scripts/gen-detection-coverage.py --check  # fails if stale
bash scripts/check-detector-parity.sh              # checks backport/java25 FP carve-out parity
```

## Build and test

Built with Gradle in the JDK 25 builder image pinned in [`Dockerfile`](Dockerfile):

```bash
GRADLE_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' Dockerfile)"

# Universal agent jars -> agents/all/build/libs/ohmyrasp-agent-all.jar and ohmyrasp.jar
docker run --rm -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:all:agentAllJar :agents:all:shirudoUpatchJar

# Primary agent jar -> agents/java25/build/libs/ohmyrasp-agent-java25.jar
docker run --rm -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:java25:agentJar

# Standalone Shirudo upatch jars -> agents/<track>/build/libs/ohmyrasp-<track>.jar
docker run --rm -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon \
  :agents:java8:shirudoUpatchJar :agents:java8:verifyShirudoUpatchJar \
  :agents:java11:shirudoUpatchJar :agents:java11:verifyShirudoUpatchJar \
  :agents:java17:shirudoUpatchJar :agents:java17:verifyShirudoUpatchJar \
  :agents:java25:shirudoUpatchJar :agents:java25:verifyShirudoUpatchJar

# Unit tests (agents/java25/src/test and backport suites)
docker run --rm -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon check
```

## Quick attach

Daemon-managed or local control-file mode (polls `/tmp/ohmyrasp-control.json`, writes NDJSON spool asynchronously):

```bash
java -javaagent:/opt/ohmyrasp/ohmyrasp-agent-all.jar=mode=monitor \
     -Dohmyrasp.log=/var/log/ohmyrasp/events.jsonl \
     -jar your-app.jar
echo '{"mode":"block"}' > /tmp/ohmyrasp-control.json
```

For Shirudo locked daemonless JARs (`ohmyrasp.jar` and `ohmyrasp-{java8,java11,java17,java25}.jar`), `META-INF/ohmyrasp-shirudo.properties` bakes in `standalone=true`, `lock_config=true`, `mode=block`, `control=none`, `log=stderr`, and `latency_sample=0`.

## Acceptance and false-positive suites

- **Unit tests:** `agents/java25/src/test` covers the hook registry, SQL callsite rewriting, Fastjson/Base64 hooks, policy evaluation, each detector family (`detect/<Detector>Test`), the request chain, `AgentRuntime`, and Shirudo standalone defaults.
- **Backport unit tests:** the behaviour contract for `agents/java8`, `agents/java11` and `agents/java17` is written once, against the java8 line, in `backport-tests/src/test/java`. `agents/java8` compiles it directly; `agents/java11` and `agents/java17` compile a copy that `generateBackportTests` writes to their `build/generated/backport-tests`, using the replacement table in `gradle/backport-tests.gradle.kts`. Edit the canonical file, never the generated copy. A test that only one line can run stays in that line's own `src/test` with a first-line comment saying why.
- **Acceptance suite:** `acceptance/runtime/java25.sh` (Tomcat 11/10/9 on JDK 25), `acceptance/runtime/java{8,11,17,21,25}.sh`, and the `acceptance/vulhub/*/*.sh` scenarios boot real applications and assert detection and blocking.
- **False-positive report:** `scripts/run-fp-report.sh` runs `scripts/FpReport.java` against the detector classes and writes `docs/FALSE-POSITIVE-REPORT.md`.

## Module layout

```text
java-agent/
├── agents/java25/                      primary JDK 21/25 agent
│   ├── src/main/java/io/ohmyrasp/agent/
│   │   ├── OhMyRaspAgent.java        premain/agentmain -> bootstrap loader
│   │   ├── BootstrapAgent.java       runtime/transformer/guard wiring
│   │   ├── asm/                      HookRegistry + HookModule classes
│   │   ├── detect/                   one detector class per rule family; DetectorEngine runs the request chain
│   │   ├── hook/                     OhMyRaspHooks, DeserializationGuard, OhMyRaspBlockException
│   │   ├── model/                    Detection, RequestContext
│   │   ├── file/                     Windows data-stream names
│   │   ├── runtime/                  AgentRuntime, DetectionMode, ShirudoDefaults
│   │   ├── log/JsonEventLogger.java  async NDJSON spool + redaction + telemetry
│   │   └── policy/                   local AgentPolicy evaluation
│   └── src/test/                     unit tests
├── agents/java8, java11, java17   backport builds: entry classes, transformers, per-line hooks delegates
├── agents/all/                        universal JARs: every line, started by the launcher
├── shared/                           :shared, compiled once for Java 8: shared classes, the backport decisions and runtime, the launcher
├── backport-tests/                   the one shared unit-test tree for the three backport builds
├── probes/                           packaged-agent probes, one directory each; run.py runs them
├── rules/                            rule scope descriptions (general.json, product.json)
├── playgrounds/                     comparative servlet test apps (Jakarta & Javax)
├── acceptance/                       runtime/ JDK suites, vulhub/<component>/ scenarios, lib/
├── verification/                     TLA+ model of serialization-filter composition
├── scripts/                          coverage/FP generators and ledger checks
└── docs/                             generated DETECTION-COVERAGE.md + FALSE-POSITIVE-REPORT.md
```

[AGENTS.md](AGENTS.md#layout) says which command checks a change in each directory and the rules for changing it. [docs/detection.md](../docs/detection.md#primary-agent-detector-layout) maps each kind of evidence to its class in `detect/`.
