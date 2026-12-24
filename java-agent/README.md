# OhMyRASP Java Agent

OhMyRASP is a Java-native Runtime Application Self-Protection agent. It uses ASM class transformation in a `-javaagent` to intercept risky runtime behavior, evaluates detections in-process with JVM request and stack context, blocks active attacks synchronously, and writes local NDJSON events asynchronously (or directly to `stderr` in standalone locked mode).

There is one agent, written in Java 21 (`agents/java21`) and Java 8 (`shared`). `agents/all` lowers it to Java 8 bytecode and packs it, with ASM relocated to `io.ohmyrasp.agent.shaded.asm`, into the JARs that ship:

- `ohmyrasp-agent-all.jar`: the agent, for Java 8 and every later version; start here
- `ohmyrasp.jar`: the same agent with its settings baked in, for the Shirudo package

A JVM older than Java 8, a second OhMyRASP JAR in the same JVM, and an agent that fails while starting each print one JSON line to `stderr` and let the application start; [`../docs/agent.md`](../docs/agent.md#which-jar-to-attach) lists the lines.

See [`../docs/agent.md`](../docs/agent.md) for full architecture, runtime modes, and configuration keys, [`../docs/detection.md`](../docs/detection.md) for the detection pipeline, [`../daemon/README.md`](../daemon/README.md) for the companion host daemon, and [`../deploy/shirudo/README.md`](../deploy/shirudo/README.md) for daemonless Shirudo Java upatch packaging.

## What it detects

Coverage is generated from source into [`docs/DETECTION-COVERAGE.md`](docs/DETECTION-COVERAGE.md), which holds the current counts and tables:

- hook families (`HookRegistry` modules in `agents/java21`)
- detector capabilities (public `detect*` entry points, listed by the detector class that owns them), including the Fastjson 1.2.83 class-resource boundary, standalone JDBC `Statement` SQLi, and the CVE-2026-114938 `Base64$Decoder.decode0` AVX-512 tail-underflow guard
- algorithm signatures verified end-to-end by acceptance tests
- vulnerability acceptance scenarios, grouped by JDK
- false-positive results over the curated benign corpus, in [`docs/FALSE-POSITIVE-REPORT.md`](docs/FALSE-POSITIVE-REPORT.md)

Regenerate or check ledgers after changing hooks, detectors, or acceptance scripts:

```bash
python3 scripts/gen-detection-coverage.py          # writes docs/DETECTION-COVERAGE.md
python3 scripts/gen-detection-coverage.py --check  # fails if stale
```

## Build and test

Built with Gradle in the JDK 25 builder image pinned in [`Dockerfile`](Dockerfile):

```bash
GRADLE_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { print $2; exit }' Dockerfile)"

# Both agent jars -> agents/all/build/libs/ohmyrasp-agent-all.jar and ohmyrasp.jar
docker run --rm -v "$PWD":/workspace -w /workspace "$GRADLE_IMAGE" \
  gradle --no-daemon :agents:all:agentAllJar :agents:all:shirudoUpatchJar

# Unit tests, then both jars and their verification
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

For the Shirudo locked daemonless JAR (`ohmyrasp.jar`), `META-INF/ohmyrasp-shirudo.properties` bakes in `standalone=true`, `lock_config=true`, `mode=block`, `outside_request=block`, `control=none`, `log=stderr`, and `latency_sample=0`.

## Acceptance and false-positive suites

- **Unit tests:** `agents/java21/src/test` covers the hook registry, SQL callsite rewriting, Fastjson/Base64 hooks, policy evaluation, each detector family (`detect/<Detector>Test`), the request chain, `AgentRuntime`, and Shirudo standalone defaults. `shared/src/test` covers the launcher, the shared rules and the visitors, and `agents/all/src/test` covers the lowering of lambdas.
- **Probes:** `scripts/check-agent.sh --line java8 <probe>` runs the packaged JAR on JDK 8; `java11`, `java17`, `java21` and `java25` name the other JDKs, and `--help` lists the probes.
- **Acceptance suite:** `acceptance/runtime/java25.sh` (Tomcat 11/10/9 on JDK 25), `acceptance/runtime/java{8,11,17,21,25}.sh`, and the `acceptance/vulhub/*/*.sh` scenarios boot real applications and assert detection and blocking.
- **False-positive report:** `scripts/run-fp-report.sh` runs `scripts/FpReport.java` against the detector classes and writes `docs/FALSE-POSITIVE-REPORT.md`.

## Module layout

```text
java-agent/
├── agents/java21/                    the agent's hooks and detectors, written in Java 21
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
├── agents/all/                       lowers the classes to Java 8 bytecode and packs the JARs
├── shared/                           Java 8 source: the launcher, the platform package, shared rules and visitors
├── contracts/                        example files the agent and the daemon are both tested against
├── probes/                           packaged-agent probes, one directory each; run.py runs them
├── rules/                            rule scope descriptions (general.json, product.json)
├── playgrounds/                     comparative servlet test apps (Jakarta & Javax)
├── acceptance/                       runtime/ JDK suites, vulhub/<component>/ scenarios, lib/
├── verification/                     TLA+ model of serialization-filter composition
├── scripts/                          coverage/FP generators and ledger checks
└── docs/                             generated DETECTION-COVERAGE.md + FALSE-POSITIVE-REPORT.md
```

[AGENTS.md](AGENTS.md) holds the Java agent domain rules and probe commands. [docs/detection.md](../docs/detection.md#detector-layout) maps each kind of evidence to its class in `detect/`.
