# OhMyRASP Java Agent

OhMyRASP is a Java-native Runtime Application Self-Protection agent. It uses ASM class transformation in a `-javaagent` to intercept risky runtime behavior, judges each operation in-process by who wrote what it does, blocks active attacks synchronously, and writes local NDJSON events asynchronously (or directly to `stderr` in standalone locked mode).

There is one agent, written in Java 21 (`core`, `agents/java21`) and Java 8 (`shared`). `agents/all` lowers it to Java 8 bytecode and packs it, with ASM relocated to `io.ohmyrasp.agent.shaded.asm`, into the JARs that ship:

- `ohmyrasp-agent-all.jar`: the agent, for Java 8 and every later version; start here
- `ohmyrasp.jar`: the same agent with its settings baked in, for the Shirudo package

A JVM older than Java 8, a second OhMyRASP JAR in the same JVM, and an agent that fails while starting each print one JSON line to `stderr` and let the application start; [`../docs/agent.md`](../docs/agent.md#which-jar-to-attach) lists the lines.

See [`../docs/agent.md`](../docs/agent.md) for full architecture, runtime modes, and configuration keys, [`../docs/detection.md`](../docs/detection.md) for how it decides, [`../daemon/README.md`](../daemon/README.md) for the companion host daemon, and [`../deploy/shirudo/README.md`](../deploy/shirudo/README.md) for daemonless Shirudo Java upatch packaging.

## What it detects

Coverage is generated from source into [`docs/DETECTION-COVERAGE.md`](docs/DETECTION-COVERAGE.md), which holds the current counts and tables:

- hook families (`HookRegistry` modules in `agents/java21`)
- the rules, each with the cases, probes and acceptance scripts that show it
- how many acceptance scripts attack a real application

[`docs/VULNERABILITIES.md`](docs/VULNERABILITIES.md) goes the other way. It starts from all known vulnerabilities in Java programs and says for each kind what stops it, or why nothing does. [`vulnerabilities/README.md`](vulnerabilities/README.md) says how that list is made.

Regenerate or check ledgers after changing hooks, rules, or acceptance scripts:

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

## Tests

- **Unit tests:** `agents/java21/src/test` covers the hooks, what the agent finds out about an operation, events, policy evaluation, `AgentRuntime`, and Shirudo standalone defaults. `core/src/test` covers the judgement, `shared/src/test` the launcher, the shared rules and the recorder of request bodies, and `agents/all/src/test` covers the lowering of lambdas.
- **Probes:** `scripts/check-agent.sh --line java8 <probe>` runs the packaged JAR on JDK 8; `java11`, `java17`, `java21` and `java25` name the other JDKs, and `--help` lists the probes.
- **Acceptance suite:** `acceptance/runtime/tomcat.sh` (the playground on Tomcat 8.5 to 11 and Java 8 to 25) and the `acceptance/vulhub/*/*.sh` scenarios boot real applications and assert detection and blocking.
- **Ordinary use:** the benign cases in [`docs/RULE-CASES.md`](docs/RULE-CASES.md) and the operations in `core/src/test/resources/ordinary.txt` come close to an attack and must pass. The `benign-app-replay` probe sends ordinary traffic to a servlet application in block mode.

## Module layout

```text
java-agent/
├── core/                             the judgement: who wrote what decided an operation, and whether they may
├── agents/java21/                    the hooks, and what describes an operation to core, written in Java 21
│   ├── src/main/java/io/ohmyrasp/agent/
│   │   ├── OhMyRaspAgent.java        premain/agentmain -> bootstrap loader
│   │   ├── BootstrapAgent.java       runtime/transformer/guard wiring
│   │   ├── asm/                      HookRegistry + tables of the methods that are watched
│   │   ├── observe/                  what an operation is and who took part in it
│   │   ├── hook/                     OhMyRaspHooks, Findings, NamedRules, KnownBugs, DeserializationGuard
│   │   ├── model/                    Detection, RequestContext
│   │   ├── runtime/                  AgentRuntime, DetectionMode, ShirudoDefaults
│   │   ├── log/JsonEventLogger.java  async NDJSON spool + redaction + telemetry
│   │   └── policy/                   local AgentPolicy evaluation
│   └── src/test/                     unit tests
├── agents/all/                       lowers the classes to Java 8 bytecode and packs the JARs
├── shared/                           Java 8 source: the launcher, the platform package, policy, redaction, request bodies
├── contracts/                        example files the agent and the daemon are both tested against
├── probes/                           packaged-agent probes, one directory each; run.py runs them
├── rules/                            rule scope descriptions (general.json, product.json)
├── playgrounds/                     a servlet with a hole at every address, for Tomcat 8.5 to 11
├── acceptance/                       runtime/ the playground on every Tomcat, vulhub/<component>/ scenarios, lib/
├── vulnerabilities/                  makes the list of all known vulnerabilities, and holds the cards that answer them
├── verification/                     TLA+ model of serialization-filter composition
├── scripts/                          generators and ledger checks
└── docs/                             generated DETECTION-COVERAGE.md, RULE-CASES.md, HOOK-TARGETS.md and VULNERABILITIES.md
```

[AGENTS.md](AGENTS.md) holds the Java agent domain rules and probe commands. [docs/detection.md](../docs/detection.md) explains how the agent decides.
