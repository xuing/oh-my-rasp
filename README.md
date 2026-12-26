# OhMyRASP

OhMyRASP is security software that runs inside a Java application. You add one JAR file to the command that starts the JVM, and you change no application code. In `block` mode, OhMyRASP stops an OS command, a gadget deserialization, or an altered SQL query before it runs. You can first start in `monitor` mode, which records attacks and lets every call proceed.

A firewall in front of an application sees only raw request bytes and has to guess what the application will do with them. OhMyRASP runs inside the JVM and inspects the actual arguments and call stack at execution time, so it stops attacks that bypass perimeter filters. Software of this kind is called RASP, short for runtime application self-protection. That protection matters more now. AI tools write application code faster than teams can review it, and [AI agents can turn public vulnerability notices into working exploits](https://arxiv.org/abs/2404.08144). When a source fix takes days or weeks to ship, OhMyRASP can block the exploit inside the running JVM.

One JAR runs on Java 8 and every later Java release, with the same rules on each. The agent is written in Java 21, and the build lowers its bytecode to Java 8. Automated probes run the JAR on JDK 8, 11, 17, 21, and 25. We test the rules against [every Java target in Vulhub](docs/development/vulhub-coverage.md) plus standalone runtime exploits, including [Java2Shell](docs/detection.md#base64-avx-512-tail-underflow-guard-cve-2026-114938), GhostBits, Spring4Shell, Log4Shell, and ZipSlip. OhMyRASP is open source under the Apache License 2.0.

Read [the trade-offs and limits](#trade-offs-and-limits) before you deploy OhMyRASP.

[![CI](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml/badge.svg)](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml)
[![Release](https://img.shields.io/github/v/release/xuing/oh-my-rasp?include_prereleases)](https://github.com/xuing/oh-my-rasp/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Java agent](https://img.shields.io/badge/Java-8%2B-ED8B00?logo=openjdk&logoColor=white)](java-agent/)
[![Exploit scenarios](https://img.shields.io/badge/exploit_replay-Vulhub-success)](docs/development/vulhub-coverage.md)

**Languages:** English | [简体中文](README.zh-CN.md)

![The Threats page of the OhMyRASP web console](docs/images/console-threats.png)

The web console lists the attacks that OhMyRASP detected in the demo application.

## Start here

Pick the page that matches your goal.

- To watch OhMyRASP stop the Java2Shell exploit inside the JDK decoder, with no build, follow [the Java2Shell tutorial](docs/tutorial-block-java2shell.md).
- To run the demo application with the daemon console, follow [the daemon demo in the getting-started guide](docs/getting-started.md#4-see-it-block-an-attack).
- To protect your own application, follow [the steps to attach OhMyRASP](docs/getting-started.md#3-protect-a-java-application).
- To run the control plane, follow [the control-plane setup](docs/getting-started.md#2-start-the-control-plane) or [the Helm production runbook](docs/runbooks/helm-production.md).
- To deploy through shirudo, read [`deploy/shirudo/README.md`](deploy/shirudo/README.md).
- To look up a setting, a rule, or an API, start from [the documentation index](docs/README.md).

## How the agent decides

OhMyRASP attaches to the JVM as a Java agent. The agent stops an exploit at the method that the exploit has to call. That method is the sink. `ProcessBuilder.start`, `InitialContext.lookup`, `Statement.execute`, and `ObjectInputStream.readObject` are sinks.

A filter in front of the application sees the request bytes. It cannot see what the application does with them. The agent runs inside the JVM, so it reads the argument that the application passes to the sink. It judges the call on these kinds of evidence.

- **Taint inference.** Request input appears in the argument, so the agent infers that the attacker controls part of the argument. A short input such as `id` or `or` matches only as a whole word, so it does not match inside `grid` or `order`. The match also covers the URL-decoded, Unicode-unescaped, HTML-entity-decoded, and Base64-decoded forms of the input. Except for MyBatis mapper SQL, the agent does not follow data through the application.
- **Syntactic confinement.** Input that the application copies into SQL text is safe only inside one literal. The agent flags a statement when request input supplies SQL structure outside a quoted literal.
- **Call stack.** The frames above the sink show how the call got there. The agent treats a process start under the frames of an OGNL or SpEL expression engine as an exploit.
- **The argument alone.** Some arguments are exploits without a request. Examples are a class on the agent's deserialization list, a remote JNDI name such as `ldap://host/name`, and a reverse-shell command. In `block` mode the agent blocks these calls outside an HTTP request too.

A blocking rule stops the call when the agent runs in `block` mode. A rule that only logs records the finding and lets the call run. `monitor` mode does the same for every rule. A rule only logs where ordinary software does the same thing. Examples are a login with a known default credential, and a build script that starts a process outside a request. An event that was judged harmless, such as an upload with a plain `.html` name, is an observation. The web console lists observations apart from attacks.

[`docs/detection.md`](docs/detection.md) describes every check. [`java-agent/docs/DETECTION-COVERAGE.md`](java-agent/docs/DETECTION-COVERAGE.md) lists every rule.

## How the rules are tested

The repository replays real exploits to test the rules. Each script under [`java-agent/acceptance/vulhub/`](java-agent/acceptance/vulhub/) runs an exploit against two [Vulhub](https://github.com/vulhub/vulhub) containers. One container has no agent, and the exploit must work there. In the other container the agent must block the exploit. The setup-boundary scripts for Confluence and Jira are the exceptions. CI runs the scripts for Java 8 and later every night. Covered Vulhub targets include GhostBits, Spring4Shell, Log4Shell, ZipSlip, Tomcat Tribes, ActiveMQ Jolokia, DataEase, and GeoServer RCE. Six of the exploits get past the agent, Ghostcat among them ([Known limitations](docs/detection.md#known-limitations)). Standalone probes and rule tests also verify [Java2Shell](docs/detection.md#base64-avx-512-tail-underflow-guard-cve-2026-114938) and [Elasticsearch LZ4 transport](docs/detection.md#elasticsearch-lz4-transport-block-isolation-cve-2026-82303). [`docs/development/vulhub-coverage.md`](docs/development/vulhub-coverage.md) lists every Java target in the audited Vulhub snapshot with its evidence.

Ordinary use has to pass. The [rule cases](java-agent/docs/RULE-CASES.md) hold operations that look like an attack and are none, and the probes run them on every tested JDK. [`ordinary.txt`](java-agent/core/src/test/resources/ordinary.txt) lists more of them for the unit tests. The `benign-app-replay` probe sends ordinary traffic through a servlet application with the agent in `block` mode.

## By the numbers

A script generates this table from the hooks, the rules, and the test scripts in the repository.

<!-- BEGIN GENERATED metrics (java-agent/scripts/gen-detection-coverage.py) — do not edit between markers -->
| Metric | Value | Source |
|---|---|---|
| Where the agent watches | 23 ASM hook modules (`agents/java21`) | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| Detection rules | 41, of which the rule cases show 27 at work on attacks to stop and on look-alikes to allow | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| Exploit replay suite | 140 scenarios across 53 [Vulhub](https://github.com/vulhub/vulhub) roots (130 CVEs tracked) | [vulhub-coverage.md](docs/development/vulhub-coverage.md) |
| Ordinary use that must pass | 145 rule cases on every tested JDK and 35 more operations in the unit tests; stopping one fails the test | [RULE-CASES.md](java-agent/docs/RULE-CASES.md), [ordinary.txt](java-agent/core/src/test/resources/ordinary.txt) |
| Supported JVMs | One JAR for JDK 8 and later (`javax.servlet` & `jakarta.servlet`); probes run it on JDK 8, 11, 17, 21, and 25 | [docs/agent.md](docs/agent.md) |
<!-- END GENERATED metrics -->

## Architecture

![OhMyRASP Architecture](docs/images/architecture.svg)

| Component | Stack | Role |
|---|---|---|
| `java-agent/` | Java 21 lowered to Java 8 bytecode, ASM (shaded) | In-JVM sink hooks, detection engine, NDJSON spool, shirudo standalone JAR |
| `daemon/` | Rust (edition 2024) | Tails agent spools, forwards events, serves local live console, injects agents |
| `api/` | Go, OpenAPI 3.1 | RBAC, app/fleet inventory, policy rollout/canary/rollback, telemetry ingestion |
| `console/` | React, Vite, TypeScript, Tailwind CSS | Fleet dashboards, threat triage, policy editor, latency & posture views (EN/中文/日本語) |
| `deploy/` | Helm, Compose, shirudo | Kubernetes Helm chart, observability assets, [shirudo Java upatch package](deploy/shirudo/README.md) |

One file, `ohmyrasp-agent-all.jar`, holds the agent for every Java version. Only a small platform layer depends on the Java release: it reads the call stack and checks deserialized classes one way on Java 8 and another way on Java 9 and later. The agent contains no script engine and opens no connection to another host. When paired with `ohmyrasp-daemon`, the agent appends events to a local file such as `/tmp/ohmyrasp-events.jsonl`. `ohmyrasp-daemon`, a Rust process on the same host, reads that file. The daemon sets the mode to `off`, `monitor`, or `block` without a JVM restart. The control plane is one container that you host yourself. Its Go API also serves the web console. It needs PostgreSQL for its data and Valkey for request limits. When you connect the daemon to the control plane, the daemon uploads the detections and pulls policy. Use the control plane to roll out policy. The web console shows the detections from every connected JVM. [`docs/architecture.md`](docs/architecture.md) describes the data flow between the components.

### Optional semantic decision model

The semantic decision model is an optional detector. It is off by default. When you turn it on, the agent can send a case to an external model provider and act on the verdict. A case is an input that no built-in rule matched, or a finding of a built-in rule. By default, the agent sends an unmatched input only when a local pre-filter finds the input suspicious. `ohmyrasp-daemon` sends the request, so the JVM never connects to the model provider and never holds the provider's API key. While the detector is off, its cost at each sink is one read of a volatile field. [docs/decision-model.md](docs/decision-model.md) describes how the detector works and how to configure it.

### Shirudo Java upatch package

[shirudo](https://github.com/shirudo-dev/shirudo) is an eBPF-based security platform with a pull-based, signed deployment model. A Java upatch is a signed shirudo package that carries a JAR. A JVM loads that JAR as a Java agent. OhMyRASP ships as a Java upatch package in [`deploy/shirudo/`](deploy/shirudo/README.md).

Install the `ohmyrasp` package. Every JVM on Java 8 or later that loads the package JAR starts the agent. A JVM on Java 7 or older starts without protection, and writes one JSON line to `stderr` that gives the reason. The package JAR does not need `ohmyrasp-daemon`. The signed JAR carries the mode, and the default mode is `block`. `OHMYRASP_MODE` and a control file cannot change the mode. By default the JAR starts no control-file poller and no log-file writer thread. Detections go to the JVM's `stderr` as JSON lines unless a log override names a file at startup.

Download the pre-built JAR and the package bundle from [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases). [deploy/shirudo/README.md](deploy/shirudo/README.md) says which JVMs load the package. It also covers signing, verification, the advisories that the `ohmyrasp` package lists, and the limits.

## Trade-offs and limits

The agent starts on Java 8 and every later release. Automated probes run it on JDK 8, 11, 17, 21, and 25.

- **Taint inference is not taint tracking.** The agent matches request input against the sink argument. Input that the application transforms in several steps no longer matches. Work that runs on another thread without the HTTP request has no request input to match. A call-stack rule or a sink rule can still catch those cases.
- **The agent trusts the JVM process.** A `-javaagent` runs inside the JVM that it protects. `root`, or the user that starts the JVM, can leave out `-javaagent` or override the environment variables. To prevent that, deploy the signed shirudo JAR with `lock_config=true` together with kernel enforcement such as the shirudo BPF upatches.
- **The software is pre-release.** OhMyRASP is experimental software before version 1.0. The APIs, the policy schemas, and the packaging formats can change before 1.0.

## Documentation

[The documentation index](docs/README.md) lists every guide, reference page, and runbook. To build and test OhMyRASP, read [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability or a detection bypass, read [SECURITY.md](SECURITY.md). [CHANGELOG.md](CHANGELOG.md) lists the changes in each release.

## Acknowledgements

OhMyRASP uses [ASM](https://asm.ow2.io/) for bytecode instrumentation. [OpenRASP](https://github.com/baidu/openrasp) informed the design. [Vulhub](https://github.com/vulhub/vulhub) supplies the vulnerable environments for the tests. The package in `deploy/shirudo/` targets [shirudo](https://github.com/shirudo-dev/shirudo).

## License

OhMyRASP is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
