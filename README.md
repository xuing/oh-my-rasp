# OhMyRASP

**[Website](https://ohmyrasp.xuing.cn/) · [Live demo](https://ohmyrasp-demo.xuing.cn/) · [Get started](docs/getting-started.md) · [Documentation](docs/README.md) · [简体中文](README.zh-CN.md)**

OhMyRASP is security software that runs inside a Java application. You add one JAR file to the command that starts the JVM, and you change no application code. In `block` mode, OhMyRASP stops an OS command, a gadget deserialization, or an altered SQL query before it runs. You can first start in `monitor` mode, which records attacks and lets every call proceed.

A firewall in front of an application sees only raw request bytes and has to guess what the application will do with them. OhMyRASP runs inside the JVM and inspects the actual arguments and call stack at execution time, so it stops attacks that bypass perimeter filters. Software of this kind is called RASP, short for runtime application self-protection. That protection matters more now. AI tools write application code faster than teams can review it, and [AI agents can turn public vulnerability notices into working exploits](https://arxiv.org/abs/2404.08144). When a source fix takes days or weeks to ship, OhMyRASP can block the exploit inside the running JVM.

One JAR runs on Java 8 and every later Java release, with the same rules on each. The agent is written in Java 21, and the build lowers its bytecode to Java 8. Automated probes run the JAR on JDK 8, 11, 17, 21, and 25. We test the rules with [every Java target in Vulhub](docs/development/vulhub-coverage.md), with the everyday work of about fifty real products, and with standalone runtime exploits, including [Java2Shell](docs/detection.md#base64-avx-512-tail-underflow-guard-cve-2026-114938), GhostBits, Spring4Shell, Log4Shell, and ZipSlip. OhMyRASP is open source under the Apache License 2.0.

Read [the trade-offs and limits](#trade-offs-and-limits) before you deploy OhMyRASP.

[![CI](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml/badge.svg)](https://github.com/xuing/oh-my-rasp/actions/workflows/control.yml)
[![Release](https://img.shields.io/github/v/release/xuing/oh-my-rasp?include_prereleases)](https://github.com/xuing/oh-my-rasp/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Java agent](https://img.shields.io/badge/Java-8%2B-ED8B00?logo=openjdk&logoColor=white)](java-agent/)
[![Exploit scenarios](https://img.shields.io/badge/exploit_replay-Vulhub-success)](docs/development/vulhub-coverage.md)

[![The Threats page of the OhMyRASP web console](docs/images/console-threats.png)](https://ohmyrasp-demo.xuing.cn/)

The web console lists the attacks that OhMyRASP detected in the demo application. Look around in [the live demo](https://ohmyrasp-demo.xuing.cn/): it is read-only, needs no sign-up, and its data is made up.

## Start here

Pick the page that matches your goal.

- To watch OhMyRASP stop the Java2Shell exploit inside the JDK decoder, with no build, follow [the Java2Shell tutorial](docs/tutorial-block-java2shell.md).
- To run the demo application with the daemon console, follow [the daemon demo in the getting-started guide](docs/getting-started.md#4-see-it-block-an-attack).
- To protect your own application, follow [the steps to attach OhMyRASP](docs/getting-started.md#3-protect-a-java-application).
- To run the control plane, follow [the control-plane setup](docs/getting-started.md#2-start-the-control-plane) or [the Helm production runbook](docs/runbooks/helm-production.md).
- To deploy through shirudo, read [`deploy/shirudo/README.md`](deploy/shirudo/README.md).
- To look up a setting, a rule, or an API, start from [the documentation index](docs/README.md).

## How the agent decides

OhMyRASP attaches to the JVM as a Java agent. It watches the calls in which attacks end: a program is started, a statement goes to a database, a file is opened, a class is loaded, an expression is evaluated, objects are built from data. Right before such a call happens, the agent asks three questions.

1. **Who wrote each part of it?** The agent compares the text of the call, such as a command or a path, with what clients sent. It also finds what the program has decoded, shortened, or taken out of a JSON document. The program's own code and settings count as the program's word.
2. **What does that part decide?** A value decides nothing, whatever signs it has: `O'Brien & Sons` is a name. A part decides something when it ends the quotes around it, names the program that starts, or leads out of a directory.
3. **May its author decide that?** The program may decide everything. An administrator who has logged in may type a whole statement into a console that is made for it. A stranger may not.

So the agent does not wait until somebody has published a vulnerability, and it treats every product alike. A few published attacks leave nothing to see at any call, such as a page that forgets to ask for a login. They have a list of their own.

In `block` mode the agent stops the call before it happens, and the program gets an exception. Where people do the same thing on purpose, the agent only writes an event, for example when an administrator runs a script in a product that is made for scripts. In `monitor` mode it stops nothing and says what it would have stopped.

[`docs/detection.md`](docs/detection.md) explains the decision from the beginning, with every rule. [Known vulnerabilities](java-agent/docs/VULNERABILITIES.md) says for each kind of vulnerability in Java programs what stops it, or why nothing does.

## How the rules are tested

Every pull request that changes the agent runs all of this, in less than half an hour.

- **Real attacks are stopped.** Each script under [`java-agent/acceptance/vulhub/`](java-agent/acceptance/vulhub/) attacks a vulnerable product of [Vulhub](https://github.com/vulhub/vulhub) twice. Without the agent the attack has to succeed, and with it the attack has to fail. [The ledger](docs/development/vulhub-coverage.md) describes each script.
- **Ordinary work is not refused.** Products such as Jenkins, Keycloak, GitBucket, and Metabase run with the agent in `block` mode while an administrator and users do their work. Meanwhile strangers type ordinary texts into the same server, such as `for update` or `localhost:8080`. Nothing may be refused. The chosen tests of many open-source applications have to pass as they do without the agent.
- **Every Java version answers alike.** The [rule cases](java-agent/docs/RULE-CASES.md) run one operation each, an attack or a harmless look-alike, on every tested JDK.
- **No rule can break unnoticed.** What real programs did is recorded and judged again in seconds. Another check breaks the judgement in one place after the other and fails when no test notices.

A script reads the public databases every day and lists the known vulnerabilities that are about Java, so a new kind of attack shows up as a gap. [How the regression works](docs/development/regression.md) says what each step can show and what it cannot.

## By the numbers

A script generates this table from the hooks, the rules, and the test scripts in the repository.

<!-- BEGIN GENERATED metrics (java-agent/scripts/gen-detection-coverage.py) — do not edit between markers -->
| Metric | Value | Source |
|---|---|---|
| Where the agent watches | 23 ASM hook modules (`agents/java21`) | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| Detection rules | 41, of which the rule cases show 27 at work on attacks to stop and on look-alikes to allow | [DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md) |
| Exploit replay suite | 140 scenarios across 53 [Vulhub](https://github.com/vulhub/vulhub) roots (130 CVEs tracked) | [vulhub-coverage.md](docs/development/vulhub-coverage.md) |
| Ordinary use that must pass | 145 rule cases on every tested JDK and 35 more operations in the unit tests; stopping one fails the test | [RULE-CASES.md](java-agent/docs/RULE-CASES.md), [ordinary.txt](java-agent/core/src/test/resources/ordinary.txt) |
| Real products that must work as before | 52, used as people do every day while strangers type into the same server | [regression.md](docs/development/regression.md) |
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

[shirudo](https://github.com/shirudo-dev/shirudo) is an eBPF-based security platform with a pull-based, signed deployment model. A Java upatch is a signed shirudo package that carries a JAR. shirudo's own Java agent installs it in the JVMs of a host while they run, and takes it out again. OhMyRASP ships as a Java upatch package in [`deploy/shirudo/`](deploy/shirudo/README.md).

Install the `ohmyrasp` package. Every JVM on Java 8 or later that loads the package JAR starts the agent. A JVM on Java 7 or older starts without protection, and writes one JSON line to `stderr` that gives the reason. The package JAR does not need `ohmyrasp-daemon`. The signed JAR carries the mode, and the default mode is `block`. `OHMYRASP_MODE` and a control file cannot change the mode. By default the JAR starts no control-file poller and no log-file writer thread. Detections go to the JVM's `stderr` as JSON lines unless a log override names a file at startup.

Download the pre-built JAR and the package bundle from [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases). [deploy/shirudo/README.md](deploy/shirudo/README.md) says how to install the package and which JVMs get it. It also covers signing, verification, the advisories that the `ohmyrasp` package lists, and the limits.

## Trade-offs and limits

The agent starts on Java 8 and every later release. Automated probes run it on JDK 8, 11, 17, 21, and 25.

- **The agent compares texts and does not follow data.** It knows the usual encodings, and it remembers what clients sent for ten minutes, because programs often finish their work later. What the program has encrypted, or takes out of its database after a day, it cannot trace back to a client. When nobody can explain something grave, such as which program starts, it writes that down.
- **After a start it still has to learn what the program does by itself.** Until it has seen a statement or a command once, somebody who types exactly the same words can have it refused. [Known limitations](docs/detection.md#known-limitations) lists this and the other limits.
- **The agent trusts the JVM process.** A `-javaagent` runs inside the JVM that it protects. `root`, or the user that starts the JVM, can leave out `-javaagent` or override the environment variables. To prevent that, deploy the signed shirudo JAR with `lock_config=true` together with kernel enforcement such as the shirudo BPF upatches.
- **The software is pre-release.** OhMyRASP is experimental software before version 1.0. The APIs, the policy schemas, and the packaging formats can change before 1.0.

## Documentation

[The documentation index](docs/README.md) lists every guide, reference page, and runbook. To build and test OhMyRASP, read [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability or a detection bypass, read [SECURITY.md](SECURITY.md). [CHANGELOG.md](CHANGELOG.md) lists the changes in each release.

## Acknowledgements

OhMyRASP uses [ASM](https://asm.ow2.io/) for bytecode instrumentation. [OpenRASP](https://github.com/baidu/openrasp) informed the design. [Vulhub](https://github.com/vulhub/vulhub) supplies the vulnerable environments for the tests. The package in `deploy/shirudo/` targets [shirudo](https://github.com/shirudo-dev/shirudo).

## License

OhMyRASP is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
