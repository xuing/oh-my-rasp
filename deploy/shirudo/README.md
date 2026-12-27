# OhMyRASP Shirudo Java Upatch Package

> **Generated** by `deploy/shirudo/gen-readmes.py` from `java-agent/` sources and test suites.
> Re-run after changing hooks or rules; `--check` fails CI when stale.

Packages OhMyRASP's standalone, daemonless Java runtime self-protection agent as a
[shirudo](https://github.com/shirudo-dev/shirudo) Java upatch (a `.bee` package and
a signed `.upatch` artifact).

The pre-built JAR and the `deploy/shirudo/` bundle
(`ohmyrasp-shirudo-upatches-<version>.tar.gz`) are published on
[GitHub Releases](https://github.com/xuing/oh-my-rasp/releases), ready to sign
with `shirudo bpm build`.

**The present shirudo does not take this package yet.** Since 18 December 2026 its own `java-agent` package is the only agent that it loads into a JVM, and every other Java upatch is a shield that this agent runs. This package still is an agent of its own. `shirudo bpm build` has refused it since 30 November 2026, because its manifest names no `Shirudo-Agent-Version`. Until it is a shield, give the JAR to the JVMs yourself: put it on the host and add `Environment=JAVA_TOOL_OPTIONS=-javaagent:/opt/ohmyrasp/ohmyrasp.jar` to the unit of each service, or name it on the command line. It needs neither a daemon nor a control plane. What follows is about a shirudo from before that.

## Quick start

Install the `ohmyrasp` package. It protects every JVM on the host from Java 8 on:

```sh
sudo shirudo bpm install <repository>/ohmyrasp
```

`ohmyrasp.jar` is one agent for Java 8 and every later version, so a host with Java 8, 11, 17 and 21 applications needs no per-version setup. The agent never stops a JVM from starting: when the agent cannot start, one JSON line on stderr says why and the application runs without protection.

A JVM that is given the agent more than once runs it once. The first copy the JVM reads starts, with its own settings, and each later one writes `"reason":"already-active"` and does nothing more. The JVM reads `JAVA_TOOL_OPTIONS` before its command line, so this package takes the place of an OhMyRASP agent that the command line names.

## What the package contains

The agent has **23** hook modules and **41** rules, which [DETECTION-COVERAGE.md](../../java-agent/docs/DETECTION-COVERAGE.md) lists. **124** Vulhub acceptance scripts run the exploit on a supported JVM.

The [rule cases](../../java-agent/docs/RULE-CASES.md) run ordinary operations that look like an attack next to the attacks, on every tested Java version. The tests fail when the agent stops one.

## Check that it is active

A protected JVM writes one line to its standard error when it starts, before the application runs. It shows the baked mode, `block` here and `monitor` in a monitor build:

```text
[OHMYRASP] agent started with ASM transformer, standalone=true, mode=block
```

JVMs that start a Java agent with an appended bootstrap path may also print `OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes because bootstrap classpath has been appended`. It is the JVM's notice that class-data sharing is limited, not an error.

A JVM that was already running when the package was loaded shows none of this: it has to restart. A JVM that a systemd user manager starts also needs a manager that has read the change. The manager reads `/run/environment.d/shirudo.conf` when it starts and when it reloads, so a manager that started before the upatch was loaded (or unloaded) still passes the old options, and a restarted JVM starts without the agent. Run `systemctl --user daemon-reload` as the JVM's user, check with `systemctl --user show-environment | grep JAVA_TOOL_OPTIONS` that the manager now names the agent, then restart the JVM.

To see whether a running JVM has the agent, look for the start line in its log, or ask the JVM: `jcmd <pid> VM.system_properties | grep ohmyrasp.agent.state` prints `ohmyrasp.agent.state=installed` when the agent runs in it, `failed` when the agent could not start, and nothing when the JVM was started without it.

When the agent does not start, one JSON line on standard error says why, and the application starts all the same:

- `{"event":"ohmyrasp-agent-skipped","reason":"unsupported-java", ...}`: the JVM is Java 7 or older. It runs without protection.
- `{"event":"ohmyrasp-agent-skipped","reason":"already-active", ...}`: the JVM was given the agent more than once, and an earlier copy runs. The JVM is protected.
- `{"event":"ohmyrasp-agent-start-failed", ...}`: the agent threw while starting. Protection is inactive or incomplete.

Detections are JSON objects on the JVM's standard error, one per line after the prefix `[OHMYRASP]` (`"kind":"detection"`, with the hook, the rule in `algorithm`, and `action`: `block`, or `log` when the operation ran). Nothing is written to a file. Read them where the JVM's stderr goes: `journalctl -u <unit>` for a systemd unit, `docker logs <container>` for a container.

## Advisories the package lists

`ohmyrasp/Beefile` sets `fixes` in its `[upatches.tree]` entry, which shirudo's backend reads to show which loaded upatch covers an advisory a node is exposed to. The list means that the agent blocks the tested exploit path of that advisory inside the JVM; it does not patch the vulnerable library. It describes the block build: a monitor build only observes, so `build.sh --mode monitor` packages it from a Beefile without `fixes`, and `verify-shirudo-upatch.sh` checks that the baked mode and the Beefile agree. It is written from [fixes.toml](fixes.toml), which names for each advisory the Vulhub acceptance script that shows it, and `gen-readmes.py --check` fails when the list, the script or the evidence ledger disagree. `replay-fixes.sh` runs those scripts against the agent JAR; `fixes.toml` records the date of the last replay of each entry. See [ohmyrasp/README.md](ohmyrasp/README.md) for the list.

## Security Protections Included

A rule works without a policy unless its text says otherwise. The optional decision model has further rules.

| What it finds | When |
|---|---|
| **Base64 input that corrupts memory** | Base64 input has the length and padding that make the JDK's fast decoder for AVX-512 processors write outside its buffer (CVE-2026-114938). |
| **Setting of the framework changed** | A request reaches a setting of the framework or of a database driver that it should not be able to change, such as the class loader behind a form field. |
| **Command changed from outside** | Text from outside becomes part of the grammar of a command: it adds a second command, an option that runs code, or an environment variable that loads a library. |
| **Connection back to this machine** | A request makes the application connect to the machine it runs on, to the address where a cloud provider keeps credentials for it, or over a protocol that is not meant for documents. |
| **Connection into the private network** | A client from outside makes the application connect to an address of the private network, where the client cannot go itself. |
| **Type that only attacks create** | Data that is being turned into objects names a class that is no use to the application and does harm when it is created. |
| **Application deployed by a stranger** | A request brings a complete web application that this server will run. People the application let in may deploy one, so for them it is only recorded. |
| **Evaluated code matches a pattern** | Code the application evaluates matches a regular expression from the policy. Checked only when the policy has a rule for it. Every piece of code takes as much longer as the expression does. |
| **Something only attackers do** | The operation is one that no application needs: a shell connected to another machine, a lookup at a service that tells attackers their attack works, or a database driver told to run a script from elsewhere. |
| **Known vulnerability of one product** | The request has what only an attack on one published vulnerability of one product has, such as the path that gets past the login of TeamCity (CVE-2023-42793). The event names the vulnerability and the product. Requests like that are not part of the ordinary use of any version. |
| **Code loaded from a place chosen outside** | The application is about to load code, or an object that brings its own code, from a place that a request or content such as a log message named: a remote class, a directory lookup, a native library, a script for a database. |
| **Path that misleads a login** | The path of a request is written so that a login takes it for one page and the server opens another, or a request makes the application hand it on to a page that the server hides. |
| **Script in a page from outside** | Text from the address or a form of a request stands in the page that answers it, in a place where the visitor's browser runs it: as a script, as code of a tag, or as a tag that loads another page. When a page of the same site sent the request, it is only recorded. |
| **Query changed from outside** | Text from a request is more than a value in a query: it adds a condition, a clause or another statement. |
| **Read outside the chosen folder** | A request makes the application read or list something outside the folder the application chose. |
| **Memory of the program handed out** | A request makes the application write down everything it keeps in memory, with the passwords and logins of everybody who uses it. People the application let in may have that, and for a client in the same private network it is only recorded. |
| **Private file read** | A request, or content such as an XML document, makes the application read a file that belongs to the operating system or keeps secrets. |
| **Login with a default password** | A request to a login or administration page uses the user name and password that a product is delivered with. It is only recorded, because the login itself is an ordinary one. |
| **Token signed with a default secret** | The request's bearer token (JWT) is signed with a well-known default secret, so anyone could have made it. |
| **Request poses as an internal service** | A request to a sensitive path presents the user agent that Nacos servers use among themselves, a known way around Nacos's login. |
| **Request goes on after its token failed** | In DataEase, a request goes on to the application although the check of its login token (JWT) failed. |
| **Job from somebody without the role for it** | Spark or YARN takes a job over its REST interface from somebody without the role that the deployment asks for. A job runs any program, so only the deployment can say who may send one. Checked only when it names that role. |
| **Request from a security scanner** | The request's user agent names a known scanner, such as sqlmap or Nikto. Checked only when the policy has a rule for it. |
| **Personal data in a response** | A response holds what looks like a Chinese identity card number, a mobile phone number or a bank card number. Checked only when the policy has a rule for it, because every answer has to be read for that. |
| **Whole script handed in** | A request hands in a complete shell script or program text, and the application is about to run it. People the application let in may use such a feature, so for them it is only recorded. |
| **SQL matches a pattern** | A SQL query matches a regular expression from the policy. Checked only when the policy has a rule for it. Every query takes as much longer as the expression does. |
| **Program chosen from outside** | The application is about to start a program that a request chose, or that content such as a template or a serialized object chose. Only the application itself should choose which programs run. |
| **Code written by a request** | Text from a request is about to run as code: it calls methods, names classes or creates objects in an expression, a template, a script or Java source. |
| **Change outside the chosen folder** | A request, or an archive that is being unpacked, makes the application write or delete a file outside the folder the application chose. |
| **File that the server will run** | A request named a file that this server runs when somebody asks for it, such as a JSP page. |

### Blocking Semantics

- In block mode the agent blocks a finding when the evidence at the hook shows an attack, and logs one that only shows that an operation happened. A blocked call throws `OhMyRaspBlockException`; a request blocked at the servlet entry ends before application code runs.
- A finding outside an HTTP request (a scheduled job, a consumer, start-up code) is decided by what shows the attack: one whose argument is the exploit itself blocks, a cloud provider's own credential client reading instance metadata is logged, the rest (a remote class, a remote DTD, the metadata address included) blocks as inside a request. `ohmyrasp` bakes `outside_request` (`--outside-request log` at build time records those last findings and lets the operation run). [Outside an HTTP request](../../docs/detection.md#outside-an-http-request)

## Standalone Profile (`META-INF/ohmyrasp-shirudo.properties`)

`ohmyrasp.jar` embeds `META-INF/ohmyrasp-shirudo.properties` so it runs without a host daemon, control file, or spool rotation:

- `standalone=true`: turns control-file polling off, whatever control path is set.
- `lock_config=true`: `standalone`, `mode`, `outside_request` and `control` come only from this baked file; `OHMYRASP_MODE=off` and `OHMYRASP_CONTROL` are ignored, and a baked file without `control` polls no control file, not even the default `/tmp/ohmyrasp-control.json`. A locked JAR that is not standalone polls a baked control path, the default one included. `log` and `latency_sample` stay overridable, except that external overrides of `log` to `none`, `off`, or `disabled` are ignored so alerts cannot be silenced. The agent reads the file only from its own JAR; a same-named file on the application class path is ignored.
- `mode=block`: enables blocking immediately at JVM startup (use `--mode monitor` when building for observe-only rollout).
- `outside_request=block`: a finding outside an HTTP request blocks as inside one (see [Blocking Semantics](#blocking-semantics)).
- `control=none`: starts zero background control-poller threads.
- `log=stderr`: writes structured JSON detection events directly to `stderr` with zero file-writer threads and no `/tmp/ohmyrasp-events.jsonl`, unless a log override names a file at start-up.
- `latency_sample=0`: suppresses benign `hook_latency` telemetry lines.

## Build

Build and sign the `.bee` package into the current working directory:

```sh
./deploy/shirudo/ohmyrasp/build.sh "<version>" --keys-dir "<keys>"
```

Stage only the JAR without invoking `shirudo bpm build` (for example before verification or smoke tests without operator keys):

```sh
./deploy/shirudo/ohmyrasp/build.sh --jar-only
```

`build.sh` accepts `--mode block|monitor` and `--outside-request block|log` (both default to `block`) and honors `SHIRUDO_BIN` when `shirudo` is not on `PATH`. If `gradle` is not installed locally, it runs the Gradle Docker image that `java-agent/Dockerfile` pins, under the caller's UID/GID.

## Load, Unload, and How `shirudo` Attaches the Agent

Install a built `.bee` package (or load a signed `.upatch` directly) on a shirudo target:

```sh
sudo shirudo bpm install <repository>/ohmyrasp
# or load a standalone signed artifact:
sudo shirudo upatch load ohmyrasp.upatch
```

Unload on the target:

```sh
sudo shirudo bpm uninstall ohmyrasp
# or unload a standalone signed artifact:
sudo shirudo upatch unload ohmyrasp.unload.upatch
```

When a Java upatch `<name>` is loaded, `shirudo`:

1. Verifies the ML-DSA-87 signature against the target's sealed `.bpf` keyring, extends the TPM2 measurement register with a `java_load` event, and seals the signed JAR at `/run/shirudo-java/<name>.jar` (mode `0644`).
2. Writes `/run/environment.d/shirudo.conf` with `-javaagent:/run/shirudo-java/<name>.jar` for each loaded Java upatch in name order, appended to `JAVA_TOOL_OPTIONS`.

On `unload`, `shirudo` measures a `java_unload` event, replaces `/run/shirudo-java/<name>.jar` with a no-op stub JAR (so JVMs started from an already-running systemd user manager do not abort on a missing `-javaagent` path), and updates `/run/environment.d/shirudo.conf`.

## Java 8 `JAVA_TOOL_OPTIONS` Limit

OpenJDK 8 does not honor a `JAVA_TOOL_OPTIONS` of **1024 bytes** or more, or more than **64 options**, and reports no error (JDK-8288483). shirudo's documentation says the trailing options are dropped; the control run in `smoke-test.sh` saw Temurin 8 ignore the whole variable at 1024 bytes, so the agent was lost. The package name is deliberately kept short: `-javaagent:/run/shirudo-java/ohmyrasp.jar` takes 41 bytes, which leaves the rest for other upatches and for what other `environment.d` files set. `ohmyrasp.jar` omits `Boot-Class-Path`: the agent appends the JAR it was started from, the sealed `/run/shirudo-java/ohmyrasp.jar`, to the bootstrap search itself.

## Containers and System Services

`systemd` user managers read `/run/environment.d/shirudo.conf` at startup and pass `JAVA_TOOL_OPTIONS` to JVMs they launch afterwards.

- **Containers, system services, and direct logins** do not inherit user-manager `environment.d` files. Pass `-javaagent:/run/shirudo-java/<name>.jar` explicitly on the unit or container (for example via `JAVA_TOOL_OPTIONS` with the sealed JAR bind-mounted read-only).
- **Already-running JVMs** only read `JAVA_TOOL_OPTIONS` at process start and must be restarted to pick up a newly loaded or unloaded upatch.
- **A user manager that started before a load or unload** still passes the old options. Run `systemctl --user daemon-reload` as the JVM's user (or restart the manager) before restarting the JVM.

## Security Boundary

A Java upatch is **an application-level mitigation inside the JVM**, not a kernel security boundary:

- `shirudo`'s seal protects `/run/shirudo-java/<name>.jar` from tampering by unprivileged tasks, while `/run/environment.d/shirudo.conf` is not sealed.
- `root` or the user launching a JVM can override `JAVA_TOOL_OPTIONS` or start a JVM without `-javaagent`. Use BPF upatches for policies that `root` must not bypass.
- A Java agent cannot query or call BPF upatches because shirudo's BPF LSM denies `BPF_OBJ_GET` and `BPF_PROG_TEST_RUN` to all tasks except `shirudo`.

## Verification and Smoke Tests

Validate Beefile syntax/limits, the staged JAR's manifest and properties, the `fixes` list and README freshness:

```sh
python3 deploy/shirudo/gen-readmes.py --check
./deploy/shirudo/verify-shirudo-upatch.sh --beefile-only
./deploy/shirudo/verify-shirudo-upatch.sh
```

Run the real-JVM Docker integration suite across Temurin 8, 11, 17, 21, and 25, including a JVM that is given the agent twice:

```sh
./deploy/shirudo/smoke-test.sh
```
