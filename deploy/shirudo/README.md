# OhMyRASP Shirudo Java Upatch Package

> **Generated** by `deploy/shirudo/gen-readmes.py` from `java-agent/` sources and test suites.
> Re-run after changing hooks, transformers, or detectors; `--check` fails CI when stale.

Packages OhMyRASP's standalone, daemonless Java runtime self-protection agent as a
[shirudo](https://github.com/shirudo-dev/shirudo) Java upatch (a `.bee` package and
a signed `.upatch` artifact).

The pre-built JAR and the `deploy/shirudo/` bundle
(`ohmyrasp-shirudo-upatches-<version>.tar.gz`) are published on
[GitHub Releases](https://github.com/xuing/oh-my-rasp/releases), ready to sign
with `shirudo bpm build`.

## Quick start

Install the `ohmyrasp` package. It protects every JVM on the host from Java 8 on:

```sh
sudo shirudo bpm install <repository>/ohmyrasp
```

`ohmyrasp.jar` is one agent for Java 8 and every later version, so a host with Java 8, 11, 17 and 21 applications needs no per-version setup. The agent never stops a JVM from starting: when the agent cannot start, one JSON line on stderr says why and the application runs without protection.

A JVM that is given the agent more than once runs it once. The first copy the JVM reads starts, with its own settings, and each later one writes `"reason":"already-active"` and does nothing more. The JVM reads `JAVA_TOOL_OPTIONS` before its command line, so this package takes the place of an OhMyRASP agent that the command line names.

## What the package contains

The agent installs **37** ASM hook modules and has **64** `detect*` capabilities, which [DETECTION-COVERAGE.md](../../java-agent/docs/DETECTION-COVERAGE.md) lists. **123** Vulhub acceptance scripts run the exploit on a supported JVM.

Benign-traffic precision across the curated engine corpus: **0 / 416** false positives across **30** categories (0.0%; see [FALSE-POSITIVE-REPORT.md](../../java-agent/docs/FALSE-POSITIVE-REPORT.md)).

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

The agent injects ASM bytecode hooks at JVM class-load / retransform time across the following attack surfaces:

| Security Category | What It Inspects & Blocks | Hook Modules |
|---|---|---|
| **Command Execution & RCE** | Blocks exploit-grade `ProcessBuilder.start` / `Runtime.exec` calls (including OGNL, SpEL, MVEL, Groovy, JEXL, XStream, deserialization, and scheduler stacks) and Spark/YARN REST job submissions. | `ArgumentParserHookModule`, `ProcessHookModule`, `SparkSubmitHookModule`, `YarnSubmitHookModule` |
| **Elasticsearch LZ4 Transport (CVE-2026-82303)** | In block mode, isolates the declared compressed transport block and checks the decoder consumed its exact length. | `ElasticLz4HookModule` |
| **OpenJDK Base64 AVX-512 Guard (CVE-2026-114938)** | Zero-allocation arithmetic boundary check on `java.util.Base64$Decoder.decode0` blocking x86-64 AVX-512 tail-underflow inputs (Java2Shell / Java4Shell) before the native intrinsic runs. | `Base64HookModule` |
| **SQL Injection & JDBC** | Detects and blocks structural SQL injection across JDBC `Statement` drivers, MyBatis `BoundSql` order-by identifiers, GeoServer OGC CQL filters, H2 `INIT` code execution, Derby SQLJ loading, and MySQL `autoDeserialize` URLs. | `SqlHookModule` |
| **JNDI, Deserialization & XML/XXE** | Checks remote naming routes, including JDK JAAS directory lookups, and blocks dangerous `ObjectInputStream` / RMI / OpenWire / Hessian / Fastjson `autoType` / `1.2.83` class-resource gadgets, XMLDecoder graphs, and external XML entities (XXE). | `HessianHookModule`, `HttpInvokerHookModule`, `JavaBeansHookModule`, `JndiHookModule`, `ObjectInputStreamHookModule`, `OpenWireHookModule`, `PolymorphicDeserializationHookModule`, `RmiRegistryHookModule`, `SessionHookModule`, `XmlAttachmentHookModule`, `XmlRpcHookModule`, `XxeHookModule` |
| **HTTP Request, Path Confusion, Auth & SSRF** | Six-form URI path-confusion decoding (Shiro, GlassFish, Jetty, Spring), weak/default JWT HMAC secret checks, Shiro default `rememberMe` AES detection, forged internal identities, and cloud-metadata / loopback-admin / obfuscated-IP SSRF guards. | `JwtHookModule`, `NetworkHookModule`, `RequestBodyHookModule`, `ResponseHookModule`, `ServletHookModule`, `ServletParameterHookModule`, `WebFluxHookModule` |
| **File I/O, Uploads & Archive Traversal** | Guards sensitive reads (`/etc/passwd`, `/proc/self/environ`, SSH keys), webroot script writes, ZipSlip archive traversal (`ZipEntry` / 7z), multipart upload path traversal, and `.gnuplot` command injection. | `ArchiveHookModule`, `ContainerDeploymentHookModule`, `FileHookModule`, `IncludeHookModule`, `MultipartUploadHookModule` |
| **Expression Engines, Scripting, ClassLoading & JMX** | Inspects Nashorn/Rhino `ScriptEngine`, JEXL, Jakarta/JSP EL, `JavacTool`/Janino compilation, remote `URLClassLoader`/`RMIClassLoader` codebases, and mutating JMX MBean invocations. | `ClassLoaderHookModule`, `ExpressionHookModule`, `JavaCompilationHookModule`, `JmxHookModule`, `NativeLibraryHookModule`, `SpringConfigHookModule` |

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
