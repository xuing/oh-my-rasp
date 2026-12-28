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

In a JVM the package is a *shield*: a module that shirudo's own Java agent installs, and takes out again. So the target needs the `java-agent` package of shirudo as well.

## Quick start

Install shirudo's `java-agent` and then `ohmyrasp`, on a shirudo of 18 December 2026 or later:

```sh
sudo shirudo bpm install <repository>/java-agent
sudo shirudo bpm install <repository>/ohmyrasp
```

`ohmyrasp.jar` is one shield for Java 8 and every later version, so a host with Java 8, 11, 17 and 21 applications needs no per-version setup. JVMs that already run take it within seconds, without a restart. [Which JVMs get it](#which-jvms-get-it) says which ones do not.

**Without shirudo**, the same file is an agent of its own, with the same settings. Put it on the host and add `Environment=JAVA_TOOL_OPTIONS=-javaagent:/opt/ohmyrasp/ohmyrasp.jar` to the unit of each service, or name it on the command line. It needs neither a daemon nor a control plane. Do not do both in one JVM.

## What the package contains

The agent has **23** hook modules and **41** rules, which [DETECTION-COVERAGE.md](../../java-agent/docs/DETECTION-COVERAGE.md) lists. **124** Vulhub acceptance scripts run the exploit on a supported JVM.

The [rule cases](../../java-agent/docs/RULE-CASES.md) run ordinary operations that look like an attack next to the attacks, on every tested Java version. The tests fail when the agent stops one.

## Check that it is active

A protected JVM writes one line to its standard error when it starts, before the application runs. It shows the baked mode, `block` here and `monitor` in a monitor build:

```text
[OHMYRASP] agent started with ASM transformer, standalone=true, mode=block
```

JVMs that start a Java agent with an appended bootstrap path may also print `OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes because bootstrap classpath has been appended`. It is the JVM's notice that class-data sharing is limited, not an error.

To ask a running JVM, read its system properties:

```sh
jcmd <pid> VM.system_properties | grep -E 'ohmyrasp.agent.state|shirudo.agent'
```

| Property | Meaning |
|---|---|
| `ohmyrasp.agent.state=installed` | The agent runs. |
| `ohmyrasp.agent.state=removed` | The agent was taken out of this JVM. |
| `ohmyrasp.agent.state=failed` | The agent could not start. The JVM runs without it. |
| `shirudo.agent.ohmyrasp=<payload>` | shirudo's agent installed the package with this payload digest. |
| `shirudo.agent=<digest>` | The JVM runs every shield that shirudo has loaded. |

After an installation or upgrade, check each target JVM. Look for both `ohmyrasp.agent.state=installed` and `shirudo.agent.ohmyrasp` with the expected payload digest. A JVM that missed the upgrade may still have the previous digest. The separate `shirudo.agent` property reports the status of the entire set of shields.

**If replacement fails**, shirudo does not automatically reinstall the shield it took out. The application keeps running without that shield. The state can be `removed` if shirudo rejected the new package before the agent started, or `failed` if startup failed. Check the reason on standard error, load a compatible shield and verify its digest and state again. You can do this in the same JVM.

When the shield cannot start, the JVM writes the reason to standard error. For a running JVM, shirudo receives the error and reports that the installation failed.

```text
shirudo agent: not installed: ohmyrasp: <reason>
```

When the reason is `OhMyRASP runs in this JVM already` or `NoClassDefFoundError: com/shirudo/agent/api/v1/Shield`, the JVM has our agent from a `-javaagent` option as well. It is protected, but shirudo cannot manage it. Take the option away and restart the JVM.

The message `OhMyRASP cannot watch these classes of this Java` means the agent could not instrument a required Java platform class. The shield cancels installation. Try a release that supports this JVM. If only application classes could not be changed, the shield starts and lists them under `These classes are not watched`. A direct `-javaagent` installation also uses this warning for platform classes.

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

- In block mode the agent blocks a finding when the evidence at the hook shows an attack, and logs one that only shows that an operation happened. A blocked call throws `OhMyRaspBlockException`; a request blocked at the servlet entry ends before application code runs. As a shield, each release has its classes in a package of its own, so a stack trace shows `io.r1a2b3c4.agent.hook.OhMyRaspBlockException`, with other digits.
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

## Load, Upgrade and Unload

```sh
sudo shirudo bpm install <repository>/ohmyrasp     # or: shirudo upatch load ohmyrasp.upatch
sudo shirudo bpm uninstall ohmyrasp                # or: shirudo upatch unload ohmyrasp.unload.upatch
```

None of the three needs a restart:

- **Load.** shirudo checks the signature, measures the load and puts the JAR into `/run/shirudo-java`, sealed. Its agent installs the shield in each JVM that it reaches. A request that a JVM is answering at that moment goes on unwatched, and the next one is checked.
- **Upgrade.** The old release goes out and the new one comes in. In a small application that takes about one second on Java 17 and later. On Java 8 and 11 it takes up to three seconds, and up to seven while the application is busy, and a little longer for each further upgrade of the same JVM. In between, the JVM runs without protection. The JVM keeps the classes of the old release until it ends, which takes about 5 MB for each release.
- **Unload.** The hooks do nothing from the first moment on. Then the changed classes get their own bytes back and the agent's threads end. One line on standard error says so: `[OHMYRASP] agent taken out`. When it names classes as well, these keep a call that does nothing, because the JVM cannot restore a class whose class loader is closed.

While classes are changed or restored, the application stands still for moments. With 20,000 loaded classes these took up to 0.03 seconds on Java 17 and later, and up to 0.12 seconds on Java 8.

## Which JVMs Get It

shirudo's agent decides that, for every shield alike:

- **JVMs that a systemd user manager starts** get the agent from `/run/environment.d/shirudo.conf`. A manager reads that file when it starts or reloads. After the first load of `java-agent`, run `systemctl --user daemon-reload` as the user of the JVM.
- **System services and direct logins** do not read it. Name shirudo's agent in the unit: `Environment=JAVA_TOOL_OPTIONS=-javaagent:/run/shirudo-java/java-agent.jar`. It then installs every loaded shield.
- **Containers** do not see `/run/shirudo-java`. Mount the directory read-only at the same path, and set the same option.
- **JVMs that already run** are asked to load the agent. One with `-XX:+DisableAttachMechanism`, for example, refuses. shirudo lists those that it did not reach. Restart them.

The shield writes its classes to a private directory below `java.io.tmpdir`, has the JVM open them, and deletes them at once. shirudo's agent needs a writable directory there too. A container with a read-only file system therefore needs a `tmpfs` at `/tmp`.

## Security Boundary

A Java upatch is **an application-level mitigation inside the JVM**, not a kernel security boundary:

- `shirudo`'s seal protects the JARs and the index in `/run/shirudo-java` from every task but its own, while `/run/environment.d/shirudo.conf` is not sealed.
- `root` or the user launching a JVM can override `JAVA_TOOL_OPTIONS`, start a JVM without `-javaagent` or refuse an attach. Use BPF upatches for policies that `root` must not bypass.
- Code of the application cannot take the agent out by calling a method of it. Only shirudo's agent holds what does that. Code that already runs in the JVM can still get around the agent ([known limitations](../../docs/detection.md#known-limitations)).
- A Java agent cannot query or call BPF upatches because shirudo's BPF LSM denies `BPF_OBJ_GET` and `BPF_PROG_TEST_RUN` to all tasks except `shirudo`.

## Verification and Smoke Tests

Validate Beefile syntax/limits, the staged JAR's manifest and properties, the `fixes` list and README freshness:

```sh
python3 deploy/shirudo/gen-readmes.py --check
./deploy/shirudo/verify-shirudo-upatch.sh --beefile-only
./deploy/shirudo/verify-shirudo-upatch.sh
```

Run the package in real JVMs on Java 8, 11, 17, 21 and 25, with shirudo's own agent. It goes in at the start of a JVM and by an attach, comes out, goes in again, is exchanged for another release, and runs beside shirudo's `java-base64` and `java-pqc-tls`, while threads work and attack:

```sh
java-agent/scripts/check-agent.sh --line java8,java11,java17,java21,java25 shirudo-shield
```
