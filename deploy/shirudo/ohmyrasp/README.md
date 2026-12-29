# ohmyrasp

> **Generated** by `deploy/shirudo/gen-readmes.py` from `java-agent/` sources.

OhMyRASP runtime self-protection for every Java on the host. The `ohmyrasp` package installs one Java upatch, `ohmyrasp.jar`, a standalone, daemonless shield for Java 8 and every later version. shirudo's `java-agent` package runs it. It hooks the JVM's own sinks (process execution, JNDI, deserialization, SQL, file writes, XXE, SSRF, expression engines) and blocks exploit-grade calls inside the JVM, backed by **124** end-to-end Vulhub acceptance scripts that run the exploit on a supported JVM.

## Install and uninstall

```sh
sudo shirudo bpm install <repository>/java-agent
sudo shirudo bpm install <repository>/ohmyrasp
sudo shirudo bpm uninstall ohmyrasp
```

The upatch is also loadable on its own (`shirudo upatch load ohmyrasp.upatch`, `shirudo upatch unload ohmyrasp.unload.upatch`). JVMs that already run take a load, an upgrade and an unload without a restart. System services and containers need shirudo's agent in their own unit or options: `-javaagent:/run/shirudo-java/java-agent.jar`. A container has to mount `/run/shirudo-java` as well.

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

## Monitor and block builds

The mode is baked into the JAR when it is built, and no control file or environment variable changes it at run time. A package built with `build.sh --mode block` (the default) blocks exploit-grade calls; one built with `build.sh --mode monitor` writes the same events with `log` as the action and blocks nothing. Start with a monitor build to observe a host, then install the block build. A monitor build lists no `fixes` (see below), and its `build.sh` says so when it builds.

```sh
./deploy/shirudo/ohmyrasp/build.sh --mode monitor "<version>" --keys-dir "<keys>"
```

## Advisories listed in `fixes`

The block build of this package lists these advisories in the `fixes` key of its Beefile. The list means that the agent blocks the tested exploit path of that advisory inside the JVM; it does not patch the vulnerable library. A monitor build only observes, so it is packaged from a Beefile without `fixes`.

Each advisory is backed by a Vulhub acceptance script that exploits an unprotected container and then sends the same request to a protected one. `deploy/shirudo/replay-fixes.sh` runs the scripts against the agent JAR; this table gives the date of the last replay of each entry and the JAR it ran against.

| Advisory | Acceptance script (under `java-agent/`) | Last replayed |
|---|---|---|
| CVE-2021-44228 | `acceptance/vulhub/log4j/solr-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2022-22965 | `acceptance/vulhub/spring/java11.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2022-22963 | `acceptance/vulhub/spring/function-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2022-22947 | `acceptance/vulhub/spring/gateway-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2017-5638 | `acceptance/vulhub/struts2/s2045-java8.sh`, `acceptance/vulhub/struts2/s2046-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2020-17530 | `acceptance/vulhub/struts2/s2061-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2017-18349 | `acceptance/vulhub/fastjson/java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2016-4437 | `acceptance/vulhub/shiro/4437-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2020-14882 | `acceptance/vulhub/weblogic/14883-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2017-12615 | `acceptance/vulhub/tomcat/12615-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2019-17558 | `acceptance/vulhub/solr/velocity-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |
| CVE-2023-21839 | `acceptance/vulhub/weblogic/21839-java8.sh` | 2026-12-29 with `ohmyrasp-agent-all.jar` |

## Limits

- A Java agent is an application-level mitigation inside the JVM, not a kernel security boundary against `root` or the JVM-launching user.
- The signed `.upatch` artifact must stay under shirudo's 16 MiB limit.

## Documentation

- [Shirudo package: build, verify, how shirudo loads it](https://github.com/xuing/oh-my-rasp/blob/main/deploy/shirudo/README.md)
- [The Java agent: how it starts, modes and settings](https://github.com/xuing/oh-my-rasp/blob/main/docs/agent.md)
- [Detection coverage and policies](https://github.com/xuing/oh-my-rasp/blob/main/docs/detection.md)
- [Releases](https://github.com/xuing/oh-my-rasp/releases)
