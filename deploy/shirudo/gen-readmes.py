#!/usr/bin/env python3
"""Generate the READMEs of the shirudo Java upatch package from the Java agent source and tests.

Writes:
  - deploy/shirudo/README.md
  - deploy/shirudo/ohmyrasp/README.md
  - the `fixes` line of deploy/shirudo/ohmyrasp/Beefile, from deploy/shirudo/fixes.toml

Usage:
  python3 deploy/shirudo/gen-readmes.py          # regenerate the three
  python3 deploy/shirudo/gen-readmes.py --check  # exit non-zero if any file is stale, or an advisory in
                                                 # fixes.toml lacks the evidence fixes_check.py asks for
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

SHIRUDO_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SHIRUDO_DIR.parent.parent
JAVA_AGENT = REPO_ROOT / "java-agent"
SCRIPTS_DIR = JAVA_AGENT / "scripts"
FP_REPORT = JAVA_AGENT / "docs" / "FALSE-POSITIVE-REPORT.md"

sys.path.insert(0, str(SCRIPTS_DIR))
import acceptance_scripts  # noqa: E402
import detector_entry_points  # noqa: E402
import fixes_check  # noqa: E402  (deploy/shirudo/, which is on sys.path as this script's directory)

PACKAGE = "ohmyrasp"
JAR = f"{PACKAGE}.jar"
OPTION = f"-javaagent:/run/shirudo-java/{JAR}"  # what shirudo adds to JAVA_TOOL_OPTIONS
JAVA8_OPTIONS_LIMIT = 1024  # bytes of JAVA_TOOL_OPTIONS an OpenJDK 8 reads (JDK-8288483)
REPO_URL = "https://github.com/xuing/oh-my-rasp"

# The category of each hook module (its class name without HookModule)
MODULE_CATEGORY = {
    "Process": "Command Execution & RCE",
    "ArgumentParser": "Command Execution & RCE",
    "SparkSubmit": "Command Execution & RCE",
    "YarnSubmit": "Command Execution & RCE",
    "ElasticLz4": "Elasticsearch LZ4 Transport (CVE-2026-82303)",
    "Base64": "OpenJDK Base64 AVX-512 Guard (CVE-2026-114938)",
    "Sql": "SQL Injection & JDBC",
    "Jndi": "JNDI, Deserialization & XML/XXE",
    "ObjectInputStream": "JNDI, Deserialization & XML/XXE",
    "PolymorphicDeserialization": "JNDI, Deserialization & XML/XXE",
    "Hessian": "JNDI, Deserialization & XML/XXE",
    "HttpInvoker": "JNDI, Deserialization & XML/XXE",
    "OpenWire": "JNDI, Deserialization & XML/XXE",
    "RmiRegistry": "JNDI, Deserialization & XML/XXE",
    "Session": "JNDI, Deserialization & XML/XXE",
    "XmlRpc": "JNDI, Deserialization & XML/XXE",
    "JavaBeans": "JNDI, Deserialization & XML/XXE",
    "Xxe": "JNDI, Deserialization & XML/XXE",
    "XmlAttachment": "JNDI, Deserialization & XML/XXE",
    "Servlet": "HTTP Request, Path Confusion, Auth & SSRF",
    "Jwt": "HTTP Request, Path Confusion, Auth & SSRF",
    "Network": "HTTP Request, Path Confusion, Auth & SSRF",
    "RequestBody": "HTTP Request, Path Confusion, Auth & SSRF",
    "Response": "HTTP Request, Path Confusion, Auth & SSRF",
    "ServletParameter": "HTTP Request, Path Confusion, Auth & SSRF",
    "WebFlux": "HTTP Request, Path Confusion, Auth & SSRF",
    "File": "File I/O, Uploads & Archive Traversal",
    "MultipartUpload": "File I/O, Uploads & Archive Traversal",
    "Archive": "File I/O, Uploads & Archive Traversal",
    "ContainerDeployment": "File I/O, Uploads & Archive Traversal",
    "Include": "File I/O, Uploads & Archive Traversal",
    "Expression": "Expression Engines, Scripting, ClassLoading & JMX",
    "JavaCompilation": "Expression Engines, Scripting, ClassLoading & JMX",
    "ClassLoader": "Expression Engines, Scripting, ClassLoading & JMX",
    "Jmx": "Expression Engines, Scripting, ClassLoading & JMX",
    "NativeLibrary": "Expression Engines, Scripting, ClassLoading & JMX",
    "SpringConfig": "Expression Engines, Scripting, ClassLoading & JMX",
}

CATEGORY_DESCRIPTIONS = {
    "Command Execution & RCE": (
        "Blocks exploit-grade `ProcessBuilder.start` / `Runtime.exec` calls (including "
        "OGNL, SpEL, MVEL, Groovy, JEXL, XStream, deserialization, and scheduler stacks) "
        "and Spark/YARN REST job submissions."
    ),
    "Elasticsearch LZ4 Transport (CVE-2026-82303)": (
        "In block mode, isolates the declared compressed transport block and checks the decoder consumed its exact length."
    ),
    "OpenJDK Base64 AVX-512 Guard (CVE-2026-114938)": (
        "Zero-allocation arithmetic boundary check on `java.util.Base64$Decoder.decode0` "
        "blocking x86-64 AVX-512 tail-underflow inputs (Java2Shell / Java4Shell) before the "
        "native intrinsic runs."
    ),
    "SQL Injection & JDBC": (
        "Detects and blocks structural SQL injection across JDBC `Statement` drivers, "
        "MyBatis `BoundSql` order-by identifiers, GeoServer OGC CQL filters, H2 `INIT` "
        "code execution, Derby SQLJ loading, and MySQL `autoDeserialize` URLs."
    ),
    "JNDI, Deserialization & XML/XXE": (
        "Checks remote naming routes, including JDK JAAS directory lookups, and blocks dangerous "
        "`ObjectInputStream` / RMI / OpenWire / Hessian / Fastjson `autoType` / `1.2.83` "
        "class-resource gadgets, XMLDecoder graphs, and external XML entities (XXE)."
    ),
    "HTTP Request, Path Confusion, Auth & SSRF": (
        "Six-form URI path-confusion decoding (Shiro, GlassFish, Jetty, Spring), weak/default "
        "JWT HMAC secret checks, Shiro default `rememberMe` AES detection, forged internal "
        "identities, and cloud-metadata / loopback-admin / obfuscated-IP SSRF guards."
    ),
    "File I/O, Uploads & Archive Traversal": (
        "Guards sensitive reads (`/etc/passwd`, `/proc/self/environ`, SSH keys), webroot "
        "script writes, ZipSlip archive traversal (`ZipEntry` / 7z), multipart upload path "
        "traversal, and `.gnuplot` command injection."
    ),
    "Expression Engines, Scripting, ClassLoading & JMX": (
        "Inspects Nashorn/Rhino `ScriptEngine`, JEXL, Jakarta/JSP EL, `JavacTool`/Janino "
        "compilation, remote `URLClassLoader`/`RMIClassLoader` codebases, and mutating JMX MBean invocations."
    ),
    "Other / Newly Added": "Additional ASM instrumentation hooks detected in agent sources.",
}

CATEGORY_ORDER = list(CATEGORY_DESCRIPTIONS.keys())


def hook_modules() -> dict[str, list[str]]:
    """The hook modules HookRegistry installs, by category."""
    registry = (JAVA_AGENT / "agents" / "java21" / "src" / "main" / "java" / "io" / "ohmyrasp" / "agent"
                / "asm" / "HookRegistry.java").read_text(encoding="utf-8")
    grouped: dict[str, list[str]] = {category: [] for category in CATEGORY_ORDER}
    for module in sorted(set(re.findall(r"new ([A-Za-z0-9]+HookModule)\(", registry))):
        grouped[MODULE_CATEGORY.get(module.removesuffix("HookModule"), "Other / Newly Added")].append(module)
    return {category: modules for category, modules in grouped.items() if modules}


def vulhub_script_count() -> int:
    """Vulhub scripts that run the exploit on a JVM the agent supports.

    A legacy-JVM script (Java 6 or 7, where the agent does not start and the JVM runs unprotected) or a setup/licence
    boundary script shows no block, so the count leaves both out (acceptance_scripts.is_boundary).
    """
    return sum(not acceptance_scripts.is_boundary(script) for script in acceptance_scripts.vulhub_scripts())


def extract_fp_summary() -> tuple[int, int, int, str]:
    text = FP_REPORT.read_text(encoding="utf-8")
    m = re.search(
        r"\|\s*\*\*Overall\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*([0-9.]+%)\*\*\s*\|",
        text,
    )
    cats = len(re.findall(r"^\| [A-Za-z0-9 ]+ \| \d+ \| \d+ \| [0-9.]+% \|$", text, re.M))
    if not m:
        return 0, 0, cats, "n/a"
    return int(m.group(1)), int(m.group(2)), cats, m.group(3)


def render_active_section(w) -> None:
    source = (JAVA_AGENT / "agents" / "java21" / "src" / "main" / "java" / "io" / "ohmyrasp" / "agent"
              / "BootstrapAgent.java").read_text(encoding="utf-8")
    start = "[OHMYRASP] agent started with ASM transformer, standalone="
    if start not in source:
        raise SystemExit("gen-readmes: the agent no longer writes this start line; update render_active_section")
    w("## Check that it is active")
    w("")
    w("A protected JVM writes one line to its standard error when it starts, before the application runs. It shows the "
      "baked mode, `block` here and `monitor` in a monitor build:")
    w("")
    w("```text")
    w(f"{start}true, mode=block")
    w("```")
    w("")
    w("JVMs that start a Java agent with an appended bootstrap path may also print "
      "`OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes because bootstrap "
      "classpath has been appended`. It is the JVM's notice that class-data sharing is limited, not an error.")
    w("")
    w("A JVM that was already running when the package was loaded shows none of this: it has to restart. "
      "A JVM that a systemd user manager starts also needs a manager that has read the change. The manager reads "
      "`/run/environment.d/shirudo.conf` when it starts and when it reloads, so a manager that started before the "
      "upatch was loaded (or unloaded) still passes the old options, and a restarted JVM starts without the agent. "
      "Run `systemctl --user daemon-reload` as the JVM's user, check with `systemctl --user show-environment | "
      "grep JAVA_TOOL_OPTIONS` that the manager now names the agent, then restart the JVM.")
    w("")
    w("To see whether a running JVM has the agent, look for the start line in its log, or ask the JVM: "
      "`jcmd <pid> VM.system_properties | grep ohmyrasp.agent.state` prints `ohmyrasp.agent.state=installed` when "
      "the agent runs in it, `failed` when the agent could not start, and nothing when the JVM was started without it.")
    w("")
    w("When the agent does not start, one JSON line on standard error says why, and the application starts all the same:")
    w("")
    w("- `{\"event\":\"ohmyrasp-agent-skipped\",\"reason\":\"unsupported-java\", ...}`: the JVM is Java 7 or older. "
      "It runs without protection.")
    w("- `{\"event\":\"ohmyrasp-agent-skipped\",\"reason\":\"already-active\", ...}`: the JVM was given the agent more "
      "than once, and an earlier copy runs. The JVM is protected.")
    w("- `{\"event\":\"ohmyrasp-agent-start-failed\", ...}`: the agent threw while starting. Protection is inactive "
      "or incomplete.")
    w("")
    w("Detections are JSON objects on the JVM's standard error, one per line after the prefix `[OHMYRASP]` "
      "(`\"kind\":\"detection\"`, with the hook, the rule in `algorithm`, and `action`: `block`, or `log` when the "
      "operation ran). Nothing is written to a file. Read them where the JVM's stderr goes: `journalctl -u <unit>` for "
      "a systemd unit, `docker logs <container>` for a container.")
    w("")


def render_top_readme(modules: dict[str, list[str]], vulhub: int, fp: tuple[int, int, int, str]) -> str:
    fp_inputs, fp_hits, fp_cats, fp_rate = fp
    lines: list[str] = []
    w = lines.append

    w("# OhMyRASP Shirudo Java Upatch Package")
    w("")
    w("> **Generated** by `deploy/shirudo/gen-readmes.py` from `java-agent/` sources and test suites.")
    w("> Re-run after changing hooks, transformers, or detectors; `--check` fails CI when stale.")
    w("")
    w("Packages OhMyRASP's standalone, daemonless Java runtime self-protection agent as a")
    w("[shirudo](https://github.com/shirudo-dev/shirudo) Java upatch (a `.bee` package and")
    w("a signed `.upatch` artifact).")
    w("")
    w("The pre-built JAR and the `deploy/shirudo/` bundle")
    w("(`ohmyrasp-shirudo-upatches-<version>.tar.gz`) are published on")
    w("[GitHub Releases](https://github.com/xuing/oh-my-rasp/releases), ready to sign")
    w("with `shirudo bpm build`.")
    w("")
    w("## Quick start")
    w("")
    w(f"Install the `{PACKAGE}` package. It protects every JVM on the host from Java 8 on:")
    w("")
    w("```sh")
    w(f"sudo shirudo bpm install <repository>/{PACKAGE}")
    w("```")
    w("")
    w(f"`{JAR}` is one agent for Java 8 and every later version, so a host with Java 8, 11, 17 and 21 applications "
      "needs no per-version setup. The agent never stops a JVM from starting: when the agent cannot start, one JSON "
      "line on stderr says why and the application runs without protection.")
    w("")
    w("A JVM that is given the agent more than once runs it once. The first copy the JVM reads starts, with its own "
      "settings, and each later one writes `\"reason\":\"already-active\"` and does nothing more. The JVM reads "
      "`JAVA_TOOL_OPTIONS` before its command line, so this package takes the place of an OhMyRASP agent that the "
      "command line names.")
    w("")
    w("## What the package contains")
    w("")
    w(f"The agent installs **{sum(map(len, modules.values()))}** ASM hook modules and has "
      f"**{len(detector_entry_points.capabilities())}** `detect*` capabilities, which "
      "[DETECTION-COVERAGE.md](../../java-agent/docs/DETECTION-COVERAGE.md) lists. "
      f"**{vulhub}** Vulhub acceptance scripts run the exploit on a supported JVM.")
    w("")
    w(
        f"Benign-traffic precision across the curated engine corpus: **{fp_hits} / {fp_inputs}** "
        f"false positives across **{fp_cats}** categories ({fp_rate}; see "
        "[FALSE-POSITIVE-REPORT.md](../../java-agent/docs/FALSE-POSITIVE-REPORT.md))."
    )
    w("")
    render_active_section(w)
    w("## Advisories the package lists")
    w("")
    w(f"`{PACKAGE}/Beefile` sets `fixes` in its `[upatches.tree]` entry, which shirudo's backend reads to show "
      "which loaded upatch covers an advisory a node is exposed to. "
      "The list means that the agent blocks the tested exploit path of that advisory inside the JVM; it does not "
      "patch the vulnerable library. It describes the block build: a monitor build only observes, so `build.sh --mode "
      "monitor` packages it from a Beefile without `fixes`, and `verify-shirudo-upatch.sh` checks that the baked mode "
      "and the Beefile agree. "
      "It is written from [fixes.toml](fixes.toml), which names for each advisory the Vulhub acceptance script that "
      "shows it, and `gen-readmes.py --check` fails when the list, the script or the evidence ledger disagree. "
      "`replay-fixes.sh` runs those scripts against the agent JAR; `fixes.toml` records the date of the last "
      "replay of each entry. "
      f"See [{PACKAGE}/README.md]({PACKAGE}/README.md) for the list.")
    w("")
    w("## Security Protections Included")
    w("")
    w("The agent injects ASM bytecode hooks at JVM class-load / retransform time across the following attack surfaces:")
    w("")
    w("| Security Category | What It Inspects & Blocks | Hook Modules |")
    w("|---|---|---|")
    for category, names in modules.items():
        w(f"| **{category}** | {CATEGORY_DESCRIPTIONS[category]} | {', '.join(f'`{name}`' for name in names)} |")
    w("")
    w("### Blocking Semantics")
    w("")
    w("- In block mode the agent blocks a finding when the evidence at the hook shows an attack, and logs one that only "
      "shows that an operation happened. A blocked call throws `OhMyRaspBlockException`; a request blocked at the "
      "servlet entry ends before application code runs.")
    w("- A finding outside an HTTP request (a scheduled job, a consumer, start-up code) is decided by what shows the "
      "attack: one whose argument is the exploit itself blocks, a cloud provider's own credential client reading "
      "instance metadata is logged, the rest (a remote class, a remote DTD, the metadata address included) blocks as "
      "inside a request. "
      f"`{PACKAGE}` bakes `outside_request` (`--outside-request log` at build time records those last findings and lets the operation run). [Outside an HTTP request](../../docs/detection.md#outside-an-http-request)")
    w("")
    w("## Standalone Profile (`META-INF/ohmyrasp-shirudo.properties`)")
    w("")
    w(f"`{JAR}` embeds `META-INF/ohmyrasp-shirudo.properties` so it runs without a host daemon, control file, or spool rotation:")
    w("")
    w("- `standalone=true`: turns control-file polling off, whatever control path is set.")
    w("- `lock_config=true`: `standalone`, `mode`, `outside_request` and `control` come only from this baked file; `OHMYRASP_MODE=off` and `OHMYRASP_CONTROL` are ignored, and a baked file without `control` polls no control file, not even the default `/tmp/ohmyrasp-control.json`. A locked JAR that is not standalone polls a baked control path, the default one included. `log` and `latency_sample` stay overridable, except that external overrides of `log` to `none`, `off`, or `disabled` are ignored so alerts cannot be silenced. The agent reads the file only from its own JAR; a same-named file on the application class path is ignored.")
    w("- `mode=block`: enables blocking immediately at JVM startup (use `--mode monitor` when building for observe-only rollout).")
    w("- `outside_request=block`: a finding outside an HTTP request blocks as inside one (see [Blocking Semantics](#blocking-semantics)).")
    w("- `control=none`: starts zero background control-poller threads.")
    w("- `log=stderr`: writes structured JSON detection events directly to `stderr` with zero file-writer threads and no `/tmp/ohmyrasp-events.jsonl`, unless a log override names a file at start-up.")
    w("- `latency_sample=0`: suppresses benign `hook_latency` telemetry lines.")
    w("")
    w("## Build")
    w("")
    w("Build and sign the `.bee` package into the current working directory:")
    w("")
    w("```sh")
    w(f'./deploy/shirudo/{PACKAGE}/build.sh "<version>" --keys-dir "<keys>"')
    w("```")
    w("")
    w("Stage only the JAR without invoking `shirudo bpm build` (for example before verification or smoke tests without operator keys):")
    w("")
    w("```sh")
    w(f"./deploy/shirudo/{PACKAGE}/build.sh --jar-only")
    w("```")
    w("")
    w("`build.sh` accepts `--mode block|monitor` and `--outside-request block|log` (both default to `block`) and honors `SHIRUDO_BIN` when `shirudo` is not on `PATH`. If `gradle` is not installed locally, it runs the Gradle Docker image that `java-agent/Dockerfile` pins, under the caller's UID/GID.")
    w("")
    w("## Load, Unload, and How `shirudo` Attaches the Agent")
    w("")
    w("Install a built `.bee` package (or load a signed `.upatch` directly) on a shirudo target:")
    w("")
    w("```sh")
    w(f"sudo shirudo bpm install <repository>/{PACKAGE}")
    w("# or load a standalone signed artifact:")
    w(f"sudo shirudo upatch load {PACKAGE}.upatch")
    w("```")
    w("")
    w("Unload on the target:")
    w("")
    w("```sh")
    w(f"sudo shirudo bpm uninstall {PACKAGE}")
    w("# or unload a standalone signed artifact:")
    w(f"sudo shirudo upatch unload {PACKAGE}.unload.upatch")
    w("```")
    w("")
    w("When a Java upatch `<name>` is loaded, `shirudo`:")
    w("")
    w("1. Verifies the ML-DSA-87 signature against the target's sealed `.bpf` keyring, extends the TPM2 measurement register with a `java_load` event, and seals the signed JAR at `/run/shirudo-java/<name>.jar` (mode `0644`).")
    w("2. Writes `/run/environment.d/shirudo.conf` with `-javaagent:/run/shirudo-java/<name>.jar` for each loaded Java upatch in name order, appended to `JAVA_TOOL_OPTIONS`.")
    w("")
    w("On `unload`, `shirudo` measures a `java_unload` event, replaces `/run/shirudo-java/<name>.jar` with a no-op stub JAR (so JVMs started from an already-running systemd user manager do not abort on a missing `-javaagent` path), and updates `/run/environment.d/shirudo.conf`.")
    w("")
    w("## Java 8 `JAVA_TOOL_OPTIONS` Limit")
    w("")
    w(f"OpenJDK 8 does not honor a `JAVA_TOOL_OPTIONS` of **{JAVA8_OPTIONS_LIMIT} bytes** or more, or more than **64 options**, and reports no error (JDK-8288483). shirudo's documentation says the trailing options are dropped; the control run in `smoke-test.sh` saw Temurin 8 ignore the whole variable at {JAVA8_OPTIONS_LIMIT} bytes, so the agent was lost. The package name is deliberately kept short: `{OPTION}` takes {len(OPTION)} bytes, which leaves the rest for other upatches and for what other `environment.d` files set. `{JAR}` omits `Boot-Class-Path`: the agent appends the JAR it was started from, the sealed `/run/shirudo-java/{JAR}`, to the bootstrap search itself.")
    w("")
    w("## Containers and System Services")
    w("")
    w("`systemd` user managers read `/run/environment.d/shirudo.conf` at startup and pass `JAVA_TOOL_OPTIONS` to JVMs they launch afterwards.")
    w("")
    w("- **Containers, system services, and direct logins** do not inherit user-manager `environment.d` files. Pass `-javaagent:/run/shirudo-java/<name>.jar` explicitly on the unit or container (for example via `JAVA_TOOL_OPTIONS` with the sealed JAR bind-mounted read-only).")
    w("- **Already-running JVMs** only read `JAVA_TOOL_OPTIONS` at process start and must be restarted to pick up a newly loaded or unloaded upatch.")
    w("- **A user manager that started before a load or unload** still passes the old options. Run `systemctl --user daemon-reload` as the JVM's user (or restart the manager) before restarting the JVM.")
    w("")
    w("## Security Boundary")
    w("")
    w("A Java upatch is **an application-level mitigation inside the JVM**, not a kernel security boundary:")
    w("")
    w("- `shirudo`'s seal protects `/run/shirudo-java/<name>.jar` from tampering by unprivileged tasks, while `/run/environment.d/shirudo.conf` is not sealed.")
    w("- `root` or the user launching a JVM can override `JAVA_TOOL_OPTIONS` or start a JVM without `-javaagent`. Use BPF upatches for policies that `root` must not bypass.")
    w("- A Java agent cannot query or call BPF upatches because shirudo's BPF LSM denies `BPF_OBJ_GET` and `BPF_PROG_TEST_RUN` to all tasks except `shirudo`.")
    w("")
    w("## Verification and Smoke Tests")
    w("")
    w("Validate Beefile syntax/limits, the staged JAR's manifest and properties, the `fixes` list and README freshness:")
    w("")
    w("```sh")
    w("python3 deploy/shirudo/gen-readmes.py --check")
    w("./deploy/shirudo/verify-shirudo-upatch.sh --beefile-only")
    w("./deploy/shirudo/verify-shirudo-upatch.sh")
    w("```")
    w("")
    w("Run the real-JVM Docker integration suite across Temurin 8, 11, 17, 21, and 25, including a JVM that is given the agent twice:")
    w("")
    w("```sh")
    w("./deploy/shirudo/smoke-test.sh")
    w("```")
    return "\n".join(lines) + "\n"


def render_package_readme(vulhub: int) -> str:
    entries = fixes_check.load()
    lines: list[str] = []
    w = lines.append

    w(f"# {PACKAGE}")
    w("")
    w("> **Generated** by `deploy/shirudo/gen-readmes.py` from `java-agent/` sources.")
    w("")
    w(
        f"OhMyRASP runtime self-protection for every Java on the host. The `{PACKAGE}` package installs one Java upatch, "
        f"`{JAR}`, a standalone, daemonless agent for Java 8 and every later version. It hooks the JVM's own sinks "
        "(process execution, JNDI, deserialization, SQL, file writes, XXE, SSRF, expression engines) and blocks "
        f"exploit-grade calls inside the JVM, backed by **{vulhub}** end-to-end Vulhub acceptance scripts that run the "
        "exploit on a supported JVM."
    )
    w("")
    w("## Install and uninstall")
    w("")
    w("```sh")
    w(f"sudo shirudo bpm install <repository>/{PACKAGE}")
    w(f"sudo shirudo bpm uninstall {PACKAGE}")
    w("```")
    w("")
    w(f"The upatch is also loadable on its own (`shirudo upatch load {PACKAGE}.upatch`, `shirudo upatch unload "
      f"{PACKAGE}.unload.upatch`). shirudo seals the JAR at `/run/shirudo-java/{JAR}` and adds "
      f"`{OPTION}` to the `JAVA_TOOL_OPTIONS` of the JVMs that systemd user managers start. "
      "A JVM that is already running has to restart to pick the change up. System services and containers do not "
      f"inherit it: pass the same `-javaagent` in their own unit or `JAVA_TOOL_OPTIONS`.")
    w("")
    w("The agent never stops a JVM from starting. When the agent cannot start, one JSON line on stderr says why and the "
      "application runs without protection. A JVM that is given the agent more than once runs it once: each later copy "
      "writes `\"reason\":\"already-active\"`.")
    w("")
    render_active_section(w)
    w("## Monitor and block builds")
    w("")
    w("The mode is baked into the JAR when it is built, and no control file or environment variable changes it at run "
      "time. A package built with `build.sh --mode block` (the default) blocks exploit-grade calls; one built with "
      "`build.sh --mode monitor` writes the same events with `log` as the action and blocks nothing. Start with "
      "a monitor build to observe a host, then install the block build. A monitor build lists no `fixes` (see below), "
      "and its `build.sh` says so when it builds.")
    w("")
    w("```sh")
    w(f"./deploy/shirudo/{PACKAGE}/build.sh --mode monitor \"<version>\" --keys-dir \"<keys>\"")
    w("```")
    w("")
    w("## Advisories listed in `fixes`")
    w("")
    w("The block build of this package lists these advisories in the `fixes` key of its Beefile. The list means that "
      "the agent blocks the tested exploit path of that advisory inside the JVM; it does not patch the vulnerable "
      "library. A monitor build only observes, so it is packaged from a Beefile without `fixes`.")
    w("")
    w("Each advisory is backed by a Vulhub acceptance script that exploits an unprotected container and then sends the "
      "same request to a protected one. `deploy/shirudo/replay-fixes.sh` runs the scripts against the agent JAR; "
      "this table gives the date of the last replay of each entry and the JAR it ran against.")
    w("")
    w("| Advisory | Acceptance script (under `java-agent/`) | Last replayed |")
    w("|---|---|---|")
    for entry in entries:
        w(f"| {entry.id} | {', '.join(f'`{s}`' for s in entry.scripts)} | {entry.replayed} with `{entry.replayed_with}` |")
    w("")
    w("## Limits")
    w("")
    w("- A Java agent is an application-level mitigation inside the JVM, not a kernel security boundary against "
      "`root` or the JVM-launching user.")
    w(f"- OpenJDK 8 ignores a `JAVA_TOOL_OPTIONS` of {JAVA8_OPTIONS_LIMIT} bytes or more without an error; the short "
      f"package name keeps this option at {len(OPTION)} bytes.")
    w("- The signed `.upatch` artifact must stay under shirudo's 16 MiB limit.")
    w("")
    w("## Documentation")
    w("")
    w(f"- [Shirudo package: build, verify, how shirudo loads it]({REPO_URL}/blob/main/deploy/shirudo/README.md)")
    w(f"- [The Java agent: how it starts, modes and settings]({REPO_URL}/blob/main/docs/agent.md)")
    w(f"- [Detection coverage and policies]({REPO_URL}/blob/main/docs/detection.md)")
    w(f"- [Releases]({REPO_URL}/releases)")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if any generated README is stale")
    args = parser.parse_args()

    vulhub = vulhub_script_count()

    # The Beefile's `fixes` line comes from fixes.toml, and every entry must hold (see fixes_check.py).
    beefile = fixes_check.BEEFILE
    current_beefile = beefile.read_text(encoding="utf-8")
    outputs: dict[pathlib.Path, str] = {
        beefile: fixes_check.render_beefile(current_beefile),
        SHIRUDO_DIR / "README.md": render_top_readme(hook_modules(), vulhub, extract_fp_summary()),
        SHIRUDO_DIR / PACKAGE / "README.md": render_package_readme(vulhub),
    }

    stale: list[pathlib.Path] = []
    for path, content in outputs.items():
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current == content:
            if not args.check:
                print(f"up-to-date {path.relative_to(REPO_ROOT)}")
        elif args.check:
            stale.append(path)
        else:
            path.write_text(content, encoding="utf-8")
            print(f"wrote {path.relative_to(REPO_ROOT)}")

    # Once the Beefile is written, what is left is an entry of fixes.toml that does not hold. In --check mode a
    # Beefile that differs is already one of the stale files above.
    problems, _ = fixes_check.check(compare_beefile=False)
    for problem in problems:
        print(f"FIXES: {problem}", file=sys.stderr)
    if stale:
        for path in stale:
            print(f"STALE: {path.relative_to(REPO_ROOT)}", file=sys.stderr)
        print("Run: python3 deploy/shirudo/gen-readmes.py", file=sys.stderr)
    if stale or problems:
        return 1
    if args.check:
        print(f"OK readmes: {len(outputs)} files up-to-date")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
