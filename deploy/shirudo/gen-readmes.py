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
import json
import pathlib
import re
import sys

SHIRUDO_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SHIRUDO_DIR.parent.parent
JAVA_AGENT = REPO_ROOT / "java-agent"
SCRIPTS_DIR = JAVA_AGENT / "scripts"

sys.path.insert(0, str(SCRIPTS_DIR))
import acceptance_scripts  # noqa: E402
import fixes_check  # noqa: E402  (deploy/shirudo/, which is on sys.path as this script's directory)
import rule_catalogue  # noqa: E402

PACKAGE = "ohmyrasp"
JAR = f"{PACKAGE}.jar"
AGENT_OPTION = "-javaagent:/run/shirudo-java/java-agent.jar"  # shirudo's own agent, which runs every shield
REPO_URL = "https://github.com/xuing/oh-my-rasp"


def hook_module_count() -> int:
    registry = (JAVA_AGENT / "agents" / "java21" / "src" / "main" / "java" / "io" / "ohmyrasp" / "agent"
                / "asm" / "HookRegistry.java").read_text(encoding="utf-8")
    return len(re.findall(r"new [A-Za-z0-9]+HookModule\(", registry))


def rules_table() -> list[str]:
    """Every rule but those of the optional decision model, for a reader who does not know the names."""
    rules = json.loads((JAVA_AGENT / "rules" / "registry.json").read_text(encoding="utf-8"))["rules"]
    texts = rule_catalogue.descriptions()
    return ["| What it finds | When |", "|---|---|", *(
        f"| **{rule['title']}** | {texts[rule['canonical_id']]} |" for rule in rules
        if not rule["canonical_id"].endswith("_semantic_decision"))]


def vulhub_script_count() -> int:
    """Vulhub scripts that run the exploit on a JVM the agent supports.

    A legacy-JVM script (Java 6 or 7, where the agent does not start and the JVM runs unprotected) or a setup/licence
    boundary script shows no block, so the count leaves both out (acceptance_scripts.is_boundary).
    """
    return sum(not acceptance_scripts.is_boundary(script) for script in acceptance_scripts.vulhub_scripts())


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
    w("To ask a running JVM, read its system properties:")
    w("")
    w("```sh")
    w("jcmd <pid> VM.system_properties | grep -E 'ohmyrasp.agent.state|shirudo.agent'")
    w("```")
    w("")
    w("| Property | Meaning |")
    w("|---|---|")
    w("| `ohmyrasp.agent.state=installed` | The agent runs. |")
    w("| `ohmyrasp.agent.state=removed` | The agent was taken out of this JVM. |")
    w("| `ohmyrasp.agent.state=failed` | The agent could not start. The JVM runs without it. |")
    w(f"| `shirudo.agent.{PACKAGE}=<payload>` | shirudo's agent installed the package with this payload digest. |")
    w("| `shirudo.agent=<digest>` | The JVM runs every shield that shirudo has loaded. |")
    w("")
    w("After an installation or upgrade, check each target JVM. Look for both `ohmyrasp.agent.state=installed` and "
      f"`shirudo.agent.{PACKAGE}` with the expected payload digest. A JVM that missed the upgrade may still "
      "have the previous digest. The separate `shirudo.agent` property reports the status of the entire set of shields.")
    w("")
    w("**If replacement fails**, shirudo does not automatically reinstall the shield it took out. The application "
      "keeps running without that shield. The state can be `removed` if shirudo rejected the new package before "
      "the agent started, or `failed` if startup failed. Check the reason on standard error, load a compatible "
      "shield and verify its digest and state again. You can do this in the same JVM.")
    w("")
    w("When the shield cannot start, the JVM writes the reason to standard error. For a running JVM, "
      "shirudo receives the error and reports that the installation failed.")
    w("")
    w("```text")
    w(f"shirudo agent: not installed: {PACKAGE}: <reason>")
    w("```")
    w("")
    w("When the reason is `OhMyRASP runs in this JVM already` or `NoClassDefFoundError: com/shirudo/agent/api/v1/Shield`, "
      "the JVM has our agent from a `-javaagent` option as well. It is protected, but shirudo cannot manage it. Take the "
      "option away and restart the JVM.")
    w("")
    w("The message `OhMyRASP cannot watch these classes of this Java` means the agent could not instrument "
      "a required Java platform class. The shield cancels installation. Try a release that supports this JVM. "
      "If only application classes could not be changed, the shield starts and lists them under "
      "`These classes are not watched`. A direct `-javaagent` installation also uses this warning for platform classes.")
    w("")
    w("Detections are JSON objects on the JVM's standard error, one per line after the prefix `[OHMYRASP]` "
      "(`\"kind\":\"detection\"`, with the hook, the rule in `algorithm`, and `action`: `block`, or `log` when the "
      "operation ran). Nothing is written to a file. Read them where the JVM's stderr goes: `journalctl -u <unit>` for "
      "a systemd unit, `docker logs <container>` for a container.")
    w("")


def render_top_readme(vulhub: int) -> str:
    lines: list[str] = []
    w = lines.append

    w("# OhMyRASP Shirudo Java Upatch Package")
    w("")
    w("> **Generated** by `deploy/shirudo/gen-readmes.py` from `java-agent/` sources and test suites.")
    w("> Re-run after changing hooks or rules; `--check` fails CI when stale.")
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
    w("In a JVM the package is a *shield*: a module that shirudo's own Java agent installs, and takes out again. So the "
      "target needs the `java-agent` package of shirudo as well.")
    w("")
    w("## Quick start")
    w("")
    w(f"Install shirudo's `java-agent` and then `{PACKAGE}`, on a shirudo of 18 December 2026 or later:")
    w("")
    w("```sh")
    w("sudo shirudo bpm install <repository>/java-agent")
    w(f"sudo shirudo bpm install <repository>/{PACKAGE}")
    w("```")
    w("")
    w(f"`{JAR}` is one shield for Java 8 and every later version, so a host with Java 8, 11, 17 and 21 applications "
      "needs no per-version setup. JVMs that already run take it within seconds, without a restart. "
      "[Which JVMs get it](#which-jvms-get-it) says which ones do not.")
    w("")
    w("**Without shirudo**, the same file is an agent of its own, with the same settings. Put it on the host and add "
      f"`Environment=JAVA_TOOL_OPTIONS=-javaagent:/opt/{PACKAGE}/{JAR}` to the unit of each service, or name it on the "
      "command line. It needs neither a daemon nor a control plane. Do not do both in one JVM.")
    w("")
    w("## What the package contains")
    w("")
    w(f"The agent has **{hook_module_count()}** hook modules and **{len(rule_catalogue.rule_ids())}** rules, which "
      "[DETECTION-COVERAGE.md](../../java-agent/docs/DETECTION-COVERAGE.md) lists. "
      f"**{vulhub}** Vulhub acceptance scripts run the exploit on a supported JVM.")
    w("")
    w("The [rule cases](../../java-agent/docs/RULE-CASES.md) run ordinary operations that look like an attack next to the "
      "attacks, on every tested Java version. The tests fail when the agent stops one.")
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
    w("A rule works without a policy unless its text says otherwise. The optional decision model has further rules.")
    w("")
    lines.extend(rules_table())
    w("")
    w("### Blocking Semantics")
    w("")
    w("- In block mode the agent blocks a finding when the evidence at the hook shows an attack, and logs one that only "
      "shows that an operation happened. A blocked call throws `OhMyRaspBlockException`; a request blocked at the "
      "servlet entry ends before application code runs. As a shield, each release has its classes in a package of its own, "
      "so a stack trace shows `io.r1a2b3c4.agent.hook.OhMyRaspBlockException`, with other digits.")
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
    w("## Load, Upgrade and Unload")
    w("")
    w("```sh")
    w(f"sudo shirudo bpm install <repository>/{PACKAGE}     # or: shirudo upatch load {PACKAGE}.upatch")
    w(f"sudo shirudo bpm uninstall {PACKAGE}                # or: shirudo upatch unload {PACKAGE}.unload.upatch")
    w("```")
    w("")
    w("None of the three needs a restart:")
    w("")
    w("- **Load.** shirudo checks the signature, measures the load and puts the JAR into `/run/shirudo-java`, sealed. "
      "Its agent installs the shield in each JVM that it reaches. A request that a JVM is answering at that moment "
      "goes on unwatched, and the next one is checked.")
    w("- **Upgrade.** The old release goes out and the new one comes in. In a small application that takes about one second on Java 17 and later. "
      "On Java 8 and 11 it takes up to three seconds, and up to seven while the application is busy, and a little longer for each further upgrade of the same JVM. "
      "In between, the JVM runs without protection. The JVM keeps the classes of the old release until it ends, which "
      "takes about 5 MB for each release.")
    w("- **Unload.** The hooks do nothing from the first moment on. Then the changed classes get their own bytes back and "
      "the agent's threads end. One line on standard error says so: `[OHMYRASP] agent taken out`. When it names classes "
      "as well, these keep a call that does nothing, because the JVM cannot restore a class whose class loader is closed.")
    w("")
    w("While classes are changed or restored, the application stands still for moments. With 20,000 loaded classes these "
      "took up to 0.03 seconds on Java 17 and later, and up to 0.12 seconds on Java 8.")
    w("")
    w("## Which JVMs Get It")
    w("")
    w("shirudo's agent decides that, for every shield alike:")
    w("")
    w("- **JVMs that a systemd user manager starts** get the agent from `/run/environment.d/shirudo.conf`. A manager reads "
      "that file when it starts or reloads. After the first load of `java-agent`, run `systemctl --user daemon-reload` as "
      "the user of the JVM.")
    w(f"- **System services and direct logins** do not read it. Name shirudo's agent in the unit: "
      f"`Environment=JAVA_TOOL_OPTIONS={AGENT_OPTION}`. It then installs every loaded shield.")
    w("- **Containers** do not see `/run/shirudo-java`. Mount the directory read-only at the same path, and set the same option.")
    w("- **JVMs that already run** are asked to load the agent. One with `-XX:+DisableAttachMechanism`, for example, refuses. "
      "shirudo lists those that it did not reach. Restart them.")
    w("")
    w(f"The shield writes its classes to a private directory below `java.io.tmpdir`, has the JVM open them, and deletes them at "
      "once. shirudo's agent needs a writable directory there too. A container with a read-only file system therefore needs a "
      "`tmpfs` at `/tmp`.")
    w("")
    w("## Security Boundary")
    w("")
    w("A Java upatch is **an application-level mitigation inside the JVM**, not a kernel security boundary:")
    w("")
    w("- `shirudo`'s seal protects the JARs and the index in `/run/shirudo-java` from every task but its own, while `/run/environment.d/shirudo.conf` is not sealed.")
    w("- `root` or the user launching a JVM can override `JAVA_TOOL_OPTIONS`, start a JVM without `-javaagent` or refuse an attach. Use BPF upatches for policies that `root` must not bypass.")
    w("- Code of the application cannot take the agent out by calling a method of it. Only shirudo's agent holds what does that. Code that already runs in the JVM can still get around the agent ([known limitations](../../docs/detection.md#known-limitations)).")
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
    w("Run the package in real JVMs on Java 8, 11, 17, 21 and 25, with shirudo's own agent. It goes in at the start of a JVM and "
      "by an attach, comes out, goes in again, is exchanged for another release, and runs beside shirudo's `java-base64` and "
      "`java-pqc-tls`, while threads work and attack:")
    w("")
    w("```sh")
    w("java-agent/scripts/check-agent.sh --line java8,java11,java17,java21,java25 shirudo-shield")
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
        f"`{JAR}`, a standalone, daemonless shield for Java 8 and every later version. shirudo's `java-agent` package runs "
        "it. It hooks the JVM's own sinks "
        "(process execution, JNDI, deserialization, SQL, file writes, XXE, SSRF, expression engines) and blocks "
        f"exploit-grade calls inside the JVM, backed by **{vulhub}** end-to-end Vulhub acceptance scripts that run the "
        "exploit on a supported JVM."
    )
    w("")
    w("## Install and uninstall")
    w("")
    w("```sh")
    w("sudo shirudo bpm install <repository>/java-agent")
    w(f"sudo shirudo bpm install <repository>/{PACKAGE}")
    w(f"sudo shirudo bpm uninstall {PACKAGE}")
    w("```")
    w("")
    w(f"The upatch is also loadable on its own (`shirudo upatch load {PACKAGE}.upatch`, `shirudo upatch unload "
      f"{PACKAGE}.unload.upatch`). JVMs that already run take a load, an upgrade and an unload without a restart. System "
      f"services and containers need shirudo's agent in their own unit or options: `{AGENT_OPTION}`. A container has to mount "
      "`/run/shirudo-java` as well.")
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
        SHIRUDO_DIR / "README.md": render_top_readme(vulhub),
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
