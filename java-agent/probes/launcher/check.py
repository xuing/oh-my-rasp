#!/usr/bin/env python3
"""Check that the agent JAR and the standalone JAR start on this JDK, start once per JVM, and never stop the JVM."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

COMMON = Path(__file__).resolve().parent.parent / "common"
sys.path.insert(0, str(COMMON))
import agent_jvm  # noqa: E402

ENTRY = "io/ohmyrasp/agent/launch/AgentEntry.class"  # the JAR's Premain-Class and Agent-Class
LAUNCHER = "io/ohmyrasp/agent/launch/AgentLauncher.class"
AGENT = "io/ohmyrasp/agent/OhMyRaspAgent.class"  # the class the launcher starts
PRELOAD_LIST = "META-INF/ohmyrasp/preload/java21.txt"
AGENT_OPTIONS = ["-Dohmyrasp.standalone=true", "-Dohmyrasp.mode=block", "-Dohmyrasp.control=none",
                 "-Dohmyrasp.log=stderr", "-Dohmyrasp.log.sync=true"]
MONITOR_OPTIONS = [o for o in AGENT_OPTIONS if not o.startswith("-Dohmyrasp.mode=")] + ["-Dohmyrasp.mode=monitor"]
FAILURE_MESSAGE = "simulated by the launcher probe"
UNSUPPORTED = ("ohmyrasp-agent-skipped", "unsupported-java")
ACTIVE = ("ohmyrasp-agent-skipped", "already-active")
FAILED = ("ohmyrasp-agent-start-failed", None)


class Probe:
    def __init__(self, work):
        self.work, self.passed = work, 0
        classes = work / "classes"
        classes.mkdir()
        subprocess.run(["javac", "-d", str(classes), str(COMMON / "FakeRequest.java"),
                        str(Path(__file__).with_name("LauncherCheck.java"))], check=True)
        tools = Path(shutil.which("java")).resolve().parent.parent / "lib" / "tools.jar"  # the attach API on JDK 8
        self.classpath = [str(classes), *([str(tools)] if tools.is_file() else [])]

    def run(self, name, options, agents, app_args=("request",), extra_classpath=()):
        command = ["java", "-Djdk.attach.allowAttachSelf=true", *options, *(f"-javaagent:{agent}" for agent in agents),
                   "-cp", os.pathsep.join([*self.classpath, *map(str, extra_classpath)]), "LauncherCheck", *map(str, app_args)]
        return Run(self, name, subprocess.run(command, input="/etc/hosts\n", capture_output=True, text=True, timeout=120))


class Run:
    def __init__(self, probe, name, process):
        self.probe, self.name = probe, name
        self.code, self.out, self.err = process.returncode, process.stdout, process.stderr
        output = self.out + self.err
        self.launcher = [json.loads(line) for line in output.splitlines() if line.startswith('{"event":"ohmyrasp-agent-')]
        self.starts = agent_jvm.starts(output)

    def fail(self, why):
        raise SystemExit(f"{self.name}: {why}\nexit {self.code}\n--- stdout\n{self.out}\n--- stderr\n{self.err}")

    def printed(self, name):
        """What LauncherCheck printed as `name=value`, or None."""
        prefix = f"launcher-check: {name}="
        return next((line[len(prefix):] for line in self.out.splitlines() if line.startswith(prefix)), None)

    def expect(self, state, blocked, *launcher_lines):
        """The application ran to its end, ohmyrasp.agent.state was `state`, the agent started once if that is
        "installed" and never otherwise, the read was blocked or not (None: not tried), and the launcher printed
        exactly these lines."""
        if self.code != 0:
            self.fail("the JVM did not exit 0")
        if "launcher-check: application ran" not in self.out:
            self.fail("the application did not run")
        starts = 1 if state == "installed" else 0
        if self.starts != starts:
            self.fail(f"expected {starts} agent start(s), saw {self.starts}")
        reasons = [(line["event"], line.get("reason")) for line in self.launcher]
        if reasons != list(launcher_lines):
            self.fail(f"expected launcher lines {list(launcher_lines)}, saw {reasons}")
        if self.printed("published state") != str(state).replace("None", "null"):
            self.fail(f"expected ohmyrasp.agent.state={state}, saw {self.printed('published state')}")
        if self.printed("blocked") != (None if blocked is None else str(blocked).lower()):
            self.fail(f"expected blocked={blocked}, saw {self.printed('blocked')}")
        self.probe.passed += 1
        print(f"ok   {self.name}")
        return self

    def expect_field(self, name, text):
        """The first launcher line says `text` in field `name`."""
        if text not in str(self.launcher[0].get(name)):
            self.fail(f"expected {name} to say '{text}': {self.launcher[0]}")
        return self


def copy_jar(source, destination, changes):
    """A copy of the JAR in which each entry named in `changes` holds the given bytes, or is left out for None."""
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as copy:
        for info in original.infolist():
            content = changes.get(info.filename, original.read(info))
            if content is not None:
                copy.writestr(info, content)
        missing = set(changes) - set(original.namelist())
    if missing:
        raise SystemExit(f"{source.name} has no {', '.join(sorted(missing))}")
    return destination


def compiled(work, name, source):
    """The class file of one Java source of the given fully qualified name."""
    directory = work / name
    directory.mkdir()
    file = directory / (name.rpartition(".")[2] + ".java")
    file.write_text(source)
    subprocess.run(["javac", "-d", str(directory), str(file)], check=True)
    return (directory / (name.replace(".", "/") + ".class")).read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path, help="the agent JAR")
    parser.add_argument("--shirudo-jar", type=Path, required=True, help="the standalone JAR, ohmyrasp.jar")
    args = parser.parse_args()
    agent = args.agent.resolve(strict=True)
    standalone = args.shirudo_jar.resolve(strict=True)
    major = agent_jvm.java_major()

    for jar in (agent, standalone):
        with zipfile.ZipFile(jar) as archive:
            manifest = archive.read("META-INF/MANIFEST.MF").decode("utf-8", "replace").lower()
            entry_version = int.from_bytes(archive.read(ENTRY)[6:8], "big")
        # The agent appends its own JAR to the bootstrap search. A Boot-Class-Path would put it there before the start,
        # and the entry and the launcher would then come from the bootstrap loader.
        if "boot-class-path:" in manifest:
            raise SystemExit(f"{jar.name} names a Boot-Class-Path in its manifest")
        # Java 5 bytecode, so that Java 7 and older can load the entry and print why the agent does not start.
        if entry_version != 49:
            raise SystemExit(f"the entry class of {jar.name} is class-file version {entry_version}, not 49")
    print("ok   both entry classes are class-file version 49 and neither JAR names a Boot-Class-Path")

    with tempfile.TemporaryDirectory(prefix="launcher-") as tmp:
        work = Path(tmp)
        probe = Probe(work)
        renamed = work / "renamed-copy.jar"
        shutil.copyfile(agent, renamed)

        # ---- the start, through premain and through attach -----------------------------------------------------
        for jar in (agent, standalone):
            probe.run(f"-javaagent:{jar.name} starts and blocks", AGENT_OPTIONS, [jar]).expect("installed", True)
            probe.run(f"attaching {jar.name} starts and blocks", AGENT_OPTIONS, [], ["request", "attach", jar]) \
                .expect("installed", True)
            # keytool runs with fewer modules than an ordinary application. Its exit code alone would not show a
            # failed start: the launcher catches one.
            command = ["keytool", f"-J-javaagent:{jar}", *["-J" + option for option in AGENT_OPTIONS], "-help"]
            keytool = subprocess.run(command, capture_output=True, text=True, timeout=45)
            output = keytool.stdout + keytool.stderr
            if keytool.returncode != 0 or agent_jvm.starts(output) != 1 or "ohmyrasp-agent-start-failed" in output:
                raise SystemExit(f"{jar.name} did not start in keytool (exit {keytool.returncode}):\n{output}")
            print(f"ok   {jar.name} starts in keytool")
        probe.run("the agent starts although the command line presets its state property",
                  [*AGENT_OPTIONS, "-Dohmyrasp.agent.state=installed"], [agent]).expect("installed", True)

        # ---- one start per JVM ---------------------------------------------------------------------------------
        for name, second in (("the same JAR again", agent), ("a renamed copy", renamed), (standalone.name, standalone)):
            probe.run(f"-javaagent with the agent JAR, then with {name}: the second is refused", AGENT_OPTIONS,
                      [agent, second]).expect("installed", True, ACTIVE).expect_field("state", "installed")
            probe.run(f"-javaagent with the agent JAR, then attaching {name}: the attach is refused", AGENT_OPTIONS,
                      [agent], ["request", "attach", second]).expect("installed", True, ACTIVE).expect_field("state", "installed")
        probe.run("of two attaches that race, one starts", AGENT_OPTIONS, [], ["request", "attach", agent, agent]) \
            .expect("installed", True, ACTIVE)

        # ---- the settings baked into the standalone JAR --------------------------------------------------------
        # The agent reads them from the JAR its entry class came from. They set block mode and lock_config=true, so the
        # monitor flag has no effect there: the read is blocked only when the agent read the standalone JAR's settings.
        probe.run("the monitor flag lets the read through on the agent JAR, which has no baked settings", MONITOR_OPTIONS,
                  [agent]).expect("installed", False)
        probe.run(f"{standalone.name} keeps its baked settings against the monitor flag", ["-Dohmyrasp.mode=monitor"],
                  [standalone]).expect("installed", True)
        decoy = work / "decoy"
        (decoy / "META-INF").mkdir(parents=True)
        (decoy / "META-INF" / "ohmyrasp-shirudo.properties").write_text(
            "standalone=true\nlock_config=false\nmode=monitor\ncontrol=none\nlog=stderr\nlatency_sample=0\n")
        probe.run(f"a settings file of that name on the class path does not override that of {standalone.name}", [],
                  [standalone], extra_classpath=[decoy]).expect("installed", True)
        probe.run(f"{standalone.name} first, the agent JAR second: the first starts, with its baked settings",
                  ["-Dohmyrasp.mode=monitor"], [standalone, agent]).expect("installed", True, ACTIVE)
        probe.run(f"the agent JAR first, {standalone.name} second: the first starts, without baked settings",
                  MONITOR_OPTIONS, [agent, standalone]).expect("installed", False, ACTIVE)

        # ---- a start that fails ends without an agent and without stopping the JVM -----------------------------
        throwing = copy_jar(agent, work / "throwing.jar", {AGENT: compiled(
            work, "io.ohmyrasp.agent.OhMyRaspAgent",
            "package io.ohmyrasp.agent;\npublic final class OhMyRaspAgent {\n"
            "  public static void premain(String args, java.lang.instrument.Instrumentation inst) {\n"
            f'    throw new NoClassDefFoundError("{FAILURE_MESSAGE}");\n  }}\n}}\n')})
        probe.run("an agent whose premain throws", AGENT_OPTIONS, [throwing], ["plain"]).expect("failed", None, FAILED) \
            .expect_field("exception", "java.lang.NoClassDefFoundError").expect_field("message", FAILURE_MESSAGE) \
            .expect_field("protection", "inactive or incomplete")
        # A launcher one class-file version newer than this JVM reads stands in for the real one on Java 7.
        with zipfile.ZipFile(agent) as archive:
            launcher = bytearray(archive.read(LAUNCHER))
        launcher[6:8] = (44 + major + 1).to_bytes(2, "big")
        too_new = copy_jar(agent, work / "too-new.jar", {LAUNCHER: bytes(launcher)})
        probe.run("a launcher this Java cannot link", AGENT_OPTIONS, [too_new], ["plain"]).expect(None, None, UNSUPPORTED) \
            .expect_field("exception", "java.lang.UnsupportedClassVersionError") \
            .expect_field("entry", "io.ohmyrasp.agent.launch.AgentEntry") \
            .expect_field("java_version", "1.8" if major == 8 else str(major))
        # The agent reads the list of the classes it must load before it registers its transformer.
        for jar in (agent, standalone):
            stripped = copy_jar(jar, work / f"no-list-{jar.name}", {PRELOAD_LIST: None})
            probe.run(f"{jar.name} without its preload list", AGENT_OPTIONS, [stripped]).expect("failed", False, FAILED) \
                .expect_field("message", PRELOAD_LIST)
        # The agent JAR is also on the application class path, and the application reaches the agent's classes there
        # before the attach. The start must not use that copy: the injected calls of the application's classes would
        # reach it, and its activation flag is never turned on.
        probe.run("an attach after the application called a hook of a class-path copy", AGENT_OPTIONS, [],
                  ["request", "touch-hooks-then-attach", agent], extra_classpath=[agent]).expect("failed", False, FAILED) \
            .expect_field("exception", "java.lang.IllegalStateException").expect_field("message", "not the bootstrap loader")
        # A failure after the transformer was registered undoes the start, so well that the same JAR can start next.
        flaky = work / "flaky.jar"
        with zipfile.ZipFile(flaky, "w") as fixture:
            fixture.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nPremain-Class: FlakyInstrumentationAgent\n"
                             "Can-Retransform-Classes: true\n\n")
            classes = work / "flaky-classes"
            classes.mkdir()
            subprocess.run(["javac", "-d", str(classes), str(Path(__file__).with_name("FlakyInstrumentationAgent.java"))],
                           check=True)
            for file in classes.glob("*.class"):
                fixture.write(file, file.name)
        # A control file and an event file, so that the agent's poller and writer threads run and must stop.
        options = ["-Dohmyrasp.mode=block", f"-Dohmyrasp.control={work / 'control.json'}", f"-Dohmyrasp.log={work / 'events.jsonl'}"]
        undone = "flaky: transformers added=1 left=0, classes rewritten=true restored=true, threads left=0, hooks active=false"
        for name, agents, state, blocked in (("a start that fails half-way is undone", [flaky], "failed", False),
                                             ("the agent starts after a start that was undone", [flaky, agent], "installed", True)):
            run = probe.run(name, options, agents, extra_classpath=[agent]).expect(state, blocked, FAILED)
            if undone not in run.out:
                run.fail(f"expected '{undone}'")
    print(f"{probe.passed} launcher cases passed on Java {major}")


if __name__ == "__main__":
    main()
