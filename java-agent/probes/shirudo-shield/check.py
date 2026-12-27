#!/usr/bin/env python3
"""Check that the package for shirudo goes into a JVM as a shield, comes out, and goes in again, with shirudo's own agent.

A directory stands for /run/shirudo-java: the agent, the shields and their index. A running JVM hears of a new index as it
does on a target, from the file `apply` or, when it does not run shirudo's agent yet, by an attach.
"""
import argparse
import contextlib
import hashlib
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
from agent_jvm import java_major  # noqa: E402

OURS = "ohmyrasp"
SHIELD = "io/ohmyrasp/agent/shirudo/OhMyRaspShield.class"
ENTRIES = "META-INF/ohmyrasp/shield.txt"
CLIMB = "../" * 20 + "etc/passwd"
STANDALONE = "standalone=true,mode=block,control=none,log=stderr"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Failed(Exception):
    pass


class Target:
    """What shirudo keeps in /run/shirudo-java."""

    def __init__(self, directory, agent):
        self.directory = directory
        directory.mkdir()
        self.agent = directory / "java-agent.jar"
        shutil.copy(agent, self.agent)
        self.digest = None
        self.payloads = {}

    def index(self, **shields):
        """Installs the JARs and writes the index that names them. Each is a new file under the old name."""
        self.payloads = {}
        lines = ["shirudo-java-index 1", f"agent {digest(self.agent.read_bytes())}"]
        for name, jar in sorted((name.replace("_", "-"), jar) for name, jar in shields.items()):
            self.write(f"{name}.jar", jar.read_bytes())
            self.payloads[name] = digest(jar.read_bytes())
            lines.append(f"shield {name} {self.payloads[name]}")
        text = "".join(line + "\n" for line in lines).encode()
        self.write("index", text)
        self.digest = digest(text)
        return self

    def write(self, name, data):
        new = self.directory / f"{name}.new"
        new.write_bytes(data)
        new.replace(self.directory / name)

    def announce(self):
        self.write("apply", (self.digest + "\n").encode())

    @property
    def options(self):
        return f"2:shirudo.agent={self.digest}"


class Jvm:
    """The program in a JVM of its own."""

    def __init__(self, work, name, classes, options=()):
        self.directory = work / name
        self.temporary = self.directory / "tmp"
        self.temporary.mkdir(parents=True)
        (self.directory / "files").mkdir()
        self.log = self.directory / "stderr"
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(
                ["java", f"-Djava.io.tmpdir={self.temporary}", *options, "-cp", str(classes), "Program", str(self.directory / "files")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
        self.lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        if self._line() != "ready":
            raise Failed(f"the JVM did not start:\n{self.said()}")
        self.ask(f"outside {CLIMB}")

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def _line(self):
        try:
            return self.lines.get(timeout=120)
        except queue.Empty:
            raise Failed(f"no answer:\n{self.said()}") from None

    def ask(self, command):
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        return self._line()

    def property(self, name):
        return self.ask(f"property {name}")

    def said(self):
        return self.log.read_text(errors="replace")

    def end(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()


class Check:
    def __init__(self, work, args):
        self.work, self.count = work, 0
        self.package, self.shirudo = args.package.resolve(strict=True), args.shirudo.resolve(strict=True)
        self.agent = args.agent_jar.resolve(strict=True)
        self.java = java_major()
        self.classes, self.tools = work / "classes", work / "tools"
        self.classes.mkdir()
        self.tools.mkdir()
        compiler = Path(shutil.which("javac")).resolve().parent.parent / "lib" / "tools.jar"  # the attach API on JDK 8
        self.attach_path = f"{self.tools}:{compiler}"
        self.javac(self.classes, "", HERE / "Program.java", HERE / "Meddler.java", *sorted((HERE / "servlet").rglob("*.java")))
        self.javac(self.tools, self.attach_path, HERE / "Attach.java")
        self.witness = self.shield_of("Witness")
        self.other = self.another_release()

    @staticmethod
    def javac(target, classpath, *sources):
        subprocess.run(["javac", "-nowarn", "-d", str(target), *(["-cp", str(classpath)] if classpath else []), *map(str, sources)], check=True)

    def shield_of(self, name):
        classes = self.work / name
        classes.mkdir()
        self.javac(classes, self.shirudo / "java-agent.jar", HERE / f"{name}.java")
        jar = self.work / f"{name}.jar"
        with zipfile.ZipFile(jar, "w") as out:
            out.writestr("META-INF/MANIFEST.MF", f"Manifest-Version: 1.0\r\nShirudo-Agent-Version: 2\r\nShirudo-Shield-Class: {name}\r\n\r\n")
            for each in sorted(classes.rglob("*.class")):
                out.write(each, each.relative_to(classes).as_posix())
        return jar

    def changed(self, name, change):
        """The package with some of its entries changed. `change` gets a name and its bytes, and gives the bytes or None."""
        jar = self.work / name
        with zipfile.ZipFile(self.package) as old, zipfile.ZipFile(jar, "w", zipfile.ZIP_DEFLATED) as new:
            for entry in old.infolist():
                data = change(entry.filename, old.read(entry))
                if data is not None:
                    new.writestr(entry.filename, data)
        return jar

    def another_release(self):
        """The same agent with one class more, as the next release may have it."""
        source = self.work / "Next.java"
        source.write_text("package io.ohmyrasp.agent.launch; final class Next {}\n")
        classes = self.work / "next"
        classes.mkdir()
        self.javac(classes, "", source)
        added = "io/ohmyrasp/agent/launch/Next.class"
        jar = self.changed("next.jar", lambda name, data: data + (added + "\n").encode() if name == ENTRIES else data)
        with zipfile.ZipFile(jar, "a", zipfile.ZIP_DEFLATED) as out:
            out.write(classes / added, added)
        return jar

    # ---- what is said about a JVM ----

    def equal(self, what, got, wanted):
        if got != wanted:
            raise Failed(f"{what}: {got!r}, not {wanted!r}")
        self.count += 1

    def true(self, what, holds):
        self.equal(what, bool(holds), True)

    def until(self, what, ask, wanted, seconds=60):
        """shirudo's agent looks for a new index once in a second."""
        end = time.monotonic() + seconds
        got = ask()
        while got != wanted and time.monotonic() < end:
            time.sleep(0.1)
            got = ask()
        self.equal(what, got, wanted)

    def protected(self, jvm, target):
        self.equal("an attack", jvm.ask("attack"), "stopped")
        self.equal("a request for a file outside", jvm.ask(f"request {CLIMB}"), "stopped")
        self.equal("the Base64 bug", jvm.ask("decode"), "stopped")
        self.equal("ordinary work", jvm.ask("work"), "ok")
        self.equal("the state", jvm.property("ohmyrasp.agent.state"), "installed")
        self.equal("the payload that shirudo reads", jvm.property(f"shirudo.agent.{OURS}"), target.payloads[OURS])
        self.equal("the index that shirudo reads", jvm.property("shirudo.agent"), target.digest)
        self.nothing_left(jvm)

    def unprotected(self, jvm, state="removed"):
        self.equal("an attack without the agent", jvm.ask("attack"), "went through")
        self.equal("a request without the agent", jvm.ask(f"request {CLIMB}"), "went through")
        self.equal("ordinary work without the agent", jvm.ask("work"), "ok")
        self.equal("the state", jvm.property("ohmyrasp.agent.state"), state)
        self.equal("the payload that shirudo reads", jvm.property(f"shirudo.agent.{OURS}"), "null")
        self.equal("the agent's threads", jvm.ask("threads"), "[]")
        self.nothing_left(jvm)

    def nothing_left(self, jvm):
        self.equal("files of ours in the temporary directory", [p.name for p in jvm.temporary.iterdir() if p.name.startswith(OURS)], [])

    def quiet(self, jvm):
        """Nothing of ours failed, and nothing that shirudo did with it."""
        bad = [line for line in jvm.said().splitlines()
               if any(word in line for word in ("hook_failure", "not installed", "uninstall failed", "not restored", "not applied", "failed to transform", "start-failed", "unavailable"))]
        self.equal("failures in the log", bad, [])

    def applied(self, jvm, target):
        target.announce()
        self.until("the index that the JVM took", lambda: jvm.property("shirudo.watch"), target.digest)

    # ---- JVMs ----

    @contextlib.contextmanager
    def jvm(self, name, *options):
        jvm = Jvm(self.work, name, self.classes, options)
        try:
            yield jvm
        except Failed as failure:
            raise Failed(f"{name}: {failure}\n{jvm.said()[-6000:]}") from None
        finally:
            jvm.end()

    def target(self, name, **shields):
        return Target(self.work / f"run-{name}", self.shirudo / "java-agent.jar").index(**shields)

    def attach(self, jvm, target):
        done = subprocess.run(["java", "-cp", self.attach_path, "Attach", str(jvm.process.pid), str(target.agent), target.options],
                              capture_output=True, text=True)
        return done.returncode

    def started_with(self, target):
        return f"-javaagent:{target.agent}={target.options}"

    # ---- the cases ----

    def from_the_start(self):
        """In from the start of the JVM, out, and in again, and out because shirudo's agent is unloaded."""
        target = self.target("start", ohmyrasp=self.package, witness=self.witness)
        with self.jvm("start", self.started_with(target)) as jvm:
            self.protected(jvm, target)
            self.equal("releases that classes call", len(self.called(jvm)), 1)
            self.applied(jvm, target.index(witness=self.witness))
            self.unprotected(jvm)
            self.equal("releases that classes still call", self.called(jvm), [])
            for _ in range(3):
                self.applied(jvm, target.index(ohmyrasp=self.package, witness=self.witness))
                self.protected(jvm, target)
                self.applied(jvm, target.index(witness=self.witness))
                self.unprotected(jvm)
            self.applied(jvm, target.index(ohmyrasp=self.package))
            self.protected(jvm, target)
            (target.directory / "index").unlink()  # what a JVM sees when somebody unloads java-agent
            self.until("the state without java-agent", lambda: jvm.property("ohmyrasp.agent.state"), "removed")
            self.unprotected(jvm)
            self.quiet(jvm)

    def among_strangers(self):
        """No code of the program turns the agent off with a method that it finds. One of them ends the hook-miss report, so nothing asks the log."""
        target = self.target("strangers", ohmyrasp=self.package)
        with self.jvm("strangers", self.started_with(target)) as jvm:
            self.equal("what code of the program can do", jvm.ask(f"meddle {self.package}"), "many calls, open after []")
            self.protected(jvm, target)
            self.applied(jvm, target.index())
            self.equal("an attack without the agent", jvm.ask("attack"), "went through")

    def exchanged(self):
        """For another release and back, without a restart. The JVM keeps the classes of both, and one of them works."""
        target = self.target("exchange", ohmyrasp=self.package, witness=self.witness)
        with self.jvm("exchange", self.started_with(target)) as jvm:
            self.protected(jvm, target)
            first = self.called(jvm)
            self.applied(jvm, target.index(ohmyrasp=self.other, witness=self.witness))
            self.protected(jvm, target)
            jvm.ask("busy")
            for package in (self.package, self.other) * 2:
                self.applied(jvm, target.index(ohmyrasp=package))
                self.lap(jvm, stopped=True)
            self.true("nothing broke", "broken={}" in jvm.ask("idle"))
            self.applied(jvm, target.index(ohmyrasp=self.other, witness=self.witness))
            self.protected(jvm, target)
            second = self.called(jvm)
            self.true(f"one release is called at a time: {first}, then {second}", len(first) == len(second) == 1 and first != second)
            self.applied(jvm, target.index(witness=self.witness))
            self.unprotected(jvm)
            self.equal("releases that classes still call", self.called(jvm), [])
            self.quiet(jvm)

    @staticmethod
    def called(jvm):
        """The packages of ours that classes call. Java 8 leaves names in a class that nothing in it uses any more."""
        files = [str(file) for file in (jvm.temporary / "witness").iterdir()]
        if not files:
            return []
        code = subprocess.run(["javap", "-c", "-p", *files], capture_output=True, text=True, check=True).stdout
        return sorted(set(re.findall(r"Method io/(\w+)/agent/", code)))

    def attached_at_work(self):
        """Into a running JVM whose threads work and attack without a pause, and out of it, several times."""
        target = self.target("attach", ohmyrasp=self.package)
        with self.jvm("attach") as jvm:
            self.equal("an attack before", jvm.ask("attack"), "went through")
            jvm.ask("unused")
            jvm.ask("busy")
            self.lap(jvm, stopped=False)
            self.equal("the attach", self.attach(jvm, target), 0)
            self.true("the classes that the agent could not change",
                      "could not be changed: [Program$Servlet, com.sun.enterprise.admin.util.GenericAdminAuthenticator]" in jvm.said())
            self.equal("an application that goes while the agent is in", jvm.ask("undeploy"), "gone")
            for _ in range(4):
                self.lap(jvm, stopped=True)
                self.applied(jvm, target.index())
                self.lap(jvm, stopped=False)
                self.applied(jvm, target.index(ohmyrasp=self.package))
            self.lap(jvm, stopped=True)
            self.true("nothing broke", "broken={}" in jvm.ask("idle"))
            self.protected(jvm, target)
            self.equal("a class that cannot be restored", jvm.ask("unused"), "ok")
            self.applied(jvm, target.index())
            self.unprotected(jvm)
            self.true("which one that is", jvm.said().rstrip().endswith("cannot restore them: [Program$Servlet]"))
            self.quiet(jvm)

    def lap(self, jvm, stopped):
        """While nothing changes, every attack ends the same way, and all work succeeds."""
        time.sleep(0.5)  # an attack that began before the change may still end after it
        self.equal("work that broke meanwhile", jvm.ask("lap").split(" broken=")[1], "{}")
        time.sleep(1)
        said = jvm.ask("lap")
        counts = dict(part.split("=", 1) for part in said.split(" ", 3))
        self.equal(f"attacks that ended otherwise ({said})", counts["open" if stopped else "stopped"], "0")
        self.true(f"attacks and work went on ({said})", counts["stopped" if stopped else "open"] != "0" and counts["worked"] != "0")
        self.equal("work that broke", counts["broken"], "{}")

    def requests_on_their_way(self):
        """A request that is being answered while the shield goes in or out ends well, and the next one is judged as it should be."""
        target = self.target("requests")
        with self.jvm("requests", self.started_with(target)) as jvm:
            jvm.ask("hold before")
            self.applied(jvm, target.index(ohmyrasp=self.package))
            self.equal("began without the agent, ended with it", jvm.ask("go before"), "went through, next stopped, then went through")
            jvm.ask("hold inside")
            jvm.ask("hold across")
            self.applied(jvm, target.index())
            self.equal("began with the agent, ended without it", jvm.ask("go inside"), "went through, next went through, then went through")
            self.applied(jvm, target.index(ohmyrasp=self.package))
            self.equal("began with the agent, which was away meanwhile", jvm.ask("go across"), "stopped, next stopped, then went through")
            self.protected(jvm, target)
            self.quiet(jvm)

    def beside_others(self):
        """With shirudo's shields for Base64, which changes a class that we change, and for TLS, in either order."""
        others = {"java_base64": self.shirudo / "java-base64.jar", "java_pqc_tls": self.shirudo / "java-pqc-tls.jar"}
        target = self.target("others", ohmyrasp=self.package, **others)
        with self.jvm("others", self.started_with(target)) as jvm:
            self.protected(jvm, target)
            self.equal("the provider of TLS", jvm.ask("tls"), "BCJSSE")
            self.applied(jvm, target.index(**others))
            self.unprotected(jvm)
            self.equal("the provider of TLS without us", jvm.ask("tls"), "BCJSSE")
            if self.java >= 24:
                self.true("their guard for Base64 without us", "tail-underflow" in jvm.ask("decode"))
            self.applied(jvm, target.index(ohmyrasp=self.package, **others))
            self.protected(jvm, target)
            self.applied(jvm, target.index(ohmyrasp=self.package))
            self.protected(jvm, target)
            self.applied(jvm, target.index(ohmyrasp=self.package, **others))
            self.protected(jvm, target)
            self.quiet(jvm)

    def beside_a_plain_agent(self):
        """Somebody gave the JVM our agent with -javaagent as well. It protects, and shirudo hears that the shield does not run."""
        target = self.target("plain", ohmyrasp=self.package)
        for name, option in (("general", f"{self.agent}={STANDALONE}"), ("package", str(self.package))):
            with self.jvm(f"plain-{name}", f"-javaagent:{option}", self.started_with(target)) as jvm:
                self.equal("an attack", jvm.ask("attack"), "stopped")
                self.equal("ordinary work", jvm.ask("work"), "ok")
                self.equal("the index that shirudo reads", jvm.property("shirudo.agent"), "null")
                self.true("the reason in the log", "not installed: ohmyrasp" in jvm.said())
                self.applied(jvm, target.index())
                self.equal("an attack once shirudo has no shield", jvm.ask("attack"), "stopped")
                target.index(ohmyrasp=self.package)

    def that_fails(self):
        """A package that cannot start leaves the JVM as it was, says so, and a good one can follow."""
        with zipfile.ZipFile(self.package) as jar:
            preload = next(name for name in jar.namelist() if name.startswith("META-INF/ohmyrasp/preload/") and name.endswith(".txt"))
        # Its launcher starts the agent and then lacks the class that would take it out again.
        handle = "io/ohmyrasp/agent/launch/AgentLauncher$Shield.class"
        reader = "io/ohmyrasp/agent/shaded/asm/ClassReader.class"
        broken = {
            "list": self.changed("broken-list.jar", lambda name, data: data + b"no/such/Class.class\n" if name == ENTRIES else data),
            "start": self.changed("broken-start.jar", lambda name, data: data + b"no.such.Class\n" if name == preload else data),
            "handle": self.changed("broken-handle.jar", lambda name, data: None if name == handle else data.replace(handle.encode() + b"\n", b"") if name == ENTRIES else data),
            "reader": self.changed("broken-reader.jar", lambda name, data: self.of_an_older_java(data) if name == reader else data),
        }
        for name, jar in broken.items():
            target = self.target(f"fails-{name}", ohmyrasp=jar)
            with self.jvm(f"fails-{name}", self.started_with(target)) as jvm:
                self.equal("the index that shirudo reads", jvm.property("shirudo.agent"), "null")
                self.true("the reason in the log", "not installed: ohmyrasp" in jvm.said() and "no" in jvm.said())
                self.unprotected(jvm, state="null" if name == "list" else "failed")
                self.applied(jvm, target.index(ohmyrasp=self.package))
                self.protected(jvm, target)

    @staticmethod
    def of_an_older_java(reader):
        """What reads class files, as if every Java since were unknown to it. The next Java is that for this release."""
        changed, count = re.subn(rb"\x10[\x40-\x50]\xa3", b"\x10\x20\xa3", reader)  # bipush <the newest version it takes>, if_icmpgt
        if count != 1:
            raise Failed(f"the class reader compares versions in {count} places")
        return changed

    def by_hand(self):
        """The same JAR as a plain agent, for a machine without shirudo."""
        with self.jvm("by-hand", f"-javaagent:{self.package}") as jvm:
            self.equal("an attack", jvm.ask("attack"), "stopped")
            self.equal("ordinary work", jvm.ask("work"), "ok")
            self.equal("the state", jvm.property("ohmyrasp.agent.state"), "installed")
            self.quiet(jvm)

    def run(self, only):
        cases = [self.from_the_start, self.among_strangers, self.exchanged, self.attached_at_work, self.requests_on_their_way, self.beside_others,
                 self.beside_a_plain_agent, self.that_fails, self.by_hand]
        failed = []
        for case in cases:
            if only and case.__name__ not in only:
                continue
            before, start = self.count, time.monotonic()
            try:
                case()
                print(f"ok   {case.__name__}: {self.count - before} checks in {time.monotonic() - start:.1f} s", flush=True)
            except Failed as failure:
                failed.append(case.__name__)
                print(f"FAIL {case.__name__}: {failure}", flush=True)
        if failed:
            sys.exit(f"{len(failed)} case(s) failed on Java {self.java}: {', '.join(failed)}")
        print(f"OK {self.count} checks on Java {self.java}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("agent_jar", type=Path, help="the general agent JAR")
    parser.add_argument("--package", type=Path, required=True, help="the JAR of the package, ohmyrasp.jar")
    parser.add_argument("--shirudo", type=Path, required=True, help="a directory with java-agent.jar, java-base64.jar and java-pqc-tls.jar")
    parser.add_argument("--case", action="append", help="run only this case")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="shirudo-shield-") as directory:
        Check(Path(directory), args).run(args.case)


if __name__ == "__main__":
    main()
