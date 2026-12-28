#!/usr/bin/env python3
"""Run a third-party program's own test suite without and with the agent, and record what the agent did.

One [[app]] of apps.toml is a pinned commit of an open-source Java program, a container image that holds
its JDK, and the command that runs its tests. Apps with a prepared_fixture run each arm in a fresh copy
of the prepared checkout and record its initial data-file digest in initial-fixture.json. Other apps
reuse their checkout across arms.

  baseline  no agent. Both arms use the same JVM option transport. Output-sensitive workloads
            use an argument file, so the JDK does not print an environment notice on stderr.
  block     the universal agent JAR on every JVM the command starts (the build tool, its test JVMs and
            the JVMs those start), standalone, mode=block, events appended to one file.
  monitor   the same with mode=monitor: nothing is blocked, so a test goes on past a finding.
  record    monitor with the recording JAR (:agents:all:recordingAgentJar): every operation that the agent judged is
            written to logs/corpus/<app>/record/operations-<pid>.jsonl.gz, with the test class that was running.
            These are the raw recordings that the corpus (java-agent/corpus) and the choice of test classes are made from.

Every arm also writes classes.tsv: each test class of the JUnit reports with its seconds, tests and failures.
With --chosen an arm runs only the test classes that classes/<app>.txt names (see CHOSEN below).
With --split-from BASELINE --part I/K, one block arm runs one balanced part of a full baseline.
With --recheck, test classes that failed in an agent arm run once more in the baseline arm, so that a test
which fails without the agent too is not held against it; live.py reads both.

An arm writes logs/corpus/<app>/<arm>/: summary.json, tests.json (testcase id -> status), events.jsonl
(what the agents wrote) and test.console.log. summary.json holds
  tests       totals over every testcase of the JUnit XML reports the command wrote, and how many of
              those reports name another arm (restored from a build cache, or left by an earlier run):
              Gradle writes the container's host name into a report, Surefire the JVM's system
              properties, and each arm sets both
  agent       start receipts per agent line, observed JVM versions and startup modes, launcher skip and
              start-failure lines found in the console, and event lines that are not JSON
  detections  every detection event, grouped by rule, action, hook and decision basis, with samples

`--report` compares each protected arm with the baseline. A clean comparison requires successful
commands, a start receipt on the requested JDK, no detections and matching testcase identities and
outcomes. The JSON field outcome_changes gives the baseline and observed status for each changed
testcase ID; null means the arm did not report that ID. Repeated IDs also have a per-report check.
If only nonblocking detections differ, the comparison is recorded-only.
A detection in a benign suite counts as a false positive until someone shows that the test performs the
attack; nothing here decides that.

  python3 java-agent/acceptance/corpus/run.py --list
  python3 java-agent/acceptance/corpus/run.py --app mybatis-3            # baseline, then block
  python3 java-agent/acceptance/corpus/run.py --app mybatis-3 --arm monitor --skip-prepare
  python3 java-agent/acceptance/corpus/run.py --report
  python3 java-agent/acceptance/corpus/run.py --report --agent candidate.jar --app mybatis-3

With an explicit JAR, the report requires a clean block arm for every selected app from that exact
artifact. Missing or older measurements remain visible, and the process exits nonzero.
Add --require-full to check only the block pairs and require explicit, unfiltered scope on both sides.
With --from-parts APP, verify that application's parts together against its full baseline.

With local archiving enabled, evidence.py rechecks saved inputs without running Docker or the app.
See README.md in this directory for capture options and the offline command.

Checkouts and each app's home directory (Maven and Gradle caches) live under
${OHMYRASP_CORPUS_CACHE:-~/.cache/ohmyrasp-corpus}; --purge removes an app's after its arms.
"""
from __future__ import annotations

import argparse
import functools
import fcntl
import glob
import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import tempfile
import sys
import time
import uuid
import tomllib
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
AGENT_DIR = HERE.parents[1]
MANIFEST = HERE / "apps.toml"
DEFAULT_AGENT = AGENT_DIR / "agents" / "all" / "build" / "libs" / "ohmyrasp-agent-all.jar"
RESULTS = AGENT_DIR / "logs" / "corpus"
CACHE = Path(os.environ.get("OHMYRASP_CORPUS_CACHE") or Path.home() / ".cache" / "ohmyrasp-corpus")

ARMS = ("baseline", "block", "monitor", "record")
AGENT_ARMS = ("block", "monitor", "record")
# The test classes that together show every kind of operation the complete suite shows, one file per app.
# `gradle :core:chooseClasses` writes them from a record arm; an app without a file runs its complete suite.
CHOSEN = HERE / "classes"
EXPECTED = HERE / "expected.toml"
REPORT_GLOBS = (
    "**/surefire-reports/TEST-*.xml",
    "**/failsafe-reports/TEST-*.xml",
    "**/build/test-results/**/TEST-*.xml",
)
REQUIRED = ("name", "what", "repo", "ref", "image", "java", "test")
OPTIONAL = {
    "prepare": "", "timeout_minutes": 45, "agent_timeout_factor": 2, "min_tests": 50,
    "docker_socket": False, "docker_args": [], "reports": list(REPORT_GLOBS), "submodules": False,
    "test_runtime_prepared": False,
    "prepared_fixture": "", "fresh_prepare": False, "aggregate_report": "", "chromium": False, "toolchain": "base", "testcontainers_api": "", "junit_platform_ids": False, "quiet_jfr_startup": False,
}
SAMPLES_PER_GROUP = 5
# A JVM's line: the universal JAR starts java8 on 8, java11 on 11..16, java17 on 17..20, java21 from 21.
LINE_PREFIX = re.compile(r"^java(?:8|11|17)_")
START_EVENT = re.compile(r"^ohmyrasp-(java\d+)-agent-start$")
LAUNCHER_LINE = re.compile(r'\{"event":"ohmyrasp-agent-(skipped|start-failed)"[^\n]*\}')


def fail(message: str) -> "NoReturn":
    print(f"corpus: {message}", file=sys.stderr)
    raise SystemExit(2)


def load_apps() -> dict[str, dict]:
    data = tomllib.loads(MANIFEST.read_text())
    apps: dict[str, dict] = {}
    for entry in data.get("app", []):
        missing = [key for key in REQUIRED if key not in entry]
        if missing:
            fail(f"apps.toml: app {entry.get('name', '?')!r} lacks {', '.join(missing)}")
        unknown = [key for key in entry if key not in REQUIRED and key not in OPTIONAL]
        if unknown:
            fail(f"apps.toml: app {entry['name']!r} has unknown keys {', '.join(unknown)}")
        if entry["name"] in apps:
            fail(f"apps.toml: app {entry['name']!r} is listed twice")
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", entry["name"]):
            fail(f"apps.toml: app name {entry['name']!r} must be lower-case letters, digits, '.', '_' or '-'")
        if not re.fullmatch(r"[0-9a-f]{40}", entry["ref"]):
            fail(f"apps.toml: app {entry['name']!r}: ref must be a full commit id, got {entry['ref']!r}")
        if not isinstance(entry.get("junit_platform_ids", False), bool):
            fail(f"apps.toml: app {entry['name']}: junit_platform_ids must be true or false")
        runtime_ready = entry.get("test_runtime_prepared", False)
        if not isinstance(runtime_ready, bool) or (runtime_ready and not entry["prepare"]):
            fail(f"apps.toml: {entry['name']}: test_runtime_prepared must be boolean and requires a preparation command")
        quiet_jfr = entry.get("quiet_jfr_startup", False)
        if not isinstance(quiet_jfr, bool) or (quiet_jfr and entry["java"] < 17):
            fail(f"apps.toml: app {entry['name']}: quiet_jfr_startup requires a JDK 17+ workload")
        if entry.get("toolchain", "base") not in ("base", "chromium", "ping", "xvfb", "python"):
            fail(f"apps.toml: app {entry['name']}: unknown corpus image toolchain")
        if entry.get("chromium") and entry.get("toolchain", "chromium") != "chromium":
            fail(f"apps.toml: app {entry['name']}: conflicting Chromium and toolchain settings")
        commands = entry["test"] if isinstance(entry["test"], list) else [entry["test"]]
        if not commands or not all(isinstance(step, str) and step.strip() for step in commands):
            fail(f"apps.toml: app {entry['name']}: test must be a command or a nonempty list of commands")
        socket = entry.get("docker_socket", False)
        if not isinstance(socket, bool) and socket != "test":
            fail(f"apps.toml: {entry['name']}: docker_socket must be true, false, or 'test'")
        client_api = entry.get("testcontainers_api", "")
        if not isinstance(client_api, str) or (client_api and not re.fullmatch(r"[0-9]+\.[0-9]+", client_api)):
            fail(f"apps.toml: {entry['name']}: testcontainers_api must be the client's default API as a dotted version")
        if client_api and not socket:
            fail(f"apps.toml: {entry['name']}: testcontainers_api requires docker_socket")
        if "prepared_fixture" in entry:
            relative = Path(entry["prepared_fixture"])
            if relative.is_absolute() or not relative.parts or ".." in relative.parts:
                fail(f"apps.toml: {entry['name']}: prepared_fixture must name a relative file, directory or glob in the checkout")
        apps[entry["name"]] = {**OPTIONAL, **entry}
    return apps


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def checkout(app: dict) -> Path:
    src = CACHE / "src" / app["name"]
    if (src / ".git").exists():
        head = git("rev-parse", "HEAD", cwd=src)
        if head != app["ref"]:
            fail(f"{app['name']}: {src} is at {head}, the manifest pins {app['ref']}; remove the directory")
        return src
    src.mkdir(parents=True, exist_ok=True)
    git("init", "-q", cwd=src)
    git("fetch", "-q", "--depth", "1", app["repo"], app["ref"], cwd=src)
    git("checkout", "-q", "FETCH_HEAD", cwd=src)
    if app["submodules"]:
        git("submodule", "update", "--init", "--recursive", "--depth", "1", cwd=src)
    return src


def clean_template(cached, destination, app):
    """Build a prepared fixture from the pinned tree while preserving the warm checkout."""
    git("clone", "--quiet", "--shared", "--no-checkout", "--", str(cached), str(destination))
    git("remote", "set-url", "origin", app["repo"], cwd=destination)
    git("checkout", "--quiet", "--detach", app["ref"], cwd=destination)
    if app.get("submodules"):
        git("submodule", "update", "--init", "--recursive", "--depth", "1", cwd=destination)
    return destination


def agent_identity(jar: Path) -> dict:
    repo = AGENT_DIR.parent
    return {
        "jar": str(jar),
        "sha256": hashlib.sha256(jar.read_bytes()).hexdigest(),
        "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(jar.stat().st_mtime)),
        "repo_head": git("rev-parse", "HEAD", cwd=repo),
        "repo_dirty_paths": len(git("status", "--porcelain", "--", "java-agent", cwd=repo).splitlines()),
    }


def arm_environment(arm: str) -> dict[str, str]:
    if arm not in AGENT_ARMS:
        return {"JAVA_TOOL_OPTIONS": f"-Dohmyrasp.corpus.arm={arm}"}
    recording = " -Dohmyrasp.record=/ohmyrasp/out/operations-%p.jsonl.gz" if arm == "record" else ""
    return {
        "JAVA_TOOL_OPTIONS": f"-javaagent:/ohmyrasp/agent.jar -Dohmyrasp.corpus.arm={arm}{recording}",
        "OHMYRASP_STANDALONE": "true",
        "OHMYRASP_MODE": "monitor" if arm == "record" else arm,
        "OHMYRASP_LOG": "/ohmyrasp/out/events.jsonl",
        "OHMYRASP_LOG_SYNC": "true",
    }


# Build the passwd entry and JDK tool links into a small image layer. All application commands
# (including build-tool child processes) then run as the caller from the start.
@functools.lru_cache(maxsize=None)
def user_image(base: str, chromium: bool = False, toolchain: str = "base", *, direct_java=False) -> str:
    with tempfile.TemporaryDirectory(prefix="corpus-image-") as work:
        iid = Path(work) / "image-id"
        stage = "chromium" if chromium else toolchain
        build_args = ["--build-arg", f"TOOLCHAIN={stage}"] if stage != "base" else []
        if direct_java:
            build_args += ["--target", "direct-java"]
        subprocess.run(["docker", "build", "--quiet", *build_args, "--build-arg", f"BASE={base}",
                        "--build-arg", f"UID_NUMBER={os.getuid()}", "--build-arg", f"GID_NUMBER={os.getgid()}",
                        "--iidfile", str(iid), "-f", str(HERE / "Dockerfile"), work], check=True)
        return iid.read_text().strip()


def docker_api_for_tests(default: str, socket: Path) -> str:
    """Stay with the test client's default API when the daemon accepts it."""
    daemon = json.loads(subprocess.check_output(
        ["docker", "--host", f"unix://{socket}", "version", "--format", "{{json .Server}}"], text=True))
    def version(value: str) -> tuple[int, ...]:
        return tuple(map(int, value.split(".")))
    minimum = daemon.get("MinAPIVersion")
    if minimum and version(default) < version(minimum):
        return minimum
    maximum = daemon["ApiVersion"]
    return maximum if version(default) > version(maximum) else default


@functools.lru_cache(maxsize=1)
def host_budget():
    """Read this checkout's optional measurement budget once, so both arms use the same settings."""
    values = {}
    for key in ("corpusMemoryMiB", "corpusCpus", "corpusMaxApps", "corpusCpuSet"):
        setting = subprocess.run(["git", "config", "--get", "ohmyrasp." + key], cwd=HERE, capture_output=True, text=True)
        if setting.returncode == 1:
            continue
        setting.check_returncode()
        raw = setting.stdout.strip()
        if key == "corpusCpuSet":
            # A quota can be exhausted by a short burst on many CPUs. Allow
            # pinning the same logical CPUs for both arms of a timing check.
            if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*", raw):
                fail(f"ohmyrasp.{key} must be a comma-separated list of CPU IDs or ranges")
            for part in raw.split(","):
                first, _, last = part.partition("-")
                if last and int(last) < int(first):
                    fail(f"ohmyrasp.{key} contains a descending CPU range")
            values[key] = raw
            continue
        if not re.fullmatch(r"[1-9][0-9]*", raw):
            fail(f"ohmyrasp.{key} must be a positive integer")
        values[key] = int(raw)
    return values


@functools.lru_cache(maxsize=1)
def docker_socket_allowed():
    setting = subprocess.run(["git", "config", "--bool", "--get", "ohmyrasp.corpusDockerSocket"],
                             cwd=HERE, capture_output=True, text=True)
    if setting.returncode == 1:
        return True
    setting.check_returncode()
    return setting.stdout.strip() == "true"


def needs_docker_socket(app, phase):
    mode = app.get("docker_socket", False)
    return mode is True or (mode == "test" and phase == "test")


def check_socket_access(app, phase="test"):
    if needs_docker_socket(app, phase) and not docker_socket_allowed():
        fail(f"{app['name']} needs a Docker socket. This checkout disables corpus socket access. "
             "Run the workload with the daemon inside its private test host.")


def budget_docker_args(budget):
    args = []
    if "corpusMemoryMiB" in budget:
        memory = str(budget["corpusMemoryMiB"]) + "m"
        args += ["--memory", memory, "--memory-swap", memory]
    if "corpusCpus" in budget:
        args += ["--cpus", str(budget["corpusCpus"])]
    if "corpusCpuSet" in budget:
        args += ["--cpuset-cpus", budget["corpusCpuSet"]]
    return args


def budget_jvm_options(budget):
    options = []
    if "corpusMemoryMiB" in budget:
        options.append(f"-XX:MaxRAM={budget['corpusMemoryMiB']}m")
    if "corpusCpus" in budget:
        options.append(f"-XX:ActiveProcessorCount={budget['corpusCpus']}")
    return options


@contextlib.contextmanager
def measurement_slot(cache, limit):
    if limit is None:
        yield
        return
    folder = cache / ".corpus-cli-locks"
    folder.mkdir(parents=True, exist_ok=True)
    while True:
        for i in range(limit):
            with (folder / f"active-{i}.slot").open("a") as slot:
                try:
                    fcntl.flock(slot, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                yield
                return
        time.sleep(1)


def container_limits(info):
    config = info["HostConfig"]
    return {k: config.get(k) for k in ("Memory", "MemorySwap", "NanoCpus", "PidsLimit", "CpusetCpus")}


def workload_entrypoint(timeout_s):
    # The host collects thread/JFR diagnostics at its deadline. If the collector disappears, the
    # container still has a later deadline of its own. Minimal images can use the host timer alone.
    return ('unset MAVEN_CONFIG; if command -v timeout >/dev/null 2>&1; then '
            f'exec timeout -k 10 {timeout_s + 30} bash -c "$CORPUS_COMMAND"; fi; exec bash -c "$CORPUS_COMMAND"')


def java_arguments(out, options):
    """Write only collector-generated options. The java launcher reads one option per line."""
    args = options.split()
    if not args or any(not arg.startswith("-") or any(c in arg for c in "'\"\\#") for arg in args):
        raise ValueError("Invalid collector JVM options")
    path = out / "java.args"
    path.write_text("\n".join([*args, "-Xshare:off", "-Dohmyrasp.banner=false"]) + "\n", encoding="ascii")
    return path


def java_launches(out):
    path = out / "java-launches.txt"
    if not path.is_file() or path.is_symlink():
        return 0
    pids = path.read_text().splitlines()
    if len(set(pids)) != len(pids) or not all(re.fullmatch(r"[1-9][0-9]*", pid) for pid in pids):
        return 0
    return len(pids)


def docker_run(app: dict, phase: str, marker: str, command: str, env: dict[str, str], src: Path, out: Path,
               agent: Path | None, timeout_s: int, archive=None) -> dict:
    check_socket_access(app, phase)
    home = CACHE / "home" / app["name"]
    home.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    name = f"corpus-{app['name']}-{phase}-{uuid.uuid4().hex[:12]}"
    args = ["docker", "create", "--init", "--name", name, "--hostname", f"corpus-{marker}",
            "--user", f"{os.getuid()}:{os.getgid()}", "--workdir", "/work/src", "--entrypoint", "bash",
            "-v", f"{src}:/work/src", "-v", f"{home}:/work/home", "-v", f"{out}:/ohmyrasp/out",
            "-e", "HOME=/work/home", "-e", "USER=corpus", "-e", "LOGNAME=corpus",
            "-e", "GRADLE_USER_HOME=/work/home/.gradle",
            "-e", f"CORPUS_COMMAND={command}"]
    budget = host_budget()
    jvm_budget = budget_jvm_options(budget)
    if jvm_budget:
        env = {**env, "JAVA_TOOL_OPTIONS": " ".join([env["JAVA_TOOL_OPTIONS"], *jvm_budget])}
    client_api = app.get("testcontainers_api", "") if phase == "test" else ""
    if needs_docker_socket(app, phase):
        sock = Path("/var/run/docker.sock")
        args += ["--group-add", str(sock.stat().st_gid), "-v", f"{sock}:{sock}"]
        if client_api:
            client_api = docker_api_for_tests(client_api, sock)
            env = {**env, "JAVA_TOOL_OPTIONS": env["JAVA_TOOL_OPTIONS"] + f" -Dapi.version={client_api}"}
    if phase == "test" and app.get("junit_platform_ids"):
        import platform_ids
        listener = platform_ids.stage_listener(out)
        args += ["-v", f"{listener}:/ohmyrasp/observer:ro", "-e", platform_ids.OUT_ENV + "=/ohmyrasp/out/junit-platform"]
    if agent is not None:
        args += ["-v", f"{agent}:/ohmyrasp/agent.jar:ro"]
    entrypoint = workload_entrypoint(timeout_s)
    if archive:
        args += ["--label", f"io.ohmyrasp.corpus.run={archive.path.name}",
                 "--label", f"io.ohmyrasp.corpus.app={app['name']}", "--label", f"io.ohmyrasp.corpus.arm={marker}"]
        diagnostics = out / "jvm"
        diagnostics.mkdir()
        args += ["-v", f"{archive.path / 'collector/jvm-observe.sh'}:/ohmyrasp/observe.sh:ro"]
        entrypoint = 'bash /ohmyrasp/observe.sh & ' + entrypoint
        if archive.jfr:
            (diagnostics / "jfr").mkdir()
            (diagnostics / "repository").mkdir()
            args += ["-v", f"{archive.path / 'collector/jvm-evidence.jfc'}:/ohmyrasp/corpus.jfc:ro"]
            recording = ("-XX:StartFlightRecording=name=corpus,settings=/ohmyrasp/corpus.jfc,"
                         "dumponexit=true,maxsize=64m,filename=/ohmyrasp/out/jvm/jfr/ "
                         "-XX:FlightRecorderOptions=repository=/ohmyrasp/out/jvm/repository "
                         "-XX:ErrorFile=/ohmyrasp/out/jvm/hs_err_pid%p.log")
            if app.get("quiet_jfr_startup"):
                recording += " -Xlog:jfr+startup=off"
            env = {**env, "JAVA_TOOL_OPTIONS": env["JAVA_TOOL_OPTIONS"] + " " + recording}
    direct = phase == "test" and app.get("quiet_jfr_startup", False)
    options = env["JAVA_TOOL_OPTIONS"]
    if direct:
        env = dict(env)
        arguments = java_arguments(out, env.pop("JAVA_TOOL_OPTIONS"))
        options = " ".join(arguments.read_text().splitlines())
        args += ["-v", f"{arguments}:/ohmyrasp/out/java.args:ro"]
    for key, value in env.items():
        args += ["-e", f"{key}={value}"]
    image_id = user_image(app["image"], app.get("chromium", False), app.get("toolchain", "base"), direct_java=direct)
    args += [*app["docker_args"], *budget_docker_args(budget), image_id, "-c", entrypoint]
    console = out / f"{phase}.console.log"
    started = time.monotonic()
    timed_out = False
    container = subprocess.check_output(args, text=True).strip()
    try:
        # Two BuildKit indices can carry different attestations for exactly the same
        # platform manifest. Ask the engine which manifest this container actually uses.
        info = json.loads(subprocess.check_output(["docker", "inspect", container], text=True))[0]
        manifest = (info.get("ImageManifestDescriptor") or {}).get("digest")
        limits = container_limits(info)
        if archive:
            archive.record_image(image_id, manifest)
            metadata = {"id": container, "image_id": image_id, "image_manifest": manifest,
                        "hostname": info["Config"]["Hostname"], "platform": info.get("Platform"),
                        "limits": limits, "jvm_budget": jvm_budget,
                        "jvm_options": options, "phase": phase, "arm": marker}
            if direct:
                metadata["java_arguments"] = hashlib.sha256(arguments.read_bytes()).hexdigest()
            (out / "container.json").write_text(json.dumps(metadata, indent=2) + "\n")
            started = time.monotonic()
        with console.open("wb") as log:
            process = subprocess.Popen(["docker", "start", "-a", container], stdout=log, stderr=subprocess.STDOUT)
            try:
                code = process.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                if archive:
                    try:
                        subprocess.run(["docker", "exec", container, "bash", "/ohmyrasp/observe.sh", "timeout"],
                                       stdout=log, stderr=subprocess.STDOUT, timeout=12)
                    except subprocess.TimeoutExpired:
                        pass
                else:
                    # Where every JVM in the container stands is the only thing that says why it hangs.
                    with contextlib.suppress(subprocess.TimeoutExpired), (out / "threads.txt").open("wb") as threads:
                        subprocess.run(["docker", "exec", container, "bash", "-c", "unset JAVA_TOOL_OPTIONS; jcmd 0 Thread.print"],
                                       stdout=threads, stderr=subprocess.STDOUT, timeout=60)
                subprocess.run(["docker", "kill", container], capture_output=True)
                code = process.wait()
        final_info = json.loads(subprocess.check_output(["docker", "inspect", container], text=True))[0]
        end_limits = container_limits(final_info)
        if archive:
            state = final_info["State"]
            metadata["end_limits"] = end_limits
            metadata["state"] = {k: state.get(k) for k in ("StartedAt", "FinishedAt", "ExitCode", "OOMKilled", "Error")}
            (out / "container.json").write_text(json.dumps(metadata, indent=2) + "\n")
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", container], check=True, stdout=subprocess.DEVNULL)
    return {"container_limits": limits, "container_end_limits": end_limits, "jvm_budget": jvm_budget,
            "image_id": image_id, "image_manifest": manifest, "testcontainers_api": client_api, "exit_code": code, "timed_out": timed_out,
            "seconds": round(time.monotonic() - started, 1), "console": str(console)}


def report_files(src: Path, globs: list[str]) -> list[Path]:
    return sorted({path for pattern in globs for path in src.glob(pattern) if path.is_file()})


RANK = {"skipped": 0, "passed": 1, "failed": 2}


def report_arm(root: ET.Element) -> str | None:
    """The arm a report says it was written in, or None when it carries neither marker."""
    for suite in [root, *root.iter("testsuite")]:
        host = suite.get("hostname") or ""
        if host.startswith("corpus-"):
            return host[len("corpus-"):]
    for prop in root.iter("property"):
        if prop.get("name") == "ohmyrasp.corpus.arm":
            return prop.get("value")
    return None


def suite_occurrences(root):
    for suite in root.iter("testsuite"):
        origin = tuple(suite.get(k) for k in ("name", "hostname", "timestamp"))
        for case in suite.findall("testcase"):
            identity = tuple(case.get(k) for k in ("classname", "name", "time"))
            outcomes = tuple((e.tag, e.get("type"), e.get("message")) for e in case
                             if e.tag in ("error", "failure", "skipped"))
            yield origin, identity, outcomes


def failure_digest(messages):
    """Compare the multiset of failing tests and their messages without copying their text into summaries."""
    return hashlib.sha256("".join(sorted(messages)).encode("ascii")).hexdigest()


def parse_reports(files: list[Path], arm: str, src: Path, platform_rows=None, aggregate_report="",
                  failure_messages=None, unmarked_reports=None) -> tuple[dict, dict[str, str], dict]:
    """Totals, testcase id -> worst status over its occurrences, and counts of the report files."""
    status: dict[str, str] = {}
    totals = Counter()
    kinds = Counter()
    occurrences = {}
    detailed = Counter()
    aggregate = None
    for path in files:
        report = path.relative_to(src).as_posix()
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError:
            kinds["unreadable_report_files"] += 1
            continue
        named = report_arm(root)
        if named is None:
            kinds["unmarked_report_files"] += 1
            if unmarked_reports is not None:
                cases = list(root.iter("testcase"))
                skipped = sum(case.find("skipped") is not None and case.find("failure") is None
                              and case.find("error") is None for case in cases)
                unmarked_reports[report] = {"total": len(cases), "skipped": skipped}
        elif named != arm:
            # Not this arm's run: its testcases are not counted.
            kinds["foreign_report_files"] += 1
            continue
        if aggregate_report:
            if report == aggregate_report:
                aggregate = Counter(suite_occurrences(root))
                continue
            detailed.update(suite_occurrences(root))
        for case in root.iter("testcase"):
            ident = f"{case.get('classname') or root.get('name') or path.stem}#{case.get('name') or ''}"
            if case.find("failure") is not None or case.find("error") is not None:
                outcome = "failed"
                if failure_messages is not None:
                    errors = [(e.tag, e.get("type"), e.get("message") or e.text) for e in case
                              if e.tag in ("failure", "error")]
                    failure_messages.append(hashlib.sha256(json.dumps([ident, errors]).encode()).hexdigest())
            elif case.find("skipped") is not None:
                outcome = "skipped"
            else:
                outcome = "passed"
            if platform_rows is not None:
                cls = case.get("classname") or root.get("name") or path.stem
                platform_rows[(report, root.get("name") or "", cls, case.get("name") or "", outcome)] += 1
            totals["total"] += 1
            totals[outcome] += 1
            occurrences.setdefault(ident, {}).setdefault(report, Counter())[outcome] += 1
            if ident not in status or RANK[outcome] > RANK[status[ident]]:
                status[ident] = outcome
    counts = {key: kinds[key] for key in ("unreadable_report_files", "unmarked_report_files", "foreign_report_files")}
    if aggregate_report:
        counts["aggregate_report_status"] = "missing" if aggregate is None else (
            "matched" if aggregate == detailed else "different")
    counts["repeated_cases"] = {ident: reports for ident, reports in occurrences.items()
                                if sum(sum(outcomes.values()) for outcomes in reports.values()) > 1}
    return ({key: totals[key] for key in ("total", "passed", "failed", "skipped")}, status, counts)


def parse_events(path: Path) -> dict:
    starts = Counter()
    versions = Counter()
    modes = Counter()
    other = Counter()
    groups: dict[tuple, dict] = {}
    malformed = 0
    hook_misses = 0
    if path.exists():
        with path.open("r", encoding="utf-8", errors="replace") as lines:
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except ValueError:
                    malformed += 1
                    continue
                if not isinstance(event, dict):
                    malformed += 1
                    continue
                name = str(event.get("event", ""))
                start = START_EVENT.match(name)
                if start:
                    starts[start.group(1)] += 1
                    version = event.get("java_version")
                    if isinstance(version, str) and version:
                        versions[version] += 1
                    modes[str(event.get("startup_mode"))] += 1
                elif event.get("kind") == "detection" or name == "ohmyrasp-detection":
                    algorithm = str(event.get("algorithm", ""))
                    details = event.get("details") if isinstance(event.get("details"), dict) else {}
                    key = (LINE_PREFIX.sub("", algorithm), str(event.get("action", "")),
                           str(event.get("hook", "")), str(details.get("decision_basis", "")))
                    group = groups.setdefault(key, {
                        "rule": key[0], "action": key[1], "hook": key[2], "decision_basis": key[3],
                        "algorithms": [], "count": 0, "in_request": 0, "samples": []})
                    group["count"] += 1
                    if algorithm not in group["algorithms"]:
                        group["algorithms"].append(algorithm)
                    request = event.get("request") if isinstance(event.get("request"), dict) else {}
                    if request.get("uri") or request.get("method"):
                        group["in_request"] += 1
                    if len(group["samples"]) < SAMPLES_PER_GROUP:
                        group["samples"].append(event)
                elif event.get("diagnostic") == "hook_miss" or name == "ohmyrasp-hook-miss":
                    hook_misses += 1
                else:
                    other[str(event.get("kind") or name or "unknown")] += 1
    detections = sorted(groups.values(), key=lambda group: (-group["count"], group["rule"], group["action"]))
    return {"starts": dict(starts), "startup_versions": dict(versions), "startup_modes": dict(modes), "malformed_event_lines": malformed,
            "hook_misses": hook_misses, "other_events": dict(other), "detections": detections}


# Surefire can log a fork crash and still exit zero with maven.test.failure.ignore.
SUREFIRE_CRASH = re.compile(
    r"^(?:\[ERROR\] )?(?:Caused by: )?org\.apache\.maven\.surefire\.booter\.SurefireBooterForkException: "
    r"(?:ExecutionException )?The forked VM terminated without properly saying goodbye\b"
)


GRADLE_TASK_FAILURE = re.compile(r"^Execution failed for task '(:[^']+)'")
GRADLE_WORKER_EXIT = re.compile(
    r"^\s*> Process 'Gradle Test Executor (\d+)' finished with non-zero exit value ([1-9]\d*)\b"
)


def scan_console(path: Path, *, worker_exits=None) -> tuple[dict, bool | None]:
    found = Counter()
    samples: list[str] = []
    crashed = None
    gradle_failure = False
    gradle_task = None
    if path.exists():
        crashed = False
        with path.open("r", encoding="utf-8", errors="replace") as lines:
            for line in lines:
                if SUREFIRE_CRASH.match(line):
                    crashed = True
                if line.startswith("* ") or (gradle_failure and not line.strip()):
                    gradle_failure = line.rstrip() == "* What went wrong:"
                    gradle_task = None
                elif gradle_failure and (task := GRADLE_TASK_FAILURE.match(line)):
                    gradle_task = task[1]
                elif worker_exits is not None and gradle_task and (match := GRADLE_WORKER_EXIT.match(line)):
                    worker_exits.append({"task": gradle_task, "executor": int(match[1]), "exit_code": int(match[2])})
                for match in LAUNCHER_LINE.finditer(line):
                    found[match.group(1)] += 1
                    if len(samples) < SAMPLES_PER_GROUP:
                        samples.append(match.group(0)[:600])
    return {"skipped": found["skipped"], "start_failed": found["start-failed"], "launcher_samples": samples}, crashed


def fixture_files(src: Path, relative: str):
    checkout = src.resolve()
    fixture = src / relative
    if fixture.is_dir() and fixture.resolve().is_relative_to(checkout):
        paths = fixture.rglob("*")
    elif fixture.is_file():
        paths = (fixture,)
        fixture = src
    elif not fixture.exists() and glob.has_magic(relative):
        fixture = src
        paths = src.glob(relative)
    else:
        fail(f"prepared fixture {relative} is missing or outside {src}")
    for path in sorted(paths):
        if path.is_symlink() or not path.resolve().is_relative_to(checkout):
            fail(f"expected self-contained fixture files in {relative}; encountered {path}")
        if not path.is_file():
            continue
        yield path.relative_to(fixture).as_posix(), path


def fixture_receipt(src: Path, relative: str, store: Path | None = None) -> dict:
    """Identify the initial data files and optionally retain their exact contents."""
    from evidence import publish_staged_archive, read_fixture
    files = fixture_files(src, relative)
    if store is None:
        receipt = read_fixture(relative, files)
    else:
        import zipfile
        with tempfile.TemporaryDirectory(dir=store, prefix=".fixture-") as tmp:
            path = Path(tmp) / "fixture.zip"
            with zipfile.ZipFile(path, "w") as archive:
                receipt = read_fixture(relative, files, archive)
            receipt["zip_sha256"] = publish_staged_archive(store, path)
    return receipt


def run_arm(app: dict, arm: str, src: Path, agent: Path | None, archive=None) -> dict:
    def measure(workspace, fixture=None):
        if archive is None:
            return measure_arm(app, arm, workspace, agent, fixture)
        from evidence import gradle_test_results, maven_diagnostics
        diagnostics_before = maven_diagnostics(workspace)
        gradle_before = gradle_test_results(workspace)
        try:
            return measure_arm(app, arm, workspace, agent, fixture, archive=archive)
        finally:
            archive.capture(app["name"], arm, RESULTS / app["name"] / arm,
                            report_files(workspace, app["reports"]), workspace, CACHE / "home" / app["name"],
                            diagnostics_before=diagnostics_before, gradle_before=gradle_before)

    relative = app.get("prepared_fixture")
    if not relative:
        return measure(src)
    # Tests can mutate seeded databases or compiled artifacts in the prepared checkout.
    # Keep the prepared checkout as a template; both tests see /work/src inside Docker.
    with tempfile.TemporaryDirectory(prefix=app["name"] + "-arm-", dir=CACHE) as tmp:
        workspace = Path(tmp) / "src"
        shutil.copytree(src, workspace, symlinks=True)
        return measure(workspace, fixture_receipt(workspace, relative, archive.store if archive else None))


def chosen_classes(app: dict, part: str = "1/1") -> list[str] | None:
    """The test classes of classes/<app>.txt, or None when the app has no such file and its complete suite runs.

    `part` I/K takes every K-th class from the I-th on, for an app whose chosen classes are too long for one job.
    """
    import suite_parts
    index, parts = suite_parts.fraction(part)
    path = CHOSEN / f"{app['name']}.txt"
    if not path.is_file():
        if parts != 1:
            raise ValueError(f"{app['name']}: no chosen classes to split")
        return None
    classes = [line.strip() for line in path.read_text().splitlines() if line.strip() and not line.startswith("#")]
    if parts > len(classes) or len(set(classes)) != len(classes):
        raise ValueError(f"{path}: empty part or duplicate class")
    return classes[index - 1::parts]


def may_fail(name: str) -> Callable[[str], bool]:
    """Whether expected.toml lets a test of this app fail, by its class or by `class#method`."""
    listed = {test for each in tomllib.loads(EXPECTED.read_text())["expected"] if each["app"] == name for test in each.get("tests", [])}

    def listed_test(test: str) -> bool:
        owner, _, method = test.partition("#")
        owner = owner.split("$")[0]
        return owner in listed or owner + "#" + re.match(r"\w*", method)[0] in listed
    return listed_test


def failed_classes(name: str, arm: str) -> list[str]:
    """The test classes that classes.tsv of an arm marks as failed, but for those in which only failed what may."""
    rows = [line.split("\t") for line in (RESULTS / name / arm / "classes.tsv").read_text().splitlines()]
    results, listed = json.loads((RESULTS / name / arm / "tests.json").read_text()), may_fail(name)
    failed: dict[str, list[bool]] = {}
    for test, status in results.items():
        if status == "failed":
            failed.setdefault(test.split("#")[0].split("$")[0], []).append(listed(test))
    return [row[0] for row in rows if int(row[3]) and not all(failed.get(row[0], [False]))]


def failed_only_in(name: str, arm: str) -> list[str]:
    """The classes with a test that failed in `arm`, not in the baseline of the same classes, and for no known reason."""
    results, baseline = (json.loads((RESULTS / name / each / "tests.json").read_text()) for each in (arm, "baseline"))
    listed = may_fail(name)
    return sorted({test.split("#")[0].split("$")[0] for test, status in results.items()
                   if status == "failed" and baseline.get(test) != "failed" and not listed(test)})


def offline(steps):
    """The test command with a Maven that asks no repository for anything."""
    return re.sub(r"(\bmvnw?) (?=-)", r"\1 -o ", steps) if isinstance(steps, str) else [offline(step) for step in steps]


@contextlib.contextmanager
def only_classes(app: dict, classes: list[str] | None, env: dict[str, str]):
    """Yields the app's test command and environment for a run of `classes` alone. The command stays as it is.

    Gradle reads every script in its home: one there narrows the filter of every test task, and what the command
    filters itself still holds. Maven's test plugin takes -Dtest from the JVM that Maven runs in; a -Dtest in the
    command would win over it, so that one is taken out, and what it leaves out (`!*#huge`) stays out. A class
    that a module does not have is no error. Tomcat's Ant build does the same with files in test.name.
    """
    steps = app["test"]
    if classes is None:
        yield steps, env
        return
    script = CACHE / "home" / app["name"] / ".gradle" / "init.d" / "ohmyrasp-chosen.gradle"
    script.parent.mkdir(parents=True, exist_ok=True)
    names = ", ".join(f"'{name}'" for name in classes)
    script.write_text("// Written by run.py for a run of the chosen test classes, and removed after it.\n"
                      f"def chosen = [{names}]\n"
                      "allprojects { tasks.withType(Test).configureEach { filter {\n"
                      "    chosen.each { includeTestsMatching it }\n    failOnNoMatchingTests = false\n} } }\n")
    left_out = re.findall(r"![\w.$*]*#\w+", steps if isinstance(steps, str) else " ".join(steps))
    without = re.compile(r"""\s-Dtest(?:\.name)?=(?:'[^']*'|"[^"]*"|\S+)""")
    steps = without.sub("", steps) if isinstance(steps, str) else [without.sub("", step) for step in steps]
    maven = f"-Dtest={','.join([*classes, *left_out])} -Dsurefire.failIfNoSpecifiedTests=false -DfailIfNoTests=false"
    ant = "-Dtest.name=" + ",".join(f"{name.replace('.', '/')}.java" for name in classes)
    try:
        yield steps, {**env, "MAVEN_OPTS": maven, "ANT_ARGS": ant}
    finally:
        script.unlink(missing_ok=True)


def write_class_times(out: Path, files: list[Path], arm: str) -> None:
    """classes.tsv: what each test class took in this arm. A nested class counts for the class it is in."""
    rows: dict[str, list[float]] = {}
    for path in files:
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError:
            continue
        if report_arm(root) not in (None, arm):
            continue
        for suite in [root, *root.iter("testsuite")] if root.tag != "testsuite" else [root]:
            name = (suite.get("name") or "").split("$")[0]
            if not name or suite.get("tests") is None:
                continue
            row = rows.setdefault(name, [0.0, 0, 0])
            row[0] += float((suite.get("time") or "0").replace(",", ""))
            row[1] += int(suite.get("tests"))
            row[2] += int(suite.get("failures") or 0) + int(suite.get("errors") or 0)
    (out / "classes.tsv").write_text("".join(f"{name}\t{seconds:.3f}\t{tests}\t{failed}\n"
                                             for name, (seconds, tests, failed) in sorted(rows.items())))


def test_command(steps, receipt_path="/ohmyrasp/out/test-steps.tsv"):
    """Run all declared commands and retain any failure independently of the final command."""
    if isinstance(steps, str):
        return steps
    receipt = shlex.quote(str(receipt_path))
    lines = ['status=0', f': > {receipt} || exit 1']
    for i, step in enumerate(steps, 1):
        lines.extend([shlex.join(["bash", "-c", step]), 'code=$?',
                      f'printf "%s\\t%s\\n" {i} "$code" >> {receipt} || exit 1',
                      'if [ "$code" -ne 0 ]; then status=$code; fi'])
    return "\n".join(lines + ['exit "$status"'])


def step_exits(path, count):
    """A status per expected step, including null for unrecorded exits."""
    result = [None] * count
    if path.is_symlink():
        raise ValueError(f"Invalid test command receipt: {path}")
    if path.is_file():
        for i, row in enumerate(path.read_text().splitlines(), 1):
            fields = row.split("\t")
            if i > count or len(fields) != 2 or fields[0] != str(i) or not re.fullmatch("[0-9]{1,3}", fields[1]) or int(fields[1]) > 255:
                raise ValueError(f"Invalid test command receipt at {path}:{i}")
            result[i - 1] = int(fields[1])
    return result


def measure_arm(app: dict, arm: str, src: Path, agent: Path | None, fixture: dict | None = None, archive=None) -> dict:
    out = RESULTS / app["name"] / arm
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    if fixture is not None:
        (out / "initial-fixture.json").write_text(json.dumps(fixture, indent=2) + "\n")
    for stale in report_files(src, app["reports"]):
        stale.unlink()
    factor = app["agent_timeout_factor"] if arm in AGENT_ARMS else 1
    timeout = min(app["timeout_minutes"] * 60 * factor, app.get("limit") or float("inf"))
    identity = agent_identity(agent) if arm in AGENT_ARMS else None
    source_tree = None
    if archive:
        from evidence import tracked_source, write_json
        source_tree = tracked_source(src, archive.store)
    try:
        with only_classes({**app, "test": offline(app["test"])} if app.get("offline") else app, app.get("only"), arm_environment(arm)) as (steps, environment):
            run = docker_run(app, "test", arm, test_command(steps), environment, src, out,
                             agent if arm in AGENT_ARMS else None, int(timeout), archive=archive)
    finally:
        if source_tree is not None:
            write_json(out / "source-tree.json", source_tree)
        if app.get("junit_platform_ids"):
            import platform_ids
            platform_ids.pack(out)
    write_class_times(out, report_files(src, app["reports"]), arm)
    return summarize_arm(app, arm, src, out, agent, identity, run, archive, source_tree)


def summarize_arm(app, arm, src, out, agent, identity, run, archive, source_tree=None):
    """Read the completed arm's XML, step exits, console and detection records."""
    import platform_ids
    files = report_files(src, app["reports"])
    platform_rows = Counter() if app.get("junit_platform_ids") else None
    failures = []
    unmarked = {}
    totals, status, file_counts = parse_reports(files, arm, src, platform_rows, app.get("aggregate_report", ""), failures, unmarked)
    events = parse_events(out / "events.jsonl")
    worker_exits = []
    launcher, crashed = scan_console(out / "test.console.log", worker_exits=worker_exits)
    summary = {
        "app": app["name"], "arm": arm, "ref": app["ref"], "image": app["image"], "java": app["java"],
        "command": app["test"], "selected_classes": app.get("only"),
        **run, "test_fork_crashed": crashed, "gradle_worker_exits": worker_exits,
        "jvm_capture": ("jfr" if archive.jfr else "sampled") if archive else "none",
        "capture_signature": archive.capture_signature if archive else None,
        "quiet_jfr_startup": bool(archive and archive.jfr and app.get("quiet_jfr_startup")),
        "tests": {**totals, "report_files": len(files), **file_counts},
        "agent": {"starts": events["starts"], "startup_versions": events["startup_versions"],
                  "startup_modes": events["startup_modes"], **launcher,
                  "malformed_event_lines": events["malformed_event_lines"],
                  "hook_misses": events["hook_misses"], "other_events": events["other_events"]},
        "detections": events["detections"],
        "identity": identity,
        "agent_changed": identity is not None and identity["sha256"] != hashlib.sha256(agent.read_bytes()).hexdigest(),
    }
    if app.get("prepared_fixture"):
        summary["prepared_fixture"] = app["prepared_fixture"]
    if unmarked:
        # Keep diagnostics out of the exact test counts checked against old archives.
        summary["unmarked_reports"] = unmarked
    if app.get("part"):
        summary["part"] = app["part"]
        summary["plan_sha256"] = app["plan_sha256"]
    if source_tree is not None:
        summary["source_tree"] = source_tree
    if failures:
        summary["failure_messages_sha256"] = failure_digest(failures)
    if app.get("quiet_jfr_startup"):
        summary["java_launches"] = java_launches(out)
    if isinstance(app["test"], list):
        summary["test_step_exits"] = step_exits(out / "test-steps.tsv", len(app["test"]))
    if app.get("junit_platform_ids"):
        summary["platform_ids"] = platform_ids.observe(out, arm, platform_rows)
        summary["platform_listener"] = {f: hashlib.sha256((out / f).read_bytes()).hexdigest()
                                        for f in ("platform-listener.jar", "platform-init.gradle")}
    (out / "tests.json").write_text(json.dumps(status, sort_keys=True))
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return summary


def load_arm(name: str, arm: str) -> tuple[dict, dict[str, str]] | None:
    out = RESULTS / name / arm
    if not (out / "summary.json").exists():
        return None
    summary = json.loads((out / "summary.json").read_text())
    container = out / "container.json"
    if container.is_file():
        observed = json.loads(container.read_text())
        for field, key in (("container_limits", "limits"), ("container_end_limits", "end_limits"), ("jvm_budget", "jvm_budget")):
            if key in observed:
                summary[field] = observed[key]
    if "test_fork_crashed" not in summary or "gradle_worker_exits" not in summary:
        worker_exits = []
        _, crashed = scan_console(out / "test.console.log", worker_exits=worker_exits)
        summary.setdefault("test_fork_crashed", crashed)
        summary.setdefault("gradle_worker_exits", worker_exits)
    if arm in AGENT_ARMS and "startup_versions" not in summary["agent"]:
        # Older summaries kept agent lines only. The primary line runs on several JDKs.
        summary["agent"]["startup_versions"] = parse_events(out / "events.jsonl")["startup_versions"]
    fixture = out / "initial-fixture.json"
    if fixture.is_file():
        summary["initial_fixture"] = json.loads(fixture.read_text())
    return summary, json.loads((out / "tests.json").read_text())


def check_full_pair(app: dict, baseline: tuple, block: tuple) -> None:
    """The same missing cases in two reports must not turn a partial run into a clean one."""
    import suite_parts
    folder = RESULTS / app["name"]
    if not suite_parts.unprotected(baseline[0]):
        raise ValueError("baseline ran with an agent")
    classes = []
    for arm, (data, cases) in (("baseline", baseline), ("block", block)):
        if (data["app"], data["arm"], data["java"]) != (app["name"], arm, app["java"]):
            raise ValueError(f"unexpected {arm} receipt")
        suite_parts.outcomes(folder / arm, data["tests"], cases)
        classes.append(suite_parts.class_times(folder / arm / "classes.tsv", selectable=False).keys())
    if classes[0] != classes[1]:
        raise ValueError("reported classes differ")
    suite_parts.check_runtime(folder / "block", block[0])


def compare(app: dict, arm: str, *, require_full: bool = False) -> dict | None:
    """What the agent arm did against the baseline, or None when the arm has not run."""
    loaded = load_arm(app["name"], arm)
    if loaded is None:
        return None
    summary, status = loaded
    base = load_arm(app["name"], "baseline")
    agent = summary["agent"]
    detections = sum(group["count"] for group in summary["detections"])
    blocked = sum(group["count"] for group in summary["detections"] if group["action"] == "block")
    row = {"app": app["name"], "arm": arm, "java": app["java"], "lines": agent["starts"],
           "startup_versions": agent.get("startup_versions", {}),
           "agent_sha256": (summary.get("identity") or {}).get("sha256"),
           "detections": detections, "blocked": blocked,
           "rules": sorted({f"{group['rule']}:{group['action']}" for group in summary["detections"]}),
           "tests": summary["tests"]["total"], "seconds": summary["seconds"],
           "timed_out": summary["timed_out"], "new_failures": [], "lost": [], "unmatched_ids": [], "uncompared": [],
           "outcome_changes": {}}
    if base is None:
        row["verdict"] = "no-baseline"
        return row
    base_summary, base_status = base
    row["baseline_tests"] = base_summary["tests"]["total"]
    row["baseline_passed"] = base_summary["tests"]["passed"]
    row["baseline_seconds"] = base_summary["seconds"]
    if isinstance(app["test"], list):
        row["test_step_exits"] = {"baseline": base_summary.get("test_step_exits"), arm: summary.get("test_step_exits")}
    receipts = (("baseline", base_summary), (arm, summary))
    row["crashed_fork_arms"] = [side for side, receipt in receipts
                                if receipt.get("test_fork_crashed") or receipt.get("gradle_worker_exits")]
    gradle_exits = {side: receipt["gradle_worker_exits"] for side, receipt in receipts if receipt.get("gradle_worker_exits")}
    if gradle_exits:
        row["gradle_worker_exits"] = gradle_exits
    row["outcome_changes"] = {
        ident: {"baseline": base_status.get(ident), "observed": status.get(ident)}
        for ident in sorted(base_status.keys() | status.keys())
        if base_status.get(ident) != status.get(ident)
    }
    # A testcase that failed here and did not fail in the baseline. One the baseline skipped cannot be compared
    # (a test that skips itself at random, or on a missing tool): it is listed apart and decides no verdict.
    row["new_failures"] = sorted(ident for ident, outcome in status.items()
                                 if outcome == "failed" and base_status.get(ident) not in ("failed", "skipped"))
    row["uncompared"] = sorted(ident for ident, outcome in status.items()
                               if outcome == "failed" and base_status.get(ident) == "skipped")
    # A testcase the baseline passed and this arm did not run or skipped. Display names of parameterized
    # tests can differ between two runs (object hashes, map order): an id missing here is not lost when its
    # class passed as many testcases in this arm as in the baseline.
    base_passed = Counter(ident.split("#", 1)[0] for ident, outcome in base_status.items() if outcome == "passed")
    arm_passed = Counter(ident.split("#", 1)[0] for ident, outcome in status.items() if outcome == "passed")
    row["lost"] = sorted(ident for ident, outcome in base_status.items()
                         if outcome == "passed" and status.get(ident) in (None, "skipped")
                         and arm_passed[ident.split("#", 1)[0]] < base_passed[ident.split("#", 1)[0]])
    # Equal class totals alone cannot distinguish a renamed test from a different test.
    row["unmatched_ids"] = sorted(ident for ident, outcome in base_status.items()
                                  if outcome == "passed" and status.get(ident) in (None, "skipped")
                                  and arm_passed[ident.split("#", 1)[0]] >= base_passed[ident.split("#", 1)[0]])
    # A report from an older runner can still prove equivalence when every testcase ID was unique.
    # Otherwise the per-ID worst outcome and the overall total do not say which occurrence disappeared.
    missing_repeats = any(sample["tests"]["total"] != len(cases) and "repeated_cases" not in sample["tests"]
                          for sample, cases in ((base_summary, base_status), (summary, status)))
    base_repeats = base_summary["tests"].get("repeated_cases", {})
    arm_repeats = summary["tests"].get("repeated_cases", {})
    row["repeated_cases_differ"] = sorted(ident for ident in base_repeats.keys() | arm_repeats.keys()
                                          if base_repeats.get(ident) != arm_repeats.get(ident))
    # Missing platform metadata on older engines/receipts: the same immutable image ID
    # still works, but distinct index IDs alone cannot establish the same runtime.
    base_manifest, arm_manifest = base_summary.get("image_manifest"), summary.get("image_manifest")
    if base_manifest and arm_manifest:
        base_image, arm_image = base_manifest, arm_manifest
    else:
        base_image, arm_image = base_summary.get("image_id"), summary.get("image_id")
    fixture_path = app.get("prepared_fixture")
    base_fixture = base_summary.get("initial_fixture") or {}
    arm_fixture = summary.get("initial_fixture") or {}
    source_pair = [receipt.get("source_tree") for receipt in (base_summary, summary)]
    if any("source_tree" in receipt for receipt in (base_summary, summary)):
        row["source_trees"] = {"baseline": source_pair[0], arm: source_pair[1]}
    if "source_trees" in row and not all(s and s.get("state") == "observed" for s in source_pair):
        verdict = "source-tree-unobserved"
    elif "source_trees" in row and (source_pair[0] != source_pair[1] or source_pair[0]["commit"] != app["ref"]):
        verdict = "different-source-tree"
    elif fixture_path and any(f.get("path") != fixture_path or not f.get("sha256") for f in (base_fixture, arm_fixture)):
        verdict = "missing-prepared-fixture"
    elif fixture_path and base_fixture["sha256"] != arm_fixture["sha256"]:
        verdict = "different-prepared-fixture"
    elif app.get("testcontainers_api") and (not base_summary.get("testcontainers_api")
            or base_summary["testcontainers_api"] != summary.get("testcontainers_api")):
        verdict = "unmatched-docker-api"
    elif (base_summary.get("jvm_capture", "none") != summary.get("jvm_capture", "none")
          or base_summary.get("capture_signature") != summary.get("capture_signature")
          or base_summary.get("quiet_jfr_startup", False) != summary.get("quiet_jfr_startup", False)):
        verdict = "different-jvm-capture"
    elif any(arm_info.get("container_limits") != arm_info.get("container_end_limits", arm_info.get("container_limits"))
             for arm_info in (base_summary, summary)):
        verdict = "container-limits-changed"
    elif base_summary.get("container_limits") != summary.get("container_limits"):
        verdict = "different-container-limits"
    elif base_summary.get("jvm_budget", []) != summary.get("jvm_budget", []):
        verdict = "different-jvm-budget"
    elif (("java_launches" in base_summary or "java_launches" in summary)
          and (not base_summary.get("java_launches") or not summary.get("java_launches")
               or sum(agent["starts"].values()) != summary["java_launches"])):
        verdict = "unverified-java-launches"
    elif summary.get("agent_changed"):
        verdict = "agent-changed"
    elif not base_image or not arm_image:
        verdict = "missing-image-identity"
    elif base_image != arm_image:
        verdict = "different-image"
    elif any(sample.get(key) != expected for sample in (base_summary, summary)
           for key, expected in (("image", app["image"]), ("ref", app["ref"]), ("command", app["test"]))):
        verdict = "different-fixture"
    elif app.get("aggregate_report") and any(sample["tests"].get("aggregate_report_status") != "matched"
                                             for sample in (base_summary, summary)):
        verdict = "inconsistent-aggregate-report"
    elif require_full and any("selected_classes" not in sample for _, sample in receipts):
        verdict = "unknown-test-scope"
    elif require_full and any(sample["selected_classes"] is not None or sample.get("part") for _, sample in receipts):
        verdict = "filtered-tests"
    elif require_full and any(sample["tests"].get("unmarked_report_files") for _, sample in receipts):
        verdict = "unmarked-reports"
        row["unmarked_reports"] = {
            side: {"count": sample["tests"]["unmarked_report_files"], "files": sample.get("unmarked_reports", {})}
            for side, sample in receipts if sample["tests"].get("unmarked_report_files")}
        row["evidence_error"] = ", ".join(f"unmarked reports in {side} ({details['count']})"
                                         for side, details in row["unmarked_reports"].items())
    elif base_summary["tests"]["passed"] < app["min_tests"]:
        verdict = "baseline-too-small"
    elif base_summary["timed_out"]:
        verdict = "baseline-timed-out"
    elif agent["start_failed"]:
        verdict = "agent-start-failed"
    elif not agent["starts"]:
        verdict = "agent-not-started"
    elif not agent.get("startup_versions"):
        verdict = "missing-runtime-evidence"
    elif not any(re.match(rf"^(?:1\.)?{app['java']}(?:[._+-]|$)", version)
                 for version in agent["startup_versions"]):
        verdict = "target-runtime-not-observed"
    elif arm == "block" and set(agent["startup_modes"]) != {"block"}:
        verdict = "wrong-mode"
    elif agent["malformed_event_lines"]:
        verdict = "malformed-events"
    elif any(sample["tests"].get("unreadable_report_files") for sample in (base_summary, summary)):
        verdict = "unreadable-reports"
    elif summary["tests"]["foreign_report_files"] or base_summary["tests"]["foreign_report_files"]:
        verdict = "stale-reports"
    elif summary["timed_out"]:
        verdict = "timed-out"
    elif base_summary["exit_code"] or summary["exit_code"]:
        verdict = "command-failed"
    elif row["crashed_fork_arms"]:
        verdict = "test-fork-crashed"
    elif isinstance(app["test"], list) and any(
            s.get("test_step_exits") != [0] * len(app["test"]) for s in (base_summary, summary)):
        verdict = "incomplete-test-steps"
    elif missing_repeats:
        verdict = "missing-repeat-evidence"
    elif row["repeated_cases_differ"]:
        verdict = "different-repetitions"
    elif row["unmatched_ids"] or row["uncompared"]:
        verdict = "uncompared-tests"
    elif detections and (blocked or row["new_failures"] or row["lost"]):
        verdict = "detections"
    elif row["new_failures"] or row["lost"]:
        verdict = "differs"
    elif row["outcome_changes"]:
        verdict = "different-outcomes"
    elif detections:
        verdict = "recorded-only"
    else:
        verdict = "clean"
    if app.get("junit_platform_ids"):
        import platform_ids
        native = platform_ids.compare(base_summary.get("platform_ids", {}), summary.get("platform_ids", {}))
        listener = summary.get("platform_listener") or {}
        if set(listener) != {"platform-listener.jar", "platform-init.gradle"} or base_summary.get("platform_listener") != listener:
            native = "different-listener"
        row["platform_outcomes"] = {side: platform_ids.outcome_counts(sample)
                                    for side, sample in (("baseline", base_summary), (arm, summary))}
        row["platform_identity_comparison"] = native
        before = base_summary.get("platform_ids", {})
        after = summary.get("platform_ids", {})
        if (native == "equal" and before.get("xml_identities_sha256")
                and before["xml_identities_sha256"] == after.get("xml_identities_sha256")
                and all(v.get("linked_xml_cases", 0) > 0 and v.get("xml_occurrences") == sample["tests"]["total"]
                        for v, sample in ((before, base_summary), (after, summary)))
                and verdict in ("different-repetitions", "uncompared-tests", "different-outcomes", "differs")
                and not row["new_failures"] and not row["uncompared"]):
            differences = ("new_failures", "lost", "unmatched_ids", "uncompared", "outcome_changes", "repeated_cases_differ")
            row["xml_display_comparison"] = {"verdict": verdict, **{k: row[k] for k in differences}}
            for k in differences:
                row[k] = {} if k == "outcome_changes" else []
            row["identity_basis"] = "JUnit Platform IDs linked to passing XML occurrences"
            # Platform IDs establish identity and outcome. A changed display can still describe a
            # genuinely different generated input, so retain a distinct verdict even for passing cases.
            verdict = "detections" if blocked else "matched-tests-different-labels"
        elif native != "equal" and verdict in ("clean", "recorded-only"):
            verdict = "platform-identities-" + native
    # Matching failed test IDs are inconclusive. Even the actual values of a failed assertion can differ.
    if verdict in ("clean", "recorded-only", "matched-tests-different-labels") and (
            "failed" in base_status.values() or "failed" in status.values()):
        before = base_summary.get("failure_messages_sha256")
        after = summary.get("failure_messages_sha256")
        verdict = "different-failure-messages" if before and after and before != after else "shared-failures"
    if require_full and verdict == "clean":
        try:
            check_full_pair(app, base, loaded)
        except (KeyError, TypeError, ValueError, OSError) as error:
            verdict = "invalid-full-evidence"
            row["evidence_error"] = str(error)
    row["verdict"] = verdict
    return row


def print_report(apps: dict[str, dict], as_json: bool, expected_sha: str | None, *,
                 require_full: bool = False, from_parts: tuple[str, ...] = ()) -> bool:
    rows = []
    arms = ("block",) if require_full else AGENT_ARMS
    for app in apps.values():
        for arm in arms:
            name = app["name"]
            try:
                if name in from_parts:
                    import suite_parts
                    paths = sorted((RESULTS / "parts").glob(f"*/{name}/block"))
                    result = suite_parts.verify(RESULTS / name / "baseline", paths, expected_sha, app)
                    row = dict(result, arm="block", verdict="clean", detections=0, blocked=0, rules=[],
                               new_failures=[], lost=[], uncompared=[], unmatched_ids=[], outcome_changes={})
                else:
                    row = compare(app, arm, require_full=require_full)
            except (OSError, TypeError, KeyError, ValueError) as error:
                if not require_full:
                    raise
                rows.append({"app": name, "arm": arm, "verdict": "invalid-full-evidence", "evidence_error": str(error)})
                continue
            if row is None:
                if expected_sha is not None and arm == "block":
                    rows.append({"app": app["name"], "arm": arm, "verdict": "not-run"})
                continue
            if expected_sha is not None and row["agent_sha256"] != expected_sha:
                row["verdict"] = "different-agent"
            rows.append(row)
    clean = all(row["verdict"] == "clean" for row in rows if row["arm"] == "block")
    if as_json:
        print(json.dumps(rows, indent=2))
        return clean
    print(f"{'app':28} {'arm':8} {'java':>4} {'verdict':20} {'tests':>7} {'base':>7} {'det':>5} {'blk':>5} "
          f"{'newfail':>7} {'lost':>6} {'unc':>4} {'changed':>7}  rules")
    for row in rows:
        if row["verdict"] == "not-run" or "tests" not in row:
            print(f"{row['app']:28} {row['arm']:8}      {row['verdict']}")
            if "evidence_error" in row:
                print(f"  {row['evidence_error']}")
            continue
        print(f"{row['app'][:28]:28} {row['arm']:8} {row['java']:>4} {row['verdict']:20} {row['tests']:>7} "
              f"{row.get('baseline_tests', '-'):>7} {row['detections']:>5} {row['blocked']:>5} "
              f"{len(row['new_failures']):>7} {len(row['lost']):>6} {(len(row['uncompared']) + len(row['unmatched_ids'])):>4} "
              f"{len(row['outcome_changes']):>7}  {', '.join(row['rules'])}")
        if "evidence_error" in row:
            print(f"  {row['evidence_error']}")
        if "part_seconds" in row:
            print(f"  {len(row['part_seconds'])} parts checked together against one baseline")
    verdicts = Counter(row["verdict"] for row in rows if row["arm"] == "block")
    print("\nblock arms: " + ", ".join(f"{count} {verdict}" for verdict, count in sorted(verdicts.items())))

    return clean


def verify_pair_receipt(path, app):
    command = [sys.executable, str(HERE / "evidence.py"), str(path), "--app", app, "--write-receipt"]
    for _ in range(3):
        code = subprocess.run(command, check=False).returncode
        if code != os.EX_TEMPFAIL:
            break
    return code


def main() -> None:
    global RESULTS
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--app", action="append", default=[], help="an app of apps.toml; repeat for several")
    parser.add_argument("--arm", action="append", default=[], choices=ARMS, help="default: baseline, block")
    parser.add_argument("--agent", type=Path, help="the universal agent JAR (also checks its identity with --report)")
    parser.add_argument("--recorder", type=Path, help="the recording JAR for the record arm (default: beside the agent JAR)")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--chosen", action="store_true", help="run only the test classes of classes/<app>.txt")
    selection.add_argument("--split-from", type=Path, metavar="BASELINE", help="divide an unfiltered baseline by class time for one block arm")
    parser.add_argument("--part", default="1/1", metavar="I/K", help="part of the selected classes or of the complete baseline")
    parser.add_argument("--limit", type=float, metavar="SECONDS",
                        help="end an arm after so long, also when apps.toml gives it more time, and keep a thread dump in threads.txt")
    parser.add_argument("--recheck", action="store_true",
                        help="after an agent arm in which test classes failed, run just those in the baseline arm")
    preparation = parser.add_mutually_exclusive_group()
    preparation.add_argument("--skip-prepare", action="store_true", help="use the existing prepared checkout")
    parser.add_argument("--offline", action="store_true", help="let Maven ask no repository; for a checkout that holds every library")
    preparation.add_argument("--prepare-only", action="store_true", help="clone and build a new checkout, and stop there (for prepared.py pack)")
    preparation.add_argument("--fresh-prepare", action="store_true",
                             help="prepare a temporary clean checkout at the pinned commit using the existing dependency cache")
    parser.add_argument("--purge", action="store_true", help="remove the app's checkout and home afterwards")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--report", type=Path, nargs="?", const=RESULTS, metavar="DIR",
                        help="compare saved results in DIR (default: logs/corpus) without starting any application")
    parser.add_argument("--require-full", action="store_true", help="with --report --agent, require both arms to have run the entire declared workload")
    parser.add_argument("--from-parts", action="append", default=[], metavar="APP",
                        help="with --require-full, read this app's block results from parts/ (repeat per split app)")
    parser.add_argument("--json", action="store_true", help="with --report: the rows as JSON")
    parser.add_argument("--archive-dir", type=Path, help="parent for immutable local run directories (git config ohmyrasp.evidenceDir)")
    parser.add_argument("--no-archive", action="store_true", help="keep nothing but logs/corpus/<app>, whatever git config says")
    parser.add_argument("--label", help="human-readable experiment label in the local archive and SQLite index")
    parser.add_argument("--jfr", action=argparse.BooleanOptionalAction, default=None,
                        help="record each HotSpot JVM when archiving (git config ohmyrasp.evidenceJfr)")
    options = parser.parse_args()
    if options.require_full and not (options.report and options.agent):
        parser.error("--require-full needs --report and --agent")
    if options.from_parts and not options.require_full:
        parser.error("--from-parts needs --require-full")
    if options.report and (options.split_from or options.chosen or options.part != "1/1"):
        parser.error("--report reads saved runs. Use --from-parts APP to check split results")
    apps = load_apps()
    if options.list:
        for app in apps.values():
            print(f"{app['name']:28} java {app['java']:<3} {app['what']}")
        return
    if options.report:
        RESULTS = options.report
        selected = {name: apps[name] for name in options.app if name in apps} if options.app else apps
        if set(options.app) - selected.keys():
            fail("unknown app in --report selection")
        if set(options.from_parts) - selected.keys() or len(set(options.from_parts)) != len(options.from_parts):
            parser.error("each --from-parts app must be selected and named only once")
        expected = hashlib.sha256(options.agent.read_bytes()).hexdigest() if options.agent else None
        clean = print_report(selected, options.json, expected, require_full=options.require_full,
                             from_parts=tuple(options.from_parts))
        if expected and not clean:
            raise SystemExit(1)
        return
    if not options.app:
        fail("name an app with --app, or use --list or --report")
    arms = [] if options.prepare_only else options.arm or ["baseline", "block"]
    agent = (options.agent or DEFAULT_AGENT).resolve()
    recorder = (options.recorder or agent.with_name("ohmyrasp-agent-recording.jar")).resolve()
    if any(arm in AGENT_ARMS and arm != "record" for arm in arms) and not agent.is_file():
        fail(f"no agent JAR at {agent}; build :agents:all:agentAllJar or pass --agent")
    if "record" in arms and not recorder.is_file():
        fail(f"no recording JAR at {recorder}; build :agents:all:recordingAgentJar or pass --recorder")
    if set(options.app) - apps.keys():
        fail("unknown app in selection")
    if len(set(arms)) != len(arms) or len(set(options.app)) != len(options.app):
        fail("select each app and arm once per run")
    selections = {}
    if options.chosen:
        try:
            selections = {name: chosen_classes(apps[name], options.part) for name in options.app}
        except ValueError as error:
            parser.error(str(error))
    if options.split_from is not None:
        import suite_parts
        if len(options.app) != 1 or arms != ["block"] or options.recheck:
            parser.error("--split-from needs one --app and --arm block, without --recheck")
        try:
            name = options.app[0]
            selections[name], plan_sha256 = suite_parts.assignment(options.split_from, apps[name], options.part)
        except (KeyError, ValueError, OSError) as error:
            parser.error(str(error))
        RESULTS = suite_parts.output(RESULTS, options.part)
    elif options.part != "1/1" and not options.chosen:
        parser.error("--part requires --chosen or --split-from")
    for name in options.app:
        check_socket_access(apps[name])
    root = options.archive_dir
    if root is None and not options.no_archive:
        configured = subprocess.run(["git", "config", "--path", "--get", "ohmyrasp.evidenceDir"],
                                    cwd=HERE, capture_output=True, text=True, check=False)
        if configured.returncode == 0:
            root = Path(configured.stdout.strip())
    # Validate shared NAS destinations before creating a cache or archive directory.
    sys.path.insert(0, str(AGENT_DIR.parent / "scripts"))
    from project_storage import guard_output
    try:
        guard_output(CACHE, "cache")
        if root is not None:
            guard_output(root, "jvm")
    except ValueError as error:
        fail(str(error))
    if options.archive_dir is not None:
        root.mkdir(parents=True, exist_ok=True)
    from evidence import Archive, lock_app
    archive = None
    if root is not None:
        # Long measurements must finish with the indexer they started with, even if the checkout is updated.
        from evidence_index import refresh
        if not root.is_dir():
            fail(f"configured evidence directory unavailable: {root}")
        for name in options.app:
            volatile = (RESULTS / name, CACHE / "src" / name, CACHE / "home" / name)
            if any(root.resolve().is_relative_to(folder.resolve()) for folder in volatile):
                fail("archive outside the checkout, app cache and live result directories, which may be removed")
        jfr = options.jfr
        if jfr is None:
            setting = subprocess.run(["git", "config", "--bool", "--get", "ohmyrasp.evidenceJfr"],
                                     cwd=HERE, capture_output=True, text=True, check=False)
            jfr = setting.stdout.strip() == "true"
        archive = Archive(root, MANIFEST, agent if any(a in AGENT_ARMS for a in arms) else None,
                          options.app, arms, jfr=jfr)
        archive.meta["label"] = options.label
        archive.meta["host_budget"] = host_budget()
        if options.fresh_prepare:
            archive.meta["fresh_prepare_requested"] = True
        archive.meta["runner_head"] = git("rev-parse", "HEAD", cwd=HERE)
        archive.finish("collecting")
        print("JVM evidence:", archive.path, flush=True)
    elif options.jfr or options.label:
        fail("--jfr and --label need an archive destination")
    replay_failures = []
    try:
        if any(apps[name].get("junit_platform_ids") for name in options.app):
            import platform_ids
            platform_ids.built_listener()
        for name in options.app:
            with lock_app(name, RESULTS, CACHE), measurement_slot(CACHE, host_budget().get("corpusMaxApps")), contextlib.ExitStack() as temporary:
                app = {**apps[name], "only": selections.get(name), "limit": options.limit, "offline": options.offline}
                if options.split_from is not None:
                    app["part"] = options.part
                    app["plan_sha256"] = plan_sha256
                new = not (CACHE / "src" / name).exists()
                if options.prepare_only and not new:
                    fail(f"{name}: --prepare-only makes a new checkout; remove {CACHE / 'src' / name}")
                cached = checkout(app)
                src = cached
                # What was cloned just now is as clean as a clone of it.
                if not new and (options.fresh_prepare or (app["fresh_prepare"] and not options.skip_prepare)):
                    folder = temporary.enter_context(tempfile.TemporaryDirectory(prefix=name + "-prepare-", dir=CACHE))
                    src = clean_template(cached, Path(folder) / "src", app)
                if app["prepare"] and not options.skip_prepare:
                    out = RESULTS / name / "prepare"
                    if out.exists():
                        shutil.rmtree(out)
                    try:
                        prepared = docker_run(app, "prepare", "prepare", app["prepare"], arm_environment("prepare"),
                                              src, out, None, app["timeout_minutes"] * 120, archive=archive)
                    finally:
                        if archive and out.exists():
                            archive.capture(name, "prepare", out, src=src, home=CACHE / "home" / name)
                    if prepared["exit_code"] != 0:
                        fail(f"{name}: prepare failed ({prepared['exit_code']}), see {prepared['console']}")
                for arm in arms:
                    jar = recorder if arm == "record" else agent
                    summary = run_arm(app, arm, src, jar, archive=archive)
                    print(f"{name} {arm}: exit {summary['exit_code']}, {summary['tests']['total']} testcases, "
                          f"{summary['tests']['failed']} failed, agent starts {summary['agent']['starts']}, "
                          f"{sum(g['count'] for g in summary['detections'])} detections, {summary['seconds']} s")
                    failed = failed_classes(name, arm) if options.recheck and arm in AGENT_ARMS else []
                    if failed:
                        summary = run_arm({**app, "only": failed}, "baseline", src, None, archive=archive)
                        print(f"{name} baseline of the {len(failed)} classes that failed: {summary['tests']['total']} testcases, "
                              f"{summary['tests']['failed']} failed, {summary['seconds']} s")
                        doubtful = failed_only_in(name, arm)
                        if doubtful:
                            # The first results stay where they are, and these go beside them.
                            results, first = RESULTS / name / arm, RESULTS / name / "first"
                            results.rename(first)
                            summary = run_arm({**app, "only": doubtful}, arm, src, jar, archive=archive)
                            shutil.rmtree(RESULTS / name / "again", ignore_errors=True)
                            results.rename(RESULTS / name / "again")
                            first.rename(results)
                            print(f"{name} {arm} of the {len(doubtful)} classes that failed only there: {summary['tests']['total']} testcases, "
                                  f"{summary['tests']['failed']} failed, {summary['seconds']} s")
                if options.purge:
                    for path in (cached, CACHE / "home" / name):
                        shutil.rmtree(path, ignore_errors=True)
            if archive and {"baseline", "block"} <= set(arms):
                # A fresh interpreter uses a coherent verifier if the checkout changed during a long run.
                if verify_pair_receipt(archive.path, name):
                    replay_failures.append(name)
    except BaseException:
        if archive:
            archive.finish("interrupted")
        raise
    else:
        if archive:
            archive.finish("complete")
    finally:
        if archive:
            try:
                refresh(archive.store)
            except (OSError, ValueError, KeyError, sqlite3.Error) as err:
                print(f"corpus: evidence saved at {archive.path}; index refresh failed: {err}", file=sys.stderr)
    if replay_failures:
        fail("measurements saved; offline receipt generation failed for " + ", ".join(replay_failures))


if __name__ == "__main__":
    main()
