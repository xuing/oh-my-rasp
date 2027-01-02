#!/usr/bin/env python3
"""Which checks to run after a change, and a way to run them.

  gates.py list                 every gate, the paths that trigger it, its commands
  gates.py changed [--base REF] the gates the current change triggers, and why
  gates.py run --changed        run those gates (add --slow for the long ones)
  gates.py run GATE [GATE..]    run named gates

"The current change" is everything that differs from the merge base with REF
(default origin/main, then main): committed, staged, unstaged and untracked.
A gate lists the commands CI runs for the same paths; scripts/test_gates.py
fails when a gate's command is no longer in the workflow it names.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import fnmatch
import json
import subprocess
import shlex
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The rows of java-agent/probes/lines.toml: the agent JAR on each JDK it is tested on.
ALL_LINES = "java8,java11,java17,java21,java25"
GO = '"$(awk \'$1 == "FROM" && $2 ~ /^golang:/ { print $2; exit }\' api/Dockerfile)"'
# The services are up on ports of the host, so the container joins its network and takes their addresses from the script.
# Some tests read java-agent/contracts, so it sees the whole repository. A worktree's git data is elsewhere, hence no VCS stamp.
WITH_TEST_SERVICES = "scripts/with-test-services.sh"
API_TEST_FLAGS = "--network host -e OHMYRASP_POSTGRES_TEST_DSN -e OHMYRASP_VALKEY_TEST_ADDR -e GOFLAGS=-buildvcs=false"


@dataclass(frozen=True)
class Gate:
    id: str
    what: str
    paths: tuple[str, ...]      # path prefixes, or fnmatch patterns when they contain *; () means every change
    commands: tuple[str, ...]   # run from the repo root
    ci: str = ""                # workflow under .github/workflows that runs the same commands
    local: str = ""             # when ci is empty: how CI covers the same ground
    needs: str = "python3"
    slow: bool = False          # left out of --changed unless --slow


GATES = (
    Gate("docs", "docs match their sources of truth; Java files and architecture ratchets stay within limits; no shell pipe lies", (),
         ("python3 scripts/check-java-size.py",
          "python3 -m unittest discover -s scripts -p 'test_check_shell.py'",
          "python3 scripts/check-shell.py",
          "python3 -m unittest discover -s scripts -p 'test_ratchet_baseline.py'",
          "python3 scripts/ratchet_baseline.py --check",
          "python3 -m unittest discover -s scripts -p 'test_check_docs.py'",
          "python3 scripts/check-docs.py"), ci="docs.yml"),
    Gate("gates", "this table still matches the CI workflows",
         ("scripts/gates.py", "scripts/test_gates.py", "scripts/compare_mutations.py", "scripts/test_compare_mutations.py",
          "scripts/rasp-loop.py", "scripts/decision_quality.py", "scripts/test_rasp_loop.py",
          "scripts/test-suite.py", "scripts/vulhub_runner.py",
          "scripts/test_test_suite.py", "java-agent/acceptance/live.py", "java-agent/acceptance/load/load.py", "scripts/branches.py", "scripts/test_branches.py", "scripts/cve_loop.py", "scripts/test_cve_loop.py", "scripts/import_feedback.py", "scripts/test_import_feedback.py", "scripts/project_storage.py", "scripts/test_project_storage.py", ".github/workflows/"),
         ("python3 -m unittest discover -s scripts -p 'test_gates.py'",
          "python3 -m unittest discover -s scripts -p 'test_compare_mutations.py'",
          "python3 -m unittest discover -s scripts -p 'test_rasp_loop.py'",
          "python3 -m unittest discover -s scripts -p 'test_test_suite.py'",
          "python3 -m unittest discover -s scripts -p 'test_cve_loop.py'",
          "python3 -m unittest discover -s scripts -p 'test_branches.py'",
          "python3 -m unittest discover -s scripts -p 'test_import_feedback.py'",
          "python3 -m unittest discover -s scripts -p 'test_project_storage.py'"), ci="docs.yml"),
    Gate("offline-acceptance", "coverage dashboard: what it reads from saved test results, and what it makes of them",
         ("scripts/coverage-dashboard/", "scripts/vulhub_runner.py", "scripts/report_observations.py"),
         ("python3 -m unittest discover -s scripts/coverage-dashboard -p 'test_*.py'",),
         ci="docs.yml"),
    Gate("probe-registry", "probe manifests, the JDKs to test on, Gradle tasks and the CI matrix agree",
         ("java-agent/probes/", ".github/workflows/agent.yml", "java-agent/*build.gradle.kts", "java-agent/*/build.gradle.kts", "java-agent/agents/*/build.gradle.kts", "java-agent/playgrounds/*/build.gradle.kts"),
         ("python3 -m unittest discover -s java-agent/probes -p 'test_*.py'",), ci="agent.yml"),
    Gate("agent-evidence", "offline Vulhub evidence tooling and acceptance-script build discipline", ("java-agent/scripts/", "java-agent/acceptance/"),
         ("python3 -m unittest discover -s java-agent/scripts/evidence -p 'test_*.py'",
          "python3 java-agent/scripts/check-acceptance-build.py"), ci="agent.yml"),
    Gate("agent", "the Java agent: unit tests, no invokedynamic call site in the JAR",
         ("java-agent/core/", "java-agent/agents/", "java-agent/shared/", "java-agent/gradle/", "java-agent/contracts/",
          "java-agent/scripts/check-agent.sh", "java-agent/scripts/check-dynamic-calls.py"),
         ("java-agent/scripts/check-agent.sh",), needs="docker",
         local="agent.yml runs the same tests with `gradle check`, then runs check-dynamic-calls.py --check"),
    Gate("judgement", "the judgement of core: its unit tests, the recorded corpus, and the breakages that no test notices",
         ("java-agent/core/", "java-agent/corpus/"),
         ("cd java-agent && bash -c 'source acceptance/lib/agent-build.sh && ohmyrasp_build -q :core:test :core:mutation'",),
         needs="docker", local="agent.yml runs the tests with `gradle check`, and the breakages in parallel shares"),
    Gate("live", "block mode on real JVMs: the chosen test classes of two short applications (CI: every application and every attack scenario)",
         ("java-agent/agents/", "java-agent/shared/", "java-agent/core/src/main/", "java-agent/acceptance/corpus/", "java-agent/acceptance/live.py"),
         ("python3 java-agent/acceptance/live.py --applications 1/1 --app keycloak --app flink",), needs="docker", slow=True,
         local="live.yml runs live.py for every share of the applications and of the attack scenarios"),
    Gate("agent-tooling", "unit tests of the Java agent checkers, and the rule-case files against the catalogue",
         ("java-agent/scripts/", "java-agent/rules/", "java-agent/probes/common/rule_cases.py",
          "java-agent/agents/", "java-agent/core/", "java-agent/shared/", "java-agent/acceptance/"),
         ("python3 -m unittest discover -s java-agent/scripts -p 'test_check_dynamic_calls.py'",
          "python3 -m unittest discover -s java-agent/scripts -p 'test_check_agent_rules.py'",
          "python3 java-agent/scripts/check-agent-rules.py",
          "python3 -m unittest discover -s java-agent/scripts -p 'test_rule_cases.py'"), ci="agent.yml"),
    Gate("vulnerabilities", "every kind of known vulnerability has a card, and the cards name tests that exist and show what they say",
         ("java-agent/vulnerabilities/", "java-agent/rules/", "java-agent/acceptance/vulhub/", "java-agent/probes/*/probe.toml",
          "java-agent/core/src/test/", "java-agent/agents/java21/src/test/", "java-agent/corpus/summary.txt"),
         ("python3 -m unittest discover -s java-agent/vulnerabilities -p 'test_*.py'",
          "python3 java-agent/vulnerabilities/cards.py --check"), ci="agent.yml"),
    Gate("agent-probes", "every packaged probe against the agent JAR on every JDK it is tested on",
         ("java-agent/agents/", "java-agent/core/", "java-agent/shared/", "java-agent/probes/", "java-agent/rules/cases/"),
         (f"java-agent/scripts/check-agent.sh --line {ALL_LINES} all",), needs="docker", slow=True,
         local="agent.yml runs probes/run.py for each row of the runtime-compatibility matrix"),
    Gate("playground-examples", "ordinary requests on the JDK 25 examples and Java 8 compatibility WARs",
         ("java-agent/playgrounds/", "java-agent/build.gradle.kts", "java-agent/settings.gradle.kts",
          "java-agent/Dockerfile", "java-agent/docker-compose.yml", "java-agent/docker-compose.daemon.yml",
          "java-agent/acceptance/lib/agent-build.sh", ".github/workflows/playground.yml"),
         ("java-agent/playgrounds/check.sh",), ci="playground.yml", needs="docker"),
    Gate("playground", "the attacks of the playground work on every Tomcat line, and the agent stops each",
         ("java-agent/playgrounds/", "java-agent/acceptance/runtime/", "java-agent/acceptance/lib/"),
         ("java-agent/acceptance/runtime/tomcat.sh",), ci="quality-nightly.yml", needs="docker", slow=True),
    Gate("api", "Go control-plane API tests against PostgreSQL and Valkey, including the generated-bindings freshness test",
         ("api/", "deploy/docker-compose.ci-services.yml", WITH_TEST_SERVICES),
         ('mkdir -p "${OHMYRASP_GO_MODCACHE:-$HOME/.cache/ohmyrasp-go-modcache}"',
          f'{WITH_TEST_SERVICES} docker run --rm {API_TEST_FLAGS} --user "$(id -u):$(id -g)" -e HOME=/tmp '
          f'-e GOCACHE=/tmp/go-build -e GOMODCACHE=/go/pkg/mod '
          f'-v "${{OHMYRASP_GO_MODCACHE:-$HOME/.cache/ohmyrasp-go-modcache}}":/go/pkg/mod -v "$PWD":/src -w /src/api '
          f'{GO} go test ./...'),
         needs="docker",
         local="control.yml runs the same tests with the runner's Go"),
    Gate("console", "React console: generated code, format, lint, theme classes, types, unit tests, build", ("console/",),
         ("cd console && npm ci", "cd console && npm test", "cd console && npm run build"),
         ci="control.yml", needs="node"),
    Gate("daemon", "Rust daemon: format, lints, tests (the tests read the agent-daemon contract examples)",
         ("daemon/", "java-agent/contracts/"),
         ("cd daemon && cargo fmt --check", "cd daemon && cargo clippy --locked --all-targets -- -D warnings",
          "cd daemon && cargo test --locked"), ci="daemon.yml", needs="cargo"),
    Gate("daemon-users", "the agent blocks as the daemon says, whichever user each runs as",
         ("daemon/", "java-agent/shared/src/main/java/io/ohmyrasp/agent/util/", "java-agent/acceptance/runtime/control-file-users.sh"),
         ("java-agent/acceptance/runtime/control-file-users.sh",), ci="daemon.yml", needs="docker", slow=True),
    Gate("deploy", "Helm manifests and observability assets render and validate", ("deploy/", "docker-compose.yml"),
         ("deploy/scripts/validate-helm-manifests.sh", "deploy/scripts/validate-observability-assets.sh"),
         ci="control.yml", needs="helm"),
)
BY_ID = {gate.id: gate for gate in GATES}


def git(*args: str) -> list[str]:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True).stdout.split("\n")


def mutation_needed(base: str, head: str = "HEAD") -> bool:
    """Only a proven match of the test, corpus and build inputs can skip the CI mutation workers."""
    if not base:
        return True
    inputs = (*BY_ID["judgement"].paths, "java-agent/build.gradle*", "java-agent/settings.gradle*",
              "java-agent/gradle*", "java-agent/buildSrc/", "java-agent/Dockerfile",
              "java-agent/acceptance/lib/agent-build.sh", ".github/workflows/agent.yml",
              ".github/workflows/pr-compatibility.yml", "scripts/gates.py")
    # Check the actual merge tree. A shallow checkout can lack a push's previous commit.
    diff = subprocess.run(["git", "-C", str(ROOT), "diff", "--quiet", "--no-renames",
                           "--end-of-options", base, head, "--", *inputs], check=False)
    return diff.returncode != 0


def changed_paths(base: str | None) -> list[str]:
    candidates = [base] if base else ["origin/main", "main"]
    for ref in candidates:
        probe = subprocess.run(["git", "-C", str(ROOT), "merge-base", "HEAD", ref], capture_output=True, text=True)
        if probe.returncode == 0:
            merge_base = probe.stdout.strip()
            break
    else:
        sys.exit(f"cannot find a merge base with {' or '.join(candidates)}; pass --base")
    paths = {*git("diff", "--name-only", merge_base), *git("ls-files", "--others", "--exclude-standard")}
    return sorted(p for p in paths if p)


def triggers(gate: Gate, path: str) -> bool:
    return not gate.paths or any(fnmatch.fnmatch(path, p) if "*" in p else path.startswith(p) for p in gate.paths)


def select(paths: list[str], slow: bool) -> list[tuple[Gate, str]]:
    """Gates the paths trigger, each with the first path that triggered it."""
    chosen = []
    for gate in GATES:
        hit = next((p for p in paths if triggers(gate, p)), None)
        if hit and (slow or not gate.slow):
            chosen.append((gate, hit))
    # A changed probe gets its own run on every JDK it applies to instead of waiting for the slow sweep.
    probe_root = ROOT / "java-agent" / "probes"
    probes = sorted({p.split("/")[2] for p in paths if p.startswith("java-agent/probes/") and p.count("/") >= 3})
    probes = [name for name in probes if (probe_root / name / "check.py").is_file()
              and "manual =" not in ((probe_root / name / "probe.toml").read_text()
                                     if (probe_root / name / "probe.toml").is_file() else "")]
    if len(probes) > 3 and not any(gate.id == "agent-probes" for gate, _ in chosen):
        chosen.append((BY_ID["agent-probes"], f"{len(probes)} probe directories"))
    elif len(probes) <= 3:
        for probe in probes:
            chosen.append((Gate(f"probe:{probe}", f"the {probe} probe on every JDK it applies to", (),
                                (f'java-agent/scripts/check-agent.sh --line "$(python3 java-agent/probes/run.py lines {probe})" {probe}',),
                                needs="docker"),
                           f"java-agent/probes/{probe}/"))
    return chosen


RATCHET_CHECK = "python3 scripts/ratchet_baseline.py --check"


def valid_git_ref(ref: str | None) -> bool:
    if not ref:
        return False
    probe = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    return probe.returncode == 0


def default_base() -> str | None:
    """Best local PR-base ref, preferring the remote default branch and falling back to HEAD."""
    for ref in ("origin/main", "main", "HEAD"):
        if valid_git_ref(ref):
            return ref
    return None


def _augment_command(command: str, base: str | None) -> str:
    """Add the local monotonic-ratchet comparison ref without changing the CI-facing gate table."""
    if command != RATCHET_CHECK:
        return command
    if valid_git_ref(base):
        return f"{command} --against-git-ref {shlex.quote(base)}"
    for ref in (default_base(), "HEAD"):
        if valid_git_ref(ref):
            return f"{command} --against-git-ref {shlex.quote(ref)}"
    return command


def _run_one(gate: Gate, capture: bool, base: str | None = None) -> dict:
    start = time.monotonic()
    ok = True
    output_chunks: list[str] = []
    if not capture:
        print(f"== {gate.id}: {gate.what}", flush=True)
    else:
        output_chunks.append(f"== {gate.id}: {gate.what}\n")
    for static_command in gate.commands:
        command = _augment_command(static_command, base)
        if not capture:
            print(f"$ {command}", flush=True)
            rc = subprocess.run(["bash", "-c", command], cwd=ROOT).returncode
        else:
            output_chunks.append(f"$ {command}\n")
            proc = subprocess.run(
                ["bash", "-c", command],
                cwd=ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if proc.stdout:
                output_chunks.append(proc.stdout)
            if proc.stderr:
                output_chunks.append(proc.stderr)
            rc = proc.returncode
        if rc:
            ok = False
            break
    elapsed = time.monotonic() - start
    tail = f"== {gate.id} {'ok' if ok else 'FAILED'} in {elapsed:.0f}s\n\n"
    if not capture:
        print(tail, end="", flush=True)
    else:
        output_chunks.append(tail)
    return {
        "id": gate.id,
        "ok": ok,
        "seconds": round(elapsed, 2),
        "needs": gate.needs,
        "output": "".join(output_chunks),
    }


def run(gates: list[Gate], jobs: int = 1, json_out: Path | None = None, base: str | None = None) -> int:
    results: list[dict] = []
    if jobs <= 1 or len(gates) <= 1:
        for gate in gates:
            results.append(_run_one(gate, capture=False, base=base))
    else:
        # Serialize docker-heavy gates to avoid Gradle/Docker contention while running fast gates concurrently.
        fast = [g for g in gates if g.needs != "docker"]
        docker_gates = [g for g in gates if g.needs == "docker"]
        print_lock = threading.Lock()
        with ThreadPoolExecutor(max_workers=min(jobs, max(1, len(fast)))) as pool:
            futures = {pool.submit(_run_one, g, True, base): g for g in fast}
            for fut in as_completed(futures):
                gate = futures[fut]
                try:
                    res = fut.result()
                except Exception as exc:
                    msg = f"== {gate.id}: worker exception: {exc}\n== {gate.id} FAILED\n\n"
                    res = {"id": gate.id, "ok": False, "seconds": 0.0, "needs": gate.needs, "output": msg}
                results.append(res)
                with print_lock:
                    print(res["output"], end="", flush=True)
        for gate in docker_gates:
            results.append(_run_one(gate, capture=False, base=base))

    order = {g.id: i for i, g in enumerate(gates)}
    results.sort(key=lambda r: order[r["id"]])
    failed = [r["id"] for r in results if not r["ok"]]
    if json_out:
        payload = {
            "ok": not failed,
            "failed": failed,
            "gates": [{k: v for k, v in r.items() if k != "output"} for r in results],
        }
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if failed:
        print(f"{len(failed)} gate(s) failed: {', '.join(failed)}")
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("list")
    for name in ("changed", "run"):
        p = sub.add_parser(name)
        p.add_argument("--base", help="ref to diff against (default: origin/main, then main)")
        p.add_argument("--slow", action="store_true", help="include the slow gates")
        if name == "run":
            p.add_argument("--changed", action="store_true", help="run the gates the current change triggers")
            p.add_argument("-j", "--jobs", type=int, default=1, help="max parallel non-docker gates (default: 1)")
            p.add_argument("--json", type=Path, help="write structured JSON summary to PATH")
            p.add_argument("gates", nargs="*", choices=[*BY_ID, []], metavar="GATE")
    args = parser.parse_args()
    if args.action == "list":
        for gate in GATES:
            print(f"{gate.id}{'  (slow)' if gate.slow else ''}: {gate.what}")
            print(f"    on:    {', '.join(gate.paths) or 'every change'}")
            for command in gate.commands:
                print(f"    run:   {command}")
            print(f"    needs: {gate.needs};  CI: {gate.ci or gate.local}")
        return
    if args.action == "changed" or args.changed:
        paths = changed_paths(args.base)
        chosen = select(paths, args.slow)
        print(f"{len(paths)} changed path(s) trigger {len(chosen)} gate(s):")
        for gate, hit in chosen:
            print(f"  {gate.id:16} because of {hit}")
        skipped = [g.id for g in GATES if g.slow and not args.slow and any(triggers(g, p) for p in paths)
                   and all(g.id != chosen_gate.id for chosen_gate, _ in chosen)]
        if skipped:
            print(f"  not selected (slow, add --slow): {', '.join(skipped)}")
        if args.action == "changed":
            return
        sys.exit(run([gate for gate, _ in chosen], jobs=args.jobs, json_out=args.json, base=args.base))
    if not args.gates:
        parser.error("name at least one gate, or pass --changed")
    sys.exit(run([BY_ID[name] for name in args.gates], jobs=args.jobs, json_out=args.json, base=args.base))


if __name__ == "__main__":
    main()
