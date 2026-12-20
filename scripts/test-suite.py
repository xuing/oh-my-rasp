#!/usr/bin/env python3
"""Unified 3-tier test runner for OhMyRASP (fast / standard / full).

Separates quick local verification (< 1-5 min) from heavy 10+ minute container matrices
(which also run sharded in GitHub Actions via `.github/workflows/vulhub-nightly.yml`):

  Tier 1 — fast (~30-60s, supports `--changed`):
    Runs docs/ratchet, Rust daemon, Go API (persistent GOMODCACHE), React console static+build
    (skipping redundant `npm ci` & browser E2E), and a SINGLE combined Gradle invocation covering
    `:shared:test`, `:agents:java21:test`, `:agents:java8/11/17:test`, the 0% FP benign corpus, and
    `invokedynamic` checks — in parallel across CPU cores.

  Tier 2 — standard (~2-5 min):
    Everything in `fast` plus Console Playwright E2E, Helm/observability `deploy` validation,
    `java21` + `java8` `rule-cases`, and optional `--with-vulhub-smoke` (5 real-container targets
    using external image caching under `$OHMYRASP_CACHE_DIR` with immediate `/` cleanup).

  Tier 3 — full (10+ min heavy acceptance / nightly CI):
    Everything in `standard` plus 6-line `agent-probes`, 4-line `rule-cases`, full benign FP
    report (`run-fp-report.sh`), Tomcat LTS runtime replay (`java25.sh`), and all Vulhub Java
    targets via `scripts/vulhub_runner.py` (supporting `--shard`, `--resume`, `--filter`).
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import os
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gates  # noqa: E402
import vulhub_runner  # noqa: E402


@dataclass(frozen=True)
class Step:
    id: str
    description: str
    command: str
    parallel_group: str = "fast"


def resolve_cache_dir(explicit: str | None) -> Path:
    return vulhub_runner.resolve_cache_dir(explicit)


def resolve_local_tool_cache() -> Path:
    """Keep high-IOPS small-file caches (Go modcache, Gradle home) on local SSD, never on CIFS."""
    env_dir = os.environ.get("OHMYRASP_TOOL_CACHE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".cache" / "oh-my-rasp").resolve()


def console_needs_install(console_dir: Path) -> bool:
    lock = console_dir / "package-lock.json"
    node_modules = console_dir / "node_modules"
    stamp = node_modules / ".ohmyrasp-lock.sha256"
    if not lock.is_file() or not node_modules.is_dir():
        return True
    want = hashlib.sha256(lock.read_bytes()).hexdigest()
    if stamp.is_file() and stamp.read_text(encoding="utf-8").strip() == want:
        return False
    # Existing local node_modules installed before stamp tracking: trust when hidden lock exists and
    # package-lock.json has not been modified more recently than node_modules/.package-lock.json.
    hidden = node_modules / ".package-lock.json"
    if hidden.is_file() and lock.stat().st_mtime <= hidden.stat().st_mtime:
        return False
    return True


def resolve_fast_build_dir() -> Path:
    """Checkout-keyed fast Gradle build dir with writable fallback when /run/user/<uid> is unavailable."""
    checkout_hash = hashlib.sha256(str(ROOT.resolve()).encode("utf-8")).hexdigest()[:16]
    candidates = [
        Path(os.environ.get("XDG_RUNTIME_DIR", "")) if os.environ.get("XDG_RUNTIME_DIR") else None,
        Path(f"/run/user/{os.getuid()}"),
        Path(os.environ.get("TMPDIR", "/tmp")),
    ]
    for base in candidates:
        if base is not None and base.is_dir() and os.access(base, os.W_OK):
            return (base / f"ohmyrasp-fast-build-{checkout_hash}").resolve()
    return (Path("/tmp") / f"ohmyrasp-fast-build-{checkout_hash}").resolve()


def build_fast_steps(cache_dir: Path, changed_only: bool, base_ref: str | None) -> list[Step]:
    """Build Tier-1 parallel steps, optionally filtered to impacted subsystems."""
    selected_ids: set[str] | None = None
    if changed_only:
        paths = gates.changed_paths(base_ref)
        selected_ids = {"docs"}
        for p in paths:
            if p.startswith(("daemon/", "java-agent/contracts/")):
                selected_ids.add("daemon")
            if p.startswith("api/"):
                selected_ids.add("api")
            if p.startswith("console/"):
                selected_ids.add("console-fast")
            if p.startswith(("java-agent/", "deploy/shirudo/")):
                selected_ids.add("agent-fast")
            if p.startswith(("scripts/", ".github/workflows/")):
                selected_ids.add("gates")

    tool_cache = resolve_local_tool_cache()
    go_cache = tool_cache / "go-modcache"
    go_build_cache = tool_cache / "go-build-cache"
    gradle_cache = tool_cache / "gradle-home"
    go_cache.mkdir(parents=True, exist_ok=True)
    go_build_cache.mkdir(parents=True, exist_ok=True)
    gradle_cache.mkdir(parents=True, exist_ok=True)

    go_image_expr = "$(awk '$1 == \"FROM\" && $2 ~ /^golang:/ { print $2; exit }' api/Dockerfile)"
    gradle_image_expr = "$(awk '$1 == \"FROM\" && $2 ~ /^gradle:/ { print $2; exit }' java-agent/Dockerfile)"

    console_install = (
        "npm ci && sha256sum package-lock.json | awk '{print $1}' > node_modules/.ohmyrasp-lock.sha256 && "
        if console_needs_install(ROOT / "console")
        else ""
    )
    console_cmd = (
        f"cd console && {console_install}"
        "npm run i18n:check && npm run check:api-types && npm run test:rbac && "
        "npm run lint && npm run typecheck && npm run build"
    )

    fast_build_dir = resolve_fast_build_dir()

    # Single combined Gradle container for shared + primary + all 3 backports + 0% FP + invokedynamic!
    # Uses a checkout-keyed build dir and flock so concurrent worktrees never collide.
    agent_fast_cmd = (
        "set -euo pipefail; "
        "python3 java-agent/scripts/check-backport-drift.py; "
        "(cd java-agent && bash scripts/check-detector-parity.sh); "
        "python3 -m unittest discover -s java-agent/scripts -p 'test_*.py'; "
        "python3 -m unittest discover -s java-agent/scripts/evidence -p 'test_*.py'; "
        "python3 -m unittest discover -s java-agent/probes -p 'test_*.py'; "
        f'GRADLE_IMG="{gradle_image_expr}"; '
        f"CACHE_DIR={shlex.quote(str(fast_build_dir))}; "
        'mkdir -p "$CACHE_DIR/build"; '
        'exec 9>"$CACHE_DIR/build.lock"; flock 9; '
        'cat > "$CACHE_DIR/builddir.init.gradle" <<\'INIT\'\n'
        'allprojects {\n'
        '  def rel = project == project.rootProject ? project.name : project.path.replaceFirst(/^:/, "").replace(":", "/")\n'
        '  layout.buildDirectory.set(file("/state/build/${rel}"))\n'
        '}\n'
        'INIT\n'
        f'docker run --rm --user "$(id -u):$(id -g)" '
        f'-v "$PWD/java-agent:/src:ro" '
        f'-v {shlex.quote(str(gradle_cache) + ":/gradle-home")} '
        f'-v "$CACHE_DIR:/state" '
        '-e GRADLE_USER_HOME=/gradle-home '
        '"$GRADLE_IMG" bash -c \''
        'set -euo pipefail; '
        'cp -a /src /tmp/project; cd /tmp/project; '
        'gradle --no-daemon --parallel --configuration-cache -I /state/builddir.init.gradle '
        ':shared:test :agents:java21:test :agents:java21:agentJava21Jar '
        ':agents:java8:test :agents:java8:agentJava8Jar '
        ':agents:java11:test :agents:java11:agentJava11Jar '
        ':agents:java17:test :agents:java17:agentJava17Jar; '
        'java -cp /state/build/agents/java21/libs/ohmyrasp-agent-java21.jar scripts/FpReport.java --check | diff -u docs/FALSE-POSITIVE-REPORT.md -; '
        '\'; '
        'python3 java-agent/scripts/check-dynamic-calls.py --build-root "$CACHE_DIR/build" --check'
    )

    all_steps = [
        Step(
            "docs",
            "Docs, ratchets, Java file sizes, and test-harness unit tests",
            "python3 scripts/check-java-size.py && "
            "python3 -m unittest discover -s scripts -p 'test_*.py' && "
            "python3 scripts/ratchet_baseline.py --check && "
            "python3 scripts/check-docs.py",
        ),
        Step(
            "daemon",
            "Rust daemon fmt, clippy -D warnings, and cargo test --locked",
            "cd daemon && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked",
        ),
        Step(
            "api",
            "Go control-plane API tests against the integration services, with persistent GOMODCACHE and GOCACHE",
            gates.with_ci_services(
                f'docker run --rm --network host --user "$(id -u):$(id -g)" '
                f'-e HOME=/tmp -e GOCACHE=/go-build-cache -e GOMODCACHE=/go/pkg/mod {gates.API_TEST_ENV_FLAGS} '
                f'-v {shlex.quote(str(go_cache) + ":/go/pkg/mod")} -v {shlex.quote(str(go_build_cache) + ":/go-build-cache")} -v "$PWD/api:/src" -w /src '
                f'"{go_image_expr}" go test ./...'),
        ),
        Step(
            "console-fast",
            "React console i18n, OpenAPI types, RBAC parity, lint, typecheck, build",
            console_cmd,
        ),
        Step(
            "agent-fast",
            "Java agent parity, tooling, shared+java21+java8/11/17 unit tests, 0% FP, invokedynamic",
            agent_fast_cmd,
        ),
    ]
    if selected_ids is None:
        return all_steps
    return [s for s in all_steps if s.id in selected_ids or (s.id == "docs" and "gates" in selected_ids)]


def run_step(step: Step, env: dict[str, str], capture: bool) -> tuple[str, bool, float, str]:
    t0 = time.monotonic()
    if capture:
        proc = subprocess.run(
            ["bash", "-c", step.command],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return step.id, proc.returncode == 0, time.monotonic() - t0, proc.stdout
    print(f"\n==> [{step.id}] {step.description}", flush=True)
    proc = subprocess.run(["bash", "-c", step.command], cwd=ROOT, env=env)
    return step.id, proc.returncode == 0, time.monotonic() - t0, ""


def run_parallel_steps(steps: list[Step], env: dict[str, str], jobs: int) -> list[str]:
    failures: list[str] = []
    if jobs <= 1 or len(steps) <= 1:
        for s in steps:
            sid, ok, dur, _ = run_step(s, env, capture=False)
            print(f"    [{sid}] {'OK' if ok else 'FAILED'} in {dur:.1f}s", flush=True)
            if not ok:
                failures.append(sid)
        return failures

    print(f"Running {len(steps)} Tier-1 suite(s) in parallel (jobs={jobs})...", flush=True)
    with ThreadPoolExecutor(max_workers=min(jobs, len(steps))) as pool:
        future_map = {pool.submit(run_step, s, env, True): s for s in steps}
        for fut in as_completed(future_map):
            sid, ok, dur, out = fut.result()
            status = "OK" if ok else "FAILED"
            print(f"  [{sid}] {status} in {dur:.1f}s", flush=True)
            if not ok:
                failures.append(sid)
                print(f"--- output for {sid} ---\n{out[-6000:]}\n--- end {sid} ---", file=sys.stderr, flush=True)
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OhMyRASP 3-tier test runner (fast / standard / full).")
    parser.add_argument("tier", choices=("fast", "standard", "full"), help="Test tier to run.")
    parser.add_argument("--changed", action="store_true", help="In fast tier, run only subsystems touched since --base.")
    parser.add_argument("--base", default=None, help="Git base ref for --changed (default: origin/main or main).")
    parser.add_argument("--jobs", type=int, default=4, help="Parallel worker count for Tier-1 suites (default: 4).")
    parser.add_argument("--cache-dir", default=None, help="External cache dir (default: $OHMYRASP_CACHE_DIR or ~/.cache/oh-my-rasp).")
    parser.add_argument("--with-vulhub-smoke", action="store_true", help="In standard tier, also run the 5-target real-container Vulhub smoke suite.")
    parser.add_argument("--shard", default=None, help="In full tier, shard Vulhub targets as INDEX/TOTAL (e.g. 1/8).")
    parser.add_argument("--resume", default=None, help="In full tier, resume Vulhub run from an earlier summary.json.")
    parser.add_argument("--filter", action="append", default=[], help="In full tier, filter Vulhub targets (repeatable).")
    parser.add_argument("--min-root-free-gb", type=float, default=8.0, help="Root `/` free-space watermark for Vulhub container runs.")
    parser.add_argument("--skip-vulhub", action="store_true", help="In full tier, run all non-Vulhub heavy suites only.")
    parser.add_argument("--dry-run", action="store_true", help="Print planned steps without executing.")
    args = parser.parse_args(argv)

    cache_dir = resolve_cache_dir(args.cache_dir)
    tool_cache = resolve_local_tool_cache()
    env = os.environ.copy()
    env["OHMYRASP_CACHE_DIR"] = str(cache_dir)
    env["OHMYRASP_GRADLE_HOME"] = str(tool_cache / "gradle-home")

    fast_steps = build_fast_steps(cache_dir, args.changed and args.tier == "fast", args.base)
    sequential_steps: list[Step] = []

    if args.tier in ("standard", "full"):
        sequential_steps.extend([
            Step("console-e2e", "React console Playwright end-to-end tests", "cd console && npm run test:e2e"),
            Step("deploy", "Helm manifests and observability assets", "deploy/scripts/validate-helm-manifests.sh && deploy/scripts/validate-observability-assets.sh"),
            Step(
                "rule-cases",
                "Rule-case behavioral matrix (java21 + java8)" if args.tier == "standard" else "Rule-case behavioral matrix (java21 + java8/11/17)",
                "java-agent/scripts/check-agent.sh --line java21,java8 rule-cases"
                if args.tier == "standard"
                else "java-agent/scripts/check-agent.sh --line java21,java8,java11,java17 rule-cases",
            ),
            Step(
                "benign-app-replay",
                "Real-JVM benign multi-endpoint traffic replay in BLOCK mode (0 FP, 0 app errors)",
                "java-agent/scripts/check-agent.sh --line java21,java8 benign-app-replay"
                if args.tier == "standard"
                else "java-agent/scripts/check-agent.sh --line java21,java8,java11,java17 benign-app-replay",
            ),
        ])
        if args.tier == "standard" and args.with_vulhub_smoke:
            sequential_steps.append(
                Step(
                    "vulhub-smoke",
                    "5-target representative real-container Vulhub smoke suite (cached on external storage)",
                    f"python3 scripts/vulhub_runner.py --smoke --cache-dir {shlex.quote(str(cache_dir))} --min-root-free-gb {args.min_root_free_gb}",
                )
            )

    if args.tier == "full":
        sequential_steps.extend([
            Step(
                "agent-probes-all",
                "All packaged probes across all 6 JDK agent lines (line JAR + universal JAR)",
                f"java-agent/scripts/check-agent.sh --line {gates.ALL_LINES} all && "
                f"java-agent/scripts/check-agent.sh --artifact all --line {gates.ALL_LINES} all",
            ),
            Step(
                "fp-report",
                "Full benign false-positive report (enforcing 0.0% FP)",
                "cd java-agent && bash scripts/run-fp-report.sh --check",
            ),
            Step(
                "tomcat-java25",
                "Tomcat 11/10/9 runtime acceptance on JDK 25 (isolated compose project with teardown)",
                "cd java-agent && COMPOSE_PROJECT_NAME=ohmyrasp-test-full bash -c "
                "'set -euo pipefail; trap \"docker compose down --remove-orphans >/dev/null 2>&1 || true\" EXIT; "
                "bash acceptance/runtime/java25.sh'",
            ),
        ])
        if not args.skip_vulhub:
            vh_cmd = [
                "python3",
                "scripts/vulhub_runner.py",
                "--cache-dir",
                shlex.quote(str(cache_dir)),
                "--min-root-free-gb",
                str(args.min_root_free_gb),
            ]
            if args.shard:
                vh_cmd += ["--shard", shlex.quote(args.shard)]
            if args.resume:
                vh_cmd += ["--resume", shlex.quote(args.resume)]
            for flt in args.filter:
                vh_cmd += ["--filter", shlex.quote(flt)]
            sequential_steps.append(
                Step(
                    "vulhub-full",
                    "Full Vulhub Java real-container acceptance matrix (external image archive cache)",
                    " ".join(vh_cmd),
                )
            )

    if args.dry_run:
        print(f"Tier: {args.tier} (cache_dir={cache_dir})")
        print("Parallel Tier-1 steps:")
        for s in fast_steps:
            print(f"  - {s.id}: {s.description}")
        if sequential_steps:
            print("Sequential Tier-2/3 steps:")
            for s in sequential_steps:
                print(f"  - {s.id}: {s.description}")
        return 0

    t_total = time.monotonic()
    failures = run_parallel_steps(fast_steps, env, args.jobs)
    for step in sequential_steps:
        if failures and step.id.startswith("vulhub"):
            print(f"Skipping {step.id} because earlier steps failed: {', '.join(failures)}", file=sys.stderr)
            break
        sid, ok, dur, _ = run_step(step, env, capture=False)
        print(f"    [{sid}] {'OK' if ok else 'FAILED'} in {dur:.1f}s", flush=True)
        if not ok:
            failures.append(sid)

    total_sec = time.monotonic() - t_total
    if failures:
        print(f"\nFAILED ({args.tier}) in {total_sec:.1f}s: {', '.join(failures)}", file=sys.stderr)
        return 1
    print(f"\nALL PASSED ({args.tier}) in {total_sec:.1f}s!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
