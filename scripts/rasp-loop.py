#!/usr/bin/env python3
"""Continuous Agent Quality Loop scorecard and regression gate for OhMyRASP.

Quality targets, with sample sizes and decisions reported separately:
  1. No false blocks on ordinary operations, rule cases and independent searches
  2. No lost signals or blocks on the fixed positive observations and rule cases
  3. Runtime Performance & Footprint (0 invokedynamic in the agent JAR, 0 lazy classloads, optional A/B startup bench)
  4. Architecture, Contract, & Doc Integrity == 0 drift (gates + shrink-only ratchets + OpenAPI/RBAC)

Usage:
  python3 scripts/rasp-loop.py scorecard [--mode quick|standard|full] [--accuracy] [--bench-json PATH] [--out report.json] [--compare prev.json]
  python3 scripts/rasp-loop.py ratchet [--prune]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import gates  # noqa: E402
import decision_quality  # noqa: E402
import ratchet_baseline as rb  # noqa: E402
from cve_loop import report_lines  # noqa: E402


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, cwd: Path = ROOT) -> tuple[int, str, float]:
    t0 = time.monotonic()
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(
        cmd, cwd=cwd, env=merged, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return proc.returncode, out, round(time.monotonic() - t0, 2)


def git_head() -> str:
    rc, out, _ = run_cmd(["git", "rev-parse", "--short", "HEAD"])
    return out.strip() if rc == 0 else "unknown"


def compare_scorecards(prev: dict, curr: dict) -> list[dict]:
    """Compare key north-star metrics between two scorecard JSON snapshots."""
    deltas: list[dict] = []
    checks = [
        ("hook_registry_instanceof", "lower_is_better"),
        ("registry_unmapped_rules", "lower_is_better"),
        ("strict_go_code_bytes", "lower_is_better"),
    ]
    pm = prev.get("metrics", {})
    cm = curr.get("metrics", {})
    for key, direction in checks:
        if key not in pm or key not in cm or pm[key] is None or cm[key] is None:
            continue
        old, new = pm[key], cm[key]
        if new == old:
            status = "HELD"
        elif (direction == "lower_is_better" and new < old) or (direction == "higher_is_better" and new > old):
            status = "IMPROVED"
        else:
            status = "REGRESSED"
        deltas.append({"metric": key, "prev": old, "curr": new, "delta": new - old, "status": status})
    return deltas


def apply_comparison(card: dict, prev: dict) -> list[dict]:
    """Attach baseline comparison deltas and unify card['ok'] so text, JSON, and exit status agree."""
    deltas = compare_scorecards(prev, card)
    if "decisions" in card or "decisions" in prev:
        try:
            deltas.extend(decision_quality.compare(prev.get("decisions"), card.get("decisions")))
        except ValueError as error:
            card["comparison_error"] = str(error)
            card["ok"] = False
    regressed = any(d["status"] == "REGRESSED" for d in deltas)
    card["comparison"] = deltas
    card["comparison_regressed"] = regressed
    card["ok"] = bool(card["ok"]) and not regressed
    return deltas


def run_scorecard(
    mode: str,
    agent_cache: str,
    vulhub_root: str | None,
    bench_json: Path | None = None,
    benign_only: bool = False,
    accuracy: bool = False,
) -> dict:
    steps: list[dict] = []
    env = {"RASP_AGENT_CACHE": agent_cache}

    # 1. Structural, docs, ratchet, and tooling checks
    fast_gates = ["docs", "gates", "probe-registry", "agent-evidence", "agent-tooling"]
    if mode in ("standard", "full"):
        fast_gates.extend(["daemon", "console", "deploy", "api"])

    rc, out, secs = run_cmd(["python3", "scripts/gates.py", "run", "-j", "3", *fast_gates], env=env)
    steps.append({"name": "gates", "ok": rc == 0, "seconds": secs, "gates": fast_gates, "tail": report_lines(out, 15)})

    # 2. Ratchet metrics snapshot
    baseline = json.loads(rb.RATCHETS_FILE.read_text(encoding="utf-8"))
    measured = rb.collect_metrics(ROOT, baseline)
    ratchet_failures, ratchet_prunable = rb.evaluate(baseline, measured)
    steps.append({
        "name": "ratchet",
        "ok": not ratchet_failures,
        "failures": ratchet_failures,
        "prunable": ratchet_prunable,
    })

    decisions = None
    if accuracy or mode != "quick":
        # Other Gradle containers can hold the shared user-home lock for the whole mutation run.
        home = os.environ.get("OHMYRASP_GRADLE_HOME") or str(Path(agent_cache).resolve() / "scorecard-gradle")
        code, output, seconds = run_cmd(
            ["bash", "-c", "source acceptance/lib/agent-build.sh && ohmyrasp_build -q :core:accuracy"],
            env={**env, "OHMYRASP_GRADLE_HOME": home}, cwd=ROOT / "java-agent")
        step = {"name": "offline-decisions", "ok": False, "seconds": seconds}
        if code:
            step["reason"] = f":core:accuracy exited with status {code}"
            step["tail"] = report_lines(output, 25)
        else:
            try:
                decisions = decision_quality.parse(output)
                problems = decision_quality.failures(decisions, baseline["invariants"]["refused_phrases"])
                step["ok"] = not problems
                if problems:
                    step["reason"] = ", ".join(problems)
            except ValueError as error:
                step["reason"] = str(error)
        steps.append(step)

    # 3. The agent's own checks (unit tests, no invokedynamic), then rule-cases recall per JDK
    if mode != "quick":
        rc_a, out_a, secs_a = run_cmd(["bash", "java-agent/scripts/check-agent.sh"], env=env)
        steps.append({"name": "agent-checks", "ok": rc_a == 0, "seconds": secs_a, "tail": report_lines(out_a, 10)})

        lines = "java21,java8" if mode == "standard" else gates.ALL_LINES
        case_args = ["--benign-only"] if benign_only else []
        rc_rc, out_rc, secs_rc = run_cmd(["bash", "java-agent/scripts/check-agent.sh", "--line", lines, "rule-cases", *case_args], env=env)
        steps.append({"name": "benign-rule-cases" if benign_only else "rule-cases-recall", "ok": rc_rc == 0, "seconds": secs_rc, "lines": lines, "tail": report_lines(out_rc, 10)})

        rc_br, out_br, secs_br = run_cmd(["bash", "java-agent/scripts/check-agent.sh", "--line", lines, "benign-app-replay"], env=env)
        steps.append({"name": "benign-app-replay", "ok": rc_br == 0, "seconds": secs_br, "lines": lines, "tail": report_lines(out_br, 10)})

    # 4. The playground on every Tomcat, and the Vulhub replay (full mode)
    if mode == "full":
        rc_rb, out_rb, secs_rb = run_cmd(["bash", "java-agent/acceptance/runtime/tomcat.sh"], env=env)
        steps.append({"name": "playground", "ok": rc_rb == 0, "seconds": secs_rb, "tail": report_lines(out_rb, 10)})

        if vulhub_root and Path(vulhub_root).is_dir():
            replay_env = {**env, "OHMYRASP_VULHUB_ROOT": vulhub_root}
            rc_vh, out_vh, secs_vh = run_cmd(["bash", "deploy/shirudo/replay-fixes.sh"], env=replay_env)
            steps.append({"name": "vulhub-replay-12", "ok": rc_vh == 0, "seconds": secs_vh, "tail": report_lines(out_vh, 15)})
        else:
            steps.append({"name": "vulhub-replay-12", "ok": False, "skipped": True, "reason": "OHMYRASP_VULHUB_ROOT not set or missing"})

    # 5. Optional A/B startup benchmark evidence (fail-closed validation of samples & artifact hashes)
    if bench_json and bench_json.is_file():
        bdata = json.loads(bench_json.read_text(encoding="utf-8"))
        bverdict = str(bdata.get("verdict", "inconclusive"))
        runs_per_side = bdata.get("runs_per_side")
        side_summaries = [
            v for v in bdata.values()
            if isinstance(v, dict) and "jar_sha256" in v and "samples" in v
        ]
        samples_valid = (
            isinstance(runs_per_side, int)
            and runs_per_side > 0
            and bool(bdata.get("expected_state"))
            and len(side_summaries) == 2
            and all(
                s.get("ok") == runs_per_side
                and isinstance(s.get("samples"), list)
                and len(s["samples"]) == runs_per_side
                and isinstance(s.get("jar_sha256"), str)
                and len(s["jar_sha256"]) == 64
                for s in side_summaries
            )
        )
        bench_ok = samples_valid and not bverdict.startswith("slower") and bverdict != "inconclusive"
        performance = {
            "status": "measured" if samples_valid else "invalid",
            "ok": bench_ok,
            "source": str(bench_json),
            "verdict": bverdict,
            "runs_per_side": runs_per_side,
            "total_delta_pct": bdata.get("total_delta_pct"),
            "startup_delta_pct": bdata.get("startup_delta_pct"),
            "load_delta_pct": bdata.get("load_delta_pct"),
        }
        steps.append({"name": "startup-ab-benchmark", "ok": bench_ok, "verdict": bverdict})
    else:
        performance = {
            "status": "skipped",
            "reason": "pass --bench-json PATH from scripts/bench-agent-startup.py to attach calibrated A/B results",
        }

    overall_ok = all(s["ok"] for s in steps)
    return {
        "head": git_head(),
        "mode": mode,
        "ok": overall_ok,
        "case_selection": "benign" if benign_only else "all",
        **({"decisions": decisions} if accuracy or mode != "quick" else {}),
        "performance": performance,
        "metrics": {
            "hook_registry_instanceof": measured.get("invariant:hook_registry_instanceof"),
            "registry_unmapped_rules": measured.get("invariant:registry_unmapped_rules"),
            "strict_go_code_bytes": measured.get("code_bytes:api/internal/httpapi/strict.go"),
        },
        "steps": steps,
    }


def print_scorecard(card: dict, deltas: list[dict] | None) -> None:
    m = card["metrics"]
    print(f"\n=== OhMyRASP Quality Scorecard (HEAD {card['head']}, mode={card['mode']}) ===")
    print(f"Overall: {'PASS' if card['ok'] else 'FAIL'}")
    print(f"  HookRegistry instanceof (0):    {m['hook_registry_instanceof']}")
    print(f"  Unmapped Wired Rules (0):       {m['registry_unmapped_rules']}")
    print(f"  strict.go code_bytes:           {m['strict_go_code_bytes']}")
    if groups := card.get("decisions"):
        print("\nOffline judge (fixed samples, before runtime policy):")
        for name in decision_quality.NEGATIVES:
            row = groups[name]
            print(f"  {name}: {row['blocks']}/{row['total']} false blocks "
                  f"({row['false_positive_rate']:.5%}), {row['records']} record-only")
        for name in decision_quality.POSITIVES:
            row = groups[name]
            print(f"  {name}: {row['not_blocked']}/{row['total']} not blocked "
                  f"({row['not_blocked_rate']:.5%}), {row['false_negatives']} without a signal "
                  f"({row['false_negative_rate']:.5%})")
        for name in decision_quality.MIXED:
            row = groups[name]
            print(f"  {name}: {row['blocks']} blocked, {row['records']} recorded, {row['total']} total (mixed labels)")
    perf = card.get("performance", {})
    print(f"  Startup A/B Benchmark:          {perf.get('status')} ({perf.get('verdict', perf.get('reason', ''))})")
    print("\nSteps:")
    for step in card["steps"]:
        status = "PASS" if step["ok"] else "FAIL"
        secs = f" ({step['seconds']}s)" if "seconds" in step else ""
        print(f"  [{status}] {step['name']}{secs}")
        if not step["ok"] and step.get("reason"):
            print(f"    {step['reason']}")
    if deltas is not None:
        print("\nBaseline comparison:")
        if error := card.get("comparison_error"):
            print(f"  INCOMPARABLE: {error}")
        for d in deltas:
            cases = f", {len(d['new_errors'])} new errors, {len(d['resolved'])} resolved" if "new_errors" in d else ""
            print(f"  {d['status']:9} {d['metric']}: {d['prev']} -> {d['curr']} ({d['delta']:+d}{cases})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scorecard", help="run north-star quality loop checks and emit JSON scorecard")
    sc.add_argument("--mode", choices=("quick", "standard", "full"), default="quick")
    sc.add_argument("--benign-only", action="store_true", help="limit JVM rule replay to benign cases")
    sc.add_argument("--accuracy", action="store_true", help="also measure offline decisions in quick mode (automatic in standard and full)")
    sc.add_argument("--out", type=Path, help="save scorecard JSON to PATH")
    sc.add_argument("--compare", type=Path, help="compare against previous scorecard JSON")
    sc.add_argument("--bench-json", type=Path, help="attach calibrated A/B startup benchmark JSON")
    sc.add_argument("--agent-cache", default=os.environ.get("RASP_AGENT_CACHE", str(Path.home() / ".cache/ohmyrasp-agent-cache")))
    sc.add_argument("--vulhub-root", default=os.environ.get("OHMYRASP_VULHUB_ROOT"))

    rt = sub.add_parser("ratchet", help="check or tighten shrink-only architecture ratchets")
    rt.add_argument("--prune", action="store_true", help="tighten ceilings to current lower values")

    args = parser.parse_args()
    if args.cmd == "ratchet":
        flag = "--prune" if args.prune else "--check"
        return subprocess.run(["python3", "scripts/ratchet_baseline.py", flag], cwd=ROOT).returncode

    card = run_scorecard(args.mode, args.agent_cache, args.vulhub_root, args.bench_json, args.benign_only, args.accuracy)
    deltas = None
    if args.compare:
        prev = json.loads(args.compare.read_text(encoding="utf-8"))
        deltas = apply_comparison(card, prev)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    print_scorecard(card, deltas)
    return 0 if card["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
