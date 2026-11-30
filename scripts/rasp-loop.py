#!/usr/bin/env python3
"""Continuous Agent Quality Loop scorecard and regression gate for OhMyRASP.

Measures and enforces the four north-star metrics across all components:
  1. False Positive Rate == 0 / N (0.0%) on benign corpora + parity checks
  2. Vulnerability Recall == 100% of targeted rule cases (and 12/12 Vulhub replays in --mode full)
  3. Runtime Performance & Footprint (0 backport invokedynamic, 0 lazy classloads, valid preloads)
  4. Architecture, Contract, & Doc Integrity == 0 drift (gates + shrink-only ratchets + OpenAPI/RBAC)

Usage:
  python3 scripts/rasp-loop.py scorecard [--mode quick|standard|full] [--out report.json] [--compare prev.json]
  python3 scripts/rasp-loop.py ratchet [--prune]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import ratchet_baseline as rb  # noqa: E402


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, cwd: Path = ROOT) -> tuple[int, str, float]:
    t0 = time.monotonic()
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(cmd, cwd=cwd, env=merged, capture_output=True, text=True)
    out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return proc.returncode, out, round(time.monotonic() - t0, 2)


def parse_fp_from_output(output: str) -> tuple[int | None, int | None]:
    match = re.search(r"\|\s*\*\*Overall\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|", output)
    if not match:
        return None, None
    return int(match.group(1)), int(match.group(2))


def git_head() -> str:
    rc, out, _ = run_cmd(["git", "rev-parse", "--short", "HEAD"])
    return out.strip() if rc == 0 else "unknown"


def compare_scorecards(prev: dict, curr: dict) -> list[dict]:
    """Compare key north-star metrics between two scorecard JSON snapshots."""
    deltas: list[dict] = []
    checks = [
        ("false_positives", "lower_is_better"),
        ("rule_cases_divergences", "lower_is_better"),
        ("hook_registry_instanceof", "lower_is_better"),
        ("registry_unmapped_primary", "lower_is_better"),
        ("backport_hooks_code_bytes", "lower_is_better"),
        ("primary_hooks_code_bytes", "lower_is_better"),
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


def run_scorecard(mode: str, agent_cache: str, vulhub_root: str | None) -> dict:
    steps: list[dict] = []
    env = {"RASP_AGENT_CACHE": agent_cache}

    # 1. Fast structural, docs, ratchet, parity, and tooling checks (always run)
    fast_gates = ["docs", "gates", "probe-registry", "agent-evidence", "agent-parity", "agent-tooling"]
    if mode in ("standard", "full"):
        fast_gates.extend(["daemon", "console", "deploy", "api"])

    rc, out, secs = run_cmd(["python3", "scripts/gates.py", "run", "-j", "3", *fast_gates], env=env)
    steps.append({"name": "gates", "ok": rc == 0, "seconds": secs, "gates": fast_gates, "tail": out.splitlines()[-15:]})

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

    # 3. Live FP corpus + backport zero-invokedynamic + rule-cases recall (standard & full)
    fp_inputs: int | None = None
    fp_count: int | None = measured.get("invariant:fp_report_false_positives")
    if mode in ("standard", "full"):
        rc_p, out_p, secs_p = run_cmd(["bash", "java-agent/scripts/check-agent.sh", "--line", "jdk25"], env=env)
        p_in, p_fp = parse_fp_from_output(out_p)
        if p_in is not None:
            fp_inputs, fp_count = p_in, p_fp
        steps.append({"name": "agent-primary-fp", "ok": rc_p == 0 and fp_count == 0, "seconds": secs_p, "fp_inputs": fp_inputs, "fp_count": fp_count})

        rc_b, out_b, secs_b = run_cmd(["bash", "java-agent/scripts/check-agent.sh", "--line", "java8,java11,java17"], env=env)
        steps.append({"name": "agent-backports-invokedynamic", "ok": rc_b == 0, "seconds": secs_b, "tail": out_b.splitlines()[-10:]})

        lines = "jdk25,java8" if mode == "standard" else "java8,java11,java17,java17-on-21,jdk21,jdk25"
        rc_rc, out_rc, secs_rc = run_cmd(["bash", "java-agent/scripts/check-agent.sh", "--line", lines, "rule-cases"], env=env)
        steps.append({"name": "rule-cases-recall", "ok": rc_rc == 0, "seconds": secs_rc, "lines": lines, "tail": out_rc.splitlines()[-10:]})

    # 4. Full real-container runtime + Vulhub replay (full mode)
    if mode == "full":
        rc_rb, out_rb, secs_rb = run_cmd(["bash", "java-agent/acceptance/runtime/request-body.sh"], env=env)
        steps.append({"name": "runtime-request-body", "ok": rc_rb == 0, "seconds": secs_rb, "tail": out_rb.splitlines()[-10:]})

        if vulhub_root and Path(vulhub_root).is_dir():
            replay_env = {**env, "OHMYRASP_VULHUB_ROOT": vulhub_root}
            rc_vh, out_vh, secs_vh = run_cmd(["bash", "deploy/shirudo/replay-fixes.sh"], env=replay_env)
            steps.append({"name": "vulhub-replay-12", "ok": rc_vh == 0, "seconds": secs_vh, "tail": out_vh.splitlines()[-15:]})
        else:
            steps.append({"name": "vulhub-replay-12", "ok": False, "skipped": True, "reason": "OHMYRASP_VULHUB_ROOT not set or missing"})

    overall_ok = all(s["ok"] for s in steps) and (fp_count == 0)
    return {
        "head": git_head(),
        "mode": mode,
        "ok": overall_ok,
        "metrics": {
            "false_positives": fp_count,
            "fp_corpus_inputs": fp_inputs,
            "rule_cases_divergences": measured.get("invariant:rule_cases_divergences"),
            "hook_registry_instanceof": measured.get("invariant:hook_registry_instanceof"),
            "registry_unmapped_primary": measured.get("invariant:registry_unmapped_primary"),
            "backport_hooks_code_bytes": measured.get("code_bytes:java-agent/shared/src/main/java/io/ohmyrasp/agent/backport/BackportHooks.java"),
            "primary_hooks_code_bytes": measured.get("code_bytes:java-agent/agent-jdk25/src/main/java/io/ohmyrasp/agent/hook/OhMyRaspHooks.java"),
            "strict_go_code_bytes": measured.get("code_bytes:api/internal/httpapi/strict.go"),
        },
        "steps": steps,
    }


def print_scorecard(card: dict, deltas: list[dict] | None) -> None:
    m = card["metrics"]
    print(f"\n=== OhMyRASP Quality Scorecard (HEAD {card['head']}, mode={card['mode']}) ===")
    print(f"Overall: {'PASS' if card['ok'] else 'FAIL'}")
    print(f"  False Positives (target 0):     {m['false_positives']} / {m['fp_corpus_inputs'] or 'report'}")
    print(f"  Engine Divergences (ratchet):   {m['rule_cases_divergences']}")
    print(f"  HookRegistry instanceof (0):    {m['hook_registry_instanceof']}")
    print(f"  Unmapped Wired Rules (0):       {m['registry_unmapped_primary']}")
    print(f"  BackportHooks code_bytes:       {m['backport_hooks_code_bytes']}")
    print(f"  OhMyRaspHooks code_bytes:       {m['primary_hooks_code_bytes']}")
    print(f"  strict.go code_bytes:           {m['strict_go_code_bytes']}")
    print("\nSteps:")
    for step in card["steps"]:
        status = "PASS" if step["ok"] else "FAIL"
        secs = f" ({step['seconds']}s)" if "seconds" in step else ""
        print(f"  [{status}] {step['name']}{secs}")
    if deltas is not None:
        print("\nBaseline comparison:")
        for d in deltas:
            print(f"  {d['status']:9} {d['metric']}: {d['prev']} -> {d['curr']} ({d['delta']:+d})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scorecard", help="run north-star quality loop checks and emit JSON scorecard")
    sc.add_argument("--mode", choices=("quick", "standard", "full"), default="quick")
    sc.add_argument("--out", type=Path, help="save scorecard JSON to PATH")
    sc.add_argument("--compare", type=Path, help="compare against previous scorecard JSON")
    sc.add_argument("--agent-cache", default=os.environ.get("RASP_AGENT_CACHE", str(Path.home() / ".cache/ohmyrasp-agent-cache")))
    sc.add_argument("--vulhub-root", default=os.environ.get("OHMYRASP_VULHUB_ROOT"))

    rt = sub.add_parser("ratchet", help="check or tighten shrink-only architecture ratchets")
    rt.add_argument("--prune", action="store_true", help="tighten ceilings to current lower values")

    args = parser.parse_args()
    if args.cmd == "ratchet":
        flag = "--prune" if args.prune else "--check"
        return subprocess.run(["python3", "scripts/ratchet_baseline.py", flag], cwd=ROOT).returncode

    card = run_scorecard(args.mode, args.agent_cache, args.vulhub_root)
    deltas = None
    regressed = False
    if args.compare:
        prev = json.loads(args.compare.read_text(encoding="utf-8"))
        deltas = compare_scorecards(prev, card)
        regressed = any(d["status"] == "REGRESSED" for d in deltas)
        card["comparison"] = deltas
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    print_scorecard(card, deltas)
    return 0 if card["ok"] and not regressed else 1


if __name__ == "__main__":
    raise SystemExit(main())
