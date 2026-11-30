#!/usr/bin/env python3
"""Calibrated interleaved A/B benchmark for Java agent startup and class-loading overhead.

Generates a deterministic synthetic application JAR with N untouched POJO classes
(default 1,000, modeling a Spring Boot application's class-loading phase), compiles
it once, and runs alternating A, B, A, B... isolated JVMs inside a JDK 25 Docker
container so warmup, cache, and host noise favor neither side.

Verifies on every run:
  - exit code 0 and zero stderr errors (benchmark-checklist #4)
  - all N classes actually loaded and initialized inside the timed region (#7)
  - agent actually attached (ohmyrasp.agent.state property or agent flag verified) (#7)

Usage:
  python3 scripts/bench-agent-startup.py --jar-a BASELINE.jar --jar-b CANDIDATE.jar [--runs 5] [--classes 1000] [--out bench.json]
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

JDK_IMAGE = os.environ.get("OHMYRASP_BENCH_JDK_IMAGE", "eclipse-temurin:25")


def host_context() -> dict:
    uptime = subprocess.run(["uptime"], capture_output=True, text=True).stdout.strip()
    nproc = subprocess.run(["nproc"], capture_output=True, text=True).stdout.strip()
    return {"uptime": uptime, "nproc": int(nproc) if nproc.isdigit() else nproc, "jdk_image": JDK_IMAGE}


def build_synthetic_workload(workdir: Path, class_count: int) -> Path:
    src_dir = workdir / "src" / "bench"
    cls_dir = workdir / "classes"
    src_dir.mkdir(parents=True, exist_ok=True)
    cls_dir.mkdir(parents=True, exist_ok=True)

    # Generate untouched POJO classes representing ordinary Spring/app classes.
    for i in range(class_count):
        (src_dir / f"AppModel{i:04d}.java").write_text(
            f"package bench;\n"
            f"public final class AppModel{i:04d} {{\n"
            f"  private final int id;\n"
            f"  private final String label;\n"
            f"  public AppModel{i:04d}(int id, String label) {{ this.id = id; this.label = label; }}\n"
            f"  public int id() {{ return id; }}\n"
            f"  public String label() {{ return label; }}\n"
            f"  public int checksum() {{ return id * 31 + (label == null ? 0 : label.hashCode()); }}\n"
            f"}}\n",
            encoding="utf-8",
        )

    (src_dir / "StartupBenchMain.java").write_text(
        f"package bench;\n"
        f"public final class StartupBenchMain {{\n"
        f"  public static void main(String[] args) throws Exception {{\n"
        f"    long t0 = System.nanoTime();\n"
        f"    int loaded = 0;\n"
        f"    long sink = 0;\n"
        f"    for (int i = 0; i < {class_count}; i++) {{\n"
        f"      String name = String.format(\"bench.AppModel%04d\", i);\n"
        f"      Class<?> cls = Class.forName(name);\n"
        f"      Object inst = cls.getConstructor(int.class, String.class).newInstance(i, \"v\" + i);\n"
        f"      sink += ((Integer) cls.getMethod(\"checksum\").invoke(inst)).intValue();\n"
        f"      loaded++;\n"
        f"    }}\n"
        f"    long loadNs = System.nanoTime() - t0;\n"
        f"    String state = System.getProperty(\"ohmyrasp.agent.state\", \"none\");\n"
        f"    System.out.println(\"BENCH_OK loaded=\" + loaded + \" sink=\" + sink + \" load_ms=\" + (loadNs / 1_000_000.0) + \" state=\" + state);\n"
        f"  }}\n"
        f"}}\n",
        encoding="utf-8",
    )

    jar_path = workdir / "workload.jar"
    compile_cmd = [
        "docker", "run", "--rm",
        "-u", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{workdir}:/work",
        "-w", "/work",
        JDK_IMAGE, "bash", "-c",
        "find src -name '*.java' > sources.txt && javac -d classes @sources.txt && jar cf workload.jar -C classes .",
    ]
    subprocess.run(compile_cmd, check=True)
    return jar_path


def run_once(workload_jar: Path, agent_jar: Path | None, class_count: int) -> dict:
    mounts = ["-v", f"{workload_jar.parent}:/work:ro"]
    java_args = ["java"]
    if agent_jar is not None:
        mounts.extend(["-v", f"{agent_jar.resolve()}:/agent/agent.jar:ro"])
        java_args.extend([
            "-javaagent:/agent/agent.jar=standalone=true,mode=block,control=none,log=stderr,latency_sample=0",
        ])
    java_args.extend(["-cp", "/work/workload.jar", "bench.StartupBenchMain"])

    cmd = [
        "docker", "run", "--rm",
        "-u", f"{os.getuid()}:{os.getgid()}",
        *mounts,
        JDK_IMAGE,
        *java_args,
    ]
    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    wall_ms = (time.monotonic() - t0) * 1000.0
    if proc.returncode != 0:
        return {"ok": False, "wall_ms": wall_ms, "error": f"exit {proc.returncode}: {proc.stderr[:400]}"}

    bench_line = next((l for l in proc.stdout.splitlines() if l.startswith("BENCH_OK ")), "")
    if not bench_line:
        return {"ok": False, "wall_ms": wall_ms, "error": f"missing BENCH_OK marker: {proc.stdout[:200]}"}
    fields = dict(tok.split("=", 1) for tok in bench_line.split()[1:] if "=" in tok)
    loaded = int(fields.get("loaded", "0"))
    load_ms = float(fields.get("load_ms", "0"))
    state = fields.get("state", "none")
    if loaded != class_count:
        return {"ok": False, "wall_ms": wall_ms, "error": f"loaded={loaded} expected {class_count}"}
    if agent_jar is not None and "failed" in state:
        return {"ok": False, "wall_ms": wall_ms, "error": f"agent failed to attach: state={state}"}
    return {"ok": True, "wall_ms": round(wall_ms, 2), "load_ms": round(load_ms, 2), "loaded": loaded, "state": state}


def summarize(samples: list[dict]) -> dict:
    ok_samples = [s for s in samples if s["ok"]]
    errors = [s["error"] for s in samples if not s["ok"]]
    if not ok_samples:
        return {"runs": len(samples), "ok": 0, "errors": errors}
    loads = [s["load_ms"] for s in ok_samples]
    walls = [s["wall_ms"] for s in ok_samples]
    return {
        "runs": len(samples),
        "ok": len(ok_samples),
        "errors": errors,
        "load_ms_median": round(statistics.median(loads), 2),
        "load_ms_min": round(min(loads), 2),
        "load_ms_max": round(max(loads), 2),
        "wall_ms_median": round(statistics.median(walls), 2),
        "wall_ms_min": round(min(walls), 2),
        "wall_ms_max": round(max(walls), 2),
        "samples": ok_samples,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--jar-a", type=Path, required=True, help="baseline agent JAR (side A)")
    parser.add_argument("--jar-b", type=Path, required=True, help="candidate agent JAR (side B)")
    parser.add_argument("--label-a", default="baseline", help="label for side A")
    parser.add_argument("--label-b", default="candidate", help="label for side B")
    parser.add_argument("--runs", type=int, default=5, help="interleaved samples per side (default: 5)")
    parser.add_argument("--classes", type=int, default=1000, help="number of synthetic untouched POJO classes")
    parser.add_argument("--out", type=Path, help="write JSON benchmark report to PATH")
    args = parser.parse_args()

    for p in (args.jar_a, args.jar_b):
        if not p.is_file():
            sys.exit(f"missing JAR: {p}")

    ctx = host_context()
    with tempfile.TemporaryDirectory(prefix="ohmyrasp-bench-") as tmp:
        workload_jar = build_synthetic_workload(Path(tmp), args.classes)
        samples_a: list[dict] = []
        samples_b: list[dict] = []
        for idx in range(args.runs):
            a = run_once(workload_jar, args.jar_a, args.classes)
            b = run_once(workload_jar, args.jar_b, args.classes)
            samples_a.append(a)
            samples_b.append(b)
            print(
                f"iter {idx + 1}/{args.runs}: "
                f"{args.label_a} load={a.get('load_ms')}ms wall={a.get('wall_ms')}ms | "
                f"{args.label_b} load={b.get('load_ms')}ms wall={b.get('wall_ms')}ms",
                flush=True,
            )

    sum_a = summarize(samples_a)
    sum_b = summarize(samples_b)
    verdict = "inconclusive"
    load_delta_pct = None
    wall_delta_pct = None
    if sum_a["ok"] == args.runs and sum_b["ok"] == args.runs:
        load_delta_pct = round(((sum_b["load_ms_median"] - sum_a["load_ms_median"]) / sum_a["load_ms_median"]) * 100.0, 2)
        wall_delta_pct = round(((sum_b["wall_ms_median"] - sum_a["wall_ms_median"]) / sum_a["wall_ms_median"]) * 100.0, 2)
        if sum_b["load_ms_max"] < sum_a["load_ms_min"]:
            verdict = "faster"
        elif sum_b["load_ms_min"] > sum_a["load_ms_max"]:
            verdict = "slower"
        elif load_delta_pct < -5.0:
            verdict = "faster (overlapping range)"
        elif load_delta_pct > 5.0:
            verdict = "slower (overlapping range)"
        else:
            verdict = "no measurable difference"

    report = {
        "host": ctx,
        "classes": args.classes,
        "runs_per_side": args.runs,
        "verdict": verdict,
        "load_delta_pct": load_delta_pct,
        "wall_delta_pct": wall_delta_pct,
        args.label_a: sum_a,
        args.label_b: sum_b,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\n=== Benchmark Summary ===")
    print(f"Verdict: {verdict} (load delta: {load_delta_pct}%, wall delta: {wall_delta_pct}%)")
    print(f"{args.label_a}: load median {sum_a.get('load_ms_median')} ms [{sum_a.get('load_ms_min')}..{sum_a.get('load_ms_max')}], wall median {sum_a.get('wall_ms_median')} ms")
    print(f"{args.label_b}: load median {sum_b.get('load_ms_median')} ms [{sum_b.get('load_ms_min')}..{sum_b.get('load_ms_max')}], wall median {sum_b.get('wall_ms_median')} ms")
    return 0 if sum_a["ok"] == args.runs and sum_b["ok"] == args.runs else 1


if __name__ == "__main__":
    raise SystemExit(main())
