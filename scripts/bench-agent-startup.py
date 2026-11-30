#!/usr/bin/env python3
"""Calibrated counterbalanced A/B benchmark for Java agent startup and class-loading overhead.

Generates a deterministic synthetic application JAR with N untouched POJO classes
(default 1,000, modeling a Spring Boot application's class-loading phase), compiles
it once, runs one unmeasured warmup pair (A, B), and runs counterbalanced AB / BA
isolated JVMs inside a JDK 25 Docker container so warmup, page cache, and host drift
favor neither side.

Measures inside each JVM (without Docker lifecycle noise):
  - startup_ms: ManagementFactory.getRuntimeMXBean().getUptime() at main() entry
    (JVM bootstrap + agent premain)
  - load_ms: post-start Class.forName + instantiation across all N untouched classes
  - total_ms: startup_ms + load_ms

Verifies on every measured run:
  - exit code 0 and zero launcher/agent errors on stderr
  - all N classes actually loaded and workload checksum matches deterministic expected value
  - agent actually attached with expected state (default: installed:primary; rejects state=none)
  - finite positive startup_ms and load_ms values

Usage:
  python3 scripts/bench-agent-startup.py --jar-a BASELINE.jar --jar-b CANDIDATE.jar [--runs 5] [--classes 1000] [--out bench.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

JDK_IMAGE = os.environ.get("OHMYRASP_BENCH_JDK_IMAGE", "eclipse-temurin:25")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def java_string_hash(s: str) -> int:
    """Exact Java String.hashCode() (signed 32-bit int)."""
    h = 0
    for ch in s:
        h = (31 * h + ord(ch)) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return h


def expected_workload_sink(class_count: int) -> int:
    total = 0
    for i in range(class_count):
        # Java int arithmetic: id * 31 + label.hashCode() wraps signed 32-bit before widening to long.
        val = (i * 31 + java_string_hash(f"v{i}")) & 0xFFFFFFFF
        if val >= 0x80000000:
            val -= 0x100000000
        total += val
    return total


def host_context() -> dict:
    uptime = subprocess.run(["uptime"], capture_output=True, text=True).stdout.strip()
    nproc = subprocess.run(["nproc"], capture_output=True, text=True).stdout.strip()
    img_id = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}} {{join .RepoDigests \",\"}}", JDK_IMAGE],
        capture_output=True,
        text=True,
    ).stdout.strip()
    return {
        "uptime": uptime,
        "nproc": int(nproc) if nproc.isdigit() else nproc,
        "jdk_image": JDK_IMAGE,
        "jdk_image_digest": img_id or "unresolved",
    }


def build_synthetic_workload(workdir: Path, class_count: int) -> Path:
    src_dir = workdir / "src" / "bench"
    cls_dir = workdir / "classes"
    src_dir.mkdir(parents=True, exist_ok=True)
    cls_dir.mkdir(parents=True, exist_ok=True)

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
        f"import java.lang.management.ManagementFactory;\n"
        f"public final class StartupBenchMain {{\n"
        f"  public static void main(String[] args) throws Exception {{\n"
        f"    long startupMs = ManagementFactory.getRuntimeMXBean().getUptime();\n"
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
        f"    System.out.println(\"BENCH_OK loaded=\" + loaded + \" sink=\" + sink + \" startup_ms=\" + startupMs + \" load_ms=\" + (loadNs / 1_000_000.0) + \" state=\" + state);\n"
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


def parse_positive_float(fields: dict[str, str], key: str) -> tuple[float | None, str | None]:
    raw = fields.get(key)
    if raw is None:
        return None, f"missing {key}"
    try:
        val = float(raw)
    except ValueError:
        return None, f"non-numeric {key}={raw!r}"
    if not math.isfinite(val) or val <= 0.0:
        return None, f"non-positive {key}={val}"
    return val, None


def run_once(
    workload_jar: Path,
    agent_jar: Path | None,
    class_count: int,
    expected_sink: int,
    expected_state: str,
) -> dict:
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
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    wall_ms = (time.monotonic() - t0) * 1000.0
    if proc.returncode != 0:
        return {"ok": False, "wall_ms": wall_ms, "error": f"exit {proc.returncode}: {proc.stderr[:400]}"}

    stderr_errors = [
        line for line in proc.stderr.splitlines()
        if any(tok in line.lower() for tok in ("error", "exception", "failed", "cannot", "skipping"))
    ]
    if stderr_errors:
        return {"ok": False, "wall_ms": wall_ms, "error": f"stderr errors: {'; '.join(stderr_errors[:3])}"}

    bench_line = next((l for l in proc.stdout.splitlines() if l.startswith("BENCH_OK ")), "")
    if not bench_line:
        return {"ok": False, "wall_ms": wall_ms, "error": f"missing BENCH_OK marker: {proc.stdout[:200]}"}
    fields = dict(tok.split("=", 1) for tok in bench_line.split()[1:] if "=" in tok)
    loaded = int(fields.get("loaded", "-1"))
    sink = int(fields.get("sink", "0")) if fields.get("sink", "").lstrip("-").isdigit() else None
    state = fields.get("state", "none")

    startup_ms, err_s = parse_positive_float(fields, "startup_ms")
    if err_s:
        return {"ok": False, "wall_ms": wall_ms, "error": err_s}
    load_ms, err_l = parse_positive_float(fields, "load_ms")
    if err_l:
        return {"ok": False, "wall_ms": wall_ms, "error": err_l}
    if loaded != class_count:
        return {"ok": False, "wall_ms": wall_ms, "error": f"loaded={loaded} expected {class_count}"}
    if sink != expected_sink:
        return {"ok": False, "wall_ms": wall_ms, "error": f"workload checksum mismatch: got {sink} expected {expected_sink}"}
    if agent_jar is not None:
        if expected_state and state != expected_state:
            return {"ok": False, "wall_ms": wall_ms, "error": f"unexpected agent state={state!r}, expected {expected_state!r}"}
        if not state.startswith("installed:"):
            return {"ok": False, "wall_ms": wall_ms, "error": f"agent not attached: state={state!r}"}
    assert startup_ms is not None and load_ms is not None
    total_ms = startup_ms + load_ms
    return {
        "ok": True,
        "startup_ms": round(startup_ms, 2),
        "load_ms": round(load_ms, 2),
        "total_ms": round(total_ms, 2),
        "wall_ms": round(wall_ms, 2),
        "loaded": loaded,
        "sink": sink,
        "state": state,
    }


def summarize(samples: list[dict], jar_path: Path) -> dict:
    ok_samples = [s for s in samples if s["ok"]]
    errors = [s["error"] for s in samples if not s["ok"]]
    base = {
        "jar_path": str(jar_path),
        "jar_sha256": sha256_file(jar_path),
        "runs": len(samples),
        "ok": len(ok_samples),
        "errors": errors,
    }
    if not ok_samples:
        return base
    for metric in ("startup_ms", "load_ms", "total_ms", "wall_ms"):
        vals = [s[metric] for s in ok_samples]
        base[f"{metric}_median"] = round(statistics.median(vals), 2)
        base[f"{metric}_min"] = round(min(vals), 2)
        base[f"{metric}_max"] = round(max(vals), 2)
    base["samples"] = ok_samples
    return base


def classify_delta(a_sum: dict, b_sum: dict, metric: str) -> tuple[str, float]:
    a_med = a_sum[f"{metric}_median"]
    b_med = b_sum[f"{metric}_median"]
    delta_pct = round(((b_med - a_med) / a_med) * 100.0, 2)
    if b_sum[f"{metric}_max"] < a_sum[f"{metric}_min"]:
        return "faster", delta_pct
    if b_sum[f"{metric}_min"] > a_sum[f"{metric}_max"]:
        return "slower", delta_pct
    if delta_pct < -5.0:
        return "faster (overlapping range)", delta_pct
    if delta_pct > 5.0:
        return "slower (overlapping range)", delta_pct
    return "no measurable difference", delta_pct


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--jar-a", type=Path, required=True, help="baseline agent JAR (side A)")
    parser.add_argument("--jar-b", type=Path, required=True, help="candidate agent JAR (side B)")
    parser.add_argument("--label-a", default="baseline", help="label for side A")
    parser.add_argument("--label-b", default="candidate", help="label for side B")
    parser.add_argument("--runs", type=int, default=5, help="counterbalanced measured pairs (default: 5)")
    parser.add_argument("--classes", type=int, default=1000, help="number of synthetic untouched POJO classes")
    parser.add_argument("--expected-state", default="installed:primary", help="required ohmyrasp.agent.state property")
    parser.add_argument("--out", type=Path, help="write JSON benchmark report to PATH")
    args = parser.parse_args()

    for p in (args.jar_a, args.jar_b):
        if not p.is_file():
            sys.exit(f"missing JAR: {p}")

    ctx = host_context()
    exp_sink = expected_workload_sink(args.classes)
    with tempfile.TemporaryDirectory(prefix="ohmyrasp-bench-") as tmp:
        workload_jar = build_synthetic_workload(Path(tmp), args.classes)
        # Unmeasured warmup pair so container image layers and page cache are hot before sampling.
        warm_a = run_once(workload_jar, args.jar_a, args.classes, exp_sink, args.expected_state)
        warm_b = run_once(workload_jar, args.jar_b, args.classes, exp_sink, args.expected_state)
        print(
            f"warmup: {args.label_a} ok={warm_a['ok']} state={warm_a.get('state')} | "
            f"{args.label_b} ok={warm_b['ok']} state={warm_b.get('state')}",
            flush=True,
        )
        if not warm_a["ok"] or not warm_b["ok"]:
            sys.exit(f"warmup failed: A={warm_a.get('error')} B={warm_b.get('error')}")

        samples_a: list[dict] = []
        samples_b: list[dict] = []
        for idx in range(args.runs):
            # Counterbalance execution order: AB on even iterations, BA on odd iterations.
            if idx % 2 == 0:
                a = run_once(workload_jar, args.jar_a, args.classes, exp_sink, args.expected_state)
                b = run_once(workload_jar, args.jar_b, args.classes, exp_sink, args.expected_state)
                order = "AB"
            else:
                b = run_once(workload_jar, args.jar_b, args.classes, exp_sink, args.expected_state)
                a = run_once(workload_jar, args.jar_a, args.classes, exp_sink, args.expected_state)
                order = "BA"
            a["order"] = order
            b["order"] = order
            samples_a.append(a)
            samples_b.append(b)
            print(
                f"iter {idx + 1}/{args.runs} ({order}): "
                f"{args.label_a} startup={a.get('startup_ms')}ms load={a.get('load_ms')}ms total={a.get('total_ms')}ms | "
                f"{args.label_b} startup={b.get('startup_ms')}ms load={b.get('load_ms')}ms total={b.get('total_ms')}ms",
                flush=True,
            )

    sum_a = summarize(samples_a, args.jar_a)
    sum_b = summarize(samples_b, args.jar_b)
    verdict = "inconclusive"
    deltas: dict[str, dict] = {}
    if sum_a["ok"] == args.runs and sum_b["ok"] == args.runs:
        for metric in ("startup_ms", "load_ms", "total_ms", "wall_ms"):
            m_verdict, m_delta = classify_delta(sum_a, sum_b, metric)
            deltas[metric] = {"verdict": m_verdict, "delta_pct": m_delta}
        verdict = deltas["total_ms"]["verdict"]

    report = {
        "host": ctx,
        "classes": args.classes,
        "expected_sink": exp_sink,
        "expected_state": args.expected_state,
        "warmup_pairs": 1,
        "counterbalanced": True,
        "runs_per_side": args.runs,
        "verdict": verdict,
        "deltas": deltas,
        "load_delta_pct": deltas.get("load_ms", {}).get("delta_pct"),
        "startup_delta_pct": deltas.get("startup_ms", {}).get("delta_pct"),
        "total_delta_pct": deltas.get("total_ms", {}).get("delta_pct"),
        "wall_delta_pct": deltas.get("wall_ms", {}).get("delta_pct"),
        args.label_a: sum_a,
        args.label_b: sum_b,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\n=== Benchmark Summary ===")
    print(
        f"Verdict (in-JVM total): {verdict} "
        f"(total: {report['total_delta_pct']}%, startup/premain: {report['startup_delta_pct']}%, "
        f"class-load: {report['load_delta_pct']}%, wall: {report['wall_delta_pct']}%)"
    )
    for label, s in ((args.label_a, sum_a), (args.label_b, sum_b)):
        print(
            f"{label} ({s['jar_sha256'][:12]}): "
            f"startup {s.get('startup_ms_median')}ms [{s.get('startup_ms_min')}..{s.get('startup_ms_max')}], "
            f"load {s.get('load_ms_median')}ms [{s.get('load_ms_min')}..{s.get('load_ms_max')}], "
            f"total {s.get('total_ms_median')}ms [{s.get('total_ms_min')}..{s.get('total_ms_max')}]"
        )
    return 0 if sum_a["ok"] == args.runs and sum_b["ok"] == args.runs else 1


if __name__ == "__main__":
    raise SystemExit(main())
