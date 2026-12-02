"""Measurements shared by the Spring application replays."""
import json
import math


def latency_summary(samples):
    samples = sorted(samples)
    return {"requests": len(samples),
            **{f"p{p}_ms": samples[math.ceil(len(samples) * p / 100) - 1] for p in (50, 95, 99)}}


def verify_block_mode(log):
    events = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    if not any(e.get("event", "").endswith("-agent-start") and e.get("startup_mode") == "block"
               for e in events):
        raise RuntimeError("agent spool has no block-mode startup receipt")
    detections = [e["algorithm"] for e in events if e.get("algorithm")]
    if detections:
        raise RuntimeError(f"normal traffic produced detections: {detections}")
