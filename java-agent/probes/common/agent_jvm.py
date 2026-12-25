"""The JVM a probe starts the agent in: its Java version, the line the agent prints once it has started, and where the agent failed."""
from __future__ import annotations

import functools
import json
from pathlib import Path
import re
import subprocess

STARTED = "[OHMYRASP] agent started with ASM transformer"


@functools.lru_cache(maxsize=None)
def java_major(java: str = "java") -> int:
    """The Java version of `java`: 8, 11, 17 and so on."""
    text = subprocess.run([java, "-version"], capture_output=True, text=True, check=True).stderr
    version = re.search(r'version "([^"]+)"', text)[1]
    return int(version.split(".")[1] if version.startswith("1.") else re.match(r"\d+", version)[0])


def starts(output: str) -> int:
    """How many times an agent reports in a JVM's output that it started."""
    return sum(line.startswith(STARTED) for line in output.splitlines())


def own_failures(log: Path) -> list[str]:
    """Where the agent itself failed, as its log says. The program went on, but nobody checked what it did there."""
    lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    events = [json.loads(line) for line in lines if '"diagnostic":"hook_failure"' in line]
    return [f"{event['hook']}: {event['exception']} at {event['at']}" for event in events if event["kind"] == "diagnostic"]
