"""The JVM a probe starts the agent in: its Java version, and the line the agent prints once it has started."""
from __future__ import annotations

import functools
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
