"""Check candidate and arm options of recorded Gradle and Surefire test JVMs."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import time

from evidence_index import verified

DRIVER = Path(__file__).with_name("WorkerOptions.java")
ARMS = ("baseline", "block")
ROLES = {"gradle-test", "surefire-test"}


def summarize(arm, rows):
    identities = {}
    unavailable = Counter()
    for row in rows:
        if row in ("unknown", "unreadable", "conflicting"):
            unavailable[row] += 1
            continue
        pid, boot, role, agent, baseline, block = row.split("\t")
        if role not in ROLES | {"unknown", "other"} or not {agent, baseline, block} <= {"true", "false"}:
            raise ValueError("Invalid worker launch metadata")
        identity = int(pid), int(boot)
        value = role, agent == "true", baseline == "true", block == "true"
        if identity in identities and identities[identity] != value:
            raise ValueError("Disagreeing launch metadata for the same recorded JVM")
        identities[identity] = value
    workers = [v for v in identities.values() if v[0] in ROLES]
    protected = arm == "block"
    return dict(recordings=len(rows), unavailable=dict(unavailable),
                unknown_entrypoint_jvms=sum(v[0] == "unknown" for v in identities.values()),
                other_entrypoint_jvms=sum(v[0] == "other" for v in identities.values()), worker_jvms=len(workers),
                worker_roles=dict(Counter(w[0] for w in workers)), candidate_option=sum(w[1] for w in workers),
                mismatched_workers=sum((w[1], w[2], w[3]) != (protected, not protected, protected) for w in workers))


def inspect(java, run, app, manifest, phase_digests):
    started = time.monotonic()
    paths = []
    sizes = {}
    for arm in ARMS:
        name = app + "/" + arm
        digest = phase_digests[name]
        if manifest["phases"][name]["files_sha256"] != digest:
            raise ValueError("Changed phase while reading worker evidence")
        root = run / name
        index = json.loads(verified(root, "files.json", digest).read_bytes())
        selected = [verified(root, path, sha) for path, sha in sorted(index.items())
                    if path.startswith("jvm/jfr/") and path.endswith(".jfr")]
        sizes[arm] = len(selected)
        paths.extend(selected)
    rows = []
    if paths:
        deadline = 50 - (time.monotonic() - started)
        if deadline <= 0:
            raise TimeoutError("Hashing worker evidence exceeded its budget")
        proc = subprocess.run([java, "-Xmx512m", str(DRIVER), *paths], capture_output=True, text=True,
                              check=True, timeout=deadline)
        for i, line in enumerate(proc.stdout.splitlines()):
            index, row = line.split("\t", 1)
            if int(index) != i:
                raise ValueError("Unexpected recording index")
            rows.append(row)
        if len(rows) != len(paths):
            raise ValueError("Incomplete worker evidence")
    cut = sizes["baseline"]
    return {"baseline": summarize("baseline", rows[:cut]), "block": summarize("block", rows[cut:]),
            "reader_sha256": hashlib.sha256(DRIVER.read_bytes()).hexdigest(),
            "phase_sha256": {arm: phase_digests[app + "/" + arm] for arm in ARMS}}
