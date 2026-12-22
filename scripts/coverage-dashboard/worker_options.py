"""Check how recorded test JVMs started and when the agent logged alerts."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import time

from evidence_index import millis, verified

DRIVER = Path(__file__).with_name("WorkerOptions.java")
ARMS = ("baseline", "block")
ROLES = {"gradle-test", "surefire-test", "ofbiz-test", "ant-test", "junit-platform"}


def reader_digest():
    return hashlib.sha256(DRIVER.read_bytes() + b"\0" + Path(__file__).read_bytes()).hexdigest()


def summarize(arm, rows):
    identities = {}
    unavailable = Counter()
    samples = Counter()
    for row in rows:
        if row in ("unknown", "unreadable", "conflicting"):
            unavailable[row] += 1
            continue
        pid, boot, role, agent, baseline, block, *hooks = row.split("\t")
        if role not in ROLES | {"unknown", "other"} or not {agent, baseline, block} <= {"true", "false"}:
            raise ValueError("Invalid worker launch metadata")
        identity = int(pid), int(boot)
        value = role, agent == "true", baseline == "true", block == "true"
        if identity in identities and identities[identity] != value:
            raise ValueError("Disagreeing launch metadata for the same recorded JVM")
        identities[identity] = value
        if arm == "block" and value[1:] == (True, False, True):
            for hook in hooks:
                method, _, n = hook.partition("=")
                if not method.isascii() or not method.isidentifier() or not n.isdecimal() or int(n) < 1:
                    raise ValueError("Invalid hook sample")
                samples[method] += int(n)
    workers = [v for v in identities.values() if v[0] in ROLES]
    protected = arm == "block"
    return dict(recordings=len(rows), unavailable=dict(unavailable),
                hook_samples=dict(samples),
                first_worker_ms=min((boot for (_, boot), v in identities.items() if v[0] in ROLES), default=None),
                unknown_entrypoint_jvms=sum(v[0] == "unknown" for v in identities.values()),
                other_entrypoint_jvms=sum(v[0] == "other" for v in identities.values()), worker_jvms=len(workers),
                worker_roles=dict(Counter(w[0] for w in workers)), candidate_option=sum(w[1] for w in workers),
                mismatched_workers=sum((w[1], w[2], w[3]) != (protected, not protected, protected) for w in workers))


def alert_timing(events, workers):
    """Only report time relative to an observed launch. This does not attribute an event to a process."""
    start = workers.get("first_worker_ms")
    if workers.get("mismatched_workers") or not start or start <= 0:
        return None
    before = later = unknown = 0
    for line in events:
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except ValueError:
            return None
        if not isinstance(item, dict):
            return None
        if item.get("action") != "log":
            continue
        stamp = millis(item.get("timestamp"))
        if stamp is None:
            unknown += 1
        elif stamp < start:
            before += 1
        else:
            later += 1
    if before + later + unknown:
        return dict(before=before, later=later, unknown=unknown, first_worker_ms=start)
    return None


def inspect(java, run, app, manifest, phase_digests):
    started = time.monotonic()
    paths = []
    sizes = {}
    events_file = None
    for arm in ARMS:
        name = app + "/" + arm
        digest = phase_digests[name]
        if manifest["phases"][name]["files_sha256"] != digest:
            raise ValueError("Changed phase while reading worker evidence")
        root = run / name
        index = json.loads(verified(root, "files.json", digest).read_bytes())
        if arm == "block" and "events.jsonl" in index:
            events_file = verified(root, "events.jsonl", index["events.jsonl"])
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
    result = {"baseline": summarize("baseline", rows[:cut]), "block": summarize("block", rows[cut:]),
              "reader_sha256": reader_digest(),
              "phase_sha256": {arm: phase_digests[app + "/" + arm] for arm in ARMS}}
    if events_file:
        with events_file.open("rb") as events:
            result["alert_timing"] = alert_timing(events, result["block"])
    return result
