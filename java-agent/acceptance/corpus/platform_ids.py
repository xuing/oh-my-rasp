"""Retain and compare JUnit Platform identities independently of renderer-specific XML names."""
import base64
from collections import Counter, defaultdict
import functools
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
OUT_ENV = "OHMYRASP_CORPUS_JUNIT_IDS"


@functools.lru_cache(maxsize=1)
def built_listener():
    # Keep this invocation's binary private. Another checkout or build may replace its Gradle output.
    subprocess.run(["bash", str(HERE / "platform-listener/build.sh")], check=True)
    stage = tempfile.TemporaryDirectory(prefix="corpus-platform-listener-")
    folder = Path(stage.name)
    shutil.copyfile(HERE.parents[1] / "shared/build/libs/corpus-platform-listener.jar", folder / "listener.jar")
    shutil.copyfile(HERE / "platform-listener/init.gradle", folder / "init.gradle")
    return stage


def stage_listener(out):
    folder = Path(built_listener().name)
    (out / "junit-platform").mkdir()
    for filename, saved in (("listener.jar", "platform-listener.jar"), ("init.gradle", "platform-init.gradle")):
        shutil.copyfile(folder / filename, out / saved)
    return folder


def pack(out):
    folder = out / "junit-platform"
    if folder.is_symlink():
        raise ValueError(f"Invalid JUnit Platform recording directory: {folder}")
    if not folder.is_dir():
        return
    with tempfile.NamedTemporaryFile(dir=out, delete=False) as tmp:
        pending = Path(tmp.name)
    try:
        with zipfile.ZipFile(pending, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            for p in sorted(folder.glob("platform-*.tsv")):
                if not p.is_file() or p.is_symlink():
                    raise ValueError(f"Invalid JUnit Platform recording: {p}")
                bundle.write(p, p.name)
        pending.replace(out / "junit-platform.zip")
    finally:
        pending.unlink(missing_ok=True)


def decode(token):
    return base64.b64decode(token, validate=True).decode("utf-8")


def read_plan(stream, arm, identities, passed, directories=None):
    header = stream.readline().rstrip(b"\n").split(b"\t")
    legacy = len(header) == 4 and header[:2] == [b"plan", b"1"]
    located = len(header) == 5 and header[:2] == [b"plan", b"2"]
    if not (legacy or located) or decode(header[2]) != arm:
        raise ValueError("missing or foreign plan header")
    task = decode(header[3])
    if not task:
        raise ValueError("missing task or module")
    directory = None
    if located:
        directory = PurePosixPath(decode(header[4]))
        if not task.startswith(":") or not directory.is_absolute() or ".." in directory.parts:
            raise ValueError("invalid Gradle XML report directory")
    if directories is not None:
        directories[task].add(directory)
    rows = 0
    for line in stream:
        if not line.endswith(b"\n"):
            raise ValueError("partial record")
        fields = line.rstrip(b"\n").split(b"\t")
        if fields[0] == b"end":
            if fields != [b"end", str(rows).encode()] or stream.read(1):
                raise ValueError("incorrect final count or trailing data")
            return
        if len(fields) != 5 or fields[0] != b"event":
            raise ValueError("invalid event")
        _, uid, kind, outcome, display = fields
        if kind not in (b"test", b"container") or outcome not in (b"SUCCESSFUL", b"FAILED", b"SKIPPED", b"ABORTED"):
            raise ValueError("unknown node type or outcome")
        identity = decode(uid)
        if not identity:
            raise ValueError("missing platform ID")
        name = decode(display)
        if passed is not None and kind == b"test" and outcome == b"SUCCESSFUL":
            for segment in identity.split("/"):
                tag, sep, cls = segment.partition(":")
                if sep and tag in ("[class", "[spec", "[runner") and cls.endswith("]"):
                    passed[(task, cls[:-1], name)][identity] += 1
        identities[(task, identity, kind.decode(), outcome.decode())] += 1
        rows += 1
    raise ValueError("missing plan footer")


def report_task(report):
    parts = Path(report).parts
    for i in range(len(parts) - 2):
        if parts[i] == "target" and parts[i + 1] in ("surefire-reports", "failsafe-reports"):
            return str(Path("/work/src").joinpath(*parts[:i]))
        if parts[i:i + 2] == ("build", "test-results") and i + 3 < len(parts):
            return ":" + ":".join((*parts[:i], parts[i + 2]))
    return None


def fingerprint(counter):
    digest = hashlib.sha256()
    for key, count in sorted(counter.items()):
        digest.update(json.dumps([*key, count], ensure_ascii=True, separators=(",", ":")).encode() + b"\n")
    return digest.hexdigest()


def bind_xml(rows, passed, identities, directories=None):
    """Bind whole, indistinguishable passing XML rows to the exact multiset of native executions."""
    directories = directories or {}
    owners = defaultdict(set)
    for task, paths in directories.items():
        for path in paths:
            if path is not None:
                owners[path].add(task)
    linked = {}
    uses = Counter()
    for row, count in rows.items():
        report, suite, cls, name, outcome = row
        if outcome != "passed":
            continue
        task = report_task(report)
        folder = PurePosixPath("/work/src", report).parent
        reported = owners.get(folder)
        if reported:
            if len(reported) != 1:
                continue
            actual, = reported
            if directories[actual] != {folder} or (task != actual and None in directories.get(task, ())):
                continue
            task = actual
        elif task in directories and directories[task] != {None}:
            # A task with recorded output cannot also own XML elsewhere by path convention.
            continue
        owner = suite if suite and suite.rsplit(".", 1)[-1] == cls else cls
        candidates = passed.get((task, owner, name), {})
        if (candidates and sum(candidates.values()) == count
                and all(identities[(task, uid, "test", "SUCCESSFUL")] == n for uid, n in candidates.items())):
            linked[row] = (task, candidates)
            uses.update((task, uid) for uid in candidates)

    mapped = 0
    normalized = Counter()
    for row, count in rows.items():
        report, suite, cls, name, outcome = row
        if row in linked:
            task, candidates = linked[row]
            if all(uses[(task, uid)] == 1 for uid in candidates):
                for uid, n in candidates.items():
                    normalized[(report, suite, cls, "platform", task, uid, outcome)] += n
                mapped += count
                continue
        normalized[(report, suite, cls, "xml", name, outcome)] += count
    return {"xml_identities_sha256": fingerprint(normalized), "linked_xml_cases": mapped,
            "xml_occurrences": sum(rows.values())}


def read_observation(out, arm, xml_rows=None):
    receipt = {"state": "missing"}
    bundle = out / "junit-platform.zip"
    identities = Counter()
    if not bundle.exists():
        return receipt, identities
    passed = defaultdict(Counter) if xml_rows is not None else None
    directories = defaultdict(set)
    problems = []
    try:
        with zipfile.ZipFile(bundle) as z:
            plans = z.infolist()
            if len({p.filename for p in plans}) != len(plans):
                problems.append("duplicate plan filename")
            for plan in plans:
                try:
                    with z.open(plan) as src:
                        read_plan(src, arm, identities, passed, directories)
                except (ValueError, UnicodeError) as err:
                    problems.append(f"{plan.filename}: {err}")
    except zipfile.BadZipFile as err:
        return {"state": "incomplete", "problems": [str(err)], "plans": 0}, Counter()
    if problems:
        return {"state": "incomplete", "problems": problems, "plans": len(plans)}, Counter()
    if not plans or not identities:
        return receipt, identities
    outcomes = Counter()
    for (_, _, kind, status), count in identities.items():
        outcomes[kind + ":" + status] += count
    result = {"state": "observed", "plans": len(plans), "outcomes": dict(outcomes),
              "identities_sha256": fingerprint(identities)}
    if xml_rows is not None:
        result.update(bind_xml(xml_rows, passed, identities, directories))
    return result, identities


def observe(out, arm, xml_rows=None):
    return read_observation(out, arm, xml_rows)[0]


def compare(baseline, protected):
    if baseline.get("state") != "observed" or protected.get("state") != "observed":
        return "incomplete"
    before = baseline.get("identities_sha256")
    after = protected.get("identities_sha256")
    if not before or not after:
        return "incomplete"
    return "equal" if before == after else "different"


def outcome_counts(sample):
    """A skipped container can produce an XML testcase without a corresponding platform leaf."""
    counts = sample.get("platform_ids", {}).get("outcomes", {})
    return {
        "xml": {k: sample["tests"].get(k, 0) for k in ("passed", "failed", "skipped")},
        "platform_tests": {"passed": counts.get("test:SUCCESSFUL", 0), "failed": counts.get("test:FAILED", 0),
                           "skipped": counts.get("test:ABORTED", 0) + counts.get("test:SKIPPED", 0)},
        "platform_skipped_containers": counts.get("container:SKIPPED", 0),
        "platform_aborted_containers": counts.get("container:ABORTED", 0),
        "platform_failed_containers": counts.get("container:FAILED", 0),
    }
