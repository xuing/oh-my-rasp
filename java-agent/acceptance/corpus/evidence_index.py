#!/usr/bin/env python3
"""Rebuild the read-only SQLite catalog from local JVM evidence files."""
import argparse
import contextlib
import datetime
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile

from evidence import runtime_image_receipt, safe_file, sha256
from platform_ids import read_observation


SCHEMA_VERSION = 5
SCHEMA = f"""
PRAGMA user_version={SCHEMA_VERSION};
CREATE TABLE runs (run TEXT PRIMARY KEY, created_utc TEXT, state TEXT, historical INTEGER,
                   agent_sha256 TEXT, runner_head TEXT, jfr_requested INTEGER, manifest_sha256 TEXT, label TEXT);
CREATE TABLE runtime_images (run TEXT, image_key TEXT, image_id TEXT, bytes INTEGER, tar_sha256 TEXT,
                            PRIMARY KEY(run,image_key)) WITHOUT ROWID;
CREATE TABLE phases (run TEXT, app TEXT, arm TEXT, ref TEXT, image_manifest TEXT, exit_code INTEGER,
                     timed_out INTEGER, seconds REAL, tests INTEGER, passed INTEGER, failed INTEGER,
                     skipped INTEGER, jvm_starts INTEGER, events INTEGER, blocks INTEGER, junit_xml INTEGER,
                     sampled_jvms INTEGER, jfr_files INTEGER, PRIMARY KEY(run,app,arm)) WITHOUT ROWID;
CREATE TABLE test_cases (run TEXT, app TEXT, arm TEXT, test_id TEXT, outcome TEXT,
                         PRIMARY KEY(run,app,arm,test_id)) WITHOUT ROWID;
CREATE TABLE platform_receipts (run TEXT, app TEXT, arm TEXT, state TEXT, plans INTEGER, identities_sha256 TEXT,
                                PRIMARY KEY(run,app,arm)) WITHOUT ROWID;
CREATE TABLE platform_cases (run TEXT, app TEXT, arm TEXT, task TEXT, test_id TEXT, node_type TEXT,
                             outcome TEXT, occurrences INTEGER, PRIMARY KEY(run,app,arm,task,test_id,node_type,outcome)) WITHOUT ROWID;
CREATE TABLE events (run TEXT, app TEXT, arm TEXT, line INTEGER, timestamp_raw TEXT, timestamp_ms INTEGER, kind TEXT,
                     event TEXT, algorithm TEXT, action TEXT, hook TEXT, decision_basis TEXT, java_version TEXT,
                     PRIMARY KEY(run,app,arm,line)) WITHOUT ROWID;
CREATE TABLE files (run TEXT, app TEXT, arm TEXT, path TEXT, sha256 TEXT,
                    PRIMARY KEY(run,app,arm,path)) WITHOUT ROWID;
CREATE TABLE open_archives (run TEXT, app TEXT, arm TEXT, process_key TEXT, location TEXT, status TEXT, sha256 TEXT,
                            PRIMARY KEY(run,app,arm,process_key,location)) WITHOUT ROWID;
CREATE TABLE classpath (run TEXT, app TEXT, arm TEXT, location TEXT, status TEXT, sha256 TEXT,
                        PRIMARY KEY(run,app,arm,location)) WITHOUT ROWID;
CREATE TABLE jvms (run TEXT, app TEXT, arm TEXT, process_key TEXT, executable TEXT, java_version TEXT, vendor TEXT, jdk_release TEXT,
                   PRIMARY KEY(run,app,arm,process_key)) WITHOUT ROWID;
CREATE TABLE samples (run TEXT, app TEXT, arm TEXT, process_key TEXT, time_epoch_s INTEGER, ppid INTEGER,
                      threads INTEGER, rss_kib INTEGER, high_water_kib INTEGER, user_ticks INTEGER,
                      system_ticks INTEGER, minor_faults INTEGER, major_faults INTEGER);
CREATE INDEX events_by_rule ON events(algorithm,action);
CREATE INDEX test_history ON test_cases(app,test_id);
CREATE INDEX files_by_hash ON files(sha256);
CREATE INDEX samples_by_jvm ON samples(run,app,arm,process_key,time_epoch_s);
"""


def verified(root, name, digest):
    f = safe_file(root, name)
    if sha256(f) != digest:
        raise ValueError(f"Checksum mismatch: {f}")
    return f


def millis(value):
    if isinstance(value, int) and value >= 10**12:
        return value
    if isinstance(value, str):
        try:
            stamp = datetime.datetime.fromisoformat(value)
            if stamp.tzinfo:
                return int(stamp.timestamp() * 1000)
        except ValueError:
            pass
    return None


def ingest(db, run_dir, raw):
    info = json.loads(raw)
    if info["schema"] != 1:
        raise ValueError(f"Unsupported schema in {run_dir}")
    run = run_dir.name
    db.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?)",
               (run, info.get("created_utc", run.split("-", 1)[0]), info["state"], info["historical"],
                info["agent_sha256"], info.get("runner_head"), info["jfr_requested"], hashlib.sha256(raw).hexdigest(), info.get("label")))
    for image_key, digest in info.get("runtime_images", {}).items():
        _, data = runtime_image_receipt(run_dir.parent, image_key, digest)
        db.execute("INSERT INTO runtime_images VALUES (?,?,?,?,?)",
                   (run, image_key, data["image_id"], data["bytes"], data["sha256"]))
    for pair, receipt in info["phases"].items():
        app, arm = pair.split("/")
        key = (run, app, arm)
        phase = run_dir / pair
        index = json.loads(verified(run_dir, pair + "/files.json", receipt["files_sha256"]).read_bytes())
        db.executemany("INSERT INTO files VALUES (?,?,?,?,?)", ((*key, f, h) for f, h in index.items()))

        def doc(name):
            return json.loads(verified(phase, name, index[name]).read_bytes()) if name in index else {}

        sample = doc("summary.json")
        tc = sample.get("tests", {})
        container = doc("container.json")
        timings = container.get("state", {})
        groups = sample.get("detections", [])
        db.execute("INSERT INTO phases VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (*key, sample.get("ref"), sample.get("image_manifest", container.get("image_manifest")),
                    sample.get("exit_code", timings.get("ExitCode")), sample.get("timed_out"), sample.get("seconds"),
                    tc.get("total"), tc.get("passed"), tc.get("failed"), tc.get("skipped"),
                    sum(sample.get("agent", {}).get("starts", {}).values()) if sample else None,
                    sum(g["count"] for g in groups) if sample else None,
                    sum(g["count"] for g in groups if g["action"] == "block") if sample else None,
                    receipt["junit_xml"], receipt["sampled_processes"], receipt["jfr_files"]))
        db.executemany("INSERT INTO test_cases VALUES (?,?,?,?,?)",
                       ((*key, case, status) for case, status in doc("tests.json").items()))
        if "junit-platform.zip" in index:
            verified(phase, "junit-platform.zip", index["junit-platform.zip"])
            observed, cases = read_observation(phase, arm)
            saved = sample.get("platform_ids", {})
            if saved and (saved.get("state"), saved.get("identities_sha256")) != (
                    observed["state"], observed.get("identities_sha256")):
                raise ValueError(f"JUnit Platform receipt disagrees with raw events: {phase}")
            db.execute("INSERT INTO platform_receipts VALUES (?,?,?,?,?,?)",
                       (*key, observed["state"], observed.get("plans", 0), observed.get("identities_sha256")))
            db.executemany("INSERT INTO platform_cases VALUES (?,?,?,?,?,?,?,?)",
                           ((*key, *identity, count) for identity, count in cases.items()))
        inventory = doc("classpath.json")
        db.executemany("INSERT INTO open_archives VALUES (?,?,?,?,?,?,?)",
                       ((*key, proc, location, item["status"], item.get("sha256"))
                        for location, item in inventory.get("open_archives", {}).items() for proc in item["processes"]))
        db.executemany("INSERT INTO classpath VALUES (?,?,?,?,?,?)",
                       ((*key, loc, item["status"], item.get("sha256"))
                        for loc, item in inventory.get("entries", {}).items()))
        if "events.jsonl" in index:
            with verified(phase, "events.jsonl", index["events.jsonl"]).open(encoding="utf-8", errors="replace") as f:
                for number, line in enumerate(f, 1):
                    if not line.strip():
                        continue
                    try:
                        e = json.loads(line)
                    except ValueError:
                        e = None
                    if not isinstance(e, dict):
                        e = {"kind": "malformed"}
                    details = e.get("details")
                    basis = details.get("decision_basis") if isinstance(details, dict) else None
                    values = [e.get("timestamp"), millis(e.get("timestamp")), *(e.get(k) for k in
                              ("kind", "event", "algorithm", "action", "hook"))]
                    db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (*key, number, *(v if isinstance(v, (str, int, float)) else None for v in values),
                                basis if isinstance(basis, str) else None, e.get("java_version")))

        for name in index:
            path = Path(name)
            if len(path.parts) != 3 or path.parts[0] != "jvm" or path.name != "executable":
                continue
            process = path.parts[1]
            folder = path.parent
            exe = verified(phase, name, index[name]).read_text(errors="replace").strip()
            release = (folder / "jdk-release").as_posix()
            jdk = verified(phase, release, index[release]).read_text(errors="replace") if release in index else None
            props = dict(line.split("=", 1) for line in (jdk or "").splitlines() if "=" in line)
            db.execute("INSERT INTO jvms VALUES (?,?,?,?,?,?,?,?)",
                       (*key, process, exe, props.get("JAVA_VERSION", "").strip('"') or None,
                        props.get("IMPLEMENTOR", "").strip('"') or None, jdk))
            samples = (folder / "samples").as_posix()
            if samples not in index:
                continue
            for line in verified(phase, samples, index[samples]).read_text(errors="replace").splitlines():
                fields = line.split()
                if not fields or not fields[0].isdigit():
                    continue
                metrics = dict(v.split(":", 1) for v in fields[1:] if ":" in v)
                db.execute("INSERT INTO samples VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (*key, process, int(fields[0]), *(int(metrics[k]) if metrics.get(k, "").isdigit() else None
                                                           for k in ("PPid", "Threads", "VmRSS", "VmHWM", "UserTicks", "SystemTicks", "MinorFaults", "MajorFaults"))))


TABLES = ("runs", "runtime_images", "phases", "test_cases", "platform_receipts", "platform_cases", "events", "files", "classpath", "open_archives", "jvms", "samples")


def catalog_counts(db):
    return {table: db.execute("SELECT count(*) FROM " + table).fetchone()[0] for table in TABLES}


def build_snapshot(root, path, manifests, cached):
    if cached:
        shutil.copyfile(root / "index.sqlite3", path)
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        if not cached:
            db.executescript(SCHEMA)
        for run in sorted(set(manifests) | set(cached)):
            raw = manifests.get(run)
            if raw is not None and cached.get(run) == hashlib.sha256(raw).hexdigest():
                continue
            if run in cached:
                for table in TABLES:
                    db.execute("DELETE FROM " + table + " WHERE run=?", (run,))
            if raw is not None:
                ingest(db, root / run, raw)
        return catalog_counts(db)


def refresh(root, rebuild=False):
    root = root.resolve(strict=True)
    published = root / "index.sqlite3"
    with (root / ".index.lock").open("a") as lock, contextlib.ExitStack() as staging:
        fcntl.flock(lock, fcntl.LOCK_EX)
        manifests = {p.parent.name: p.read_bytes() for p in root.glob("*/run.json")}
        cached = {}
        if published.exists():
            with contextlib.closing(sqlite3.connect(published.as_uri() + "?mode=ro&immutable=1", uri=True)) as old:
                version = old.execute("PRAGMA user_version").fetchone()[0]
                if version > SCHEMA_VERSION:
                    raise ValueError(f"Index schema {version} is newer than this indexer")
                if not rebuild and version == SCHEMA_VERSION:
                    cached = dict(old.execute("SELECT run, manifest_sha256 FROM runs"))
                    if cached == {k: hashlib.sha256(v).hexdigest() for k, v in manifests.items()}:
                        return catalog_counts(old)

        def build_in(parent):
            directory = staging.enter_context(tempfile.TemporaryDirectory(dir=parent, prefix="rasp-index-"))
            path = Path(directory) / "index.sqlite3"
            return path, build_snapshot(root, path, manifests, cached)

        try:
            path, counts = build_in(None)
        except (OSError, sqlite3.OperationalError) as error:
            # A tmpfs can reject this user's writes while statvfs still reports free space.
            no_space = (getattr(error, "errno", None) in (errno.EDQUOT, errno.ENOSPC)
                        or getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL)
            alternative = Path("/var/tmp")
            if not no_space or not alternative.is_dir() or alternative.resolve() == Path(tempfile.gettempdir()).resolve():
                raise
            staging.close()
            path, counts = build_in(alternative)
        with tempfile.NamedTemporaryFile(dir=root, prefix=".index-", delete=False) as f:
            pending = Path(f.name)
        try:
            shutil.copyfile(path, pending)
            os.replace(pending, published)
        finally:
            pending.unlink(missing_ok=True)
    return counts


def rebuild(root):
    return refresh(root, rebuild=True)


def query(root, sql):
    uri = (root.resolve() / "index.sqlite3").as_uri() + "?mode=ro&immutable=1"
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        allowed = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}
        db.set_authorizer(lambda op, *_: sqlite3.SQLITE_OK if op in allowed else sqlite3.SQLITE_DENY)
        db.row_factory = sqlite3.Row
        for row in db.execute(sql):
            print(json.dumps(dict(row), ensure_ascii=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive_dir", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rebuild", action="store_true", help="ignore any existing index and rebuild from files")
    mode.add_argument("--query", help="read the published snapshot and print one JSON object per row")
    args = parser.parse_args()
    try:
        if args.query:
            query(args.archive_dir, args.query)
        else:
            print(json.dumps(rebuild(args.archive_dir) if args.rebuild else refresh(args.archive_dir), indent=2))
    except (OSError, ValueError, KeyError, sqlite3.Error) as err:
        parser.exit(2, f"evidence index: {err}\n")
