#!/usr/bin/env python3
"""Query the latest verified quick checks. JSON receipts remain the authoritative records."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from coverage_data import STATUS, VERDICTS, stamp
import layer_view
from offline_acceptance import read_bound
import project_storage
from recover_advisory_inputs import save

SCHEMA = """
PRAGMA user_version=3;
CREATE TABLE reports(candidate TEXT PRIMARY KEY, reference TEXT, pack TEXT, report TEXT, previous TEXT, seconds REAL);
CREATE TABLE cases(candidate TEXT, scenario TEXT, reference_run TEXT, reference_status TEXT,
                   behavior TEXT, replay TEXT, PRIMARY KEY(candidate, scenario)) WITHOUT ROWID;
CREATE TABLE application_pairs(candidate TEXT, scenario TEXT, run TEXT, tests INT, blocked INT, snapshot TEXT,
                               PRIMARY KEY(candidate, scenario)) WITHOUT ROWID;
CREATE TABLE application_samples(candidate TEXT, scenario TEXT, run TEXT, workload TEXT, tests INT, blocked INT,
                                 behavior TEXT, snapshot TEXT, PRIMARY KEY(candidate, scenario, run)) WITHOUT ROWID;
CREATE TABLE runner_findings(candidate TEXT, scenario TEXT, action TEXT, records INT,
                             PRIMARY KEY(candidate, scenario, action)) WITHOUT ROWID;
CREATE TABLE rule_controls(candidate TEXT, scenario TEXT, positive INT, benign INT, failed INT,
                           PRIMARY KEY(candidate, scenario)) WITHOUT ROWID;
CREATE TABLE layers(candidate TEXT, scenario TEXT, layer TEXT, status TEXT, comparisons INT, differences INT,
                    transition TEXT, prior_differences INT, PRIMARY KEY(candidate, scenario, layer)) WITHOUT ROWID;
CREATE TABLE rules(candidate TEXT, scenario TEXT, layer TEXT, rule TEXT);
CREATE INDEX by_rule ON rules(rule);
CREATE TABLE sources(candidate TEXT, scenario TEXT, layer TEXT, source TEXT, comparisons INT);
CREATE TABLE gaps(candidate TEXT, scenario TEXT, reason TEXT, occurrences INT);
CREATE TABLE classifier_inputs(pack TEXT, scenario TEXT, rule TEXT, predicate TEXT, source TEXT,
                               input_sha256 TEXT, evidence_sha256 TEXT, occurrences INT);
CREATE INDEX by_input ON classifier_inputs(input_sha256);
"""


def index_pack(db, archive, view):
    key = view["packSha"]
    base = archive / "candidates" / ("sha256-" + view["referenceSha"]) / "checks/offline-acceptance"
    pack = json.loads(read_bound(base / (key + ".json"), key))
    ext = pack.get("detectors", {})
    cases = dict(ext.get("cases", {}))
    if ext.get("unassigned"):
        cases[None] = ext["unassigned"]
    # Index metadata once per pack even when many candidates use it. Literal input values stay in the pack.
    db.executemany("INSERT INTO classifier_inputs VALUES(?,?,?,?,?,?,?,?)", (
        (key, name, rule, ext["inputs"][identity][1], source, identity, raw, count)
        for name, row in cases.items() for identity, rule, source, raw, count in row["checks"]
    ))
    return {name: row.get("run") for name, row in pack["cases"].items()}


def build(db, archive):
    db.executescript(SCHEMA)
    versions, packs = {}, {}

    def track(path):
        versions.setdefault(path, stamp(path))

    def pointers():
        return sorted(archive.glob("candidates/*/checks/offline-acceptance/latest-layers.json"))

    selected = pointers()
    if not selected:
        raise ValueError("No published quick checks")
    for pointer in selected:
        candidate, view = layer_view.read(pointer, archive, track, app_states=VERDICTS, run_states=STATUS)
        key = view["packSha"]
        if key not in packs:
            packs[key] = index_pack(db, archive, view)
        db.execute("INSERT INTO reports VALUES(?,?,?,?,?,?)",
                   (candidate, view["referenceSha"], key, view["reportSha"], view["previousSha"], view["seconds"]))
        for case, row in view["rows"].items():
            db.execute("INSERT INTO cases VALUES(?,?,?,?,?,?)", (candidate, case, packs[key][case],
                       row["referenceStatus"], row["behavior"], row["replayStatus"]))
            if case in view["measuredRuns"]:
                db.execute("INSERT INTO application_pairs VALUES(?,?,?,?,?,?)",
                           (candidate, case, view["measuredRuns"][case], row["measuredTests"], row["measuredBlocks"],
                            view["measurementsSha"]))
            for run, sample in view["measuredSamples"].get(case, {}).items():
                db.execute("INSERT INTO application_samples VALUES(?,?,?,?,?,?,?,?)",
                           (candidate, case, run, sample["workload_sha256"], sample["tests"], sample["blocked"],
                            sample["behavior"], view["measurementsSha"]))
            if "printed" in row:
                db.executemany("INSERT INTO runner_findings VALUES(?,?,?,?)",
                               ((candidate, case, action, n) for action, n in row["printed"]["actions"].items() if n))
            if "ruleControls" in row:
                controls = row["ruleControls"]
                db.execute("INSERT INTO rule_controls VALUES(?,?,?,?,?)",
                           (candidate, case, controls["positive"], controls["benign"], row["layers"]["detector"]["differences"]))
            db.executemany("INSERT INTO gaps VALUES(?,?,?,?)",
                           ((candidate, case, k, n) for k, n in row["gaps"].items()))
            for name, layer in row["layers"].items():
                db.execute("INSERT INTO layers VALUES(?,?,?,?,?,?,?,?)",
                           (candidate, case, name, layer["status"], layer["comparisons"], layer["differences"],
                            layer.get("transition"), layer.get("priorDifferences")))
                db.executemany("INSERT INTO rules VALUES(?,?,?,?)",
                               ((candidate, case, name, rule) for rule in layer["rules"]))
                db.executemany("INSERT INTO sources VALUES(?,?,?,?,?)",
                               ((candidate, case, name, k, n) for k, n in layer["sources"].items()))
    if selected != pointers() or any(stamp(p) != version for p, version in versions.items()):
        raise ValueError("Evidence changed while indexing. Retry against the new publication")
    db.commit()


def query(db, sql):
    reads = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}
    db.set_authorizer(lambda op, *_: sqlite3.SQLITE_OK if op in reads else sqlite3.SQLITE_DENY)
    db.row_factory = sqlite3.Row
    return [dict(row) for row in db.execute(sql)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=project_storage.project_path("evidence"))
    parser.add_argument("--output", type=Path, help="Optionally replace a disposable SQLite snapshot")
    parser.add_argument("--query", default="SELECT * FROM reports ORDER BY candidate", help="Read-only SQL")
    args = parser.parse_args()
    if args.output:
        project_storage.guard_output(args.output, "operations")
        if args.output.suffix != ".sqlite3" or args.output.is_symlink():
            parser.error("Use a regular .sqlite3 snapshot path")
    with closing(sqlite3.connect(":memory:")) as db:
        build(db, args.archive.resolve())
        if args.output:
            save(args.output, db.serialize())
        print(json.dumps(query(db, args.query), ensure_ascii=False))


if __name__ == "__main__":
    main()
