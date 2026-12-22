#!/usr/bin/env python3
"""Verify stored normal application comparisons once for both the dashboard and the cohort report."""
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
import json
from pathlib import Path
import time

from cohort_audit import (InputsChanged, SIDES, cache_result, cached_result, digest, encode,
                          evidence, exclusive, group_key, project_storage, read_json)
from coverage_data import KEY, RUN, valid_sha


@dataclass(frozen=True)
class Pair:
    folder: Path
    app: str
    build: str
    verifier: str
    manifest: str

    def check(self):
        raw = evidence.safe_file(self.folder, "run.json").read_bytes()
        if digest(raw) != self.manifest or evidence.verifier_sha256() != self.verifier:
            raise InputsChanged("Application manifest or verifier changed")
        return json.loads(raw)


def pairs(store, build):
    """Include supplementary pairs, which receive separate receipts and never substitute for a full run."""
    verifier = evidence.verifier_sha256()
    for path in sorted(store.glob("*/run.json")):
        folder = path.parent
        if not RUN.fullmatch(folder.name):
            continue
        if folder.is_symlink():
            raise ValueError("Redirected application archive")
        raw = evidence.safe_file(folder, "run.json").read_bytes()
        meta = json.loads(raw)
        if (meta.get("state") != "complete" or meta.get("agent_sha256") != build
                or not set(SIDES) <= set(meta["selected_arms"])):
            continue
        apps = meta["selected_apps"]
        if len(set(apps)) != len(apps) or not all(KEY.fullmatch(app) for app in apps):
            raise ValueError("Invalid application selection")
        for app in apps:
            if (folder / app).is_symlink():
                raise ValueError("Redirected comparison directory")
            yield Pair(folder, app, build, verifier, digest(raw))


def recorded(pair, meta):
    path = pair.folder / pair.app / ("verification." + pair.verifier + ".json")
    if path.is_symlink():
        raise ValueError("Redirected verification receipt")
    if not path.is_file():
        return None
    row = read_json(path)
    if (row["schema"] != 1 or row["run"] != pair.folder.name or row["app"] != pair.app
            or row["candidate_sha256"] != pair.build or row["verifier_sha256"] != pair.verifier
            or row["workload_sha256"] != meta["apps_sha256"] or row["replay_status"] != "consistent"
            or row["phase_sha256"] != {
                arm: meta["phases"][pair.app + "/" + arm]["files_sha256"] for arm in SIDES}):
        raise ValueError("Receipt does not match the measured pair")
    result = row["result"]
    # The runner writes a pair receipt before closing the surrounding batch.
    # Only its state may advance. The final comparison still has to match byte for byte.
    if result.get("archive_state") == "collecting" and meta["state"] == "complete":
        result = dict(result, archive_state="complete")
    return result


def verify(pair, operations, force):
    start = time.monotonic()
    meta = pair.check()
    key = group_key(meta, pair.build, pair.verifier, pair.folder, [pair.app])
    cache = operations / "groups" / (key + ".json")
    previous = recorded(pair, meta)
    saved = cached_result(cache, key)
    if previous is None:
        # This also runs the full raw verifier. Its result is the input to the cohort report.
        receipt = evidence.publish_pair(pair.folder, pair.app)
        if receipt["verifier_sha256"] != pair.verifier or receipt["replay_status"] != "consistent":
            raise ValueError("Pair failed the raw evidence checks")
        result, status = receipt["result"], "published"
    elif force or saved is None or encode(saved) != encode(previous):
        result = evidence.offline(pair.folder, [pair.app], None)
        if encode(result) != encode(previous):
            raise ValueError("Raw result differs from the recorded comparison")
        status = "verified"
    else:
        result, status = saved, "reused"
    if (result.get("agent_sha256") != pair.build or result.get("archive_state") != "complete"
            or result.get("workload_sha256") != meta["apps_sha256"] or any(
                result["verified_phase_sha256"].get(pair.app + "/" + side) !=
                meta["phases"][pair.app + "/" + side]["files_sha256"] for side in SIDES)):
        raise ValueError("Result does not cover both phases of the selected build")
    pair.check()
    if saved is None or encode(result) != encode(saved):
        cache_result(cache, key, result)
    return dict(run=pair.folder.name, app=pair.app, status=status,
                seconds=round(time.monotonic() - start, 3), result_sha256=digest(encode(result)))


def refresh(project, build, jobs, force=False):
    start = time.monotonic()
    if not valid_sha(build) or jobs < 1:
        raise ValueError("Expected a build SHA-256 and positive worker count")
    if project.resolve() != project:
        raise ValueError("Redirected project folder")
    store = project / "evidence/jvm-evidence"
    operations = project / "operations/cohort-audits" / ("sha256-" + build)
    if not store.is_dir() or store.resolve() != store or operations.resolve() != operations:
        raise ValueError("Missing archive or redirected output")
    project_storage.guard_output(store, "jvm")
    project_storage.guard_output(operations, "operations")
    with exclusive(operations / "worker.lock") as locked:
        if not locked:
            raise ValueError("Another audit is using this build")
        selection = list(pairs(store, build))
        if not selection:
            raise ValueError("No completed application pairs for this build")
        # The corpus parser temporarily sets module globals, so use processes rather than threads.
        if jobs == 1:
            results = [verify(pair, operations, force) for pair in selection]
        else:
            with ProcessPoolExecutor(max_workers=min(jobs, len(selection))) as pool:
                submitted = {pool.submit(verify, pair, operations, force): pair for pair in selection}
                results = []
                for task in as_completed(submitted):
                    try:
                        results.append(task.result())
                    except Exception as exc:
                        pair = submitted[task]
                        raise ValueError(f"Failed to verify {pair.folder.name}/{pair.app}") from exc
        for pair in selection:
            pair.check()
        return dict(build=build, verifier=selection[0].verifier, pairs=len(selection),
                    seconds=round(time.monotonic() - start, 3),
                    results=sorted(results, key=lambda r: (r["run"], r["app"])))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=project_storage.project_path("jvm").parents[1],
                        help="Shared project directory containing evidence/ and operations/")
    parser.add_argument("--build", required=True, help="Full SHA-256 of the measured Java package")
    parser.add_argument("--jobs", type=int, default=1, help="Number of independent verification processes")
    parser.add_argument("--force", action="store_true", help="Re-read original files even for unchanged pairs")
    args = parser.parse_args()
    print(json.dumps(refresh(args.project.absolute(), args.build, args.jobs, args.force), sort_keys=True))
