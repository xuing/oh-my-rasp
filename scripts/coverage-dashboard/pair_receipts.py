"""Read only the scoped, public metadata in the runner's application verification receipts."""

import datetime as dt
import hashlib
import importlib.util
import json
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


DIGEST = re.compile(r"[0-9a-f]{64}\Z")
VERSIONED = re.compile(r"verification\.([0-9a-f]{64})\.json\Z")
SIDES = ("baseline", "block")


def is_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def verifier_function(corpus_dir):
    spec = importlib.util.spec_from_file_location(
        "coverage_pair_verifier", corpus_dir / "evidence.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, "verifier_sha256", None)


def receipt_paths(manifests):
    def find(manifest):
        return [path for path in manifest.parent.glob("*/verification*.json")
                if path.name == "verification.json" or VERSIONED.fullmatch(path.name)]

    # A receipt may arrive after the run has finished. Check each directory,
    # including old runs, without serializing round trips to the archive.
    with ThreadPoolExecutor(max_workers=8) as pool:
        return sorted(path for paths in pool.map(find, manifests) for path in paths)


def empty_junit_archive(phase_dir, metadata):
    """Bind an empty archive to the sealed phase, including the exact ZIP bytes."""
    if type(metadata.get("junit_xml")) is not int or metadata["junit_xml"] != 0:
        return False
    return sealed_junit_archive(phase_dir, metadata)


def sealed_junit_archive(phase_dir, metadata):
    count = metadata.get("junit_xml")
    if type(count) is not int or count < 0:
        return False
    index = phase_dir / "files.json"
    archive = phase_dir / "junit.zip"
    if phase_dir.is_symlink() or index.is_symlink() or archive.is_symlink():
        return False
    try:
        raw = index.read_bytes()
        if hashlib.sha256(raw).hexdigest() != metadata.get("files_sha256"):
            return False
        expected = json.loads(raw).get("junit.zip")
        if not is_digest(expected):
            return False
        with archive.open("rb") as stream, zipfile.ZipFile(stream) as zipped:
            if len(zipped.infolist()) != count or any(
                not f.filename.endswith(".xml") for f in zipped.infolist()
            ):
                return False
            stream.seek(0)
            return hashlib.file_digest(stream, "sha256").hexdigest() == expected
    except (OSError, zipfile.BadZipFile, ValueError, AttributeError):
        return False


def bound_receipt(path, manifest, app, project):
    """Bind both layers of the receipt to this app's immutable inputs. The batch may progress."""
    try:
        return _bound_receipt(path, manifest, app, project)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def _bound_receipt(path, manifest, app, project):
    run_dir = path.parent.parent
    if path.parent.name != app or path.is_symlink() or path.parent.is_symlink():
        return None
    payload = json.loads(path.read_bytes())
    sha = manifest["agent_sha256"]
    workload = manifest["apps_sha256"]
    verifier = payload["verifier_sha256"]
    versioned = VERSIONED.fullmatch(path.name)
    if (
        type(payload["schema"]) is not int
        or payload["schema"] != 1
        or payload["run"] != run_dir.name
        or payload["app"] != app
        or not is_digest(sha)
        or payload["candidate_sha256"] != sha
        or not is_digest(workload)
        or payload["workload_sha256"] != workload
        or not is_digest(verifier)
        or (versioned and versioned[1] != verifier)
        or (path.name != "verification.json" and not versioned)
    ):
        return None
    checked = dt.datetime.fromisoformat(payload["checked_utc"])
    if checked.tzinfo is None or checked.utcoffset() != dt.timedelta(0):
        return None

    phases = {arm: manifest["phases"][app + "/" + arm] for arm in SIDES}
    digests = {arm: info["files_sha256"] for arm, info in phases.items()}
    if (
        not all(info.get("summary_present") is True for info in phases.values())
        or not all(is_digest(value) for value in digests.values())
        or payload["phase_sha256"] != digests
    ):
        return None

    result = payload["result"]
    verified = result["verified_phase_sha256"]
    provenance = result["recomputed_from"]
    comparisons = result["comparisons"]
    allowed = {app + "/" + arm for arm in (*SIDES, "monitor", "prepare")}
    if (
        result.get("agent_sha256") != sha
        or result.get("workload_sha256") != workload
        or result.get("archive_state") not in ("complete", "collecting", "interrupted")
        or not isinstance(verified, dict)
        or not set(verified) <= allowed
        or any(verified.get(app + "/" + a) != h for a, h in digests.items())
        or not isinstance(provenance, dict)
        or not set(provenance) <= allowed
        or not isinstance(result.get("missing_phases"), list)
        or any(pair not in allowed for pair in result["missing_phases"])
        or not isinstance(comparisons, list)
        or any(
            r.get("app") != app or r.get("arm") not in ("block", "monitor")
            for r in comparisons
        )
        or sum(r.get("arm") == "block" for r in comparisons) != 1
    ):
        return None

    for arm, digest in digests.items():
        pair = app + "/" + arm
        info = provenance[pair]
        checks = info["agreement"]
        if (
            pair in result["missing_phases"]
            or not isinstance(checks, dict)
            or any(type(v) is not bool for v in checks.values())
            or info.get("tests")
            not in ("JUnit XML", "empty JUnit archive", "saved statuses")
            or info.get("events") not in ("raw", "saved summary")
        ):
            return None
        index_path = run_dir / pair / "files.json"
        if index_path.is_symlink() or index_path.parent.is_symlink():
            return None
        raw = index_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            return None
        files = json.loads(raw)
        needed = ["tests.json", "summary.json"]
        if info["tests"] == "JUnit XML":
            if (
                type(phases[arm].get("junit_xml")) is not int
                or phases[arm]["junit_xml"] < 1
            ):
                return None
            needed.append("junit.zip")
        elif info["tests"] == "empty JUnit archive" and not empty_junit_archive(
            index_path.parent, phases[arm]
        ):
            return None
        if info["events"] == "raw":
            needed.append("events.jsonl")
        for key in needed:
            artifact = index_path.parent / key
            if (
                not is_digest(files.get(key))
                or artifact.is_symlink()
                or not artifact.is_file()
            ):
                return None

    row = project(result, sha).get(app)
    if row is not None:
        row["checked"] = checked.isoformat(timespec="microseconds")
        row["verifier"] = verifier
        parsed = next(r for r in comparisons if r["arm"] == "block")
        ids = parsed.get("platform_identity_comparison")
        row["native"] = (
            ids
            if ids in ("equal", "different", "incomplete", "different-listener")
            else ""
        )
        xml = parsed.get("xml_display_comparison") or {}
        row["xml"] = xml.get("verdict") if isinstance(xml.get("verdict"), str) else ""
    return row


def select(paths, manifest, app, current, project, totals):
    """Prefer the reader's verifier and the newest bound receipt's check time, never filesystem mtime."""
    versions = {}
    rejected = 0
    for path in paths:
        record = bound_receipt(path, manifest, app, project)
        if record is None:
            rejected += 1
            continue
        if (
            tuple(
                record[k]
                for k in ("baselineTests", "tests", "events", "blocks", "starts")
            )
            != totals
        ):
            record["conflict"] = True
        version = record["verifier"]
        prior = versions.get(version)
        if prior is None or prior["checked"] < record["checked"]:
            versions[version] = record
        elif prior["checked"] == record["checked"] and prior != record:
            # Compare the formal claims separately from the optional counts.
            disputed = prior.pop("xmlCountsDisputed", False)
            if prior.get("xmlOccurrences") != record.get("xmlOccurrences"):
                prior.pop("xmlOccurrences", None)
                record.pop("xmlOccurrences", None)
                disputed = True
            if prior != record:
                prior["conflict"] = True
            if disputed:
                prior["xmlCountsDisputed"] = True
    chosen = versions.pop(current, None)
    history = [
        {
            "verifier": r["verifier"],
            "checked": r["checked"],
            "verdict": r["verdict"],
            "conflict": r.get("conflict", False),
            "arms": r["arms"],
        }
        for r in sorted(versions.values(), key=lambda r: r["checked"], reverse=True)
    ]
    return chosen, history, rejected
