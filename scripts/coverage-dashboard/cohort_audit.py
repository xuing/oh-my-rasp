#!/usr/bin/env python3
"""Refresh one candidate's formal cohort from sealed benign corpus evidence."""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from coverage_data import KEY, RUN, read_json, valid_sha, workloads

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import project_storage

sys.path.insert(0, str(HERE.parents[1] / "java-agent/acceptance/corpus"))
import evidence

SIDES = ("baseline", "block")
FIELDS = (
    "verdict",
    "baseline_tests",
    "tests",
    "new_failures",
    "lost",
    "unmatched_ids",
    "uncompared",
    "crashed_fork_arms",
    "repeated_cases_differ",
    "outcome_changes",
    "xml_occurrences",
    "detections",
    "blocked",
    "rules",
    "lines",
    "platform_identity_comparison",
    "platform_outcomes",
    "identity_basis",
)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def publish(path, raw, area):
    project_storage.guard_output(path, area)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        pending = Path(f.name)
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            pending.unlink(missing_ok=True)
            raise
    try:
        os.replace(pending, path)
    finally:
        pending.unlink(missing_ok=True)


def save(path, data):
    """Write a content-addressed file once. The caller has checked that the place is allowed."""
    if path.is_file() and path.read_bytes() == data:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(data)
    Path(stream.name).replace(path)


@contextmanager
def exclusive(path):
    project_storage.guard_output(path, "operations")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            # SMB may report conflicting byte-range locks as EACCES.
            if exc.errno not in (errno.EACCES, errno.EAGAIN):
                raise
            yield False
        else:
            yield True


class InputsChanged(ValueError):
    pass


def checked_json(root, name, sha):
    data = evidence.safe_file(root, name).read_bytes()
    if digest(data) != sha:
        raise ValueError("Selected phase metadata checksum mismatch")
    return json.loads(data)


def group_key(meta, sha, verifier, directory, apps):
    shared = {
        k: meta.get(k)
        for k in (
            "schema",
            "state",
            "apps_sha256",
            "selected_arms",
            "collector_files",
            "runtime_images",
        )
    }
    shared["phases"] = {
        k: v for k, v in meta["phases"].items() if k.partition("/")[0] in apps
    }
    if len(meta["selected_apps"]) > 1:
        # Batch completion and image exports from siblings may arrive while this
        # app is being verified. Include exactly the image receipts offline() uses.
        shared.pop("state")
        images = meta.get("runtime_images", {})
        relevant = set()
        if images:
            for pair, phase in shared["phases"].items():
                index = checked_json(
                    directory, pair + "/files.json", phase["files_sha256"]
                )
                for name in ("container.json", "summary.json"):
                    if name in index:
                        sample = checked_json(directory, pair + "/" + name, index[name])
                        relevant.add(
                            sample.get("image_manifest") or sample.get("image_id")
                        )
        shared["runtime_images"] = {k: v for k, v in images.items() if k in relevant}
    return digest(encode([1, sha, verifier, directory.name, apps, shared]))


def cached_result(path, key):
    if path.is_symlink():
        raise ValueError("Redirected verification cache")
    if path.is_file():
        try:
            saved = read_json(path)
            if saved["key"] == key and digest(encode(saved["result"])) == saved["result_sha256"]:
                return saved["result"]
        except (KeyError, TypeError, ValueError):
            pass
    return None


def cache_result(path, key, result):
    publish(path, encode(dict(key=key, result_sha256=digest(encode(result)), result=result)), "operations")


def compact_report(result):
    keys = (
        "app",
        "arm",
        "agent_sha256",
        "verdict",
        "baseline_tests",
        "tests",
        "xml_occurrences",
        "detections",
        "blocked",
        "lines",
    )
    return {
        **{k: result[k] for k in ("agent_sha256", "recomputed_from", "missing_phases")},
        "comparisons": [
            {k: r[k] for k in keys if k in r}
            for r in result["comparisons"]
            if r["arm"] == "block"
        ],
    }


class CohortAudit:
    def __init__(
        self,
        candidate,
        cohort,
        runs,
        operations,
        *,
        candidate_sha=None,
        cohort_sha=None,
        workload_file="workloads.toml",
    ):
        self.checks = candidate / "checks"
        self.ledger = self.checks / "application-set.json"
        self.jar = candidate / "ohmyrasp-agent-all.jar"
        self.workload_file = workload_file
        self.manifest = self.checks / workload_file
        if (candidate_sha is not None or cohort_sha is not None) and not (
            valid_sha(candidate_sha) and valid_sha(cohort_sha)
        ):
            raise ValueError(
                "Provide both complete candidate and cohort SHA-256 digests"
            )
        self.pins = (candidate_sha, cohort_sha)
        self.cohort, self.runs, self.operations = cohort, runs, operations

    def plan(self, prior):
        sha = evidence.sha256(self.jar)
        cohort = self.cohort.read_bytes()
        identity = sha, digest(cohort)
        if self.pins[0] is not None and identity != self.pins:
            raise ValueError(
                "Candidate or cohort does not match the explicitly selected SHA-256"
            )
        if prior is None:
            if self.pins[0] is None:
                raise ValueError(
                    "A first ledger requires explicit candidate and original cohort SHA-256 digests"
                )
        elif identity != (prior["candidate_sha256"], prior["cohort_source_sha256"]):
            raise ValueError(
                "Candidate or cohort does not match the initialized ledger"
            )
        raw = evidence.safe_file(self.checks, self.workload_file).read_bytes()
        canonical = workloads(raw)
        names = [row["app"] for row in json.loads(cohort)["applications"]]
        if (
            not names
            or len(set(names)) != len(names)
            or any(not KEY.fullmatch(n) or n not in canonical for n in names)
        ):
            raise ValueError("Invalid formal application selection")
        attempts = {n: [] for n in names}
        selected = {}
        meta_by_run = {}
        for file in sorted(self.runs.glob("*/run.json")):
            run = file.parent.name
            if not RUN.fullmatch(run):
                continue
            if file.parent.is_symlink():
                raise ValueError("Redirected run directory")
            meta = read_json(evidence.safe_file(file.parent, "run.json"))
            if meta.get("agent_sha256") != sha:
                continue
            overlap = set(meta["selected_apps"]) & attempts.keys()
            if not overlap:
                continue
            measured = evidence.safe_file(file.parent, "apps.toml").read_bytes()
            if digest(measured) != meta["apps_sha256"]:
                raise ValueError("Archived workload does not match its run")
            definitions = workloads(measured)
            for n in sorted(overlap):
                reason = None
                if definitions.get(n) != canonical[n]:
                    reason = "different-workload"
                elif not set(SIDES) <= set(meta["selected_arms"]):
                    reason = "single-arm"
                attempts[n].append(
                    dict(
                        run=run, state=meta["state"], eligible=not reason, reason=reason
                    )
                )
                if not reason:
                    # A retry is visible in attempts immediately. Keep the last completed
                    # comparison (including failures) until the new attempt finishes.
                    prior = meta_by_run.get(selected.get(n), {})
                    if (meta["state"] == "collecting" and prior.get("state") == "complete"
                            and all(prior["phases"].get(n + "/" + arm, {}).get("summary_present")
                                    for arm in SIDES)):
                        continue
                    selected[n] = run
                    meta_by_run[run] = meta
        verifier = evidence.verifier_sha256()
        worker = evidence.sha256(Path(__file__))
        keys = {
            app: group_key(meta_by_run[run], sha, verifier, self.runs / run, [app])
            for app, run in selected.items()
        }
        inputs = dict(
            candidate=sha,
            cohort=digest(cohort),
            workloads=digest(raw),
            verifier=verifier,
            worker=worker,
            rows=keys,
            attempts=digest(encode(attempts)),
            states={run: meta_by_run[run]["state"] for run in set(selected.values())},
        )
        return digest(encode(inputs)), inputs, selected, attempts, raw

    def reviewed(self, run, apps, key, inputs):
        # Reuse only a complete replay made by this worker and exact verifier on
        # these sealed inputs. Partial work survives crashes and concurrent new runs.
        cache = self.operations / "groups" / (key + ".json")
        saved = cached_result(cache, key)
        if saved is not None:
            return saved, False
        manifest = self.runs / run / "run.json"

        def current_key():
            current = read_json(manifest)
            return group_key(
                current,
                current["agent_sha256"],
                evidence.verifier_sha256(),
                self.runs / run,
                apps,
            )

        if current_key() != key:
            raise InputsChanged("Selected run changed before replay")
        try:
            result = evidence.offline(self.runs / run, apps, None)
        except (OSError, ValueError) as exc:
            if current_key() != key:
                raise InputsChanged(
                    "Selected row changed while reading its originals"
                ) from exc
            raise
        if result["agent_sha256"] != inputs["candidate"] or current_key() != key:
            raise InputsChanged("Candidate or verifier changed during replay")
        cache_result(cache, key, result)
        return result, True

    def refresh(self):
        with exclusive(self.operations / "worker.lock") as locked:
            if not locked:
                return "busy"
            started = now()
            state = self.operations / "status.json"
            try:
                prev = self.ledger.read_bytes() if self.ledger.exists() else None
                old = json.loads(prev) if prev is not None else None
                signature, inputs, selected, attempts, raw = self.plan(old)
                if (
                    old is not None
                    and not old.get("offline_review", {}).get("pending_applications")
                    and old.get("offline_review", {}).get("input_sha256") == signature
                ):
                    status = read_json(state) if state.is_file() else {}
                    if status.get("ledger_sha256") == digest(prev):
                        return "unchanged"
                publish(
                    state,
                    encode(
                        dict(
                            status="reviewing",
                            started_utc=started,
                            input_sha256=signature,
                        )
                    ),
                    "operations",
                )
                verified = {}
                recomputed = set()
                for app, run in selected.items():
                    key = inputs["rows"][app]
                    try:
                        result, fresh = self.reviewed(run, [app], key, inputs)
                    except InputsChanged:
                        if evidence.verifier_sha256() != inputs["verifier"]:
                            raise
                        continue
                    if fresh:
                        recomputed.add(run)
                    verified[app] = (key, result)

                # One publication describes a single final scan. Use a result only if its
                # exact selected row survived the scan; new or changed rows await the next tick.
                scan_started = now()
                signature, final, selected, attempts, raw = self.plan(old)
                observed = now()
                if (
                    any(
                        final[k] != inputs[k]
                        for k in (
                            "candidate",
                            "cohort",
                            "workloads",
                            "worker",
                            "verifier",
                        )
                    )
                    or (self.ledger.read_bytes() if self.ledger.exists() else None)
                    != prev
                ):
                    raise InputsChanged("Formal inputs changed during replay")
                inputs = final
                rows = {
                    n: dict(verdict="not-run", attempts=h) for n, h in attempts.items()
                }
                projections, row_receipts, cache_times = {}, {}, {}
                pending = []
                for app, run in selected.items():
                    key = inputs["rows"][app]
                    rows[app].update(run=run, verdict="incomplete")
                    checked = verified.get(app)
                    if checked is None or checked[0] != key:
                        pending.append(app)
                        continue
                    result = checked[1]
                    rows[app].update(summarize(result, [app], inputs["candidate"])[app])
                    rows[app]["batch_state"] = inputs["states"][run]
                    report = compact_report(result)
                    into = projections.setdefault(
                        run,
                        dict(
                            agent_sha256=inputs["candidate"],
                            comparisons=[],
                            missing_phases=[],
                            recomputed_from={},
                        ),
                    )
                    into["comparisons"].extend(report["comparisons"])
                    into["missing_phases"].extend(report["missing_phases"])
                    into["recomputed_from"].update(report["recomputed_from"])
                    written = datetime.fromtimestamp(
                        (self.operations / "groups" / (key + ".json")).stat().st_mtime,
                        timezone.utc,
                    ).isoformat(timespec="seconds")
                    cache_times[run] = max(written, cache_times.get(run, ""))
                    row_receipts[app] = dict(
                        run=run,
                        input_sha256=key,
                        workload_sha256=result["workload_sha256"],
                        phase_sha256=result["verified_phase_sha256"],
                        receipt_written_utc=written,
                    )
                if pending and not row_receipts:
                    raise InputsChanged("All selected rows changed during replay")
                if old is None and not any(
                    row.get("raw_junit_both")
                    and row["verdict"]
                    not in ("incomplete", "not-run", "parser-disagreement")
                    for row in rows.values()
                ):
                    raise InputsChanged(
                        "Awaiting the first independently verified formal pair for this candidate"
                    )
                finished = now()
                review = dict(
                    input_sha256=signature,
                    verifier_sha256=inputs["verifier"],
                    started_utc=started,
                    checked_utc=finished,
                    receipts=projections,
                    group_receipt_written_utc=cache_times,
                    selection_started_utc=scan_started,
                    selection_checked_utc=observed,
                    rows=row_receipts,
                    pending_applications=sorted(pending),
                )
                ledger = dict(
                    generated_utc=finished,
                    candidate_sha256=inputs["candidate"],
                    cohort_source_sha256=inputs["cohort"],
                    workload_manifest_sha256=inputs["workloads"],
                    counts=dict(Counter(r["verdict"] for r in rows.values())),
                    applications=rows,
                    offline_review=review,
                )
                history = self.checks / "cohort-history"
                publish(
                    history / ("workloads-" + inputs["workloads"] + ".toml"),
                    raw,
                    "candidates",
                )
                if prev is not None:
                    publish(
                        history / ("application-set-" + digest(prev) + ".json"),
                        prev,
                        "candidates",
                    )
                packed = encode(ledger)
                publish(self.ledger, packed, "candidates")
                publish(
                    state,
                    encode(
                        dict(
                            status="published",
                            input_sha256=signature,
                            ledger_sha256=digest(packed),
                            started_utc=started,
                            checked_utc=finished,
                            inputs=inputs,
                            groups_recomputed=len(recomputed),
                            recomputed_runs=sorted(recomputed),
                            pending_applications=sorted(pending),
                            selected_groups=len(set(selected.values())),
                        )
                    ),
                    "operations",
                )
                return "published"
            except BaseException as exc:
                publish(
                    state,
                    encode(
                        dict(
                            status="inputs-changed"
                            if isinstance(exc, InputsChanged)
                            else "failed",
                            started_utc=started,
                            checked_utc=now(),
                            error=type(exc).__name__,
                            input_sha256=locals().get("signature"),
                        )
                    ),
                    "operations",
                )
                raise


def summarize(result, names, sha):
    rows = {}
    for r in result["comparisons"]:
        if r["arm"] != "block":
            continue
        name = r["app"]
        if name not in names or name in rows:
            raise ValueError("Unexpected block comparison")
        row = {k: r[k] for k in FIELDS if k in r}
        xml = r.get("xml_display_comparison")
        if xml:
            row["xml_display_comparison"] = dict(
                verdict=xml["verdict"],
                difference_counts={
                    k: len(v) for k, v in xml.items() if isinstance(v, (dict, list))
                },
            )
        pair = [result["recomputed_from"].get(name + "/" + side, {}) for side in SIDES]
        raw = all(p.get("tests") == "JUnit XML" for p in pair)
        row.update(raw_junit_both=raw, batch_state=result["archive_state"])
        if any(v is not True for p in pair for v in p.get("agreement", {}).values()):
            row["verdict"] = "parser-disagreement"
        elif (
            not raw
            or pair[1].get("events") != "raw"
            or r.get("agent_sha256") != sha
            or not all(
                p.get("agreement", {}).get(k) is True
                for p in pair
                for k in ("test_counts_match", "test_statuses_match")
            )
            or not all(
                pair[1]["agreement"].get(k) is True
                for k in ("detection_groups_match", "jvm_starts_match")
            )
        ):
            row["verdict"] = "incomplete"
        rows[name] = row
    if set(rows) != set(names):
        raise ValueError("Missing selected application comparison")
    return rows


def add_arguments(parser):
    parser.add_argument(
        "--candidate", required=True, help="existing candidate directory key"
    )
    parser.add_argument(
        "--cohort",
        required=True,
        type=Path,
        help="original cohort source matching the initialized ledger SHA-256",
    )
    parser.add_argument(
        "--candidate-sha256", help="expected complete candidate JAR digest"
    )
    parser.add_argument(
        "--cohort-sha256", help="expected complete original cohort digest"
    )
    parser.add_argument(
        "--workload-file",
        default="workloads.toml",
        help="manifest relative to this candidate’s checks/ directory",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_arguments(parser)
    args = parser.parse_args()
    candidate = project_storage.project_path("candidates", args.candidate)
    worker = CohortAudit(
        candidate,
        args.cohort,
        project_storage.project_path("jvm"),
        project_storage.project_path("operations", "cohort-audits") / args.candidate,
        candidate_sha=args.candidate_sha256,
        cohort_sha=args.cohort_sha256,
        workload_file=args.workload_file,
    )
    try:
        print(worker.refresh(), flush=True)
    except InputsChanged as exc:
        print(str(exc), flush=True)


if __name__ == "__main__":
    main()
