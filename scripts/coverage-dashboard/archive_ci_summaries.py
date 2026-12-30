#!/usr/bin/env python3
"""Archive existing Actions reports and extract dated summaries and their verified observations."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from project_storage import guard_output  # noqa: E402
import report_observations  # noqa: E402

ARTIFACT = re.compile(r"vulhub-report-shard-([1-9]\d*)(?:-attempt-[1-9]\d*)?\Z")
MEMBER = re.compile(r"(\d{8}T\d{6}Z)/summary\.json\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")


def summary_member(raw, shard, head):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
        dated = [m for m in members if MEMBER.fullmatch(m.filename)]
        if len(dated) != 1:
            raise ValueError("Expected one dated runner summary per shard artifact")
        entry = dated[0]
        data = archive.read(entry)
        for m in members:
            if m.filename == "latest/summary.json" and archive.read(m) != data:
                raise ValueError("Dated summary and latest copy differ")
    report = json.loads(data)
    meta = report["meta"]
    index, total = map(int, meta["shard"].split("/"))
    commit = meta.get("git_head", "")
    if (meta["run_id"] != entry.filename.split("/")[0] or index != shard or index > total
            or not re.fullmatch(r"[a-f0-9]{7,40}", commit) or not head.startswith(commit)
            or report["counts"]["total"] != len(report["results"])):
        raise ValueError("Summary run, revision, shard or result count mismatch")
    return entry.filename, data, total


def observations(bundle, summary):
    report = json.loads(summary)
    run = report["meta"]["run_id"]
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        names = archive.namelist()
        for row in report["results"]:
            checksum = row.get("protection_sha256")
            if checksum is None:
                continue
            if not isinstance(checksum, str) or not report_observations.SHA.fullmatch(checksum):
                raise ValueError("Invalid observation reference")
            path = "observations/" + checksum + ".json"
            name = run + "/" + path
            if names.count(name) != 1:
                raise ValueError("Missing or duplicate observation member")
            data = archive.read(name)
            doc = report_observations.validate(data, checksum, run)
            if (doc["agent_sha256"] != report_observations.result_build(report["meta"], row)
                    or doc["script"] != report_observations.script_name(row["script"])):
                raise ValueError("Observation belongs to a different result")
            yield path, data


def verified_provenance(summary):
    directory = summary.parent
    proof = json.loads((directory / "provenance.json").read_bytes())
    if (directory.name != f"artifact-{proof['artifact']}-shard-{proof['shard']}"
            or directory.parent.name != str(proof["run"])
            or not re.fullmatch(r"[\w.-]+/[\w.-]+", proof["repository"])
            or not re.fullmatch("[a-f0-9]{40}", proof["head_sha"])):
        raise ValueError("Archived Actions run or shard identity mismatch")
    bundle = (directory / "report.zip").read_bytes()
    if hashlib.sha256(bundle).hexdigest() != proof["zip_sha256"]:
        raise ValueError("Archived Actions ZIP digest mismatch")
    name, data, total = summary_member(bundle, proof["shard"], proof["head_sha"])
    if (name != proof["member"] or total != proof["total_shards"] or summary.read_bytes() != data
            or hashlib.sha256(data).hexdigest() != proof["summary_sha256"]):
        raise ValueError("Archived Actions summary differs from its ZIP member")
    for relative, raw in observations(bundle, data):
        file = directory / relative
        if file.is_symlink() or file.parent.is_symlink() or not file.is_file() or file.read_bytes() != raw:
            raise ValueError("Archived observation differs from its ZIP member")
    return proof


def archived_summaries(history, run_id=None):
    files = []
    run_path = str(int(run_id)) if run_id is not None else "*"
    for summary in sorted((history / "github-actions").glob(run_path + "/artifact-*-shard-*/summary.json")):
        verified_provenance(summary)
        files.append(summary.resolve())
    return files


def retain(path, data):
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("Redirected report path")
    if path.is_file():
        if path.read_bytes() != data:
            raise ValueError(f"Conflicting existing artifact: {path}")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(data)
    Path(stream.name).replace(path)


def fetch(path):
    return subprocess.check_output(["gh", "api", path], timeout=60)


def collect(repo, run_id, head, history):
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[a-f0-9]{40}", head):
        raise ValueError("Provide the repository and a full expected commit")
    root = history / "github-actions" / str(run_id)
    guard_output(root, "history")
    prefix = f"repos/{repo}/actions"
    run = json.loads(fetch(f"{prefix}/runs/{run_id}"))
    if run["id"] != run_id or run["head_sha"] != head or run["status"] != "completed":
        raise ValueError("Unexpected or unfinished Actions run")
    snapshot = {key: run[key] for key in ("id", "head_sha", "run_attempt", "event", "status", "conclusion", "html_url")}
    retain(root / f"attempt-{run['run_attempt']}.json", (json.dumps(snapshot, indent=2) + "\n").encode())
    artifacts = []
    page = 1
    while True:
        response = json.loads(fetch(f"{prefix}/runs/{run_id}/artifacts?per_page=100&page={page}"))
        artifacts.extend(response["artifacts"])
        if len(artifacts) >= response["total_count"]:
            break
        if not response["artifacts"]:
            raise ValueError("Incomplete artifact listing")
        page += 1
    saved = []
    for item in artifacts:
        match = ARTIFACT.fullmatch(item["name"])
        if not match:
            continue
        shard = int(match[1])
        ident = item["id"]
        if (item["workflow_run"]["id"] != run_id or item["workflow_run"]["head_sha"] != head
                or not DIGEST.fullmatch(item.get("digest") or "")):
            raise ValueError("Artifact is missing its run or digest binding")
        directory = root / f"artifact-{ident}-shard-{shard}"
        bundle = directory / "report.zip"
        data = bundle.read_bytes() if bundle.is_file() else fetch(f"{prefix}/artifacts/{ident}/zip")
        if item["digest"] != "sha256:" + hashlib.sha256(data).hexdigest():
            raise ValueError(f"Artifact ZIP checksum mismatch for {ident}")
        member, summary, total = summary_member(data, shard, head)
        provenance = dict(repository=repo, run=run_id, head_sha=head, artifact=ident, artifact_name=item["name"],
                          zip_sha256=item["digest"][7:], member=member, summary_sha256=hashlib.sha256(summary).hexdigest(),
                          shard=shard, total_shards=total, url=run["html_url"])
        retain(bundle, data)
        for relative, raw in observations(data, summary):
            retain(directory / relative, raw)
        retain(directory / "provenance.json", (json.dumps(provenance, indent=2) + "\n").encode())
        retain(directory / "summary.json", summary)
        saved.append(provenance)
    if not saved:
        raise ValueError("No matching shard reports")
    return saved


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--history", type=Path, required=True)
    options = parser.parse_args()
    print(json.dumps(collect(options.repo, options.run, options.expected_head, options.history), indent=2))
