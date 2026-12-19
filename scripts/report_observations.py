"""Bind existing, content-addressed defensive observations to the matching report rows."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path


SHA = re.compile(r"[a-f0-9]{64}\Z")
FIELDS = {"schema", "run_id", "agent_sha256", "script", "script_sha256", "baseline_confirmed",
          "protected_step_completed", "events_complete", "events", "prevented"}


def script_name(value: str) -> str:
    return value.removeprefix("java-agent/acceptance/").removeprefix("vulhub/")


def result_build(meta: dict, row: dict) -> str | None:
    """A per-result build may fill in a missing report build but must never contradict it."""
    if ("agent_sha256" in meta and "agent_sha256" in row
            and meta["agent_sha256"] != row["agent_sha256"]):
        raise ValueError("Conflicting agent builds in the same report")
    return row.get("agent_sha256", meta.get("agent_sha256"))


def validate(raw: bytes, digest: str, run: str) -> dict:
    """Only the portable result fields belong here. The dashboard checks the rule and source revision."""
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Observation digest mismatch")
    doc = json.loads(raw)
    if (not isinstance(doc, dict) or set(doc) != FIELDS
            or type(doc["schema"]) is not int or doc["schema"] != 1 or doc["run_id"] != run
            or not isinstance(doc["script"], str) or not doc["script"]
            or not all(isinstance(doc[k], str) and SHA.fullmatch(doc[k]) for k in ("agent_sha256", "script_sha256"))
            or not all(doc[k] is True for k in ("baseline_confirmed", "protected_step_completed", "events_complete"))
            or type(doc["prevented"]) is not bool or not isinstance(doc["events"], list)):
        raise ValueError("Invalid observation scope")
    for event in doc["events"]:
        if (not isinstance(event, dict) or set(event) != {"algorithm", "action", "phase"}
                or event["phase"] != "test" or event["action"] not in ("log", "monitor", "block")
                or not isinstance(event["algorithm"], str) or not re.fullmatch(r"[A-Za-z0-9_.+-]+", event["algorithm"])):
            raise ValueError("Invalid observation event")
    if any(event["action"] == "block" for event in doc["events"]) != doc["prevented"]:
        raise ValueError("Block event and observed outcome disagree")
    return doc


def attach(directory: Path, meta: dict, rows: list[dict]) -> None:
    folder = directory / "observations"
    if folder.is_symlink():
        raise ValueError("Redirected observation directory")
    if not folder.exists():
        return
    measured = {}
    for path in folder.glob("*.json"):
        if path.is_symlink() or not path.is_file() or not SHA.fullmatch(path.stem):
            raise ValueError("Unexpected observation file")
        doc = validate(path.read_bytes(), path.stem, meta["run_id"])
        if doc["script"] in measured:
            raise ValueError("Multiple observations for one test")
        measured[doc["script"]] = doc["agent_sha256"], path.stem
    for row in rows:
        result = measured.get(script_name(row["script"]))
        if not result or row["status"] not in ("passed", "failed"):
            continue
        build, digest = result
        if (("agent_sha256" in meta or "agent_sha256" in row) and result_build(meta, row) != build):
            raise ValueError("Observation refers to another build")
        if row.get("protection_sha256", digest) != digest:
            raise ValueError("Observation conflicts with an existing result")
        row.update(agent_sha256=build, protection_sha256=digest)
