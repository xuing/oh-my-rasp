"""Read scoped, already-recorded outcomes. No runner log text or event detail is published."""
from hashlib import sha256
import json
import re


def read(directory, checksum, *, run, build, script, source, aliases):
    """Only the measured step may establish a detected, blocked or missed result."""
    if not isinstance(checksum, str) or not re.fullmatch("[0-9a-f]{64}", checksum):
        raise ValueError("Invalid observation digest")
    path = directory / "observations" / (checksum + ".json")
    if path.is_symlink() or path.parent.is_symlink() or not path.resolve().is_relative_to(directory.resolve()):
        raise ValueError("Redirected observation")
    data = path.read_bytes()
    if sha256(data).hexdigest() != checksum:
        raise ValueError("Observation changed")
    doc = json.loads(data)
    if (not isinstance(doc, dict) or type(doc["schema"]) is not int or doc["schema"] != 1
            or doc["run_id"] != run or doc["agent_sha256"] != build or doc["script"] != script
            or doc["script_sha256"] != source["scriptSha"] or doc["baseline_confirmed"] is not True
            or doc["protected_step_completed"] is not True or doc["events_complete"] is not True
            or type(doc["prevented"]) is not bool or not isinstance(doc["events"], list)):
        raise ValueError("Unverified test scope")
    matched = {}
    denied = False
    for event in doc["events"]:
        if (not isinstance(event, dict) or event["phase"] != "test" or event["action"] not in ("block", "log", "monitor")
                or event["algorithm"] not in aliases):
            raise ValueError("Unverified observation")
        name = aliases[event["algorithm"]]
        if name not in source["rules"]:
            raise ValueError("Unexpected rule in the measured step")
        matched.setdefault(name, set()).add(event["action"])
        denied |= event["action"] == "block"
    if not source["rules"] or doc["prevented"] != denied:
        raise ValueError("Inconsistent protection outcome")
    return dict(verifiedAction="block" if denied else "log" if matched else "miss", verifiedRules=sorted(matched),
                verifiedRuleActions={name: sorted(actions) for name, actions in matched.items()})
