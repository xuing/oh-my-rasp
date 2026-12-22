"""Reviewed explanations for known scenarios and checks. These describe code, never test results."""
import json
from pathlib import Path
import re

FOLDER = Path(__file__).resolve().parent
ADVISORIES = FOLDER / "advisories.json"
CHECKS = FOLDER / "rule_checks.json"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def _strings(record, fields):
    if any(not isinstance(record.get(k), str) or not record[k].strip() for k in fields):
        raise ValueError("Incomplete protection explanation")
    return {k: record[k] for k in fields}


def cause(record, identifiers):
    if not record or record.get("references", sorted(record.get("issues", {}))) != identifiers:
        return None
    info = _strings(record, ("title", "cause", "fix"))
    info["risks"] = record.get("risks", [])
    info["steps"] = [_strings(step, ("label", "text")) for step in record.get("steps", [])]
    if "issues" in record:
        if set(identifiers) != record["issues"].keys():
            raise ValueError("Incomplete individual issue descriptions")
        info["issues"] = _strings(record["issues"], identifiers)
    if "bulletin" in record:
        if not re.fullmatch(r"S2-[0-9]{3}", record["bulletin"]):
            raise ValueError("Invalid bulletin reference")
        info["bulletin"] = record["bulletin"]
        if "cve" in record:
            if identifiers or not CVE.fullmatch(record["cve"]):
                raise ValueError("Conflicting advisory references")
            info["cve"] = record["cve"]
    return info


def checks(registry):
    result = {}
    for rule, record in json.loads(CHECKS.read_bytes()).items():
        if rule not in registry:
            continue
        if record["scope"] not in {"general", "specific"} or record["method"] not in {"direct", "heuristic"}:
            raise ValueError("Unknown rule classification")
        result[rule] = _strings(record, ("scope", "method", "operation", "signal", "normal"))
        result[rule]["risks"] = record["risks"]
    return result


def resolve_cases(selected, repo):
    """Accept both public CVE numbers and the scenario IDs shown by the dashboard."""
    if not selected:
        return selected
    resolved = []
    names = None
    for value in selected:
        if value.startswith("app-"):
            resolved.append("app/" + value.removeprefix("app-"))
        elif CVE.fullmatch(value.upper()) or value.startswith("advisory-") or re.fullmatch(r"S2-[0-9]{3}", value):
            if names is None:
                import coverage_data
                _, groups, scripts = coverage_data.scenario_catalogue(repo, {})
                names = {coverage_data.script_id(key): "advisory/" + key for key in scripts}
            matches = [names[sid] for sid, group in groups.items()
                       if value.upper() in group["ids"] or value == "advisory-" + sid
                       or value == (group["explanation"] or {}).get("bulletin")]
            if not matches:
                raise ValueError("No registered scenario for the requested identifier")
            resolved.extend(matches)
        else:
            resolved.append(value)
    return list(dict.fromkeys(resolved))
