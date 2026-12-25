"""Check the saved inputs behind the hook layer of a report: archive paths, test resources and form values."""
import base64
from pathlib import PurePosixPath
import re
from urllib.parse import quote_plus

from cohort_audit import digest, encode
from coverage_data import valid_sha

FILES = "app/spring-security"
RESOURCE = re.compile(
    r"src/test/resources/serialized/\d+\.\d+\.x/org\.springframework\.security\.[\w$]+(?:\.[\w$]+)*\.serialized"
)
RULE = "readFile_unwanted"
# Recordings from before 25 December 2026 have this name, with the Java version in front where an older agent ran.
OLDER_RULE = "file_sensitive_read"


def receipt_rules(java):
    return {RULE, f"java{java}_{OLDER_RULE}"}


def selected_paths(data, case, profile, row):
    """The profile and literal bindings must both belong to the sealed baseline of this workload."""
    resource = profile.get("source") == "test-resource"
    if resource:
        proof = row["historical_application"]["argument_proof"]
        if (
            case != FILES
            or profile["tests_sha256"] != proof["baseline"]
            or proof["java"] != profile["java"]
            or proof["count"] != profile["paths"]
            or not all(valid_sha(proof[k]) for k in ("baseline", "block", "archive"))
        ):
            raise ValueError("Unbound test resource")
        origin = proof["baseline"]
    else:
        if (
            not case.startswith(("app/", "sample/"))
            or not row.get("paired")
            or profile["baseline_sha256"] != row["phase_sha256"]["baseline"]
            or not valid_sha(profile["baseline_sha256"])
            or not valid_sha(profile["classpath_sha256"])
        ):
            raise ValueError("Unbound archive-read profile")
        origin = profile["classpath_sha256"]
    inputs = {}
    for key, rule, source, raw, count in data["cases"][case]["checks"]:
        if source != ("test-resource" if resource else "archive-read"):
            continue
        version, op, path, expected = data["inputs"][key]
        safe = (
            RESOURCE.fullmatch(path)
            if resource
            else (
                path.startswith("/")
                and path.lower().endswith((".jar", ".zip"))
                and ".." not in PurePosixPath(path).parts
            )
        )
        if (
            raw != origin
            or count != 1
            or key in inputs
            or rule not in (RULE, OLDER_RULE)
            or op != "read"
            or expected != "-"
            or digest(encode([version, op, path])) != key
            or not safe
            or any(char in path for char in ("\0", "\n", "\r"))
        ):
            raise ValueError("Invalid archived read input")
        inputs[key] = path
    if resource and digest(encode(sorted(inputs.values()))) != proof["values_sha256"]:
        raise ValueError("Different test resource selection")
    if not inputs or len(inputs) != profile["paths"]:
        raise ValueError("Incomplete archive-read bindings")
    return inputs


def form_values(encoded, row):
    proof = row["historical_application"]["argument_proof"]
    values = [base64.b64decode(v, validate=True).decode() for v in encoded]
    if (not all(valid_sha(proof[k]) for k in ("archive", "baseline", "block"))
            or values != sorted(set(values)) or not values or len(values) != proof["count"]
            or digest(encode(values)) != proof["values_sha256"]
            or not all(v.isalnum() and len("dummy=" + quote_plus(v)) < 1024 for v in values)):
        raise ValueError("Invalid form control arguments")
    return values
