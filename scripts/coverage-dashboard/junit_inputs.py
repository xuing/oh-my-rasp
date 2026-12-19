"""Recover ordinary literal arguments from matching, passing parameterized test reports."""

import json
import re
from urllib.parse import quote_plus

from cohort_audit import digest, encode

FILES = "app/spring-security"
FORM = "app/keycloak"
RESOURCE = re.compile(
    r"src/test/resources/serialized/\d+\.\d+\.x/org\.springframework\.security\.[\w$]+(?:\.[\w$]+)*\.serialized"
)
_FILE_TEST = re.compile(
    r"org\.springframework\.security\.SpringSecurityCoreVersionSerializableTests#\[\d+\] filePath = (.+)"
)
_FORM_TEST = re.compile(
    r"org\.keycloak\.http\.simple\.SimpleHttpTest\$RequestConsideringEncodingTest"
    r"#requestWithEncodingParam\[\d+: requestWithEncoding\(([^()]+)\)\]"
)


def arguments(name, tests):
    pattern = _FILE_TEST if name == FILES else _FORM_TEST
    result = set()
    for key, outcome in json.loads(tests).items():
        match = pattern.fullmatch(key)
        if outcome != "passed" or not match:
            continue
        value = match[1]
        if name == FILES and RESOURCE.fullmatch(value):
            result.add(value)
        # Longer values in this test can take the JSON branch instead of the form branch.
        if name == FORM and value.isalnum() and len("dummy=" + quote_plus(value)) < 1024:
            result.add(value)
    return result


def attach(pack, corpus, records):
    profiles = {}
    for name, pair in records.items():
        baseline, protected = pair["baseline/tests.json"], pair["block/tests.json"]
        values = arguments(name, baseline) & arguments(name, protected)
        if not values:
            continue
        proof = {
            "baseline": digest(baseline),
            "block": digest(protected),
            "java": pair["java"],
            "count": len(values),
            "archive": pack["application_history_archive_sha256"],
            "values_sha256": digest(encode(sorted(values))),
        }
        pack["cases"][name]["historical_application"]["argument_proof"] = proof
        if name == FILES:
            for path in sorted(values):
                corpus.add(name, "file_sensitive_read", "test-resource", digest(baseline), "read", path, "-")
            profiles[name] = {
                "java": pair["java"],
                "paths": len(values),
                "source": "test-resource",
                "tests_sha256": digest(baseline),
            }
        elif name == FORM:
            pack["form_arguments"] = sorted(values)
    return profiles
