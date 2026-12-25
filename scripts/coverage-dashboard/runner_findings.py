"""Check the decisions that archived runner logs printed, as a saved pack holds them."""
from coverage_data import valid_sha

ACTIONS = {"block", "log", "monitor"}


def validate(fixture):
    proof = fixture.get("runner_findings")
    if proof is None:
        return {}
    names = {n for n in fixture["cases"] if n.startswith("advisory/")}
    if (proof["schema"] != 1 or not valid_sha(proof["archive_sha256"]) or not valid_sha(proof["jar_sha256"])
            or set(proof["cases"]) != names or not all(valid_sha(h) for h in proof["shards"])
            or {row["summary_sha256"] for row in proof["cases"].values()} != set(proof["shards"])):
        raise ValueError("Incomplete archived runner proof")
    for name, row in proof["cases"].items():
        original = fixture["cases"][name]
        runner = original["historical_runner"]
        if (runner["jar_sha256"] != proof["jar_sha256"] or runner["fingerprint"] != row["fingerprint"]
                or row["status"] != original["status"] or not valid_sha(row["log_sha256"])
                or set(row["decisions"]) - set(original["observations"])):
            raise ValueError("Archived runner identity changed")
        for key, actions in row["decisions"].items():
            if (key not in fixture["expected"] or not actions or not actions.keys() <= ACTIONS
                    or any(type(n) is not int or n < 1 for n in actions.values())):
                raise ValueError("Invalid archived decision count")
    return proof["cases"]
