"""Compare inert rule-case definition hashes. Expose only rule-level totals."""

from collections import Counter, defaultdict
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tomllib
import tarfile
import tempfile

CASES = Path("java-agent/rules/cases")
HEX = re.compile(r"[0-9a-f]{64}")


def require(ok):
    if not ok:
        raise ValueError("Unbound rule-case catalogue")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inventory(files):
    results = {}
    for name, raw in files.items():
        for spec in tomllib.loads(raw.decode()).get("case", []):
            key = Path(name).stem + "/" + spec["name"]
            require(key not in results)
            results[key] = sha(
                json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()
            )
    return results


def archived_definitions(base_files, patch, saved):
    # Only parse the handoff's case TOML. Do not run any archived program or test.
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / CASES).mkdir(parents=True)
        for name, data in base_files.items():
            (root / name).write_bytes(data)
        if patch:
            apply = subprocess.run(
                [
                    "git",
                    "apply",
                    "--whitespace=nowarn",
                    "--include=" + str(CASES) + "/*.toml",
                    "-",
                ],
                cwd=root,
                input=patch,
                capture_output=True,
            )
            require(apply.returncode == 0)
        files = {
            str(p.relative_to(root)): p.read_bytes()
            for p in (root / CASES).glob("*.toml")
            if not p.is_symlink()
        }
    with tarfile.open(fileobj=io.BytesIO(saved), mode="r|*") as tar:
        for member in tar:
            name = Path(member.name)
            if name.parent == CASES and name.suffix == ".toml":
                require(member.isfile() and str(name) not in files)
                files[str(name)] = tar.extractfile(member).read()
    return inventory(files)


def summary(original, base, current, aliases):
    by_rule = defaultdict(Counter)
    for case, previous in original.items():
        name = case.split("/", 1)[0]
        require(name in aliases)
        counts = by_rule[aliases[name]]
        counts["total"] += 1
        if case not in current:
            counts["missing"] += 1
        elif current[case] != previous:
            counts["changed"] += 1
        else:
            counts["identical"] += 1
            if base.get(case) != previous:
                counts["restored"] += 1
    return by_rule


def verified_classifications(folder, history, supported, originals, policy, policy_hash, catalogue, doc, checked, track):
    """An offline test can establish classification separately from a retained CI case or an application run."""
    pointer = folder / "static-classification/latest.json"
    track(pointer)
    if not supported or not pointer.is_file():
        return set()
    index = doc(pointer)
    require(index["schema"] == 1 and index["policy_sha256"] == policy_hash)
    expected = {(r["line"], r["package"]): r for r in policy["results"]}
    old = policy["reference_sha256"]
    require(HEX.fullmatch(old) and re.fullmatch("sha256:[0-9a-f]{64}", policy["probe_image_sha256"]))
    prior = history / "agent-jars" / ("lines-" + old[:12])
    verified = set()
    for case in supported:
        definition = originals[case]
        key = index["records"].get(definition)
        if key is None:
            continue
        require(HEX.fullmatch(key))
        report = doc(pointer.parent / (key + ".json"), key)
        require(
            report["build"] == policy["candidate_sha256"]
            and report["image"] == policy["probe_image_sha256"]
            and report["archive_patch_sha256"] == catalogue["patch_sha256"]
            and report["source"] == catalogue["reference_revision"]
            and report["original_definition_sha256"] == definition
            and report["policy_receipt_sha256"] == index["policy_sha256"]
            and report["negative_rejected"] is True
            and all(HEX.fullmatch(report[field]) for field in
                    ("input_sha256", "fields_sha256", "driver_sha256", "reader_sha256"))
        )
        for field in ("checks", "reference_checks"):
            records = report[field]
            require(len(records) == len(expected) and {(v["line"], v["package"]) for v in records} == expected.keys())
            for item in records:
                name = item["package"]
                source = expected[item["line"], name]
                require(
                    item["ordered"] is True and item["decision_is_second"] is True
                    and type(item["empty_controls"]) is int and item["empty_controls"] >= 2
                    and item["engine"] == source["family"]
                    and item["jdk"] == source["jdk"].removeprefix("1.").split(".")[0]
                )
                if field == "checks":
                    require(item["jar_sha256"] == source["sha256"])
                else:
                    if name == "ohmyrasp-agent-all.jar":
                        require(item["jar_sha256"] == old)
                    checked(prior / name, item["jar_sha256"])
        verified.add(case)
    return verified


def load(folder, archive, track, repo, aliases):
    candidate = folder.parents[1]

    def raw(path):
        track(path)
        if not path.resolve().is_relative_to(archive.parent.resolve()):
            raise ValueError("Unbound source")
        return path.read_bytes()

    def doc(path, expected=None):
        data = raw(path)
        require(expected is None or sha(data) == expected)
        return json.loads(data)

    def git(*args):
        result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
        require(result.returncode == 0)
        return result.stdout

    def blobs(rev):
        require(isinstance(rev, str) and re.fullmatch("[0-9a-f]{40}", rev))
        return dict(
            (path, meta.split()[2])
            for line in git("ls-tree", "-r", rev, "--", str(CASES))
            .decode()
            .splitlines()
            for meta, path in [line.split("\t", 1)]
            if Path(path).suffix == ".toml"
        )

    def checked(path, h):
        require(sha(raw(path)) == h)

    track(folder)
    build = doc(candidate / "build.json")
    packages = build["package_sha256"]
    agent = packages["ohmyrasp-agent-all.jar"]
    require(candidate.name == "sha256-" + agent and HEX.fullmatch(agent))
    for name, h in packages.items():
        require(re.fullmatch(r"ohmyrasp-agent-(all|java\d+)\.jar", name))
        checked(
            (candidate if name == "ohmyrasp-agent-all.jar" else candidate / "jars")
            / name,
            h,
        )
    track(repo / CASES)
    current_files = {}
    for path in sorted((repo / CASES).glob("*.toml")):
        track(path)
        current_files[str(path.relative_to(repo))] = path.read_bytes()
    current_blobs = {
        name: hashlib.sha1(
            b"blob " + str(len(data)).encode() + b"\0" + data
        ).hexdigest()
        for name, data in current_files.items()
    }
    current = inventory(current_files)
    catalogues = {}
    for path in sorted(folder.glob("catalogue-*.json")):
        data = raw(path)
        c = json.loads(data)
        head = c["head"]
        if blobs(head) == current_blobs:
            require(
                path.name.removeprefix("catalogue-").removesuffix(".json") == head[:12]
            )
            catalogues[head] = (c, sha(data))
    # A new unrelated commit can reuse the same verified source tree. Prefer the
    # most recent matching hosted run that actually produced these package bytes.
    for path in sorted(
        folder.glob("hosted-rule-cases-*.json"),
        key=lambda f: int(f.stem.rsplit("-", 1)[1]),
        reverse=True,
    ):
        ci = doc(path)
        rev = ci["ci_commit"]
        if rev in catalogues:
            break
    else:
        raise ValueError("No hosted receipt matches the checked-out rule definitions")
    c, catalogue_hash = catalogues[rev]
    run = ci["ci_run"]
    require(
        type(run) is int and run > 0 and path.name == f"hosted-rule-cases-{run}.json"
    )
    proofs = folder.parent / "ci-distribution"
    proof_paths = [
        proofs / "verified-packages.json",
        proofs / "runs" / (str(run) + ".json"),
    ]
    for path in proof_paths:
        track(path)
        if path.is_file() and sha(raw(path)) == ci["artifact_proof_sha256"]:
            proof = doc(path, ci["artifact_proof_sha256"])
            break
    else:
        raise ValueError("Missing hosted package provenance")
    require(
        proof["run"] == run
        and proof["ci_commit"] == rev
        and set(proof["packages"]) == set(packages)
    )
    require(
        all(
            info["identical"] is True and info["local"] == info["hosted"] == packages[n]
            for n, info in proof["packages"].items()
        )
    )
    for src, h in [
        ("java-agent/probes/rule-cases/check.py", "probe_checker_sha256"),
        ("java-agent/probes/rule-cases/probe.toml", "probe_registry_sha256"),
        (".github/workflows/agent.yml", "workflow_sha256"),
    ]:
        require(sha(git("show", rev + ":" + src)) == ci[h])
    lines = tomllib.loads(git("show", rev + ":java-agent/probes/lines.toml").decode())[
        "line"
    ]
    require(set(ci["runtime_receipts"]) == {r["id"] for r in lines})
    for line in lines:
        job = ci["runtime_receipts"][line["id"]]
        expected = [Path(line["jar"]).name]
        # Until December 2026 there was also a JAR for each of the older agents.
        if expected != ["ohmyrasp-agent-all.jar"] and not line.get("no_universal"):
            expected.append("ohmyrasp-agent-all.jar")
        require(
            HEX.fullmatch(job["hosted_log_sha256"])
            and [r["package"] for r in job["packages"]] == expected
        )
        require(
            all(
                r["suite_outcome"] == "success"
                and r["sha256"] == packages[r["package"]]
                for r in job["packages"]
            )
        )
    history = archive.parent / "history/2026-12-07_08-devin-handoff"
    patch = raw(history / "worktree-1208-0046.diff")
    saved = raw(history / "worktree-untracked-1208-0046.tar.zst")
    require(
        sha(patch) == c["patch_sha256"] and sha(saved) == c["untracked_archive_sha256"]
    )
    base_files = {
        name: git("cat-file", "blob", blob)
        for name, blob in blobs(c["reference_revision"]).items()
    }
    base = inventory(base_files)
    original = archived_definitions(base_files, patch, saved)
    require(
        original
        == {k: v["definition_sha256"] for k, v in c["handoff_inventory"].items()}
    )
    require(all(HEX.fullmatch(v) for v in original.values()))
    require(
        len(original) == c["handoff_definitions"]
        and len(base) == c["clean_definitions"]
        and len(current) == c["candidate_definitions"] == ci["definitions_at_ci_commit"]
    )
    for before, after, delta in (
        (base, original, c["clean_to_handoff"]),
        (original, current, c["handoff_to_candidate"]),
    ):
        shared = before.keys() & after.keys()
        changed = {k for k in shared if before[k] != after[k]}
        require(
            delta["identical"] == len(shared) - len(changed)
            and changed == set(delta["changed"])
            and sorted(before.keys() - after.keys()) == delta["missing"]
            and sorted(after.keys() - before.keys()) == delta["added"]
        )
    missing = original.keys() - current.keys()
    require(
        ci["missing_from_ci_checkout"] == sorted(missing)
        and ci["identical_to_handoff"] == c["handoff_to_candidate"]["identical"]
    )
    parents = git("rev-list", "--parents", "-n", "1", rev).decode().split()
    previous = (
        current
        if len(parents) < 2
        else inventory(
            {
                name: current_files[name]
                if current_blobs.get(name) == blob
                else git("cat-file", "blob", blob)
                for name, blob in blobs(parents[1]).items()
            }
        )
    )
    rules = summary(original, previous, current, aliases)
    # A decision-only receipt is optional and cannot create a retained source case.
    dp = folder / "decision-only/verification.json"
    track(dp)

    def decision_cases():
        payload = raw(dp)
        d = json.loads(payload)
        if d["source_catalogue_sha256"] == catalogue_hash:
            n = d["native"]
            pack = d["reference_pack_sha256"]
            require(
                HEX.fullmatch(pack)
                and n["pack_sha256"] == pack
                and n["candidate_sha256"] == agent
            )
            inputs = doc(dp.parent / (pack + ".json"), pack)
            ids = set(inputs["cases"])
            require(
                inputs["reference_sha256"] == n["reference_sha256"]
                and ids == set(d["declarations"])
                and ids <= missing
                and all(
                    d["declarations"][k] and inputs["cases"][k].get("observations")
                    for k in ids
                )
                and n["cases"] == len(ids)
                and not n["affected_cases"]
                and n["cases_with_unknown_rules"] == n["cases_without_inputs"] == []
            )
            require(
                n["results"]
                and {(x["line"], x["package"]) for x in n["results"]}
                == {
                    (line, x["package"])
                    for line, job in ci["runtime_receipts"].items()
                    for x in job["packages"]
                }
                and all(
                    x["sha256"] == packages[x["package"]]
                    and not x["changes"]
                    and x["comparisons"] > 0
                    for x in n["results"]
                )
            )
            return ids, n, sha(payload)
        return (), {}, None

    if dp.is_file():
        try:
            supported, policy, policy_hash = decision_cases()
        except (OSError, KeyError, ValueError, AttributeError, TypeError):
            supported, policy, policy_hash = (), {}, None
        try:
            classified = verified_classifications(
                folder, history, supported, original, policy, policy_hash, c, doc, checked, track
            )
        except (OSError, KeyError, ValueError, AttributeError, TypeError):
            # A separate check may be out of date even when the policy comparison is still current.
            classified = set()
        for case in supported:
            kind = "classified" if case in classified else "decisionOnly"
            rules[aliases[case.split("/", 1)[0]]][kind] += 1
    return agent, dict(
        rules=dict(rules),
        sourceRevision=rev,
        hostedRun=run,
        total=len(original),
        identical=c["handoff_to_candidate"]["identical"],
        missing=len(missing),
    )
