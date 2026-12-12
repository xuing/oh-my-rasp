"""Verify original benign handoff regressions and return per-application counts only."""

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import tarfile

ARMS = ("baseline", "block")
RUN = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{12}")
SHA = re.compile(r"[0-9a-f]{64}")
CLASSES = {
    "jetty": "org.eclipse.jetty.ee10.webapp.ForcedServletTest",
    "cxf": "org.apache.cxf.transport.servlet.ServletControllerTest",
}


def require(check):
    if not check:
        raise ValueError("Unbound handoff result")


class Handoff:
    def __init__(self, projector=None):
        self.projector = projector or project
        self.cache = {}
        self.watched = set()

    def collect(self, paths, archive, stamp):
        views, watched, cache, invalid = {}, set(), {}, 0
        for path in paths:
            deps = {}

            def track(file):
                deps.setdefault(file, stamp(file))

            try:
                old = self.cache.get(path)
                if old and all(stamp(p) == version for p, version in old[0].items()):
                    deps, sha, view = old
                else:
                    sha, view = self.projector(path, archive, track)
                    require(all(stamp(p) == version for p, version in deps.items()))
                views[sha] = view
                cache[path] = (deps, sha, view)
            except (
                OSError,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                tarfile.TarError,
            ):
                invalid += 1
            watched.update(deps)
        self.watched, self.cache = watched, cache
        return views, invalid


def project(path, archive, track):
    checks = path.parents[1]
    candidate = checks.parent
    project_root = archive.parent

    def read(p, expected=None):
        require(
            p.resolve().is_relative_to(project_root.resolve()) and not p.is_symlink()
        )
        track(p)
        raw = p.read_bytes()
        if expected is not None:
            require(hashlib.sha256(raw).hexdigest() == expected)
        return raw

    def doc(p, expected=None):
        return json.loads(read(p, expected))

    cases = doc(path)
    sha = cases["candidate_sha256"]
    require(SHA.fullmatch(sha) and candidate.name == "sha256-" + sha)
    read(candidate / "ohmyrasp-agent-all.jar", sha)
    history = doc(
        path.with_name("handoff-applications.json"), cases["handoff_comparison_sha256"]
    )
    ledger_hash = history["ledger_sha256"]
    require(history["candidate_sha256"] == sha and SHA.fullmatch(ledger_hash))
    ledger_file = checks / "application-set.json"
    if hashlib.sha256(read(ledger_file)).hexdigest() != ledger_hash:
        ledger_file = (
            checks / "cohort-history" / ("application-set-" + ledger_hash + ".json")
        )
    ledger = doc(ledger_file, ledger_hash)
    apps = history["applications"]
    require(all(re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name) for name in apps))
    require(
        ledger["candidate_sha256"] == sha
        and history["original_cohort_sha256"] == ledger["cohort_source_sha256"]
        and set(apps) == set(ledger["applications"])
    )

    # Only read each archived status map; paths, names and outcomes never enter the public projection.
    historical = (
        project_root
        / "history/2026-12-07_08-devin-handoff/corpus-logs-1208-0046.tar.zst"
    )
    track(historical)
    with historical.open("rb") as stream:
        require(
            hashlib.file_digest(stream, "sha256").hexdigest()
            == history["handoff_archive_sha256"]
        )
        stream.seek(0)
        old = {}
        with tarfile.open(fileobj=stream, mode="r|*") as tar:
            for entry in tar:
                parts = entry.name.split("/")
                if (
                    len(parts) != 5
                    or parts[:2] != ["logs", "corpus"]
                    or parts[4] != "tests.json"
                ):
                    continue
                app, arm = parts[2:4]
                if app in apps and arm in ARMS:
                    require(entry.isfile() and (app, arm) not in old)
                    raw = tar.extractfile(entry).read()
                    require(
                        hashlib.sha256(raw).hexdigest()
                        == apps[app]["handoff"][arm]["statuses_sha256"]
                    )
                    old[app, arm] = {
                        k
                        for k, v in json.loads(raw).items()
                        if v == ("passed" if arm == "baseline" else "failed")
                    }
    expected = {(a, k) for a in apps for k in old[a, "baseline"] & old[a, "block"]}
    require(
        expected == {(a, k) for a in apps for k in apps[a]["handoff_passed_to_failed"]}
    )

    def fixture(ref, base, agent):
        relative = Path(ref["report"])
        require(not relative.is_absolute() and ".." not in relative.parts)
        p = project_root / relative
        require(p.parent.parent == base / agent and p.name == "report.json")
        r = doc(p, ref["sha256"])
        require(r["candidate_sha256"] == (agent.removeprefix("sha256-")))
        for arm in ARMS:
            row = r["arms"][arm]
            require(row["starts"] == int(arm == "block"))
            for name, digest in (row.get("evidence_sha256") or row["sha256"]).items():
                require(Path(name).name == name)
                read(p.parent / name, digest)
        return r

    formals = {}

    def formal(app, run):
        if app not in formals:
            row = apps[app]["formal"]
            require(
                RUN.fullmatch(run)
                and run == row["run"] == ledger["applications"][app]["run"]
            )
            root = archive / "jvm-evidence" / run
            read(root / "agent.jar", sha)
            manifest = doc(root / "run.json")
            require(
                manifest["agent_sha256"] == sha
                and app in manifest["selected_apps"]
                and manifest["state"] == "complete"
            )
            formals[app] = []
            for arm in ARMS:
                key = app + "/" + arm
                evidence = row["arms"][arm]["evidence"]
                seal = manifest["phases"][key]["files_sha256"]
                require(
                    seal
                    == evidence["phase_sha256"]
                    == ledger["offline_review"]["rows"][app]["phase_sha256"][key]
                )
                idx = doc(root / key / "files.json", seal)
                require(
                    idx["summary.json"] == evidence["summary_sha256"]
                    and idx["tests.json"] == evidence["statuses_sha256"]
                )
                summary = doc(root / key / "summary.json", idx["summary.json"])
                require(
                    summary["app"] == app
                    and summary["arm"] == arm
                    and not summary.get("agent_changed")
                    and (
                        (summary.get("identity") or {}).get("sha256")
                        == (sha if arm == "block" else None)
                    )
                )
                formals[app].append(doc(root / key / "tests.json", idx["tests.json"]))
        return formals[app]

    controls = {}
    grouped = {a: Counter() for a in apps}
    totals = Counter()
    seen = set()
    for row in cases["cases"]:
        a, k = row["app"], row["case"]
        require((a, k) in expected and (a, k) not in seen)
        seen.add((a, k))
        scope, status = row.get("scope", "none"), row["current"]
        observed = apps[a]["handoff_passed_to_failed"][k]
        if scope == "none":
            require(
                status == "unmeasured"
                and not observed.get("formal")
                and not row.get("evidence")
            )
            label = "unmeasured"
        elif scope == "formal":
            pair = [arm.get(k) for arm in formal(a, row["evidence"])]
            require(
                observed["formal"] == pair == row["candidate_outcomes"]
                and status
                == (
                    "both-pass"
                    if pair == ["passed", "passed"]
                    else "different-or-missing"
                )
            )
            label = "formalPass" if status == "both-pass" else "formalOther"
        else:
            require(
                scope == "upstream-test-class"
                and a in CLASSES
                and k.startswith(CLASSES[a] + "#")
                and not observed.get("formal")
            )
            method = k.split("#", 1)[1]
            if a == "jetty":
                ref = cases["jetty_controls"][sha]
                if a not in controls:
                    # Keep one copy of a sealed fixture. Its storage owner never supplies
                    # the identity of either the historical or currently tested agent.
                    owner = cases.get("jetty_fixture_owner_sha256", sha)
                    require(isinstance(owner, str) and SHA.fullmatch(owner))
                    base = candidate.parent / ("sha256-" + owner)
                    if owner != sha:
                        read(base / "ohmyrasp-agent-all.jar", owner)
                    folder = base / "checks/jetty-fixture-writes/forced-servlet"
                    original = apps[a]["handoff"]["block"]["agent_sha256"]
                    controls["oldJetty"] = fixture(
                        cases["jetty_controls"][original], folder / "runs", original
                    )
                    controls[a] = fixture(ref, folder / "runs", sha)
                    pack = cases["jetty_input_pack_sha256"]
                    require(
                        SHA.fullmatch(pack)
                        and pack
                        == controls["oldJetty"]["pack_sha256"]
                        == controls[a]["pack_sha256"]
                        and controls[a]["image"] == controls["oldJetty"]["image"]
                    )
                    read(folder / (pack + ".json"), pack)
                require(
                    [controls["oldJetty"]["arms"][s]["outcomes"][method] for s in ARMS]
                    == ["SUCCESSFUL", "FAILED"]
                )
                pair = [controls[a]["arms"][s]["outcomes"][method] for s in ARMS]
                passed = pair == ["SUCCESSFUL", "SUCCESSFUL"]
            else:
                ref = cases["cxf"]
                if a not in controls:
                    controls[a] = fixture(
                        ref,
                        project_root / "operations/cxf-servlet-controller/runs",
                        "sha256-" + sha,
                    )
                arms = [controls[a]["arms"][s] for s in ARMS]
                require(all(method in v["finished"] for v in arms))
                pair = ["failed" if method in v["failed"] else "passed" for v in arms]
                passed = pair == ["passed", "passed"]
            require(
                row["evidence"] == ref["sha256"]
                and pair == row["candidate_outcomes"]
                and status == ("both-pass" if passed else "still-different")
            )
            require(passed or pair[0] != pair[1])
            label = "localPass" if passed else "localDifferent"
        grouped[a][label] += 1
        totals[scope, status] += 1
    require(
        seen == expected
        and sorted((s, t, n) for (s, t), n in totals.items())
        == sorted((v["scope"], v["status"], v["cases"]) for v in cases["counts"])
    )
    view = {
        a: {"total": sum(counts.values()), **counts} for a, counts in grouped.items()
    }
    for app, key in (("jetty", "outcomes"), ("cxf", "finished")):
        if app in controls:
            view[app]["localClassCases"] = len(
                set(controls[app]["arms"]["baseline"][key])
                & set(controls[app]["arms"]["block"][key])
            )
    return sha, view
