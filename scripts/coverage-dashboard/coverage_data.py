"""Read local coverage metadata. Only the fields explicitly selected here reach the dashboard."""

from __future__ import annotations

import collections
import contextlib
import datetime as dt
import hashlib
import importlib.util
import json
import re
import sqlite3
import sys
import tomllib
from pathlib import Path

import gradle_observations
import layer_view
import rule_retention
import handoff_outcomes
import application_observations
import pair_receipts
import policy_comparison

SHA = re.compile(r"[0-9a-f]{64}\Z")
KEY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,127}\Z")
RUN = re.compile(r"\d{8}T\d{6}Z-[a-f0-9]{12}\Z")
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
SCRIPT = re.compile(r"(?:acceptance/)?vulhub/([\w.-]+/[\w./-]+\.sh)\b")
STATUS = {"passed", "failed", "timeout", "skipped", "disk_abort"}
VERDICTS = {
    "clean",
    "recorded-only",
    "not-run",
    "detections",
    "different-outcomes",
    "differs",
    "different-repetitions",
    "uncompared-tests",
    "incomplete",
    "command-failed",
    "timed-out",
    "baseline-timed-out",
    "baseline-too-small",
    "agent-not-started",
    "agent-start-failed",
    "different-image",
    "different-fixture",
    "different-agent",
    "test-fork-crashed",
    "incomplete-test-steps",
    "parser-disagreement",
    "different-workload",
    "matched-tests-different-labels",
}


def read_json(path):
    return json.loads(path.read_bytes())


def script_id(name):
    return hashlib.sha256(name.encode()).hexdigest()[:12]


def safe_path(value):
    return (
        isinstance(value, str)
        and not value.startswith("/")
        and len(value) < 180
        and all(KEY.fullmatch(part) for part in value.split("/"))
    )


def valid_sha(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def stamp(path):
    try:
        s = path.stat()
        return str(path), s.st_ino, s.st_size, s.st_mtime_ns
    except FileNotFoundError:
        return str(path), None


def registry(repo):
    root = repo / "java-agent/rules"
    catalogue = {}
    for name in ("general", "product"):
        data = read_json(root / (name + ".json"))
        for section in ("primary", "backports"):
            catalogue.update(
                {k: name for k in data.get(section, {}) if KEY.fullmatch(k)}
            )
    rules, alias = {}, {}
    for row in read_json(root / "registry.json")["rules"]:
        key = row["canonical_id"]
        names = sorted({n for n in row["aliases"] if KEY.fullmatch(n) and n != key})
        if not KEY.fullmatch(key):
            continue
        rules[key] = {
            "id": key,
            "hook": row["hook"] if KEY.fullmatch(row["hook"]) else "",
            "category": catalogue.get(key, ""),
            "aliases": names,
        }
        for n in [key, *names]:
            alias[n] = key
    for key, category in catalogue.items():
        if key not in alias:
            rules[key] = {"id": key, "category": category, "hook": "", "aliases": []}
            alias[key] = key
    generated = (repo / "java-agent/docs/DETECTION-COVERAGE.md").read_text()
    section = generated.partition(
        "## Algorithm signatures asserted in acceptance scripts"
    )[2].split("\n## ", 1)[0]
    asserted = {
        alias[token]
        for token in re.findall(r"`([A-Za-z0-9_.+-]+)`", section)
        if token in alias
    }
    for rule in rules.values():
        rule["asserted"] = rule["id"] in asserted
    return rules, alias


def ledger(repo, alias, inventory):
    lines = (repo / "docs/development/vulhub-coverage.md").read_text().splitlines()
    targets, groups = {}, {}
    paths, section, heading = {}, "", ""

    def target(key):
        return targets.setdefault(
            key, {"id": key, "products": set(), "groups": set(), "paths": set()}
        )

    def linked_path(path, cves):
        if not safe_path(path):
            return
        ids = set(cves) or {path}
        paths.setdefault(path, set()).update(ids)
        for v in ids:
            t = target(v)
            t["products"].add(path.split("/")[0])
            t["paths"].add(path)

    # The upstream inventory also carries CVEs for aliases whose paths have no CVE token.
    for e in inventory.get("environments", []):
        if e.get("java_scope"):
            linked_path(
                e["path"],
                {v.upper() for v in e.get("identifiers", []) if CVE.fullmatch(v)},
            )

    current = None
    for lineno, line in enumerate(lines, 1):
        if line.startswith("## "):
            section, current = line[3:].strip(), None
        elif line.startswith("### "):
            heading, current = line[4:].strip(), None
        elif section == "Source Path Coverage Matrix" and line.startswith("- ["):
            for path in re.findall(r"`([^`]+)/README(?:\.[a-z-]+)?\.md`", line, re.I):
                linked_path(
                    path,
                    paths.get(path, set()) or {v.upper() for v in CVE.findall(path)},
                )
        elif section == "Covered Targets":
            if line.startswith("- ["):
                current = str(lineno)
                groups[current] = {"line": lineno, "heading": heading, "parts": []}
            if current and (line.startswith("- [") or line.startswith(" ")):
                groups[current]["parts"].append(line)
        elif section == "Source Audit" and line.startswith("- ["):
            for v in CVE.findall(line):
                target(v.upper())

    path_scripts = collections.defaultdict(set)
    for e in inventory.get("environments", []):
        if e.get("java_scope") and safe_path(e.get("path")):
            for s in e.get("exact_path_script_references", []):
                path_scripts[s.removeprefix("vulhub/")].add(e["path"])
    cases = set()
    for group_id, g in groups.items():
        row = " ".join(g.pop("parts"))
        scripts = sorted({s for s in SCRIPT.findall(row) if safe_path(s)})
        cases.update(scripts)
        # The explicit row and the exact upstream path are separate evidence. Shared scripts never
        # create a Cartesian product between their CVEs and their rule IDs.
        explicit = sorted({v.upper() for v in CVE.findall(row)})
        linked = set(explicit)
        if not linked:
            for s in scripts:
                for path in path_scripts[s]:
                    linked.update(paths.get(path, ()))
        if not linked:
            linked.add("ledger-" + group_id)
        tokens = re.findall(r"`([a-zA-Z0-9_.+-]+)`", row)
        g.update(
            ids=explicit,
            targets=sorted(linked),
            rules=sorted({alias[t] for t in tokens if t in alias}),
            cases=[script_id(s) for s in scripts],
            checked=row.startswith("- [x]"),
        )
        for key in linked:
            t = target(key)
            t["groups"].add(group_id)
            t["products"].update(s.split("/")[0] for s in scripts)
            if not t["products"]:
                t["products"].add(g["heading"])
    for t in targets.values():
        for field in ("products", "groups", "paths"):
            t[field] = sorted(t[field])
    return targets, groups, cases


def runner_summaries(archive, report_dirs):
    from archive_ci_summaries import archived_summaries

    saved = []
    if report_dirs is None:
        roots = list(Path.home().glob(".cache/oh-my-rasp*/runs"))
        if archive.name == "evidence" or (archive / "candidates").is_dir():
            roots.append(archive.parent / "cache/build-and-test/runs")
            saved = archived_summaries(archive.parent / "history")
    else:
        roots = report_dirs
    return sorted(
        set(saved) | {file.resolve() for root in roots for file in root.glob("*/summary.json")}
    )


def case_evidence(names, summaries, inventory, alias):
    from archive_ci_summaries import verified_provenance

    cases = {
        s: {
            "id": script_id(s),
            "product": s.split("/")[0],
            "receipts": {},
            "observations": [],
        }
        for s in names
    }
    by_log = collections.defaultdict(set)
    for name, item in inventory.get("scripts", {}).items():
        s = name.removeprefix("vulhub/")
        if s in cases:
            for path in item.get("retained_event_files", []):
                by_log[path].add(s)
    for path, owners in by_log.items():
        item = inventory.get("historical_logs", {}).get(path, {})
        counts = collections.Counter()
        for e in item.get("decisions", []):
            action, n = e.get("action"), e.get("count")
            if action in ("log", "block") and isinstance(n, int) and n > 0:
                counts[alias.get(e.get("algorithm"), "~other"), action] += n
        # Emit the observation once per associated script and identify its group. Clients must
        # not sum it across scripts or treat a shared log as an individual CVE decision.
        for s in owners:
            cases[s]["observations"].extend(
                [
                    {
                        "rule": k[0],
                        "action": k[1],
                        "count": count,
                        "shared": len(owners) > 1,
                        "log": script_id(path),
                    }
                    for k, count in sorted(counts.items())
                ]
            )
    seen_contents = set()
    invalid = 0
    for f in summaries:
        try:
            raw = f.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            # Migrations and old runner caches can retain byte-identical copies. Distinct
            # summaries may share a run ID, script and timestamp across shards.
            duplicate = digest in seen_contents
            hosted = None
            if f.parent.parent.parent.name == "github-actions" and f.parent.name.startswith("artifact-"):
                hosted = verified_provenance(f)
            if duplicate and not hosted:
                continue
            seen_contents.add(digest)
            d = json.loads(raw)
            meta = d["meta"]
            run_id = str(meta["run_id"])
            if not re.fullmatch(r"\d{8}T\d{6}Z", run_id):
                continue
            for row in d["results"]:
                s = (
                    str(row.get("script", ""))
                    .removeprefix("java-agent/acceptance/")
                    .removeprefix("vulhub/")
                )
                state = row.get("status")
                if s not in cases or state not in STATUS:
                    continue
                if hosted:
                    cases[s].setdefault("hosted", {})[str(hosted["artifact"])] = {
                        "run": hosted["run"], "repository": hosted["repository"], "commit": hosted["head_sha"],
                        "shard": meta["shard"], "status": state,
                    }
                if duplicate:
                    continue
                h = row.get("agent_sha256", meta.get("agent_sha256"))
                h = h if valid_sha(h) else "historical"
                a = cases[s]["receipts"].setdefault(
                    h, {"counts": {}, "latest": "", "last": [], "files": []}
                )
                counts = a["counts"]
                counts[state] = counts.get(state, 0) + 1
                if run_id > a["latest"]:
                    a.update(latest=run_id, last=[state], files=[digest[:12]])
                elif run_id == a["latest"]:
                    if state not in a["last"]:
                        a["last"].append(state)
                    if digest[:12] not in a["files"]:
                        a["files"].append(digest[:12])
        except (OSError, ValueError, KeyError, TypeError):
            invalid += 1
    for s, row in cases.items():
        row["boundary"] = bool(re.search(r"legacy|boundar", s, re.I))
        jdk = re.search(r"(?:java|jdk)([0-9]+)", s, re.I)
        row["jdk"] = jdk[1] if jdk else ""
        row["targets"] = []
    return {v["id"]: v for v in cases.values()}, invalid


def corpus_module(repo):
    directory = repo / "java-agent/acceptance/corpus"
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
    spec = importlib.util.spec_from_file_location(
        "coverage_corpus", directory / "run.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def xml_occurrence_counts(row, arms):
    """Only export validated counts from agreement on two original JUnit arms."""
    data = row.get("xml_occurrences")
    if (
        not isinstance(data, dict)
        or set(data)
        != {"matching", "matching_outcomes", "baseline_only", "observed_only"}
        or not all(
            arm["xml"] and arm["xmlMatched"] and not arm["mismatch"]
            for arm in arms.values()
        )
    ):
        return None
    outcomes = data["matching_outcomes"]
    labels = ("passed", "failed", "skipped")
    if not isinstance(outcomes, dict) or not outcomes.keys() <= set(labels):
        return None
    matched, baseline, protected = (
        data[k] for k in ("matching", "baseline_only", "observed_only")
    )
    if (
        not all(
            type(n) is int and n >= 0
            for n in (matched, baseline, protected, *outcomes.values())
        )
        or sum(outcomes.values()) != matched
        or matched + baseline != row["baseline_tests"]
        or matched + protected != row["tests"]
    ):
        return None
    return dict(
        matching=matched,
        baselineOnly=baseline,
        protectedOnly=protected,
        **{key: outcomes.get(key, 0) for key in labels},
    )


def offline_receipts(report, sha):
    """Project per-arm provenance, even if a different app in the batch is missing."""
    if report.get("agent_sha256") != sha:
        return {}
    rows = {}
    block_rows = collections.Counter(
        r["app"]
        for r in report.get("comparisons", [])
        if r.get("arm") == "block" and isinstance(r.get("app"), str)
    )
    for r in report.get("comparisons", []):
        app = r.get("app")
        if (
            not isinstance(app, str)
            or not KEY.fullmatch(app)
            or r.get("arm") != "block"
            or r.get("agent_sha256") != sha
            or r.get("verdict") not in VERDICTS
            or not all(
                type(r.get(k)) is int and r[k] >= 0
                for k in ("baseline_tests", "tests", "detections", "blocked")
            )
            or not isinstance(r.get("lines"), dict)
            or not all(type(v) is int and v >= 0 for v in r["lines"].values())
        ):
            continue
        arms = {}
        for arm in ("baseline", "block"):
            pair = app + "/" + arm
            p = report.get("recomputed_from", {}).get(pair)
            if not p or pair in report.get("missing_phases", []):
                break
            checks = p.get("agreement") or {}
            arms[arm] = {
                "xml": p.get("tests") == "JUnit XML",
                **(
                    {"emptyXmlArchive": True}
                    if p.get("tests") == "empty JUnit archive"
                    else {}
                ),
                "xmlMatched": p.get("tests") != "empty JUnit archive"
                and all(
                    checks.get(k) is True
                    for k in ("test_counts_match", "test_statuses_match")
                ),
                "events": p.get("events") == "raw",
                "eventsMatched": all(
                    checks.get(k) is True
                    for k in ("detection_groups_match", "jvm_starts_match")
                ),
                "mismatch": any(result is not True for result in checks.values()),
            }
        if len(arms) == 2:
            rows[app] = {
                "verdict": r["verdict"],
                "tests": r["tests"],
                "baselineTests": r["baseline_tests"],
                "events": r["detections"],
                "blocks": r["blocked"],
                "starts": sum(r["lines"].values()),
                "arms": arms,
            }
            counts = xml_occurrence_counts(r, arms)
            if counts is not None and block_rows[app] == 1:
                rows[app]["xmlOccurrences"] = counts
    return rows


def workloads(raw):
    return {a["name"]: a for a in tomllib.loads(raw.decode())["app"]}


def pinned_workloads(audit_path, doc, manifests):
    digest = doc["workload_manifest_sha256"]
    if not valid_sha(digest):
        return {}
    sibling = audit_path.with_name("workloads.toml")
    history = sibling.parent / "cohort-history"
    for copy in (
        sibling,
        history / ("workloads-" + digest + ".toml"),
        history / ("workloads-" + digest[:16] + ".toml"),
    ):
        if copy.is_file():
            raw = copy.read_bytes()
            if hashlib.sha256(raw).hexdigest() == digest:
                return workloads(raw)
    # The candidate preparation may replace its working copy before publishing the
    # next ledger. Completed and collecting runs retain the exact content-addressed input.
    for manifest in manifests:
        meta = read_json(manifest)
        if (
            meta.get("agent_sha256") == doc["candidate_sha256"]
            and meta.get("apps_sha256") == digest
        ):
            archived = manifest.with_name("apps.toml")
            if archived.is_file():
                raw = archived.read_bytes()
                if hashlib.sha256(raw).hexdigest() == digest:
                    return workloads(raw)
    return {}


def source_key(definition):
    repo, ref = definition.get("repo"), definition.get("ref")
    if (
        isinstance(repo, str)
        and repo
        and isinstance(ref, str)
        and re.fullmatch("[0-9a-f]{40}", ref)
    ):
        return repo, ref
    return None


class WorkloadScope:
    def __init__(self, definitions, names, selected, basis):
        self.names = names
        self.definitions = {
            name: definitions[name] for name in names if name in definitions
        }
        self.selected = selected
        self.basis = basis
        self.by_source = collections.defaultdict(list)
        for name, definition in self.definitions.items():
            key = source_key(definition)
            if key:
                self.by_source[key].append(name)

    def classify(self, name, definition, paired):
        # The cohort audit compares the complete TOML definition, including preparation.
        expected = self.definitions.get(name)
        if paired and expected is not None and expected == definition:
            return name, "formal"
        owners = self.by_source.get(source_key(definition), [])
        if name in owners:
            return name, "variant" if expected != definition else "single-arm"
        if expected is None and len(owners) == 1:
            return owners[0], "supplement"
        return None, None


class DashboardData:
    def __init__(
        self, repo, archive, report_dirs, inventory_path=None, default_candidate=None
    ):
        self.repo, self.archive = repo, archive
        self.default_candidate = default_candidate
        self.report_dirs, self.inventory_path = report_dirs, inventory_path
        self.corpus = corpus_module(repo)
        self.comparisons = {}
        self.junit_inputs = set()
        self.junit_seals = {}
        self.observations = application_observations.Observations()
        self.handoff = handoff_outcomes.Handoff()
        self.layers = handoff_outcomes.Handoff(
            lambda p, a, t: layer_view.read(
                p, a, t, app_states=VERDICTS, run_states=STATUS
            )
        )
        self.gradle = handoff_outcomes.Handoff(gradle_observations.project)
        self.retention = handoff_outcomes.Handoff(self.rule_retention_view)
        self.parser_stamp = None

    def rule_retention_view(self, folder, archive, track):
        for name in ("registry", "general", "product"):
            track(self.repo/"java-agent/rules"/(name+".json"))
        _, aliases = registry(self.repo)
        return rule_retention.load(folder, archive, track, self.repo, aliases)

    def candidate_files(self, pattern):
        # During a move, an archive can hold old flat directories alongside candidates/.
        # For the same candidate-relative file, take the copy in the project layout.
        selected = {}
        for root in (self.archive, self.archive / "candidates"):
            for file in root.glob(pattern):
                selected[file.relative_to(root)] = file
        return [selected[key] for key in sorted(selected)]

    def inputs(self):
        if not self.archive.is_dir():
            raise FileNotFoundError("configured archive is unavailable")
        audits = self.candidate_files("*/checks/application-set.json")
        reports = sorted(
            f
            for a in audits
            for f in a.parent.glob("*-offline.json")
            if RUN.fullmatch(f.name.removesuffix("-offline.json"))
        )
        comparisons = self.candidate_files(
            "*/checks/retained-policy-comparison/comparison.json"
        )
        observations = [
            p
            for kind in ("junit-output-observations", "process-start-observations")
            for p in self.candidate_files("*/checks/" + kind + "/*.json")
        ]
        handoff = self.candidate_files(
            "*/checks/historical-application-outcomes/handoff-failed-tests.json"
        )
        retention = [
            folder for folder in self.candidate_files("*/checks/handoff-rule-cases")
            if not folder.is_dir() or any(folder.glob("catalogue-*.json")) or any(folder.glob("hosted-rule-cases-*.json"))
        ]
        gradle = self.candidate_files("*/checks/gradle-native-identities/*/*.json")
        layer_pointers = self.candidate_files("*/checks/offline-acceptance/latest-layers.json")
        others = self.candidate_files("fix*/corpus-progress.json")
        summaries = runner_summaries(self.archive, self.report_dirs)
        index = self.archive / "jvm-evidence/index.sqlite3"
        manifests = sorted(
            f for f in index.parent.glob("*/run.json") if RUN.fullmatch(f.parent.name)
        )
        proofs = pair_receipts.receipt_paths(manifests)
        tracked = [
            self.repo / "docs/development/vulhub-coverage.md",
            self.repo / "java-agent/docs/DETECTION-COVERAGE.md",
            self.corpus.MANIFEST,
            self.repo / "java-agent/acceptance/corpus/evidence.py",
            self.repo / "java-agent/acceptance/corpus/run.py",
            self.repo / "java-agent/acceptance/corpus/platform_ids.py",
            index,
            *(
                self.repo / "java-agent/rules" / (f + ".json")
                for f in ("registry", "general", "product")
            ),
            *audits,
            *(f.with_name("workloads.toml") for f in audits),
            *(
                p
                for f in audits
                for p in sorted((f.parent / "cohort-history").glob("workloads-*.toml"))
            ),
            *reports,
            *others,
            *summaries,
            *manifests,
            *(f.with_name("apps.toml") for f in manifests),
            *proofs,
            *sorted(self.junit_inputs),
            *observations,
            *handoff,
            *sorted(self.handoff.watched),
            *retention,
            *sorted(self.retention.watched),
            *gradle,
            *sorted(self.gradle.watched),
            *layer_pointers,
            *sorted(self.layers.watched),
            *sorted(self.observations.watched),
            *comparisons,
            *(p for f in comparisons for p in sorted(f.parent.glob("original-*.json"))),
            *(p for f in comparisons for p in sorted((f.parent.parent / "advisory-observations").glob("*.json"))
              if valid_sha(p.stem)),
            *(
                f.parents[2] / name
                for f in comparisons
                for name in ("build.json", "ohmyrasp-agent-all.jar")
            ),
        ]
        if self.inventory_path:
            tracked.append(self.inventory_path)
        return [stamp(p) for p in tracked], (
            index,
            audits,
            others,
            summaries,
            manifests,
            reports,
            proofs,
            comparisons,
            observations,
            handoff,
            retention,
            gradle,
            layer_pointers,
        )

    def build(self, sources):
        (
            index,
            audits,
            others,
            summaries,
            manifests,
            reports,
            proofs,
            comparisons,
            observations,
            handoff,
            retention,
            gradle,
            layer_pointers,
        ) = sources
        parser_stamp = (
            stamp(self.repo / "java-agent/acceptance/corpus/run.py"),
            stamp(self.repo / "java-agent/acceptance/corpus/platform_ids.py"),
        )
        if parser_stamp != self.parser_stamp:
            if self.parser_stamp is not None:
                sys.modules.pop("platform_ids", None)
                self.corpus = corpus_module(self.repo)
                self.comparisons.clear()
            self.parser_stamp = parser_stamp
        notices = []
        rules, aliases = registry(self.repo)
        inv = {}
        if self.inventory_path and self.inventory_path.is_file():
            inv = read_json(self.inventory_path)
        else:
            notices.append("保留事件索引不可用，历史事件关联暂缺。")
        targets, groups, scripts = ledger(self.repo, aliases, inv)
        cases, invalid = case_evidence(scripts, summaries, inv, aliases)
        for group in groups.values():
            for case in group["cases"]:
                cases[case]["targets"].extend(group["targets"])
        for case in cases.values():
            case["targets"] = sorted(set(case["targets"]))
        if invalid:
            notices.append(f"有 {invalid} 份验收汇总无法读取。")
        if not summaries:
            notices.append("未找到漏洞验收运行汇总。")
        # A full quick check is published by replacing its pointer atomically. Older
        # application ledgers can be refreshed by timers and are not a release clock.
        published, bad_layers = self.layers.collect(layer_pointers, self.archive, stamp)
        current = None
        published_at = None
        if published:
            newest = max(
                (p for p in layer_pointers if p.parents[2].name.removeprefix("sha256-") in published),
                key=lambda p: (p.stat().st_mtime_ns, p.parents[2].name),
            )
            current = newest.parents[2].name.removeprefix("sha256-")
            published_at = dt.datetime.fromtimestamp(newest.stat().st_mtime, dt.timezone.utc).isoformat(timespec="seconds")
            # Keep the reference roster for validating the report, never its measured outcomes.
            checks = newest.parents[1]
            comparisons, observations, handoff, retention, gradle = (
                [p for p in paths if p.is_relative_to(checks)]
                for paths in (comparisons, observations, handoff, retention, gradle)
            )
            reports = [p for p in reports if p.parent == checks]
        official, candidates, receipts, default = set(), {}, {}, None
        audit_candidates = {}
        formal_reports = {}
        repo_workloads = workloads(self.corpus.MANIFEST.read_bytes())
        bindings = {}
        for f in sorted(audits, key=lambda p: p.stat().st_mtime_ns):
            doc = read_json(f)
            sha = doc.get("candidate_sha256")
            if valid_sha(sha):
                if current and sha not in (current, published[current]["referenceSha"]):
                    continue
                candidates.setdefault(sha, {})
                audit_candidates[f.parent] = sha
                pinned, basis = repo_workloads, "repository"
                if "workload_manifest_sha256" in doc:
                    pinned = pinned_workloads(f, doc, manifests)
                    basis = "candidate" if pinned else "unconfirmed"
                    if not pinned:
                        notices.append(
                            "应用配方文件缺失或指纹不符，无法确认正式工作负载。"
                        )
                official = {n for n in doc["applications"] if KEY.fullmatch(n)}
                selected = {
                    n: r["run"]
                    for n, r in doc["applications"].items()
                    if n in official
                    and isinstance(r.get("run"), str)
                    and RUN.fullmatch(r["run"])
                }
                review = doc.get("offline_review", {})
                bound_reports = review.get("receipts", {})
                for name, run in selected.items():
                    key = (sha, run, name)
                    if "rows" in review:
                        entry = receipts.setdefault(key, {})
                        entry["rowBinding"] = review["rows"].get(name) or {}
                        entry["cohortVerifier"] = review.get("verifier_sha256")
                        formal_reports[key] = None
                    if run in bound_reports:
                        formal_reports[key] = offline_receipts(
                            bound_reports[run], sha
                        ).get(name)
                bindings[sha] = WorkloadScope(pinned, official, selected, basis)
                for name, r in doc["applications"].items():
                    if (
                        r.get("run")
                        and name in official
                        and r.get("verdict") in VERDICTS
                    ):
                        receipts.setdefault((sha, r["run"], name), {})["ledger"] = r[
                            "verdict"
                        ]
        for path in reports:
            sha = audit_candidates.get(path.parent)
            if sha:
                run = path.name.removesuffix("-offline.json")
                for name, receipt in offline_receipts(read_json(path), sha).items():
                    receipts.setdefault((sha, run, name), {})["offline"] = receipt
        for key, report in formal_reports.items():
            entry = receipts.setdefault(key, {})
            if report is None:
                entry.pop("offline", None)
            else:
                entry["offline"] = report
        for proof in proofs:
            run, name = proof.parent.parent.name, proof.parent.name
            if KEY.fullmatch(name):
                receipts.setdefault((run, name), {}).setdefault("files", []).append(
                    proof
                )
        # Use the same fingerprint function as the producer. An older reader can still show
        # archived ledger reports without endorsing an unrecognized verifier as current.
        fingerprint = (
            pair_receipts.verifier_function(self.corpus.MANIFEST.parent)
            if proofs or formal_reports
            else None
        )
        verifier = fingerprint() if fingerprint else None
        if (
            not current and self.default_candidate is not None
            and self.default_candidate not in bindings
        ):
            raise ValueError(
                "Configured default candidate has no formal coverage ledger"
            )
        if current:
            default = current
            roster = bindings.get(current) or bindings.get(published[current]["referenceSha"])
            official = roster.names if roster else set()
        elif bindings:
            default = self.default_candidate or next(reversed(bindings))
            official = bindings[default].names
        if not official and others:
            newest = max(others, key=lambda p: p.stat().st_mtime_ns)
            official = {
                a["app"] for a in read_json(newest)["applications"]
            } & repo_workloads.keys()
        scope = "原定应用清单" if official else "仓库应用清单"
        official = official or set(repo_workloads)
        fallback = WorkloadScope(repo_workloads, official, {}, "repository")
        if index.is_file():
            with contextlib.closing(
                sqlite3.connect(index.as_uri() + "?mode=ro&immutable=1", uri=True)
            ) as db:
                db.row_factory = sqlite3.Row
                supplemental = self.application_rows(
                    db,
                    fallback,
                    bindings,
                    candidates,
                    aliases,
                    receipts,
                    manifests,
                    verifier,
                    current,
                )
        else:
            notices.append("SQLite 索引暂缺，当前读取已归档的阶段摘要。")
            supplemental = self.application_rows(
                None,
                fallback,
                bindings,
                candidates,
                aliases,
                receipts,
                manifests,
                verifier,
                current,
            )
        if self.observations.attach(
            observations, index.parent, (candidates, supplemental), aliases, stamp
        ):
            notices.append("有应用补充观察未通过原件绑定检查。")
        for case in cases.values():
            for sha in case["receipts"]:
                if valid_sha(sha):
                    candidates.setdefault(sha, {})
        native, invalid = self.gradle.collect(gradle, self.archive, stamp)
        if invalid:
            notices.append("一份 Gradle 原生用例对照未通过归档绑定检查。")
        for collection in (candidates, supplemental):
            for sha, apps in collection.items():
                for rows in apps.values():
                    for row in rows:
                        proof = native.get((sha, row["run"], row["measurement"]))
                        if (proof and row["candidateMatched"] and row["protectedArm"] == "block"
                                and row["baseline"] == proof["arms"]["baseline"]["tests"]
                                and row["protected"] == proof["arms"]["block"]["tests"]):
                            row["gradleIdentity"] = proof
        old_tests, invalid = self.handoff.collect(handoff, self.archive, stamp)
        if invalid:
            notices.append("有历史应用用例对照未通过来源核验。")
        retained, invalid = self.retention.collect(retention, self.archive, stamp)
        if invalid:
            notices.append("一份交接规则用例清单与当前源码或候选回执未能匹配。")
        offline_policies = {}
        for path in comparisons:
            try:
                sha, view = policy_comparison.read(path, script_id, cases, aliases)
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                notices.append("一份离线策略对照的版本指纹或数据未通过核验。")
                continue
            offline_policies[sha] = view
            candidates.setdefault(sha, {})
        layer_views = {}
        if current:
            candidates.setdefault(current, {})
            try:
                report = published[current]
                reference = bindings.get(report["referenceSha"])
                names = reference.names if reference else official | set(repo_workloads)
                view = layer_view.project(report, names, cases, aliases, script_id)
                view["publishedAt"] = published_at
                layer_views[current] = view
                if current not in bindings:
                    official = {r["label"] for r in view["rows"].values() if r["kind"] == "app"}
            except ValueError:
                bad_layers += 1
        if bad_layers:
            notices.append("部分快速验收报告未通过校验，页面仅显示已核实的结果。")
        if fingerprint and verifier != fingerprint():
            raise ValueError("raw verifier changed during refresh")
        if not default and candidates:
            default = max(
                candidates,
                key=lambda h: max(
                    (r["run"] for v in candidates[h].values() for r in v), default=""
                ),
            )

        def only_current(records):
            return {default: records[default]} if default in records else {}

        # The same single-version projection feeds HTTP and the portable file.
        # Unbound logs and other builds remain in the archive for offline analysis.
        for case in cases.values():
            case["receipts"] = only_current(case["receipts"])
            case.pop("hosted", None)
            case["observations"] = []
        return {
            "rules": rules,
            "targets": targets,
            "groups": groups,
            "cases": cases,
            "apps": sorted(official),
            "cohorts": {
                sha: sorted(binding.names) for sha, binding in only_current(bindings).items()
            },
            "builds": only_current(candidates),
            "supplemental": only_current(supplemental),
            "policyComparisons": only_current(offline_policies),
            "handoffCases": only_current(old_tests),
            "retainedRuleCases": only_current(retained),
            "layerReports": layer_views,
            "default": default,
            "scope": scope,
            "warnings": notices,
        }

    def bound_xml_counts(self, directory, app, manifest, watch):
        for side in ("baseline", "block"):
            folder = directory / app / side
            files = (folder / "files.json", folder / "junit.zip")
            watch.update(files)
            phase = manifest["phases"].get(app + "/" + side, {})
            if type(phase.get("junit_xml")) is not int or phase["junit_xml"] <= 0:
                return False
            key = (
                phase.get("files_sha256"),
                phase["junit_xml"],
                *(stamp(f) for f in files),
            )
            if folder not in self.junit_seals or key != self.junit_seals[folder][0]:
                self.junit_seals[folder] = (
                    key,
                    pair_receipts.sealed_junit_archive(folder, phase),
                )
            if not self.junit_seals[folder][1]:
                return False
        return True

    def application_rows(
        self, db, fallback, bindings, candidates, aliases, receipts, manifests, verifier, selected_sha=None
    ):
        def query(sql):
            return db.execute(sql) if db is not None else ()

        supplemental = {}
        indexed = {
            r["run"]: r["manifest_sha256"]
            for r in query("SELECT run,manifest_sha256 FROM runs")
        }
        observations = collections.defaultdict(collections.Counter)
        for r in query("""SELECT run,app,arm,algorithm,action,COUNT(*) AS n FROM events WHERE arm IN ('block','monitor')
                AND (kind='detection' OR event='ohmyrasp-detection') AND action IN ('log','block')
                GROUP BY run,app,arm,algorithm,action"""):
            rule = aliases.get(r["algorithm"], "~other")
            observed_id = r["algorithm"] if r["algorithm"] in aliases else ""
            observations[r["run"], r["app"], r["arm"]][
                rule, observed_id, r["action"]
            ] += r["n"]
        streams = {
            (r["run"], r["app"], r["arm"])
            for r in query(
                "SELECT run,app,arm FROM files WHERE arm IN ('block','monitor') AND path='events.jsonl'"
            )
        }
        phases = collections.defaultdict(dict)
        for row in query("""SELECT run,app,arm,tests,failed,exit_code,jvm_starts,events,blocks,junit_xml
                                 FROM phases WHERE arm IN ('baseline','block','monitor')"""):
            phases[row["run"], row["app"]][row["arm"]] = row
        junit_inputs = set()
        for file in manifests:
            directory, run = file.parent, file.parent.name
            raw = file.read_bytes()
            manifest = json.loads(raw)
            sha = manifest.get("agent_sha256")
            if not valid_sha(sha) or (selected_sha and sha != selected_sha):
                continue
            build = candidates.setdefault(sha, {})
            indexed_now = indexed.get(run) == hashlib.sha256(raw).hexdigest()
            scope = bindings.get(sha, fallback)
            selected_arms = set(manifest["selected_arms"])
            paired = {"block", "baseline"} <= selected_arms
            protected = (
                "monitor"
                if "block" not in selected_arms and "monitor" in selected_arms
                else "block"
            )
            workload = (directory / "apps.toml").read_bytes()
            if hashlib.sha256(workload).hexdigest() != manifest["apps_sha256"]:
                raise ValueError("archived workload digest mismatch")
            definitions = workloads(workload)
            for app in sorted(set(manifest["selected_apps"])):
                if not KEY.fullmatch(app) or app not in definitions:
                    continue
                definition = definitions[app]
                target, kind = scope.classify(app, definition, paired)
                if target is None:
                    continue
                for side in ("baseline", protected):
                    phase = manifest["phases"].get(app + "/" + side, {})
                    if type(phase.get("junit_xml")) is int and phase["junit_xml"] == 0:
                        junit_inputs.update(
                            directory / app / side / n
                            for n in ("junit.zip", "files.json")
                        )
                pair = phases[run, app] if indexed_now else {}
                if not indexed_now:
                    for arm in ("baseline", protected):
                        entry = manifest["phases"].get(app + "/" + arm)
                        if not entry or not entry.get("summary_present"):
                            continue
                        phase = directory / app / arm
                        files_raw = (phase / "files.json").read_bytes()
                        if (
                            hashlib.sha256(files_raw).hexdigest()
                            != entry["files_sha256"]
                        ):
                            raise ValueError("phase manifest mismatch")
                        files = json.loads(files_raw)
                        data = (phase / "summary.json").read_bytes()
                        if hashlib.sha256(data).hexdigest() != files.get(
                            "summary.json"
                        ):
                            raise ValueError("phase summary mismatch")
                        summary = json.loads(data)
                        groups = summary.get("detections", [])
                        pair[arm] = {
                            "tests": summary["tests"]["total"],
                            "failed": summary["tests"]["failed"],
                            "jvm_starts": sum(summary["agent"]["starts"].values()),
                            "events": sum(g["count"] for g in groups),
                            "blocks": sum(
                                g["count"] for g in groups if g["action"] == "block"
                            ),
                        }
                        if arm == protected:
                            counter = collections.Counter()
                            for g in groups:
                                if g.get("action") in ("log", "block"):
                                    emitted = g.get("algorithms", [])
                                    observed_id = (
                                        emitted[0]
                                        if len(emitted) == 1 and emitted[0] in aliases
                                        else ""
                                    )
                                    counter[
                                        aliases.get(
                                            observed_id,
                                            aliases.get(g.get("rule"), "~other"),
                                        ),
                                        observed_id,
                                        g["action"],
                                    ] += g["count"]
                            observations[run, app, protected] = counter
                            if "events.jsonl" in files:
                                streams.add((run, app, protected))

                base, block = pair.get("baseline"), pair.get(protected)
                state = (
                    manifest["state"]
                    if manifest["state"] in ("complete", "collecting", "interrupted")
                    else "unknown"
                )
                verdict, source, native, xml = "incomplete", "index", "", ""
                receipt = (
                    receipts.get((sha, run, app), {}) if protected == "block" else {}
                )
                bound = receipt.get("ledger")
                offline = receipt.get("offline")
                occurrences = None
                pending_review = False
                if "rowBinding" in receipt:
                    bind = receipt["rowBinding"]
                    current_phases = {
                        k: v.get("files_sha256")
                        for k, v in manifest["phases"].items()
                        if k.partition("/")[0] == app
                    }
                    pending_review = (
                        bind.get("run") != run
                        or bind.get("workload_sha256") != manifest["apps_sha256"]
                        or bind.get("phase_sha256") != current_phases
                    )
                    if pending_review:
                        bound, offline = "incomplete", None
                if offline:
                    for side, info in offline["arms"].items():
                        phase = manifest["phases"].get(app + "/" + side, {})
                        if info.get("emptyXmlArchive"):
                            valid = pair_receipts.empty_junit_archive(
                                directory / app / side, phase
                            )
                        else:
                            # Legacy reports with no XML count keep their historical semantics.
                            valid = not (info["xml"] and phase.get("junit_xml") == 0)
                        if not valid:
                            bound, offline = "incomplete", None
                            break
                review = None
                candidate_matched = False
                if all(
                    arm is not None and arm["tests"] is not None
                    for arm in (base, block)
                ):
                    key = (
                        run,
                        app,
                        *(
                            manifest["phases"]
                            .get(app + "/" + arm, {})
                            .get("files_sha256")
                            for arm in ("baseline", protected)
                        ),
                    )
                    if key not in self.comparisons:
                        self.corpus.RESULTS = directory
                        measured = {**self.corpus.OPTIONAL, **definitions[app]}
                        row = self.corpus.compare(measured, protected) or {}
                        same_candidate = row.get("agent_sha256") == sha
                        if not same_candidate:
                            row = {"verdict": "different-agent"}
                        value = row.get("verdict")
                        ids = row.get("platform_identity_comparison")
                        xml_verdict = (row.get("xml_display_comparison") or {}).get(
                            "verdict"
                        )
                        self.comparisons[key] = (
                            value if value in VERDICTS else "review",
                            ids
                            if ids
                            in (
                                "equal",
                                "different",
                                "incomplete",
                                "different-listener",
                            )
                            else "",
                            xml_verdict if xml_verdict in VERDICTS else "",
                            same_candidate,
                        )
                    verdict, native, xml, candidate_matched = self.comparisons[key]
                    source = "comparison"
                    if (
                        candidate_matched
                        and bound
                        and bound not in ("not-run", "incomplete")
                    ):
                        verdict, source = bound, "audit"
                    if candidate_matched and offline:
                        if (
                            offline["baselineTests"],
                            offline["tests"],
                            offline["events"],
                            offline["blocks"],
                            offline["starts"],
                        ) != (
                            base["tests"],
                            block["tests"],
                            block["events"],
                            block["blocks"],
                            block["jvm_starts"],
                        ):
                            verdict, source = "parser-disagreement", "conflict"
                        else:
                            review = offline["arms"]
                            prior = verdict
                            verdict, source = offline["verdict"], "offline"
                            if any(arm["mismatch"] for arm in review.values()) or (
                                bound not in (None, "not-run", "incomplete")
                                and prior != verdict
                            ):
                                verdict = "parser-disagreement"
                            if (
                                verdict != "parser-disagreement"
                                and valid_sha(verifier)
                                and receipt.get("cohortVerifier") == verifier
                                and valid_sha(
                                    receipt.get("rowBinding", {}).get("input_sha256")
                                )
                                and not pending_review
                            ):
                                occurrences = offline.get("xmlOccurrences")
                current, history, rejected = pair_receipts.select(
                    receipts.get((run, app), {}).get("files", ())
                    if protected == "block"
                    else (),
                    manifest,
                    app,
                    verifier,
                    offline_receipts,
                    (
                        base["tests"],
                        block["tests"],
                        block["events"],
                        block["blocks"],
                        block["jvm_starts"],
                    )
                    if base and block
                    else None,
                )
                if current and candidate_matched:
                    if current.get("conflict"):
                        verdict, source, review = (
                            "parser-disagreement",
                            "conflict",
                            None,
                        )
                    else:
                        review, source = current["arms"], "application"
                        verdict = (
                            "parser-disagreement"
                            if any(arm["mismatch"] for arm in review.values())
                            else current["verdict"]
                        )
                        native = current["native"]
                        xml = current["xml"] if current["xml"] in VERDICTS else ""
                    if (
                        verdict == "parser-disagreement"
                        or current.get("conflict")
                        or current.get("xmlCountsDisputed")
                        or not all(
                            p["xml"] and p["xmlMatched"] and not p["mismatch"]
                            for p in current["arms"].values()
                        )
                    ):
                        occurrences = None
                    elif "xmlOccurrences" in current:
                        pair_counts = current["xmlOccurrences"]
                        occurrences = (
                            pair_counts if occurrences in (None, pair_counts) else None
                        )
                if occurrences is not None and not self.bound_xml_counts(
                    directory, app, manifest, junit_inputs
                ):
                    occurrences = None
                if (
                    not paired
                    and block is not None
                    and block["tests"] is not None
                    and base is None
                ):
                    self.corpus.RESULTS = directory
                    loaded = self.corpus.load_arm(app, protected)
                    if loaded:
                        sample, _ = loaded
                        candidate_matched = (sample.get("identity") or {}).get(
                            "sha256"
                        ) == sha and not sample.get("agent_changed")
                obs = observations[run, app, protected]
                destination = (
                    build if kind == "formal" else supplemental.setdefault(sha, {})
                )
                destination.setdefault(target, []).append(
                    {
                        "run": run,
                        "kind": kind,
                        "measurement": app,
                        "protectedArm": protected,
                        "pairedRequested": paired,
                        "recipe": hashlib.sha256(
                            json.dumps(
                                definition, sort_keys=True, ensure_ascii=True
                            ).encode()
                        ).hexdigest()[:12],
                        "sourceRef": definition["ref"]
                        if source_key(definition)
                        else "",
                        "workloadBasis": scope.basis,
                        "selectedByLedger": kind == "formal"
                        and scope.selected.get(app) == run,
                        "imported": bool(manifest.get("historical")),
                        "state": state,
                        "verdict": verdict,
                        "platformIds": native,
                        "xmlVerdict": xml,
                        **(
                            {"xmlOccurrences": occurrences}
                            if occurrences is not None
                            else {}
                        ),
                        "source": source,
                        "ledgerVerdict": bound,
                        "cohortReviewPending": pending_review,
                        "legacyOfflineVerdict": offline["verdict"] if offline else None,
                        "legacyOfflineArms": offline["arms"]
                        if current and offline
                        else None,
                        "verification": {
                            "checked": current["checked"],
                            "verifier": current["verifier"],
                        }
                        if current and candidate_matched
                        else None,
                        "priorVerifications": history,
                        "invalidVerifications": rejected,
                        "offline": review,
                        "candidateMatched": candidate_matched,
                        "sameWorkload": kind == "formal",
                        "java": definitions[app]["java"]
                        if type(definitions[app].get("java")) is int
                        else None,
                        "baseline": base["tests"] if base else None,
                        "protected": block["tests"] if block else None,
                        "baseFailed": base["failed"] if base else None,
                        "failed": block["failed"] if block else None,
                        "starts": block["jvm_starts"] if block else None,
                        "events": block["events"] if block else None,
                        "blocks": block["blocks"] if block else None,
                        "raw": (run, app, protected) in streams,
                        "rules": [
                            {"id": k[0], "emitted": k[1], "action": k[2], "count": n}
                            for k, n in sorted(obs.items())
                        ],
                    }
                )
        for collection in (candidates, supplemental):
            for build in collection.values():
                for attempts in build.values():
                    attempts.sort(
                        key=lambda a: (a["selectedByLedger"], a["run"]), reverse=True
                    )
        self.junit_inputs = junit_inputs
        return supplemental
