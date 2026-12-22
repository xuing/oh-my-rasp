"""Read local coverage metadata. Only the fields explicitly selected here reach the dashboard."""

from __future__ import annotations

import collections
import contextlib
import functools
import hashlib
import importlib.util
import json
import re
import sqlite3
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import gradle_observations
import layer_view
import rule_retention
import handoff_outcomes
import application_observations
import output_review
import junit_failures
import junit_retries
import pair_receipts
import policy_comparison
import protection_result
import analysis_catalogue
import explorer
import stages

SHA = re.compile(r"[0-9a-f]{64}\Z")
KEY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,127}\Z")
RUN = re.compile(r"\d{8}T\d{6}Z-[a-f0-9]{12}\Z")
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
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
    "unverified-java-launches",
    "shared-failures",
    "different-failure-messages",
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
    mentioned = set()
    for script in test_files(repo):
        mentioned.update(script_labels(script, stamp(script))[0])
    asserted = {alias[k] for k in mentioned if k in alias}
    for rule in rules.values():
        rule["asserted"] = rule["id"] in asserted
    return rules, alias


@functools.cache
def catalogue_modules():
    # Standalone checks that read sealed records do not need the source checkout.
    scripts = Path(__file__).resolve().parents[2] / "java-agent/scripts"
    if str(scripts) not in sys.path:
        sys.path.insert(0, str(scripts))
    import acceptance_scripts
    import rule_catalogue
    return acceptance_scripts, rule_catalogue


def test_files(repo):
    scripts, _ = catalogue_modules()
    return scripts.runtime_and_vulhub_scripts(repo / "java-agent/acceptance")


@functools.lru_cache(maxsize=512)
def script_labels(path, version):
    _, rule_catalogue = catalogue_modules()
    body = path.read_bytes()
    text = body.decode(encoding="utf-8", errors="replace")
    return rule_catalogue.tokens(text), CVE.findall(text), hashlib.sha256(body).hexdigest()


def scenario_catalogue(repo, aliases):
    """Discover current test scripts. A CVE or rule mentioned in source is a search label, never an outcome."""
    acceptance_scripts, _ = catalogue_modules()
    root = repo / "java-agent/acceptance/vulhub"
    reviewed = json.loads(analysis_catalogue.ADVISORIES.read_bytes())
    names, targets, groups = {}, {}, {}
    for path in acceptance_scripts.vulhub_scripts(root.parent):
        name = path.relative_to(root).as_posix()
        if not safe_path(name) or path.is_symlink() or path.parent.is_symlink():
            continue
        tokens, identifiers, signature = script_labels(path, stamp(path))
        sid = script_id(name)
        titles = sorted(set(c.upper() for c in CVE.findall(name) + identifiers))
        explanation = analysis_catalogue.cause(reviewed.get(name), titles)
        if explanation and explanation.get("cve"):
            titles.append(explanation["cve"])
        product = name.split("/")[0]
        keys = titles or [name.removesuffix(".sh")]
        named = sorted({aliases[k] for k in tokens if k in aliases})
        groups[sid] = dict(heading=product, ids=titles, targets=keys, rules=named, cases=[sid],
                           explanation=explanation)
        suffix, _ = acceptance_scripts.split_leaf(path.stem)
        label = suffix.replace("-", " ").strip() or "默认场景"
        names[name] = dict(title=titles[0] if titles else (explanation or {}).get("title", label),
                           scriptSha=signature, rules=named)
        for key in keys:
            item = targets.setdefault(key, dict(id=key, products=[], groups=[], paths=[]))
            if product not in item["products"]:
                item["products"].append(product)
            item["groups"].append(sid)
    return targets, groups, names


def legacy_targets(targets, inventory):
    """Old exports may have an inventory without a current test plan. Use its identifiers as labels only."""
    for entry in inventory.get("environments", []):
        path = entry.get("path")
        if not entry.get("java_scope") or not safe_path(path):
            continue
        for identifier in entry.get("identifiers", []):
            if isinstance(identifier, str) and CVE.fullmatch(identifier):
                key = identifier.upper()
                targets.setdefault(key, dict(id=key, products=[path.split("/")[0]], groups=[], paths=[path]))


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
    import report_observations
    acceptance_scripts, _ = catalogue_modules()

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
    observations = collections.defaultdict(list)
    conflicts = {}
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
                try:
                    h = report_observations.result_build(meta, row)
                except ValueError:
                    # The conflicting result belongs to neither build with certainty.
                    # Do not revive an older success for either one.
                    invalid += 1
                    for source in (meta, row):
                        build = source.get("agent_sha256")
                        if valid_sha(build):
                            conflicts[s, build] = max(run_id, conflicts.get((s, build), ""))
                    continue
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
                if valid_sha(h) and isinstance(names, dict) and state in {"passed", "failed"}:
                    observations[s, h, run_id].append((f.parent, row.get("protection_sha256")))

        except (OSError, ValueError, KeyError, TypeError):
            invalid += 1
    for s, row in cases.items():
        row["boundary"] = bool(acceptance_scripts.BOUNDARY.search(s))
        _, token = acceptance_scripts.split_leaf(Path(s).stem)
        row["legacy"] = bool(token and token.endswith("-legacy"))
        jdk = re.search(r"(?:java|jdk)([0-9]+)", s, re.I)
        row["jdk"] = jdk[1] if jdk else ""
        row["targets"] = []
        if not row["boundary"]:
            for build, result in row["receipts"].items():
                if conflicts.get((s, build), "") >= result["latest"]:
                    continue
                sources = observations[s, build, result["latest"]]
                if len(result["last"]) != 1 or len(sources) != 1 or not sources[0][1]:
                    continue
                directory, checksum = sources[0]
                try:
                    observed = protection_result.read(
                        directory, checksum, run=result["latest"], build=build, script=s, source=names[s], aliases=alias)
                    if result["last"] == ["passed"] or observed["verifiedAction"] == "miss":
                        result.update(observed)
                except (KeyError, TypeError, OSError, ValueError):
                    invalid += 1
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


def collection_stage(manifest, app, protected):
    """Show the last confirmed stage without treating container preparation as a test."""
    phases = manifest.get("phases", {})
    if app + "/" + protected in phases:
        return "checking"
    if app + "/baseline" in phases:
        return "protected"
    if app + "/prepare" in phases:
        return "baseline"
    # The image is captured after acquiring a slot and creating the container.
    # A batch shares its image inventory, so a sibling may still be waiting.
    images = manifest.get("runtime_images")
    if (manifest.get("selected_apps") == [app] and isinstance(images, dict)
            and any(valid_sha(value) for value in images.values())):
        return "prepare"
    return "queued"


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
        self.failure_counts = {}
        self.output_review = output_review.OutputReview()
        self.retries = junit_retries.RetryReports()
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
        publication = self.archive / "candidates" / layer_view.CURRENT
        if not publication.exists() and not publication.is_symlink():
            publication = self.archive / layer_view.CURRENT
        layer_pointers = ([publication] if publication.exists() or publication.is_symlink()
                          else self.candidate_files("*/checks/offline-acceptance/latest-layers.json"))
        others = self.candidate_files("fix*/corpus-progress.json")
        summaries = runner_summaries(self.archive, self.report_dirs)
        index = self.archive / "jvm-evidence/index.sqlite3"
        manifests = sorted(
            f for f in index.parent.glob("*/run.json") if RUN.fullmatch(f.parent.name)
        )
        proofs = pair_receipts.receipt_paths(manifests)
        tracked = [
            analysis_catalogue.ADVISORIES,
            analysis_catalogue.CHECKS,
            explorer.TYPES,
            explorer.HOOKS,
            *test_files(self.repo),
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
            *(p for f in summaries for p in sorted((f.parent / "observations").glob("*.json"))),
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
        # Preserve the order of all watched files, including missing inputs.
        with ThreadPoolExecutor(max_workers=8) as pool:
            versions = list(pool.map(stamp, tracked))
        return versions, (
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
        targets, groups, scripts = scenario_catalogue(self.repo, aliases)
        if not layer_pointers and self.inventory_path and self.inventory_path.is_file():
            legacy_targets(targets, read_json(self.inventory_path))
        cases, invalid = case_evidence(scripts, summaries, {}, aliases)
        for name, info in scripts.items():
            cases[script_id(name)]["title"] = info["title"]
        for group in groups.values():
            for case in group["cases"]:
                cases[case]["targets"].extend(group["targets"])
        for case in cases.values():
            case["targets"] = sorted(set(case["targets"]))
        if invalid:
            notices.append(f"有 {invalid} 份验收汇总无法读取。")
        if not summaries:
            notices.append("未找到漏洞验收运行汇总。")
        pointer, candidate, current, published_at = layer_view.select(layer_pointers, self.archive, self.default_candidate)
        published, bad_layers = self.layers.collect([pointer] if pointer else [], self.archive, stamp)
        if published and current not in published:
            raise ValueError("Published build changed during refresh")
        if current:
            # Keep the reference roster for validating the report, never its measured outcomes.
            checks = candidate / "checks"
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
                if current and sha not in (current, published.get(current, {}).get("referenceSha")):
                    continue
                candidates.setdefault(sha, {})
                audit_candidates[f.parent] = sha
                pinned, basis = repo_workloads, "repository"
                if "workload_manifest_sha256" in doc:
                    pinned = pinned_workloads(f, doc, manifests)
                    basis = "candidate" if pinned else "unconfirmed"
                    if not pinned:
                        notices.append(
                            "应用测试配置缺失或内容已变化，无法确认是否跑完了原定测试。"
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
            roster = bindings.get(current) or bindings.get(published.get(current, {}).get("referenceSha"))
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
            notices.append("有应用测试记录与原始报告不符。")
        for case in cases.values():
            for sha in case["receipts"]:
                if valid_sha(sha):
                    candidates.setdefault(sha, {})
        native, invalid = self.gradle.collect(gradle, self.archive, stamp)
        if invalid:
            notices.append("一份 Gradle 测试结果与原始文件不符。")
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
            if any(p.is_dir() and not any(p.glob("hosted-rule-cases-*.json")) for p in retention):
                notices.append("规则测试清单尚未核实，缺少相应的 CI 结果。")
            else:
                notices.append("有一份规则测试清单与当前代码或测试结果不符。")
        offline_policies = {}
        for path in comparisons:
            try:
                sha, view = policy_comparison.read(path, script_id, cases, aliases)
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                notices.append("有一份策略检查结果与当前版本不符。")
                continue
            offline_policies[sha] = view
            candidates.setdefault(sha, {})
        layer_views = {}
        self.publication = {}
        if current:
            candidates.setdefault(current, {})
        if current in published:
            try:
                report = published[current]
                if report.get("unavailableReviews"):
                    notices.append("有编译告警无法与保存的源码核对，已保留原始告警计数。")
                reference = bindings.get(report["referenceSha"])
                names = reference.names if reference else official | set(repo_workloads)
                view = layer_view.project(report, names, cases, aliases, script_id)
                view["publishedAt"] = published_at
                layer_views[current] = view
                self.publication = dict(inputs=report["packSha"], reader=report.get("readerSha"),
                                        measurements=report.get("measurementsSha"))
                if current not in bindings:
                    official = {r["label"] for r in view["rows"].values() if r["kind"] == "app"}
            except ValueError:
                bad_layers += 1
        if bad_layers:
            notices.append("最新的快速验收报告无法核实，已停止展示这部分结果。")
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
            "checkFacts": analysis_catalogue.checks(rules),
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

    def failure_summary(self, directory, app, manifest, sides, watch):
        reports, totals = {}, {}
        for arm, info in sides.items():
            expected = info["failed"] if info else 0
            if not expected:
                continue
            folder = directory / app / arm
            files = (folder / "files.json", folder / "junit.zip")
            watch.update(files)
            phase = manifest["phases"].get(app + "/" + arm, {})
            if any(path.is_symlink() for path in (directory, folder.parent, folder, *files)):
                return {}
            key = (phase.get("files_sha256"), phase.get("junit_xml"), expected, *(stamp(path) for path in files))
            if folder not in self.failure_counts or self.failure_counts[folder][0] != key:
                counts = junit_failures.inspect(folder, phase, arm, expected, self.corpus.report_arm)
                if not counts or key[-2:] != tuple(stamp(path) for path in files):
                    return {}
                self.failure_counts[folder] = key, counts
            reports[arm] = self.failure_counts[folder][1]
            totals[arm] = info["tests"] if "tests" in info.keys() else None
        result = {arm: report.counts for arm, report in reports.items()}
        if previous := junit_failures.transitions(reports, totals):
            result["previous"] = previous
        return result

    @staticmethod
    def application_index(db, aliases, selected_sha):
        """Read only selected runs. Look up event files by the complete SQLite primary key."""
        scope = "SELECT run FROM runs WHERE agent_sha256 = ? OR ? IS NULL"

        def query(sql):
            return db.execute(sql, (selected_sha, selected_sha)) if db is not None else ()

        indexed = {
            r["run"]: r["manifest_sha256"]
            for r in query("SELECT run,manifest_sha256 FROM runs WHERE agent_sha256 = ? OR ? IS NULL")
        }
        observations = collections.defaultdict(collections.Counter)
        for r in query(f"""SELECT run,app,arm,algorithm,action,COUNT(*) AS n FROM events
                WHERE run IN ({scope}) AND arm IN ('block','monitor')
                AND (kind='detection' OR event='ohmyrasp-detection') AND action IN ('log','block')
                GROUP BY run,app,arm,algorithm,action"""):
            rule = aliases.get(r["algorithm"], "~other")
            observed_id = r["algorithm"] if r["algorithm"] in aliases else ""
            observations[r["run"], r["app"], r["arm"]][
                rule, observed_id, r["action"]
            ] += r["n"]
        streams = set()
        phases = collections.defaultdict(dict)
        for row in query(f"""SELECT run,app,arm,tests,failed,exit_code,jvm_starts,events,blocks,junit_xml,
                     EXISTS (SELECT 1 FROM files f WHERE f.run=p.run AND f.app=p.app
                             AND f.arm=p.arm AND f.path='events.jsonl') AS recorded
                     FROM phases p WHERE run IN ({scope}) AND arm IN ('baseline','block','monitor')"""):
            phases[row["run"], row["app"]][row["arm"]] = row
            if row["recorded"] and row["arm"] != "baseline":
                streams.add((row["run"], row["app"], row["arm"]))
        return indexed, observations, streams, phases

    def application_rows(
        self, db, fallback, bindings, candidates, aliases, receipts, manifests, verifier, selected_sha=None
    ):
        indexed, observations, streams, phases = self.application_index(db, aliases, selected_sha)
        supplemental = {}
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
                    # The saved manifest can advance before SQLite is refreshed.
                    # A stale stream cannot certify an arm in the new manifest.
                    streams.discard((run, app, protected))
                    observations.pop((run, app, protected), None)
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
                            "exit_code": summary.get("exit_code"),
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
                retries = None
                if (sha == selected_sha and state == "complete" and paired and candidate_matched
                        and base and block and verdict in ("uncompared-tests", "different-repetitions", "different-outcomes", "differs")
                        and not base["failed"] and not block["failed"] and base["tests"] != block["tests"]):
                    retries = self.retries.read(
                        directory, app, manifest, {"baseline": base["tests"], "block": block["tests"]},
                        junit_inputs, stamp, self.corpus.report_arm)
                destination = (
                    build if kind == "formal" else supplemental.setdefault(sha, {})
                )
                destination.setdefault(target, []).append(
                    {
                        "run": run,
                        "kind": kind,
                        "measurement": app,
                        "protectedArm": protected,
                        "minimumPassed": definition.get("min_tests"),
                        "pairedRequested": paired,
                        "recipe": stages.workload_identity(definition, manifest),
                        "sourceRef": definition["ref"]
                        if source_key(definition)
                        else "",
                        "workloadBasis": scope.basis,
                        "selectedByLedger": kind == "formal"
                        and scope.selected.get(app) == run,
                        "imported": bool(manifest.get("historical")),
                        "state": state,
                        "liveStage": collection_stage(manifest, app, protected) if state == "collecting" else None,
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
                        "retryCounts": retries,
                        "outputReview": self.output_review.read(directory, app, manifest, junit_inputs, stamp)
                        if sha == selected_sha and state == "complete" and paired and candidate_matched
                        and protected == "block" and current and not current.get("conflict") else None,
                        "failureCounts": self.failure_summary(
                            directory, app, manifest, {"baseline": base, "block": block}, junit_inputs
                        ) if sha == selected_sha and state == "complete" and paired and candidate_matched else {},
                        "sameWorkload": kind == "formal",
                        "java": definitions[app]["java"]
                        if type(definitions[app].get("java")) is int
                        else None,
                        "baseline": base["tests"] if base else None,
                        "protected": block["tests"] if block else None,
                        "baseFailed": base["failed"] if base else None,
                        "failed": block["failed"] if block else None,
                        "commandExits": junit_failures.command_exits(
                            directory, app, manifest, {"baseline": base, "block": block}, junit_inputs
                        ) if sha == selected_sha and state == "complete" and paired and candidate_matched
                        and protected == "block" and verdict == "command-failed" else None,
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
