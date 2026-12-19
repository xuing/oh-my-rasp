"""Build the current two-goal tree from checked results, with a repeatable SQLite query interface."""
import datetime as dt
import errno
import hashlib
import json
import math
import re
from pathlib import Path
import sqlite3

import alert_context
import application_diagnostics
import junit_failures
import stages
import explorer
import rule_sources

SCHEMA = Path(__file__).with_name("progress.sql").read_text()
DATABASE_ID = int.from_bytes(b"OMRP", "big")
APPLICATIONS = "applications"
VULNERABILITIES = "vulnerabilities"


def verified(row):
    """Require the tested build, both sets of original test results and matching protection logs."""
    if not (row.get("state") == "complete" and row.get("pairedRequested") and row.get("candidateMatched")
            and row.get("raw") and all(_number(row.get(k)) for k in ("starts", "baseline", "protected"))):
        return False
    checks = row.get("offline") or {}
    for arm in ("baseline", "block"):
        proof = checks.get(arm) or {}
        if not (proof.get("xml") and proof.get("xmlMatched")) or proof.get("mismatch"):
            return False
    protected = checks["block"]
    return bool(protected.get("events") and protected.get("eventsMatched") and row.get("verdict") in stages.COMPARABLE)


def gradle_confirms_same_tests(row):
    """Use an explanation bound to this exact run. Keep the original XML verdict in experiments."""
    proof = row.get("gradleIdentity") or {}
    return (
        row.get("sameWorkload") is True and row.get("protectedArm") == "block"
        and row.get("verdict") in {"uncompared-tests", "different-outcomes", "differs", "detections"}
        and row.get("blocks") == row.get("baseFailed") == row.get("failed") == 0
        and proof.get("explains") is True and proof.get("status") == "different-display-labels"
        and proof.get("matched") == row.get("baseline") == row.get("protected")
        and 0 < _number(proof.get("changed")) <= _number(proof.get("matched"))
    )


def classify(row):
    if row.get("blocks"):
        return "blocked_unexpected"
    before, after = row.get("baseFailed"), row.get("failed")
    if before is not None and after is not None:
        # A newly failing test matters even when another test recovered.
        previous = (row.get("failureCounts") or {}).get("previous", {})
        if after > before or previous.get("passed"):
            return "changed"
        if before and not after:
            if row.get("verdict") == "command-failed" and (row.get("commandExits") or {}).get("block") != 0:
                return "review"
            return "baseline"
        if before:
            return "review"
    if row.get("verdict") in stages.MATCHED or gradle_confirms_same_tests(row):
        return "matched"
    return "review"


def _number(value):
    return value if type(value) is int and value >= 0 else 0


def new_failure_count(row):
    previous = (row.get("failureCounts") or {}).get("previous")
    if previous:
        return previous.get("passed", 0)
    return max(0, _number(row.get("failed")) - _number(row.get("baseFailed")))


def last_finished(rows):
    return max((r for r in rows if r["state"] != "collecting"), key=lambda r: r["run"], default=None)


def latest(rows):
    # Finishing a run with unusable results must never resurrect an older pass.
    row = last_finished(rows)
    return row if row and verified(row) else None


def classify_subset(row):
    status = classify(row)
    if status == "review" and stages.sample_changed(row["verdict"], row.get("blocks")):
        return "changed"
    return status


def application(rows, samples, layer, history):
    # Select by time, never by the outcome. A retry cannot hide a previous problem while it is running.
    full = latest(rows)
    finished = stages.latest_per_workload(
        (r["run"], r.get("recipe"), r) for r in samples if r["state"] != "collecting")
    partials = [r for r in finished if verified(r)]
    selected = ([full] if full else []) + partials
    row = full or {}
    status = classify(row) if full else "pending"
    priority = {"pending": 0, "matched": 1, "baseline": 2, "review": 3, "changed": 4, "blocked_unexpected": 5}
    for part in partials:
        outcome = classify_subset(part)
        if priority[outcome] > priority[status]:
            status, row = outcome, part
    incomplete = len(finished) != len(partials)
    if not full and incomplete and status == "matched":
        status = "review"
    if full and gradle_confirms_same_tests(full):
        native = full["gradleIdentity"]
        label = f"{native['changed']:,} 项测试的显示名不同。按 Gradle 的用例编号核对，{native['matched']:,} 项测试结果一致。"
    elif full and full.get("verdict") == "matched-tests-different-labels":
        label = "两组显示名不同，测试框架记录的用例和结果相同。"
    else:
        label = ""
    reads = layer.get("uriReads")
    previous = (row.get("failureCounts") or {}).get("previous", {})
    if reads and history.get("localDifferent"):
        status = "changed"
        change = "增加" if reads["actual"] > reads["expected"] else "减少"
        label = f"健康检查读取请求路径的次数从 {reads['expected']} 次{change}到 {reads['actual']} 次。"
        if reads["actual"] == reads["expected"] + 1:
            label += "应用选好路由后仍能改写路径，防护会在进入业务前再读一次。"
    elif previous.get("skipped") and not previous.get("passed"):
        label = f"开启防护后失败的测试里，有 {previous['skipped']} 项在关闭防护时被跳过。"
    elif status == "changed":
        before, after = _number(row.get("baseFailed")), _number(row.get("failed"))
        if previous.get("passed"):
            label = f"关闭防护时有 {before} 项失败，开启后有 {after} 项失败，其中 {previous['passed']} 项原本通过。"
        elif before == after:
            label = "两组失败数量相同，但运行结果有差异。"
        else:
            label = f"关闭防护时有 {before} 项失败" if before else "关闭防护时没有失败记录"
            label += f"，开启后有 {after} 项失败。"
    elif status == "baseline":
        label = f"关闭防护时有 {_number(row.get('baseFailed'))} 项失败。"
    elif status == "review" and (row.get("commandExits") or {}).get("block") and not row.get("failed"):
        label = "开启防护时测试命令执行失败，报告中没有失败用例，需核对测试是否完整。"
    elif status == "review" and row.get("verdict") == "command-failed" and not row.get("commandExits"):
        label = "测试命令执行失败，无法核实两组退出码。"
    elif status == "review" and row.get("failed") and row.get("baseFailed") == row["failed"]:
        label = f"两组各有 {row['failed']} 项失败。"
        if row.get("verdict") == "different-failure-messages":
            label += "失败的用例相同，但报错内容不同。"
        elif previous.get("failed") == row["failed"]:
            label = f"同样的 {row['failed']} 项测试在开启和关闭防护时都失败了。"
        else:
            label += "无法据此判断防护是否影响了这些测试。"
    elif status == "review" and row.get("failed") and row.get("baseFailed"):
        label = f"关闭防护时有 {row['baseFailed']} 项失败，开启后有 {row['failed']} 项失败。"
    elif not row and any(r.get("state") in {"complete", "interrupted"} for r in rows + samples):
        status = "review"
        label = "有运行记录，但还不能核实两组结果。"
    if status == "changed" and _number(row.get("baseline")) > _number(row.get("protected")):
        difference = row["baseline"] - row["protected"]
        label += f"开启防护后少了 {difference} 条测试记录，原因有待核实。"
    if full and layer.get("behavior") == "worker-options-mismatch":
        if status != "changed":
            status = "review"
        label += "有测试进程未按计划加载防护。"
    blocked = sum(_number(r.get("blocks")) for r in selected)
    logs = sum(_number(rule.get("count")) for r in selected for rule in r.get("rules", []) if rule["action"] == "log")
    if blocked:
        status = "blocked_unexpected"
    return dict(status=status, full=bool(full), partial=bool(partials), incomplete=incomplete, note=label, blocks=blocked,
                logs=logs, tests=_number(full and full.get("protected")), before=_number(row.get("baseFailed")),
                after=_number(row.get("failed"))), full, partials


def vulnerability(row, case, build):
    """A script's exit status or a historical policy replay alone does not establish a detection."""
    receipt = case.get("receipts", {}).get(build)
    boundary = row.get("setupOnly") or case.get("boundary")
    status, note, action = "pending", "", None
    if boundary:
        note = "只验证了安装或授权步骤，还没有验证漏洞能否被检测。"
    elif receipt:
        last = receipt["last"]
        if len(last) != 1:
            status, note = "review", "同一次运行有不同结果，需要核对。"
        elif last[0] == "passed" or (last[0] == "failed" and receipt.get("verifiedAction") == "miss"):
            action = receipt.get("verifiedAction")
            if action in ("block", "log", "miss"):
                status = {"block": "blocked", "log": "detected", "miss": "missed"}[action]
            else:
                status, note = "review", "测试已结束，记录没有确认本次是否检测到漏洞。"
        elif last[0] != "skipped":
            status, note = "failed", "完整测试没有成功结束，不能据此判断是否漏报。"
    return dict(status=status, full=bool(action), partial=False, note=note, blocks=int(action == "block"),
                logs=0, tests=0, before=0, after=0)


def next_step(goal, outcome, running, checks, boundary):
    state = outcome["status"]
    if running == "queued" and state in ("pending", "review") and not (outcome["full"] or outcome["partial"]):
        return "等待测试资源"
    instructions = {
        "blocked_unexpected": "查明正常操作被拦截的原因",
        "changed": "比较开关防护时的应用行为",
        "baseline": "先排查未开防护时的失败",
        "failed": "检查未完成的测试",
        "review": "核对测试与原始记录",
        "missed": "查明漏报原因并增加回归测试",
    }
    if state in instructions:
        return instructions[state]
    if running:
        return "等待测试结束"
    if any(r["status"] == "changed" for r in checks.values()):
        return "检查与预期不符的测试"
    if outcome["logs"]:
        return "确认告警是否为误报"
    if state == "detected":
        return "核对是否应当拦截"
    if outcome["full"]:
        return ""
    if goal == APPLICATIONS:
        return "完成应用的全部测试"
    if boundary:
        return "补齐测试环境和完整测试记录"
    if checks["recordings"]["status"] == "no-input":
        return "补充本场景的检测记录"
    return "补充当前版本的完整测试记录"


def _started(run):
    try:
        return dt.datetime.strptime(run[:16], "%Y%m%dT%H%M%SZ").replace(tzinfo=dt.timezone.utc).isoformat()
    except (ValueError, TypeError):
        return None


def _store_timing(db, key, scope, selected, layer):
    run = selected["run"]
    if scope == "full":
        timing = layer.get("alertTiming")
        if not timing or timing["run"] != run:
            return
    else:
        timing = layer.get("sampleAlertTiming", {}).get(run)
        if not timing:
            return
    amount = sum(hit["count"] for hit in selected["rules"] if hit["action"] == "log")
    counts = timing["before"], timing["later"], timing["unknown"]
    if amount and amount == sum(counts):
        db.execute("INSERT INTO alert_timing VALUES(?,?,?,?,?,?,?)",
                   (key, run, scope, timing["first_worker_ms"], *counts))


def _experiment(db, key, item, scope, selected):
    db.execute("INSERT INTO experiments VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
        key, item["run"], scope, int(selected), int(verified(item)), item["state"], item.get("verdict"),
        item.get("java"), _started(item["run"]), item.get("recipe"), item.get("baseline"), item.get("protected"),
        item.get("baseFailed"), item.get("failed"), item.get("blocks"), item.get("events"), item.get("starts"),
        item.get("minimumPassed")))
    exits = item.get("commandExits")
    if exits is not None and verified(item):
        if (item.get("verdict") != "command-failed" or set(exits) != {"baseline", "block"}
                or any(type(code) is not int for code in exits.values()) or not any(exits.values())):
            raise ValueError("Invalid command exit codes")
        db.execute("INSERT INTO command_exits VALUES(?,?,?,?,?)",
                   (key, item["run"], scope, exits["baseline"], exits["block"]))
    retries = item.get("retryCounts")
    if (selected and retries and not item.get("failed") and not item.get("baseFailed")
            and item["baseline"] - retries["baseline"] == item["protected"] - retries["block"]):
        db.execute("INSERT INTO test_retries VALUES(?,?,?,?,?,?)",
                   (key, item["run"], scope, retries["methods"], retries["baseline"], retries["block"]))


def _incomplete_tests(attempts):
    for attempt in attempts:
        if attempt["verdict"] != "baseline-too-small":
            continue
        title = "完整测试" if attempt["scope"] == "full" else "局部测试"
        if attempt["baseline_tests"] == attempt["protected_tests"] == 0:
            yield f"有一次{title}两组都没有记录到用例结果，未计入对比。"
            continue
        passed, minimum = attempt["baseline_passed"], attempt["minimum_passed"]
        if type(passed) is int and type(minimum) is int and 0 <= passed < minimum:
            message = f"{title}未计入对比。关闭防护时有 {passed} 项通过，至少需要 {minimum} 项。"
        else:
            message = title + "未计入对比。关闭防护时通过的测试数量不足。"
        before, after = attempt["baseline_failed"], attempt["protected_failed"]
        if type(before) is int and type(after) is int:
            message += f"关闭防护时失败 {before} 项，开启后失败 {after} 项。"
        yield message


def _rules(db, key, stage, values, source, count=1):
    for rule in set(values):
        db.execute("INSERT INTO check_rules VALUES (?,?,?,?,?) ON CONFLICT DO UPDATE SET occurrences=occurrences+excluded.occurrences",
                   (key, stage, rule, source, count))


def _steps(db, key, layer):
    if not layer.get("layers"):
        return {stage: dict(status="no-input", comparisons=0, differences=0) for stage in stages.STAGES[:-1]}
    checks = stages.split(layer)
    for name, details in layer["layers"].items():
        for source, n in details["sources"].items():
            stage = ("components" if name == "hook" else "examples" if source in stages.EXAMPLES else "recordings")
            db.execute("INSERT INTO test_sources VALUES (?,?,?,?)", (key, stage, source, n))
        # Never assign a rule to a narrower source than the recorded association.
        _rules(db, key, {"hook": "components", "policy": "recordings", "detector": "detector"}[name],
               details["rules"], name)
    return checks


def guest_activity(archive, build):
    """Show isolated or queued workloads before their JVM reports become available."""
    try:
        import fcntl
    except ImportError:
        return {}
    if not build or not re.fullmatch("[0-9a-f]{64}", build):
        return {}
    checks = archive / "candidates" / ("sha256-" + build) / "checks"
    if (checks.is_symlink() or checks.parent.is_symlink()
            or not checks.resolve().is_relative_to(archive.resolve())):
        return {}
    batch = checks / "complete-applications/batch.json"
    if batch.is_symlink() or batch.parent.is_symlink() or not batch.is_file():
        return {}
    plan = json.loads(batch.read_bytes())
    if plan.get("candidate_sha256") != build:
        return {}
    def coordinator(state, settings):
        lock = state.with_name("coordinator.lock")
        config = state.with_name(settings)
        if state.parent.is_symlink() or any(p.is_symlink() or not p.is_file() for p in (state, config, lock)):
            return {}, {}
        # The JSON can outlive the owner. SMB can return EACCES on contention.
        with lock.open("rb") as file:
            try:
                fcntl.flock(file, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                return json.loads(config.read_bytes()), json.loads(state.read_bytes())
        return {}, {}

    active = {}
    workload = plan.get("workloads_sha256")
    for app, filename in plan.get("private_guest_workloads", {}).items():
        if (not re.fullmatch("[a-z0-9][a-z0-9._-]*", app)
                or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*/coordinator\.json", filename)):
            continue
        state = checks / filename
        settings, status = coordinator(state, "collector-plan.json")
        if (settings.get("candidate_sha256") == status.get("candidate_sha256", build) == build
                and settings.get("collector_commit") and status.get("collector_commit") == settings["collector_commit"]
                and status.get("state") == "running"):
            original = state.parent / "original"
            checking = state.with_name("runs.json").is_file() or (
                not original.is_symlink() and (original / "runs.json").is_file())
            active[app] = {"phase": "checking" if checking else "isolated"}
            continue
        # A repeat uses a separate workspace so the original result stays available
        # until the new pair is verified. Its plan must refer to that exact first run.
        retry = checks / (app + "-reversed-full")
        settings, status = coordinator(retry / "coordinator.json", "plan.json")
        original = settings.get("original", "")
        if (settings.get("build") != build or status.get("candidate_sha256") != build
                or not isinstance(workload, str) or not re.fullmatch("[0-9a-f]{64}", workload)
                or settings.get("recipe") != workload or settings.get("order") != ["block", "baseline"]
                or not settings.get("collector") or settings["collector"] != status.get("collector_commit")
                or status.get("state") not in ("running", "queued")
                or not isinstance(original, str) or not re.fullmatch(r"\d{8}T\d{6}Z-[a-f0-9]{12}", original)):
            continue
        manifest = archive / "jvm-evidence" / original / "run.json"
        if manifest.resolve() != manifest.absolute() or not manifest.is_file():
            continue
        prior = json.loads(manifest.read_bytes())
        if (prior.get("state") != "complete" or prior.get("agent_sha256") != build
                or prior.get("apps_sha256") != workload or prior.get("runner_head") != settings["collector"]
                or prior.get("selected_apps") != [app] or prior.get("selected_arms") != ["baseline", "block"]):
            continue
        phase = "checking" if (retry / "original/runs.json").is_file() else "isolated"
        active[app] = {"phase": "queued" if status["state"] == "queued" else phase}
    if isinstance(workload, str) and re.fullmatch("[0-9a-f]{64}", workload):
        planned = {a for names in plan.get("groups", {}).values() for a in names}
        for folder in checks.glob("*-exclusive-capacity"):
            app = folder.name.removesuffix("-exclusive-capacity")
            if app not in planned or app in active:
                continue
            settings, status = coordinator(folder / "coordinator.json", "basis.json")
            if (settings.get("candidate_sha256") == status.get("candidate_sha256") == build
                    and settings.get("workload_sha256") == workload
                    and status.get("state") == "waiting-for-both-slots"):
                active[app] = {"phase": "queued"}
    return active


def _running(items, changes):
    pending = [row for row in items if row.get("state") == "collecting"]
    if changes:
        return changes["phase"]
    if not pending:
        return None
    item = max(pending, key=lambda r: r["run"])
    if any(item["run"] < row["run"] for row in items if row.get("state") == "complete"):
        return None
    if item.get("liveStage") in ("prepare", "baseline", "protected", "checking"):
        return item["liveStage"]
    if item.get("protected") is not None:
        return "checking"
    return "protected" if item.get("baseline") is not None else "queued"


def build_database(view, activity=None, phases=(), history=(), binding=None, locations=None, diagnostics=()):
    """The database is a rebuildable index. Original files remain the source of each measurement."""
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    try:
        db.execute(f"PRAGMA application_id={DATABASE_ID}")
        db.executescript(SCHEMA)
        current = view.get("default")
        report = (view.get("layerReports") or {}).get(current, {})
        apps = view.get("cohorts", {}).get(current) or view.get("apps", [])
        catalogue = view.get("cases", {})
        active = {"advisory-" + sid: case for sid, case in catalogue.items() if not case.get("legacy")}
        rows = {key: item for key, item in report.get("rows", {}).items()
                if item["kind"] == "app" or key in active}
        for app in apps:
            rows.setdefault("app-" + app, dict(kind="app", label=app))
        # The current scripts determine the plan. A previous report can neither hide new work
        # nor keep retired scenarios in the current denominator.
        for key, case in active.items():
            rows.setdefault(key, dict(kind="advisory", label=case["product"], targets=case.get("targets", [])))
        db.execute("INSERT INTO snapshot VALUES(1,?,?,?,?)",
                   (current, report.get("reportSha"), report.get("publishedAt"), view["updated"]))
        db.executemany("INSERT INTO rule_details VALUES(?,?,?,?,?,?)", (
            (name, r["scope"], r["method"], r["operation"], r["signal"], r["normal"])
            for name, r in view.get("checkFacts", {}).items()))
        retained = view.get("retainedRuleCases", {}).get(current, {})
        db.executemany("INSERT INTO rule_tests VALUES(?,?,?,?,?,?,?,?)", (
            (name, retained["hostedRun"], r["total"], r.get("identical", 0), r.get("changed", 0),
             r.get("missing", 0), r.get("decisionOnly", 0), r.get("classified", 0))
            for name, r in retained.get("rules", {}).items()))
        for key, layer in rows.items():
            app = layer["kind"] == "app"
            goal = APPLICATIONS if app else VULNERABILITIES
            role = layer["label"]
            case = {} if app else view["cases"].get(key.removeprefix("advisory-"), {})
            targets = list(dict.fromkeys(layer.get("targets") or case.get("targets", [])))
            title = role if app else case.get("title") or (targets[0] if targets else role)
            runtime = case.get("jdk", "")
            boundary = bool(not app and (case.get("boundary") or layer.get("setupOnly")))
            actual, samples = [], []
            full, partials, running = None, [], None
            if app:
                actual = [r for r in view.get("builds", {}).get(current, {}).get(role, [])
                          if r.get("sameWorkload", True)]
                samples = view.get("supplemental", {}).get(current, {}).get(role, [])
                rechecks = view.get("handoffCases", {}).get(current, {}).get(role, {})
                outcome, full, partials = application(actual, samples, layer, rechecks)
                running = _running(actual + samples, (activity or {}).get(role))
                runtime = (full or next(iter(partials), {})).get("java")
            else:
                outcome = vulnerability(layer, case, current)
            status = outcome["status"]
            collection = ("collected" if outcome["full"] and status not in ("baseline", "review")
                          else layer.get("priorCollection", "missing"))
            db.execute("INSERT INTO scenarios VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                key, goal, role, str(runtime or ""), title, int(boundary), running, status,
                int(outcome["full"]), int(outcome["partial"]), outcome["blocks"], outcome["logs"],
                outcome["tests"], outcome["before"], outcome["after"], outcome["note"], "", collection))
            if app and rechecks.get("total"):
                counts = tuple(rechecks.get(field, 0) for field in
                               ("formalPass", "formalOther", "localPass", "localDifferent", "unmeasured"))
                if any(type(n) is not int or n < 0 for n in counts) or sum(counts) != rechecks["total"]:
                    raise ValueError("Inconsistent application recheck counts")
                db.execute("INSERT INTO application_rechecks VALUES(?,?,?,?,?,?)", (key, *counts))
            db.executemany("INSERT INTO targets VALUES(?,?)", ((key, label) for label in targets))
            if not app:
                group = view.get("groups", {}).get(key.removeprefix("advisory-"), {})
                info = group.get("explanation")
                if info:
                    db.execute("INSERT INTO advisory_roots VALUES(?,?,?,?,?)",
                               (key, info["title"], info["cause"], info["fix"], info.get("bulletin")))
                    db.executemany("INSERT INTO issue_causes VALUES(?,?,?)",
                                   ((key, code, explanation) for code, explanation in info.get("issues", {}).items()))
                _rules(db, key, "source", group.get("rules", []), "script", count=0)
                inputs = layer.get("inputRules", {})
                if inputs:
                    detector = layer["layers"]["detector"]
                    if (not inputs.keys() <= set(detector["rules"])
                            or any(type(n) is not int or n <= 0 for n in inputs.values())
                            or sum(inputs.values()) > detector["sources"].get("archived-event", 0)):
                        raise ValueError("Unbound archived input rule")
                    db.executemany("INSERT INTO input_rule_checks VALUES(?,?,?)",
                                   ((key, rule, count) for rule, count in inputs.items()))
            checks = _steps(db, key, layer)
            db.executemany("INSERT INTO policy_actions VALUES(?,?,?,?,?)", (
                (key, rule, context, action, count) for rule, modes in layer.get("actions", {}).items()
                for context, result in modes.items() for action, count in result.items()))
            for scope, items, chosen in (("full", actual, [full] if full else []), ("components", samples, partials)):
                selected_ids = {entry["run"] for entry in chosen}
                for item in items:
                    _experiment(db, key, item, scope, item["run"] in selected_ids)
                for selected in chosen:
                    _store_timing(db, key, scope, selected, layer)
                    output = selected.get("outputReview")
                    if output:
                        count = _number(output["distinct"])
                        if not count or not re.fullmatch("[0-9a-f]{64}", output["phase"]):
                            raise ValueError("Unbound output observation")
                        db.execute("INSERT INTO application_diagnostics VALUES(?,?,?,?,?,?,NULL)",
                                   (key, selected["run"], scope, "output-review", json.dumps({"distinct": count}), output["phase"]))
                    for hit in selected["rules"]:
                        db.execute("INSERT INTO application_events VALUES(?,?,?,?,?,?) "
                                   "ON CONFLICT DO UPDATE SET occurrences=occurrences+excluded.occurrences",
                                   (key, selected["run"], scope, hit["id"], hit["action"], hit["count"]))
                    alert_context.store(db, key, scope, selected, layer.get("compilerAlerts"))
                    junit_failures.store(db, key, scope, selected)
            for partial in partials:
                part = checks["components"]
                part["comparisons"] += _number(partial["protected"])
                verdict = classify_subset(partial)
                if verdict == "matched":
                    if part["status"] == "no-input":
                        part["status"] = "equal"
                else:
                    difference = verdict in ("changed", "blocked_unexpected")
                    if difference:
                        part["differences"] += max(1, new_failure_count(partial))
                    if part["status"] != "changed":
                        part["status"] = "changed" if difference else "unknown"
            if outcome.get("incomplete") and checks["components"]["status"] != "changed":
                # A successful isolated hook check cannot clear an incomplete application test.
                checks["components"]["status"] = "unknown"
            if not app:
                proof = case.get("receipts", {}).get(current)
                if proof:
                    run = proof["latest"]
                    db.execute("INSERT INTO experiments(scenario,run,scope,selected,verified,state,verdict,started) "
                               "VALUES (?,?,?,1,?,?,?,?)", (key, run, "full", int(outcome["full"]), "complete",
                                                          status, _started(run)))
                    if outcome["full"]:
                        if "verifiedRuleActions" in proof:
                            for rule, actions in proof["verifiedRuleActions"].items():
                                for action in set(actions):
                                    _rules(db, key, "full", [rule], action)
                        elif len(proof.get("verifiedRules", [])) == 1:
                            _rules(db, key, "full", proof["verifiedRules"], proof["verifiedAction"])
            final = classify(full) if full else status if not app else "pending"
            if not full and last_finished(actual):
                final = "review"
            if full and layer.get("behavior") == "worker-options-mismatch":
                final = "review"
            checks["full"] = dict(status=final, comparisons=outcome["tests"] if app else int(outcome["full"]),
                                  differences=new_failure_count(full) if full else 0)
            db.executemany("INSERT INTO stages VALUES(?,?,?,?,?,?)", (
                (key, position, stage, checks[stage]["status"], checks[stage]["comparisons"],
                 checks[stage]["differences"]) for position, stage in enumerate(stages.STAGES, 1)))
            task = next_step(goal, outcome, running, checks, boundary)
            if collection != "collected" and not running and status in {"matched", "pending"} and not outcome["full"]:
                task = "补齐测试环境" if boundary else "先完成一次全流程测试并保存数据"
            db.execute("UPDATE scenarios SET next_step=? WHERE id=?", (task, key))
        db.executemany("INSERT INTO phases VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", phases)
        application_diagnostics.store(db, diagnostics)
        for key, document in history:
            add_verification(db, key, document, current, binding or {}, rows, catalogue)
        explorer.populate(db, view, rows)
        db.executemany("INSERT INTO rule_sources VALUES(?,?,?,?,?,?,?)", rule_sources.selected(db, locations))
        db.commit()
        return db
    except BaseException:
        db.close()
        raise


def project(db, locations=None):
    """Public output contains summaries and known rule labels only. Never include test names, code or private paths."""
    totals = {row["goal"]: dict(row) for row in db.execute("SELECT * FROM totals")}
    if VULNERABILITIES in totals:
        totals[VULNERABILITIES].update(db.execute(
            """SELECT COUNT(*) AS cves, COUNT(*) FILTER(WHERE detected>0) AS detected_cves,
                      COUNT(*) FILTER(WHERE blocked=scenarios) AS blocked_cves,
                      COUNT(*) FILTER(WHERE missed>0) AS missed_cves
                 FROM cve_coverage""").fetchone())
    groups = {}
    for row in db.execute("SELECT * FROM scenarios ORDER BY goal,product,title,id"):
        groups[row["id"]] = dict(row, stages=[], targets=[], rules=[], attempts=[])
    if VULNERABILITIES in totals:
        # Checking what to do with a known finding never exercises the detector.
        # A scenario can have both kinds of checks, each with several inputs.
        inputs = decisions = 0
        for key, samples, actions in db.execute("""
                SELECT s.id,
                       SUM(CASE WHEN t.source='archived-event' THEN t.checks ELSE 0 END),
                       SUM(CASE WHEN t.source IN ('finding','runner-finding') THEN t.checks ELSE 0 END)
                  FROM scenarios s LEFT JOIN test_sources t ON t.scenario=s.id AND t.stage='recordings'
                 WHERE s.goal=? GROUP BY s.id""", (VULNERABILITIES,)):
            groups[key]["inputChecks"] = samples
            groups[key]["decisionChecks"] = actions
            inputs += bool(samples)
            decisions += bool(actions)
        totals[VULNERABILITIES].update(input_cases=inputs, decision_cases=decisions)
    for row in db.execute("SELECT * FROM stages ORDER BY scenario,position"):
        groups[row["scenario"]]["stages"].append(dict(row))
    for key, value in db.execute("SELECT scenario,target FROM targets ORDER BY target"):
        groups[key]["targets"].append(value)
    for row in db.execute("SELECT * FROM advisory_roots"):
        groups[row["scenario"]]["explanation"] = dict(row)
    for key, code, issue in db.execute("SELECT * FROM issue_causes ORDER BY scenario,target"):
        groups[key]["explanation"].setdefault("issues", {})[code] = issue
    for row in db.execute("SELECT * FROM rules ORDER BY scenario,rule"):
        groups[row["scenario"]]["rules"].append(dict(row))
    if VULNERABILITIES in totals and db.execute("PRAGMA user_version").fetchone()[0] >= 17:
        for key, rule, checks in db.execute("SELECT scenario,rule,checks FROM input_rule_checks ORDER BY scenario,rule"):
            groups[key].setdefault("inputRules", {})[rule] = checks
        overlap = other = 0
        for item in groups.values():
            if not item.get("inputChecks"):
                continue
            listed = {v["rule"] for v in item["rules"] if v["source"] == "script"}
            tested = item.get("inputRules", {})
            if not listed or sum(tested.values()) != item["inputChecks"]:
                continue
            item["inputOverlap"] = len(listed.intersection(tested))
            if item["inputOverlap"]:
                overlap += 1
            else:
                other += 1
        totals[VULNERABILITIES].update(input_overlap=overlap, input_other=other,
                                      input_unassigned=totals[VULNERABILITIES]["input_cases"] - overlap - other)
    for key, rule, context, action, n in db.execute("SELECT * FROM policy_actions ORDER BY scenario,rule,context,action"):
        actions = groups[key].setdefault("actions", {}).setdefault(rule, {})
        actions.setdefault(context, {})[action] = n
    if db.execute("PRAGMA user_version").fetchone()[0] >= 16:
        # Aggregate each side before joining. A run may log more than one rule,
        # and selected runs without timing must contribute to the unknown count.
        for key, scope, before, later, logged in db.execute("""
            SELECT scenario,scope,before,later,logged FROM (
                SELECT scenario,scope,SUM(before) AS before,SUM(later) AS later
                FROM alert_timing GROUP BY scenario,scope
            ) JOIN (
                SELECT scenario,scope,SUM(occurrences) AS logged
                FROM application_events WHERE action='log' GROUP BY scenario,scope
            ) USING(scenario,scope)"""):
            field = "alertTiming" if scope == "full" else "componentAlertTiming"
            groups[key][field] = dict(before=before, later=later, unknown=logged-before-later)
    else:
        for row in db.execute("SELECT scenario,before,later,unknown FROM alert_timing"):
            groups[row["scenario"]]["alertTiming"] = dict(row)
    alert_context.project(db, groups)
    junit_failures.project(db, groups)
    exits = {}
    if db.execute("PRAGMA user_version").fetchone()[0] >= 18:
        exits = {(key, run, scope): dict(baseline=before, protected=after)
                 for key, run, scope, before, after in db.execute(
                     "SELECT scenario,run,scope,baseline,protected FROM command_exits")}
    finished = {}
    for row in db.execute("""SELECT e.scenario,e.run,e.test_definition,e.started,e.scope,e.verdict,e.state,e.verified,e.selected,
                            e.baseline_tests,e.protected_tests,e.baseline_failed,e.protected_failed,e.blocks,e.events,
                            e.minimum_passed,p.passed AS baseline_passed,p.duration AS baseline_seconds,
                            b.duration AS protected_seconds
                           FROM experiments e JOIN scenarios s ON e.scenario=s.id
                           LEFT JOIN phases p ON p.run=e.run AND p.app=s.product AND p.arm='baseline'
                                AND p.tests=e.baseline_tests AND p.failed=e.baseline_failed
                                AND p.tests=p.passed+p.failed+p.skipped
                           LEFT JOIN phases b ON b.run=e.run AND b.app=s.product AND b.arm='block'
                                AND b.tests=e.protected_tests AND b.failed=e.protected_failed
                                AND b.tests=b.passed+b.failed+b.skipped AND b.manifest=p.manifest
                                AND length(b.manifest)=64 AND b.manifest NOT GLOB '*[^0-9a-f]*'
                                AND b.jvm_starts=e.starts AND b.blocks=e.blocks AND b.event_count=e.events
                           ORDER BY e.started DESC,e.run DESC"""):
        app = groups[row["scenario"]]
        attempt = dict(row)
        run = attempt.pop("run")
        if codes := exits.get((row["scenario"], run, attempt["scope"])):
            attempt["commandExits"] = codes
        definition = attempt.pop("test_definition")
        if app["goal"] == APPLICATIONS and attempt["state"] != "collecting":
            scope = attempt["scope"]
            identity = (scope, definition if scope == "components" else None)
            finished.setdefault(row["scenario"], []).append((run, identity, attempt))
        before, after = attempt.pop("baseline_seconds"), attempt.pop("protected_seconds")
        if (app["goal"] == APPLICATIONS and attempt["selected"] and attempt["verified"]
                and all(type(t) in (int, float) and math.isfinite(t) and t > 0 for t in (before, after))):
            attempt["seconds"] = dict(baseline=before, protected=after)
        app["attempts"].append(attempt)
    for key, item in groups.items():
        if item["goal"] == APPLICATIONS:
            current = stages.latest_per_workload(finished.get(key, ()))
            item["limitations"] = list(_incomplete_tests(current))
            scope = "full" if item["has_full"] else "components"
            runs = [a for a in current if a["scope"] == scope]
            if runs and all("seconds" in a for a in runs):
                total = sum(a["seconds"]["baseline"] + a["seconds"]["protected"] for a in runs)
                if math.isfinite(total):
                    item["testSeconds"] = round(total, 3)
    for row in db.execute("SELECT * FROM application_rechecks"):
        item = groups[row["scenario"]]
        counts = {k: row[k] for k in row.keys() if k != "scenario"}
        item["rechecks"] = counts
        labels = {"full_passed": "在完整对比中两边都通过", "full_other": "在完整对比中缺少结果或未在两边都通过",
                  "partial_passed": "在局部复测中两边都通过", "partial_changed": "在局部复测中仍有差异",
                  "missing": "尚未复测"}
        detail = "，".join(f"{n} 项{labels[k]}" for k, n in counts.items() if n)
        item["limitations"].append(f"此前有 {sum(counts.values())} 项测试只在开启防护时失败。本版有 {detail}。")
    for key, scope, methods, before, after in db.execute(
            "SELECT scenario,scope,methods,baseline,protected FROM test_retries ORDER BY scenario,scope"):
        item = groups[key]
        item.setdefault("retries", []).append(dict(scope=scope, methods=methods, baseline=before, protected=after))
        title = "完整对比" if scope == "full" else "局部测试"
        item["limitations"].append(f"{title}中有 {methods} 项测试重试后通过。"
                                   f"关闭防护时重试 {before} 次，开启后重试 {after} 次。原始记录包含每次尝试。")
    if db.execute("PRAGMA user_version").fetchone()[0] >= 14:
        application_diagnostics.project(db, groups)
        missing = 0
        for scenario, count in db.execute("""
                SELECT scenario, SUM(json_extract(metrics, '$.distinct')) FROM application_diagnostics
                WHERE kind='output-review' GROUP BY scenario"""):
            missing += count
            groups[scenario]["outputReview"] = count
            groups[scenario]["limitations"].append(
                f"控制台和 JUnit 报告中有 {count} 条相同的防护记录未出现在事件文件中。"
                "这些记录需要核对，未计入告警或拦截。")
        if missing:
            totals[APPLICATIONS]["outputReview"] = missing
    for item in db.execute("""SELECT scenario,checked_utc,question,rule,seconds,case_count,stage,stage_status,result
                              FROM latest_checks_by_question ORDER BY scenario,seq"""):
        row = groups[item["scenario"]]
        latest = dict(item)
        row.setdefault("latestCheck", latest)
        row.setdefault("checksByQuestion", []).append(latest)
    queue = [row[0] for row in db.execute("SELECT id FROM work_queue")]
    descriptions = {row["rule"]: dict(row) for row in db.execute("SELECT * FROM rule_details")}
    for row in db.execute("SELECT * FROM rule_tests"):
        descriptions[row["rule"]]["tests"] = {k: row[k] for k in row.keys() if k != "rule"}
    details = explorer.project(db, groups, descriptions)
    fragments = {(rule, s["revision"], s["path"], s["line"], s["end_line"], s["content_sha256"]): s["snippet"]
                 for rule, sources in (locations or {}).items() for s in sources}
    for row in db.execute("SELECT * FROM rule_sources ORDER BY rule,basis IS NULL,path,line"):
        key = tuple(row[k] for k in ("rule", "revision", "path", "line", "end_line", "content_sha256"))
        source = rule_sources.public(row, fragments.get(key))
        if row["basis"]:
            source["condition"] = alert_context.BASES[row["basis"]].title
            source["conditionKey"] = row["basis"]
        descriptions[row["rule"]]["code"].append(source)
    return dict(totals=totals, scenarios=groups, queue=queue, ruleDetails=descriptions, **details)


def phase_rows(archive, view):
    """Import performance metadata only. A database row alone cannot count a passing test."""
    path = archive / "jvm-evidence/index.sqlite3"
    build = view.get("default")
    if not path.is_file() or not build or path.is_symlink():
        return []
    from contextlib import closing

    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as source:
        required = {"runs": {"run", "agent_sha256", "manifest_sha256"}, "phases": {
            "run", "app", "arm", "seconds", "tests", "passed", "failed", "skipped", "jvm_starts", "events",
            "blocks", "jfr_files", "sampled_jvms", "image_manifest"}}
        for table, keys in required.items():
            if not keys <= {field[1] for field in source.execute("PRAGMA table_info(" + table + ")")}:
                return []
        return source.execute(
            """SELECT run,app,arm,seconds,tests,passed,failed,skipped,jvm_starts,events,blocks,jfr_files,
                      sampled_jvms,image_manifest,manifest_sha256
                 FROM phases JOIN runs USING(run) WHERE agent_sha256=?""", (build,)).fetchall()


def verification_files(archive, build):
    if not isinstance(build, str) or not re.fullmatch("[a-f0-9]{64}", build):
        return []
    path = archive / "candidates" / ("sha256-" + build) / "checks/verification-history"
    if not path.resolve().is_relative_to(archive.resolve()) or path.is_symlink():
        raise ValueError("Invalid verification archive")
    return sorted(path.glob("*.json"))


def read_verifications(files):
    for path in files:
        if path.is_symlink():
            raise ValueError("Unexpected link in the verification history")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != path.stem:
            raise ValueError("Verification content changed")
        yield path.stem, json.loads(data)


def add_verification(db, key, record, current, report, scenarios, catalogue=None):
    """Record partial attempts without using them to advance a full application or advisory verdict."""
    from coverage_data import script_id, valid_sha

    question = record["question"]
    rule = record["rule"]
    seconds = record["seconds"]
    if (record["candidate_sha256"] != current or record["schema"] != 1 or not record["cases"]
            or question not in {"rule", "decision", "component", "behavior", "detection", "prevention"}
            or (rule is not None and not re.fullmatch(r"[a-zA-Z0-9_.+-]{1,128}", rule))
            or not valid_sha(record["pack_sha256"]) or not valid_sha(record["reader_sha256"])
            or type(seconds) not in (int, float) or not math.isfinite(seconds) or not 0 <= seconds <= 50):
        raise ValueError("Invalid verification identity")
    timestamp = dt.datetime.fromisoformat(record["checked_utc"])
    if timestamp.utcoffset() != dt.timedelta():
        raise ValueError("Expected UTC verification time")
    same = record["pack_sha256"] == report.get("inputs") and record["reader_sha256"] == report.get("reader")
    if question == "behavior" or (question == "component" and not rule):
        same = same and record["measurements_sha256"] == report.get("measurements")
    if question in ("detection", "prevention"):
        observations = record.get("observations", {})
        if (not observations.keys() <= record["cases"].keys()
                or not all(valid_sha(h) for h in observations.values())):
            raise ValueError("Invalid protection record")
        for name, outcome in record["cases"].items():
            if not name.startswith("advisory/"):
                raise ValueError("Not an advisory test")
            source = (catalogue or {}).get(script_id(name[9:]), {})
            receipt = source.get("receipts", {}).get(current, {})
            same = same and receipt.get("verifiedObservation") == observations.get(name)
            measured = outcome.get("measurement")
            if measured:
                action = measured.get("action")
                if (action not in {"block", "log", "miss"} or not observations.get(name)
                        or measured.get("digest") != observations[name]):
                    raise ValueError("Unbound protection record")
                same = same and action == receipt.get("verifiedAction")
            if outcome["status"] == "passed":
                if (not measured or len(outcome["steps"]) != len(stages.STAGES)
                        or measured["action"] not in (("block", "log") if question == "detection" else ("block",))):
                    raise ValueError("No matching full test for the recorded outcome")
    db.execute("INSERT INTO verification_runs VALUES(?,?,?,?,?,?,?,?,?,?,?)", (
        key, timestamp.isoformat(), question, rule, current, record["pack_sha256"], record["reader_sha256"],
        record["measurements_sha256"], seconds, int(same), len(record["cases"])))
    for name, result in record["cases"].items():
        kind, _, value = name.partition("/")
        if kind not in {"app", "advisory"}:
            raise ValueError("Unexpected verification subject")
        case = "app-" + value if kind == "app" else "advisory-" + script_id(value)
        if case not in scenarios:
            continue
        states = result["steps"]
        conclusion = result["status"]
        if (conclusion not in {"passed", "changed", "needs_evidence", "collect_first"}
                or [s["stage"] for s in states] != list(stages.STAGES[:len(states)])
                or any(s["status"] not in {"equal", "no-input", "changed", "unknown"} for s in states)
                or (conclusion == "passed" and (not states or states[-1]["status"] != "equal"))
                or (conclusion == "passed" and question == "behavior" and len(states) != len(stages.STAGES))
                or (conclusion == "collect_first") != (not states)):
            raise ValueError("Invalid verification steps")
        db.execute("INSERT INTO verification_results VALUES(?,?,?)", (key, case, conclusion))
        if question in ("detection", "prevention") and result.get("measurement"):
            action = result["measurement"]
            db.execute("INSERT INTO verification_observations VALUES(?,?,?,?)",
                       (key, case, action["digest"], action["action"]))
        for position, step in enumerate(states, 1):
            db.execute("INSERT INTO verification_steps VALUES(?,?,?,?,?)",
                       (key, case, position, step["stage"], step["status"]))
