"""Link independent observations to the selected application run without changing its verdict."""
from collections import Counter
import hashlib
import json
import math
import re
from typing import NamedTuple

import alert_evidence
import database_diagnostics
import gradle_output
from alert_context import BASES, GIT, SOURCE_CHECKS
from handoff_outcomes import RUN, SHA

ARMS = ("baseline", "block")
REPORTS = ("application-diagnostics", "git-process-observations")

# All text is owned by the view. Only measured numbers, never test parameters,
# host names, commands or raw exception messages, are eligible for substitution.
MESSAGES = {
    "clean-build": "原始构建重新编译了服务类，AspectJ 跳过了权限检查代码的重新插入。"
                   "在测试前清理构建目录，用同样的 {total:,} 项复测，两组原先失败的 {fixed} 项均恢复通过，"
                   "其余结果不变。两组各通过 {passed:,} 项，跳过 {skipped} 项。",
    "browser-driver": "首次运行时，浏览器驱动管理工具无法解析下载站点的域名，两组各有 {tests} 项失败。"
                      "改用镜像自带的驱动后，开关防护复测相同的 {tests} 项，全部通过，没有跳过或告警。",
    "gradle-methods": "开关防护各通过 {passed:,} 项，跳过 {skipped} 项。{changed} 项测试的显示名称不同。"
                      "按 Gradle 记录的模块、类和方法名核对，两组的执行次数和结果都一致。",
    "http-inputs": "两组各通过 {passed} 项，跳过 {skipped} 项。{varied} 项测试把随机文本写进了名称，"
                   "两组输入不同，无法直接匹配。用相同的 {values} 段文本复测，两组各 {calls} 次编码检查均通过。"
                   "跳过的测试中有 {offline} 项需要解析外部域名，改用本机 HTTPS 服务补测后两组均通过。",
    "map-xml": "在 {original} 项测试中，{reads} 条告警指向 GeoServer 自带的 DTD 文件（用于描述 XML 结构），"
               "另有 {loopback} 条指向测试文件中的本机地址。单独复测其中 {tests} 项，两组全部通过。"
               "{methods} 个测试方法在解析返回的地图服务说明时，开关防护两组各读取这份 DTD 文件 {reads} 次。"
               "开启防护后每次读取都记录了告警，没有拦截。",
    "cxf-health": "Apache CXF 是开发 Web 服务的 Java 框架。上游测试用模拟请求直接调用服务。"
                  "另在 Tomcat 10、Tomcat 11 和 Jetty 12 中，开关防护各发出 {requests} 次 HEAD 健康检查，"
                  "全部返回 200，没有告警或拦截。带计数器的请求每次都只读取一次路径。",
    "local-resolution": "单独复测默认端口请求时，两组都无法解析域名。将域名指向本机测试服务后，这一项在两组都通过。",
    "local-http-suite": "原环境中，两组都因域名解析失败而无法完成默认端口请求。"
                        "改用本地 HTTP 服务复测相同的 {tests:,} 项，两组各通过 {passed:,} 项、跳过 {skipped:,} 项。"
                        "只有这项请求的结果发生变化。原环境仍记录为失败。",
    "merge-tool": "单独复测时，两组都找不到合并工具。配置工具后，两组都在启动工具前按预期取消。",
    "concurrent-read": "两个线程同时更新同一 Git 分支。单独复测各 {trials} 次，关闭防护时失败 {baseline} 次，开启后失败 {protected} 次。",
    "concurrent-update": "两个线程同时更新同一 Git 分支。每种配置下，开关防护各复测 {trials} 次。"
                         "限制为 2 个 CPU、1 GB 内存时，关闭防护失败 {quota_before} 次，开启后失败 {quota_after} 次。"
                         "固定 4 个 CPU、16 GB 内存时，关闭防护失败 {pinned_before} 次，开启后失败 {pinned_after} 次。"
                         "两种配置同时改变了 CPU 和内存，无法单独判断哪一项影响了结果。",
    "update-results": "原测试要求一个线程创建分支，另一个拿不到锁。另加日志复测时，"
                      "{failures} 次断言失败都是因为另一个线程返回了“无需修改”。"
                      "核对了 {updates:,} 次更新，分支都指向预期提交。原测试没有记录线程返回值。",
    "database-start": "关闭防护时，测试日志记录了 SQL Server 启动失败。另有 {ports} 项在容器启动前读取端口。",
    "database-cache": "关闭防护时，SQL Server 在就绪前退出。首项失败的测试耗时约 {seconds} 秒，"
                      "随后 {ports} 项在读取容器端口时失败，合计耗时 {later_ms:,} 毫秒。"
                      "测试驱动在启动前就缓存容器，启动失败后，后续测试可能复用未就绪的容器。",
    "database-order": "单独复测两个 SQL Server 测试类，每次 {tests} 项。先开启防护，通过 {block_passed} 项、"
                      "失败 {block_failed} 项、跳过 {block_skipped} 项。再关闭防护，通过 {baseline_passed} 项、"
                      "失败 {baseline_failed} 项、跳过 {baseline_skipped} 项。完整测试的结果单独保留。",
    "scheduler-reads": "本轮完整测试中，两组的 {sql_tests} 项 SQL Server 测试结果一致。"
                       "关闭防护时，Derby 定时任务只记录到 {observed} 次触发，测试要求至少 {expected} 次。"
                       "调度器运行的 {baseline_span_ms:,} 毫秒内，调度线程等待读取 Derby 响应用了 {baseline_ms:,} 毫秒。"
                       "开启防护时测试通过，{block_span_ms:,} 毫秒内记录到 {block_ms:,} 毫秒的读取等待。"
                       "只统计持续至少 20 毫秒的读取，不能据此判断防护是否影响了速度。",
    "query-timing": "两次查询相隔 {baseline} 毫秒，期间垃圾回收暂停了约 {pause} 毫秒。"
                    "开启防护后相隔 {protected} 毫秒。默认缓存时间为 {delay} 毫秒，尚不能确认缓存是否因此过期。",
    "class-cache": "单独复测时，首次写入 {modules} 个模块的缓存触发了告警，重复读取没有新增告警。两组文件内容一致。",
    "entity-reference": "用相同的本地文件引用单独检查，{environments} 种 Java 组合都只告警。检查没有打开文件。",
    "git-gradle": "两组都记录到 {queries} 次 Gradle 查询 Git。每条 Git 告警在对应时间内都只有一条匹配记录。",
    "git-gradle-mixed": "两组都记录到 {queries} 次 Gradle 查询 Git。按时间核对，{matched} 条告警能单独对应，"
                        "另有 {ambiguous} 条无法逐条区分。",
    "git-ambiguous": "两组各有 {queries} 次 Git 查询经过 Groovy。时间相近的记录有多条，无法逐条对应告警。",
    "git-groovy": "两组各有 {queries} 次 Git 查询经过 Groovy。按时间核对，{matched} 条告警只有一条对应记录，"
                  "{ambiguous} 条有多条可能的记录。",
    "git-unrecorded": "两组的 JVM 记录都没有采集进程启动事件，无法用它们定位这些 Git 查询的调用来源。",
    "listener-repeat": "容器无法解析自己的主机名，两组各有 {headers} 项请求头测试失败。将主机名指向本机后，"
                       "两组各 {tests} 项都通过。另将异步测试各重复 {trials} 次，回调顺序与预期不符的情况"
                       "在关闭防护时出现 {baseline} 次，开启后出现 {protected} 次。",
}


def require(ok):
    if not ok:
        raise ValueError("Unbound application diagnostic")


class Diagnostic(NamedTuple):
    app: str
    run: str
    manifest: str
    report: str
    kind: str
    metrics: dict
    failures: dict
    alerts: dict
    previous: str | None = None
    previous_manifest: str | None = None
    scope: str = "full"
    alternate: tuple[str, str] | None = None


class Retest(NamedTuple):
    app: str
    report: str
    manifests: dict
    metrics: dict
    source: str


def retests(data, checks, build, key, raw):
    """Only transfer totals from a checked comparison, never the original test names."""
    require(SHA.fullmatch(data["report"]) and SHA.fullmatch(data["comparison"]))
    content = raw(checks / "subset-verification.json")
    require(hashlib.sha256(content).hexdigest() == data["comparison"])
    comparison = json.loads(content)
    counts = comparison["upstream"]["applications"]
    require(comparison["report_sha256"] == data["report"] and comparison["candidate_sha256"] == build
            and set(counts) == set(data["runs"]))
    for app, manifests in data["runs"].items():
        require(re.fullmatch("[a-z0-9][a-z0-9._-]*", app) and isinstance(manifests, dict))
        if not manifests:
            continue
        for run, seal in manifests.items():
            require(RUN.fullmatch(run) and SHA.fullmatch(seal)
                    and comparison["pairs"]["sample/" + app + "/" + run]["application"] == app)
        metrics = {name: count(counts[app][name]) for name in
                   ("original_passed", "paired", "passed_both", "regressions", "not_retested")}
        require(metrics["paired"] + metrics["not_retested"] == metrics["original_passed"]
                and metrics["passed_both"] + metrics["regressions"] <= metrics["paired"])
        yield Retest(app, data["report"], manifests, metrics, key)


def store_retest(db, item):
    scenario = "app-" + item.app
    current = db.execute("""
        SELECT 1 FROM scenarios JOIN snapshot ON snapshot.report=?
        WHERE scenarios.id=? AND has_full=0 AND has_partial=1
    """, (item.report, scenario)).fetchone()
    if not current:
        return
    # Require exactly the same selected pairs, including all their phase receipts.
    runs = db.execute("""
        SELECT e.run, p.manifest, b.manifest, e.baseline_tests, e.protected_tests
        FROM experiments e
        LEFT JOIN phases p ON p.run=e.run AND p.app=? AND p.arm='baseline'
             AND p.tests=e.baseline_tests AND p.failed=e.baseline_failed
        LEFT JOIN phases b ON b.run=e.run AND b.app=? AND b.arm='block'
             AND b.tests=e.protected_tests AND b.failed=e.protected_failed
             AND b.event_count=e.events AND b.blocks=e.blocks AND b.jvm_starts=e.starts
        WHERE e.scenario=? AND e.scope='components' AND e.selected AND e.verified
    """, (item.app, item.app, scenario)).fetchall()
    if {r[0] for r in runs} != item.manifests.keys() or any(
            left != right or left != item.manifests[run] for run, left, right, _, _ in runs):
        return
    if item.metrics["paired"] > sum(min(r[3], r[4]) for r in runs):
        return
    db.execute("INSERT INTO application_diagnostics VALUES(?,?,?,?,?,?,?)",
               (scenario, max(item.manifests), "components", "retested", json.dumps(item.metrics), item.source, None))


def pointers(archive, build):
    if not build or not SHA.fullmatch(build):
        return []
    checks = archive / "candidates" / ("sha256-" + build) / "checks"
    return [checks / name / "current" for name in REPORTS]


def count(n):
    require(type(n) is int and 0 <= n < 2**31)
    return n


def alert_observation(row, archive, raw, build, report):
    app, stamp, metrics = alert_evidence.verified_metrics(row, archive, raw, build)
    return Diagnostic(app, row["run"], stamp, report, row["kind"], metrics, {}, {}, scope=row["scope"])


def paired_trial(row, checks, meta, raw, app, directory, scope):
    """An independent trial must refer to the same build and both original phases."""
    plan, receipt = row["plan"], row["receipt"]
    require(row["scope"] == scope and SHA.fullmatch(plan) and SHA.fullmatch(receipt))
    content = raw(checks / directory / plan / (receipt + ".json"))
    require(hashlib.sha256(content).hexdigest() == receipt)
    record = json.loads(content)
    require(record["schema"] == 1 and record["run"] == row["run"] and record["plan"] == plan
            and record["agent"] == meta["agent_sha256"]
            and all(SHA.fullmatch(record["phases"][a]) for a in ARMS)
            and record["phases"] == {a: meta["phases"][app + "/" + a]["files_sha256"] for a in ARMS})
    return record


def clean_build(row, checks, meta, raw):
    """Tie a rebuild to both full-suite measurements and their four phase hashes."""
    require(row["scope"] == "full" and SHA.fullmatch(row["receipt"])
            and RUN.fullmatch(row["clean"]) and row["run"] < row["clean"])
    content = raw(checks / "shiro-full/clean-verify" / ("verified-" + row["receipt"] + ".json"))
    require(hashlib.sha256(content).hexdigest() == row["receipt"])
    trial = json.loads(content)
    repeat = raw(checks.parents[2] / "jvm-evidence" / row["clean"] / "run.json")
    after = json.loads(repeat)
    require(trial["schema"] == 1 and trial["agent"] == meta["agent_sha256"] == after["agent_sha256"]
            and after["state"] == "complete" and after["selected_apps"] == ["shiro"] and set(after["selected_arms"]) == set(ARMS))
    fixed = len(trial["changes"])
    require(fixed > 0 and fixed == len(set(trial["changes"])) and all(SHA.fullmatch(h) for h in trial["changes"]))
    prepared = trial["prepared"]
    require(prepared and all(count(n) > 0 for n in prepared.values()))
    passed, skipped = (count(trial["clean"]["arms"]["baseline"]["tests"][s]) for s in ("passed", "skipped"))
    for part, rid, source, failed in (("initial", row["run"], meta, fixed), ("clean", row["clean"], after, 0)):
        run = trial[part]
        require(run["run"] == rid and run["command"] == source["apps_sha256"])
        for arm in ARMS:
            side = run["arms"][arm]
            tests = side["tests"]
            seal = run["phases"][arm]
            require(SHA.fullmatch(seal) and seal == source["phases"]["shiro/" + arm]["files_sha256"]
                    and count(side["total"]) == passed + skipped and count(tests["skipped"]) == skipped
                    and count(tests["passed"]) == passed - failed and count(tests.get("failed", 0)) == failed
                    and (count(side["starts"]) > 0) == (arm == "block")
                    and (count(side["skipped_weaves"]) > 0) == bool(failed)
                    and side["classes"].keys() == prepared.keys()
                    and all(count(side["classes"][k]["advice"]) == (0 if failed else n) for k, n in prepared.items()))
    metrics = dict(total=passed + skipped, fixed=fixed, passed=passed, skipped=skipped)
    return metrics, (row["clean"], hashlib.sha256(repeat).hexdigest())


def browser_retry(row, prior, current, archive, raw):
    """Both attempts must have run the same browser tests with the same build and image."""
    require(row["scope"] == "components")
    identities = set()

    def bound(folder, name, files):
        data = raw(folder / name)
        require(hashlib.sha256(data).hexdigest() == files[name])
        return data

    for attempt, source in (("previous", prior), ("run", current)):
        retry = attempt == "run"
        for arm in ARMS:
            folder = archive / "jvm-evidence" / row[attempt] / "javalin" / arm
            index = raw(folder / "files.json")
            require(hashlib.sha256(index).hexdigest() == source["phases"]["javalin/" + arm]["files_sha256"])
            files = json.loads(index)

            info = json.loads(bound(folder, "summary.json", files))
            cases = json.loads(bound(folder, "tests.json", files))
            log = bound(folder, "test.console.log", files)
            require(info["app"] == "javalin" and info["arm"] == arm and not info["timed_out"]
                    and not info["agent_changed"] and not info["detections"]
                    and bool(info["agent"]["starts"]) == (arm == "block")
                    and (info.get("identity") or {}).get("sha256") == (source["agent_sha256"] if arm == "block" else None)
                    and info["exit_code"] == (0 if retry else 1))
            require(isinstance(cases, dict) and len(cases) == count(info["tests"]["total"]) > 0
                    and count(info["tests"]["passed" if retry else "failed"]) == len(cases)
                    and count(info["tests"]["skipped"]) == 0
                    and set(cases.values()) == ({"passed"} if retry else {"failed"})
                    and (b"UnknownHostException: googlechromelabs.github.io" in log) != retry
                    and (b"Driver location: /tmp/wdm/chromedriver/" in log) == retry)
            identities.add((info["image_id"], info["ref"], frozenset(cases)))
    require(len(identities) == 1)
    return dict(tests=len(identities.pop()[2]))


def gradle_methods(row, checks, meta, raw):
    """Retain the raw XML verdict. Only explain a complete, separately matched Gradle comparison."""
    require(row["scope"] == "full" and SHA.fullmatch(row["receipt"]))
    folder = checks / "spring-security-full/method-review" / row["run"]
    content = raw(folder / "summary.json")
    require(hashlib.sha256(content).hexdigest() == row["receipt"])
    result = json.loads(content)
    records = raw(folder / "tests.tsv")
    require(result["run"] == row["run"] and hashlib.sha256(records).hexdigest() == result["data"])
    identities = {arm: Counter() for arm in ARMS}
    displays = {arm: Counter() for arm in ARMS}
    for line in records.splitlines():
        store, cls, method, display, status = line.split(b"\t")
        match = re.fullmatch(rb"/stores/(baseline|block)-([a-z0-9-]+)", store)
        require(match and cls and method and display and status in (b"SUCCESS", b"SKIPPED"))
        arm, module = match[1].decode(), match[2]
        identities[arm][module, cls, method, status] += 1
        displays[arm][module, cls, display, status] += 1
    require(identities["baseline"] == identities["block"])
    methods, labels = result["methods"], result["displays"]
    passed = count(result["totals"]["baseline"]["SUCCESS"])
    skipped = count(result["totals"]["baseline"]["SKIPPED"])
    changed = count(labels["baseline_only"])
    require(sum((displays["baseline"] - displays["block"]).values()) == changed)
    counts = Counter(key[-1] for key in identities["baseline"].elements())
    require(counts == {b"SUCCESS": passed, b"SKIPPED": skipped})
    require(0 < changed == count(labels["block_only"]) <= passed and count(labels["common"]) + changed == passed + skipped
            and count(methods["common"]) == passed + skipped and count(methods["baseline_only"]) == count(methods["block_only"]) == 0)
    for arm in ARMS:
        seal = result["seals"][arm]
        require(SHA.fullmatch(seal) and seal == meta["phases"]["spring-security/" + arm]["files_sha256"]
                and result["totals"][arm] == {"SUCCESS": passed, "SKIPPED": skipped})
    return dict(passed=passed, skipped=skipped, changed=changed)


def http_inputs(row, checks, meta, raw):
    """Different random values stay unmatched even if all fixed-input comparisons succeed."""
    record = paired_trial(row, checks, meta, raw, "keycloak", "keycloak-full/controls", "full")
    left, right = (record["arms"][a] for a in ARMS)
    passed, skipped = count(left["passed"]), count(left["skipped"])
    varied = passed + skipped - count(record["same_names"])
    values = left["values"]
    require(0 < varied <= passed and isinstance(values, dict) and values == right["values"]
            and all(SHA.fullmatch(key) and count(n) == 2 for key, n in values.items()))
    inputs = [a["original_values"] for a in (left, right)]
    require(all(isinstance(group, list) and len(group) == len(set(group)) and set(group) <= values.keys()
                and 2 * len(group) == varied for group in inputs)
            and set(inputs[0]).isdisjoint(inputs[1]))
    offline = count(record["dns_skips"])
    require(0 < offline <= skipped and record["network"] == "none")
    for index, side in enumerate((left, right)):
        require(count(side["passed"]) == passed and count(side["skipped"]) == skipped
                and count(side["https_retested"]) == offline and count(side["starts"]) == 2 * index
                and count(side["events"]) == 0 and count(side["failures"]) == 0)
    return dict(passed=passed, skipped=skipped, varied=varied, values=len(values), calls=sum(values.values()),
                offline=offline)


def map_xml(row, checks, meta, raw):
    """A separate JFR trial can explain local DTD reads, never overwrite the original alerts."""
    record = paired_trial(row, checks, meta, raw, "geoserver", "geoserver-xml-references", "components")
    require(SHA.fullmatch(record["resource"]))
    original, alerts = count(record["original_tests"]), count(record["original_alerts"])
    loopback = count(record["original_loopback"])
    left, right = (record["arms"][a] for a in ARMS)
    reads = left["reads"]
    require(isinstance(reads, dict) and reads and reads == right["reads"] == right["linked_alerts"]
            and left["linked_alerts"] == {} and all(SHA.fullmatch(k) for k in reads))
    methods = len(reads)
    total = sum(count(n) for n in reads.values())
    tests = count(left["passed"])
    require(0 < methods < tests <= original and 0 < total == count(record["original_local_dtd"])
            and loopback > 0 and total + loopback == alerts
            and left["selection"] == right["selection"] and SHA.fullmatch(left["selection"])
            and left["recording"] != right["recording"])
    for index, arm in enumerate((left, right)):
        require(SHA.fullmatch(arm["recording"]) and count(arm["passed"]) == tests
                and count(arm["total"]) == tests and count(arm["blocks"]) == 0
                and count(arm["starts"]) == index and count(arm["alerts"]) == index * total
                and all(count(n) > 0 for n in arm["reads"].values()))
    return dict(original=original, alerts=alerts, methods=methods, reads=total, tests=tests, loopback=loopback)


def controls(name, row):
    """Accept only complete comparisons with their negative controls."""
    if name == "vertx":
        require(row["conditions"] == {mode + "-" + arm: outcome
                for mode, outcome in (("loopback", "passed"), ("unmapped", "no-resolution")) for arm in ARMS})
        yield "local-resolution", {}, {(a, "name-resolution"): 1 for a in ARMS}, {}
    elif name == "jgit" and "profiles" in row:
        profile = row["profiles"]
        trials = count(profile["attempts"])
        values = dict(trials=trials)
        require(trials and set(profile["failed"]) == {"quota", "pinned"})
        for mode, counts in profile["failed"].items():
            require(set(counts) == set(ARMS) and all(count(n) <= trials for n in counts.values()))
            values[mode + "_before"], values[mode + "_after"] = (counts[a] for a in ARMS)
        yield "concurrent-update", values, {(a, "assertion"): 1 for a in ARMS}, {}
    elif name == "jgit":
        require(row["prompt"]["outcomes"] == {mode + "-" + arm: outcome
                for mode, outcome in (("available", "CANCELLED_BEFORE_EXECUTION"),
                                      ("absent", "NO_CONFIGURED_TOOL")) for arm in ARMS})
        trials = row["repeats"]
        before, after = [count(trials[a].get("assertion", 0)) for a in ARMS]
        totals = [sum(count(n) for n in trials[a].values()) for a in ARMS]
        require(0 < totals[0] == totals[1] and all(set(trials[a]) <= {"passed", "assertion"} for a in ARMS))
        yield "merge-tool", {}, {(a, "no-merge-tool"): 1 for a in ARMS}, {}
        yield "concurrent-read", dict(trials=totals[0], baseline=before, protected=after), {
            (a, "assertion"): 1 for a in ARMS}, {}
    elif name == "quartz":
        before, after = (row["observations"][a] for a in ARMS)
        ports = count(before["causes"]["mapped-port-before-start"])
        require(ports and count(before["confirmed_startup_traces"]) == 1
                and before["causes"] == {"mapped-port-before-start": ports, "sql-server-startup-exit-1": 1}
                and count(before["failed"]) == ports + 1 and count(after["failed"]) == 0)
        yield "database-start", dict(ports=ports), {
            ("baseline", "sql-server-startup"): 1, ("baseline", "port-before-start"): ports}, {}
    elif name == "solr":
        before, after = (row["arms"][a] for a in ARMS)
        pause = before["gc_overlap_ms"]
        require(before["status"] == "failed" and after["status"] == "passed"
                and type(pause) in (int, float) and math.isfinite(pause)
                and 0 < pause <= count(before["query_interval_ms"]))
        yield "query-timing", dict(baseline=before["query_interval_ms"], protected=count(after["query_interval_ms"]),
                                   pause=round(pause), delay=count(row["default_delay_ms"])), {
            ("baseline", "assertion"): 1}, {}
    elif name == "openmrs":
        labels = row["original"]
        require(labels and not row["alerts"]["baseline"] and count(row["checks_per_arm"]) == len(labels) * 2
                and row["alerts"]["block"] == dict.fromkeys(labels, 1))
        yield "class-cache", dict(modules=len(labels)), {}, {"class-file": sum(count(n) for n in labels.values())}
    elif name == "tika":
        require(count(row["packages"]) > 0 and SHA.fullmatch(row["input_sha256"]))
        yield "entity-reference", dict(environments=row["packages"]), {}, {"local-entity": 1}
    elif name == "cxf":
        require(row["scope"] == "components" and set(row["containers"]) == {"tomcat10", "tomcat11", "jetty12"})
        requests = 0
        for item in row["containers"].values():
            require(SHA.fullmatch(item["plan"]) and SHA.fullmatch(item["report"]))
            before, after = (item["arms"][arm] for arm in ARMS)
            total = count(before["http_200"])
            require(total > 0 and total == count(after["http_200"]))
            for index, arm in enumerate((before, after)):
                reads = arm["wrapped_reads"]
                require(isinstance(reads, list) and 2 * len(reads) == total and all(count(n) == 1 for n in reads))
                entries = arm["service_entries"]
                require(isinstance(entries, list) and len(entries) == len(reads) + 1 and all(count(n) == 1 for n in entries))
                require(count(arm["direct_reads"]) == 1 + index and count(arm["agent_starts"]) == index
                        and arm["actions"] == [])
            requests += total
        yield "cxf-health", dict(requests=requests), {("block", "extra-call"): 1}, {}, None, None, "components"
    elif name == "jetty":
        require(row["scope"] == "components" and SHA.fullmatch(row["plan"]) and SHA.fullmatch(row["receipt"]))
        tests, headers = count(row["tests"]), count(row["headers"])
        before, after = (row["counts"][a] for a in ARMS)
        trials = count(before["attempted"])
        require(0 < headers < tests and 0 < trials == count(after["attempted"]))
        for side in (before, after):
            require(count(side["alerts"]) == 0 and count(side["passed"]) == side["orders"].get("pass", 0)
                    and sum(count(n) for n in side["orders"].values()) == trials)
        metrics = dict(tests=tests, headers=headers, trials=trials, baseline=trials - before["passed"],
                       protected=trials - after["passed"])
        yield "listener-repeat", metrics, {}, {}, row["previous"], row["previous_manifest"], "components"


def verify_profiles(row, checks, raw):
    """Recount failed iterations in both execution orders, keeping each profile separate."""
    profile = row["profiles"]
    folder = checks / "jgit-merge-prompt" / ("profile-" + row["run"])
    data = raw(folder / "summary.json")
    require(hashlib.sha256(data).hexdigest() == profile["report"])
    report = json.loads(data)
    plan = raw(folder / "plan.json")
    require(hashlib.sha256(plan).hexdigest() == report["plan"])
    plan = json.loads(plan)
    require(report["run"] == plan["run"] == profile["run"] == row["run"]
            and "sha256-" + plan["jar"] == checks.parent.name)
    require(isinstance(plan["resources"]["pinned"], list) and len(plan["resources"]["pinned"]) == 8)
    cpu_list = plan["resources"]["pinned"][3]
    require(re.fullmatch(r"[0-9]+(?:,[0-9]+){3}", cpu_list) and len(set(map(int, cpu_list.split(",")))) == 4)
    require(plan["resources"] == {"quota": ["--cpus", "2", "--memory", "1g"],
            "pinned": ["--cpus", "4", "--cpuset-cpus", cpu_list, "--memory", "16g", "--memory-swap", "16g"]})
    trials = count(plan["repeats"])
    require(trials > 0 and len(report["details"]) == len(plan["order"]) > 0)
    failed = {name: dict.fromkeys(ARMS, 0) for name in plan["resources"]}
    runs = {name: {"ab": 0, "ba": 0} for name in failed}
    for i, (mode, order) in enumerate(plan["order"]):
        item = report["details"][str(i)]
        require(item["mode"] == mode and item["order"] == order and set(item["assertions"]) == set(ARMS))
        runs[mode][order] += 1
        for arm, indices in item["assertions"].items():
            require(isinstance(indices, list) and all(0 < count(n) <= trials for n in indices)
                    and len(indices) == len(set(indices)))
            failed[mode][arm] += len(indices)
    require(len({n for group in runs.values() for n in group.values()}) == 1
            and report["repeats_per_arm_per_profile"] == profile["attempts"] == trials * sum(runs["quota"].values())
            and failed == profile["failed"] == report["failed"])


def git_controls(row):
    alerts = row["alerts"]
    require(alerts and set(alerts) <= {*GIT.values(), "git-directory"})
    require(all(count(n) > 0 for n in alerts.values()))
    total = sum(alerts.values())
    require(total and sum(count(n) for n in row["associations"].values()) == total)
    arms = [row["arms"][a] for a in ARMS]
    links = row["associations"]
    if set(links) <= {"unique-temporal-match", "ambiguous"}:
        # The time window identifies possible records, not the caller. Maven and
        # Gradle can both start multiple Git processes within the same window.
        gradle = all(a.get("roles") == {"gradle": total} and a["all_queries"] == alerts for a in arms)
        if not gradle and all(a.get("stack_families", {}).get("groovy") == total and
               {k: v.get("script_evaluation", 0) for k, v in a["stack_results"].items()} == alerts for a in arms):
            if links.get("unique-temporal-match"):
                yield "git-groovy", dict(queries=total, matched=links["unique-temporal-match"],
                                         ambiguous=links.get("ambiguous", 0)), {}, alerts
            else:
                yield "git-ambiguous", dict(queries=total), {}, alerts
            return
        require(gradle)
        if links.get("ambiguous"):
            yield "git-gradle-mixed", dict(queries=total, matched=links.get("unique-temporal-match", 0),
                                           ambiguous=links["ambiguous"]), {}, alerts
        else:
            yield "git-gradle", dict(queries=total), {}, alerts
    elif links == {"no-matching-observation": total}:
        require(all(set(a["recordings"]) == {"False"} and count(a["recordings"]["False"]) > 0
                    and not a["observations"] for a in arms))
        yield "git-unrecorded", {}, {}, alerts


def local_http_suite(row, checks, archive, meta, stamp, raw):
    """The original pair stays selected. A different network environment can only explain it."""
    token = row["http_suite"]
    require(SHA.fullmatch(token))
    folder = checks / "vertx-default-port" / "full-suite"
    data = raw(folder / ("comparison-" + token + ".json"))
    require(hashlib.sha256(data).hexdigest() == token)
    doc = json.loads(data)
    original, alternate = row["run"], doc["run"]
    require(doc["original"] == original and RUN.fullmatch(alternate) and original < alternate
            and doc["manifests"][original] == stamp and doc["build"] == meta["agent_sha256"])
    other = raw(archive / "jvm-evidence" / alternate / "run.json")
    alternate_stamp = hashlib.sha256(other).hexdigest()
    require(doc["manifests"][alternate] == alternate_stamp)
    second = json.loads(other)
    require(second["state"] == "complete" and second["agent_sha256"] == doc["build"]
            and second["selected_apps"] == ["vertx"] and set(second["selected_arms"]) == set(ARMS)
            and second["apps_sha256"] != meta["apps_sha256"])
    isolation = json.loads(raw(folder / "host-isolation.json"))
    require(isolation["candidate_sha256"] == doc["build"] and isolation["app"] == "vertx"
            and isolation["host_network_mode"] == "none" and not isolation["host_port_bindings"]
            and isolation["publish_all_ports"] is False)
    tests = count(doc["results"][original]["baseline"]["tests"])
    skipped = count(doc["results"][original]["baseline"]["skipped"])
    require(tests > skipped)
    for run, manifest in ((original, meta), (alternate, second)):
        failed = int(run == original)
        for arm in ARMS:
            obs = doc["results"][run][arm]
            require(obs["phase"] == manifest["phases"]["vertx/" + arm]["files_sha256"]
                    and count(obs["tests"]) == tests and count(obs["skipped"]) == skipped
                    and count(obs["failed"]) == failed and count(obs["passed"]) == tests - skipped - failed
                    and obs["method"] == ("failed" if failed else "passed"))
    for arm in ARMS:
        delta = doc["changes"][arm]
        require(raw(folder / "endpoint-observations" / (arm + "-served")) == b"one matching loopback GET on port 80\n")
        require(count(doc["served"][arm]) == 1 and delta["only_default_port"] is True
                and count(delta["different"]) == 1 and count(delta["same"]) == tests - 1)
    require(count(doc["current_pair"]["different"]) == 0 and count(doc["current_pair"]["same"]) == tests)
    return (alternate, alternate_stamp), dict(tests=tests, passed=tests - skipped, skipped=skipped)


def update_results(row, checks, raw):
    proof = row["diagnostic_updates"]
    require(proof["run"] == row["run"])
    folder = checks / "jgit-merge-prompt" / ("update-results-" + row["run"])
    data = raw(folder / "summary.json")
    require(hashlib.sha256(data).hexdigest() == proof["summary"])
    report = json.loads(data)
    plan = raw(folder / "plan.json")
    require(hashlib.sha256(plan).hexdigest() == report["plan"])
    plan = json.loads(plan)
    require(plan["run"] == row["run"] and "sha256-" + plan["agent"] == checks.parent.name
            and plan["condition"] == "pinned" and plan["order"] == ["ab", "ba", "ba", "ab"]
            and report["results"] == proof["results"] and set(report["results"]) == set(ARMS))
    trials = count(plan["iterations"]) * len(plan["order"])
    failures = updates = 0
    for side in report["results"].values():
        passed, failed = count(side["passed"]), count(side["failed"])
        locked, unchanged = count(side["LOCK_FAILURE"]), count(side["NO_CHANGE"])
        require(passed + failed == trials and unchanged == failed and 10 * passed <= locked <= 10 * passed + 9 * failed)
        failures += failed
        updates += locked + unchanged
    require(failures > 0)
    return dict(failures=failures, updates=updates)


def read(pointer, archive, track):
    """Read only a published report. Replacing the pointer or a source run invalidates the cached view."""
    def raw(path):
        track(path)
        require(not path.is_symlink() and path.resolve().is_relative_to(archive.resolve()))
        return path.read_bytes()

    key = raw(pointer).decode("ascii").strip()
    require(SHA.fullmatch(key))
    data = raw(pointer.with_name(key + ".json"))
    require(hashlib.sha256(data).hexdigest() == key)
    doc = json.loads(data)
    is_git = pointer.parent.name == "git-process-observations"
    build = doc["build" if is_git else "candidate_sha256"]
    require(pointer in pointers(archive, build) and doc["schema"] == (3 if is_git else 2))
    result = []
    if not is_git and "retests" in doc:
        result.extend(retests(doc["retests"], pointer.parents[1], build, key, raw))
    if not is_git:
        observations = [alert_observation(row, archive, raw, build, key) for row in doc.get("alert_observations", [])]
        require(len({(item.run, item.kind) for item in observations}) == len(observations))
        result.extend(observations)
    for app, row in doc["applications"].items():
        run = row["run"]
        require(re.fullmatch("[a-z0-9][a-z0-9._-]*", app) and RUN.fullmatch(run))
        source = raw(archive / "jvm-evidence" / run / "run.json")
        stamp = hashlib.sha256(source).hexdigest()
        meta = json.loads(source)
        require(meta["state"] == "complete" and meta["agent_sha256"] == build
                and app in meta["selected_apps"] and set(ARMS) <= set(meta["selected_arms"]))
        if is_git:
            require(all(meta["phases"][app + "/" + arm]["files_sha256"] == row["arms"][arm]["phase"]
                        for arm in ARMS))
            observations = git_controls(row)
        else:
            require(doc["manifests"][app] == stamp)
            if app == "keycloak":
                metrics = http_inputs(row, pointer.parents[1], meta, raw)
                result.append(Diagnostic(app, run, stamp, key, "http-inputs", metrics, {}, {}))
                continue
            if app == "geoserver":
                metrics = map_xml(row, pointer.parents[1], meta, raw)
                result.append(Diagnostic(app, run, stamp, key, "map-xml", metrics, {}, {}, scope="components"))
                continue
            if app == "quartz":
                if "derby_waits" in row:
                    metrics = database_diagnostics.scheduler(row, pointer.parents[1], archive, meta, raw)
                    result.append(Diagnostic(app, run, stamp, key, "scheduler-reads", metrics,
                                             {("baseline", "assertion"): 1}, {}))
                    continue
                if "sql_recheck" in row:
                    rid, seal, metrics = database_diagnostics.reversed_order(
                        row, pointer.parents[1], archive, meta, stamp, raw)
                    result.append(Diagnostic(app, rid, seal, key, "database-order", metrics, {}, {},
                                             scope="components", alternate=(run, stamp)))
                if "jdbc_sequence" in row:
                    _, _, failures, _ = next(controls(app, row))
                    metrics = database_diagnostics.setup(row, pointer.parents[1], meta, raw)
                    result.append(Diagnostic(app, run, stamp, key, "database-cache", metrics, failures, {}))
                    continue
            if app == "jgit" and "profiles" in row:
                verify_profiles(row, pointer.parents[1], raw)
                if "diagnostic_updates" in row:
                    metrics = update_results(row, pointer.parents[1], raw)
                    result.append(Diagnostic(app, run, stamp, key, "update-results", metrics,
                                             {(a, "assertion"): 1 for a in ARMS}, {}))
            if app == "vertx" and "http_suite" in row:
                alternate, metrics = local_http_suite(row, pointer.parents[1], archive, meta, stamp, raw)
                result.append(Diagnostic(app, run, stamp, key, "local-http-suite", metrics,
                                         {(a, "name-resolution"): 1 for a in ARMS}, {}, alternate=alternate))
            if app == "spring-boot":
                track(gradle_output.DRIVER)
                metrics = gradle_output.verified_metrics(row, pointer.parents[1], archive, meta, raw)
                result.append(Diagnostic(app, run, stamp, key, "client-methods", metrics, {},
                                         {"basic-auth": metrics["alerts"]}))
                continue
            if app in ("jetty", "javalin"):
                previous = row["previous"]
                require(RUN.fullmatch(previous) and previous < run)
                old = raw(archive / "jvm-evidence" / previous / "run.json")
                require(hashlib.sha256(old).hexdigest() == row["previous_manifest"])
                prior = json.loads(old)
                require(prior["state"] == "complete" and prior["agent_sha256"] == build
                        and app in prior["selected_apps"] and set(ARMS) <= set(prior["selected_arms"]))
                if app == "javalin":
                    metrics = browser_retry(row, prior, meta, archive, raw)
                    result.append(Diagnostic(app, run, stamp, key, "browser-driver", metrics, {}, {},
                                             previous, row["previous_manifest"], "components"))
                    continue
            if app == "spring-security":
                metrics = gradle_methods(row, pointer.parents[1], meta, raw)
                result.append(Diagnostic(app, run, stamp, key, "gradle-methods", metrics, {}, {}))
                continue
            if app == "shiro":
                metrics, alternate = clean_build(row, pointer.parents[1], meta, raw)
                result.append(Diagnostic(app, run, stamp, key, "clean-build", metrics, {}, {}, alternate=alternate))
                continue
            observations = controls(app, row)
        result.extend(Diagnostic(app, run, stamp, key, *item) for item in observations)
    return (build, pointer.parent.name), result


def store(db, reports):
    for report in reports:
        for item in report:
            if isinstance(item, Retest):
                store_retest(db, item)
                continue
            key = "app-" + item.app
            scope = item.scope
            # The two indexed arms, the selected attempt and the original failure or
            # alert counts must agree. Never borrow a control from a previous retry.
            valid = db.execute("""
                SELECT COUNT(*) FROM experiments e JOIN phases p USING(run)
                WHERE e.scenario=? AND e.run=? AND e.scope=? AND e.verified AND e.selected
                  AND p.app=? AND p.manifest=? AND e.blocks=0 AND (
                    (p.arm='baseline' AND p.tests=e.baseline_tests AND p.failed=e.baseline_failed) OR
                    (p.arm='block' AND p.tests=e.protected_tests AND p.failed=e.protected_failed
                        AND p.event_count=e.events AND p.jvm_starts=e.starts AND p.blocks=e.blocks))
            """, (key, item.run, scope, item.app, item.manifest)).fetchone()[0]
            if valid != 2:
                continue
            args = (key, item.run, scope)
            if item.kind in alert_evidence.ALERTS:
                app, rule, _, _ = alert_evidence.ALERTS[item.kind]
                if item.app != app or not db.execute("""
                    SELECT 1 FROM application_events WHERE scenario=? AND run=? AND scope=?
                      AND rule=? AND action='log' AND occurrences=?""",
                    (*args, rule, item.metrics["alerts"])).fetchone():
                    continue
            if item.kind == "clean-build":
                retry, manifest = item.alternate
                for rid, level, seal, failed in ((item.run, "full", item.manifest, item.metrics["fixed"]),
                                                 (retry, "components", manifest, 0)):
                    valid, = db.execute("""
                        SELECT COUNT(*) FROM experiments e JOIN phases p USING(run)
                        WHERE e.scenario=? AND e.run=? AND e.scope=? AND e.verified AND e.selected
                          AND p.app=? AND p.manifest=? AND p.arm IN ('baseline','block')
                          AND p.tests=? AND p.failed=? AND p.skipped=? AND p.tests=p.passed+p.failed+p.skipped
                          AND e.baseline_tests=p.tests AND e.protected_tests=p.tests AND e.blocks=0 AND p.blocks=0
                          AND p.event_count=CASE p.arm WHEN 'block' THEN e.events ELSE 0 END
                          AND p.jvm_starts=CASE p.arm WHEN 'block' THEN e.starts ELSE 0 END
                          AND ((e.scope='full' AND e.verdict='shared-failures')
                               OR (e.scope='components' AND e.verdict IN ('clean','recorded-only')))
                          AND e.baseline_failed=p.failed AND e.protected_failed=p.failed""",
                        (key, rid, level, item.app, seal, item.metrics["total"], failed, item.metrics["skipped"])).fetchone()
                    if valid != 2:
                        break
                if valid != 2:
                    continue
            if item.kind in ("http-inputs", "gradle-methods"):
                count_rows, = db.execute("""
                    SELECT COUNT(*) FROM experiments e JOIN phases p USING(run)
                    WHERE e.scenario=? AND e.run=? AND e.scope=? AND e.verdict='uncompared-tests'
                      AND p.app=? AND p.manifest=? AND p.arm IN ('baseline','block')
                      AND p.passed=? AND p.skipped=? AND p.tests=p.passed+p.skipped
                      AND p.failed=0 AND p.event_count=0 AND e.events=0
                """, (*args, item.app, item.manifest, item.metrics["passed"], item.metrics["skipped"])).fetchone()
                if count_rows != 2:
                    continue
            if item.kind == "map-xml" and not db.execute("""
                SELECT 1 FROM experiments JOIN application_events USING(scenario,run,scope)
                  WHERE scenario=? AND run=? AND scope=? AND verdict='recorded-only'
                  AND rule='xxe_protocol' AND action='log' AND occurrences=events
                  AND events=? AND baseline_tests=? AND protected_tests=baseline_tests
                  AND baseline_failed=0 AND protected_failed=0""",
                (*args, item.metrics["alerts"], item.metrics["original"])).fetchone():
                continue
            if item.kind == "scheduler-reads" and not db.execute("""
                SELECT 1 FROM experiments WHERE scenario=? AND run=? AND scope=?
                  AND baseline_failed=1 AND protected_failed=0 AND baseline_tests=protected_tests
                  AND baseline_tests>=? AND events=0""", (*args, item.metrics["sql_tests"])).fetchone():
                continue
            if item.kind == "database-order":
                original, seal = item.alternate
                bound = db.execute("""
                    SELECT COUNT(*) FROM experiments e JOIN phases p USING(run)
                    WHERE e.scenario=? AND e.run=? AND e.verified AND e.selected AND e.scope='full'
                      AND p.app=? AND p.manifest=? AND p.arm IN ('baseline','block')""",
                    (key, original, item.app, seal)).fetchone()[0]
                if bound != 2:
                    continue
                observed = {arm: (passed, failed, skipped) for arm, passed, failed, skipped in db.execute("""
                    SELECT arm,passed,failed,skipped FROM phases
                    WHERE run=? AND app=? AND arm IN ('baseline','block') AND event_count=0 AND blocks=0""",
                    (item.run, item.app))}
                if observed != {a: tuple(item.metrics[a + "_" + k] for k in ("passed", "failed", "skipped"))
                                for a in ARMS}:
                    continue
            elif item.alternate and item.kind != "clean-build":
                run, stamp = item.alternate
                # Both runs must still be current in their own scope. A later retry
                # or an unverified phase cannot inherit the earlier explanation.
                match = db.execute("""
                    SELECT COUNT(*) FROM experiments e JOIN experiments alt USING(scenario)
                    JOIN phases p ON p.run=alt.run AND p.arm IN ('baseline','block')
                    WHERE e.scenario=? AND e.run=? AND e.scope=? AND e.verdict='shared-failures'
                      AND e.baseline_tests=e.protected_tests AND e.baseline_failed=1 AND e.protected_failed=1
                      AND e.baseline_tests=? AND e.events=0 AND alt.scope='components' AND alt.run=?
                      AND alt.selected AND alt.verified AND alt.verdict='clean' AND alt.events=0 AND alt.blocks=0
                      AND alt.baseline_tests=e.baseline_tests AND alt.protected_tests=e.protected_tests
                      AND alt.baseline_failed=0 AND alt.protected_failed=0 AND p.app=? AND p.manifest=?
                      AND p.tests=e.baseline_tests AND p.failed=0 AND p.passed=? AND p.skipped=?
                      AND p.event_count=0 AND p.blocks=0 AND p.jvm_starts=CASE p.arm WHEN 'block' THEN alt.starts ELSE 0 END
                """, (*args, item.metrics["tests"], run, item.app, stamp, item.metrics["passed"], item.metrics["skipped"]))
                if match.fetchone()[0] != 2:
                    continue
            if item.kind == "client-methods" and not db.execute("""
                SELECT 1 FROM alert_source_checks WHERE scenario=? AND run=? AND scope=?
                  AND rule='request_default_credential' AND operation='basic-auth'
                  AND result='test-input' AND occurrences=?""", (*args, item.metrics["alerts"])).fetchone():
                continue
            if item.previous:
                # A later recheck may explain a failed subset only if both phases
                # of the earlier comparison and the clean retry are still present.
                tests = item.metrics["tests"]
                failed = tests if item.kind == "browser-driver" else item.metrics["headers"] + 1
                match = db.execute("""
                    SELECT COUNT(*) FROM experiments e JOIN experiments old USING(scenario,scope)
                    JOIN phases p ON p.run=old.run AND p.arm IN ('baseline','block')
                    WHERE e.scenario=? AND e.run=? AND e.scope=? AND e.verdict='clean'
                      AND e.baseline_tests=? AND e.protected_tests=? AND e.baseline_failed=0 AND e.protected_failed=0
                      AND old.run=? AND old.verdict='baseline-too-small' AND old.state='complete'
                      AND p.app=? AND p.manifest=? AND p.tests=? AND p.failed=?
                      AND old.baseline_tests=old.protected_tests AND old.baseline_tests=p.tests
                      AND old.baseline_failed=old.protected_failed AND old.baseline_failed=p.failed
                      AND old.events=0 AND old.blocks=0 AND e.events=0
                """, (*args, tests, tests, item.previous, item.app, item.previous_manifest, tests, failed))
                if match.fetchone()[0] != 2:
                    continue
            failures = {(a, k): n for a, k, n in db.execute(
                "SELECT arm,category,occurrences FROM test_failures WHERE scenario=? AND run=? AND scope=?", args)}
            alerts = dict(db.execute("""
                SELECT operation,SUM(occurrences) FROM alert_contexts
                WHERE scenario=? AND run=? AND scope=? GROUP BY operation""", args))
            if item.failures.items() <= failures.items() and item.alerts.items() <= alerts.items():
                db.execute("INSERT INTO application_diagnostics VALUES(?,?,?,?,?,?,?)",
                           (*args, item.kind, json.dumps(item.metrics, sort_keys=True), item.report, item.previous))


def project(db, groups):
    explanations = Counter()
    for key, run, kind, values, scope in db.execute("""
            SELECT scenario,run,kind,metrics,scope FROM application_diagnostics ORDER BY scenario,kind,scope,run"""):
        metrics = json.loads(values)
        if not all(type(n) is int for n in metrics.values()):
            continue
        if kind in alert_evidence.ALERTS or kind == "map-xml":
            if kind == "map-xml":
                rule, title, reason = "xxe_protocol", "地图服务说明中的 XML 引用", MESSAGES[kind]
            else:
                _, rule, title, reason = alert_evidence.ALERTS[kind]
                if kind == "compiled-classes" and "package_alerts" in metrics:
                    title = "类文件路径中的 webapp 触发了网站目录检查"
                    reason = ("构建目录下有 {main} 个应用类和 {test} 个测试类，开关防护时文件内容相同。"
                              "单独用相同的 JDK 编译时，普通包名无告警，包名含 webapp 时有 {package_alerts} 条。"
                              "直接复制也会告警。写入部署目录的两次对照均有告警。原记录无法确认写入者。")
            # Earlier context may already explain this rule. Other selected runs
            # in this table are independent, even when their counts are identical.
            reasons = groups[key].get("alertReasons", [])
            existing = [r for r in reasons if r["rule"] == rule and r["scope"] == scope]
            if not existing:
                explanations[key, rule, scope, title, metrics["alerts"], reason.format(**metrics)] += 1
            elif kind == "deployment-tests" and db.execute("""
                    SELECT 1 FROM alert_bases
                    WHERE scenario=? AND run=? AND scope=? AND rule=? AND operation='war-file'
                      AND basis='deployment_artifact' AND occurrences=?""",
                    (key, run, scope, rule, metrics["alerts"])).fetchone():
                # Remove only this run's WAR observations from the more general description.
                generic = next((r for r in existing if r.get("title") == BASES["deployment_artifact"].title), None)
                if generic and generic["count"] >= metrics["alerts"]:
                    generic["count"] -= metrics["alerts"]
                    if not generic["count"]:
                        reasons.remove(generic)
                    explanations[key, rule, scope, title, metrics["alerts"], reason.format(**metrics)] += 1
        if kind == "retested":
            groups[key]["retest"] = metrics
        elif kind == "client-methods":
            for item in groups[key].get("alertReasons", []):
                if (item["rule"] == "request_default_credential" and item["scope"] == "full"
                        and item["count"] == metrics["alerts"] and item["title"] == SOURCE_CHECKS["test-input"][0]):
                    item["reason"] = (
                        "固定的测试凭据触发了告警，空输入没有触发。Gradle 记录指向 {methods} 个测试方法，"
                        "开关防护时都通过了。源码中有 {calls} 次请求，其中 {ok} 次检查返回 200，"
                        "{not_found} 次检查返回 404，{unchecked} 次未单独检查响应。"
                        "有 {error_paths} 条告警指向错误页。单独测试发现，一次请求经过错误页可以记录两次。"
                        "原日志缺少请求编号，无法确认哪些告警重复。").format(**metrics)
        elif kind in MESSAGES:
            if kind == "local-http-suite":
                groups[key]["localHttpRecheck"] = metrics
            if kind == "database-cache":
                metrics["seconds"] = round(metrics["start_ms"] / 1000, 1)
            if kind != "local-resolution" or "localHttpRecheck" not in groups[key]:
                groups[key]["limitations"].append(MESSAGES[kind].format(**metrics))
    for (key, rule, scope, title, count, reason), runs in explanations.items():
        if runs > 1:
            reason = f"共 {runs} 轮测试，每轮 {count} 条告警。" + reason
        groups[key].setdefault("alertReasons", []).append(
            dict(rule=rule, scope=scope, title=title, count=count * runs, reason=reason))
