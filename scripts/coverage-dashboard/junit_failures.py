"""Count error categories without publishing test names, messages, host names or stack traces."""
from collections import Counter
import hashlib
import json
import re
from typing import NamedTuple
from xml.etree import ElementTree
import zipfile

import pair_receipts


# Report what the test observed. The same symptom can have different causes.
LABELS = {
    "sql-server-startup": "SQL Server 容器启动失败",
    "port-before-start": "获取端口时容器尚未启动",
    "address-in-use": "服务启动时端口已被占用",
    "jfr-output": "JVM 录制提示出现在程序输出中",
    "name-resolution": "域名解析失败",
    "no-merge-tool": "未找到可用的合并工具",
    "storage-busy": "写入时存储组件报告繁忙",
    "storage-full": "存储写入繁忙，测试报告同时记录了磁盘空间不足",
    "extra-call": "方法调用次数超过预期",
    "java-options": "Java 启动时打印了环境变量提示，标准错误输出与预期不符",
    "timeout": "测试超时",
    "assertion": "其他断言失败",
    "other": "其他错误",
}


def category(error, disk_full):
    kind = error.get("type", "")
    message = (error.get("message") or "") + "\n" + (error.text or "")
    if "Container startup failed for image mcr.microsoft.com/mssql/server" in message:
        return "sql-server-startup"
    if "Mapped port can only be obtained after the container is started" in message:
        return "port-before-start"
    if "java.net.BindException: Address already in use" in message:
        return "address-in-use"
    if (kind.endswith((".AssertionFailedError", ".AssertionError"))
            and re.search(r"but was: <(?:\[\d+(?:\.\d+)?s\])?\[info\]\[jfr,startup\] Started recording",
                          error.get("message") or error.text or "")):
        return "jfr-output"
    if kind.endswith("UnknownHostException") or "Caused by: java.net.UnknownHostException:" in message:
        return "name-resolution"
    if kind.endswith(".ToolException") and "No diff tool provided and no defaults configured" in message:
        return "no-merge-tool"
    if "expected:<PUT_OK> but was:<OS_PAGE_CACHE_BUSY>" in message:
        return "storage-full" if disk_full else "storage-busy"
    if kind.endswith(".TooManyActualInvocations"):
        return "extra-call"
    if kind.endswith((".AssertionFailedError", ".AssertionError")) and "but was: <Picked up JAVA_TOOL_OPTIONS:" in message:
        return "java-options"
    if kind == "java.net.SocketTimeoutException" or kind.endswith((".TestTimedOutException", ".TimeoutException")):
        return "timeout"
    if kind == "org.junit.ComparisonFailure" or kind.endswith(("AssertionError", ".AssertionFailedError")):
        return "assertion"
    return "other"


class Report(NamedTuple):
    counts: dict
    tests: dict | None


def command_exits(directory, app, manifest, sides, watch):
    """A failed command need not produce a failing testcase. Bind both exit codes to the same pair."""
    codes = {}
    try:
        for arm in ("baseline", "block"):
            folder = directory / app / arm
            files, summary = folder / "files.json", folder / "summary.json"
            watch.update((files, summary))
            if any(p.is_symlink() for p in (directory, folder.parent, folder, files, summary)):
                return None
            index = files.read_bytes()
            if hashlib.sha256(index).hexdigest() != manifest["phases"][app + "/" + arm]["files_sha256"]:
                return None
            raw = summary.read_bytes()
            if hashlib.sha256(raw).hexdigest() != json.loads(index)["summary.json"]:
                return None
            record, side = json.loads(raw), sides[arm]
            if (record["app"] != app or record["arm"] != arm or type(record["exit_code"]) is not int
                    or type(side["exit_code"]) is not int
                    or record["exit_code"] != side["exit_code"] or record["tests"]["total"] != side["tests"]
                    or record["tests"]["failed"] != side["failed"]):
                return None
            codes[arm] = record["exit_code"]
    except (OSError, IndexError, KeyError, TypeError, ValueError):
        return None
    return codes if any(codes.values()) else None


def inspect(folder, phase, arm, expected, report_arm):
    """A partial or foreign archive cannot explain the measured failure count."""
    if not pair_receipts.sealed_junit_archive(folder, phase):
        return None
    counts = Counter()
    tests = {}
    unique = True
    try:
        with zipfile.ZipFile(folder / "junit.zip") as reports:
            for entry in reports.infolist():
                with reports.open(entry) as stream:
                    root = ElementTree.parse(stream).getroot()
                origin = report_arm(root)
                if origin not in (None, arm):
                    return None
                disk_full = any("DLedgerException: [code=415,name=DISK_FULL," in (node.text or "")
                                for tag in ("system-out", "system-err") for node in root.iter(tag))
                for case in root.iter("testcase"):
                    error = next((e for e in case if e.tag in ("error", "failure")), None)
                    if error is not None:
                        counts[category(error, disk_full)] += 1
                    # Repeated display names cannot identify an individual invocation.
                    identity = entry.filename, case.get("classname"), case.get("name")
                    skipped = case.find("skipped") is not None
                    # JUnit can report a class-level skip without a method name.
                    # It must still have a class and match an identical skip on the other side.
                    if (not identity[1] or (not identity[2] and not skipped) or identity in tests
                            or (origin is None and not skipped)
                            or (skipped and error is not None)):
                        unique = False
                    tests[identity] = "failed" if error is not None else "skipped" if skipped else "passed"
    except (ElementTree.ParseError, OSError, ValueError, zipfile.BadZipFile, RuntimeError):
        return None
    if sum(counts.values()) != expected:
        return None
    return Report(dict(counts), tests if unique else None)


def transitions(reports, totals):
    """Every failure must have an exact counterpart. Never export test names."""
    if not all(k in reports and reports[k].tests and len(reports[k].tests) == totals[k]
               for k in ("baseline", "block")):
        return None
    before, after = reports["baseline"].tests, reports["block"].tests
    if before.keys() != after.keys():
        # Parameterized successes and skips can use different display names.
        # Do not pair those names or infer that the two sets of inputs matched.
        def unmatched(a, b):
            return Counter((path, cls, a[path, cls, method]) for path, cls, method in a.keys() - b.keys())
        left, right = unmatched(before, after), unmatched(after, before)
        if left != right or any(status == "failed" for _, _, status in left):
            return None
        # When matching display names only by group, an additional change in
        # which tests ran makes that grouping ambiguous. With an exact roster
        # a skip on another method cannot change the identity of a failure.
        if any(before[k] != after[k] and "failed" not in (before[k], after[k])
               for k in before.keys() & after.keys()):
            return None
    return dict(Counter(before[k] for k in after if after[k] == "failed"))


def store(db, scenario, scope, selected):
    counts = selected.get("failureCounts") or {}
    if not counts:
        return
    for arm, field in (("baseline", "baseFailed"), ("block", "failed")):
        rows = counts.get(arm, {})
        if sum(rows.values()) != selected.get(field) or not rows.keys() <= LABELS.keys():
            return
    for arm in ("baseline", "block"):
        rows = counts.get(arm, {})
        db.executemany("INSERT INTO test_failures VALUES (?,?,?,?,?,?)", (
            (scenario, selected["run"], scope, arm, kind, count) for kind, count in rows.items()))
    previous = counts.get("previous")
    if previous:
        if (not previous.keys() <= {"passed", "failed", "skipped"}
                or any(type(n) is not int or n <= 0 for n in previous.values())
                or sum(previous.values()) != selected["failed"]
                or previous.get("failed", 0) > selected["baseFailed"]):
            raise ValueError("Invalid comparison of failing tests")
        db.executemany("INSERT INTO previous_test_outcomes VALUES (?,?,?,?,?)", (
            (scenario, selected["run"], scope, outcome, count) for outcome, count in previous.items()))


def project(db, scenarios):
    for key, scope, kind, before, after in db.execute("""
        SELECT scenario,scope,category,
          SUM(CASE WHEN arm='baseline' THEN occurrences END),
          SUM(CASE WHEN arm='block' THEN occurrences END)
        FROM test_failures GROUP BY scenario,scope,category ORDER BY scenario,scope,category"""):
        scenarios[key].setdefault("failures", []).append(
            dict(scope=scope, label=LABELS[kind], baseline=before or 0, protected=after or 0))
