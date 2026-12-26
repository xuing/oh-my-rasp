"""Describe observations from protected runs without exporting arguments or inferring intent."""
from collections import Counter, defaultdict
import hashlib
import json
import re
from typing import NamedTuple


LABELS = {
    "git-version": "查询 Git 版本",
    "git-config": "读取 Git 系统配置",
    "git-branch": "查询 Git 当前分支",
    "git-directory": "查询 Git 仓库目录",
    "compiler": "在编译 Java 源码时告警，无法据此判断代码是否执行",
    "local-jmx": "通过 RMI 查询本机 JMX 管理服务",
    "class-file": "打开 Java 类文件准备写入",
    "war-file": "打开 WAR 文件准备写入",
    "jar-file": "打开 JAR 文件准备写入",
    "basic-auth": "HTTP 基本认证请求命中默认凭据规则",
    "servlet-auth": "Servlet 入口命中默认凭据规则",
    "upload-name": "检查表单上传的文件名",
    "ftp-connect": "尝试建立 FTP 连接",
    "webapp-write": "打开 webapp 目录下的文件准备写入",
    "entity-url": "XML 解析器准备打开实体地址",
    "local-entity": "XML 解析器处理本地实体引用",
}
GIT = {
    "--version": "git-version",
    "config --system --show-origin --list -z": "git-config",
    "branch --show-current": "git-branch",
}

SOURCE_CHECKS = {
    "compiler-expected": ("源码中有对应调用", "编译记录中的片段与核对过的源码吻合。编译时看到了调用，不能据此判断它是否执行。"),
    "compiler-unexpected": ("编译告警与源码不符", "这段代码此前核对过，预期不触发规则。需要复查误报。"),
    "test-input": ("测试中的固定输入也能触发规则", "相同测试组中的固定输入能触发告警，空输入没有触发。记录只能定位到测试组。"),
}


class Basis(NamedTuple):
    # What the agent of 25 December 2026 called the rule, then every other name that a report may give it: that of an
    # older agent, and those of the rules that cover it now.
    rules: tuple
    operations: tuple
    title: str
    reason: str


# Only these recorded conditions have a reviewed explanation. Never infer one
# from an application name, a process argument, or the absence of a request.
BASES = {
    "script_evaluation": Basis(
        ("script_runtime", "command_execution_exploit_primitive", "write_code", "command_grammar"), (*GIT.values(), "git-directory"), "进程调用经过 Groovy",
        "请求启动 Git 时，规则在调用栈中发现了 Groovy 类。仅凭这条记录无法判断脚本来源。"),
    "jmx_connector_lookup": Basis(
        ("jndi_disable_all", "load_code"), ("local-jmx",), "JMX 连接器查询服务",
        "规则在 RMI 查询时识别到了 JMX 连接器。这里查询的是本机管理服务。"),
    "local_entity": Basis(
        ("xxe_protocol", "read_elsewhere"), ("local-entity",), "XML 引用本地文件",
        "解析器收到指向本地文件的实体引用。此时还不能确定文件是否存在或读取成功。"),
    "deployment_artifact": Basis(
        ("writeFile_script", "write_runnable"), ("class-file", "war-file", "jar-file"), "准备写入部署文件",
        "文件位置和扩展名符合部署文件的条件。仅凭打开文件的记录无法确认写入是否完成或文件是否加载。"),
    "source_webroot": Basis(
        ("writeFile_script", "write_runnable"), ("webapp-write",), "文件路径包含 webapp 目录",
        "脚本文件路径中只有 webapp 目录符合规则。仅凭目录名无法确认文件能通过网站访问。"),
    "parser_url_open": Basis(
        ("xxe_protocol", "read_elsewhere"), ("entity-url",), "XML 解析器准备打开实体地址",
        "告警发生在解析器尝试打开实体地址时。记录无法说明是否已读取内容。"),
}


OLDER = re.compile(r"^java(?:8|11|17)_")


def artifact(event, data):
    """Recognize a background write attempt only. A JAR entry does not establish trusted content.

    Only agents up to 0.5 wrote `evidence_scope`. A present event has neither that field nor these conditions, and says
    in `decision_basis` who decided the operation, so it is never taken for one of these.
    """
    path = data.get("path")
    if (event.get("kind") != "detection" or "event" in event
            or event.get("evidence_scope") != "background" or event.get("confidence") != 90
            or event.get("request") != dict(method="", uri="", query="", parameters={}, headers={})
            or not isinstance(path, str)):
        return False
    extra = data.keys() - {"path", "decision_basis"}
    if not extra or (extra == {"file_operation"} and data["file_operation"] == "Files.copy"):
        return True
    member = data.get("member")
    return (extra == {"member", "file_operation"} and data["file_operation"] == "JarFile.getInputStream"
            and isinstance(member, str)
            and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*(?:/[A-Za-z_$][A-Za-z0-9_$]*)+\.class", member)
            and path.endswith("/" + member))


def operation(event):
    """Recognize only the recorded operation. Nothing here changes policy or marks an alert benign.

    Older agents named the hooked method in `hook` and put the Java version in front of their rule ids. The present
    agent names the group of the rule there.
    """
    data = event.get("details")
    if not isinstance(data, dict) or event.get("action") != "log":
        return None
    rule = OLDER.sub("", event["algorithm"])
    hook, basis = event.get("hook"), data.get("decision_basis")
    present = event.get("kind") == "detection"
    if (present and rule == "script_runtime" and basis == "script_evaluation"
            or rule == "command_execution_exploit_primitive" and hook in ("ProcessBuilder.start", "Runtime.exec(String)")):
        command = data.get("command")
        if (not isinstance(command, str) or data.get("process_operation") != "ProcessImpl.start"
                or str(data.get("argument_count")) != str(len(command.split()))):
            return None
        match = re.fullmatch(r"(?:/usr/bin/)?git (.+)", command)
        if match:
            args = match[1]
            if re.fullmatch(r"-C /[\w./-]+ rev-parse --git-common-dir", args):
                return "git-directory"
            return GIT.get(args)
    if rule == "java_compile_runtime_execution" and hook == "JavaCompiler.getTask":
        source = data.get("source")
        if isinstance(source, str) and source.startswith("javac "):
            return "compiler"
    if (present and rule == "java_compile_runtime" and hook == "java_compile" and data.get("compiler") == "javac"
            and isinstance(data.get("source"), str)):
        return "compiler"
    if basis == "jmx_connector_lookup":
        name = None
        if present and rule == "jndi_disable_all" and hook == "jndi":
            name = data.get("name")
        elif rule == "jndi_remote_lookup" and hook == "InitialContext.lookup":
            name = data.get("lookup")
        if isinstance(name, str) and re.fullmatch(r"rmi://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?/jmxrmi", name):
            return "local-jmx"
    if basis == "deployment_artifact" and (
            (rule == "file_script_write" and hook == "FileOutputStream.open")
            or (event["algorithm"] == "writeFile_script" and hook == "writeFile" and artifact(event, data))):
        path = data.get("path")
        if isinstance(path, str):
            for extension in ("class", "war", "jar"):
                if path.lower().endswith("." + extension):
                    return extension + "-file"
    if rule == "request_default_credential" and hook == "request" and data.get("mechanism") == "basic":
        return "basic-auth"
    # These events identify the operation without identifying the originating request or test.
    if rule == "request_default_credential" and hook == "HttpServlet.service" and set(data) == {
        "input_field", "input_value", "operand"
    }:
        return "servlet-auth"
    if (rule == "fileUpload_multipart_html" and (hook == "MultipartUpload.filename" or present and hook == "fileUpload")
            and set(data) in ({"filename"}, {"operand"})):
        return "upload-name"
    if rule == "ssrf_protocol" and hook == "FTP.connect" and set(data) == {"url"}:
        return "ftp-connect"
    if basis == "source_webroot" and (
            (present and rule == "writeFile_script" and hook == "writeFile")
            or (rule == "file_script_write" and hook == "FileOutputStream.open")):
        path = data.get("path")
        if (isinstance(path, str) and "webapp" in path.lower().replace("\\", "/").split("/")[:-1]
                and not path.lower().endswith((".class", ".war", ".jar"))):
            return "webapp-write"
    entity = None
    if present and rule == "xxe_protocol" and hook == "xxe":
        entity = {"name", "systemId", "decision_basis"}
    elif rule == "xxe_external_entity_protocol" and hook == "XMLEntityManager.setupCurrentEntity":
        entity = {"entity", "decision_basis"}
    if entity and basis == "parser_url_open" and set(data) == entity:
        return "entity-url"
    if entity and basis == "local_entity":
        return "local-entity"
    return None


def summarize(path, digest, rows, aliases):
    """Rows were matched against the original JUnit reports. Count each event only once."""
    wanted = {r["event_line"]: r for r in rows if r["action"] == "log" and r["rule"] in aliases}
    if not wanted:
        return []
    counts, located = Counter(), Counter()
    bases = defaultdict(Counter)
    owners = defaultdict(set)
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for line, raw in enumerate(stream, 1):
            checksum.update(raw)
            row = wanted.pop(line, None)
            if not row:
                continue
            event = json.loads(raw)
            if event["algorithm"] != row["rule"] or event["action"] != row["action"]:
                raise ValueError("Different event at the recorded position")
            kind = operation(event)
            if kind is None:
                continue
            key = aliases[row["rule"]], kind
            counts[key] += 1
            basis = event["details"].get("decision_basis")
            spec = BASES.get(basis) if isinstance(basis, str) else None
            if (spec and key[0] in spec.rules and kind in spec.operations
                    and (OLDER.match(row["rule"]) or row["rule"] == spec.rules[0])):
                bases[key][basis] += 1
            if row["status"] == "one-output-location":
                location, = row["locations"]
                owners[key, location["scope"]].add((location["report_path_sha256"], location["ordinal"]))
                located[key] += 1
    if wanted or checksum.hexdigest() != digest:
        raise ValueError("Different event stream from the archived test")
    return [dict(rule=key[0], operation=key[1], count=n, located=located[key],
                 suites=len(owners[key, "testsuite"]), tests=len(owners[key, "testcase"]),
                 **({"bases": dict(bases[key])} if bases[key] else {}))
            for key, n in sorted(counts.items())]


def store(db, scenario, scope, selected, compiler=None):
    """The database keeps the operation and counts for this run. Labels are a display choice."""
    report = selected.get("junitOutput") or {}
    contexts = report.get("contexts", [])
    if not contexts:
        return
    expected = dict(db.execute("SELECT rule,occurrences FROM application_events "
                               "WHERE scenario=? AND run=? AND scope=? AND action='log'",
                               (scenario, selected["run"], scope)))
    actual = Counter()
    for row in contexts:
        actual[row["rule"]] += row["count"]
    if any(n > expected.get(rule, 0) for rule, n in actual.items()):
        raise ValueError("More described observations than measured alerts")
    for row in contexts:
        if row["operation"] not in LABELS:
            raise ValueError("Unknown alert operation")
        db.execute("INSERT INTO alert_contexts VALUES(?,?,?,?,?,?,?,?,?)",
                   (scenario, selected["run"], scope, row["rule"], row["operation"], row["count"],
                    row["located"], row["suites"], row["tests"]))
        checks = {}
        if (row["operation"] == "compiler" and row["rule"] in ("java_compile_runtime", "write_code") and scope == "full"
                and compiler and compiler["run"] == selected["run"]):
            checks = {"compiler-" + name: compiler.get(name, 0) for name in ("expected", "unexpected")}
        if row["operation"] == "basic-auth" and row["rule"] == "request_default_credential":
            checks = {"test-input": report.get("fixtureMatches", 0)}
        if any(type(n) is not int or n < 0 for n in checks.values()) or sum(checks.values()) > row["count"]:
            raise ValueError("Invalid source check count")
        db.executemany("INSERT INTO alert_source_checks VALUES(?,?,?,?,?,?,?)", (
            (scenario, selected["run"], scope, row["rule"], row["operation"], result, n)
            for result, n in checks.items() if n))
        bases = row.get("bases", {})
        if sum(bases.values()) > row["count"]:
            raise ValueError("More conditions than recorded alerts")
        for basis, count in bases.items():
            spec = BASES.get(basis)
            if not spec or row["rule"] not in spec.rules or row["operation"] not in spec.operations:
                raise ValueError("Condition does not match the recorded operation")
            db.execute("INSERT INTO alert_bases VALUES(?,?,?,?,?,?,?)",
                       (scenario, selected["run"], scope, row["rule"], row["operation"], basis, count))


def describe(row):
    description = f"{LABELS[row['operation']]} · {row['occurrences']} 次"
    if row["scope"] == "components":
        description += "（局部测试）"
    if row["located"]:
        targets = []
        if row["suites"]:
            targets.append(f"{row['suites']} 组测试")
        if row["tests"]:
            targets.append(f"{row['tests']} 个用例")
        partial = "" if row["located"] == row["occurrences"] else f"其中 {row['located']} 次"
        description += f"（{partial}也见于 {' 和 '.join(targets)}的输出）"
    return description


def project(db, groups):
    for row in db.execute("""SELECT scenario,scope,rule,operation,occurrences,located,suites,tests
                            FROM alert_contexts ORDER BY scenario,rule,scope,operation"""):
        groups[row["scenario"]].setdefault("alertContexts", []).append(
            dict(rule=row["rule"], scope=row["scope"], label=describe(row), count=row["occurrences"],
                 located=row["located"], suites=row["suites"], tests=row["tests"]))
    for row in db.execute("""SELECT scenario,scope,rule,basis,SUM(occurrences) AS total FROM alert_bases
                             GROUP BY scenario,scope,rule,basis ORDER BY scenario,rule,scope,basis"""):
        spec = BASES[row["basis"]]
        groups[row["scenario"]].setdefault("alertReasons", []).append(
            dict(rule=row["rule"], scope=row["scope"], count=row["total"], title=spec.title, reason=spec.reason))
    # A CLI upgrade can precede the next atomic database refresh.
    if not db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='alert_source_checks'").fetchone():
        return
    for row in db.execute("""SELECT scenario,scope,rule,result,SUM(occurrences) AS total FROM alert_source_checks
                             GROUP BY scenario,scope,rule,result ORDER BY scenario,rule,scope,result"""):
        title, reason = SOURCE_CHECKS[row["result"]]
        groups[row["scenario"]].setdefault("alertReasons", []).append(
            dict(rule=row["rule"], scope=row["scope"], count=row["total"], title=title, reason=reason))
