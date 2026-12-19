"""Validate alert observations without projecting filenames, URLs or JVM arguments."""
import hashlib
import json

from handoff_outcomes import ARMS, RUN, SHA


# Keys are internal evidence types. Rule IDs are canonical so the same
# explanation appears under the application and its linked rule.
ALERTS = {
    "deployment-tests": ("tomcat9", "writeFile_script", "自动部署测试写入 WAR 包",
        "写入位置都在 {classes} 个测试类各自的临时目录中，涉及 {destinations} 个文件路径。"
        "每条记录的时间都落在对应测试的 JVM 运行期间。重复写入同一路径会产生多条告警。"),
    "compiled-classes": ("jetty", "writeFile_script", "构建输出目录中的类文件",
        "写入目标包括 {main} 个应用类和 {test} 个测试类。告警时间只与 Maven 的 JVM 记录重合。"
        "两组最终文件内容一致，不能据此判断类是否执行。"),
    "upload-fixtures": ("jetty", "fileUpload_multipart_html", "上传测试中的 HTML 文件名",
        "{named} 条告警记录了文件名，能在 {fixtures} 份测试数据中找到。另有 {length_only} 条只记录了长度。"
        "告警数不能当作上传次数。"),
    "map-image": ("geoserver", "ssrf_protocol", "静态图片加载时尝试 FTP 连接",
        "单独复测地图模块 {tests} 项，两组都通过。调用栈显示，开关防护时同一项图片样式测试都尝试了 FTP 连接。"
        "没有证据表明连接成功。"),
    "map-local-dtd": ("geoserver", "xxe_protocol", "地图测试引用本地 XML 结构文件",
        "告警中的文件地址都指向 GeoServer 测试目录里的地图服务说明 DTD。"
        "记录的是解析器收到引用的次数，不能据此判断文件是否读取成功。"),
    "login-window": ("shiro", "request_default_credential", "示例登录测试期间的默认凭据告警",
        "告警时间与 Spring Hibernate 示例登录测试所在的 JVM 及 Maven 主进程重合。"
        "仅凭时间不能确定是哪次请求触发了告警。"),
}

def require(condition):
    if not condition:
        raise ValueError("Unverified alert observation")


def count(value):
    require(type(value) is int and 0 <= value < 2**31)
    return value


def verified_metrics(row, archive, raw, build):
    """Check the selected JVM receipts and only expose aggregate measurements."""
    kind, run, scope = row["kind"], row["run"], row["scope"]
    require(kind in ALERTS and RUN.fullmatch(run) and scope in ("components", "full"))
    app, _, _, _ = ALERTS[kind]
    directory = archive / "jvm-evidence" / run
    source = raw(directory / "run.json")
    meta = json.loads(source)
    stamp = hashlib.sha256(source).hexdigest()
    require(stamp == row["manifest"] and meta["agent_sha256"] == build and meta["state"] == "complete"
            and app in meta["selected_apps"] and set(ARMS) <= set(meta["selected_arms"]))
    phases = {}
    for arm in ARMS:
        phase = raw(directory / app / arm / "files.json")
        require(hashlib.sha256(phase).hexdigest() == meta["phases"][app + "/" + arm]["files_sha256"])
        phases[arm] = json.loads(phase)
        if arm == "block":
            require(phases[arm]["events.jsonl"] == row["stream"] and SHA.fullmatch(row["stream"]))
    checks = archive / "candidates" / ("sha256-" + build) / "checks"
    metrics = dict(alerts=count(row["alerts"]))
    require(metrics["alerts"] > 0)
    if kind == "deployment-tests":
        require(scope == "components" and SHA.fullmatch(row["receipt"]))
        folder = checks / "request-tests/tomcat9/groups/lifecycle"
        content = raw(folder / ("recordings-" + row["receipt"] + ".json"))
        require(hashlib.sha256(content).hexdigest() == row["receipt"])
        report = json.loads(content)
        classes, writes = report["classes"], report["deployments"]
        require(report["run"] == run and writes["stream"] == row["stream"]
                and count(writes["alerts"]) == metrics["alerts"] and set(classes) == set(ARMS)
                and classes["baseline"].keys() == classes["block"].keys())
        for arm in ARMS:
            observed = [h for k, h in phases[arm].items() if k.startswith("jvm/jfr/") and k.endswith(".jfr")]
            require(len(set(observed)) == len(observed) == len(classes[arm])
                    and set(observed) == set(classes[arm].values()))
        recordings = writes["recordings"]
        selected = {h for name, h in classes["block"].items()
                    if name.startswith("org.apache.catalina.startup.TestHostConfigAutomaticDeployment")}
        require(count(report["agent_starts"]) == len(classes["block"])
                and set(recordings) <= selected
                and all(SHA.fullmatch(h) and count(n) > 0 for h, n in recordings.items())
                and sum(recordings.values()) == metrics["alerts"])
        metrics.update(classes=len(recordings), destinations=count(writes["destinations"]))
        require(0 < metrics["classes"] <= metrics["destinations"] <= metrics["alerts"])
    elif kind == "map-local-dtd":
        require(scope == "components")
        stream = raw(directory / app / "block" / "events.jsonl")
        require(hashlib.sha256(stream).hexdigest() == row["stream"])
        # Compare the literal test resource. Never open a path supplied by an event.
        resource = "[dtd] file:/work/src/src/wms/src/test/resources/geoserver/schemas/wms/1.1.1/WMS_MS_Capabilities.dtd"
        events = (json.loads(line) for line in stream.splitlines() if line.strip())
        matches = sum(event.get("event") == "ohmyrasp-detection"
                      and event.get("algorithm") == "java17_xxe_external_entity_protocol"
                      and event.get("action") == "log" and event.get("hook") == "XMLEntityManager.setupCurrentEntity"
                      and event.get("details", {}).get("decision_basis") == "local_entity"
                      and event["details"].get("entity") == resource for event in events)
        require(matches == metrics["alerts"])
    elif kind == "compiled-classes":
        metrics.update(main=count(row["main"]), test=count(row["test"]))
        require(metrics["main"] + metrics["test"] == metrics["alerts"] and row["same_outputs"] is True
                and SHA.fullmatch(row["recording"]) and any(path.endswith(".jfr") and value == row["recording"]
                    for path, value in phases["block"].items()))
    elif kind == "upload-fixtures":
        metrics.update(named=count(row["named"]), fixtures=count(row["fixtures"]), length_only=count(row["length_only"]))
        require(metrics["named"] > 0 and metrics["fixtures"] == count(row["tests"]) > 0 and SHA.fullmatch(row["library"])
                and metrics["named"] + metrics["length_only"] == metrics["alerts"])
        for arm in ARMS:
            content = raw(directory / app / arm / "classpath.json")
            require(hashlib.sha256(content).hexdigest() == phases[arm]["classpath.json"]
                    and any(v.get("sha256") == row["library"] and v.get("status") == "jar"
                            for v in json.loads(content)["entries"].values()))
    elif kind == "map-image":
        require(SHA.fullmatch(row["plan"]) and SHA.fullmatch(row["stacks"]))
        folder = checks / "geoserver-protocol" / row["plan"]
        config, data = raw(folder / "plan.json"), raw(folder / "checked-stack.json")
        require(hashlib.sha256(config).hexdigest() == row["plan"] and hashlib.sha256(data).hexdigest() == row["stacks"])
        plan, stacks = json.loads(config), json.loads(data)
        metrics.update(tests=count(row["tests"]))
        require(len(stacks["windows"]) == 2 and all(len(bounds) == 2 for bounds in stacks["windows"]))
        require(metrics["tests"] > 0 and metrics["alerts"] == 1 and plan["run"] == run and plan["agent"] == build
                and stacks["trial"] == row["plan"] and stacks["windows"][1][0] <= stacks["event"] <= stacks["windows"][1][1]
                and all(stacks["arms"][a]["tested"] == metrics["tests"]
                        and plan["phases"][a] == meta["phases"][app + "/" + a]["files_sha256"] for a in ARMS))
    elif kind == "login-window":
        require(SHA.fullmatch(row["trial"]) and row["part"] == ("initial" if scope == "full" else "clean"))
        data = raw(checks / "shiro-full/clean-verify" / ("verified-" + row["trial"] + ".json"))
        require(hashlib.sha256(data).hexdigest() == row["trial"])
        trial = json.loads(data)
        evidence = trial[row["part"]]
        timing = evidence["arms"]["block"]["alerts"]
        require(trial["agent"] == build and evidence["run"] == run and timing["sample_tests"] == 1
                and len(timing["events"]) == metrics["alerts"]
                and all(point == dict(active=2, sample=1, parent=1) for point in timing["events"])
                and all(evidence["phases"][a] == meta["phases"][app + "/" + a]["files_sha256"] for a in ARMS))
    return app, stamp, metrics
