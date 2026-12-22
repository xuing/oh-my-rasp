"""Validate alert observations without projecting filenames, URLs or JVM arguments."""
from collections import Counter
import hashlib
import io
import json
import zipfile

from handoff_outcomes import ARMS, RUN, SHA


# Keys are internal evidence types. Rule IDs are canonical so the same
# explanation appears under the application and its linked rule.
ALERTS = {
    "xhtml-schemas": ("jetty", "xxe_protocol", "解析本地 XHTML 结构文件",
        "所有引用都指向 Jetty 自带的同一个 JAR，涉及 {resources} 个不同的结构文件。"
        "两组使用的 JAR 内容一致。重复引用会产生多条告警，不能据此判断文件读取是否成功。"),
    "form-html": ("struts", "fileUpload_multipart_html", "一次表单测试多次记录同一文件名",
        "单独复测多文件表单时，{names} 个 HTML 文件名各记录了 {repeats} 次，与原告警一致。"
        "检查文件数量上限的测试没有告警。两项测试开关防护都通过，告警次数不代表上传次数。"),
    "servlet-schema": ("tomcat9", "xxe_protocol", "校验应用配置时引用本地 XML 结构文件",
        "单独校验有效的 web.xml 时，解析器引用 Tomcat 自带的 DTD 文件，复现了同一条告警。"
        "同时段另一个进程的 {comparison} 项测试单独运行时没有告警。两组测试开关防护都通过。"),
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


def control_fields(events, uploads, *, isolated=False):
    """Compare values privately. Report counts only."""
    fields = Counter()
    starts = 0
    for line in events.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if isolated and event.get("event", "").endswith("-agent-start"):
            require(event["startup_mode"] == "block" and event["mode"] == "premain"
                    and event["upload_hook" if uploads else "xxe_hook"] == "installed")
            starts += 1
        if event.get("event") != "ohmyrasp-detection":
            require("action" not in event)
            continue
        require(event["action"] == "log")
        if uploads:
            require(event["algorithm"] == "fileUpload_multipart_html" and event["hook"] == "MultipartUpload.filename")
            value = event["details"]["filename"]
            require(isinstance(value, str) and value.lower().endswith((".htm", ".html")))
        else:
            require(event["algorithm"] == "java8_xxe_external_entity_protocol"
                    and event["hook"] == "XMLEntityManager.setupCurrentEntity"
                    and event["details"]["decision_basis"] == "local_entity")
            value = event["details"]["entity"]
            require(value == "[dtd] file:/work/src/output/classes/javax/servlet/resources/XMLSchema.dtd")
        fields[hashlib.sha256(value.encode()).hexdigest()] += 1
    require(not isolated or starts == 1)
    return fields


def control_metrics(folder, row, raw, build, meta, events):
    """Require the same observations on a separate positive run and none on its comparison."""
    kind, run = row["kind"], row["run"]
    app = ALERTS[kind][0]
    require(row["scope"] == "components" and SHA.fullmatch(row["receipt"]))
    content = raw(folder / ("verified-" + row["receipt"] + ".json"))
    require(hashlib.sha256(content).hexdigest() == row["receipt"])
    receipt = json.loads(content)
    require(receipt["app"] == app and receipt["run"] == run and receipt["build"] == build
            and receipt["stream"] == row["stream"] == hashlib.sha256(events).hexdigest()
            and receipt["phases"] == {a: meta["phases"][app + "/" + a]["files_sha256"] for a in ARMS})
    plan = raw(folder / "plan.json")
    require(hashlib.sha256(plan).hexdigest() == receipt["plan"])
    plan = json.loads(plan)
    require(plan["build"] == build and plan["run"] == run and plan["workload"] == meta["apps_sha256"])
    uploads = kind == "form-html"
    fields = control_fields(events, uploads)
    require(receipt["observed"] == fields and sum(fields.values()) == count(row["alerts"]) > 0)
    seen = set()
    controls = (("testMultipleAccept", "testUnacceptedNumberOfFiles") if uploads
                else ("TestXmlValidationUsingContext", "TestWithoutClustering"))
    for group, name, tests in (("primary", controls[0], 1), ("comparison", controls[1], 1 if uploads else 6)):
        for arm in ARMS:
            trial = receipt[group][arm]
            expected = fields if group == "primary" and arm == "block" else {}
            require(count(trial["passed"]) == tests and count(trial["starts"]) == int(arm == "block")
                    and count(trial["events"]) == sum(expected.values()) and trial["inputs"] == expected
                    and SHA.fullmatch(trial["record"]) and SHA.fullmatch(trial["recording"])
                    and trial["recording"] not in seen)
            seen.add(trial["recording"])
            source = folder / name / arm
            data = raw(source / "receipt.json")
            require(hashlib.sha256(data).hexdigest() == trial["record"])
            record = json.loads(data)
            require(record["arm"] == arm and record["plan"] == receipt["plan"] and record["exit"] == 0
                    and record["files"]["run.jfr"] == trial["recording"]
                    and hashlib.sha256(raw(source / "run.jfr")).hexdigest() == trial["recording"])
            if uploads:
                require(record["method"] == name)
            else:
                require(record["cls"] == "org.apache.catalina.startup." + name)
            if arm == "block":
                stream = raw(source / "events.jsonl")
                require(hashlib.sha256(stream).hexdigest() == record["files"]["events.jsonl"]
                        and control_fields(stream, uploads, isolated=True) == expected)
            else:
                require("events.jsonl" not in record["files"])
    if uploads:
        require(len(fields) > 1 and len(set(fields.values())) == 1 and min(fields.values()) > 1)
        return dict(names=len(fields), repeats=min(fields.values()))
    require(sum(fields.values()) == 1)
    return dict(comparison=receipt["comparison"]["block"]["passed"])


def class_write_paths(stream, *, isolated=False):
    """Only classify ordinary log events. A block or a different reason defeats this comparison."""
    paths = Counter()
    starts = 0
    for line in stream.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if isolated and event.get("event", "").endswith("-agent-start"):
            require(event["event"] == "ohmyrasp-java17-agent-start" and event["startup_mode"] == "block"
                    and event["mode"] == "premain" and event["file_hook"] == "installed")
            starts += 1
        if event.get("algorithm") != "java17_file_script_write":
            require(not isolated or ("action" not in event and event.get("event") != "ohmyrasp-detection"))
            continue
        require(event["event"] == "ohmyrasp-detection" and event["action"] == "log"
                and event["hook"] == "FileOutputStream.open"
                and event["details"]["decision_basis"] == "deployment_artifact")
        path = event["details"]["path"]
        require(isinstance(path, str))
        paths[path] += 1
    require(not isolated or starts == 1)
    return paths


def compiler_metrics(checks, directory, phases, row, raw, build):
    """Match the original output paths and runtime to a separate paired compiler experiment."""
    def bound(path, digest):
        data = raw(path)
        require(hashlib.sha256(data).hexdigest() == digest)
        return data

    control = row["compiler"]
    require(row["scope"] == "components" and SHA.fullmatch(control["plan"]) and SHA.fullmatch(control["receipt"]))
    root = checks / "compiler-outputs" / control["plan"]
    plan = json.loads(bound(root / "plan.json", control["plan"]))
    result = json.loads(bound(root / ("verified-" + control["receipt"] + ".json"), control["receipt"]))
    require(plan["agent"] == result["build"] == build and result["plan"] == control["plan"]
            and result["parent"] == plan["parent"] and RUN.fullmatch(plan["parent"])
            and result["compiler_outputs"] == 4 and result["copies"] == 2 and result["byte_identical"] == 6
            and result["alerts"] == dict(ordinary_package=0, package_named_webapp=2, manual_copy=1, deployment=2))
    bound(root / "CompilerOutputs.java", plan["source"])
    bound(root / "write.jfc", plan["profile"])
    outputs = ("target/classes/org/example/model/Report.class", "target/classes/org/example/webapp/Report.class",
               "target/test-classes/org/example/webapp/Report.class", "copy/target/classes/org/example/webapp/Report.class",
               "webapps/demo/org/example/model/Report.class", "webapps/demo/org/example/webapp/Report.class")
    baseline = None
    for arm in ARMS:
        runtime = json.loads(bound(directory / arm / "container.json", phases[arm]["container.json"]))
        require(runtime["image_manifest"] == plan["manifest"] and runtime["image_id"] == plan["image"])
        receipt = json.loads(bound(root / arm / "receipt.json", result["phases"][arm]))
        require(receipt["arm"] == arm and receipt["exit"] == 0 and receipt["plan"] == control["plan"])
        bound(root / "CompilerOutputs.class", receipt["driver"])
        files = receipt["files"]
        bound(root / arm / "run.jfr", files["run.jfr"])
        classes = [bound(root / arm / name, files[name]) for name in outputs]
        require(classes[0] == classes[4] and classes[0] != classes[1]
                and classes[1] == classes[2] == classes[3] == classes[5])
        if arm == "baseline":
            baseline = classes
            require("events.jsonl" not in files)
        else:
            require(classes == baseline)
            events = bound(root / arm / "events.jsonl", files["events.jsonl"])
            require(class_write_paths(events, isolated=True) == Counter("/work/" + name for name in outputs[1:]))
    events = bound(directory / "block/events.jsonl", row["stream"])
    paths = class_write_paths(events)
    require(len(paths) == row["alerts"] and all(n == 1 for n in paths.values()))
    locations = Counter()
    for path in paths:
        prefix, _, suffix = path.partition("/target/")
        folder, _, relative = suffix.partition("/")
        segments = path.lower().split("/")
        roots = {"webapps", "webapp", "root", "webroot", "wwwroot", "www", "htdocs", "html", "public", "static", "uploads", "upload"}
        require(prefix and folder in ("classes", "test-classes") and path.count("/target/") == 1
                and [s for s in segments if s in roots] == ["webapp"] and "webapp" in relative.split("/")[:-1]
                and path.endswith(".class") and ".." not in segments)
        locations[folder] += 1
    require(locations["classes"] == row["main"] and locations["test-classes"] == row["test"])
    return dict(package_alerts=result["alerts"]["package_named_webapp"], deployment_alerts=result["alerts"]["deployment"])


def xhtml_metrics(archive, directory, phases, raw, row):
    """Match the application's selected XML references to files in its own classpath."""
    def bound(path, digest):
        blob = raw(path)
        require(hashlib.sha256(blob).hexdigest() == digest)
        return blob

    require(row["scope"] == "components" and SHA.fullmatch(row["library"]))
    digest = row["library"]
    names = set()
    for arm in ARMS:
        entries = json.loads(bound(directory / arm / "classpath.json", phases[arm]["classpath.json"]))["entries"]
        locations = [p for p, entry in entries.items() if entry.get("status") == "jar"
                     and entry.get("sha256") == digest and p.endswith("/jetty-xhtml-schemas-1.4.jar")]
        require(len(locations) == 1)
        names.add(locations[0])
    require(len(names) == 1)
    prefix = "jar:file:" + names.pop() + "!/"
    stream = bound(directory / "block/events.jsonl", row["stream"])
    resources = []
    for line in stream.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if event.get("algorithm") != "java17_xxe_external_entity_protocol":
            continue
        require(event["event"] == "ohmyrasp-detection" and event["action"] == "log"
                and event["hook"] == "XMLEntityManager.setupCurrentEntity"
                and event["details"]["decision_basis"] == "local_entity")
        _, _, url = event["details"]["entity"].partition(" ")
        require(url.startswith(prefix))
        resources.append(url[len(prefix):])
    require(len(resources) == row["alerts"] > 0)
    jar = bound(archive / "jvm-evidence/objects" / digest[:2] / digest[2:], digest)
    try:
        with zipfile.ZipFile(io.BytesIO(jar)) as package:
            members = Counter(package.namelist())
    except zipfile.BadZipFile as err:
        raise ValueError("Invalid schema archive") from err
    require(all(members[name] == 1 and name.startswith("org/eclipse/jetty/toolchain/xhtml/")
                and ".." not in name.split("/") and name.endswith((".mod", ".dtd", ".ent")) for name in resources))
    return dict(resources=len(set(resources)))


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
    if kind in ("form-html", "servlet-schema"):
        location = "struts-upload-observations" if kind == "form-html" else "tomcat-xml-observations"
        events = raw(directory / app / "block" / "events.jsonl")
        metrics.update(control_metrics(checks / location / run, row, raw, build, meta, events))
    elif kind == "deployment-tests":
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
    elif kind == "xhtml-schemas":
        metrics.update(xhtml_metrics(archive, directory / app, phases, raw, row))
    elif kind == "compiled-classes":
        metrics.update(main=count(row["main"]), test=count(row["test"]))
        require(metrics["main"] + metrics["test"] == metrics["alerts"] and row["same_outputs"] is True
                and SHA.fullmatch(row["recording"]) and any(path.endswith(".jfr") and value == row["recording"]
                    for path, value in phases["block"].items()))
        if "compiler" in row:
            metrics.update(compiler_metrics(checks, directory / app, phases, row, raw, build))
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
