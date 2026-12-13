"use strict";
const live = __IS_LIVE__;
let D = JSON.parse(document.querySelector("#seed").textContent);
const $ = (id) => document.getElementById(id),
  E = (v) =>
    String(v ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    ),
  fmt = (n) => (n == null ? "—" : Number(n).toLocaleString("zh-CN")),
  uniq = (a) => [...new Set(a)],
  date = (s) =>
    s ? new Date(s).toLocaleString("zh-CN", { hour12: false }) : "—",
  runDate = (s) =>
    s
      ? s.slice(0, 4) +
        "-" +
        s.slice(4, 6) +
        "-" +
        s.slice(6, 8) +
        " " +
        s.slice(9, 11) +
        ":" +
        s.slice(11, 13) +
        " UTC"
      : "—";
const vnames = {
  clean: "开关防护，测试结果相同",
  "recorded-only": "有记录，未拦截",
  detections: "有拦截，或有告警且测试结果不同",
  "not-run": "暂无实测记录",
  incomplete: "测试记录不全",
  "different-outcomes": "开关防护后用例结果不同",
  differs: "开防护后有新增失败或少测的用例",
  "different-repetitions": "重复执行的次数或结果不同",
  "matched-tests-different-labels": "用例 ID 和结果一致，显示名称不同",
  "uncompared-tests": "两组有用例无法一一对应",
  "command-failed": "命令失败",
  "timed-out": "开防护的测试超时",
  "baseline-timed-out": "不开防护的测试超时",
  "incomplete-test-steps": "部分步骤没有正常结束的记录",
  "test-fork-crashed": "运行测试的 JVM 异常退出",
  "baseline-too-small": "关闭防护时通过的用例太少",
  "unverified-java-launches": "无法核实每次 Java 启动是否加载防护",
  "shared-failures": "两组都有测试失败",
  "different-failure-messages": "失败用例相同，报错内容不同",
  "agent-not-started": "没有防护程序的启动记录",
  "agent-start-failed": "防护程序启动失败",
  "different-image": "镜像不同",
  "different-fixture": "两组使用的测试数据不同",
  "different-container-limits": "两组容器资源限额不同",
  "container-limits-changed": "容器启动与结束时的限额不同",
  "different-jvm-budget": "两组 JVM 资源设置不同",
  "different-workload": "测试内容不同",
  "different-agent": "防护程序版本不同",
  "parser-disagreement": "不同记录的结果不一致",
  review: "待核对",
};
const tabNames = {
    layers: "快速验收",
    apps: "正常应用",
    vulns: "漏洞目标",
    rules: "检测规则",
  },
  defaults = {
    apps: "搜索应用名或规则 ID",
    layers: "搜索应用、组件、CVE、场景标识或规则",
    vulns: "搜索 CVE、组件、规则 ID",
    rules: "搜索规则、别名、检查位置、CVE 或应用",
  };
let sha = D.default,
  tab = "overview",
  selected = "",
  originLabel = "",
  tables = {},
  lastTable = "layers",
  drawerMarkup = "",
  term = "",
  flt = "all",
  page = 1,
  etag = "",
  stale = false;
const perPage = 12;
function pill(text, tone = "") {
  return '<span class="pill ' + tone + '">' + E(text) + "</span>";
}
function chip(tab, id, label = id, record = "") {
  return (
    '<button class="chip" data-go="' +
    tab +
    '" data-id="' +
    E(id) +
    '" data-record="' +
    E(record) +
    '">' +
    E(label) +
    "</button>"
  );
}
function item(tab, id, label = id) {
  return (
    '<button class="item mono" data-go="' +
    tab +
    '" data-id="' +
    E(id) +
    '">' +
    E(label) +
    "</button>"
  );
}
function box(title, inside) {
  return (
    '<section class="box"><h3>' + E(title) + "</h3>" + inside + "</section>"
  );
}
function chips(list) {
  return '<div class="chips">' + list.join("") + "</div>";
}
function histCases(t) {
  return uniq(t.groups.flatMap((g) => D.groups[g].cases));
}
function targetRules(t) {
  return uniq(t.groups.flatMap((g) => D.groups[g].rules));
}
function cohortApps() {
  return D.cohorts?.[sha] || D.apps;
}
function latest(name) {
  return (D.builds[sha]?.[name] || [])[0];
}
function supplementalRuns(app) {
  return D.supplemental?.[sha]?.[app] || [];
}
function supplementalRuleHits(id) {
  const hits = [];
  for (const [app, rows] of Object.entries(D.supplemental?.[sha] || {})) {
    for (const row of rows) {
      if (!row.candidateMatched) continue;
      for (const event of row.rules)
        if (event.id === id) hits.push({ app, row, event });
    }
  }
  return hits;
}
function verdict(r) {
  if (!r) return ["暂无实测记录", ""];
  if (r.state === "collecting" && (r.baseline == null || r.protected == null))
    return ["测试记录仍在收集", "info"];
  if (r.state === "interrupted" && (r.baseline == null || r.protected == null))
    return ["记录收集中断", "caution"];
  if (
    r.pairedRequested === false &&
    (r.baseline == null || r.protected == null)
  )
    return ["只测了一组", "info"];
  if (r.verdict === "matched-tests-different-labels")
    return [vnames[r.verdict], "info"];
  return [
    vnames[r.verdict] || "待核对",
    r.verdict === "clean"
      ? rawVerified(r)
        ? "good"
        : "info"
      : r.verdict === "recorded-only"
        ? "info"
        : "caution",
  ];
}
function measured(r) {
  return (
    !!r &&
    r.sameWorkload &&
    r.baseline > 0 &&
    r.protected > 0 &&
    r.starts > 0 &&
    r.candidateMatched
  );
}
function rawVerified(r) {
  return (
    !!r?.candidateMatched &&
    r.verdict !== "parser-disagreement" &&
    ["baseline", "block"].every((arm) => {
      const receipt = r.offline?.[arm];
      return receipt && receipt.xml && receipt.xmlMatched && !receipt.mismatch;
    }) &&
    r.raw &&
    r.offline.block.events &&
    r.offline.block.eventsMatched
  );
}
function reviewLabel(r) {
  if (r?.cohortReviewPending) return "本次测试结果待核对";
  if (!r || r.baseline == null || r.protected == null) return "";
  if (r.verdict === "parser-disagreement") return "原始记录与汇总不符";
  if (r.offline?.baseline?.emptyXmlArchive && r.offline?.block?.emptyXmlArchive)
    return "两组都没有 JUnit XML 报告";
  if (r.offline?.baseline?.emptyXmlArchive) return "不开防护的一组没有 JUnit XML 报告";
  if (r.offline?.block?.emptyXmlArchive) return "开防护的一组没有 JUnit XML 报告";
  if (rawVerified(r)) return "已核对原始报告和日志";
  if (!r.offline && r.priorVerifications?.length) return "只有旧版核对工具的记录";
  if (!r.offline && r.invalidVerifications) return "核对记录与本次测试不符";
  return r.offline ? "已核对部分原始文件" : "暂无该应用的核对记录";
}
function materials(arm) {
  if (!arm) return "没有这组测试的核对记录";
  if (arm.emptyXmlArchive) return "已确认 JUnit 压缩包为空";
  if (!arm.xml) return "取自已保存的测试结果";
  return arm.xmlMatched && !arm.mismatch
    ? "原始 XML 与汇总一致"
    : "XML 与汇总还需核对";
}
function eventLabel(action) {
  return { block: "拦截 ", log: "告警 ", monitor: "监控 " }[action] || "记录 ";
}
function eventSummary(counts) {
  return ["block", "log", "monitor"].filter((k) => counts[k] > 0)
    .map((key) => eventLabel(key) + fmt(counts[key])).join(" · ");
}
function signal(r) {
  if (!r || r.protected == null) return ["尚无开防护的测试结果", ""];
  if (!r.starts) return ["无防护程序启动记录", "caution"];
  const counts = { block: 0, log: 0, monitor: 0 };
  for (const event of r.rules) if (Object.hasOwn(counts, event.action)) counts[event.action] += event.count;
  if (counts.block + counts.log + counts.monitor === r.events && r.events > 0)
    return [eventSummary(counts), counts.block ? "bad" : counts.log ? "caution" : "info"];
  if (r.blocks > 0) return ["拦截 " + fmt(r.blocks), "bad"];
  if (r.events > 0) return ["记录 " + fmt(r.events) + " 条，需核对类型", "caution"];
  return r.raw && r.events === 0 ? ["未触发", "good"] : ["没有原始事件日志", ""];
}
function latestStatus(receipts) {
  if (!receipts.length) return "";
  const most = receipts.reduce((a, b) => (a.latest > b.latest ? a : b)).latest;
  const values = uniq(
    receipts.filter((r) => r.latest === most).flatMap((r) => r.last),
  );
  if (values.length !== 1) return "mixed";
  return values[0];
}
function casePolicy(id) {
  return D.policyComparisons?.[sha]?.cases[id];
}
function policyOverview(p) {
  const linked = Object.keys(p.cases);
  const actual = linked.map((id) => D.cases[id]?.receipts[sha]).filter(Boolean);
  const passed = actual.filter((r) => latestStatus([r]) === "passed").length;
  return (
    "<h3>用旧记录测试本版策略</h3><p>历史场景 " +
    fmt(p.total) +
    " 个，其中 " +
    fmt(p.observed) +
    " 个保留了规则触发记录。" +
    fmt(p.pairs) +
    " 种规则和触发原因的组合，共做了 " +
    fmt(p.comparisons) +
    " 次策略比较，其中 " +
    fmt(p.changed) +
    " 次结果不同。</p>" +
    "<p><strong>本版实际运行结果</strong>　" +
    fmt(actual.length) +
    " / " +
    fmt(p.total) +
    " 个场景有运行记录，其中最近一次通过的有 " +
    fmt(passed) +
    " 个。要确认本版实际拦截了什么，还要看运行日志。</p>" +
    "<details><summary>数据来源</summary>" +
    facts([
      ["能在测试清单中找到的场景", fmt(linked.length)],
      ["本版无法识别的规则和触发原因组合", fmt(p.unknownPairs)],
    ]) +
    "</details>"
  );
}
function casePolicyDetail(id) {
  const p = casePolicy(id);
  if (!p) return "";
  const body = p.pairs
    ? fmt(p.pairs) +
      " 种历史规则和触发原因组合，共比较 " +
      fmt(p.comparisons) +
      " 次，其中 " +
      fmt(p.changed) +
      " 次结果不同。"
    : "旧清单包含这个场景，未保存规则触发记录。";
  return (
    '<div class="box"><strong>用旧记录测试本版策略</strong><p class="hint">' +
    body +
    (p.shared ? " 多个场景共用部分记录。" : "") +
    "</p>" +
    (p.rules?.length ? chips(p.rules.map((id) => chip("rules", id))) : "") +
    "</div>"
  );
}
function vulnStatus(t) {
  const cs = histCases(t).map((c) => D.cases[c]),
    supported = cs.filter((c) => !c.boundary);
  if (cs.length && !supported.length) return ["边界条件测试", "", "boundary"];
  const states = supported.map((c) =>
    c.receipts[sha] ? latestStatus([c.receipts[sha]]) : "",
  );
  const active = states.filter(Boolean);
  if (active.length) {
    if (active.some((s) => !["skipped", "passed"].includes(s)))
      return ["本版脚本有失败或结果不一致", "caution", "current"];
    if (active.every((s) => s === "skipped")) return ["本版跳过了脚本", "", "current"];
    return [states.every((s) => s === "passed") ? "本版脚本通过" : "本版部分脚本通过", "good", "current"];
  }
  const checks = supported.map((c) => layerReport()?.rows["advisory-" + c.id]).filter(Boolean);
  if (checks.some((row) => row.replayStatus === "changed")) return ["离线检查与预期不同", "caution", "offline"];
  if (checks.some((row) => row.replayStatus === "equal"))
    return [checks.length === supported.length && checks.every((row) => row.replayStatus === "equal")
      ? "离线检查符合预期" : "部分离线检查符合预期", "info", "offline"];
  if (checks.length) return ["缺少离线检查需要的数据", "", "offline"];
  return [t.groups.length ? "已列入测试清单" : "已列入清单，暂无本版测试记录", "", "static"];
}
const statusWord = {
  passed: "通过",
  failed: "失败",
  timeout: "超时",
  skipped: "跳过",
  disk_abort: "因存储问题中断",
  mixed: "同一时间的结果不一致",
};
function ruleApps(id) {
  return cohortApps().filter((a) => {
    const row = latest(a);
    return row?.candidateMatched && row.rules.some((e) => e.id === id);
  });
}
function ruleTargets(id) {
  return Object.values(D.targets).filter((t) => targetRules(t).includes(id));
}
function ruleReplays(id) {
  return Object.entries(layerReport()?.rows || {}).filter(([, row]) =>
    Object.values(row.layers).some((layer) => layer.rules.includes(id)),
  );
}
function ruleSignals(id) {
  const counts = { log: 0, block: 0, monitor: 0 };
  for (const app of ruleApps(id))
    for (const e of latest(app).rules)
      if (e.id === id) counts[e.action] += e.count;
  return counts;
}
function nameTarget(t) {
  return t.id.startsWith("ledger-")
    ? (t.products[0] || "目标") + " · 清单条目 " + t.id.slice(7)
    : t.id;
}
const layerNames = {
  policy: "策略",
  detector: "检测器",
  hook: "防护代码单项测试",
};
const layerStates = {
  equal: "符合预期",
  changed: "与预期不同",
  "unknown-rule": "本版无法识别规则",
  "no-input": "缺少测试数据",
};
const layerSources = {
  finding: "已保存的规则触发记录",
  "runner-finding": "交接时的运行日志",
  "archived-event": "旧日志中的检测事件",
  "rule-control": "独立规则测试",
  "archive-read": "旧 JVM 实际打开过的文件",
  "test-resource": "应用自带测试使用的资源路径",
  "compiler-source": "触发编译告警的完整 Java 源文件",
  "test-class": "用正常测试类名检查误报",
  smoke: "Spring 单项测试",
  control: "固定样例测试",
  "fixture-write": "单独测试 Jetty 写入操作",
  "archive-path": "使用已记录的路径测试文件读取规则",
  "resource-path": "测试资源路径读取检查",
  "form-encoding": "表单编码测试",
  "uri-policy": "改写 URI 后的拦截规则",
  servlet: "单独测试 Servlet 兼容性",
};
const layerGaps = {
  unsupported: "暂不支持这类输入",
  incomplete: "旧记录缺少所需字段",
  mismatch: "来源与已保存版本不同",
  missing: "缺少来源",
  shared: "多个场景共用记录",
};
function layerReport() {
  return D.layerReports?.[sha];
}
function layerLabel(id, row) {
  const entry = D.progress?.scenarios[id];
  const name = entry?.explanation?.title || entry?.title;
  return row.kind === "app" || !name ? row.label : row.label + " · " + name;
}
function layerStatus(code) {
  return pill(
    layerStates[code],
    code === "equal" ? "info" : code === "no-input" ? "" : "caution",
  );
}
function sourceCounts(sources, names) {
  return Object.entries(sources)
    .map(([k, n]) => names[k] + " · " + fmt(n) + " 次比较")
    .join(" · ");
}
function layerSourceSummary(k, l) {
  return sourceCounts(
    l.sources,
    k === "hook" && l.syntheticForm
      ? { ...layerSources, servlet: "单独测试 Servlet 模拟表单" }
      : layerSources,
  );
}
function renderOverview(report) {
  $("published").textContent = report?.publishedAt
    ? "最近验收  " + date(report.publishedAt)
    : "最近更新  " + date(D.updated);
  const issue = $("issue");
  issue.hidden = true;
  issue.replaceChildren();
  if (!report) {
    $("overview").textContent = "查看当前应用测试、漏洞验收与规则覆盖。";
    return;
  }
  const rows = Object.entries(report.rows);
  const apps = rows.filter(([, row]) => row.kind === "app").length;
  const paired = rows.filter(([, row]) => row.kind === "app" && row.behavior !== "unverified").length;
  const partial = rows.filter(([, row]) => onlySupplemental(row)).length;
  $("overview").textContent = "本次离线检查涉及 " + fmt(apps) + " 个正常应用（按原计划完成两组测试的有 " + fmt(paired) +
    " 个，只做了补充测试的有 " + fmt(partial) + " 个） · " + fmt(rows.length - apps) +
    " 个漏洞场景 · 本次离线检查用时 " + fmt(report.seconds) + " 秒";
  const failures = rows.filter(([, row]) => row.replayStatus === "changed");
  if (failures.length) {
    const [id, row] = failures[0];
    const label = layerLabel(id, row);
    const action = document.createElement("button");
    action.dataset.go = "layers";
    action.dataset.id = id;
    action.textContent = (row.kind === "app" ? label.toUpperCase() : label) + " · 查看详情";
    const reads = row.uriReads;
    const message = reads
      ? "单独测试 Servlet 健康检查时调用了 " + fmt(reads.actual) + " 次 getRequestURI()，预期 " + fmt(reads.expected) + " 次。"
      : "离线检查结果与预期不同。";
    issue.append("待处理　", action, "　" + message);
    issue.hidden = false;
  }
}
function onlySupplemental(row) {
  return row.kind === "app" && row.behavior === "unverified" &&
    row.supplemental?.some((sample) => sample.behavior !== "unverified");
}
function inputCheckOnly(row) {
  const { policy, hook } = row.layers;
  return row.kind === "app" && row.behavior === "unverified" && !onlySupplemental(row) && row.replayStatus === "equal" && !policy.comparisons &&
    (hook.sources["archive-path"] || hook.sources["resource-path"] || hook.sources["form-encoding"]);
}
function layerNote(report) {
  const rows = Object.values(report.rows);
  const limited = rows.filter(inputCheckOnly).length;
  const withInput = (k) =>
    fmt(rows.filter((r) => r.layers[k].comparisons > 0).length);
  return (
    "策略检查 " + withInput("policy") + " 个场景，检测器检查 " + withInput("detector") +
    " 个（含单项样例），防护代码单项测试覆盖 " + withInput("hook") + " 个。这里统计单项测试，应用实际运行结果单列。" +
    (limited ? " 其中 " + fmt(limited) + " 个应用只检查了正常输入。" : "") +
    (report.standalone
      ? " 另有 " + fmt(report.standalone.comparisons) + " 次单独的输入分类测试，其中 " +
        fmt(report.standalone.differences) + " 次与预期不同，另行统计。"
      : "")
  );
}
function fastBehavior(row) {
  if (row.behavior === "unverified") return "暂无开关防护两组测试结果";
  return (
    vnames[row.behavior] ||
    (row.behavior === "worker-options-mismatch" ? "工作进程选项不同" : "待核对")
  );
}
function layerPriority(row) {
  return row.replayStatus === "changed" ? 0 : row.replayStatus === "equal" ? 1 : 2;
}
function layerRows(contains) {
  return Object.entries(layerReport().rows)
    .filter(([id, row]) => {
      const layers = Object.values(row.layers),
        sources = row.layers.detector.sources;
      return (
        contains([
          id,
          row.label,
          layerLabel(id, row),
          ...row.targets,
          ...layers.flatMap((l) => l.rules),
          ...Object.keys(sources).map((k) => layerSources[k]),
        ]) &&
        (flt === "all" ||
          flt === row.kind ||
          (flt === "changed" && layers.some((l) => l.differences > 0)) ||
          (flt === "equal" && row.replayStatus === "equal") ||
          (flt === "inputs" && inputCheckOnly(row)) ||
          (flt === "insufficient" && ["no-input", "unknown-rule"].includes(row.replayStatus)) ||
          (flt === "unknown" &&
            layers.some((l) => l.status === "unknown-rule")) ||
          (flt === "printed" && row.printed) ||
          (flt === "event" && sources["archived-event"]) ||
          (flt === "rules" && row.ruleControls) ||
          (flt === "control" &&
            ["test-class", "control", "smoke", "rule-control"].some((k) => sources[k])) ||
          (flt === "negative" &&
            sources["test-class"] === row.layers.detector.comparisons &&
            sources["test-class"] > 0) ||
          (flt === "paired" &&
            row.kind === "app" &&
            row.behavior !== "unverified") ||
          (flt === "partial" && onlySupplemental(row)) ||
          (flt === "missing" && row.kind === "app" && row.behavior === "unverified") ||
          (flt === "gaps" && Object.keys(row.gaps).length))
      );
    })
    .sort(
      ([id, a], [other, b]) =>
        layerPriority(a) - layerPriority(b) ||
        Number(a.kind !== "app") - Number(b.kind !== "app") ||
        a.label.localeCompare(b.label) ||
        id.localeCompare(other),
    )
    .map(([id]) => id);
}
function layerRow(id) {
  const row = layerReport().rows[id];
  return (
    "<tr><td>" +
    item("layers", id, layerLabel(id, row)) +
    '<small class="sub">' +
    (row.kind === "app"
      ? "正常应用"
      : "公告场景" +
        (row.targets.length
          ? " · " + E(row.targets[0]) + (row.targets.length > 1 ? " 等" : "")
          : "")) +
    "</small></td>" +
    Object.keys(layerNames)
      .map((k) => {
        const l = row.layers[k],
          summary = k === "policy" && !row.printed ? "" : layerSourceSummary(k, l);
        return (
          '<td data-label="' + layerNames[k] + '">' +
          layerStatus(l.status) +
          (summary ? '<small class="sub">' + E(summary) + "</small>" : "") +
          (k === "hook" && l.differences
            ? '<small class="sub">单项测试与预期不同 ' +
              fmt(l.differences) +
              " / " +
              fmt(l.comparisons) +
              " 次</small>"
            : "") +
          "</td>"
        );
      })
      .join("") +
    '<td data-label="离线检查结果">' +
    layerStatus(row.replayStatus) +
    (inputCheckOnly(row) ? '<small class="sub">仅检查正常输入</small>' : "") +
    (row.kind === "app" && row.behavior !== "unverified"
      ? '<small class="sub">本版应用实测 · ' + E(fastBehavior(row)) + "</small>" : "") +
    (onlySupplemental(row) ? '<small class="sub">只测过部分应用用例</small>' : "") +
    (row.setupOnly ? '<small class="sub">旧记录只有环境准备步骤</small>' : "") +
    "</td></tr>"
  );
}
function layerDetail(row, report) {
  let body = box(
    "本次检查",
    facts([
      ["范围", row.kind === "app" ? "正常应用" : "公告场景"],
      ["离线检查结果", layerStates[row.replayStatus]],
      ...(inputCheckOnly(row) ? [["范围说明", "这里检查了正常输入，旧日志中没有该场景触发策略的记录。"]] : []),
      ...(row.setupOnly ? [["范围说明", "旧记录只有安装或授权检查，缺少可用的检测事件。"]] : []),
      ...(row.ruleControls ? [
        ["独立规则测试", "应触发规则的样例 " + fmt(row.ruleControls.positive) + " 项，正常输入 " + fmt(row.ruleControls.benign) + " 项"],
        ["执行范围", "这里仅验证请求检测代码。应用实测和其他 Java 版本需另查运行记录。"],
      ] : []),
      ...(row.kind === "app" ? [["本版按原计划的实测结果", fastBehavior(row)]] : []),
      ...(row.measuredTests !== undefined ? [
        ["本版用例执行次数", fmt(row.measuredTests)],
        ["实测拦截", fmt(row.measuredBlocks) + " 次"],
      ] : []),
      ...(row.uriReads ? [["单项健康检查中读取 URI", fmt(row.uriReads.actual) + " 次，预期 " +
        fmt(row.uriReads.expected) + " 次"]] : []),
      ["报告总耗时", fmt(report.seconds) + " 秒"],
      ...Object.entries(report.timings || {}).map(([k, t]) => [
        "全部场景 · " +
          {
            classifier: "分类器",
            request_controls: "独立规则测试",
            policy: "策略",
            smoke: "Spring 单项测试",
            servlet: "Servlet 单项测试",
            jetty: "Jetty 单项测试",
            archive_reads: "文件读取规则",
          }[k] +
          "耗时",
        fmt(t) + " 秒",
      ]),
    ]),
  );
  if (row.supplemental?.length) {
    body += box(
      "本版应用的补充测试",
      facts(row.supplemental.map((sample, i) => [
        "补充测试 " + fmt(i + 1),
        fmt(sample.tests) + " 次用例执行，拦截 " + fmt(sample.blocked) + " 次 · " + fastBehavior(sample),
      ])) + '<p class="hint">这里列出选定用例的结果。原计划的测试单独统计。</p>',
    );
  }
  if (row.printed) {
    const a = row.printed.actions;
    body += box(
      "交接时保存的原始日志",
      facts([
        ["去掉重复项后的事件", "拦截 " + fmt(a.block) + " · 仅告警 " + fmt(a.log) + " · 监控 " + fmt(a.monitor)],
        ["本次检查", "用旧日志里的规则和触发原因测试本版策略。实际触发位置和应用结果要看本版运行记录。"],
      ]) + chips(row.printed.rules.map((id) => chip("rules", id))),
    );
  }
  if (row.targets.length)
    body += box(
      "测试清单中的相关漏洞",
      chips(row.targets.map((id) => chip("vulns", id))),
    );
  for (const [k, name] of Object.entries(layerNames)) {
    const l = row.layers[k];
    body += box(
      name,
      layerStatus(l.status) +
        facts([
          ["比较次数", fmt(l.comparisons)],
          ["与预期不同的次数", fmt(l.differences)],
          ["测试数据来源和比较次数", layerSourceSummary(k, l) || "缺少输入"],
          ...(l.syntheticForm ? [["单项测试专用规则", "report_label"]] : []),
          ...(l.syntheticRoute ? [["路径改写测试", "report_route · " +
            (l.uriDifferences ? fmt(l.uriDifferences) + " 项差异" : "应拦截和应放行的样例均符合预期")]] : []),
          ...(l.syntheticEncoding ? [["表单编码", "用应用两组测试中相同的字段值，检查 Servlet 读取次数、编码和拦截规则。"]] : []),
          ...(l.sources["archived-event"] ? [["历史事件", "用旧事件中的字段测试本版规则。这里统计离线比较次数。"]] : []),
          ...(l.sources["compiler-source"] ? [["编译告警", "直接检查当时编译的源文件内容，未编译或执行它们。"]] : []),
          ...(l.sources["resource-path"] ? [["测试资源", "用应用测试通过时保存的资源路径检查规则。这里只使用路径字符串。"]] : []),
          ...(l.sources["archive-path"] ? [["实测得到的文件路径", "用实测得到的路径单独检查文件读取规则。"]] : []),
          ...(l.outsideCatalogue
            ? [["未收录的规则数", fmt(l.outsideCatalogue)]]
            : []),
        ]) +
        (l.rules.length ? chips(l.rules.map((id) => chip("rules", id))) : ""),
    );
  }
  if (row.shared || Object.keys(row.gaps).length)
    body += box(
      "还缺哪些记录",
      (row.shared ? "<p>多个场景共用同一份记录。</p>" : "") +
        (Object.keys(row.gaps).length
          ? facts(
              Object.entries(row.gaps).map(([k, n]) => [
                layerGaps[k],
                fmt(n) + " 次历史检测",
              ]),
            )
          : ""),
    );
  return body;
}
function allRows() {
  const q = term.trim().toLowerCase(),
    contains = (values) =>
      !q || values.some((x) => String(x).toLowerCase().includes(q));
  if (tab === "layers") return layerRows(contains);
  if (tab === "apps")
    return cohortApps()
      .filter((a) => {
        const r = latest(a);
        const extras = supplementalRuns(a);
        return (
          contains([
            a,
            ...extras.map((x) => x.measurement),
            ...[
              ...(r?.rules || []),
              ...extras
                .filter((x) => x.candidateMatched)
                .flatMap((x) => x.rules),
            ].flatMap((e) => [
              e.id,
              e.emitted || "",
              ...(D.rules[e.id]?.aliases || []),
            ]),
          ]) &&
          (flt === "all" ||
            (flt === "tested" && measured(r)) ||
            (flt === "supplement" && extras.length) ||
            (flt === "reviewed" && rawVerified(r)) ||
            (flt === "awaiting" && measured(r) && !rawVerified(r)) ||
            (flt === "not-run" && !r) ||
            (flt === "block" && r?.blocks > 0) ||
            (flt === "log" && r?.rules.some((item) => item.action === "log") && !r.blocks) ||
            (flt === "quiet" && signal(r)[0] === "未触发") ||
            (flt === "diff" &&
              r?.baseline != null &&
              r.protected != null &&
              (!r.sameWorkload ||
                !["clean", "recorded-only"].includes(r.verdict))) ||
            (flt === "pending" &&
              r &&
              r.state !== "complete" &&
              (r.baseline == null || r.protected == null)))
        );
      })
      .sort(
        (a, b) =>
          Number(!!latest(b)) - Number(!!latest(a)) || a.localeCompare(b),
      );
  if (tab === "vulns")
    return Object.values(D.targets)
      .filter(
        (t) =>
          contains([
            t.id,
            ...t.products,
            ...t.paths,
            ...targetRules(t).flatMap((id) => [
              id,
              ...(D.rules[id]?.aliases || []),
            ]),
          ]) &&
          (flt === "all" ||
            vulnStatus(t)[2] === flt ||
            (flt === "policy" &&
              histCases(t).some((k) => casePolicy(k)?.pairs)) ||
            (flt === "policy-empty" &&
              histCases(t).some((k) => casePolicy(k)?.pairs === 0)) ||
            (flt === "cve" && t.id.startsWith("CVE-"))),
      )
      .sort(
        (a, b) =>
          Number(b.id.startsWith("CVE-")) - Number(a.id.startsWith("CVE-")) ||
          a.id.localeCompare(b.id),
      )
      .map((t) => t.id);
  return Object.values(D.rules)
    .filter((r) => {
      const as = ruleApps(r.id),
        extras = supplementalRuleHits(r.id),
        ts = ruleTargets(r.id);
      return (
        contains([
        r.id,
        r.hook,
        D.progress?.ruleDetails?.[r.id]?.operation,
        ...(D.progress?.ruleDetails?.[r.id]?.types || []),
          ...r.aliases,
          ...as,
          ...extras.flatMap((x) => [x.app, x.row.measurement]),
          ...ts.map((t) => t.id),
        ]) &&
        (flt === "all" ||
          (flt === "observed" && as.length) ||
          (flt === "supplement" && extras.length) ||
          (flt === "linked" && ts.length) ||
          (flt === "policy" && D.policyComparisons?.[sha]?.rules?.[r.id]) ||
          (flt === "replay" && ruleReplays(r.id).length) ||
          (flt === "catalog" &&
            !ts.length &&
            !as.length &&
            !extras.length &&
            !ruleReplays(r.id).length))
      );
    })
    .sort(
      (a, b) =>
        Number(!!ruleApps(b.id).length) - Number(!!ruleApps(a.id).length) ||
        a.id.localeCompare(b.id),
    )
    .map((r) => r.id);
}
const options = {
  layers: {
    all: "全部场景",
    app: "正常应用",
    advisory: "公告场景",
    changed: "离线检查与预期不同",
    equal: "离线检查符合预期",
    inputs: "仅检查了正常输入",
    insufficient: "离线检查数据不足",
    unknown: "有本版无法识别的规则",
    printed: "策略 · 使用原始运行日志",
    event: "检测器 · 使用旧告警记录",
    control: "检测器 · 使用测试样例",
    rules: "检测器 · 单独测试了规则",
    negative: "检测器 · 仅用正常测试类名检查误报",
    paired: "开关防护都按原计划测过",
    partial: "只做过补充测试的应用",
    missing: "尚无原计划的两组结果",
    gaps: "缺少部分测试数据",
  },
  apps: {
    all: "全部状态",
    tested: "开关防护都按原计划测过",
    supplement: "有同一版应用的补充测试",
    reviewed: "已核对原始报告和日志",
    awaiting: "已有两组结果，原始文件待核对",
    quiet: "实测无告警",
    log: "有告警，未拦截",
    block: "发生过拦截",
    diff: "测试结果需排查",
    pending: "测试记录未收齐",
    "not-run": "暂无实测记录",
  },
  vulns: {
    all: "全部测试记录",
    current: "有本版脚本记录",
    policy: "已用旧记录测试本版策略",
    "policy-empty": "已列入离线检查，缺少旧告警记录",
    offline: "有离线检查结果",
    static: "仅在清单中列出",
    boundary: "边界条件测试",
    cve: "只看 CVE",
  },
  rules: {
    all: "全部关联",
    observed: "按原计划测试时触发",
    supplement: "补充测试时触发",
    linked: "漏洞清单列出了此规则",
    policy: "已用旧记录测试本版策略",
    replay: "离线检查用过此规则",
    catalog: "仅在规则目录中列出",
  },
};
function appRow(id) {
  const r = latest(id),
    [name, color] = verdict(r),
    [sig, tone] = signal(r);
  return (
    "<tr><td>" +
    item(tab, id) +
    (r ? '<small class="sub">JDK ' + E(r.java) + "</small>" : "") +
    (supplementalRuns(id).length
      ? '<small class="sub">同一版应用另测 ' +
        fmt(supplementalRuns(id).length) +
        " 次</small>"
      : "") +
    '</td><td class="number optional">' +
    fmt(r?.baseline) +
    " / " +
    fmt(r?.protected) +
    "</td><td>" +
    pill(sig, tone) +
    "</td><td>" +
    pill(name, color) +
    '<small class="sub">' +
    E(reviewLabel(r)) +
    (layerReport()?.rows["app-" + id] ? " 离线检查 · " + layerStates[layerReport().rows["app-" + id].replayStatus] : "") +
    "</small>" +
    "</td></tr>"
  );
}
function vulnRow(id) {
  const t = D.targets[id],
    ss = vulnStatus(t),
    rules = targetRules(t);
  return (
    "<tr><td>" +
    item(tab, id, nameTarget(t)) +
    '<small class="sub">' +
    E(
      (t.id.startsWith("CVE-")
        ? "CVE"
        : t.id.startsWith("ledger-")
          ? "清单中的场景"
          : "未编号环境") +
        " · " +
        (t.products.join(" · ") || "见测试清单"),
    ) +
    '</small></td><td class="optional number">' +
    fmt(histCases(t).length) +
    "</td><td>" +
    (rules[0]
      ? '<span class="sub mono">' +
        E(rules[0]) +
        "</span>" +
        (rules.length > 1
          ? "<small>等 " + fmt(rules.length) + " 条</small>"
          : "")
      : "—") +
    "</td><td>" +
    pill(...ss.slice(0, 2)) +
    (histCases(t).some((k) => casePolicy(k)?.pairs)
      ? '<small class="sub">另已用旧记录测试本版策略</small>'
      : "") +
    "</td></tr>"
  );
}
function ruleRow(id) {
  const r = D.rules[id],
    c = ruleSignals(id);
  return (
    "<tr><td>" +
    item(tab, id) +
    '<small class="sub">' +
    E(r.hook || "未登记检查位置") +
    '</small></td><td class="optional number">' +
    fmt(ruleTargets(id).length) +
    '</td><td class="number">' +
    fmt(ruleApps(id).length) +
    (ruleReplays(id).length ? '<small class="sub">离线检查涉及 ' + fmt(ruleReplays(id).length) + " 个场景</small>" : "") +
    (supplementalRuleHits(id).length
      ? '<small class="sub">另有补充记录</small>'
      : "") +
    "</td><td>" +
    pill(
      eventSummary(c) || "原计划测试无触发记录",
      c.block ? "bad" : c.log ? "caution" : "",
    ) +
    "</td></tr>"
  );
}
function coverageStats() {
  const completed = cohortApps().filter((a) => measured(latest(a))).length,
    blocked = cohortApps().filter((a) => latest(a)?.blocks > 0).length;
  const number = Object.values(D.targets).filter(
    (t) => t.id.startsWith("CVE-") && vulnStatus(t)[2] === "current",
  ).length;
  return [
    [
      "开关防护都测过的应用",
      fmt(completed) + " <small>/ " + fmt(cohortApps().length) + "</small>",
      "apps",
      "tested",
    ],
    ["实测中发生过拦截的应用", fmt(blocked), "apps", "block"],
    ["有本版实测记录的 CVE", fmt(number), "vulns", "current"],
    ["规则目录", fmt(Object.keys(D.rules).length), "rules", "all"],
  ];
}
function stats() {
  const rows = tab === "layers" ? Object.values(layerReport().rows) : null;
  const cards = rows
    ? [
        ["验收场景", fmt(rows.length), "layers", "all"],
        [
          "离线检查符合预期",
          fmt(rows.filter((r) => r.replayStatus === "equal").length),
          "layers",
          "equal",
        ],
        ["与预期不同", fmt(rows.filter((r) => r.replayStatus === "changed").length), "layers", "changed"],
        ["输入不足", fmt(rows.filter((r) => ["no-input", "unknown-rule"].includes(r.replayStatus)).length),
          "layers", "insufficient"],
      ]
    : coverageStats();
  return cards
    .map(
      ([k, v, t, f]) =>
        '<button class="stat" data-show="' +
        t +
        '" data-filter="' +
        f +
        '"><label>' +
        k +
        '</label><span class="big">' +
        v +
        "</span></button>",
    )
    .join("");
}
function render() {
  const report = layerReport();
  const home = tab === "overview" && !!D.progress;
  $("goalBoard").hidden = !home;
  $("detailsBoard").hidden = home;
  document.body.classList.toggle("explore", home);
  $("activity").hidden = !home;
  $("mode").classList.toggle("stale", stale);
  $("mode").classList.toggle("offline", !live);
  $("mode").lastElementChild.textContent = live ? stale ? "更新中断" : "自动更新" : "离线文件";
  $("goalUpdated").textContent = date(D.updated);
  $("goalUpdated").dateTime = D.updated;
  $("goalUpdated").title = (stale ? "上次成功更新于 " : "更新于 ") + date(D.updated);
  document.querySelectorAll(".topnav button").forEach((btn) => {
    btn.hidden = btn.dataset.show === "overview" && !D.progress;
    btn.setAttribute("aria-current", btn.dataset.show === (home ? "overview" : "layers") ? "page" : "false");
  });
  if (home || !selected) {
    if ($("drawer").open) $("drawer").close();
  }
  if (home) {
    overview.paint();
    return;
  }
  document.title = "测试明细 · OhMyRASP";
  if (tab === "overview") tab = report ? "layers" : "apps";
  if (tab === "layers" && !report) {
    tab = "apps";
    selected = "";
    flt = "all";
    term = "";
    page = 1;
    if ($("drawer").open) $("drawer").close();
  }
  const table = $("tbody").closest("table");
  table.classList.toggle("layer-table", tab === "layers");
  $("filter").parentElement.classList.toggle("layer-filter", tab === "layers");
  table.setAttribute(
    "aria-label",
    tab === "layers" ? "快速验收各层结果" : "覆盖记录",
  );
  if (tab === "layers") table.parentElement.tabIndex = 0;
  else table.parentElement.removeAttribute("tabindex");
  $("stamp").textContent = "数据生成于 " + date(D.updated);
  $("warn").innerHTML = [
    ...D.warnings,
    ...(stale ? ["暂时无法读取数据，显示上次更新的结果。"] : []),
  ]
    .map((v) => '<p class="warn">' + E(v) + "</p>")
    .join("");
  renderOverview(report);
  $("stats").innerHTML = stats();
  $("tabs").innerHTML = Object.entries(tabNames)
    .filter(([t]) => t !== "layers" || report)
    .map(
      ([t, n]) =>
        '<button data-show="' +
        t +
        '" aria-current="' +
        (t === tab) +
        '">' +
        n +
        ' <span class="count">' +
        fmt(
          t === "layers"
            ? Object.keys(report.rows).length
            : t === "apps"
              ? cohortApps().length
              : t === "vulns"
                ? Object.keys(D.targets).length
                : Object.keys(D.rules).length,
        ) +
        "</span></button>",
    )
    .join("");
  $("search").placeholder = defaults[tab];
  $("search").value = term;
  $("filter").innerHTML = Object.entries(options[tab])
    .map(
      ([v, n]) =>
        '<option value="' +
        v +
        '" ' +
        (flt === v ? "selected" : "") +
        ">" +
        n +
        "</option>",
    )
    .join("");
  $("note").textContent =
    tab === "layers"
      ? layerNote(report)
      : tab === "apps"
        ? D.scope +
          "。主表显示按原计划做的两组测试，一组不开防护，一组开防护。补充测试见详情。正常操作被拦截才算误拦。"
        : tab === "vulns"
          ? "本版实际运行的脚本和用旧数据做的规则检查分开显示。多个漏洞可能共用一个测试场景。"
          : "同一规则的名称归在一起。漏洞关联取自测试清单，应用触发记录取自运行日志。";
  const policy = tab === "vulns" && D.policyComparisons?.[sha];
  $("policy-review").hidden = !policy;
  $("policy-review").innerHTML = policy ? policyOverview(policy) : "";
  const labels =
    tab === "layers"
      ? ["场景", "策略", "检测器及输入来源", "防护代码单项测试", "离线检查结果"]
      : tab === "apps"
        ? ["应用", "用例数（不开 / 开防护）", "开防护后的告警或拦截", "应用实测结果"]
        : tab === "vulns"
          ? ["漏洞或环境", "关联场景", "清单列出的规则", "测试记录"]
          : ["规则 ID", "清单中的漏洞", "触发应用", "本版应用实测日志"];
  $("thead").innerHTML =
    "<tr>" +
    labels
      .map(
        (n, i) =>
          '<th class="' +
          (i === 1 && tab !== "layers" ? "optional" : "") +
          '" style="width:' +
          (tab === "layers" ? [24, 13, 29, 13, 21] : [40, 20, 17, 23])[i] +
          '%">' +
          n +
          "</th>",
      )
      .join("") +
    "</tr>";
  const ids = allRows();
  page = Math.max(1, Math.min(page, Math.ceil(ids.length / perPage)));
  const start = (page - 1) * perPage;
  $("summary").textContent = "符合筛选　" + fmt(ids.length) + " 项";
  $("tbody").innerHTML =
    ids
      .slice(start, start + perPage)
      .map(
        tab === "layers"
          ? layerRow
          : tab === "apps"
            ? appRow
            : tab === "rules"
              ? ruleRow
              : vulnRow,
      )
      .join("") ||
    '<tr><td class="empty" colspan="' +
      labels.length +
      '">没有符合条件的记录</td></tr>';
  $("range").textContent = ids.length
    ? fmt(start + 1) +
      " – " +
      fmt(Math.min(start + perPage, ids.length)) +
      " / " +
      fmt(ids.length)
    : "0 项";
  $("page").textContent =
    page + " / " + Math.max(1, Math.ceil(ids.length / perPage));
  $("prev").disabled = page <= 1;
  $("next").disabled = start + perPage >= ids.length;
  if (selected) renderDetail();
}
function facts(pairs) {
  return (
    '<dl class="facts">' +
    pairs
      .map(([k, v]) => "<dt>" + E(k) + "</dt><dd>" + E(v) + "</dd>")
      .join("") +
    "</dl>"
  );
}
function handoffDetails(id) {
  const row = D.handoffCases?.[sha]?.[id];
  if (!row) return "";
  const count = (key) => fmt(row[key] || 0) + " / " + fmt(row.total);
  return box(
    "Devin 交接时失败的应用用例",
    row.total
      ? facts([
          ["旧版不开防护通过、开防护失败的用例", fmt(row.total) + " 项"],
          ["本版按原计划测试，两组都通过", count("formalPass")],
          ...(row.formalOther
            ? [["本版按原计划测试，未确认两组都通过", count("formalOther")]]
            : []),
          ...(row.localClassCases ? [["本版补测的原项目用例（两组都运行）", fmt(row.localClassCases) + " 项"]] : []),
          ["本版补测旧失败用例，两组都通过", count("localPass")],
          ["本版补测旧失败用例，两组结果仍不同", count("localDifferent")],
          ["本版还没测到的旧失败用例", count("unmeasured")],
        ]) +
          '<p class="hint">同名的旧失败用例只算一次。补测只统计能找到的原用例。</p>'
      : "旧版不开防护通过、开防护失败的用例为 0 项。",
  );
}
function attempts(id) {
  const rows = D.builds[sha]?.[id] || [];
  const extras = supplementalRuns(id);
  const formal = rows.length
    ? attemptCards(rows, false)
    : box("按原计划测试", "本版还没有按原计划完成开关防护两组测试。");
  return (
    formal +
    (extras.length
      ? "<section><h3>同一版应用的补充测试 · " +
        fmt(extras.length) +
        ' 次</h3><p class="hint">这些测试使用同一版本的应用源码，但用例、步骤或防护设置与原计划不同。</p>' +
        attemptCards(extras, true) +
        "</section>"
      : "")
  );
}
function observationDetails(r) {
  let body = "";
  if (r.xmlOccurrences) {
    const x = r.xmlOccurrences;
    body += box(
      "原始 JUnit 报告中的用例执行次数",
      facts([
        ["两组都出现且结果相同", fmt(x.matching) + " 次"],
        [
          "相同结果中通过 / 失败 / 跳过",
          [x.passed, x.failed, x.skipped].map(fmt).join(" / "),
        ],
        ["仅在不开防护时出现", fmt(x.baselineOnly) + " 次"],
        ["仅在开防护时出现", fmt(x.protectedOnly) + " 次"],
      ]) +
        '<p class="hint">报告、测试组、类、用例名和结果都相同时算一次匹配。重复运行分别计数。</p>',
    );
  }
  if (r.gradleIdentity) {
    const g = r.gradleIdentity,
      a = g.arms.baseline,
      b = g.arms.block;
    const executed = (arm) => fmt(arm.executed) + " / " + fmt(arm.tasks);
    const result = {
      equal: "用例 ID、结果和显示名称都相同",
      "different-display-labels": "用例 ID 和结果相同，显示名称不同",
      "different-native-outcomes": "两组的用例 ID 或结果不同",
      "failed-native-container": "用例所在的测试组有失败记录",
      "nonpassing-native-container": "用例所在的测试组有未通过记录",
      "ambiguous-or-nonpassing-display": "显示名称不同，无法确认对应同一个通过用例",
      "unconfirmed-writer-or-task": "生成报告的 Gradle 版本或任务执行情况待确认",
      "unlinked-xml": "部分 Gradle 记录无法对应到 XML",
      "missing-native-name": "缺少 Gradle 用例 ID",
    };
    body += box(
      "按 Gradle 用例 ID 比较",
      facts([
        ["按用例 ID 比较的结果", result[g.status]],
        ["用例执行次数（不开 / 开防护）", fmt(a.tests) + " / " + fmt(b.tests)],
        [
          "两组用例 ID 和结果相同的执行次数",
          g.matched == null ? "待确认" : fmt(g.matched),
        ],
        [
          "显示名称发生变化的用例 ID 数",
          g.changed == null ? "待确认" : fmt(g.changed),
        ],
        ["读取报告的 Gradle 版本", g.reader],
        [
          "生成报告的 Gradle 版本（不开 / 开防护）",
          (a.writers.join("、") || "未知") +
            " / " +
            (b.writers.join("、") || "未知"),
        ],
        ["生成与读取报告的 Gradle 是否匹配", g.writerMatches ? "一致" : "未确认一致"],
        ["实际运行的任务（不开防护）", executed(a)],
        ["实际运行的任务（开防护）", executed(b)],
        [
          "两组测试的退出情况",
          g.commandsPassed
            ? "退出成功，未见失败信号"
            : "存在失败或结束状态异常",
        ],
      ]) +
        '<p class="hint">' +
        (g.explains
          ? "本次 XML 报告的差别来自用例显示名称变化。"
          : g.status === "equal"
            ? "两组 Gradle 记录中的显示名称相同。"
            : "目前的 Gradle 记录还不能说明差别是否来自显示名称。") +
        "</p>",
    );
  }
  if (r.junitOutput) {
    const j = r.junitOutput;
    body += box(
      "测试输出中的防护日志",
      j.rules
        .map((group) => {
          const caseEvents = group.locations
            .filter((l) => l.scope === "testcase")
            .reduce((n, l) => n + l.events, 0);
          return (
            "<p>" +
            (group.rule && D.rules[group.rule]
              ? chip("rules", group.rule)
              : "目录外规则") +
            " · " +
            { log: "仅告警", monitor: "监控", block: "拦截" }[group.action] +
            "</p>" +
            facts([
              [
                "能在一处测试输出中找到的完整事件",
                fmt(group.unique) + " / " + fmt(group.events) + " 条",
              ],
              ...group.locations.map((l) => [
                (l.scope === "testsuite" ? "测试组" : "测试用例") +
                  " · " +
                  (l.stream === "system-err"
                    ? "标准错误（stderr）"
                    : "标准输出（stdout）"),
                fmt(l.events) +
                  " 条，分布于 " +
                  fmt(l.owners) +
                  (l.scope === "testsuite" ? " 个测试组" : " 个测试用例"),
              ]),
              ["能唯一对应到具体用例的事件", fmt(caseEvents) + " 条"],
              ...(group.ambiguous
                ? [["无法唯一确定输出位置", fmt(group.ambiguous) + " 条"]]
                : []),
              ...(group.unmatched
                ? [["未找到相同记录", fmt(group.unmatched) + " 条"]]
                : []),
            ])
          );
        })
        .join("") +
        (j.unreadable || j.foreign
          ? facts([
              ["无法解析的报告", fmt(j.unreadable)],
              ["来自另一组测试的报告", fmt(j.foreign)],
            ])
          : "") +
        '<p class="hint">若日志只出现在测试组的输出里，无法确定是哪个用例触发的。</p>',
    );
  }
  if (r.processRecordings) {
    const p = r.processRecordings;
    body += box(
      "JFR 是否记录进程启动",
      facts([
        ["需要核对的进程告警", fmt(p.events) + " 条"],
        ["核对的录制文件", fmt(p.recordings) + " 份"],
        ["包含 jdk.ProcessStart 事件类型", fmt(p.declared) + " 份"],
        ...(p.declared
          ? [["录制中观察到的启动事件", fmt(p.starts) + " 条"]]
          : []),
        ["未包含 jdk.ProcessStart 事件类型", fmt(p.absent) + " 份"],
        ...(p.unknown ? [["无法确定是否包含该事件类型", fmt(p.unknown) + " 份"]] : []),
      ]) +
        (p.recordings > 0 && p.absent === p.recordings
          ? '<p class="hint">这些录制无法确认进程是否启动。</p>'
          : ""),
    );
  }
  return body;
}
function attemptCards(rows, extra) {
  return rows
    .map(
      (r, i) =>
        '<section class="box" id="attempt-' +
        E(r.run) +
        "-" +
        E(r.measurement) +
        '"><div class="pair"><strong>' +
        (extra
          ? E(r.measurement) +
            " · " +
            {
              variant: "同一应用的另一种测试方式",
              supplement: "同一版应用的专项测试",
              "single-arm": "只测一组",
            }[r.kind]
          : r.selectedByLedger
            ? "本次汇总选用的测试"
            : i === 0
              ? "按原计划最近一次测试"
              : "按原计划的其他测试") +
        "</strong>" +
        pill(...verdict(r)) +
        "</div>" +
        facts([
          ["运行时间", runDate(r.run)],
          [
            "这个应用的测试进度",
            r.baseline != null && r.protected != null
              ? "开关防护两组都有结果"
              : r.baseline != null
                ? "只有不开防护的一组有结果"
                : r.protected != null
                  ? "只有开防护的一组有结果"
                  : "还没有测试结果",
          ],
          [
            "整批测试进度",
            { complete: "结束", collecting: "未结束", interrupted: "中断" }[
              r.state
            ] || "未知",
          ],
          ["Java", "JDK " + r.java],
          [
            "结果来源",
            r.source === "application"
              ? "用当前工具核对过的应用报告"
              : r.source === "offline"
                ? "本次运行的离线核对报告"
                : r.source === "conflict"
                  ? "记录的数量或同一时间的报告结果不一致"
                  : r.source === "audit"
                    ? "应用测试汇总"
                    : r.source === "comparison"
                      ? "已保存的两组测试报告"
                      : "已完成部分的记录",
          ],
          ...(r.cohortReviewPending
            ? [["测试汇总", "本次运行的原始文件还需核对"]]
            : []),
          ...(r.verification ? [["应用报告核对时间", date(r.verification.checked)]] : []),
          ...(r.invalidVerifications
            ? [["与本次运行不符的应用报告数", fmt(r.invalidVerifications)]]
            : []),
          ...(r.legacyOfflineVerdict && r.legacyOfflineVerdict !== r.verdict
            ? [
                [
                  "本次运行原先的离线报告结果",
                  vnames[r.legacyOfflineVerdict] || "待核对",
                ],
              ]
            : []),
          ...(r.legacyOfflineArms
            ? [
                [
                  "先前的报告（不开防护）",
                  materials(r.legacyOfflineArms.baseline),
                ],
                [
                  "先前的报告（开防护）",
                  materials(r.legacyOfflineArms.block),
                ],
              ]
            : []),
          [
            "测试计划来源",
            r.workloadBasis === "candidate"
              ? "本版报告指定的清单"
              : "项目中的应用清单",
          ],
          ["测试名称", r.measurement],
          ["防护运行模式", r.protectedArm || "block"],
          ["开关防护后的测试结果", vnames[r.verdict] || "待核对"],
          ...(r.ledgerVerdict && r.ledgerVerdict !== r.verdict
            ? [["整批测试汇总中的结果", vnames[r.ledgerVerdict] || "待核对"]]
            : []),
          ["不开防护的测试文件", materials(r.offline?.baseline)],
          ["开防护的测试文件", materials(r.offline?.block)],
          [
            "防护日志核对结果",
            !r.offline
              ? "暂无该应用的核对记录"
              : !r.offline.block.events
                ? "仅使用已保存的汇总数"
                : r.offline.block.eventsMatched && !r.offline.block.mismatch
                  ? "原始事件日志与汇总一致"
                  : "事件日志还需核对",
          ],
          ...(r.platformIds
            ? [
                [
                  "JUnit 平台 ID 与结果",
                  {
                    equal: "一致",
                    different: "两组不同",
                    incomplete: "记录不全",
                    "different-listener": "监听器不同",
                  }[r.platformIds],
                ],
              ]
            : []),
          ...(r.xmlVerdict
            ? [["按 XML 中的显示名称比较", vnames[r.xmlVerdict] || "待核对"]]
            : []),
          ["导入方式", r.imported ? "导入的旧运行记录" : "本机实际运行"],
          ["测试用例数（不开 / 开防护）", fmt(r.baseline) + " / " + fmt(r.protected)],
          ["失败用例数（不开 / 开防护）", fmt(r.baseFailed) + " / " + fmt(r.failed)],
          ["开防护时的 JVM 启动记录", fmt(r.starts)],
          ["开防护时的记录总数 / 其中拦截数", fmt(r.events) + " / " + fmt(r.blocks)],
          ["原始事件日志", r.raw ? "已列入文件清单" : "未列出"],
        ]) +
        (r.priorVerifications?.length
          ? "<details><summary>其他版本核对工具的旧报告 " +
            fmt(r.priorVerifications.length) +
            "</summary>" +
            r.priorVerifications
              .map((p) =>
                facts([
                  ["旧报告（不开防护）", materials(p.arms?.baseline)],
                  ["旧报告（开防护）", materials(p.arms?.block)],
                  ["核对时间", date(p.checked)],
                  [
                    "报告结果",
                    p.conflict ? "同一时间的报告结果不一致" : vnames[p.verdict] || "待核对",
                  ],
                ]),
              )
              .join("") +
            "</details>"
          : "") +
        observationDetails(r) +
        (r.rules.length
          ? "<h3>开防护后触发的规则</h3>" +
            r.rules
              .map(
                (e) =>
                  '<div class="record">' +
                  (D.rules[e.id]
                    ? "<span>" +
                      chip("rules", e.id) +
                      (e.emitted && e.emitted !== e.id
                        ? '<small class="sub mono">' + E(e.emitted) + "</small>"
                        : "") +
                      "</span>"
                    : "目录外规则") +
                  pill(
                    eventLabel(e.action) + fmt(e.count),
                    e.action === "block" ? "bad" : "caution",
                  ) +
                  "</div>",
              )
              .join("")
          : '<p class="hint">' +
            (r.raw
              ? "原始日志里没有告警或拦截。"
              : "缺少能确认触发规则的原始日志。") +
            "</p>") +
        "</section>",
    )
    .join("");
}
function caseBlock(id) {
  const c = D.cases[id],
    a = c.receipts[sha],
    replay = layerReport()?.rows["advisory-" + id];
  const table = a ? facts([
    ["最近汇总时间", runDate(a.latest)],
    ["最近结果", a.last.map((x) => statusWord[x] || x).join(" / ")],
  ]) : "";
  return (
    "<details><summary>场景 " +
    E(D.progress?.scenarios["advisory-" + id]?.explanation?.title || c.product) +
    (c.jdk ? " / Java " + E(c.jdk) : "") +
    (c.legacy ? " · 旧版 Java 不受保护" : c.boundary ? " · 只检查安装或授权" : "") +
    "</summary>" +
    (c.targets.length > 1
      ? '<p class="hint">该场景关联 ' +
        fmt(c.targets.length) +
        " 个漏洞或环境，结果按整个场景记录。</p>"
      : "") +
    (table || '<p class="hint">本版还没有这个场景的完整实测结果。</p>') +
    (replay ? chip("layers", "advisory-" + id, "查看用旧数据做的检查 · " + layerStates[replay.replayStatus]) : "") +
    casePolicyDetail(id) +
    "</details>"
  );
}
function vulnDetail(id) {
  const t = D.targets[id],
    ss = vulnStatus(t);
  let body = box(
    "目标范围",
    pill(...ss.slice(0, 2)) +
      facts([
        ["组件", t.products.join(" · ") || "见测试清单"],
        ["来源", "Vulhub Java 测试清单"],
        ["测试环境", t.paths.join("、") || "未指定"],
      ]),
  );
  if (!t.groups.length)
    return body + box("关联的测试", "目前的测试清单没有列出该目标的测试。");
  for (const gid of t.groups) {
    const g = D.groups[gid],
      others = g.targets.filter((k) => k !== id);
    body += box(
      "当前测试 · " + g.heading,
      overview.explanation(g.explanation, g.ids) +
      (others.length
        ? '<p class="hint">这条记录包含多个目标，所列规则适用于整条记录。</p>' +
          chips(others.map((k) => chip("vulns", k, nameTarget(D.targets[k]))))
        : "") +
        '<p class="hint">测试代码中提到的规则</p>' +
        (g.rules.length
          ? chips(g.rules.map((k) => chip("rules", k)))
          : '<span class="muted">清单没有列出具体规则</span>') +
        (g.cases.length
          ? g.cases.map((id) => caseBlock(id)).join("")
          : '<p class="hint">未列出对应验收场景。</p>'),
    );
  }
  return body;
}
function retainedCaseDetail(id) {
  const catalogue = D.retainedRuleCases?.[sha],
    r = catalogue?.rules[id];
  if (!r) return "";
  return box(
    "Devin 交接时的规则测试",
    facts([
      ["交接时的用例", fmt(r.total) + " 条"],
      ["本版保留的相同用例", fmt(r.identical || 0) + " 条"],
      ["本版缺少的原用例", fmt(r.missing || 0) + " 条"],
      ...(r.changed ? [["名称相同但测试内容已改", fmt(r.changed) + " 条"]] : []),
      ...(r.restored
        ? [["这次代码修改补回的原用例", fmt(r.restored) + " 条"]]
        : []),
      ...(r.decisionOnly
        ? [["缺失用例中只测试了最终策略的数量", fmt(r.decisionOnly) + " 条"]]
        : []),
      ...(r.classified
        ? [["缺失用例中单独核对了原始输入、判断顺序和策略", fmt(r.classified) + " 条（未运行应用）"]]
        : []),
    ]) +
      '<p class="hint">交接时共 ' +
      fmt(catalogue.total) +
      " 条，本版保留相同内容的有 " +
      fmt(catalogue.identical) +
      " 条，缺少 " +
      fmt(catalogue.missing) +
      ' 条。<a target="_blank" rel="noopener noreferrer" href="https://github.com/xuing/oh-my-rasp/actions/runs/' +
      encodeURIComponent(catalogue.hostedRun) +
      '">这版代码中的规则测试已通过 CI</a>。</p>',
  );
}
function ruleDetail(id) {
  const r = D.rules[id],
    as = ruleApps(id),
    ts = ruleTargets(id),
    replays = ruleReplays(id),
    extras = supplementalRuleHits(id);
  return (
    overview.ruleDescription(id) +
    box(
      "规则目录",
      facts([
        ["规则 ID", id],
        [
          "规则测试清单",
          r.asserted ? "测试代码中包含这条规则" : "测试代码中未找到这条规则的名称",
        ],
        ["检查位置", r.hook || "未登记"],
        [
          "来源",
          r.category === "general"
            ? "general.json"
            : r.category === "product"
              ? "product.json"
              : "registry.json",
        ],
      ]) +
        (r.aliases.length
          ? "<details><summary>别名 " +
            fmt(r.aliases.length) +
            '</summary><p class="mono hint">' +
            r.aliases.map(E).join("<br>") +
            "</p></details>"
          : ""),
    ) +
    retainedCaseDetail(id) +
    (D.policyComparisons?.[sha]?.rules?.[id]
      ? box(
          "用旧记录测试本版策略",
          facts([
            [
              "历史规则和触发原因的组合数",
              fmt(D.policyComparisons[sha].rules[id].pairs),
            ],
            ["离线比较次数", fmt(D.policyComparisons[sha].rules[id].comparisons)],
            ["结果不同的次数", fmt(D.policyComparisons[sha].rules[id].changed)],
          ]),
        )
      : "") +
    box(
      "本版实际触发此规则的应用",
      as.length
        ? as
            .map(
              (a) =>
                '<div class="record">' +
                chip("apps", a) +
                E(
                  latest(a)
                    .rules.filter((e) => e.id === id)
                    .map(
                      (e) =>
                        eventLabel(e.action) +
                        fmt(e.count),
                    )
                    .join(" · "),
                ) +
                "</div>",
            )
            .join("")
        : "本版按原计划测试时，暂无应用触发这条规则的记录。",
    ) +
    (extras.length
      ? box(
          "同一版应用在补充测试中触发的规则",
          extras
            .map(
              ({ app, row, event }) =>
                '<div class="record"><span>' +
                chip(
                  "apps",
                  app,
                  row.measurement,
                  "attempt-" + row.run + "-" + row.measurement,
                ) +
                '<small class="sub mono">' +
                E(app) +
                " · " +
                E(runDate(row.run)) +
                "</small></span>" +
                pill(
                  eventLabel(event.action) +
                    fmt(event.count),
                  event.action === "block" ? "bad" : "caution",
                ) +
                "</div>",
            )
            .join(""),
        )
      : "") +
    box(
      "测试清单中的相关漏洞",
      ts.length
        ? chips(ts.map((t) => chip("vulns", t.id, nameTarget(t))))
        : "测试清单没有列出这条规则对应的漏洞。",
    ) +
    (replays.length
      ? box("本次快速验收", chips(replays.map(([key, row]) => chip("layers", key, layerLabel(key, row)))))
      : "")
  );
}
function renderDetail() {
  let title = "",
    body = "";
  if (tab === "apps" && cohortApps().includes(selected)) {
    title = selected;
    const key = "app-" + selected, replay = layerReport()?.rows[key];
    body = (replay ? box("本次快速验收", chip("layers", key, "查看离线检查 · " + layerStates[replay.replayStatus])) : "") +
      handoffDetails(selected) + attempts(selected);
  }
  if (tab === "vulns" && Object.hasOwn(D.targets, selected)) {
    title = nameTarget(D.targets[selected]);
    body = vulnDetail(selected);
  }
  if (tab === "rules" && Object.hasOwn(D.rules, selected)) {
    title = selected;
    body = ruleDetail(selected);
  }
  if (tab === "layers" && Object.hasOwn(layerReport().rows, selected)) {
    const row = layerReport().rows[selected];
    title = layerLabel(selected, row);
    body = layerDetail(row, layerReport());
  }
  if (!title) {
    selected = "";
    if ($("drawer").open) $("drawer").close();
    return;
  }
  $("detail-kind").textContent = tabNames[tab] + " / 测试详情";
  if (D.progress) {
    const related = tab === "vulns"
      ? Object.values(D.progress.scenarios).filter((row) => row.targets.includes(selected))
      : [D.progress.scenarios[tab === "apps" ? "app-" + selected : selected]].filter(Boolean);
    const destinations = tab === "rules" ? [["rules", selected, "查看检测原理与关联记录"]]
      : related.map((item) => [item.goal, item.id, item.explanation?.title || "查看应用和关联规则"]);
    body = destinations.map(([goal, id, name]) =>
      '<button class="jump-link" data-explore="' + goal + '" data-id="' + E(id) + '">' + E(name) + " →</button>").join("") + body;
  }
  const markup = '<h2 id="detail-title" class="mono">' + E(title) + "</h2>" + body;
  if (drawerMarkup !== markup) {
    drawerMarkup = markup;
    const same = $("detail").dataset.id === selected;
    const opened = [...$("detail").querySelectorAll("details")].map((d) => d.open);
    $("detail").innerHTML = markup;
    $("detail").dataset.id = selected;
    if (same) $("detail").querySelectorAll("details").forEach((d, i) => { d.open = !!opened[i]; });
  }
  if (!$("drawer").open) $("drawer").showModal();
}

// One history entry for each explicit navigation. Typing and data refreshes
// replace the current entry, without discarding other views' filters.
function remember() {
  overview.remember();
  if (tab !== "overview") {
    lastTable = tab;
    tables[tab] = { term, flt, page, selected,
      scroll: window.scrollY, drawerScroll: $("drawer").open ? $("drawer").scrollTop : 0 };
  }
}
function writeHash(push = false) {
  remember();
  const params = tab === "overview" ? overview.params() : new URLSearchParams({
    tab,
    ...(selected ? { id: selected } : {}),
    ...(term ? { q: term } : {}),
    ...(flt !== "all" ? { filter: flt } : {}),
    ...(page > 1 ? { page } : {}),
  });
  const path = "#" + params;
  history[push && path !== location.hash ? "pushState" : "replaceState"](
    { path, tables, lastTable, goals: overview.saved(), originLabel }, "", path);
}
function restore() {
  if ($("tagPicker").open) $("tagPicker").close();
  const params = new URLSearchParams(location.hash.slice(1));
  const saved = history.state?.path === location.hash ? history.state : null;
  if (saved) tables = saved.tables;
  if (saved?.lastTable) lastTable = saved.lastTable;
  originLabel = saved?.originLabel || "";
  const name = params.get("tab");
  tab = Object.hasOwn(tabNames, name) ? name : D.progress ? "overview" : layerReport() ? "layers" : "apps";
  overview.readHash(tab === "overview" ? params : new URLSearchParams({ goal: saved?.goals?.goal || "vulnerabilities" }), saved?.goals);
  selected = params.get("id") || "";
  term = params.get("q") || "";
  const filter = params.get("filter");
  flt = Object.hasOwn(options[tab] || {}, filter) ? filter : "all";
  page = Math.max(1, Number.parseInt(params.get("page"), 10) || 1);
  render();
  if (tab !== "overview") {
    window.scrollTo(0, tables[tab]?.scroll || 0);
    $("drawer").scrollTop = tables[tab]?.drawerScroll || 0;
  }
  writeHash();
}
function transition(change, push = true) {
  if (push) writeHash();
  else remember();
  change();
  render();
  writeHash(push);
}
function show(name, filter, id, resume = false) {
  let previous;
  transition(() => {
    previous = tables[name] || {};
    tab = name;
    if (name === "overview") {
      originLabel = "";
      return;
    }
    term = filter ? "" : previous.term || "";
    flt = filter || previous.flt || "all";
    page = filter ? 1 : previous.page || 1;
    selected = id || (resume && previous.selected) || "";
  });
  if (resume) window.scrollTo(0, previous.scroll || 0);
  if (selected) $("drawer").scrollTop = resume ? previous.drawerScroll || 0 : 0;
}
document.addEventListener("click", (e) => {
  const o = e.target.closest("button");
  if (!o) return;
  if (o.dataset.explore) {
    transition(() => {
      originLabel = $("detail-title").textContent;
      tab = "overview";
      overview.choose(o.dataset.explore, o.dataset.id);
    });
    $("goalDetail").focus({ preventScroll: true });
  } else if (o.dataset.go) {
    show(o.dataset.go, undefined, o.dataset.id);
    if (o.dataset.record) $(o.dataset.record)?.scrollIntoView({ block: "start" });
  } else if (o.dataset.show) {
    const resume = !!o.closest(".topnav") && o.dataset.show === "layers";
    show(resume ? lastTable : o.dataset.show, o.dataset.filter, undefined, resume);
  }
});
$("close").onclick = () => $("drawer").close();
$("drawer").addEventListener("close", () => {
  if (!$("drawer").open && tab !== "overview" && selected) {
    selected = "";
    writeHash();
  }
});
$("drawer").onclick = (e) => {
  if (e.target === $("drawer") && e.clientX < $("drawer").getBoundingClientRect().left) $("drawer").close();
};
$("search").oninput = (e) => transition(() => { term = e.target.value; page = 1; }, false);
$("filter").onchange = (e) => transition(() => { flt = e.target.value; page = 1; });
$("prev").onclick = () => transition(() => page--);
$("next").onclick = () => transition(() => page++);
history.scrollRestoration = "manual";
window.addEventListener("popstate", restore);
window.addEventListener("hashchange", () => {
  if (history.state?.path !== location.hash) restore();
});
window.addEventListener("pagehide", () => writeHash());
overview.init();
restore();

async function refresh() {
  const previous = D;
  try {
    const r = await fetch("/api/coverage.json", {
      cache: "no-store",
      headers: etag ? { "If-None-Match": etag } : {},
    });
    const prev = stale;
    stale = r.headers.get("X-Coverage-Stale") === "1";
    if (r.status === 304) {
      if (prev !== stale) transition(() => {}, false);
      return;
    }
    if (!r.ok) throw Error();
    const next = await r.json();
    if (!next.rules || !next.targets || !next.builds || (D.progress && !next.progress?.scenarios)) throw Error();
    remember();
    D = next;
    sha = D.default;
    render();
    writeHash();
    etag = r.headers.get("ETag") || "";
  } catch {
    D = previous;
    sha = D.default;
    stale = true;
    remember();
    render();
  } finally {
    setTimeout(refresh, 15000);
  }
}
if (live) setTimeout(refresh, 15000);
