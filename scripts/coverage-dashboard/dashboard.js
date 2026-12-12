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
  clean: "对照一致",
  "recorded-only": "仅记录",
  detections: "有检测与差异",
  "not-run": "未测",
  incomplete: "待完整证据",
  "different-outcomes": "用例结果不同",
  differs: "新增失败或缺失",
  "different-repetitions": "重复用例不同",
  "matched-tests-different-labels": "原生 ID 一致 · 标签不同",
  "uncompared-tests": "用例未完全配对",
  "command-failed": "命令失败",
  "timed-out": "防护组超时",
  "baseline-timed-out": "基线超时",
  "incomplete-test-steps": "测试步骤缺少成功退出回执",
  "test-fork-crashed": "测试 JVM 中断",
  "baseline-too-small": "基线不足",
  "agent-not-started": "缺启动证据",
  "agent-start-failed": "agent 启动失败",
  "different-image": "镜像不同",
  "different-fixture": "负载不同",
  "different-container-limits": "两组容器资源限额不同",
  "container-limits-changed": "容器启动与结束时的限额不同",
  "different-jvm-budget": "两组 JVM 资源设置不同",
  "different-workload": "负载不同",
  "different-agent": "版本不同",
  "parser-disagreement": "复核不一致",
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
    rules: "搜索规则、别名、钩子、CVE 或应用",
  };
const query = new URLSearchParams(location.hash.slice(1));
let sha = D.default,
  tab = Object.hasOwn(tabNames, query.get("tab"))
    ? query.get("tab")
    : layerReport() ? "layers" : "apps",
  selected = query.get("id") || "",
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
  if (!r) return ["未测", ""];
  if (r.state === "collecting" && (r.baseline == null || r.protected == null))
    return ["采集未结束", "info"];
  if (r.state === "interrupted" && (r.baseline == null || r.protected == null))
    return ["采集中断", "caution"];
  if (
    r.pairedRequested === false &&
    (r.baseline == null || r.protected == null)
  )
    return ["单侧记录", "info"];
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
  if (r?.cohortReviewPending) return "正式台账待核当前运行";
  if (!r || r.baseline == null || r.protected == null) return "";
  if (r.verdict === "parser-disagreement") return "复核记录有差异";
  if (r.offline?.baseline?.emptyXmlArchive && r.offline?.block?.emptyXmlArchive)
    return "两组 JUnit 归档均无 XML";
  if (r.offline?.baseline?.emptyXmlArchive) return "基线 JUnit 归档无 XML";
  if (r.offline?.block?.emptyXmlArchive) return "防护组 JUnit 归档无 XML";
  if (rawVerified(r)) return "原始文件已复核";
  if (!r.offline && r.priorVerifications?.length) return "只有旧版逐应用复核";
  if (!r.offline && r.invalidVerifications) return "逐应用回执未通过绑定检查";
  return r.offline ? "部分材料已复核" : "缺逐项离线复核记录";
}
function materials(arm) {
  if (!arm) return "当前判定缺少逐项核验明细";
  if (arm.emptyXmlArchive) return "已核对空 JUnit 归档（0 个 XML 报告）";
  if (!arm.xml) return "仅使用已保存的测试状态";
  return arm.xmlMatched && !arm.mismatch
    ? "从原始 XML 重算且一致"
    : "XML 核验待确认";
}
function signal(r) {
  if (!r || r.protected == null) return ["缺防护组", ""];
  if (!r.starts) return ["缺启动记录", "caution"];
  if (r.blocks > 0) return ["阻断 " + fmt(r.blocks), "bad"];
  if (r.events > 0)
    return [(r.raw ? "记录 " : "汇总记录 ") + fmt(r.events), "caution"];
  return r.raw && r.events === 0 ? ["未触发", "good"] : ["缺原始事件", ""];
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
    "<h3>离线策略对照</h3><p>历史场景 " +
    fmt(p.total) +
    " 个，其中 " +
    fmt(p.observed) +
    " 个留有规则动作。" +
    fmt(p.pairs) +
    " 种规则与判定依据组合产生 " +
    fmt(p.comparisons) +
    " 组离线结果，其中 " +
    fmt(p.changed) +
    " 组发生变化。</p>" +
    "<p><strong>当前运行回执</strong>　" +
    fmt(actual.length) +
    " / " +
    fmt(p.total) +
    " 个场景有回执，最近通过 " +
    fmt(passed) +
    " 个。离线策略对照单独统计，实际保护需核对运行与阻断证据。</p>" +
    "<details><summary>对照来源</summary>" +
    facts([
      ["已关联台账场景", fmt(linked.length)],
      ["未识别的规则与依据组合", fmt(p.unknownPairs)],
    ]) +
    "</details>"
  );
}
function casePolicyDetail(id) {
  const p = casePolicy(id);
  if (!p) return "";
  const body = p.pairs
    ? fmt(p.pairs) +
      " 种历史规则与依据组合，" +
      fmt(p.comparisons) +
      " 组离线结果，" +
      fmt(p.changed) +
      " 组发生变化。"
    : "该场景已纳入历史名单，缺少可供对照的已存规则动作。";
  return (
    '<div class="box"><strong>离线策略对照</strong><p class="hint">' +
    body +
    (p.shared ? " 已存动作包含多个场景共享的记录。" : "") +
    "</p>" +
    (p.rules?.length ? chips(p.rules.map((id) => chip("rules", id))) : "") +
    "</div>"
  );
}
function vulnStatus(t) {
  const cs = histCases(t).map((c) => D.cases[c]),
    supported = cs.filter((c) => !c.boundary);
  if (cs.length && !supported.length) return ["边界验收", "", "boundary"];
  const states = supported.map((c) =>
    c.receipts[sha] ? latestStatus([c.receipts[sha]]) : "",
  );
  const active = states.filter(Boolean);
  if (active.length) {
    if (active.some((s) => !["skipped", "passed"].includes(s)))
      return ["脚本有失败或冲突", "caution", "current"];
    if (active.every((s) => s === "skipped")) return ["脚本跳过", "", "current"];
    return [states.every((s) => s === "passed") ? "脚本通过" : "部分脚本通过", "good", "current"];
  }
  const checks = supported.map((c) => layerReport()?.rows["advisory-" + c.id]).filter(Boolean);
  if (checks.some((row) => row.replayStatus === "changed")) return ["回放有差异", "caution", "offline"];
  if (checks.some((row) => row.replayStatus === "equal"))
    return [checks.length === supported.length && checks.every((row) => row.replayStatus === "equal")
      ? "离线回放一致" : "部分回放一致", "info", "offline"];
  if (checks.length) return ["缺少回放输入", "", "offline"];
  return [t.groups.length ? "台账已关联" : "仅范围收录", "", "static"];
}
const statusWord = {
  passed: "通过",
  failed: "失败",
  timeout: "超时",
  skipped: "跳过",
  disk_abort: "存储中断",
  mixed: "同时间有冲突",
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
  const counts = { log: 0, block: 0 };
  for (const app of ruleApps(id))
    for (const e of latest(app).rules)
      if (e.id === id) counts[e.action] += e.count;
  return counts;
}
function nameTarget(t) {
  return t.id.startsWith("ledger-")
    ? (t.products[0] || "目标") + " · 台账 " + t.id.slice(7)
    : t.id;
}
const layerNames = {
  policy: "策略",
  detector: "检测器",
  hook: "Hook 独立夹具",
};
const layerStates = {
  equal: "一致",
  changed: "有差异",
  "unknown-rule": "规则未识别",
  "no-input": "缺输入",
};
const layerSources = {
  finding: "存档规则记录",
  "runner-finding": "交接运行日志",
  "archived-event": "历史事件输入",
  "rule-control": "独立规则测试",
  "archive-read": "JVM 归档读取",
  "test-resource": "上游测试资源路径",
  "test-class": "测试类阴性对照",
  smoke: "Spring 对照",
  control: "固定对照",
  "fixture-write": "独立 Jetty 写入夹具",
  "archive-path": "归档路径读取检查",
  "resource-path": "测试资源路径读取检查",
  "form-encoding": "表单编码对照",
  "uri-policy": "URI 变更策略检查",
  servlet: "独立 Servlet 兼容性夹具",
};
const layerGaps = {
  unsupported: "未支持的分类输入",
  incomplete: "字段不足",
  mismatch: "来源漂移",
  missing: "缺少来源",
  shared: "共享来源",
};
function layerReport() {
  return D.layerReports?.[sha];
}
function layerLabel(id, row) {
  return row.kind === "app"
    ? row.label
    : row.label + " · " + id.slice("advisory-".length);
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
      ? { ...layerSources, servlet: "独立 Servlet 合成表单夹具" }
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
  $("overview").textContent = fmt(apps) + " 个正常应用（原配方对照 " + fmt(paired) +
    "，仅局部对照 " + fmt(partial) + "） · " + fmt(rows.length - apps) +
    " 个漏洞场景 · 本次回放耗时 " + fmt(report.seconds) + " 秒";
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
      ? "关联的 Servlet 夹具在健康检查中调用了 " + fmt(reads.actual) + " 次 getRequestURI()，预期 " + fmt(reads.expected) + " 次。"
      : "回放结果与预期不同。";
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
    " 个（含对照），Hook 检查 " + withInput("hook") + " 个。回放一致只表示已检查的部分符合预期。" +
    (limited ? " 其中 " + fmt(limited) + " 个正常应用仅验证了输入对照。" : "") +
    (report.standalone
      ? " 另有 " + fmt(report.standalone.comparisons) + " 次独立分类对照，差异 " +
        fmt(report.standalone.differences) + " 次，未计入场景覆盖。"
      : "")
  );
}
function fastBehavior(row) {
  if (row.behavior === "unverified") return "尚无成对测试";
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
            ? '<small class="sub">夹具差异 ' +
              fmt(l.differences) +
              " / " +
              fmt(l.comparisons) +
              " 次</small>"
            : "") +
          "</td>"
        );
      })
      .join("") +
    '<td data-label="回放结果">' +
    layerStatus(row.replayStatus) +
    (inputCheckOnly(row) ? '<small class="sub">仅输入对照</small>' : "") +
    (row.kind === "app" && row.behavior !== "unverified"
      ? '<small class="sub">应用对照 · ' + E(fastBehavior(row)) + "</small>" : "") +
    (onlySupplemental(row) ? '<small class="sub">仅局部应用对照</small>' : "") +
    (row.setupOnly ? '<small class="sub">历史仅有环境准备记录</small>' : "") +
    "</td></tr>"
  );
}
function layerDetail(row, report) {
  let body = box(
    "验收范围",
    facts([
      ["范围", row.kind === "app" ? "正常应用" : "公告场景"],
      ["回放结果", layerStates[row.replayStatus]],
      ...(inputCheckOnly(row) ? [["范围说明", "仅检查正常输入，未取得该场景的策略命中记录。"]] : []),
      ...(row.setupOnly ? [["范围说明", "历史环境只完成了安装或授权检查，没有可回放的真实检测输入。"]] : []),
      ...(row.ruleControls ? [
        ["独立规则测试", "正例 " + fmt(row.ruleControls.positive) + " 项，正常对照 " + fmt(row.ruleControls.benign) + " 项"],
        ["执行范围", "仅调用主线 JAR 内的请求检测器。未运行关联应用，也未验证历史 JDK 上的整条请求链。"],
      ] : []),
      ...(row.kind === "app" ? [["完整应用测试", fastBehavior(row)]] : []),
      ...(row.measuredTests !== undefined ? [
        ["应用测试记录", fmt(row.measuredTests)],
        ["应用阻断", fmt(row.measuredBlocks) + " 次"],
      ] : []),
      ...(row.uriReads ? [["健康检查 · URI 读取", fmt(row.uriReads.actual) + " 次，预期 " +
        fmt(row.uriReads.expected) + " 次"]] : []),
      ["报告总耗时", fmt(report.seconds) + " 秒"],
      ...Object.entries(report.timings || {}).map(([k, t]) => [
        "整批 · " +
          {
            classifier: "分类器",
            request_controls: "独立规则测试",
            policy: "策略",
            smoke: "Spring 对照",
            servlet: "Servlet 夹具",
            jetty: "Jetty 夹具",
            archive_reads: "归档路径读取检查",
          }[k] +
          "耗时",
        fmt(t) + " 秒",
      ]),
    ]),
  );
  if (row.supplemental?.length) {
    body += box(
      "同一源码版本的局部测试",
      facts(row.supplemental.map((sample, i) => [
        "对照 " + fmt(i + 1),
        fmt(sample.tests) + " 条记录，阻断 " + fmt(sample.blocked) + " 次 · " + fastBehavior(sample),
      ])) + '<p class="hint">这里只核对选定工作负载。原配方对照单独统计。</p>',
    );
  }
  if (row.printed) {
    const a = row.printed.actions;
    body += box(
      "交接版本的原始日志",
      facts([
        ["去重后的记录", "阻断 " + fmt(a.block) + " · 记录 " + fmt(a.log) + " · 监控 " + fmt(a.monitor)],
        ["当前检查", "对日志中的规则和决策依据重新计算策略。日志无法证明触发阶段或当前应用的最终结果。"],
      ]) + chips(row.printed.rules.map((id) => chip("rules", id))),
    );
  }
  if (row.targets.length)
    body += box(
      "台账关联目标",
      chips(row.targets.map((id) => chip("vulns", id))),
    );
  for (const [k, name] of Object.entries(layerNames)) {
    const l = row.layers[k];
    body += box(
      name,
      layerStatus(l.status) +
        facts([
          ["比较次数", fmt(l.comparisons)],
          ["差异次数", fmt(l.differences)],
          ["来源及比较次数", layerSourceSummary(k, l) || "缺少输入"],
          ...(l.syntheticForm ? [["夹具自定义规则", "report_label"]] : []),
          ...(l.syntheticRoute ? [["路径变更对照", "report_route · " +
            (l.uriDifferences ? fmt(l.uriDifferences) + " 项差异" : "拒绝与放行均符合预期")]] : []),
          ...(l.syntheticEncoding ? [["表单编码", "用上游两组测试中匹配的字段值检查 Servlet 读次数、编码和拒绝规则。"]] : []),
          ...(l.sources["archived-event"] ? [["历史事件", "只将存档中的相关字段交给当前版本，比较次数不代表本次实测命中次数。"]] : []),
          ...(l.sources["resource-path"] ? [["测试资源", "只回放上游通过的测试中记录的资源路径，未读取文件或反序列化对象。"]] : []),
          ...(l.sources["archive-path"] ? [["归档路径", "仅把实测路径交给文件读取 Hook，未打开文件或启动应用。"]] : []),
          ...(l.outsideCatalogue
            ? [["目录外规则标识数量", fmt(l.outsideCatalogue)]]
            : []),
        ]) +
        (l.rules.length ? chips(l.rules.map((id) => chip("rules", id))) : ""),
    );
  }
  if (row.shared || Object.keys(row.gaps).length)
    body += box(
      "证据缺口",
      (row.shared ? "<p>场景使用共享来源。</p>" : "") +
        (Object.keys(row.gaps).length
          ? facts(
              Object.entries(row.gaps).map(([k, n]) => [
                layerGaps[k],
                fmt(n) + " 次存档检测",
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
            (flt === "log" && r?.events > 0 && !r.blocks) ||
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
    changed: "有比较差异",
    equal: "回放一致",
    inputs: "仅正常输入对照",
    insufficient: "回放输入不足",
    unknown: "含未识别规则",
    printed: "策略 · 有原始运行日志记录",
    event: "检测器 · 有存档命中输入",
    control: "检测器 · 有对照输入",
    rules: "检测器 · 有独立规则测试",
    negative: "检测器 · 仅测试类阴性对照",
    paired: "有原配方对照的应用",
    partial: "只有局部对照的应用",
    missing: "缺原配方对照的应用",
    gaps: "有来源缺口",
  },
  apps: {
    all: "全部状态",
    tested: "正式成对测量",
    supplement: "有同源补充测量",
    reviewed: "已复核原始文件",
    awaiting: "成对待充分复核",
    quiet: "已测未触发",
    log: "仅日志事件",
    block: "出现阻断",
    diff: "有差异 / 待核对",
    pending: "采集未完成",
    "not-run": "未测",
  },
  vulns: {
    all: "全部证据",
    current: "当前实测",
    policy: "有离线策略对照",
    "policy-empty": "离线名单中缺历史动作",
    offline: "仅有离线验收记录",
    static: "仅静态来源",
    boundary: "边界验收",
    cve: "只看 CVE",
  },
  rules: {
    all: "全部关联",
    observed: "正式测量触发",
    supplement: "补充测量触发",
    linked: "漏洞台账关联",
    policy: "纳入离线策略对照",
    replay: "快速验收涉及",
    catalog: "仅目录声明",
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
      ? '<small class="sub">同源补充 ' +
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
    (layerReport()?.rows["app-" + id] ? " 局部离线回放" + layerStates[layerReport().rows["app-" + id].replayStatus] : "") +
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
          ? "台账场景"
          : "未编号环境") +
        " · " +
        (t.products.join(" · ") || "台账引用"),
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
      ? '<small class="sub">另有离线策略对照</small>'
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
    E(r.hook || "未登记钩子") +
    '</small></td><td class="optional number">' +
    fmt(ruleTargets(id).length) +
    '</td><td class="number">' +
    fmt(ruleApps(id).length) +
    (ruleReplays(id).length ? '<small class="sub">回放涉及 ' + fmt(ruleReplays(id).length) + " 个场景</small>" : "") +
    (supplementalRuleHits(id).length
      ? '<small class="sub">另有补充记录</small>'
      : "") +
    "</td><td>" +
    pill(
      c.block
        ? "阻断 " + fmt(c.block)
        : c.log
          ? "记录 " + fmt(c.log)
          : "正式测量无事件",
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
      "成对测量的应用",
      fmt(completed) + " <small>/ " + fmt(cohortApps().length) + "</small>",
      "apps",
      "tested",
    ],
    ["出现阻断的应用", fmt(blocked), "apps", "block"],
    ["有同包汇总的 CVE", fmt(number), "vulns", "current"],
    ["规则目录", fmt(Object.keys(D.rules).length), "rules", "all"],
  ];
}
function stats() {
  const rows = tab === "layers" ? Object.values(layerReport().rows) : null;
  const cards = rows
    ? [
        ["验收场景", fmt(rows.length), "layers", "all"],
        [
          "回放一致",
          fmt(rows.filter((r) => r.replayStatus === "equal").length),
          "layers",
          "equal",
        ],
        ["有差异", fmt(rows.filter((r) => r.replayStatus === "changed").length), "layers", "changed"],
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
  $("mode").classList.toggle("stale", stale);
  $("mode").lastElementChild.textContent = live
    ? stale
      ? "保留上次更新"
      : "本机自动更新"
    : "静态快照";
  $("stamp").textContent = "数据生成于 " + date(D.updated);
  $("warn").innerHTML = [
    ...D.warnings,
    ...(stale ? ["数据源暂时不可用，当前显示最近一次成功快照。"] : []),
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
        '" aria-selected="' +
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
          "。正式摘要优先采用台账选定运行，否则显示同配方的最新成对尝试。同源补充另列，正式计数保持独立。"
        : tab === "vulns"
          ? "离线回放和完整漏洞验收分开统计。多个目标可能共用一个验收场景。"
          : "规则 ID 已按目录归并别名。漏洞关联来自台账，正常应用的触发关系来自归档事件。";
  const policy = tab === "vulns" && D.policyComparisons?.[sha];
  $("policy-review").hidden = !policy;
  $("policy-review").innerHTML = policy ? policyOverview(policy) : "";
  const labels =
    tab === "layers"
      ? ["场景", "策略", "检测器及输入来源", "Hook 独立夹具", "回放结果"]
      : tab === "apps"
        ? ["应用", "基线 / 防护测试项", "防护组事件", "对照判定"]
        : tab === "vulns"
          ? ["漏洞或环境", "关联场景", "台账规则", "验收证据"]
          : ["规则 ID", "台账目标", "触发应用", "本包应用事件"];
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
    "Devin 交接时的正常应用回归",
    row.total
      ? facts([
          ["历史基线通过、保护组失败的不同用例", fmt(row.total) + " 项"],
          ["完整测试 · 两组均通过", count("formalPass")],
          ...(row.formalOther
            ? [["完整测试 · 未确认两组均通过", count("formalOther")]]
            : []),
          ...(row.localClassCases ? [["上游测试类两组均执行的用例", fmt(row.localClassCases) + " 项"]] : []),
          ["上游测试类局部复测 · 两组均通过", count("localPass")],
          ["上游测试类局部复测 · 仍有差异", count("localDifferent")],
          ["当前缺少实测", count("unmeasured")],
        ]) +
          '<p class="hint">按历史用例名称去重。局部复测只将匹配的历史失败用例计入结果。</p>'
      : "历史基线通过、保护组失败的不同用例为 0 项。",
  );
}
function attempts(id) {
  const rows = D.builds[sha]?.[id] || [];
  const extras = supplementalRuns(id);
  const formal = rows.length
    ? attemptCards(rows, false)
    : box("正式工作负载", "当前版本尚无此应用的完整成对测试。");
  return (
    formal +
    (extras.length
      ? "<section><h3>同源补充测量 · " +
        fmt(extras.length) +
        ' 次</h3><p class="hint">以下记录来自同一仓库和源码提交，仅用于核对局部用例或其他配方。</p>' +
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
      "原始 JUnit XML 执行次数对照",
      facts([
        ["两组匹配", fmt(x.matching) + " 次"],
        [
          "匹配结果（通过 / 失败 / 跳过）",
          [x.passed, x.failed, x.skipped].map(fmt).join(" / "),
        ],
        ["仅基线出现", fmt(x.baselineOnly) + " 次"],
        ["仅防护组出现", fmt(x.protectedOnly) + " 次"],
      ]) +
        '<p class="hint">按报告、套件、类、用例名称和结果逐次匹配，重复执行分别计数。</p>',
    );
  }
  if (r.gradleIdentity) {
    const g = r.gradleIdentity,
      a = g.arms.baseline,
      b = g.arms.block;
    const executed = (arm) => fmt(arm.executed) + " / " + fmt(arm.tasks);
    const result = {
      equal: "原生身份、结果及显示名一致",
      "different-display-labels": "原生身份与结果一致，显示名变化",
      "different-native-outcomes": "两组原生身份或结果不同",
      "failed-native-container": "原生父级存在失败",
      "nonpassing-native-container": "原生父级存在非通过结果",
      "ambiguous-or-nonpassing-display": "显示名变化缺少唯一通过记录",
      "unconfirmed-writer-or-task": "写入器或任务执行证据未确认",
      "unlinked-xml": "原生记录与 XML 未完整关联",
      "missing-native-name": "原生身份缺失",
    };
    body += box(
      "Gradle 原生用例对照",
      facts([
        ["原生对照结果", result[g.status]],
        ["测试执行次数（基线 / 防护）", fmt(a.tests) + " / " + fmt(b.tests)],
        [
          "原生身份与结果匹配的执行次数",
          g.matched == null ? "待确认" : fmt(g.matched),
        ],
        [
          "显示名发生变化的原生身份",
          g.changed == null ? "待确认" : fmt(g.changed),
        ],
        ["读取器 Gradle 版本", g.reader],
        [
          "写入器版本（基线 / 防护）",
          (a.writers.join("、") || "未知") +
            " / " +
            (b.writers.join("、") || "未知"),
        ],
        ["读写版本及读取器证据", g.writerMatches ? "一致" : "未确认一致"],
        ["确认实际执行的测试任务（基线）", executed(a)],
        ["确认实际执行的测试任务（防护）", executed(b)],
        [
          "两组命令及测试进程",
          g.commandsPassed
            ? "退出成功，未见失败信号"
            : "存在失败或结束状态异常",
        ],
      ]) +
        '<p class="hint">' +
        (g.explains
          ? "本次 XML 对照中的差异可由显示名变化解释。"
          : g.status === "equal"
            ? "两组原生记录未发现显示名变化。"
            : "这份原生对照尚不足以将本次差异归因于显示名。") +
        "</p>",
    );
  }
  if (r.junitOutput) {
    const j = r.junitOutput;
    body += box(
      "JUnit 输出中的事件",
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
            { log: "记录", monitor: "监控", block: "阻断" }[group.action] +
            "</p>" +
            facts([
              [
                "完整事件记录匹配至唯一输出位置",
                fmt(group.unique) + " / " + fmt(group.events) + " 条",
              ],
              ...group.locations.map((l) => [
                (l.scope === "testsuite" ? "测试套件" : "测试用例") +
                  " · " +
                  (l.stream === "system-err"
                    ? "标准错误（stderr）"
                    : "标准输出（stdout）"),
                fmt(l.events) +
                  " 条，分布于 " +
                  fmt(l.owners) +
                  (l.scope === "testsuite" ? " 个测试套件" : " 个测试用例"),
              ]),
              ["用例级唯一匹配", fmt(caseEvents) + " 条"],
              ...(group.ambiguous
                ? [["归属有歧义", fmt(group.ambiguous) + " 条"]]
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
              ["来自其他分组的报告", fmt(j.foreign)],
            ])
          : "") +
        '<p class="hint">匹配位置表示完整事件出现在何处。套件级输出只归属测试套件。</p>',
    );
  }
  if (r.processRecordings) {
    const p = r.processRecordings;
    body += box(
      "JFR 进程启动事件类型",
      facts([
        ["待核对的进程告警", fmt(p.events) + " 条"],
        ["已读取录制", fmt(p.recordings) + " 份"],
        ["已声明 jdk.ProcessStart", fmt(p.declared) + " 份"],
        ...(p.declared
          ? [["录制中观察到的启动事件", fmt(p.starts) + " 条"]]
          : []),
        ["未声明 jdk.ProcessStart", fmt(p.absent) + " 份"],
        ...(p.unknown ? [["类型信息未知", fmt(p.unknown) + " 份"]] : []),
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
              variant: "同名不同配方",
              supplement: "同源专项",
              "single-arm": "单侧测量",
            }[r.kind]
          : r.selectedByLedger
            ? "台账选定的正式测量"
            : i === 0
              ? "同配方最新尝试"
              : "同配方其他尝试") +
        "</strong>" +
        pill(...verdict(r)) +
        "</div>" +
        facts([
          ["运行 ID", r.run],
          [
            "本应用阶段",
            r.baseline != null && r.protected != null
              ? "基线和防护组均已落盘"
              : r.baseline != null
                ? "仅基线已落盘"
                : r.protected != null
                  ? "仅防护组已落盘"
                  : "尚无测试阶段落盘",
          ],
          [
            "整轮采集",
            { complete: "结束", collecting: "未结束", interrupted: "中断" }[
              r.state
            ] || "未知",
          ],
          ["Java", "JDK " + r.java],
          [
            "证据",
            r.source === "application"
              ? "逐应用回执（当前验证器）"
              : r.source === "offline"
                ? "该应用的逐运行离线报告"
                : r.source === "conflict"
                  ? "回执计数或同时间回执有冲突"
                  : r.source === "audit"
                    ? "应用验收汇总"
                    : r.source === "comparison"
                      ? "归档报告对照"
                      : "阶段记录",
          ],
          ...(r.cohortReviewPending
            ? [["正式台账", "此运行的当前原件待逐项复核"]]
            : []),
          ...(r.verification
            ? [
                ["逐应用回执核验时间", date(r.verification.checked)],
                ["验证器 SHA-256", r.verification.verifier],
              ]
            : []),
          ...(r.invalidVerifications
            ? [["未通过绑定检查的逐应用文件", fmt(r.invalidVerifications)]]
            : []),
          ...(r.legacyOfflineVerdict && r.legacyOfflineVerdict !== r.verdict
            ? [
                [
                  "原逐运行离线报告判定",
                  vnames[r.legacyOfflineVerdict] || "待核对",
                ],
              ]
            : []),
          ...(r.legacyOfflineArms
            ? [
                [
                  "此前逐运行报告 · 基线",
                  materials(r.legacyOfflineArms.baseline),
                ],
                [
                  "此前逐运行报告 · 防护组",
                  materials(r.legacyOfflineArms.block),
                ],
              ]
            : []),
          [
            "负载依据",
            r.workloadBasis === "candidate"
              ? "台账固定清单"
              : "仓库应用清单",
          ],
          ["测量名称", r.measurement],
          ["配方指纹", r.recipe],
          ["源码提交", r.sourceRef || "未知"],
          ["防护组模式", r.protectedArm || "block"],
          ["本应用对照判定", vnames[r.verdict] || "待核对"],
          ...(r.ledgerVerdict && r.ledgerVerdict !== r.verdict
            ? [["整轮汇总台账中的判定", vnames[r.ledgerVerdict] || "待核对"]]
            : []),
          ["基线测试文件复核", materials(r.offline?.baseline)],
          ["防护测试文件复核", materials(r.offline?.block)],
          [
            "防护事件离线复核",
            !r.offline
              ? "缺该应用的核验明细"
              : !r.offline.block.events
                ? "仅使用归档摘要"
                : r.offline.block.eventsMatched && !r.offline.block.mismatch
                  ? "从原始事件流重算且一致"
                  : "事件核验待确认",
          ],
          ...(r.platformIds
            ? [
                [
                  "JUnit 平台 ID 与结果",
                  {
                    equal: "一致",
                    different: "有差异",
                    incomplete: "证据不全",
                    "different-listener": "监听器不同",
                  }[r.platformIds],
                ],
              ]
            : []),
          ...(r.xmlVerdict
            ? [["XML 显示名称对照", vnames[r.xmlVerdict] || "待核对"]]
            : []),
          ["导入方式", r.imported ? "历史记录回填" : "本机测量"],
          ["测试项（基线 / 防护）", fmt(r.baseline) + " / " + fmt(r.protected)],
          ["失败项（基线 / 防护）", fmt(r.baseFailed) + " / " + fmt(r.failed)],
          ["防护组 JVM 启动记录", fmt(r.starts)],
          ["防护组检测 / 阻断", fmt(r.events) + " / " + fmt(r.blocks)],
          ["原始事件文件登记", r.raw ? "归档清单已列出" : "未列出"],
        ]) +
        (r.priorVerifications?.length
          ? "<details><summary>其他验证器的历史回执 " +
            fmt(r.priorVerifications.length) +
            "</summary>" +
            r.priorVerifications
              .map((p) =>
                facts([
                  ["验证器", p.verifier],
                  ["旧基线材料", materials(p.arms?.baseline)],
                  ["旧防护材料", materials(p.arms?.block)],
                  ["核验时间", date(p.checked)],
                  [
                    "记录判定",
                    p.conflict ? "回执有冲突" : vnames[p.verdict] || "待核对",
                  ],
                ]),
              )
              .join("") +
            "</details>"
          : "") +
        observationDetails(r) +
        (r.rules.length
          ? "<h3>防护组触发规则</h3>" +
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
                    (e.action === "block" ? "阻断 " : "记录 ") + fmt(e.count),
                    e.action === "block" ? "bad" : "caution",
                  ) +
                  "</div>",
              )
              .join("")
          : '<p class="hint">' +
            (r.raw
              ? "原始流中没有记录或阻断事件。"
              : "没有可归因的原始事件。") +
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
    E(id) +
    " · " +
    E(c.product) +
    (c.jdk ? " / Java " + E(c.jdk) : "") +
    (c.boundary ? " · 边界" : "") +
    "</summary>" +
    (c.targets.length > 1
      ? '<p class="hint">该场景关联 ' +
        fmt(c.targets.length) +
        " 个目标，验收结果为整组证据。</p>"
      : "") +
    (table || '<p class="hint">暂无该场景的完整运行结果。</p>') +
    (replay ? chip("layers", "advisory-" + id, "查看离线回放 · " + layerStates[replay.replayStatus]) : "") +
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
        ["组件", t.products.join(" · ") || "台账引用"],
        ["来源", "Vulhub Java 覆盖台账"],
        ["上游环境", t.paths.join("、") || "未绑定具体环境"],
      ]),
  );
  if (!t.groups.length)
    return body + box("验收映射", "当前台账没有该目标的覆盖行。");
  for (const gid of t.groups) {
    const g = D.groups[gid],
      others = g.targets.filter((k) => k !== id);
    body += box(
      "台账第 " + g.line + " 行 · " + g.heading,
      (others.length
        ? '<p class="hint">这一行共同列出多个目标，规则仅归属该行。</p>' +
          chips(others.map((k) => chip("vulns", k, nameTarget(D.targets[k]))))
        : "") +
        '<p class="hint">台账列出的规则</p>' +
        (g.rules.length
          ? chips(g.rules.map((k) => chip("rules", k)))
          : '<span class="muted">未列出目录内规则</span>') +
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
    "Devin 交接规则用例",
    facts([
      ["交接时的用例", fmt(r.total) + " 条"],
      ["当前源码逐条一致", fmt(r.identical || 0) + " 条"],
      ["当前套件缺少原用例", fmt(r.missing || 0) + " 条"],
      ...(r.changed ? [["同名但定义已变", fmt(r.changed) + " 条"]] : []),
      ...(r.restored
        ? [["核验提交较父提交补回的原定义", fmt(r.restored) + " 条"]]
        : []),
      ...(r.decisionOnly
        ? [["缺失用例中另有末端策略对照", fmt(r.decisionOnly) + " 条"]]
        : []),
      ["已核对的源码提交", catalogue.sourceRevision.slice(0, 12)],
    ]) +
      '<p class="hint">整组交接 ' +
      fmt(catalogue.total) +
      " 条，当前逐条一致 " +
      fmt(catalogue.identical) +
      " 条，原用例缺失 " +
      fmt(catalogue.missing) +
      ' 条。<a target="_blank" rel="noopener noreferrer" href="https://github.com/xuing/oh-my-rasp/actions/runs/' +
      encodeURIComponent(catalogue.hostedRun) +
      '">该提交的规则用例套件在 CI 通过</a>。</p>',
  );
}
function ruleDetail(id) {
  const r = D.rules[id],
    as = ruleApps(id),
    ts = ruleTargets(id),
    replays = ruleReplays(id),
    extras = supplementalRuleHits(id);
  return (
    box(
      "规则目录",
      facts([
        ["规范 ID", id],
        [
          "生成的检测覆盖表",
          r.asserted ? "验收脚本文本含此规则的断言" : "未标记验收断言",
        ],
        ["钩子", r.hook || "未登记"],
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
          "离线策略对照",
          facts([
            [
              "历史规则与依据组合",
              fmt(D.policyComparisons[sha].rules[id].pairs),
            ],
            ["离线结果", fmt(D.policyComparisons[sha].rules[id].comparisons)],
            ["发生变化", fmt(D.policyComparisons[sha].rules[id].changed)],
          ]),
        )
      : "") +
    box(
      "当前实测应用",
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
                        (e.action === "block" ? "阻断 " : "记录 ") +
                        fmt(e.count),
                    )
                    .join(" · "),
                ) +
                "</div>",
            )
            .join("")
        : "目前没有来自正式应用对照的该规则事件。",
    ) +
    (extras.length
      ? box(
          "同源补充测量中的规则事件",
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
                E(row.run) +
                "</small></span>" +
                pill(
                  (event.action === "block" ? "阻断 " : "记录 ") +
                    fmt(event.count),
                  event.action === "block" ? "bad" : "caution",
                ) +
                "</div>",
            )
            .join(""),
        )
      : "") +
    box(
      "台账关联目标",
      ts.length
        ? chips(ts.map((t) => chip("vulns", t.id, nameTarget(t))))
        : "覆盖台账没有明确列出该规则的目标。",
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
    body = (replay ? box("本次快速验收", chip("layers", key, "查看回放 · " + layerStates[replay.replayStatus])) : "") +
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
  $("detail-kind").textContent = tabNames[tab] + " / 证据详情";
  $("detail").innerHTML =
    '<h2 id="detail-title" class="mono">' +
    E(title) +
    "</h2>" +
    body;
  if (!$("drawer").open) $("drawer").showModal();
}
function writeHash() {
  history.replaceState(
    null,
    "",
    "#" +
      new URLSearchParams({
        tab,
        ...(selected ? { id: selected } : {}),
      }),
  );
}
function show(t, f = "all", id = "") {
  tab = t;
  flt = f;
  term = "";
  page = 1;
  selected = id;
  if (!id && $("drawer").open) $("drawer").close();
  render();
  writeHash();
  if (id) $("drawer").scrollTop = 0;
}
document.addEventListener("click", (e) => {
  const o = e.target.closest("button");
  if (!o) return;
  if (o.dataset.go) {
    show(o.dataset.go, "all", o.dataset.id);
    if (o.dataset.record)
      document
        .getElementById(o.dataset.record)
        ?.scrollIntoView({ block: "start" });
  } else if (o.dataset.show) {
    show(o.dataset.show, o.dataset.filter || "all");
  }
});
$("close").onclick = () => $("drawer").close();
$("drawer").addEventListener("close", () => {
  if (!$("drawer").open) {
    selected = "";
    writeHash();
  }
});
$("drawer").onclick = (e) => {
  if (
    e.target === $("drawer") &&
    e.clientX < $("drawer").getBoundingClientRect().left
  )
    $("drawer").close();
};
$("search").oninput = (e) => {
  term = e.target.value;
  page = 1;
  render();
};
$("filter").onchange = (e) => {
  flt = e.target.value;
  page = 1;
  render();
};
$("prev").onclick = () => {
  page--;
  render();
};
$("next").onclick = () => {
  page++;
  render();
};
render();
if (query.has("sha")) writeHash();
async function refresh() {
  try {
    const r = await fetch("/api/coverage.json", {
      cache: "no-store",
      headers: etag ? { "If-None-Match": etag } : {},
    });
    const prev = stale;
    stale = r.headers.get("X-Coverage-Stale") === "1";
    if (r.status === 304) {
      if (prev !== stale) render();
      return;
    }
    if (!r.ok) throw Error();
    D = await r.json();
    etag = r.headers.get("ETag") || "";
    const switched = sha !== D.default;
    sha = D.default;
    if (switched) show(layerReport() ? "layers" : "apps");
    else render();
  } catch {
    stale = true;
    render();
  } finally {
    setTimeout(refresh, 15000);
  }
}
if (live) setTimeout(refresh, 15000);
