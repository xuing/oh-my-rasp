"use strict";

// The overview reads the same SQLite projection as the terminal. The detail
// tables below it retain the individual runs and the engineering checks.
const overview = (() => {
  let goal = "applications";
  let filter = "all";
  let search = "";
  let selectedCase = "";
  const openGroups = new Set();
  const terms = {
    blocked: "已拦截", detected: "已检出", missed: "未检出",
    matched: "结果一致", changed: "有差异", blocked_unexpected: "有拦截",
    review: "待核对", baseline: "关闭防护时失败", pending: "未验证",
    failed: "测试失败", "no-input": "没有数据", equal: "符合预期", unknown: "待核对",
  };
  const labels = { examples: "基础样例", recordings: "历史数据", components: "局部测试", full: "完整测试" };
  const activity = { queued: "排队中", prepare: "准备环境", baseline: "关闭防护测试中",
    protected: "开启防护测试中", checking: "核对结果中", interrupted: "已中断" };
  const issues = new Set(["blocked_unexpected", "changed", "missed", "failed", "review", "baseline"]);
  const pick = (r) => issues.has(r.status) || r.stages.some((s) => s.status === "changed");
  const goalLabels = { vulnerabilities: "漏洞防护", applications: "正常应用" };
  const appName = (s) => ({
    jgit: "JGit", cxf: "Apache CXF", geoserver: "GeoServer", "mybatis-3": "MyBatis",
    "spring-security": "Spring Security", "spring-cloud-gateway": "Spring Cloud Gateway",
    "spring-data-relational": "Spring Data JDBC", "spring-boot": "Spring Boot", vertx: "Vert.x",
    tomcat9: "Tomcat 9", activemq: "ActiveMQ", "hadoop-common": "Hadoop Common", "mybatis-plus":"MyBatis-Plus",
    "maven-core":"Maven Core", "hibernate-orm":"Hibernate ORM", jmeter:"JMeter", ofbiz:"Apache OFBiz",
    rocketmq:"RocketMQ", nifi:"NiFi", "apache-cxf":"Apache CXF", "apache-druid":"Apache Druid",
    "spring-integration":"Spring Integration", "spring-batch":"Spring Batch",
  }[s] || s.split("-").map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join(" "));
  const textNumber = (n) => Number(n || 0).toLocaleString("zh-CN");
  const flag = (status) => '<span class="result-tag ' + (issues.has(status) ? "attention" :
    ["equal", "blocked", "matched", "detected"].includes(status) ? "verified" : "") + '">' +
    E(terms[status] || "待核对") + "</span>";
  const groupOf = (row) => row.goal === "applications" ? appName(row.product) : row.title;
  const story = (row) => row.goal === "applications" ? groupOf(row) :
    appName(row.product) + " · " + groupOf(row) + (row.runtime ? " · Java " + row.runtime : "");
  const stat = (n, name) => '<span><b>' + textNumber(n) + '</b>' + E(name) + '</span>';
  function readHash() {
    const hash = new URLSearchParams(location.hash.slice(1));
    goal = hash.get("goal") === "vulnerabilities" ? "vulnerabilities" : "applications";
    selectedCase = hash.get("case") || "";
    filter = hash.get("filter") || "all";
    search = "";
  }
  function write() {
    const url = new URLSearchParams({goal});
    if (selectedCase) url.set("case", selectedCase);
    if (filter !== "all") url.set("filter", filter);
    history.replaceState(null, "", "#" + url);
  }
  function cards(totals) {
    return Object.entries(goalLabels).map(([key, name]) => {
      const n = totals[key] || {};
      const isApp = key === "applications";
      const complete = n.complete || 0, total = n.total || 0;
      const label = isApp ? "个应用做了完整对比" : "个场景有完整验证结果";
      const summary = isApp
        ? stat(n.blocks, "次拦截") + stat(n.alerts, "次告警") + stat(n.changed, "个应用结果有差异")
        : complete
          ? stat(n.detected, "个检出") + stat(n.prevented, "个拦截") + stat(n.missed, "个未检出")
          : '<span class="not-tested">还不能判断检出率和拦截率</span>';
      const caption = isApp
        ? "另有 " + textNumber(n.partial) + " 个只测了部分功能，" + textNumber(n.unmeasured) + " 个还没有对比结果。"
        : "用历史数据检查，" + textNumber(n.replayed) + " 个场景符合预期。完整测试单独统计。";
      return '<button class="goal-card" data-goal="' + key + '" aria-pressed="' + (goal === key) +
        '"><span class="goal-card-title">' + E(name) + '<span class="goal-action">' +
        (goal === key ? "当前查看" : "查看详情 →") + '</span></span><span class="goal-score"><strong>' +
        textNumber(complete) + '</strong><span> / ' + textNumber(total) + '</span><small>' + label +
        '</small></span><span class="goal-bar"><i style="width:' + (total ? 100 * complete / total : 0) +
        '%"></i></span><span class="goal-metrics">' + summary + '</span><span class="goal-caption">' + caption +
        '</span></button>';
    }).join("");
  }
  function filters() {
    return goal === "applications"
      ? { all: "全部应用", issues: "需要处理", alerts: "有告警", blocks: "有拦截", full: "完整测试",
          partial: "只测了部分", missing: "还没测完", active: "正在进行" }
      : { all: "全部场景", blocked: "已拦截", detected: "已检出", missed: "未检出", missing: "缺完整结果",
          setup: "只测到安装步骤", issues: "有差异或失败" };
  }
  function matches(r) {
    return (filter === "all" ||
      filter === "issues" && pick(r) ||
      filter === "alerts" && r.logged > 0 ||
      filter === "blocks" && r.blocked > 0 ||
      filter === "full" && r.has_full ||
      filter === "partial" && !r.has_full && r.has_partial ||
      filter === "missing" && !r.has_full ||
      filter === "active" && r.running ||
      filter === "setup" && r.boundary ||
      filter === "detected" && ["detected","blocked"].includes(r.status) ||
      filter === r.status) && [r.product, story(r), ...r.targets, ...r.rules.map((x) => x.rule)]
      .join(" ").toLowerCase().includes(search.toLowerCase().trim());
  }
  function line(r) {
    const name = groupOf(r) + (r.targets.length > 1 ? " 等 " + r.targets.length + " 项" : "");
    let sub = r.running ? activity[r.running] : r.has_full ? "已完整测试" : r.has_partial ? "只测了部分功能" : "待完成完整测试";
    if (r.goal === "vulnerabilities") sub = r.boundary ? "只测到安装步骤" : r.runtime ? "Java " + r.runtime : "测试场景";
    if (r.logged) sub += " · " + textNumber(r.logged) + " 次告警";
    return '<button type="button" class="tree-row" data-scenario="' + E(r.id) + '" aria-current="' +
      (r.id === selectedCase) + '"><span><b>' + E(name) + '</b><small>' + E(sub) +
      '</small></span>' + flag(r.status) + "</button>";
  }
  function tree(rows) {
    if (goal === "applications") return rows.map(line).join("");
    const products = new Map();
    for (const row of rows) {
      if (!products.has(row.product)) products.set(row.product, []);
      products.get(row.product).push(row);
    }
    return [...products.entries()].map(([name, items]) => {
      const chosen = items.some((x) => x.id === selectedCase);
      return '<details class="product-group" data-product="' + E(name) + '"' +
        (search || chosen || openGroups.has(name) ? " open" : "") +
        '><summary>' + E(appName(name)) + '<small>' + textNumber(items.length) + " 个场景</small></summary>" +
        items.map(line).join("") + "</details>";
    }).join("");
  }
  function stageText(row, step) {
    const n = textNumber(step.checks);
    switch (step.stage) {
      case "examples": return step.checks ? n + " 次基础检查。只验证这些输入的处理结果。" : "没有能单独验证这一项的样例。";
      case "recordings": return step.checks ? n + " 次检查，使用之前保存的数据。" : "没有适合这次检查的历史输入。";
      case "components": {
        const sample = row.attempts.find((item) => item.scope === "components" && item.selected);
        if (sample) return "应用实测 " + textNumber(sample.protected_tests) + " 项。关闭防护时失败 " +
          textNumber(sample.baseline_failed) + " 项，开启防护时失败 " + textNumber(sample.protected_failed) + " 项。";
        const unfinished = row.attempts.find((item) => item.scope === "components" && item.state !== "collecting");
        if (unfinished?.verdict === "baseline-too-small")
          return "关闭防护时未跑够计划中的测试，暂时无法有效对比。";
        if (unfinished) return "最近的局部测试没有可核实的完整对比记录。";
        return step.checks ? n + " 次单项检查，未运行完整应用。" : "还没有局部测试记录。";
      }
      case "full": {
        if (row.goal === "vulnerabilities") return row.has_full ? "仅统计本次完整测试中实际观察到的结果。" :
          "缺少本版完整测试结果，不能判断是否检出。";
        const run = row.attempts.find((item) => item.scope === "full" && item.selected);
        if (!run && step.status === "review") return "最近的完整测试还没有可核实的对比记录。";
        return run ? "关闭防护 " + textNumber(run.baseline_tests) + " 项，开启防护 " +
          textNumber(run.protected_tests) + " 项。" : "尚未完成同一应用开关防护的完整对比。";
      }
    }
    return "";
  }
  function detail(row) {
    if (!row) return '<p class="empty-goal">没有匹配的测试。请调整筛选条件。</p>';
    const isApp = row.goal === "applications";
    const original = {
      collected: "已有完整运行记录，可以复用其中的数据。", different: "已有旧记录，但测试内容发生过变化。",
      setup: "安装或授权步骤没有完成，仍缺少测试数据。", incomplete: "上次完整测试未通过，已有记录可用于排查。",
      missing: "缺少完整记录。首次测试先走完整流程并保存数据。",
    }[row.collection];
    const recent = row.latestCheck;
    const questions = { rule: "判断规则", decision: "检查告警或拦截决定", component: "检查局部功能", behavior: "检查整体行为" };
    const outcomes = { passed: "符合预期", changed: "发现差异", needs_evidence: "还缺数据", collect_first: "先完整采集" };
    const recentResult = recent ? '<p class="latest-check">最近一次 · ' + E(questions[recent.question]) +
      " · " + (recent.result === "collect_first" ? "" : "检查到" + labels[recent.stage] + " · ") +
      E(outcomes[recent.result]) + " · " + textNumber(recent.seconds) + " 秒</p>" : "";
    const plan = row.stages.map((s, index) => '<li><span class="stage-number">' + (index+1) +
      '</span><div><b>' + labels[s.stage] + '</b><p>' + E(stageText(row, s)) + '</p></div>' +
      flag(s.status) + "</li>").join("");
    const evidence = row.rules.filter((r) => r.source === "log" || r.source === "block");
    const alerts = evidence.map((r) => '<div class="rule-alert">' + chip("rules", r.rule) +
      '<span>' + (r.source === "log" ? "告警 " : "拦截 ") + textNumber(r.occurrences) + " 次</span></div>").join("");
    const time = row.alertTiming;
    const timing = time ? '<p>完整测试中，首个有记录的测试进程启动前有 ' + textNumber(time.before) +
      ' 次告警，启动后有 ' + textNumber(time.later) + ' 次。' +
      (time.unknown ? '另有 ' + textNumber(time.unknown) + ' 次时间未知。' : '') +
      '仅凭时间还不能判断是否误报。</p>' : '';
    const other = [...new Set(row.rules.filter((r) => !evidence.some((a) => a.rule === r.rule)).map((r) => r.rule))];
    const before = row.note ? '<p class="reason">' + E(row.note) + '</p>' : "";
    const action = row.running ? activity[row.running] : row.next_step;
    const references = row.targets.filter((t) => /^CVE-/.test(t));
    const history = row.attempts.map((a) => {
      const scope = isApp ? (a.scope === "full" ? "完整" : "局部") : "场景";
      let label = a.state === "collecting" ? "尚未完成" : !a.verified ? "未核实" :
        isApp ? (vnames[a.verdict] || terms[a.verdict] || "待核对") : terms[a.verdict] || "待核对";
      return "<li><time>" + E(a.started ? date(a.started) : "时间未知") + "</time><span>" + scope +
        "</span><span>" + E(label) + "</span></li>";
    }).join("");
    return '<section class="goal-info"><div class="goal-info-title"><h2>' + E(story(row)) + '</h2>' +
      flag(row.status) + '</div>' + before + (action ? '<p class="todo">' + (row.running ? "当前进度　" : "下一步　") + E(action) + '</p>' : '') +
      (references.length > 1 ? '<p>测试涉及 ' + references.map((id) => chip("vulns", id)).join(" ") + '</p>' : "") +
      '<h3>首次测试</h3><p>' + E(original) + '</p><h3>修改后的验证</h3>' +
      recentResult + '<ol class="goal-steps">' + plan + '</ol>' +
      (alerts ? '<h3>本次实际触发的规则</h3>' + alerts + timing : "") +
      (other.length ? '<h3>离线检查涉及的规则</h3><div class="chips">' +
        other.map((name) => chip("rules", name)).join("") + '</div>' : "") +
      (history ? '<details class="goal-history"><summary>本版测试记录 · ' + row.attempts.length +
        '</summary><ul>' + history + '</ul></details>' : "") +
      '<div class="goal-actions">' +
      (isApp ? chip("apps", row.product, "查看应用测试明细") : "") +
      (layerReport()?.rows[row.id] ? chip("layers", row.id, "查看离线检查明细") : "") +
      '</div></section>';
  }
  function paint(reset = false) {
    const { totals, scenarios, queue } = D.progress;
    if (!totals[goal] && Object.keys(totals).length) goal = Object.keys(totals)[0];
    $("goalCards").innerHTML = cards(totals);
    $("goalUpdated").textContent = (stale ? "上次成功更新 " : "更新于 ") + date(D.updated);
    const statuses = filters();
    if (!Object.hasOwn(statuses, filter)) filter = "all";
    $("goalFilter").innerHTML = Object.entries(statuses).map(([k, label]) =>
      '<option value="' + k + '">' + E(label) + '</option>').join("");
    $("goalFilter").value = filter;
    if ($("goalSearch").value !== search) $("goalSearch").value = search;
    $("goalSearch").placeholder = goal === "applications" ? "搜索应用或规则" : "搜索产品、CVE 编号或规则";
    const all = Object.values(scenarios);
    const active = all.filter((r) => r.running);
    const warnings = stale ? ["连接中断，以下是上次保存的结果。", ...D.warnings] : D.warnings;
    $("goalNotice").innerHTML = warnings.map((s) => "<p>" + E(s) + "</p>").join("");
    $("goalRunning").innerHTML = active.length ? active.map((r) =>
      '<button type="button" data-activity="' + E(r.id) + '">' + E(groupOf(r)) + " · " + activity[r.running] + "</button>").join("") :
      '<span>当前没有正在运行的测试</span>';
    const priorities = new Map(queue.map((key,i) => [key,i]));
    const selected = all.filter((r) => r.goal === goal);
    const rows = selected.filter(matches).sort((a,b) =>
      (goal === "applications" ? ((priorities.get(a.id) ?? 9999) - (priorities.get(b.id) ?? 9999)) : 0) ||
      a.product.localeCompare(b.product) || a.title.localeCompare(b.title));
    if (!rows.some((r) => r.id === selectedCase)) selectedCase = rows[0]?.id || "";
    $("treeHeading").textContent = goalLabels[goal] + " · " + textNumber(rows.length);
    const list = $("goalTree"), offset = list.scrollTop;
    list.innerHTML = tree(rows) || '<p class="empty-goal">没有匹配项</p>';
    list.querySelectorAll("details").forEach((node) => node.addEventListener("toggle", () => {
      if (node.open) openGroups.add(node.dataset.product);
      else openGroups.delete(node.dataset.product);
    }));
    list.scrollTop = reset ? 0 : offset;
    const keepHistory = !reset && $("goalDetail").dataset.case === selectedCase &&
      $("goalDetail").querySelector(".goal-history")?.open;
    $("goalDetail").innerHTML = detail(scenarios[selectedCase]);
    $("goalDetail").dataset.case = selectedCase;
    if (keepHistory) $("goalDetail").querySelector(".goal-history")?.setAttribute("open", "");
    const counts = totals[goal] || {};
    $("goalSummary").textContent = goal === "applications"
      ? "完整测试中有 " + textNumber(counts.matched) + " 个应用结果一致。" +
        (counts.alerts ? "告警涉及 " + textNumber(counts.alerted_apps) + " 个应用。" +
          (counts.before_tests ? "其中 " + textNumber(counts.before_tests) + " 次早于首个有记录的测试进程。" : "") : "")
      : "一个场景可能包含多个漏洞编号。完整测试需要确认目标操作确实发生，并核对防护记录。";
    if (reset) {
      const current = list.querySelector('[aria-current="true"]');
      if (current) list.scrollTop += current.getBoundingClientRect().top - list.getBoundingClientRect().top;
    }
  }
  function choose(id) {
    const entry = D.progress.scenarios[id];
    if (!entry) return;
    if (goal !== entry.goal || !matches(entry)) {
      search = ""; filter = "all"; goal = entry.goal;
    }
    selectedCase = id;
    paint(); write();
    if (innerWidth < 800) $("goalDetail").scrollIntoView({block:"start"});
  }
  function init() {
    readHash();
    $("goalBoard").addEventListener("click", (e) => {
      const target = e.target.closest("button");
      if (!target) return;
      if (target.dataset.goal) {
        goal = target.dataset.goal; search = ""; filter = "all"; selectedCase = "";
        paint(true); write();
      } else if (target.dataset.scenario || target.dataset.activity) {
        choose(target.dataset.scenario || target.dataset.activity);
      }
    });
    $("goalFilter").onchange = (e) => { filter = e.target.value; paint(true); write(); };
    $("goalSearch").oninput = (e) => { search = e.target.value; paint(true); };
  }
  return { init, paint, write };
})();
