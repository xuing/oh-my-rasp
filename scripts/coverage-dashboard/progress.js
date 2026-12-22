"use strict";

// Shared by the live page and the portable HTML. The server embeds this file
// before dashboard.js, which supplies the snapshot, escaping and history helpers.
const overview = (() => {
  const goals = {
    vulnerabilities: { title: "漏洞防护", short: "漏洞", unit: "个场景", icon: "shield" },
    applications: { title: "正常应用", short: "应用", unit: "个应用", icon: "apps" },
    rules: { title: "检测规则", short: "规则", unit: "条规则", icon: "rules" },
  };
  const icons = {
    shield: "M12 2 3.8 5.4v6.1c0 5 4.8 8.9 8.2 10.5 3.4-1.6 8.2-5.5 8.2-10.5V5.4ZM9 12l2 2 4-4",
    apps: "M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h7v7h-7Z",
    rules: "M3 6h9m5 0h4M3 12h3m5 0h10M3 18h9m5 0h4M17 6a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Zm-6 6a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Zm6 6a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Z",
    tag: "M3 3h8l10 10-8 8L3 11ZM9 8a1 1 0 1 1-2 0 1 1 0 1 1 2 0Z",
    sort: "M3 7h10M3 12h7M3 17h4M17 5v14m-4-4 4 4 4-4",
    forward: "m9 6 6 6-6 6", back: "m15 6-6 6 6 6", down: "m6 9 6 6 6-6",
    left: "M20 12H4m7-7-7 7 7 7", list: "M8 6h12M8 12h12M8 18h12M4 6h.2M4 12h.2M4 18h.2",
    close: "m6 6 12 12M18 6 6 18", tick: "m5 12 4 4L19 6",
    info: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM12 11v5m0-9v.2",
    warning: "M12 3 2 21h20ZM12 9v5m0 3v.3",
    link: "m10 14 4-4M8 10l-2 2a4.24 4.24 0 0 0 6 6l2-2M10 8l2-2a4.24 4.24 0 0 1 6 6l-2 2",
    code: "m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
    external: "M9 5H5v14h14v-4M13 4h7v7m0-7L10 14",
    test: "M5 4h14v17H5ZM9 2v4h6V2ZM9 11h6m-6 5h4",
    pulse: "M2 12h5l3-8 4 16 3-8h5",
    idea: "M9 21h6M9 17c0-3-4-4-4-8a7 7 0 0 1 14 0c0 4-4 5-4 8Z",
    search: "M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0ZM16 16l5 5",
  };
  const icon = (name) => '<svg viewBox="0 0 24 24" class="icon" aria-hidden="true" focusable="false"><path d="' + icons[name] + '"/></svg>';
  const statusNames = {
    blocked: "已拦截", detected: "已检出", missed: "未检出",
    matched: "结果一致", changed: "有差异", blocked_unexpected: "有拦截",
    review: "待核对", baseline: "关闭防护时失败", pending: "待验证",
    failed: "测试失败", "no-input": "缺少数据", equal: "符合预期", unknown: "待核对",
  };
  const stageNames = { examples: "基础样例", recordings: "历史数据", components: "局部测试", full: "完整测试" };
  const activity = { queued: "排队或准备环境", prepare: "准备环境", isolated: "在独立环境中测试", baseline: "关闭防护测试中",
    protected: "开启防护测试中", checking: "核对结果中", interrupted: "已中断" };
  const issues = new Set(["blocked_unexpected", "changed", "missed", "failed", "review", "baseline"]);
  const scope = { general: "通用规则", specific: "专用规则" };
  const method = { direct: "明确条件", heuristic: "启发式判断" };
  const sources = {
    block: "实际拦截", log: "实际告警", monitor: "监控记录",
    hook: "局部测试", detector: "单独测试规则", policy: "用历史数据检查策略", script: "测试代码提及",
  };
  const runtimeEvent = (k) => ["block", "log", "monitor"].includes(k);
  const flag = (status, label = statusNames[status]) => {
    const tone = issues.has(status) ? "attention" : ["equal", "blocked", "matched", "detected"].includes(status) ? "verified" : "";
    return '<span class="result-tag ' + tone + '">' + E(label || "待核对") + "</span>";
  };
  const appName = (s) => ({
    jgit: "JGit", cxf: "Apache CXF", geoserver: "GeoServer", "mybatis-3": "MyBatis",
    "spring-data-relational": "Spring Data JDBC", vertx: "Vert.x", tomcat9: "Tomcat 9",
    activemq: "ActiveMQ", "mybatis-plus": "MyBatis-Plus", ofbiz: "Apache OFBiz",
    "hibernate-orm": "Hibernate ORM", jmeter: "JMeter", rocketmq: "RocketMQ", nifi: "NiFi",
    "apache-cxf": "Apache CXF", "apereo-cas": "Apereo CAS", h2database: "H2 Database",
    struts2: "Struts 2", log4j: "Log4j", kkfileview: "kkFileView", fastjson: "Fastjson",
    shiro: "Shiro", weblogic: "WebLogic", teamcity: "TeamCity", opentsdb: "OpenTSDB",
    openmrs: "OpenMRS", neo4j: "Neo4j", poi: "POI", pdfbox: "PDFBox", zookeeper: "ZooKeeper",
    "aj-report": "AJ-Report", coldfusion: "ColdFusion", dataease: "DataEase", hugegraph: "HugeGraph",
  }[s] || (s || "").split("-").map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join(" "));
  const compare = new Intl.Collator("zh-CN", { numeric: true, sensitivity: "base" }).compare;
  const simplify = (value) => value.normalize("NFKC").toLowerCase();
  const words = (...parts) => simplify(parts.flat().filter(Boolean).join(" "));
  const cves = (row) => row.targets.filter((name) => /^CVE-\d{4}-\d{4,}$/.test(name));
  const title = (row) => row.goal === "rules" ? row.title || row.operation || row.id
    : row.goal === "applications" ? appName(row.product) : row.explanation?.title || row.title;
  const shortTitle = (row) => row.goal === "vulnerabilities" ? [appName(row.product), cves(row)[0] || title(row)].join(" · ")
    : row.sharedTitle ? title(row) + " · " + row.id : title(row);
  const isIssue = (row) => row.outputReview > 0 || issues.has(row.status) || row.stages.some((s) => s.status === "changed");
  const stage = (row, name) => row.stages.find((s) => s.stage === name);
  const tags = () => D.progress.tags || {};
  const tagName = (id) => tags()[id]?.label || id;
  const groupName = (id) => tags()[id]?.group || "其他";
  const tagContext = {
    applications: "检查位置也可能来自关联规则。确认应用实际执行过哪些操作，请看应用的检查记录。",
    vulnerabilities: "漏洞类型来自公告和场景说明，其余规则标签包含测试代码和历史检查的关联。",
    rules: "同类检查位置的规则可能采用不同的判断条件。",
  };

  // A scenario may have several kinds of evidence for one rule. A recorded
  // operation at a hook has a different meaning and is indexed separately.
  let snapshot, rows, lists;
  function index() {
    if (snapshot === D.progress) return;
    snapshot = D.progress;
    rows = new Map();
    lists = { vulnerabilities: [], applications: [], rules: [] };
    const add = (entry) => {
      const row = { tags: [], links: new Map(), uses: [], ...entry };
      rows.set(row.id, row);
      lists[row.goal].push(row);
    };
    const priorities = new Map(snapshot.queue.map((id, i) => [id, i]));
    for (const entry of Object.values(snapshot.scenarios)) {
      add({ ...entry, priority: priorities.get(entry.id) ?? Infinity });
    }
    for (const id of uniq([...Object.keys(D.rules), ...Object.keys(snapshot.ruleDetails || {})])) {
      add({ ...D.rules[id], ...snapshot.ruleDetails?.[id], id, goal: "rules" });
    }
    const links = snapshot.links ?? Object.values(snapshot.scenarios).flatMap((r) =>
      r.rules.map((item) => ({ scenario: r.id, rule: item.rule, kind: item.source, count: item.occurrences })));
    for (const { scenario, rule, kind, count } of links) {
      const entry = rows.get(scenario), check = rows.get(rule);
      if (!entry || !check || !Object.hasOwn(sources, kind)) continue;
      if (!entry.links.has(rule)) {
        const facts = {};
        entry.links.set(rule, facts);
        check.links.set(scenario, facts);
      }
      const facts = entry.links.get(rule);
      facts[kind] = (facts[kind] || 0) + count;
    }
    const byHook = new Map(), names = new Map();
    for (const rule of lists.rules) {
      if (!byHook.has(rule.hook)) byHook.set(rule.hook, []);
      byHook.get(rule.hook).push(rule);
      names.set(title(rule), (names.get(title(rule)) || 0) + 1);
    }
    for (const use of snapshot.hookUses || []) {
      const app = rows.get(use.scenario);
      if (app?.goal !== "applications" || !use.hook) continue;
      app.uses.push(use);
      for (const rule of byHook.get(use.hook) || []) rule.uses.push(use);
    }
    for (const row of rows.values()) {
      row.related = [...row.links].map(([id, facts]) => {
        const kinds = Object.keys(sources).filter((key) => Object.hasOwn(facts, key));
        const item = rows.get(id);
        const app = row.goal === "applications" ? row : item;
        const belongs = (c) => c.rule === (app === row ? id : row.id);
        const contexts = (app.alertContexts || []).filter(belongs);
        const reasons = (app.alertReasons || []).filter(belongs);
        const inputChecks = row.goal === "rules" ? item.inputRules?.[row.id] : row.inputRules?.[id];
        return { item, facts, kinds, contexts, reasons, inputChecks, actual: kinds.some(runtimeEvent) };
      }).sort((a, b) => Object.keys(sources).indexOf(a.kinds[0]) - Object.keys(sources).indexOf(b.kinds[0])
        || compare(shortTitle(a.item), shortTitle(b.item)));
      const info = row.explanation;
      row.ownText = words(row.id, title(row), row.product, appName(row.product), row.title, row.targets, row.aliases,
        row.tags.map(tagName), row.types, info?.cause, info?.fix, info?.bulletin, Object.values(info?.issues || {}),
        row.hook, row.operation, row.signal, row.normal, row.note, row.failures?.map((f) => f.label), row.limitations,
        row.code?.map((c) => c.path),
        (row.steps || info?.steps || []).map((part) => part.text));
    }
    for (const row of rows.values()) {
      // A match through a linked item should be discoverable without hiding
      // the directly matching rule or application under a less relevant hit.
      for (const entry of row.related) {
        const item = entry.item;
        entry.text = words(item.id, title(item), item.product, appName(item.product), item.operation, item.targets,
          item.aliases, item.types, entry.contexts.map((c) => c.label), entry.reasons.map((r) => r.title + " " + r.reason));
      }
      row.linkText = words(row.related.map((entry) => entry.text));
      const sameHook = row.goal === "applications" ? uniq(row.uses.map((u) => u.hook))
        .flatMap((hook) => byHook.get(hook) || []).map((rule) => words(rule.id, title(rule), rule.aliases)) : [];
      row.hookText = words(sameHook, row.uses.map((u) => words(u.hook, u.operation, appName(rows.get(u.scenario).product))));
      if (row.goal === "rules") {
        row.sharedTitle = names.get(title(row)) > 1;
        row.vulns = row.related.filter((e) => e.item.goal === "vulnerabilities");
        row.apps = row.related.filter((e) => e.item.goal === "applications");
        row.triggered = row.apps.filter((e) => e.actual);
        const actual = new Set(row.triggered.map((e) => e.item.id));
        row.sameHook = row.uses.filter((u) => !actual.has(u.scenario));
      }
    }
  }

  // Each top-level view owns its query, selection and scroll positions.
  // Only the open view is encoded into the link, so a shared link works even
  // if the recipient has never visited any of the other views.
  const blank = () => ({ q: "", filter: "all", group: "", sort: "", tags: [], id: "", detail: false,
    listY: 0, detailY: 0, opened: [] });
  let goal = "vulnerabilities", views = {}, visible = [], draft = [];
  const current = () => views[goal] ??= blank();
  const idKey = (g) => g === "rules" ? "rule" : "case";
  function readHash(params, saved) {
    if (saved) views = saved.views;
    const target = params.get("goal");
    goal = Object.hasOwn(goals, target) ? target : params.has("rule") ? "rules"
      : D.progress?.scenarios?.[params.get("case")]?.goal || "vulnerabilities";
    if (saved?.goal === goal && views[goal]) return;
    const id = params.get(idKey(goal)) || "";
    views[goal] = {
      ...blank(), id, detail: !!id && params.get("view") !== "list",
      q: params.get("q") || "", filter: params.get("filter") || "all",
      group: params.get("group") || "", sort: params.get("sort") || "",
      tags: uniq(params.getAll("tag")),
    };
  }
  function params() {
    const v = current();
    const query = new URLSearchParams({ goal });
    if (v.id) query.set(idKey(goal), v.id);
    if (v.id && !v.detail) query.set("view", "list");
    if (v.q) query.set("q", v.q);
    if (v.filter !== "all") query.set("filter", v.filter);
    if (v.group) query.set("group", v.group);
    if (v.sort) query.set("sort", v.sort);
    for (const tag of v.tags) query.append("tag", tag);
    return query;
  }
  function remember() {
    if ($("goalBoard").hidden) return;
    const v = current(), detail = $("goalDetail");
    if ($("goalTree").clientHeight) v.listY = $("goalTree").scrollTop;
    if (detail.clientHeight) v.detailY = detail.scrollTop;
    v.opened = [...detail.querySelectorAll("details[open]")].map((el) => el.dataset.fold);
  }
  function choose(next, id) {
    const switched = goal !== next;
    goal = next;
    const v = current();
    if (id) {
      if (id !== v.id) Object.assign(v, { id, detailY: 0, opened: [] });
      v.detail = true;
    } else if (!switched) v.detail = false;
  }
  function filters() {
    if (goal === "applications") return {
      all: "全部结果", issues: "有差异或待核对", alerts: "有告警", blocks: "有拦截", matched: "完整对比一致",
      full: "完整对比", partial: "仅局部测试", missing: "缺完整对比", active: "进行中或排队", hooks: "有检查位置记录",
      rechecks: "有历史失败用例", untested: "历史失败用例未测完",
    };
    if (goal === "vulnerabilities") return {
      all: "全部结果", blocked: "已拦截", detected: "已检出（含拦截）", missed: "未检出", full: "有完整结果",
      missing: "缺完整结果", inputs: "用历史输入测过规则", decisions: "历史记录只核对了处理策略",
      noEvents: "没有可复查的历史事件",
      listedInputs: "复查过脚本提及的规则", otherInputs: "只复查了其他规则",
      replayed: "历史复查符合预期", setup: "只测到安装或授权", issues: "有差异或失败",
      multiple: "涉及多条规则", direct: "涉及明确条件", heuristic: "涉及启发式判断",
    };
    return {
      all: "全部关联", vulnerabilities: "有关联漏洞", applications: "有应用实际触发", hooks: "有同类检查记录",
      original: "有原始测试", absent: "原始测试有缺失",
      actual: "有实际触发记录", policy: "用历史数据检查过策略", detector: "单独测过规则", hook: "测过局部功能",
      script: "测试代码提及", general: scope.general, specific: scope.specific,
    };
  }
  function groups() {
    if (goal === "rules") return { "": "判断方式", ...method };
    if (goal === "applications") {
      const values = uniq(lists[goal].map((r) => r.runtime).filter(Boolean)).sort(compare);
      return { "": "Java 版本", ...Object.fromEntries(values.map((n) => ["java-" + n, "Java " + n])) };
    }
    const values = uniq(lists[goal].map((r) => r.product)).sort((a, b) => compare(appName(a), appName(b)));
    return { "": "全部产品", ...Object.fromEntries(values.map((name) => [name, appName(name)])) };
  }
  function sorting() {
    if (goal === "applications") return { "": "待处理优先", time: "测试耗时最长", name: "按名称", log: "告警最多" };
    if (goal === "rules") return { "": "触发优先", name: "按名称", id: "按规则 ID", links: "关联最多" };
    return { "": "按产品", latest: "CVE 年份降序", links: "关联最多", issues: "待核对优先" };
  }
  function accepts(row, key) {
    if (key === "all") return true;
    if (key === "hooks") return !!row.uses.length;
    if (row.goal === "rules") {
      if (key === "original") return !!row.tests;
      if (key === "absent") return row.tests?.missing > 0;
      if (key === "applications") return row.related.some((e) => e.actual && e.item.goal === key);
      if (key === "vulnerabilities") return row.related.some((e) => e.item.goal === key);
      if (key === "actual") return row.related.some((e) => e.actual);
      return row.scope === key || row.related.some((e) => e.kinds.includes(key));
    }
    switch (key) {
      case "issues": return isIssue(row);
      case "alerts": return row.logged > 0;
      case "blocks": return row.blocked > 0;
      case "full": return !!row.has_full;
      case "matched": return row.has_full && row.status === "matched";
      case "rechecks": return !!row.rechecks;
      case "untested": return row.rechecks?.missing > 0;
      case "partial": return !row.has_full && row.has_partial;
      case "missing": return !row.has_full;
      case "active": return row.running && row.running !== "interrupted";
      case "setup": return !!row.boundary;
      case "inputs": return row.inputChecks > 0;
      case "listedInputs": return row.inputOverlap > 0;
      case "otherInputs": return row.inputChecks > 0 && row.inputOverlap === 0;
      case "decisions": return row.decisionChecks > 0 && !row.inputChecks;
      case "noEvents": return !row.decisionChecks && !row.inputChecks;
      case "replayed": return stage(row, "recordings")?.status === "equal";
      case "detected": return ["detected", "blocked"].includes(row.status);
      case "multiple": return row.links.size > 1;
      case "direct": case "heuristic": return row.related.some((e) => e.item.method === key);
      default: return row.status === key;
    }
  }
  const terms = () => simplify(current().q.trim()).split(/\s+/);
  const textMatch = (row, query) => query.every((term) =>
    row.ownText.includes(term) || row.linkText.includes(term) || row.hookText.includes(term));
  function matchesQuery(row, v, query) {
    const group = goal === "applications" ? "java-" + row.runtime : goal === "rules" ? row.method : row.product;
    return (!v.group || v.group === group) && accepts(row, v.filter) && textMatch(row, query);
  }
  function tagGroups(selected) {
    const groups = new Map();
    for (const id of selected) {
      const name = groupName(id);
      if (!groups.has(name)) groups.set(name, []);
      groups.get(name).push(id);
    }
    return groups;
  }
  function withTags(list, selected) {
    const groups = [...tagGroups(selected).values()];
    return list.filter((row) => groups.every((set) => set.some((id) => row.tags.includes(id))));
  }
  function candidates() {
    const v = current(), query = terms();
    return lists[goal].filter((row) => matchesQuery(row, v, query));
  }
  function results() {
    const v = current(), query = terms();
    const rank = (row) => query.reduce((n, term) => n +
      (row.ownText.includes(term) ? 0 : row.linkText.includes(term) ? 1 : 2), 0);
    const order = (a, b) => {
      if (v.sort === "links") return b.links.size - a.links.size;
      if (v.sort === "log") return b.logged - a.logged;
      if (v.sort === "time") return (b.testSeconds ?? -1) - (a.testSeconds ?? -1);
      if (v.sort === "name") return compare(title(a), title(b));
      if (v.sort === "id") return compare(a.id, b.id);
      if (v.sort === "latest") return compare(cves(b)[0] || "", cves(a)[0] || "");
      if (v.sort === "issues") return Number(isIssue(b)) - Number(isIssue(a));
      if (goal === "applications") return a.priority - b.priority;
      if (goal === "rules") return Number(accepts(b, "actual")) - Number(accepts(a, "actual"));
      return compare(appName(a.product), appName(b.product)) || Number(!!cves(b).length) - Number(!!cves(a).length);
    };
    return withTags(candidates(), v.tags).sort((a, b) =>
      rank(a) - rank(b) || order(a, b) || compare(shortTitle(a), shortTitle(b)) || compare(a.id, b.id));
  }

  function metrics(key) {
    const n = snapshot.totals[key];
    const stat = (label, count) => `<span>${label} <b>${fmt(count)}</b></span>`;
    if (key === "rules") {
      const items = lists.rules;
      const linked = items.filter((r) => accepts(r, "vulnerabilities")).length;
      const triggered = items.filter((r) => accepts(r, "applications")).length;
      return `<span><b>${fmt(linked)}</b> 条关联漏洞</span><span><b>${fmt(triggered)}</b> 条被正常应用触发</span>`;
    }
    if (!n) return "暂无测试记录";
    if (key === "applications") return stat("完整对比", n.complete) + stat("有差异", n.changed)
      + stat("告警", n.alerts) + stat("拦截", n.blocks);
    if (n.complete) return stat("完整测试", n.complete) + stat("已检出", n.detected)
      + stat("已拦截", n.prevented) + stat("未检出", n.missed);
    // The decision total also includes cases with classifier inputs. Count each
    // scenario just once, using the same conditions as the three list filters.
    const count = (filter) => lists.vulnerabilities.filter((r) => accepts(r, filter)).length;
    return stat("完整测试", n.complete) + stat("用历史输入测规则", count("inputs"))
      + stat("只核对策略", count("decisions")) + stat("无历史事件", count("noEvents"));
  }
  function cards() {
    return Object.entries(goals).map(([key, g]) =>
      `<button type="button" class="goal-card" data-goal="${key}" aria-pressed="${key === goal}">
        <span class="goal-icon">${icon(g.icon)}</span>
        <span class="goal-caption">
          <span class="goal-title">${g.title} <small>${fmt(lists[key].length)} ${g.unit}</small></span>
          <span class="goal-metrics">${metrics(key)}</span>
        </span>
        ${icon("forward")}
      </button>`).join("");
  }
  function overviewText() {
    const n = snapshot.totals[goal];
    if (goal === "vulnerabilities" && n) return `共 ${fmt(n.cves)} 个不同的 CVE，其中 ${fmt(n.detected_cves)} 个有单独检出记录。多项合测的结果只归入该场景。` +
      (n.complete ? "" : "尚无完整实测结果，无法判断检出率和拦截率。");
    if (goal === "applications" && n) return `完整对比中 ${fmt(n.matched)} 个应用结果一致。仅做局部测试 ${fmt(n.partial)} 个，缺少对比结果 ${fmt(n.unmeasured)} 个。` +
      (n.alerted_apps ? `告警涉及 ${fmt(n.alerted_apps)} 个应用。` : "") +
      (n.outputReview ? `另有 ${fmt(n.outputReview)} 条测试输出记录在事件文件中找不到，待核对。` : "");
    return "关联可能来自测试代码、历史数据或局部测试。只有本版日志中的告警、拦截和监控记录计入实际触发。经过同类检查位置不代表触发了规则。";
  }
  function elapsed(seconds) {
    if (seconds < 60) return fmt(seconds) + " 秒";
    const t = Math.round(seconds);
    return fmt(Math.floor(t / 60)) + " 分" + (t % 60 ? " " + fmt(t % 60) + " 秒" : "");
  }
  function subtitle(row) {
    const total = row.links.size;
    if (row.goal === "rules") return row.id !== title(row) ? row.id : row.hook || "暂无说明";
    if (row.goal === "vulnerabilities") {
      const ids = cves(row);
      return [appName(row.product), ids[0] && (ids[0] + (ids.length > 1 ? ` 等 ${ids.length} 项` : "")),
        !ids.length && row.runtime && "Java " + row.runtime].filter(Boolean).join(" · ");
    }
    if (current().sort === "time" && row.testSeconds != null)
      return (row.has_full ? "完整对比" : "局部测试") + " · 两组合计 " + elapsed(row.testSeconds);
    return [row.running ? activity[row.running] : row.has_full ? "完整对比" : row.has_partial ? "局部测试" : "缺完整对比",
      row.logged ? fmt(row.logged) + " 次告警" : row.blocked ? fmt(row.blocked) + " 次拦截" : total && fmt(total) + " 条关联规则"]
      .filter(Boolean).join(" · ");
  }
  function resultFlag(row) {
    const partial = row.has_partial && !row.has_full && row.status === "matched";
    return flag(row.status, row.status === "pending" ? "待完整测试" : partial ? "局部结果一致" : undefined);
  }
  function result(row, i) {
    const chosen = row.id === current().id;
    const kind = row.goal === "rules" ? "rule" : "scenario";
    let badge = "";
    if (row.goal === "rules" && accepts(row, "applications")) badge = flag("changed", "应用触发");
    else if (row.goal !== "rules" && row.status !== "pending") badge = resultFlag(row);
    else if (row.boundary) badge = flag("pending", "只测安装");
    const indirect = terms().filter((term) => !row.ownText.includes(term));
    const matches = indirect.length ? row.related.filter((entry) => indirect.every((t) => entry.text.includes(t))) : [];
    const why = indirect.some((term) => !row.linkText.includes(term)) ? "同类检查位置"
      : matches.length === 1 ? sources[matches[0].kinds[0]]
      : indirect.length ? row.goal === "rules" ? "关联漏洞或应用" : "关联规则" : "";
    return `<button type="button" class="tree-row" data-${kind}="${E(row.id)}" role="option"
        aria-selected="${chosen}" aria-current="${chosen}" tabindex="${chosen || i === 0 && !visible.some((r) => r.id === current().id) ? 0 : -1}">
      <span class="tree-text"><b>${E(title(row))}</b><span class="tree-meta">${E(subtitle(row))}${why ? " · " + why : ""}</span></span>
      ${badge}${icon("forward")}
    </button>`;
  }


  const subheading = (name, label, count) =>
    `<h3>${icon(name)}${E(label)}${count == null ? "" : `<span class="quantity">${fmt(count)}</span>`}</h3>`;
  const note = (text) => text ? `<p class="explain">${E(text)}</p>` : "";
  const fold = (key, label, body, css = "") => body ? `<details class="fold ${css}" data-fold="${key}">
    <summary>${E(label)} ${icon("down")}</summary>${body}</details>` : "";
  function link(row, body, css = "related-item") {
    const key = idKey(row.goal);
    const path = "#" + new URLSearchParams({ goal: row.goal, [key]: row.id });
    return `<a class="${css}" href="${E(path)}" data-${key === "rule" ? "rule" : "scenario"}="${E(row.id)}">${body}${icon("forward")}</a>`;
  }
  function reference(row) {
    return link(row, E(shortTitle(row)), "jump-link");
  }
  function tagButton(id, active, count) {
    const check = active ? icon("tick") : "";
    return `<button class="tag" data-tag="${E(id)}" aria-pressed="${active}" title="${active ? "移除" : "筛选"}${E(groupName(id))} · ${E(tagName(id))}">${check}${E(tagName(id))}${count == null ? "" : `<small>${fmt(count)}</small>`}</button>`;
  }
  function tagList(row) {
    const items = row.tags.filter((id) => !id.startsWith("java-") &&
      (row.goal !== "rules" || !/^(scope|method)-/.test(id)));
    if (!items.length) return "";
    const actual = new Set(row.uses.map((use) => "hook-" + use.hook));
    const app = row.goal === "applications";
    const main = items.filter((id) => app ? actual.has(id) : id.startsWith("risk-"));
    const extra = items.filter((id) => !main.includes(id));
    const line = (name, ids) => ids.length ? `<div class="tag-list" role="group" aria-label="按${E(name)}筛选">
      <span>${E(name)}</span>${ids.map((id) => tagButton(id, current().tags.includes(id))).join("")}</div>` : "";
    const otherTags = [...tagGroups(extra)].map(([name, ids]) => line(name, ids)).join("");
    const label = app ? "已记录的检查位置" : row.goal === "rules" ? "攻击类型" : "漏洞类型";
    return line(label, main) + (row.goal === "rules" ? otherTags :
      fold("tags", "关联规则的标签 · " + fmt(extra.length), otherTags && (note(tagContext[goal]) + otherTags), "extra-tags"));
  }
  function steps(items) {
    return items?.length ? `<ol class="steps">${items.map((item) => `<li><b>${E(item.label)}</b>${E(item.text)}</li>`).join("")}</ol>` : "";
  }
  function evidence(entry) {
    const app = entry.item.goal === "applications" || goal === "applications";
    return entry.kinds.map((kind) => {
      const actual = runtimeEvent(kind);
      const text = kind === "detector" && entry.inputChecks
        ? "历史输入复查 " + fmt(entry.inputChecks) + " 次"
        : sources[kind] + (app && actual && entry.facts[kind] ? " " + fmt(entry.facts[kind]) + " 次" : "");
      return `<span class="basis ${actual ? "observed" : kind === "script" ? "mention" : ""}">${text}</span>`;
    }).join("");
  }
  function relatedRow(entry) {
    const { item } = entry;
    const sub = item.goal === "rules" ? item.id === title(item) ? item.operation : item.id
      : item.goal === "vulnerabilities" ? subtitle(item) : item.has_full ? "有完整对比" : item.has_partial ? "仅局部测试" : "";
    let next = "";
    if (item.goal === "rules" && goal === "applications" && item.vulns.length) {
      next = `关联 ${fmt(item.vulns.length)} 个漏洞场景`;
    }
    if (item.goal === "rules" && goal === "vulnerabilities") {
      const users = uniq(item.sameHook.map((u) => u.scenario)).length;
      next = [
        item.triggered.length && `${fmt(item.triggered.length)} 个正常应用触发`,
        users && `${item.triggered.length ? "另有 " : ""}${fmt(users)} 个应用经过同类检查位置`,
      ].filter(Boolean).join(" · ");
    }
    return link(item, `<span class="related-title"><b>${E(title(item))}</b>${sub ? `<small>${E(sub)}</small>` : ""}
      ${entry.contexts.map((c) => `<small class="alert-operation">${E(c.label)}</small>`).join("")}
      ${entry.reasons.map((r) => `<small class="alert-reason"><strong>${E(r.title)} · ${fmt(r.count)} 次${r.scope === "components" ? "（局部测试）" : ""}</strong>　${E(r.reason)}</small>`).join("")}
      ${next ? `<small class="connection">${icon("link")} ${E(next)}</small>` : ""}</span>
      <span class="basis-list">${evidence(entry)}</span>`);
  }
  function relatedList(key, entries) {
    if (!entries.length) return "";
    const query = terms();
    const score = (entry) => query.reduce((n, term) => n + Number(entry.text.includes(term)), 0);
    const ordered = current().q ? entries.slice().sort((a, b) => score(b) - score(a)) : entries;
    const first = ordered.slice(0, 5).map(relatedRow).join("");
    const more = ordered.slice(5).map(relatedRow).join("");
    return `<div class="related-list">${first}${fold(key, "再看 " + fmt(entries.length - 5) + " 项", more, "more")}</div>`;
  }
  function actionText(result) {
    const labels = { BLOCK: "拦截", LOG: "仅告警", MONITOR: "监控", SUPPRESS: "不记录" };
    const actions = Object.keys(result || {}).map((k) => labels[k]).filter(Boolean);
    return actions.length ? actions.join("或") : "缺少记录";
  }
  function policies(row) {
    const pairs = Object.entries(row.actions || {});
    if (!pairs.length) return "";
    const body = note("按保存的触发条件检查本版策略。这里列出策略决定，实际告警和拦截要看完整测试。") +
      pairs.map(([id, actions]) => `<div class="policy-line">
        <b>${E(rows.get(id) ? title(rows.get(id)) : id)}</b>
        <span>有关联请求　${actionText(actions.request)}</span><span>无关联请求　${actionText(actions.background)}</span>
      </div>`).join("");
    return fold("policies", "用历史数据检查本版策略", body);
  }

  function advisoryLinks(info, ids) {
    const references = ids.filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id)).map((id) =>
      [id, "https://www.cve.org/CVERecord?id=" + id]);
    if (/^S2-\d{3}$/.test(info.bulletin)) {
      references.push([info.bulletin, "https://cwiki.apache.org/confluence/display/WW/" + info.bulletin]);
    }
    return references.length ? `<div class="references">漏洞公告${references.map(([name, url]) =>
      `<a href="${E(url)}" target="_blank" rel="noreferrer noopener">${E(name)}${icon("external")}</a>`).join("")}</div>` : "";
  }
  function cause(info, ids) {
    return steps(info.steps) + Object.entries(info.issues || {}).map(([id, text]) => `<p><b>${E(id)}</b>　${E(text)}</p>`).join("")
      + (info.fix ? `<p class="remedy"><b>应用修复建议</b>　${E(info.fix)}</p>` : "") + advisoryLinks(info, ids);
  }
  function explanation(info, ids) {
    if (!info) return "";
    return `<div class="cause"><h3>${E(info.title)}</h3><p>${E(info.cause)}</p>${cause(info, ids)}</div>`;
  }
  function ideas(items) {
    if (!items?.length) return "";
    const body = items.map((item) => {
      const rule = rows.get(item.rule);
      return `<div class="idea">
        <h4>${E(item.title)}</h4>
        <p>${E(item.check)}</p>${item.normal ? `<p><b>正常对照</b>　${E(item.normal)}</p>` : ""}
        ${rule ? `<span>可参考规则　</span>${reference(rule)}` : ""}
      </div>`;
    }).join("");
    return `<section class="reading-section suggestions">${subheading("idea", "待实测的检测思路")}
      ${note("这些是后续测试建议，尚未确认能检出漏洞或避免误报。")}${body}</section>`;
  }

  // Both directions of a hook link use the same recorded operation. Sampling
  // counts must never be presented as invocation totals or rule hits.
  function useText(use) {
    const unit = use.source?.includes("采样") ? " 个样本" : " 条记录";
    return [use.source, use.count != null && fmt(use.count) + unit].filter(Boolean).join(" · ");
  }
  function hookExamples(row) {
    const byRule = row.goal === "rules";
    const records = byRule ? row.sameHook : row.uses;
    if (!records.length) return "";
    const grouped = new Map();
    for (const use of records) {
      const key = byRule ? use.scenario : use.hook;
      if (!grouped.has(key)) grouped.set(key, []);
      grouped.get(key).push(use);
    }
    const entries = [...grouped].map(([key, values], i) => {
      const hook = tags()["hook-" + values[0].hook]?.label || values[0].operation;
      const totals = new Map();
      for (const use of values) totals.set(use.source, (totals.get(use.source) || 0) + use.count);
      const observations = [...totals].map(([source, count]) => E(useText({ source, count }))).join(" · ");
      if (byRule) {
        const app = rows.get(key);
        return link(app, `<span class="related-title"><b>${E(title(app))}</b><small>${E(hook)} · ${observations}</small></span>`);
      }
      const checks = lists.rules.filter((r) => r.hook === key);
      const links = checks.length ? `<div class="short-links">${checks.map(reference).join("")}</div>` : "";
      const operations = values.map((u) => `<p class="explain"><code>${E(u.operation)}</code>　${E(useText(u))}</p>`).join("");
      const label = checks.length ? "查看检查位置和 " + fmt(checks.length) + " 条相关规则" : "查看检查位置";
      return `<div class="use"><b>${E(hook)}</b> <small>${observations}</small>${fold("use-" + i, label, operations + links)}</div>`;
    });
    return `<div class="use-list"><h4>${byRule ? "经过同类检查位置的应用" : "实际经过的检查位置"}</h4>
      ${note("记录能说明应用执行过这类操作。仅凭检查位置，无法判断某条规则是否触发。")}
      <div class="related-list">${entries.slice(0, 4).join("")}${fold("more-uses", "再看 " + fmt(entries.length - 4) + " 项", entries.slice(4).join(""), "more")}</div>
    </div>`;
  }

  function historicalChecks(row, level) {
    if (!level?.checks) return "暂无适用的历史记录。";
    const checks = [];
    if (row.inputChecks) checks.push("用保存的输入测试识别规则 " + fmt(row.inputChecks) + " 次");
    if (row.decisionChecks) checks.push("核对命中后的处理策略 " + fmt(row.decisionChecks) + " 次");
    let summary = checks.length ? checks.join("，") + "。" : "历史数据检查 " + fmt(level.checks) + " 次。";
    if (row.inputOverlap === 0) summary += "历史输入只用于复查其他规则，未测到脚本提及的规则。";
    if (row.inputOverlap > 0) {
      const listed = row.related.filter((r) => r.kinds.includes("script")).length;
      summary += "脚本提及 " + fmt(listed) + " 条规则，其中 " + fmt(row.inputOverlap) + " 条用历史输入复查过。";
    }
    return summary;
  }
  function investigation(row) {
    const ids = cves(row);
    const info = row.explanation;
    const level = stage(row, "recordings");
    const historical = level?.checks ? historicalChecks(row, level) +
      "复查结果" + (statusNames[level.status] || "待核对") + "。" : "";
    const limitation = row.decisionChecks && !row.inputChecks
      ? "这部分记录只说明规则命中后会怎么处理，无法验证原始输入能否触发规则。" : "";
    const result = row.note || (row.has_full ? {
      blocked: "本版实测已检出并拦截。", detected: "本版实测已检出，未拦截。",
      missed: "本版完整测试未检出该场景。",
    }[row.status] : "缺少完整测试结果，暂时无法判断能否检出或拦截。");
    const labels = ids.length > 1 ? `<p>多个漏洞合并测试，结果只代表整个场景。${ids.map((id) => E(id)).join("、")}</p>` : "";
    const associations = relatedList("more-rules", row.related);
    return `${info ? `<p class="intro">${E(info.cause)}</p>${fold("cause", "查看漏洞原理和修复建议", cause(info, ids), "cause")}` : ""}
      <div class="finding ${isIssue(row) ? "issue" : ""}">${icon("test")}
        <div><p><b>本版验证</b>　${E(result)}${E(historical)}${E(limitation)}</p>${labels}${nextStep(row)}</div>
      </div>
      <section class="reading-section" id="relatedRules">
        ${subheading("rules", "关联规则", row.links.size)}
        ${associations || note("暂无可核实的关联规则。")}
        ${policies(row)}
      </section>
      ${ideas(info?.ideas)}`;
  }
  function nextStep(row) {
    const text = row.running ? activity[row.running] : row.next_step;
    return text ? `<p class="next-step">${row.running ? "进度" : "下一步"}　${E(text)}</p>` : "";
  }
  function measuredScope(row, scope) {
    const runs = row.attempts.filter((a) => a.scope === scope && a.selected);
    if (!runs.length) return null;
    const item = {scope, runs: runs.length};
    for (const field of ["baseline_tests", "protected_tests", "baseline_failed", "protected_failed"]) {
      item[field] = runs.reduce((sum, run) => sum + run[field], 0);
    }
    if (runs.every((run) => run.seconds)) {
      item.seconds = {
        baseline: runs.reduce((sum, run) => sum + run.seconds.baseline, 0),
        protected: runs.reduce((sum, run) => sum + run.seconds.protected, 0),
      };
    }
    return item;
  }
  function retestSummary(stats) {
    return "交接时关闭防护有 " + fmt(stats.original_passed) + " 项通过。本版按测试名称去重，已复测 "
      + fmt(stats.paired) + " 项，其中 " + fmt(stats.passed_both) + " 项两组都通过。"
      + (stats.regressions ? "有 " + fmt(stats.regressions) + " 项仅开启防护后失败。" : "")
      + "尚有 " + fmt(stats.not_retested) + " 项缺少成对结果。";
  }
  function application(row) {
    const triggered = row.related.filter((item) => item.actual);
    const indirect = row.related.filter((item) => !item.actual);
    const measured = ["full", "components"].map((scope) => measuredScope(row, scope)).filter(Boolean);
    const counts = measured.map((item) => {
      const scope = item.scope === "full" ? "完整对比"
        : row.localHttpRecheck ? (item.runs === 1 ? "本地 HTTP 复测" : "补充测试")
        : item.runs > 1 ? fmt(item.runs) + " 组局部测试" : "局部测试";
      const failures = (row.failures || []).filter((f) => item.scope === f.scope).map((f) =>
        `<tr class="failure-category"><th scope="row" colspan="3">${E(f.label)}</th>
          <td>${fmt(f.baseline)} / ${fmt(f.protected)}</td></tr>`).join("");
      const duration = (arm) => item.seconds ? `<small class="test-duration">${elapsed(item.seconds[arm])}</small>` : "";
      return `<tr><th scope="row">${scope}</th><td>${fmt(item.baseline_tests)} 项${duration("baseline")}</td>
        <td>${fmt(item.protected_tests)} 项${duration("protected")}</td>
        <td>${fmt(item.baseline_failed)} / ${fmt(item.protected_failed)}</td></tr>${failures}`;
    }).join("");
    const intervals = [["完整测试", row.alertTiming], ["局部测试", row.componentAlertTiming]]
      .filter(([, time]) => time)
      .map(([label, time]) => `${label}中，各轮首个有记录的测试进程启动前有 ${fmt(time.before)} 次告警，启动后有 ${fmt(time.later)} 次。`
        + (time.unknown ? `另有 ${fmt(time.unknown)} 次时间未知。` : ""));
    const timing = intervals.length ? note(intervals.join("") + "时间先后不能确定告警来自哪个进程。") : "";
    const compare = counts ? `<table class="comparison" aria-label="开启和关闭防护的测试对比">
      <thead><tr><th>测试范围</th><th>关闭防护</th><th>开启防护</th><th>失败（关 / 开）</th></tr></thead><tbody>${counts}</tbody></table>` : "";
    const summary = row.note || (!row.has_full && !row.has_partial ? "目前缺少开关防护的对比结果。"
      : (row.has_full && row.has_partial ? "完整和局部测试" : row.has_full ? "完整测试" : "局部测试") + "中有 "
        + fmt(row.logged) + " 次告警、" + fmt(row.blocked) + " 次拦截。");
    return `<div class="finding ${isIssue(row) ? "issue" : ""}">${icon("test")}<div><p>${E(summary)}</p>${nextStep(row)}</div></div>
      ${row.retest ? note(retestSummary(row.retest)) : ""}
      ${compare}
      ${measured.some((a) => a.scope === "components") ? note("表中局部测试按运行次数累计，包含重试和跳过的记录。") : ""}
      ${measured.some((a) => a.seconds) ? note("用时包括测试容器启动，机器负载也会影响结果。") : ""}
      ${(row.limitations || []).map((message) => note(message)).join("")}${timing}
      <section class="reading-section" id="relatedRules">${subheading("rules", "实际触发的规则", triggered.length)}
        ${relatedList("triggered", triggered) || note("暂无本版实际触发规则的记录。")}
        ${hookExamples(row)}
        ${indirect.length ? `<h4>离线和单项检查涉及的规则</h4>${note("只说明有相关检查，不能据此判断应用触发过规则。")}${relatedList("checked", indirect)}` : ""}
        ${policies(row)}
      </section>`;
  }


  // Preserve the exact excerpt for selection and copying. Line numbers are
  // CSS decorations, and every source character is escaped before rendering.
  function excerpt(text, line, conditionKey) {
    const tokens = /\/\/.*|"(?:\\.|[^"\\])*"|\b(?:if|else|return|new|class|static|final|void|private|protected|public|boolean|long|int|true|false|null|throw|try|catch|switch|case|continue|break)\b/g;
    return text.split("\n").map((part, offset) => {
      let from = 0, markup = "";
      for (const token of part.matchAll(tokens)) {
        const kind = conditionKey && token[0] === JSON.stringify(conditionKey) ? "recorded-literal"
          : token[0][0] === '"' ? "literal" : token[0][0] === "/" ? "comment" : "keyword";
        markup += E(part.slice(from, token.index)) + `<span class="${kind}">${E(token[0])}</span>`;
        from = token.index + token[0].length;
      }
      const n = Number.isInteger(line) ? line + offset : "";
      return `<span data-line="${n}">${markup}${E(part.slice(from))}</span>`;
    }).join("\n");
  }
  function sourceCode(files) {
    if (!files?.length) return "";
    const blocks = files.map(({ path, line, endLine, snippet, url, condition, conditionKey }) => {
      const name = path.split("/").pop();
      const location = line ? "第 " + fmt(line) + (endLine > line ? "–" + fmt(endLine) : "") + " 行" : "";
      const external = /^https:\/\/github\.com\/xuing\/oh-my-rasp\/blob\//.test(url || "")
        ? `<a target="_blank" rel="noreferrer noopener" href="${E(url)}">GitHub ${icon("external")}</a>` : "";
      const copy = snippet ? '<button data-copy-code>复制片段</button>' : "";
      return `<div class="source"><div class="file-name">
          ${condition ? `<strong class="source-condition">本版告警的触发条件　${E(condition)}</strong>` : ""}
          <b>${E(name)}　${location}</b>${copy}${external}
          <span class="file-path">${E(path)}</span>
        </div>
        ${snippet ? `<pre tabindex="0" aria-label="${E(name)} 源码片段"><code>${excerpt(snippet, line, conditionKey)}</code></pre>` : ""}</div>`;
    }).join("");
    return fold("source", "查看源代码 · " + fmt(files.length) + " 处", blocks, "source-fold");
  }
  function principle(rule) {
    const types = (rule.types || []).filter((name) => !rule.tags.some((id) => tagName(id) === name));
    return `<div class="principle">
        ${types.length ? `<p><b>攻击类型</b>　${types.map(E).join("、")}</p>` : ""}
        ${rule.operation && rule.operation !== rule.title ? `<p><b>检查操作</b>　${E(rule.operation)}</p>` : ""}
        ${rule.signal ? `<p><b>检测原理</b>　${E(rule.signal)}</p>` : ""}
        ${rule.steps?.length ? `<h3>如何判断和过滤</h3>${steps(rule.steps)}` : ""}
        ${rule.normal ? `<div class="normal-example"><b>正常示例</b>　${E(rule.normal)}</div>` : ""}
        ${sourceCode(rule.code)}
      </div>`;
  }
  function ruleDescription(id) {
    const entry = D.progress?.ruleDetails?.[id];
    return entry ? `<div class="box">${principle({ ...entry, tags: [], title: "" })}</div>` : "";
  }
  function originalTests(tests) {
    if (!tests) return "";
    const status = `交接时有 ${fmt(tests.total)} 项测试。本版保留了 ${fmt(tests.identical)} 项相同的测试。`
      + (tests.changed ? `另有 ${fmt(tests.changed)} 项修改过。` : "")
      + (tests.missing ? `有 ${fmt(tests.missing)} 项没有收录在本版测试中。` : "");
    const separate = tests.classified ? note(`对其中 ${fmt(tests.classified)} 项，已用保存的原始输入单独核对两版的规则判断、先后顺序和策略。这项检查没有启动应用。`) : "";
    const policy = tests.policy_only ? note(`其中 ${fmt(tests.policy_only)} 项只核对了策略。`) : "";
    const url = "https://github.com/xuing/oh-my-rasp/actions/runs/" + encodeURIComponent(tests.ci_run);
    const proof = `<a class="jump-link" href="${url}" target="_blank" rel="noopener noreferrer">查看本版自动测试记录 ${icon("external")}</a>`;
    return fold("original-tests", "规则回归测试" + (tests.missing ? " · 缺少 " + fmt(tests.missing) + " 项" : ""),
      note(status) + separate + policy + proof);
  }
  function ruleView(row) {
    const { vulns, apps, triggered } = row;
    const checked = apps.filter((e) => !e.actual);
    const related = uniq([...apps.map((e) => e.item.id), ...row.uses.map((u) => u.scenario)]);
    const normal = `<section class="reading-section" id="ruleApps">
      ${subheading("apps", "正常应用", related.length)}
      <h4>实际触发此规则</h4>
      ${relatedList("more-triggered", triggered) || note("暂无本版正常应用触发这条规则的记录。")}
      ${hookExamples(row)}
        ${checked.length ? `<h4>离线与单项检查</h4>
        ${note("涉及历史策略、规则或局部功能检查，无法据此确认本版应用触发了这条规则。")}
        ${relatedList("more-checked", checked)}` : ""}
    </section>`;
    const problems = `<section class="reading-section" id="ruleVulns">
      ${subheading("shield", "关联漏洞", vulns.length)}
      ${relatedList("more-vulns", vulns) || note("暂无可核实的漏洞场景关联。")}
    </section>`;
    return `<div class="jump-links">
        <button data-jump="ruleVulns">${icon("shield")} 关联漏洞 ${fmt(vulns.length)} ${icon("down")}</button>
        <button data-jump="ruleApps">${icon("apps")} 正常应用 ${fmt(related.length)} ${icon("down")}</button>
        ${row.code?.length ? `<button data-jump="source">${icon("code")} 源代码 ${icon("down")}</button>` : ""}
      </div>
      ${principle(row)}
      ${originalTests(row.tests)}
      ${triggered.length || row.uses.length ? normal + problems : problems + normal}
      ${D.rules[row.id] ? `<div class="goal-actions">${chip("rules", row.id, "查看规则目录和测试记录")}</div>` : ""}`;
  }

  function stageText(row, item) {
    switch (item.stage) {
      case "examples": return item.checks ? fmt(item.checks) + " 次基础检查，只验证样例输入。" : "暂无单独验证这一项的样例。";
      case "recordings": return historicalChecks(row, item);
      case "components": {
        const run = measuredScope(row, "components");
        if (row.retest) return retestSummary(row.retest);
        if (run && row.localHttpRecheck && run.runs === 1)
          return "使用本地 HTTP 服务复测相同的 " + fmt(run.protected_tests) + " 项。原环境的测试结果单独保留。";
        if (run) return "局部测试累计记录 " + fmt(run.protected_tests) + " 条。关闭防护时失败 " + fmt(run.baseline_failed)
          + " 项，开启后失败 " + fmt(run.protected_failed) + " 项。";
        const unfinished = row.attempts.find((a) => a.scope === "components" && a.state !== "collecting");
        if (unfinished?.verdict === "baseline-too-small") return "关闭防护时通过的测试数量不足，暂时无法对比。";
        if (unfinished) return "最近的局部测试没有可核实的完整对比记录。";
        return item.checks ? fmt(item.checks) + " 次单项检查，未运行完整应用。" : "暂无局部测试记录。";
      }
      case "full": {
        if (row.goal === "vulnerabilities") return row.has_full ? "以本版完整测试的实际结果为准。" : "暂时缺少完整测试结果。";
        const run = row.attempts.find((a) => a.scope === "full" && a.selected);
        if (!run && item.status === "review") return "最近的完整测试还没有可核实的对比记录。";
        return run ? "关闭防护 " + fmt(run.baseline_tests) + " 项，开启防护 " + fmt(run.protected_tests) + " 项。"
          : "尚未完成同一应用开关防护的完整对比。";
      }
      default: return "";
    }
  }
  function recentChecks(row) {
    const checks = row.checksByQuestion || (row.latestCheck ? [row.latestCheck] : []);
    if (!checks.length) return "";
    const questions = { rule: "规则判断", decision: "按历史数据核对策略", component: "局部功能",
      behavior: "应用行为", detection: "实际检出", prevention: "实际拦截" };
    const outcomes = { passed: "符合预期", changed: "有差异", needs_evidence: "待核实", collect_first: "待采集" };
    const items = checks.map((check) => {
      const { question, result, stage, stage_status: state, case_count: count } = check;
      const title = [questions[question], check.rule].filter(Boolean).join(" · ");
      let evidence = stageNames[stage];
      if (!stage) evidence = "需要先完成一次完整测试";
      else if (state === "no-input") evidence = "缺少" + evidence + "记录";
      else if (state === "unknown") evidence += "结果待核对";
      else if (question === "behavior" && stage === "components" && result === "needs_evidence")
        evidence = "局部结果一致，还缺完整对比";
      else if (stage === "full") evidence = "核对本版完整测试记录";
      const time = !stage ? "" : count > 1 ? "本批 " + fmt(count) + " 个场景共用 " + fmt(check.seconds) + " 秒"
        : count === 1 ? "本次检查用时 " + fmt(check.seconds) + " 秒" : "";
      const detail = [evidence, time, date(check.checked_utc)].filter(Boolean).join(" · ");
      const tone = result === "passed" ? "equal" : result === "changed" ? "changed" : "pending";
      return `<li><div><b>${E(title)}</b><p>${E(detail)}</p></div>${flag(tone, outcomes[result])}</li>`;
    }).join("");
    return fold("recent", "最近的离线检查 · " + fmt(checks.length) + " 项", `<ul class="checks">${items}</ul>`);
  }
  function verification(row) {
    const original = {
      collected: row.has_full ? "本版已有完整测试记录。" : "可复用过去保存的数据，仍需本版完整测试。", different: "已有旧记录，但测试内容发生过变化。",
      setup: "安装或授权步骤没有完成，仍缺少测试数据。", incomplete: "以前的完整测试未通过，记录可用于排查。",
      missing: "缺少完整记录。首次测试需要走完整流程并保存数据。",
    }[row.collection];
    const plan = row.stages.map((s) =>
      `<li><div><b>${E(stageNames[s.stage])}</b><p>${E(stageText(row, s))}</p></div>${flag(s.status)}</li>`).join("");
    const attempts = row.attempts.map((a) => {
      const label = row.goal === "applications" ? (a.scope === "full" ? "完整" : "局部") : "场景";
      const result = a.state === "collecting" ? "尚未完成" : a.verdict === "baseline-too-small" ? vnames[a.verdict] : !a.verified ? "未核实" :
        vnames[a.verdict] || statusNames[a.verdict] || "待核对";
      const exits = a.commandExits;
      const detail = exits ? `（退出码，关闭防护 ${exits.baseline}，开启防护 ${exits.protected}）` : "";
      return `<li><time>${E(a.started ? date(a.started) : "时间未知")}</time><span>${label}</span><span>${E(result + detail)}</span></li>`;
    }).join("");
    const actions = [
      row.goal === "applications" ? chip("apps", row.product, "应用测试明细") : "",
      layerReport()?.rows[row.id] ? chip("layers", row.id, "离线检查明细") : "",
      ...cves(row).filter((id) => D.targets[id]).map((id) => chip("vulns", id, id + " 测试清单")),
    ].join("");
    return `<section class="reading-section">
      ${subheading("test", "测试记录")}
      ${note(original)}
      ${fold("checks", "各项检查结果", `<ol class="checks">${plan}</ol>`)}
      ${recentChecks(row)}
      ${fold("attempts", "本版测试记录 · " + fmt(row.attempts.length) + " 次", attempts ? `<ul class="attempts">${attempts}</ul>` : "")}
      ${actions ? `<div class="goal-actions">${actions}</div>` : ""}
    </section>`;
  }
  function headline(row) {
    let caption = "", status = "";
    if (goal === "rules") {
      caption = [scope[row.scope], method[row.method]].filter(Boolean).join(" · ");
      status = title(row) === row.id ? "" : `<span class="rule-id">${E(row.id)}</span>`;
    } else {
      caption = [goal === "vulnerabilities" && appName(row.product), goal === "vulnerabilities" && cves(row)[0],
        row.runtime && "Java " + row.runtime].filter(Boolean).join(" · ");
      status = resultFlag(row);
    }
    return `<div class="entity-head">
      ${caption ? `<div class="entity-meta">${E(caption)}</div>` : ""}
      <div class="entity-title"><h2 id="currentTitle" tabindex="-1">${E(title(row))}</h2>${status}</div>
      ${tagList(row)}
    </div>`;
  }
  function readingBar(position) {
    const prev = position > 0, next = position >= 0 && position < visible.length - 1;
    const totals = snapshot.totals[goal];
    const heading = goal === "vulnerabilities" && totals ? `${fmt(totals.cves)} 个 CVE 的统计说明`
      : goal === "applications" ? "应用对比范围" : "如何区分记录来源";
    return `<div class="reading-bar">
      <button data-return="list" aria-label="返回结果列表">${icon("list")} 列表</button>
      ${originLabel ? `<button data-return="back">${icon("left")}<span>返回 ${E(originLabel)}</span></button>` : ""}
      ${!originLabel ? `<details class="guide" data-fold="summary"><summary>${icon("info")}${heading}</summary>
        <p id="goalSummary">${E(overviewText())}</p></details>` : ""}
      <span class="position">${position < 0 ? "不在当前筛选结果中" : fmt(position + 1) + " / " + fmt(visible.length)}</span>
      <button data-step="-1" aria-label="上一项" ${prev ? "" : "disabled"}>${icon("back")}</button>
      <button data-step="1" aria-label="下一项" ${next ? "" : "disabled"}>${icon("forward")}</button>
      <button data-copy title="复制链接" aria-label="复制链接">${icon("link")}<span>复制链接</span></button>
    </div>`;
  }
  function detail(row) {
    if (!row || row.goal !== goal) {
      const unavailable = !!current().id;
      const label = unavailable ? "当前数据中找不到这条记录" : "没有匹配的结果";
      return `<div class="empty-goal">${icon("search")}<h2>${label}</h2>
        ${note(unavailable ? "可以返回列表查看本版记录。" : "请尝试缩短关键词或减少筛选条件。")}
        <button class="action" data-clear>${unavailable ? "查看列表" : "清空筛选"}</button></div>`;
    }
    const pos = visible.indexOf(row);
    const excluded = pos < 0 ? `<div class="excluded">这条记录不在上次的筛选结果中。<button data-show-all>显示全部</button></div>` : "";
    return `${readingBar(pos)}<article class="reading-body">${excluded}${headline(row)}
      ${goal === "rules" ? ruleView(row) : (goal === "applications" ? application(row) : investigation(row)) + verification(row)}
      <p class="goal-summary">${E(overviewText())}</p></article>`;
  }


  // Leave unchanged DOM in place during polling. Native disclosure, keyboard
  // focus, text selections and code scroll positions then survive a refresh.
  const rendered = new WeakMap();
  function update(id, html) {
    const node = $(id);
    if (rendered.get(node) === html) return false;
    const focusable = "a, button, summary, pre";
    const focused = node.contains(document.activeElement) ? [...node.querySelectorAll(focusable)].indexOf(document.activeElement) : -1;
    node.innerHTML = html;
    rendered.set(node, html);
    if (focused >= 0) node.querySelectorAll(focusable)[focused]?.focus({ preventScroll: true });
    return true;
  }
  function options(id, choices, value) {
    update(id, Object.entries(choices).map(([k, label]) =>
      `<option value="${E(k)}">${E(label)}</option>`).join(""));
    $(id).value = value;
  }
  function controls() {
    const v = current(), spec = goals[goal];
    update("goalCards", cards());
    const search = $("goalSearch");
    if (search.value !== v.q) search.value = v.q;
    search.placeholder = "搜索 CVE、产品、规则或漏洞类型";
    search.setAttribute("aria-label", search.placeholder);
    const query = terms();
    update("searchScopes", v.q.trim() ? Object.entries(goals).map(([key, info]) => {
      const count = lists[key].filter((r) => textMatch(r, query)).length;
      return `<button data-search-goal="${key}" aria-pressed="${key === goal}">${info.short} <b>${fmt(count)}</b></button>`;
    }).join("") : "");
    options("goalFilter", filters(), v.filter);
    options("goalGroup", groups(), v.group);
    options("goalSort", sorting(), v.sort);
    $("goalGroup").setAttribute("aria-label", { rules: "筛选判断方式", vulnerabilities: "筛选产品", applications: "筛选 Java 版本" }[goal]);
    $("goalFilter").setAttribute("aria-label", goal === "rules" ? "筛选规则关联和范围" : "筛选验证结果");
    $("goalSort").previousElementSibling.innerHTML = icon("sort") + E(sorting()[v.sort]) + icon("down");
    const canTag = lists[goal].some((row) => row.tags.length);
    $("tagToggle").hidden = !canTag;
    update("tagToggle", icon("tag") + "标签" + (v.tags.length ? ` <b>${v.tags.length}</b>` : ""));
    update("activeFilters", v.tags.map((id) =>
      `<button data-tag="${E(id)}" aria-label="移除${E(tagName(id))}">${E(tagName(id))}${icon("close")}</button>`).join(""));
    $("goalBoard").dataset.pane = v.detail ? "detail" : "list";
    const filtered = v.filter !== "all" || v.group || v.tags.length;
    const count = (filtered && v.q.trim() ? "筛选后 " : "") + fmt(visible.length) + " " + spec.unit;
    if ($("treeHeading").textContent !== count) $("treeHeading").textContent = count;
    $("clearFilters").hidden = !v.q && v.filter === "all" && !v.group && !v.tags.length;
  }
  function revealSelection() {
    const list = $("goalTree"), target = list.querySelector('[aria-current="true"]');
    if (!target || !list.clientHeight) return;
    const a = list.getBoundingClientRect(), b = target.getBoundingClientRect();
    if (b.top < a.top || b.bottom > a.bottom) list.scrollTop += b.top - a.top - (a.height - b.height) / 2;
  }
  function alternatives() {
    const query = terms();
    const suggestions = Object.entries(goals).filter(([key]) => current().q.trim() && key !== goal).map(([key, info]) => {
      const matches = lists[key].filter((row) => textMatch(row, query));
      if (!matches.length) return "";
      const action = matches.length === 1 ? link(matches[0], E(shortTitle(matches[0])), "jump-link")
        : `<button data-search-goal="${key}">查看 ${fmt(matches.length)} ${info.unit}${icon("forward")}</button>`;
      return `<div><span>${info.title}</span>${action}</div>`;
    }).join("");
    return `<div class="empty-goal">${icon("search")}<p>没有匹配的${goals[goal].short}</p>
      ${suggestions ? `<div class="suggestions-list">${suggestions}</div>` : ""}
      <button class="action" data-clear>清空筛选</button></div>`;
  }
  function paint() {
    index();
    const v = current();
    if (!Object.hasOwn(filters(), v.filter)) v.filter = "all";
    if (!Object.hasOwn(groups(), v.group)) v.group = "";
    if (!Object.hasOwn(sorting(), v.sort)) v.sort = "";
    v.tags = v.tags.filter((id) => Object.hasOwn(tags(), id));
    visible = results();
    if (!v.id) v.id = visible[0]?.id || "";
    const warnings = [...(stale ? ["连接中断，显示上次成功更新的结果。"] : []), ...D.warnings];
    update("goalNotice", warnings.map((s) => `<p>${icon("warning")}${E(s)}</p>`).join(""));
    const running = [...lists.applications, ...lists.vulnerabilities].filter((r) => r.running);
    $("activity").hidden = false;
    $("activity").querySelector("summary").innerHTML = icon("pulse") + "测试进度" +
      (running.length ? `<b>${fmt(running.length)}</b>` : "") + icon("down");
    update("goalRunning", running.map((r) => `<button data-activity="${E(r.id)}">${E(shortTitle(r))}
      <span>${E(activity[r.running])}</span></button>`).join("") || "当前没有正在运行的测试");
    controls();
    const list = $("goalTree"), panel = $("goalDetail");
    list.setAttribute("role", visible.length ? "listbox" : "group");
    const selectionChanged = panel.dataset.case !== v.id;
    const markup = visible.map(result).join("") || alternatives();
    update("goalTree", markup);
    list.scrollTop = v.listY;
    if (selectionChanged) revealSelection();
    const row = rows.get(v.id);
    update("goalDetail", detail(row));
    if ($("currentTitle")) panel.setAttribute("aria-labelledby", "currentTitle");
    else panel.removeAttribute("aria-labelledby");
    panel.dataset.case = v.id;
    for (const d of panel.querySelectorAll("details")) d.open = v.opened.includes(d.dataset.fold);
    panel.scrollTop = v.detailY;
    document.title = (row && (v.detail || !mobile.matches) ? title(row) + " · " : "") + goals[goal].title + " · OhMyRASP";
    if ($("tagPicker").open) drawTags();
  }
  function toggle(ids, id) {
    return ids.includes(id) ? ids.filter((value) => value !== id) : [...ids, id];
  }
  function drawTags() {
    const list = candidates(), available = lists[goal].flatMap((r) => r.tags);
    const selected = withTags(list, draft);
    const query = simplify($("tagSearch").value.trim());
    const groups = tagGroups(uniq(available));
    const order = ["漏洞类型", "判断依据", "适用范围", "检查位置", "Java 版本"];
    const names = [...groups.keys()].sort((a, b) => order.indexOf(a) - order.indexOf(b));
    const group = names.includes($("tagGroup").value) ? $("tagGroup").value : "";
    options("tagGroup", { "": "全部分类", ...Object.fromEntries(names.map((name) => [name, name])) }, group);
    $("tagGroup").hidden = names.length < 2;
    const markup = names.map((name) => {
      if (group && name !== group) return "";
      const ids = groups.get(name).filter((id) => words(id, tagName(id), name).includes(query));
      if (!ids.length) return "";
      // Facet counts respect other groups while allowing a second choice in this group.
      const pool = withTags(list, draft.filter((id) => groupName(id) !== name));
      const counts = new Map(ids.map((id) => [id, pool.filter((row) => row.tags.includes(id)).length]));
      const entries = ids.sort((a, b) => compare(tagName(a), tagName(b)));
      return `<fieldset><legend>${E(name)}</legend>${entries.map((id) =>
        tagButton(id, draft.includes(id), counts.get(id))).join("")}</fieldset>`;
    }).join("");
    update("goalTags", markup || note("没有匹配的标签。"));
    $("clearTags").disabled = !draft.length;
    $("clearTags").textContent = draft.length ? "清空标签 (" + fmt(draft.length) + ")" : "清空标签";
    $("applyTags").textContent = "查看 " + fmt(selected.length) + " " + goals[goal].unit;
  }
  function filterBy(update, push = true, target = goal) {
    transition(() => {
      goal = target;
      const v = current();
      Object.assign(v, update, { detail: false, listY: 0 });
      const inList = results().some((row) => row.id === v.id);
      if (!inList) Object.assign(v, { id: "", detailY: 0, opened: [] });
      originLabel = "";
    }, push);
  }
  const mobile = matchMedia("(max-width: 800px)");
  function select(row, linked = false, push = true) {
    if (!row) return;
    const previous = rows.get(current().id);
    transition(() => {
      originLabel = linked && previous ? shortTitle(previous) : "";
      choose(row.goal, row.id);
    }, push);
    if (linked || mobile.matches) $("goalDetail").focus({ preventScroll: true });
  }
  function jump(section) {
    const target = section === "source" ? $("goalDetail").querySelector(".source-fold") : $(section);
    if (!target) return;
    if (target.tagName === "DETAILS") target.open = true;
    target.tabIndex = -1;
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: "start" });
  }
  async function copyLink(btn) {
    const url = new URL(location.href);
    const query = params();
    query.delete("view");
    url.hash = query;
    try {
      await navigator.clipboard.writeText(url.href);
      btn.innerHTML = icon("tick") + "<span>已复制</span>";
      btn.setAttribute("aria-label", "已复制");
      setTimeout(() => {
        btn.innerHTML = icon("link") + "<span>复制链接</span>";
        btn.setAttribute("aria-label", "复制链接");
      }, 1500);
    } catch {
      window.prompt("复制当前链接", url.href);
    }
  }
  async function copyCode(btn) {
    const code = btn.closest(".source").querySelector("code");
    try {
      await navigator.clipboard.writeText(code.textContent);
      btn.textContent = "已复制";
    } catch {
      const selection = getSelection(), range = document.createRange();
      range.selectNodeContents(code);
      selection.removeAllRanges();
      selection.addRange(range);
      btn.textContent = "已选中，请复制";
    }
    setTimeout(() => { btn.textContent = "复制片段"; }, 1800);
  }
  function click(e) {
    const btn = e.target.closest("button, a");
    if (!btn || btn.dataset.go) return;
    if (btn.matches("a") && (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey || e.button)) return;
    const { goal: next, scenario, rule, tag, jump: section, step, return: back } = btn.dataset;
    if (next) {
      transition(() => { originLabel = ""; choose(next); });
    } else if (btn.dataset.searchGoal) {
      filterBy({ q: current().q }, true, btn.dataset.searchGoal);
    } else if (rule || scenario) {
      e.preventDefault();
      select(rows.get(rule || scenario), $("goalDetail").contains(btn));
    } else if (step) {
      const pos = visible.findIndex((r) => r.id === current().id);
      select(visible[pos + Number(step)]);
      $("goalDetail").querySelector(`button[data-step="${step}"]:enabled`)?.focus({ preventScroll: true });
    } else if (tag) {
      filterBy({ tags: toggle(current().tags, tag) });
    } else if (btn.id === "clearFilters" || btn.hasAttribute("data-clear")) {
      filterBy(blank());
      $("goalSearch").focus();
    } else if (btn.hasAttribute("data-show-all")) {
      transition(() => {
        const v = current();
        Object.assign(v, { q: "", filter: "all", group: "", tags: [] });
        originLabel = "";
      });
      revealSelection();
    } else if (back === "back") {
      history.back();
    } else if (back === "list") {
      transition(() => { current().detail = false; originLabel = ""; });
      revealSelection();
      $("goalTree").querySelector('[tabindex="0"]')?.focus({ preventScroll: true });
    } else if (btn.hasAttribute("data-copy")) copyLink(btn);
    else if (section) jump(section);
  }
  function keydown(e) {
    if (tab !== "overview" || $("tagPicker").open || e.ctrlKey || e.metaKey || e.altKey || e.isComposing) return;
    if (e.key === "/" && e.target !== $("goalSearch")) {
      e.preventDefault();
      if (mobile.matches && current().detail) transition(() => { current().detail = false; });
      $("goalSearch").focus();
      $("goalSearch").select();
      return;
    }
    const search = e.target === $("goalSearch");
    if (!search && !e.target.closest("#goalTree")) return;
    if (search && e.key !== "ArrowDown" && e.key !== "Enter") return;
    const position = [...$("goalTree").children].indexOf(e.target);
    const keys = { ArrowUp: position - 1, ArrowDown: position + 1, Home: 0, End: visible.length - 1 };
    if (!search && !Object.hasOwn(keys, e.key)) return;
    e.preventDefault();
    const i = search ? 0 : Math.min(visible.length - 1, Math.max(0, keys[e.key]));
    const entry = visible[i];
    if (!entry) return;
    if (search && e.key === "Enter") {
      select(entry);
      $("goalDetail").focus({ preventScroll: true });
    } else {
      if (!mobile.matches && current().id !== entry.id) select(entry, false, false);
      $("goalTree").children[i]?.focus();
    }
  }
  function init() {
    $("goalBoard").addEventListener("click", click);
    document.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-copy-code]");
      if (btn) copyCode(btn);
    });
    $("goalSearch").oninput = (e) => { if (!e.isComposing) filterBy({ q: e.target.value }, false); };
    $("goalSearch").oncompositionend = (e) => filterBy({ q: e.target.value }, false);
    $("goalFilter").onchange = (e) => filterBy({ filter: e.target.value });
    $("goalGroup").onchange = (e) => filterBy({ group: e.target.value });
    $("goalSort").onchange = (e) => filterBy({ sort: e.target.value });
    $("tagToggle").onclick = () => {
      draft = [...current().tags];
      $("tagContext").textContent = tagContext[goal];
      $("tagSearch").value = "";
      $("tagGroup").value = "";
      drawTags();
      $("tagPicker").showModal();
      $("goalTags").scrollTop = 0;
      $("tagToggle").setAttribute("aria-expanded", "true");
    };
    $("tagPicker").onclose = () => $("tagToggle").setAttribute("aria-expanded", "false");
    $("tagPicker").onclick = (e) => {
      if (e.target !== $("tagPicker")) return;
      const r = e.target.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) $("tagPicker").close();
    };
    $("closeTags").onclick = () => $("tagPicker").close();
    $("tagPicker").onkeydown = (e) => {
      if (e.key === "Escape" && !e.isComposing) { e.preventDefault(); $("tagPicker").close(); }
    };
    $("tagSearch").oninput = $("tagGroup").onchange = () => { drawTags(); $("goalTags").scrollTop = 0; };
    $("goalTags").onclick = (e) => {
      const btn = e.target.closest("[data-tag]");
      if (btn) { draft = toggle(draft, btn.dataset.tag); drawTags(); }
    };
    $("clearTags").onclick = () => { draft = []; drawTags(); };
    $("applyTags").onclick = () => { $("tagPicker").close(); filterBy({ tags: draft }); };
    $("goalRunning").onclick = (e) => {
      const btn = e.target.closest("[data-activity]");
      if (btn) { $("activity").open = false; select(rows.get(btn.dataset.activity)); }
    };
    document.addEventListener("pointerdown", (e) => {
      if (!$("activity").contains(e.target)) $("activity").open = false;
      const guide = $("goalDetail").querySelector(".guide[open]");
      if (guide && !guide.contains(e.target)) guide.open = false;
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && $("activity").open) { $("activity").open = false; $("activity").firstElementChild.focus(); }
      else if (e.key === "Escape" && $("goalDetail").querySelector(".guide[open]")) {
        const guide = $("goalDetail").querySelector(".guide");
        guide.open = false;
        guide.firstElementChild.focus();
      }
      else keydown(e);
    });
    mobile.addEventListener("change", () => {
      if (tab === "overview") { paint(); revealSelection(); }
    });
  }
  return {
    init, paint, readHash, params, remember, choose, explanation, ruleDescription,
    saved: () => ({ goal, views }),
  };
})();
