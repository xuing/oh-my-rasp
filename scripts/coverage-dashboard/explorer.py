"""Relate evidence, operations, rules and advisories without inferring one from another."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
TYPES = HERE / "risk_types.json"
HOOKS = HERE / "hook_points.json"
TAG_GROUPS = {"risk": "漏洞类型", "hook": "检查位置", "method": "判断依据", "scope": "适用范围", "java": "Java 版本"}
METHODS = {"direct": "明确条件", "heuristic": "启发式判断"}
SCOPES = {"specific": "专用规则", "general": "通用规则"}


def populate(db, view, layers):
    hooks = json.loads(HOOKS.read_bytes())
    risks = json.loads(TYPES.read_bytes())
    db.executemany("INSERT INTO tag_groups VALUES(?,?,NULL)", TAG_GROUPS.items())

    def tag(kind, item, label):
        key = kind + "-" + item
        db.execute("INSERT INTO tags VALUES(?,?,?) ON CONFLICT(id) DO NOTHING", (key, kind, label))
        return key

    for ident, item in risks.items():
        key = tag("risk", ident, item["label"])
        proposal = item["idea"]
        db.execute("INSERT INTO risk_types VALUES(?,?,?,?,?)",
                   (key, item["impact"], proposal["title"], proposal["check"], proposal["normal"]))
    methods = {}
    for ident, info in hooks.items():
        key = tag("hook", ident, info["label"])
        db.execute("INSERT INTO hook_points VALUES(?,?,?,?,?)",
                   (ident, key, info["when"], info["fields"], info["limit"]))
        # Recordings of earlier builds can hold names that the agent no longer has.
        for method in info["methods"] + info.get("older_methods", []):
            if method in methods:
                raise ValueError("A hook sample cannot identify two operations")
            methods[method] = ident
    assigned = {}
    for rule, detail in view.get("checkFacts", {}).items():
        for kind, labels in (("method", METHODS), ("scope", SCOPES)):
            value = detail[kind]
            db.execute("INSERT INTO rule_tags VALUES(?,?)", (rule, tag(kind, value, labels[value])))
        for risk in detail.get("risks", []):
            db.execute("INSERT INTO rule_tags VALUES(?,?)", (rule, "risk-" + risk))
        hook = view.get("rules", {}).get(rule, {}).get("hook")
        if hook in hooks:
            db.execute("INSERT INTO rule_hooks VALUES(?,?)", (rule, hook))
            db.execute("INSERT INTO rule_tags VALUES(?,?)", (rule, "hook-" + hook))
            assigned[rule] = hook
    for key, runtime in db.execute("SELECT id,runtime FROM scenarios"):
        if runtime.isdecimal() and len(runtime) < 4:
            db.execute("INSERT INTO scenario_tags VALUES(?,?,?)", (key, tag("java", runtime, "Java " + runtime), "jdk"))
        group = view.get("groups", {}).get(key.removeprefix("advisory-"), {})
        description = group.get("explanation") or {}
        for risk in description.get("risks", []):
            db.execute("INSERT INTO scenario_tags VALUES(?,?,?)", (key, "risk-" + risk, "advisory"))
        for position, step in enumerate(description.get("steps", [])):
            db.execute("INSERT INTO scenario_steps VALUES(?,?,?,?)", (key, position, step["label"], step["text"]))
    # Source mentions and offline decisions are searchable but do not create application hook observations.
    db.execute("""INSERT OR IGNORE INTO scenario_tags
        SELECT l.scenario,t.tag,'related-rule' FROM scenario_rule_links l JOIN rule_tags t USING(rule)
        JOIN tags g ON g.id=t.tag WHERE g.group_id IN ('hook','method','scope')""")
    db.execute("""INSERT OR IGNORE INTO scenario_tags
        SELECT l.scenario,t.tag,'observed-rule' FROM scenario_rule_links l JOIN rule_tags t USING(rule)
        JOIN tags g ON g.id=t.tag JOIN scenarios s ON s.id=l.scenario
        WHERE g.group_id='risk' AND s.goal='applications' AND l.kind IN ('log','block','monitor')""")
    for key, run, scope in db.execute("SELECT scenario,run,scope FROM experiments WHERE selected AND verified"):
        if not key.startswith("app-"):
            continue
        for rule, count in db.execute("""SELECT rule,SUM(occurrences) FROM application_events
                WHERE scenario=? AND run=? AND scope=? AND action IN ('log','block','monitor')
                GROUP BY rule""", (key, run, scope)):
            if rule in assigned and count:
                db.execute("INSERT INTO hook_uses VALUES(?,?,?,?,?,?,?)",
                           (key, run, scope, assigned[rule], rule, "event", count))
        for method, count in layers.get(key, {}).get("samplesByRun", {}).get(run, {}).items():
            if method in methods:
                db.execute("INSERT INTO hook_uses VALUES(?,?,?,?,?,?,?)",
                           (key, run, scope, methods[method], method, "jfr", count))
    db.execute("""INSERT OR IGNORE INTO scenario_tags
        SELECT s.scenario,p.tag,'observed-hook' FROM hook_uses s JOIN hook_points p USING(hook)""")


def project(db, scenarios, rules):
    tags = {key: dict(label=label, group=group) for key, label, group in
            db.execute("SELECT t.id,t.label,g.label FROM tags t JOIN tag_groups g ON g.id=t.group_id ORDER BY t.id")}
    risks = {r["tag"]: r for r in db.execute("SELECT * FROM risk_types")}
    for item in scenarios.values():
        item["tags"] = []
    for key, tag in db.execute("SELECT DISTINCT scenario,tag FROM scenario_tags ORDER BY scenario,tag"):
        scenarios[key]["tags"].append(tag)
    for key, label, text in db.execute("SELECT scenario,label,explanation FROM scenario_steps ORDER BY scenario,position"):
        scenarios[key]["explanation"].setdefault("steps", []).append(dict(label=label, text=text))
    for item in scenarios.values():
        description = item.get("explanation")
        if not description:
            continue
        steps = description.setdefault("steps", [])
        ideas = description["ideas"] = []
        for tag in item["tags"]:
            if tag in risks:
                risk = risks[tag]
                if not steps:
                    steps.append(dict(label="可能的影响", text=risk["impact"]))
                ideas.append(dict(title=risk["proposal"], check=risk["check_text"], normal=risk["normal"]))
    for obj in rules.values():
        obj.update(title=obj["operation"], hook="", steps=[], tags=[], types=[], code=[])
    for name, tag in db.execute("SELECT rule,tag FROM rule_tags ORDER BY rule,tag"):
        rules[name]["tags"].append(tag)
        if tag in risks:
            rules[name]["types"].append(tags[tag]["label"])
    for row in db.execute("SELECT * FROM rule_hooks JOIN hook_points USING(hook)"):
        rules[row["rule"]].update(hook=row["hook"], steps=[
            dict(label="检查时机", text=row["timing"]), dict(label="核对信息", text=row["inputs"]),
            dict(label="判断范围", text=row["limitation"])])
    links = [dict(scenario=k, rule=r, kind=source, count=n) for k,r,source,n in
             db.execute("SELECT * FROM scenario_rule_links ORDER BY scenario,rule,kind")]
    uses = []
    for item in db.execute("""SELECT scenario,hook,operation,origin,SUM(observations) FROM hook_uses
                            GROUP BY scenario,hook,operation,origin ORDER BY hook,scenario,operation"""):
        key, hook, op, origin, count = item
        operation = rules[op]["operation"] if origin == "event" else op
        uses.append(dict(scenario=key, hook=hook, operation=operation, count=count,
                         source="运行日志" if origin == "event" else "JVM 调用栈采样"))
    return dict(tags=tags, links=links, hookUses=uses)
