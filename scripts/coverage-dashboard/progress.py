#!/usr/bin/env python3
"""Read the current dashboard's SQL results in the terminal. The database is opened read-only."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

import progress_store

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import project_storage

TITLES = {"vulnerabilities": "漏洞防护", "applications": "正常应用"}
STAGES = {"examples": "基础样例", "recordings": "历史数据", "components": "局部测试", "full": "完整测试"}
RESULTS = {"matched": "结果一致", "blocked_unexpected": "有拦截，待核实", "changed": "有差异",
           "pending": "待验证", "failed": "测试失败", "review": "待核对", "baseline": "关闭防护时失败",
           "blocked": "已拦截", "detected": "已检出", "missed": "未检出", "equal": "符合预期",
           "no-input": "缺少数据", "unknown": "待核对"}


def alert_details(row, rule):
    for context in row.get("alertContexts", []):
        if context["rule"] == rule:
            yield "      " + context["label"]
    for item in row.get("alertReasons", []):
        if item["rule"] == rule:
            scope = "（局部测试）" if item["scope"] == "components" else ""
            yield f"      {item['title']} · {item['count']} 次{scope}　{item['reason']}"


def elapsed(seconds):
    if seconds < 60:
        return f"{seconds:g} 秒"
    minutes, remainder = divmod(int(seconds + 0.5), 60)
    return f"{minutes} 分 {remainder} 秒" if remainder else f"{minutes} 分"


def tree(rows, descriptions=None):
    for row in rows:
        state = RESULTS.get(row["status"], "待核对")
        if row["status"] == "matched" and row.get("has_partial") and not row.get("has_full"):
            state = "局部结果一致"
        title = row["product"] if row["title"] == row["product"] else row["product"] + " · " + row["title"]
        yield "  " + title + "  " + state + ("  " + row["next_step"] if row["next_step"] else "")
        if row["note"]:
            yield "    " + row["note"]
        if counts := row.get("retest"):
            yield (f"    交接时关闭防护通过 {counts['original_passed']:,} 项，按测试名称去重后已复测 {counts['paired']:,} 项，"
                   f"两组都通过 {counts['passed_both']:,} 项，开启后失败 {counts['regressions']:,} 项，"
                   f"尚缺成对结果 {counts['not_retested']:,} 项。")
        if row.get("inputChecks"):
            yield f"    用保存的输入测试识别规则 {row['inputChecks']} 次。"
            if row.get("inputOverlap") == 0:
                yield "    历史输入只用于复查其他规则，未测到脚本提及的规则。"
            elif row.get("inputOverlap"):
                listed = {item["rule"] for item in row["rules"] if item["source"] == "script"}
                yield f"    脚本提及 {len(listed)} 条规则，其中 {row['inputOverlap']} 条用历史输入复查过。"
        if row.get("decisionChecks"):
            yield f"    核对命中后的处理策略 {row['decisionChecks']} 次。"
        for attempt in row.get("attempts", []):
            if attempt["selected"] and (codes := attempt.get("commandExits")):
                yield (f"    {STAGES[attempt['scope']]}命令退出码　关闭防护 {codes['baseline']}，"
                       f"开启防护 {codes['protected']}")
            if timing := attempt.get("seconds"):
                scope = STAGES[attempt["scope"]]
                if row.get("localHttpRecheck") and attempt["scope"] == "components":
                    scope = "本地 HTTP 复测" if sum(a["scope"] == "components" and a["selected"]
                                                for a in row["attempts"]) == 1 else "补充测试"
                yield (f"    {scope}用时　关闭防护 {elapsed(timing['baseline'])}，"
                       f"开启防护 {elapsed(timing['protected'])}（含测试容器启动）")
        for failure in row.get("failures", []):
            scope = STAGES[failure["scope"]]
            yield (f"    {scope}　{failure['label']}　"
                   f"关闭防护 {failure['baseline']} 项，开启防护 {failure['protected']} 项")
        for message in row.get("limitations", []):
            yield "    " + message
        if info := row.get("explanation"):
            yield "    " + info["title"] + "　" + info["cause"]
            if descriptions is not None:
                for step in info.get("steps", []):
                    yield "      " + step["label"] + "　" + step["text"]
            for code, cause in info.get("issues", {}).items():
                yield "      " + code + "　" + cause
            yield "    建议修复　" + info["fix"]
        if descriptions:
            for name in sorted({item["rule"] for item in row["rules"]}):
                method = descriptions.get(name)
                if not method:
                    continue
                evidence = {r["source"] for r in row["rules"] if r["rule"] == name}
                origin = ("本版实测" if evidence & {"block", "log"} else
                          "离线检查" if evidence - {"script"} else "仅测试代码中提到")
                yield f"    {method['operation']}　{name}（{origin}）"
                yield "      " + method["signal"]
                yield from alert_details(row, name)
                if actions := row.get("actions", {}).get(name):
                    labels = {"BLOCK": "拦截", "LOG": "仅告警", "MONITOR": "监控", "SUPPRESS": "不记录"}
                    decisions = {k: "或".join(labels[x] for x in items) for k, items in actions.items()}
                    if decisions["request"] == decisions["background"]:
                        yield f"      离线策略检查　有无关联请求都{decisions['request']}。"
                    else:
                        yield f"      离线策略检查　关联到请求时{decisions['request']}，没有关联到请求时{decisions['background']}。"
                yield "      正常对照　" + method["normal"]
        for key, label in (("alertTiming", "完整测试"), ("componentAlertTiming", "局部测试")):
            if timing := row.get(key):
                yield f"    {label}告警　各轮首个测试进程启动前 {timing['before']} 次，启动后 {timing['later']} 次，时间未知 {timing['unknown']} 次"
        for step in row["stages"]:
            yield "    " + STAGES[step["stage"]] + "  " + RESULTS.get(step["status"], "待核对")


def read(path, goal=None, next_only=False, case=None, rule=None, tag=None):
    with closing(sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA application_id").fetchone()[0] != progress_store.DATABASE_ID:
            raise ValueError("不是本项目的测试数据库")
        result = progress_store.project(db)
        metadata = dict(db.execute("SELECT * FROM snapshot").fetchone())
    entries = result["scenarios"]
    keys = result["queue"] if next_only else entries.keys()
    descriptions = result["ruleDetails"]
    if rule and rule not in descriptions:
        raise ValueError("没有找到这条检测规则")
    tags = result["tags"]
    match_tags = {k for k, info in tags.items() if tag in (k, info["label"])}
    if tag and not match_tags:
        raise ValueError("没有找到这个标签")
    rows = [entries[k] for k in keys if (not goal or entries[k]["goal"] == goal)
            and (not case or k == case or case in entries[k]["targets"] or case.upper() in entries[k]["targets"]
                 or case == (entries[k].get("explanation") or {}).get("bulletin"))
            and (not tag or match_tags.intersection(entries[k]["tags"]))
            and (not rule or any(item["rule"] == rule for item in entries[k]["rules"]))]
    if case and not rows:
        raise ValueError("没有匹配的测试")
    names = {r["rule"] for row in rows for r in row["rules"]} if not rule else {rule}
    uses = [item for item in result["hookUses"] if not rule or item["hook"] == descriptions[rule]["hook"]]
    return dict(snapshot=metadata, totals=result["totals"], items=rows, tags=tags,
                ruleDetails={k: descriptions[k] for k in sorted(names) if k in descriptions},
                hookUses=uses)


def rule_summary(result, rule):
    detail = result["ruleDetails"][rule]
    yield detail["title"] + "　" + rule
    yield "  " + "、".join(detail["types"])
    yield "  " + detail["signal"]
    yield "  正常对照　" + detail["normal"]
    if tests := detail.get("tests"):
        yield f"  原有测试 {tests['total']} 项，内容相同 {tests['identical']} 项，已修改 {tests['changed']} 项，缺少 {tests['missing']} 项。"
        if tests["classified"]:
            yield f"  缺少的用例中，有 {tests['classified']} 项单独核对了原始输入、判断顺序和策略，未运行应用。"
        if tests["policy_only"]:
            yield f"  缺少的用例中，有 {tests['policy_only']} 项仅核对了策略。"
    for point in detail["code"]:
        condition = f"（{point['condition']}）" if point.get("condition") else ""
        yield f"  源码{condition}　{point['path']} 第 {point['line']} 至 {point['endLine']} 行"
    for row in result["items"]:
        kinds = {item["source"] for item in row["rules"] if item["rule"] == rule}
        state = ("本版拦截" if "block" in kinds else "本版告警" if "log" in kinds else
                 "本版监控" if "monitor" in kinds else "离线检查" if kinds - {"script"} else "仅测试代码中提到")
        yield f"  {state}　{row['product']}　{row['title'] if row['title'] != row['product'] else ''}".rstrip()
        yield from alert_details(row, rule)
    if result["hookUses"]:
        yield "正常应用经过同类检查位置的记录。这里不推断规则是否命中。"
        for item in result["hookUses"]:
            yield f"  {item['scenario']}　{item['operation']}　{item['source']} {item['count']} 条"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=project_storage.project_path("dashboard") / "progress.sqlite3")
    parser.add_argument("--goal", choices=TITLES)
    parser.add_argument("--case", help="Scenario ID or CVE")
    parser.add_argument("--rule", help="Show linked cases and observed calls at the same kind of hook")
    parser.add_argument("--tag", help="Filter by tag ID or label")
    parser.add_argument("--next", action="store_true", help="List unfinished work first")
    parser.add_argument("--slowest", action="store_true", help="Order applications by total time for both test runs")
    parser.add_argument("--tree", action="store_true", help="Show each test stage")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.slowest:
        if args.goal == "vulnerabilities" or args.rule or args.next:
            parser.error("--slowest sorts application comparisons only")
        args.goal = "applications"
    result = read(args.database, args.goal, args.next, args.case, args.rule, args.tag)
    if args.slowest:
        result["items"].sort(key=lambda row: -row.get("testSeconds", 0))
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
        return
    print("更新时间", result["snapshot"]["updated"])
    if args.rule:
        for line in rule_summary(result, args.rule):
            print(line)
        return
    for goal, title in TITLES.items():
        counts = result["totals"].get(goal)
        if args.case and not any(it["goal"] == goal for it in result["items"]):
            continue
        if not counts or args.goal and args.goal != goal:
            continue
        print(f"{title}　完整测试 {counts['complete']} / {counts['total']}")
        if goal == "applications":
            if counts.get("outputReview"):
                print(f"  另有 {counts['outputReview']} 条测试输出记录在事件文件中找不到，待核对。")
            print(f"  仅局部测试 {counts['partial']}　拦截 {counts['blocks']} 次　告警 {counts['alerts']} 次　结果有差异 {counts['changed']} 个")
            if counts.get("active") or counts.get("queued"):
                print(f"  正在测试 {counts['active']} 个　排队 {counts['queued']} 个")
            if counts.get("before_tests") or counts.get("after_start"):
                print(f"  告警时间　首个已记录的测试进程启动前 {counts['before_tests']} 次，启动后 {counts['after_start']} 次，时间未知 {counts['unknown_time']} 次")
        elif counts["complete"]:
            print(f"  已检测 {counts['detected']}　已拦截 {counts['prevented']}　未检测 {counts['missed']}")
        else:
            print("  还没有当前版本的完整检测记录，无法判断检出率。")
        if goal == "vulnerabilities" and (counts.get("input_cases") or counts.get("decision_cases")):
            print(f"  历史复查　{counts['input_cases']} 个场景用保存的输入测过识别规则，"
                  f"{counts['decision_cases']} 个核对过命中后是告警还是拦截。")
            if counts.get("input_cases") and "input_overlap" in counts:
                print(f"  其中 {counts['input_overlap']} 个场景复查过脚本提及的规则，"
                      f"{counts['input_other']} 个只复查了其他规则，{counts['input_unassigned']} 个缺少对应信息。")
        if goal == "vulnerabilities" and counts.get("cves"):
            print(f"  涉及 {counts['cves']} 个不同的 CVE 编号，{counts['detected_cves']} 个有本版检出记录。")
        rows = [r for r in result["items"] if r["goal"] == goal]
        if args.tree or args.case:
            for line in tree(rows, result["ruleDetails"] if args.case else None):
                print(line)
        elif args.slowest:
            print("  两组测试用时合计，包含测试容器启动")
            for row in rows:
                duration = elapsed(row["testSeconds"]) if "testSeconds" in row else "缺少成对记录"
                scope = "完整对比" if row["has_full"] else "局部测试" if row["has_partial"] else "待测"
                print(f"  {row['product']}　{scope}　{duration}")
        elif args.next or args.tag:
            for r in rows:
                print(" ", r["id"], r["title"], r["next_step"])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, sqlite3.Error) as exc:
        sys.exit(str(exc))
