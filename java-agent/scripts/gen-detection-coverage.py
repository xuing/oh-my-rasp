#!/usr/bin/env python3
"""Generate docs/DETECTION-COVERAGE.md from the agent sources and test suite.

This is the single source of truth for "what OhMyRASP can detect". It is
derived, not written by hand. Re-run it after changing any of:

  * agents/java21/src/main/java/io/ohmyrasp/agent/asm/  (the hook modules and what each says it watches)
  * rules/*.json                 (the rules)
  * rules/cases/*.toml           (the attacks and look-alikes that show a rule at work)
  * probes/*/                    (rules a packaged-agent probe names)
  * acceptance/                  (rules a script names, and the verified scenarios)
  * probes/lines.toml            (the JDKs the probes run the JAR on)

It also owns the "By the numbers" region of the root README.md and
README.zh-CN.md, between these markers (one region per file):

  <!-- BEGIN GENERATED metrics (java-agent/scripts/gen-detection-coverage.py) ... -->
  <!-- END GENERATED metrics -->

A script or a probe may name a rule by an old id; rules/registry.json says which rule that is now.

Hand-written docs must not restate these counts; link to this report instead.

Usage:  python3 scripts/gen-detection-coverage.py [--check]
        --check exits non-zero if any generated output is stale (for CI).
"""
from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path

# The docs checker's tests load this file by path, so the sibling module is not importable by default.
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "probes" / "common"))
import acceptance_scripts  # noqa: E402
import rule_cases  # noqa: E402
import rule_catalogue  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "agents" / "java21" / "src" / "main" / "java" / "io" / "ohmyrasp" / "agent"
ACCEPTANCE = acceptance_scripts.ACCEPTANCE
PROBES = ROOT / "probes"
OUT = ROOT / "docs" / "DETECTION-COVERAGE.md"
REPO = ROOT.parent
FP_REPORT = ROOT / "docs" / "FALSE-POSITIVE-REPORT.md"
VULHUB_LEDGER = REPO / "docs" / "development" / "vulhub-coverage.md"
README_REGIONS = {REPO / "README.md": "en", REPO / "README.zh-CN.md": "zh"}
REGION_SLUG = "metrics"
REGION_BEGIN = (
    f"<!-- BEGIN GENERATED {REGION_SLUG} (java-agent/scripts/gen-detection-coverage.py)"
    " — do not edit between markers -->"
)
REGION_END = f"<!-- END GENERATED {REGION_SLUG} -->"

JDK_ORDER = ["java7-legacy", "java8", "java11", "java17", "java21"]


def hook_modules() -> dict[str, str]:
    """Each module that HookRegistry installs -> what its class says it watches."""
    asm = AGENT / "asm"
    found = {}
    for name in re.findall(r"new ([A-Za-z0-9]+HookModule)\(", (asm / "HookRegistry.java").read_text(encoding="utf-8")):
        text = (asm / f"{name}.java").read_text(encoding="utf-8")
        comment = re.search(r"/\*\*(.*?)\*/\s*(?:public )?final class ", text, re.S)
        if not comment:
            raise SystemExit(f"{name}: the class needs a comment that says what it watches")
        found[name] = " ".join(re.sub(r"^\s*\* ?", "", line).strip() for line in comment.group(1).splitlines()).strip()
        found[name] = re.sub(r"\{@\w+ ([^}]*)\}", r"`\1`", found[name])
    return found


def scripts_that_name_rules() -> dict[str, int]:
    """Rule -> how many runtime and Vulhub acceptance scripts name it, by whatever id."""
    count: dict[str, int] = {}
    for script in acceptance_scripts.runtime_and_vulhub_scripts(ACCEPTANCE):
        for rule in rule_catalogue.asserted(script.read_text(encoding="utf-8", errors="ignore")):
            count[rule] = count.get(rule, 0) + 1
    return count


def probe_checked_rules() -> dict[str, list[str]]:
    """Rule -> the packaged-agent probes whose sources name it as a string literal, by whatever id."""
    names = rule_catalogue.names()
    found: dict[str, set[str]] = {}
    for probe in sorted(p for p in PROBES.iterdir() if (p / "check.py").is_file()):
        for src in (*probe.rglob("*.py"), *probe.rglob("*.java")):
            for name in set(re.findall(r'"(\w+)"', src.read_text(encoding="utf-8"))) & names.keys():
                found.setdefault(names[name], set()).add(probe.name)
    return {name: sorted(probes) for name, probes in sorted(found.items())}


def vulnerability_matrix() -> list[tuple[str, str]]:
    """(target, jdk) for each end-to-end vulhub acceptance scenario."""
    rows: list[tuple[str, str]] = []
    for script in acceptance_scripts.vulhub_scripts(ACCEPTANCE):
        stem = acceptance_scripts.legacy_stem(script)
        jdk = next((j for j in JDK_ORDER if stem.endswith("-" + j)), None)
        if jdk is None:
            # Fall back to the trailing javeNN token.
            m = re.search(r"-(java[0-9a-z\-]+)$", stem)
            jdk = m.group(1) if m else "unknown"
            target = stem[: -(len(jdk) + 1)] if m else stem
        else:
            target = stem[: -(len(jdk) + 1)]
        rows.append((target, jdk))
    return rows


def probed_jdks() -> list[str]:
    """The Java releases the packaged probes run the agent JAR on, oldest first."""
    rows = tomllib.loads((PROBES / "lines.toml").read_text(encoding="utf-8"))["line"]
    return [row["jdk"] for row in rows]


def vulhub_scope() -> tuple[int, int]:
    """(roots, unique CVE tokens) declared by the Vulhub ledger's Source Audit.

    check-vulhub-java-coverage.py verifies those declarations against a Vulhub
    snapshot, so the ledger is the one home for these numbers.
    """
    audit = re.search(r"^## Source Audit\n(.*?)(?=^## |\Z)", VULHUB_LEDGER.read_text(encoding="utf-8"), re.M | re.S)
    if not audit:
        raise SystemExit(f"{VULHUB_LEDGER}: '## Source Audit' section not found")
    text = audit.group(1)
    roots = re.search(r"currently covers\s+(\d+)\s+Vulhub roots", text)
    cves = re.search(r"currently balanced:\s+(\d+)\s+unique Vulhub\s+CVE tokens", text)
    if not roots or not cves:
        raise SystemExit(f"{VULHUB_LEDGER}: Source Audit summary lines not found")
    return int(roots.group(1)), int(cves.group(1))


def fp_overall() -> tuple[int, int, int]:
    """(benign inputs, false positives, categories) from the generated FP report."""
    # The first table under "## Result": header, separator, one row per
    # category, then the **Overall** row.
    result = re.search(r"^## Result\n+((?:\|[^\n]*\n)+)", FP_REPORT.read_text(encoding="utf-8"), re.M)
    if not result:
        raise SystemExit(f"{FP_REPORT}: '## Result' table not found")
    rows = result.group(1).splitlines()[2:]
    overall = re.match(r"^\| \*\*Overall\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \|", rows[-1] if rows else "")
    if not overall:
        raise SystemExit(f"{FP_REPORT}: the Result table does not end with an **Overall** row")
    return int(overall.group(1)), int(overall.group(2)), len(rows) - 1


def rules_table() -> list[str]:
    """Every rule: what it means, and what shows it at work."""
    titles = {rule["canonical_id"]: rule["title"] for rule in
              json.loads((ROOT / "rules" / "registry.json").read_text(encoding="utf-8"))["rules"]}
    texts = rule_catalogue.descriptions()
    cases = {case.file for case in rule_cases.load()}
    probes, scripts = probe_checked_rules(), scripts_that_name_rules()
    lines = ["| Rule | It fires when | Shown by |", "|---|---|---|"]
    for rule in sorted(titles, key=str.lower):
        shown = [f"[cases](../rules/cases/{rule}.toml)"] if rule in cases else []
        shown += [f"[{probe}](../probes/{probe}/)" for probe in probes.get(rule, [])]
        if scripts.get(rule):
            shown.append(f"{scripts[rule]} acceptance script{'s' if scripts[rule] > 1 else ''}")
        lines.append(f"| `{rule}`<br>{titles[rule]} | {texts[rule]} | {', '.join(shown) or '-'} |")
    return lines


def render() -> str:
    modules = hook_modules()
    covered = rule_cases.covered(rule_cases.load())
    matrix = vulnerability_matrix()

    by_jdk: dict[str, list[str]] = {}
    by_app: dict[str, int] = {}
    for target, jdk in matrix:
        by_jdk.setdefault(jdk, []).append(target)
        app = target.split("-")[0]
        by_app[app] = by_app.get(app, 0) + 1

    lines: list[str] = []
    w = lines.append
    w("# OhMyRASP Detection Coverage")
    w("")
    w("> **Generated** by `scripts/gen-detection-coverage.py` — derived from the agent")
    w("> sources and acceptance suite, not written by hand. Re-run after changing hooks,")
    w("> rules, cases or acceptance scripts. `--check` fails CI when this file is stale.")
    w("")
    w("## Summary")
    w("")
    w("| Metric | Count |")
    w("|--------|------:|")
    w(f"| Hook modules (places where the agent watches) | {len(modules)} |")
    w(f"| Rules | {len(rule_catalogue.rule_ids())} |")
    w(f"| Rules that the rule cases show at work | {len(covered)} |")
    w(f"| End-to-end vulnerability acceptance scenarios | {len(matrix)} |")
    w(f"| JDK versions the scenarios run on | {len([j for j in by_jdk if j != 'unknown'])} |")
    w("")

    w("## Where the agent watches")
    w("")
    w("The modules that `HookRegistry` installs. Each adds calls to the methods that carry out one kind of operation.")
    w("")
    w("| Hook module | What it watches |")
    w("|-------------|-----------------|")
    for module, text in modules.items():
        w(f"| `{module}` | {text} |")
    w("")

    w("## Rule scope")
    w("")
    w("A rule is named after what somebody else decided about an operation, so one rule covers every product and library")
    w("in which that can happen. [Rule cases](RULE-CASES.md) run one operation each and check the answer on every tested")
    w("Java version. A [probe](../probes/run.py) runs the packaged agent on one scenario, and an acceptance script runs a")
    w("real application. Stored policies may still use the older names in the [registry](../rules/registry.json).")
    w("")
    lines.extend(rules_table())
    w("")

    w("## Tested vulnerability matrix")
    w("")
    w("End-to-end acceptance scenarios that run a real vulnerable application under")
    w("the agent. Counts by JDK version:")
    w("")
    w("| JDK | Scenarios |")
    w("|-----|----------:|")
    for jdk in JDK_ORDER + [j for j in sorted(by_jdk) if j not in JDK_ORDER]:
        if jdk in by_jdk:
            w(f"| {jdk} | {len(by_jdk[jdk])} |")
    w(f"| **total** | **{len(matrix)}** |")
    w("")
    scripts = acceptance_scripts.vulhub_scripts(ACCEPTANCE)
    boundary = [s for s in scripts if acceptance_scripts.is_boundary(s, ACCEPTANCE)]
    legacy = [s for s in boundary if "legacy" in s.name.lower()]
    w(f"{len(scripts) - len(boundary)} of the {len(matrix)} scripts run the exploit against a JVM the agent supports.")
    w(f"The other {len(boundary)} show a boundary and no block: the {len(legacy)} `java6-legacy` and `java7-legacy`")
    w("scripts show the agent skipping an old JVM, which then runs unprotected, and the setup or licence")
    w("scripts show a payload held behind a setup state.")
    w("")
    w("Top application families by scenario count:")
    w("")
    w("| Application | Scenarios |")
    w("|-------------|----------:|")
    for app, count in sorted(by_app.items(), key=lambda kv: (-kv[1], kv[0]))[:20]:
        w(f"| {app} | {count} |")
    w("")
    w("<details><summary>Full scenario list</summary>")
    w("")
    for jdk in JDK_ORDER + [j for j in sorted(by_jdk) if j not in JDK_ORDER]:
        if jdk not in by_jdk:
            continue
        w(f"### {jdk} ({len(by_jdk[jdk])})")
        w("")
        for target in sorted(by_jdk[jdk]):
            w(f"- {target}")
        w("")
    w("</details>")
    w("")
    return "\n".join(lines) + "\n"


def render_metrics(lang: str) -> str:
    """The README "By the numbers" table, in English or Simplified Chinese."""
    hooks = len(hook_modules())
    rules = len(rule_catalogue.rule_ids())
    covered = len(rule_cases.covered(rule_cases.load()))
    scenarios = len(vulnerability_matrix())
    roots, cves = vulhub_scope()
    inputs, fps, categories = fp_overall()
    jdks = probed_jdks()
    coverage = "[DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md)"
    vulhub = "[vulhub-coverage.md](docs/development/vulhub-coverage.md)"
    fp = "[FALSE-POSITIVE-REPORT.md](java-agent/docs/FALSE-POSITIVE-REPORT.md)"
    agent = "[docs/agent.zh-CN.md](docs/agent.zh-CN.md)" if lang == "zh" else "[docs/agent.md](docs/agent.md)"
    if lang == "zh":
        rows = [
            "| 维度 | 当前状态 | 依据 |",
            "|---|---|---|",
            f"| 插桩位置 | {hooks} 个 ASM hook 模块（`agents/java21`） | {coverage} |",
            f"| 检测规则 | {rules} 条，其中 {covered} 条由规则用例验证：每条都有必须拦下的攻击和必须放行的相似操作 | {coverage} |",
            f"| 漏洞回放矩阵 | {scenarios} 个场景，覆盖 {roots} 个 [Vulhub](https://github.com/vulhub/vulhub) 组件根（追踪 {cves} 个 CVE） | {vulhub} |",
            f"| 正常语料误报率 | {categories} 类共 {inputs} 条真实构造正常输入，`{fps} / {inputs}` 误报 | {fp} |",
            f"| 运行时支持 | JDK 8 及之后的所有版本共用一个 JAR，自动化探针在 JDK {'、'.join(jdks[:-1])} 和 {jdks[-1]} 上运行它；兼容 `javax.servlet` 与 `jakarta.servlet` | {agent} |",
        ]
    else:
        rows = [
            "| Metric | Value | Source |",
            "|---|---|---|",
            f"| Where the agent watches | {hooks} ASM hook modules (`agents/java21`) | {coverage} |",
            f"| Detection rules | {rules}, of which the rule cases show {covered} at work on attacks to stop and on look-alikes to allow | {coverage} |",
            f"| Exploit replay suite | {scenarios} scenarios across {roots} [Vulhub](https://github.com/vulhub/vulhub) roots ({cves} CVEs tracked) | {vulhub} |",
            f"| Benign corpus precision | `{fps} / {inputs}` false positives across {categories} categories | {fp} |",
            f"| Supported JVMs | One JAR for JDK 8 and later (`javax.servlet` & `jakarta.servlet`); probes run it on JDK {', '.join(jdks[:-1])}, and {jdks[-1]} | {agent} |",
        ]
    return "\n".join([REGION_BEGIN, *rows, REGION_END])


def splice_region(text: str, region: str, path: Path) -> str:
    begins, ends = text.count(f"<!-- BEGIN GENERATED {REGION_SLUG} "), text.count(REGION_END)
    if begins != 1 or ends != 1:
        raise SystemExit(
            f"{path}: expected exactly 1 {REGION_SLUG} region, found {begins} BEGIN/{ends} END;"
            " add the BEGIN/END markers once"
        )
    start = text.index(f"<!-- BEGIN GENERATED {REGION_SLUG} ")
    end = text.index(REGION_END)
    if end < start:
        raise SystemExit(f"{path}: the {REGION_SLUG} END marker comes before its BEGIN marker")
    return text[:start] + region + text[end + len(REGION_END):]


def outputs() -> dict[Path, str]:
    out = {OUT: render()}
    for path, lang in README_REGIONS.items():
        out[path] = splice_region(path.read_text(encoding="utf-8"), render_metrics(lang), path)
    return out


def main() -> int:
    files = outputs()
    if "--check" in sys.argv:
        stale = [p for p, c in files.items() if not p.exists() or p.read_text(encoding="utf-8") != c]
        if stale:
            names = ", ".join(str(p.relative_to(REPO)) for p in stale)
            print(f"gen-detection-coverage: stale — {names}. Run"
                  " `python3 java-agent/scripts/gen-detection-coverage.py` and commit the result.", file=sys.stderr)
            return 1
        print(f"gen-detection-coverage: {len(files)} files up to date.")
        return 0
    for path, content in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists() or path.read_text(encoding="utf-8") != content:
            path.write_text(content, encoding="utf-8")
            print(f"wrote {path.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
