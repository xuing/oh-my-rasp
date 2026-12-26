#!/usr/bin/env python3
"""Generate docs/DETECTION-COVERAGE.md from the agent sources and test suite.

This is the single source of truth for the hooks, the rules and their counts.
It is derived, not written by hand. Re-run it after changing any of:

  * agents/java21/src/main/java/io/ohmyrasp/agent/asm/  (the hook modules and what each says it watches)
  * rules/*.json                 (the rules)
  * rules/cases/*.toml           (the attacks and look-alikes that show a rule at work)
  * probes/*/                    (rules a packaged-agent probe names)
  * acceptance/                  (rules a script names, and how many scripts there are)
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
ORDINARY = ROOT / "core" / "src" / "test" / "resources" / "ordinary.txt"
VULHUB_LEDGER = REPO / "docs" / "development" / "vulhub-coverage.md"
README_REGIONS = {REPO / "README.md": "en", REPO / "README.zh-CN.md": "zh"}
REGION_SLUG = "metrics"
REGION_BEGIN = (
    f"<!-- BEGIN GENERATED {REGION_SLUG} (java-agent/scripts/gen-detection-coverage.py)"
    " — do not edit between markers -->"
)
REGION_END = f"<!-- END GENERATED {REGION_SLUG} -->"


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


def scripts_that_name_rules() -> dict[str, list[str]]:
    """Rule -> the runtime and Vulhub acceptance scripts that name it, by whatever id."""
    found: dict[str, list[str]] = {}
    for script in acceptance_scripts.runtime_and_vulhub_scripts(ACCEPTANCE):
        for rule in rule_catalogue.asserted(script.read_text(encoding="utf-8", errors="ignore")):
            found.setdefault(rule, []).append(script.relative_to(ACCEPTANCE).as_posix())
    return {rule: sorted(scripts) for rule, scripts in sorted(found.items())}


def probe_checked_rules() -> dict[str, list[str]]:
    """Rule -> the packaged-agent probes whose sources name it as a string literal, by whatever id."""
    names = rule_catalogue.names()
    found: dict[str, set[str]] = {}
    for probe in sorted(p for p in PROBES.iterdir() if (p / "check.py").is_file()):
        for src in (*probe.rglob("*.py"), *probe.rglob("*.java")):
            for name in set(re.findall(r'"(\w+)"', src.read_text(encoding="utf-8"))) & names.keys():
                found.setdefault(names[name], set()).add(probe.name)
    return {name: sorted(probes) for name, probes in sorted(found.items())}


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


def ordinary_operations() -> int:
    """The operations that OrdinaryTest hands to the judge."""
    lines = ORDINARY.read_text(encoding="utf-8").splitlines()
    return sum(bool(line) and not line.startswith(("#", "== ")) for line in lines)


def rules_table() -> list[str]:
    """Every rule: what it means, and what shows it at work."""
    titles = {rule["canonical_id"]: rule["title"] for rule in
              json.loads((ROOT / "rules" / "registry.json").read_text(encoding="utf-8"))["rules"]}
    texts = rule_catalogue.descriptions()
    cases = {case.rule for case in rule_cases.load()}
    probes, scripts = probe_checked_rules(), scripts_that_name_rules()
    lines = ["| Rule | It fires when | Shown by |", "|---|---|---|"]
    for rule in sorted(titles, key=str.lower):
        shown = [f"[cases](../rules/cases/{rule}.toml)"] if rule in cases else []
        shown += [f"[{probe}](../probes/{probe}/)" for probe in probes.get(rule, [])]
        if scripts.get(rule):
            shown.append(f"[{len(scripts[rule])} acceptance script{'s' if len(scripts[rule]) > 1 else ''}](#{rule.lower()})")
        lines.append(f"| `{rule}`<br>{titles[rule]} | {texts[rule]} | {', '.join(shown) or '-'} |")
    return lines


def render() -> str:
    modules = hook_modules()
    covered = rule_cases.covered(rule_cases.load())
    scripts = acceptance_scripts.vulhub_scripts(ACCEPTANCE)
    boundary = [s for s in scripts if acceptance_scripts.is_boundary(s, ACCEPTANCE)]
    legacy = [s for s in boundary if "legacy" in s.name.lower()]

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
    w(f"| End-to-end vulnerability acceptance scenarios | {len(scripts)} |")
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

    w("## Real applications")
    w("")
    w(f"{len(scripts) - len(boundary)} of the {len(scripts)} acceptance scripts attack a real application on a JVM that the agent supports.")
    w(f"The other {len(boundary)} show a boundary and no block: the {len(legacy)} for Java 6 and 7 show the agent skipping an old JVM,")
    w("which then runs unprotected, and the setup or licence scripts show an attack that the application's own setup holds up.")
    w("")
    for rule, names in scripts_that_name_rules().items():
        w(f"### {rule}")
        w("")
        w(", ".join(f"[{name.removeprefix('vulhub/').removesuffix('.sh')}](../acceptance/{name})" for name in names))
        w("")
    w("A script that stands under two rules accepts either of them, and one that a third rule stops fails.")
    w("The [Vulhub ledger](../../docs/development/vulhub-coverage.md) describes each script. [Known")
    w("vulnerabilities](VULNERABILITIES.md) says for each kind of vulnerability, and for each one that is used in attacks,")
    w("what stops it or why nothing does.")
    return "\n".join(lines) + "\n"


def render_metrics(lang: str) -> str:
    """The README "By the numbers" table, in English or Simplified Chinese."""
    hooks = len(hook_modules())
    rules = len(rule_catalogue.rule_ids())
    covered = len(rule_cases.covered(rule_cases.load()))
    scenarios = len(acceptance_scripts.vulhub_scripts(ACCEPTANCE))
    roots, cves = vulhub_scope()
    benign = sum(case.kind == "benign" for case in rule_cases.load())
    ordinary = ordinary_operations()
    jdks = probed_jdks()
    products = len(list((ACCEPTANCE / "everyday/products").glob("*.py")))
    regression = "[regression.md](docs/development/regression.md)"
    coverage = "[DETECTION-COVERAGE.md](java-agent/docs/DETECTION-COVERAGE.md)"
    vulhub = "[vulhub-coverage.md](docs/development/vulhub-coverage.md)"
    allowed = ("[RULE-CASES.md](java-agent/docs/RULE-CASES.md), "
               "[ordinary.txt](java-agent/core/src/test/resources/ordinary.txt)")
    agent = "[docs/agent.zh-CN.md](docs/agent.zh-CN.md)" if lang == "zh" else "[docs/agent.md](docs/agent.md)"
    if lang == "zh":
        rows = [
            "| 维度 | 当前状态 | 依据 |",
            "|---|---|---|",
            f"| 插桩位置 | {hooks} 个 ASM hook 模块（`agents/java21`） | {coverage} |",
            f"| 检测规则 | {rules} 条，其中 {covered} 条由规则用例验证：每条都有必须拦下的攻击和必须放行的相似操作 | {coverage} |",
            f"| 漏洞回放矩阵 | {scenarios} 个场景，覆盖 {roots} 个 [Vulhub](https://github.com/vulhub/vulhub) 组件根（追踪 {cves} 个 CVE） | {vulhub} |",
            f"| 必须放行的正常操作 | 每个受测 JDK 上运行 {benign} 个规则用例，单元测试里再判断 {ordinary} 个操作；拦下任何一个，测试就失败 | {allowed} |",
            f"| 必须不受影响的真实产品 | {products} 个，按人们日常的用法使用，同时有陌生人在同一台服务器上输入各种文字 | {regression} |",
            f"| 运行时支持 | JDK 8 及之后的所有版本共用一个 JAR，自动化探针在 JDK {'、'.join(jdks[:-1])} 和 {jdks[-1]} 上运行它；兼容 `javax.servlet` 与 `jakarta.servlet` | {agent} |",
        ]
    else:
        rows = [
            "| Metric | Value | Source |",
            "|---|---|---|",
            f"| Where the agent watches | {hooks} ASM hook modules (`agents/java21`) | {coverage} |",
            f"| Detection rules | {rules}, of which the rule cases show {covered} at work on attacks to stop and on look-alikes to allow | {coverage} |",
            f"| Exploit replay suite | {scenarios} scenarios across {roots} [Vulhub](https://github.com/vulhub/vulhub) roots ({cves} CVEs tracked) | {vulhub} |",
            f"| Ordinary use that must pass | {benign} rule cases on every tested JDK and {ordinary} more operations in the unit tests; stopping one fails the test | {allowed} |",
            f"| Real products that must work as before | {products}, used as people do every day while strangers type into the same server | {regression} |",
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
