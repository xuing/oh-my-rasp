#!/usr/bin/env python3
"""Autonomous 4-stage CVE Coverage Loop orchestrator for OhMyRASP.

Closes the Red/Blue/Verifier engineering loop without relying on fragile ad-hoc checklists:
  1. `triage`      — Classify a CVE brief into target hook(s), existing rule and Vulhub
                     coverage, and recommended defense track (hot declarative rule + shared Java).
  2. `mutate`      — Generate deterministic Red-Team semantic payload mutations (URL, double-URL,
                     Unicode escape, HTML entity, case/comment/whitespace, Base64) AND Blue-Team
                     adversarial-benign lookalikes (rich text, docs, short-param collisions, safe
                     equivalents) that MUST incur 0 false positives.
  3. `verify`      — Uncheatable multi-gate Verifier enforcing docs/ratchets/rule-cases/
                     probes/zero-secret checks (plus live multi-JDK FpReport,
                     benign-app-replay, invokedynamic, and rule-cases in --mode standard) and
                     emitting a machine-readable JSON verdict.
  4. `canary-plan` — Emit a staged Go Control Plane policy + `control.json` declarative rule
                     rollout plan (5% -> 25% -> 100% monitor -> 10% -> 100% block) with automated
                     rollback triggers.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "java-agent" / "rules"
VULHUB_ACCEPTANCE_DIR = ROOT / "java-agent" / "acceptance" / "vulhub"

# How the checks begin the line that names a failure; its details follow, indented.
FAILURE_MARKS = ("FAIL ", "FAIL: ", "ERROR: ", "LATE ", "HIDDEN ")

HOOK_KEYWORDS: dict[str, tuple[str, ...]] = {
    "sql": ("sql", "jdbc", "mybatis", "hibernate", "h2", "derby", "select", "union", "query"),
    "command": ("rce", "command", "processbuilder", "runtime.exec", "shell", "bash", "cmd", "exec"),
    "deserialization": ("deserial", "readobject", "fastjson", "xstream", "hessian", "jackson", "gadget", "jndi", "viewstate"),
    "expression": ("ognl", "spel", "el ", "jexl", "mvel", "xpath", "scriptengine", "template", "velocity", "freemarker", "ssti"),
    "ssrf": ("ssrf", "url", "http", "metadata", "169.254", "gopher", "redirect", "proxy"),
    "jndi": ("jndi", "ldap", "rmi", "log4j", "lookup"),
    "readfile": ("readfile", "lfi", "path traversal", "arbitrary file read", "/etc/passwd", "directory"),
    "writefile": ("writefile", "arbitrary file write", "webshell", "jsp", "zip slip", "archive"),
    "fileupload": ("upload", "multipart", "filename"),
    "xxe": ("xxe", "xml", "dtd", "entity", "doctype"),
    "request": ("http", "header", "cookie", "request", "spring", "struts", "tomcat", "filter"),
}


def load_registry() -> dict:
    return json.loads((RULES_DIR / "registry.json").read_text(encoding="utf-8"))


def find_existing_vulhub_scripts(cve_id: str) -> list[str]:
    digits = re.sub(r"^CVE-\d{4}-", "", cve_id.strip().upper())
    if not digits or not digits.isdigit() or not VULHUB_ACCEPTANCE_DIR.is_dir():
        return []
    matches: list[str] = []
    for path in sorted(VULHUB_ACCEPTANCE_DIR.rglob("*.sh")):
        if digits in path.name:
            matches.append(str(path.relative_to(ROOT)))
    return matches


def triage_brief(brief: dict) -> dict:
    cve_id = str(brief.get("cve_id") or "CVE-UNKNOWN").strip().upper()
    title = str(brief.get("title") or "").strip()
    desc = str(brief.get("description") or "").strip()
    explicit_hook = str(brief.get("hook") or brief.get("sink_type") or "").strip().lower()
    haystack = " ".join(
        [
            title,
            desc,
            explicit_hook,
            str(brief.get("affected_package") or ""),
            " ".join(str(x) for x in brief.get("payload_samples", [])),
            " ".join(str(x) for x in brief.get("stack_hints", [])),
        ]
    ).lower()

    matched_hooks: list[str] = []
    if explicit_hook in HOOK_KEYWORDS:
        matched_hooks.append(explicit_hook)
    for hook, keywords in HOOK_KEYWORDS.items():
        if hook in matched_hooks:
            continue
        if any(kw in haystack for kw in keywords):
            matched_hooks.append(hook)
    if not matched_hooks:
        matched_hooks = ["request"]

    primary_hook = matched_hooks[0]
    registry = load_registry()
    candidate_rules: list[str] = []
    for entry in registry.get("rules", []):
        if isinstance(entry, dict) and str(entry.get("hook", "")).lower() == primary_hook:
            cid = str(entry.get("canonical_id") or "").strip()
            if cid:
                candidate_rules.append(cid)

    vulhub_scripts = find_existing_vulhub_scripts(cve_id)
    has_stack_or_payload = bool(brief.get("stack_hints") or brief.get("payload_samples"))
    recommended_tracks = ["shared_java_rule"]
    if has_stack_or_payload:
        recommended_tracks.insert(0, "hot_declarative_rule")

    return {
        "cve_id": cve_id,
        "title": title,
        "primary_hook": primary_hook,
        "candidate_hooks": matched_hooks,
        "existing_rule_count_for_hook": len(candidate_rules),
        "sample_existing_rules": sorted(candidate_rules)[:10],
        "existing_vulhub_acceptance": vulhub_scripts,
        "already_covered_in_vulhub": len(vulhub_scripts) > 0,
        "recommended_tracks": recommended_tracks,
        "implementation_requirement": "Say in java-agent/core what the operation is and which part of it others may not choose; a hook module under java-agent/agents/java21 only reports it. The one JAR runs on JDK 8 and later, so its rule case must pass on every tested JDK.",
    }


def unicode_escape_prefix(text: str) -> str:
    if not text:
        return text
    first = text[0]
    return f"\\u{ord(first):04x}" + text[1:]


def html_entity_encode_sample(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def mutate_brief(brief: dict) -> dict:
    triage = triage_brief(brief)
    hook = triage["primary_hook"]
    raw_samples = [str(s) for s in brief.get("payload_samples", []) if str(s).strip()]
    if not raw_samples:
        raw_samples = ["id;cat /etc/passwd"]

    red_mutations: list[dict] = []
    seen_red: set[tuple[str, str]] = set()

    def add_red(technique: str, payload: str, base_idx: int) -> None:
        key = (technique, payload)
        if payload and key not in seen_red:
            seen_red.add(key)
            red_mutations.append({"technique": technique, "source_index": base_idx, "payload": payload})

    for idx, sample in enumerate(raw_samples):
        add_red("raw", sample, idx)
        add_red("url_encoded", quote(sample, safe=""), idx)
        add_red("double_url_encoded", quote(quote(sample, safe=""), safe=""), idx)
        add_red("json_unicode_escape", unicode_escape_prefix(sample), idx)
        add_red("html_entity_encoded", html_entity_encode_sample(sample), idx)
        add_red("case_swapped", sample.swapcase(), idx)
        add_red("base64_wrapped", base64.b64encode(sample.encode("utf-8")).decode("ascii"), idx)
        if hook == "sql":
            add_red("sql_inline_comment", sample.replace(" ", "/**/"), idx)
        elif hook == "command":
            add_red("shell_ifs_whitespace", sample.replace(" ", "${IFS}"), idx)
        elif hook in ("readfile", "writefile"):
            add_red("dot_slash_obfuscation", sample.replace("../", "..//./"), idx)
        elif hook == "ssrf":
            add_red("uppercase_scheme", re.sub(r"^([a-zA-Z]+)://", lambda m: m.group(1).upper() + "://", sample), idx)

    blue_lookalikes: list[dict] = [
        {
            "category": "cms_markdown_documentation",
            "expect": "allow",
            "payload": f"Security documentation example discussing {triage['cve_id']}: `{raw_samples[0]}`",
        },
        {
            "category": "short_param_collision",
            "expect": "allow",
            "params": {"id": "10", "or": "asc", "in": "us", "en": "true"},
            "payload": "SELECT order_id FROM grid_orders ORDER BY created_at ASC LIMIT 1024",
        },
        {
            "category": "benign_json_note",
            "expect": "allow",
            "payload": json.dumps({"title": f"Advisory {triage['cve_id']}", "summary": "Upgrade dependency and verify tests."}),
        },
        {
            "category": "benign_sink_counterpart",
            "expect": "allow",
            "payload": {
                "sql": "WITH recent AS (SELECT id, total FROM orders WHERE status = 'PAID') SELECT * FROM recent LIMIT 50",
                "command": "printf %s weekly-report-2026",
                "ssrf": "https://api.partner.example.com/v1/rates?currency=EUR",
                "readfile": "/srv/app/reports/2026-summary.csv",
                "writefile": "/var/cache/app/thumbnails/item-42.webp",
                "expression": "#{user.displayName}",
                "deserialization": "com.myapp.dto.OrderDto",
                "jndi": "java:comp/env/jdbc/AppDataSource",
                "xxe": "<order><id>10</id><note>ships &amp; tracks</note></order>",
                "fileupload": "Q2-report-2026.pdf",
                "request": "/api/orders?id=10&sort=created_at",
            }.get(hook, "ordinary benign input"),
        },
    ]

    return {
        "cve_id": triage["cve_id"],
        "primary_hook": hook,
        "red_team_mutations": red_mutations,
        "blue_team_benign_lookalikes": blue_lookalikes,
    }


def report_lines(output: str, last: int) -> list[str]:
    """The last lines of a check's output, after every failure it named further up with that failure's details.

    A check prints which case failed and why, then its totals. The totals alone say that something failed, not what.
    """
    lines = output.splitlines()
    start = max(0, len(lines) - last)
    named: list[str] = []
    in_failure = False
    for line in lines[:start]:
        in_failure = line.startswith(FAILURE_MARKS) or (in_failure and line.startswith("  "))
        if in_failure and len(named) < 60:
            named.append(line)
    return [line for line in named + lines[start:] if line.strip()]


def run_gate(name: str, cmd: list[str]) -> dict:
    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    elapsed = round(time.monotonic() - t0, 2)
    out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return {
        "name": name,
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "seconds": elapsed,
        "tail": report_lines(out, 8),
    }


def verify_loop(mode: str, feedback_dir: Path | None = None, benign_only: bool = False) -> dict:
    gates: list[dict] = [
        run_gate("docs", ["python3", "scripts/check-docs.py"]),
        run_gate("ratchet", ["python3", "scripts/ratchet_baseline.py", "--check"]),
        run_gate("java-size", ["python3", "scripts/check-java-size.py"]),
        run_gate("rule-cases-unit", ["python3", "java-agent/scripts/test_rule_cases.py"]),
        run_gate("probe-registry", ["python3", "-m", "unittest", "discover", "-s", "java-agent/probes", "-p", "test_*.py"]),
    ]

    if feedback_dir is not None and feedback_dir.is_dir():
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import import_feedback as ifb  # noqa: E402

        leaks: list[str] = []
        for path in sorted(feedback_dir.rglob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                leaks.extend(f"{path.name}:{item}" for item in ifb.scan_for_secrets(data))
            except (OSError, json.JSONDecodeError) as err:
                leaks.append(f"{path.name}:parse_error:{err}")
        gates.append({"name": "feedback-secret-scan", "ok": len(leaks) == 0, "leaks": leaks})

    if mode == "standard":
        case_args = ["--benign-only"] if benign_only else []
        gates.extend(
            [
                run_gate("no-invokedynamic", ["python3", "java-agent/scripts/check-dynamic-calls.py", "--check"]),
                run_gate("fp-report", ["bash", "java-agent/scripts/run-fp-report.sh", "--check"]),
                run_gate("benign-app-replay", ["bash", "java-agent/scripts/check-agent.sh", "--line", "java8,java21", "benign-app-replay"]),
                run_gate("rule-cases-jvm", ["bash", "java-agent/scripts/check-agent.sh", "--line", "java8,java21", "rule-cases", *case_args]),
            ]
        )

    all_ok = all(g["ok"] for g in gates)
    return {
        "case_selection": "benign" if benign_only else "all",
        "verdict": "pass" if all_ok else "fail",
        "ok": all_ok,
        "mode": mode,
        "passed": sum(1 for g in gates if g["ok"]),
        "total": len(gates),
        "gates": gates,
    }


def build_canary_plan(brief: dict, rule_id: str | None = None) -> dict:
    triage = triage_brief(brief)
    cve_slug = re.sub(r"[^a-z0-9]+", "_", triage["cve_id"].lower()).strip("_")
    resolved_id = rule_id or f"hot_{cve_slug}_{triage['primary_hook']}"
    samples = [str(s) for s in brief.get("payload_samples", []) if str(s).strip()]
    stacks = [str(s) for s in brief.get("stack_hints", []) if str(s).strip()]

    when: list[dict] = []
    expr_parts: list[str] = []
    if samples:
        when.append({"field": "arg", "op": "contains", "value": samples[0]})
        expr_parts.append(f'arg contains "{samples[0]}"')
    if stacks:
        when.append({"field": "stack", "op": "prefix", "value": stacks[0]})
        expr_parts.append(f'stack.prefix == "{stacks[0]}"')
    when.append({"field": "request.correlated", "op": "equals", "value": "true"})
    expr_parts.append('request.correlated == "true"')

    custom_rule = {
        "id": resolved_id,
        "hook": triage["primary_hook"],
        "action": "log",
        "confidence": 92,
        "message": f"Hot declarative mitigation for {triage['cve_id']}",
        "outside_request": False,
        "when": when,
    }
    policy_rule = {
        "id": resolved_id,
        "name": f"Canary mitigation {triage['cve_id']}",
        "type": "declarative",
        "hook": triage["primary_hook"],
        "action": "log",
        "severity": "high",
        "expression": " && ".join(expr_parts),
        "tags": ["canary", "declarative", triage["cve_id"].lower()],
    }

    return {
        "cve_id": triage["cve_id"],
        "rule_id": resolved_id,
        "hook": triage["primary_hook"],
        "control_json_patch": {"custom_rules": [custom_rule]},
        "control_plane_policy_rule": policy_rule,
        "stages": [
            {"stage": 1, "action": "log", "canary_percent": 5, "soak_hours": 2, "exit_criteria": "0 FP, 0 app errors"},
            {"stage": 2, "action": "log", "canary_percent": 25, "soak_hours": 6, "exit_criteria": "0 FP, p99 overhead <= 5ms"},
            {"stage": 3, "action": "log", "canary_percent": 100, "soak_hours": 24, "exit_criteria": "0 FP across full fleet"},
            {"stage": 4, "action": "block", "canary_percent": 10, "soak_hours": 4, "exit_criteria": "0 unintended blocks"},
            {"stage": 5, "action": "block", "canary_percent": 100, "soak_hours": 0, "exit_criteria": "Full enforcement active"},
        ],
        "rollback_triggers": {
            "fp_count_gt": 0,
            "app_error_delta_gt": 0,
            "p99_overhead_ms_gt": 5.0,
            "rollback_action": "remove rule from custom_rules or demote action to log",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_triage = sub.add_parser("triage", help="Classify CVE brief and map to hooks/rules/Vulhub coverage")
    p_triage.add_argument("--brief", type=Path, required=True)
    p_triage.add_argument("--out", type=Path, default=None)

    p_mutate = sub.add_parser("mutate", help="Generate Red-Team payload mutations and Blue-Team benign lookalikes")
    p_mutate.add_argument("--brief", type=Path, required=True)
    p_mutate.add_argument("--out", type=Path, default=None)

    p_verify = sub.add_parser("verify", help="Run uncheatable multi-gate verifier and emit JSON verdict")
    p_verify.add_argument("--mode", choices=("quick", "standard"), default="quick")
    p_verify.add_argument("--benign-only", action="store_true", help="limit JVM rule replay to benign cases")
    p_verify.add_argument("--feedback-dir", type=Path, default=None)
    p_verify.add_argument("--json-out", type=Path, default=None)

    p_canary = sub.add_parser("canary-plan", help="Emit staged declarative hot-push & canary rollout policy plan")
    p_canary.add_argument("--brief", type=Path, required=True)
    p_canary.add_argument("--rule-id", default=None)
    p_canary.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "triage":
        result = triage_brief(json.loads(args.brief.read_text(encoding="utf-8")))
        out_path = args.out
    elif args.cmd == "mutate":
        result = mutate_brief(json.loads(args.brief.read_text(encoding="utf-8")))
        out_path = args.out
    elif args.cmd == "canary-plan":
        result = build_canary_plan(json.loads(args.brief.read_text(encoding="utf-8")), args.rule_id)
        out_path = args.out
    else:
        result = verify_loop(args.mode, args.feedback_dir, args.benign_only)
        out_path = args.json_out

    rendered = json.dumps(result, indent=2) + "\n"
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    if args.cmd == "verify":
        return 0 if result["ok"] else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
