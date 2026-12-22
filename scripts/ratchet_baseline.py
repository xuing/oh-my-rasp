#!/usr/bin/env python3
"""Shrink-only architectural and quality ratchet gate.

Tracks comment-stripped code bytes on hotspot files (via a string-literal-aware
lexer so URLs and markers inside strings are counted as code, not comments), the
largest source file of tracked directories (a key ending in `/`), plus structural
and report invariants (zero HookRegistry instanceof branches, zero recorded false
positives in FALSE-POSITIVE-REPORT.md, zero unmapped wired rules, and non-growing
cross-engine rule case divergences).

A directory's ceiling is the size one file in it may reach. It is set by hand and
`--prune` leaves it: a directory grows with what the product does, a file should not.

Corpus floors can only increase and ceilings can only decrease. Passing `--against-git-ref REF` checks
for deleted or relaxed bounds relative to `REF`.

Usage:
  python3 scripts/ratchet_baseline.py --check [--against-git-ref REF] [--json PATH]
  python3 scripts/ratchet_baseline.py --prune
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RATCHETS_FILE = Path(__file__).resolve().parent / "ratchets.json"
sys.path.insert(0, str(ROOT / "java-agent" / "scripts"))
import rule_catalogue  # noqa: E402

CODE_BYTES_SUPERSEDED_BY_INVARIANT: dict[str, str] = {
    "java-agent/shared/src/main/java/io/ohmyrasp/agent/backport/BackportHooks.java": "backport_hooks_facade_violations",
    "java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/hook/OhMyRaspHooks.java": "primary_hooks_facade_violations",
}


def _load_agent_rules_module():
    module_name = "_ohmyrasp_check_agent_rules"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, ROOT / "java-agent/scripts/check-agent-rules.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _strip_c_style_comments(text: str, *, blank_strings: bool = False) -> str:
    """Single-pass string-aware comment stripper for Java, Go, Rust, JS/TS, Kotlin.

    Preserves string literals (`"..."`, Java `\"\"\"...\"\"\"`, Go raw `` `...` ``,
    char `'...'`) so `//` or `/*` inside strings (e.g. URLs) are never treated as
    comments. When `blank_strings=True`, string contents are replaced with spaces
    so keyword scans (like `instanceof`) ignore string literals as well.
    """
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # Line comment //
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        # Java triple-quoted text block """ ... """
        if text[i:i + 3] == '"""':
            out.append('"""' if not blank_strings else "   ")
            i += 3
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i:i + 2] if not blank_strings else "  ")
                    i += 2
                elif text[i:i + 3] == '"""':
                    out.append('"""' if not blank_strings else "   ")
                    i += 3
                    break
                else:
                    out.append(text[i] if (not blank_strings or text[i] == "\n") else " ")
                    i += 1
            continue
        # Double-quoted or single-quoted string/char literal
        if ch in ('"', "'"):
            quote = ch
            out.append(quote if not blank_strings else " ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(text[i:i + 2] if not blank_strings else "  ")
                    i += 2
                    continue
                out.append(c if (not blank_strings or c == "\n") else " ")
                i += 1
                if c == quote or c == "\n":
                    break
            continue
        # Go / JS template backtick raw string
        if ch == "`":
            out.append("`" if not blank_strings else " ")
            i += 1
            while i < n:
                c = text[i]
                out.append(c if (not blank_strings or c == "\n") else " ")
                i += 1
                if c == "`":
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_hash_comments(text: str) -> str:
    """String-aware `#` comment stripper for Python/Shell files."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(text[i:i + 2])
                    i += 2
                    continue
                out.append(c)
                i += 1
                if c == quote or c == "\n":
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_comments_to_code_bytes(text: str, suffix: str) -> int:
    """Count UTF-8 bytes after stripping comments and blank lines (string-literal aware)."""
    if suffix in (".java", ".go", ".rs", ".ts", ".tsx", ".js", ".kt"):
        stripped = _strip_c_style_comments(text, blank_strings=False)
    else:
        stripped = _strip_hash_comments(text)
    lines = [line.strip() for line in stripped.splitlines()]
    normalized = "\n".join(line for line in lines if line)
    return len(normalized.encode("utf-8"))


_DIR_SOURCE_SUFFIXES = (".java", ".go", ".rs", ".ts", ".tsx", ".js", ".kt", ".py")


def _is_excluded_from_dir_ratchet(path: Path) -> bool:
    name = path.name
    return (
        name == "tests.rs"
        or name.endswith("_test.go")
        or name.endswith("_test.rs")
        or name.endswith("Test.java")
        or name.startswith("test_")
        or name.endswith(".test.ts")
        or name.endswith(".test.tsx")
        or name.endswith("_gen.go")
        or name.endswith(".gen.ts")
    )


def measure_code_bytes(root: Path, rel_path: str) -> int:
    path = root / rel_path
    if rel_path.endswith("/"):
        if not path.is_dir():
            raise FileNotFoundError(f"ratchet target directory missing: {rel_path}")
        files = sorted(
            p
            for p in path.rglob("*")
            if p.is_file() and p.suffix in _DIR_SOURCE_SUFFIXES and not _is_excluded_from_dir_ratchet(p)
        )
        if not files:
            raise FileNotFoundError(f"ratchet target directory has no source files: {rel_path}")
        return max(strip_comments_to_code_bytes(p.read_text(encoding="utf-8"), p.suffix) for p in files)
    if not path.is_file():
        raise FileNotFoundError(f"ratchet target missing: {rel_path}")
    return strip_comments_to_code_bytes(path.read_text(encoding="utf-8"), path.suffix)


def measure_hook_registry_instanceof(root: Path) -> int:
    path = root / "java-agent/agents/java21/src/main/java/io/ohmyrasp/agent/asm/HookRegistry.java"
    text = _strip_c_style_comments(path.read_text(encoding="utf-8"), blank_strings=True)
    return len(re.findall(r"\binstanceof\b", text))


def fp_report_totals(root: Path) -> tuple[int, int]:
    path = root / "java-agent/docs/FALSE-POSITIVE-REPORT.md"
    text = path.read_text(encoding="utf-8")
    match = re.search(r"\|\s*\*\*Overall\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|", text)
    if not match:
        raise ValueError("could not find Overall row in java-agent/docs/FALSE-POSITIVE-REPORT.md")
    return int(match.group(1)), int(match.group(2))


def measure_rule_cases_divergences(root: Path) -> int:
    path = root / "java-agent/docs/RULE-CASES.md"
    text = path.read_text(encoding="utf-8")
    idx = text.find("## Where the engines differ")
    if idx < 0:
        return 0
    section = text[idx:]
    rows = [
        line for line in section.splitlines()
        if line.startswith("| [")
        or (line.startswith("| ") and not line.startswith(("| Case", "|---", "| Rule")))
    ]
    return len(rows)


def measure_registry_unmapped_primary(root: Path) -> int:
    reg_path = root / "java-agent/rules/registry.json"
    registry = json.loads(reg_path.read_text(encoding="utf-8"))
    mapped: set[str] = set()
    for entry in registry.get("rules", []):
        cid = entry.get("canonical_id")
        if cid:
            mapped.add(cid)
        for alias in entry.get("aliases", []):
            mapped.add(alias)
    if root == ROOT:
        wired = rule_catalogue.wired_primary_ids()
    else:
        primary: set[str] = set()
        not_wired: set[str] = set()
        for name in ("general.json", "product.json"):
            data = json.loads((root / "java-agent/rules" / name).read_text(encoding="utf-8"))
            primary.update(data.get("primary", {}).keys())
            not_wired.update(data.get("not_wired", {}).keys())
        wired = primary - not_wired
    return len(wired - mapped)


def collect_metrics(root: Path, baseline: dict) -> dict[str, int]:
    measured: dict[str, int] = {}
    for rel_path in baseline.get("code_bytes", {}):
        measured[f"code_bytes:{rel_path}"] = measure_code_bytes(root, rel_path)
    invariants = {
        "hook_registry_instanceof": measure_hook_registry_instanceof,
        "fp_report_false_positives": lambda root: fp_report_totals(root)[1],
        "rule_cases_divergences": measure_rule_cases_divergences,
        "registry_unmapped_primary": measure_registry_unmapped_primary,
        "backport_hooks_facade_violations": lambda root: len(_load_agent_rules_module().check_backport_hooks_facade(root / "java-agent")),
        "primary_hooks_facade_violations": lambda root: len(_load_agent_rules_module().check_primary_hooks_facade(root / "java-agent")),
    }
    for key in baseline.get("invariants", {}):
        if key not in invariants:
            raise KeyError(f"unknown ratchet invariant: {key}")
        measured[f"invariant:{key}"] = invariants[key](root)
    for key in baseline.get("floors", {}):
        if key != "fp_report_min_inputs":
            raise KeyError(f"unknown ratchet floor: {key}")
        measured[f"floor:{key}"] = fp_report_totals(root)[0]
    return measured


def evaluate(baseline: dict, measured: dict[str, int]) -> tuple[list[str], list[str]]:
    failures: list[str] = []
    prunable: list[str] = []
    for rel_path, ceiling in baseline.get("code_bytes", {}).items():
        actual = measured[f"code_bytes:{rel_path}"]
        if actual > ceiling:
            failures.append(f"ratchet: {rel_path}: {actual} code_bytes{' in its largest file' if rel_path.endswith('/') else ''} exceeds ceiling {ceiling} (+{actual - ceiling})")
        elif actual < ceiling and not rel_path.endswith("/"):
            prunable.append(f"code_bytes:{rel_path} ({ceiling} -> {actual})")
    for key, ceiling in baseline.get("invariants", {}).items():
        actual = measured[f"invariant:{key}"]
        if actual > ceiling:
            failures.append(f"ratchet: invariant {key}: {actual} exceeds ceiling {ceiling} (+{actual - ceiling})")
        elif actual < ceiling:
            prunable.append(f"invariant:{key} ({ceiling} -> {actual})")
    for key, floor in baseline.get("floors", {}).items():
        actual = measured[f"floor:{key}"]
        if actual < floor:
            failures.append(f"ratchet: {key}: {actual} below floor {floor}")
        elif actual > floor:
            prunable.append(f"floor:{key} ({floor} -> {actual})")
    return failures, prunable


def check_monotonic_against(
    base_baseline: dict,
    candidate_baseline: dict,
    renames: dict[str, str] | None = None,
) -> list[str]:
    """Verify candidate_baseline neither deletes tracked keys nor raises any ceiling vs base_baseline.

    When `renames` maps an old tracked path to a new path detected by `git diff -M`, a renamed
    `code_bytes` key may move to its new path provided the ceiling does not increase.
    """
    violations: list[str] = []
    rename_map = renames or {}
    for section in ("code_bytes", "invariants", "floors"):
        base_map = base_baseline.get(section, {})
        cand_map = candidate_baseline.get(section, {})
        for key, base_ceiling in sorted(base_map.items()):
            cand_key = key
            if cand_key not in cand_map and section == "code_bytes" and key in rename_map:
                renamed = rename_map[key]
                if renamed in cand_map:
                    cand_key = renamed
            if cand_key not in cand_map:
                replacement = CODE_BYTES_SUPERSEDED_BY_INVARIANT.get(key) if section == "code_bytes" else None
                if replacement and candidate_baseline.get("invariants", {}).get(replacement) == 0:
                    continue
                hint = (
                    "; if renamed, ensure git detects the move"
                    if section == "code_bytes" and rename_map is not None
                    else ""
                )
                violations.append(
                    f"ratchet-monotonic: deleted {section} key {key!r} (base bound {base_ceiling}{hint})"
                )
            elif section == "floors":
                if cand_map[cand_key] < base_ceiling:
                    violations.append(f"ratchet-monotonic: lowered {key} floor: {base_ceiling} -> {cand_map[cand_key]}")
            elif cand_map[cand_key] > base_ceiling:
                label = f"{key!r} -> {cand_key!r}" if cand_key != key else repr(key)
                violations.append(
                    f"ratchet-monotonic: raised {section} ceiling for {label}: {base_ceiling} -> {cand_map[cand_key]}"
                )
    return violations


def load_git_renames_against(ref: str, repo_root: Path = ROOT) -> tuple[dict[str, str], str | None]:
    """Return ({old_rel_path: new_rel_path}, error) for files renamed since `ref`."""
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--find-renames", "--diff-filter=R", "--name-status", "-z", ref],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"exit {proc.returncode}"
        return {}, f"ratchet-monotonic: git diff --find-renames against {ref!r} failed: {detail}"
    parts = [p for p in proc.stdout.split("\0") if p]
    renames: dict[str, str] = {}
    i = 0
    while i + 2 < len(parts):
        status, old_path, new_path = parts[i], parts[i + 1], parts[i + 2]
        if status.startswith("R"):
            renames[old_path] = new_path
        i += 3
    return renames, None


def load_baseline_from_git_ref(ref: str, rel_path: str = "scripts/ratchets.json") -> tuple[dict | None, str | None]:
    """Load baseline JSON from git REF. Fails closed when REF itself does not resolve."""
    verify = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    if verify.returncode != 0:
        return None, f"ratchet-monotonic: git ref {ref!r} does not resolve to a valid commit"
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "show", f"{ref}:{rel_path}"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        # Valid historical commit that predates scripts/ratchets.json.
        return None, None
    return json.loads(proc.stdout), None


def prune_baseline(baseline: dict, measured: dict[str, int]) -> tuple[dict, int]:
    """Lower ceilings to current measured values. Never raises any ceiling."""
    updated = {
        "code_bytes": dict(baseline.get("code_bytes", {})),
        "invariants": dict(baseline.get("invariants", {})),
    }
    changed = 0
    for rel_path, ceiling in updated["code_bytes"].items():
        actual = measured[f"code_bytes:{rel_path}"]
        if actual < ceiling and not rel_path.endswith("/"):
            updated["code_bytes"][rel_path] = actual
            changed += 1
    for key, ceiling in updated["invariants"].items():
        actual = measured[f"invariant:{key}"]
        if actual < ceiling:
            updated["invariants"][key] = actual
            changed += 1
    if "floors" in baseline:
        updated["floors"] = dict(baseline["floors"])
        for key, floor in baseline["floors"].items():
            actual = measured[f"floor:{key}"]
            if actual > floor:
                updated["floors"][key] = actual
                changed += 1
    return updated, changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="fail when a metric crosses its ceiling or floor")
    mode.add_argument("--prune", action="store_true", help="tighten ceilings and floors to current measured values")
    parser.add_argument("--baseline", type=Path, default=RATCHETS_FILE, help="path to ratchets.json")
    parser.add_argument("--against-git-ref", help="reject removed or relaxed bounds relative to git REF")
    parser.add_argument("--json", type=Path, help="write structured JSON report to PATH")
    args = parser.parse_args()

    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    measured = collect_metrics(ROOT, baseline)
    failures, prunable = evaluate(baseline, measured)

    if args.against_git_ref:
        rel = str(args.baseline.resolve().relative_to(ROOT.resolve()))
        base_doc, ref_err = load_baseline_from_git_ref(args.against_git_ref, rel)
        if ref_err:
            failures.append(ref_err)
        elif base_doc is not None:
            renames, rename_err = load_git_renames_against(args.against_git_ref)
            if rename_err:
                failures.append(rename_err)
            else:
                failures.extend(check_monotonic_against(base_doc, baseline, renames=renames))

    if args.prune:
        if failures:
            for item in failures:
                print(item, file=sys.stderr)
            print("ratchet: refusing to --prune while bounds are violated", file=sys.stderr)
            return 1
        updated, changed = prune_baseline(baseline, measured)
        if changed:
            args.baseline.write_text(json.dumps(updated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"ratchet: tightened {changed} bound(s) in {args.baseline.relative_to(ROOT)}")
        else:
            print("ratchet: all bounds already tight")
        return 0

    report = {
        "ok": not failures,
        "measured": measured,
        "failures": failures,
        "prunable": prunable,
    }
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    for item in failures:
        print(item, file=sys.stderr)
    if failures:
        print(f"ratchet: {len(failures)} check(s) failed", file=sys.stderr)
        return 1
    extra = f" ({len(prunable)} can tighten via --prune)" if prunable else ""
    print(f"ratchet: {len(measured)} metrics OK{extra}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
