#!/usr/bin/env python3
"""Shrink-only architectural and quality ratchet gate.

Tracks comment-stripped code bytes on hotspot files (via a string-literal-aware
lexer so URLs and markers inside strings are counted as code, not comments) plus
structural and report invariants (zero HookRegistry instanceof branches, zero
recorded false positives in FALSE-POSITIVE-REPORT.md, zero unmapped wired rules,
and non-growing cross-engine rule case divergences).

Ceilings can only move down via `--prune`. Passing `--against-git-ref REF` checks
that no tracked key was deleted and no ceiling was raised relative to `REF`.

Usage:
  python3 scripts/ratchet_baseline.py --check [--against-git-ref REF] [--json PATH]
  python3 scripts/ratchet_baseline.py --prune
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RATCHETS_FILE = Path(__file__).resolve().parent / "ratchets.json"
sys.path.insert(0, str(ROOT / "java-agent" / "scripts"))
import rule_catalogue  # noqa: E402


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


def measure_code_bytes(root: Path, rel_path: str) -> int:
    path = root / rel_path
    if not path.is_file():
        raise FileNotFoundError(f"ratchet target missing: {rel_path}")
    return strip_comments_to_code_bytes(path.read_text(encoding="utf-8"), path.suffix)


def measure_hook_registry_instanceof(root: Path) -> int:
    path = root / "java-agent/agent-jdk25/src/main/java/io/ohmyrasp/agent/asm/HookRegistry.java"
    text = _strip_c_style_comments(path.read_text(encoding="utf-8"), blank_strings=True)
    return len(re.findall(r"\binstanceof\b", text))


def measure_fp_report_false_positives(root: Path) -> int:
    path = root / "java-agent/docs/FALSE-POSITIVE-REPORT.md"
    text = path.read_text(encoding="utf-8")
    match = re.search(r"\|\s*\*\*Overall\*\*\s*\|\s*\*\*\d+\*\*\s*\|\s*\*\*(\d+)\*\*\s*\|", text)
    if not match:
        raise ValueError("could not find Overall row in java-agent/docs/FALSE-POSITIVE-REPORT.md")
    return int(match.group(1))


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
        "fp_report_false_positives": measure_fp_report_false_positives,
        "rule_cases_divergences": measure_rule_cases_divergences,
        "registry_unmapped_primary": measure_registry_unmapped_primary,
    }
    for key in baseline.get("invariants", {}):
        if key not in invariants:
            raise KeyError(f"unknown ratchet invariant: {key}")
        measured[f"invariant:{key}"] = invariants[key](root)
    return measured


def evaluate(baseline: dict, measured: dict[str, int]) -> tuple[list[str], list[str]]:
    failures: list[str] = []
    prunable: list[str] = []
    for rel_path, ceiling in baseline.get("code_bytes", {}).items():
        actual = measured[f"code_bytes:{rel_path}"]
        if actual > ceiling:
            failures.append(f"ratchet: {rel_path}: {actual} code_bytes exceeds ceiling {ceiling} (+{actual - ceiling})")
        elif actual < ceiling:
            prunable.append(f"code_bytes:{rel_path} ({ceiling} -> {actual})")
    for key, ceiling in baseline.get("invariants", {}).items():
        actual = measured[f"invariant:{key}"]
        if actual > ceiling:
            failures.append(f"ratchet: invariant {key}: {actual} exceeds ceiling {ceiling} (+{actual - ceiling})")
        elif actual < ceiling:
            prunable.append(f"invariant:{key} ({ceiling} -> {actual})")
    return failures, prunable


def check_monotonic_against(base_baseline: dict, candidate_baseline: dict) -> list[str]:
    """Verify candidate_baseline neither deletes tracked keys nor raises any ceiling vs base_baseline."""
    violations: list[str] = []
    for section in ("code_bytes", "invariants"):
        base_map = base_baseline.get(section, {})
        cand_map = candidate_baseline.get(section, {})
        for key, base_ceiling in sorted(base_map.items()):
            if key not in cand_map:
                violations.append(f"ratchet-monotonic: deleted {section} key {key!r} (base ceiling {base_ceiling})")
            elif cand_map[key] > base_ceiling:
                violations.append(
                    f"ratchet-monotonic: raised {section} ceiling for {key!r}: {base_ceiling} -> {cand_map[key]}"
                )
    return violations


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
        if actual < ceiling:
            updated["code_bytes"][rel_path] = actual
            changed += 1
    for key, ceiling in updated["invariants"].items():
        actual = measured[f"invariant:{key}"]
        if actual < ceiling:
            updated["invariants"][key] = actual
            changed += 1
    return updated, changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="fail when any metric exceeds its shrink-only ceiling")
    mode.add_argument("--prune", action="store_true", help="lower ceilings to current values (never raises)")
    parser.add_argument("--baseline", type=Path, default=RATCHETS_FILE, help="path to ratchets.json")
    parser.add_argument("--against-git-ref", help="verify baseline did not raise ceilings or delete keys vs git REF")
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
            failures.extend(check_monotonic_against(base_doc, baseline))

    if args.prune:
        if failures:
            for item in failures:
                print(item, file=sys.stderr)
            print("ratchet: refusing to --prune while metrics exceed ceilings", file=sys.stderr)
            return 1
        updated, changed = prune_baseline(baseline, measured)
        if changed:
            args.baseline.write_text(json.dumps(updated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"ratchet: tightened {changed} ceiling(s) in {args.baseline.relative_to(ROOT)}")
        else:
            print("ratchet: all ceilings already tight")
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
        print(f"ratchet: {len(failures)} ceiling(s) exceeded", file=sys.stderr)
        return 1
    extra = f" ({len(prunable)} can tighten via --prune)" if prunable else ""
    print(f"ratchet: {len(measured)} metrics OK{extra}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
