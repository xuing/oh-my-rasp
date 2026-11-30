#!/usr/bin/env python3
"""Generate Java RuleIds from java-agent/rules/registry.json and validate registry invariants.

Single source of truth for canonical rule IDs, hook names, explicit semantically equivalent
aliases, and default_policy membership across the primary and backport Java agents.

Usage:
    python3 java-agent/scripts/gen-rule-registry.py [--check]
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rule_catalogue  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent  # java-agent/
REPO = ROOT.parent
REGISTRY_PATH = ROOT / "rules" / "registry.json"
JAVA_OUT = ROOT / "shared" / "src" / "main" / "java" / "io" / "ohmyrasp" / "agent" / "rules" / "RuleIds.java"

HOOK_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")
ID_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

# Pairs that must NEVER share a canonical ID (distinct detection semantics).
FORBIDDEN_EQUIVALENCES = (
    ("jdbc_derby_code_loading", "sql_derby_code_execution"),
    ("jdbc_h2_code_execution", "sql_h2_code_execution"),
    ("jdbc_h2_init", "sql_h2_code_execution"),
)


def load_registry(path: Path = REGISTRY_PATH) -> list[dict]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError(f"{path}: expected JSON object with a 'rules' array")
    return raw["rules"]


def validate_registry(rules: list[dict] | None = None) -> dict[str, str]:
    """Validate registry entries against rules/general.json, rules/product.json, and backport findings.

    Returns a mapping of ascii-lower(id_or_alias) -> canonical_id.
    """
    if rules is None:
        rules = load_registry()

    wired_primary = rule_catalogue.wired_primary_ids()
    not_wired = set(rule_catalogue.not_wired().keys())
    backport_families = rule_catalogue.backport_families()
    emitted_backport = {name for names in rule_catalogue.backport_findings().values() for name in names}

    canonical_ids: set[str] = set()
    lookup: dict[str, str] = {}
    errors: list[str] = []

    for idx, entry in enumerate(rules):
        if not isinstance(entry, dict):
            errors.append(f"rules[{idx}]: entry must be a JSON object")
            continue
        expected_keys = {"canonical_id", "hook", "aliases", "default_policy"}
        missing = expected_keys - entry.keys()
        extra = entry.keys() - expected_keys
        if missing:
            errors.append(f"rules[{idx}]: missing keys {sorted(missing)}")
            continue
        if extra:
            errors.append(f"rules[{idx}] ({entry.get('canonical_id')}): unexpected keys {sorted(extra)}")

        cid = entry["canonical_id"]
        hook = entry["hook"]
        aliases = entry["aliases"]
        default_policy = entry["default_policy"]

        if not isinstance(cid, str) or not ID_PATTERN.match(cid):
            errors.append(f"rules[{idx}]: invalid canonical_id {cid!r}")
            continue
        if not isinstance(hook, str) or not HOOK_PATTERN.match(hook):
            errors.append(f"{cid}: hook must match {HOOK_PATTERN.pattern}, got {hook!r}")
        if not isinstance(aliases, list) or not all(isinstance(a, str) and ID_PATTERN.match(a) for a in aliases):
            errors.append(f"{cid}: aliases must be a list of valid identifier strings")
            continue
        if not isinstance(default_policy, bool):
            errors.append(f"{cid}: default_policy must be a boolean, got {default_policy!r}")

        if cid in not_wired:
            errors.append(f"{cid}: marked not_wired in general/product catalogue; must not be in registry.json")

        key = cid.lower()
        if key in lookup:
            errors.append(f"{cid}: canonical_id collides with {lookup[key]}")
        else:
            lookup[key] = cid
            canonical_ids.add(cid)

        for alias in aliases:
            akey = alias.lower()
            if akey == key:
                errors.append(f"{cid}: alias {alias!r} duplicates its own canonical_id")
            elif akey in lookup:
                errors.append(f"{cid}: alias {alias!r} collides with {lookup[akey]}")
            else:
                lookup[akey] = cid

    # Every wired primary rule must have its own canonical entry.
    missing_primary = sorted(wired_primary - canonical_ids)
    if missing_primary:
        errors.append(f"wired primary rules missing canonical entries: {missing_primary}")

    # Every canonical entry must belong to wired primary or backport families.
    unknown_canonical = sorted(canonical_ids - (wired_primary | backport_families))
    if unknown_canonical:
        errors.append(f"canonical_ids not in wired primary or backport families: {unknown_canonical}")

    # Every backport family and every emitted backport wire ID must resolve in the registry.
    missing_families = sorted(bf for bf in backport_families if bf.lower() not in lookup)
    if missing_families:
        errors.append(f"backport families missing from registry: {missing_families}")

    missing_emitted = sorted(eid for eid in emitted_backport if eid.lower() not in lookup)
    if missing_emitted:
        errors.append(f"emitted backport rule IDs missing from registry: {missing_emitted}")

    # Semantic separation checks.
    for left, right in FORBIDDEN_EQUIVALENCES:
        lc = lookup.get(left.lower())
        rc = lookup.get(right.lower())
        if lc is not None and rc is not None and lc == rc:
            errors.append(f"forbidden semantic alias: {left!r} and {right!r} both map to {lc!r}")

    # Canonical entries should stay deterministically sorted.
    actual_order = [e["canonical_id"] for e in rules if isinstance(e, dict) and "canonical_id" in e]
    expected_order = sorted(actual_order, key=lambda s: (s.lower(), s))
    if actual_order != expected_order:
        errors.append("rules array must be sorted case-insensitively by canonical_id")

    if errors:
        raise ValueError("registry validation failed:\n  - " + "\n  - ".join(errors))
    return lookup


def _java_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_java(rules: list[dict] | None = None) -> str:
    if rules is None:
        rules = load_registry()
    validate_registry(rules)

    names = [r["canonical_id"] for r in rules]
    hooks = [r["hook"] for r in rules]
    defaults = [r["default_policy"] for r in rules]

    alias_keys: list[str] = []
    alias_ordinals: list[int] = []
    for ordinal, entry in enumerate(rules):
        for alias in entry["aliases"]:
            alias_keys.append(alias.lower())
            alias_ordinals.append(ordinal)

    lines = [
        "package io.ohmyrasp.agent.rules;",
        "",
        "import java.util.Collections;",
        "import java.util.HashMap;",
        "import java.util.Map;",
        "",
        "/**",
        " * Generated by {@code java-agent/scripts/gen-rule-registry.py} from {@code java-agent/rules/registry.json}.",
        " * Do not edit by hand; rerun the generator after changing the rule registry.",
        " *",
        " * <p>Plain Java 8 with zero {@code invokedynamic} call sites and no locale-sensitive initializers so",
        " * every agent line can preload this class safely at startup.",
        " */",
        "public final class RuleIds {",
        "  /** Total number of registered canonical rules (ordinals {@code 0 .. COUNT - 1}). */",
        f"  public static final int COUNT = {len(names)};",
        "",
        "  private static final String[] NAMES = {",
    ]
    for name in names:
        lines.append(f"    {_java_string(name)},")
    lines.extend([
        "  };",
        "",
        "  private static final String[] HOOKS = {",
    ])
    for hook in hooks:
        lines.append(f"    {_java_string(hook)},")
    lines.extend([
        "  };",
        "",
        "  private static final boolean[] DEFAULT_POLICY = {",
    ])
    for i in range(0, len(defaults), 10):
        chunk = ", ".join("true" if v else "false" for v in defaults[i:i + 10])
        lines.append(f"    {chunk},")
    lines.extend([
        "  };",
        "",
        "  private static final String[] ALIAS_KEYS = {",
    ])
    for akey in alias_keys:
        lines.append(f"    {_java_string(akey)},")
    lines.extend([
        "  };",
        "",
        "  private static final int[] ALIAS_ORDINALS = {",
    ])
    for i in range(0, len(alias_ordinals), 15):
        chunk = ", ".join(str(v) for v in alias_ordinals[i:i + 15])
        lines.append(f"    {chunk},")
    lines.extend([
        "  };",
        "",
        "  private static final Map<String, Integer> ORDINALS = buildOrdinals();",
        "",
        "  private RuleIds() {}",
        "",
        "  private static Map<String, Integer> buildOrdinals() {",
        "    int capacity = (NAMES.length + ALIAS_KEYS.length) * 2;",
        "    HashMap<String, Integer> map = new HashMap<String, Integer>(capacity);",
        "    for (int i = 0; i < NAMES.length; i++) {",
        "      map.put(asciiLowerTrim(NAMES[i]), Integer.valueOf(i));",
        "    }",
        "    for (int i = 0; i < ALIAS_KEYS.length; i++) {",
        "      map.put(ALIAS_KEYS[i], Integer.valueOf(ALIAS_ORDINALS[i]));",
        "    }",
        "    return Collections.unmodifiableMap(map);",
        "  }",
        "",
        "  /**",
        "   * Resolves {@code id} (ASCII case-insensitive, trimmed) to its canonical rule ID.",
        "   * Unknown non-blank IDs return their ASCII-lowercased trimmed form; null or blank returns {@code \"\"}.",
        "   */",
        "  public static String canonical(String id) {",
        "    if (id == null) {",
        '      return "";',
        "    }",
        "    String normalized = asciiLowerTrim(id);",
        "    if (normalized.isEmpty()) {",
        '      return "";',
        "    }",
        "    Integer ordinal = ORDINALS.get(normalized);",
        "    return ordinal != null ? NAMES[ordinal.intValue()] : normalized;",
        "  }",
        "",
        "  /**",
        "   * Returns the compact O(1) ordinal in {@code [0, COUNT)} for any known canonical rule ID or alias",
        "   * (ASCII case-insensitive, trimmed), or {@code -1} if {@code id} is null, blank, or unknown.",
        "   */",
        "  public static int ordinalOf(String id) {",
        "    if (id == null) {",
        "      return -1;",
        "    }",
        "    String normalized = asciiLowerTrim(id);",
        "    if (normalized.isEmpty()) {",
        "      return -1;",
        "    }",
        "    Integer ordinal = ORDINALS.get(normalized);",
        "    return ordinal != null ? ordinal.intValue() : -1;",
        "  }",
        "",
        "  /** Returns the canonical rule ID for {@code ordinal}, or {@code null} if out of range. */",
        "  public static String nameOf(int ordinal) {",
        "    return ordinal >= 0 && ordinal < COUNT ? NAMES[ordinal] : null;",
        "  }",
        "",
        "  /** Returns the canonical lowercase hook name for {@code ordinal}, or {@code null} if out of range. */",
        "  public static String hookOf(int ordinal) {",
        "    return ordinal >= 0 && ordinal < COUNT ? HOOKS[ordinal] : null;",
        "  }",
        "",
        "  /** Returns the canonical lowercase hook name for {@code id} or alias, or {@code null} if unknown. */",
        "  public static String hookOf(String id) {",
        "    int ordinal = ordinalOf(id);",
        "    return ordinal >= 0 ? HOOKS[ordinal] : null;",
        "  }",
        "",
        "  /** Returns whether {@code ordinal} belongs to the default block policy. */",
        "  public static boolean isDefaultPolicy(int ordinal) {",
        "    return ordinal >= 0 && ordinal < COUNT && DEFAULT_POLICY[ordinal];",
        "  }",
        "",
        "  /** Returns whether {@code id} or alias belongs to the default block policy. */",
        "  public static boolean isDefaultPolicy(String id) {",
        "    int ordinal = ordinalOf(id);",
        "    return ordinal >= 0 && DEFAULT_POLICY[ordinal];",
        "  }",
        "",
        "  /** Returns {@code true} if {@code id} resolves to a registered canonical rule or alias. */",
        "  public static boolean isKnown(String id) {",
        "    return ordinalOf(id) >= 0;",
        "  }",
        "",
        "  /** Trims ASCII whitespace (<= 0x20) and lowercases ASCII A-Z with zero allocation on clean strings. */",
        "  public static String asciiLowerTrim(String s) {",
        "    int start = 0;",
        "    int end = s.length();",
        "    while (start < end && s.charAt(start) <= ' ') {",
        "      start++;",
        "    }",
        "    while (end > start && s.charAt(end - 1) <= ' ') {",
        "      end--;",
        "    }",
        "    if (start == end) {",
        '      return "";',
        "    }",
        "    for (int i = start; i < end; i++) {",
        "      char c = s.charAt(i);",
        "      if (c >= 'A' && c <= 'Z') {",
        "        int len = end - start;",
        "        char[] chars = new char[len];",
        "        for (int j = 0; j < len; j++) {",
        "          char ch = s.charAt(start + j);",
        "          chars[j] = (ch >= 'A' && ch <= 'Z') ? (char) (ch + 32) : ch;",
        "        }",
        "        return new String(chars);",
        "      }",
        "    }",
        "    return (start == 0 && end == s.length()) ? s : s.substring(start, end);",
        "  }",
        "}",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    content = render_java()
    if "--check" in args:
        if not JAVA_OUT.exists() or JAVA_OUT.read_text(encoding="utf-8") != content:
            print(
                f"gen-rule-registry: stale — {JAVA_OUT.relative_to(REPO)}. "
                "Run `python3 java-agent/scripts/gen-rule-registry.py` and commit the result.",
                file=sys.stderr,
            )
            return 1
        print(f"gen-rule-registry: {JAVA_OUT.relative_to(REPO)} up to date.")
        return 0
    JAVA_OUT.parent.mkdir(parents=True, exist_ok=True)
    if not JAVA_OUT.exists() or JAVA_OUT.read_text(encoding="utf-8") != content:
        JAVA_OUT.write_text(content, encoding="utf-8")
        print(f"wrote {JAVA_OUT.relative_to(REPO)}")
    else:
        print(f"unchanged {JAVA_OUT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
