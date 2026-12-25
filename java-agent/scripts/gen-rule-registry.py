#!/usr/bin/env python3
"""Generate Java RuleIds and Go policy catalogue_gen.go from java-agent/rules/.

registry.json holds the canonical rule IDs, hook names, titles, aliases, and default_policy membership
for the Java agent and the Go control plane. The aliases are ids that released agents reported and that
stored events and policies still name; each stands for the rule that covers the same attack now. A stored
policy names a hook beside the id: former_hooks lists the hooks that the aliases of a rule had, where they
are not its own. The sentence that describes a rule comes from general.json or product.json.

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
GO_OUT = REPO / "api" / "internal" / "control" / "catalogue_gen.go"

HOOK_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")
ID_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
# A title names a rule in lists: short, and a phrase rather than a sentence.
TITLE_MAX = 60


def load_registry(path: Path = REGISTRY_PATH) -> list[dict]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError(f"{path}: expected JSON object with a 'rules' array")
    return raw["rules"]


def title_problem(title: object) -> str | None:
    if not isinstance(title, str) or not title or title != title.strip():
        return "must be text without space around it"
    if len(title) > TITLE_MAX:
        return f"must be at most {TITLE_MAX} characters"
    if not title[0].isupper() or title.endswith(".") or "_" in title:
        return "must be a phrase in words: a capital first, no period at the end, no rule id"
    return None


def validate_registry(rules: list[dict] | None = None) -> dict[str, str]:
    """Validate registry entries against rules/general.json and rules/product.json.

    Returns a mapping of ascii-lower(id_or_alias) -> canonical_id.
    """
    if rules is None:
        rules = load_registry()

    wired = rule_catalogue.wired_ids()
    not_wired = set(rule_catalogue.not_wired().keys())
    older = rule_catalogue.older_ids()

    canonical_ids: set[str] = set()
    lookup: dict[str, str] = {}
    titles: dict[str, str] = {}
    errors: list[str] = []

    for idx, entry in enumerate(rules):
        if not isinstance(entry, dict):
            errors.append(f"rules[{idx}]: entry must be a JSON object")
            continue
        expected_keys = {"canonical_id", "hook", "title", "aliases", "default_policy"}
        missing = expected_keys - entry.keys()
        extra = entry.keys() - expected_keys - {"former_hooks"}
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
        former = entry.get("former_hooks", [])
        if not isinstance(former, list) or not all(isinstance(h, str) and HOOK_PATTERN.match(h) and h != hook for h in former):
            errors.append(f"{cid}: former_hooks must be a list of hook names other than {hook!r}")
        if not isinstance(default_policy, bool):
            errors.append(f"{cid}: default_policy must be a boolean, got {default_policy!r}")

        problem = title_problem(entry["title"])
        if problem:
            errors.append(f"{cid}: title {problem}, got {entry['title']!r}")
        elif titles.setdefault(entry["title"].lower(), cid) != cid:
            errors.append(f"{cid}: title {entry['title']!r} is also the title of {titles[entry['title'].lower()]}")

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

    # Every wired rule must have its own canonical entry.
    missing_wired = sorted(wired - canonical_ids)
    if missing_wired:
        errors.append(f"wired rules missing canonical entries: {missing_wired}")

    # Every canonical entry must be a wired rule or an id of the older agents.
    unknown_canonical = sorted(canonical_ids - (wired | older))
    if unknown_canonical:
        errors.append(f"canonical_ids that are neither wired rules nor ids of the older agents: {unknown_canonical}")

    # Every id of the older agents must resolve: on its own, and with each Java version in front unless they sent
    # it without one.
    for old in sorted(older):
        rule = lookup.get(old.lower())
        prefixed = {lookup.get(f"{prefix}_{old}".lower()) for prefix in rule_catalogue.OLDER_PREFIXES}
        if rule is None:
            errors.append(f"{old}: an id of the older agents, missing from the registry")
        elif prefixed not in ({None}, {rule}):
            errors.append(f"{old}: its {', '.join(rule_catalogue.OLDER_PREFIXES)} forms must all be aliases of {rule}, or none")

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
        " * the agent can preload this class safely at startup.",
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


def _go_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _append_go_string_map(lines: list[str], var_name: str, mapping: dict[str, str]) -> None:
    lines.append(f"var {var_name} = map[string]string{{")
    sorted_keys = sorted(mapping)
    max_key_len = max((len(_go_string(k)) for k in sorted_keys), default=0)
    for key in sorted_keys:
        quoted_key = _go_string(key)
        padding = " " * (max_key_len - len(quoted_key) + 1)
        lines.append(f"\t{quoted_key}:{padding}{_go_string(mapping[key])},")
    lines.append("}")


def render_go(rules: list[dict] | None = None) -> str:
    if rules is None:
        rules = load_registry()
    validate_registry(rules)

    descriptions = rule_catalogue.descriptions()
    canonical_by_lower: dict[str, str] = {}
    hook_by_lower: dict[str, str] = {}

    for entry in rules:
        cid = entry["canonical_id"]
        hook = entry["hook"]
        canonical_by_lower[cid.lower()] = cid
        hook_by_lower[cid.lower()] = hook
        for alias in entry["aliases"]:
            akey = alias.lower()
            canonical_by_lower[akey] = cid
            hook_by_lower[akey] = hook

    lines = [
        "// Code generated by java-agent/scripts/gen-rule-registry.py from java-agent/rules/. DO NOT EDIT.",
        "",
        "package control",
        "",
        "// Algorithms are the detections a policy rule can name, by hook and then ID: the",
        "// wired primary rules and the backport families. Callers must not change it.",
        "var Algorithms = []Algorithm{",
    ]
    for entry in sorted(rules, key=lambda r: (r["hook"], r["canonical_id"])):
        cid = entry["canonical_id"]
        fields = [("Hook", entry["hook"]), ("ID", cid), ("Title", entry["title"]), ("Description", descriptions[cid])]
        literal = ", ".join(f"{name}: {_go_string(value)}" for name, value in fields)
        lines.append(f"\t{{{literal}{', Default: true' if entry['default_policy'] else ''}}},")
    lines.extend(["}", ""])
    _append_go_string_map(lines, "canonicalAlgorithmByLower", canonical_by_lower)
    lines.append("")
    _append_go_string_map(lines, "algorithmHookByLower", hook_by_lower)
    lines.extend([
        "",
        "// formerHooks are the hooks that stored policies name beside the old IDs of a rule.",
        "var formerHooks = map[string][]string{",
    ])
    former = {_go_string(r["canonical_id"]) + ":": r["former_hooks"] for r in rules if r.get("former_hooks")}
    width = max(map(len, former), default=0)
    for name in sorted(former):
        lines.append(f"\t{name:<{width}} {{{', '.join(map(_go_string, former[name]))}}},")
    lines.extend([
        "}",
        "",
        "// CanonicalAlgorithm resolves id (ASCII case-insensitive, ASCII <= 0x20 trimmed)",
        "// to its canonical rule ID, matching Java RuleIds.canonical().",
        "// Unknown non-blank IDs return their ASCII-lowercased trimmed form; blank returns \"\".",
        "func CanonicalAlgorithm(id string) string {",
        "\tnormalized := asciiLowerTrim(id)",
        '\tif normalized == "" {',
        '\t\treturn ""',
        "\t}",
        "\tif canonical, ok := canonicalAlgorithmByLower[normalized]; ok {",
        "\t\treturn canonical",
        "\t}",
        "\treturn normalized",
        "}",
        "",
        "// AlgorithmHook returns the canonical lowercase hook name for any registered",
        "// canonical rule ID or alias (ASCII case-insensitive, trimmed), or \"\" if unknown.",
        "func AlgorithmHook(id string) string {",
        "\tnormalized := asciiLowerTrim(id)",
        '\tif normalized == "" {',
        '\t\treturn ""',
        "\t}",
        "\treturn algorithmHookByLower[normalized]",
        "}",
        "",
        "// IsKnownAlgorithm reports whether id resolves to a registered canonical rule or alias.",
        "func IsKnownAlgorithm(id string) bool {",
        "\tnormalized := asciiLowerTrim(id)",
        '\tif normalized == "" {',
        "\t\treturn false",
        "\t}",
        "\t_, ok := canonicalAlgorithmByLower[normalized]",
        "\treturn ok",
        "}",
        "",
        "// asciiLowerTrim trims ASCII whitespace (<= 0x20) and lowercases ASCII A-Z,",
        "// matching Java RuleIds.asciiLowerTrim() without locale-dependent Unicode folding.",
        "func asciiLowerTrim(s string) string {",
        "\tstart := 0",
        "\tend := len(s)",
        "\tfor start < end && s[start] <= ' ' {",
        "\t\tstart++",
        "\t}",
        "\tfor end > start && s[end-1] <= ' ' {",
        "\t\tend--",
        "\t}",
        "\tif start == end {",
        '\t\treturn ""',
        "\t}",
        "\tfor i := start; i < end; i++ {",
        "\t\tif s[i] >= 'A' && s[i] <= 'Z' {",
        "\t\t\tbuf := make([]byte, end-start)",
        "\t\t\tfor j := range buf {",
        "\t\t\t\tch := s[start+j]",
        "\t\t\t\tif ch >= 'A' && ch <= 'Z' {",
        "\t\t\t\t\tch += 32",
        "\t\t\t\t}",
        "\t\t\t\tbuf[j] = ch",
        "\t\t\t}",
        "\t\t\treturn string(buf)",
        "\t\t}",
        "\t}",
        "\treturn s[start:end]",
        "}",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    rules = load_registry()
    outputs = (
        (JAVA_OUT, render_java(rules)),
        (GO_OUT, render_go(rules)),
    )
    if "--check" in args:
        stale: list[Path] = []
        for out_path, content in outputs:
            if not out_path.exists() or out_path.read_text(encoding="utf-8") != content:
                stale.append(out_path)
        if stale:
            names = ", ".join(str(p.relative_to(REPO)) for p in stale)
            print(
                f"gen-rule-registry: stale — {names}. "
                "Run `python3 java-agent/scripts/gen-rule-registry.py` and commit the result.",
                file=sys.stderr,
            )
            return 1
        names = ", ".join(str(p.relative_to(REPO)) for p, _ in outputs)
        print(f"gen-rule-registry: {names} up to date.")
        return 0
    for out_path, content in outputs:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if not out_path.exists() or out_path.read_text(encoding="utf-8") != content:
            out_path.write_text(content, encoding="utf-8")
            print(f"wrote {out_path.relative_to(REPO)}")
        else:
            print(f"unchanged {out_path.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
