#!/usr/bin/env python3
"""Sanitized online-to-offline feedback importer for OhMyRASP.

Ingests exported regression cases from either:
  - Go Control Plane `POST /api/v1/events/{event_id}/export-case`
  - Rust Daemon `GET /api/events/export-cases`
  - NDJSON/JSONL files containing sanitized case objects

Enforces fail-closed secret-leakage scanning (rejecting any unredacted Bearer/Basic
credentials, JWTs, AWS access keys, PEM private keys, URL credentials, or raw cookie/password
literals), validates rule IDs against `java-agent/rules/{general,product}.json`, deduplicates
deterministically by SHA-256 fingerprint, and writes sanitized TOML/JSON feedback fixtures.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "java-agent" / "rules"
DEFAULT_TARGET_DIR = RULES_DIR / "feedback"

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("bearer_or_basic_credential", re.compile(r"(?i)\b(?:bearer|basic)\s+(?!<REDACTED>\b)[A-Za-z0-9._~+/=-]{6,}")),
    ("url_userinfo", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://(?!<REDACTED>@)[^/\s@:]+:[^/\s@]+@")),
    ("raw_cookie_assignment", re.compile(r"(?i)\bJSESSIONID=(?!<REDACTED>)[A-Za-z0-9._-]{6,}")),
    ("raw_password_literal", re.compile(r"(?i)\b(?:password|passwd|api_key|secret_key)\s*[:=]\s*['\"]?(?!<REDACTED>)[A-Za-z0-9!@#$%^&*_.-]{6,}")),
]

SAFE_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
CUSTOM_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,127}$")


def load_known_rules() -> set[str]:
    known: set[str] = set()
    for name in ("general.json", "product.json"):
        path = RULES_DIR / name
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        known.update(data.get("primary", {}).keys())
        known.update(data.get("backports", {}).keys())
    return known


def scan_for_secrets(obj: object, path: str = "$") -> list[str]:
    findings: list[str] = []
    if isinstance(obj, str):
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(obj):
                findings.append(f"{path}:{label}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            findings.extend(scan_for_secrets(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(scan_for_secrets(item, f"{path}[{idx}]"))
    return findings


def normalize_case(raw: dict, default_kind: str | None = None) -> dict:
    """Normalize Go API export response or Rust Daemon case object into a canonical feedback item."""
    if "sanitized_case" in raw and isinstance(raw["sanitized_case"], dict):
        merged = dict(raw["sanitized_case"])
        if "toml_preview" in raw and "toml_preview" not in merged:
            merged["toml_preview"] = raw["toml_preview"]
        if "redacted_fields" in raw and "redacted_fields" not in merged:
            merged["redacted_fields"] = raw["redacted_fields"]
        raw = merged
    kind = str(raw.get("kind") or default_kind or "attack").strip().lower()
    if kind not in ("benign", "attack"):
        raise ValueError(f"unsupported case kind: {kind!r}")
    rule_family = str(raw.get("rule_family") or raw.get("algorithm") or "").strip()
    for prefix in ("java8_", "java11_", "java17_"):
        if rule_family.startswith(prefix):
            rule_family = rule_family[len(prefix):]
    hook = str(raw.get("hook") or "").strip().lower()
    case_name = str(raw.get("case_name") or raw.get("event_id") or "feedback-case").strip().lower()
    case_name = SAFE_SLUG_RE.sub("-", case_name).strip("-") or "feedback-case"
    return {
        "schema_version": 1,
        "source": str(raw.get("source") or "feedback"),
        "kind": kind,
        "event_id": str(raw.get("event_id") or ""),
        "case_name": case_name[:80],
        "hook": hook,
        "algorithm": str(raw.get("algorithm") or rule_family),
        "rule_family": rule_family,
        "message": str(raw.get("message") or ""),
        "attributes": raw.get("attributes") if isinstance(raw.get("attributes"), dict) else {},
        "redacted_fields": list(raw.get("redacted_fields") or []),
        "toml_preview": str(raw.get("toml_preview") or ""),
    }


def case_fingerprint(item: dict) -> str:
    canonical = json.dumps(
        {
            "kind": item["kind"],
            "hook": item["hook"],
            "rule_family": item["rule_family"],
            "message": item["message"],
            "attributes": item["attributes"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def load_input_records(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        records: list[dict] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            if not isinstance(item, dict):
                raise ValueError(f"line {idx}: expected JSON object")
            records.append(item)
        return records

    if isinstance(parsed, list):
        return [x for x in parsed if isinstance(x, dict)]
    if isinstance(parsed, dict):
        if isinstance(parsed.get("cases"), list):
            return [x for x in parsed["cases"] if isinstance(x, dict)]
        return [parsed]
    raise ValueError("input must be a JSON object, array, or NDJSON stream")


def import_feedback(
    input_path: Path,
    target_dir: Path,
    default_kind: str | None = None,
    allow_custom_rules: bool = True,
    dry_run: bool = False,
) -> dict:
    known_rules = load_known_rules()
    raw_records = load_input_records(input_path)
    existing_fps: set[str] = set()
    if target_dir.is_dir():
        for existing in target_dir.rglob("*.json"):
            try:
                data = json.loads(existing.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("fingerprint"), str):
                    existing_fps.add(data["fingerprint"])
            except (OSError, json.JSONDecodeError):
                continue

    imported = 0
    deduplicated = 0
    rejected: list[dict] = []
    written_paths: list[str] = []

    for idx, raw in enumerate(raw_records):
        leaks = scan_for_secrets(raw)
        if leaks:
            rejected.append({"index": idx, "reason": "unredacted_secret", "findings": leaks})
            continue
        try:
            item = normalize_case(raw, default_kind=default_kind)
        except ValueError as err:
            rejected.append({"index": idx, "reason": str(err)})
            continue

        rf = item["rule_family"]
        if rf and rf not in known_rules:
            if not (allow_custom_rules and CUSTOM_RULE_ID_RE.match(rf)):
                rejected.append({"index": idx, "reason": f"unknown_or_invalid_rule_family:{rf}"})
                continue

        fp = case_fingerprint(item)
        if fp in existing_fps:
            deduplicated += 1
            continue
        existing_fps.add(fp)
        item["fingerprint"] = fp

        sub = target_dir / item["kind"]
        out_file = sub / f"{item['case_name']}-{fp[:8]}.json"
        if not dry_run:
            sub.mkdir(parents=True, exist_ok=True)
            out_file.write_text(json.dumps(item, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        written_paths.append(str(out_file))
        imported += 1

    return {
        "ok": len(rejected) == 0,
        "input": str(input_path),
        "target_dir": str(target_dir),
        "dry_run": dry_run,
        "total": len(raw_records),
        "imported": imported,
        "deduplicated": deduplicated,
        "rejected": rejected,
        "written_paths": written_paths,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", type=Path, required=True, help="Exported JSON or NDJSON file from Go API or Rust daemon")
    parser.add_argument("--target-dir", type=Path, default=DEFAULT_TARGET_DIR, help="Destination directory for sanitized fixtures")
    parser.add_argument("--kind", choices=("benign", "attack"), default=None, help="Fallback case kind if absent")
    parser.add_argument("--strict-catalogue", action="store_true", help="Reject custom/declarative rule IDs not in rules/*.json")
    parser.add_argument("--dry-run", action="store_true", help="Validate and report without writing files")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON summary")
    args = parser.parse_args(argv)

    result = import_feedback(
        input_path=args.input,
        target_dir=args.target_dir,
        default_kind=args.kind,
        allow_custom_rules=not args.strict_catalogue,
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"import_feedback: total={result['total']} imported={result['imported']} "
            f"deduplicated={result['deduplicated']} rejected={len(result['rejected'])}"
        )
        for rej in result["rejected"]:
            print(f"  REJECTED[{rej['index']}]: {rej['reason']} {rej.get('findings', '')}", file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
