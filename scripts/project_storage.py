#!/usr/bin/env python3
"""Locate shared OhMyRASP archives, reuse directories, and audit retired paths."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

DEFAULT_MOUNT = Path("/mnt/s2510082")
PROJECT = Path("Codex/projects/oh-my-rasp")
AREAS = {
    "evidence": "evidence",
    "jvm": "evidence/jvm-evidence",
    "candidates": "evidence/candidates",
    "dashboard": "dashboard",
    "history": "history",
    "cache": "cache",
    "operations": "operations",
}


def project_path(area, key=None, *, mount=DEFAULT_MOUNT):
    base = mount / PROJECT / AREAS[area]
    if key is None:
        return base
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", key):
        raise ValueError("choose a stable lowercase directory key made of letters, digits, dots, dashes or underscores")
    return base / key


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def candidate_path(jar, *, mount=DEFAULT_MOUNT):
    digest = file_digest(jar)
    base = project_path("candidates", mount=mount)
    canonical = base / ("sha256-" + digest)
    matches = [canonical] if canonical.is_dir() else []
    for old in base.glob("*-" + digest[:12]):
        if not old.is_dir():
            continue
        artifact = next((p for p in (old / "ohmyrasp-agent-all.jar", old / "jars/ohmyrasp-agent-all.jar")
                         if p.is_file()), None)
        if artifact is not None:
            saved = file_digest(artifact)
        elif (old / "build.json").is_file():
            saved = json.loads((old / "build.json").read_text()).get("sha256")
        else:
            raise ValueError(f"cannot verify the existing candidate directory {old}")
        if saved == digest:
            matches.append(old)
    if len(matches) > 1:
        raise ValueError(f"multiple existing directories for {digest}: {matches}")
    return matches[0] if matches else canonical


def guard_output(path, area, *, mount=DEFAULT_MOUNT):
    """Keep writes to this NAS in the right area. Other filesystems retain their conventions."""
    path = Path(path).expanduser().absolute()
    real = path.resolve()
    if not (path.is_relative_to(mount) or real.is_relative_to(mount)):
        return
    allowed = project_path(area, mount=mount)
    if not path.is_relative_to(allowed) or not real.is_relative_to(allowed):
        raise ValueError(f"use the shared project directory {allowed} on {mount}")
    if not os.path.ismount(mount):
        raise ValueError(f"storage mount unavailable: {mount}")


def audit(mount):
    root = mount / PROJECT
    errors = []
    for rel in set(AREAS.values()):
        directory = root / rel
        if directory.is_symlink() or directory.resolve() != directory or not directory.is_dir():
            errors.append(f"missing or redirected project directory: {directory}")
    index = root / "operations/storage/legacy-roots.json"
    if not index.is_file():
        return [*errors, f"missing migration inventory: {index}"]
    for old, rel in json.loads(index.read_text()).items():
        if os.path.lexists(mount / old):
            errors.append(f"retired path present: {mount / old} (use {root / rel})")
        if not (root / rel).is_dir():
            errors.append(f"missing migrated directory: {root / rel}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    path = sub.add_parser("path", help="print a canonical directory, optionally creating it once")
    path.add_argument("area", choices=AREAS)
    path.add_argument("key", nargs="?", help="stable identifier shared by every session for this output")
    path.add_argument("--create", action="store_true")
    candidate = sub.add_parser("candidate", help="reuse the directory for the exact bytes of a candidate JAR")
    candidate.add_argument("jar", type=Path)
    candidate.add_argument("--create", action="store_true")
    sub.add_parser("check", help="report missing destinations and reappearing registered legacy locations")
    args = parser.parse_args()
    try:
        if args.command in ("path", "candidate"):
            if args.command == "candidate":
                area = "candidates"
                dest = candidate_path(args.jar)
            else:
                area = args.area
                if args.create and area == "candidates" and args.key:
                    raise ValueError("use candidate JAR --create to reuse directories by artifact digest")
                dest = project_path(area, args.key)
            if args.create:
                guard_output(dest, area)
                dest.mkdir(parents=True, exist_ok=True)
            print(dest)
            return 0
        if not os.path.ismount(DEFAULT_MOUNT):
            raise ValueError(f"storage mount unavailable: {DEFAULT_MOUNT}")
        errors = audit(DEFAULT_MOUNT)
        if errors:
            print("\n".join(errors), file=sys.stderr)
            return 1
        print(f"OK {DEFAULT_MOUNT / PROJECT}")
        return 0
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    sys.exit(main())
