#!/usr/bin/env python3
"""Locate shared OhMyRASP archives, reuse directories, and audit retired paths."""
import argparse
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
    sub.add_parser("check", help="report missing destinations and reappearing registered legacy locations")
    args = parser.parse_args()
    try:
        if args.command == "path":
            dest = project_path(args.area, args.key)
            if args.create:
                guard_output(dest, args.area)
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
