"""Locate rule implementation excerpts in the Git tree used for the measured agent."""
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

PATH = re.compile(r"java-agent/(?:shared|agents/java21)/src/main/java/io/ohmyrasp/agent/[A-Za-z0-9_/]+\.java")
SKIP = {"RuleIds", "OutsideRequest", "DecisionCore", "HookRegistry", "RaspRuntime", "BackportHooks",
        "OhMyRaspHooks", "BackportLine"}
LITERAL = re.compile(r'"([0-9a-zA-Z_]+)"')
DECLARATION = re.compile(r"^  (?!\s|return |throw |new )(?:(?:public|private|protected|final|static|synchronized) )*[\w.<>?, \[\]]+ \w+\(")
REVISION = re.compile(r"[0-9a-f]{40}")


def _git(repo, *args, input_data=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0")
    return subprocess.check_output(["git", "-C", str(repo), *args], input=input_data,
                                   stderr=subprocess.DEVNULL, env=env, timeout=12)


def _implementation(path):
    return (PATH.fullmatch(path) and Path(path).stem not in SKIP
            and not any(segment in path for segment in ("/launch/", "/asm/", "/config/", "/model/", "/control/")))


def _bodies(repo, revision):
    objects = []
    listing = _git(repo, "ls-tree", "-r", revision, "--", "java-agent/shared/src/main/java",
                   "java-agent/agents/java21/src/main/java")
    for entry in listing.decode().splitlines():
        metadata, path = entry.split("\t", 1)
        mode, kind, oid = metadata.split()
        if mode == "100644" and kind == "blob" and _implementation(path):
            objects.append((path, oid))
    raw = _git(repo, "cat-file", "--batch", input_data="".join(oid + "\n" for _, oid in objects).encode())
    start = 0
    for path, oid in objects:
        header = raw.index(b"\n", start)
        ident, kind, length = raw[start:header].decode().split()
        end = header + 1 + int(length)
        body = raw[header + 1:end]
        if ident != oid or kind != "blob" or raw[end:end+1] != b"\n":
            raise ValueError("Source blob mismatch")
        start = end + 1
        yield path, body


def _locations(path, lines, names):
    method = 0
    for pos, line in enumerate(lines):
        if DECLARATION.match(line):
            method = pos
        if line.lstrip().startswith(("//", "*", "/*")):
            continue
        for token in LITERAL.findall(line):
            rule = names.get(token)
            if rule is None:
                continue
            context = "\n".join(lines[max(method, pos-10):pos+1])
            score = (6 if "/detect/" in path or "/rules/" in path else 0)
            score += 5 if "new Finding(" in context or "Detection." in context or "new RequestRuleMatch(" in context else 0
            score += 3 if "if (" in context else 0
            score += 3 if " classify" in lines[method] or " detect" in lines[method] else 0
            score -= 20 if "ordinalOf(" in line or "recordRuleTiming" in line or "isAlgorithmEnabled" in line else 0
            # Keep the relevant conditional and the rule declaration together. Do not
            # include adjacent methods, test data, request values or captured source files.
            first = max(method, pos-12)
            last = pos
            while last+1 < len(lines) and last < pos+4 and not lines[last].rstrip().endswith((";", "}")):
                if DECLARATION.match(lines[last+1]):
                    break
                last += 1
            yield rule, score, first+1, last+1


@lru_cache(maxsize=3)
def _lookup(repo, revision, aliases):
    if not REVISION.fullmatch(revision):
        raise ValueError("Invalid source revision")
    names = dict(aliases)
    best = {}
    for path, body in _bodies(repo, revision):
        lines = body.decode().splitlines()
        for rule, score, start, end in _locations(path, lines, names):
            family = "backport" if "/backport/" in path else "primary"
            current = best.get((rule, family))
            if current and current[0] >= score:
                continue
            best[rule, family] = (score, path, start, end, hashlib.sha256(body).hexdigest(),
                                  "\n".join(lines[start-1:end]))
    result = defaultdict(list)
    for (rule, family), (_, path, start, end, checksum, text) in sorted(best.items()):
        result[rule].append(dict(revision=revision, path=path, line=start, end_line=end,
                                 content_sha256=checksum, snippet=text))
    return dict(result)


def locations(repo, archive, view):
    build = view.get("default")
    if not build or not re.fullmatch("[0-9a-f]{64}", build):
        return {}
    directory = archive / "candidates" / ("sha256-" + build)
    manifest = directory / "build.json"
    package = directory / "ohmyrasp-agent-all.jar"
    if not manifest.is_file() or not package.is_file() or not (repo / ".git").exists():
        return {}
    if any(p.is_symlink() or not p.resolve().is_relative_to(archive.resolve()) for p in (manifest, package)):
        raise ValueError("Unexpected build source")
    data = json.loads(manifest.read_bytes())
    if (data.get("package_sha256", {}).get(package.name) != build or
            hashlib.sha256(package.read_bytes()).hexdigest() != build):
        return {}
    revision = data.get("git_commit")
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        return {}
    try:
        rules = json.loads(_git(repo, "show", revision + ":java-agent/rules/registry.json"))["rules"]
        aliases = {name: row["canonical_id"] for row in rules if row["canonical_id"] in view.get("checkFacts", {})
                   for name in [row["canonical_id"], *row.get("aliases", [])]}
        return _lookup(repo, revision, tuple(sorted(aliases.items())))
    except subprocess.SubprocessError:
        return {}


def public(row, text=None):
    revision, path = row["revision"], row["path"]
    if not REVISION.fullmatch(revision) or not _implementation(path):
        raise ValueError("Unexpected source location")
    start, end = row["line"], row["end_line"]
    if not 0 < start <= end <= start+20:
        raise ValueError("Unexpected source range")
    url = f"https://github.com/xuing/oh-my-rasp/blob/{revision}/{path}#L{start}-L{end}"
    return dict(path=path, line=start, endLine=end, url=url, snippet=text or "")
