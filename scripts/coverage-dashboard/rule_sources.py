"""Locate rule implementation excerpts in the Git tree used for the measured agent."""
from collections import defaultdict
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import alert_context

PATH = re.compile(r"java-agent/(?:shared|agents/java21)/src/main/java/io/ohmyrasp/agent/[A-Za-z0-9_/]+\.java")
SKIP = {"RuleIds", "OutsideRequest", "DecisionCore", "HookRegistry", "RaspRuntime", "OhMyRaspHooks",
        "BackportHooks", "BackportLine"}  # the last two exist only in builds from before 25 December 2026
LITERAL = re.compile(r'"([0-9a-zA-Z_]+)"')
DECLARATION = re.compile(r"^  (?!\s|return |throw |new )(?:(?:public|private|protected|final|static|synchronized) )*[\w.<>?, \[\]]+ \w+\(")
REVISION = re.compile(r"[0-9a-f]{40}")

# Match the assigning code in the measured revision. A rule name alone may refer
# to many independent branches, so it cannot locate the reason for an event.
# Each site: file, method and the condition in front of the assignment. These are the reasons that builds from before
# 26 December 2026 recorded; later ones say what decided the operation, and no branch stands for that.
SCRIPT_WRITE = "file/ScriptFileWrite.java", "protectedWriteBasis"
XML_ENTITY = "detect/NetworkDestinationDetector.java", "detectXxeEntity", "boolean localUrl ="
BRANCHES = {
    "script_evaluation": ("detect/ProcessDetector.java", "expressionFinding", "isScriptEngine(engine)"),
    "jmx_connector_lookup": ("detect/RemoteResourceDetector.java", "detectJndi", "JmxConnectorLookup.onStack()"),
    "local_entity": XML_ENTITY,
    "deployment_artifact": (*SCRIPT_WRITE, "isDeploymentArtifactExtension(normalized)"),
    "source_webroot": (*SCRIPT_WRITE, "hasOnlySingularWebappSegment(normalized)"),
    "parser_url_open": XML_ENTITY,
}
# The same in builds from before 25 December 2026, whose agents for Java 8, 11 and 17 had their own detectors.
OLDER_BRANCHES = {
    "script_evaluation": ("backport/BackportProcessNetworkHooks.java", "classifyCommand", "isGroovyScriptStack(stack)"),
    "jmx_connector_lookup": ("backport/BackportProcessNetworkHooks.java", "classifyJndiLookup", "JmxConnectorLookup.onStack()"),
    "local_entity": ("backport/BackportDeserExpressionHooks.java", "classifyXxeEntity", "boolean localUrl ="),
    "parser_url_open": ("backport/BackportDeserExpressionHooks.java", "beforeXmlEntityOpen", "if (target != null"),
}


def _assignments(lines, start, basis, condition):
    """Lines of the condition and of the reason it assigns, in the method declared on line `start`."""
    guards, assignments = [], []
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if line == "  }" or DECLARATION.match(line):
            break
        if line.lstrip().startswith(("//", "*", "/*")):
            continue
        if condition in line:
            guards.append(i)
        # A later filter can compare the recorded reason with the same string.
        # Only the site that supplies it to the finding should appear as its source.
        if any(token[1] == basis and not re.match(r"\s*\.\s*equals\s*\(", line[token.end():])
               for token in LITERAL.finditer(line)):
            assignments.append(i)
    if len(guards) == len(assignments) == 1 and 0 < assignments[0] - guards[0] <= 16:
        return [(guards[0] + 1, assignments[0] + 1)]
    return []


def _branches(path, lines):
    for basis, (suffix, method, condition) in [*BRANCHES.items(), *OLDER_BRANCHES.items()]:
        if not path.endswith("/agent/" + suffix):
            continue
        # A method can have overloads that only pass their arguments on.
        found = [span for i, line in enumerate(lines) if DECLARATION.match(line) and " " + method + "(" in line
                 for span in _assignments(lines, i, basis, condition)]
        if len(found) == 1:
            yield basis, *found[0]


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
    branches = {}
    for path, body in _bodies(repo, revision):
        lines = body.decode().splitlines()
        for rule, score, start, end in _locations(path, lines, names):
            older = "/backport/" in path
            current = best.get((rule, older))
            if current and current[0] >= score:
                continue
            best[rule, older] = (score, path, start, end, hashlib.sha256(body).hexdigest(),
                                 "\n".join(lines[start-1:end]))
        for basis, start, end in _branches(path, lines):
            # The older agents recorded these reasons in the builds that still have them.
            if basis not in branches or "/backport/" in path:
                branches[basis] = dict(revision=revision, path=path, line=start, end_line=end, basis=basis,
                                       content_sha256=hashlib.sha256(body).hexdigest(),
                                       snippet="\n".join(lines[start-1:end]))
    result = defaultdict(list)
    for (rule, _), (_, path, start, end, checksum, text) in sorted(best.items(), key=lambda row: (row[0][0], not row[0][1])):
        result[rule].append(dict(revision=revision, path=path, line=start, end_line=end,
                                 content_sha256=checksum, snippet=text))
    for basis, branch in branches.items():
        for rule in dict.fromkeys(names[rule] for rule in alert_context.BASES[basis].rules if rule in names):
            result[rule].append(branch)
    return dict(result)


def selected(db, locations):
    """Additional excerpts require an observed condition. Reuse a general excerpt if it already includes the branch."""
    observed = set(tuple(row) for row in db.execute("SELECT DISTINCT rule,basis FROM alert_bases"))
    for rule, sources in (locations or {}).items():
        general = [s.copy() for s in sources if not s.get("basis")]
        for branch in sources:
            basis = branch.get("basis")
            if (rule, basis) not in observed:
                continue
            for item in general:
                if (item["path"] != branch["path"] or item["revision"] != branch["revision"]
                        or item["content_sha256"] != branch["content_sha256"]):
                    continue
                if item["line"] <= branch["line"] and item["end_line"] >= branch["end_line"]:
                    item["basis"] = basis
                    break
                if item["line"] == branch["line"]:
                    item.update(branch)
                    break
            else:
                general.append(branch.copy())
        for item in general:
            yield (rule, item["revision"], item["path"], item["line"], item["end_line"],
                   item["content_sha256"], item.get("basis"))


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
