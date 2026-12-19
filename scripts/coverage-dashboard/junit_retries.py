"""Explain a difference in XML counts without discarding a test or changing its verdict."""
from collections import Counter, defaultdict
import hashlib
import json
import re
from xml.etree import ElementTree
import zipfile

import pair_receipts


ATTEMPT = re.compile(r"(.+\(\))\[([1-9][0-9]*)\]")
NUMBERED = re.compile(r"\[([1-9][0-9]*)\]")
RETRY = re.compile(r"Test execution #([1-9][0-9]*) \(of up to ([1-9][0-9]*)\) failed ~> will retry in [0-9]+ ms")


def _cases(folder, phase, arm, expected, report_arm):
    if not pair_receipts.sealed_junit_archive(folder, phase):
        return None
    outcomes = Counter()
    retries = defaultdict(list)
    numbered = defaultdict(list)
    with zipfile.ZipFile(folder / "junit.zip") as reports:
        for entry in reports.infolist():
            with reports.open(entry) as stream:
                root = ElementTree.parse(stream).getroot()
            if report_arm(root) != arm:
                return None
            for case in root.iter("testcase"):
                owner, name = case.get("classname"), case.get("name")
                if not owner or not name or any(e.tag in ("failure", "error") for e in case):
                    return None
                skipped = case.find("skipped")
                outcomes[entry.filename, owner, name, skipped is not None] += 1
                if skipped is None or skipped.get("type") != "org.opentest4j.TestAbortedException":
                    continue
                message = skipped.text or ""
                attempt = ATTEMPT.fullmatch(name)
                notice = RETRY.search(message)
                if not notice or "org.junitpioneer.jupiter.RetryingTestExtension$FailedTestRetrier.failed(" not in message:
                    continue
                pair = int(notice[1]), int(notice[2])
                if attempt and attempt[2] == notice[1]:
                    retries[entry.filename, owner, attempt[1]].append(pair)
                elif NUMBERED.fullmatch(name) and name == f"[{notice[1]}]":
                    methods = set(re.findall(r"\bat " + re.escape(owner) + r"\.([\w$]+)\(", message))
                    if len(methods) != 1:
                        return None
                    numbered[entry.filename, owner, methods.pop()].append(pair)
    if sum(outcomes.values()) != expected:
        return None
    return outcomes, retries, numbered


def _class_digest(folder, phase, owner):
    index = (folder / "files.json").read_bytes()
    if hashlib.sha256(index).hexdigest() != phase["files_sha256"]:
        return None
    raw = (folder / "classpath.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != json.loads(index)["classpath.json"]:
        return None
    member = owner.replace(".", "/") + ".class"
    hashes = {item["test_class_sha256"][member] for item in json.loads(raw)["entries"].values()
              if member in item.get("test_class_sha256", {})}
    if len(hashes) == 1:
        value = hashes.pop()
        if pair_receipts.is_digest(value):
            return value
    return None


def _attempts(aborted):
    last = len(aborted) + 1
    limit = {maximum for _, maximum in aborted}
    if aborted and (len(limit) != 1 or last > limit.pop() or
                    sorted(number for number, _ in aborted) != list(range(1, last))):
        raise ValueError("Incomplete retry sequence")
    return last


def _collapse(outcomes, family, aborted):
    # The other arm must have the same first invocation. No generic removal of [n] suffixes.
    report, owner, name = family
    last = _attempts(aborted)
    for number in range(1, last + 1):
        key = (report, owner, f"{name}[{number}]", number < last)
        if outcomes.pop(key, 0) != 1:
            return False
    for filename, klass, display, _ in outcomes:
        if (filename, klass) == (report, owner):
            suffix = ATTEMPT.fullmatch(display)
            if suffix and suffix[1] == name:
                return False
    return True


def _platform(folder, phase, arm):
    import platform_ids

    def checked(name, checksum):
        value = (folder / name).read_bytes()
        if hashlib.sha256(value).hexdigest() != checksum:
            raise ValueError("Changed test evidence")
        return json.loads(value)

    files = checked("files.json", phase["files_sha256"])
    source = checked("source-tree.json", files["source-tree.json"])
    summary = checked("summary.json", files["summary.json"])["platform_ids"]
    with (folder / "junit-platform.zip").open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != files["junit-platform.zip"]:
            raise ValueError("Changed JUnit plan")
    receipt, identities = platform_ids.read_observation(folder, arm)
    if (source["state"] != "observed" or not re.fullmatch("[a-f0-9]{40}", source["commit"])
            or receipt["state"] != "observed" or any(summary[k] != v for k, v in receipt.items())):
        raise ValueError("Unverified native identities")
    return files["source-tree.json"], identities


def _numbered(identities, outcomes, family, aborted):
    """Two different methods can both be printed as [1]. Require the native execution for each attempt."""
    import platform_ids

    report, owner, name = family
    task = platform_ids.report_task(report)
    prefix = f"[engine:junit-jupiter]/[class:{owner}]/[test-template:{name}()]/"
    last = _attempts(aborted)
    for n in range(1, last + 1):
        uid = prefix + f"[test-template-invocation:#{n}]"
        key = (report, owner, f"[{n}]", n < last)
        if (identities.pop((task, uid, "test", "ABORTED" if n < last else "SUCCESSFUL"), 0) != 1
                or outcomes[key] < 1):
            return False
        outcomes[key] -= 1
    return not any(t == task and uid.startswith(prefix) for t, uid, _, _ in identities)


def compare(folders, phases, totals, report_arm):
    """Only expose counts when the retry chains explain the entire observed difference."""
    try:
        results = [_cases(folders[k], phases[k], k, totals[k], report_arm) for k in pair_receipts.SIDES]
        if not all(results):
            return None
        (before, left, first), (after, right, second) = results
        families = left.keys() | right.keys()
        numbered = first.keys() | second.keys()
        if not families and not numbered:
            return None
        for family in families:
            hashes = {_class_digest(folders[k], phases[k], family[1]) for k in pair_receipts.SIDES}
            if None in hashes or len(hashes) != 1:
                return None
            if not (_collapse(before, family, left[family]) and _collapse(after, family, right[family])):
                return None
        if numbered:
            (base, a), (protected, b) = [_platform(folders[k], phases[k], k) for k in pair_receipts.SIDES]
            if base != protected:
                return None
            for family in numbered:
                if not (_numbered(a, before, family, first[family]) and _numbered(b, after, family, second[family])):
                    return None
            if a != b:
                return None
        if +before != +after:
            return None
        return dict(methods=len(families) + len(numbered),
                    baseline=sum(map(len, left.values())) + sum(map(len, first.values())),
                    block=sum(map(len, right.values())) + sum(map(len, second.values())))
    except (OSError, ValueError, AttributeError, KeyError, TypeError, zipfile.BadZipFile, ElementTree.ParseError):
        return None


class RetryReports:
    def __init__(self):
        self.cache = {}

    def read(self, directory, app, manifest, totals, watch, stamp, report_arm):
        folders = {arm: directory / app / arm for arm in pair_receipts.SIDES}
        phases = {arm: manifest["phases"].get(app + "/" + arm, {}) for arm in folders}
        paths = [f / name for f in folders.values() for name in (
            "files.json", "junit.zip", "classpath.json", "junit-platform.zip", "source-tree.json", "summary.json")]
        watch.update(paths)
        if any(p.is_symlink() for p in (directory, directory / app, *folders.values(), *paths)):
            return None
        key = tuple((v.get("files_sha256"), v.get("junit_xml"), totals[k]) for k, v in phases.items())
        versions = tuple(map(stamp, paths))
        previous = self.cache.get((directory, app))
        if previous and previous[:2] == (key, versions):
            return previous[2]
        result = compare(folders, phases, totals, report_arm)
        if versions != tuple(map(stamp, paths)):
            return None
        self.cache[directory, app] = key, versions, result
        return result
