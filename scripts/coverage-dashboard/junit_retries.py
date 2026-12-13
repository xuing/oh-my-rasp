"""Explain a difference in XML counts without discarding a test or changing its verdict."""
from collections import Counter, defaultdict
import hashlib
import json
import re
from xml.etree import ElementTree
import zipfile

import pair_receipts


ATTEMPT = re.compile(r"(.+\(\))\[([1-9][0-9]*)\]")
RETRY = re.compile(r"Test execution #([1-9][0-9]*) \(of up to ([1-9][0-9]*)\) failed ~> will retry in [0-9]+ ms")


def _cases(folder, phase, arm, expected, report_arm):
    if not pair_receipts.sealed_junit_archive(folder, phase):
        return None
    outcomes = Counter()
    retries = defaultdict(list)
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
                if (attempt and notice and attempt[2] == notice[1]
                        and "org.junitpioneer.jupiter.RetryingTestExtension$FailedTestRetrier.failed(" in message):
                    retries[entry.filename, owner, attempt[1]].append((int(notice[1]), int(notice[2])))
    if sum(outcomes.values()) != expected:
        return None
    return outcomes, retries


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


def _collapse(outcomes, family, aborted):
    # The other arm must have the same first invocation. No generic removal of [n] suffixes.
    report, owner, name = family
    last = len(aborted) + 1
    limit = {maximum for _, maximum in aborted}
    if aborted and (len(limit) != 1 or last > limit.pop() or
                    sorted(number for number, _ in aborted) != list(range(1, last))):
        return False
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


def compare(folders, phases, totals, report_arm):
    """Only expose counts when the retry chains explain the entire observed difference."""
    try:
        results = [_cases(folders[k], phases[k], k, totals[k], report_arm) for k in pair_receipts.SIDES]
        if not all(results):
            return None
        (before, left), (after, right) = results
        families = left.keys() | right.keys()
        if not families:
            return None
        for family in families:
            hashes = {_class_digest(folders[k], phases[k], family[1]) for k in pair_receipts.SIDES}
            if None in hashes or len(hashes) != 1:
                return None
            if not (_collapse(before, family, left[family]) and _collapse(after, family, right[family])):
                return None
        if before != after:
            return None
        return dict(methods=len(families), baseline=sum(map(len, left.values())), block=sum(map(len, right.values())))
    except (OSError, ValueError, AttributeError, KeyError, TypeError, zipfile.BadZipFile, ElementTree.ParseError):
        return None


class RetryReports:
    def __init__(self):
        self.cache = {}

    def read(self, directory, app, manifest, totals, watch, stamp, report_arm):
        folders = {arm: directory / app / arm for arm in pair_receipts.SIDES}
        phases = {arm: manifest["phases"].get(app + "/" + arm, {}) for arm in folders}
        paths = [f / name for f in folders.values() for name in ("files.json", "junit.zip", "classpath.json")]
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
