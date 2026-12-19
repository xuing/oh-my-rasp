"""Find detection records echoed in both test outputs but absent from the agent file.

Output can contain application-provided text. It can prompt review, never establish
a detection, a block, or successful protection.
"""
import json
import zipfile


def _keys(path):
    from report_events import detection_key

    with path.open("rb") as stream:
        for line in stream:
            if not line.lstrip().startswith(b"{"):
                continue
            try:
                event = json.loads(line)
                key = detection_key(event)
            except ValueError:
                continue
            if (key and event.get("timestamp") and isinstance(event.get("hook"), str)
                    and isinstance(event.get("details"), dict)):
                yield key


def inspect(folder, phase):
    from evidence_index import verified
    from report_events import report_locations

    files = json.loads(verified(folder, "files.json", phase["files_sha256"]).read_bytes())
    if not all(name in files for name in ("events.jsonl", "junit.zip", "test.console.log")):
        return None
    console = set(_keys(verified(folder, "test.console.log", files["test.console.log"])))
    if not console:
        return None
    console.difference_update(_keys(verified(folder, "events.jsonl", files["events.jsonl"])))
    if not console:
        return None
    with zipfile.ZipFile(verified(folder, "junit.zip", files["junit.zip"])) as bundle:
        if len(bundle.infolist()) != phase["junit_xml"]:
            raise ValueError("Different JUnit file count")
        hits, unreadable, foreign = report_locations(bundle, "block", console)
    if unreadable or foreign:
        raise ValueError("Cannot verify JUnit output")
    # One event may be copied once per test and again at suite level.
    return len(hits) or None


class OutputReview:
    def __init__(self):
        self.cache = {}

    def read(self, directory, app, manifest, watch, stamp):
        folder = directory / app / "block"
        phase = manifest["phases"].get(app + "/block", {})
        files = [folder / name for name in ("files.json", "test.console.log", "junit.zip", "events.jsonl")]
        if not phase.get("files_sha256") or not phase.get("junit_xml"):
            return None
        watch.update(files)
        marks = [stamp(p) for p in files]
        key = (phase["files_sha256"], phase["junit_xml"], *marks)
        if folder not in self.cache or self.cache[folder][0] != key:
            try:
                count = inspect(folder, phase)
            except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
                return None
            if marks != [stamp(p) for p in files]:
                return None
            self.cache[folder] = key, count
        count = self.cache[folder][1]
        return dict(distinct=count, phase=phase["files_sha256"]) if count else None
