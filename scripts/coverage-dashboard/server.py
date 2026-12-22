#!/usr/bin/env python3
"""Serve the local evidence dashboard and atomically update its portable HTML snapshot."""

import argparse
from contextlib import closing
import datetime as dt
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
from pathlib import Path
import tempfile
import threading
from urllib.parse import urlsplit

from coverage_data import DashboardData, stamp, valid_sha

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
import project_storage
import application_diagnostics
import handoff_outcomes
import progress_store
import rule_sources

DEFAULT_ARCHIVE = project_storage.project_path("evidence")


def html(template, payload, live):
    # Escape before embedding JSON in a script element. JSON string escaping alone
    # does not prevent HTML's raw-text parser from recognizing a closing script tag.
    safe = (
        payload.decode()
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return (
        template.replace("__IS_LIVE__", "true" if live else "false", 1)
        .replace("__COVERAGE_DATA__", safe, 1)
        .encode()
    )


def publish(path, contents):
    project_storage.guard_output(path, "dashboard")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".coverage-", delete=False
    ) as f:
        pending = Path(f.name)
        try:
            f.write(contents)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            pending.unlink(missing_ok=True)
            raise
    try:
        os.replace(pending, path)
    finally:
        pending.unlink(missing_ok=True)


class Snapshots:
    def __init__(self, data, destination, database=None, *, json_snapshot=None):
        if json_snapshot is not None:
            if (json_snapshot.suffix != ".json" or json_snapshot.is_symlink()
                    or json_snapshot.resolve() in {p.resolve() for p in (destination, database) if p}):
                raise ValueError("Use a separate JSON file for the dashboard export")
            project_storage.guard_output(json_snapshot, "dashboard")
        self.json_snapshot = json_snapshot
        self.database = database
        self.current = None
        self.data = data
        self.destination = destination
        self.fingerprint = None
        self.snapshot = None
        self.stale = False
        self.diagnostics = handoff_outcomes.Handoff(application_diagnostics.read)

    def check_inputs(self, build):
        files = progress_store.verification_files(self.data.archive, build)
        marks = [stamp(path) for path in files]
        if build:
            marks.append(stamp(self.data.archive / "candidates" / ("sha256-" + build) / "build.json"))
            marks.extend(stamp(p) for p in application_diagnostics.pointers(self.data.archive, build))
            marks.extend(stamp(p) for p in sorted(self.diagnostics.watched))
        activity = progress_store.guest_activity(self.data.archive, build)
        marks.append(("guest-activity", tuple(sorted((k, v["phase"]) for k,v in activity.items()))))
        return files, marks, activity

    def refresh(self):
        if self.database and self.database.exists():
            if self.database.is_symlink() or self.database.resolve() == self.destination.resolve():
                raise ValueError("Invalid destination for test progress")
            with self.database.open("rb") as existing:
                header = existing.read(72)
            if (not header.startswith(b"SQLite format 3\0") or int.from_bytes(header[68:72], "big") != progress_store.DATABASE_ID):
                raise ValueError("Refusing to replace an unrelated database")
        versions, sources = self.data.inputs()
        template = HERE / "dashboard.html"
        styles, script = HERE / "dashboard.css", HERE / "dashboard.js"
        extra_js, extra_css = HERE / "progress.js", HERE / "progress.css"
        versions.extend(stamp(p) for p in (template, styles, script, extra_js, extra_css))
        files, marks, activity = self.check_inputs(self.current)
        if self.json_snapshot and self.json_snapshot.is_symlink():
            raise ValueError("Redirected dashboard export")
        if versions + marks == self.fingerprint and all(
                p.is_file() for p in (self.destination, self.database, self.json_snapshot) if p):
            self.stale = False
            return
        view = self.data.build(sources)
        view["updated"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        phases = progress_store.phase_rows(self.data.archive, view)
        current = view.get("default")
        if current != self.current:
            files, marks, activity = self.check_inputs(current)
        history = progress_store.read_verifications(files)
        pointers = application_diagnostics.pointers(self.data.archive, current)
        controls, invalid = self.diagnostics.collect([p for p in pointers if p.is_file()], self.data.archive, stamp)
        if invalid:
            view["warnings"].append("有补充实验与原始记录不符，已保留应用测试结果。")
        locations = rule_sources.locations(self.data.repo, self.data.archive, view)
        revisions = {row["revision"] for fragments in locations.values() for row in fragments}
        if len(revisions) == 1:
            view["measuredRevision"] = revisions.pop()
        with closing(progress_store.build_database(view, activity=activity, phases=phases, history=history,
                                                   binding=self.data.publication, locations=locations,
                                                   diagnostics=controls.values())) as db:
            view["progress"] = progress_store.project(db, locations)
            database = db.serialize() if self.database else None
        view.pop("checkFacts", None)
        payload = json.dumps(
            view, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode()
        template_text = (
            template.read_text()
            .replace("__COVERAGE_STYLES__", styles.read_text() + "\n" + extra_css.read_text())
            .replace("__COVERAGE_JS__", extra_js.read_text() + "\n" + script.read_text())
        )
        if self.database:
            publish(self.database, database)
        publish(self.destination, html(template_text, payload, False))
        if self.json_snapshot:
            publish(self.json_snapshot, payload)
        self.snapshot = (
            html(template_text, payload, True),
            payload,
            '"' + hashlib.sha256(payload).hexdigest() + '"',
        )
        self.current = current
        self.fingerprint = versions + marks
        self.stale = False

    def watch(self, interval, stop):
        while not stop.wait(interval):
            try:
                self.refresh()
            except (Exception, SystemExit) as exc:
                self.stale = True
                print(
                    f"Refresh failed ({type(exc).__name__}); retaining the last snapshot.",
                    flush=True,
                )


def handler(store):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.respond(False)

        def do_HEAD(self):
            self.respond(True)

        def respond(self, head):
            if self.headers.get("Host", "").split(":")[0].lower() not in (
                "127.0.0.1",
                "localhost",
            ):
                self.send_error(HTTPStatus.FORBIDDEN)
                return
            page, payload, etag = store.snapshot
            route = urlsplit(self.path).path
            if route not in ("/", "/api/coverage.json"):
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            is_page = route == "/"
            body = page if is_page else payload
            unchanged = not is_page and self.headers.get("If-None-Match") == etag
            self.send_response(304 if unchanged else 200)
            self.send_header("Cache-Control", "no-cache")
            self.send_header("ETag", etag)
            self.send_header("X-Coverage-Stale", str(int(store.stale)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            if not unchanged:
                self.send_header(
                    "Content-Type",
                    ("text/html" if is_page else "application/json")
                    + "; charset=utf-8",
                )
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head and not unchanged:
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    return Handler


def parse_options(argv=None, description=__doc__):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument(
        "--snapshot",
        type=Path,
        help="portable HTML file (defaults to dashboard/index.html in the project layout)",
    )
    parser.add_argument(
        "--vulhub-reports",
        type=Path,
        action="append",
        help="runner runs directory; repeat as needed",
    )
    parser.add_argument(
        "--historical-inventory",
        type=Path,
        help="optional retained vulhub_evidence JSON inventory",
    )
    parser.add_argument(
        "--default-candidate",
        help="fallback formal ledger SHA-256 when no verified full quick check is available",
    )
    parser.add_argument("--database", type=Path, help="Progress SQLite file for this dashboard")
    parser.add_argument("--json-snapshot", type=Path,
                        help="Also write the filtered /api/coverage.json response for a private static site")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument(
        "--once", action="store_true", help="write the HTML snapshot and exit"
    )
    args = parser.parse_args(argv)
    if args.interval < 1 or not 0 <= args.port <= 65535:
        parser.error("Invalid interval or port.")
    if args.default_candidate is not None and not valid_sha(args.default_candidate):
        parser.error("--default-candidate must be a complete lowercase SHA-256 digest")
    return args


def main():
    args = parse_options()
    archive = args.archive.resolve()
    if (
        archive == DEFAULT_ARCHIVE
        or archive.name == "evidence"
        or (archive / "candidates").is_dir()
    ):
        dashboard = (
            project_storage.project_path("dashboard")
            if archive == DEFAULT_ARCHIVE
            else archive.parent / "dashboard"
        )
        default_inventory = dashboard / "sources/vulhub-inventory.json"
    else:
        dashboard = archive / "coverage-dashboard"
        default_inventory = (
            archive / "coverage-dashboard-evidence/vulhub-inventory.json"
        )
    snapshot = args.snapshot or dashboard / "index.html"
    inventory = args.historical_inventory or default_inventory
    database = args.database or (dashboard / "progress.sqlite3" if snapshot == dashboard / "index.html" else None)
    if database:
        if database.suffix != ".sqlite3" or database.is_symlink() or database.resolve() == snapshot.resolve():
            raise ValueError("Choose a separate regular .sqlite3 file")
        project_storage.guard_output(database, "dashboard")
    store = Snapshots(
        DashboardData(
            ROOT, archive, args.vulhub_reports, inventory, args.default_candidate
        ),
        snapshot,
        database,
        json_snapshot=args.json_snapshot,
    )
    store.refresh()
    if args.once:
        return
    stop = threading.Event()
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler(store)) as server:
        print(f"Coverage dashboard http://127.0.0.1:{server.server_port}/", flush=True)
        threading.Thread(
            target=store.watch, args=(args.interval, stop), daemon=True
        ).start()
        try:
            server.serve_forever()
        finally:
            stop.set()


if __name__ == "__main__":
    main()
