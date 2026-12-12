#!/usr/bin/env python3
"""Serve the local evidence dashboard and atomically update its portable HTML snapshot."""

import argparse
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
    def __init__(self, data, destination):
        self.data = data
        self.destination = destination
        self.fingerprint = None
        self.snapshot = None
        self.stale = False

    def refresh(self):
        versions, sources = self.data.inputs()
        template = HERE / "dashboard.html"
        styles, script = HERE / "dashboard.css", HERE / "dashboard.js"
        versions.extend((stamp(template), stamp(styles), stamp(script)))
        if versions == self.fingerprint and self.destination.is_file():
            self.stale = False
            return
        view = self.data.build(sources)
        view["updated"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        payload = json.dumps(
            view, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode()
        template_text = (
            template.read_text()
            .replace("__COVERAGE_STYLES__", styles.read_text())
            .replace("__COVERAGE_JS__", script.read_text())
        )
        publish(self.destination, html(template_text, payload, False))
        self.snapshot = (
            html(template_text, payload, True),
            payload,
            '"' + hashlib.sha256(payload).hexdigest() + '"',
        )
        self.fingerprint = versions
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
    store = Snapshots(
        DashboardData(
            ROOT, archive, args.vulhub_reports, inventory, args.default_candidate
        ),
        snapshot,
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
