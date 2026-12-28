#!/usr/bin/env python3
"""Keeps an application of apps.toml with its build and test libraries, so that the live check need not
clone and build it each time, nor ask a repository in the Internet for anything.

The checkout CACHE/src/APP and the home CACHE/home/APP go into one archive, which live-prepare.yml uploads as an
artifact of GitHub Actions. The name of the archive holds a hash of everything that decides what `prepare` makes, so a
changed entry of apps.toml asks for an archive that does not exist yet. The store only makes a run faster: where there
is no archive, or a damaged one, live.py gets the application ready as if nothing had ever been kept.

  prepared.py build APP FOLDER               prepare a new checkout with the test libraries and pack it
  prepared.py name APP                       prepared-APP-KEY
  prepared.py missing [--days N] [APP...]    the applications (default: all) that have no archive, or one that is gone in
                                             N days, as JSON: the matrix of the job that makes them
  prepared.py pack APP FOLDER                packs what `run.py --prepare-only --app APP` made into FOLDER/prepared-APP-KEY
  prepared.py fetch APP                      downloads the newest archive and unpacks it; exit code 1 when there is none

`missing` and `fetch` ask GitHub with GH_TOKEN, or on a developer's machine with the token of `gh`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # noqa: E402  (the runner of one application, beside this file)

# Raise it when run.py, live-prepare.yml or this file changes what an archive holds, and every archive is made again.
FORMAT = 2
# What run.py reads of an application until its `prepare` has ended. The test command and the limits are not in it.
DECIDES = ("repo", "ref", "submodules", "image", "java", "toolchain", "chromium", "docker_args", "docker_socket",
           "prepare", "fresh_prepare")
# A module that was built and installed is in the archive twice, far apart: hence the long window.
ZSTD = "zstd --long=30"
REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "xuing/oh-my-rasp")
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
THIS_RUN = int(os.environ.get("GITHUB_RUN_ID", 0))


def name_of(app: dict) -> str:
    fields = {field: app[field] for field in DECIDES}
    # Keep existing keys for applications that still warm the cache with a test run.
    if app["test_runtime_prepared"]:
        fields["test_runtime_prepared"] = True
    decided = json.dumps([FORMAT, fields], sort_keys=True)
    return f"prepared-{app['name']}-{hashlib.sha256(decided.encode()).hexdigest()[:16]}"


def parts(app: dict) -> list[str]:
    return [f"src/{app['name']}", f"home/{app['name']}"]


def forget_failures(name: str) -> None:
    """Maven notes what a repository did not hand out, and does not ask for it again on the same day."""
    for note in (run.CACHE / "home" / name).rglob("*.lastUpdated"):
        note.unlink()


def build(app: dict, folder: Path) -> Path:
    """Populate a new cache. Only the later live check measures the application."""
    command = [sys.executable, str(Path(run.__file__).resolve()), "--no-archive", "--app", app["name"]]
    subprocess.run([*command, "--prepare-only"], check=True)
    if not app["test_runtime_prepared"]:
        # Some build tools fetch test dependencies only when tests actually run.
        # As before, a failed warm-up can still leave useful dependencies in the cache.
        subprocess.run([*command, "--skip-prepare", "--arm", "baseline", "--chosen", "--limit", "600"], check=False)
    return pack(app, folder)


def pack(app: dict, folder: Path) -> Path:
    """The archive keeps times to the nanosecond: build tools compare them to see what they have to make again."""
    forget_failures(app["name"])
    folder.mkdir(parents=True, exist_ok=True)
    archive = folder / name_of(app)
    subprocess.run(["tar", "--create", "--format=posix", f"--use-compress-program={ZSTD} -T0", f"--file={archive}",
                    f"--directory={run.CACHE}", *parts(app)], check=True)
    return archive


def unpack(app: dict, stream) -> str:
    """Hands the archive to tar while it arrives, and returns its SHA-256."""
    run.CACHE.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    with subprocess.Popen(["tar", "--extract", "--preserve-permissions", f"--use-compress-program={ZSTD}",
                           f"--directory={run.CACHE}", *parts(app)], stdin=subprocess.PIPE) as tar:
        while block := stream.read(1 << 20):
            digest.update(block)
            tar.stdin.write(block)
    if tar.returncode:
        raise OSError(f"tar ended with {tar.returncode}")
    return digest.hexdigest()


def token() -> str:
    return os.environ.get("GH_TOKEN") or subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True).stdout.strip()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def ask(path: str):
    """An answer of the API. A download is a redirect to a storage that must not see the token, so it is followed by hand."""
    request = urllib.request.Request(f"{API}/repos/{REPOSITORY}/actions/{path}",
                                     headers={"Authorization": f"Bearer {token()}", "Accept": "application/vnd.github+json"})
    try:
        return urllib.request.build_opener(NoRedirect).open(request, timeout=60)
    except urllib.error.HTTPError as answer:
        if answer.code != 302:
            raise
        return urllib.request.urlopen(answer.headers["Location"], timeout=60)


def newest(artifacts: list[dict], days: float = 0) -> dict | None:
    """The newest artifact that may be used and is still there in so many days.

    Anybody can open a pull request from a fork, and its run can upload anything under any name. So an artifact counts
    only when a branch of this repository made it, or this very run.
    """
    def usable(artifact: dict) -> bool:
        made_by = artifact.get("workflow_run") or {}
        ours = made_by.get("repository_id") is not None and made_by.get("head_repository_id") == made_by["repository_id"]
        until = datetime.fromisoformat(artifact["expires_at"])
        return (ours or made_by.get("id") == THIS_RUN) and not artifact["expired"] and until > datetime.now(timezone.utc) + timedelta(days=days)
    return max(filter(usable, artifacts), key=lambda artifact: artifact["created_at"], default=None)


def find(app: dict, days: float = 0) -> dict | None:
    with ask("artifacts?" + urllib.parse.urlencode({"name": name_of(app), "per_page": 100})) as answer:
        return newest(json.load(answer)["artifacts"], days)


def fetch(app: dict) -> bool:
    """Unpacks the newest archive. False when there is none or it is damaged; nothing of it is left then."""
    places = [run.CACHE / part for part in parts(app)]
    if any(place.exists() for place in places):
        print(f"{app['name']}: there is a checkout in {run.CACHE} already, so no archive is unpacked over it", flush=True)
        return False
    started = time.time()
    try:
        artifact = find(app)
        if artifact is None:
            print(f"{app['name']}: no archive {name_of(app)}", flush=True)
            return False
        with ask(f"artifacts/{artifact['id']}/zip") as stream:
            digest = "sha256:" + unpack(app, stream)
        if digest != artifact["digest"]:
            raise OSError(f"it has the digest {digest}, and GitHub says {artifact['digest']}")
    except Exception as error:  # Whatever is wrong with the store, the application can be got ready without it.
        print(f"{app['name']}: the archive {name_of(app)} is of no use: {error!r}", flush=True)
        for place in places:
            shutil.rmtree(place, ignore_errors=True)
        return False
    print(f"{app['name']}: unpacked {artifact['size_in_bytes'] >> 20} MB of {artifact['created_at']} in {time.time() - started:.0f} s", flush=True)
    return True


def missing(apps: list[dict], days: float) -> list[str]:
    try:
        with ThreadPoolExecutor(8) as pool:
            return [app["name"] for app, artifact in zip(apps, pool.map(lambda app: find(app, days), apps)) if artifact is None]
    except Exception as error:  # Then the shares find out for themselves.
        print(f"GitHub does not say which archives there are: {error!r}", file=sys.stderr)
        return []


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("name", "pack", "build", "fetch"):
        commands.add_parser(command).add_argument("app")
        if command in ("pack", "build"):
            commands.choices[command].add_argument("folder", type=Path)
    commands.add_parser("missing").add_argument("app", nargs="*")
    commands.choices["missing"].add_argument("--days", type=float, default=0)
    options = parser.parse_args()
    apps = run.load_apps()
    if options.command == "missing":
        print(json.dumps(missing([apps[name] for name in options.app or apps], options.days)))
        return
    app = apps[options.app]
    if options.command == "name":
        print(name_of(app))
    elif options.command in ("pack", "build"):
        archive = build(app, options.folder) if options.command == "build" else pack(app, options.folder)
        print(f"{archive}: {archive.stat().st_size >> 20} MB")
    elif not fetch(app):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
