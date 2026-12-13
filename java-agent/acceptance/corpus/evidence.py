#!/usr/bin/env python3
"""Local, versioned JVM evidence for the benign application corpus. See README.md."""
from __future__ import annotations

import argparse
import contextlib
from collections import Counter
import fcntl
import datetime
import errno
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
import subprocess
import uuid
import xml.etree.ElementTree as ET
import zipfile

FILES = ("source-tree.json", "test-steps.tsv", "junit-platform.zip", "platform-listener.jar", "platform-init.gradle", "summary.json", "tests.json", "events.jsonl", "initial-fixture.json", "container.json",
         "test.console.log", "prepare.console.log", "origin.json", "java.args", "java-launches.txt")
CLASSPATH_KEYS = {"java.class.path", "surefire.test.class.path", "jdk.module.path", "sun.boot.class.path"}
RUNTIME_KEYS = {"java.home", "java.vendor", "java.version", "java.runtime.version", "java.vm.name",
                "java.vm.vendor", "java.vm.version", "os.name", "os.arch", "os.version"}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@contextlib.contextmanager
def lock_app(app, *roots):
    with contextlib.ExitStack() as locks:
        for root in sorted({p.resolve() for p in roots}):
            directory = root / ".corpus-cli-locks"
            directory.mkdir(parents=True, exist_ok=True)
            f = locks.enter_context((directory / (app + ".lock")).open("a"))
            fcntl.flock(f, fcntl.LOCK_EX)
        yield


def write_json(path, data):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as out:
        json.dump(data, out, indent=2, sort_keys=True)
        out.write("\n")
    Path(out.name).replace(path)


def safe_file(root, name):
    rel = PurePosixPath(name)
    if not rel.parts or rel.is_absolute() or ".." in rel.parts or "\\" in name:
        raise ValueError(f"Invalid evidence path {name!r}")
    path = root / rel
    if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError(f"Missing or invalid evidence file: {path}")
    return path


def object_path(root, digest):
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid object digest")
    return root / "objects" / digest[:2] / digest[2:]


def save_object(store, path):
    digest = sha256(path)
    dest = object_path(store, digest)
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
            pending = Path(tmp.name)
        try:
            shutil.copyfile(path, pending)
            if sha256(pending) != digest:
                raise ValueError(f"Artifact changed during collection: {path}")
            pending.replace(dest)
        finally:
            pending.unlink(missing_ok=True)
    return digest


def publish_staged_archive(store, path):
    """Move a finished ZIP from a private directory on the evidence filesystem into the object store."""
    digest = sha256(path)
    dest = object_path(store, digest)
    if dest.exists():
        if sha256(dest) != digest:
            raise ValueError(f"Stored archive checksum mismatch: {dest}")
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        path.replace(dest)
    return digest


def read_fixture(relative, files, archive=None):
    checksum = hashlib.sha256()
    count, size = 0, 0
    for name, path in files:
        output = contextlib.nullcontext()
        if archive is not None:
            if "\\" in name:
                raise ValueError("Prepared fixture member is not a portable relative path")
            entry = zipfile.ZipInfo(name)  # Fixed ZIP timestamp independent of the checkout.
            entry.compress_type = zipfile.ZIP_DEFLATED
            output = archive.open(entry, "w", force_zip64=True)
        digest = hashlib.sha256()
        with output as target, path.open("rb") as source:
            while chunk := source.read(1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
                if target is not None:
                    target.write(chunk)
        checksum.update(name.encode() + b"\0" + digest.digest())
        count += 1
    if not count:
        raise ValueError(f"Prepared fixture {relative} has no data files")
    return {"path": relative, "sha256": checksum.hexdigest(), "file_count": count, "bytes": size}


def verify_fixture(store, receipt):
    digest = receipt["zip_sha256"]
    obj = object_path(store, digest)
    path = safe_file(store, obj.relative_to(store).as_posix())
    if sha256(path) != digest:
        raise ValueError("Prepared fixture ZIP checksum mismatch")
    checksum = hashlib.sha256()
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        if (not entries or len(entries) != receipt["file_count"] or len(names) != len(set(names))
                or sum(entry.file_size for entry in entries) != receipt["bytes"]):
            raise ValueError("Prepared fixture inventory mismatch")
        for entry in entries:
            rel = PurePosixPath(entry.filename)
            if rel.is_absolute() or ".." in rel.parts or rel.as_posix() != entry.filename or "\\" in entry.filename:
                raise ValueError("Invalid prepared fixture member")
            with archive.open(entry) as src:
                contents = hashlib.file_digest(src, "sha256").digest()
            checksum.update(entry.filename.encode() + b"\0" + contents)
    if checksum.hexdigest() != receipt["sha256"]:
        raise ValueError("Prepared fixture content differs from the measured input")
    return path


def tracked_source(src, store):
    """Identify the checkout and save its tracked patch before the application starts."""
    if not (src / ".git").exists():
        return {"state": "unavailable"}
    command = ["git", "--no-optional-locks", "-C", str(src)]
    head = subprocess.check_output([*command, "rev-parse", "--verify", "HEAD"], text=True).strip()
    with tempfile.NamedTemporaryFile(dir=store, prefix=".source-") as patch:
        subprocess.run([*command, "diff", "--no-ext-diff", "--no-textconv", "--binary", "--full-index",
                        "--no-color", "--no-renames", "--ignore-submodules=dirty", "--src-prefix=a/",
                        "--dst-prefix=b/", head, "--"], stdout=patch, check=True)
        patch.flush()
        digest = save_object(store, Path(patch.name)) if os.fstat(patch.fileno()).st_size else None
    return {"state": "observed", "commit": head, "patch_sha256": digest}


def check_class_member(name, seen):
    member = PurePosixPath(name)
    if (not name.endswith(".class") or member.is_absolute() or ".." in member.parts
            or member.as_posix() != name or "\\" in name or "\0" in name or name in seen):
        raise ValueError("Invalid or repeated class file name")


def archive_classes(store, members):
    """Preserve the supplied member order and hash the same bytes that enter the ZIP."""
    hashes = {}
    with tempfile.TemporaryDirectory(dir=store, prefix=".classes-") as tmp:
        archive = Path(tmp) / "classes.jar"
        # Avoid one remote seek and header rewrite per class on a mounted archive.
        with tempfile.SpooledTemporaryFile(max_size=32 << 20, dir=tmp) as staged:
            with zipfile.ZipFile(staged, "w") as target:
                for name, data in members:
                    check_class_member(name, hashes)
                    hashes[name] = hashlib.sha256(data).hexdigest()
                    target.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
            staged.seek(0)
            with archive.open("wb") as output:
                shutil.copyfileobj(staged, output, length=1 << 20)
        return publish_staged_archive(store, archive), hashes


def class_files(root, *, tests=False):
    for path in sorted(root.rglob("*.class")):
        if tests and (path.is_symlink() or not path.is_file()):
            continue
        name = path.relative_to(root).as_posix()
        yield name, safe_file(root, name).read_bytes()


def class_directory(store, root):
    return archive_classes(store, class_files(root))[0]


def class_fingerprints(path):
    """Inspect only the archived class bytes, without extracting or loading them."""
    source = io.BytesIO(path.read_bytes()) if path.stat().st_size <= 32 << 20 else path
    hashes = {}
    with zipfile.ZipFile(source) as archive:
        for item in archive.infolist():
            check_class_member(item.filename, hashes)
            with archive.open(item) as stream:
                hashes[item.filename] = hashlib.file_digest(stream, "sha256").hexdigest()
    return hashes


def verify_test_classes(path, expected):
    if class_fingerprints(path) != expected:
        raise ValueError("Archived test class files differ from the recorded fingerprints")


def runtime_image_receipt(store, key, receipt_sha):
    """Locate the exact export bound to this run, including imports from other engines."""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", key) or not re.fullmatch(r"[0-9a-f]{64}", receipt_sha):
        raise ValueError("Invalid runtime image key or receipt digest")
    base = Path("images") / key[7:]
    for directory in (base, base / "variants" / receipt_sha):
        rel = (directory / "image.json").as_posix()
        if not (store / rel).is_file():
            continue
        raw = safe_file(store, rel).read_bytes()
        if hashlib.sha256(raw).hexdigest() == receipt_sha:
            data = json.loads(raw)
            if (data["platform_manifest"] or data["image_id"]) != key:
                raise ValueError("Runtime image identity mismatch")
            return directory, data
    raise ValueError(f"Missing or mismatched runtime image receipt for {key}: {receipt_sha}")


def import_runtime_image(source, store, key, receipt_sha):
    """Publish a sealed export without replacing other representations of the same platform."""
    source_dir, receipt = runtime_image_receipt(source, key, receipt_sha)
    source_tar = safe_file(source, (source_dir / "image.tar").as_posix())
    base = store / "images" / key[7:]
    for dest in (base, base / "variants" / receipt_sha):
        if dest.resolve() != store.resolve() / dest.relative_to(store):
            raise ValueError("Redirected runtime image destination")
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".incoming-") as tmp:
                stage = Path(tmp) / "data"
                stage.mkdir()
                shutil.copyfile(source_tar, stage / "image.tar")
                shutil.copyfile(safe_file(source, (source_dir / "image.json").as_posix()), stage / "image.json")
                if (sha256(stage / "image.json") != receipt_sha or (stage / "image.tar").stat().st_size != receipt["bytes"]
                        or sha256(stage / "image.tar") != receipt["sha256"]):
                    raise ValueError("Imported runtime image checksum mismatch")
                try:
                    stage.rename(dest)
                    return dest
                except OSError as err:
                    if err.errno not in (errno.EEXIST, errno.ENOTEMPTY) or not dest.is_dir():
                        raise
        rel = dest.relative_to(store)
        raw = safe_file(store, (rel / "image.json").as_posix()).read_bytes()
        existing = json.loads(raw)
        if (existing["platform_manifest"] or existing["image_id"]) != key:
            raise ValueError("Conflicting runtime image platform")
        if hashlib.sha256(raw).hexdigest() == receipt_sha:
            tar = safe_file(store, (rel / "image.tar").as_posix())
            if tar.stat().st_size != receipt["bytes"] or sha256(tar) != receipt["sha256"]:
                raise ValueError("Stored runtime image checksum mismatch")
            return dest
    raise ValueError("Conflicting runtime image export receipt")


def retain_runtime_image(store, image_id, platform):
    """Store the measured image once. A tag can move, so only accept an immutable ID."""
    key = platform or image_id
    if not all(re.fullmatch(r"sha256:[0-9a-f]{64}", v or "") for v in (image_id, key)):
        raise ValueError("Missing immutable image identity")
    parent = store / "images"
    parent.mkdir(exist_ok=True)
    dest = parent / key[7:]
    if not dest.exists():
        with tempfile.TemporaryDirectory(dir=parent, prefix=".incoming-") as tmp:
            stage = Path(tmp) / "data"
            stage.mkdir()
            tar = stage / "image.tar"
            subprocess.run(["docker", "image", "save", "--output", str(tar), image_id],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            write_json(stage / "image.json", {"image_id": image_id, "platform_manifest": platform,
                                              "bytes": tar.stat().st_size, "sha256": sha256(tar)})
            try:
                stage.rename(dest)
            except OSError as err:
                if err.errno not in (errno.EEXIST, errno.ENOTEMPTY) or not dest.is_dir():
                    raise
    receipt = json.loads(safe_file(dest, "image.json").read_bytes())
    if (receipt["platform_manifest"] or receipt["image_id"]) != key:
        raise ValueError(f"Conflicting runtime image: {dest}")
    return {"key": key, "receipt_sha256": sha256(dest / "image.json")}


def diagnostic_stamps(src, directories, suffixes):
    stamps = {}
    for directory in directories:
        if not directory.is_dir() or directory.is_symlink():
            continue
        for file in directory.iterdir():
            if not file.name.endswith(suffixes) or not file.is_file():
                continue
            relative = file.relative_to(src).as_posix()
            stat = safe_file(src, relative).stat()
            stamps[relative] = (stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
    return stamps


def maven_diagnostics(src):
    """Identify Surefire and Failsafe output, including forks that never produced JUnit XML."""
    directories = (directory for name in ("surefire-reports", "failsafe-reports") for directory in src.glob("**/" + name))
    return diagnostic_stamps(src, directories, (".txt", ".dump", ".dumpstream"))


def gradle_test_results(src):
    """Gradle can leave partial binary test output when a worker exits before XML publication."""
    return diagnostic_stamps(src, src.glob("**/test-results/*/binary"), (".bin", ".bin.idx"))


def archive_changed_diagnostics(stage, filename, src, before, snapshot):
    if before is None:
        return
    changed = sorted(relative for relative, stamp in snapshot(src).items() if before.get(relative) != stamp)
    if changed:
        with zipfile.ZipFile(stage / filename, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for relative in changed:
                archive.write(safe_file(src, relative), relative)


def class_headers(jar, qualified):
    """Report bytecode providers, including versioned entries, without loading the class."""
    internal = qualified.replace(".", "/") + ".class"
    pattern = re.compile(r"(?:META-INF/versions/([0-9]+)/)?" + re.escape(internal))
    headers = []
    with zipfile.ZipFile(jar) as z:
        for name in z.namelist():
            match = pattern.fullmatch(name)
            if match:
                with z.open(name) as stream:
                    header = stream.read(8)
                if len(header) != 8 or header[:4] != b"\xca\xfe\xba\xbe":
                    raise ValueError(f"Invalid class header in {jar}: {name}")
                headers.append({"entry": name, "major": int.from_bytes(header[6:], "big"),
                                "versioned_directory": match[1]})
    return headers


def read_jvm_metadata(snapshots, file):
    """Read one completed metadata file. A shared filesystem may invalidate a newly opened handle."""
    relative = file.relative_to(snapshots).as_posix()
    try:
        return safe_file(snapshots, relative).read_bytes()
    except OSError as exc:
        if exc.errno not in (errno.EBADF, errno.ESTALE):
            raise
    # Validate the path again before a single fresh open. Never skip a file, retry a
    # failed checksum or restart the JVM just because the first handle went stale.
    return safe_file(snapshots, relative).read_bytes()


def observed_open_archives(snapshots):
    """Map sampled JAR/ZIP paths in the workload mounts to the JVMs that held them open."""
    opened = {}
    for file in sorted(snapshots.glob("*/open-archives.nul")):
        raw_paths = read_jvm_metadata(snapshots, file)
        for raw in dict.fromkeys(raw_paths.decode(errors="replace").split("\0")):
            path = PurePosixPath(raw)
            if (".." not in path.parts and path.suffix.lower() in (".jar", ".zip")
                    and (path.is_relative_to("/work/src") or path.is_relative_to("/work/home"))):
                opened.setdefault(raw, []).append(file.parent.name)
    return opened


def capture_classpaths(reports, snapshots, src, home, store):
    """Copy artifacts from the workload's mounts only. Keep order, source and unresolved entries."""
    paths = {}
    runtimes = {}
    def remember(mapping, data, origin):
        key = json.dumps(data, sort_keys=True)
        mapping.setdefault(key, {"value": data, "sources": []})["sources"].append(origin)

    def classpath(raw, origin, cwd):
        ordered = []
        for entry in raw.split(":"):
            if not PurePosixPath(entry).is_absolute() and cwd and PurePosixPath(cwd).is_absolute():
                entry = str(PurePosixPath(cwd) / entry)
            ordered.append(entry)
        remember(paths, ordered, origin)

    for p in reports:
        try:
            doc = ET.parse(p)
        except ET.ParseError:
            continue
        props = {x.get("name"): x.get("value", "") for x in doc.iter("property")}
        origin = p.relative_to(src).as_posix()
        runtime = {k: props[k] for k in RUNTIME_KEYS if k in props}
        if runtime:
            remember(runtimes, runtime, origin)
        for key in sorted(CLASSPATH_KEYS & props.keys()):
            classpath(props[key], origin + ":" + key, props.get("user.dir"))

    for f in sorted(snapshots.glob("*/classpath.nul")):
        for value in read_jvm_metadata(snapshots, f).decode(errors="replace").split("\0"):
            if value:
                cwd = f.with_name("cwd")
                directory = read_jvm_metadata(snapshots, cwd).decode(errors="replace").strip() if cwd.exists() else None
                classpath(value, "jvm/" + f.parent.name, directory)
    declared = dict.fromkeys(raw for obs in paths.values() for raw in obs["value"])
    mounts = {PurePosixPath("/work/src"): src, PurePosixPath("/work/home"): home}
    opened = observed_open_archives(snapshots)

    entries = {}
    for raw in dict.fromkeys([*declared, *opened]):
        entry = entries[raw] = {"status": "unresolved"}
        path = PurePosixPath(raw)
        if ".." in path.parts or not path.is_absolute():
            continue
        for mount, host in mounts.items():
            if host is None or not path.is_relative_to(mount):
                continue
            local = host / path.relative_to(mount)
            if not local.resolve().is_relative_to(host.resolve()):
                break
            if local.is_file() and local.suffix.lower() in (".jar", ".zip") and zipfile.is_zipfile(local):
                entry.update(status="jar", sha256=save_object(store, local))
            elif local.is_dir() and (local.parts[-2:] == ("target", "classes") or
                                     ("classes" in local.parts and local.name == "main")):
                entry.update(status="class-directory", sha256=class_directory(store, local))
            elif local.exists():
                entry["status"] = "metadata-only"
                test_output = path.match("target/test-classes") or (
                    path.match("build/classes/*/*") and "test" in path.name.lower())
                if local.is_dir() and test_output:
                    digest, hashes = archive_classes(store, class_files(local, tests=True))
                    entry.update(status="test-class-directory", sha256=digest, test_class_sha256=hashes)
            break
    return {"reported_runtimes": list(runtimes.values()), "classpaths": list(paths.values()),
            "entries": {raw: entries[raw] for raw in declared},
            "open_archives": {raw: dict(entries[raw], processes=processes) for raw, processes in opened.items()}}


class Archive:
    def __init__(self, directory, app_manifest, agent, apps, arms, jfr=False, historical=False):
        self.store = directory.resolve(strict=True)
        self.jfr = jfr
        self.path = self.store / (datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                                  + "-" + uuid.uuid4().hex[:12])
        self.path.mkdir(mode=0o700)
        shutil.copyfile(app_manifest, self.path / "apps.toml")
        self.meta = {"schema": 1, "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     "state": "collecting", "historical": historical, "jfr_requested": jfr,
                     "selected_apps": list(apps), "selected_arms": list(arms), "phases": {},
                     "apps_sha256": sha256(self.path / "apps.toml"), "agent_sha256": None}
        self.meta["collector_files"] = {}
        directory = self.path / "collector"
        directory.mkdir()
        files = ("Dockerfile", "evidence.py", "evidence_index.py", "platform_ids.py", "process_events.py", "run.py", "jvm-observe.sh",
                 "jvm-evidence.jfc", "platform-listener/build.sh", "platform-listener/init.gradle",
                 "platform-listener/src/io/ohmyrasp/corpus/PlatformIdentityListener.java",
                 "platform-listener/resources/META-INF/services/org.junit.platform.launcher.TestExecutionListener")
        for filename in files:
            (directory / filename).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path(__file__).parent / filename, directory / filename)
            self.meta["collector_files"]["collector/" + filename] = sha256(directory / filename)
        settings = [self.meta["collector_files"]["collector/jvm-observe.sh"]]
        if jfr:
            settings.append(self.meta["collector_files"]["collector/jvm-evidence.jfc"])
        self.capture_signature = hashlib.sha256(" ".join(settings).encode()).hexdigest()
        self.meta["capture_signature"] = self.capture_signature
        if agent is not None:
            shutil.copyfile(agent, self.path / "agent.jar")
            self.meta["agent_sha256"] = sha256(self.path / "agent.jar")
            if sha256(agent) != self.meta["agent_sha256"]:
                raise ValueError("Agent changed during archiving")
        write_json(self.path / "run.json", self.meta)

    def record_image(self, image_id, platform):
        key = platform or image_id
        saved = self.meta.setdefault("runtime_images", {})
        errors = self.meta.setdefault("unavailable_images", {})
        if key not in saved and key not in errors:
            try:
                record = retain_runtime_image(self.store, image_id, platform)
                saved[key] = record["receipt_sha256"]
            except subprocess.CalledProcessError as err:
                errors[key] = (err.stderr or str(err)).strip()
            write_json(self.path / "run.json", self.meta)

    def finish(self, state):
        self.meta["state"] = state
        write_json(self.path / "run.json", self.meta)

    def capture(self, name, arm, out, reports=None, src=None, home=None, diagnostics_before=None, gradle_before=None):
        if (name not in self.meta["selected_apps"] or not re.fullmatch("[a-z0-9][a-z0-9._-]*", name)
                or arm not in ("prepare", "baseline", "block", "monitor")):
            raise ValueError(f"Invalid archive phase: {name}/{arm}")
        parent = self.path / name
        parent.mkdir(exist_ok=True)
        dest = parent / arm
        if dest.exists():
            raise FileExistsError(dest)
        with tempfile.TemporaryDirectory(dir=parent, prefix=".incoming-") as tmp:
            stage = Path(tmp) / "data"
            stage.mkdir()
            for filename in FILES:
                if (out / filename).exists():
                    shutil.copyfile(safe_file(out, filename), stage / filename)
            if (out / "jvm").is_symlink():
                raise ValueError("Invalid JVM evidence directory")
            if (out / "jvm").is_dir():
                for f in sorted((out / "jvm").rglob("*")):
                    if not f.is_file():
                        continue
                    rel = f.relative_to(out)
                    srcfile = safe_file(out, rel.as_posix())
                    (stage / rel).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(srcfile, stage / rel)
            if reports is not None:
                with zipfile.ZipFile(stage / "junit.zip", "w", compression=zipfile.ZIP_DEFLATED) as archive:
                    for f in reports:
                        rel = f.relative_to(src).as_posix()
                        archive.write(safe_file(src, rel), rel)
            archive_changed_diagnostics(stage, "maven-diagnostics.zip", src, diagnostics_before, maven_diagnostics)
            archive_changed_diagnostics(stage, "gradle-test-results.zip", src, gradle_before, gradle_test_results)
            if src is not None:
                inventory = capture_classpaths(reports or [], stage / "jvm", src, home, self.store)
                write_json(stage / "classpath.json", inventory)
            files = {f.relative_to(stage).as_posix(): sha256(f) for f in sorted(stage.rglob("*")) if f.is_file()}
            write_json(stage / "files.json", files)
            receipt = {"files_sha256": sha256(stage / "files.json"), "junit_xml": None if reports is None else len(reports),
                       "jfr_files": sum(f.startswith("jvm/jfr/") and f.endswith(".jfr") for f in files),
                       "jfr_repository_chunks": sum(f.startswith("jvm/repository/") and f.endswith(".jfr") for f in files),
                       "sampled_processes": sum(f.startswith("jvm/") and f.endswith("/executable") for f in files),
                       "summary_present": "summary.json" in files}
            stage.rename(dest)
        self.meta["phases"][name + "/" + arm] = receipt
        write_json(self.path / "run.json", self.meta)


def verifier_sha256():
    """Fingerprint the installed raw-file parsers, independently of the candidate agent or unrelated repo edits."""
    digest = hashlib.sha256()
    for name in ("evidence.py", "run.py", "platform_ids.py"):
        digest.update(name.encode() + b"\0" + bytes.fromhex(sha256(Path(__file__).with_name(name))) + b"\n")
    return digest.hexdigest()


class VerifierChanged(ValueError):
    """The verifier changed on disk during a pass; restart in a fresh interpreter."""


def publish_pair(path, app):
    """Verify immutable arms, then atomically publish an application receipt, even in a larger unfinished run."""
    path = path.resolve(strict=True)
    verifier = verifier_sha256()
    result = offline(path, [app], None)
    sides = ("baseline", "block")
    if not result["agent_sha256"] or any(app + "/" + side not in result["recomputed_from"] for side in sides):
        raise ValueError(f"Need a measured baseline and block pair for {app}")
    phases = {side: result["verified_phase_sha256"][app + "/" + side] for side in sides}
    dest = path / app
    if dest.is_symlink() or dest.parent != path:
        raise ValueError("Invalid application directory")
    current = json.loads(safe_file(path, "run.json").read_bytes())
    if (result["agent_sha256"] != current["agent_sha256"]
            or result["workload_sha256"] != current["apps_sha256"]
            or any(current["phases"].get(app + "/" + side, {}).get("files_sha256") != phases[side] for side in sides)):
        raise ValueError("Input receipts changed during replay")
    if verifier != verifier_sha256():
        raise VerifierChanged("Verifier changed during replay")
    consistent = all(all(result["recomputed_from"][app + "/" + arm]["agreement"].values()) for arm in sides)
    receipt = {"schema": 1, "run": path.name, "app": app, "candidate_sha256": result["agent_sha256"],
               "replay_status": "consistent" if consistent else "parser-disagreement",
               "workload_sha256": result["workload_sha256"], "phase_sha256": phases, "verifier_sha256": verifier,
               "checked_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "result": result}
    # Readers can prefer their own parser's result after another checkout rechecks the same files.
    write_json(dest / ("verification." + verifier + ".json"), receipt)
    write_json(dest / "verification.json", receipt)
    return receipt


def offline(path, selected, as_json, class_name=None):
    # The live parsers use module-relative configuration. Restore it for callers embedding this tool.
    import run as corpus
    original = corpus.MANIFEST, corpus.RESULTS
    try:
        return check_run(corpus, path, selected, as_json, class_name)
    finally:
        corpus.MANIFEST, corpus.RESULTS = original


def xml_occurrence_comparison(baseline, observed):
    """Compare report, suite, class, test name and outcome with multiplicity."""
    shared = baseline & observed
    outcomes = Counter()
    for key, count in shared.items():
        outcomes[key[-1]] += count
    matched = sum(shared.values())
    return {"matching": matched, "matching_outcomes": dict(outcomes),
            "baseline_only": sum(baseline.values()) - matched,
            "observed_only": sum(observed.values()) - matched}


def check_run(corpus, path, selected, as_json, class_name):
    path = path.resolve(strict=True)
    manifest = json.loads(safe_file(path, "run.json").read_bytes())
    if manifest["schema"] != 1:
        raise ValueError("Unsupported evidence schema")
    def verified(root, name, digest):
        f = safe_file(root, name)
        if sha256(f) != digest:
            raise ValueError(f"Checksum mismatch: {f}")
        return f
    if class_name and not re.fullmatch(r"[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*", class_name):
        raise ValueError("Use a dotted Java binary class name")
    for filename, digest in manifest.get("collector_files", {}).items():
        verified(path, filename, digest)
    corpus.MANIFEST = verified(path, "apps.toml", manifest["apps_sha256"])
    expected = manifest["agent_sha256"]
    if expected:
        verified(path, "agent.jar", expected)
    apps = corpus.load_apps()
    names = list(dict.fromkeys(selected or manifest["selected_apps"]))
    if not set(names) <= (set(apps) & set(manifest["selected_apps"])):
        raise ValueError("App is absent from the archived selection")
    checked_objects = set()
    checked_tests = {}
    classpath_objects = set()
    open_archive_objects = set()
    provenance = {}
    verified_phases = {}
    fixtures = {}
    headers = {}
    providers = {}
    test_fingerprints = {}
    phase_images = set()
    with tempfile.TemporaryDirectory() as tmp:
        corpus.RESULTS = Path(tmp)
        xml_comparisons = {}
        for name in names:
            xml_by_arm = {}
            for arm in ("prepare", *corpus.ARMS):
                pair = name + "/" + arm
                phase = manifest["phases"].get(pair)
                if phase is None:
                    continue
                orig = path / pair
                index = json.loads(verified(path, pair + "/files.json", phase["files_sha256"]).read_bytes())
                for f, digest in index.items():
                    verified(orig, f, digest)
                verified_phases[pair] = phase["files_sha256"]
                summary = json.loads((orig / "summary.json").read_bytes()) if "summary.json" in index else {}
                if selected:
                    container = json.loads((orig / "container.json").read_bytes()) if "container.json" in index else {}
                    for src in (container, summary):
                        image_key = src.get("image_manifest") or src.get("image_id")
                        if image_key:
                            phase_images.add(image_key)
                if "classpath.json" in index:
                    cp = json.loads((orig / "classpath.json").read_bytes())
                    opened = cp.get("open_archives", {})
                    if {k: v["processes"] for k, v in opened.items()} != observed_open_archives(orig / "jvm"):
                        raise ValueError(f"Open archive inventory differs from raw JVM observations: {pair}")
                    for location in cp["entries"].keys() & opened.keys():
                        if cp["entries"][location] != {k: v for k, v in opened[location].items() if k != "processes"}:
                            raise ValueError(f"Conflicting archived identity for {location}: {pair}")
                    for location, entry in (opened | cp["entries"]).items():
                        digest = entry.get("sha256")
                        if digest and location in cp["entries"]:
                            classpath_objects.add(digest)
                        if digest and location in opened:
                            open_archive_objects.add(digest)
                        if digest and digest not in checked_objects:
                            obj = object_path(path.parent, digest)
                            verified(path.parent, obj.relative_to(path.parent).as_posix(), digest)
                            checked_objects.add(digest)
                        if entry.get("status") == "test-class-directory":
                            hashes = entry.get("test_class_sha256")
                            if digest not in checked_tests:
                                verify_test_classes(object_path(path.parent, digest), hashes)
                                checked_tests[digest] = hashes
                            elif checked_tests[digest] != hashes:
                                raise ValueError("Conflicting test class fingerprints for the same archive")
                        if class_name and "test_class_sha256" in entry:
                            member = class_name.replace(".", "/") + ".class"
                            if member in entry["test_class_sha256"]:
                                test_fingerprints.setdefault(pair, {})[location] = entry["test_class_sha256"][member]
                        if class_name and digest:
                            if digest not in headers:
                                headers[digest] = class_headers(object_path(path.parent, digest), class_name)
                            if headers[digest]:
                                providers.setdefault(pair, []).append({
                                    "location": location, "sha256": digest, "classes": headers[digest],
                                    "on_observed_classpath": location in cp["entries"],
                                    "observed_open_by": opened.get(location, {}).get("processes", [])})
                if arm == "prepare" or "summary.json" not in index or "tests.json" not in index:
                    continue
                target = corpus.RESULTS / pair
                target.mkdir(parents=True)
                if summary.get("app") != name or summary.get("arm") != arm:
                    raise ValueError(f"Mislabelled sample: {pair}")
                statuses = json.loads((orig / "tests.json").read_bytes())
                if expected and arm in corpus.AGENT_ARMS and (summary.get("identity") or {}).get("sha256") != expected:
                    raise ValueError(f"Agent receipt does not match archived JAR: {pair}")
                checks = {}
                if "java.args" in index or "java_launches" in summary:
                    launches = corpus.java_launches(orig) if "java-launches.txt" in index else 0
                    checks["java_launches_match"] = launches > 0 and launches == summary.get("java_launches")
                    summary["java_launches"] = launches
                    recorded = json.loads((orig / "container.json").read_bytes()) if "container.json" in index else {}
                    checks["java_arguments_match"] = bool("java.args" in index and
                        recorded.get("java_arguments") == index["java.args"] and
                        recorded.get("jvm_options") == " ".join((orig / "java.args").read_text().splitlines()))
                if "container.json" in index:
                    container = json.loads((orig / "container.json").read_bytes())
                    for field, key in (("container_limits", "limits"), ("container_end_limits", "end_limits"), ("jvm_budget", "jvm_budget")):
                        if field in summary:
                            checks[field + "_match"] = summary[field] == container.get(key)
                        if key in container:
                            summary[field] = container[key]
                if "source-tree.json" in index or "source_tree" in summary:
                    recorded = json.loads((orig / "source-tree.json").read_bytes()) if "source-tree.json" in index else None
                    checks["source_tree_matches"] = recorded is not None and recorded == summary.get("source_tree")
                    summary["source_tree"] = recorded
                    if recorded and recorded.get("patch_sha256") is not None:
                        patch_digest = recorded["patch_sha256"]
                        obj = object_path(path.parent, patch_digest)
                        verified(path.parent, obj.relative_to(path.parent).as_posix(), patch_digest)
                test_source = "saved statuses"
                platform_rows = Counter() if "junit.zip" in index else None
                if "junit.zip" in index:
                    with tempfile.TemporaryDirectory() as temp, zipfile.ZipFile(orig / "junit.zip") as xml:
                        root = Path(temp)
                        files = []
                        for member in xml.namelist():
                            rel = PurePosixPath(member)
                            if rel.is_absolute() or ".." in rel.parts or "\\" in member or not member.endswith(".xml"):
                                raise ValueError(f"Invalid report path: {member}")
                            result = root / rel
                            result.parent.mkdir(parents=True, exist_ok=True)
                            with xml.open(member) as source, result.open("xb") as dest:
                                shutil.copyfileobj(source, dest)
                            files.append(result)
                        test_source = "JUnit XML" if files else "empty JUnit archive"
                        failure_messages = []
                        totals, statuses, details = corpus.parse_reports(
                            files, arm, root, platform_rows, apps[name].get("aggregate_report", ""), failure_messages)
                        if failure_messages or "failure_messages_sha256" in summary:
                            measured_digest = corpus.failure_digest(failure_messages)
                            if "failure_messages_sha256" in summary:
                                checks["failure_messages_match"] = summary["failure_messages_sha256"] == measured_digest
                            summary["failure_messages_sha256"] = measured_digest
                        checks["test_statuses_match"] = statuses == json.loads((orig / "tests.json").read_bytes())
                        measured = {**totals, "report_files": len(files), **details}
                        checks["test_counts_match"] = summary["tests"] == measured
                        summary["tests"] = measured
                        if (platform_rows and checks["test_statuses_match"] and checks["test_counts_match"]
                                and not any(details.get(k) for k in ("unreadable_report_files", "foreign_report_files", "unmarked_report_files"))
                                and details.get("aggregate_report_status", "matched") == "matched"):
                            xml_by_arm[arm] = platform_rows
                if "junit-platform.zip" in index or "platform_ids" in summary:
                    import platform_ids
                    measured_ids = platform_ids.observe(orig, arm, platform_rows)
                    saved_ids = summary.get("platform_ids", {})
                    # Early recordings stored the native digest alone; the raw XML and plan can still be linked.
                    links = {"xml_identities_sha256", "linked_xml_cases", "xml_occurrences"}
                    checks["platform_ids_match"] = saved_ids == {
                        k: v for k, v in measured_ids.items() if k not in links or k in saved_ids}
                    summary["platform_ids"] = measured_ids
                    actual_listener = {f: index[f] for f in ("platform-listener.jar", "platform-init.gradle") if f in index}
                    checks["platform_listener_matches"] = summary.get("platform_listener") == actual_listener
                    summary["platform_listener"] = actual_listener
                if isinstance(apps[name]["test"], list):
                    measured_steps = corpus.step_exits(orig / "test-steps.tsv", len(apps[name]["test"]))
                    checks["test_step_exits_match"] = "test-steps.tsv" in index and summary.get("test_step_exits") == measured_steps
                    summary["test_step_exits"] = measured_steps
                raw_events = "events.jsonl" in index
                if raw_events:
                    events = corpus.parse_events(orig / "events.jsonl")
                    groups = events.pop("detections")
                    checks["detection_groups_match"] = summary["detections"] == groups
                    checks["jvm_starts_match"] = summary["agent"]["starts"] == events["starts"]
                    summary["detections"] = groups
                    summary["agent"].update(events)
                if "test.console.log" in index:
                    worker_exits = []
                    launcher, crashed = corpus.scan_console(orig / "test.console.log", worker_exits=worker_exits)
                    if "gradle_worker_exits" in summary:
                        checks["gradle_worker_exits_match"] = summary["gradle_worker_exits"] == worker_exits
                    summary["gradle_worker_exits"] = worker_exits
                    summary["agent"].update(launcher)
                    if "test_fork_crashed" in summary:
                        checks["test_fork_crash_matches"] = summary["test_fork_crashed"] == crashed
                    summary["test_fork_crashed"] = crashed
                write_json(target / "summary.json", summary)
                write_json(target / "tests.json", statuses)
                if "initial-fixture.json" in index:
                    fixture = json.loads((orig / "initial-fixture.json").read_bytes())
                    fixtures[pair] = dict(fixture)
                    if "zip_sha256" in fixture:
                        obj = verify_fixture(path.parent, fixture)
                        fixtures[pair]["zip_path"] = obj.relative_to(path.parent).as_posix()
                        checks["fixture_zip_matches"] = True
                    shutil.copyfile(orig / "initial-fixture.json", target / "initial-fixture.json")
                provenance[pair] = {"tests": test_source,
                                    "events": "raw" if raw_events else "saved summary", "agreement": checks,
                                    "jfr_files": phase["jfr_files"], "sampled_processes": phase["sampled_processes"]}
            for arm in corpus.AGENT_ARMS:
                if "baseline" in xml_by_arm and arm in xml_by_arm:
                    xml_comparisons[name, arm] = xml_occurrence_comparison(xml_by_arm["baseline"], xml_by_arm[arm])
        rows = []
        for name in names:
            for arm in corpus.AGENT_ARMS:
                row = corpus.compare(apps[name], arm)
                if row:
                    if (name, arm) in xml_comparisons:
                        row["xml_occurrences"] = xml_comparisons[name, arm]
                    if expected and row["agent_sha256"] != expected:
                        row["verdict"] = "different-agent"
                    rows.append(row)
                elif arm in manifest["selected_arms"]:
                    rows.append({"app": name, "arm": arm, "verdict": "not-run"})
        missing = [n + "/" + a for n in names for a in manifest["selected_arms"] if n + "/" + a not in provenance]
    images = {}
    for key, receipt_sha in manifest.get("runtime_images", {}).items():
        if selected and key not in phase_images:
            continue
        directory, data = runtime_image_receipt(path.parent, key, receipt_sha)
        verified(path.parent, (directory / "image.tar").as_posix(), data["sha256"])
        images[key] = data["sha256"]
    result = {"archive_state": manifest["state"], "agent_sha256": expected, "verified_classpath_objects": len(classpath_objects),
              "verified_open_archive_objects": len(open_archive_objects),
              "verified_runtime_images": images, "workload_sha256": manifest["apps_sha256"],
              "verified_phase_sha256": verified_phases, "recomputed_from": provenance,
              "missing_phases": missing, "comparisons": rows}
    if fixtures:
        result["initial_fixtures"] = fixtures
    if class_name:
        result["class_lookup"] = {"class": class_name, "providers_in_saved_artifacts": providers,
                                  "fingerprints_in_test_outputs": test_fingerprints}
    if as_json:
        print(json.dumps(result, indent=2))
    elif as_json is not None:
        print("Verified", len(provenance), "measurements and", len(checked_objects), "runtime artifacts.")
        for row in rows:
            print(row["app"], row["arm"], row["verdict"], "detections:", row.get("detections", "-"))
        if class_name:
            for pair, locations in providers.items():
                for location in locations:
                    print(pair, location["location"], location["classes"])
            for pair, locations in test_fingerprints.items():
                for location, checksum in locations.items():
                    print(pair, location, "test class SHA-256", checksum)
            if not providers and not test_fingerprints:
                print(class_name, "absent from the saved classpath artifacts")
        if missing:
            print("Missing:", ", ".join(missing))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify a local JVM archive and re-evaluate its recorded evidence offline.")
    parser.add_argument("run", type=Path)
    parser.add_argument("--app", action="append")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--class-name", help="find class providers in saved artifacts and class fingerprints in test outputs")
    parser.add_argument("--require-clean", action="store_true", help="also require a complete clean block comparison for every selected app")
    parser.add_argument("--write-receipt", action="store_true",
                        help="save the raw-file recheck for one --app with a baseline and a block arm")
    opts = parser.parse_args()
    if opts.write_receipt and (len(opts.app or []) != 1 or opts.class_name):
        parser.error("--write-receipt requires exactly one --app and no class lookup")
    try:
        if opts.write_receipt:
            receipt = publish_pair(opts.run, opts.app[0])
            result = receipt["result"]
            if opts.json:
                print(json.dumps(receipt, indent=2))
            else:
                print("Wrote", opts.run / opts.app[0] / "verification.json", "(" + receipt["replay_status"] + ")")
            if receipt["replay_status"] == "parser-disagreement":
                raise SystemExit(1)
        else:
            result = offline(opts.run, opts.app, opts.json, opts.class_name)
    except VerifierChanged as err:
        parser.exit(os.EX_TEMPFAIL, f"evidence: {err}\n")
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as err:
        parser.exit(2, f"evidence: {err}\n")
    if opts.require_clean:
        blocks = [r for r in result["comparisons"] if r["arm"] == "block"]
        if opts.app:
            wanted = set(opts.app)
            sides = [result["recomputed_from"].get(name + "/" + arm) for name in wanted for arm in ("baseline", "block")]
            complete = {r["app"] for r in blocks} == wanted and all(sides)
        else:
            sides = list(result["recomputed_from"].values())
            complete = result["archive_state"] == "complete" and not result["missing_phases"]
        if not complete or not blocks or any(not all(v["agreement"].values()) for v in sides) or any(
                r["verdict"] != "clean" for r in blocks):
            raise SystemExit(1)
