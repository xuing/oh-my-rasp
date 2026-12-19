#!/usr/bin/env python3
"""Disk-safe Vulhub Java acceptance orchestrator with external image-archive caching.

Keeps the host root filesystem clean while running up to 136+ real-container Vulhub Java
acceptance targets:

  1. Pre-builds all four OhMyRASP Java agent JARs ONCE (skipping per-script Gradle startups).
  2. Before each target, verifies host root `/` free space >= `--min-root-free-gb`.
  3. Loads target images from `<cache_dir>/images/*.tar.zst` when already archived, otherwise lets
     the script pull/build them and atomically archives ONLY the newly introduced images onto
     `<cache_dir>/images/` before immediately running `docker rmi` to reclaim root disk space.
  4. Never touches pre-existing host containers, volumes, or unrelated images.

Examples:
  python3 scripts/vulhub_runner.py --smoke
  python3 scripts/vulhub_runner.py --filter fastjson/
  python3 scripts/vulhub_runner.py --shard 1/8 --no-image-archive
  python3 scripts/vulhub_runner.py --resume ~/.cache/oh-my-rasp/runs/latest/summary.json
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

if __package__:
    from .report_observations import attach
else:
    from report_observations import attach

ROOT = Path(__file__).resolve().parent.parent
VULHUB_SCRIPTS_DIR = ROOT / "java-agent" / "acceptance" / "vulhub"

# Curated 5-target smoke suite (~3-5 min): Java 8/11/17 across RCE, Deser/JNDI, SQLi, FileWrite, PathTraversal.
SMOKE_TARGETS = (
    "fastjson/java8.sh",
    "spring/java11.sh",
    "spring/boot-jetty-java17.sh",
    "struts2/s2045-java8.sh",
    "h2database/10054-java8.sh",
)

# Shared build/base images that should remain cached in local Docker for fast reuse.
PROTECTED_IMAGE_PREFIXES = (
    "gradle:",
    "golang:",
    "eclipse-temurin:",
    "ohmyrasp/probes:",
    "alpine/helm:",
    "prom/prometheus:",
    "prom/alertmanager:",
)

IMAGE_TOKEN_RE = re.compile(r"([a-z0-9][a-z0-9._/-]*:[A-Za-z0-9][A-Za-z0-9._-]*)")
KNOWN_REGISTRY_PREFIXES = (
    "vulhub/",
    "ohmyrasp/",
    "apache/",
    "tomcat:",
    "openjdk:",
    "eclipse-temurin:",
    "maven:",
    "postgres:",
    "postgis/",
    "mysql:",
    "mariadb:",
    "redis:",
    "python:",
    "alpine:",
    "ubuntu:",
    "debian:",
    "docker.elastic.co/",
    "adobecoldfusion/",
    "jetbrains/",
    "sonatype/",
    "solr:",
    "nacos/",
    "xuxueli/",
    "metersphere/",
    "keking/",
    "dromara/",
    "hertzbeat/",
    "apache/hugegraph",
)


@dataclass
class TargetResult:
    script: str
    status: str  # passed | failed | skipped | timeout | disk_abort
    exit_code: int
    duration_sec: float
    images_loaded: list[str]
    images_archived: list[str]
    images_removed: list[str]
    root_free_gb_after: float
    log_file: str
    error: str = ""
    fingerprint: str = ""


def resolve_cache_dir(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    env_dir = os.environ.get("OHMYRASP_CACHE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return (Path.home() / ".cache" / "oh-my-rasp").resolve()


def sanitize_image_filename(image_ref: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "__", image_ref.strip())
    return safe.strip("_") or "image"


def is_protected_image(image_ref: str) -> bool:
    low = image_ref.lower()
    if low == "<none>:<none>" or low.endswith(":<none>"):
        return False
    return any(low.startswith(prefix) for prefix in PROTECTED_IMAGE_PREFIXES)


def extract_referenced_images(script_text: str) -> list[str]:
    """Extract likely Docker image references from an acceptance bash script."""
    found: list[str] = []
    seen: set[str] = set()
    for line in script_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        low = stripped.lower()
        if not any(k in low for k in ("image", "vulhub/", "docker run", "docker pull", "docker build", "from ")):
            continue
        for match in IMAGE_TOKEN_RE.findall(stripped):
            cand = match.rstrip("\"'});,")
            if cand.startswith(("http:", "https:", "file:", "jar:", "ldap:", "ldaps:", "rmi:", "iiop:", "jdbc:")):
                continue
            if "/" in cand or any(cand.startswith(p) for p in KNOWN_REGISTRY_PREFIXES):
                if cand not in seen and not is_protected_image(cand):
                    seen.add(cand)
                    found.append(cand)
    return found


def discover_scripts(
    scripts_root: Path = VULHUB_SCRIPTS_DIR,
    smoke: bool = False,
    filters: list[str] | None = None,
    skip_legacy: bool = False,
    only_legacy: bool = False,
) -> list[str]:
    all_scripts = sorted(p.relative_to(scripts_root).as_posix() for p in scripts_root.rglob("*.sh"))
    if smoke:
        missing = [s for s in SMOKE_TARGETS if s not in all_scripts]
        if missing:
            raise FileNotFoundError(f"smoke target(s) missing under {scripts_root}: {missing}")
        selected = list(SMOKE_TARGETS)
    else:
        selected = all_scripts

    if skip_legacy:
        selected = [s for s in selected if "-legacy.sh" not in s]
    elif only_legacy:
        selected = [s for s in selected if "-legacy.sh" in s]

    if filters:
        filtered: list[str] = []
        for s in selected:
            if any((fnmatch.fnmatch(s, f) if any(c in f for c in "*?[") else f in s) for f in filters):
                filtered.append(s)
        selected = filtered
    return selected


SCRIPT_FAMILY_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("xxe", ("xxe", "xmldocument", "xmlentity", "external_entity", "external entity")),
    ("jndi", ("jndi", "ldap://", "rmi://", "iiop", "lookup")),
    ("deserialization", ("deserialization", "objectinputstream", "ysoserial", "gadget", "xstream", "fastjson", "jackson")),
    ("hessian", ("hessian",)),
    ("command", ("command_execution", "processbuilder", "runtime.exec", "shell_meta")),
    ("expression", ("ognl", "spel", "mvel", "jexl", "expression", "el_", "velocity", "freemarker", "ssti")),
    ("ssrf", ("ssrf", "url_open", "url.openconnection", "metadata")),
    ("sql", ("sql_", "sqli", "mybatis", "sql_injection", "sql_identifier")),
    ("jdbc", ("jdbc", "h2database", "derby", "mysql", "postgresql")),
    ("file", ("readfile", "writefile", "file_sensitive", "directory_userinput", "path_traversal", "traversal")),
    ("upload", ("upload", "multipart", "attachment")),
    ("request", ("request_path_confusion", "request_internal_resource", "request_header", "request_setup", "request_parameter")),
    ("classloader", ("classloader", "codebase", "urlclassloader", "rmiclassloader")),
    ("script", ("script_engine", "groovy", "nashorn", "jiffle", "bsh", "beanshell")),
    ("jmx", ("jmx", "mbean", "jolokia")),
    ("jwt", ("jwt",)),
    ("archive", ("archive", "zip_slip", "zipslip")),
    ("beans", ("xmldecoder", "java_beans", "beans.decode")),
)

SOURCE_PATH_TAG_RULES: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("xml/", "xxe"), ("xxe",)),
    (("naming/", "jndi"), ("jndi",)),
    (("deser", "fastjson", "jackson", "xstream", "gadget"), ("deserialization",)),
    (("hessian",), ("hessian", "deserialization")),
    (("process/", "shell", "command"), ("command",)),
    (("expression", "ognl", "spel", "mvel", "jexl", "template"), ("expression",)),
    (("net/", "ssrf", "http"), ("ssrf", "request")),
    (("sql", "mybatis", "jdbc"), ("sql", "jdbc")),
    (("file/", "upload", "multipart", "attachment"), ("file", "upload")),
    (("requestclassifier", "request_internal", "request_path", "http/"), ("request",)),
    (("loading/", "classloader", "codebase"), ("classloader",)),
    (("script", "groovy", "jiffle"), ("script", "command")),
    (("jmx/", "jolokia"), ("jmx",)),
    (("jwt",), ("jwt",)),
    (("archive", "zip"), ("archive", "file")),
    (("beans", "xmldecoder"), ("beans",)),
)


def infer_script_line(rel_script: str, script_text: str = "") -> str:
    low = rel_script.lower()
    if "-legacy.sh" in low:
        return "legacy"
    text_low = script_text.lower()
    for mod, line_id in (
        ("agents/java21", "java21"),
        ("agents/java17", "java17"),
        ("agents/java11", "java11"),
        ("agents/java8", "java8"),
    ):
        if mod in text_low or mod.replace("/", ":") in text_low:
            return line_id
    for line in ("java25", "java21", "java17", "java11", "java8"):
        if line in low:
            return "java21" if line == "java25" else line
    return "all"


def infer_script_tags(rel_script: str, script_text: str) -> list[str]:
    tags: set[str] = {infer_script_line(rel_script, script_text)}
    low = (rel_script + "\n" + script_text).lower()
    for family, keywords in SCRIPT_FAMILY_KEYWORDS:
        if any(k in low for k in keywords):
            tags.add(family)
    return sorted(tags)


def primary_image_key(rel_script: str, scripts_root: Path = VULHUB_SCRIPTS_DIR) -> str:
    script_path = scripts_root / rel_script
    if script_path.is_file():
        refs = extract_referenced_images(script_path.read_text(encoding="utf-8", errors="ignore"))
        if refs:
            return refs[0]
    return f"__solo__/{rel_script}"


def cluster_scripts_by_image(items: list[str], scripts_root: Path = VULHUB_SCRIPTS_DIR) -> list[str]:
    """Order scripts so targets sharing the same primary Docker image run back-to-back."""
    clusters: dict[str, list[str]] = {}
    for s in items:
        key = primary_image_key(s, scripts_root)
        clusters.setdefault(key, []).append(s)
    ordered: list[str] = []
    for key in sorted(clusters, key=lambda k: (-len(clusters[k]), clusters[k][0])):
        ordered.extend(sorted(clusters[key]))
    return ordered


def parse_shard(spec: str) -> tuple[int, int]:
    parts = spec.split("/")
    if len(parts) != 2:
        raise ValueError(f"invalid --shard {spec!r}: expected INDEX/TOTAL (e.g. 1/8)")
    idx, total = int(parts[0]), int(parts[1])
    if total < 1 or idx < 1 or idx > total:
        raise ValueError(f"invalid --shard {spec!r}: require 1 <= INDEX <= TOTAL")
    return idx, total


def apply_shard(
    items: list[str],
    shard_spec: str | None,
    scripts_root: Path = VULHUB_SCRIPTS_DIR,
    durations: dict[str, float] | None = None,
) -> list[str]:
    if not shard_spec:
        return cluster_scripts_by_image(items, scripts_root)
    idx, total = parse_shard(shard_spec)
    # Bin-pack image clusters into shards so same-image targets stay adjacent in the same shard
    # while shard workloads stay balanced (weighted by recorded duration_sec when available).
    clusters_map: dict[str, list[str]] = {}
    for s in items:
        clusters_map.setdefault(primary_image_key(s, scripts_root), []).append(s)
    weights = durations or {}
    default_weight = 60.0

    def cluster_weight(cluster: list[str]) -> float:
        return sum(float(weights.get(s, default_weight)) for s in cluster)

    clusters = sorted(
        (sorted(v) for v in clusters_map.values()),
        key=lambda c: (-cluster_weight(c), -len(c), c[0]),
    )
    buckets: list[list[str]] = [[] for _ in range(total)]
    bucket_loads: list[float] = [0.0 for _ in range(total)]
    for cluster in clusters:
        target_bucket = min(range(total), key=lambda i: (bucket_loads[i], len(buckets[i]), i))
        buckets[target_bucket].extend(cluster)
        bucket_loads[target_bucket] += cluster_weight(cluster)
    return buckets[idx - 1]


_SOURCE_SHA_CACHE: dict[str, str] = {}


def agent_source_sha256(line: str, repo_root: Path = ROOT) -> str:
    """Deterministic SHA-256 of tracked/present Java agent source files relevant to `line`."""
    cache_key = f"{repo_root}:{line}"
    if cache_key in _SOURCE_SHA_CACHE:
        return _SOURCE_SHA_CACHE[cache_key]
    dirs: list[Path] = [
        repo_root / "java-agent" / "shared" / "src" / "main",
        repo_root / "java-agent" / "rules",
    ]
    if line in ("java8", "java11", "java17", "java21"):
        dirs.append(repo_root / "java-agent" / "agents" / line / "src" / "main")
    else:
        for sub in ("agents/java8", "agents/java11", "agents/java17", "agents/java21"):
            dirs.append(repo_root / "java-agent" / sub / "src" / "main")
    h = hashlib.sha256()
    for base in dirs:
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file():
                rel = p.relative_to(repo_root).as_posix()
                h.update(rel.encode("utf-8"))
                h.update(b"\0")
                h.update(p.read_bytes())
                h.update(b"\0")
    digest = h.hexdigest()[:24]
    _SOURCE_SHA_CACHE[cache_key] = digest
    return digest


def current_git_head(repo_root: Path = ROOT) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()
    except Exception:
        return "unknown"


def verified_state_path(cache_dir: Path) -> Path:
    return cache_dir / "runs" / "verified-state.json"


def load_verified_state(cache_dir: Path) -> dict[str, dict]:
    path = verified_state_path(cache_dir)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        targets = data.get("targets", {})
        return targets if isinstance(targets, dict) else {}
    except Exception:
        return {}


def save_verified_state(cache_dir: Path, targets: dict[str, dict]) -> Path:
    path = verified_state_path(cache_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema_version": 1, "targets": dict(sorted(targets.items()))}
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)
    return path


def target_freshness(
    rel_script: str,
    verified_targets: dict[str, dict],
    scripts_root: Path = VULHUB_SCRIPTS_DIR,
    repo_root: Path = ROOT,
) -> str:
    """Return one of: 'fresh_passed', 'stale', 'failed', 'never_run'."""
    row = verified_targets.get(rel_script)
    if not row:
        return "never_run"
    if row.get("status") != "passed":
        return "failed"
    script_path = scripts_root / rel_script
    if not script_path.is_file():
        return "stale"
    script_text = script_path.read_text(encoding="utf-8", errors="ignore")
    cur_script_sha = hashlib.sha256(script_path.read_bytes()).hexdigest()[:24]
    cur_agent_sha = agent_source_sha256(infer_script_line(rel_script, script_text), repo_root)
    if row.get("script_sha256") == cur_script_sha and row.get("agent_source_sha256") == cur_agent_sha:
        return "fresh_passed"
    return "stale"


def record_verified_result(
    verified_targets: dict[str, dict],
    res: TargetResult,
    run_id: str,
    git_head: str,
    scripts_root: Path = VULHUB_SCRIPTS_DIR,
    repo_root: Path = ROOT,
) -> None:
    if res.status == "skipped":
        return
    script_path = scripts_root / res.script
    script_bytes = script_path.read_bytes() if script_path.is_file() else b""
    script_text = script_bytes.decode("utf-8", errors="ignore")
    line = infer_script_line(res.script, script_text)
    verified_targets[res.script] = {
        "status": res.status,
        "script_sha256": hashlib.sha256(script_bytes).hexdigest()[:24],
        "agent_source_sha256": agent_source_sha256(line, repo_root),
        "fingerprint": res.fingerprint,
        "git_head": git_head,
        "duration_sec": res.duration_sec,
        "verified_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_id": run_id,
        "line": line,
        "tags": infer_script_tags(res.script, script_text),
    }


def impacted_scripts_from_paths(
    changed_paths: list[str],
    all_scripts: list[str],
    scripts_root: Path = VULHUB_SCRIPTS_DIR,
) -> list[str]:
    """Map changed repo paths to the minimal impacted subset of Vulhub acceptance scripts."""
    direct: set[str] = set()
    wanted_tags: set[str] = set()
    affected_lines: set[str] = set()
    broad_agent_change = False

    for raw in changed_paths:
        p = raw.strip().replace("\\", "/")
        if not p:
            continue
        prefix = "java-agent/acceptance/vulhub/"
        if p.startswith(prefix):
            rel = p[len(prefix):]
            if rel in all_scripts:
                direct.add(rel)
            continue
        if not p.startswith("java-agent/"):
            continue
        low = p.lower()
        if "/src/test/" in low or low.endswith(".md"):
            continue
        if p.startswith("java-agent/agents/java8/"):
            affected_lines.add("java8")
        elif p.startswith("java-agent/agents/java11/"):
            affected_lines.add("java11")
        elif p.startswith("java-agent/agents/java17/"):
            affected_lines.add("java17")
        elif p.startswith("java-agent/agents/java21/"):
            affected_lines.add("java21")
        else:
            affected_lines.update(("java8", "java11", "java17", "java21"))

        matched_family = False
        for needles, tags in SOURCE_PATH_TAG_RULES:
            if any(n in low for n in needles):
                wanted_tags.update(tags)
                matched_family = True
        if not matched_family:
            broad_agent_change = True

    if not direct and not wanted_tags and not broad_agent_change:
        return []

    selected: list[str] = []
    for rel in all_scripts:
        if rel in direct:
            selected.append(rel)
            continue
        script_path = scripts_root / rel
        text = script_path.read_text(encoding="utf-8", errors="ignore") if script_path.is_file() else ""
        line = infer_script_line(rel, text)
        if affected_lines and line not in affected_lines and line != "all":
            continue
        if broad_agent_change:
            selected.append(rel)
            continue
        tags = set(infer_script_tags(rel, text))
        if tags & wanted_tags:
            selected.append(rel)
    return selected


def git_changed_paths(since_ref: str, repo_root: Path = ROOT) -> list[str]:
    paths: set[str] = set()
    for cmd in (
        ["git", "diff", "--name-only", since_ref],
        ["git", "diff", "--name-only", "--cached"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ):
        proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
        if proc.returncode == 0:
            paths.update(line.strip() for line in proc.stdout.splitlines() if line.strip())
    return sorted(paths)


AGENT_JAR_PATHS = (
    ROOT / "java-agent" / "agents" / "java8" / "build" / "libs" / "ohmyrasp-agent-java8.jar",
    ROOT / "java-agent" / "agents" / "java11" / "build" / "libs" / "ohmyrasp-agent-java11.jar",
    ROOT / "java-agent" / "agents" / "java17" / "build" / "libs" / "ohmyrasp-agent-java17.jar",
    ROOT / "java-agent" / "agents" / "java21" / "build" / "libs" / "ohmyrasp-agent-java21.jar",
)


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def target_fingerprint(rel_script: str, scripts_root: Path = VULHUB_SCRIPTS_DIR) -> str:
    """Bind a pass to the exact script contents and currently built OhMyRASP agent JARs."""
    h = hashlib.sha256()
    script_path = scripts_root / rel_script
    if script_path.is_file():
        h.update(script_path.read_bytes())
    h.update(b"\0")
    for jar in AGENT_JAR_PATHS:
        h.update(jar.name.encode("utf-8"))
        h.update(b"=")
        if jar.is_file():
            h.update(file_sha256(jar).encode("ascii"))
        else:
            h.update(b"missing")
        h.update(b"\n")
    return h.hexdigest()[:24]


def load_passed_from_resume(resume_path: Path | None) -> dict[str, str]:
    """Return {script: fingerprint} for passed rows in an earlier summary.json."""
    if not resume_path or not resume_path.is_file():
        return {}
    data = json.loads(resume_path.read_text(encoding="utf-8"))
    passed: dict[str, str] = {}
    for row in data.get("results", []):
        if row.get("status") == "passed" and row.get("script"):
            passed[str(row["script"])] = str(row.get("fingerprint", ""))
    return passed


def is_resumable_pass(rel_script: str, passed_map: dict[str, str], scripts_root: Path = VULHUB_SCRIPTS_DIR) -> bool:
    if rel_script not in passed_map:
        return False
    recorded = passed_map[rel_script]
    if not recorded:
        return False
    return recorded == target_fingerprint(rel_script, scripts_root)


def root_free_gb(path: str = "/") -> float:
    usage = shutil.disk_usage(path)
    return round(usage.free / (1024**3), 2)


def docker_image_tags() -> set[str]:
    proc = subprocess.run(
        ["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"],
        capture_output=True,
        text=True,
        check=True,
    )
    return {line.strip() for line in proc.stdout.splitlines() if line.strip() and line.strip() != "<none>:<none>"}


def docker_dangling_ids() -> set[str]:
    proc = subprocess.run(
        ["docker", "images", "-f", "dangling=true", "-q"],
        capture_output=True,
        text=True,
        check=True,
    )
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def archive_path_for(images_dir: Path, image_ref: str) -> Path:
    stem = sanitize_image_filename(image_ref)
    if shutil.which("zstd"):
        return images_dir / f"{stem}.tar.zst"
    return images_dir / f"{stem}.tar.gz"


def existing_archive_for(images_dir: Path, image_ref: str) -> Path | None:
    stem = sanitize_image_filename(image_ref)
    for ext in (".tar.zst", ".tar.gz", ".tar"):
        cand = images_dir / f"{stem}{ext}"
        if cand.is_file() and cand.stat().st_size > 0:
            return cand
    return None


def load_archived_image(archive: Path) -> bool:
    if archive.suffix == ".zst" and shutil.which("zstd"):
        src = subprocess.Popen(["zstd", "-dc", str(archive)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        dst = subprocess.Popen(["docker", "load"], stdin=src.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert src.stdout is not None
        src.stdout.close()
        dst_rc = dst.wait()
        src_rc = src.wait()
        return src_rc == 0 and dst_rc == 0
    if archive.suffix == ".gz":
        src = subprocess.Popen(["gzip", "-dc", str(archive)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        dst = subprocess.Popen(["docker", "load"], stdin=src.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert src.stdout is not None
        src.stdout.close()
        dst_rc = dst.wait()
        src_rc = src.wait()
        return src_rc == 0 and dst_rc == 0
    res = subprocess.run(["docker", "load", "-i", str(archive)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return res.returncode == 0


def save_image_archive(images_dir: Path, image_ref: str) -> Path | None:
    images_dir.mkdir(parents=True, exist_ok=True)
    target = archive_path_for(images_dir, image_ref)
    if target.is_file() and target.stat().st_size > 0:
        return target
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        if target.suffix == ".zst" and shutil.which("zstd"):
            src = subprocess.Popen(["docker", "save", image_ref], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            dst = subprocess.Popen(
                ["zstd", "-T0", "-3", "-q", "-o", str(tmp)],
                stdin=src.stdout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            assert src.stdout is not None
            src.stdout.close()
            dst_rc = dst.wait()
            src_rc = src.wait()
        else:
            with tmp.open("wb") as out_f:
                src = subprocess.Popen(["docker", "save", image_ref], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                dst = subprocess.Popen(["gzip", "-1"], stdin=src.stdout, stdout=out_f, stderr=subprocess.DEVNULL)
                assert src.stdout is not None
                src.stdout.close()
                dst_rc = dst.wait()
                src_rc = src.wait()
        if src_rc != 0 or dst_rc != 0 or not tmp.is_file() or tmp.stat().st_size == 0:
            tmp.unlink(missing_ok=True)
            return None
        tmp.replace(target)
        return target
    except Exception:
        tmp.unlink(missing_ok=True)
        return None


def prebuild_agent_jars(gradle_home: Path) -> None:
    gradle_home.mkdir(parents=True, exist_ok=True)
    cmd = (
        "cd java-agent && "
        "source acceptance/lib/agent-build.sh && "
        "ohmyrasp_build :agents:java8:agentJava8Jar :agents:java11:agentJava11Jar "
        ":agents:java17:agentJava17Jar :agents:java21:agentJava21Jar"
    )
    env = os.environ.copy()
    env["OHMYRASP_GRADLE_HOME"] = str(gradle_home)
    print(f"[vulhub] pre-building all 4 OhMyRASP Java agent JARs once (gradle_home={gradle_home})...", flush=True)
    subprocess.run(["bash", "-c", cmd], cwd=ROOT, env=env, check=True)


def _terminate_process_group(proc: subprocess.Popen) -> None:
    """Signal the target's process group cleanly so `trap cleanup EXIT` can tear down containers."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=15)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def is_owned_target_image(tag: str, referenced: set[str], loaded: set[str]) -> bool:
    """Only clean images clearly belonging to this Vulhub target, never unrelated concurrent pulls."""
    if is_protected_image(tag):
        return False
    return tag in referenced or tag in loaded or tag.lower().startswith("vulhub/")


def compute_future_image_needs(
    scripts: list[str],
    scripts_root: Path = VULHUB_SCRIPTS_DIR,
) -> list[set[str]]:
    """For each index i in `scripts`, return the set of images referenced by scripts[i+1:]."""
    per_script = [
        set(extract_referenced_images((scripts_root / s).read_text(encoding="utf-8", errors="ignore")))
        if (scripts_root / s).is_file()
        else set()
        for s in scripts
    ]
    future: list[set[str]] = [set() for _ in scripts]
    acc: set[str] = set()
    for i in range(len(scripts) - 1, -1, -1):
        future[i] = set(acc)
        acc |= per_script[i]
    return future


def remove_docker_images(tags: list[str], *, force: bool = False) -> list[str]:
    removed: list[str] = []
    for tag in sorted(set(tags)):
        if is_protected_image(tag):
            continue
        rmi_cmd = ["docker", "rmi", "-f", tag] if force else ["docker", "rmi", tag]
        rm = subprocess.run(rmi_cmd, capture_output=True, text=True)
        if rm.returncode == 0:
            removed.append(tag)
    return removed


def run_single_target(
    rel_script: str,
    *,
    cache_dir: Path,
    run_dir: Path,
    min_root_free_gb: float,
    timeout_sec: int,
    archive_images: bool,
    keep_images: bool,
    force_cleanup: bool = False,
    prune_dangling: bool = False,
    fingerprint: str = "",
    future_needed_images: set[str] | None = None,
    retained_images: set[str] | None = None,
) -> TargetResult:
    script_path = VULHUB_SCRIPTS_DIR / rel_script
    log_file = run_dir / "logs" / (rel_script.replace("/", "__") + ".log")
    log_file.parent.mkdir(parents=True, exist_ok=True)
    future_needed = future_needed_images or set()
    retained = retained_images if retained_images is not None else set()

    free_before = root_free_gb("/")
    if free_before < min_root_free_gb:
        return TargetResult(
            script=rel_script,
            status="disk_abort",
            exit_code=2,
            duration_sec=0.0,
            images_loaded=[],
            images_archived=[],
            images_removed=[],
            root_free_gb_after=free_before,
            log_file=str(log_file),
            error=f"root free space {free_before} GB < {min_root_free_gb} GB watermark",
            fingerprint=fingerprint,
        )

    images_dir = cache_dir / "images"
    referenced = extract_referenced_images(script_path.read_text(encoding="utf-8", errors="ignore"))
    referenced_set = set(referenced)
    before_tags = docker_image_tags()
    before_dangling = docker_dangling_ids() if prune_dangling else set()

    loaded: list[str] = []
    archived: list[str] = []
    removed: list[str] = []
    started = time.monotonic()
    status = "failed"
    rc = 1
    err = ""
    proc: subprocess.Popen | None = None
    interrupted = False

    def _handle_sigterm(signum: int, _frame: object) -> None:
        raise KeyboardInterrupt(f"received signal {signum}")

    prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
    try:
        # Load any missing referenced images from external archive cache before running script.
        for ref in referenced:
            if ref in before_tags:
                continue
            arch = existing_archive_for(images_dir, ref)
            if arch is not None:
                if root_free_gb("/") < min_root_free_gb:
                    status = "disk_abort"
                    rc = 2
                    err = f"root free space dropped below {min_root_free_gb} GB before loading {ref}"
                    break
                if load_archived_image(arch):
                    loaded.append(ref)

        if status != "disk_abort":
            env = os.environ.copy()
            env["OHMYRASP_SKIP_AGENT_BUILD"] = "1"
            env.setdefault("OHMYRASP_GRADLE_HOME", str((Path.home() / ".cache" / "oh-my-rasp" / "gradle-home").resolve()))
            vulhub_clone = cache_dir / "vulhub"
            if vulhub_clone.is_dir():
                env.setdefault("OHMYRASP_VULHUB_ROOT", str(vulhub_clone))

            with log_file.open("w", encoding="utf-8") as lf:
                proc = subprocess.Popen(
                    ["bash", str(script_path)],
                    cwd=ROOT / "java-agent",
                    env=env,
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                try:
                    rc = proc.wait(timeout=timeout_sec)
                    status = "passed" if rc == 0 else "failed"
                    err = "" if rc == 0 else f"exit code {rc}"
                except subprocess.TimeoutExpired:
                    _terminate_process_group(proc)
                    rc = 124
                    status = "timeout"
                    err = f"timed out after {timeout_sec}s"
    except KeyboardInterrupt:
        interrupted = True
        if proc is not None:
            _terminate_process_group(proc)
        rc = 130
        status = "failed"
        err = "interrupted by signal"
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        if proc is not None and proc.poll() is None:
            _terminate_process_group(proc)
        # Archive newly introduced target-owned images to external storage and reclaim root `/`
        # unless an upcoming target in this same run needs the image and disk headroom is healthy.
        try:
            after_tags = docker_image_tags()
            loaded_set = set(loaded)
            added_tags = sorted(
                t for t in (after_tags - before_tags)
                if force_cleanup and not is_protected_image(t) or is_owned_target_image(t, referenced_set, loaded_set)
            )
            cache_dir_free = root_free_gb(str(cache_dir)) if cache_dir.exists() else root_free_gb("/")
            for tag in added_tags:
                if archive_images and existing_archive_for(images_dir, tag) is None and cache_dir_free >= min_root_free_gb:
                    if save_image_archive(images_dir, tag) is not None:
                        archived.append(tag)
                        cache_dir_free = root_free_gb(str(cache_dir))
                if not keep_images:
                    if not interrupted and tag in future_needed and root_free_gb("/") >= (min_root_free_gb + 4.0):
                        retained.add(tag)
                    else:
                        rmi_cmd = ["docker", "rmi", "-f", tag] if force_cleanup else ["docker", "rmi", tag]
                        rm = subprocess.run(rmi_cmd, capture_output=True, text=True)
                        if rm.returncode == 0:
                            removed.append(tag)
                            retained.discard(tag)
            # Evict any previously retained images no longer needed by upcoming targets (or if disk gets tight).
            if not keep_images and retained:
                tight_disk = root_free_gb("/") < (min_root_free_gb + 4.0)
                to_evict = sorted(t for t in retained if interrupted or tight_disk or t not in future_needed)
                for tag in to_evict:
                    rmi_cmd = ["docker", "rmi", "-f", tag] if force_cleanup else ["docker", "rmi", tag]
                    rm = subprocess.run(rmi_cmd, capture_output=True, text=True)
                    if rm.returncode == 0:
                        removed.append(tag)
                    retained.discard(tag)
            if not keep_images and prune_dangling:
                after_dangling = docker_dangling_ids()
                new_dangling = sorted(after_dangling - before_dangling)
                if new_dangling:
                    subprocess.run(["docker", "rmi", "-f", *new_dangling], capture_output=True, text=True)
        except Exception as cleanup_err:
            print(f"[vulhub] warning: cleanup error after {rel_script}: {cleanup_err}", file=sys.stderr)

    free_after = root_free_gb("/")
    if status == "passed" and free_after < min_root_free_gb:
        status = "disk_abort"
        rc = 2
        err = f"root free space {free_after} GB < {min_root_free_gb} GB watermark after run"
    if interrupted:
        raise KeyboardInterrupt()

    elapsed = round(time.monotonic() - started, 2)
    return TargetResult(
        script=rel_script,
        status=status,
        exit_code=rc,
        duration_sec=elapsed,
        images_loaded=loaded,
        images_archived=archived,
        images_removed=removed,
        root_free_gb_after=free_after,
        log_file=str(log_file),
        error=err,
        fingerprint=fingerprint,
    )


def write_reports(run_dir: Path, meta: dict, results: list[TargetResult]) -> tuple[Path, Path]:
    summary_json = run_dir / "summary.json"
    summary_md = run_dir / "summary.md"
    counts = {
        "total": len(results),
        "passed": sum(1 for r in results if r.status == "passed"),
        "failed": sum(1 for r in results if r.status == "failed"),
        "timeout": sum(1 for r in results if r.status == "timeout"),
        "skipped": sum(1 for r in results if r.status == "skipped"),
        "disk_abort": sum(1 for r in results if r.status == "disk_abort"),
    }
    payload = {"meta": meta, "counts": counts, "results": [asdict(r) for r in results]}
    attach(run_dir, meta, payload["results"])
    summary_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    lines = [
        f"# OhMyRASP Vulhub Acceptance Report ({meta['run_id']})",
        "",
        f"- **Cache dir:** `{meta['cache_dir']}`",
        f"- **Shard:** `{meta.get('shard') or 'all'}`",
        f"- **Counts:** passed={counts['passed']}, failed={counts['failed']}, timeout={counts['timeout']}, skipped={counts['skipped']}, total={counts['total']}",
        "",
        "| Target | Status | Sec | Loaded | Archived | Removed | Root Free (GB) |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(
            f"| `{r.script}` | **{r.status}** | {r.duration_sec:.1f} | "
            f"{len(r.images_loaded)} | {len(r.images_archived)} | {len(r.images_removed)} | {r.root_free_gb_after:.1f} |"
        )
    summary_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary_json, summary_md


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Disk-safe OhMyRASP Vulhub Java acceptance runner.")
    parser.add_argument("--smoke", action="store_true", help="Run the 5 curated representative Vulhub targets (~3-5 min).")
    parser.add_argument("--filter", action="append", default=[], help="Filter scripts by substring or glob (repeatable).")
    parser.add_argument("--tag", action="append", default=[], help="Filter scripts by inferred rule/line tag (e.g. xxe, jndi, java8; repeatable).")
    parser.add_argument("--impacted", nargs="?", const="HEAD", default=None, help="Select only scripts impacted by changes since GIT_REF (default: HEAD / working tree).")
    parser.add_argument("--shard", default=None, help="Run shard INDEX/TOTAL (e.g. 1/8) for parallel CI matrix jobs.")
    parser.add_argument("--resume", default=None, help="Skip targets already marked passed in a previous summary.json.")
    parser.add_argument("--stale-only", action="store_true", help="Skip targets already freshly passed in verified-state.json for current script + agent sources.")
    parser.add_argument("--never-run-only", action="store_true", help="Select only targets not yet recorded as passed in verified-state.json (never_run or failed).")
    parser.add_argument("--status", action="store_true", help="Print machine-verified freshness summary from verified-state.json and exit.")
    parser.add_argument("--skip-legacy", action="store_true", help="Skip Java 6/7 *-legacy.sh boundary scripts.")
    parser.add_argument("--only-legacy", action="store_true", help="Run only Java 6/7 *-legacy.sh boundary scripts.")
    parser.add_argument("--cache-dir", default=None, help="External cache directory (default: $OHMYRASP_CACHE_DIR or ~/.cache/oh-my-rasp).")
    parser.add_argument("--min-root-free-gb", type=float, default=8.0, help="Abort cleanly if `/` free space drops below this GB watermark.")
    parser.add_argument("--timeout", type=int, default=900, help="Per-target timeout in seconds (default: 900).")
    parser.add_argument("--skip-build", action="store_true", help="Skip initial Gradle pre-build of the 4 Java agent JARs.")
    parser.add_argument("--no-image-archive", action="store_true", help="Do not save tar archives to cache-dir (still removes target-owned images from `/` unless --keep-images).")
    parser.add_argument("--keep-images", action="store_true", help="Keep newly pulled/built Vulhub images in local Docker after each target.")
    parser.add_argument("--force-cleanup", action="store_true", help="For disposable CI daemons only: allow removing any non-protected added image with `docker rmi -f`.")
    parser.add_argument("--prune-dangling", action="store_true", help="For disposable CI daemons only: also prune newly created dangling image IDs.")
    parser.add_argument("--list", action="store_true", help="List selected targets and exit without running Docker.")
    args = parser.parse_args(argv)

    globally_selected = discover_scripts(
        smoke=args.smoke,
        filters=args.filter,
        skip_legacy=args.skip_legacy,
        only_legacy=args.only_legacy,
    )
    if args.filter and not globally_selected:
        print(f"[vulhub] error: --filter {args.filter!r} matched 0 acceptance scripts", file=sys.stderr)
        return 2

    if args.tag:
        wanted = {t.strip().lower() for t in args.tag if t.strip()}
        tagged: list[str] = []
        for s in globally_selected:
            text = (VULHUB_SCRIPTS_DIR / s).read_text(encoding="utf-8", errors="ignore")
            if set(infer_script_tags(s, text)) & wanted:
                tagged.append(s)
        globally_selected = tagged
        if not globally_selected:
            print(f"[vulhub] error: --tag {args.tag!r} matched 0 acceptance scripts", file=sys.stderr)
            return 2

    if args.impacted is not None:
        changed = git_changed_paths(args.impacted)
        globally_selected = impacted_scripts_from_paths(changed, globally_selected)

    cache_dir = resolve_cache_dir(args.cache_dir)
    verified_targets = load_verified_state(cache_dir)
    if args.stale_only and not args.status:
        globally_selected = [s for s in globally_selected if target_freshness(s, verified_targets) != "fresh_passed"]
    elif args.never_run_only and not args.status:
        globally_selected = [
            s for s in globally_selected if target_freshness(s, verified_targets) in ("never_run", "failed")
        ]
    recorded_durations = {
        k: float(v["duration_sec"])
        for k, v in verified_targets.items()
        if isinstance(v, dict) and isinstance(v.get("duration_sec"), (int, float)) and v["duration_sec"] > 0
    }
    selected = apply_shard(globally_selected, args.shard, durations=recorded_durations)
    already_passed = load_passed_from_resume(Path(args.resume)) if args.resume else {}

    if args.status:
        buckets = {"fresh_passed": [], "stale": [], "failed": [], "never_run": []}
        for s in selected:
            buckets[target_freshness(s, verified_targets)].append(s)
        print(
            f"Verified state ({verified_state_path(cache_dir)}): "
            f"fresh_passed={len(buckets['fresh_passed'])}, stale={len(buckets['stale'])}, "
            f"failed={len(buckets['failed'])}, never_run={len(buckets['never_run'])}, total={len(selected)}"
        )
        for label in ("failed", "stale", "never_run"):
            if buckets[label]:
                preview = ", ".join(buckets[label][:10])
                more = f" (+{len(buckets[label]) - 10} more)" if len(buckets[label]) > 10 else ""
                print(f"  {label}: {preview}{more}")
        return 0

    if args.list:
        for s in selected:
            mark = ""
            if is_resumable_pass(s, already_passed):
                mark = " [resumed-skip]"
            elif target_freshness(s, verified_targets) == "fresh_passed":
                mark = " [fresh]"
            print(f"{s}{mark}")
        print(f"Total selected: {len(selected)}")
        return 0

    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = cache_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / "images").mkdir(parents=True, exist_ok=True)
    (cache_dir / "gradle-home").mkdir(parents=True, exist_ok=True)
    git_head = current_git_head()

    meta = {
        "run_id": run_id,
        "git_head": git_head,
        "cache_dir": str(cache_dir),
        "shard": args.shard,
        "smoke": args.smoke,
        "filters": args.filter,
        "tags": args.tag,
        "impacted": args.impacted,
        "stale_only": args.stale_only,
        "min_root_free_gb": args.min_root_free_gb,
        "archive_images": not args.no_image_archive,
        "keep_images": args.keep_images,
    }

    if selected and root_free_gb("/") < args.min_root_free_gb:
        print(
            f"[vulhub] ABORT before start: root free space {root_free_gb('/')} GB < {args.min_root_free_gb} GB watermark",
            file=sys.stderr,
        )
        return 2

    gradle_home = Path(os.environ.get("OHMYRASP_GRADLE_HOME", str(Path.home() / ".cache" / "oh-my-rasp" / "gradle-home"))).expanduser().resolve()
    if not args.skip_build and selected:
        prebuild_agent_jars(gradle_home)

    runnable_queue = [s for s in selected if not is_resumable_pass(s, already_passed)]
    future_by_script = dict(zip(runnable_queue, compute_future_image_needs(runnable_queue)))
    retained_images: set[str] = set()

    results: list[TargetResult] = []
    try:
        for idx, rel_script in enumerate(selected, 1):
            fp = target_fingerprint(rel_script)
            if is_resumable_pass(rel_script, already_passed):
                results.append(
                    TargetResult(
                        script=rel_script,
                        status="skipped",
                        exit_code=0,
                        duration_sec=0.0,
                        images_loaded=[],
                        images_archived=[],
                        images_removed=[],
                        root_free_gb_after=root_free_gb("/"),
                        log_file="",
                        error="resumed (already passed with matching fingerprint)",
                        fingerprint=fp,
                    )
                )
                continue

            print(f"[{idx}/{len(selected)}] running {rel_script} (root free={root_free_gb('/')} GB)...", flush=True)
            res = run_single_target(
                rel_script,
                cache_dir=cache_dir,
                run_dir=run_dir,
                min_root_free_gb=args.min_root_free_gb,
                timeout_sec=args.timeout,
                archive_images=not args.no_image_archive,
                keep_images=args.keep_images,
                force_cleanup=args.force_cleanup,
                prune_dangling=args.prune_dangling,
                fingerprint=fp,
                future_needed_images=future_by_script.get(rel_script, set()),
                retained_images=retained_images,
            )
            results.append(res)
            record_verified_result(verified_targets, res, run_id, git_head)
            save_verified_state(cache_dir, verified_targets)
            print(
                f"[{idx}/{len(selected)}] {res.status.upper()} {rel_script} in {res.duration_sec:.1f}s "
                f"(loaded={len(res.images_loaded)}, archived={len(res.images_archived)}, removed={len(res.images_removed)}, "
                f"retained={len(retained_images)}, root_free={res.root_free_gb_after:.1f}GB)",
                flush=True,
            )
            write_reports(run_dir, meta, results)
            if res.status == "disk_abort":
                print(f"[vulhub] ABORT: {res.error}", file=sys.stderr)
                break
    finally:
        if not args.keep_images and retained_images:
            remove_docker_images(list(retained_images), force=args.force_cleanup)
            retained_images.clear()

    summary_json, summary_md = write_reports(run_dir, meta, results)
    latest_link = cache_dir / "runs" / "latest"
    try:
        if latest_link.is_symlink() or latest_link.exists():
            latest_link.unlink()
        latest_link.symlink_to(run_dir)
    except OSError:
        pass

    failed = [r for r in results if r.status in ("failed", "timeout", "disk_abort")]
    print(f"\nVulhub summary: {len(results) - len(failed)}/{len(results)} ok (report: {summary_md})")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
