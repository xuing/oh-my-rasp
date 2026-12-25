#!/usr/bin/env python3
"""Check both exporters' serialized responses, TOML previews included, against the real importer.

Run it as scripts/with-test-services.sh python3 scripts/check-case-export-contract.py: the API test needs PostgreSQL.

The daemon scrubs its export, so the importer must find nothing in it. The API
exports detector inputs as observed and reports in verbatim_findings what the
importer will refuse, so the importer must find exactly that.
"""
import json
import os
from pathlib import Path
import subprocess

from import_feedback import scan_for_secrets

ROOT = Path(__file__).resolve().parents[1]


def exported(label, command, cwd):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(result.stdout + result.stderr)
    documents = [json.loads(line.split("EXPORT_SAMPLE ", 1)[1]) for line in result.stdout.splitlines()
                 if "EXPORT_SAMPLE " in line]
    if not documents:
        raise SystemExit(f"{label}: exporter emitted no documents")
    return documents


def importer_path(document, pointer):
    """The importer's name ($.a.b[0]) for a JSON Pointer into document."""
    path, node = "$", document
    for token in pointer.split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(node, list):
            path, node = f"{path}[{token}]", node[int(token)]
        else:
            path, node = f"{path}.{token}", node[token]
    return path


def check_daemon(documents):
    corpus = ROOT / "daemon/testdata/case_export_redaction.json"
    if len(documents) != len(json.loads(corpus.read_text())):
        raise SystemExit("Rust: exporter did not emit the complete corpus")
    for i, document in enumerate(documents):
        if findings := scan_for_secrets(document):
            raise SystemExit(f"Rust: sample {i}: {findings}")
    print(f"Rust: {len(documents)} exported documents passed the importer secret scan")


def check_api(documents):
    for i, document in enumerate(documents):
        found = sorted(scan_for_secrets(document))
        reported = sorted(f"{importer_path(document, f['path'])}:{f['pattern']}" for f in document["verbatim_findings"])
        if found != reported:
            raise SystemExit(f"Go: sample {i}: the importer finds {found}, the export reports {reported}")
    print(f"Go: {len(documents)} exported documents report exactly what the importer finds")


if __name__ == "__main__":
    image = next(line.split()[1] for line in (ROOT / "api/Dockerfile").read_text().splitlines()
                 if line.startswith("FROM golang:"))
    cache = Path(os.environ.get("OHMYRASP_GO_MODCACHE", Path.home() / ".cache/ohmyrasp-go-modcache")).resolve()
    cache.mkdir(parents=True, exist_ok=True)
    # The services of scripts/with-test-services.sh listen on ports of the host.
    check_api(exported("Go", ["docker", "run", "--rm", "--network", "host", "-e", "OHMYRASP_POSTGRES_TEST_DSN",
                              "-e", "OHMYRASP_VALKEY_TEST_ADDR", "-u", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                              "-e", "GOMODCACHE=/gomod", "-v", f"{cache}:/gomod", "-v", f"{ROOT / 'api'}:/src:ro",
                              "-w", "/src", image, "go", "test", "./internal/httpapi",
                              "-run", "^TestExportReportsWhatTheImporterRefuses$", "-count=1", "-v"], ROOT))
    check_daemon(exported("Rust", ["cargo", "test", "--locked", "case_export::tests::export_redaction_corpus",
                                   "--", "--exact", "--nocapture"], ROOT / "daemon"))
