#!/usr/bin/env python3
"""Check both serialized exporter responses, including TOML previews, with the real importer."""
import json
import os
from pathlib import Path
import subprocess

from import_feedback import scan_for_secrets

ROOT = Path(__file__).resolve().parents[1]


def check(label, command, cwd):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(result.stdout + result.stderr)
    documents = [json.loads(line.split("EXPORT_SAMPLE ", 1)[1]) for line in result.stdout.splitlines()
                 if "EXPORT_SAMPLE " in line]
    corpus = ROOT / "api/internal/httpapi/testdata/case_export_redaction.json"
    if len(documents) != len(json.loads(corpus.read_text())):
        raise SystemExit(f"{label}: exporter did not emit the complete corpus")
    for i, document in enumerate(documents):
        findings = scan_for_secrets(document)
        if findings:
            raise SystemExit(f"{label}: sample {i}: {findings}")
    print(f"{label}: {len(documents)} exported documents passed the importer secret scan")


if __name__ == "__main__":
    image = next(line.split()[1] for line in (ROOT / "api/Dockerfile").read_text().splitlines()
                 if line.startswith("FROM golang:"))
    cache = Path(os.environ.get("OHMYRASP_GO_MODCACHE", Path.home() / ".cache/ohmyrasp-go-modcache")).resolve()
    cache.mkdir(parents=True, exist_ok=True)
    check("Go", ["docker", "run", "--rm", "-u", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
                 "-e", "GOMODCACHE=/gomod", "-v", f"{cache}:/gomod", "-v", f"{ROOT / 'api'}:/src:ro",
                 "-w", "/src", image, "go", "test", "./internal/httpapi", "-run", "^TestExportRedactionCorpus$",
                 "-count=1", "-v"], ROOT)
    check("Rust", ["cargo", "test", "--locked", "case_export::tests::export_redaction_corpus",
                   "--", "--exact", "--nocapture"], ROOT / "daemon")
