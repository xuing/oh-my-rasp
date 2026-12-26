# Documentation

**Languages:** English | [简体中文](README.zh-CN.md)

Current system documentation, operational runbooks, development ledgers, and generated coverage reports live here. Start with the entry relevant to your task and follow links to source files and symbols to verify implementation details.

## Start here

| Document | Description |
|---|---|
| [Block Java2Shell without a build](tutorial-block-java2shell.md) | A tutorial that attaches the released agent JAR to a Java 25 program that decodes the exploit input. A [Chinese version](tutorial-block-java2shell.zh-CN.md) exists. |
| [Getting Started](getting-started.md) | Prerequisites, local Docker Compose setup, toolchain installation, and first login. |

## Subsystem references

| Subsystem | Reference |
|---|---|
| Platform overview & data flow | [Architecture](architecture.md) |
| Subsystem contracts (agent, control plane, daemon, quality loop) | [Subsystem Contracts](subsystems/README.md) |
| Runtime detection pipeline & limits | [Detection](detection.md) |
| Optional semantic decision model, off by default | [Decision model](decision-model.md) |
| Java agent (`java-agent/`): build, hooks & settings | [Agent](agent.md) |
| React control-plane frontend (`console/`) | [Console](console.md) |
| Go control-plane REST API (`api/`) | [API Reference](api-reference.md) |

## Operations

| Runbook | Description |
|---|---|
| [Backup and Restore](runbooks/backup-restore.md) | Backing up and restoring the control plane's state in PostgreSQL. |
| [Helm Production](runbooks/helm-production.md) | Deploying the control plane to Kubernetes with the Helm chart. |
| [Observability](runbooks/observability.md) | Prometheus, Grafana, Alertmanager, and `/metrics` configuration. |
| [Release](runbooks/release.md) | Versioning, GHCR images, OCI Helm chart, and GitHub Release publishing. |
| [Shirudo Java Upatches](../deploy/shirudo/README.md) | Daemonless, ML-DSA-87-signed Java upatch packaging for shirudo targets. |
| [Upgrade and Downgrade](runbooks/upgrade-downgrade.md) | Upgrading or rolling back a running control-plane deployment. |

## Development ledgers

| Document | Description |
|---|---|
| [Detection Coverage](../java-agent/docs/DETECTION-COVERAGE.md) | Every rule, what shows it at work, and for each rule the acceptance scripts that require it. |
| [Regression](development/regression.md) | What runs on each build, pull request, night and week, what each step can show, and what to do after a change. |
| [Vulhub Coverage](development/vulhub-coverage.md) | CVE-level baseline exploitation and protected-mode acceptance checklist. |

## Generated docs

Do not edit generated files by hand; regenerate them from source and verify with `--check`:

| Generated file | Generator script |
|---|---|
| [DETECTION-COVERAGE.md](../java-agent/docs/DETECTION-COVERAGE.md) | `python3 java-agent/scripts/gen-detection-coverage.py` |
| [HOOK-TARGETS.md](../java-agent/docs/HOOK-TARGETS.md) | `python3 java-agent/scripts/gen-hook-targets.py` |
| [RULE-CASES.md](../java-agent/docs/RULE-CASES.md) | `python3 java-agent/scripts/gen-rule-cases.py` |
| [VULNERABILITIES.md](../java-agent/docs/VULNERABILITIES.md) | `python3 java-agent/vulnerabilities/cards.py` |
| [Shirudo top-level README](../deploy/shirudo/README.md) & [package README](../deploy/shirudo/ohmyrasp/README.md) | `python3 deploy/shirudo/gen-readmes.py` |

## Maintaining documentation

- **Single source of truth:** Keep each volatile fact (CLI flags, version numbers, ports, endpoints, hook counts) in one owning reference and link to it instead of duplicating lists across pages.
- **Link to symbols, not line numbers:** Reference source file paths and named types or functions so links survive routine edits.
- **Update in the same PR:** When a change alters a documented interface, flag, state transition, or operational contract, update the owning page in the same PR.
- **Regenerate derived docs:** Run the generator scripts above and verify `--check` passes rather than hand-editing generated Markdown.
