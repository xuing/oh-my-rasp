# Architecture

**Languages:** English | [简体中文](architecture.zh-CN.md)

![OhMyRASP architecture](images/architecture.svg)

OhMyRASP protects Java applications inside the JVM while keeping telemetry, control-plane management, and analytics decoupled from the request hot path.

## Components

| Component | Path | Toolchain | Role |
|---|---|---|---|
| Java agent | `java-agent/` | Gradle on JDK 25 (builder image pinned in `java-agent/Dockerfile`), ASM (version in each `agents/*/build.gradle.kts`) | Instruments JDK sinks via `-javaagent`, inspects runtime context, blocks or logs attacks, and emits NDJSON events. |
| Host daemon | `daemon/` | Rust (toolchain pinned in `daemon/rust-toolchain.toml`, edition 2024) | Tails the agent NDJSON spool, writes `control.json`, serves a local `:7070` console, and forwards events to the control plane with offline buffering. |
| Control-plane API | `api/` | Go (version pinned in `api/go.mod`, builder image in `api/Dockerfile`) | Serves the OpenAPI 3.1 REST API (`ohmyrasp-api`), runs DB migrations (`ohmyrasp-migrate`), manages RBAC/policies/audit logs, and exports `/metrics`. |
| Web console | `console/` | React, TypeScript, Vite, Tailwind CSS (versions in `console/package.json`) | Application-centric operator UI served behind nginx on `:8080`, proxying `/api/` same-origin to the Go API. |

### Java agent (`java-agent/`)

The agent ships several tracks targeting distinct JVM bytecode levels, each shading OW2 ASM under `io.ohmyrasp.agent.shaded.asm` so bootstrap classloader injection never collides with an application's own ASM version:

- `agents/java21` (`ohmyrasp-agent-java21.jar`): primary track for Java 21 and 25, with the full set of ASM hook modules, detector capabilities, and algorithm signatures asserted in the acceptance scripts listed in [DETECTION-COVERAGE.md](../java-agent/docs/DETECTION-COVERAGE.md) (generated).
- `agents/java17` (`ohmyrasp-agent-java17.jar`): backport for Java 17 and Java 21.
- `agents/java11` (`ohmyrasp-agent-java11.jar`): backport for Java 11.
- `agents/java8` (`ohmyrasp-agent-java8.jar`): backport for Java 8.

Detection combines taint inference via [`InputCorrelation`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/http/InputCorrelation.java), syntactic checks, and live call-stack analysis. Shared Java-8-compatible rules (`--release 8`, zero `invokedynamic`) in `java-agent/shared/` keep primary and backport decisions aligned with zero rule-case divergences. An optional declarative rule layer ([`DeclarativeRuleEngine`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/DeclarativeRuleEngine.java)) supports hot updates with zero allocation when inactive. Hot-path hooks make no off-host network calls; `JsonEventLogger` queues findings on a background writer thread, or writes to `stderr` in shirudo standalone mode. See [Agent](agent.md) and [Detection](detection.md).

### Host daemon (`daemon/`)

`ohmyrasp-daemon` separates host-side telemetry, policy transport, and local operator visibility from the protected JVM:

- Tails the agent's NDJSON spool (`tailer.rs`) with polling so rotation, truncation, and split multibyte lines are handled without platform watch quirks.
- Keeps a bounded in-memory event ring and latency reservoir (`store.rs`) backing the single-page embedded console (`console.rs` and `dashboard.html`, bound to `127.0.0.1:7070` by default), plus sanitized offline regression-case export (`GET /api/events/export-cases` in `case_export.rs`).
- Owns `control.json` (`control.rs`, `declarative.rs`) for mode (`off`, `monitor`, `block`), per-algorithm toggles, hot-updatable `custom_rules`, and cloud-assigned policy distribution.
- Optionally registers with `/api/v1`, sends heartbeats, pulls policies, and uploads enriched detections via `CloudClient` and `Uploader` (`cloud.rs`, `uploader.rs`).

See [Host Daemon](../daemon/README.md) for flags, configuration, and HTTP routes.

### Control-plane API (`api/`)

The Go backend (`cmd/ohmyrasp-api`) uses `net/http`, `chi`, structured `slog` JSON logging, and `oapi-codegen` strict-server bindings generated from `api/openapi.yaml` (`internal/generated`). Core responsibilities:

- Authentication, RBAC enforcement, application/environment inventory, secret rotation, and audit logging.
- Policy set lifecycle (draft rules, validation, simulation, immutable version promotion, canary rollout, rollback) and agent registration, heartbeats, and policy pulls.
- Ingestion and filtered queries for security events (plus soft-delete/restore/purge recycle bin), dependency inventory, baseline findings, and runtime overhead reports.
- System and application-scoped settings, maintenance cleanup, and alert rule evaluation.
- Background workers (`AlertDeliveryWorker` and `EventProjectionWorker`) and Prometheus exposition at `/metrics` (optionally protected by `OHMYRASP_METRICS_TOKEN`).

See [API Reference](api-reference.md) for endpoints and runtime configuration.

### Web console (`console/`)

The console reaches the API only through a client generated from the same OpenAPI contract the server is generated from, down to which capability each operation needs. The URL holds the view: application, environment, filters and the open detail. Text comes from typed catalogs (English is the source; Chinese and Japanese must match its type), and colors from light and dark tokens (`src/styles.css`). See [Console](console.md).

## Deployment Topologies

| Topology | Components | Control & Telemetry Path | Primary Use Case |
|---|---|---|---|
| Full control plane | Java agent + Host daemon + `api` + `console` + PostgreSQL, ClickHouse, Valkey, Prometheus/Alertmanager/Grafana | Agent -> `events.jsonl` -> Daemon -> `/api/v1` -> PostgreSQL + ClickHouse; Policy -> Daemon -> `control.json` -> Agent | Multi-host production fleets with central policy rollout, RBAC, audit logs, and analytics. |
| Host daemon local-only | Java agent + Host daemon (`cloud.enabled = false`) | Agent -> `events.jsonl` -> Daemon `:7070` console (token-authenticated or Unix socket); Operator -> Daemon -> `control.json` -> Agent | Single-host deployments, air-gapped environments, or local latency/attack evaluation. |
| Standalone / shirudo daemonless | Shirudo upatch JARs (the universal `ohmyrasp.jar`, or one per JDK track for a host pinned to one Java version; see the asset list in the [Release runbook](runbooks/release.md)) packaged via `deploy/shirudo/` | No control-file poller, and no log-file writer thread unless `log` is overridden to a file at startup; baked `META-INF/ohmyrasp-shirudo.properties`; JSON detections emitted to `stderr` | Immutable, ML-DSA-87-signed, TPM2-measured [shirudo](https://github.com/shirudo-dev/shirudo) targets without a daemon or control plane. |

In the shirudo daemonless topology, `shirudoUpatchJar` and `verifyShirudoUpatchJar` build and check the standalone JARs (`standalone=true`, `lock_config=true`, `mode=block`, `control=none`, `log=stderr`, `latency_sample=0`) packaged as `.bee` archives. On a shirudo target, `shirudo` verifies the ML-DSA-87 signature against the sealed `.bpf` keyring, extends the TPM2 register, seals the JAR under `/run/shirudo-java/<name>.jar`, and writes `/run/environment.d/shirudo.conf`. Because a Java agent operates inside user-space JVMs rather than at the kernel boundary, `root` or the launching user can still bypass `JAVA_TOOL_OPTIONS` or `-javaagent`; kernel-level enforcement requires BPF upatches. See [Shirudo Java Upatches](../deploy/shirudo/README.md).

## Agent-to-Daemon Local File Contract

When the agent and host daemon run together, they communicate solely through two host-local files with no RPC or socket dependency between them:

1. **Event spool (`events.jsonl`, default `/tmp/ohmyrasp-events.jsonl`)**:
   - Written asynchronously (append-only NDJSON) by `JsonEventLogger`.
   - The fields of a line, with the redaction of sensitive headers and parameters, are shown by the example lines in [`java-agent/contracts/agent-daemon/events/`](../java-agent/contracts/agent-daemon/README.md#files), which the agents' tests produce and the daemon's tests parse. The backport agents write a smaller line than the primary one: `"event":"ohmyrasp-detection"` and a numeric epoch-millisecond `timestamp` instead of `kind` and an ISO string, and a separate start line. The daemon classifies a line by `kind`, or by its `event` and fields when it has none; only a detection is logged, counted and uploaded, a start line only fills the `agent` entry of `/api/stats`, and any other kind is counted as ignored. The [fixtures' README](../java-agent/contracts/agent-daemon/README.md#how-the-daemon-reads-a-line) has the table.
   - `telemetry` lines feed only the daemon's local latency percentile panel (`p50`/`p95`/`p99`/`max`/`avg`) and are never forwarded to the control plane.
   - `tailer.rs` records with each line it hands on where reading stands after it (`dev`, `ino`, `offset`, a count of the lines read, and the start and hash of the line's last bytes); the WAL record holding a line is its receipt, and `<buffer.dir>/spool.cursor.json` is only a cache of the newest position. A start resumes from the newest receipt of any state directory, read by the rule the outbox's own recovery keeps records by, and only where the spool still holds the line that position follows. It detects rotation by inode change (draining the previous descriptor before switching), and bounds per-poll reads; starting with no prior cursor resumes from current EOF unless `--from-start` is passed.
2. **Control file (`control.json`, default `/tmp/ohmyrasp-control.json`)**:
   - Owned by the daemon (`control.rs`) and polled by `AgentRuntime` without restarting the JVM.
   - The document is a JSON object: `mode`, per-algorithm switches (a switch set to `false` disables an algorithm; absent means enabled), an optional `custom_rules` array of hot-updatable declarative rules evaluated on both primary and backport engines, an optional `policy` that carries the raw cloud-assigned policy as a string and is left out once the daemon withdraws it, a monotonic `revision`, and `updated_at`. The example documents in [`java-agent/contracts/agent-daemon/control/`](../java-agent/contracts/agent-daemon/README.md#files) are written by the daemon's `Controller` and read through the agents' production pollers; `control/rejected/` holds documents the agents must ignore. Both agent engines read `mode`, `outside_request`, `algorithms`, `custom_rules`, and `policy` through the shared [`ControlDocument`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/ControlDocument.java) and [`ControlSnapshot`](../java-agent/shared/src/main/java/io/ohmyrasp/agent/decision/ControlSnapshot.java), accept the same mode spellings (`record`, `protect` and the other aliases, in any letter case), and enforce the shared size limit in [`control/limits.properties`](../java-agent/contracts/agent-daemon/control/limits.properties). The daemon refuses to write a larger document (a large cloud policy or `custom_rules` payload, for instance): it keeps the previous document, logs the size and the limit, and reports `control_status.write_refused` in `/api/stats`. The size is measured on the file as found at start-up: a padded file the agents were ignoring is written again when its document fits (`control_status.oversized_file_replaced`), and when it does not fit the refusal says the agents are not applying the daemon's in-memory state (`agents_apply_state` is false).
   - Written atomically via a random sibling temporary file created with `O_CREAT | O_EXCL | O_NOFOLLOW` and its target permission mode (`0600` in `/tmp`, configurable `0640` outside `/tmp`) plus `fsync` and `rename`, retaining a last-good `.bak` fallback copy.

A change to either format is made by regenerating those examples and reviewing the diff, as the [fixtures' README](../java-agent/contracts/agent-daemon/README.md) describes: the other side's tests then show what else has to change.

When the cloud uplink is unreachable or disabled, `outbox.rs` persists detections immediately into bounded `0600` segmented WAL files (`outbox/seg-*.ndjson` in the state directory of the deployment that received them, `<buffer.dir>/deployments/<key>/`, or of a standalone daemon, `<buffer.dir>/standalone/`) with atomic ack checkpoints (`outbox.ack.json`) and a bounded `deadletter.ndjson` for permanently rejected payloads, while a separate HTTP shipper task drains batches without blocking tailing. If the daemon is absent, the agent continues protecting the JVM and appending to its local log.

## Storage Boundaries

The control plane splits durable state, analytics, and volatile cache across three backing stores (images pinned in `docker-compose.yml` and `deploy/docker-compose.ci-services.yml`; storage code in `api/internal/storage/`):

| Store | Image | Owns | Durability & Failure Behavior |
|---|---|---|---|
| **PostgreSQL** | `postgres` | Users, hashed sessions, applications and hashed secrets, environments, agents, policy sets and immutable promoted versions, dependency inventory, baseline findings, settings, alert rules/deliveries, audit logs, and `event_ingest_outbox`. | Authoritative system of record (`api/internal/storage/migrations/postgres/`). |
| **ClickHouse** | `clickhouse/clickhouse-server` | A projection of security and performance events without their content, rebuilt from PostgreSQL a month at a time; dependency observations and rule-overhead rollups (`api/internal/storage/migrations/clickhouse/`). | Events are stored in PostgreSQL `event_ingest_outbox` only. While ClickHouse is unreachable the months they changed stay due, and `EventProjectionWorker` rebuilds them when it recovers (`ohmyrasp_event_projection_unprojected_months`). |
| **Valkey** | `valkey/valkey` | Atomic fixed-window rate-limit counters (`ohmyrasp:ratelimit:*`, default `600` req/`1m`), and distributed login throttle state (`ohmyrasp:login-throttle:*`). | Volatile cache only (`api/internal/storage/valkey/cache.go`). It holds nothing but these counts. Sessions are read from PostgreSQL on every request. Agent policy documents are never cached: every pull is built from PostgreSQL in one snapshot, so a policy, assignment or setting change shows in the next pull. |

## RBAC and Audit Boundaries

Access control (`api/internal/control/types.go`, `api/internal/httpapi/rbac.go`) separates human operators from workload/agent callers:

- **Human roles**:
  - `viewer`: read access across applications, agents, policies, events, analytics, protection settings, and alert rules/deliveries.
  - `security_engineer`: all `viewer` permissions plus managing applications (including secret rotation), agents, policies/evaluation, event lifecycle (including recycle bin), protection settings, and alert rules.
  - `admin`: all `security_engineer` permissions plus user accounts (`users:read`, `users:manage`), the audit log (`audit_logs:read`), system settings and data cleanup (`system:manage`). Disabling a user revokes their sessions.
- **Machine credentials**:
  - Agent and application endpoints require `X-OhMyRasp-App-ID` and `X-OhMyRasp-App-Secret`.
  - Fleet-wide scrape authentication and operator-scoped metrics follow the [application entitlement contract](subsystems/control-plane.md#application-entitlements).
- **Audit trail**: mutating operations on users, applications, secrets, environments, agents, policies, settings, maintenance cleanup (`DELETE` confirmation required), alert rules, and event recycle-bin/ingest paths emit `RecordAuditLog` entries persisted in PostgreSQL.

## Related Documentation

- [Getting Started](getting-started.md): pre-built releases, Docker Compose setup, and live verification
- [Agent](agent.md): Java agent internals, hooks, and the JDK tracks
- [Detection](detection.md): five-stage detection pipeline, capabilities, and false-positive testing
- [Host Daemon](../daemon/README.md): Rust daemon CLI, config, and local console API
- [Console](console.md): React UI architecture, screens, and verification
- [API Reference](api-reference.md): Go control-plane endpoints, migrations, and store modes
- [Shirudo Java Upatches](../deploy/shirudo/README.md): daemonless `.bee` packaging and target boundaries
- Operations runbooks: [Backup and Restore](runbooks/backup-restore.md), [Helm Production](runbooks/helm-production.md), [Observability](runbooks/observability.md), [Release](runbooks/release.md), [Upgrade and Downgrade](runbooks/upgrade-downgrade.md)
- Coverage ledgers: [Algorithm Coverage](development/algorithm-coverage.md), [Vulhub Coverage](development/vulhub-coverage.md)
