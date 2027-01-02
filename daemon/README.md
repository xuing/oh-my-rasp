# OhMyRASP Host Daemon

`ohmyrasp-daemon` is a Rust daemon that runs on the host alongside the OhMyRASP Java agent and handles everything outside in-JVM detection:

- **Ingests** security and latency events by polling the agent's NDJSON spool file (`JsonEventLogger` output).
- **Forwards** detections to the control plane, owning registration, heartbeats, policy pulls, and cloud event enrichment.
- **Buffers offline**: appends pending detections into a crash-safe, pure-Rust `0600` segmented WAL (`outbox/` in the state directory of the deployment that received them) with atomic `outbox.ack.json` checkpoints and bounded `deadletter.ndjson` isolation.
- **Serves a local console** (single embedded HTML page) showing the live attack log, per-algorithm switches, detection mode, and in-hook latency percentiles.
- **Lists the JVMs of the host** and says for each [whether the agent protects it](#which-jvms-the-agent-protects), and if not, why and what to do.
- **Controls the agent** by atomically writing `control.json`, which the agent polls without restarting the JVM.
- **Brokers optional semantic decision models** (default OFF): runs a dedicated loopback-only evaluate endpoint (`POST /api/decision/evaluate`, authenticated with a scoped `decision_token`) so the Java agent never talks directly to external LLM/model APIs or handles upstream API keys.

The agent interacts with two local files (`events.jsonl` out, `control.json` in) plus, only when semantic decision probing is explicitly enabled, the daemon's local evaluate-only loopback endpoint. If the daemon is stopped or absent, the agent continues protecting the JVM and appending to its local log.

```text
 Java agent                         Host daemon (this crate)              Control Plane
 ──────────                         ────────────────────────              ─────────────
 hook -> detect ─┐  events.jsonl  ┌─ tail -> store -> console (HTTP) :7070
                 ├──(append)─────>┤                   ^
 control poll <──┘  control.json  └─ enrich -> uploader (outbox/retry) -> /api/v1
        ^                ^
        └── writes ──────┘  (mode + algorithm toggles + policy)
```

## Pre-built Binary or Build from Source

Pre-built `ohmyrasp-daemon-linux-amd64.tar.gz` binaries are published on [GitHub Releases](https://github.com/xuing/oh-my-rasp/releases) alongside `SHA256SUMS.txt` and GitHub provenance attestations (`gh attestation verify ohmyrasp-daemon-linux-amd64.tar.gz -R xuing/oh-my-rasp`).

Building from source requires the Rust toolchain pinned in [`rust-toolchain.toml`](./rust-toolchain.toml) (edition 2024, rustup installs it automatically):

```bash
cargo build --release --locked   # -> target/release/ohmyrasp-daemon
cargo test --locked              # unit + tailer + console + control + outbox tests
cargo clippy --all-targets       # lint check
```

## Run

Standalone (no control plane), tailing `/tmp/ohmyrasp-events.jsonl` and serving the console on `127.0.0.1:7070`:

```bash
ohmyrasp-daemon
# console available at http://127.0.0.1:7070
```

With the control-plane uplink enabled:

```bash
OHMYRASP_APP_ID=<app-id> \
OHMYRASP_APP_SECRET=<app-secret> \
OHMYRASP_ENVIRONMENT_ID=<env-id> \
ohmyrasp-daemon \
  --backend-url http://127.0.0.1:18090 \
  --console-bind 127.0.0.1:7070
```

Run the daemon as root, or as the user the application runs as. Otherwise the agent does not trust what the daemon writes, and blocks nothing: [which user runs the daemon](../docs/getting-started.md#which-user-runs-the-daemon).

## CLI Flags and Configuration

Flags defined in `src/cli.rs`:

| Flag | Default / behavior | Purpose |
|---|---|---|
| `-c, --config <FILE>` | `./ohmyrasp-daemon.toml` if present | Load TOML configuration file |
| `--spool <FILE>` | `/tmp/ohmyrasp-events.jsonl` | Agent NDJSON event spool file to tail |
| `--control <FILE>` | `/tmp/ohmyrasp-control.json` | Control JSON file written for the agent to poll |
| `--default-mode <MODE>` | `monitor` | Initial mode (`off`, `monitor`, or `block`) written when no control file exists yet; an existing control file keeps its mode |
| `--console-bind <ADDR>` | `127.0.0.1:7070` | Local HTTP console TCP address (pass `none` to disable TCP when using `--console-unix-socket`) |
| `--console-unix-socket <FILE>` | unset | Optional Unix Domain Socket path for the local console |
| `--console-token-file <FILE>` | unset | File containing the Bearer auth token for the TCP console |
| `--insecure-no-auth` | `false` | Disable Bearer authentication on the TCP console (for local demos only) |
| `--backend-url <URL>` | `""` | Control-plane base URL; implies `--cloud` |
| `--cloud` | `false` | Enable cloud uplink (requires `app_id`, `app_secret`, `environment_id`) |
| `--from-start` | `false` | Replay existing spool from byte 0 instead of tailing from current EOF |
| `--decision-bind <ADDR>` | `127.0.0.1:19801` | Evaluate-only loopback TCP bind for the semantic decision broker (`none` disables; non-loopback addresses are rejected; falls back to ephemeral loopback port on `AddrInUse` unless pinned) |
| `--decision-enabled` | `false` | Enable optional semantic decision-model probing (default OFF) |
| `--decision-provider <PROVIDER>` | `jev` | Upstream semantic provider: `jev`, `openai_decisions`, `generic_http`, or `openai_compatible` |
| `--decision-endpoint <URL>` | provider default | Upstream provider HTTP/HTTPS URL (cloud-pushed endpoints require public `https://`) |
| `--decision-model <MODEL>` | provider default | Upstream model identifier (e.g. `jev-latest` or `gpt-6-luna`) |

Configuration precedence (`src/config.rs`): built-in defaults -> TOML file -> environment variables -> CLI flags.

Environment variables read by `Config::apply_env`: `OHMYRASP_DAEMON_LOG`, `OHMYRASP_DAEMON_SPOOL_PATH`, `OHMYRASP_DAEMON_SPOOL_ROTATE`, `OHMYRASP_DAEMON_SPOOL_MAX_BYTES`, `OHMYRASP_DAEMON_CONTROL_PATH`, `OHMYRASP_DAEMON_CONTROL_FILE_MODE`, `OHMYRASP_DAEMON_DEFAULT_MODE`, `OHMYRASP_DAEMON_CONSOLE_BIND`, `OHMYRASP_DAEMON_CONSOLE_UNIX_SOCKET`, `OHMYRASP_DAEMON_CONSOLE_UNIX_SOCKET_MODE`, `OHMYRASP_DAEMON_CONSOLE_TOKEN`, `OHMYRASP_DAEMON_CONSOLE_TOKEN_FILE`, `OHMYRASP_DAEMON_CONSOLE_ALLOWED_HOSTS`, `OHMYRASP_DAEMON_BUFFER_DIR`, `OHMYRASP_DAEMON_BUFFER_MAX_PENDING_BYTES`, `OHMYRASP_DAEMON_CLOUD_ENABLED` (`1`/`true`/`yes`/`on`), `OHMYRASP_BACKEND_URL`, `OHMYRASP_APP_ID`, `OHMYRASP_APP_SECRET`, `OHMYRASP_ENVIRONMENT_ID`, `OHMYRASP_HOSTNAME`, `OHMYRASP_VERSION`, plus optional semantic decision-model settings `OHMYRASP_DECISION_MODEL_ENABLED`, `OHMYRASP_DECISION_MODEL_BIND`, `OHMYRASP_DECISION_MODEL_PROVIDER`, `OHMYRASP_DECISION_MODEL_ENDPOINT`, `OHMYRASP_DECISION_MODEL_MODEL`, `OHMYRASP_DECISION_MODEL_API_KEY` (kept strictly in daemon memory, never written to `control.json`), `OHMYRASP_DECISION_MODEL_BLOCK_THRESHOLD`, `OHMYRASP_DECISION_MODEL_LOG_THRESHOLD`, `OHMYRASP_DECISION_MODEL_TIMEOUT_MS`, `OHMYRASP_DECISION_MODEL_FAIL_MODE`, `OHMYRASP_DECISION_MODEL_TRIGGER_MODE`, `OHMYRASP_DECISION_MODEL_REQUIRE_SUSPICIOUS`, `OHMYRASP_DECISION_MODEL_HOOKS`, `OHMYRASP_DECISION_MODEL_URI_ALLOWLIST`, `OHMYRASP_DECISION_MODEL_URI_EXCLUDELIST`, `OHMYRASP_DECISION_MODEL_CACHE_TTL_SECS`, `OHMYRASP_DECISION_MODEL_CACHE_MAX_ENTRIES`.

`ControlConfig::mode` validates `default_mode` at startup (`off`, `monitor`, `block`, or recognized aliases in `Mode::parse`) and exits with an error on invalid values rather than silently falling back to `monitor`. See [`ohmyrasp-daemon.example.toml`](./ohmyrasp-daemon.example.toml) for all TOML sections (`[log]`, `[spool]`, `[control]`, `[console]`, `[cloud]`, `[buffer]`, `[store]`, `[decision_model]`) and their defaults (`buffer.dir = "/tmp/ohmyrasp-daemon"`, `buffer.max_pending = 10000`, `store.capacity = 2000`, `spool.poll_interval_ms = 250`, `control.default_mode = "monitor"`).

## Container and Demo Stack

`Dockerfile` uses a multi-stage Rust slim builder -> Debian slim runtime build (tags in [`Dockerfile`](./Dockerfile)) (`reqwest` with `rustls`, no OpenSSL runtime dependency; `ca-certificates` included for HTTPS uplinks), runs as non-root `USER ohmyrasp` (`10001:10001`), and exposes port `7070`:

```bash
docker build -t ohmyrasp/daemon:dev .
```

[`../java-agent/docker-compose.daemon.yml`](../java-agent/docker-compose.daemon.yml) starts an agent-protected Tomcat 11 container and the daemon sharing one volume for `events.jsonl` and `control.json`:

```bash
cd ../java-agent
docker compose -f docker-compose.daemon.yml up -d --build --wait
# console: http://localhost:7070 ; protected app: http://localhost:18090
```

The stack runs the daemon with `--default-mode=block`, so a fresh volume starts in blocking mode. The daemon-owned `control.json` overrides the agent's `-Dohmyrasp.block` flag; `down -v` resets a mode changed in the console.

## Console and HTTP API

`GET /` serves the embedded `dashboard.html` page with no external asset or build dependencies. JSON and operational routes in `src/console.rs`:

| Endpoint | Description |
|---|---|
| `GET /` | Embedded single-page local console |
| `GET /healthz` | Returns `ok` |
| `GET /metrics` | Prometheus text exposition (`ohmyrasp_cloud_*`, `ohmyrasp_control_write_refused`, `ohmyrasp_events_*`, `ohmyrasp_jvms` and `ohmyrasp_daemon_decision_model_*`) |
| `GET /api/events?limit=&hook=&action=` | Recent retained detections, newest first (`limit` clamped to `1..2000`, default `200`), preserving raw JSON in `raw` |
| `GET /api/stats` | Event counters (bounded to 512 distinct keys per map; `ignored_kinds` counts lines of an unknown kind), the agent's latest start line (`agent`) plus up to 32 recent JVM start entries (`agents`), the control file an agent says it does not follow (`control_refused`), the hooks an agent reported as not applied (`diagnostics` counts every diagnostic line; `hook_misses` lists the distinct unit, class and code source pairs with the library's version, what the hook looked for and what the class has instead, when first read and how many lines named it, bounded; `hook_misses_dropped` counts pairs past that bound; `hook_misses_suppressed` is true once an agent stopped writing them), latency percentiles (`p50_us`, `p95_us`, `p99_us`, `max_us`, `avg_us` over up to 2000 samples), cumulative per-rule timing telemetry (`rule_timings`, capped at 512 `(hook, algorithm)` keys with `executions`, `blocked`, `total_ns`, `max_ns`, and `avg_us`), cloud status, control state (secret-free `decision_model` policy projection), `control_status` (`policy_refused`: the cloud policy the daemon refused, named `<id>@<version>` in `policy`, because the control file would be larger than the agents read or because its decision-model configuration is rejected; `write_refused`: a console change refused for size; `oversized_file_replaced`: the file found at start-up was larger than the agents read), paths, and daemon version. The control state and `control_status` come from one snapshot taken under the controller's lock |
| `GET /api/jvms` | The JVMs of the host as the last look found them, those that are [not protected](#which-jvms-the-agent-protects) first: `looked_at`, `sees` (`host`, `container`, `own_user` or `nothing`) with a `note` when some JVMs are out of sight, `counts`, and `jvms`. Each has `pid`, `program`, `uid`, `user`, `started_at`, `container`, `container_pid`, `protection`, `reason`, `message` and `advice` |
| `GET /api/control` | Current `ControlState` (`mode`, the host's `outside_request` when it set one, `algorithms`, `policy`, optional secret-free `decision_model` policy projection, `revision`, `updated_at`) |
| `POST /api/control` | Update `mode` (`off`, `monitor`, `block`), the host's `outside_request` (`block`, `log`, or `null` to clear it) and/or `algorithms` toggles (`{ "mode": "block", "outside_request": "log", "algorithms": { "sqli": false } }`); an absent member is left as it is; `400` for a value it does not accept, a non-string included, `409` when the resulting document would be larger than the agents read |
| `GET /api/decision/config` | Masked semantic decision-model configuration (`api_key_configured` boolean, never raw key), active evaluate loopback URL / Unix socket path, and broker metrics |
| `POST /api/decision/config` | Update host-local baseline semantic decision-model settings (including write-only `api_key` or `clear_api_key`, without making an active cloud overlay permanent) and atomically publish the non-secret `decision_model` projection in `control.json` (committing broker state only after persistence succeeds) |

`/api/stats` also carries `outside_request`: `host` and `cloud` (each `block`, `log` or null; `host` is `invalid` for a hand-edited value nobody accepts), `effective` (what the agents apply: `block`, `log`, `start-up` for each agent's start-up value, or `unchanged` while the host's value is invalid) and `source` (`cloud`, `host`, `agent` or `invalid`). The local console shows it next to the switch on every refresh.

**Console authentication, CSRF, and UDS transport.**
- In production, prefer `[console] unix_socket` / `--console-unix-socket` with `--console-bind=none` so TCP is disabled and local access is governed by OS socket permissions (`[console] unix_socket_mode`, default `0600`).
- Whenever TCP is enabled, all `/api/*` endpoints (and `/metrics` on non-loopback binds) require a constant-time `Authorization: Bearer <token>` header; `GET /healthz` and the `GET /` HTML shell stay open. Set `OHMYRASP_DAEMON_CONSOLE_TOKEN` or `[console] auth_token_file`; on loopback binds with neither set, the daemon auto-generates a 32-byte CSPRNG hex token into `<buffer.dir>/console.token` (`0600`). `dashboard.html` prompts for the token and stores it in `sessionStorage`.
- Non-loopback TCP binds fail closed at startup unless explicit auth is configured or `--insecure-no-auth` is passed (logged as a warning; used only in the local Compose demo).
- All non-`/healthz` TCP requests must carry an allowlisted `Host` header (`localhost`, `127.0.0.1`, `[::1]`, plus `[console] allowed_hosts`) to block DNS rebinding, and mutating requests (`POST /api/control`) require `Content-Type: application/json` and reject cross-site `Sec-Fetch-Site` or mismatched `Origin` headers with `403`.

## Which JVMs the agent protects

A JVM that was started before the agent was installed, that has other options, or in which the agent failed to start has no protection. So the daemon looks at the processes of the host every 30 seconds and lists each JVM under **JVMs on this host** on its page, in `GET /api/jvms` and as the metric `ohmyrasp_jvms{protection="protected|not_protected|unknown"}`. It writes one warning to its log for a JVM that turns out not to be protected.

The daemon only reads `/proc`. It never attaches to a JVM, sends it a signal or starts a program in it. The agent runs in a JVM when that JVM has [a thread called `ohmyrasp-on`](../java-agent/contracts/agent-daemon/README.md#how-the-daemon-sees-that-the-agent-runs), or `ohmyrasp-off` while its mode is off. Every user can read the names of threads, so the daemon needs no root rights for this, and it sees the JVMs in the containers of the host too.

| `protection` | `reason` | What it means |
|---|---|---|
| `protected` | `running` | The agent runs and its mode is `monitor` or `block` |
| `not_protected` | `no_agent` | The JVM runs without the agent |
| `not_protected` | `agent_failed` | The JVM loaded the agent, but the start failed. The JVM's standard error has a line `ohmyrasp-agent-start-failed` with the reason |
| `not_protected` | `mode_off` | The agent runs, but its own mode is `off`: from this daemon, or from the options of the JVM |
| `unknown` | `starting` | The JVM has run for less than a minute, or loaded the agent since the last look. So a JVM that ends within a minute is no alarm |
| `unknown` | `stopping` | The agent ran and has ended, as it does when the JVM exits |
| `unknown` | `unclear` | The JVM loaded the agent, but nothing says whether its hooks are on. The agent may predate the status thread, or it may have stalled during startup |
| `unknown` | `unreadable` | The system does not give the daemon the names of the threads |

What the daemon cannot see:

- **A daemon in a container** sees only the JVMs in it, and says so. Start it with the process numbers of the host (`docker run --pid=host`).
- **A host that hides processes** (`/proc` mounted with `hidepid`) shows a daemon that is not root only its own. The list says so.
- **The files of other users.** A daemon that is not root cannot see whether a JVM of another user has the agent's JAR open. It then says `no_agent` also when the start failed, unless the command line names the JAR. It recognises such a JVM by its program `java` or its thread `VM Thread`. One of an older JDK 8 that another program started has neither and is missing.
- **An older JDK 8**, such as 8u171, names no thread, so the agent names its own. A failed start, an older agent without a status thread, and an agent unable to write to `/proc` can all give the same result, `unclear`. On a Linux before 3.17 the agent cannot name its thread. The answer is then `unclear` or `unreadable`, unless no Java agent was ever loaded.
- **A program that loads a JVM into itself** later than at its start. The daemon finds it within five minutes.
- **A renamed JAR.** The daemon knows the agent's JAR by `ohmyrasp` in its path. With another name, a failed start is reported as `no_agent`. A running agent is recognised under any name.

The list shows the main class or the name of the JAR, the user, the start time and the container. It never shows the rest of the command line, which may hold passwords.

## Contract with the Agent and File Permissions

Example files for both formats, tested by the agents and by this daemon, are in [`../java-agent/contracts/agent-daemon/`](../java-agent/contracts/agent-daemon/README.md).

**Events out (`events.jsonl`)**: one JSON object per line written by the agent's `JsonEventLogger`. The daemon reads this file without creating or modifying it, tolerates missing fields, and retains the raw JSON object. Recognized keys: `timestamp` (an RFC 3339 string, or epoch milliseconds as the backport agents write it), `kind` (`detection`, `telemetry`, `lifecycle` or `diagnostic`), `event` (read when there is no `kind`), `hook`, `algorithm`, `action`, `confidence`, `latency_us`, `message`, `request`, `details`. Only a detection is logged and counted as an attack. A `diagnostic` line (a hook that did not apply to a library class, named in a `diagnostic` member, or in `event` on the backport agents) is a warning in the daemon log and an entry in `/api/stats`; it is never recorded or uploaded as an `attack` (each new deduplicated `HookMiss`, bounded to 64 per host, is forwarded as `type: "error"`, `hook: "diagnostic"`, `algorithm: "hook_miss"`). How the daemon tells a detection from a start line or an unknown kind is in the [fixtures' README](../java-agent/contracts/agent-daemon/README.md#how-the-daemon-reads-a-line).

**Control in (`control.json`)**: written by `Controller` (`src/control.rs`) and polled by the agent:

```json
{ "mode": "monitor", "outside_request": "block", "algorithms": { "query_grammar": false }, "revision": 3, "updated_at": "..." }
```

- `mode`: `off` (detection disabled), `monitor` (detect and record without blocking), `block` (detect, record, and block active-request attacks).
  The daemon writes these three words. When an operator edits the file by hand it also reads every spelling both agent engines accept (`disabled`, `none`, `record`, `observe`, `log`, `blocking`, `protect`, in any letter case) and writes the canonical word the next time it writes the file; see [the fixtures' README](../java-agent/contracts/agent-daemon/README.md#spellings-of-the-mode).
- `outside_request`: the host's setting, `block` or `log`, written only when the host's console set it (`POST /api/control`, or the switch beside the mode; `Default` clears it). Absent, an agent uses its start-up value. Whether every agent line blocks a context-dependent finding made with no HTTP request behind it, or only logs it; see [Outside an HTTP request](../docs/detection.md#outside-an-http-request). The cloud's setting is not copied here: it stays inside the policy (`config.hardening.outside_request`, the control plane's per-application or per-environment `protection.hardening` setting), where the agents read it, and leaves with the policy. Blocking needs both to allow it. A value nobody accepts in a hand-edited file is kept as found and reported (the agents ignore it); a member named twice counts with its last value, as the agents read it.
- `algorithms`: per-algorithm enable flags; absent entries default to enabled. The daemon keeps the names as they were written, and the agent reads an old id, such as `sql_userinput`, as the rule that covers it now.
- `policy`: optional raw policy JSON pulled from `/api/v1/agents/{id}/policy` (any `config.decision_model.api_key` fields are stripped before persisting).
- `decision_model`: optional secret-free agent policy projection emitted whenever semantic probing is explicitly configured by the host or cloud (carrying probability thresholds, timeout, `fail_mode`, `trigger_mode`, `enabled_hooks`, and URI filters, or an explicit `enabled: false` projection when disabled, `enabled_hooks` is empty, or no local listener is bound; omitted only on an untouched default host with no cloud overlay; never carries broker tokens, transport paths, upstream provider URLs, or API keys). Local broker transport (`unix_socket` and/or loopback `endpoint`) and the rotated 32-byte broker authentication token live exclusively in a restricted bootstrap file (`decision-broker.json`, written adjacent to `control.json` by default or at `--decision-bootstrap` / `OHMYRASP_DECISION_MODEL_BOOTSTRAP_PATH` with mode `<= 0640`, never copied into `.bak`) which Java agents hot-reload across daemon restarts.
- `revision`: monotonic counter incremented on state changes.

**Atomic zero-TOCTOU file permissions and last-good backup**: `util::atomic_write_file` creates a random/PID sibling temp file with `O_CREAT | O_EXCL | O_NOFOLLOW` and the target mode, applies `fchmod` on the open descriptor so umask cannot mask group-read bits, `fsync`s the file, atomically `rename`s it into place, and `fsync`s the parent directory. `Controller` (`src/control.rs`) defaults to `0644` when the daemon runs as root, so that applications of every user can read `control.json`, which holds the policy and no secret. Otherwise it defaults to `0600` when the control file lives in `/tmp` and `0640` elsewhere (configurable via `[control] file_mode`). Each valid write also preserves a sibling `<control>.bak` last-known-good backup: if `control.json` is corrupted on restart, the daemon recovers from `.bak`, or refuses to clobber a corrupted file when no valid backup exists.

## Cloud Forwarding and Durability

When `cloud.usable()` is true (`enabled = true` with non-empty `backend_url`, `app_id`, `app_secret`, and `environment_id`), the daemon splits ingestion and cloud I/O across decoupled tasks:

1. **Tailer + WAL Writer (`src/tailer.rs`, `src/outbox.rs`)** — zero network I/O: holds an open file descriptor, reads bounded `64 KiB` chunks (capped at `4 MiB` per poll) in `O(N)`, detects rotation via `(dev, ino)` while draining the old descriptor before switching to the new inode, assigns each detection and each new deduplicated `HookMiss` a deterministic `client_event_id` (`evt_<sha256(host, dev, ino, line_offset, line)[:24]>`: a line read again keeps its id and the control plane drops the copy, while the line a spool truncated in place, or a new file on a reused inode, has at the same offset gets an id of its own), appends durably to `0600` segmented WAL files (`outbox/seg-<000001>.ndjson` in the deployment's state directory, max `4 MiB` / `2000` records per segment), each record carrying the policy installed in `control.json` when the event was received (an event is uploaded under that policy however long it waits, and a record without one, from an older daemon, is uploaded with none) and `received_to`, where reading stands after its line (`dev`, `ino`, `offset`, `seq`, the lines read so far, which orders positions as offsets cannot, and `line`, the start and hash of the last 4 KiB at most of the line it follows), and wakes the shipper via `tokio::sync::Notify`. A line is received when its record is durable, and its receipt is that record; `<buffer.dir>/spool.cursor.json` (`0600`) is only a cache of the newest position, and a failure to write it does not have a received batch read again. Each `outbox.ack.json` also keeps the newest receipt its outbox holds, so the receipt outlives the segment once uploaded. Before anything is uploaded, a start reads the newest receipt of every state directory by the rule each outbox's own recovery keeps records by (the newest segment keeps its records up to the first one a crash cut short or damaged, and opening it truncates exactly the rest), resumes from it when the cursor file is older, and refuses to start when any directory cannot be read. Reading goes on from a position only where the spool still holds the line it follows, so a spool truncated and written again, or a new file on a reused inode, is read from its start, at a restart or between polls; a line longer than `1 MiB` is skipped whole, and reading never stands inside it. When a daemon stops between the append and the cursor commit, or in the middle of the append, the next start, whichever deployment it runs for, receives no recorded line again. Opt-in rename-drain-unlink spool reclamation is configured via `[spool] rotate = true` and `max_bytes` (default `104857600`).
2. **HTTP Shipper (`src/uploader.rs`, `src/cloud.rs`)**: peeks pending batches (up to `200` events and `< 2 MiB` JSON payload) from the WAL head, uploads to `POST /api/v1/events/batch` (handling `202` `{accepted, deduplicated, rejected}` by dead-lettering only `rejected` items while advancing `outbox.ack.json` for the batch), and automatically falls back to single-event `POST /api/v1/events/{type}` (carrying `X-Idempotency-Key`) when a legacy server returns `404` or `405` on `/events/batch`. Closed segments are unlinked only after `outbox.ack.json` advances past them, and the outbox is never deleted on startup. Retention is bounded by `buffer.max_pending` and `buffer.max_pending_bytes` (default `64 MiB`), evicting the oldest closed segment and incrementing `ohmyrasp_events_dropped_total`. Typed error handling prevents head-of-line stalls: `400`/`413`/`422` payloads move to bounded rotating `deadletter.ndjson` beside the outbox (`0600`, `10 MiB`, `ohmyrasp_events_dead_lettered_total`); `401`/`403` back off and warn without dead-lettering; `404` with `agent_not_found` triggers clean re-registration; `429` honors `Retry-After` (clamped `1s..300s`); `408`/`5xx`/network failures use full-jitter exponential backoff (`1s..60s`).
3. **Control / Heartbeat (`src/uploader.rs`)**: persists `agent_id` in `agent-identity.json` (`0600`) so restarts reuse identity without re-registering (automatically re-registering on `404 agent_not_found` from heartbeat, policy pull, or event upload; a `404` without that code says nothing about the agent and keeps the identity), sends periodic heartbeats with `runtime_state` (`mode`, `outside_request`, installed policy, `control_write_refused`, hook-miss counts, JVM metadata, daemon version — never `agent_args`) to `POST /api/v1/agents/{id}/heartbeat`, pulls policies via `GET /api/v1/agents/{id}/policy` into `control.json`, and publishes `CloudIdentity` via `tokio::sync::watch`. A policy document (a JSON object) is the only answer that replaces the installed policy, and a `status: "empty"` document the only one that withdraws it. Every other answer to a pull — a `404` without `agent_not_found`, an HTML or plain-text page, a `200` that is no JSON object, a `5xx`, a timeout — keeps the installed policy and is retried at the next heartbeat: a control plane that answers a pull for an agent with nothing assigned with `404` instead of the empty document never withdraws a policy.

   **State per deployment (`src/deployment.rs`, `src/installed_policy.rs`).** Everything the daemon keeps for a cloud deployment (backend URL, app, environment) lives in that deployment's directory, `<buffer.dir>/deployments/<key>/`: `deployment.json`, which names the deployment, `agent-identity.json`, `installed-policy.json`, the WAL `outbox/`, `deadletter.ndjson` and `hook-misses.json`. A daemon pointed at another deployment opens another directory, so nothing the first left is acted on, uploaded or reported under the second. The events still waiting for the first are reported as held (`cloud.held_events` in `/api/stats`, `ohmyrasp_events_held` in `/metrics`, a warning at start-up) and are uploaded when the daemon is configured for that deployment again; to give them up, stop the daemon and remove that deployment's directory. A standalone daemon keeps its state in `<buffer.dir>/standalone/`, so nothing it receives is ever uploaded for a deployment. The first start with a deployment that finds what an older daemon kept at the top of `<buffer.dir>` moves it into the directory of the deployment its `agent-identity.json` names, whatever that directory already holds: the waiting events join its outbox, each once and none evicted, and the emptied outbox is renamed to `outbox.retired` in one step before it is removed; dead letters keep a name of their own (`deadletter.ndjson.earlier`); the directory's own `hook-misses.json` stands. The identity goes last, once the rest is durable, so a start interrupted at any step finishes the move at the next. Without an identity it can trust, nothing says which deployment received the events in that outbox, and they stay where they are, held. An older daemon also used that outbox when it ran standalone, or before a new deployment registered: such events are moved with the rest, to the deployment the identity names.

   The control file names no deployment, so each deployment's `installed-policy.json` (`0600`) records what it wrote there, by a SHA-256 of the policy text: `pending`, from what the file held to the new document, before `control.json` is replaced, and `committed` after. Every install and every start first finds which recorded document the file holds, so a crash or a failed write at any point leaves a record that explains the file. A replacement whose directory sync failed is installed, and its record keeps the evidence of what it replaced until the directory syncs: no later install gives it up before then. A document the file already holds is reported installed once the record says so, not before. A policy text the record does not explain (another deployment installed it, or it was edited by hand), and every text while the record is unreadable or untrusted, is left in place, reported as no policy, and its decision-model settings (an empty document's included) are not restored. A registration, which only changes the agent id, never changes this.

4. **Rule-Overhead Telemetry Flusher (`src/uploader.rs`)**: runs independently from the HTTP Shipper, aggregating `kind = "telemetry", telemetry = "rule_timing"` windows in memory (capped at 512 `(hook, algorithm)` keys) and flushing 60s additive rollup buckets (`executions`, `blocked`, `total_ns`, `max_ns`) to `POST /api/v1/telemetry/rule-overhead` without touching the WAL outbox or blocking attack uploads.

`hook_latency` telemetry lines (`kind = "telemetry"` without `telemetry = "rule_timing"`) remain local for the latency panel.

## Known Limits

- **One daemon per control and buffer directory.** Running multiple daemon instances against the same control file or the same `buffer.dir` is not supported: each instance expects sole ownership of its cursor, WAL outbox segments, and persisted agent identity.
- **The cloud learns that a policy was refused, not which.** When the daemon refuses a cloud policy that would make the control file larger than the agents read, it keeps the previous document and keeps reporting the version that is installed (in `/api/stats`, in heartbeats and in the uploaded events). What it refused (the version in `policy`, the size, the limit, when) is in `control_status.policy_refused` of `/api/stats` and on the dashboard and stays there, through console writes, until a cloud policy is installed or withdrawn or the control plane asks for the installed one again (a newer refused version takes its place); each heartbeat says only `control_write_refused: true` meanwhile. A restart forgets the refusal until the next pull refuses the version again.

- **The control file's room for a policy is measured on one host, not guaranteed on every host.** The daemon writes the policy into `control.json` as a JSON string, so it costs its length plus one byte for each `"`, `\` and newline in it (the control plane's encoder ends a document with one), and the agents read a file of at most `max_control_bytes`. The control plane accepts a version only when its rules fit its compact limit and, escaped that way, fit what is left of the file after two reservations, `control_envelope_bytes` for what the daemon writes around the policy ([`limits.properties`](../java-agent/contracts/agent-daemon/control/limits.properties)) and the API's own for what the served document holds besides its rules ([`control_file_budget.go`](../api/internal/control/control_file_budget.go)). Each reservation is a measure rounded up to a KiB: the daemon's, the file it writes on a reference host (a switch for every registered algorithm, the most custom rules the agents read, each as long as the ones its tests keep, the decision-model projection with every hook, the widest revision and timestamp; `src/contract_tests.rs`); the API's, the document it serves with the default application configuration. A document at that limit, with every kind of escape and the decision model enabled on every semantic hook (so the agents' projection is the reference host's), installs on the reference host through the daemon's pull and install path and is read back after a restart (`src/uploader/tests/budget_test.rs`). Nothing bounds what a host keeps beyond the reference host (longer custom rules, URI lists) or the settings an operator stored beyond the defaults, so on such a host a version the control plane accepted can be refused as above. The agents read `policy` only as a string, so embedding the document as JSON is not an option for the daemon alone.

## Module Map

| File | Responsibility |
|---|---|
| `src/main.rs` | 3-task runtime wiring, rate-limited off-hot-path diagnostic logging, signal handling (`SIGINT`/`SIGTERM`) |
| `src/cli.rs` | `clap` CLI flag definitions |
| `src/config.rs` | Layered config (`Default` -> TOML -> env -> CLI) |
| `src/tailer.rs` | Chunked `O(N)` NDJSON spool tailer with a `(dev, ino, offset)` position numbered by the lines read and anchored by the line it follows, resumed from the newest receipt, rotation draining, and opt-in reclamation |
| `src/deployment.rs` | The state directory of each cloud deployment, the move of an older daemon's state into it, and the report of events held for other deployments |
| `src/installed_policy.rs` | The installed policy and its record (`installed-policy.json`): the install transaction around the control file replacement, and what a start makes of the file |
| `src/outbox.rs` | Pure-Rust `0600` segmented WAL outbox, atomic `outbox.ack.json`, and rotating `deadletter.ndjson` |
| `src/model.rs` | Agent NDJSON parsing, severity mapping, `/api/v1/events/attack` enrichment |
| `src/store.rs` | Bounded in-memory event ring, capped (512-key) counters, 32-entry JVM lifecycle list, latency reservoir |
| `src/control.rs` | `ControlState` controller, atomic writes, and `.bak` last-good recovery |
| `src/declarative.rs` | Declarative `custom_rules` validation, control-size error/status DTOs, and passthrough persistence |
| `src/peer.rs` | Where a request holds the address it came from (`remote_addr` and the proxy headers), taken out of what leaves the host apart from the uploaded event |
| `src/case_export.rs` | Secret-redacted offline feedback case exporter backing `GET /api/events/export-cases` |
| `src/cloud.rs` | `reqwest` HTTP client for `/api/v1` with typed `UploadError` classification and `Retry-After` handling |
| `src/uploader.rs` | Decoupled HTTP Shipper and Control/Heartbeat tasks, jittered backoff, and persisted `agent-identity.json` |
| `src/jvms.rs` | The JVMs of the host, read from `/proc`, and whether the agent protects each |
| `src/console.rs` + `src/dashboard.html` | Hardened `axum` router (TCP + UDS, Bearer auth, Host/CSRF guard) and embedded console HTML |
| `src/decision.rs` | Semantic decision-model broker (`jev`, `openai_decisions`, `generic_http`, `openai_compatible`), loopback evaluate-only listener, TTL cache, circuit breaker, and cloud endpoint SSRF/redirect guards |
| `src/util.rs` | Timestamps, pure-Rust SHA-256, constant-time compare, CSPRNG, and zero-TOCTOU `atomic_write_file` |
