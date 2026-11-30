# Host daemon subsystem

## Responsibilities and sources of truth

| Responsibility | Owning source |
|---|---|
| Atomic zero-TOCTOU file writes, SHA-256, CSPRNG, and private directories | [util.rs](../../daemon/src/util.rs) |
| Control document persistence, `.bak` fallback, and size-limit enforcement | [control.rs](../../daemon/src/control.rs) |
| Local HTTP and Unix Domain Socket console with token and CSRF checks | [console.rs](../../daemon/src/console.rs), [dashboard.html](../../daemon/src/dashboard.html) |
| Inode-aware spool tailer, bounded chunk reader, and persisted cursor | [tailer.rs](../../daemon/src/tailer.rs) |
| Pure-Rust segmented WAL outbox and bounded dead-letter store | [outbox.rs](../../daemon/src/outbox.rs) |
| Decoupled batch shipper, heartbeat/policy sync, and timing rollup flusher | [uploader.rs](../../daemon/src/uploader.rs), [cloud.rs](../../daemon/src/cloud.rs) |
| Local metrics, multi-JVM lifecycle, `HookMiss` dedup cache, and timing store | [store.rs](../../daemon/src/store.rs), [model.rs](../../daemon/src/model.rs), [main.rs](../../daemon/src/main.rs) |
| Shared agent-daemon golden fixtures | [README.md](../../java-agent/contracts/agent-daemon/README.md), [contract_tests.rs](../../daemon/src/contract_tests.rs) |

## Architectural identity and reliability guarantees

- **Lean two-file collector.** The daemon stays a pure-Rust, unprivileged collector communicating with target JVMs exclusively through `events.jsonl` and `control.json`. It performs no JVM attach or injection and keeps zero C dependencies (`cargo test --locked`).
- **Atomic writes and fail-closed local control.** `util::atomic_write_file` creates sibling temporary files with `O_CREAT | O_EXCL | O_NOFOLLOW` at the target permission mode (`0600` in `/tmp`, configurable `0640` outside `/tmp`), syncs file and parent directory, and retains an owner-validated `.bak` recovery copy written with the same configured permission mode. The local console supports Unix Domain Sockets (staged in a private `0700` directory before atomic publish) and requires constant-time bearer auth, `Host` allowlisting, and CSRF header checks on TCP, failing closed on non-loopback binds without auth.
- **Crash-safe ingestion pipeline.** `tailer.rs` holds an open file descriptor, detects rotation by `(dev, ino)` change, drains the old descriptor before switching, and commits `spool.cursor.json` strictly after `outbox.rs` syncs the WAL segment and WAL directory. On mid-batch write failure, `outbox.rs` rolls back partial segment bytes.
- **Decoupled four-task runtime.** Tailer+WAL writer, HTTP batch shipper, Control/Heartbeat task (with persisted `agent-identity.json` and compare-and-invalidate `404 agent_not_found` re-registration), and 5.1 `TelemetryFlusherTask` run independently so slow networks never stall tailing. During sustained control-plane outages, the WAL enforces its configured `max_pending` and `max_pending_bytes` retention caps by evicting the oldest unacknowledged segment and incrementing `dropped_total`.
- **Strict wire accounting.** Batch uploads to `POST /api/v1/events/batch` require a readable, accounting-valid `202` response before advancing `outbox.ack.json`, dead-letter only `rejected` or permanent `400`/`413`/`422` items (never `401`/`403`/`429`/`5xx`), and fall back to single-event endpoints on legacy `404`/`405`. `HookMiss` entries (persisted dedup set across restarts) upload as `type: "error", hook: "diagnostic", algorithm: "hook_miss"`, never as `attack`. Rule-overhead telemetry carries the JVM's source minute bucket with unset policy metadata and uses best-effort delivery over a bounded retry queue (transport retries preserve the bucket and may recount an additive chunk on lost `202` responses; prolonged outages evict oldest pending buckets).

## Verification commands

```bash
python3 scripts/gates.py run daemon docs
```
