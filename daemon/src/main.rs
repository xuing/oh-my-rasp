//! OhMyRASP host daemon.
//!
//! Decoupled 3-task runtime wiring:
//!
//! 1. Tailer + WAL Writer (zero network I/O): tails spool -> updates
//!    `EventStore` -> appends detections to the segmented WAL outbox -> commits
//!    `spool.cursor.json` -> signals the HTTP Shipper.
//! 2. HTTP Shipper: wakes on `Notify` or backoff timer -> peeks WAL head ->
//!    uploads to `/api/v1/events/attack` -> advances `outbox.ack.json`
//!    (dead-letters 400/413/422; retains 401/403/404; honors 429; backoffs 5xx).
//! 3. Control / Heartbeat: persists `agent_id` in `agent-identity.json` ->
//!    heartbeats + pulls policy -> writes `control.json` -> publishes `CloudIdentity`.
//!
//! Console (`axum`, TCP and/or UDS): reads store, cloud status, and control.

mod cli;
mod cloud;
mod config;
mod console;
#[cfg(test)]
mod contract_tests;
mod control;
mod model;
mod outbox;
mod store;
mod tailer;
mod uploader;
mod util;

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};

use crate::cli::Cli;
use crate::cloud::CloudClient;
use crate::config::Config;
use crate::console::AppState;
use crate::control::Controller;
use crate::model::{AgentEvent, EventClass, HookMiss};
use crate::outbox::{Outbox, WalRecord};
use crate::store::{DiagnosticOutcome, EventStore};
use crate::uploader::CloudStatusHandle;
use crate::util::now_rfc3339;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Off-hot-path diagnostic warning forwarded from Task 1 to the rate-limited logger.
enum DiagnosticNotice {
    NewHookMiss(Box<HookMiss>),
    FirstSuppression,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse_args();
    let config = Config::load(&cli)?;
    init_tracing(&config.log.level);

    tracing::info!(version = VERSION, "starting ohmyrasp-daemon");

    // Resolve and fail-closed validate console security before starting any listeners or loops.
    let tcp_console = match config.console.bind {
        Some(bind) => Some((
            bind,
            console::resolve_tcp_security(&config.console, &config.buffer.dir, bind)?,
        )),
        None => None,
    };

    // Shared state.
    let store = Arc::new(EventStore::new(config.store.capacity));
    let default_mode = config.control.mode()?;
    let control_file_mode = config.control.effective_file_mode()?;
    let controller = Arc::new(Controller::load_or_init_with_mode(
        &config.control.path,
        default_mode,
        control_file_mode,
    )?);
    // Log the effective mode: an existing control file wins over default_mode.
    tracing::info!(
        mode = controller.snapshot().mode.as_str(),
        default_mode = default_mode.as_str(),
        file_mode = format!("{control_file_mode:04o}"),
        path = %config.control.path.display(),
        "control file loaded"
    );

    // Durable segmented WAL outbox (never deleted on startup).
    let outbox = Arc::new(Outbox::open(&config.buffer)?);
    let wal_notify = Arc::new(Notify::new());
    let cloud_status = CloudStatusHandle::new(config.cloud.enabled);
    cloud_status.sync_outbox(outbox.stats());

    // Cloud uplink (optional). Standalone when not usable.
    let client = if config.cloud.usable() {
        Some(Arc::new(CloudClient::new(config.cloud.clone())?))
    } else {
        if config.cloud.enabled {
            tracing::warn!("cloud enabled but identity incomplete; running standalone");
        } else {
            tracing::info!("cloud uplink disabled; running standalone");
        }
        None
    };

    // Shutdown fan-out.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Tasks 2 & 3: HTTP Shipper + Control / Heartbeat.
    let cloud_joins = uploader::spawn_cloud_tasks(
        config.cloud.clone(),
        config.buffer.dir.clone(),
        client,
        Some(controller.clone()),
        outbox.clone(),
        wal_notify.clone(),
        cloud_status.clone(),
        shutdown_rx.clone(),
    );

    // Off-hot-path rate-limited HookMiss warning logger.
    let (diag_tx, diag_join) = spawn_diagnostic_logger();

    // Task 1: Tailer + WAL Writer (zero network I/O).
    // Tails the spool, updates EventStore, appends detections to the durable WAL,
    // commits spool.cursor.json ONLY after WAL append succeeds, and notifies Task 2.
    let store_for_tail = store.clone();
    let outbox_for_tail = outbox.clone();
    let status_for_tail = cloud_status.clone();
    let notify_for_tail = wal_notify.clone();
    let hostname = config.cloud.hostname.clone();
    let mut next_seq: u64 = 1;
    let spool_cfg = config.spool.clone();
    let cursor_path = Some(config.buffer.dir.join("spool.cursor.json"));
    let tail_shutdown = shutdown_rx.clone();
    let tailer_join = tokio::spawn(async move {
        let diag_tx = diag_tx;
        tailer::run(spool_cfg, cursor_path, tail_shutdown, move |lines| {
            let mut wal_batch = Vec::new();
            for line in lines {
                if let Some(event) = AgentEvent::parse_line(next_seq, now_rfc3339(), &line.text) {
                    next_seq += 1;
                    let dev = line.dev;
                    let ino = line.ino;
                    let line_offset = line.line_offset;
                    route_with_diag(
                        event,
                        &store_for_tail,
                        |ev| {
                            wal_batch.push(WalRecord {
                                client_event_id: outbox::client_event_id(
                                    &hostname,
                                    dev,
                                    ino,
                                    line_offset,
                                ),
                                received_at: ev.received_at,
                                raw: ev.raw,
                            });
                        },
                        Some(&diag_tx),
                    );
                }
            }
            if wal_batch.is_empty() {
                return true;
            }
            match outbox_for_tail.append_batch(&wal_batch) {
                Ok(stats) => {
                    status_for_tail.sync_outbox(stats);
                    notify_for_tail.notify_one();
                    true
                }
                Err(err) => {
                    tracing::error!(
                        %err,
                        batch_len = wal_batch.len(),
                        "failed to append detections to WAL outbox; deferring spool cursor commit"
                    );
                    false
                }
            }
        })
        .await;
    });

    // Bind console listener(s): optional TCP and/or Unix Domain Socket.
    let mut server_tasks = Vec::new();
    let mut uds_cleanup_path = None;

    if let Some((bind, resolved)) = tcp_console {
        let state = Arc::new(AppState {
            store: store.clone(),
            controller: controller.clone(),
            cloud_status: cloud_status.clone(),
            spool_path: config.spool.path.display().to_string(),
            control_path: config.control.path.display().to_string(),
            version: VERSION,
            security: resolved.security,
        });
        let app = console::router(state);
        let listener = TcpListener::bind(bind).await?;
        if let Some(token_path) = resolved.generated_token_path {
            tracing::info!(
                token_file = %token_path.display(),
                "generated loopback console Bearer token"
            );
        }
        tracing::info!(
            "console ready at http://{}  (spool={}, control={})",
            bind,
            config.spool.path.display(),
            config.control.path.display(),
        );
        let rx = shutdown_rx.clone();
        server_tasks.push(tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(wait_for_shutdown(rx))
                .await
        }));
    }

    if let Some(sock_path) = &config.console.unix_socket {
        #[cfg(unix)]
        {
            let mode = config.console.effective_unix_socket_mode()?;
            let listener = console::bind_unix_socket(sock_path, mode)?;
            uds_cleanup_path = Some(sock_path.clone());
            let state = Arc::new(AppState {
                store: store.clone(),
                controller: controller.clone(),
                cloud_status: cloud_status.clone(),
                spool_path: config.spool.path.display().to_string(),
                control_path: config.control.path.display().to_string(),
                version: VERSION,
                security: console::ConsoleSecurity::for_uds(config.console.allowed_hosts.clone()),
            });
            let app = console::router(state);
            tracing::info!(
                socket = %sock_path.display(),
                mode = format!("{mode:04o}"),
                "console unix socket ready"
            );
            let rx = shutdown_rx.clone();
            server_tasks.push(tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(wait_for_shutdown(rx))
                    .await
            }));
        }
        #[cfg(not(unix))]
        {
            anyhow::bail!(
                "console unix_socket {} is only supported on Unix platforms",
                sock_path.display()
            );
        }
    }

    // Trigger shutdown on Ctrl-C / SIGTERM.
    tokio::spawn(async move {
        wait_for_signal().await;
        tracing::info!("shutdown signal received");
        let _ = shutdown_tx.send(true);
    });

    if server_tasks.is_empty() {
        tracing::info!("console disabled (neither TCP bind nor unix_socket configured)");
        wait_for_shutdown(shutdown_rx.clone()).await;
    } else {
        for task in server_tasks {
            task.await??;
        }
    }

    if let Some(sock_path) = uds_cleanup_path {
        let _ = std::fs::remove_file(sock_path);
    }

    // Server stopped: let Task 1 commit any final WAL batch + cursor, then
    // let Tasks 2 & 3 and the diagnostic logger finish cleanly.
    let _ = tailer_join.await;
    for join in cloud_joins {
        let _ = join.await;
    }
    let _ = diag_join.await;
    tracing::info!("ohmyrasp-daemon stopped");
    Ok(())
}

async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

/// Spawn a lightweight background task that logs `HookMiss` warnings off the
/// hot tailing path with rate limiting (burst of 4, then at most 1 per second).
fn spawn_diagnostic_logger() -> (mpsc::Sender<DiagnosticNotice>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<DiagnosticNotice>(64);
    let join = tokio::spawn(async move {
        const BURST: usize = 4;
        const MIN_INTERVAL: Duration = Duration::from_secs(1);
        let mut emitted_in_burst = 0usize;
        let mut last_logged = Instant::now() - MIN_INTERVAL;
        let mut suppressed = 0u64;

        while let Some(notice) = rx.recv().await {
            let now = Instant::now();
            let allow = if emitted_in_burst < BURST {
                emitted_in_burst += 1;
                true
            } else {
                now.duration_since(last_logged) >= MIN_INTERVAL
            };

            if !allow {
                suppressed += 1;
                continue;
            }
            last_logged = now;
            if suppressed > 0 {
                tracing::warn!(
                    suppressed,
                    "rate-limited earlier hook-miss warnings (see /api/stats for the full list)"
                );
                suppressed = 0;
            }
            match notice {
                DiagnosticNotice::NewHookMiss(miss) => tracing::warn!(
                    unit = ?miss.unit,
                    class = ?miss.class,
                    code_source = ?miss.code_source,
                    implementation_version = ?miss.implementation_version,
                    reason = ?miss.reason,
                    looked_for = ?miss.looked_for,
                    found = ?miss.found,
                    "a hook did not apply to a library class, so its protection is off for it; \
                     report the library and its version"
                ),
                DiagnosticNotice::FirstSuppression => tracing::warn!(
                    "an agent stopped reporting hooks that did not apply; further ones in its \
                     JVM are not listed (the status view says so from now on)"
                ),
            }
        }
    });
    (tx, join)
}

/// Send one parsed line where its class says: only a detection reaches the attack log, the
/// detection counters and `offer` (the WAL outbox / uploader).
#[cfg(test)]
fn route(event: AgentEvent, store: &EventStore, offer: impl FnOnce(AgentEvent)) {
    route_with_diag(event, store, offer, None);
}

fn route_with_diag(
    event: AgentEvent,
    store: &EventStore,
    offer: impl FnOnce(AgentEvent),
    diag_tx: Option<&mpsc::Sender<DiagnosticNotice>>,
) {
    match event.class() {
        EventClass::Detection => {
            store.record(&event);
            offer(event);
        }
        // Telemetry: latency panel only, never the attack log or the cloud.
        EventClass::Telemetry => store.record_latency(&event),
        // The start line: the agent entry of the status view only.
        EventClass::Lifecycle => store.record_lifecycle(&event),
        // A hook that did not apply: the status view and the rate-limited background
        // logger only, never the attack log, detection counters, or the cloud.
        EventClass::Diagnostic => {
            let outcome = store.record_diagnostic(&event);
            if let Some(tx) = diag_tx {
                match event.hook_miss() {
                    Some(miss) if outcome == DiagnosticOutcome::NewHookMiss => {
                        let _ = tx.try_send(DiagnosticNotice::NewHookMiss(Box::new(miss)));
                    }
                    None if outcome == DiagnosticOutcome::FirstSuppression => {
                        let _ = tx.try_send(DiagnosticNotice::FirstSuppression);
                    }
                    _ => {}
                }
            }
        }
        EventClass::Ignored => store.record_ignored(&event),
    }
}

fn init_tracing(level: &str) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_of_an_unknown_kind_is_counted_and_never_uploaded() {
        let store = EventStore::new(10);
        let mut offered = 0;
        let line =
            r#"{"kind":"profile","hook":"h","algorithm":"a","action":"block","confidence":99}"#;
        for seq in 1..=2 {
            let event = AgentEvent::parse_line(seq, "t".into(), line).unwrap();
            route(event, &store, |_| offered += 1);
        }
        let stats = store.stats();
        assert_eq!(offered, 0, "not offered to the uploader");
        assert_eq!((stats.total, stats.detections, stats.blocks), (0, 0, 0));
        assert_eq!(stats.retained, 0, "not in the attack log");
        assert_eq!(stats.ignored_kinds.len(), 1);
        assert_eq!(stats.ignored_kinds[0].key, "profile");
        assert_eq!(stats.diagnostics, 0);
        assert_eq!(stats.ignored_kinds[0].count, 2);
    }

    #[test]
    fn a_diagnostic_line_is_counted_locally_and_never_recorded_or_uploaded() {
        let store = EventStore::new(10);
        let mut offered = 0;
        let lines = [
            r#"{"kind":"diagnostic","diagnostic":"hook_miss","unit":"U","class":"a.B","reason":"no_agent_call"}"#,
            r#"{"event":"ohmyrasp-hook-miss","unit":"U","class":"a.B","reason":"no_agent_call"}"#,
            r#"{"kind":"diagnostic","diagnostic":"hook_miss_suppressed","limit":32}"#,
            r#"{"event":"ohmyrasp-hook-miss-suppressed","limit":32}"#,
        ];
        for (seq, line) in lines.iter().enumerate() {
            let event = AgentEvent::parse_line(seq as u64 + 1, "t".into(), line).unwrap();
            route(event, &store, |_| offered += 1);
        }
        let stats = store.stats();
        assert_eq!(offered, 0, "not offered to the uploader");
        assert_eq!(stats.diagnostics, 4);
        assert_eq!(
            stats.hook_misses.len(),
            1,
            "one unit and class, two writers"
        );
        assert_eq!(stats.hook_misses[0].count, 2);
        assert!(stats.hook_misses_suppressed);
        assert_eq!((stats.total, stats.detections, stats.blocks), (0, 0, 0));
        assert_eq!(stats.retained, 0, "not in the attack log");
        assert!(
            stats.ignored_kinds.is_empty(),
            "a diagnostic is a known kind"
        );
    }

    /// A record shaped like a detection takes the detection route whatever diagnostic marker it
    /// carries: the attack log, the counters and the upload.
    #[test]
    fn a_detection_shaped_record_is_recorded_and_offered_whatever_diagnostic_marker_it_carries() {
        let store = EventStore::new(10);
        let mut offered = 0;
        let lines = [
            r#"{"event":"ohmyrasp-hook-miss","hook":"h","algorithm":"a","action":"block"}"#,
            r#"{"kind":"diagnostic","diagnostic":"hook_miss","hook":"h","algorithm":"a","action":"log"}"#,
            r#"{"kind":"diagnostic","event":"ohmyrasp-detection","hook":"h","algorithm":"a","action":"block"}"#,
        ];
        for (seq, line) in lines.iter().enumerate() {
            let event = AgentEvent::parse_line(seq as u64 + 1, "t".into(), line).unwrap();
            route(event, &store, |_| offered += 1);
        }
        let stats = store.stats();
        assert_eq!(offered, 3, "offered to the uploader");
        assert_eq!((stats.total, stats.detections, stats.blocks), (3, 3, 2));
        assert_eq!(stats.retained, 3, "in the attack log");
        assert_eq!(stats.diagnostics, 0);
        assert!(stats.hook_misses.is_empty() && !stats.hook_misses_suppressed);
    }
}
