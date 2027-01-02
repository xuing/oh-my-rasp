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
//! Beside them, `jvms` looks now and then which JVMs of the host the agent protects.
//!
//! Console (`axum`, TCP and/or UDS): reads store, cloud status, control, and that list.

mod case_export;
mod cli;
mod cloud;
mod config;
mod console;
#[cfg(test)]
mod contract_tests;
mod control;
mod decision;
mod declarative;
mod deployment;
mod identity_store;
mod installed_policy;
mod jvms;
mod model;
#[cfg(test)]
mod openapi;
mod outbox;
mod peer;
mod store;
mod tailer;
mod uploader;
mod util;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};

use crate::cli::Cli;
use crate::cloud::CloudClient;
use crate::config::{BufferConfig, Config};
use crate::console::AppState;
use crate::control::Controller;
use crate::identity_store::{Deployment, identity_path};
use crate::installed_policy::InstalledPolicy;
use crate::jvms::Jvms;
use crate::model::{AgentEvent, ControlRefused, EventClass, HookMiss};
use crate::outbox::{Outbox, WalRecord};
use crate::store::{DiagnosticOutcome, EventStore};
use crate::uploader::CloudStatusHandle;
use crate::util::now_rfc3339;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Off-hot-path diagnostic warning forwarded from Task 1 to the rate-limited logger.
enum DiagnosticNotice {
    NewHookMiss(Box<HookMiss>),
    ControlRefused(ControlRefused),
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

    let default_mode = config.control.mode()?;
    let control_file_mode = config.control.effective_file_mode()?;
    let controller = Arc::new(Controller::load_or_init_with_mode(
        &config.control.path,
        default_mode,
        control_file_mode,
    )?);
    let decision_broker = Arc::new(decision::DecisionBroker::new(
        config.decision_model.clone(),
    )?);
    let decision_listener = match config.decision_model.bind {
        Some(bind) => {
            let (listener, local_addr) =
                decision::bind_evaluate_listener(bind, config.decision_model.bind_explicit).await?;
            decision_broker.set_bound_addr(local_addr);
            Some((listener, local_addr))
        }
        None => None,
    };
    #[cfg(unix)]
    let mut decision_uds_cleanup = None;
    #[cfg(unix)]
    let decision_uds_listener = match &config.decision_model.unix_socket {
        Some(sock_path) => {
            let mode = config.decision_model.effective_unix_socket_mode()?;
            let bound = console::bind_unix_socket(sock_path, mode)?;
            decision_broker.set_bound_unix_socket(sock_path);
            decision_uds_cleanup = Some(bound.cleanup);
            Some((bound.listener, sock_path.clone(), mode))
        }
        None => None,
    };
    #[cfg(not(unix))]
    if let Some(sock_path) = &config.decision_model.unix_socket {
        anyhow::bail!(
            "decision_model unix_socket {} is only supported on Unix platforms",
            sock_path.display()
        );
    }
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
    // Settled before anything acts on the control file or receives an event, and before the
    // initial control projection is published, so that a restart keeps the cloud's semantic
    // settings while offline.
    let deployment = client
        .as_ref()
        .map(|client| Deployment::of(client.base_url(), &config.cloud));
    let persisted = open_persisted(
        &config.buffer,
        deployment.as_ref(),
        &controller,
        &decision_broker,
    )?;
    let installed = persisted.installed.clone();
    // Shared state (persist bounded 64-entry forwarded HookMiss dedup keys across restarts).
    let store = Arc::new(EventStore::with_hook_miss_cache(
        config.store.capacity,
        persisted.dir.join("hook-misses.json"),
    ));
    let decision_bootstrap_cleanup = if decision_broker.evaluate_endpoint().is_some()
        || decision_broker.evaluate_unix_socket().is_some()
    {
        let bootstrap_path = config
            .decision_model
            .bootstrap_path
            .clone()
            .unwrap_or_else(|| {
                config
                    .control
                    .path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|p| p.join("decision-broker.json"))
                    .unwrap_or_else(|| config.buffer.dir.join("decision-broker.json"))
            });
        let bootstrap_mode = (control_file_mode & 0o640) | 0o600;
        let cleanup = decision::write_bootstrap_file(
            &bootstrap_path,
            bootstrap_mode,
            &decision_broker.bootstrap_document(),
        )?;
        tracing::info!(
            path = %bootstrap_path.display(),
            mode = format!("{bootstrap_mode:04o}"),
            "decision broker bootstrap file written"
        );
        Some(cleanup)
    } else {
        None
    };
    controller.attach_decision_broker(decision_broker.clone());
    controller.set_decision_model(decision_broker.agent_control())?;
    // Log the effective mode: an existing control file wins over default_mode.
    tracing::info!(
        mode = controller.snapshot().mode.as_str(),
        default_mode = default_mode.as_str(),
        file_mode = format!("{control_file_mode:04o}"),
        path = %config.control.path.display(),
        "control file loaded"
    );

    // Durable segmented WAL outbox (never deleted on startup).
    let outbox = persisted.outbox.clone();
    let wal_notify = Arc::new(Notify::new());
    let cloud_status = CloudStatusHandle::with_outbox(config.cloud.enabled, outbox.clone());
    cloud_status.update(|s| s.held_events = persisted.held.clone());
    // Single shared monotonic event sequence counter across spool ingestion AND async observe
    // so dashboard row keys and EventStore ordering never move backwards or collide.
    let shared_event_seq = Arc::new(std::sync::atomic::AtomicU64::new(1));
    // Start fixed background workers draining non-blocking `POST /api/decision/observe` jobs
    // into WAL -> EventStore -> wal_notify (never touching spool.cursor.json).
    decision_broker.start_observe_workers(decision::ObserveEventSink {
        hostname: config.cloud.hostname.clone(),
        outbox: outbox.clone(),
        store: store.clone(),
        wal_notify: wal_notify.clone(),
        next_seq: shared_event_seq.clone(),
        installed: installed.clone(),
    });

    // Two-phase shutdown fan-out:
    //   1. `ingest_shutdown` stops the console servers and Task 1 (Tailer + WAL Writer).
    //   2. Only after Task 1 finishes its final poll/WAL append/cursor commit does
    //      `cloud_shutdown` fire so Task 2 (HTTP Shipper) can run its bounded final flush
    //      over everything Task 1 produced.
    let (ingest_shutdown_tx, ingest_shutdown_rx) = watch::channel(false);
    let (cloud_shutdown_tx, cloud_shutdown_rx) = watch::channel(false);

    // Tasks 2 & 3: HTTP Shipper + Control / Heartbeat.
    let cloud_joins = uploader::spawn_cloud_tasks(
        config.cloud.clone(),
        identity_path(&persisted.dir),
        client,
        installed.clone(),
        Some(controller.clone()),
        Some(store.clone()),
        outbox.clone(),
        wal_notify.clone(),
        cloud_status.clone(),
        cloud_shutdown_rx,
    );

    // Off-hot-path rate-limited HookMiss warning logger.
    let (diag_tx, diag_join) = spawn_diagnostic_logger();

    // Task 1: Tailer + WAL Writer (zero network I/O).
    // Tails the spool, updates EventStore, appends detections and new
    // deduplicated HookMiss diagnostics to the durable WAL, commits
    // spool.cursor.json ONLY after WAL append succeeds, and notifies Task 2.
    let store_for_tail = store.clone();
    let outbox_for_tail = outbox.clone();
    let notify_for_tail = wal_notify.clone();
    let hostname = config.cloud.hostname.clone();
    let seq_for_tail = shared_event_seq.clone();
    let installed_for_tail = installed.clone();
    let spool_cfg = config.spool.clone();
    let cursor_path = Some(config.buffer.dir.join("spool.cursor.json"));
    let received = persisted.received;
    let tail_shutdown = ingest_shutdown_rx.clone();
    let tailer_join = tokio::spawn(async move {
        let diag_tx = diag_tx;
        tailer::run(
            spool_cfg,
            cursor_path,
            received,
            tail_shutdown,
            move |lines| {
                ingest_tail_lines(
                    lines,
                    &hostname,
                    &seq_for_tail,
                    &store_for_tail,
                    &outbox_for_tail,
                    &notify_for_tail,
                    &installed_for_tail,
                    Some(&diag_tx),
                )
            },
        )
        .await;
    });

    // The list of the JVMs of this host: it only reads /proc.
    let jvms = Arc::new(Jvms::new());
    let jvms_join = tokio::spawn(jvms::run(jvms.clone(), ingest_shutdown_rx.clone()));

    // Bind console listener(s): optional TCP and/or Unix Domain Socket.
    let mut server_tasks = Vec::new();
    #[cfg(unix)]
    let mut uds_cleanup: Option<console::UnixSocketCleanup> = None;

    if let Some((listener, local_addr)) = decision_listener {
        let decision_app = decision::evaluate_router(decision_broker.clone());
        tracing::info!(
            bind = %local_addr,
            enabled = config.decision_model.enabled,
            provider = %config.decision_model.provider,
            "semantic decision broker evaluate endpoint ready"
        );
        let rx = ingest_shutdown_rx.clone();
        server_tasks.push(tokio::spawn(async move {
            axum::serve(listener, decision_app)
                .with_graceful_shutdown(wait_for_shutdown(rx))
                .await
        }));
    }

    #[cfg(unix)]
    if let Some((listener, sock_path, mode)) = decision_uds_listener {
        let app = decision::evaluate_router(decision_broker.clone());
        let checked = decision::PeerCheckedUnixListener::new(listener, mode);
        tracing::info!(
            socket = %sock_path.display(),
            mode = format!("{mode:04o}"),
            "decision broker unix socket ready"
        );
        let rx = ingest_shutdown_rx.clone();
        server_tasks.push(tokio::spawn(async move {
            axum::serve(checked, app)
                .with_graceful_shutdown(wait_for_shutdown(rx))
                .await
        }));
    }

    if let Some((bind, resolved)) = tcp_console {
        let state = Arc::new(AppState {
            store: store.clone(),
            controller: controller.clone(),
            cloud_status: cloud_status.clone(),
            decision_broker: decision_broker.clone(),
            jvms: jvms.clone(),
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
        let rx = ingest_shutdown_rx.clone();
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
            let bound = console::bind_unix_socket(sock_path, mode)?;
            uds_cleanup = Some(bound.cleanup);
            let state = Arc::new(AppState {
                store: store.clone(),
                controller: controller.clone(),
                cloud_status: cloud_status.clone(),
                decision_broker: decision_broker.clone(),
                jvms: jvms.clone(),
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
            let rx = ingest_shutdown_rx.clone();
            server_tasks.push(tokio::spawn(async move {
                axum::serve(bound.listener, app)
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

    // Trigger Phase 1 shutdown on Ctrl-C / SIGTERM.
    let signal_ingest_tx = ingest_shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_signal().await;
        tracing::info!("shutdown signal received");
        let _ = signal_ingest_tx.send(true);
    });

    if server_tasks.is_empty() {
        tracing::info!("console disabled (neither TCP bind nor unix_socket configured)");
        wait_for_shutdown(ingest_shutdown_rx.clone()).await;
    } else {
        for task in server_tasks {
            task.await??;
        }
    }

    #[cfg(unix)]
    if let Some(cleanup) = uds_cleanup {
        cleanup.remove_if_owned();
    }
    #[cfg(unix)]
    if let Some(cleanup) = decision_uds_cleanup {
        cleanup.remove_if_owned();
    }
    if let Some(cleanup) = decision_bootstrap_cleanup {
        cleanup.remove_if_owned();
    }

    // Ensure Task 1 has been told to stop even if a server exited early, drain any admitted
    // async semantic observations into WAL while listeners are stopped, then wait for Task 1
    // to finish its final spool poll/WAL append/cursor commit BEFORE Phase 2 cloud shutdown.
    let _ = ingest_shutdown_tx.send(true);
    decision_broker.shutdown_observe_queue().await;
    let _ = tailer_join.await;
    let _ = jvms_join.await;
    let _ = cloud_shutdown_tx.send(true);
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
                DiagnosticNotice::ControlRefused(refused) => tracing::warn!(
                    path = ?refused.path,
                    reason = ?refused.reason,
                    mode = ?refused.mode,
                    "an agent does not follow its control file, so no mode or policy written \
                     there reaches it; it goes on in the mode named here"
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

/// What the daemon keeps between runs for the deployment it is configured for.
struct Persisted {
    /// Where the outbox and the hook-miss reports are: the deployment's directory, or the
    /// standalone daemon's.
    dir: PathBuf,
    installed: Arc<InstalledPolicy>,
    outbox: Arc<Outbox>,
    /// The events waiting in outboxes this daemon does not upload from.
    held: Vec<deployment::HeldEvents>,
    /// The newest position in the spool any owner received a line to, read once every outbox is
    /// recovered and before anything can upload from one.
    received: Option<tailer::SpoolCursor>,
}

/// Opens what the daemon keeps for `deployment` (none: it runs standalone) under `buffer`, and
/// restores the decision-model overlay of the cloud policy in the control file unless another
/// deployment installed that policy: its settings are not this deployment's.
fn open_persisted(
    buffer: &BufferConfig,
    deployment: Option<&Deployment>,
    controller: &Controller,
    broker: &decision::DecisionBroker,
) -> Result<Persisted> {
    let control_policy = controller.snapshot().policy;
    let (dir, installed) = match deployment {
        Some(deployment) => {
            let dir = deployment::open(buffer, deployment, control_policy.as_deref())?;
            let record = installed_policy::record_path(&dir);
            (
                dir,
                InstalledPolicy::recover(record, control_policy.as_deref()),
            )
        }
        None => (
            deployment::open_standalone(&buffer.dir)?,
            InstalledPolicy::standalone(),
        ),
    };
    broker.restore_saved_cloud_policy(installed.vouched(control_policy.as_deref()));
    let outbox = Outbox::open(&BufferConfig {
        dir: dir.clone(),
        ..buffer.clone()
    })?;
    let received = deployment::newest_receipt(&buffer.dir)?;
    let held = deployment::held_events(&buffer.dir, &dir);
    for held in &held {
        tracing::warn!(
            pending = held.pending,
            dir = %held.dir.display(),
            deployment = ?held.deployment,
            "events this daemon does not upload are waiting: they go out from a daemon configured \
             for the deployment that received them (none named: nothing says which)"
        );
    }
    Ok(Persisted {
        dir,
        installed: Arc::new(installed),
        outbox: Arc::new(outbox),
        held,
        received,
    })
}

/// Process one tailer batch: parse lines, stage detections, observations and each *new*
/// deduplicated `HookMiss` (bounded to 64/host) into the durable WAL *before*
/// mutating [`EventStore`], commit to WAL, update local state, and notify the
/// HTTP shipper. Returns `false` if WAL persistence fails so the tailer defers
/// `spool.cursor.json` and retries cleanly.
#[allow(clippy::too_many_arguments)]
fn ingest_tail_lines(
    lines: &[tailer::TailLine],
    hostname: &str,
    next_seq: &std::sync::atomic::AtomicU64,
    store: &EventStore,
    outbox: &Outbox,
    wal_notify: &Notify,
    installed: &InstalledPolicy,
    diag_tx: Option<&mpsc::Sender<DiagnosticNotice>>,
) -> bool {
    let received_at = now_rfc3339();
    // The policy these events are received under stays with them in the WAL, however long they
    // wait there and whatever is installed when they are uploaded.
    let policy = installed.current();
    let mut parsed = Vec::with_capacity(lines.len());
    let mut wal_batch = Vec::new();
    let mut batch_new_misses: Vec<HookMiss> = Vec::new();
    for line in lines {
        if let Some(event) = AgentEvent::parse_line(0, received_at.clone(), &line.text) {
            match event.class() {
                EventClass::Detection | EventClass::Observation => {
                    wal_batch.push(WalRecord {
                        client_event_id: outbox::client_event_id(
                            hostname,
                            line.dev,
                            line.ino,
                            line.line_offset,
                            &line.text,
                        ),
                        received_at: event.received_at.clone(),
                        raw: event.wal_payload(),
                        policy: policy.clone(),
                        received_to: Some(line.end),
                    });
                }
                EventClass::Diagnostic => {
                    if let Some(miss) = event.hook_miss()
                        && store.is_new_hook_miss(&miss, &batch_new_misses)
                    {
                        batch_new_misses.push(miss);
                        wal_batch.push(WalRecord {
                            client_event_id: outbox::client_event_id(
                                hostname,
                                line.dev,
                                line.ino,
                                line.line_offset,
                                &line.text,
                            ),
                            received_at: event.received_at.clone(),
                            raw: event.raw.clone(),
                            policy: policy.clone(),
                            received_to: Some(line.end),
                        });
                    }
                }
                EventClass::Telemetry | EventClass::Lifecycle | EventClass::Ignored => {}
            }
            parsed.push(event);
        }
    }
    if !wal_batch.is_empty()
        && let Err(err) = outbox.append_batch(&wal_batch)
    {
        tracing::error!(
            %err,
            batch_len = wal_batch.len(),
            "failed to append records to WAL outbox; deferring spool cursor commit"
        );
        return false;
    }
    store.mark_hook_misses_forwarded(&batch_new_misses);
    for mut event in parsed {
        event.seq = next_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        route_with_diag(event, store, |_| {}, diag_tx);
    }
    if !wal_batch.is_empty() {
        wal_notify.notify_one();
    }
    true
}

/// Send one parsed line where its class says: only a detection reaches the attack log, the
/// detection counters and `offer` (the detection callback).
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
        EventClass::Observation => store.record_observation(),
        // Telemetry: per-rule timing rollups or hook-latency samples; never the
        // attack log, detection counters, or the WAL / PG outbox.
        EventClass::Telemetry => {
            if let Some(batch) = event.rule_timing() {
                store.record_rule_timing(&batch);
            } else {
                store.record_latency(&event);
            }
        }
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
                    None if outcome == DiagnosticOutcome::ControlRefused => {
                        if let Some(refused) = event.control_refused() {
                            let _ = tx.try_send(DiagnosticNotice::ControlRefused(refused));
                        }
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

    #[tokio::test]
    async fn two_phase_shutdown_drains_tailer_before_shipper_final_flush() {
        use std::io::Write;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::routing::post;
        use axum::{Json, Router};
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let spool_path = dir.path().join("events.jsonl");
        std::fs::write(&spool_path, "").unwrap();
        let buf_dir = dir.path().join("buf");
        let outbox = Arc::new(
            Outbox::open(&crate::config::BufferConfig {
                dir: buf_dir.clone(),
                max_pending: 1000,
                max_pending_bytes: 1024 * 1024,
            })
            .unwrap(),
        );
        let uploaded = Arc::new(AtomicUsize::new(0));
        let uploaded_srv = uploaded.clone();

        let app = Router::new()
            .route(
                "/api/v1/agents/register",
                post(|| async { Json(json!({ "id": "ag-shutdown" })) }),
            )
            .route(
                "/api/v1/agents/{id}/heartbeat",
                post(|| async { Json(json!({ "status": "ok" })) }),
            )
            .route(
                "/api/v1/events/attack",
                post(move || {
                    let uploaded_srv = uploaded_srv.clone();
                    async move {
                        uploaded_srv.fetch_add(1, Ordering::SeqCst);
                        Json(json!({ "status": "ok" }))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cloud_cfg = crate::config::CloudConfig {
            enabled: true,
            backend_url: format!("http://{addr}"),
            app_id: "app".into(),
            app_secret: "secret".into(),
            environment_id: "env".into(),
            hostname: "host".into(),
            heartbeat_interval_s: 60,
            upload_interval_ms: 60_000,
            upload_batch_max: 10,
            request_timeout_s: 2,
            ..Default::default()
        };
        let client = Arc::new(CloudClient::new(cloud_cfg.clone()).unwrap());
        let wal_notify = Arc::new(Notify::new());
        let status = CloudStatusHandle::with_outbox(true, outbox.clone());
        let (ingest_shutdown_tx, ingest_shutdown_rx) = watch::channel(false);
        let (cloud_shutdown_tx, cloud_shutdown_rx) = watch::channel(false);

        let cloud_joins = uploader::spawn_cloud_tasks(
            cloud_cfg,
            buf_dir.clone(),
            Some(client),
            Arc::new(InstalledPolicy::standalone()),
            None,
            None,
            outbox.clone(),
            wal_notify.clone(),
            status.clone(),
            cloud_shutdown_rx,
        );

        // Wait for registration before starting shutdown sequence.
        for _ in 0..50 {
            if status.snapshot().registered {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(status.snapshot().registered);

        let spool_cfg = crate::config::SpoolConfig {
            path: spool_path.clone(),
            poll_interval_ms: 60_000, // Long interval so only Task 1's shutdown poll sees the line.
            from_start: true,
            rotate: false,
            max_bytes: crate::config::DEFAULT_SPOOL_MAX_BYTES,
        };
        let outbox_tail = outbox.clone();
        let notify_tail = wal_notify.clone();
        let cursor_path = Some(buf_dir.join("spool.cursor.json"));
        let tailer_join = tokio::spawn(async move {
            tailer::run(
                spool_cfg,
                cursor_path,
                None,
                ingest_shutdown_rx,
                move |lines| {
                    let batch: Vec<WalRecord> = lines
                        .iter()
                        .filter_map(|line| {
                            let ev = AgentEvent::parse_line(1, now_rfc3339(), &line.text)?;
                            (ev.class() == EventClass::Detection).then(|| WalRecord {
                                client_event_id: outbox::client_event_id(
                                    "host",
                                    line.dev,
                                    line.ino,
                                    line.line_offset,
                                    &line.text,
                                ),
                                received_at: ev.received_at,
                                raw: ev.raw,
                                policy: None,
                                received_to: None,
                            })
                        })
                        .collect();
                    if batch.is_empty() {
                        return true;
                    }
                    if outbox_tail.append_batch(&batch).is_ok() {
                        notify_tail.notify_one();
                        true
                    } else {
                        false
                    }
                },
            )
            .await;
        });

        // Give tailer one moment to open the empty spool and enter its sleep.
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Append a detection right before Phase 1 shutdown.
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&spool_path)
                .unwrap();
            writeln!(
                f,
                r#"{{"hook":"sql","algorithm":"sql_injection","action":"block","confidence":99}}"#
            )
            .unwrap();
            f.sync_all().unwrap();
        }

        // Phase 1: stop tailer first and wait for its final poll + WAL commit.
        let _ = ingest_shutdown_tx.send(true);
        tailer_join.await.unwrap();

        // Phase 2: now signal cloud tasks so Task 2's final flush uploads the last batch.
        let _ = cloud_shutdown_tx.send(true);
        for j in cloud_joins {
            j.await.unwrap();
        }

        assert_eq!(uploaded.load(Ordering::SeqCst), 1);
        assert_eq!(outbox.stats().pending, 0);
        assert_eq!(status.snapshot().pending, 0);
    }

    /// A daemon running for A reads two lines and stops before it commits the spool cursor: a
    /// crash with both recorded, or a kill in the middle of the append, which leaves the first
    /// in A's outbox. Started for B, it resumes after the last line A recorded: each event is
    /// received once, by one deployment, and B receives what A did not, and what the agent
    /// writes next.
    #[tokio::test]
    async fn lines_received_before_a_crash_are_not_received_again_for_another_deployment() {
        for (case, kept_by_a, torn, received_by_b) in [
            ("both recorded", 2, false, vec!["b-1"]),
            ("killed while appending", 1, false, vec!["a-2", "b-1"]),
            // The second record lacks only its newline: it is not kept, so not received.
            (
                "torn one byte before a newline",
                1,
                true,
                vec!["a-2", "b-1"],
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let buffer = crate::config::BufferConfig {
                dir: tmp.path().join("buffer"),
                max_pending: 1000,
                max_pending_bytes: 1 << 20,
            };
            let spool = tmp.path().join("events.jsonl");
            std::fs::write(&spool, b"").unwrap();
            let write = |message: &str| {
                let line = serde_json::json!({
                    "hook": "sql", "algorithm": "sqli", "action": "block", "message": message,
                });
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&spool)
                    .unwrap();
                std::io::Write::write_all(&mut file, format!("{line}\n").as_bytes()).unwrap();
            };
            let start = |app: &str| {
                let deployment = crate::identity_store::Deployment {
                    backend_url: "http://cp/api/v1".into(),
                    app_id: app.into(),
                    environment_id: "env".into(),
                };
                let dir = deployment::open(&buffer, &deployment, None).unwrap();
                let outbox = Outbox::open(&crate::config::BufferConfig {
                    dir,
                    ..buffer.clone()
                })
                .unwrap();
                let tailer = tailer::Tailer::new(
                    crate::config::SpoolConfig {
                        path: spool.clone(),
                        poll_interval_ms: 20,
                        from_start: false,
                        rotate: false,
                        max_bytes: crate::config::DEFAULT_SPOOL_MAX_BYTES,
                    },
                    Some(buffer.dir.join("spool.cursor.json")),
                    deployment::newest_receipt(&buffer.dir).unwrap(),
                );
                (tailer, outbox)
            };
            let receive = |lines: &[tailer::TailLine], outbox: &Outbox| {
                assert!(ingest_tail_lines(
                    lines,
                    "host-1",
                    &std::sync::atomic::AtomicU64::new(1),
                    &EventStore::new(50),
                    outbox,
                    &Notify::new(),
                    &InstalledPolicy::standalone(),
                    None,
                ));
            };
            let messages = |outbox: &Outbox| -> Vec<String> {
                let items = outbox.peek_batch(100).unwrap();
                items
                    .iter()
                    .map(|item| item.record.raw["message"].as_str().unwrap().to_owned())
                    .collect()
            };

            let (mut tailer, outbox_a) = start("app_a");
            assert!(tailer.poll_batch().await.unwrap().lines.is_empty());
            tailer.commit_cursor().unwrap();
            write("a-1");
            write("a-2");
            let batch = tailer.poll_batch().await.unwrap();
            receive(&batch.lines, &outbox_a);
            // The daemon stops here, before `run` commits the cursor.
            drop((tailer, outbox_a));
            let dir_a = deployment::dir_of(
                &buffer.dir,
                &crate::identity_store::Deployment {
                    backend_url: "http://cp/api/v1".into(),
                    app_id: "app_a".into(),
                    environment_id: "env".into(),
                },
            );
            let segment = dir_a.join("outbox").join("seg-000001.ndjson");
            let wal = std::fs::read(&segment).unwrap();
            let kept: usize = wal
                .split_inclusive(|&b| b == b'\n')
                .take(kept_by_a + usize::from(torn))
                .map(<[u8]>::len)
                .sum::<usize>()
                - usize::from(torn);
            std::fs::write(&segment, &wal[..kept]).unwrap();

            let (mut tailer, outbox_b) = start("app_b");
            write("b-1");
            let batch = tailer.poll_batch().await.unwrap();
            receive(&batch.lines, &outbox_b);
            tailer.commit_cursor().unwrap();

            let outbox_a = Outbox::open(&crate::config::BufferConfig {
                dir: dir_a,
                ..buffer.clone()
            })
            .unwrap();
            assert_eq!(messages(&outbox_a), ["a-1", "a-2"][..kept_by_a], "{case}");
            assert_eq!(messages(&outbox_b), received_by_b, "{case}");
        }
    }

    /// A spool truncated in place (copytruncate) restarts at offset 0, and the line written there
    /// next is another event: the control plane, which drops an event whose id it has, must
    /// receive it. Read again from the start (`--from-start`), a line keeps its id.
    #[tokio::test]
    async fn a_line_written_where_a_truncated_spool_had_another_gets_an_id_of_its_own() {
        let tmp = tempfile::tempdir().unwrap();
        let spool = tmp.path().join("events.jsonl");
        let detection = |message: &str| {
            let line = serde_json::json!({
                "hook": "sql", "algorithm": "sqli", "action": "block", "message": message,
            });
            format!("{line}\n")
        };
        let outbox = Outbox::open(&crate::config::BufferConfig {
            dir: tmp.path().join("buffer"),
            max_pending: 1000,
            max_pending_bytes: 1 << 20,
        })
        .unwrap();
        let cfg = crate::config::SpoolConfig {
            path: spool.clone(),
            poll_interval_ms: 20,
            from_start: true,
            rotate: false,
            max_bytes: crate::config::DEFAULT_SPOOL_MAX_BYTES,
        };
        let receive = |lines: &[tailer::TailLine]| {
            assert!(ingest_tail_lines(
                lines,
                "host-1",
                &std::sync::atomic::AtomicU64::new(1),
                &EventStore::new(50),
                &outbox,
                &Notify::new(),
                &InstalledPolicy::standalone(),
                None,
            ));
        };

        std::fs::write(&spool, detection("before the truncation")).unwrap();
        let mut tailer = tailer::Tailer::new(cfg.clone(), None, None);
        receive(&tailer.poll_batch().await.unwrap().lines);
        tailer.commit_cursor().unwrap();
        std::fs::write(&spool, detection("after")).unwrap();
        let batch = tailer.poll_batch().await.unwrap();
        assert_eq!(batch.lines[0].line_offset, 0);
        receive(&batch.lines);
        tailer.commit_cursor().unwrap();
        receive(
            &tailer::Tailer::new(cfg, None, None)
                .poll_batch()
                .await
                .unwrap()
                .lines,
        );

        let ids: Vec<String> = outbox
            .peek_batch(10)
            .unwrap()
            .into_iter()
            .map(|item| item.record.client_event_id)
            .collect();
        assert_eq!(ids.len(), 3);
        assert_ne!(ids[0], ids[1], "a new event at a reused offset");
        assert_eq!(ids[1], ids[2], "the same line read again");
    }

    #[test]
    fn ingest_tail_lines_forwards_only_new_deduplicated_hook_misses_and_bounds_to_64() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::new(50);
        let outbox = Outbox::open(&crate::config::BufferConfig {
            dir: dir.path().join("buf"),
            max_pending: 1000,
            max_pending_bytes: 1024 * 1024,
        })
        .unwrap();
        let notify = Notify::new();
        let next_seq = std::sync::atomic::AtomicU64::new(1);

        let mk_line = |offset: u64, text: String| tailer::TailLine {
            dev: 1,
            ino: 2,
            line_offset: offset,
            text,
            end: tailer::SpoolCursor {
                dev: 1,
                ino: 2,
                offset: offset + 1,
                seq: 0,
                line: None,
            },
        };

        let batch = vec![
            mk_line(
                0,
                r#"{"hook":"sql","algorithm":"sqli","action":"block","confidence":95,"message":"sqli"}"#.into(),
            ),
            mk_line(
                100,
                r#"{"kind":"diagnostic","diagnostic":"hook_miss","unit":"U1","class":"a.C1","reason":"no_agent_call","code_source":"x.jar"}"#.into(),
            ),
            // Duplicate of the same hook miss in the same batch: must NOT be forwarded twice.
            mk_line(
                200,
                r#"{"event":"ohmyrasp-hook-miss","unit":"U1","class":"a.C1","reason":"no_agent_call","code_source":"x.jar"}"#.into(),
            ),
            // Distinct hook miss: MUST be forwarded.
            mk_line(
                300,
                r#"{"kind":"diagnostic","diagnostic":"hook_miss","unit":"U2","class":"a.C2","reason":"transform_failed"}"#.into(),
            ),
            // Suppressed line: local count/runtime_state only, NOT forwarded to WAL.
            mk_line(
                400,
                r#"{"kind":"diagnostic","diagnostic":"hook_miss_suppressed","limit":32}"#.into(),
            ),
            // Lifecycle with agent_args: never forwarded, agent_args never retained.
            mk_line(
                500,
                r#"{"event":"ohmyrasp-java17-agent-start","java_version":"17.0.10","agent_args":"secret=hunter2"}"#.into(),
            ),
        ];

        assert!(ingest_tail_lines(
            &batch,
            "host-1",
            &next_seq,
            &store,
            &outbox,
            &notify,
            &InstalledPolicy::standalone(),
            None,
        ));

        // 1 detection + 2 distinct new HookMiss = 3 WAL records.
        assert_eq!(outbox.stats().pending, 3);
        let stats = store.stats();
        assert_eq!(stats.detections, 1);
        assert_eq!(stats.retained, 1);
        assert_eq!(stats.diagnostics, 4);
        assert_eq!(stats.hook_misses.len(), 2);
        assert!(stats.hook_misses_suppressed);
        let stats_json = serde_json::to_string(&stats).unwrap();
        assert!(!stats_json.contains("agent_args"));
        assert!(!stats_json.contains("hunter2"));

        // Duplicate in a subsequent batch is also not forwarded.
        let dup_batch = vec![mk_line(
            600,
            r#"{"kind":"diagnostic","diagnostic":"hook_miss","unit":"U1","class":"a.C1","reason":"no_agent_call","code_source":"x.jar"}"#.into(),
        )];
        assert!(ingest_tail_lines(
            &dup_batch,
            "host-1",
            &next_seq,
            &store,
            &outbox,
            &notify,
            &InstalledPolicy::standalone(),
            None,
        ));
        assert_eq!(outbox.stats().pending, 3);

        // 70 additional distinct HookMiss entries: capped at 64 total distinct misses (+1 detection = 65 WAL records).
        let many: Vec<_> = (0..70u64)
            .map(|i| {
                mk_line(
                    1000 + i * 100,
                    format!(
                        r#"{{"kind":"diagnostic","diagnostic":"hook_miss","unit":"Cap","class":"a.Extra{i}","reason":"no_agent_call"}}"#
                    ),
                )
            })
            .collect();
        assert!(ingest_tail_lines(
            &many,
            "host-1",
            &next_seq,
            &store,
            &outbox,
            &notify,
            &InstalledPolicy::standalone(),
            None,
        ));
        assert_eq!(store.stats().hook_misses.len(), 64);
        assert_eq!(
            outbox.stats().pending,
            65,
            "1 detection + 64 capped HookMiss"
        );
    }

    #[test]
    fn rule_timing_telemetry_routes_to_store_only_never_wal_or_detections() {
        let dir = tempfile::tempdir().unwrap();
        let store = EventStore::new(50);
        let outbox = Outbox::open(&crate::config::BufferConfig {
            dir: dir.path().join("buf"),
            max_pending: 1000,
            max_pending_bytes: 1024 * 1024,
        })
        .unwrap();
        let notify = Notify::new();
        let next_seq = std::sync::atomic::AtomicU64::new(1);

        let mk_line = |offset: u64, text: String| tailer::TailLine {
            dev: 1,
            ino: 2,
            line_offset: offset,
            text,
            end: tailer::SpoolCursor {
                dev: 1,
                ino: 2,
                offset: offset + 1,
                seq: 0,
                line: None,
            },
        };
        let batch = vec![
            mk_line(
                0,
                r#"{"timestamp":"2026-06-06T12:00:30Z","kind":"telemetry","telemetry":"rule_timing","window_ms":30000,"rules":[{"hook":"sql","algorithm":"sql_regex","executions":100,"blocked":2,"total_ns":5000000,"max_ns":100000},{"hook":"file","algorithm":"readFile_traversal","executions":50,"blocked":0,"total_ns":1000000,"max_ns":40000}]}"#.into(),
            ),
            mk_line(
                400,
                r#"{"timestamp":"2026-06-06T12:00:31Z","kind":"telemetry","hook":"http_request","algorithm":"hook_latency","action":"observe","confidence":0,"latency_us":42}"#.into(),
            ),
            mk_line(
                600,
                r#"{"hook":"sql","algorithm":"sqli","action":"block","confidence":95,"message":"sqli"}"#.into(),
            ),
        ];

        assert!(ingest_tail_lines(
            &batch,
            "host-1",
            &next_seq,
            &store,
            &outbox,
            &notify,
            &InstalledPolicy::standalone(),
            None,
        ));

        // Only the 1 detection enters the WAL outbox (never rule_timing or hook_latency).
        assert_eq!(outbox.stats().pending, 1);
        let stats = store.stats();
        assert_eq!(stats.detections, 1);
        assert_eq!(stats.retained, 1);
        assert_eq!(stats.telemetry, 2);
        assert_eq!(stats.latency.samples, 1);
        assert_eq!(stats.latency.max_us, 42);
        assert_eq!(stats.rule_timings.len(), 2);
        assert_eq!(stats.rule_timings[0].algorithm, "sql_regex");
        assert_eq!(store.take_pending_rule_rollups().len(), 2);
    }

    #[test]
    fn hook_miss_forwarding_dedup_survives_daemon_restart() {
        let dir = tempfile::tempdir().unwrap();
        let buf_dir = dir.path().join("buf");
        let cache_path = buf_dir.join("hook-misses.json");
        let outbox_cfg = crate::config::BufferConfig {
            dir: buf_dir.clone(),
            max_pending: 1000,
            max_pending_bytes: 1024 * 1024,
        };
        let mk_line = |offset: u64, cls: &str| tailer::TailLine {
            dev: 1,
            ino: 2,
            line_offset: offset,
            text: format!(
                r#"{{"kind":"diagnostic","diagnostic":"hook_miss","unit":"SqlHookModule","class":"{cls}","reason":"no_agent_call","code_source":"mybatis.jar"}}"#
            ),
            end: tailer::SpoolCursor {
                dev: 1,
                ino: 2,
                offset: offset + 1,
                seq: 0,
                line: None,
            },
        };

        // Run 1: two distinct HookMiss lines enter WAL and persist to hook-misses.json.
        {
            let store = EventStore::with_hook_miss_cache(50, cache_path.clone());
            let outbox = Outbox::open(&outbox_cfg).unwrap();
            let notify = Notify::new();
            let next_seq = std::sync::atomic::AtomicU64::new(1);
            let batch = vec![mk_line(0, "a.One"), mk_line(200, "a.Two")];
            assert!(ingest_tail_lines(
                &batch,
                "host-1",
                &next_seq,
                &store,
                &outbox,
                &notify,
                &InstalledPolicy::standalone(),
                None,
            ));
            assert_eq!(outbox.stats().pending, 2);
            // Simulate uploading & acking both before restart.
            let peeked = outbox.peek_batch(10).unwrap();
            let metas: Vec<outbox::AckItemMeta> = peeked
                .iter()
                .map(|p| outbox::AckItemMeta {
                    next_ack: p.next_ack,
                    record_bytes: p.record_bytes,
                })
                .collect();
            outbox.ack_batch_with_deadletters(&metas, &[]).unwrap();
            assert_eq!(outbox.stats().pending, 0);
        }

        // Run 2 (simulated restart): same two misses + one new miss arrive.
        // Only the new miss enters WAL, while local stats still record all 3.
        {
            let store = EventStore::with_hook_miss_cache(50, cache_path);
            let outbox = Outbox::open(&outbox_cfg).unwrap();
            let notify = Notify::new();
            let next_seq = std::sync::atomic::AtomicU64::new(1);
            let batch = vec![
                mk_line(400, "a.One"),
                mk_line(600, "a.Two"),
                mk_line(800, "a.Three"),
            ];
            assert!(ingest_tail_lines(
                &batch,
                "host-1",
                &next_seq,
                &store,
                &outbox,
                &notify,
                &InstalledPolicy::standalone(),
                None,
            ));
            assert_eq!(
                outbox.stats().pending,
                1,
                "already-forwarded HookMiss keys must not be re-enqueued after restart"
            );
            let pending = outbox.peek_batch(10).unwrap();
            assert_eq!(pending[0].record.raw["class"], "a.Three");
            assert_eq!(store.stats().hook_misses.len(), 3);
        }
    }

    #[test]
    fn a_cloud_overlay_that_another_deployment_installed_is_not_restored() {
        use crate::identity_store::{PolicyDocument, PolicyRef};

        let dir = tempfile::tempdir().unwrap();
        let buffer = BufferConfig {
            dir: dir.path().join("buffer"),
            max_pending: 100,
            max_pending_bytes: 1 << 20,
        };
        let deployment = |app: &str| Deployment {
            backend_url: "http://cp".into(),
            app_id: app.into(),
            environment_id: "env".into(),
        };
        let enabling = serde_json::json!({
            "policy_id": "pol_dm",
            "version": 1,
            "config": { "decision_model": { "enabled": true, "provider": "jev" } },
        })
        .to_string();
        let controller = Controller::load_or_init_with_mode(
            &dir.path().join("control.json"),
            crate::control::Mode::Monitor,
            0o600,
        )
        .unwrap();
        let restart = |app: &str| {
            let broker = decision::DecisionBroker::disabled();
            broker.set_bound_addr("127.0.0.1:19801".parse().unwrap());
            let persisted =
                open_persisted(&buffer, Some(&deployment(app)), &controller, &broker).unwrap();
            (persisted, broker.agent_control())
        };
        let (ours, _) = restart("app_a");
        ours.installed
            .install(
                &controller,
                PolicyDocument::parse(enabling).unwrap(),
                &PolicyRef::default(),
            )
            .unwrap();

        assert!(restart("app_a").1.expect("the overlay is restored").enabled);
        assert_eq!(
            restart("app_b").1,
            None,
            "another deployment's settings must not shape this one"
        );
    }
}
