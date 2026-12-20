//! Task 2: Crash-safe WAL outbox HTTP shipper with batch upload and single-event fallback.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{Notify, watch};
use tokio::time::{MissedTickBehavior, interval};

use crate::cloud::{BatchUploadResponse, CloudClient, UploadError};
use crate::config::CloudConfig;
use crate::model::{
    AgentEvent, BATCH_ENVELOPE_VALUES, BatchEventItem, CloudIdentity, MAX_UPLOAD_VALUES,
    json_values,
};
use crate::outbox::{AckItemMeta, Outbox, OutboxAck, PendingItem};
use crate::util::now_rfc3339;

use super::{BackoffPolicy, CloudStatusHandle, FlushOutcome, ReregisterSignal};

/// Maximum overall time spent draining pending WAL events during graceful shutdown.
const DEFAULT_FINAL_FLUSH_DEADLINE: Duration = Duration::from_secs(5);
/// Maximum events per `POST /api/v1/events/batch` request (matching API limit).
const MAX_BATCH_EVENTS: usize = 200;
/// Maximum serialized JSON payload bytes per batch request (strictly `< 2 MiB`).
pub(super) const MAX_BATCH_PAYLOAD_BYTES: usize = (2 * 1024 * 1024) - 4096;

pub(super) struct HttpShipperTask {
    pub(super) cfg: CloudConfig,
    client: Arc<CloudClient>,
    outbox: Arc<Outbox>,
    wal_notify: Arc<Notify>,
    identity_rx: watch::Receiver<Option<CloudIdentity>>,
    reregister_signal: ReregisterSignal,
    status: CloudStatusHandle,
    pub(super) backoff: BackoffPolicy,
    /// Whether `/api/v1/events/batch` is supported by the control plane.
    /// Automatically flips to `false` on HTTP `404` (non-`agent_not_found`) or `405`
    /// so legacy servers fall back to single-event `POST /api/v1/events/{type}`.
    pub(super) batch_supported: bool,
    /// Maximum serialized JSON payload bytes per batch request (default `< 2 MiB`).
    pub(super) max_batch_payload_bytes: usize,
    /// Deadline until which uploads are paused (from 429 Retry-After, 5xx, or
    /// auth errors). Maintained independently of routine heartbeat identity
    /// updates and respected during graceful shutdown.
    pub(super) retry_until: Option<Instant>,
    pub(super) final_flush_deadline: Duration,
    shutdown: watch::Receiver<bool>,
}

impl HttpShipperTask {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        cfg: CloudConfig,
        client: Arc<CloudClient>,
        outbox: Arc<Outbox>,
        wal_notify: Arc<Notify>,
        identity_rx: watch::Receiver<Option<CloudIdentity>>,
        reregister_signal: ReregisterSignal,
        status: CloudStatusHandle,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self {
            cfg,
            client,
            outbox,
            wal_notify,
            identity_rx,
            reregister_signal,
            status,
            backoff: BackoffPolicy::default(),
            batch_supported: true,
            max_batch_payload_bytes: MAX_BATCH_PAYLOAD_BYTES,
            retry_until: None,
            final_flush_deadline: DEFAULT_FINAL_FLUSH_DEADLINE,
            shutdown,
        }
    }

    pub(super) async fn run(mut self) {
        let poll_interval = Duration::from_millis(self.cfg.upload_interval_ms.max(100));
        let mut tick = interval(poll_interval);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            if *self.shutdown.borrow() {
                break;
            }

            // Honor any active retry deadline independently of routine heartbeat
            // identity refreshes; wake early only on shutdown or when a genuine
            // 404 re-registration assigns a different non-empty agent_id.
            if let Some(until) = self.retry_until {
                if Instant::now() < until {
                    let prev_agent_id = self
                        .identity_rx
                        .borrow()
                        .as_ref()
                        .map(|i| i.agent_id.clone());
                    tokio::select! {
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(until)) => {
                            self.retry_until = None;
                        }
                        changed = self.identity_rx.changed() => {
                            if changed.is_ok() {
                                let new_agent_id = self
                                    .identity_rx
                                    .borrow()
                                    .as_ref()
                                    .filter(|i| !i.agent_id.is_empty())
                                    .map(|i| i.agent_id.clone());
                                if new_agent_id.is_some() && new_agent_id != prev_agent_id {
                                    self.retry_until = None;
                                    self.backoff.reset();
                                    self.batch_supported = true;
                                }
                            }
                        }
                        _ = self.shutdown.changed() => {
                            if *self.shutdown.borrow() { break; }
                        }
                    }
                    continue;
                }
                self.retry_until = None;
            }

            let ident = self.identity_rx.borrow().clone();
            if let Some(ident) = ident
                && !ident.agent_id.is_empty()
                && self.outbox.stats().pending > 0
            {
                match self.flush_once(&ident).await {
                    FlushOutcome::More => {
                        self.retry_until = None;
                        tokio::task::yield_now().await;
                        continue;
                    }
                    FlushOutcome::Backoff(delay) => {
                        self.retry_until = Some(Instant::now() + delay);
                        continue;
                    }
                    FlushOutcome::Empty => {
                        self.retry_until = None;
                    }
                }
            }

            tokio::select! {
                _ = self.wal_notify.notified() => {}
                _ = self.identity_rx.changed() => {}
                _ = tick.tick() => {}
                _ = self.shutdown.changed() => {
                    if *self.shutdown.borrow() { break; }
                }
            }
        }

        // Bounded final flush on graceful shutdown (only after Task 1 has
        // finished committing its final WAL batch in main.rs). Respects any
        // active retry_until deadline and caps total drain time to one overall
        // deadline (default 5s). Remaining events stay durably in the WAL.
        let backed_off = self.retry_until.is_some_and(|until| Instant::now() < until);
        let final_ident = self.identity_rx.borrow().clone();
        if !backed_off
            && let Some(ident) = final_ident
            && !ident.agent_id.is_empty()
            && self.outbox.stats().pending > 0
        {
            let deadline = self.final_flush_deadline;
            let _ = tokio::time::timeout(deadline, async {
                while self.outbox.stats().pending > 0 {
                    match self.flush_once(&ident).await {
                        FlushOutcome::More => continue,
                        FlushOutcome::Empty | FlushOutcome::Backoff(_) => break,
                    }
                }
            })
            .await;
        }
        tracing::info!("cloud HTTP shipper task stopped");
    }

    pub(super) async fn flush_once(&mut self, ident: &CloudIdentity) -> FlushOutcome {
        let batch_max = self.cfg.upload_batch_max.clamp(1, MAX_BATCH_EVENTS);
        let items = match self.outbox.peek_batch(batch_max) {
            Ok(items) => items,
            Err(err) => {
                tracing::warn!(%err, "failed to read batch from WAL outbox");
                return FlushOutcome::Backoff(self.backoff.next_delay());
            }
        };
        if items.is_empty() {
            return FlushOutcome::Empty;
        }

        let envelope_overhead = batch_envelope_overhead(ident);
        let mut payload_bytes = envelope_overhead;
        // The API also refuses a batch of more than MAX_UPLOAD_VALUES JSON values. An item
        // holds few enough that a batch of it alone is within them (detection_attributes).
        let mut payload_values = BATCH_ENVELOPE_VALUES;
        let mut prepared: Vec<(PendingItem, BatchEventItem)> = Vec::with_capacity(items.len());

        for item in items {
            let line = match serde_json::to_string(&item.record.raw) {
                Ok(s) => s,
                Err(err) => {
                    if !prepared.is_empty() {
                        break;
                    }
                    let _ = self
                        .outbox
                        .dead_letter_and_ack(&item, &format!("serialize error: {err}"));
                    continue;
                }
            };
            let Some(event) = AgentEvent::parse_line(0, item.record.received_at.clone(), &line)
            else {
                if !prepared.is_empty() {
                    break;
                }
                let _ = self
                    .outbox
                    .dead_letter_and_ack(&item, "unparseable event JSON in WAL");
                continue;
            };
            let Some(batch_item) = event
                .to_cloud_batch_item(item.record.policy.as_ref(), &item.record.client_event_id)
            else {
                if !prepared.is_empty() {
                    break;
                }
                let _ = self.outbox.advance_ack(item.next_ack, 1, item.record_bytes);
                continue;
            };
            let (item_bytes, item_values) = match serde_json::to_value(&batch_item) {
                Ok(v) => (v.to_string().len(), json_values(&v)),
                Err(err) => {
                    if !prepared.is_empty() {
                        break;
                    }
                    let _ = self
                        .outbox
                        .dead_letter_and_ack(&item, &format!("batch serialize error: {err}"));
                    continue;
                }
            };
            let single_total = envelope_overhead.saturating_add(item_bytes);
            if single_total > self.max_batch_payload_bytes {
                if !prepared.is_empty() {
                    break;
                }
                let reason = format!(
                    "batch item serialized size ({single_total} bytes) exceeds max payload ({} bytes)",
                    self.max_batch_payload_bytes
                );
                tracing::warn!(
                    client_event_id = %item.record.client_event_id,
                    single_total,
                    max_bytes = self.max_batch_payload_bytes,
                    "single event exceeds maximum batch payload size; moving to deadletter without posting"
                );
                match self.outbox.dead_letter_and_ack(&item, &reason) {
                    Ok(_) => {
                        self.status.update(|s| {
                            s.last_error = Some(format!("dead-lettered {reason}"));
                        });
                        continue;
                    }
                    Err(err) => {
                        tracing::error!(%err, "failed to write deadletter entry for oversized event");
                        return FlushOutcome::Backoff(self.backoff.next_delay());
                    }
                }
            }
            let sep = usize::from(!prepared.is_empty());
            if !prepared.is_empty()
                && (payload_bytes.saturating_add(sep).saturating_add(item_bytes)
                    > self.max_batch_payload_bytes
                    || payload_values + item_values > MAX_UPLOAD_VALUES)
            {
                break;
            }
            payload_bytes = payload_bytes.saturating_add(sep).saturating_add(item_bytes);
            payload_values += item_values;
            prepared.push((item, batch_item));
        }

        if prepared.is_empty() {
            return if self.outbox.stats().pending > 0 {
                FlushOutcome::More
            } else {
                FlushOutcome::Empty
            };
        }

        if self.batch_supported {
            self.flush_batch(ident, prepared).await
        } else {
            self.flush_single_events(ident, prepared).await
        }
    }

    async fn flush_batch(
        &mut self,
        ident: &CloudIdentity,
        prepared: Vec<(PendingItem, BatchEventItem)>,
    ) -> FlushOutcome {
        let batch_items: Vec<BatchEventItem> =
            prepared.iter().map(|(_, item)| item.clone()).collect();
        match self.client.upload_batch(ident, &batch_items).await {
            Ok(resp) => self.commit_batch_response(&prepared, resp),
            Err(UploadError::EndpointUnsupported { status, .. }) => {
                tracing::info!(
                    status,
                    "control plane does not support /api/v1/events/batch; falling back to single-event upload"
                );
                self.batch_supported = false;
                self.flush_single_events(ident, prepared).await
            }
            Err(UploadError::PermanentReject { status, body }) => {
                if prepared.len() == 1 {
                    let (pending, _) = &prepared[0];
                    let reason = format!("HTTP {status}: {body}");
                    tracing::warn!(
                        status,
                        client_event_id = %pending.record.client_event_id,
                        "control plane permanently rejected event; moving to deadletter"
                    );
                    match self.outbox.dead_letter_and_ack(pending, &reason) {
                        Ok(_) => {
                            self.status.update(|s| {
                                s.connected = true;
                                s.last_error = Some(format!("dead-lettered {reason}"));
                            });
                            if self.outbox.stats().pending > 0 {
                                FlushOutcome::More
                            } else {
                                FlushOutcome::Empty
                            }
                        }
                        Err(err) => {
                            tracing::error!(%err, "failed to write deadletter entry");
                            FlushOutcome::Backoff(self.backoff.next_delay())
                        }
                    }
                } else {
                    tracing::warn!(
                        status,
                        batch_len = prepared.len(),
                        "batch rejected at envelope level; isolating items individually"
                    );
                    self.flush_batch_individually(ident, prepared).await
                }
            }
            Err(UploadError::AgentNotFound { body }) => {
                tracing::warn!(
                    agent_id = %ident.agent_id,
                    "batch upload returned 404 agent_not_found; triggering identity re-registration"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.failed_total += 1;
                    s.last_error = Some(format!("upload HTTP 404 agent_not_found: {body}"));
                });
                self.reregister_signal.notify_rejected(&ident.agent_id);
                FlushOutcome::Backoff(self.backoff.next_delay())
            }
            Err(UploadError::AuthRejected { status, body }) => {
                tracing::warn!(
                    status,
                    "batch upload authentication rejected; retaining events in outbox and backing off"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.failed_total += 1;
                    s.last_error = Some(format!("upload auth HTTP {status}: {body}"));
                });
                FlushOutcome::Backoff(self.backoff.next_delay())
            }
            Err(UploadError::RateLimited { retry_after, body }) => {
                let delay = retry_after.unwrap_or_else(|| self.backoff.next_delay());
                tracing::warn!(
                    retry_after_s = delay.as_secs(),
                    "control plane rate limited batch upload (HTTP 429); backing off"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.failed_total += 1;
                    s.last_error = Some(format!("upload HTTP 429: {body}"));
                });
                FlushOutcome::Backoff(delay)
            }
            Err(UploadError::Transient { status, message }) => {
                let delay = self.backoff.next_delay();
                tracing::debug!(
                    ?status,
                    %message,
                    backoff_ms = delay.as_millis(),
                    "transient batch upload error; will retry"
                );
                self.status.update(|s| {
                    s.connected = false;
                    s.failed_total += 1;
                    s.last_error = Some(format!("upload transient: {message}"));
                });
                FlushOutcome::Backoff(delay)
            }
        }
    }

    async fn flush_batch_individually(
        &mut self,
        ident: &CloudIdentity,
        prepared: Vec<(PendingItem, BatchEventItem)>,
    ) -> FlushOutcome {
        let mut iter = prepared.into_iter();
        while let Some((pending, item)) = iter.next() {
            match self
                .client
                .upload_batch(ident, std::slice::from_ref(&item))
                .await
            {
                Ok(resp) => {
                    let single = [(pending, item)];
                    if let FlushOutcome::Backoff(d) = self.commit_batch_response(&single, resp) {
                        return FlushOutcome::Backoff(d);
                    }
                }
                Err(UploadError::EndpointUnsupported { status, .. }) => {
                    tracing::info!(
                        status,
                        "control plane does not support /api/v1/events/batch; falling back to single-event upload"
                    );
                    self.batch_supported = false;
                    let mut rest = vec![(pending, item)];
                    rest.extend(iter);
                    return self.flush_single_events(ident, rest).await;
                }
                Err(UploadError::PermanentReject { status, body }) => {
                    let reason = format!("HTTP {status}: {body}");
                    tracing::warn!(
                        status,
                        client_event_id = %pending.record.client_event_id,
                        "control plane permanently rejected event; moving to deadletter"
                    );
                    match self.outbox.dead_letter_and_ack(&pending, &reason) {
                        Ok(_) => {
                            self.status.update(|s| {
                                s.connected = true;
                                s.last_error = Some(format!("dead-lettered {reason}"));
                            });
                        }
                        Err(err) => {
                            tracing::error!(%err, "failed to write deadletter entry");
                            return FlushOutcome::Backoff(self.backoff.next_delay());
                        }
                    }
                }
                Err(UploadError::AgentNotFound { body }) => {
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 404 agent_not_found: {body}"));
                    });
                    self.reregister_signal.notify_rejected(&ident.agent_id);
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::AuthRejected { status, body }) => {
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload auth HTTP {status}: {body}"));
                    });
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::RateLimited { retry_after, body }) => {
                    let delay = retry_after.unwrap_or_else(|| self.backoff.next_delay());
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 429: {body}"));
                    });
                    return FlushOutcome::Backoff(delay);
                }
                Err(UploadError::Transient { message, .. }) => {
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload transient: {message}"));
                    });
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
            }
        }
        if self.outbox.stats().pending > 0 {
            FlushOutcome::More
        } else {
            FlushOutcome::Empty
        }
    }

    fn commit_batch_response(
        &mut self,
        prepared: &[(PendingItem, BatchEventItem)],
        resp: BatchUploadResponse,
    ) -> FlushOutcome {
        self.backoff.reset();
        let mut seen_idx = HashSet::new();
        let mut dead_letters: Vec<(&crate::outbox::WalRecord, OutboxAck, String)> = Vec::new();
        for rej in &resp.rejected {
            if rej.index >= prepared.len() || !seen_idx.insert(rej.index) {
                continue;
            }
            let pending = &prepared[rej.index].0;
            let code = if rej.code.is_empty() {
                "rejected"
            } else {
                rej.code.as_str()
            };
            let reason = if rej.message.is_empty() {
                format!("batch reject {code}")
            } else {
                format!("batch reject {code}: {}", rej.message)
            };
            tracing::warn!(
                index = rej.index,
                client_event_id = %pending.record.client_event_id,
                code,
                message = %rej.message,
                "batch item rejected by control plane; moving only rejected item to deadletter"
            );
            dead_letters.push((&pending.record, pending.next_ack, reason));
        }

        let item_metas: Vec<AckItemMeta> = prepared
            .iter()
            .map(|(p, _)| AckItemMeta {
                next_ack: p.next_ack,
                record_bytes: p.record_bytes,
            })
            .collect();
        match self
            .outbox
            .ack_batch_with_deadletters(&item_metas, &dead_letters)
        {
            Ok(_) => {
                let delivered = prepared.len().saturating_sub(dead_letters.len()) as u64;
                let rejected_count = dead_letters.len();
                self.status.update(|s| {
                    s.connected = true;
                    s.uploaded_total += delivered;
                    if delivered > 0 {
                        s.last_upload_at = Some(now_rfc3339());
                    }
                    if rejected_count == 0 {
                        s.last_error = None;
                    } else {
                        s.last_error = Some(format!(
                            "batch rejected {rejected_count} event(s) -> deadletter"
                        ));
                    }
                });
                if self.outbox.stats().pending > 0 {
                    FlushOutcome::More
                } else {
                    FlushOutcome::Empty
                }
            }
            Err(err) => {
                tracing::error!(%err, "failed to persist batch deadletters / advance outbox.ack.json");
                FlushOutcome::Backoff(self.backoff.next_delay())
            }
        }
    }

    async fn flush_single_events(
        &mut self,
        ident: &CloudIdentity,
        prepared: Vec<(PendingItem, BatchEventItem)>,
    ) -> FlushOutcome {
        for (pending, item) in prepared {
            let body = item.to_single_event_body(ident);
            match self
                .client
                .upload_event(&item.event_type, &body, item.client_event_id.as_deref())
                .await
            {
                Ok(()) => {
                    self.backoff.reset();
                    match self
                        .outbox
                        .advance_ack(pending.next_ack, 1, pending.record_bytes)
                    {
                        Ok(_) => {
                            self.status.update(|s| {
                                s.connected = true;
                                s.uploaded_total += 1;
                                s.last_upload_at = Some(now_rfc3339());
                                s.last_error = None;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(%err, "failed to advance outbox.ack.json");
                            return FlushOutcome::Backoff(self.backoff.next_delay());
                        }
                    }
                }
                Err(UploadError::PermanentReject { status, body }) => {
                    let reason = format!("HTTP {status}: {body}");
                    tracing::warn!(
                        status,
                        client_event_id = %pending.record.client_event_id,
                        "control plane permanently rejected event; moving to deadletter"
                    );
                    match self.outbox.dead_letter_and_ack(&pending, &reason) {
                        Ok(_) => {
                            self.status.update(|s| {
                                s.connected = true;
                                s.last_error = Some(format!("dead-lettered {reason}"));
                            });
                        }
                        Err(err) => {
                            tracing::error!(%err, "failed to write deadletter entry");
                            return FlushOutcome::Backoff(self.backoff.next_delay());
                        }
                    }
                    // Never head-of-line stall: keep draining subsequent items!
                }
                Err(UploadError::AgentNotFound { body }) => {
                    tracing::warn!(
                        agent_id = %ident.agent_id,
                        "upload returned 404 agent_not_found; triggering identity re-registration"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 404 agent_not_found: {body}"));
                    });
                    self.reregister_signal.notify_rejected(&ident.agent_id);
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::AuthRejected { status, body }) => {
                    tracing::warn!(
                        status,
                        "upload authentication rejected; retaining event in outbox and backing off"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload auth HTTP {status}: {body}"));
                    });
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::EndpointUnsupported { status, body }) => {
                    tracing::warn!(
                        status,
                        event_type = %item.event_type,
                        "single-event upload endpoint unsupported; retaining event and backing off"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP {status}: {body}"));
                    });
                    return FlushOutcome::Backoff(self.backoff.next_delay());
                }
                Err(UploadError::RateLimited { retry_after, body }) => {
                    let delay = retry_after.unwrap_or_else(|| self.backoff.next_delay());
                    tracing::warn!(
                        retry_after_s = delay.as_secs(),
                        "control plane rate limited upload (HTTP 429); backing off"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload HTTP 429: {body}"));
                    });
                    return FlushOutcome::Backoff(delay);
                }
                Err(UploadError::Transient { status, message }) => {
                    let delay = self.backoff.next_delay();
                    tracing::debug!(
                        ?status,
                        %message,
                        backoff_ms = delay.as_millis(),
                        "transient upload error; will retry"
                    );
                    self.status.update(|s| {
                        s.connected = false;
                        s.failed_total += 1;
                        s.last_error = Some(format!("upload transient: {message}"));
                    });
                    return FlushOutcome::Backoff(delay);
                }
            }
        }

        if self.outbox.stats().pending > 0 {
            FlushOutcome::More
        } else {
            FlushOutcome::Empty
        }
    }
}

fn batch_envelope_overhead(ident: &CloudIdentity) -> usize {
    serde_json::json!({
        "application_id": ident.app_id,
        "environment_id": ident.environment_id,
        "agent_id": ident.agent_id,
        "events": []
    })
    .to_string()
    .len()
}
