//! Pure-Rust crash-safe segmented WAL outbox and bounded dead-letter queue.
//!
//! Layout under `<buffer_dir>`:
//! - `outbox/seg-<000001>.ndjson` (`0600`): append-only NDJSON segments, each
//!   bounded by `4 MiB` or `2000` records.
//! - `outbox/outbox.ack.json` (`0600`): atomically persisted `{segment, offset}`
//!   checkpoint. Closed segments are unlinked ONLY after `outbox.ack.json`
//!   advances past them; the outbox is never deleted on startup.
//! - `deadletter.ndjson` (`0600`): bounded rotating dead-letter file (`10 MiB`,
//!   rotating to `deadletter.ndjson.1`) for permanently rejected payloads.

use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::BufferConfig;
use crate::identity_store::PolicyRef;
use crate::model::{AgentEvent, EventClass};
use crate::tailer::SpoolCursor;
use crate::util::{self, now_rfc3339};

/// Maximum bytes per WAL segment (`4 MiB`).
pub const DEFAULT_SEGMENT_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum records per WAL segment.
pub const DEFAULT_SEGMENT_MAX_RECORDS: usize = 2_000;
/// Maximum bytes for `deadletter.ndjson` before rotating to `.1` (`10 MiB`).
pub const DEFAULT_DEADLETTER_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Records moved from one outbox to another per append.
const MOVE_BATCH: usize = 500;

/// Deterministic event idempotency key: `evt_<sha256(host, dev, ino, line_offset, line)[:24]>`.
/// A line read again (`--from-start`) keeps its key, and the control plane drops the copy; the
/// line a spool truncated in place, or a new file on a reused inode, has at the same offset is
/// another event and gets a key of its own.
pub fn client_event_id(host: &str, dev: u64, ino: u64, line_offset: u64, line: &str) -> String {
    let material = format!("{host}\0{dev}\0{ino}\0{line_offset}\0{line}");
    let hex = util::sha256_hex(material.as_bytes());
    format!("evt_{}", &hex[..24])
}

/// One durable WAL record in a segment file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WalRecord {
    pub client_event_id: String,
    pub received_at: String,
    pub raw: Value,
    /// The policy installed in the control file when the daemon received the event, and so the
    /// one the event is uploaded under whatever is installed by then. A record without it (one
    /// written before the daemon kept it, or received with no policy installed) is uploaded
    /// with no policy attribution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyRef>,
    /// On a record of a spool line: where reading stands after that line
    /// ([`crate::tailer::TailLine::end`]). The line is received when its record is durable, and
    /// is not received again, here or in another deployment's outbox, even when the cursor file
    /// is not updated after it. Records of anything else (an observation, an earlier daemon's
    /// event) have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_to: Option<SpoolCursor>,
}

/// Persisted read checkpoint in `outbox/outbox.ack.json`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutboxAck {
    pub segment: u64,
    pub offset: u64,
}

/// One pending record returned by [`Outbox::peek_batch`].
#[derive(Debug, Clone)]
pub struct PendingItem {
    pub record: WalRecord,
    pub next_ack: OutboxAck,
    pub record_bytes: u64,
}

/// Per-item WAL span `(next_ack, record_bytes)` used to compute the exact
/// un-evicted delta under the outbox lock during batch acknowledgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckItemMeta {
    pub next_ack: OutboxAck,
    pub record_bytes: u64,
}

/// Live outbox counters for status/metrics publication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxStats {
    pub pending: usize,
    pub pending_bytes: u64,
    pub dropped_total: u64,
    pub dead_lettered_total: u64,
}

/// Tuning parameters for [`Outbox::open_with_options`].
#[derive(Debug, Clone, Copy)]
pub struct OutboxOptions {
    pub max_pending: usize,
    pub max_pending_bytes: u64,
    pub segment_max_bytes: u64,
    pub segment_max_records: usize,
    pub deadletter_max_bytes: u64,
}

impl OutboxOptions {
    pub fn from_buffer_config(cfg: &BufferConfig) -> Self {
        Self {
            max_pending: cfg.max_pending.max(1),
            max_pending_bytes: cfg.max_pending_bytes.max(4096),
            segment_max_bytes: DEFAULT_SEGMENT_MAX_BYTES,
            segment_max_records: DEFAULT_SEGMENT_MAX_RECORDS,
            deadletter_max_bytes: DEFAULT_DEADLETTER_MAX_BYTES,
        }
    }

    fn effective_segment_max_records(&self) -> usize {
        self.segment_max_records
            .min((self.max_pending / 2).max(1))
            .max(1)
    }

    fn effective_segment_max_bytes(&self) -> u64 {
        self.segment_max_bytes
            .min((self.max_pending_bytes / 2).max(512))
            .max(512)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SegmentMeta {
    bytes: u64,
    records: usize,
}

struct Inner {
    wal_dir: PathBuf,
    ack_path: PathBuf,
    deadletter_path: PathBuf,
    opts: OutboxOptions,
    segments: BTreeMap<u64, SegmentMeta>,
    write_seg: u64,
    write_file: Option<File>,
    wal_dir_needs_sync: bool,
    ack: OutboxAck,
    pending_records: usize,
    pending_bytes: u64,
    dropped_total: u64,
    dead_lettered_total: u64,
    /// `(segment, offset)` coordinates already written to `deadletter.ndjson`
    /// while awaiting `outbox.ack.json` advancement, preventing duplicate
    /// dead-letter entries if an ack write fails and retries.
    dead_lettered_acks: HashSet<OutboxAck>,
    /// The newest [`WalRecord::received_to`] appended here. Every checkpoint records it, so it
    /// outlives the segment holding it.
    received_to: Option<SpoolCursor>,
    /// Why appends are refused until the outbox is opened again: a failed append could not be
    /// rolled back, so what this handle holds no longer matches the segments.
    unusable: Option<String>,
    #[cfg(test)]
    fail_append_after_records: Option<usize>,
    #[cfg(test)]
    fail_ack_once: bool,
}

/// Thread-safe handle to the segmented WAL outbox.
///
/// The internal mutex is only held during local filesystem operations and is
/// never held across network `.await` points, keeping tailer appends completely
/// decoupled from slow or unreachable cloud uplinks.
pub struct Outbox {
    inner: Mutex<Inner>,
}

impl Outbox {
    /// Open (or create) a segmented WAL outbox under `buffer_cfg.dir`.
    pub fn open(buffer_cfg: &BufferConfig) -> Result<Self> {
        Self::open_with_options(
            &buffer_cfg.dir,
            OutboxOptions::from_buffer_config(buffer_cfg),
        )
    }

    /// Open (or create) a segmented WAL outbox with explicit bounds (used in tests).
    pub fn open_with_options(buffer_dir: &Path, opts: OutboxOptions) -> Result<Self> {
        let wal_dir = buffer_dir.join("outbox");
        for dir in [buffer_dir, &wal_dir] {
            util::create_private_dir(dir, 0o700)
                .with_context(|| format!("preparing {}", dir.display()))?;
        }
        let recovered = recover(&wal_dir)?;

        // Segments before the checkpoint's hold only acknowledged records. Nothing else is
        // deleted on startup: the newest segment loses only what recovery does not keep.
        for &id in &recovered.stale {
            match util::remove_entry(&segment_path(&wal_dir, id)) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            }
        }
        if let Some(&(id, kept)) = recovered.segments.last()
            && kept.bytes < kept.len
        {
            tracing::warn!(
                segment = id,
                dropped_trailing_bytes = kept.len - kept.bytes,
                "truncating the records a crash cut short at the end of the WAL"
            );
            truncate_segment_nofollow(&segment_path(&wal_dir, id), kept.bytes)?;
        }
        util::sync_parent_dir(&wal_dir).context("syncing WAL directory")?;

        let (first, last) = (
            recovered.segments.first().map(|&(id, _)| id),
            recovered.segments.last().map(|&(id, _)| id),
        );
        let mut ack = recovered.checkpoint.as_ref().map_or(
            OutboxAck {
                segment: first.unwrap_or(1),
                offset: 0,
            },
            |checkpoint| checkpoint.ack,
        );
        let write_seg = last.unwrap_or(ack.segment).max(ack.segment);
        let mut segments = BTreeMap::new();
        let (mut pending_records, mut pending_bytes) = (0, 0);
        for &(id, kept) in &recovered.segments {
            if id == ack.segment {
                ack.offset = ack.offset.min(kept.bytes);
            }
            segments.insert(
                id,
                SegmentMeta {
                    bytes: kept.bytes,
                    records: kept.records,
                },
            );
            pending_records += kept.pending_records;
            pending_bytes += kept.pending_bytes;
        }

        let inner = Inner {
            wal_dir,
            ack_path: recovered.ack_path.clone(),
            deadletter_path: buffer_dir.join("deadletter.ndjson"),
            opts,
            segments,
            write_seg,
            write_file: None,
            wal_dir_needs_sync: false,
            ack,
            pending_records,
            pending_bytes,
            dropped_total: 0,
            dead_lettered_total: 0,
            dead_lettered_acks: HashSet::new(),
            received_to: recovered.received_to(),
            unusable: None,
            #[cfg(test)]
            fail_append_after_records: None,
            #[cfg(test)]
            fail_ack_once: false,
        };
        let outbox = Self {
            inner: Mutex::new(inner),
        };
        outbox.migrate_legacy_outbox(buffer_dir)?;
        Ok(outbox)
    }

    /// Append a batch of records durably to the WAL (`0600` + `sync_all`),
    /// rolling segments at `4 MiB` / `2000` records and evicting the oldest closed
    /// segment if `max_pending` or `max_pending_bytes` is exceeded.
    ///
    /// On any write or sync failure, any partially appended bytes/segments from
    /// this batch are rolled back (`set_len` / unlink) before returning `Err` so
    /// the shipper never observes a prefix that the tailer will replay.
    ///
    /// `Ok` means every record is durable, and so received: when evicting fails after that, the
    /// outbox stays over its bounds until the next append, and the batch is not appended again.
    pub fn append_batch(&self, records: &[WalRecord]) -> Result<OutboxStats> {
        self.append(records, true)
    }

    /// [`Outbox::append_batch`], evicting nothing when `evict` is false: records moved here from
    /// an outbox they were already waiting in are not this outbox's to drop.
    fn append(&self, records: &[WalRecord], evict: bool) -> Result<OutboxStats> {
        let mut inner = self.inner.lock().expect("outbox mutex");
        if let Some(reason) = &inner.unusable {
            anyhow::bail!("the outbox must be opened again after {reason}");
        }
        if records.is_empty() {
            return Ok(inner.stats());
        }
        // Pre-serialize every record before touching any file or in-memory state.
        let mut serialized: Vec<Vec<u8>> = Vec::with_capacity(records.len());
        for rec in records {
            let mut line = serde_json::to_string(rec).context("serializing WAL record")?;
            line.push('\n');
            serialized.push(line.into_bytes());
        }

        let seg_max_records = inner.opts.effective_segment_max_records();
        let seg_max_bytes = inner.opts.effective_segment_max_bytes();

        // Snapshot pre-batch state for atomic rollback on mid-batch write/sync failure.
        let start_write_seg = inner.write_seg;
        let start_seg_existed = inner.segments.contains_key(&start_write_seg);
        let start_seg_meta = inner
            .segments
            .get(&start_write_seg)
            .copied()
            .unwrap_or_default();
        let start_pending_records = inner.pending_records;
        let start_pending_bytes = inner.pending_bytes;
        let start_wal_dir_needs_sync = inner.wal_dir_needs_sync;
        let mut created_segs: Vec<u64> = Vec::new();

        let write_result: Result<()> = (|| {
            for line_bytes in &serialized {
                #[cfg(test)]
                if let Some(remaining) = inner.fail_append_after_records {
                    if remaining == 0 {
                        inner.fail_append_after_records = None;
                        anyhow::bail!("injected WAL append failure");
                    }
                    inner.fail_append_after_records = Some(remaining - 1);
                }
                // Roll before appending if the current write segment is already full.
                let current_meta = inner
                    .segments
                    .get(&inner.write_seg)
                    .copied()
                    .unwrap_or_default();
                if current_meta.records >= seg_max_records
                    || (current_meta.bytes > 0 && current_meta.bytes >= seg_max_bytes)
                {
                    inner.roll_write_segment()?;
                }

                let line_len = line_bytes.len() as u64;
                let write_seg = inner.write_seg;
                let is_new_seg = !inner.segments.contains_key(&write_seg);
                let pre_len = inner.segments.get(&write_seg).map_or(0, |m| m.bytes);
                let file = inner.ensure_write_file()?;
                if is_new_seg && !created_segs.contains(&write_seg) {
                    created_segs.push(write_seg);
                }
                write_record_or_truncate(file, pre_len, line_bytes)
                    .context("appending record to WAL segment")?;

                let meta = inner.segments.entry(write_seg).or_default();
                meta.bytes += line_len;
                meta.records += 1;
                inner.pending_records += 1;
                inner.pending_bytes += line_len;
            }

            #[cfg(test)]
            if inner.fail_append_after_records == Some(0) {
                inner.fail_append_after_records = None;
                anyhow::bail!("injected WAL sync failure after batch");
            }

            if let Some(file) = inner.write_file.as_mut() {
                file.sync_all().context("syncing WAL segment")?;
            }
            if inner.wal_dir_needs_sync {
                util::sync_parent_dir(&inner.wal_dir).context("syncing WAL directory")?;
                inner.wal_dir_needs_sync = false;
            }
            Ok(())
        })();

        if let Err(err) = write_result {
            // Roll back partially written records/segments so the shipper never
            // observes a prefix that the tailer will replay on retry.
            // Newest first, each removal durable before the next, so what an interrupted
            // rollback leaves is a prefix of the batch: no record survives one taken before it.
            inner.write_file.take();
            for &seg_id in created_segs.iter().rev() {
                inner.segments.remove(&seg_id);
                let removed = util::remove_entry(&segment_path(&inner.wal_dir, seg_id))
                    .and_then(|()| util::sync_parent_dir(&inner.wal_dir));
                if let Err(rollback) = removed {
                    let reason = format!("rolling back an append: {rollback}");
                    inner.unusable = Some(reason.clone());
                    return Err(err.context(reason));
                }
            }
            if start_seg_existed {
                let start_path = segment_path(&inner.wal_dir, start_write_seg);
                let _ = truncate_segment_nofollow(&start_path, start_seg_meta.bytes);
                inner.segments.insert(start_write_seg, start_seg_meta);
            } else {
                inner.segments.remove(&start_write_seg);
            }
            inner.write_seg = start_write_seg;
            inner.pending_records = start_pending_records;
            inner.pending_bytes = start_pending_bytes;
            inner.wal_dir_needs_sync = start_wal_dir_needs_sync;
            return Err(err);
        }

        for record in records {
            inner.received_to = SpoolCursor::newer(inner.received_to, record.received_to);
        }
        // Enforce bounded retention only after the full batch is durable on disk.
        if evict && let Err(err) = inner.enforce_bounds() {
            tracing::warn!(
                err = format!("{err:#}"),
                "the outbox is over its bounds until an eviction succeeds"
            );
        }
        Ok(inner.stats())
    }

    /// Peek up to `max_items` pending records starting at `outbox.ack.json`.
    /// Corrupt lines inside a segment are moved to `deadletter.ndjson` and
    /// skipped so they can never wedge the outbox.
    pub fn peek_batch(&self, max_items: usize) -> Result<Vec<PendingItem>> {
        let mut inner = self.inner.lock().expect("outbox mutex");
        if max_items == 0 {
            return Ok(Vec::new());
        }

        let mut items = Vec::with_capacity(max_items.min(256));
        let seg_ids: Vec<u64> = inner
            .segments
            .keys()
            .copied()
            .filter(|&id| id >= inner.ack.segment)
            .collect();

        'segments: for seg_id in seg_ids {
            if items.len() >= max_items {
                break;
            }
            let start_offset = if seg_id == inner.ack.segment {
                inner.ack.offset
            } else {
                0
            };
            let path = segment_path(&inner.wal_dir, seg_id);
            let mut file = match util::open_read_nofollow(&path) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("opening WAL segment {}", path.display()));
                }
            };
            file.seek(SeekFrom::Start(start_offset))?;
            let mut reader = BufReader::new(file);
            let mut cursor_offset = start_offset;
            let mut buf = Vec::new();

            while items.len() < max_items {
                buf.clear();
                let n = reader.read_until(b'\n', &mut buf)?;
                if n == 0 {
                    break;
                }
                if !buf.ends_with(b"\n") {
                    // Incomplete trailing line (should not happen after recovery).
                    break 'segments;
                }
                let next_offset = cursor_offset + n as u64;
                let line = String::from_utf8_lossy(&buf);
                let trimmed = line.trim();
                let next_ack = OutboxAck {
                    segment: seg_id,
                    offset: next_offset,
                };
                match serde_json::from_str::<WalRecord>(trimmed) {
                    Ok(record) => {
                        items.push(PendingItem {
                            record,
                            next_ack,
                            record_bytes: n as u64,
                        });
                    }
                    Err(err) => {
                        // If we already collected valid records before this corrupt
                        // line, stop immediately (never advance into the next segment
                        // or dead-letter prematurely before those valid items ack).
                        if !items.is_empty() {
                            break 'segments;
                        }
                        tracing::warn!(
                            %err,
                            segment = seg_id,
                            offset = cursor_offset,
                            "moving corrupt WAL line to deadletter"
                        );
                        let raw_rec = WalRecord {
                            client_event_id: format!("corrupt_{seg_id}_{cursor_offset}"),
                            received_at: now_rfc3339(),
                            raw: json!({ "corrupt_wal_line": trimmed }),
                            policy: None,
                            received_to: None,
                        };
                        if !inner.dead_lettered_acks.contains(&next_ack)
                            && inner
                                .write_deadletter(&raw_rec, &format!("corrupt WAL: {err}"))
                                .is_ok()
                        {
                            inner.dead_lettered_acks.insert(next_ack);
                        }
                        inner.advance_ack_locked(next_ack, 1, n as u64)?;
                    }
                }
                cursor_offset = next_offset;
            }
        }

        Ok(items)
    }

    /// Moves the records waiting here into `into`, a batch at a time: each is appended there,
    /// less the records `into` already holds (those a move interrupted before its
    /// acknowledgement appended), and only then acknowledged here. Returns how many records
    /// `into` received.
    pub fn move_pending_into(&self, into: &Outbox) -> Result<usize> {
        let held = into.pending_ids()?;
        let mut moved = 0;
        loop {
            let items = self.peek_batch(MOVE_BATCH)?;
            let Some(last) = items.last().map(|item| item.next_ack) else {
                return Ok(moved);
            };
            let bytes = items.iter().map(|item| item.record_bytes).sum();
            let count = items.len();
            let records: Vec<WalRecord> = items
                .into_iter()
                .map(|item| item.record)
                .filter(|record| !held.contains(&record.client_event_id))
                .collect();
            if !records.is_empty() {
                into.append(&records, false)?;
            }
            moved += records.len();
            self.advance_ack(last, count, bytes)?;
        }
    }

    /// The ids of the records waiting here.
    fn pending_ids(&self) -> Result<HashSet<String>> {
        #[derive(Deserialize)]
        struct Id {
            client_event_id: String,
        }
        let inner = self.inner.lock().expect("outbox mutex");
        let mut ids = HashSet::new();
        for (&seg_id, _) in inner.segments.range(inner.ack.segment..) {
            let path = segment_path(&inner.wal_dir, seg_id);
            let mut file = match util::open_read_nofollow(&path) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("opening WAL segment {}", path.display()));
                }
            };
            if seg_id == inner.ack.segment {
                file.seek(SeekFrom::Start(inner.ack.offset))?;
            }
            for line in BufReader::new(file).lines() {
                if let Ok(id) = serde_json::from_str::<Id>(&line?) {
                    ids.insert(id.client_event_id);
                }
            }
        }
        Ok(ids)
    }

    /// Atomically advance `outbox.ack.json` past one or more uploaded records
    /// and unlink any closed segments now strictly behind the checkpoint.
    pub fn advance_ack(
        &self,
        next_ack: OutboxAck,
        acked_records: usize,
        acked_bytes: u64,
    ) -> Result<OutboxStats> {
        let mut inner = self.inner.lock().expect("outbox mutex");
        inner.advance_ack_locked(next_ack, acked_records, acked_bytes)?;
        Ok(inner.stats())
    }

    /// Move a permanently rejected record to `deadletter.ndjson` (`0600`,
    /// bounded at `10 MiB` rotating) and atomically advance `outbox.ack.json`
    /// past it so head-of-line blocking never occurs. Idempotent across ack retries.
    pub fn dead_letter_and_ack(&self, item: &PendingItem, reason: &str) -> Result<OutboxStats> {
        let mut inner = self.inner.lock().expect("outbox mutex");
        if item.next_ack <= inner.ack {
            return Ok(inner.stats());
        }
        if !inner.dead_lettered_acks.contains(&item.next_ack) {
            inner.write_deadletter(&item.record, reason)?;
            inner.dead_lettered_acks.insert(item.next_ack);
        }
        inner.advance_ack_locked(item.next_ack, 1, item.record_bytes)?;
        Ok(inner.stats())
    }

    /// Write any rejected records from a batch upload durably to `deadletter.ndjson`
    /// first (skipping records already evicted or dead-lettered on an earlier failed
    /// ack), then atomically advance `outbox.ack.json` subtracting ONLY batch items
    /// strictly beyond the current `ack` cursor.
    pub fn ack_batch_with_deadletters(
        &self,
        items: &[AckItemMeta],
        dead_letters: &[(&WalRecord, OutboxAck, String)],
    ) -> Result<OutboxStats> {
        let mut inner = self.inner.lock().expect("outbox mutex");
        for (record, item_ack, reason) in dead_letters {
            if *item_ack <= inner.ack || inner.dead_lettered_acks.contains(item_ack) {
                continue;
            }
            inner.write_deadletter(record, reason)?;
            inner.dead_lettered_acks.insert(*item_ack);
        }
        let mut acked_records = 0usize;
        let mut acked_bytes = 0u64;
        let mut max_ack = inner.ack;
        for meta in items {
            if meta.next_ack > inner.ack {
                acked_records += 1;
                acked_bytes = acked_bytes.saturating_add(meta.record_bytes);
                if meta.next_ack > max_ack {
                    max_ack = meta.next_ack;
                }
            }
        }
        if acked_records > 0 {
            inner.advance_ack_locked(max_ack, acked_records, acked_bytes)?;
        }
        Ok(inner.stats())
    }

    /// Snapshot current outbox counters (`pending`, `pending_bytes`,
    /// `dropped_total`, `dead_lettered_total`).
    pub fn stats(&self) -> OutboxStats {
        self.inner.lock().expect("outbox mutex").stats()
    }

    /// Moves the detections and observations in the `outbox.ndjson` a daemon from before segments
    /// left in `buffer_dir` into this outbox, and removes the file. The file is its own intent record:
    /// its records are appended (less those an interrupted migration already appended), made
    /// durable, and only then is it removed, so a start interrupted anywhere migrates it again
    /// and each record arrives once. A file that cannot be read stops the opening and stays.
    fn migrate_legacy_outbox(&self, buffer_dir: &Path) -> Result<()> {
        let legacy = buffer_dir.join("outbox.ndjson");
        let Some(records) = legacy_records(&legacy)? else {
            return Ok(());
        };
        let held = self.pending_ids()?;
        let fresh: Vec<WalRecord> = records
            .into_iter()
            .filter(|record| !held.contains(&record.client_event_id))
            .collect();
        if !fresh.is_empty() {
            self.append(&fresh, false)?;
            tracing::info!(
                count = fresh.len(),
                "migrated detections and observations from legacy outbox.ndjson into segmented WAL"
            );
        }
        util::remove_entry(&legacy).context("removing the migrated outbox.ndjson")?;
        util::sync_parent_dir(buffer_dir).context("syncing the buffer directory")?;
        Ok(())
    }
}

/// The detections and observations in the `outbox.ndjson` at `path`, each under the id its
/// migration gives it; none when there is no file. A last line without its newline was cut short
/// by the crash of the daemon writing it, and is no record.
fn legacy_records(path: &Path) -> Result<Option<Vec<WalRecord>>> {
    let mut bytes = Vec::new();
    match util::open_read_nofollow(path).and_then(|mut file| file.read_to_end(&mut bytes)) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("reading {}", path.display())),
    }
    let mut records = Vec::new();
    for (idx, line) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        let Some(line) = line.strip_suffix(b"\n") else {
            tracing::warn!(path = %path.display(), "ignoring a cut-short last line");
            break;
        };
        let line = String::from_utf8_lossy(line);
        if let Some(event) = AgentEvent::parse_line(0, now_rfc3339(), &line)
            && matches!(
                event.class(),
                EventClass::Detection | EventClass::Observation
            )
        {
            records.push(WalRecord {
                client_event_id: client_event_id("legacy", 0, 0, idx as u64, &line),
                raw: event.wal_payload(),
                received_at: event.received_at,
                policy: None,
                received_to: None,
            });
        }
    }
    Ok(Some(records))
}

impl Inner {
    fn stats(&self) -> OutboxStats {
        OutboxStats {
            pending: self.pending_records,
            pending_bytes: self.pending_bytes,
            dropped_total: self.dropped_total,
            dead_lettered_total: self.dead_lettered_total,
        }
    }

    fn ensure_write_file(&mut self) -> Result<&mut File> {
        if self.write_file.is_none() {
            let path = segment_path(&self.wal_dir, self.write_seg);
            let (file, created) = open_append_0600_track_create(&path)
                .with_context(|| format!("opening WAL write segment {}", path.display()))?;
            if created {
                self.wal_dir_needs_sync = true;
            }
            self.write_file = Some(file);
        }
        Ok(self.write_file.as_mut().expect("write file open"))
    }

    fn roll_write_segment(&mut self) -> Result<()> {
        if let Some(file) = self.write_file.take() {
            file.sync_all().context("syncing closed WAL segment")?;
        }
        if self.wal_dir_needs_sync {
            util::sync_parent_dir(&self.wal_dir).context("syncing WAL directory")?;
            self.wal_dir_needs_sync = false;
        }
        self.write_seg += 1;
        Ok(())
    }

    fn enforce_bounds(&mut self) -> Result<()> {
        while self.pending_records > self.opts.max_pending
            || self.pending_bytes > self.opts.max_pending_bytes
        {
            let Some(&oldest_id) = self.segments.keys().next() else {
                break;
            };
            // Only evict a closed segment (`oldest_id < write_seg`). If the sole
            // segment is still the active write segment, roll it first only if
            // more than one record is in it so we can evict cleanly.
            if oldest_id >= self.write_seg {
                if self.segments.get(&oldest_id).is_some_and(|m| {
                    m.records > 1 || self.pending_bytes > self.opts.max_pending_bytes
                }) {
                    self.roll_write_segment()?;
                } else {
                    break;
                }
            }

            let evict_id = *self.segments.keys().next().expect("segment present");
            if evict_id >= self.write_seg {
                break;
            }

            let evict_path = segment_path(&self.wal_dir, evict_id);
            let start_offset = if evict_id == self.ack.segment {
                self.ack.offset
            } else {
                0
            };
            let (evicted_recs, evicted_bytes) = count_unacked_from(&evict_path, start_offset)
                .unwrap_or_else(|_| {
                    let meta = self.segments.get(&evict_id).copied().unwrap_or_default();
                    (meta.records, meta.bytes.saturating_sub(start_offset))
                });

            let next_seg = self
                .segments
                .keys()
                .copied()
                .find(|&id| id > evict_id)
                .unwrap_or(self.write_seg);
            let next_ack = OutboxAck {
                segment: next_seg,
                offset: 0,
            };

            // Persist ack advancement BEFORE unlinking the evicted segment.
            persist_ack(&self.ack_path, next_ack, self.received_to)?;
            self.ack = next_ack;
            self.dead_lettered_acks.retain(|&a| a > self.ack);
            self.segments.remove(&evict_id);
            let _ = std::fs::remove_file(&evict_path);
            let _ = util::sync_parent_dir(&self.wal_dir);

            self.pending_records = self.pending_records.saturating_sub(evicted_recs);
            self.pending_bytes = self.pending_bytes.saturating_sub(evicted_bytes);
            self.dropped_total += evicted_recs as u64;

            tracing::warn!(
                evicted_segment = evict_id,
                evicted_records = evicted_recs,
                dropped_total = self.dropped_total,
                "outbox limit exceeded; evicted oldest closed WAL segment"
            );
        }
        Ok(())
    }

    fn advance_ack_locked(
        &mut self,
        next_ack: OutboxAck,
        acked_records: usize,
        acked_bytes: u64,
    ) -> Result<()> {
        if next_ack <= self.ack {
            return Ok(());
        }

        // If we just acked the final byte of a closed segment (`segment < write_seg`),
        // normalize the persisted checkpoint to the start of the next segment so the
        // completed closed segment can be unlinked right after the ack file is durable.
        let mut target = next_ack;
        if target.segment < self.write_seg
            && self
                .segments
                .get(&target.segment)
                .is_some_and(|m| target.offset >= m.bytes)
        {
            let next_seg = self
                .segments
                .keys()
                .copied()
                .find(|&id| id > target.segment)
                .unwrap_or(self.write_seg);
            target = OutboxAck {
                segment: next_seg,
                offset: 0,
            };
        }

        // Durability invariant: persist `outbox.ack.json` BEFORE unlinking any segment.
        #[cfg(test)]
        if self.fail_ack_once {
            self.fail_ack_once = false;
            anyhow::bail!("injected outbox.ack.json persist failure");
        }
        persist_ack(&self.ack_path, target, self.received_to)?;
        self.ack = target;
        self.dead_lettered_acks.retain(|&a| a > self.ack);
        self.pending_records = self.pending_records.saturating_sub(acked_records);
        self.pending_bytes = self.pending_bytes.saturating_sub(acked_bytes);

        let completed: Vec<u64> = self
            .segments
            .keys()
            .copied()
            .filter(|&id| id < self.ack.segment && id < self.write_seg)
            .collect();
        if !completed.is_empty() {
            for seg_id in completed {
                self.segments.remove(&seg_id);
                let _ = std::fs::remove_file(segment_path(&self.wal_dir, seg_id));
            }
            let _ = util::sync_parent_dir(&self.wal_dir);
        }
        Ok(())
    }

    fn write_deadletter(&mut self, record: &WalRecord, reason: &str) -> Result<()> {
        let entry = json!({
            "dead_lettered_at": now_rfc3339(),
            "reason": reason,
            "client_event_id": record.client_event_id,
            "received_at": record.received_at,
            "event": record.raw,
        });
        let mut line = serde_json::to_string(&entry).context("serializing deadletter entry")?;
        line.push('\n');

        let cur_len = std::fs::symlink_metadata(&self.deadletter_path)
            .map(|m| {
                if m.file_type().is_symlink() {
                    0
                } else {
                    m.len()
                }
            })
            .unwrap_or(0);
        if cur_len > 0 && cur_len + line.len() as u64 > self.opts.deadletter_max_bytes {
            let rotated = rotated_deadletter_path(&self.deadletter_path);
            let _ = std::fs::rename(&self.deadletter_path, &rotated);
            if let Some(parent) = self.deadletter_path.parent() {
                let _ = util::sync_parent_dir(parent);
            }
        }

        let (mut file, created) = open_append_0600_track_create(&self.deadletter_path)
            .with_context(|| {
                format!("opening deadletter file {}", self.deadletter_path.display())
            })?;
        let pre_len = file.metadata().map_or(0, |m| m.len());
        write_record_or_truncate(&mut file, pre_len, line.as_bytes())
            .context("writing deadletter record")?;
        file.sync_all().context("syncing deadletter file")?;
        if created && let Some(parent) = self.deadletter_path.parent() {
            let _ = util::sync_parent_dir(parent);
        }
        self.dead_lettered_total += 1;
        Ok(())
    }
}

fn segment_path(wal_dir: &Path, id: u64) -> PathBuf {
    wal_dir.join(format!("seg-{id:06}.ndjson"))
}

fn truncate_segment_nofollow(path: &Path, len: u64) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(util::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    file.set_len(len)?;
    file.sync_all()?;
    Ok(())
}

fn rotated_deadletter_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

fn parse_segment_id(file_name: &str) -> Option<u64> {
    file_name
        .strip_prefix("seg-")
        .and_then(|rest| rest.strip_suffix(".ndjson"))
        .and_then(|digits| digits.parse::<u64>().ok())
}

/// The records waiting to be uploaded from the outbox under `buffer_dir` (and in the
/// `outbox.ndjson` of a daemon from before segments), counted by the rule its recovery keeps
/// them by ([`recover`]) without opening it: opening repairs and migrates it, which is for the
/// daemon that uploads from it.
pub fn pending_records(buffer_dir: &Path) -> Result<usize> {
    let wal_dir = buffer_dir.join("outbox");
    let mut pending = match is_dir(&wal_dir)? {
        true => recover(&wal_dir)?
            .segments
            .iter()
            .map(|(_, kept)| kept.pending_records)
            .sum(),
        false => 0,
    };
    pending +=
        legacy_records(&buffer_dir.join("outbox.ndjson"))?.map_or(0, |records| records.len());
    Ok(pending)
}

/// The newest [`WalRecord::received_to`] of the outbox under `buffer_dir`, among the records its
/// recovery keeps ([`recover`]) and in its checkpoint, which keeps the receipts of the segments
/// it acknowledged. An error when any of it cannot be read: nothing then tells where the spool
/// was received to.
pub fn newest_receipt(buffer_dir: &Path) -> Result<Option<SpoolCursor>> {
    let wal_dir = buffer_dir.join("outbox");
    Ok(match is_dir(&wal_dir)? {
        true => recover(&wal_dir)?.received_to(),
        false => None,
    })
}

/// Whether `path` is a directory; an error when it is something else or cannot be inspected.
fn is_dir(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => anyhow::bail!("{} is not a directory", path.display()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn list_segments(wal_dir: &Path) -> Result<Vec<u64>> {
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(wal_dir)
        .with_context(|| format!("reading outbox directory {}", wal_dir.display()))?
    {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(id) = parse_segment_id(name)
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    Ok(ids)
}

/// `outbox.ack.json`: the read checkpoint, and the newest receipt appended by then.
#[derive(Serialize, Deserialize)]
struct AckFile {
    #[serde(flatten)]
    ack: OutboxAck,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    received_to: Option<SpoolCursor>,
}

/// The checkpoint at `ack_path`; an error when it cannot be read or is damaged.
fn read_ack(ack_path: &Path) -> Result<Option<AckFile>> {
    match util::read_to_string_nofollow(ack_path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .with_context(|| format!("reading {}", ack_path.display())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("reading {}", ack_path.display())),
    }
}

fn persist_ack(ack_path: &Path, ack: OutboxAck, received_to: Option<SpoolCursor>) -> Result<()> {
    let bytes =
        serde_json::to_vec(&AckFile { ack, received_to }).context("serializing outbox.ack.json")?;
    util::atomic_write_file(ack_path, &bytes, 0o600)
        .with_context(|| format!("persisting {}", ack_path.display()))?;
    Ok(())
}

/// What an outbox's recovery keeps of the WAL in `wal_dir`, read without changing it. This is
/// the one rule for which records an outbox holds: its owner's [`Outbox::open`] makes the
/// segments say exactly this, and [`newest_receipt`] reads any outbox by it, so a receipt is
/// trusted exactly when the record holding it stays.
///
/// - The checkpoint is the one last written; a damaged one is an error, as it is written whole
///   or not at all and may hold the only copy of the newest receipt.
/// - A segment before the newest was synced whole before the next was begun: every complete
///   line in it stays, and one that is not a record is dead-lettered when it is read.
/// - The newest segment is synced once a whole batch is written, so a crash or a power loss can
///   leave it cut short or with a hole: it keeps its records up to the first line that is not a
///   complete record.
///
/// Every segment is synced before it is read, and the directory after, so nothing is kept that a
/// power loss can still take away.
struct Recovered {
    ack_path: PathBuf,
    checkpoint: Option<AckFile>,
    /// Segments before the checkpoint's: their records are acknowledged.
    stale: Vec<u64>,
    /// The segments from the checkpoint's on, in order.
    segments: Vec<(u64, Kept)>,
}

impl Recovered {
    fn received_to(&self) -> Option<SpoolCursor> {
        self.segments.iter().fold(
            self.checkpoint.as_ref().and_then(|file| file.received_to),
            |newest, (_, kept)| SpoolCursor::newer(newest, kept.receipt),
        )
    }
}

/// What recovery keeps of one segment.
#[derive(Debug, Clone, Copy, Default)]
struct Kept {
    /// The segment's length on disk.
    len: u64,
    /// The bytes and records kept, from its start.
    bytes: u64,
    records: usize,
    /// Those of them past the checkpoint.
    pending_bytes: u64,
    pending_records: usize,
    receipt: Option<SpoolCursor>,
}

fn recover(wal_dir: &Path) -> Result<Recovered> {
    let ack_path = wal_dir.join("outbox.ack.json");
    let checkpoint = read_ack(&ack_path)?;
    let head = checkpoint.as_ref().map(|file| file.ack);
    let (stale, live): (Vec<u64>, Vec<u64>) = list_segments(wal_dir)?
        .into_iter()
        .partition(|&id| head.is_some_and(|head| id < head.segment));
    let mut segments = Vec::with_capacity(live.len());
    for (idx, &id) in live.iter().enumerate() {
        let acked = head
            .filter(|head| head.segment == id)
            .map_or(0, |head| head.offset);
        let kept = keep(&segment_path(wal_dir, id), idx + 1 == live.len(), acked)?;
        segments.push((id, kept));
    }
    util::sync_parent_dir(wal_dir).with_context(|| format!("syncing {}", wal_dir.display()))?;
    Ok(Recovered {
        ack_path,
        checkpoint,
        stale,
        segments,
    })
}

/// What recovery keeps of the segment at `path` (see [`Recovered`]); `newest` says whether it is
/// the newest, and its first `acked` bytes are acknowledged.
fn keep(path: &Path, newest: bool, acked: u64) -> Result<Kept> {
    let file = util::open_read_nofollow(path)
        .with_context(|| format!("opening WAL segment {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing WAL segment {}", path.display()))?;
    let mut kept = Kept {
        len: file.metadata()?.len(),
        ..Kept::default()
    };
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)? as u64;
        let Some(body) = line.strip_suffix(b"\n") else {
            break;
        };
        let record = serde_json::from_slice::<WalRecord>(body).ok();
        if newest && record.is_none() {
            break;
        }
        if kept.bytes >= acked {
            kept.pending_bytes += n;
            kept.pending_records += 1;
        }
        kept.bytes += n;
        kept.records += 1;
        kept.receipt = SpoolCursor::newer(kept.receipt, record.and_then(|r| r.received_to));
    }
    Ok(kept)
}

fn count_unacked_from(path: &Path, start_offset: u64) -> Result<(usize, u64)> {
    let mut file = util::open_read_nofollow(path)?;
    file.seek(SeekFrom::Start(start_offset))?;
    let mut reader = BufReader::new(file);
    let mut records = 0usize;
    let mut bytes = 0u64;
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 || !buf.ends_with(b"\n") {
            break;
        }
        records += 1;
        bytes += n as u64;
    }
    Ok((records, bytes))
}

/// Write `bytes` to `file`; if `write_all` fails after writing a partial prefix,
/// truncate `file` back to `pre_len` so subsequent appends never concatenate onto
/// a torn record.
fn write_record_or_truncate(file: &mut File, pre_len: u64, bytes: &[u8]) -> io::Result<()> {
    write_with_rollback(file, pre_len, |f| f.write_all(bytes))
}

fn write_with_rollback(
    file: &mut File,
    pre_len: u64,
    write_fn: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    if let Err(err) = write_fn(file) {
        let _ = file.set_len(pre_len);
        let _ = file.sync_all();
        return Err(err);
    }
    Ok(())
}

/// Open (or create) an append-only file with `O_NOFOLLOW` and `0600` (`fchmod`
/// on the open descriptor to prevent any world-readable TOCTOU window). Returns
/// `(file, created_new)` so callers know when to `fsync` the parent directory.
fn open_append_0600_track_create(path: &Path) -> io::Result<(File, bool)> {
    let mut create_opts = OpenOptions::new();
    create_opts.write(true).append(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        create_opts.custom_flags(util::O_NOFOLLOW).mode(0o600);
        match create_opts.open(path) {
            Ok(file) => {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                return Ok((file, true));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        let mut open_opts = OpenOptions::new();
        open_opts
            .write(true)
            .append(true)
            .custom_flags(util::O_NOFOLLOW);
        let file = open_opts.open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok((file, false))
    }
    #[cfg(not(unix))]
    {
        match create_opts.open(path) {
            Ok(file) => Ok((file, true)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                let file = OpenOptions::new().write(true).append(true).open(path)?;
                Ok((file, false))
            }
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wal_record(seq: u64) -> WalRecord {
        WalRecord {
            client_event_id: client_event_id("host-1", 10, 20, seq * 100, ""),
            received_at: "2026-06-06T00:00:00Z".into(),
            raw: json!({
                "hook": "sql",
                "algorithm": "sqli",
                "action": "block",
                "seq": seq,
            }),
            policy: None,
            received_to: None,
        }
    }

    /// The segment holding the newest receipt is acknowledged and unlinked (another record
    /// rolled the WAL past it) before the tailer commits the cursor: the receipt is still read.
    #[test]
    fn a_receipt_outlives_the_segment_holding_it() {
        let dir = tempfile::tempdir().unwrap();
        let opts = OutboxOptions {
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
            segment_max_bytes: 1024 * 1024,
            segment_max_records: 1,
            deadletter_max_bytes: DEFAULT_DEADLETTER_MAX_BYTES,
        };
        let receipt = SpoolCursor {
            dev: 1,
            ino: 2,
            offset: 300,
            seq: 7,
            line: None,
        };
        let outbox = Outbox::open_with_options(dir.path(), opts).unwrap();
        let received = WalRecord {
            received_to: Some(receipt),
            ..wal_record(1)
        };
        outbox.append_batch(&[received]).unwrap();
        outbox.append_batch(&[wal_record(2)]).unwrap();
        let items = outbox.peek_batch(10).unwrap();
        let bytes = items.iter().map(|item| item.record_bytes).sum();
        outbox
            .advance_ack(items.last().unwrap().next_ack, items.len(), bytes)
            .unwrap();
        assert!(!segment_path(&dir.path().join("outbox"), 1).exists());

        assert_eq!(newest_receipt(dir.path()).unwrap(), Some(receipt));
        drop(outbox);
        let reopened = Outbox::open_with_options(dir.path(), opts).unwrap();
        reopened.append_batch(&[wal_record(3)]).unwrap();
        let items = reopened.peek_batch(10).unwrap();
        reopened
            .advance_ack(items[0].next_ack, 1, items[0].record_bytes)
            .unwrap();
        assert_eq!(newest_receipt(dir.path()).unwrap(), Some(receipt));
    }

    fn received(seq: u64, receipt: u64) -> WalRecord {
        WalRecord {
            received_to: Some(SpoolCursor {
                dev: 1,
                ino: 2,
                offset: 100 * receipt,
                seq: receipt,
                line: None,
            }),
            ..wal_record(seq)
        }
    }

    fn segments_of(records: usize) -> OutboxOptions {
        OutboxOptions {
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
            segment_max_bytes: 1024 * 1024,
            segment_max_records: records,
            deadletter_max_bytes: DEFAULT_DEADLETTER_MAX_BYTES,
        }
    }

    /// A receipt counts only on a record that is complete and follows only whole records: one cut
    /// before its newline (a write torn by a crash, which opening the outbox truncates) or after a
    /// damaged line does not show its line was received.
    #[test]
    fn only_a_complete_record_after_whole_ones_shows_its_line_was_received() {
        type Damage = (&'static str, fn(&mut Vec<u8>));
        let cases: [Damage; 2] = [
            ("cut before its newline", |wal| {
                wal.pop();
            }),
            ("after a damaged line", |wal| {
                let last = wal[..wal.len() - 1]
                    .iter()
                    .rposition(|&b| b == b'\n')
                    .unwrap();
                wal.splice(last + 1..last + 1, b"{damaged\n".iter().copied());
            }),
        ];
        for (case, damage) in cases {
            let dir = tempfile::tempdir().unwrap();
            let outbox =
                Outbox::open_with_options(dir.path(), segments_of(DEFAULT_SEGMENT_MAX_RECORDS))
                    .unwrap();
            outbox
                .append_batch(&[received(1, 1), received(2, 2)])
                .unwrap();
            drop(outbox);
            let segment = segment_path(&dir.path().join("outbox"), 1);
            let mut wal = std::fs::read(&segment).unwrap();
            damage(&mut wal);
            std::fs::write(&segment, &wal).unwrap();

            let first = received(1, 1).received_to;
            assert_eq!(newest_receipt(dir.path()).unwrap(), first, "{case}");
            let reopened =
                Outbox::open_with_options(dir.path(), segments_of(DEFAULT_SEGMENT_MAX_RECORDS))
                    .unwrap();
            assert_eq!(
                reopened.inner.lock().unwrap().received_to,
                first,
                "{case}: opened"
            );
        }
    }

    /// The newest receipt is the highest numbered wherever it is: a batch appended again after
    /// its cursor could not be committed puts a lower number in a later segment.
    #[test]
    fn the_newest_receipt_is_the_highest_numbered_in_any_segment() {
        let dir = tempfile::tempdir().unwrap();
        let outbox = Outbox::open_with_options(dir.path(), segments_of(1)).unwrap();
        outbox.append_batch(&[received(1, 12)]).unwrap();
        outbox.append_batch(&[received(2, 11)]).unwrap();
        assert_eq!(
            newest_receipt(dir.path()).unwrap(),
            received(1, 12).received_to
        );
    }

    /// A damaged checkpoint may hold the only copy of the newest receipt, and says nothing of
    /// which records were uploaded: neither where the spool was received to nor what waits can be
    /// told, and the outbox is not opened, by its owner or anyone.
    #[test]
    fn a_damaged_checkpoint_does_not_tell_where_the_spool_was_received_to() {
        let dir = tempfile::tempdir().unwrap();
        let outbox =
            Outbox::open_with_options(dir.path(), segments_of(DEFAULT_SEGMENT_MAX_RECORDS))
                .unwrap();
        outbox.append_batch(&[received(1, 1)]).unwrap();
        drop(outbox);
        std::fs::write(
            dir.path().join("outbox").join("outbox.ack.json"),
            b"{damaged",
        )
        .unwrap();
        assert!(newest_receipt(dir.path()).is_err());
        assert!(pending_records(dir.path()).is_err());
        assert!(
            Outbox::open_with_options(dir.path(), segments_of(DEFAULT_SEGMENT_MAX_RECORDS))
                .is_err()
        );
    }

    /// A batch spread over new segments fails, and its rollback is interrupted at each of its
    /// steps: the outbox holds a prefix of what was appended, never a record without one before it.
    #[test]
    fn an_interrupted_rollback_leaves_a_prefix_of_the_batch() {
        use crate::util::crash;
        let appended = ["a", "b", "c", "d"];
        for cut in 0..3 {
            let dir = tempfile::tempdir().unwrap();
            let outbox = Outbox::open_with_options(dir.path(), segments_of(1)).unwrap();
            let record = |n: usize| WalRecord {
                client_event_id: appended[n].into(),
                ..wal_record(n as u64)
            };
            outbox.append_batch(&[record(0)]).unwrap();
            outbox.inner.lock().unwrap().fail_append_after_records = Some(3);
            crash::reset_count();
            crash::allow_writes(Some(cut));
            let failed = outbox.append_batch(&[record(1), record(2), record(3)]);
            crash::allow_writes(None);
            assert!(failed.is_err());
            drop(outbox);

            let reopened = Outbox::open_with_options(dir.path(), segments_of(1)).unwrap();
            let held: Vec<String> = reopened
                .peek_batch(10)
                .unwrap()
                .into_iter()
                .map(|item| item.record.client_event_id)
                .collect();
            assert_eq!(
                held,
                appended[..4 - cut],
                "interrupted after {cut} removals"
            );
        }
    }

    #[test]
    fn client_event_id_is_deterministic_with_evt_prefix() {
        let id1 = client_event_id("web-01", 7, 42, 1024, "line");
        let id2 = client_event_id("web-01", 7, 42, 1024, "line");
        let id3 = client_event_id("web-01", 7, 42, 2048, "line");
        let id4 = client_event_id("web-01", 7, 42, 1024, "another line");
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert_ne!(id1, id4);
        assert!(id1.starts_with("evt_"));
        assert_eq!(id1.len(), 28, "evt_ + 24 hex chars: {id1}");
    }

    #[test]
    fn a_record_keeps_the_policy_it_was_received_under_and_an_older_record_has_none() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
        };
        let under_a = WalRecord {
            policy: Some(PolicyRef {
                id: Some("pol_a".into()),
                version: 4,
            }),
            ..wal_record(1)
        };
        {
            let ob = Outbox::open(&cfg).unwrap();
            ob.append_batch(&[under_a.clone(), wal_record(2)]).unwrap();
        }
        // A record written before the daemon kept the policy: no such member on the line.
        let segment = std::fs::read_dir(dir.path().join("outbox"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "ndjson"))
            .unwrap();
        let mut lines: Vec<String> = std::fs::read_to_string(&segment)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(lines[0].contains("\"policy\""), "{}", lines[0]);
        assert!(!lines[1].contains("policy"), "{}", lines[1]);
        lines.push(
            json!({ "client_event_id": "evt_legacy", "received_at": "2026-06-06T00:00:00Z", "raw": {"seq": 3} })
                .to_string(),
        );
        std::fs::write(&segment, lines.join("\n") + "\n").unwrap();

        let ob = Outbox::open(&cfg).unwrap();
        let read: Vec<_> = ob
            .peek_batch(10)
            .unwrap()
            .into_iter()
            .map(|item| item.record.policy)
            .collect();
        assert_eq!(read, vec![under_a.policy, None, None]);
    }

    #[test]
    fn wal_survives_restart_never_deletes_on_startup_and_recovers_torn_tail() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
        };

        let ob1 = Outbox::open(&cfg).unwrap();
        let stats = ob1
            .append_batch(&[wal_record(1), wal_record(2), wal_record(3)])
            .unwrap();
        assert_eq!(stats.pending, 3);

        // Ack only the first record, then simulate a hard crash (drop without
        // graceful flush) + a torn trailing partial write on disk.
        let batch = ob1.peek_batch(1).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].record.raw["seq"], 1);
        let stats = ob1
            .advance_ack(batch[0].next_ack, 1, batch[0].record_bytes)
            .unwrap();
        assert_eq!(stats.pending, 2);
        drop(ob1);

        let seg1 = dir.path().join("outbox/seg-000001.ndjson");
        assert!(seg1.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&seg1).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(dir.path().join("outbox/outbox.ack.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        // Inject a torn partial trailing line (no newline).
        {
            let mut f = OpenOptions::new().append(true).open(&seg1).unwrap();
            f.write_all(b"{\"partial\":tru").unwrap();
        }

        // Reopen: outbox must NOT be deleted on startup; records 2 & 3 remain
        // pending, and the torn tail is truncated cleanly.
        let ob2 = Outbox::open(&cfg).unwrap();
        assert_eq!(ob2.stats().pending, 2);
        let recovered = ob2.peek_batch(10).unwrap();
        let seqs: Vec<i64> = recovered
            .iter()
            .map(|i| i.record.raw["seq"].as_i64().unwrap())
            .collect();
        assert_eq!(seqs, vec![2, 3]);
    }

    #[test]
    fn segment_roll_ack_unlinks_closed_segments_and_evicts_oldest_on_cap() {
        let dir = tempfile::tempdir().unwrap();
        let opts = OutboxOptions {
            max_pending: 4,
            max_pending_bytes: 1024 * 1024,
            segment_max_bytes: 4 * 1024 * 1024,
            segment_max_records: 2,
            deadletter_max_bytes: 1024 * 1024,
        };

        let ob = Outbox::open_with_options(dir.path(), opts).unwrap();
        // Append 6 records across 3 segments (2 records/segment); max_pending=4
        // forces eviction of oldest closed segment (seg-000001, 2 records).
        for seq in 1..=6 {
            ob.append_batch(&[wal_record(seq)]).unwrap();
        }
        let stats = ob.stats();
        assert_eq!(stats.dropped_total, 2, "oldest closed segment evicted");
        assert_eq!(stats.pending, 4);
        assert!(
            !dir.path().join("outbox/seg-000001.ndjson").exists(),
            "evicted closed segment unlinked"
        );

        // Drain all 4 remaining records (seqs 3, 4, 5, 6); seg-000002 must be
        // unlinked once ack advances past it.
        let items = ob.peek_batch(10).unwrap();
        let seqs: Vec<i64> = items
            .iter()
            .map(|i| i.record.raw["seq"].as_i64().unwrap())
            .collect();
        assert_eq!(seqs, vec![3, 4, 5, 6]);

        for item in &items {
            ob.advance_ack(item.next_ack, 1, item.record_bytes).unwrap();
        }
        assert_eq!(ob.stats().pending, 0);
        assert!(
            !dir.path().join("outbox/seg-000002.ndjson").exists(),
            "drained closed segment unlinked after ack"
        );
    }

    #[test]
    fn deadletter_is_0600_bounded_and_rotates_on_max_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let opts = OutboxOptions {
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
            segment_max_bytes: 1024 * 1024,
            segment_max_records: 100,
            deadletter_max_bytes: 300, // small limit to trigger rotation
        };

        let ob = Outbox::open_with_options(dir.path(), opts).unwrap();
        ob.append_batch(&[wal_record(1), wal_record(2), wal_record(3)])
            .unwrap();
        for _ in 0..3 {
            let item = ob.peek_batch(1).unwrap().pop().unwrap();
            ob.dead_letter_and_ack(&item, "http 400: bad payload")
                .unwrap();
        }

        assert_eq!(ob.stats().pending, 0);
        assert_eq!(ob.stats().dead_lettered_total, 3);
        let dl = dir.path().join("deadletter.ndjson");
        let dl_rot = dir.path().join("deadletter.ndjson.1");
        assert!(dl.exists());
        assert!(dl_rot.exists(), "deadletter rotated when exceeding limit");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&dl).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn migrates_legacy_outbox_detections_and_observations() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("outbox.ndjson");
        std::fs::write(
            &legacy,
            concat!(
                "{\"event\":\"ohmyrasp-java8-agent-start\",\"java_version\":\"1.8.0_402\"}\n",
                "{\"event\":\"ohmyrasp-detection\",\"timestamp\":1767225600000,\"hook\":\"h\",\"algorithm\":\"a\",\"action\":\"log\"}\n",
                "{\"kind\":\"diagnostic\",\"hook\":\"h\"}\n",
                r#"{"event":"ohmyrasp-observation","hook":"MultipartUpload.filename","algorithm":"fileUpload_multipart_html","action":"observe","confidence":82,"details":{"decision_basis":"html_filename_only"}}"#,
                "\n",
            ),
        )
        .unwrap();

        let cfg = BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
        };
        let ob = Outbox::open(&cfg).unwrap();
        assert!(!legacy.exists(), "legacy file removed after WAL migration");
        assert_eq!(ob.stats().pending, 2);
        let items = ob.peek_batch(10).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].record.raw["hook"], "h");
        assert_eq!(items[1].record.raw["event"], "ohmyrasp-observation");
    }

    /// The migration of an `outbox.ndjson` is interrupted where it removes the file, the only
    /// step after the append: the next opening finishes it, each detection waiting once, and a
    /// last line cut short leaves the lines before it. A file that cannot be read stops the
    /// opening and stays.
    #[test]
    fn an_interrupted_migration_of_outbox_ndjson_moves_each_detection_once() {
        use crate::util::crash;
        let detection = |hook: &str| {
            json!({ "event": "ohmyrasp-detection", "hook": hook, "algorithm": "a", "action": "log" })
                .to_string()
        };
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("outbox.ndjson");
        let cut = detection("cut");
        let text = format!(
            "{}\n{}\n{}",
            detection("a"),
            detection("b"),
            &cut[..cut.len() - 1]
        );
        std::fs::write(&legacy, text).unwrap();
        let open = || Outbox::open_with_options(dir.path(), segments_of(100));

        crash::reset_count();
        crash::allow_writes(Some(0));
        let interrupted = open();
        crash::allow_writes(None);
        assert!(interrupted.is_err());
        assert!(legacy.exists());
        let outbox = open().unwrap();
        assert!(!legacy.exists());
        let hooks: Vec<_> = outbox
            .peek_batch(10)
            .unwrap()
            .into_iter()
            .map(|item| item.record.raw["hook"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(hooks, ["a", "b"]);
        drop(outbox);

        std::fs::create_dir(&legacy).unwrap();
        assert!(open().is_err());
        assert!(pending_records(dir.path()).is_err());
        assert!(legacy.is_dir());
    }

    #[test]
    fn peek_batch_stops_before_corrupt_line_without_jumping_into_next_segment() {
        let dir = tempfile::tempdir().unwrap();
        let opts = OutboxOptions {
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
            segment_max_bytes: 1024 * 1024,
            segment_max_records: 3,
            deadletter_max_bytes: 1024 * 1024,
        };
        let ob = Outbox::open_with_options(dir.path(), opts).unwrap();
        // Segment 1 has seq 1, 2, 3; segment 2 has seq 4.
        ob.append_batch(&[wal_record(1), wal_record(2), wal_record(3), wal_record(4)])
            .unwrap();
        drop(ob);

        // Corrupt line 2 inside seg-000001.ndjson so segment 1 has [valid(1), corrupt, valid(3)].
        let seg1 = dir.path().join("outbox/seg-000001.ndjson");
        let lines: Vec<String> = std::fs::read_to_string(&seg1)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 3);
        let rewritten = format!("{}\n{{not-valid-json\n{}\n", lines[0], lines[2]);
        std::fs::write(&seg1, rewritten).unwrap();

        let ob = Outbox::open_with_options(dir.path(), opts).unwrap();

        // First peek MUST stop before the corrupt line and return ONLY seq 1
        // (never jumping into segment 2 and never dead-lettering twice).
        let b1 = ob.peek_batch(10).unwrap();
        let seqs1: Vec<i64> = b1
            .iter()
            .map(|i| i.record.raw["seq"].as_i64().unwrap())
            .collect();
        assert_eq!(seqs1, vec![1]);
        assert_eq!(ob.stats().dead_lettered_total, 0);

        ob.advance_ack(b1[0].next_ack, 1, b1[0].record_bytes)
            .unwrap();

        // Second peek dead-letters the corrupt line once and delivers seq 3 (seg 1) then seq 4 (seg 2).
        let b2 = ob.peek_batch(10).unwrap();
        let seqs2: Vec<i64> = b2
            .iter()
            .map(|i| i.record.raw["seq"].as_i64().unwrap())
            .collect();
        assert_eq!(seqs2, vec![3, 4]);
        assert_eq!(ob.stats().dead_lettered_total, 1);
    }

    #[test]
    fn partial_write_failure_truncates_segment_back_to_pre_write_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seg-000001.ndjson");
        let (mut file, created) = open_append_0600_track_create(&path).unwrap();
        assert!(created);
        write_record_or_truncate(&mut file, 0, b"{\"seq\":1}\n").unwrap();
        let pre_len = file.metadata().unwrap().len();
        assert_eq!(pre_len, 10);

        // Simulate a partial write followed by an I/O error (e.g. ENOSPC).
        let err = write_with_rollback(&mut file, pre_len, |f| {
            f.write_all(b"{\"seq\":2,\"torn")?;
            Err(io::Error::other("simulated disk full"))
        })
        .unwrap_err();
        assert!(err.to_string().contains("simulated disk full"));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"{\"seq\":1}\n",
            "partial bytes must be truncated back to pre_len"
        );
    }

    #[test]
    fn mid_flight_segment_eviction_does_not_underflow_batch_ack_pending_counters() {
        let dir = tempfile::tempdir().unwrap();
        let opts = OutboxOptions {
            max_pending: 6,
            max_pending_bytes: 1024 * 1024,
            segment_max_bytes: 1024 * 1024,
            segment_max_records: 2,
            deadletter_max_bytes: 1024 * 1024,
        };
        let ob = Outbox::open_with_options(dir.path(), opts).unwrap();

        // Seg 1: [1, 2], Seg 2: [3, 4].
        ob.append_batch(&[wal_record(1), wal_record(2), wal_record(3), wal_record(4)])
            .unwrap();
        let peeked = ob.peek_batch(4).unwrap();
        assert_eq!(peeked.len(), 4);

        // While the 4-item cross-segment batch is in flight, 4 more records arrive:
        // Seg 3: [5, 6], Seg 4: [7, 8]. Retention evicts Seg 1 ([1, 2]), advancing ack
        // to (seg 2, 0) with 6 live pending records ([3, 4, 5, 6, 7, 8]).
        let after_append = ob
            .append_batch(&[wal_record(5), wal_record(6), wal_record(7), wal_record(8)])
            .unwrap();
        assert_eq!(after_append.dropped_total, 2);
        assert_eq!(after_append.pending, 6);

        // Now ack all 4 peeked items (2 already evicted in Seg 1, 2 still live in Seg 2),
        // with one evicted item (0) and one live item (2) marked rejected.
        let metas: Vec<AckItemMeta> = peeked
            .iter()
            .map(|p| AckItemMeta {
                next_ack: p.next_ack,
                record_bytes: p.record_bytes,
            })
            .collect();
        let dead_letters = vec![
            (
                &peeked[0].record,
                peeked[0].next_ack,
                "evicted reject".to_string(),
            ),
            (
                &peeked[2].record,
                peeked[2].next_ack,
                "live reject".to_string(),
            ),
        ];
        let after_ack = ob
            .ack_batch_with_deadletters(&metas, &dead_letters)
            .unwrap();
        assert_eq!(
            after_ack.pending, 4,
            "only the 2 un-evicted items in Seg 2 must be subtracted from 6"
        );
        assert_eq!(
            after_ack.dead_lettered_total, 1,
            "evicted item must not be dead-lettered after retention already dropped it"
        );

        let remaining = ob.peek_batch(10).unwrap();
        let seqs: Vec<i64> = remaining
            .iter()
            .map(|p| p.record.raw["seq"].as_i64().unwrap())
            .collect();
        assert_eq!(seqs, vec![5, 6, 7, 8]);
        let expected_bytes: u64 = remaining.iter().map(|p| p.record_bytes).sum();
        assert_eq!(after_ack.pending_bytes, expected_bytes);
    }

    #[test]
    fn append_batch_failure_rolls_back_active_segment_and_newly_created_segments() {
        let dir = tempfile::tempdir().unwrap();
        let opts = OutboxOptions {
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
            segment_max_bytes: 1024 * 1024,
            segment_max_records: 2,
            deadletter_max_bytes: 1024 * 1024,
        };
        let ob = Outbox::open_with_options(dir.path(), opts).unwrap();

        // Seed Seg 1 with 1 record.
        let initial = ob.append_batch(&[wal_record(1)]).unwrap();
        let seg1_path = dir.path().join("outbox/seg-000001.ndjson");
        let seg2_path = dir.path().join("outbox/seg-000002.ndjson");
        let pre_len = std::fs::metadata(&seg1_path).unwrap().len();
        assert_eq!(initial.pending, 1);

        // Inject failure after 2 records written (record 0 goes to Seg 1, rolls to new Seg 2,
        // record 1 goes to Seg 2, then fails before record 2).
        ob.inner.lock().unwrap().fail_append_after_records = Some(2);
        let err = ob
            .append_batch(&[wal_record(2), wal_record(3), wal_record(4)])
            .unwrap_err();
        assert!(err.to_string().contains("injected WAL append failure"));

        assert!(
            !seg2_path.exists(),
            "newly created segment must be unlinked on batch rollback"
        );
        assert_eq!(
            std::fs::metadata(&seg1_path).unwrap().len(),
            pre_len,
            "active segment must be truncated back to pre-batch length"
        );
        assert_eq!(ob.stats().pending, 1);
        assert_eq!(ob.stats().pending_bytes, initial.pending_bytes);
        let peeked = ob.peek_batch(10).unwrap();
        assert_eq!(peeked.len(), 1);
        assert_eq!(peeked[0].record.raw["seq"], 1);

        // Also test sync failure right after writing the full batch.
        ob.inner.lock().unwrap().fail_append_after_records = Some(2);
        let err2 = ob
            .append_batch(&[wal_record(2), wal_record(3)])
            .unwrap_err();
        assert!(err2.to_string().contains("injected WAL sync failure"));
        assert!(!seg2_path.exists());
        assert_eq!(std::fs::metadata(&seg1_path).unwrap().len(), pre_len);
        assert_eq!(ob.stats().pending, 1);

        // Clean retry commits the full batch cleanly with zero duplicate prefix.
        ob.append_batch(&[wal_record(2), wal_record(3), wal_record(4)])
            .unwrap();
        let seqs: Vec<i64> = ob
            .peek_batch(10)
            .unwrap()
            .iter()
            .map(|p| p.record.raw["seq"].as_i64().unwrap())
            .collect();
        assert_eq!(seqs, vec![1, 2, 3, 4]);
    }

    #[test]
    fn dead_letter_ack_retry_is_idempotent_without_duplicate_entries() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(&BufferConfig {
            dir: dir.path().to_path_buf(),
            max_pending: 100,
            max_pending_bytes: 1024 * 1024,
        })
        .unwrap();

        ob.append_batch(&[wal_record(1), wal_record(2), wal_record(3)])
            .unwrap();
        let peeked = ob.peek_batch(3).unwrap();
        let metas: Vec<AckItemMeta> = peeked
            .iter()
            .map(|p| AckItemMeta {
                next_ack: p.next_ack,
                record_bytes: p.record_bytes,
            })
            .collect();
        let dead_letters = vec![
            (&peeked[0].record, peeked[0].next_ack, "bad 0".to_string()),
            (&peeked[2].record, peeked[2].next_ack, "bad 2".to_string()),
        ];

        // First attempt writes deadletters then fails while persisting outbox.ack.json.
        ob.inner.lock().unwrap().fail_ack_once = true;
        let err = ob
            .ack_batch_with_deadletters(&metas, &dead_letters)
            .unwrap_err();
        assert!(err.to_string().contains("injected outbox.ack.json"));
        assert_eq!(ob.stats().pending, 3);
        assert_eq!(ob.stats().dead_lettered_total, 2);

        // Retry succeeds WITHOUT duplicating the two deadletter entries!
        let stats = ob
            .ack_batch_with_deadletters(&metas, &dead_letters)
            .unwrap();
        assert_eq!(stats.pending, 0);
        assert_eq!(stats.dead_lettered_total, 2);
        let dl_text = std::fs::read_to_string(dir.path().join("deadletter.ndjson")).unwrap();
        assert_eq!(dl_text.lines().count(), 2);

        // Single-item dead_letter_and_ack is likewise idempotent across an ack retry.
        ob.append_batch(&[wal_record(4)]).unwrap();
        let single = ob.peek_batch(1).unwrap().pop().unwrap();
        ob.inner.lock().unwrap().fail_ack_once = true;
        assert!(ob.dead_letter_and_ack(&single, "poison").is_err());
        let after_single = ob.dead_letter_and_ack(&single, "poison").unwrap();
        assert_eq!(after_single.pending, 0);
        assert_eq!(after_single.dead_lettered_total, 3);
        let dl_text2 = std::fs::read_to_string(dir.path().join("deadletter.ndjson")).unwrap();
        assert_eq!(dl_text2.lines().count(), 3);
    }
}
