//! Crash-safe, rotation-aware spool tailer.
//!
//! Follows the agent's NDJSON event file by polling an open `File` descriptor,
//! tracking `(dev, ino, offset)` via `MetadataExt` and reading in bounded
//! `64 KiB` chunks (capped at `4 MiB` per poll). Line scanning runs in `O(N)`
//! with a single trailing `drain(..consumed)`.
//!
//! Cursor persistence (`<buffer_dir>/spool.cursor.json`, `0600`) is driven by an
//! explicit [`Tailer::commit_cursor`] hook so the caller commits cursor state
//! only *after* downstream WAL persistence succeeds. If a batch is not committed
//! (e.g. WAL append failed), [`Tailer::poll_batch`] re-emits the same pending
//! batch on the next poll instead of advancing or committing past it.
//!
//! Where reading stands after a line ([`TailLine::end`]) is recorded with what is kept of the
//! line, in the same write, by whoever receives it, so the cursor file is a cache of the newest
//! of those receipts: a start resumes from a receipt newer than the file ([`Tailer::new`]), and a
//! crash between an append and the cursor commit, or in the middle of an append, never has the
//! next daemon, whichever deployment it runs for, receive a line again.

use std::collections::VecDeque;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::watch;
use tokio::time::sleep;

use crate::config::SpoolConfig;

/// Read buffer size per syscall (`64 KiB`).
pub const CHUNK_SIZE: usize = 64 * 1024;
/// Maximum bytes read from the spool in a single poll (`4 MiB`), eliminating
/// unbounded memory growth when catching up on large backlogs.
pub const MAX_BYTES_PER_POLL: usize = 4 * 1024 * 1024;
/// Guard against an unterminated line (`1 MiB`).
const MAX_LEFTOVER: usize = 1 << 20;
/// Grace period before unlinking a renamed `.draining` spool so in-flight
/// `O_APPEND` writes to the old inode finish cleanly.
const DEFAULT_RECLAIM_GRACE: Duration = Duration::from_millis(500);

/// Persisted cursor identifying the exact byte offset of the last committed
/// complete line in a specific `(dev, ino)` spool file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolCursor {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    /// The lines read up to this position, counted since the cursor was first kept: it orders
    /// positions, which the offset cannot, as a spool truncated in place restarts at 0 and an
    /// inode can be reused.
    pub seq: u64,
}

/// The cursor file as this or an earlier version wrote it.
#[derive(Deserialize)]
struct StoredCursor {
    dev: u64,
    ino: u64,
    offset: u64,
    /// None in a file written by a version that kept no count, and so no receipts: such a file
    /// is newer than every receipt there is.
    seq: Option<u64>,
}

impl StoredCursor {
    fn numbered(&self, seq: u64) -> SpoolCursor {
        SpoolCursor {
            dev: self.dev,
            ino: self.ino,
            offset: self.offset,
            seq,
        }
    }
}

impl SpoolCursor {
    /// The newer of two positions; `a` when neither is.
    pub fn newer(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(a), Some(b)) if b.seq > a.seq => Some(b),
            (None, b) => b,
            (a, _) => a,
        }
    }
}

/// One complete line read from the spool alongside its source coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailLine {
    pub dev: u64,
    pub ino: u64,
    /// Byte offset where this line begins in `(dev, ino)`.
    pub line_offset: u64,
    pub text: String,
    /// Where reading stands once this line is read.
    pub end: SpoolCursor,
}

/// Identity of a drained `.draining` file eligible for unlink after cursor commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainedReclaim {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

/// Result of one [`Tailer::poll_batch`] cycle.
#[derive(Debug, Clone, Default)]
pub struct PollBatch {
    pub lines: Vec<TailLine>,
    /// True when the `4 MiB` per-poll budget was exhausted and more bytes may
    /// still be readable immediately without sleeping for `poll_interval_ms`.
    pub has_more: bool,
    /// Set when an opt-in spool reclamation finished draining its `.draining`
    /// file; the caller should unlink it via [`Tailer::finalize_reclaim`] only
    /// *after* committing downstream WAL + cursor state.
    pub drained_reclaim: Option<DrainedReclaim>,
}

struct ActiveFile {
    file: File,
    dev: u64,
    ino: u64,
    /// Next byte position in `file` to read.
    read_offset: u64,
    /// Byte position of the first uncommitted byte (`read_offset - leftover.len()`
    /// while not dropping an oversized line). Persisted by `commit_cursor()`.
    committed_offset: u64,
}

struct DrainingReclaim {
    path: PathBuf,
    dev: u64,
    ino: u64,
    deadline: Instant,
}

/// Stateful spool tailer holding an open descriptor and cursor bookkeeping.
pub struct Tailer {
    cfg: SpoolConfig,
    cursor_path: Option<PathBuf>,
    active: Option<ActiveFile>,
    leftover: Vec<u8>,
    dropping_oversized: bool,
    saved_cursor: Option<SpoolCursor>,
    /// The newest position a receiver recorded, which the cursor file may not hold yet.
    received: Option<SpoolCursor>,
    /// [`SpoolCursor::seq`] where reading stands.
    lines_read: u64,
    initialized: bool,
    last_committed: Option<SpoolCursor>,
    /// Uncommitted batch held until [`Tailer::commit_cursor`] succeeds. If WAL
    /// append fails, the next `poll_batch()` returns this exact batch again
    /// rather than advancing or committing past lost lines.
    pending_batch: Option<PollBatch>,
    draining: Option<DrainingReclaim>,
    /// Extra renamed files preserved when an external rotator raced with
    /// `begin_reclaim()` and the path could not be restored cleanly.
    queued_drains: VecDeque<PathBuf>,
    reclaim_grace: Duration,
    read_buf: Vec<u8>,
}

impl Tailer {
    /// A tailer resuming from the cursor at `cursor_path`, or from `received`, the newest
    /// [`TailLine::end`] a receiver recorded, when that is newer.
    pub fn new(
        cfg: SpoolConfig,
        cursor_path: Option<PathBuf>,
        received: Option<SpoolCursor>,
    ) -> Self {
        Self {
            cfg,
            cursor_path,
            active: None,
            leftover: Vec::new(),
            dropping_oversized: false,
            saved_cursor: None,
            received,
            lines_read: 0,
            initialized: false,
            last_committed: None,
            pending_batch: None,
            draining: None,
            queued_drains: VecDeque::new(),
            reclaim_grace: DEFAULT_RECLAIM_GRACE,
            read_buf: vec![0u8; CHUNK_SIZE],
        }
    }

    #[cfg(test)]
    pub fn with_reclaim_grace(mut self, grace: Duration) -> Self {
        self.reclaim_grace = grace;
        self
    }

    /// Current in-memory cursor (end of the last complete line read).
    pub fn current_cursor(&self) -> Option<SpoolCursor> {
        self.active.as_ref().map(|a| SpoolCursor {
            dev: a.dev,
            ino: a.ino,
            offset: a.committed_offset,
            seq: self.lines_read,
        })
    }

    /// Atomically persist the current `(dev, ino, offset)` cursor (`0600`) and
    /// release any pending uncommitted batch. Call this only *after* all lines
    /// from the latest [`PollBatch`] have been durably appended to the WAL.
    pub fn commit_cursor(&mut self) -> io::Result<()> {
        if let Some(cursor) = self.current_cursor()
            && self.last_committed != Some(cursor)
        {
            self.store_cursor(cursor)?;
            self.last_committed = Some(cursor);
        }
        self.pending_batch = None;
        Ok(())
    }

    fn store_cursor(&self, cursor: SpoolCursor) -> io::Result<()> {
        let Some(cursor_path) = &self.cursor_path else {
            return Ok(());
        };
        if let Some(parent) = cursor_path.parent()
            && !parent.as_os_str().is_empty()
        {
            crate::util::ensure_private_dir(parent, 0o700)?;
        }
        let json = serde_json::to_vec(&cursor).map_err(io::Error::other)?;
        crate::util::atomic_write_file(cursor_path, &json, 0o600)?;
        Ok(())
    }

    /// Unlink a finished `.draining` file once its lines and cursor have been
    /// durably committed, verifying that `(dev, ino)` still matches the drained
    /// descriptor so a raced replacement file is never unlinked.
    pub fn finalize_reclaim(&self, reclaim: &DrainedReclaim) {
        match std::fs::symlink_metadata(&reclaim.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    tracing::warn!(
                        path = %reclaim.path.display(),
                        "refusing to unlink symlink at draining spool path"
                    );
                    return;
                }
                let actual = dev_ino(&meta);
                if actual != (reclaim.dev, reclaim.ino) {
                    tracing::warn!(
                        path = %reclaim.path.display(),
                        expected_dev = reclaim.dev,
                        expected_ino = reclaim.ino,
                        actual_dev = actual.0,
                        actual_ino = actual.1,
                        "refusing to unlink draining spool whose (dev, ino) changed"
                    );
                    return;
                }
                match std::fs::remove_file(&reclaim.path) {
                    Ok(()) => {
                        tracing::info!(path = %reclaim.path.display(), "reclaimed drained spool file")
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            path = %reclaim.path.display(),
                            "failed to unlink drained spool file"
                        );
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(
                    %err,
                    path = %reclaim.path.display(),
                    "failed to inspect draining spool before unlink"
                );
            }
        }
    }

    /// Perform one bounded poll (at most `4 MiB` in `64 KiB` chunks), returning
    /// every complete line discovered. Does not persist the cursor automatically.
    ///
    /// If the previous batch was not committed via [`Tailer::commit_cursor`],
    /// returns that exact pending batch again without reading or advancing.
    pub async fn poll_batch(&mut self) -> io::Result<PollBatch> {
        if let Some(pending) = &self.pending_batch {
            return Ok(pending.clone());
        }

        if !self.initialized {
            self.init_active().await?;
        }

        let mut lines = Vec::new();
        let mut budget = MAX_BYTES_PER_POLL;
        let mut drained_reclaim = None;

        // 1. If a spool reclamation (or startup-recovered `.draining` file) is
        //    draining, keep reading the old inode until both EOF and deadline.
        if self.draining.is_some() {
            let hit_eof = self.read_from_active(&mut budget, &mut lines).await?;
            let ready = self
                .draining
                .as_ref()
                .is_some_and(|d| hit_eof && Instant::now() >= d.deadline);
            if ready {
                let finished = self.draining.take().expect("draining present");
                drained_reclaim = Some(DrainedReclaim {
                    path: finished.path,
                    dev: finished.dev,
                    ino: finished.ino,
                });
                self.reset_active();
                if self.open_next_after_drain().await? && budget > 0 {
                    let _ = self.read_from_active(&mut budget, &mut lines).await?;
                }
            }
            let batch = PollBatch {
                lines,
                has_more: budget == 0,
                drained_reclaim,
            };
            self.stash_pending_if_needed(&batch);
            return Ok(batch);
        }

        // 2. If no file is open yet (spool did not exist at startup), check if
        //    it has appeared now.
        if self.active.is_none() {
            if !self.try_open_late().await? {
                return Ok(PollBatch::default());
            }
            let _ = self.read_from_active(&mut budget, &mut lines).await?;
            let batch = PollBatch {
                lines,
                has_more: budget == 0,
                drained_reclaim: None,
            };
            self.stash_pending_if_needed(&batch);
            return Ok(batch);
        }

        // 3. Active file is open: check path metadata for rotation or truncation.
        let (active_dev, active_ino) = {
            let a = self.active.as_ref().expect("active file");
            (a.dev, a.ino)
        };

        match tokio::fs::metadata(&self.cfg.path).await {
            Ok(path_meta) => {
                let (path_dev, path_ino) = dev_ino(&path_meta);
                if (path_dev, path_ino) != (active_dev, active_ino) {
                    // Rotation detected via (dev, ino) change, even when the new
                    // file already has len >= old offset. Drain the old open fd
                    // completely before switching to the next inode at offset 0.
                    let hit_eof = self.read_from_active(&mut budget, &mut lines).await?;
                    if hit_eof {
                        tracing::info!(
                            path = %self.cfg.path.display(),
                            old_dev = active_dev,
                            old_ino = active_ino,
                            new_dev = path_dev,
                            new_ino = path_ino,
                            "spool rotated; drained old inode and switching to new inode at offset 0"
                        );
                        self.reset_active();
                        if self.open_next_after_drain().await? && budget > 0 {
                            let _ = self.read_from_active(&mut budget, &mut lines).await?;
                        }
                    }
                } else {
                    // Same inode: check for in-place truncation.
                    let fd_len = self
                        .active
                        .as_ref()
                        .expect("active")
                        .file
                        .metadata()
                        .await?
                        .len();
                    let active_read_offset = self.active.as_ref().expect("active").read_offset;
                    if fd_len < active_read_offset {
                        tracing::info!(
                            path = %self.cfg.path.display(),
                            old_offset = active_read_offset,
                            new_len = fd_len,
                            "spool truncated in place; resetting offset to 0"
                        );
                        let active = self.active.as_mut().expect("active");
                        active.file.seek(SeekFrom::Start(0)).await?;
                        active.read_offset = 0;
                        active.committed_offset = 0;
                        self.leftover.clear();
                        self.dropping_oversized = false;
                    }

                    let hit_eof = self.read_from_active(&mut budget, &mut lines).await?;

                    // Opt-in spool reclamation when caught up past max_bytes.
                    let ready_to_reclaim = self.cfg.rotate
                        && self.cfg.max_bytes > 0
                        && hit_eof
                        && budget > 0
                        && self.leftover.is_empty()
                        && !self.dropping_oversized
                        && self
                            .active
                            .as_ref()
                            .is_some_and(|a| a.read_offset >= self.cfg.max_bytes);
                    if ready_to_reclaim {
                        self.begin_reclaim().await;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Path was unlinked; keep draining any remaining bytes from the
                // open fd until a new file appears at cfg.path.
                let _ = self.read_from_active(&mut budget, &mut lines).await?;
            }
            Err(err) => return Err(err),
        }

        let batch = PollBatch {
            lines,
            has_more: budget == 0,
            drained_reclaim,
        };
        self.stash_pending_if_needed(&batch);
        Ok(batch)
    }

    fn stash_pending_if_needed(&mut self, batch: &PollBatch) {
        if !batch.lines.is_empty() || batch.drained_reclaim.is_some() {
            self.pending_batch = Some(batch.clone());
        }
    }

    async fn init_active(&mut self) -> io::Result<()> {
        self.initialized = true;
        let stored = self.load_cursor();
        let numbered = stored
            .as_ref()
            .and_then(|stored| stored.seq.map(|seq| stored.numbered(seq)));
        self.saved_cursor = match &stored {
            Some(unnumbered @ StoredCursor { seq: None, .. }) => {
                Some(unnumbered.numbered(self.received.map_or(0, |received| received.seq)))
            }
            _ => SpoolCursor::newer(numbered, self.received),
        };
        if self.saved_cursor != numbered
            && let Some(resumed) = self.saved_cursor
        {
            tracing::info!(
                ?numbered,
                ?resumed,
                "resuming the spool where the newest line recorded or the cursor file says"
            );
            if let Err(err) = self.store_cursor(resumed) {
                tracing::warn!(%err, "failed to persist spool cursor");
            }
        }
        self.last_committed = self.saved_cursor;
        self.lines_read = self.saved_cursor.map_or(0, |cursor| cursor.seq);

        // Recover any leftover `.draining` file left by a prior crash before
        // opening the live spool, unless the persisted cursor has already
        // advanced to the live spool's inode.
        let leftover_drain = draining_path(&self.cfg.path);
        if let Ok(drain_meta) = tokio::fs::symlink_metadata(&leftover_drain).await
            && drain_meta.is_file()
        {
            let (drain_dev, drain_ino) = dev_ino(&drain_meta);
            let live_matches_saved = if let Some(saved) = self.saved_cursor {
                tokio::fs::metadata(&self.cfg.path)
                    .await
                    .ok()
                    .is_some_and(|m| dev_ino(&m) == (saved.dev, saved.ino))
            } else {
                false
            };

            if live_matches_saved {
                tracing::info!(
                    path = %leftover_drain.display(),
                    "removing already-drained leftover spool file on startup"
                );
                self.finalize_reclaim(&DrainedReclaim {
                    path: leftover_drain,
                    dev: drain_dev,
                    ino: drain_ino,
                });
            } else if let Ok((mut file, dev, ino, len)) = open_spool_file(&leftover_drain).await {
                let start_offset = if !self.cfg.from_start
                    && let Some(saved) = self.saved_cursor
                    && (saved.dev, saved.ino) == (dev, ino)
                    && len >= saved.offset
                {
                    saved.offset
                } else {
                    0
                };
                if start_offset > 0 {
                    file.seek(SeekFrom::Start(start_offset)).await?;
                }
                tracing::info!(
                    path = %leftover_drain.display(),
                    dev,
                    ino,
                    offset = start_offset,
                    "recovering leftover draining spool file on startup"
                );
                self.active = Some(ActiveFile {
                    file,
                    dev,
                    ino,
                    read_offset: start_offset,
                    committed_offset: start_offset,
                });
                self.draining = Some(DrainingReclaim {
                    path: leftover_drain,
                    dev,
                    ino,
                    deadline: Instant::now(),
                });
                self.saved_cursor = None;
                return Ok(());
            }
        }

        match open_spool_file(&self.cfg.path).await {
            Ok((mut file, dev, ino, len)) => {
                let start_offset = if self.cfg.from_start {
                    0
                } else if let Some(saved) = self.saved_cursor {
                    if (saved.dev, saved.ino) == (dev, ino) && len >= saved.offset {
                        saved.offset
                    } else {
                        tracing::info!(
                            path = %self.cfg.path.display(),
                            saved_dev = saved.dev,
                            saved_ino = saved.ino,
                            saved_offset = saved.offset,
                            current_dev = dev,
                            current_ino = ino,
                            current_len = len,
                            "spool changed since last cursor; starting at offset 0"
                        );
                        0
                    }
                } else {
                    len
                };
                if start_offset > 0 {
                    file.seek(SeekFrom::Start(start_offset)).await?;
                }
                self.active = Some(ActiveFile {
                    file,
                    dev,
                    ino,
                    read_offset: start_offset,
                    committed_offset: start_offset,
                });
                self.saved_cursor = None;
                tracing::info!(
                    path = %self.cfg.path.display(),
                    dev,
                    ino,
                    offset = start_offset,
                    "tailing agent spool"
                );
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                tracing::info!(
                    path = %self.cfg.path.display(),
                    "agent spool not present yet; waiting for creation"
                );
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn try_open_late(&mut self) -> io::Result<bool> {
        match open_spool_file(&self.cfg.path).await {
            Ok((mut file, dev, ino, len)) => {
                let start_offset = if !self.cfg.from_start
                    && let Some(saved) = self.saved_cursor
                    && (saved.dev, saved.ino) == (dev, ino)
                    && len >= saved.offset
                {
                    saved.offset
                } else {
                    0
                };
                if start_offset > 0 {
                    file.seek(SeekFrom::Start(start_offset)).await?;
                }
                self.active = Some(ActiveFile {
                    file,
                    dev,
                    ino,
                    read_offset: start_offset,
                    committed_offset: start_offset,
                });
                self.saved_cursor = None;
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// After finishing a draining/rotated file, open any queued preserved drain
    /// file first, else open the live `self.cfg.path` at offset 0.
    async fn open_next_after_drain(&mut self) -> io::Result<bool> {
        while let Some(queued) = self.queued_drains.pop_front() {
            match open_spool_file(&queued).await {
                Ok((file, dev, ino, _len)) => {
                    self.active = Some(ActiveFile {
                        file,
                        dev,
                        ino,
                        read_offset: 0,
                        committed_offset: 0,
                    });
                    self.draining = Some(DrainingReclaim {
                        path: queued,
                        dev,
                        ino,
                        deadline: Instant::now(),
                    });
                    return Ok(true);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
        self.try_open_at_zero().await
    }

    async fn try_open_at_zero(&mut self) -> io::Result<bool> {
        match open_spool_file(&self.cfg.path).await {
            Ok((file, dev, ino, _len)) => {
                self.active = Some(ActiveFile {
                    file,
                    dev,
                    ino,
                    read_offset: 0,
                    committed_offset: 0,
                });
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn reset_active(&mut self) {
        self.active = None;
        self.leftover.clear();
        self.dropping_oversized = false;
    }

    async fn begin_reclaim(&mut self) {
        let Some((active_dev, active_ino, active_bytes)) =
            self.active.as_ref().map(|a| (a.dev, a.ino, a.read_offset))
        else {
            return;
        };

        let target = draining_path(&self.cfg.path);
        // Never overwrite an existing `.draining` file.
        match tokio::fs::symlink_metadata(&target).await {
            Ok(_) => {
                tracing::warn!(
                    draining = %target.display(),
                    "skipping spool reclamation because draining file already exists"
                );
                return;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(
                    %err,
                    draining = %target.display(),
                    "failed to check existing draining spool file"
                );
                return;
            }
        }

        match tokio::fs::rename(&self.cfg.path, &target).await {
            Ok(()) => {
                match tokio::fs::symlink_metadata(&target).await {
                    Ok(moved_meta) => {
                        let (moved_dev, moved_ino) = dev_ino(&moved_meta);
                        if (moved_dev, moved_ino) == (active_dev, active_ino) {
                            tracing::info!(
                                path = %self.cfg.path.display(),
                                draining = %target.display(),
                                bytes = active_bytes,
                                "spool exceeded max_bytes; renamed for drain-and-unlink reclamation"
                            );
                            self.draining = Some(DrainingReclaim {
                                path: target,
                                dev: moved_dev,
                                ino: moved_ino,
                                deadline: Instant::now() + self.reclaim_grace,
                            });
                        } else {
                            // An external rotator replaced cfg.path right before our rename:
                            // do NOT unlink the moved file as our old fd. Restore it if
                            // cfg.path is free (using hard_link + unlink so we never overwrite
                            // a newer spool), otherwise queue it to be drained before unlinking.
                            tracing::warn!(
                                path = %self.cfg.path.display(),
                                draining = %target.display(),
                                expected_ino = active_ino,
                                moved_ino,
                                "spool rotated concurrently during reclamation rename; preserving moved file"
                            );
                            if std::fs::hard_link(&target, &self.cfg.path).is_ok() {
                                let _ = std::fs::remove_file(&target);
                            } else {
                                self.queued_drains.push_back(target);
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            draining = %target.display(),
                            "failed to verify moved draining spool inode; preserving without unlink"
                        );
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    %err,
                    path = %self.cfg.path.display(),
                    "failed to rename spool for opt-in reclamation"
                );
            }
        }
    }

    /// Read bounded `64 KiB` chunks from `self.active` until EOF or `budget` reaches 0.
    /// Returns `Ok(true)` when EOF was reached, `Ok(false)` when stopped by `budget`.
    async fn read_from_active(
        &mut self,
        budget: &mut usize,
        lines: &mut Vec<TailLine>,
    ) -> io::Result<bool> {
        let Some(active) = self.active.as_mut() else {
            return Ok(true);
        };
        while *budget > 0 {
            let to_read = (*budget).min(CHUNK_SIZE);
            let n = active.file.read(&mut self.read_buf[..to_read]).await?;
            if n == 0 {
                return Ok(true);
            }
            *budget -= n;
            active.read_offset += n as u64;
            let read_before = lines.len();
            consume_bytes(
                &self.read_buf[..n],
                active.dev,
                active.ino,
                &mut active.committed_offset,
                &mut self.leftover,
                &mut self.dropping_oversized,
                lines,
            );
            for line in &mut lines[read_before..] {
                self.lines_read += 1;
                line.end.seq = self.lines_read;
            }
        }
        Ok(false)
    }

    fn load_cursor(&self) -> Option<StoredCursor> {
        let path = self.cursor_path.as_ref()?;
        match crate::util::read_to_string_nofollow(path) {
            Ok(text) => match serde_json::from_str::<StoredCursor>(&text) {
                Ok(cursor) => Some(cursor),
                Err(err) => {
                    tracing::warn!(
                        %err,
                        path = %path.display(),
                        "ignoring corrupt spool cursor file"
                    );
                    None
                }
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => {
                tracing::warn!(
                    %err,
                    path = %path.display(),
                    "failed to read spool cursor file"
                );
                None
            }
        }
    }
}

/// Drive a [`Tailer`] until `shutdown` flips to `true`, invoking `on_batch` for
/// each batch of complete lines and committing the cursor (plus unlinking any
/// drained reclaim file) only when `on_batch` succeeds. If `on_batch` returns
/// `false`, the cursor is NOT advanced and the failed batch is retried on the
/// next poll. `on_batch` records each line's [`TailLine::end`] with what it keeps of the line,
/// and `received` is the newest end so recorded, wherever that is: reading resumes from it when
/// the cursor file is older.
pub async fn run<F>(
    cfg: SpoolConfig,
    cursor_path: Option<PathBuf>,
    received: Option<SpoolCursor>,
    mut shutdown: watch::Receiver<bool>,
    mut on_batch: F,
) where
    F: FnMut(&[TailLine]) -> bool,
{
    let poll = Duration::from_millis(cfg.poll_interval_ms.max(20));
    let mut tailer = Tailer::new(cfg, cursor_path, received);

    loop {
        if *shutdown.borrow() {
            break;
        }
        let mut has_more = false;
        match tailer.poll_batch().await {
            Ok(batch) => {
                let ok = if batch.lines.is_empty() {
                    true
                } else {
                    on_batch(&batch.lines)
                };
                if ok {
                    has_more = batch.has_more;
                    if let Err(err) = tailer.commit_cursor() {
                        tracing::warn!(%err, "failed to persist spool cursor");
                        has_more = false;
                    } else if let Some(reclaim) = batch.drained_reclaim {
                        tailer.finalize_reclaim(&reclaim);
                    }
                }
            }
            Err(err) => tracing::debug!(%err, "spool poll error (will retry)"),
        }
        if has_more {
            tokio::task::yield_now().await;
            continue;
        }
        tokio::select! {
            _ = sleep(poll) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
    // Best-effort final poll on shutdown so events already written to the spool
    // before SIGTERM are persisted to WAL before Task 2's final flush begins.
    if let Ok(batch) = tailer.poll_batch().await {
        let ok = if batch.lines.is_empty() {
            true
        } else {
            on_batch(&batch.lines)
        };
        if ok
            && tailer.commit_cursor().is_ok()
            && let Some(reclaim) = batch.drained_reclaim
        {
            tailer.finalize_reclaim(&reclaim);
        }
    }
    tracing::info!("spool tailer stopped");
}

/// `O(N)` line scanner over raw bytes with a single trailing `drain(..consumed)`.
/// Preserves UTF-8 multibyte characters split across chunk boundaries and tracks
/// exact starting byte offsets for each complete line.
fn consume_bytes(
    chunk: &[u8],
    dev: u64,
    ino: u64,
    committed_offset: &mut u64,
    leftover: &mut Vec<u8>,
    dropping_oversized: &mut bool,
    lines: &mut Vec<TailLine>,
) {
    let mut slice = chunk;
    if *dropping_oversized {
        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            *committed_offset += (nl + 1) as u64;
            slice = &slice[nl + 1..];
            *dropping_oversized = false;
        } else {
            *committed_offset += slice.len() as u64;
            return;
        }
    }
    if slice.is_empty() {
        return;
    }

    leftover.extend_from_slice(slice);
    let mut consumed = 0usize;
    for (i, &b) in leftover.iter().enumerate() {
        if b == b'\n' {
            let raw = &leftover[consumed..i];
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            let line_offset = *committed_offset + consumed as u64;
            lines.push(TailLine {
                dev,
                ino,
                line_offset,
                text: String::from_utf8_lossy(raw).into_owned(),
                // Numbered by the tailer.
                end: SpoolCursor {
                    dev,
                    ino,
                    offset: *committed_offset + i as u64 + 1,
                    seq: 0,
                },
            });
            consumed = i + 1;
        }
    }
    if consumed > 0 {
        leftover.drain(..consumed);
        *committed_offset += consumed as u64;
    }
    if leftover.len() > MAX_LEFTOVER {
        tracing::warn!(
            bytes = leftover.len(),
            "dropping oversized partial spool line"
        );
        *committed_offset += leftover.len() as u64;
        leftover.clear();
        *dropping_oversized = true;
    }
}

async fn open_spool_file(path: &Path) -> io::Result<(File, u64, u64, u64)> {
    let file = File::open(path).await?;
    let meta = file.metadata().await?;
    let (dev, ino) = dev_ino(&meta);
    Ok((file, dev, ino, meta.len()))
}

fn draining_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".draining");
    PathBuf::from(os)
}

#[cfg(unix)]
fn dev_ino(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn dev_ino(_meta: &std::fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn test_cfg(path: PathBuf, from_start: bool) -> SpoolConfig {
        SpoolConfig {
            path,
            poll_interval_ms: 20,
            from_start,
            rotate: false,
            max_bytes: crate::config::DEFAULT_SPOOL_MAX_BYTES,
        }
    }

    #[tokio::test]
    async fn tails_appended_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path, b"{\"a\":1}\n").unwrap();

        let cfg = test_cfg(path.clone(), true);
        let (tx, rx) = watch::channel(false);
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = seen.clone();

        let handle = tokio::spawn(async move {
            run(cfg, None, None, rx, move |lines| {
                let mut g = sink.lock().unwrap();
                for l in lines {
                    g.push(l.text.clone());
                }
                true
            })
            .await;
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(b"{\"b\":2}\n{\"c\":3}\n").unwrap();
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        tx.send(true).unwrap();
        handle.await.unwrap();

        let lines = seen.lock().unwrap().clone();
        assert_eq!(lines, vec!["{\"a\":1}", "{\"b\":2}", "{\"c\":3}"]);
    }

    #[tokio::test]
    async fn reassembles_multibyte_char_split_across_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let full = "{\"uri\":\"/查询\"}".as_bytes();
        let split = full.len() - 4;
        std::fs::write(&path, &full[..split]).unwrap();

        let cfg = test_cfg(path.clone(), true);
        let (tx, rx) = watch::channel(false);
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = seen.clone();
        let handle = tokio::spawn(async move {
            run(cfg, None, None, rx, move |lines| {
                let mut g = sink.lock().unwrap();
                for l in lines {
                    g.push(l.text.clone());
                }
                true
            })
            .await;
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(&full[split..]).unwrap();
            f.write_all(b"\n").unwrap();
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        tx.send(true).unwrap();
        handle.await.unwrap();

        let lines = seen.lock().unwrap().clone();
        assert_eq!(lines, vec!["{\"uri\":\"/查询\"}"]);
    }

    #[tokio::test]
    async fn persists_and_resumes_cursor_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let cursor_path = dir.path().join("state").join("spool.cursor.json");
        std::fs::write(&path, b"{\"seq\":1}\n{\"seq\":2}\n{\"seq\":3").unwrap();

        let mut t1 = Tailer::new(
            test_cfg(path.clone(), true),
            Some(cursor_path.clone()),
            None,
        );
        let b1 = t1.poll_batch().await.unwrap();
        let texts1: Vec<&str> = b1.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts1, vec!["{\"seq\":1}", "{\"seq\":2}"]);
        assert_eq!(b1.lines[0].line_offset, 0);
        assert_eq!(b1.lines[1].line_offset, 10);

        assert!(!cursor_path.exists());
        t1.commit_cursor().unwrap();
        assert!(cursor_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cursor_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let saved: SpoolCursor =
            serde_json::from_str(&std::fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert_eq!(saved.offset, 20);
        drop(t1);

        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(b"}\n{\"seq\":4}\n").unwrap();
        }

        let mut t2 = Tailer::new(
            test_cfg(path.clone(), false),
            Some(cursor_path.clone()),
            None,
        );
        let b2 = t2.poll_batch().await.unwrap();
        let texts2: Vec<&str> = b2.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts2, vec!["{\"seq\":3}", "{\"seq\":4}"]);
        assert_eq!(b2.lines[0].line_offset, 20);
        assert_eq!(b2.lines[1].line_offset, 30);
    }

    #[tokio::test]
    async fn failed_wal_batch_is_retried_and_cursor_is_not_committed_until_success() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let cursor_path = dir.path().join("spool.cursor.json");
        std::fs::write(&path, b"{\"seq\":1}\n{\"seq\":2}\n").unwrap();

        // Direct Tailer contract: uncommitted batch is re-emitted identically on next poll.
        let mut t = Tailer::new(
            test_cfg(path.clone(), true),
            Some(cursor_path.clone()),
            None,
        );
        let b1 = t.poll_batch().await.unwrap();
        assert_eq!(b1.lines.len(), 2);
        // Simulate WAL failure -> do NOT call commit_cursor().
        assert!(!cursor_path.exists());
        let b1_retry = t.poll_batch().await.unwrap();
        assert_eq!(
            b1_retry.lines, b1.lines,
            "failed batch must be redelivered instead of advancing past it at EOF"
        );
        assert!(!cursor_path.exists());
        t.commit_cursor().unwrap();
        assert!(cursor_path.exists());
        let b_empty = t.poll_batch().await.unwrap();
        assert!(b_empty.lines.is_empty());

        // Loop contract (`tailer::run`): fail first two attempts, succeed on third.
        let cursor2 = dir.path().join("spool2.cursor.json");
        let attempts = Arc::new(AtomicUsize::new(0));
        let delivered = Arc::new(Mutex::new(Vec::<String>::new()));
        let (tx, rx) = watch::channel(false);

        let a = attempts.clone();
        let d = delivered.clone();
        let handle = tokio::spawn(async move {
            run(
                test_cfg(path, true),
                Some(cursor2),
                None,
                rx,
                move |lines| {
                    let n = a.fetch_add(1, Ordering::SeqCst);
                    if n < 2 {
                        return false; // simulated WAL failure
                    }
                    let mut g = d.lock().unwrap();
                    for l in lines {
                        g.push(l.text.clone());
                    }
                    true
                },
            )
            .await;
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        while delivered.lock().unwrap().len() < 2 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let _ = tx.send(true);
        handle.await.unwrap();
        assert!(attempts.load(Ordering::SeqCst) >= 3);
        assert_eq!(
            *delivered.lock().unwrap(),
            vec!["{\"seq\":1}", "{\"seq\":2}"]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detects_rotation_when_new_file_is_larger_than_offset_and_drains_old_fd() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let rotated = dir.path().join("events.jsonl.1");
        let cursor_path = dir.path().join("spool.cursor.json");

        std::fs::write(&path, b"{\"n\":1}\n").unwrap();
        let mut tailer = Tailer::new(
            test_cfg(path.clone(), true),
            Some(cursor_path.clone()),
            None,
        );
        let b1 = tailer.poll_batch().await.unwrap();
        assert_eq!(b1.lines.len(), 1);
        assert_eq!(b1.lines[0].text, "{\"n\":1}");
        tailer.commit_cursor().unwrap();
        let old_cursor = tailer.current_cursor().unwrap();
        assert_eq!(old_cursor.offset, 8);

        std::fs::rename(&path, &rotated).unwrap();
        {
            let mut old_f = std::fs::OpenOptions::new()
                .append(true)
                .open(&rotated)
                .unwrap();
            old_f.write_all(b"{\"n\":2}\n").unwrap();
        }
        std::fs::write(
            &path,
            b"{\"n\":3,\"pad\":\"longer_than_old_offset\"}\n{\"n\":4}\n",
        )
        .unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > old_cursor.offset);

        let b2 = tailer.poll_batch().await.unwrap();
        let texts: Vec<&str> = b2.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(
            texts,
            vec![
                "{\"n\":2}",
                "{\"n\":3,\"pad\":\"longer_than_old_offset\"}",
                "{\"n\":4}"
            ],
            "must drain old fd first and then read new inode from offset 0"
        );
        assert_eq!(b2.lines[0].ino, old_cursor.ino);
        assert_ne!(b2.lines[1].ino, old_cursor.ino);
        assert_eq!(b2.lines[1].line_offset, 0);
    }

    /// Reading resumes from the newer, by number, of the cursor file and the newest receipt: the
    /// offset does not tell, as a spool truncated in place restarts at 0. A cursor file an earlier
    /// version wrote, without a number, is newer than any receipt.
    #[tokio::test]
    async fn resumes_from_the_newer_of_the_cursor_file_and_the_newest_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path, b"{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n").unwrap();
        let (dev, ino) = dev_ino(&std::fs::metadata(&path).unwrap());
        let after = |line: u64, seq: u64| SpoolCursor {
            dev,
            ino,
            offset: 8 * line,
            seq,
        };
        let cursor_path = dir.path().join("spool.cursor.json");
        let cases = [
            (
                "a newer receipt",
                after(1, 1),
                after(2, 2),
                vec!["{\"n\":3}"],
                after(2, 2),
            ),
            (
                "an older receipt further on",
                after(1, 2),
                after(3, 1),
                vec!["{\"n\":2}", "{\"n\":3}"],
                after(1, 2),
            ),
        ];
        let unnumbered = |cursor: SpoolCursor| serde_json::json!({ "dev": cursor.dev, "ino": cursor.ino, "offset": cursor.offset });
        let cases = cases
            .into_iter()
            .map(|(case, stored, received, read, resumed_from)| {
                (
                    case,
                    serde_json::to_value(stored).unwrap(),
                    received,
                    read,
                    resumed_from,
                )
            });
        let cases = cases.chain([(
            // An earlier version, which records no receipts, ran after the receipt was recorded
            // and read on: what it read is not read again.
            "a cursor file an earlier version wrote",
            unnumbered(after(2, 0)),
            after(1, 5),
            vec!["{\"n\":3}"],
            after(2, 5),
        )]);
        for (case, stored, received, read, resumed_from) in cases {
            std::fs::write(&cursor_path, serde_json::to_vec(&stored).unwrap()).unwrap();
            let mut tailer = Tailer::new(
                test_cfg(path.clone(), false),
                Some(cursor_path.clone()),
                Some(received),
            );
            let batch = tailer.poll_batch().await.unwrap();
            let texts: Vec<&str> = batch.lines.iter().map(|l| l.text.as_str()).collect();
            assert_eq!(texts, read, "{case}");
            let file: SpoolCursor =
                serde_json::from_slice(&std::fs::read(&cursor_path).unwrap()).unwrap();
            assert_eq!(file, resumed_from, "{case}: the cursor file");
            let ends: Vec<SpoolCursor> = batch.lines.iter().map(|line| line.end).collect();
            let expected: Vec<SpoolCursor> = (1..=read.len() as u64)
                .map(|n| SpoolCursor {
                    offset: resumed_from.offset + 8 * n,
                    seq: resumed_from.seq + n,
                    ..resumed_from
                })
                .collect();
            assert_eq!(
                ends, expected,
                "{case}: where reading stands after each line"
            );
        }
    }

    #[tokio::test]
    async fn resets_offset_on_in_place_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path, b"{\"a\":1}\n{\"b\":2}\n").unwrap();

        let mut tailer = Tailer::new(test_cfg(path.clone(), true), None, None);
        let b1 = tailer.poll_batch().await.unwrap();
        assert_eq!(
            b1.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            vec!["{\"a\":1}", "{\"b\":2}"]
        );
        tailer.commit_cursor().unwrap();
        assert_eq!(tailer.current_cursor().unwrap().offset, 16);

        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&path)
                .unwrap();
            f.write_all(b"{\"c\":3}\n").unwrap();
        }

        let b2 = tailer.poll_batch().await.unwrap();
        assert_eq!(
            b2.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            vec!["{\"c\":3}"]
        );
        assert_eq!(b2.lines[0].line_offset, 0);
        assert_eq!(tailer.current_cursor().unwrap().offset, 8);
    }

    #[tokio::test]
    async fn drops_oversized_partial_line_and_recovers_next_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let mut data = vec![b'a'; MAX_LEFTOVER + 16];
        std::fs::write(&path, &data).unwrap();

        let mut tailer = Tailer::new(test_cfg(path.clone(), true), None, None);
        let b1 = tailer.poll_batch().await.unwrap();
        assert!(b1.lines.is_empty(), "no complete line emitted");
        assert_eq!(tailer.current_cursor().unwrap().offset, data.len() as u64);

        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(b"tail\n{\"ok\":true}\n").unwrap();
            data.extend_from_slice(b"tail\n");
        }
        let b2 = tailer.poll_batch().await.unwrap();
        assert_eq!(b2.lines.len(), 1);
        assert_eq!(b2.lines[0].text, "{\"ok\":true}");
        assert_eq!(b2.lines[0].line_offset, data.len() as u64);
    }

    #[tokio::test]
    async fn handles_multi_chunk_10_mib_delta_with_bounded_polls() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");

        let line_payload = format!("{{\"hook\":\"sql\",\"pad\":\"{}\"}}\n", "x".repeat(76));
        assert_eq!(line_payload.len(), 100);
        let expected_lines = 110_000usize;
        {
            let mut w = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
            for _ in 0..expected_lines {
                w.write_all(line_payload.as_bytes()).unwrap();
            }
            w.flush().unwrap();
        }
        let total_bytes = (expected_lines * line_payload.len()) as u64;
        assert!(total_bytes > 10 * 1024 * 1024);

        let mut tailer = Tailer::new(test_cfg(path.clone(), true), None, None);
        let mut polls = 0usize;
        let mut total_lines = 0usize;
        let mut expected_offset = 0u64;

        loop {
            let batch = tailer.poll_batch().await.unwrap();
            polls += 1;
            for l in &batch.lines {
                assert_eq!(l.line_offset, expected_offset);
                expected_offset += line_payload.len() as u64;
            }
            total_lines += batch.lines.len();
            tailer.commit_cursor().unwrap();
            if !batch.has_more {
                break;
            }
            assert!(polls < 20, "should finish in ~3 bounded 4 MiB polls");
        }

        assert!(
            polls >= 3,
            "11 MB delta must span multiple 4 MiB bounded polls (got {polls})"
        );
        assert_eq!(total_lines, expected_lines);
        assert_eq!(tailer.current_cursor().unwrap().offset, total_bytes);
    }

    #[tokio::test]
    async fn opt_in_spool_reclamation_renames_drains_and_unlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let cursor_path = dir.path().join("spool.cursor.json");

        // With rotate = false (default), exceeding max_bytes does NOT rename.
        let mut no_rot_cfg = test_cfg(path.clone(), true);
        no_rot_cfg.max_bytes = 32;
        std::fs::write(&path, b"{\"seq\":1,\"pad\":\"12345678901234567890\"}\n").unwrap();
        let mut no_rot = Tailer::new(no_rot_cfg, None, None);
        let _ = no_rot.poll_batch().await.unwrap();
        assert!(path.exists());
        assert!(!draining_path(&path).exists());

        // With rotate = true, exceeding max_bytes renames -> drains late writes ->
        // switches to new inode -> caller unlinks after commit_cursor().
        let mut rot_cfg = test_cfg(path.clone(), true);
        rot_cfg.rotate = true;
        rot_cfg.max_bytes = 32;
        let mut tailer = Tailer::new(rot_cfg, Some(cursor_path.clone()), None)
            .with_reclaim_grace(Duration::from_millis(25));

        let b1 = tailer.poll_batch().await.unwrap();
        assert_eq!(b1.lines.len(), 1);
        tailer.commit_cursor().unwrap();
        let drain_file = draining_path(&path);
        assert!(drain_file.exists(), "spool renamed to .draining");
        assert!(!path.exists(), "original spool path freed for next batch");
        assert!(b1.drained_reclaim.is_none());

        {
            let mut old_f = std::fs::OpenOptions::new()
                .append(true)
                .open(&drain_file)
                .unwrap();
            old_f.write_all(b"{\"seq\":2}\n").unwrap();
        }
        std::fs::write(&path, b"{\"seq\":3}\n").unwrap();

        tokio::time::sleep(Duration::from_millis(40)).await;
        let b2 = tailer.poll_batch().await.unwrap();
        let texts: Vec<&str> = b2.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, vec!["{\"seq\":2}", "{\"seq\":3}"]);
        let reclaim = b2
            .drained_reclaim
            .expect("finished draining old spool file");
        assert_eq!(reclaim.path, drain_file);
        assert!(
            drain_file.exists(),
            ".draining stays until caller commits cursor and calls finalize_reclaim"
        );

        tailer.commit_cursor().unwrap();
        tailer.finalize_reclaim(&reclaim);
        assert!(!drain_file.exists(), ".draining unlinked after commit");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recovers_leftover_draining_file_on_startup_and_verifies_inode_before_unlink() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let drain_file = draining_path(&path);
        let cursor_path = dir.path().join("spool.cursor.json");

        // Crash left both `.draining` (with unread line 2 after cursor offset 10)
        // and a brand-new live `events.jsonl` (line 3).
        std::fs::write(&drain_file, b"{\"seq\":1}\n{\"seq\":2}\n").unwrap();
        std::fs::write(&path, b"{\"seq\":3}\n").unwrap();
        let drain_meta = std::fs::metadata(&drain_file).unwrap();
        let (d_dev, d_ino) = dev_ino(&drain_meta);
        let saved = SpoolCursor {
            dev: d_dev,
            ino: d_ino,
            offset: 10,
            seq: 1,
        };
        std::fs::write(&cursor_path, serde_json::to_vec(&saved).unwrap()).unwrap();

        let mut tailer = Tailer::new(
            test_cfg(path.clone(), false),
            Some(cursor_path.clone()),
            None,
        );
        let b = tailer.poll_batch().await.unwrap();
        let texts: Vec<&str> = b.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(
            texts,
            vec!["{\"seq\":2}", "{\"seq\":3}"],
            "must drain remaining bytes from leftover .draining before switching to live spool"
        );
        let reclaim = b.drained_reclaim.expect("draining file ready for unlink");
        assert_eq!((reclaim.dev, reclaim.ino), (d_dev, d_ino));
        tailer.commit_cursor().unwrap();

        // If `.draining` was replaced by another inode, finalize_reclaim must refuse to unlink it!
        let swapped = DrainedReclaim {
            path: drain_file.clone(),
            dev: d_dev,
            ino: d_ino.wrapping_add(999_999),
        };
        tailer.finalize_reclaim(&swapped);
        assert!(
            drain_file.exists(),
            "finalize_reclaim must not unlink when (dev, ino) mismatches"
        );

        // Matching (dev, ino) unlinks cleanly.
        tailer.finalize_reclaim(&reclaim);
        assert!(!drain_file.exists());
    }

    #[tokio::test]
    async fn begin_reclaim_does_not_overwrite_existing_draining_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let drain_file = draining_path(&path);

        std::fs::write(&path, b"{\"seq\":1,\"pad\":\"12345678901234567890\"}\n").unwrap();
        let mut rot_cfg = test_cfg(path.clone(), true);
        rot_cfg.rotate = true;
        rot_cfg.max_bytes = 20;

        // First poll starts after initializing; simulate an existing .draining
        // file appearing right before reclamation triggers.
        let mut tailer = Tailer::new(rot_cfg, None, None);
        // Initialize active on live path first without triggering reclaim yet.
        tailer.init_active().await.unwrap();
        std::fs::write(&drain_file, b"{\"keep\":true}\n").unwrap();

        let _ = tailer.poll_batch().await.unwrap();
        assert_eq!(
            std::fs::read(&drain_file).unwrap(),
            b"{\"keep\":true}\n",
            "existing .draining file must never be overwritten"
        );
        assert!(
            path.exists(),
            "live spool not renamed over existing .draining"
        );
    }
}
