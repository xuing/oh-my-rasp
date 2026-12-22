//! Crash-safe, rotation-aware spool tailer.
//!
//! Follows the agent's NDJSON event file by polling an open `File` descriptor,
//! tracking `(dev, ino, offset)` via `MetadataExt` and reading in bounded
//! `64 KiB` chunks (capped at `4 MiB` per poll).
//!
//! Where reading stands after a line ([`TailLine::end`]) is recorded with what is kept of the
//! line, in the same write, by whoever receives it, and a line is received once that write is
//! durable. The cursor file (`<buffer_dir>/spool.cursor.json`, `0600`) is a cache of the newest
//! position: a start resumes from the newer of it and the newest receipt ([`Tailer::new`]), so
//! neither a crash between an append and the cursor commit, nor a failed cursor write, has a
//! later daemon, whichever deployment it runs for, receive a line again.
//!
//! A position names a line by its content as well as its place: it holds the last bytes of the
//! line it follows ([`LineAnchor`]), and reading goes on from it only where the file still holds
//! them. A spool truncated and written again, or a new file on a reused inode, is read from its
//! start, at a restart or between two polls. Two files with the same bytes up to a position
//! cannot be told apart.
//!
//! A batch that [`Tailer::poll_batch`] returns is returned again until [`Tailer::commit_cursor`]
//! says it was received, and lines read before a read fails are returned, not dropped.

use std::borrow::Cow;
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
/// A line longer than this (`1 MiB`), its newline included, is skipped, not returned.
const MAX_LEFTOVER: usize = 1 << 20;
/// The most bytes of a line a [`LineAnchor`] holds.
const ANCHOR_BYTES: usize = 4096;
/// Grace period before unlinking a renamed `.draining` spool so in-flight
/// `O_APPEND` writes to the old inode finish cleanly.
const DEFAULT_RECLAIM_GRACE: Duration = Duration::from_millis(500);

/// Where reading stands in the spool: after the line that ends at `offset` in the file
/// `(dev, ino)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolCursor {
    pub dev: u64,
    pub ino: u64,
    pub offset: u64,
    /// The lines read up to this position, counted since the cursor was first kept: it orders
    /// positions, which the offset cannot, as a spool truncated in place restarts at 0 and an
    /// inode can be reused.
    pub seq: u64,
    /// The line this position follows; none at the start of a file, and in a position an
    /// earlier version kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<LineAnchor>,
}

/// The last bytes of a line, at most [`ANCHOR_BYTES`] of them and its newline included: where
/// they start in the file, and their FNV-1a hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineAnchor {
    pub start: u64,
    pub hash: u64,
}

impl LineAnchor {
    /// The anchor of the line that ends at `end` and ends with `line`.
    fn of(end: u64, line: &[u8]) -> Self {
        let last = &line[line.len().saturating_sub(ANCHOR_BYTES)..];
        Self {
            start: end - last.len() as u64,
            hash: fnv1a(last),
        }
    }

    /// Whether `file` holds this line, ending at `end`.
    fn held_by(&self, file: &std::fs::File, end: u64) -> io::Result<bool> {
        use std::os::unix::fs::FileExt;
        let Some(len) = end
            .checked_sub(self.start)
            .filter(|&len| len <= ANCHOR_BYTES as u64)
        else {
            return Ok(false);
        };
        let mut bytes = vec![0; len as usize];
        match file.read_exact_at(&mut bytes, self.start) {
            Ok(()) => Ok(fnv1a(&bytes) == self.hash),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(err) => Err(err),
        }
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &b| {
        (hash ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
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
    #[serde(default)]
    line: Option<LineAnchor>,
}

impl StoredCursor {
    fn numbered(&self, seq: u64) -> SpoolCursor {
        SpoolCursor {
            dev: self.dev,
            ino: self.ino,
            offset: self.offset,
            seq,
            line: self.line,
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

/// A spool file just opened, before reading starts.
struct Opened {
    file: std::fs::File,
    dev: u64,
    ino: u64,
    len: u64,
}

fn open_spool(path: &Path) -> io::Result<Opened> {
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    let (dev, ino) = dev_ino(&meta);
    Ok(Opened {
        file,
        dev,
        ino,
        len: meta.len(),
    })
}

impl Opened {
    /// Whether reading this file can go on from `at`: `at` is in it, and the file still holds
    /// the line `at` follows.
    fn holds(&self, at: &SpoolCursor) -> io::Result<bool> {
        if (at.dev, at.ino) != (self.dev, self.ino) || at.offset > self.len {
            return Ok(false);
        }
        match at.line {
            Some(line) => line.held_by(&self.file, at.offset),
            None => Ok(true),
        }
    }

    fn read_from(self, offset: u64, anchor: Option<LineAnchor>) -> io::Result<ActiveFile> {
        let mut file = self.file;
        std::io::Seek::seek(&mut file, SeekFrom::Start(offset))?;
        Ok(ActiveFile {
            probe: file.try_clone()?,
            file: File::from_std(file),
            dev: self.dev,
            ino: self.ino,
            read_offset: offset,
            committed_offset: offset,
            anchor,
            partial: Vec::new(),
            oversized: None,
        })
    }
}

/// The spool file being read, and where reading stands in it.
struct ActiveFile {
    file: File,
    /// The same open file, to read back the line a position follows without moving `file`.
    probe: std::fs::File,
    dev: u64,
    ino: u64,
    /// Next byte position in `file` to read.
    read_offset: u64,
    /// Where the last whole line read ends: what [`Tailer::commit_cursor`] stores.
    committed_offset: u64,
    /// That line.
    anchor: Option<LineAnchor>,
    /// The bytes read since: a line not ended yet.
    partial: Vec<u8>,
    /// While a line longer than [`MAX_LEFTOVER`] is skipped: its length so far, and its last
    /// bytes. Reading does not stand inside it until it ends, so a restart skips it again.
    oversized: Option<(u64, Vec<u8>)>,
}

impl ActiveFile {
    /// Splits `chunk`, the next bytes read, into the lines it ends.
    fn consume(&mut self, chunk: &[u8], lines_read: &mut u64, lines: &mut Vec<TailLine>) {
        self.read_offset += chunk.len() as u64;
        let mut rest = chunk;
        while let Some(newline) = rest.iter().position(|&b| b == b'\n') {
            let (head, tail) = rest.split_at(newline + 1);
            rest = tail;
            let start = self.committed_offset;
            *lines_read += 1;
            if let Some((len, mut last)) = self.oversized.take() {
                keep_last(&mut last, head);
                self.committed_offset = start + len + head.len() as u64;
                self.anchor = Some(LineAnchor::of(self.committed_offset, &last));
                continue;
            }
            let line: Cow<[u8]> = if self.partial.is_empty() {
                Cow::Borrowed(head)
            } else {
                self.partial.extend_from_slice(head);
                Cow::Owned(std::mem::take(&mut self.partial))
            };
            self.committed_offset = start + line.len() as u64;
            self.anchor = Some(LineAnchor::of(self.committed_offset, &line));
            if line.len() > MAX_LEFTOVER {
                // However it arrived, in one read or many.
                continue;
            }
            let text = &line[..line.len() - 1];
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            lines.push(TailLine {
                dev: self.dev,
                ino: self.ino,
                line_offset: start,
                text: String::from_utf8_lossy(text).into_owned(),
                end: SpoolCursor {
                    dev: self.dev,
                    ino: self.ino,
                    offset: self.committed_offset,
                    seq: *lines_read,
                    line: self.anchor,
                },
            });
        }
        match &mut self.oversized {
            Some((len, last)) => {
                *len += rest.len() as u64;
                keep_last(last, rest);
            }
            None => {
                self.partial.extend_from_slice(rest);
                if self.partial.len() > MAX_LEFTOVER {
                    tracing::warn!(
                        bytes = self.partial.len(),
                        "skipping a spool line longer than the daemon reads"
                    );
                    let mut last = std::mem::take(&mut self.partial);
                    let len = last.len() as u64;
                    keep_last(&mut last, &[]);
                    self.oversized = Some((len, last));
                }
            }
        }
    }

    /// Whether the file no longer holds what was read from it: truncated, or truncated and
    /// written again. Told once there is more to read than was read.
    fn rewritten(&self) -> io::Result<bool> {
        let len = self.probe.metadata()?.len();
        if len < self.read_offset {
            return Ok(true);
        }
        if len == self.read_offset {
            return Ok(false);
        }
        match self.anchor {
            Some(line) => Ok(!line.held_by(&self.probe, self.committed_offset)?),
            None => Ok(false),
        }
    }

    async fn restart(&mut self) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(0)).await?;
        self.read_offset = 0;
        self.committed_offset = 0;
        self.anchor = None;
        self.partial.clear();
        self.oversized = None;
        Ok(())
    }

    fn mid_line(&self) -> bool {
        !self.partial.is_empty() || self.oversized.is_some()
    }
}

/// Appends `more` to `last`, keeping at most the last [`ANCHOR_BYTES`].
fn keep_last(last: &mut Vec<u8>, more: &[u8]) {
    last.extend_from_slice(more);
    if last.len() > ANCHOR_BYTES {
        last.drain(..last.len() - ANCHOR_BYTES);
    }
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
    /// Where to resume a spool that did not exist at start-up when it appears.
    saved_cursor: Option<SpoolCursor>,
    /// The newest position a receiver recorded, which the cursor file may not hold yet.
    received: Option<SpoolCursor>,
    /// [`SpoolCursor::seq`] where reading stands.
    lines_read: u64,
    initialized: bool,
    last_committed: Option<SpoolCursor>,
    /// The batch last returned, returned again until [`Tailer::commit_cursor`] says it was
    /// received.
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
            line: a.anchor,
        })
    }

    /// Releases the batch [`Tailer::poll_batch`] last returned, which its receiver has made
    /// durable, and stores where reading stands in the cursor file. That file is a cache of the
    /// receipts: an error writing it is returned for the caller to report, and the batch is
    /// released all the same, as receiving it again would record its lines twice.
    pub fn commit_cursor(&mut self) -> io::Result<()> {
        self.pending_batch = None;
        if let Some(cursor) = self.current_cursor()
            && self.last_committed != Some(cursor)
        {
            self.store_cursor(cursor)?;
            self.last_committed = Some(cursor);
        }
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
    /// If the previous batch was not committed via [`Tailer::commit_cursor`], returns that exact
    /// pending batch again without reading or advancing. A read that fails after lines were read
    /// returns those lines; the next poll tries again from there.
    pub async fn poll_batch(&mut self) -> io::Result<PollBatch> {
        if let Some(pending) = &self.pending_batch {
            return Ok(pending.clone());
        }
        let mut batch = PollBatch::default();
        let polled = self.poll_into(&mut batch).await;
        if batch.lines.is_empty() && batch.drained_reclaim.is_none() {
            return polled.map(|()| batch);
        }
        if let Err(err) = polled {
            tracing::warn!(%err, "reading the spool failed; the lines read before are kept");
        }
        self.pending_batch = Some(batch.clone());
        Ok(batch)
    }

    async fn poll_into(&mut self, batch: &mut PollBatch) -> io::Result<()> {
        if !self.initialized {
            self.init_active().await?;
        }
        let mut budget = MAX_BYTES_PER_POLL;
        let lines = &mut batch.lines;

        // 1. A `.draining` file (renamed by a reclamation, or left by a crash) is read to its
        //    end, and past its grace period, before anything else.
        if self.draining.is_some() {
            let hit_eof = self.read_from_active(&mut budget, lines).await?;
            if hit_eof
                && self
                    .draining
                    .as_ref()
                    .is_some_and(|d| Instant::now() >= d.deadline)
            {
                let finished = self.draining.take().expect("draining present");
                batch.drained_reclaim = Some(DrainedReclaim {
                    path: finished.path,
                    dev: finished.dev,
                    ino: finished.ino,
                });
                self.active = None;
                if self.open_next_after_drain()? && budget > 0 {
                    self.read_from_active(&mut budget, lines).await?;
                }
            }
            batch.has_more = budget == 0;
            return Ok(());
        }

        // 2. No file is open yet (the spool did not exist): it may have appeared.
        if self.active.is_none() {
            if self.try_open_late()? {
                self.read_from_active(&mut budget, lines).await?;
            }
            batch.has_more = budget == 0;
            return Ok(());
        }

        // 3. A file is open: the path may name another file now, or this one may have been
        //    truncated or written again.
        let (active_dev, active_ino) = {
            let a = self.active.as_ref().expect("active file");
            (a.dev, a.ino)
        };
        match tokio::fs::metadata(&self.cfg.path).await {
            Ok(path_meta) if dev_ino(&path_meta) != (active_dev, active_ino) => {
                // Rotated: the old file is read to its end before the new one from its start.
                let hit_eof = self.read_from_active(&mut budget, lines).await?;
                if hit_eof {
                    tracing::info!(
                        path = %self.cfg.path.display(),
                        old_ino = active_ino,
                        new_ino = dev_ino(&path_meta).1,
                        "spool rotated; read the old file to its end and reading the new one from its start"
                    );
                    self.active = None;
                    if self.open_next_after_drain()? && budget > 0 {
                        self.read_from_active(&mut budget, lines).await?;
                    }
                }
            }
            Ok(_) => {
                let active = self.active.as_mut().expect("active");
                if active.rewritten()? {
                    tracing::info!(
                        path = %self.cfg.path.display(),
                        old_offset = active.read_offset,
                        "the spool no longer holds what was read from it (truncated in place); \
                         reading it from its start"
                    );
                    active.restart().await?;
                }
                let hit_eof = self.read_from_active(&mut budget, lines).await?;
                let ready_to_reclaim = self.cfg.rotate
                    && self.cfg.max_bytes > 0
                    && hit_eof
                    && budget > 0
                    && self
                        .active
                        .as_ref()
                        .is_some_and(|a| !a.mid_line() && a.read_offset >= self.cfg.max_bytes);
                if ready_to_reclaim {
                    self.begin_reclaim().await;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Unlinked: what the open file still holds is read until a new one appears.
                self.read_from_active(&mut budget, lines).await?;
            }
            Err(err) => return Err(err),
        }
        batch.has_more = budget == 0;
        Ok(())
    }

    /// Where reading stands at start-up: the newer of the cursor file and the newest receipt. A
    /// cursor file an earlier version wrote, without a number, was written after every receipt
    /// there is, and is numbered after them. What differs from the cursor file is stored before
    /// any line is read, or nothing is read: a later start must not take the position for one
    /// older than the receipts this daemon is about to record.
    fn resume_position(&self) -> io::Result<Option<SpoolCursor>> {
        let stored = self.load_cursor();
        let numbered = stored
            .as_ref()
            .and_then(|stored| stored.seq.map(|seq| stored.numbered(seq)));
        let resumed = match &stored {
            Some(unnumbered @ StoredCursor { seq: None, .. }) => {
                Some(unnumbered.numbered(self.received.map_or(0, |received| received.seq)))
            }
            _ => SpoolCursor::newer(numbered, self.received),
        };
        if resumed != numbered
            && let Some(resumed) = resumed
        {
            tracing::info!(
                ?numbered,
                ?resumed,
                "resuming the spool where the newest line recorded or the cursor file says"
            );
            self.store_cursor(resumed)?;
        }
        Ok(resumed)
    }

    /// Where to read `opened` from: from `saved` when the file still holds it, from its start
    /// when it does not (it changed since), and from `unsaved` when nothing was saved.
    fn start_of(
        &self,
        opened: &Opened,
        saved: Option<SpoolCursor>,
        unsaved: u64,
    ) -> io::Result<(u64, Option<LineAnchor>)> {
        Ok(match saved {
            _ if self.cfg.from_start => (0, None),
            Some(saved) if opened.holds(&saved)? => (saved.offset, saved.line),
            Some(saved) => {
                tracing::info!(
                    path = %self.cfg.path.display(),
                    saved_ino = saved.ino,
                    saved_offset = saved.offset,
                    current_ino = opened.ino,
                    current_len = opened.len,
                    "the spool does not hold the line the saved position follows; reading it from \
                     its start"
                );
                (0, None)
            }
            None => (unsaved, None),
        })
    }

    async fn init_active(&mut self) -> io::Result<()> {
        let saved = self.resume_position()?;
        self.last_committed = saved;
        self.lines_read = saved.map_or(0, |cursor| cursor.seq);

        // A `.draining` file a crash left is read to its end first, unless reading moved on to
        // another file: it does so only once a drain is read to its end.
        let leftover_drain = draining_path(&self.cfg.path);
        match open_spool(&leftover_drain) {
            Ok(drain) => match saved {
                Some(saved) if (saved.dev, saved.ino) != (drain.dev, drain.ino) => {
                    tracing::info!(
                        path = %leftover_drain.display(),
                        "removing a leftover spool file read to its end before the restart"
                    );
                    self.finalize_reclaim(&DrainedReclaim {
                        path: leftover_drain,
                        dev: drain.dev,
                        ino: drain.ino,
                    });
                }
                _ => {
                    let (dev, ino) = (drain.dev, drain.ino);
                    let (offset, anchor) = self.start_of(&drain, saved, 0)?;
                    tracing::info!(
                        path = %leftover_drain.display(),
                        offset,
                        "recovering leftover draining spool file on startup"
                    );
                    self.active = Some(drain.read_from(offset, anchor)?);
                    self.draining = Some(DrainingReclaim {
                        path: leftover_drain,
                        dev,
                        ino,
                        deadline: Instant::now() + self.reclaim_grace,
                    });
                    self.initialized = true;
                    return Ok(());
                }
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        match open_spool(&self.cfg.path) {
            Ok(opened) => {
                let (offset, anchor) = self.start_of(&opened, saved, opened.len)?;
                tracing::info!(
                    path = %self.cfg.path.display(),
                    offset,
                    "tailing agent spool"
                );
                self.active = Some(opened.read_from(offset, anchor)?);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                tracing::info!(
                    path = %self.cfg.path.display(),
                    "agent spool not present yet; waiting for creation"
                );
                self.saved_cursor = saved;
            }
            Err(err) => return Err(err),
        }
        self.initialized = true;
        Ok(())
    }

    fn try_open_late(&mut self) -> io::Result<bool> {
        match open_spool(&self.cfg.path) {
            Ok(opened) => {
                let (offset, anchor) = self.start_of(&opened, self.saved_cursor, 0)?;
                self.active = Some(opened.read_from(offset, anchor)?);
                self.saved_cursor = None;
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// After finishing a draining/rotated file, open any queued preserved drain
    /// file first, else open the live `self.cfg.path` at offset 0.
    fn open_next_after_drain(&mut self) -> io::Result<bool> {
        while let Some(queued) = self.queued_drains.pop_front() {
            match open_spool(&queued) {
                Ok(opened) => {
                    let (dev, ino) = (opened.dev, opened.ino);
                    self.active = Some(opened.read_from(0, None)?);
                    self.draining = Some(DrainingReclaim {
                        path: queued,
                        dev,
                        ino,
                        deadline: Instant::now() + self.reclaim_grace,
                    });
                    return Ok(true);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
        match open_spool(&self.cfg.path) {
            Ok(opened) => {
                self.active = Some(opened.read_from(0, None)?);
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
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
            active.consume(&self.read_buf[..n], &mut self.lines_read, lines);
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

/// Drive a [`Tailer`] until `shutdown` flips to `true`, handing each batch of complete lines to
/// `on_batch`, which records each line's [`TailLine::end`] with what it keeps of the line and
/// returns whether that is durable. A batch it refuses is handed to it again; one it takes is
/// received, and the cursor file is updated after it. `received` is the newest end so recorded,
/// wherever that is: reading resumes from it when the cursor file is older.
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
                if batch.lines.is_empty() || on_batch(&batch.lines) {
                    has_more = batch.has_more;
                    tailer.received(batch.drained_reclaim.as_ref());
                }
            }
            Err(err) => tracing::warn!(%err, "spool poll error (will retry)"),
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
    if let Ok(batch) = tailer.poll_batch().await
        && (batch.lines.is_empty() || on_batch(&batch.lines))
    {
        tailer.received(batch.drained_reclaim.as_ref());
    }
    tracing::info!("spool tailer stopped");
}

impl Tailer {
    /// The batch last polled is received: commit the cursor, and unlink the file it finished
    /// draining, which no position can name any more once its lines are received.
    fn received(&mut self, drained: Option<&DrainedReclaim>) {
        if let Err(err) = self.commit_cursor() {
            tracing::warn!(%err, "failed to persist spool cursor");
        }
        if let Some(reclaim) = drained {
            self.finalize_reclaim(reclaim);
        }
    }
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

    fn texts(batch: &PollBatch) -> Vec<&str> {
        batch.lines.iter().map(|l| l.text.as_str()).collect()
    }

    /// The spool is truncated in place and written again past where reading stood, with other
    /// lines: they are read from its start, between two polls and across a restart.
    #[tokio::test]
    async fn a_spool_truncated_and_written_again_past_the_position_is_read_from_its_start() {
        for restart in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.jsonl");
            let cursor_path = dir.path().join("spool.cursor.json");
            std::fs::write(&path, b"{\"n\":1}\n").unwrap();
            let start = || {
                Tailer::new(
                    test_cfg(path.clone(), false),
                    Some(cursor_path.clone()),
                    None,
                )
            };
            let mut tailer = start();
            assert!(tailer.poll_batch().await.unwrap().lines.is_empty());
            std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b"{\"n\":2}\n")
                .unwrap();
            assert_eq!(texts(&tailer.poll_batch().await.unwrap()), ["{\"n\":2}"]);
            tailer.commit_cursor().unwrap();

            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(0).unwrap();
            drop(file);
            std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(b"{\"m\":1}\n{\"m\":2}\n{\"m\":3}\n")
                .unwrap();
            if restart {
                tailer = start();
            }
            assert_eq!(
                texts(&tailer.poll_batch().await.unwrap()),
                ["{\"m\":1}", "{\"m\":2}", "{\"m\":3}"],
                "restart: {restart}"
            );
        }
    }

    /// The old file is read to its end and the next cannot be opened: the lines read are
    /// returned, and the next poll goes on from there.
    #[cfg(unix)]
    #[tokio::test]
    async fn lines_read_before_a_failed_open_are_returned() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path, b"").unwrap();
        let mut tailer = Tailer::new(test_cfg(path.clone(), true), None, None);
        assert!(tailer.poll_batch().await.unwrap().lines.is_empty());
        let rotated = dir.path().join("events.jsonl.1");
        std::fs::rename(&path, &rotated).unwrap();
        std::fs::write(&rotated, b"{\"old\":1}\n").unwrap_or(());
        std::fs::OpenOptions::new()
            .append(true)
            .open(&rotated)
            .unwrap()
            .write_all(b"{\"old\":2}\n")
            .unwrap();
        std::fs::write(&path, b"{\"new\":1}\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

        let batch = tailer.poll_batch().await.unwrap();
        assert!(
            texts(&batch).contains(&"{\"old\":2}"),
            "{:?}",
            texts(&batch)
        );
        tailer.commit_cursor().unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(texts(&tailer.poll_batch().await.unwrap()), ["{\"new\":1}"]);
    }

    /// The batch was received but the cursor file cannot be written: the batch is not returned
    /// again, as receiving it again would record its lines twice.
    #[tokio::test]
    async fn a_batch_received_is_not_returned_again_when_the_cursor_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path, b"{\"n\":1}\n").unwrap();
        let blocked = dir.path().join("not-a-dir");
        std::fs::write(&blocked, b"").unwrap();
        let mut tailer = Tailer::new(
            test_cfg(path.clone(), true),
            Some(blocked.join("spool.cursor.json")),
            None,
        );
        assert_eq!(texts(&tailer.poll_batch().await.unwrap()), ["{\"n\":1}"]);
        assert!(tailer.commit_cursor().is_err());
        assert!(tailer.poll_batch().await.unwrap().lines.is_empty());
    }

    /// A cursor file an earlier version wrote is numbered after the newest receipt, and that is
    /// stored before anything is read: when it cannot be, nothing is.
    #[tokio::test]
    async fn nothing_is_read_until_the_position_resumed_from_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path, b"{\"n\":1}\n{\"n\":2}\n").unwrap();
        let (dev, ino) = dev_ino(&std::fs::metadata(&path).unwrap());
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let cursor_path = state.join("spool.cursor.json");
        let unnumbered = serde_json::json!({ "dev": dev, "ino": ino, "offset": 8 });
        std::fs::write(&cursor_path, unnumbered.to_string()).unwrap();
        let receipt = SpoolCursor {
            dev,
            ino,
            offset: 0,
            seq: 9,
            line: None,
        };
        let start = || {
            Tailer::new(
                test_cfg(path.clone(), false),
                Some(cursor_path.clone()),
                Some(receipt),
            )
        };

        crate::util::crash::plan(|_, _| crate::util::crash::Fate::Refused);
        let mut tailer = start();
        let refused = tailer.poll_batch().await;
        crate::util::crash::allow_writes(None);
        assert!(refused.is_err(), "{refused:?}");

        let batch = tailer.poll_batch().await.unwrap();
        assert_eq!(texts(&batch), ["{\"n\":2}"]);
        assert_eq!(batch.lines[0].end.seq, 10);
        let stored: SpoolCursor =
            serde_json::from_slice(&std::fs::read(&cursor_path).unwrap()).unwrap();
        assert_eq!(stored.seq, 9);
    }

    /// A `.draining` file a crash left: read on when reading stood in it, keeping its grace
    /// period; removed unread when reading had moved on to another file, which it does only
    /// once a drain is read to its end; and when it cannot be opened, nothing else is read.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_leftover_drain_is_read_on_removed_or_waited_for_by_where_reading_stood() {
        use std::os::unix::fs::PermissionsExt;
        for case in ["in it", "moved on", "unreadable"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("events.jsonl");
            let drain = draining_path(&path);
            let cursor_path = dir.path().join("spool.cursor.json");
            std::fs::write(&drain, b"{\"d\":1}\n{\"d\":2}\n").unwrap();
            let elsewhere = dir.path().join("events.jsonl.2");
            std::fs::write(&elsewhere, b"").unwrap();
            std::fs::write(&path, b"{\"live\":1}\n").unwrap();
            let (dev, ino) = dev_ino(
                &std::fs::metadata(match case {
                    "moved on" => &elsewhere,
                    _ => &drain,
                })
                .unwrap(),
            );
            let saved = SpoolCursor {
                dev,
                ino,
                offset: if case == "moved on" { 0 } else { 8 },
                seq: 1,
                line: None,
            };
            std::fs::write(&cursor_path, serde_json::to_vec(&saved).unwrap()).unwrap();
            if case == "unreadable" {
                std::fs::set_permissions(&drain, std::fs::Permissions::from_mode(0o000)).unwrap();
            }
            let mut tailer = Tailer::new(test_cfg(path.clone(), false), Some(cursor_path), None)
                .with_reclaim_grace(Duration::from_secs(60));
            let batch = tailer.poll_batch().await;
            match case {
                "in it" => {
                    let batch = batch.unwrap();
                    assert_eq!(texts(&batch), ["{\"d\":2}"]);
                    assert!(batch.drained_reclaim.is_none(), "within its grace period");
                }
                "moved on" => {
                    assert!(!drain.exists());
                    assert_eq!(texts(&batch.unwrap()), ["{\"live\":1}"]);
                }
                _ => {
                    std::fs::set_permissions(&drain, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                    assert!(batch.is_err(), "{batch:?}");
                    assert!(drain.exists());
                    assert_eq!(texts(&tailer.poll_batch().await.unwrap()), ["{\"d\":2}"]);
                }
            }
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
            line: None,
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
            let ends: Vec<SpoolCursor> = batch
                .lines
                .iter()
                .map(|line| SpoolCursor {
                    line: None,
                    ..line.end
                })
                .collect();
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

    /// A line longer than the daemon reads is skipped whole: reading stands before it until it
    /// ends, so a restart in the middle skips it again rather than reading its end as a line,
    /// and after it once it ends.
    #[tokio::test]
    async fn skips_an_oversized_line_whole_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let cursor_path = dir.path().join("spool.cursor.json");
        let mut data = vec![b'a'; MAX_LEFTOVER + 16];
        std::fs::write(&path, &data).unwrap();
        let start = || {
            Tailer::new(
                test_cfg(path.clone(), false),
                Some(cursor_path.clone()),
                None,
            )
        };

        // With no position the spool is tailed from its end: start from its beginning.
        let (dev, ino) = dev_ino(&std::fs::metadata(&path).unwrap());
        std::fs::write(
            &cursor_path,
            serde_json::to_vec(&serde_json::json!({
                "dev": dev,
                "ino": ino,
                "offset": 0,
                "seq": 0,
            }))
            .unwrap(),
        )
        .unwrap();
        let mut tailer = start();
        let b1 = tailer.poll_batch().await.unwrap();
        assert!(b1.lines.is_empty(), "no complete line emitted");
        assert_eq!(tailer.current_cursor().unwrap().offset, 0);
        tailer.commit_cursor().unwrap();

        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(b"tail\n{\"ok\":true}\n").unwrap();
            data.extend_from_slice(b"tail\n");
        }
        // Restarted mid-line: the oversized line is skipped again, its end included.
        let mut tailer = start();
        let b2 = tailer.poll_batch().await.unwrap();
        let texts: Vec<&str> = b2.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, ["{\"ok\":true}"]);
        assert_eq!(b2.lines[0].line_offset, data.len() as u64);
        assert_eq!(b2.lines[0].end.seq, 2, "the skipped line is counted");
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
            line: None,
        };
        std::fs::write(&cursor_path, serde_json::to_vec(&saved).unwrap()).unwrap();

        let mut tailer = Tailer::new(
            test_cfg(path.clone(), false),
            Some(cursor_path.clone()),
            None,
        )
        .with_reclaim_grace(Duration::ZERO);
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
