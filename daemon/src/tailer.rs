//! Crash-safe, rotation-aware spool tailer.
//!
//! Follows the agent's NDJSON event file by polling an open `File` descriptor,
//! tracking `(dev, ino, offset)` via `MetadataExt` and reading in bounded
//! `64 KiB` chunks (capped at `4 MiB` per poll). Line scanning runs in `O(N)`
//! with a single trailing `drain(..consumed)`.
//!
//! Cursor persistence (`<buffer_dir>/spool.cursor.json`, `0600`) is driven by an
//! explicit [`Tailer::commit_cursor`] hook so the caller commits cursor state
//! only *after* downstream WAL persistence succeeds.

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
}

/// One complete line read from the spool alongside its source coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailLine {
    pub dev: u64,
    pub ino: u64,
    /// Byte offset where this line begins in `(dev, ino)`.
    pub line_offset: u64,
    pub text: String,
}

/// Result of one [`Tailer::poll_batch`] cycle.
#[derive(Debug, Default)]
pub struct PollBatch {
    pub lines: Vec<TailLine>,
    /// True when the `4 MiB` per-poll budget was exhausted and more bytes may
    /// still be readable immediately without sleeping for `poll_interval_ms`.
    pub has_more: bool,
    /// Set when an opt-in spool reclamation finished draining its `.draining`
    /// file; the caller should unlink it via [`Tailer::finalize_reclaim`] only
    /// *after* committing downstream WAL + cursor state.
    pub drained_reclaim: Option<PathBuf>,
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
    initialized: bool,
    last_committed: Option<SpoolCursor>,
    draining: Option<DrainingReclaim>,
    reclaim_grace: Duration,
    read_buf: Vec<u8>,
}

impl Tailer {
    pub fn new(cfg: SpoolConfig, cursor_path: Option<PathBuf>) -> Self {
        Self {
            cfg,
            cursor_path,
            active: None,
            leftover: Vec::new(),
            dropping_oversized: false,
            saved_cursor: None,
            initialized: false,
            last_committed: None,
            draining: None,
            reclaim_grace: DEFAULT_RECLAIM_GRACE,
            read_buf: vec![0u8; CHUNK_SIZE],
        }
    }

    #[cfg(test)]
    pub fn with_reclaim_grace(mut self, grace: Duration) -> Self {
        self.reclaim_grace = grace;
        self
    }

    /// Current in-memory committed cursor (end of the last complete line read).
    pub fn current_cursor(&self) -> Option<SpoolCursor> {
        self.active.as_ref().map(|a| SpoolCursor {
            dev: a.dev,
            ino: a.ino,
            offset: a.committed_offset,
        })
    }

    /// Atomically persist the current `(dev, ino, offset)` cursor (`0600`).
    /// Call this only *after* all lines from the latest [`PollBatch`] have been
    /// durably appended to the downstream WAL outbox.
    pub fn commit_cursor(&mut self) -> io::Result<()> {
        let Some(cursor_path) = &self.cursor_path else {
            return Ok(());
        };
        let Some(cursor) = self.current_cursor() else {
            return Ok(());
        };
        if self.last_committed == Some(cursor) {
            return Ok(());
        }
        if let Some(parent) = cursor_path.parent()
            && !parent.as_os_str().is_empty()
        {
            crate::util::ensure_private_dir(parent, 0o700)?;
        }
        let json = serde_json::to_vec(&cursor).map_err(io::Error::other)?;
        crate::util::atomic_write_file(cursor_path, &json, 0o600)?;
        self.last_committed = Some(cursor);
        Ok(())
    }

    /// Unlink a finished `.draining` file once its lines and cursor have been
    /// durably committed.
    pub fn finalize_reclaim(&self, path: &Path) {
        match std::fs::remove_file(path) {
            Ok(()) => tracing::info!(path = %path.display(), "reclaimed drained spool file"),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(%err, path = %path.display(), "failed to unlink drained spool file");
            }
        }
    }

    /// Perform one bounded poll (at most `4 MiB` in `64 KiB` chunks), returning
    /// every complete line discovered. Does not persist the cursor automatically.
    pub async fn poll_batch(&mut self) -> io::Result<PollBatch> {
        if !self.initialized {
            self.init_active().await?;
        }

        let mut lines = Vec::new();
        let mut budget = MAX_BYTES_PER_POLL;
        let mut drained_reclaim = None;

        // 1. If an opt-in spool reclamation is draining, keep reading the old
        //    inode until both EOF and the grace deadline are reached.
        if self.draining.is_some() {
            let hit_eof = self.read_from_active(&mut budget, &mut lines).await?;
            let ready = self
                .draining
                .as_ref()
                .is_some_and(|d| hit_eof && Instant::now() >= d.deadline);
            if ready {
                let finished = self.draining.take().expect("draining present");
                drained_reclaim = Some(finished.path);
                self.reset_active();
                // If the agent already opened a fresh spool at cfg.path, attach
                // to it at offset 0 and consume any remaining poll budget.
                if self.try_open_at_zero().await? && budget > 0 {
                    let _ = self.read_from_active(&mut budget, &mut lines).await?;
                }
            }
            return Ok(PollBatch {
                lines,
                has_more: budget == 0,
                drained_reclaim,
            });
        }

        // 2. If no file is open yet (spool did not exist at startup), check if
        //    it has appeared now.
        if self.active.is_none() {
            if !self.try_open_late().await? {
                return Ok(PollBatch::default());
            }
            let _ = self.read_from_active(&mut budget, &mut lines).await?;
            return Ok(PollBatch {
                lines,
                has_more: budget == 0,
                drained_reclaim: None,
            });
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
                    // completely before switching to the new inode at offset 0.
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
                        if self.try_open_at_zero().await? && budget > 0 {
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

        Ok(PollBatch {
            lines,
            has_more: budget == 0,
            drained_reclaim,
        })
    }

    async fn init_active(&mut self) -> io::Result<()> {
        self.initialized = true;
        self.saved_cursor = self.load_cursor();
        self.last_committed = self.saved_cursor;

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
        let target = draining_path(&self.cfg.path);
        match tokio::fs::rename(&self.cfg.path, &target).await {
            Ok(()) => {
                let bytes = self.active.as_ref().map_or(0, |a| a.read_offset);
                tracing::info!(
                    path = %self.cfg.path.display(),
                    draining = %target.display(),
                    bytes,
                    "spool exceeded max_bytes; renamed for drain-and-unlink reclamation"
                );
                self.draining = Some(DrainingReclaim {
                    path: target,
                    deadline: Instant::now() + self.reclaim_grace,
                });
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
            consume_bytes(
                &self.read_buf[..n],
                active.dev,
                active.ino,
                &mut active.committed_offset,
                &mut self.leftover,
                &mut self.dropping_oversized,
                lines,
            );
        }
        Ok(false)
    }

    fn load_cursor(&self) -> Option<SpoolCursor> {
        let path = self.cursor_path.as_ref()?;
        match crate::util::read_to_string_nofollow(path) {
            Ok(text) => match serde_json::from_str::<SpoolCursor>(&text) {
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
/// drained reclaim file) only when `on_batch` succeeds.
pub async fn run<F>(
    cfg: SpoolConfig,
    cursor_path: Option<PathBuf>,
    mut shutdown: watch::Receiver<bool>,
    mut on_batch: F,
) where
    F: FnMut(&[TailLine]) -> bool,
{
    let poll = Duration::from_millis(cfg.poll_interval_ms.max(20));
    let mut tailer = Tailer::new(cfg, cursor_path);

    loop {
        if *shutdown.borrow() {
            break;
        }
        let mut has_more = false;
        match tailer.poll_batch().await {
            Ok(batch) => {
                has_more = batch.has_more;
                let ok = if batch.lines.is_empty() {
                    true
                } else {
                    on_batch(&batch.lines)
                };
                if ok {
                    if let Err(err) = tailer.commit_cursor() {
                        tracing::warn!(%err, "failed to persist spool cursor");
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
            run(cfg, None, rx, move |lines| {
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
            run(cfg, None, rx, move |lines| {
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

        // First run: reads 2 complete lines + buffers trailing partial line.
        let mut t1 = Tailer::new(test_cfg(path.clone(), true), Some(cursor_path.clone()));
        let b1 = t1.poll_batch().await.unwrap();
        let texts1: Vec<&str> = b1.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts1, vec!["{\"seq\":1}", "{\"seq\":2}"]);
        assert_eq!(b1.lines[0].line_offset, 0);
        assert_eq!(b1.lines[1].line_offset, 10);

        // Cursor file MUST NOT exist before explicit commit_cursor().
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

        // Persisted offset must stop at byte 20 (end of line 2), NOT include
        // the uncommitted partial line 3.
        let saved: SpoolCursor =
            serde_json::from_str(&std::fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert_eq!(saved.offset, 20);
        drop(t1);

        // Simulate daemon downtime: agent completes line 3 and appends line 4.
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            f.write_all(b"}\n{\"seq\":4}\n").unwrap();
        }

        // Restart with from_start = false: resumes from persisted cursor and
        // delivers lines 3 and 4 without duplicating lines 1 and 2.
        let mut t2 = Tailer::new(test_cfg(path.clone(), false), Some(cursor_path.clone()));
        let b2 = t2.poll_batch().await.unwrap();
        let texts2: Vec<&str> = b2.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts2, vec!["{\"seq\":3}", "{\"seq\":4}"]);
        assert_eq!(b2.lines[0].line_offset, 20);
        assert_eq!(b2.lines[1].line_offset, 30);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detects_rotation_when_new_file_is_larger_than_offset_and_drains_old_fd() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let rotated = dir.path().join("events.jsonl.1");
        let cursor_path = dir.path().join("spool.cursor.json");

        std::fs::write(&path, b"{\"n\":1}\n").unwrap();
        let mut tailer = Tailer::new(test_cfg(path.clone(), true), Some(cursor_path.clone()));
        let b1 = tailer.poll_batch().await.unwrap();
        assert_eq!(b1.lines.len(), 1);
        assert_eq!(b1.lines[0].text, "{\"n\":1}");
        tailer.commit_cursor().unwrap();
        let old_cursor = tailer.current_cursor().unwrap();
        assert_eq!(old_cursor.offset, 8);

        // Rotate: move old file aside, append a late line to the old inode,
        // and create a new inode at `path` whose length is MUCH LARGER than
        // old_cursor.offset (so a `len < offset` check would miss it completely!).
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

    #[tokio::test]
    async fn resets_offset_on_in_place_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path, b"{\"a\":1}\n{\"b\":2}\n").unwrap();

        let mut tailer = Tailer::new(test_cfg(path.clone(), true), None);
        let b1 = tailer.poll_batch().await.unwrap();
        assert_eq!(
            b1.lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            vec!["{\"a\":1}", "{\"b\":2}"]
        );
        assert_eq!(tailer.current_cursor().unwrap().offset, 16);

        // Truncate the same inode in place (like copytruncate).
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

        let mut tailer = Tailer::new(test_cfg(path.clone(), true), None);
        let b1 = tailer.poll_batch().await.unwrap();
        assert!(b1.lines.is_empty(), "no complete line emitted");
        assert_eq!(tailer.current_cursor().unwrap().offset, data.len() as u64);

        // Finishing the oversized line with a newline + appending a valid line
        // recovers cleanly.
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

        // Write > 10 MiB of lines (100 bytes per line x 110_000 lines = 11 MB).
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

        let mut tailer = Tailer::new(test_cfg(path.clone(), true), None);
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
        let mut no_rot = Tailer::new(no_rot_cfg, None);
        let _ = no_rot.poll_batch().await.unwrap();
        assert!(path.exists());
        assert!(!draining_path(&path).exists());

        // With rotate = true, exceeding max_bytes renames -> drains late writes ->
        // switches to new inode -> caller unlinks after commit_cursor().
        let mut rot_cfg = test_cfg(path.clone(), true);
        rot_cfg.rotate = true;
        rot_cfg.max_bytes = 32;
        let mut tailer = Tailer::new(rot_cfg, Some(cursor_path.clone()))
            .with_reclaim_grace(Duration::from_millis(25));

        let b1 = tailer.poll_batch().await.unwrap();
        assert_eq!(b1.lines.len(), 1);
        let drain_file = draining_path(&path);
        assert!(drain_file.exists(), "spool renamed to .draining");
        assert!(!path.exists(), "original spool path freed for next batch");
        assert!(b1.drained_reclaim.is_none());

        // In-flight append to old inode + fresh append creating a new spool file.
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
        assert_eq!(reclaim, drain_file);
        assert!(
            drain_file.exists(),
            ".draining stays until caller commits cursor and calls finalize_reclaim"
        );

        tailer.commit_cursor().unwrap();
        tailer.finalize_reclaim(&reclaim);
        assert!(!drain_file.exists(), ".draining unlinked after commit");
    }
}
