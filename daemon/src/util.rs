//! Small shared helpers: timestamps, pure-Rust SHA-256, constant-time compare,
//! CSPRNG bytes, and zero-TOCTOU atomic file writes.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// `O_NOFOLLOW` open flag per Unix target, avoiding a direct `libc` dependency.
#[cfg(all(
    unix,
    target_os = "linux",
    any(target_arch = "aarch64", target_arch = "arm", target_arch = "m68k")
))]
pub const O_NOFOLLOW: i32 = 0o100000;

#[cfg(all(
    unix,
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "m68k"))
))]
pub const O_NOFOLLOW: i32 = 0o400000;

#[cfg(all(unix, not(target_os = "linux")))]
pub const O_NOFOLLOW: i32 = 0x0100;

/// Current UTC time as an RFC3339 string (e.g. `2026-06-06T12:00:00.123456Z`).
pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// Current UTC time truncated to the start of the minute as RFC3339 (e.g. `2026-06-06T12:00:00Z`),
/// matching the minute rows in which the control plane keeps rule timings.
pub fn now_minute_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .replace_second(0)
        .and_then(|t| t.replace_nanosecond(0))
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

/// Parse an RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)`) without requiring
/// `time`'s optional `parsing` feature, and truncate it to the start of its UTC minute
/// (e.g. `2026-06-06T12:34:56.789Z` -> `2026-06-06T12:34:00Z`).
pub fn rfc3339_to_minute(ts: &str) -> Option<String> {
    let trimmed = ts.trim();
    if !trimmed.is_ascii() {
        return None;
    }
    let b = trimmed.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i32 = trimmed[0..4].parse().ok()?;
    let month: u8 = trimmed[5..7].parse().ok()?;
    let day: u8 = trimmed[8..10].parse().ok()?;
    let hour: u8 = trimmed[11..13].parse().ok()?;
    let minute: u8 = trimmed[14..16].parse().ok()?;
    let second: u8 = trimmed[17..19].parse().ok()?;
    let mut rest = &trimmed[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &after_dot[digits..];
    }
    let offset = if rest == "Z" || rest == "z" {
        time::UtcOffset::UTC
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
    {
        let sign: i8 = if rest.starts_with('-') { -1 } else { 1 };
        let oh: i8 = rest[1..3].parse().ok()?;
        let om: i8 = rest[4..6].parse().ok()?;
        time::UtcOffset::from_hms(sign * oh, sign * om, 0).ok()?
    } else {
        return None;
    };
    let month = time::Month::try_from(month).ok()?;
    let date = time::Date::from_calendar_date(year, month, day).ok()?;
    let tm = time::Time::from_hms(hour, minute, second).ok()?;
    let dt = OffsetDateTime::new_in_offset(date, tm, offset)
        .to_offset(time::UtcOffset::UTC)
        .replace_second(0)
        .ok()?
        .replace_nanosecond(0)
        .ok()?;
    dt.format(&Rfc3339).ok()
}

/// Epoch milliseconds as an RFC3339 UTC string (`2026-01-01T00:00:00Z`, with a fraction only when
/// the milliseconds are not zero). `None` for a negative value or one beyond year 9999.
pub fn epoch_millis_rfc3339(millis: i64) -> Option<String> {
    if millis < 0 {
        return None;
    }
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// Current effective Unix UID (`geteuid(2)`), without adding a `libc` crate dependency.
#[cfg(unix)]
pub fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` is always safe and cannot fail.
    unsafe { geteuid() }
}

/// Return true when `path` lies inside `/tmp` (or the platform temp dir).
pub fn is_in_tmp(path: &Path) -> bool {
    let temp_dir = std::env::temp_dir();
    path.starts_with("/tmp")
        || path.starts_with("/private/tmp")
        || (!temp_dir.as_os_str().is_empty() && path.starts_with(&temp_dir))
}

/// Default Unix mode for the control file, which every JVM on the host has to read. A daemon that
/// runs as root serves applications of other users, so they may read the file (`0644`): it says how
/// they are protected and holds no secret. Otherwise `0600` inside `/tmp`, where an agent trusts
/// only root and its own user, and `0640` elsewhere, for a JVM of another user in the shared group.
pub fn default_file_mode(path: &Path) -> u32 {
    default_file_mode_of(path, current_euid())
}

pub fn default_file_mode_of(path: &Path, uid: u32) -> u32 {
    match uid {
        0 => 0o644,
        _ if is_in_tmp(path) => 0o600,
        _ => 0o640,
    }
}

/// Parse an octal Unix file mode (e.g. `"0640"` or `"0600"`), rejecting world-writable,
/// executable, or non-owner-rw modes.
pub fn parse_file_mode(raw: &str) -> anyhow::Result<u32> {
    use anyhow::Context;
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if digits.is_empty() {
        anyhow::bail!("invalid control file_mode {raw:?}: empty");
    }
    let mode = u32::from_str_radix(digits, 8)
        .with_context(|| format!("invalid octal control file_mode {raw:?}"))?;
    if mode > 0o777 {
        anyhow::bail!("invalid control file_mode {raw:?}: exceeds 0777");
    }
    if mode & 0o600 != 0o600 {
        anyhow::bail!("invalid control file_mode {raw:?}: owner must have read/write (0600)");
    }
    if mode & 0o022 != 0 {
        anyhow::bail!(
            "invalid control file_mode {raw:?}: refusing group-writable or world-writable mode"
        );
    }
    if mode & 0o111 != 0 {
        anyhow::bail!("invalid control file_mode {raw:?}: refusing executable mode");
    }
    Ok(mode)
}

/// Sibling last-known-good backup path (`<path>.bak`).
pub fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

/// Hard upper bound on control/backup reads from disk (4 MiB) so an oversized file
/// cannot trigger unbounded allocation while still allowing hand-edited >1 MiB control
/// files to parse and report `ControlTooLarge`.
pub const MAX_TRUSTED_CONTROL_READ_BYTES: u64 = 4 * 1024 * 1024;

#[cfg(unix)]
pub fn is_trusted_backup_metadata(uid: u32, mode: u32, expected_euid: u32) -> bool {
    uid == expected_euid && (mode & 0o022) == 0
}

#[cfg(unix)]
pub fn current_egid() -> u32 {
    unsafe extern "C" {
        fn getegid() -> u32;
    }
    unsafe { getegid() }
}

/// `O_NONBLOCK`: opening a FIFO for reading then returns at once, so the file-type check below
/// can refuse it instead of waiting for a writer.
#[cfg(all(unix, target_os = "linux"))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(all(unix, not(target_os = "linux")))]
const O_NONBLOCK: i32 = 0x0004;

/// Read a file the daemon trusts to say what it wrote itself: a control file, its backup, the
/// agent identity or the installation record. `O_NOFOLLOW`, a regular file, owned by the daemon's
/// euid, no group or world write bits, at most `max_bytes`.
pub fn read_trusted_file(path: &Path, max_bytes: u64) -> io::Result<String> {
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
        }
        opts.open(path)?
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-regular control file {}", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let uid = meta.uid();
        let mode = meta.permissions().mode() & 0o777;
        let euid = current_euid();
        if !is_trusted_backup_metadata(uid, mode, euid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing untrusted control file {} (uid={}, expected_euid={}, mode={:04o})",
                    path.display(),
                    uid,
                    euid,
                    mode
                ),
            ));
        }
    }
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)?;
    if (raw.len() as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "control file {} exceeds {} byte safety bound",
                path.display(),
                max_bytes
            ),
        ));
    }
    String::from_utf8(raw).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Read a trusted sibling backup file (`O_NOFOLLOW`, regular file, owned by daemon euid,
/// strictly no group/world write bits, size bounded).
pub fn read_trusted_backup_file(bak: &Path) -> Option<String> {
    match read_trusted_file(bak, MAX_TRUSTED_CONTROL_READ_BYTES) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            tracing::warn!(
                %err,
                path = %bak.display(),
                "ignoring untrusted or unreadable control backup"
            );
            None
        }
    }
}

/// Ensure a directory exists with owner-restricted permissions on Unix (`mode`, e.g. `0o700`).
///
/// Refuses symlinks, non-directories, and directories owned by another UID, and
/// enforces `mode` on the open `O_NOFOLLOW` directory descriptor (`fchmod`).
pub fn ensure_private_dir(path: &Path, mode: u32) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing to use symlink directory {}", path.display()),
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("expected directory at {}", path.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                match std::fs::DirBuilder::new().mode(mode).create(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = mode;
                std::fs::create_dir_all(path)?;
            }
        }
        Err(err) => return Err(err),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)?;
        let meta = dir_fd.metadata()?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("expected directory at {}", path.display()),
            ));
        }
        let euid = current_euid();
        if meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to use directory {} owned by uid {} (expected euid {})",
                    path.display(),
                    meta.uid(),
                    euid
                ),
            ));
        }
        if meta.permissions().mode() & 0o777 != mode {
            dir_fd.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

/// Open an existing regular file for reading without following a trailing symlink (`O_NOFOLLOW`).
pub fn open_read_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW);
    }
    opts.open(path)
}

/// Read a file as UTF-8 without following a trailing symlink.
pub fn read_to_string_nofollow(path: &Path) -> io::Result<String> {
    let mut file = open_read_nofollow(path)?;
    let mut out = String::new();
    file.read_to_string(&mut out)?;
    Ok(out)
}

/// Open a new file exclusively without following symlinks, born with exact `mode` (`fchmod` on the
/// open descriptor counteracts umask masking group bits such as `0640`).
pub fn open_new_nofollow(path: &Path, mode: u32) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.custom_flags(O_NOFOLLOW).mode(mode);
        let file = opts.open(path)?;
        // Apply `fchmod` directly on the open fd so process umask cannot mask requested
        // permission bits (e.g., `0640` group-read under umask `0027` or `0077`).
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        opts.open(path)
    }
}

/// Atomically write `bytes` to `path` with exact Unix `mode` and zero TOCTOU window:
///
/// 1. Refuses if `path` is already a symlink.
/// 2. Creates a random/PID sibling temp file with `O_CREAT | O_EXCL | O_NOFOLLOW` and `mode`,
///    then calls `fchmod` on the open fd so umask cannot mask group bits.
/// 3. Writes `bytes` and calls `sync_all()` on the temp file.
/// 4. Atomically `rename`s the temp file into `path` (unlinking the temp file on any failure).
/// 5. `fsync`s the parent directory so the rename is durable across power loss.
///
/// The error says whether `path` was replaced: readers see the new file once it is renamed into
/// place, whatever becomes of the directory sync.
pub fn atomic_write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ReplaceError> {
    #[cfg(test)]
    crash::fate(path).map_err(ReplaceError::NotReplaced)?;
    let parent = rename_into_place(path, bytes, mode).map_err(ReplaceError::NotReplaced)?;
    #[cfg(test)]
    crash::renamed(path).map_err(ReplaceError::NotDurable)?;
    sync_parent_dir(parent).map_err(ReplaceError::NotDurable)
}

/// Steps 1 to 4 of [`atomic_write_file`]; returns the directory that holds `path`.
fn rename_into_place<'a>(path: &'a Path, bytes: &[u8], mode: u32) -> io::Result<&'a Path> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink {}", path.display()),
        ));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            std::fs::create_dir_all(p)?;
            p
        }
        _ => Path::new("."),
    };

    let base_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let pid = std::process::id();

    let (tmp_path, mut file) = create_sibling_temp(parent, base_name, pid, mode)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(parent)
}

/// How [`atomic_write_file`] failed, by what readers of the path see afterwards.
#[derive(Debug)]
pub enum ReplaceError {
    /// The file at the path is the one that was there before.
    NotReplaced(io::Error),
    /// The new file is in place and read from now on, but syncing its directory failed: a
    /// power loss can still bring the previous file back.
    NotDurable(io::Error),
}

impl ReplaceError {
    pub fn io(&self) -> &io::Error {
        match self {
            Self::NotReplaced(err) | Self::NotDurable(err) => err,
        }
    }
}

impl std::fmt::Display for ReplaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotReplaced(err) => write!(f, "{err}"),
            Self::NotDurable(err) => {
                write!(f, "replaced, but syncing its directory failed: {err}")
            }
        }
    }
}

impl std::error::Error for ReplaceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.io())
    }
}

impl From<ReplaceError> for io::Error {
    fn from(err: ReplaceError) -> Self {
        match err {
            ReplaceError::NotReplaced(err) => err,
            ReplaceError::NotDurable(err) => io::Error::new(
                err.kind(),
                format!("replaced, but syncing its directory failed: {err}"),
            ),
        }
    }
}

/// Lets a test decide the fate of each durable write of one thread: made whole, refused while
/// the process goes on, renamed into place with its directory sync failing, or never made
/// because the process is gone (every write before the cut is on disk whole, none after it
/// happened). A test can also hold a write right after its rename, when the new file is
/// visible and nothing else has happened yet.
#[cfg(test)]
pub(crate) mod crash {
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::path::Path;

    /// What becomes of one durable write.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Fate {
        Made,
        /// It fails before its file is replaced; the process goes on.
        Refused,
        /// Its file is replaced, then syncing the directory fails; the process goes on.
        Unsynced,
        /// The process is gone: neither this write nor any later one happens.
        Crash,
    }

    type Plan = Box<dyn FnMut(&Path, usize) -> Fate>;
    type Hook = Box<dyn FnMut(&Path)>;

    thread_local! {
        static PLAN: RefCell<Option<Plan>> = RefCell::new(None);
        static AFTER_RENAME: RefCell<Option<Hook>> = RefCell::new(None);
        static MADE: Cell<usize> = const { Cell::new(0) };
        static GONE: Cell<bool> = const { Cell::new(false) };
        /// The write under way renames its file into place and then fails to sync.
        static UNSYNCED: Cell<bool> = const { Cell::new(false) };
        static UNSYNCABLE: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
    }

    /// Makes every sync of `dir` on this thread fail from now on (`None`: none fails).
    pub(crate) fn fail_syncs_of(dir: Option<&Path>) {
        UNSYNCABLE.set(dir.map(Path::to_path_buf));
    }

    pub(super) fn syncing(dir: &Path) -> io::Result<()> {
        if UNSYNCABLE.with_borrow(|failing| failing.as_deref() == Some(dir)) {
            return Err(io::Error::other("injected failure syncing the directory"));
        }
        Ok(())
    }

    /// Decides the fate of every durable write on this thread from now on, by its path and its
    /// index among the writes made since the last [`reset_count`].
    pub(crate) fn plan(plan: impl FnMut(&Path, usize) -> Fate + 'static) {
        GONE.set(false);
        PLAN.set(Some(Box::new(plan)));
    }

    /// Admit `writes` more durable writes on this thread and crash at the next; `None` admits all.
    pub(crate) fn allow_writes(writes: Option<usize>) {
        match writes {
            None => {
                GONE.set(false);
                PLAN.set(None);
            }
            Some(writes) => {
                let start = MADE.get();
                plan(move |_, index| {
                    if index < start + writes {
                        Fate::Made
                    } else {
                        Fate::Crash
                    }
                });
            }
        }
    }

    /// Runs `hook` on this thread right after each durable write is renamed into place.
    pub(crate) fn after_rename(hook: Option<impl FnMut(&Path) + 'static>) {
        AFTER_RENAME.set(hook.map(|h| Box::new(h) as Hook));
    }

    /// The durable writes made (whole or not) on this thread since the last [`reset_count`].
    pub(crate) fn writes_made() -> usize {
        MADE.get()
    }

    pub(crate) fn reset_count() {
        MADE.set(0);
    }

    pub(super) fn fate(path: &Path) -> io::Result<()> {
        if GONE.get() {
            return Err(io::Error::other("injected crash: the process is gone"));
        }
        let index = MADE.get();
        let fate =
            PLAN.with_borrow_mut(|plan| plan.as_mut().map_or(Fate::Made, |p| p(path, index)));
        UNSYNCED.set(fate == Fate::Unsynced);
        match fate {
            Fate::Crash => {
                GONE.set(true);
                Err(io::Error::other("injected crash: the process is gone"))
            }
            Fate::Refused => {
                MADE.set(index + 1);
                Err(io::Error::other("injected failure before the rename"))
            }
            Fate::Made | Fate::Unsynced => {
                MADE.set(index + 1);
                Ok(())
            }
        }
    }

    /// A step that is not a write (a rename, a removal) meets the plan as a write does; one
    /// that is to fail its sync is simply made.
    pub(super) fn step(path: &Path) -> io::Result<()> {
        let fate = fate(path);
        UNSYNCED.set(false);
        fate
    }

    pub(super) fn renamed(path: &Path) -> io::Result<()> {
        AFTER_RENAME.with_borrow_mut(|hook| {
            if let Some(hook) = hook.as_mut() {
                hook(path);
            }
        });
        if UNSYNCED.replace(false) {
            return Err(io::Error::other(
                "injected failure syncing the directory after the rename",
            ));
        }
        Ok(())
    }
}

fn create_sibling_temp(
    parent: &Path,
    base_name: &str,
    pid: u32,
    mode: u32,
) -> io::Result<(PathBuf, File)> {
    for _ in 0..8 {
        let suffix = random_hex(8)?;
        let tmp_path = parent.join(format!(".{base_name}.{pid}.{suffix}.tmp"));
        match open_new_nofollow(&tmp_path, mode) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "could not allocate unique temp file in {}",
            parent.display()
        ),
    ))
}

/// Whether something is at `path` (a symlink included): `false` only when nothing is, an error
/// when that cannot be told.
pub(crate) fn exists(path: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// [`ensure_private_dir`], then syncs the directory that holds `path`, whether this call created
/// it or an earlier one did and was stopped before its sync: nothing put in `path` is depended on
/// before its entry survives a power loss.
pub(crate) fn create_private_dir(path: &Path, mode: u32) -> io::Result<()> {
    ensure_private_dir(path, mode)?;
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => sync_parent_dir(parent),
        _ => sync_parent_dir(Path::new(".")),
    }
}

/// Renames `from` to `to`. The caller syncs both directories.
pub(crate) fn move_entry(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(test)]
    crash::step(to)?;
    std::fs::rename(from, to)
}

/// Removes the file or the directory tree at `path`. The caller syncs its directory.
pub(crate) fn remove_entry(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    crash::step(path)?;
    if std::fs::symlink_metadata(path)?.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Fsync `dir` so renames/unlinks inside it are durable.
pub fn sync_parent_dir(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    crash::syncing(dir)?;
    #[cfg(unix)]
    {
        let dir_fd = File::open(dir)?;
        match dir_fd.sync_all() {
            Ok(()) => Ok(()),
            // Some virtual/network filesystems reject fsync on directory fds with EINVAL: entries
            // there are as durable as the filesystem makes them, the one limit accepted here.
            Err(err) if err.kind() == io::ErrorKind::InvalidInput => Ok(()),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
///
/// Fails closed (`ErrorKind::Unsupported`) on non-Unix builds rather than falling back to
/// predictable time/PID entropy for authentication secrets.
pub fn secure_random_bytes(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut urandom = File::open("/dev/urandom")?;
        urandom.read_exact(buf)
    }
    #[cfg(not(unix))]
    {
        let _ = buf;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "OS CSPRNG unavailable for broker secrets on this platform",
        ))
    }
}

/// Return `num_bytes` of OS CSPRNG randomness encoded as lowercase hex (`2 * num_bytes` chars).
pub fn secure_random_hex(num_bytes: usize) -> io::Result<String> {
    let mut raw = vec![0u8; num_bytes];
    secure_random_bytes(&mut raw)?;
    Ok(hex_encode(&raw))
}

/// Encrypt or decrypt `data` using HMAC-SHA256 in big-endian 32-bit counter mode (PRF-CTR).
///
/// MUST only be used with a fresh single-use 256-bit key derived per exchange and paired with
/// Encrypt-then-MAC over the ciphertext and request/response context.
pub fn hmac_ctr_xor(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter: u32 = 0;
    for chunk in data.chunks(32) {
        let ks = hmac_sha256(key, &counter.to_be_bytes());
        for (&b, &k) in chunk.iter().zip(ks.iter()) {
            out.push(b ^ k);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

/// Fill `buf` with random bytes (for non-secret temp-file names; Unix reads `/dev/urandom`).
pub fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut urandom = File::open("/dev/urandom")?;
        urandom.read_exact(buf)
    }
    #[cfg(not(unix))]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let mut filled = 0;
        while filled < buf.len() {
            let mut seed = Vec::with_capacity(32);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            seed.extend_from_slice(&nanos.to_le_bytes());
            seed.extend_from_slice(&std::process::id().to_le_bytes());
            seed.extend_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
            let digest = sha256(&seed);
            let take = (buf.len() - filled).min(digest.len());
            buf[filled..filled + take].copy_from_slice(&digest[..take]);
            filled += take;
        }
        Ok(())
    }
}

/// Return `num_bytes` of OS CSPRNG randomness encoded as lowercase hex (`2 * num_bytes` chars).
pub fn random_hex(num_bytes: usize) -> io::Result<String> {
    let mut raw = vec![0u8; num_bytes];
    random_bytes(&mut raw)?;
    Ok(hex_encode(&raw))
}

/// Lowercase hexadecimal encoding of `bytes`.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Constant-time equality comparison for secrets (bearer tokens).
/// Compares fixed-size SHA-256 digests so neither byte mismatches nor token lengths leak timing.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = sha256(a);
    let db = sha256(b);
    let mut diff = 0u8;
    for (&x, &y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Pure-Rust FIPS 180-4 SHA-256 digest (zero external crates).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |h: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut h, block);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        compress(&mut h, &tail);
        tail = [0u8; 64];
    }
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, &tail);

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Pure-Rust RFC 2104 HMAC-SHA-256 (zero external crates).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for (i, b) in key_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Lowercase hex RFC 2104 HMAC-SHA-256 digest of `msg` keyed by `key`.
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    hex_encode(&hmac_sha256(key, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vectors() {
        // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 Test Case 6 (key > 64 bytes: 131 bytes of 0xaa)
        let long_key = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn constant_time_eq_compares_accurately() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret-token", b"secret"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn random_hex_produces_expected_length_and_entropy() {
        let a = random_hex(32).unwrap();
        let b = random_hex(32).unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    /// The error of a durable write says what readers of the path see: the new file once it was
    /// renamed into place, the old one when the write failed before.
    #[test]
    fn a_failed_write_says_whether_the_file_was_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.json");
        atomic_write_file(&path, b"old", 0o600).unwrap();

        crash::plan(|_, _| crash::Fate::Refused);
        let refused = atomic_write_file(&path, b"new", 0o600).unwrap_err();
        crash::plan(|_, _| crash::Fate::Unsynced);
        let unsynced = atomic_write_file(&path, b"newer", 0o600).unwrap_err();
        crash::allow_writes(None);

        assert!(matches!(refused, ReplaceError::NotReplaced(_)), "{refused}");
        assert!(
            matches!(unsynced, ReplaceError::NotDurable(_)),
            "{unsynced}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"newer");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_file_sets_exact_mode_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("control.json");

        // 0640 group-read bit survives even when process umask would normally mask group bits.
        atomic_write_file(&target, b"{\"mode\":\"block\"}", 0o640).unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        assert_eq!(std::fs::read(&target).unwrap(), b"{\"mode\":\"block\"}");

        // No temp file left behind.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(entries, vec!["control.json"]);

        // Symlink rejection: both read (O_NOFOLLOW) and atomic_write_file refuse a symlink.
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let link = dir.path().join("link.json");
        symlink(&victim, &link).unwrap();

        assert!(
            open_read_nofollow(&link).is_err(),
            "O_NOFOLLOW rejects symlink read"
        );
        assert!(
            open_new_nofollow(&link, 0o600).is_err(),
            "O_CREAT|O_EXCL|O_NOFOLLOW rejects pre-planted symlink"
        );
        assert!(
            atomic_write_file(&link, b"pwned", 0o600).is_err(),
            "atomic_write_file refuses symlink target"
        );
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"untouched",
            "symlink target must never be modified"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_enforces_0700_rejects_symlinks_and_foreign_owners() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();

        // Loose existing dir owned by current user gets tightened to 0700.
        let loose = dir.path().join("state");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&loose, 0o700).unwrap();
        let mode = std::fs::metadata(&loose).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        // Symlink directory is rejected.
        let link = dir.path().join("link-state");
        symlink(&loose, &link).unwrap();
        assert!(ensure_private_dir(&link, 0o700).is_err());

        // When running as non-root, a directory owned by UID 0 (e.g. /tmp) is rejected.
        if current_euid() != 0 {
            let err = ensure_private_dir(Path::new("/tmp"), 0o700).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        }
    }

    #[test]
    fn rfc3339_to_minute_handles_valid_offsets_and_rejects_multibyte_utf8_without_panic() {
        assert_eq!(
            rfc3339_to_minute("2026-06-06T12:34:56.789Z").as_deref(),
            Some("2026-06-06T12:34:00Z")
        );
        assert_eq!(
            rfc3339_to_minute("2026-06-06T14:34:56+02:00").as_deref(),
            Some("2026-06-06T12:34:00Z")
        );
        // Multi-byte UTF-8 crossing byte offsets must return None cleanly, never panic.
        assert_eq!(rfc3339_to_minute("2026-06-06T12:34:éZ"), None);
        assert_eq!(rfc3339_to_minute("2026-06-06T12:34:5😀Z"), None);
    }

    #[test]
    fn hmac_ctr_xor_round_trips_multi_block_payload() {
        let key = sha256(b"test-exchange-key");
        let plain = b"{\"hook\":\"sql\",\"payload\":\"SELECT * FROM users WHERE id=1 OR 1=1\"}";
        let cipher = hmac_ctr_xor(&key, plain);
        assert_eq!(cipher.len(), plain.len());
        assert_ne!(cipher.as_slice(), plain.as_slice());
        assert_eq!(hmac_ctr_xor(&key, &cipher).as_slice(), plain.as_slice());
    }

    #[cfg(unix)]
    #[test]
    fn read_trusted_file_rejects_group_world_writable_and_oversized() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // Make parent group/other traversable (like /var/lib/ohmyrasp 0755) to enforce group-write check.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("control.json");
        std::fs::write(&path, b"{\"mode\":\"block\"}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            read_trusted_file(&path, 1024).unwrap(),
            "{\"mode\":\"block\"}"
        );

        // Group-writable control file in a non-private directory must be rejected before parsing.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let err = read_trusted_file(&path, 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // World-writable control file must always be rejected.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o602)).unwrap();
        let err = read_trusted_file(&path, 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Oversized control file must fail with InvalidData.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = read_trusted_file(&path, 8).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[cfg(unix)]
    #[test]
    fn read_trusted_file_refuses_what_is_not_a_regular_file_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        // No writer ever opens the FIFO: a blocking open would hang the test.
        let err = read_trusted_file(&fifo, 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let err = read_trusted_file(dir.path(), 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
