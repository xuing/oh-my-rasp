//! The JVMs of this host, and whether the agent protects each of them.
//!
//! The daemon only looks: it reads `/proc` and never attaches to a JVM, signals it or starts a
//! program in it.
//!
//! What proves that the agent runs is one of its threads, [`RUNNING`]. It exists from the moment
//! the hooks are on until the JVM exits. The agent's JAR proves nothing: a JVM in which the agent
//! failed to start has it open too. Thread names are open to every user, so a daemon that is not
//! root judges the JVMs of other users as well. What it cannot read there is which files they have
//! open, so for those it knows less about why the agent does not run.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::watch;

use crate::case_export::redact;
use crate::control::Mode;
use crate::util::epoch_millis_rfc3339;

/// The agent's thread that says its hooks are on, as
/// `java-agent/contracts/agent-daemon/running.properties` has it.
const RUNNING: &str = "ohmyrasp-on";
/// How every thread of the agent begins, also where a JDK shortened the name in the middle.
const OURS: &str = "ohmyras";
/// The thread every HotSpot JVM has, where it names its threads.
const VM_THREAD: &str = "VM Thread";
const LOOK_EVERY: Duration = Duration::from_secs(30);
/// A JVM is judged once it is this old, in seconds. One that ends sooner is no alarm.
const SETTLED: i64 = 60;
/// The smallest JVMs have about eight threads, so a process with fewer than this needs no second look.
const FEWEST_THREADS: u64 = 5;
/// The most JVMs one answer lists. The counts are of all.
const MAX_LISTED: usize = 500;
/// The most JVMs one look names in the log.
const MAX_LOGGED: usize = 5;
/// Ticks of `/proc/<pid>/stat` in a second, the same on every architecture the daemon is built for.
const TICKS: i64 = 100;
/// What `/proc/self/ns/pid` names outside any container (`PROC_PID_INIT_INO` of Linux).
const PIDS_OF_THE_HOST: &str = "pid:[4026531836]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    // In the order of the list.
    NotProtected,
    Unknown,
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Running,
    ModeOff,
    NoAgent,
    AgentFailed,
    Starting,
    Stopping,
    Unclear,
    Unreadable,
}

impl Reason {
    fn protection(self) -> Protection {
        match self {
            Self::Running => Protection::Protected,
            Self::ModeOff | Self::NoAgent | Self::AgentFailed => Protection::NotProtected,
            Self::Starting | Self::Stopping | Self::Unclear | Self::Unreadable => {
                Protection::Unknown
            }
        }
    }

    /// What it means and what to do about it, for an operator.
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::Running => ("The agent runs in this JVM.", ""),
            Self::ModeOff => (
                "The agent runs in this JVM, but the mode is off. An agent that follows this daemon \
                 checks nothing now.",
                "Set the mode to monitor or block.",
            ),
            Self::NoAgent => (
                "The agent does not run in this JVM.",
                "Add -javaagent:<path>/ohmyrasp-agent-all.jar to its options and restart it. If it has \
                 that option already, look for ohmyrasp-agent-start-failed in what it wrote to \
                 standard error.",
            ),
            Self::AgentFailed => (
                "This JVM loaded the agent, but the agent does not run: its start failed.",
                "Look for ohmyrasp-agent-start-failed in what the JVM wrote to standard error. The \
                 line gives the reason. Then restart the JVM.",
            ),
            Self::Starting => (
                "This JVM, or the agent in it, has only just started.",
                "Nothing to do. The daemon knows more in a minute.",
            ),
            Self::Stopping => (
                "The agent ran in this JVM and has ended, as it does when the JVM exits.",
                "If the JVM stays, it hangs while it exits: restart it.",
            ),
            Self::Unclear => (
                "The agent has threads in this JVM, but not the one that says its hooks are on.",
                "Look again in a minute. If it stays like this, the agent is from before 0.6.0, or \
                 its start hangs: update the agent and restart the JVM.",
            ),
            Self::Unreadable => (
                "The system does not tell the daemon the names of this JVM's threads, so it cannot \
                 see whether the agent runs.",
                "Ask the JVM: jcmd <pid> VM.system_properties shows ohmyrasp.agent.state=installed \
                 when the agent runs.",
            ),
        }
    }
}

/// Which processes the daemon can see at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sees {
    Host,
    Container,
    OwnUser,
    Nothing,
}

impl Sees {
    fn note(self) -> &'static str {
        match self {
            Self::Host => "",
            Self::Container => {
                "The daemon runs in a container and sees only the processes in it. JVMs outside are \
                 missing here. Start the container with the process numbers of the host \
                 (docker run --pid=host)."
            }
            Self::OwnUser => {
                "The system hides the processes of other users from the daemon (/proc is mounted \
                 with hidepid). Their JVMs are missing here. Run the daemon as root, or in the \
                 group that the gid option of that mount names."
            }
            Self::Nothing => "The daemon finds no processes in /proc, so it can list no JVM.",
        }
    }
}

/// One JVM as the operator sees it.
#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub pid: u32,
    /// Its main class or JAR, or the name of the program that started the JVM.
    pub program: String,
    pub uid: Option<u32>,
    /// The user's name on this host; absent for a process in a container, which has its own names.
    pub user: Option<String>,
    pub started_at: Option<String>,
    /// The first characters of the container's id, when its control group names one.
    pub container: Option<String>,
    /// Its process number inside its container.
    pub container_pid: Option<u32>,
    pub protection: Protection,
    pub reason: Reason,
    pub message: &'static str,
    pub advice: &'static str,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub protected: usize,
    pub not_protected: usize,
    pub unknown: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// When the daemon last looked; absent until it did.
    pub looked_at: Option<String>,
    pub sees: Option<Sees>,
    pub note: &'static str,
    pub counts: Counts,
    /// Those that are not protected first.
    pub jvms: Vec<Entry>,
    /// How many more there are than `jvms` holds.
    pub omitted: usize,
}

pub struct Jvms {
    proc: PathBuf,
    users: PathBuf,
    /// What earlier looks learnt, by process number. A process with few threads is not kept.
    /// Locked for as long as a look takes, so nobody else asks for it.
    known: Mutex<HashMap<u32, Known>>,
    found: Mutex<Found>,
}

/// What the last look found.
#[derive(Default)]
struct Found {
    looked_at: Option<String>,
    sees: Option<Sees>,
    jvms: Vec<Entry>,
}

/// A process that had enough threads to be a JVM.
struct Known {
    /// Its start and its name: another process that gets the same number differs in the first, a
    /// process that starts another program in its place in the second.
    start: i64,
    comm: String,
    /// The fewest threads it had since the daemon last looked for a JVM in it.
    threads: u64,
    jvm: Option<Jvm>,
}

struct Jvm {
    first_seen: i64,
    /// The thread that says that the agent runs, once one did.
    mark: Option<u32>,
    /// The agent was loaded at an earlier look.
    loaded: bool,
    logged: bool,
    /// The command line tells the JVM to load the agent.
    names_agent: bool,
    entry: Entry,
}

impl Jvms {
    pub fn new() -> Self {
        Self::at(Path::new("/proc"), Path::new("/etc/passwd"))
    }

    fn at(proc: &Path, users: &Path) -> Self {
        Self {
            proc: proc.to_path_buf(),
            users: users.to_path_buf(),
            known: Mutex::default(),
            found: Mutex::default(),
        }
    }

    /// Looks at every process once and returns the JVMs that turned out not to be protected.
    ///
    /// Most processes cost one small file. One with enough threads to be a JVM is examined once,
    /// and again only when it grew by as many threads as a JVM has.
    fn look(&self, now: i64) -> Vec<Entry> {
        let sees = self.sees();
        let boot = self.boot();
        let mut known = self.known.lock().expect("jvms mutex");
        let mut before = std::mem::take(&mut *known);
        let mut jvms = Vec::new();
        let mut alarms = Vec::new();
        for pid in self.numbers("") {
            let Some(stat) = self.stat(pid) else {
                continue; // It ended, or the daemon may not see it.
            };
            if stat.threads < FEWEST_THREADS {
                continue;
            }
            let process = match before.remove(&pid) {
                Some(old) if old.start == stat.start && old.comm == stat.comm => {
                    if old.jvm.is_some() || stat.threads < old.threads + FEWEST_THREADS {
                        Known {
                            threads: old.threads.min(stat.threads),
                            ..old
                        }
                    } else {
                        self.examine(pid, stat, now, boot)
                    }
                }
                _ => self.examine(pid, stat, now, boot),
            };
            known.insert(pid, process);
            let process = known.get_mut(&pid).expect("just inserted");
            let Some(jvm) = &mut process.jvm else {
                continue;
            };
            let age = now - boot.map_or(now, |boot| boot + process.start / TICKS);
            let settled = age.max(now - jvm.first_seen) >= SETTLED;
            let Some(reason) = self.judge(pid, jvm, settled) else {
                known.remove(&pid);
                continue;
            };
            jvm.entry.reason = reason;
            let alarm = reason.protection() == Protection::NotProtected;
            if alarm && !jvm.logged {
                alarms.push(jvm.entry.clone());
            }
            jvm.logged = alarm;
            jvms.push(jvm.entry.clone());
        }
        *self.found.lock().expect("jvms mutex") = Found {
            looked_at: epoch_millis_rfc3339(now * 1000),
            sees: Some(sees),
            jvms,
        };
        alarms
    }

    /// What the last look found. With the mode off, an agent that runs protects nothing.
    pub fn report(&self, mode: Mode) -> Report {
        let found = self.found.lock().expect("jvms mutex");
        let mut counts = Counts::default();
        let mut jvms: Vec<Entry> = found
            .jvms
            .iter()
            .map(|jvm| {
                let reason = match jvm.reason {
                    Reason::Running if mode == Mode::Off => Reason::ModeOff,
                    reason => reason,
                };
                let (message, advice) = reason.words();
                Entry {
                    protection: reason.protection(),
                    reason,
                    message,
                    advice,
                    ..jvm.clone()
                }
            })
            .collect();
        for jvm in &jvms {
            match jvm.protection {
                Protection::Protected => counts.protected += 1,
                Protection::NotProtected => counts.not_protected += 1,
                Protection::Unknown => counts.unknown += 1,
            }
        }
        jvms.sort_by_key(|jvm| (jvm.protection, jvm.pid));
        let omitted = jvms.len().saturating_sub(MAX_LISTED);
        jvms.truncate(MAX_LISTED);
        Report {
            looked_at: found.looked_at.clone(),
            sees: found.sees,
            note: found.sees.map_or("", Sees::note),
            counts,
            jvms,
            omitted,
        }
    }

    /// Whether the agent runs in this JVM. `None` when the JVM ended meanwhile.
    fn judge(&self, pid: u32, jvm: &mut Jvm, settled: bool) -> Option<Reason> {
        if let Some(tid) = jvm.mark
            && self.thread(pid, tid).is_some_and(|name| name == RUNNING)
        {
            return Some(Reason::Running);
        }
        let threads = self.threads(pid);
        self.stat(pid)?;
        if let Some((tid, _)) = threads.iter().find(|(_, name)| name == RUNNING) {
            jvm.mark = Some(*tid);
            return Some(Reason::Running);
        }
        if jvm.mark.is_some() {
            return Some(Reason::Stopping);
        }
        if settled && threads.iter().any(|(_, name)| name.starts_with(OURS)) {
            return Some(Reason::Unclear);
        }
        let maps = self.read(pid, "maps");
        let loaded = jvm.names_agent
            || maps
                .as_deref()
                .is_some_and(|maps| files_in(maps).any(|(_, file)| is_agent(file)));
        let since_earlier = std::mem::replace(&mut jvm.loaded, loaded);
        if !settled || (loaded && !since_earlier) {
            return Some(Reason::Starting);
        }
        // An agent leaves its mark where the JVM names its threads or Linux lets a thread do so.
        // Elsewhere only a JVM that never loaded what every Java agent needs is sure to have none.
        let mark_possible = threads.iter().any(|(_, name)| name == VM_THREAD)
            || (!threads.is_empty() && self.proc.join("thread-self").exists());
        let no_java_agent = || {
            maps.as_deref().is_some_and(|maps| {
                !files_in(maps)
                    .any(|(_, file)| without_deleted(file).ends_with("/libinstrument.so"))
            })
        };
        Some(if !mark_possible && !no_java_agent() {
            Reason::Unreadable
        } else if loaded {
            Reason::AgentFailed
        } else {
            Reason::NoAgent
        })
    }

    fn examine(&self, pid: u32, stat: Stat, now: i64, boot: Option<i64>) -> Known {
        let is_jvm = match self.read(pid, "maps") {
            Some(maps) => files_in(&maps).any(|(rights, file)| {
                rights.contains('x') && without_deleted(file).ends_with("/libjvm.so")
            }),
            // The process of another user.
            None => {
                stat.comm == "java" || self.threads(pid).iter().any(|(_, name)| name == VM_THREAD)
            }
        };
        let jvm = is_jvm.then(|| {
            let line = self.read(pid, "cmdline").unwrap_or_default();
            let (program, names_agent) = read_command_line(&line);
            let status = self.read(pid, "status").unwrap_or_default();
            let numbers = |member: &str| -> Vec<u32> {
                let line = status.lines().find_map(|line| line.strip_prefix(member));
                line.unwrap_or_default()
                    .split_whitespace()
                    .filter_map(|number| number.parse().ok())
                    .collect()
            };
            let uid = numbers("Uid:").first().copied();
            let container_pid = numbers("NSpid:").get(1..).and_then(<[u32]>::last).copied();
            let container = container_of(&self.read(pid, "cgroup").unwrap_or_default());
            let on_the_host = container.is_none() && container_pid.is_none();
            let started = boot.map(|boot| boot * 1000 + stat.start * 1000 / TICKS);
            Jvm {
                first_seen: now,
                mark: None,
                loaded: false,
                logged: false,
                names_agent,
                entry: Entry {
                    pid,
                    program: shown(program.as_deref().unwrap_or(&stat.comm)),
                    uid,
                    user: uid
                        .filter(|_| on_the_host)
                        .and_then(|uid| self.user(uid))
                        .map(|name| shown(&name)),
                    started_at: started.and_then(epoch_millis_rfc3339),
                    container,
                    container_pid,
                    protection: Protection::Unknown,
                    reason: Reason::Starting,
                    message: "",
                    advice: "",
                },
            }
        });
        Known {
            start: stat.start,
            comm: stat.comm,
            threads: stat.threads,
            jvm,
        }
    }

    /// Every user may read the start of process 1, unless the system hides processes.
    fn sees(&self) -> Sees {
        if self.numbers("").is_empty() {
            return Sees::Nothing;
        }
        if self.stat(1).is_none() {
            return Sees::OwnUser;
        }
        match std::fs::read_link(self.proc.join("self/ns/pid")) {
            Ok(namespace) if namespace != Path::new(PIDS_OF_THE_HOST) => Sees::Container,
            _ => Sees::Host,
        }
    }

    /// When the host started, in seconds since 1970.
    fn boot(&self) -> Option<i64> {
        let stat = std::fs::read_to_string(self.proc.join("stat")).ok()?;
        let line = stat.lines().find_map(|line| line.strip_prefix("btime "))?;
        line.trim().parse().ok()
    }

    fn user(&self, uid: u32) -> Option<String> {
        let users = std::fs::read_to_string(&self.users).ok()?;
        users.lines().find_map(|line| {
            let mut members = line.split(':');
            let name = members.next()?;
            (members.nth(1)?.parse() == Ok(uid)).then(|| name.to_string())
        })
    }

    /// The entries of a directory whose names are numbers: processes, or threads of one.
    fn numbers(&self, directory: &str) -> Vec<u32> {
        let entries = std::fs::read_dir(self.proc.join(directory));
        entries
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect()
    }

    fn read(&self, pid: u32, file: &str) -> Option<String> {
        let bytes = std::fs::read(self.proc.join(format!("{pid}/{file}"))).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn stat(&self, pid: u32) -> Option<Stat> {
        Stat::parse(&self.read(pid, "stat")?)
    }

    fn thread(&self, pid: u32, tid: u32) -> Option<String> {
        let name = self.read(pid, &format!("task/{tid}/comm"))?;
        Some(name.trim_end_matches('\n').to_string())
    }

    fn threads(&self, pid: u32) -> Vec<(u32, String)> {
        let numbers = self.numbers(&format!("{pid}/task"));
        numbers
            .into_iter()
            .filter_map(|tid| Some((tid, self.thread(pid, tid)?)))
            .collect()
    }
}

/// Looks now and then every [`LOOK_EVERY`], and names in the log each JVM that is not protected.
pub async fn run(jvms: Arc<Jvms>, mut shutdown: watch::Receiver<bool>) {
    let mut told = None;
    while !*shutdown.borrow_and_update() {
        let looking = jvms.clone();
        let look = tokio::task::spawn_blocking(move || looking.look(unix_seconds()));
        let alarms = look.await.unwrap_or_default();
        let sees = jvms.found.lock().expect("jvms mutex").sees;
        if sees != told {
            told = sees;
            if let Some(note) = sees.map(Sees::note).filter(|note| !note.is_empty()) {
                tracing::warn!("the list of JVMs is not complete: {note}");
            }
        }
        for jvm in alarms.iter().take(MAX_LOGGED) {
            let (message, advice) = jvm.reason.words();
            tracing::warn!(
                pid = jvm.pid,
                program = ?jvm.program,
                uid = jvm.uid,
                container = jvm.container,
                "a JVM is not protected: {message} {advice}"
            );
        }
        if alarms.len() > MAX_LOGGED {
            tracing::warn!(
                more = alarms.len() - MAX_LOGGED,
                "more JVMs are not protected; GET /api/jvms lists them"
            );
        }
        tokio::select! {
            () = tokio::time::sleep(LOOK_EVERY) => {}
            closed = shutdown.changed() => if closed.is_err() { return },
        }
    }
}

fn unix_seconds() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs() as i64)
}

/// What the daemon needs of `/proc/<pid>/stat`.
struct Stat {
    comm: String,
    threads: u64,
    /// In [`TICKS`] since the host started.
    start: i64,
}

impl Stat {
    fn parse(line: &str) -> Option<Self> {
        // The name stands in brackets and may itself hold brackets and spaces.
        let (_, rest) = line.split_once('(')?;
        let (comm, rest) = rest.rsplit_once(')')?;
        let mut members = rest.split_whitespace();
        Some(Self {
            comm: comm.to_string(),
            threads: members.nth(17)?.parse().ok()?,
            start: members.nth(1)?.parse().ok()?,
        })
    }
}

/// The files in `/proc/<pid>/maps`, each with the rights of its lines.
fn files_in(maps: &str) -> impl Iterator<Item = (&str, &str)> {
    maps.lines().filter_map(|line| {
        let rights = line.split(' ').nth(1)?;
        Some((rights, &line[line.find('/')?..]))
    })
}

fn without_deleted(file: &str) -> &str {
    file.strip_suffix(" (deleted)").unwrap_or(file)
}

/// The agent's JAR, by its name or the directory it is in.
fn is_agent(file: &str) -> bool {
    let file = without_deleted(file).to_ascii_lowercase();
    file.ends_with(".jar") && file.contains("ohmyrasp")
}

/// The first characters of the container's id, a number of 64 hexadecimal digits.
fn container_of(cgroup: &str) -> Option<String> {
    let mut words = cgroup.split(|c: char| !c.is_ascii_alphanumeric());
    let id = words.rfind(|word| word.len() == 64 && word.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Some(id[..12].to_string())
}

/// The options of `java` whose value is the next argument.
const WITH_VALUE: [&str; 14] = [
    "-cp",
    "-classpath",
    "--class-path",
    "-p",
    "--module-path",
    "--upgrade-module-path",
    "--add-modules",
    "--limit-modules",
    "--add-exports",
    "--add-opens",
    "--add-reads",
    "--patch-module",
    "--enable-native-access",
    "--source",
];

/// The main class, module or JAR that a command line of `java` starts, and whether the line names
/// our agent. Nothing else of the line is kept, because it may hold passwords. So the name is
/// missing whenever it is not certain which argument it is.
fn read_command_line(line: &str) -> (Option<String>, bool) {
    let mut args = line.split('\0');
    let launcher = args.next().unwrap_or_default();
    let mut names_agent = false;
    if launcher.rsplit('/').next() != Some("java") {
        return (None, names_agent);
    }
    while let Some(arg) = args.next() {
        if let Some(agent) = arg.strip_prefix("-javaagent:") {
            names_agent |= is_agent(agent.split('=').next().unwrap_or_default());
        } else if arg == "-jar" {
            let jar = args.next().and_then(|jar| jar.rsplit('/').next());
            return (jar.map(str::to_string), names_agent);
        } else if arg == "-m" || arg == "--module" {
            return (args.next().and_then(class_name), names_agent);
        } else if let Some(module) = arg.strip_prefix("--module=") {
            return (class_name(module), names_agent);
        } else if WITH_VALUE.contains(&arg) {
            args.next();
        } else if arg.starts_with('@') {
            break; // A file with more arguments, perhaps with the class among them.
        } else if !arg.starts_with('-') {
            let source = arg.ends_with(".java").then(|| arg.rsplit('/').next());
            return (class_name(source.flatten().unwrap_or(arg)), names_agent);
        }
    }
    (None, names_agent)
}

fn class_name(text: &str) -> Option<String> {
    let allowed = |c: char| c.is_alphanumeric() || "._$/-".contains(c);
    (!text.is_empty() && text.chars().all(allowed)).then(|| text.to_string())
}

/// A name of somebody else, as the list and the log may show it.
fn shown(name: &str) -> String {
    let plain: String = name.chars().filter(|c| !c.is_control()).collect();
    redact(&plain).chars().take(200).collect()
}

#[cfg(test)]
pub mod tests;
