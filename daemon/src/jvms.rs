//! The JVMs of this host, and whether the agent protects each of them.
//!
//! The daemon only looks: it reads `/proc` and never attaches to a JVM, signals it or starts a
//! program in it.
//!
//! What proves that the agent runs is one of its threads, [`RUNNING`]. It exists from the moment
//! the hooks are on until the JVM exits, and is called [`SWITCHED_OFF`] while the agent's mode is
//! off. The agent's JAR proves nothing: a JVM in which the agent
//! failed to start has it open too. Thread names are open to every user, so a daemon that is not
//! root judges the JVMs of other users as well. What it cannot read there is which files they have
//! open, so for those it knows less about why the agent does not run.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::watch;

use crate::case_export::redact;
use crate::util::epoch_millis_rfc3339;

/// The agent's thread that says its hooks are on, as
/// `java-agent/contracts/agent-daemon/running.properties` has it.
const RUNNING: &str = "ohmyrasp-on";
/// Its name while the agent's mode is off, from the same file.
const SWITCHED_OFF: &str = "ohmyrasp-off";
/// How every thread of the agent begins, also where a JDK shortened the name in the middle.
const OURS: &str = "ohmyras";
/// The thread every HotSpot JVM has, where it names its threads.
const VM_THREAD: &str = "VM Thread";
const LOOK_EVERY: Duration = Duration::from_secs(30);
/// A JVM is judged once it is this old, in seconds. One that ends sooner is no alarm.
const SETTLED: i64 = 60;
/// After so many seconds a process that was no JVM is examined again: it may have loaded one.
const EXAMINE_AGAIN: i64 = 300;
/// The smallest JVMs have about eight threads, so a process with fewer than this needs no second look.
const FEWEST_THREADS: u64 = 5;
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
                "The agent runs in this JVM, but its mode is off, so it checks nothing.",
                "Set the mode to monitor or block: in this daemon, or in the options of the JVM if its \
                 agent does not follow the daemon.",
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
                "This JVM loaded the agent, but nothing says whether its hooks are on.",
                "Look for ohmyrasp-agent-start-failed in what the JVM wrote to standard error. The \
                 line gives the reason. Without it, the agent is from before 0.6.0 or its start \
                 hangs: update the agent and restart the JVM.",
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

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    /// When the daemon last looked; absent until it did.
    pub looked_at: Option<String>,
    pub sees: Option<Sees>,
    pub note: &'static str,
    pub counts: Counts,
    /// Those that are not protected first.
    pub jvms: Vec<Entry>,
}

pub struct Jvms {
    proc: PathBuf,
    users: PathBuf,
    /// What earlier looks learnt, by process number. A process with few threads is not kept.
    /// Locked for as long as a look takes, so nobody else asks for it.
    known: Mutex<HashMap<u32, Known>>,
    found: Mutex<Report>,
}

/// A process that had enough threads to be a JVM.
struct Known {
    /// Its start and its name: another process that gets the same number differs in the first, a
    /// process that starts another program in its place in the second.
    start: i64,
    comm: String,
    /// When the daemon looked for a JVM in it.
    examined: i64,
    jvm: Option<Jvm>,
}

struct Jvm {
    /// When it started. The process may be older than the JVM in it, so this is when the daemon
    /// found the JVM, but for those that were there before the daemon.
    since: i64,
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
    /// Most processes cost one small file. One with enough threads to be a JVM is examined, and
    /// examined again only now and then.
    fn look(&self, now: i64) -> Vec<Entry> {
        let mut report = Report {
            looked_at: epoch_millis_rfc3339(now * 1000),
            sees: Some(self.sees()),
            ..Report::default()
        };
        report.note = report.sees.map_or("", Sees::note);
        let boot = self.boot();
        let first_look = self.report().looked_at.is_none();
        let mut known = self.known.lock().expect("jvms mutex");
        let mut before = std::mem::take(&mut *known);
        let mut alarms = Vec::new();
        for pid in self.numbers("") {
            let Some(stat) = self.stat(pid) else {
                continue; // It ended, or the daemon may not see it.
            };
            if stat.threads < FEWEST_THREADS {
                continue;
            }
            let start = stat.start;
            let mut process = match before.remove(&pid) {
                Some(old)
                    if old.start == start
                        && old.comm == stat.comm
                        && (old.jvm.is_some() || now - old.examined < EXAMINE_AGAIN) =>
                {
                    old
                }
                _ => {
                    let started = boot.filter(|_| first_look);
                    let since = started.map_or(now, |boot| boot + start / TICKS);
                    self.examine(pid, stat, now, since, boot)
                }
            };
            if let Some(jvm) = &mut process.jvm {
                let reason = self.judge(pid, jvm, now - jvm.since >= SETTLED);
                if self.stat(pid).is_none_or(|stat| stat.start != start) {
                    continue; // It ended meanwhile, and its number may be another process already.
                }
                jvm.entry.reason = reason;
                jvm.entry.protection = reason.protection();
                (jvm.entry.message, jvm.entry.advice) = reason.words();
                match jvm.entry.protection {
                    Protection::Protected => report.counts.protected += 1,
                    Protection::NotProtected => report.counts.not_protected += 1,
                    Protection::Unknown => report.counts.unknown += 1,
                }
                let alarm = jvm.entry.protection == Protection::NotProtected;
                if alarm && !jvm.logged {
                    alarms.push(jvm.entry.clone());
                }
                jvm.logged = alarm;
                report.jvms.push(jvm.entry.clone());
            }
            known.insert(pid, process);
        }
        report.jvms.sort_by_key(|jvm| (jvm.protection, jvm.pid));
        *self.found.lock().expect("jvms mutex") = report;
        alarms
    }

    /// What the last look found.
    pub fn report(&self) -> Report {
        self.found.lock().expect("jvms mutex").clone()
    }

    /// Whether the agent runs in this JVM.
    fn judge(&self, pid: u32, jvm: &mut Jvm, settled: bool) -> Reason {
        let said = |name: &str| match name {
            RUNNING => Some(Reason::Running),
            SWITCHED_OFF => Some(Reason::ModeOff),
            _ => None,
        };
        let marked = jvm.mark.and_then(|tid| self.thread(pid, tid));
        if let Some(reason) = marked.and_then(|name| said(&name)) {
            return reason;
        }
        let threads = self.threads(pid);
        for (tid, name) in &threads {
            if let Some(reason) = said(name) {
                jvm.mark = Some(*tid);
                return reason;
            }
        }
        if jvm.mark.is_some() {
            return Reason::Stopping;
        }
        let maps = self.maps(pid);
        let ours = threads.iter().any(|(_, name)| name.starts_with(OURS));
        let loaded = ours
            || jvm.names_agent
            || maps
                .as_ref()
                .is_some_and(|maps| maps.java_agent && maps.our_jar);
        let since_earlier = std::mem::replace(&mut jvm.loaded, loaded);
        if !settled || (loaded && !since_earlier) {
            return Reason::Starting;
        }
        // Where the JVM names its threads, a start that succeeded shows, and one that failed left no
        // thread. Elsewhere the agent names its thread itself, if it is new enough and Linux lets it.
        let named = threads.iter().any(|(_, name)| name == VM_THREAD);
        if ours || (loaded && !named) {
            Reason::Unclear
        } else if loaded {
            Reason::AgentFailed
        } else if named
            || maps.is_some_and(|maps| !maps.java_agent)
            || (!threads.is_empty() && self.proc.join("thread-self").exists())
        {
            Reason::NoAgent
        } else {
            Reason::Unreadable
        }
    }

    fn examine(&self, pid: u32, stat: Stat, now: i64, since: i64, boot: Option<i64>) -> Known {
        let is_jvm = match self.maps(pid) {
            Some(maps) => maps.jvm,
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
                since,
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
            examined: now,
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

    /// `None` when the daemon may not read them.
    fn maps(&self, pid: u32) -> Option<Maps> {
        let file = std::fs::File::open(self.proc.join(format!("{pid}/maps"))).ok()?;
        let mut maps = Maps::default();
        for line in BufReader::new(file).split(b'\n') {
            maps.add(&String::from_utf8_lossy(&line.ok()?));
        }
        Some(maps)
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
        let report = jvms.report();
        if report.sees != told && !report.note.is_empty() {
            tracing::warn!("the list of JVMs is not complete: {}", report.note);
        }
        told = report.sees;
        for jvm in alarms.iter().take(MAX_LOGGED) {
            tracing::warn!(
                pid = jvm.pid,
                program = ?jvm.program,
                uid = jvm.uid,
                container = jvm.container,
                "a JVM is not protected: {} {}",
                jvm.message,
                jvm.advice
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

/// What the daemon needs of `/proc/<pid>/maps`.
#[derive(Default)]
struct Maps {
    jvm: bool,
    /// The JVM loaded what every Java agent needs, ours or another.
    java_agent: bool,
    our_jar: bool,
}

impl Maps {
    fn add(&mut self, line: &str) {
        let Some(path) = line.find('/') else {
            return;
        };
        let file = line[path..].trim_end_matches(" (deleted)");
        let executable = line
            .split(' ')
            .nth(1)
            .is_some_and(|rights| rights.contains('x'));
        self.jvm |= executable && file.ends_with("/libjvm.so");
        self.java_agent |= file.ends_with("/libinstrument.so");
        self.our_jar |= is_agent(file);
    }
}

/// The agent's JAR, by its name or the directory it is in.
fn is_agent(file: &str) -> bool {
    let file = file.to_ascii_lowercase();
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
    // `java` puts the content of a file in the place of @file, also where a value belongs. What
    // follows may then be an argument of the program.
    let mut args = args.take_while(|arg| !arg.starts_with('@'));
    while let Some(arg) = args.next() {
        let program = if let Some(agent) = arg.strip_prefix("-javaagent:") {
            names_agent |= is_agent(agent.split('=').next().unwrap_or_default());
            continue;
        } else if arg == "-jar" {
            let jar = args.next().and_then(|jar| jar.rsplit('/').next());
            jar.map(str::to_string)
        } else if arg == "-m" || arg == "--module" {
            args.next().and_then(class_name)
        } else if let Some(module) = arg.strip_prefix("--module=") {
            class_name(module)
        } else if WITH_VALUE.contains(&arg) {
            args.next();
            continue;
        } else if arg.starts_with('-') {
            continue;
        } else {
            let source = arg.ends_with(".java").then(|| arg.rsplit('/').next());
            class_name(source.flatten().unwrap_or(arg))
        };
        return (program, names_agent);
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
