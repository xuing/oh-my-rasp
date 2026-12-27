//! The daemon's looks at a made-up `/proc`. How real JVMs appear there on JDK 8 to 27 was read
//! from running ones; the names of threads and the lines of `maps` below are theirs.

use std::fs;

use super::*;

const JVM: [&str; 6] = [
    "java",
    "java",
    "VM Thread",
    "Reference Handl",
    "Finalizer",
    "Signal Dispatch",
];
/// A JDK 8 such as 8u171 names no thread.
const OLD_JVM: [&str; 6] = ["java"; 6];
const LIBJVM: &str = "7f1200000000-7f1201000000 r-xp 00001000 fd:00 42                         /opt/jdk/lib/server/libjvm.so\n";
/// Mapped as soon as a JVM loads any Java agent.
const LIBINSTRUMENT: &str = "7f1400000000-7f1400010000 r-xp 00001000 fd:00 44                         /opt/jdk/lib/libinstrument.so\n";
const AGENT_JAR: &str = "7f1300000000-7f1300100000 r--s 00900000 fd:00 43                         /opt/rasp/ohmyrasp-agent-all.jar\n";
/// When the made-up host started, and a time at which a process of `start` 0 is a day old.
const BOOT: i64 = 1_798_000_000;
const NOW: i64 = BOOT + 86_400;

/// The files of a made-up `/proc`. A test cannot take a right away from itself when it runs as
/// root, so what the daemon may not read is a directory here: opening it fails as well.
pub struct Host {
    dir: tempfile::TempDir,
    pub jvms: Jvms,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let proc = dir.path().join("proc");
        fs::create_dir_all(proc.join("self/ns")).unwrap();
        fs::create_dir_all(proc.join("thread-self")).unwrap();
        fs::write(proc.join("stat"), format!("cpu 1 2\nbtime {BOOT}\n")).unwrap();
        let users = dir.path().join("passwd");
        fs::write(
            &users,
            "root:x:0:0:root:/root:/bin/sh\napp:x:1000:1000::/home/app:/bin/sh\n",
        )
        .unwrap();
        let jvms = Jvms::at(&proc, &users);
        let host = Self { dir, jvms };
        host.pids_of(PIDS_OF_THE_HOST);
        host.process(1, "systemd", &["systemd"]);
        host
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join("proc").join(name)
    }

    fn pids_of(&self, namespace: &str) {
        let link = self.path("self/ns/pid");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(namespace, link).unwrap();
    }

    fn file(&self, pid: u32, name: &str, text: &str) {
        let path = self.path(&format!("{pid}/{name}"));
        let _ = fs::remove_dir(&path);
        fs::write(path, text).unwrap();
    }

    fn forbid(&self, pid: u32, name: &str) {
        let path = self.path(&format!("{pid}/{name}"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir_all(&path);
        if name == "task" {
            fs::write(path, "").unwrap();
        } else {
            fs::create_dir(path).unwrap();
        }
    }

    /// A process of the user `app` that is as old as the host.
    fn process(&self, pid: u32, comm: &str, threads: &[&str]) {
        fs::create_dir_all(self.path(&pid.to_string())).unwrap();
        self.stat(pid, comm, threads.len(), 0);
        self.file(
            pid,
            "status",
            &format!("Name:\t{comm}\nUid:\t1000\t1000\t1000\t1000\nNSpid:\t{pid}\n"),
        );
        self.file(pid, "cgroup", "0::/user.slice/user-1000.slice\n");
        self.file(pid, "maps", "");
        self.file(pid, "cmdline", &format!("{comm}\0"));
        self.threads(pid, comm, threads, 0);
    }

    fn stat(&self, pid: u32, comm: &str, threads: usize, start: i64) {
        self.file(
            pid,
            "stat",
            &format!("{pid} ({comm}) S 1 1 1 0 -1 4194560 1 0 0 0 5 5 0 0 20 0 {threads} 0 {start} 9 9 18446744073709551615\n"),
        );
    }

    fn threads(&self, pid: u32, comm: &str, names: &[&str], start: i64) {
        let _ = fs::remove_dir_all(self.path(&format!("{pid}/task")));
        for (tid, name) in (pid..).zip(names) {
            let task = self.path(&format!("{pid}/task/{tid}"));
            fs::create_dir_all(&task).unwrap();
            fs::write(task.join("comm"), format!("{name}\n")).unwrap();
        }
        self.stat(pid, comm, names.len(), start);
    }

    fn jvm(&self, pid: u32, threads: &[&str]) {
        self.process(pid, "java", threads);
        self.file(pid, "maps", LIBJVM);
        self.file(pid, "cmdline", "/opt/jdk/bin/java\0-jar\0/srv/shop.jar\0");
    }

    fn end(&self, pid: u32) {
        fs::remove_dir_all(self.path(&pid.to_string())).unwrap();
    }

    /// What the daemon says after a look at `now`, by process number.
    fn at(&self, now: i64) -> Vec<(u32, Protection, Reason)> {
        self.jvms.look(now);
        self.said()
    }

    fn said(&self) -> Vec<(u32, Protection, Reason)> {
        let report = self.jvms.report();
        let said = report.jvms.iter();
        said.map(|jvm| (jvm.pid, jvm.protection, jvm.reason))
            .collect()
    }

    fn only(&self, now: i64) -> Entry {
        self.jvms.look(now);
        let mut jvms = self.jvms.report().jvms;
        assert_eq!(jvms.len(), 1, "{jvms:?}");
        jvms.remove(0)
    }
}

/// A host with one JVM that the agent protects and one that nothing does, for the console's tests.
pub fn host_after_a_look() -> Host {
    let host = Host::new();
    host.jvm(10, &with(&JVM, &[RUNNING]));
    host.jvm(20, &JVM);
    host.file(
        20,
        "cmdline",
        "java\0-Dkey=hunter2\0-jar\0/srv/shop.jar\0--password=hunter2\0",
    );
    host.jvms.look(NOW);
    host
}

fn with<'a>(threads: &[&'a str], more: &[&'a str]) -> Vec<&'a str> {
    [threads, more].concat()
}

#[test]
fn the_name_of_the_thread_is_the_one_of_the_contract() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../java-agent/contracts/agent-daemon/running.properties");
    let text = fs::read_to_string(file).unwrap();
    let named = text.lines().find_map(|line| line.strip_prefix("thread="));
    assert_eq!(named, Some(RUNNING));
    let named = text.lines().find_map(|line| line.strip_prefix("off="));
    assert_eq!(named, Some(SWITCHED_OFF));
    assert!(RUNNING.starts_with(OURS) && SWITCHED_OFF.starts_with(OURS));
}

#[test]
fn a_jvm_is_protected_when_the_thread_of_the_agent_runs() {
    let host = Host::new();
    host.jvm(10, &with(&JVM, &["ohmyrasp-contro", RUNNING]));
    host.jvm(20, &with(&OLD_JVM, &["java", RUNNING]));
    host.jvm(30, &JVM);
    host.process(40, "postgres", &["postgres"; 9]);
    assert_eq!(
        host.at(NOW),
        [
            (30, Protection::NotProtected, Reason::NoAgent),
            (10, Protection::Protected, Reason::Running),
            (20, Protection::Protected, Reason::Running),
        ]
    );
    let counts = host.jvms.report().counts;
    assert_eq!((counts.protected, counts.not_protected), (2, 1));
}

/// The JAR is open and the command line names it, and still nothing protects the JVM.
#[test]
fn a_jvm_whose_agent_failed_to_start_is_not_protected() {
    let host = Host::new();
    host.jvm(10, &JVM);
    host.file(10, "maps", &format!("{LIBJVM}{LIBINSTRUMENT}{AGENT_JAR}"));
    host.jvm(20, &JVM);
    host.forbid(20, "maps");
    host.file(
        20,
        "cmdline",
        "java\0-javaagent:/opt/rasp/ohmyrasp-agent-all.jar=mode=block\0-jar\0/srv/shop.jar\0",
    );
    // One look may fall into the seconds in which an agent that somebody attached starts.
    let starting = (Protection::Unknown, Reason::Starting);
    assert_eq!(
        host.at(NOW),
        [(10, starting.0, starting.1), (20, starting.0, starting.1)]
    );
    let failed = (Protection::NotProtected, Reason::AgentFailed);
    assert_eq!(
        host.at(NOW + 30),
        [(10, failed.0, failed.1), (20, failed.0, failed.1)]
    );
}

#[test]
fn an_agent_attached_late_protects_from_then_on() {
    let host = Host::new();
    host.jvm(10, &JVM);
    assert_eq!(host.only(NOW).reason, Reason::NoAgent);
    host.file(10, "maps", &format!("{LIBJVM}{LIBINSTRUMENT}{AGENT_JAR}"));
    assert_eq!(host.only(NOW + 30).reason, Reason::Starting);
    host.threads(10, "java", &with(&JVM, &["ohmyrasp-event-"]), 0);
    assert_eq!(host.only(NOW + 60).reason, Reason::Unclear);
    host.threads(10, "java", &with(&JVM, &["ohmyrasp-event-", RUNNING]), 0);
    assert_eq!(host.only(NOW + 90).reason, Reason::Running);
}

/// An application's JAR may lie in a directory of ours, and JDK 8 maps every JAR it reads.
#[test]
fn a_jar_that_no_java_agent_came_from_is_no_failed_agent() {
    let host = Host::new();
    host.jvm(10, &JVM);
    let shop = AGENT_JAR.replace("ohmyrasp-agent-all", "ohmyrasp/demo/shop");
    host.file(10, "maps", &format!("{LIBJVM}{shop}"));
    host.at(NOW);
    assert_eq!(host.only(NOW + 30).reason, Reason::NoAgent);
}

/// An agent from before 0.6.0 has no mark, nor has one that may not write to its own `/proc`.
/// Where the JDK names no thread, nothing tells those from a start that failed.
#[test]
fn an_old_jdk_that_loaded_the_agent_is_not_called_unprotected() {
    let host = Host::new();
    host.jvm(10, &OLD_JVM);
    host.file(10, "maps", &format!("{LIBJVM}{LIBINSTRUMENT}{AGENT_JAR}"));
    host.at(NOW);
    let jvm = host.only(NOW + 30);
    assert_eq!(
        (jvm.protection, jvm.reason),
        (Protection::Unknown, Reason::Unclear)
    );
}

/// JDK 26 shortens a long name in the middle.
#[test]
fn threads_of_an_agent_without_the_mark_prove_nothing() {
    let host = Host::new();
    host.jvm(10, &with(&JVM, &["ohmyras..poller"]));
    host.at(NOW);
    let jvm = host.only(NOW + 30);
    assert_eq!(
        (jvm.protection, jvm.reason),
        (Protection::Unknown, Reason::Unclear)
    );
}

#[test]
fn a_jvm_that_only_just_started_or_soon_ends_is_no_alarm() {
    let host = Host::new();
    host.jvm(10, &JVM);
    host.stat(10, "java", JVM.len(), (NOW - BOOT - 5) * TICKS);
    assert!(host.jvms.look(NOW).is_empty());
    assert_eq!(host.said(), [(10, Protection::Unknown, Reason::Starting)]);
    host.jvm(15, &with(&JVM, &["ohmyrasp-event-"]));
    host.stat(15, "java", JVM.len(), (NOW - BOOT - 5) * TICKS);
    assert_eq!(host.at(NOW)[1], (15, Protection::Unknown, Reason::Starting));
    host.end(15);
    let alarm = host.jvms.look(NOW + 60);
    assert_eq!(alarm.len(), 1, "it is a minute old now");
    host.end(10);
    host.jvm(20, &JVM);
    host.stat(20, "java", JVM.len(), (NOW - BOOT + 80) * TICKS);
    assert!(host.jvms.look(NOW + 90).is_empty());
    host.end(20);
    assert_eq!(host.at(NOW + 120), []);
}

/// The process is old, the JVM in it is not.
#[test]
fn a_jvm_that_starts_in_an_old_process_is_no_alarm_at_once() {
    let host = Host::new();
    host.process(10, "sh", &["sh"]);
    host.at(NOW);
    host.jvm(10, &JVM);
    assert_eq!(host.at(NOW + 30)[0].2, Reason::Starting);
    assert_eq!(host.at(NOW + 90)[0].2, Reason::NoAgent);
}

#[test]
fn a_jvm_is_logged_once() {
    let host = Host::new();
    host.jvm(10, &JVM);
    assert_eq!(host.jvms.look(NOW).len(), 1);
    assert_eq!(host.jvms.look(NOW + 30).len(), 0);
}

#[test]
fn the_list_stays_complete_while_the_daemon_looks_again() {
    let host = Host::new();
    host.jvm(10, &JVM);
    host.jvms.look(NOW);
    std::thread::scope(|threads| {
        let looks = threads.spawn(|| (0..300).for_each(|_| drop(host.jvms.look(NOW))));
        while !looks.is_finished() {
            assert_eq!(host.jvms.report().jvms.len(), 1);
        }
    });
}

#[test]
fn a_jvm_that_exits_is_not_called_unprotected() {
    let host = Host::new();
    host.jvm(10, &with(&JVM, &[RUNNING]));
    host.file(10, "maps", &format!("{LIBJVM}{AGENT_JAR}"));
    assert_eq!(host.only(NOW).reason, Reason::Running);
    host.threads(10, "java", &JVM, 0);
    for later in [30, 60] {
        let jvm = host.only(NOW + later);
        assert_eq!(
            (jvm.protection, jvm.reason),
            (Protection::Unknown, Reason::Stopping)
        );
    }
}

#[test]
fn a_process_number_used_again_is_another_jvm() {
    let host = Host::new();
    host.jvm(10, &with(&JVM, &[RUNNING]));
    assert_eq!(host.only(NOW).reason, Reason::Running);
    host.jvm(10, &JVM);
    host.file(10, "cmdline", "java\0org.example.Other\0");
    host.stat(10, "java", JVM.len(), 100);
    for (later, reason) in [(30, Reason::Starting), (90, Reason::NoAgent)] {
        let jvm = host.only(NOW + later);
        assert_eq!(
            (jvm.reason, jvm.program.as_str()),
            (reason, "org.example.Other")
        );
    }
}

/// The process ends while the daemon looks at it, and another one gets its number.
#[test]
fn two_processes_are_never_taken_for_one() {
    let host = Host::new();
    host.jvm(10, &JVM);
    let line = host.path("10/cmdline");
    fs::remove_file(&line).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&line).status();
    assert!(made.unwrap().success());
    std::thread::scope(|threads| {
        let look = threads.spawn(|| host.at(NOW));
        // Opens once the daemon reads the command line, which is after it read the start.
        let mut pipe = fs::OpenOptions::new().write(true).open(&line).unwrap();
        host.stat(10, "java", JVM.len(), 8_000_000);
        std::io::Write::write_all(&mut pipe, b"java\0Gone\0").unwrap();
        drop(pipe);
        assert_eq!(look.join().unwrap(), []);
    });
}

/// The daemon is not root: `maps` is closed to it, the names of the threads are not.
#[test]
fn the_jvm_of_another_user_is_judged_by_its_threads() {
    let host = Host::new();
    host.jvm(10, &with(&JVM, &[RUNNING]));
    host.jvm(20, &JVM);
    host.jvm(30, &with(&OLD_JVM, &[RUNNING]));
    // Started by another program than java.
    host.process(40, "jsvc", &with(&["jsvc", "jsvc"], &JVM[2..]));
    host.process(50, "postgres", &["postgres"; 9]);
    for pid in [10, 20, 30, 40, 50] {
        host.forbid(pid, "maps");
    }
    assert_eq!(
        host.at(NOW),
        [
            (20, Protection::NotProtected, Reason::NoAgent),
            (40, Protection::NotProtected, Reason::NoAgent),
            (10, Protection::Protected, Reason::Running),
            (30, Protection::Protected, Reason::Running),
        ]
    );
}

#[test]
fn what_the_daemon_cannot_know_is_not_called_unprotected() {
    let host = Host::new();
    // A Linux before 3.17 with a JDK that names no thread.
    fs::remove_dir(host.path("thread-self")).unwrap();
    host.jvm(10, &OLD_JVM);
    host.file(10, "maps", &format!("{LIBJVM}{LIBINSTRUMENT}{AGENT_JAR}"));
    host.jvm(20, &OLD_JVM);
    host.forbid(20, "maps");
    host.jvm(30, &OLD_JVM);
    // Somebody renamed the JAR, or the agent is another one.
    host.jvm(40, &OLD_JVM);
    host.file(40, "maps", &format!("{LIBJVM}{LIBINSTRUMENT}"));
    // The names of the threads are closed as well.
    host.jvm(50, &JVM);
    host.forbid(50, "maps");
    host.forbid(50, "task");
    host.at(NOW);
    assert_eq!(
        host.at(NOW + 30),
        [
            (30, Protection::NotProtected, Reason::NoAgent),
            (10, Protection::Unknown, Reason::Unclear),
            (20, Protection::Unknown, Reason::Unreadable),
            (40, Protection::Unknown, Reason::Unreadable),
            (50, Protection::Unknown, Reason::Unreadable),
        ]
    );
}

#[test]
fn a_process_that_becomes_a_jvm_is_found() {
    let host = Host::new();
    host.process(10, "launcher", &["launcher"; 20]);
    host.process(20, "sh", &["sh"; 9]);
    assert_eq!(host.at(NOW), []);
    // One starts java in its place, the other loads the JVM into itself and has no more threads
    // than before.
    host.jvm(20, &JVM);
    host.threads(10, "launcher", &with(&["launcher"; 14], &JVM), 0);
    host.file(10, "maps", LIBJVM);
    let found = |now| -> Vec<u32> { host.at(now).iter().map(|jvm| jvm.0).collect() };
    assert_eq!(found(NOW + 30), [20]);
    assert_eq!(found(NOW + EXAMINE_AGAIN), [20, 10]);
}

#[test]
fn every_jvm_is_listed() {
    let host = Host::new();
    (1000..1600).for_each(|pid| host.jvm(pid, &JVM));
    assert_eq!(host.at(NOW).len(), 600);
}

#[test]
fn a_jvm_in_a_container_has_both_process_numbers() {
    let id = "d5c3b9a795114394326a4e331e1d0fb696279ce75da81867611c74eff9abf510";
    let host = Host::new();
    host.jvm(10, &JVM);
    host.file(10, "status", "Uid:\t0\t0\t0\t0\nNSpid:\t10\t1\n");
    let group = format!("0::/system.slice/docker-{id}.scope\n");
    host.file(10, "cgroup", &group);
    let jvm = host.only(NOW);
    assert_eq!(jvm.container.as_deref(), Some("d5c3b9a79511"));
    assert_eq!(jvm.container_pid, Some(1));
    assert_eq!(
        (jvm.uid, jvm.user),
        (Some(0), None),
        "root in there is not root here"
    );
    let on_the_host = {
        host.end(10);
        host.jvm(20, &JVM);
        host.only(NOW)
    };
    assert_eq!(on_the_host.user.as_deref(), Some("app"));
    assert_eq!(
        (on_the_host.container, on_the_host.container_pid),
        (None, None)
    );
    assert_eq!(
        on_the_host.started_at.as_deref(),
        epoch_millis_rfc3339(BOOT * 1000).as_deref()
    );
}

#[test]
fn a_jvm_is_named_without_what_its_command_line_may_hide() {
    let named = |line: &str| {
        let host = Host::new();
        host.jvm(10, &JVM);
        host.file(10, "cmdline", &line.replace(' ', "\0"));
        host.only(NOW).program
    };
    for (line, name) in [
        (
            "java -Dkey=hunter2 -jar /srv/shop.jar --password hunter2",
            "shop.jar",
        ),
        (
            "/usr/bin/java -cp /srv/hunter2:/b org.example.Main hunter2",
            "org.example.Main",
        ),
        (
            "java --add-opens a/b=hunter2 -p /m -m shop/org.example.Main hunter2",
            "shop/org.example.Main",
        ),
        (
            "java --module=shop/org.example.Main hunter2",
            "shop/org.example.Main",
        ),
        ("java --source 21 /srv/Tool.java hunter2", "Tool.java"),
        // The class may be in the file, and then what follows is an argument of the program.
        ("java @/srv/options hunter2", "java"),
        ("java -cp @/srv/options hunter2", "java"),
        ("java -jar @/srv/options hunter2", "java"),
        // No name of a class: something went wrong while reading, so nothing of it is shown.
        ("java -cp /a user:hunter2@db", "java"),
        ("java", "java"),
        ("", "java"),
        ("java -jar /srv/password=hunter2.jar", "password=<REDACTED>"),
    ] {
        assert_eq!(named(line), name, "{line}");
    }
}

#[test]
fn the_daemon_says_which_processes_it_does_not_see() {
    let host = Host::new();
    let sees = |host: &Host| {
        host.jvms.look(NOW);
        let report = host.jvms.report();
        let sees = report.sees.unwrap();
        assert_eq!(report.note.is_empty(), sees == Sees::Host);
        sees
    };
    assert_eq!(sees(&host), Sees::Host);
    host.pids_of("pid:[4026532201]");
    assert_eq!(sees(&host), Sees::Container);
    host.forbid(1, "stat");
    assert_eq!(sees(&host), Sees::OwnUser);
    fs::remove_dir_all(host.path("")).unwrap();
    assert_eq!(sees(&host), Sees::Nothing);
}

/// The agent says so itself: its mode need not be the one that this daemon has.
#[test]
fn an_agent_that_is_switched_off_protects_nothing() {
    let host = Host::new();
    host.jvm(10, &with(&JVM, &[SWITCHED_OFF]));
    let off = (10, Protection::NotProtected, Reason::ModeOff);
    assert_eq!(host.at(NOW), [off]);
    host.threads(10, "java", &with(&JVM, &[RUNNING]), 0);
    assert_eq!(host.only(NOW + 30).reason, Reason::Running);
    host.threads(10, "java", &with(&JVM, &[SWITCHED_OFF]), 0);
    assert_eq!(host.at(NOW + 60), [off]);
}
