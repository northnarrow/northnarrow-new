//! Lot 311 (third bug hunt, family F4, and the triage's N6): the kernel's
//! state files read as text that never fails on its encoding.
//!
//! `/proc/<pid>/stat` and `/proc/<pid>/status` carry the process's `comm`
//! byte for byte, and any process sets its own: `prctl(PR_SET_NAME)`, a
//! write to `/proc/self/comm`, or simply the name of the file it executed
//! (`/tmp/$'\xff\xfe'`). `std::fs::read_to_string` refuses such a file
//! (`InvalidData`), and a reader that took the refusal for "no such
//! process" went blind on a process that chose its name: the response's
//! capture reported every kill of it failed (`EIO`) and left it running
//! (lab, ubuntu2404: R001's kill of a system account's exec from `/tmp`).
//! The same holds for a cgroup's name, which a user names in the subtree
//! systemd delegates to it.
//!
//! [`read_state`] reads the bytes and replaces what is not UTF-8 with
//! U+FFFD ([`nn_core::posture::host::state_text`]): the fields the readers
//! parse (the numbers after the `(comm)` field, `Uid:`, a cgroup path of
//! ours) are ASCII and read as before, and a replaced byte never turns a
//! name into an ASCII one another process could hold. Lot 311 moves the
//! response's and the COMBAT ladder's reads onto it.

use std::io;
use std::path::Path;

/// The review of #558 (F7): the most [`read_state`] reads of a file. The
/// largest state files its callers read stay far below it — `/proc/stat`
/// of an 8192-CPU host (about 1 MiB), the mount table of some 80 000
/// mounts, a socket table (`/proc/<pid>/net/tcp`) of some 100 000 sockets
/// — while a regular file of any size bound over one (a sparse tmpfs file)
/// no longer exhausts the agent: a file above it is an error, never cut.
pub const STATE_MAX_BYTES: u64 = 16 << 20;

/// The file at `path` as text, bytes that are not UTF-8 replaced by U+FFFD.
/// Fails only when the file cannot be read.
///
/// The review of #558 (F7): read bounded and without blocking — opened
/// `O_NONBLOCK` (a FIFO bound over the file no longer waits for a writer),
/// a regular file only (procfs, sysfs and cgroupfs files are: a FIFO, a
/// device such as `/dev/zero`, a directory fail as an error), at most
/// [`STATE_MAX_BYTES`] (more fails as an error). The error is the caller's
/// error path as before — never an empty answer.
pub fn read_state<P: AsRef<Path>>(path: P) -> io::Result<String> {
    read_bounded(path.as_ref(), STATE_MAX_BYTES).map(nn_core::posture::host::state_text)
}

/// The bytes of the regular file at `path`, at most `max` ([`read_state`]'s
/// rules with a caller's own bound). Lot 353: a path under `/proc`, `/sys`
/// or the cgroup2 hierarchy is opened beneath the root the agent's start
/// anchored ([`antitamper_bpf::kernel_roots`]): a mount laid over the view
/// since (a FUSE that does not answer) is never walked, one below it is
/// read only when it is the kernel's, within a deadline.
pub fn read_bounded(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    antitamper_bpf::kernel_roots::read(path, max)
}

/// The bytes of an open file, read from its offset: a regular file only
/// (`fstat`), at most `max` — more is an error, never a cut answer.
pub fn read_file_bounded(f: &std::fs::File, max: u64) -> io::Result<Vec<u8>> {
    antitamper_bpf::kernel_roots::read_file_bounded(f, max)
}

/// The re-check of #558 (F7): how long a read of the kernel-state round
/// waits for its answer ([`TimedReader`]). A state file answers in
/// microseconds; a FUSE file bound over one answers when its daemon cares to.
pub const READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// The re-check of #558 (F7): how many reads that did not answer may hold a
/// helper thread at once — past it, a read fails at once, no thread made.
pub const STALLED_MAX: usize = 4;

/// The re-check of #558 (F7): a reader with a deadline. `O_NONBLOCK` does
/// not reach a FUSE file — its `FUSE_OPEN` and `FUSE_READ` wait for the
/// daemon, before any check of the file — so a regular FUSE file bound over
/// a file the kernel-state round reads (`/proc/sys/kernel/tainted`,
/// `/proc/1/stat`, a loader's `/proc/<pid>/stat`) stalled the whole round:
/// the cross-view, the taint read, the CPU watch and the held set's prune.
/// [`TimedReader::run`] runs the read on a helper thread and waits for it
/// at most its deadline: past it the read fails (the helper stays blocked
/// in the kernel until the daemon answers, counted; at most [`STALLED_MAX`]
/// of them, then every read fails at once) and the stall is kept for the
/// round ([`TimedReader::take_stall`]), which the CPU watch takes as a round
/// it cannot judge — [`crate::own_cpus::UNJUDGED_ROUNDS`] of them in a row
/// are signed.
#[derive(Debug)]
pub struct TimedReader {
    deadline: std::time::Duration,
    max: usize,
    in_flight: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Lot 366: the helpers free again, each reused before one is made (the
    /// exec pumps read through one for every exec).
    idle: std::sync::Arc<parking_lot::Mutex<Vec<Helper>>>,
    stall: parking_lot::Mutex<Option<String>>,
}

/// A read handed to a helper: it reads, and gives back how to hand its
/// answer over.
type Job = Box<dyn FnOnce() -> Answer + Send>;

/// A read's answer, handed over once its helper is free again.
type Answer = Box<dyn FnOnce() + Send>;

/// Lot 366: a helper thread's channel. It hands a read over with the
/// helper's own channel, which the helper puts back among the free ones
/// once the read answered — and holds none while it waits for the next: a
/// reader dropped closes them all, and its helpers end.
#[derive(Debug, Clone)]
struct Helper(std::sync::mpsc::SyncSender<(Job, Helper)>);

/// A helper's loop: each read it is handed, then itself free again, then
/// the answer handed over — or, its reader gone, its end. The review of
/// #573 (F3): free before the answer, so a caller that has its answer finds
/// the helper free (none made for its next read, none counted unanswered).
fn helper(
    rx: std::sync::mpsc::Receiver<(Job, Helper)>,
    idle: std::sync::Weak<parking_lot::Mutex<Vec<Helper>>>,
) {
    while let Ok((job, me)) = rx.recv() {
        let answer = job();
        let Some(free) = idle.upgrade() else {
            answer();
            return;
        };
        free.lock().push(me);
        drop(free);
        answer();
    }
}

/// The kernel-state round's reader ([`READ_DEADLINE`], [`STALLED_MAX`]).
pub static ROUND_READER: std::sync::LazyLock<TimedReader> =
    std::sync::LazyLock::new(|| TimedReader::new(READ_DEADLINE, STALLED_MAX));

impl TimedReader {
    /// A reader waiting at most `deadline`, with at most `max` reads
    /// unanswered at once.
    pub fn new(deadline: std::time::Duration, max: usize) -> Self {
        TimedReader {
            deadline,
            max,
            in_flight: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            idle: std::sync::Arc::new(parking_lot::Mutex::new(Vec::new())),
            stall: parking_lot::Mutex::new(None),
        }
    }

    /// `read` (of `what`, in words) on a helper thread — a free one, or a
    /// new one — its answer waited for at most the deadline; `Err(why)` past
    /// it, or at once while `max` earlier reads have not answered — the
    /// stall kept for [`Self::take_stall`].
    pub fn run<T: Send + 'static>(
        &self,
        what: &str,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        self.run_within(what, self.deadline, read)
    }

    /// The review of #573 (F4): [`Self::run`], its answer waited for at most
    /// `wait` (what is left of a caller's deadline).
    pub fn run_within<T: Send + 'static>(
        &self,
        what: &str,
        wait: std::time::Duration,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        use std::sync::atomic::Ordering;
        let busy = self.in_flight.load(Ordering::SeqCst);
        if busy >= self.max {
            return Err(self.stalled(format!(
                "{what}: not read — {busy} earlier reads have not answered (a FUSE file bound \
                 over a state file?)"
            )));
        }
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let in_flight = std::sync::Arc::clone(&self.in_flight);
        let mut job: Option<Job> = Some(Box::new(move || {
            let out = read();
            in_flight.fetch_sub(1, Ordering::SeqCst);
            Box::new(move || {
                let _ = tx.send(out);
            }) as Answer
        }));
        // a free helper first; one gone since is passed over
        while let Some(j) = job.take() {
            let Some(h) = self.idle.lock().pop() else {
                job = Some(j);
                break;
            };
            if let Err(std::sync::mpsc::SendError((back, _))) = h.0.send((j, h.clone())) {
                job = Some(back);
            }
        }
        if let Some(job) = job {
            let (htx, hrx) = std::sync::mpsc::sync_channel(1);
            let h = Helper(htx);
            // the channel holds one: the read waits there for its helper
            let _ = h.0.send((job, h.clone()));
            let idle = std::sync::Arc::downgrade(&self.idle);
            let spawned = std::thread::Builder::new()
                .name("nn-timed-read".into())
                .spawn(move || helper(hrx, idle));
            if let Err(e) = spawned {
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                return Err(self.stalled(format!("{what}: not read — no helper thread ({e})")));
            }
        }
        rx.recv_timeout(wait).map_err(|_| {
            self.stalled(format!(
                "{what} did not answer within {} ms (a FUSE file bound over it?): not read",
                wait.as_millis()
            ))
        })
    }

    /// Lot 366: the helpers free now.
    pub fn free_helpers(&self) -> usize {
        self.idle.lock().len()
    }

    /// `path` as [`read_state`] reads it, within the deadline (a timeout is
    /// `ErrorKind::TimedOut`).
    pub fn read_state(&self, path: impl AsRef<Path>) -> io::Result<String> {
        let path = path.as_ref().to_path_buf();
        let what = path.display().to_string();
        self.run(&what, move || read_state(&path))
            .map_err(|why| io::Error::new(io::ErrorKind::TimedOut, why))?
    }

    /// The first stall since the last call, if any (the round takes it).
    pub fn take_stall(&self) -> Option<String> {
        self.stall.lock().take()
    }

    /// How many reads have not answered.
    pub fn unanswered(&self) -> usize {
        self.in_flight.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn stalled(&self, why: String) -> String {
        tracing::warn!(detail = %why, "kernel state: a read did not answer");
        self.stall.lock().get_or_insert_with(|| why.clone());
        why
    }
}

pub use antitamper_bpf::config_read::Config;

/// Lot 311 (the review of #538, F9, G1): a configuration file a judge reads
/// (a drop-in, an `EnvironmentFile=`) — a regular file only, at most
/// `antitamper_bpf`'s 1 MiB, its bytes made text
/// ([`antitamper_bpf::config_read::read_config`]): a FIFO no longer stalls
/// the judge, nor `/dev/zero` exhausts it, and what the judge cannot read
/// is [`Config::Unjudgeable`] — harmful, never an empty file.
pub fn read_config(path: &Path) -> Config {
    antitamper_bpf::config_read::read_config(path)
}

/// Lot 311 (the review of #538): a condition a part of the agent finds and
/// sees end — a table it cannot read, lines of it it cannot parse, roots the
/// kernel's map refuses. While it holds it is a degradation of `source`
/// (listed by `nn-admin status`, counted against the trust level, signed in
/// the audit chain): reported once, again only when what it says changes;
/// withdrawn when it ends — and signed before that (`degradation::withdraw`
/// signs what the flush has not yet), so a condition shorter than the
/// flush period still leaves its record in the chain.
///
/// The review of #538 (G2): a condition made [`Condition::with_hold`]
/// stands at least that long once reported — one that comes and goes
/// faster (a count a user moves) is one record per hold, not one per look.
#[derive(Debug)]
pub struct Condition {
    source: &'static str,
    holding: Option<String>,
    hold: std::time::Duration,
    since: Option<std::time::Instant>,
    reports: u32,
    /// The review of #573 (F1): its records kept and signed by the next
    /// flush, within its source's own budget of the registry (the re-check
    /// of #573, N2): `Some(budget)`.
    deferred: Option<usize>,
}

impl Condition {
    pub const fn new(source: &'static str) -> Self {
        Self::with_hold(source, std::time::Duration::ZERO)
    }

    /// One that stands at least `hold` once reported.
    pub const fn with_hold(source: &'static str, hold: std::time::Duration) -> Self {
        Condition {
            source,
            holding: None,
            hold,
            since: None,
            reports: 0,
            deferred: None,
        }
    }

    /// The review of #573 (F1): [`Self::with_hold`] for a thread that may
    /// never wait on I/O (an exec pump): its records are kept and signed by
    /// the next flush — never written to the audit log on that thread. The
    /// re-check of #573: within its source's own budget of the registry
    /// (`budget` records of `source` at most, however many other parts
    /// keep: [`crate::boot::degradation::note_kept`], N2), and its end
    /// retires its own record only — not another condition's of the same
    /// source ([`crate::boot::degradation::retire_kept`], N4).
    pub const fn deferred(source: &'static str, hold: std::time::Duration, budget: usize) -> Self {
        let mut c = Self::with_hold(source, hold);
        c.deferred = Some(budget);
        c
    }

    fn report(&self, detail: &str) {
        match self.deferred {
            Some(budget) => {
                crate::boot::degradation::note_kept(self.source, detail, budget);
            }
            None => {
                crate::boot::degradation::report(self.source, detail);
            }
        }
    }

    /// The record `detail` it made withdrawn.
    fn withdraw(&self, detail: &str) {
        if self.deferred.is_some() {
            crate::boot::degradation::retire_kept(self.source, detail);
        } else {
            crate::boot::degradation::withdraw(self.source, &[]);
        }
    }

    /// It holds, as `detail` says.
    pub fn holds(&mut self, detail: String) {
        self.holds_at(detail, std::time::Instant::now());
    }

    /// It holds at `now`, as `detail` says.
    pub fn holds_at(&mut self, detail: String, now: std::time::Instant) {
        if self.holding.as_deref() == Some(detail.as_str()) {
            return;
        }
        if let Some(old) = self.holding.take() {
            self.withdraw(&old);
        }
        tracing::warn!(source = self.source, detail = %detail, "degraded");
        self.report(&detail);
        self.holding = Some(detail);
        self.since = Some(now);
        self.reports = self.reports.saturating_add(1);
    }

    /// It ended: withdrawn (its signed record stays in the chain).
    pub fn ended(&mut self) {
        self.ended_at(std::time::Instant::now());
    }

    /// It ended at `now`: withdrawn — once it has stood its hold.
    pub fn ended_at(&mut self, now: std::time::Instant) {
        if self.holding.is_none()
            || self
                .since
                .is_some_and(|t| now.saturating_duration_since(t) < self.hold)
        {
            return;
        }
        let Some(old) = self.holding.take() else {
            return;
        };
        tracing::info!(source = self.source, "no longer degraded");
        self.withdraw(&old);
    }

    /// It holds now.
    pub fn holding(&self) -> bool {
        self.holding.is_some()
    }

    /// How many times it was reported.
    pub fn reports(&self) -> u32 {
        self.reports
    }
}

/// Lot 311 (F4): the rule of a reader that publishes what it read of the
/// kernel's state (the guarded roots, the slices): when a read fails, what
/// it last published stays in force — never an empty set in its place —
/// and the failure is a [`Condition`] of `source` while the reads fail.
/// The caller publishes on a good read only; this keeps the account.
#[derive(Debug)]
pub struct LastGood {
    what: &'static str,
    unread: Condition,
}

impl LastGood {
    /// A reader of `what` (the file, in words) for the part `source`.
    pub const fn new(source: &'static str, what: &'static str) -> Self {
        LastGood {
            what,
            unread: Condition::new(source),
        }
    }

    /// The degradation's text.
    pub fn detail(&self) -> String {
        format!(
            "{} could not be read: what was last read of it stays in force",
            self.what
        )
    }

    /// A read failed: logged and reported (once while the reads fail).
    pub fn failed(&mut self, e: &io::Error) {
        if !self.unread.holding() {
            tracing::warn!(
                what = self.what,
                error = %e,
                "kernel state unreadable — the last good reading stays in force"
            );
        }
        let detail = self.detail();
        self.unread.holds(detail);
    }

    /// A read succeeded: the degradation is withdrawn.
    pub fn ok(&mut self) {
        self.unread.ended();
    }

    /// The reads fail now.
    pub fn failing(&self) -> bool {
        self.unread.holding()
    }
}

/// Lot 311 (the review of #538, F2): the lines of a mount table that are
/// not in the kernel's shape are a [`Condition`] (`rows`) while there are
/// any — never dropped in silence: their mounts are not judged by the
/// caller (`what`, in words).
pub fn mount_rows(rows: &mut Condition, table: &crate::mountinfo::MountTable, what: &str) {
    match table.malformed.first() {
        None => rows.ended(),
        Some(first) => rows.holds(format!(
            "{} line(s) of the mount table are not in the kernel's shape ({}, line {}{}): \
             {what} does not judge their mounts",
            table.malformed.len(),
            first.why,
            first.line,
            first
                .mount_point
                .as_ref()
                .map(|p| format!(", mount point {}", p.to_string_lossy()))
                .unwrap_or_default()
        )),
    }
}

/// Test doors: a process whose `comm` is not UTF-8.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};

    /// The `comm` the kernel gives a process that executes a file named so.
    pub const NON_UTF8_COMM: &[u8] = b"\xff\xfe";

    /// A shell (`/bin/sh`) run through a symlink named [`NON_UTF8_COMM`]:
    /// the kernel sets its `comm` to the name of the file it executed, so
    /// its `/proc/<pid>/stat` and `status` are not UTF-8 from its first
    /// instruction — what an unprivileged process gets for itself. It loops
    /// on `sleep 1` (one process of that name, alive throughout: a shell
    /// does not dispatch on `argv[0]`, as a multicall coreutils — uutils on
    /// Ubuntu 26.04, the CI's image — does). Killed and reaped on drop; the
    /// symlink's directory removed.
    pub struct NonUtf8Comm {
        pub child: Child,
        dir: PathBuf,
    }

    impl NonUtf8Comm {
        pub fn pid(&self) -> u32 {
            self.child.id()
        }
    }

    impl Drop for NonUtf8Comm {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// A fixture process table's `<root>/<pid>/stat`, `status` and `comm`
    /// for a process whose `comm` is [`NON_UTF8_COMM`], as the kernel writes
    /// them: parent `ppid`, real uid `uid`, start `ticks` (field 22).
    pub fn write_non_utf8_proc(root: &std::path::Path, pid: u32, ppid: u32, uid: u32, ticks: u64) {
        let dir = root.join(pid.to_string());
        antitamper_bpf::kernel_roots::create_dir_all(&dir).expect("fixture dir");
        let mut stat = format!("{pid} (").into_bytes();
        stat.extend_from_slice(NON_UTF8_COMM);
        stat.extend_from_slice(
            format!(") S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {ticks} 0 0\n")
                .as_bytes(),
        );
        antitamper_bpf::kernel_roots::write(dir.join("stat"), stat).expect("fixture stat");
        let mut status = b"Name:\t".to_vec();
        status.extend_from_slice(NON_UTF8_COMM);
        status.extend_from_slice(
            format!(
                "\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nThreads:\t1\n"
            )
            .as_bytes(),
        );
        antitamper_bpf::kernel_roots::write(dir.join("status"), status).expect("fixture status");
        let mut comm = NON_UTF8_COMM.to_vec();
        comm.push(b'\n');
        antitamper_bpf::kernel_roots::write(dir.join("comm"), comm).expect("fixture comm");
    }

    /// Start one, sleeping `secs`, and wait until the kernel shows its
    /// `comm` (the exec done).
    pub fn sleeper_with_non_utf8_comm(secs: u32) -> NonUtf8Comm {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nn-n6-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        antitamper_bpf::kernel_roots::create_dir_all(&dir).expect("n6 dir");
        let link = dir.join(std::ffi::OsStr::from_bytes(NON_UTF8_COMM));
        std::os::unix::fs::symlink("/bin/sh", &link).expect("n6 symlink");
        let child = Command::new(&link)
            .arg("-c")
            .arg(format!(
                "i=0; while [ $i -lt {secs} ]; do sleep 1; i=$((i + 1)); done"
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the n6 sleeper");
        let comm = PathBuf::from(format!("/proc/{}/comm", child.id()));
        for _ in 0..500 {
            if antitamper_bpf::kernel_roots::read_all(&comm)
                .is_ok_and(|c| c.starts_with(NON_UTF8_COMM))
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        NonUtf8Comm { child, dir }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    /// Lot 353 (named, pre-alpha Phase 3 X6): the kernel's state is read
    /// beneath the roots the start anchored — a mount laid over its view
    /// since (a tmpfs over `/sys/fs/cgroup` and over `/proc/sys/kernel`, as
    /// the FUSE that held the agent's threads) is not walked: the reads give
    /// the kernel's files, never the cover's emptiness (rc2 read the cover:
    /// not found). In a user and mount namespace of a child, skipped where
    /// the host refuses one.
    #[test]
    fn a_state_read_is_not_held_by_a_mount_laid_over_its_view() {
        // lot M16: its namespace child forks in a test process of its own
        if !crate::fuse_testing::alone() {
            return;
        }
        let _ = antitamper_bpf::kernel_roots::init();
        let (Ok(controllers), Ok(release)) = (
            std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers"),
            std::fs::read_to_string("/proc/sys/kernel/osrelease"),
        ) else {
            return; // no cgroup2 root here
        };
        // SAFETY: fork; the child mounts in namespaces of its own and _exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // lot M13: a child held (a lock another test's thread held at
            // the fork) ends, failing its test, never holding the run
            // SAFETY: alarm has no preconditions.
            unsafe { libc::alarm(60) };
            let rc = (|| {
                let tmpfs = |target: &std::ffi::CStr| {
                    // SAFETY: NUL-terminated strings, no data.
                    unsafe {
                        libc::mount(
                            c"none".as_ptr(),
                            target.as_ptr(),
                            c"tmpfs".as_ptr(),
                            0,
                            std::ptr::null(),
                        )
                    }
                };
                // SAFETY: the child's own namespaces; no data.
                let refused = unsafe {
                    libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0
                        || libc::mount(
                            std::ptr::null(),
                            c"/".as_ptr(),
                            std::ptr::null(),
                            libc::MS_REC | libc::MS_PRIVATE,
                            std::ptr::null(),
                        ) != 0
                };
                if refused || tmpfs(c"/sys/fs/cgroup") != 0 || tmpfs(c"/proc/sys/kernel") != 0 {
                    return 99;
                }
                if std::fs::read("/proc/sys/kernel/osrelease").is_ok() {
                    return 10; // the covers did not take
                }
                if read_state("/sys/fs/cgroup/cgroup.controllers").ok() != Some(controllers) {
                    return 11;
                }
                if read_state("/proc/sys/kernel/osrelease").ok() != Some(release) {
                    return 12;
                }
                0
            })();
            // SAFETY: _exit in the child.
            unsafe { libc::_exit(rc) };
        }
        let mut status = 0;
        // SAFETY: waiting for our own child.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "child status {status:#x}");
        match libc::WEXITSTATUS(status) {
            0 | 99 => {}
            rc => panic!("the child failed with {rc}"),
        }
    }

    /// N6: the kernel shows such a process's `stat` and `status` with its
    /// `comm` as it is — not UTF-8 — and the reader still reads them.
    #[test]
    fn a_comm_that_is_not_utf8_does_not_blind_the_state_reader() {
        let p = sleeper_with_non_utf8_comm(30);
        let stat = format!("/proc/{}/stat", p.pid());
        let status = format!("/proc/{}/status", p.pid());
        assert!(
            std::fs::read_to_string(&stat).is_err(),
            "the premise: the strict reader refuses the file"
        );
        let text = read_state(&stat).unwrap();
        assert!(
            text.starts_with(&format!("{} (\u{fffd}\u{fffd}) ", p.pid())),
            "{text}"
        );
        let text = read_state(&status).unwrap();
        assert!(text.lines().any(|l| l.starts_with("PPid:")), "{text}");
        assert!(read_state("/proc/nonexistent-n6").is_err());
    }

    /// The review of #558 (F7): a state read never blocks and is bounded —
    /// a FIFO bound over a state file fails at once (it no longer waits
    /// for a writer), a device is not read (`/dev/null` was an empty
    /// answer, `/dev/zero` an endless one), a file above the bound fails
    /// (never cut), the kernel's files read as before.
    #[test]
    fn a_state_read_is_bounded_and_never_blocks() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("stat");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let at = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_state(&at).map_err(|e| e.kind()));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a FIFO's read waited for a writer");
        assert_eq!(got, Err(io::ErrorKind::InvalidInput));
        let e = read_state("/dev/null").expect_err("a device is no state file");
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        assert!(read_state(d.path()).is_err(), "a directory");
        let big = d.path().join("big");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(STATE_MAX_BYTES + 1).unwrap();
        let e = read_state(&big).expect_err("above the bound");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        f.set_len(STATE_MAX_BYTES).unwrap();
        assert_eq!(read_state(&big).unwrap().len() as u64, STATE_MAX_BYTES);
        assert!(read_bounded(&big, 10).is_err(), "a caller's own bound");
        let stat = read_state("/proc/self/stat").unwrap();
        assert!(
            stat.starts_with(&format!("{} (", std::process::id())),
            "{stat}"
        );
        assert!(
            read_state("/proc/nonexistent-f7").is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        );
    }

    /// The re-check of #558 (F7): a FUSE file bound over a state file
    /// stalled the kernel-state round (`O_NONBLOCK` does not reach FUSE's
    /// open and read). Here a FIFO opened for reading without `O_NONBLOCK`
    /// stands for it — the open waits for a writer that never comes, in the
    /// kernel, as FUSE's does for its daemon. The timed read fails at its
    /// deadline, keeps the stall for the round, and past `max` unanswered
    /// reads fails at once without a thread; once the stalled read
    /// answers, reads go through again.
    /// Lot 366, the review of #573 (F3): a helper is free again — back
    /// among the free ones, its read counted down — before its answer is
    /// handed over: with the free helpers' list held while the read answers,
    /// the answer waits for it. Deterministic, where the racing test was not.
    #[test]
    fn a_helper_is_free_again_before_its_answer_is_handed_over() {
        use std::sync::mpsc::channel;
        use std::time::{Duration, Instant};
        let r = std::sync::Arc::new(TimedReader::new(Duration::from_secs(5), 4));
        assert_eq!(r.run("warm", || 0), Ok(0));
        assert_eq!(r.free_helpers(), 1);
        let (started_tx, started_rx) = channel::<()>();
        let (go_tx, go_rx) = channel::<()>();
        let r2 = std::sync::Arc::clone(&r);
        let caller = std::thread::spawn(move || {
            let v = r2.run("test", move || {
                started_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                7
            });
            (v, Instant::now())
        });
        started_rx.recv().unwrap();
        let held = r.idle.lock();
        go_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(r.unanswered(), 0, "counted down as it answered");
        let released = Instant::now();
        drop(held);
        let (v, answered) = caller.join().unwrap();
        assert_eq!(v, Ok(7));
        assert!(answered >= released, "answered before its helper was free");
        assert_eq!(r.free_helpers(), 1, "the one helper, free again");
    }

    #[test]
    fn a_read_that_never_answers_is_bounded_in_time() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("tainted");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let r = TimedReader::new(std::time::Duration::from_millis(200), 1);
        let at = fifo.clone();
        let t0 = std::time::Instant::now();
        let e = r
            .run("the taint mask", move || {
                std::fs::read(&at).map(|b| b.len())
            })
            .expect_err("a read that never answers");
        assert!(t0.elapsed() < std::time::Duration::from_secs(3), "bounded");
        assert!(e.contains("did not answer within 200 ms"), "{e}");
        assert_eq!(r.take_stall().as_deref(), Some(e.as_str()));
        assert_eq!(r.take_stall(), None, "taken once");
        assert_eq!(r.unanswered(), 1, "its helper still waits");
        // the bound reached: no second thread, a failure at once
        let t1 = std::time::Instant::now();
        let e = r.run("the next read", || 1).expect_err("at the bound");
        assert!(t1.elapsed() < std::time::Duration::from_millis(150));
        assert!(e.contains("1 earlier reads have not answered"), "{e}");
        assert!(r.take_stall().is_some());
        // the writer comes: the stalled read answers, the reader reads again
        let w = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
        drop(w);
        for _ in 0..200 {
            if r.unanswered() == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(r.unanswered(), 0);
        assert_eq!(r.run("a read", || 7), Ok(7));
        let stat = r.read_state("/proc/self/stat").unwrap();
        assert!(stat.starts_with(&format!("{} (", std::process::id())));
        assert_eq!(r.take_stall(), None, "answered reads keep no stall");
    }

    /// Lot 311 (F4): a failed read is one degradation of its source while
    /// the reads fail, withdrawn by the next good one.
    #[test]
    fn a_failed_read_is_one_degradation_until_a_good_one() {
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let mut r = LastGood::new("lot311_test_reader", "the test table");
        let has = || {
            crate::boot::degradation::entries()
                .iter()
                .filter(|d| d.source == "lot311_test_reader")
                .count()
        };
        r.ok();
        assert_eq!(has(), 0);
        let e = io::Error::from_raw_os_error(libc::EMFILE);
        r.failed(&e);
        r.failed(&e);
        assert!(r.failing());
        assert_eq!(has(), 1);
        assert!(
            crate::boot::degradation::entries()
                .iter()
                .any(|d| d.source == "lot311_test_reader" && d.detail == r.detail())
        );
        r.ok();
        assert!(!r.failing());
        assert_eq!(has(), 0);
    }

    /// Lot 311 (the review of #538, F2): lines of a mount table that are
    /// not in the kernel's shape are a degradation while there are any —
    /// never dropped in silence — and it ends with them.
    #[test]
    fn unparsed_mount_lines_are_a_degradation_while_they_last() {
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let mut rows = Condition::new("lot311_test_rows");
        let mine = || {
            crate::boot::degradation::entries()
                .into_iter()
                .filter(|d| d.source == "lot311_test_rows")
                .map(|d| d.detail)
                .collect::<Vec<_>>()
        };
        let good = crate::mountinfo::parse(b"30 1 0:5 / /tmp rw - tmpfs tmpfs rw\n");
        mount_rows(&mut rows, &good, "the test");
        assert!(mine().is_empty());
        let odd = crate::mountinfo::parse(
            b"30 1 0:5 / /tmp rw - tmpfs tmpfs rw\n57 1 0:44 / /home/u/mnt rw fuse.x x rw\n",
        );
        mount_rows(&mut rows, &odd, "the test");
        let d = mine();
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(
            d[0].contains("1 line(s)") && d[0].contains("/home/u/mnt"),
            "{d:?}"
        );
        mount_rows(&mut rows, &odd, "the test");
        assert_eq!(mine().len(), 1, "reported once");
        mount_rows(&mut rows, &good, "the test");
        assert!(mine().is_empty(), "withdrawn");
        assert!(!rows.holding());
    }

    /// Lot 366 (the re-check of #573, N4): two deferred conditions of one
    /// source (the reader's shares held, one per pool): the end of one
    /// retires its own record, never the other's, which stays in the status
    /// while it holds. Fails where a deferred end retired every record of
    /// its source (a79a10b9).
    #[test]
    fn a_deferred_condition_s_end_retires_its_own_record_only() {
        use crate::boot::degradation as deg;
        let _g = deg::TEST_LOCK.lock();
        deg::reset_for_tests();
        let _told = deg::KeptTold::new();
        let mut users = Condition::deferred("k366_test_held", std::time::Duration::ZERO, 3);
        let mut root = Condition::deferred("k366_test_held", std::time::Duration::ZERO, 3);
        users.holds("the users' share is held".into());
        root.holds("root's share is held".into());
        users.ended();
        assert!(!users.holding() && root.holding());
        assert_eq!(
            deg::snapshot(),
            vec!["k366_test_held: root's share is held"],
            "root's record stays while it holds"
        );
        root.holds("root's share is held, again".into());
        assert_eq!(
            deg::snapshot(),
            vec!["k366_test_held: root's share is held, again"],
            "a new detail replaces its own"
        );
        drop(_told);
        deg::reset_for_tests();
    }

    /// The review of #538 (G2): a condition with a hold is one report while
    /// it comes and goes within the hold — however often — and is withdrawn
    /// only once it has stood the hold and ended.
    #[test]
    fn a_held_condition_is_one_report_however_often_it_comes_and_goes() {
        let _g = crate::boot::degradation::TEST_LOCK.lock();
        let hold = std::time::Duration::from_secs(300);
        let mut c = Condition::with_hold("lot311_test_held", hold);
        let t0 = std::time::Instant::now();
        let listed = || {
            crate::boot::degradation::entries()
                .into_iter()
                .filter(|d| d.source == "lot311_test_held")
                .count()
        };
        for i in 0..30u64 {
            let at = t0 + std::time::Duration::from_secs(10 * i);
            if i % 2 == 0 {
                c.holds_at("refused".into(), at);
            } else {
                c.ended_at(at);
            }
            assert!(c.holding(), "within the hold: still standing ({i})");
        }
        assert_eq!(c.reports(), 1, "one report for thirty looks");
        assert_eq!(listed(), 1);
        c.ended_at(t0 + hold);
        assert!(!c.holding(), "stood its hold and ended: withdrawn");
        assert_eq!(listed(), 0);
        c.holds_at(
            "refused".into(),
            t0 + hold + std::time::Duration::from_secs(10),
        );
        assert_eq!(c.reports(), 2, "a new hold, a new report");
        c.ended_at(t0 + 2 * hold + std::time::Duration::from_secs(10));
        assert!(!c.holding());
        // without a hold, it ends at once
        let mut plain = Condition::new("lot311_test_held");
        plain.holds_at("x".into(), t0);
        plain.ended_at(t0);
        assert!(!plain.holding());
    }
}
