//! Lot 353 (re-check 2 of #563): the tests' file systems that do not
//! answer — the shapes three reviews of #563 found the agent's critical
//! threads held on, one at a time: a FUSE mounted in a user and mount
//! namespace of the test's own, whose daemon answers `INIT` and the first
//! `answered` lookups (`ENOENT`) and holds every request after them (a
//! "smart" FUSE: the bounded look of the admin socket's watch answered, the
//! rebind behind it held). The tests' only (`cfg(test)` or the `test-util`
//! feature the agent's tests enable): no build of the binaries has it.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Lot M16: the variable that marks the test binary run again for one test
/// alone ([`alone`]); its value is that test's name.
pub const ALONE_ENV: &str = "NN_TEST_ALONE";

/// Lot M16: how long a test run alone may take before it is killed and
/// fails (its namespace child is bounded on its own, at 60 s).
const ALONE_WITHIN: Duration = Duration::from_secs(180);

/// Lot M16: the line a test run alone hands its namespace outcome back on
/// ([`answers_beside_a_held_fuse`]).
const OUTCOME: &str = "nn-test-alone-outcome: ";

/// Lot M16: whether this test runs in a test process of its own. On the
/// harness's thread the test binary is run again for this test alone
/// (`--exact`, one test thread), its outcome asserted — its output shown
/// when it failed, held or did not run — and the answer is `false`: the
/// caller returns. In that process the answer is `true`: the caller runs
/// the test.
///
/// Why (`open_sensor::a_fuse_over_proc_does_not_hold_the_rule_refresh`'s
/// child died of SIGSEGV now and then, in the parallel harness only): a
/// child forked from the harness gets every other test's thread as it was
/// at the fork, without the thread. A waiter parked on a parking_lot lock
/// or condvar (tokio's runtimes park there) stays queued in parking_lot's
/// process-wide table, its record in its own thread's stack. In the child
/// glibc recycles those stacks, and unmaps them past its 40 MiB cache, as
/// soon as the child makes and ends a thread. The child's next park in
/// that queue then wrote through the stale record into an unmapped stack.
/// The child of a process of its own inherits only its test's threads.
pub fn alone() -> bool {
    let test = this_test();
    if is_alone_for(&test) {
        return true;
    }
    run_alone(&test, ALONE_WITHIN);
    false
}

/// Lot M16: every namespace helper's first check — a namespace child is
/// forked only in a test process of its own ([`alone`]).
pub fn assert_alone() {
    assert!(
        std::env::var_os(ALONE_ENV).is_some(),
        "a namespace child is forked only in a test process of its own: call \
         `fuse_testing::alone()` at the start of this test (a fork of the harness \
         inherits the other tests' parked waiters, lot M16)"
    );
}

/// The test running on this thread: libtest names a test's thread after
/// the test.
fn this_test() -> String {
    match std::thread::current().name() {
        Some(name) if name != "main" => name.to_string(),
        _ => panic!("alone(): call it on the test's own thread (it is named after the test)"),
    }
}

/// Whether this process is the test binary run again for `test` alone. A
/// process run alone for another test refuses (never runs it again).
fn is_alone_for(test: &str) -> bool {
    match std::env::var_os(ALONE_ENV) {
        None => false,
        Some(v) if v == test => true,
        Some(v) => panic!("run alone for {v:?}, not for {test}"),
    }
}

/// `test` run alone, within `within`; its output (standard output and
/// error). Panics when it failed, did not end in time (it is killed), or
/// ran no test. Its options are libtest's, of this test binary. (The
/// module's gate said again on the item: the repository's ratchets read a
/// file alone, and know a test item by its own attribute.)
#[cfg(any(test, feature = "test-util"))]
fn run_alone(test: &str, within: Duration) -> String {
    use std::io::Seek;
    let exe = std::env::current_exe().expect("this test binary");
    // the output in a memory file: a pipe that a process the test left
    // behind held open would hold the read
    // SAFETY: a NUL-terminated name; the descriptor is new and ours.
    let fd = unsafe { libc::memfd_create(c"nn-test-alone".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
    // SAFETY: the descriptor memfd_create just made, owned here alone.
    let mut out = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
    let mut child = std::process::Command::new(exe)
        .args([
            test,
            "--exact",
            "--include-ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(ALONE_ENV, test)
        .stdin(std::process::Stdio::null())
        .stdout(out.try_clone().expect("the output file"))
        .stderr(out.try_clone().expect("the output file"))
        .spawn()
        .expect("run this test binary again");
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().expect("wait for the test run alone") {
            break Some(s);
        }
        if started.elapsed() > within {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut bytes = Vec::new();
    out.rewind().expect("the output file");
    out.read_to_end(&mut bytes).expect("the output file");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    match status {
        None => panic!("{test}, run alone, did not end within {within:?} (killed):\n{text}"),
        Some(s) => assert!(
            s.success() && text.contains("test result: ok. 1 passed;"),
            "{test}, run alone: {s}\n{text}"
        ),
    }
    text
}

/// Lot M16: for a helper that is a test's whole namespace part
/// ([`answers_beside_a_held_fuse`]): on the harness's thread, the test run
/// alone ([`alone`]) and the outcome it had there (`Some`); in the process
/// run alone, `None` — the helper runs, then hands its outcome back
/// ([`hand_back`]).
fn relayed_alone() -> Option<Option<i32>> {
    let test = this_test();
    if is_alone_for(&test) {
        return None;
    }
    let text = run_alone(&test, ALONE_WITHIN);
    let outcome = text
        .lines()
        .rev()
        .find_map(|l| l.split_once(OUTCOME).map(|(_, o)| o.trim().to_string()))
        .unwrap_or_else(|| panic!("{test}, run alone, handed no outcome back:\n{text}"));
    Some(match outcome.as_str() {
        "none" => None,
        rc => Some(rc.parse().expect("an exit code")),
    })
}

/// The outcome of a test run alone, handed back to the harness
/// ([`relayed_alone`]).
fn hand_back(outcome: Option<i32>) -> Option<i32> {
    match outcome {
        Some(rc) => println!("{OUTCOME}{rc}"),
        None => println!("{OUTCOME}none"),
    }
    outcome
}

/// `body`'s exit code, run in a forked child in a user and mount namespace
/// of its own (`/` made private), uid and gid 0 mapped to the caller's;
/// `None` when the host refuses the namespaces (the child exits 99 itself
/// for that). Forked only in a test process of its own ([`alone`]).
pub fn in_userns(body: impl FnOnce() -> i32) -> Option<i32> {
    assert_alone();
    // SAFETY: getuid/getgid have no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    // SAFETY: fork; the child unshares, runs `body` and `_exit`s.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        // a child held (a lock another test's thread held at the fork) ends,
        // failing its test, never holding the run
        // SAFETY: alarm has no preconditions.
        unsafe { libc::alarm(60) };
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
        let w = |p: &str, s: String| std::fs::write(p, s).is_ok();
        let mapped = !refused
            && w("/proc/self/setgroups", "deny".into())
            && w("/proc/self/uid_map", format!("0 {uid} 1"))
            && w("/proc/self/gid_map", format!("0 {gid} 1"));
        let rc = if mapped { body() } else { 99 };
        // SAFETY: _exit in the child.
        unsafe { libc::_exit(rc) };
    }
    let mut status = 0;
    // SAFETY: waiting for our own child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status), "child status {status:#x}");
    match libc::WEXITSTATUS(status) {
        99 => None,
        rc => Some(rc),
    }
}

/// Lot 353 (re-check 3 of #563): a namespace test's outcome, its skip
/// refused under CI. `Some(rc)` of a child that ran; `None` — the host
/// refused the namespaces, or the child lacked a prerequisite in them
/// (FUSE, an anchored view…: it exits 99, its line on stderr) — is a skip
/// on a developer's host and a FAILURE when `CI` is set (every CI runner
/// sets it): the CI test job is set up to have them (ci.yml's user
/// namespaces step), and a test that skips there protects nothing — the
/// harness of #563 "passed" there in 0.00 s.
pub fn ran(rc: Option<i32>) -> Option<i32> {
    ran_under(std::env::var_os("CI").is_some(), rc)
}

/// [`ran`] with the `CI` flag given (its test).
fn ran_under(ci: bool, rc: Option<i32>) -> Option<i32> {
    if rc.is_none() {
        missing_under(
            ci,
            "no user and mount namespace here, or a prerequisite in it (the child's line above)",
        );
    }
    rc
}

/// A namespace test's prerequisite missing before its child (a view not
/// anchored here): named and skipped on a developer's host, a failure under
/// CI, as [`ran`].
pub fn missing(why: &str) {
    missing_under(std::env::var_os("CI").is_some(), why);
}

fn missing_under(ci: bool, why: &str) {
    assert!(
        !ci,
        "{why}: under CI this test must run, never skip (CI is set; ci.yml's test job enables unprivileged user namespaces)"
    );
    eprintln!("skipped: {why}");
}

/// A FUSE mounted over `target` (in the caller's namespaces, uid 0 mapped)
/// whose daemon thread answers `INIT` and the first `answered` lookups
/// (`ENOENT`), then holds every request. Dropped, the daemon stops and
/// closes the device — its only descriptor: the connection is aborted and
/// every request it held fails (`ENOTCONN`), so the threads it held go on.
/// `None` when `/dev/fuse` or the mount is refused.
pub fn smart_fuse_over(target: &Path, answered: usize) -> Option<SmartFuse> {
    let fuse = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .ok()?;
    let opts = std::ffi::CString::new(format!(
        "fd={},rootmode=40000,user_id=0,group_id=0",
        fuse.as_raw_fd()
    ))
    .ok()?;
    let t = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: NUL-terminated strings; the options name our descriptor.
    let ok = unsafe {
        libc::mount(
            c"nnsmart".as_ptr(),
            t.as_ptr(),
            c"fuse".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            opts.as_ptr().cast(),
        )
    } == 0;
    if !ok {
        return None;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let daemon = std::thread::Builder::new()
        .name("nn-test-fuse".into())
        .spawn(move || serve(fuse, answered, &flag))
        .ok()?;
    Some(SmartFuse {
        stop,
        daemon: Some(daemon),
    })
}

/// [`smart_fuse_over`]'s mount: dropped, the connection is aborted.
pub struct SmartFuse {
    stop: Arc<AtomicBool>,
    daemon: Option<std::thread::JoinHandle<()>>,
}

impl Drop for SmartFuse {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(d) = self.daemon.take() {
            let _ = d.join();
        }
    }
}

/// The daemon: `INIT` and the first `answered` lookups answered, the rest
/// held, until `stop` — then the device closed (its only descriptor).
fn serve(mut dev: File, answered: usize, stop: &AtomicBool) {
    let mut buf = vec![0u8; (1 << 20) + 8192];
    let mut lookups = 0usize;
    while !stop.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd: dev.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live pollfd.
        if unsafe { libc::poll(&mut pfd, 1, 100) } <= 0 {
            continue;
        }
        let Ok(n) = dev.read(&mut buf) else { return };
        if n < 40 {
            return;
        }
        let op = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut unique = [0u8; 8];
        unique.copy_from_slice(&buf[8..16]);
        let reply = |dev: &mut File, err: i32, body: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
            out.extend_from_slice(&err.to_ne_bytes());
            out.extend_from_slice(&unique);
            out.extend_from_slice(body);
            let _ = dev.write(&out);
        };
        match op {
            // FUSE_INIT: 7.22, no flags, max_write 4096
            26 => {
                let mut body = Vec::new();
                for v in [7u32, 22, 0, 0] {
                    body.extend_from_slice(&v.to_ne_bytes());
                }
                body.extend_from_slice(&1u16.to_ne_bytes());
                body.extend_from_slice(&1u16.to_ne_bytes());
                body.extend_from_slice(&4096u32.to_ne_bytes());
                reply(&mut dev, 0, &body);
            }
            // FUSE_LOOKUP: the first `answered` answered, then held
            1 if lookups < answered => {
                lookups += 1;
                reply(&mut dev, -libc::ENOENT, &[]);
            }
            // everything else: never answered
            _ => {}
        }
    }
}

/// Lot 366: `check` run in a user and mount namespace of the test's own,
/// beside a FUSE that answers nothing ([`smart_fuse_over`] a directory of
/// its own, no lookup answered): `check` is handed the path of a
/// descriptor of that FUSE's root (`/proc/<pid>/fd/<n>`) — a link, as a
/// process's `exe`, `root` or `fd/<n>` is one — and runs on a thread of
/// its own. Its exit code: 0
/// when `check` answered `true` within 10 s, 1 when it answered `false`, 5
/// when it was held (the FUSE is then dropped: the held request fails and
/// the thread goes on); `None` when the namespaces or the FUSE are refused
/// and [`ran`] allows the skip (a developer's host; under CI it fails).
/// Lot M16: the test runs alone ([`alone`]); the harness gets the outcome
/// it had there.
pub fn answers_beside_a_held_fuse(
    check: impl FnOnce(&Path) -> bool + Send + 'static,
) -> Option<i32> {
    if let Some(outcome) = relayed_alone() {
        return outcome;
    }
    // the views the checks read through made before the fork: views
    // another test's thread is making at the fork would never be made in
    // the child (their maker is not there), and the child would wait on
    // them for ever (a test that anchors its own in the child calls
    // `in_userns` itself)
    let _ = antitamper_bpf::kernel_roots::views();
    hand_back(ran(in_userns(move || {
        // SAFETY: alarm has no preconditions; a held check ends the child.
        unsafe { libc::alarm(30) };
        // SAFETY: getpid has no preconditions.
        let dir = std::env::temp_dir().join(format!("nn-held-fuse-{}", unsafe { libc::getpid() }));
        if std::fs::create_dir(&dir).is_err() {
            return 99;
        }
        let Some(fuse) = smart_fuse_over(&dir, 0) else {
            let _ = std::fs::remove_dir(&dir);
            return 99;
        };
        // its root, reached by the walk to the mount point: nothing asked
        let Ok(root) = std::os::unix::fs::OpenOptionsExt::custom_flags(
            std::fs::OpenOptions::new().read(true),
            libc::O_PATH | libc::O_DIRECTORY,
        )
        .open(&dir) else {
            return 99;
        };
        let held = std::path::PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            root.as_raw_fd()
        ));
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("nn-test-check".into())
            .spawn(move || {
                let _ = tx.send(check(&held));
            });
        if spawned.is_err() {
            return 99;
        }
        let answer = rx.recv_timeout(std::time::Duration::from_secs(10));
        drop(fuse);
        drop(root);
        if let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) {
            // SAFETY: a NUL-terminated path; the mount, ours, detached.
            unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
        }
        let _ = std::fs::remove_dir(&dir);
        match answer {
            Ok(true) => 0,
            Ok(false) => 1,
            Err(_) => {
                eprintln!("held for 10 s by the FUSE that answers nothing");
                5
            }
        }
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lot 353 (re-check 3 of #563, R3-4): under CI a namespace test that
    /// cannot run fails; on a developer's host it is skipped. At 5da316c1
    /// every one of them printed "skipped" and passed in CI, in 0.00 s.
    #[test]
    fn a_namespace_test_that_cannot_run_fails_under_ci() {
        assert_eq!(ran_under(false, Some(3)), Some(3));
        assert_eq!(ran_under(true, Some(0)), Some(0));
        assert_eq!(
            ran_under(false, None),
            None,
            "skipped on a developer's host"
        );
        let refused = std::panic::catch_unwind(|| ran_under(true, None));
        assert!(refused.is_err(), "under CI a skip is a failure");
        assert!(std::panic::catch_unwind(|| missing_under(true, "a view")).is_err());
        missing_under(false, "a view");
    }

    /// The condvar another test's threads park on (a parking_lot one: the
    /// idle workers of a tokio runtime park on one), and whether they go.
    static PARKED: (parking_lot::Mutex<bool>, parking_lot::Condvar) =
        (parking_lot::Mutex::new(false), parking_lot::Condvar::new());

    /// How many threads have parked on [`PARKED`].
    static PARKED_N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// `n` threads parked on [`PARKED`] until dropped.
    struct Parked(Vec<std::thread::JoinHandle<()>>);

    impl Parked {
        fn new(n: usize) -> Self {
            *PARKED.0.lock() = false;
            PARKED_N.store(0, Ordering::SeqCst);
            let threads = (0..n)
                .map(|_| {
                    std::thread::spawn(|| {
                        let mut go = PARKED.0.lock();
                        PARKED_N.fetch_add(1, Ordering::SeqCst);
                        while !*go {
                            PARKED.1.wait(&mut go);
                        }
                    })
                })
                .collect();
            // the lock taken with every one counted: each counted under
            // it, then let it go only by parking
            while PARKED_N.load(Ordering::SeqCst) < n || PARKED.0.try_lock().is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
            Parked(threads)
        }
    }

    impl Drop for Parked {
        fn drop(&mut self) {
            *PARKED.0.lock() = true;
            PARKED.1.notify_all();
            for t in self.0.drain(..) {
                let _ = t.join();
            }
        }
    }

    /// This process's threads.
    fn threads() -> usize {
        std::fs::read_dir("/proc/self/task").map_or(0, |d| d.count())
    }

    /// Lot M16 (named; `open_sensor::a_fuse_over_proc_does_not_hold_the_rule_refresh`'s
    /// child died of SIGSEGV now and then): a namespace child never inherits
    /// another test's parked waiters. In the harness 48 threads park on a
    /// parking_lot condvar, as another test's idle runtime's workers do; the
    /// child makes and ends threads (glibc recycles, and unmaps, the stacks
    /// of the threads it does not have), then wakes that condvar. Forked
    /// from the harness, as before this lot, the child died of SIGSEGV every
    /// time: the wake walked the stale records into an unmapped stack. Run
    /// alone, its process has no other test's thread.
    #[test]
    fn a_namespace_child_never_inherits_another_test_s_parked_waiters() {
        // another test's threads: in the harness only
        let others = std::env::var_os(ALONE_ENV)
            .is_none()
            .then(|| Parked::new(48));
        if !alone() {
            drop(others);
            return;
        }
        assert_eq!(threads(), 2, "run alone: libtest's thread and this test's");
        let rc = in_userns(|| {
            for _ in 0..16 {
                let m = Arc::new(parking_lot::Mutex::new(0u32));
                let workers: Vec<_> = (0..4)
                    .map(|_| {
                        let m = Arc::clone(&m);
                        std::thread::spawn(move || {
                            for _ in 0..100 {
                                *m.lock() += 1;
                            }
                        })
                    })
                    .collect();
                if workers.into_iter().any(|w| w.join().is_err()) {
                    return 1;
                }
            }
            PARKED.1.notify_all();
            0
        });
        if let Some(rc) = ran(rc) {
            assert_eq!(rc, 0, "the child's threads or its wake failed");
        }
    }

    /// Lot M16: a test run alone that fails fails its caller — and so does
    /// one that runs no test (a name no test has): never a silent pass.
    #[test]
    fn a_test_run_alone_fails_its_caller_when_it_fails_or_does_not_run() {
        let failed = std::panic::catch_unwind(|| {
            run_alone("fuse_testing::tests::failing_alone_helper", ALONE_WITHIN)
        });
        assert!(failed.is_err(), "its failure is the caller's");
        let none = std::panic::catch_unwind(|| {
            run_alone("fuse_testing::tests::no_such_test", ALONE_WITHIN)
        });
        assert!(none.is_err(), "no test ran");
        let passed = run_alone("fuse_testing::tests::held_alone_helper", ALONE_WITHIN);
        assert!(passed.contains("test result: ok. 1 passed;"), "{passed}");
    }

    /// Lot M16: a test run alone that does not end in time is killed, and
    /// its caller fails — never holds the run.
    #[test]
    fn a_test_run_alone_that_holds_is_killed_and_fails() {
        let t = Instant::now();
        let held = std::panic::catch_unwind(|| {
            run_alone(
                "fuse_testing::tests::held_alone_helper",
                Duration::from_millis(300),
            )
        });
        assert!(held.is_err(), "held past its bound: killed and failed");
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    }

    /// Run alone by the tests above: it fails. A no-op unless run alone.
    #[test]
    #[ignore = "a helper: run alone by a_test_run_alone_fails_its_caller_when_it_fails_or_does_not_run"]
    fn failing_alone_helper() {
        if std::env::var_os(ALONE_ENV).is_some() {
            panic!("the helper fails when run alone");
        }
    }

    /// Run alone by the tests above: it holds for 1 s (more than the
    /// short bound, less than [`ALONE_WITHIN`]). A no-op unless run alone.
    #[test]
    #[ignore = "a helper: run alone by a_test_run_alone_that_holds_is_killed_and_fails"]
    fn held_alone_helper() {
        if std::env::var_os(ALONE_ENV).is_some() {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}
