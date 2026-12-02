// Lot M18: every wait of a privileged test on a child process is bounded.
//
// `Command::status`/`output` and `Child::wait`/`wait_with_output` wait for
// as long as the child runs. A child that never ends by design hangs the
// test, and the CI job with it: lab-vm on Ubuntu 22.04 waited 3 h on a
// `cat` the canary response had moved into its kill cgroup and frozen, the
// agent stopped (on purpose) before the kill; only the next agent start
// finishes that kill, and the test waited for the `cat` before it.
//
// These waits end at a bound ([`CHILD_WAIT`] unless given, never over
// [`MAX_CHILD_WAIT`]): past it the
// child is killed (`SIGKILL` ends a frozen or stopped process too) and
// reaped, and the wait is `Err(TimedOut)` with what the child was doing —
// its state, kernel wait channel, cgroup and whether that cgroup is
// frozen, its children's states — so the test fails, names the cause and
// its fixtures' drops still run. `xtask/tests/bounded_test_waits.rs`
// refuses the unbounded calls in the files the lab's privileged steps run
// (`waitpid` without `WNOHANG` included).
//
// No `//!` and no `#![…]` here, the standard library and `libc` only (both
// crates depend on it): the watchdog's privileged tests `include!` this
// file (items only), as agent_state.rs.

use std::io::Read;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The bound of a child's wait when the test gives none: far above any
/// command a privileged test runs (seconds), far below a CI step's timeout.
pub const CHILD_WAIT: Duration = Duration::from_secs(300);

/// The longest bound a test may give (the review of #676, F2: a bound of
/// days is no bound) — refused past it, by [`BoundedChild::wait_within`] at
/// run time and by `xtask/tests/bounded_test_waits.rs` as a literal.
pub const MAX_CHILD_WAIT: Duration = Duration::from_secs(1800);

/// How long a killed child may take to be reaped.
const REAP_WAIT: Duration = Duration::from_secs(10);

/// `Command::status` and `Command::output`, bounded.
pub trait BoundedCommand {
    /// [`Command::status`] within [`CHILD_WAIT`].
    fn status_bounded(&mut self) -> std::io::Result<ExitStatus>;
    /// [`Command::status`] within `limit`.
    fn status_within(&mut self, limit: Duration) -> std::io::Result<ExitStatus>;
    /// [`Command::output`] within [`CHILD_WAIT`].
    fn output_bounded(&mut self) -> std::io::Result<Output>;
    /// [`Command::output`] within `limit`: stdin `/dev/null`, stdout and
    /// stderr captured — whatever the command set for them; the captured
    /// stderr is also written to the test's own stderr.
    fn output_within(&mut self, limit: Duration) -> std::io::Result<Output>;
}

impl BoundedCommand for Command {
    fn status_bounded(&mut self) -> std::io::Result<ExitStatus> {
        self.status_within(CHILD_WAIT)
    }

    fn status_within(&mut self, limit: Duration) -> std::io::Result<ExitStatus> {
        self.spawn()?.wait_within(limit)
    }

    fn output_bounded(&mut self) -> std::io::Result<Output> {
        self.output_within(CHILD_WAIT)
    }

    fn output_within(&mut self, limit: Duration) -> std::io::Result<Output> {
        let out = self
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?
            .wait_with_output_within(limit)?;
        // The review of #676 (F4): what the child said on stderr is the
        // test's too — a command that inherited it (`nn-admin`'s refusal
        // reason) would otherwise lose it to the pipe; the test's output
        // shows it when the test fails.
        if !out.stderr.is_empty() {
            eprintln!(
                "[child stderr] {}",
                String::from_utf8_lossy(&out.stderr).trim_end()
            );
        }
        Ok(out)
    }
}

/// `Child::wait` and `Child::wait_with_output`, bounded.
pub trait BoundedChild {
    /// [`Child::wait`] within [`CHILD_WAIT`].
    fn wait_bounded(&mut self) -> std::io::Result<ExitStatus>;
    /// [`Child::wait`] within `limit`; past it the child is killed, reaped,
    /// and the answer is `Err(TimedOut)` saying what it was doing.
    fn wait_within(&mut self, limit: Duration) -> std::io::Result<ExitStatus>;
    /// [`Child::wait_with_output`] within [`CHILD_WAIT`].
    fn wait_with_output_bounded(self) -> std::io::Result<Output>;
    /// [`Child::wait_with_output`] within `limit`, the end of its piped
    /// output included (a descendant that keeps it open past the bound
    /// fails the wait too).
    fn wait_with_output_within(self, limit: Duration) -> std::io::Result<Output>;
}

impl BoundedChild for Child {
    fn wait_bounded(&mut self) -> std::io::Result<ExitStatus> {
        self.wait_within(CHILD_WAIT)
    }

    fn wait_within(&mut self, limit: Duration) -> std::io::Result<ExitStatus> {
        assert!(
            limit <= MAX_CHILD_WAIT,
            "a child's wait bounded at {limit:?}, over MAX_CHILD_WAIT ({MAX_CHILD_WAIT:?})"
        );
        let deadline = Instant::now() + limit;
        let mut nap = Duration::from_millis(1);
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(self.timed_out(limit));
            }
            std::thread::sleep(nap.min(deadline - now));
            nap = (nap * 2).min(Duration::from_millis(50));
        }
    }

    fn wait_with_output_bounded(self) -> std::io::Result<Output> {
        self.wait_with_output_within(CHILD_WAIT)
    }

    fn wait_with_output_within(mut self, limit: Duration) -> std::io::Result<Output> {
        let deadline = Instant::now() + limit;
        drop(self.stdin.take());
        let out = self.stdout.take().map(read_all);
        let err = self.stderr.take().map(read_all);
        let status = self.wait_within(limit)?;
        let collect = |rx: Option<mpsc::Receiver<std::io::Result<Vec<u8>>>>, what: &str| {
            let Some(rx) = rx else {
                return Ok(Vec::new());
            };
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left.max(Duration::from_millis(100))) {
                Ok(read) => read,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "child {} exited ({status}) but its {what} was still open after \
                         {limit:?}: a process it left holds the pipe",
                        self.id()
                    ),
                )),
            }
        };
        Ok(Output {
            status,
            stdout: collect(out, "stdout")?,
            stderr: collect(err, "stderr")?,
        })
    }
}

trait TimedOut {
    fn timed_out(&mut self, limit: Duration) -> std::io::Error;
}

impl TimedOut for Child {
    /// What the child was doing, then killed and reaped: the error.
    fn timed_out(&mut self, limit: Duration) -> std::io::Error {
        let pid = self.id();
        let what = describe(pid);
        let killed = match self.kill() {
            Ok(()) => "killed",
            Err(_) => "kill refused",
        };
        let deadline = Instant::now() + REAP_WAIT;
        let reaped = loop {
            match self.try_wait() {
                Ok(Some(status)) => break format!("reaped: {status}"),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Ok(None) => break format!("not reaped within {REAP_WAIT:?}: {}", describe(pid)),
                Err(e) => break format!("not reaped: {e}"),
            }
        };
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("child {pid} still running after {limit:?} ({killed}, {reaped}): {what}"),
        )
    }
}

/// The review of #676 (F2): `libc::waitpid(pid, &mut status, 0)` of a child
/// forked by hand, bounded — polled with `WNOHANG` up to `limit` (never
/// over [`MAX_CHILD_WAIT`]); past it the child is described, killed
/// (`SIGKILL`) and reaped, and the answer is `Err(TimedOut)` saying what it
/// was doing. `Ok(status)`: the raw wait status (`libc::WIFEXITED`…).
pub fn waitpid_within(pid: i32, limit: Duration) -> std::io::Result<i32> {
    assert!(
        limit <= MAX_CHILD_WAIT,
        "a child's wait bounded at {limit:?}, over MAX_CHILD_WAIT ({MAX_CHILD_WAIT:?})"
    );
    let reap = |status: &mut i32| {
        // SAFETY: a valid out-pointer; `pid` is the caller's own child.
        unsafe { libc::waitpid(pid, status, libc::WNOHANG) }
    };
    let deadline = Instant::now() + limit;
    let mut nap = Duration::from_millis(1);
    let mut status = 0;
    loop {
        match reap(&mut status) {
            r if r == pid => return Ok(status),
            0 => {}
            _ => return Err(std::io::Error::last_os_error()),
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        std::thread::sleep(nap.min(deadline - now));
        nap = (nap * 2).min(Duration::from_millis(50));
    }
    let what = describe(pid as u32);
    // SAFETY: a signal to the caller's own child, not yet reaped.
    let killed = match unsafe { libc::kill(pid, libc::SIGKILL) } {
        0 => "killed",
        _ => "kill refused",
    };
    let reap_by = Instant::now() + REAP_WAIT;
    let reaped = loop {
        match reap(&mut status) {
            r if r == pid => break format!("reaped: wait status {status}"),
            0 if Instant::now() < reap_by => std::thread::sleep(Duration::from_millis(20)),
            0 => break format!("not reaped within {REAP_WAIT:?}: {}", describe(pid as u32)),
            _ => break format!("not reaped: {}", std::io::Error::last_os_error()),
        }
    };
    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("child {pid} still running after {limit:?} ({killed}, {reaped}): {what}"),
    ))
}

/// [`waitpid_within`] within [`CHILD_WAIT`].
pub fn waitpid_bounded(pid: i32) -> std::io::Result<i32> {
    waitpid_within(pid, CHILD_WAIT)
}

/// A reader thread that reads `pipe` to its end.
fn read_all(mut pipe: impl Read + Send + 'static) -> mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let read = pipe.read_to_end(&mut buf).map(|_| buf);
        let _ = tx.send(read);
    });
    rx
}

/// What `pid` is doing, from `/proc`: its comm and state, its kernel wait
/// channel, its cgroup and whether that cgroup is frozen, and the same for
/// its children (one level).
pub fn describe(pid: u32) -> String {
    let mut out = describe_one(pid);
    let children = children_of(pid);
    if !children.is_empty() {
        let kids: Vec<String> = children.iter().map(|c| describe_one(*c)).collect();
        out.push_str(&format!("; its children: [{}]", kids.join("; ")));
    }
    out
}

fn describe_one(pid: u32) -> String {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let (comm, state) = match (stat.find('('), stat.rfind(')')) {
        (Some(a), Some(b)) if a < b => (
            stat[a + 1..b].to_string(),
            stat[b + 1..]
                .split_whitespace()
                .next()
                .unwrap_or("?")
                .to_string(),
        ),
        _ => return format!("pid {pid}: gone"),
    };
    let wchan = std::fs::read_to_string(format!("/proc/{pid}/wchan")).unwrap_or_default();
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|c| {
            c.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_string))
        })
        .unwrap_or_default();
    let frozen = std::fs::read_to_string(format!("/sys/fs/cgroup{cgroup}/cgroup.events"))
        .ok()
        .and_then(|e| {
            e.lines()
                .find_map(|l| l.strip_prefix("frozen ").map(|v| v.trim() == "1"))
        });
    let frozen = match frozen {
        Some(true) => " (FROZEN)",
        _ => "",
    };
    format!("pid {pid} {comm:?} state {state} wchan {wchan:?} cgroup {cgroup:?}{frozen}")
}

fn children_of(pid: u32) -> Vec<u32> {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for t in tasks.flatten() {
        let kids = std::fs::read_to_string(t.path().join("children")).unwrap_or_default();
        out.extend(
            kids.split_whitespace()
                .filter_map(|k| k.parse::<u32>().ok()),
        );
    }
    out.sort_unstable();
    out.dedup();
    out
}
