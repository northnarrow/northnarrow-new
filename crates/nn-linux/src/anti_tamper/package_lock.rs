//! The fix round of #654 (decision 3): a window per process tree is never
//! opened in the middle of another process's package transaction.
//!
//! dpkg (and apt in front of it) and rpm (under dnf, yum, PackageKit) hold
//! a write lock on their lock file for the whole transaction. A window that
//! opened in the middle of one would freeze the system code under it — its
//! remaining renames refused, the package left half-installed. So, before
//! anything of the window is written, the agent takes a READ lock (an open
//! file description lock, `F_OFD_SETLK`, on a read-only descriptor) on each
//! lock file there is:
//!
//! - it is refused while a process holds the write lock: a transaction is
//!   running. Its holder (`F_GETLK`) is named; a holder on the window's own
//!   line (the package manager running our scriptlet) is the window's own
//!   transaction, and is let through;
//! - held, it keeps any other transaction from starting while the window
//!   is armed; it is let go once the window is open (or refused). The
//!   window's own package manager then takes the write lock, and an
//!   outside `unattended-upgrades` or PackageKit waits on it, as for any
//!   other transaction.
//!
//! A lock file that cannot be opened (a permission, a read-only mount the
//! agent cannot open through) is a note, never a refusal: the check cannot
//! refuse windows on a host where it cannot look.

use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

/// The package managers' lock files: dpkg's front end (apt) and its own,
/// rpm's (el8's and el9's database directory, and the newer
/// `/usr/lib/sysimage`).
pub const PACKAGE_LOCKS: &[&str] = &[
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/rpm/.rpm.lock",
    "/usr/lib/sysimage/rpm/.rpm.lock",
];

/// What one lock file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockState {
    /// No such file: that package manager is not installed.
    Absent,
    /// Read-locked by the agent: no transaction runs, none can start.
    Held,
    /// A process holds the write lock: its pid (`None`: an open file
    /// description lock, whose holder the kernel does not name).
    Busy(Option<u32>),
    /// The file could not be opened or locked (the error).
    Unchecked(String),
}

/// How a lock file is probed: the host's ([`HostLocks`]), or a test's.
pub trait LockProbe {
    /// The state of `path`; when held, the descriptor that holds it.
    fn probe(&self, path: &str) -> (LockState, Option<OwnedFd>);
    /// A process's name (`/proc/<pid>/comm`), for the refusal.
    fn comm(&self, _pid: u32) -> Option<String> {
        None
    }
}

/// The read locks the arming holds; let go when dropped.
#[derive(Debug, Default)]
pub struct LockHold(Vec<OwnedFd>);

impl LockHold {
    /// How many lock files are held.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// None held.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The fix round of #654 (decision 3): every lock of [`PACKAGE_LOCKS`]
/// probed for a window whose line is `line` (its pids, root first). `Ok`:
/// the locks held for the arming, and the notes for its open record (the
/// files that could not be checked). `Err`: an outsider runs a package
/// transaction — "a package transaction is running (pid, comm), retry
/// later".
pub fn hold_package_locks(
    probe: &dyn LockProbe,
    line: &[u32],
) -> std::result::Result<(LockHold, Vec<String>), String> {
    let mut hold = LockHold::default();
    let mut notes = Vec::new();
    for path in PACKAGE_LOCKS {
        match probe.probe(path) {
            (LockState::Absent, _) => {}
            (LockState::Held, fd) => hold.0.extend(fd),
            (LockState::Busy(Some(pid)), _) if line.contains(&pid) => {
                // the window's own transaction (our scriptlet's package manager)
                notes.push(format!("{path}: held by {pid}, on the window's own line"));
            }
            (LockState::Busy(holder), _) => {
                let who = match holder {
                    Some(pid) => match probe.comm(pid) {
                        Some(c) => format!("pid {pid}, {c}"),
                        None => format!("pid {pid}"),
                    },
                    None => "a holder the kernel does not name".to_string(),
                };
                return Err(format!(
                    "a package transaction is running ({who}, holding {path}): retry later — \
                     a window opened now would freeze the system code under it"
                ));
            }
            (LockState::Unchecked(e), _) => notes.push(format!("{path}: not checked ({e})")),
        }
    }
    Ok((hold, notes))
}

/// The host's lock files.
pub struct HostLocks;

impl LockProbe for HostLocks {
    fn probe(&self, path: &str) -> (LockState, Option<OwnedFd>) {
        let fd = match antitamper_bpf::kernel_roots::open(
            Path::new(path),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY,
        ) {
            Ok(f) => OwnedFd::from(f),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (LockState::Absent, None),
            Err(e) => return (LockState::Unchecked(e.to_string()), None),
        };
        match ofd_read_lock(&fd) {
            Ok(()) => (LockState::Held, Some(fd)),
            Err(e) if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EACCES)) => {
                (LockState::Busy(write_lock_holder(&fd)), None)
            }
            Err(e) => (LockState::Unchecked(e.to_string()), None),
        }
    }

    fn comm(&self, pid: u32) -> Option<String> {
        let raw =
            antitamper_bpf::kernel_roots::read(Path::new(&format!("/proc/{pid}/comm")), 64).ok()?;
        Some(String::from_utf8_lossy(&raw).trim_end().to_string())
    }
}

/// `F_OFD_SETLK` with a whole-file read lock on `fd` (a read-only
/// descriptor is enough for a read lock).
fn ofd_read_lock(fd: &OwnedFd) -> std::io::Result<()> {
    let mut fl = whole_file(libc::F_RDLCK);
    // SAFETY: a valid descriptor and a `flock` the call reads.
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_OFD_SETLK, &mut fl) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The pid of the process whose write lock refuses a read lock on `fd`
/// (`F_GETLK`: a traditional record lock — dpkg's, apt's, rpm's — names
/// its holder; an open file description lock does not, `None`).
fn write_lock_holder(fd: &OwnedFd) -> Option<u32> {
    let mut fl = whole_file(libc::F_RDLCK);
    // SAFETY: a valid descriptor and a `flock` the call fills.
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETLK, &mut fl) };
    if rc != 0 || fl.l_type == libc::F_UNLCK as libc::c_short {
        return None;
    }
    u32::try_from(fl.l_pid).ok().filter(|p| *p > 0)
}

fn whole_file(lock_type: libc::c_int) -> libc::flock {
    // SAFETY: an all-zero `flock` is a valid value (start 0, length 0: the
    // whole file).
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = lock_type as libc::c_short;
    fl.l_whence = libc::SEEK_SET as libc::c_short;
    fl
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fake(HashMap<&'static str, LockState>);

    impl LockProbe for Fake {
        fn probe(&self, path: &str) -> (LockState, Option<OwnedFd>) {
            (self.0.get(path).cloned().unwrap_or(LockState::Absent), None)
        }
        fn comm(&self, pid: u32) -> Option<String> {
            (pid == 4242).then(|| "unattended-upgr".to_string())
        }
    }

    /// The fix round of #654 (decision 3): an outsider's transaction
    /// refuses the window, named; the window's own line's does not; a lock
    /// that cannot be checked is a note.
    #[test]
    fn an_outsider_s_package_transaction_refuses_the_window() {
        let busy = Fake(HashMap::from([
            ("/var/lib/dpkg/lock-frontend", LockState::Held),
            ("/var/lib/dpkg/lock", LockState::Busy(Some(4242))),
        ]));
        let e = hold_package_locks(&busy, &[700]).unwrap_err();
        assert!(e.contains("a package transaction is running"), "{e}");
        assert!(e.contains("pid 4242, unattended-upgr"), "{e}");
        assert!(
            e.contains("/var/lib/dpkg/lock") && e.contains("retry later"),
            "{e}"
        );
        // the same holder on the window's line: its own transaction
        let (_, notes) = hold_package_locks(&busy, &[700, 4242]).unwrap();
        assert!(notes[0].contains("window's own line"), "{notes:?}");
        // an unnamed holder (an OFD lock) refuses too
        let ofd = Fake(HashMap::from([(
            "/var/lib/rpm/.rpm.lock",
            LockState::Busy(None),
        )]));
        assert!(
            hold_package_locks(&ofd, &[700])
                .unwrap_err()
                .contains("does not name")
        );
        // unchecked: noted, not refused
        let eperm = Fake(HashMap::from([(
            "/var/lib/dpkg/lock",
            LockState::Unchecked("EPERM".to_string()),
        )]));
        let (hold, notes) = hold_package_locks(&eperm, &[700]).unwrap();
        assert!(
            hold.is_empty() && notes[0].contains("not checked (EPERM)"),
            "{notes:?}"
        );
        assert!(
            hold_package_locks(&Fake(HashMap::new()), &[700])
                .unwrap()
                .1
                .is_empty()
        );
        assert!(PACKAGE_LOCKS.contains(&"/var/lib/dpkg/lock-frontend"));
        assert!(PACKAGE_LOCKS.contains(&"/var/lib/rpm/.rpm.lock"));
    }

    /// The fix round of #654 (decision 3), on real files: a write lock of
    /// another process (a traditional record lock, as dpkg's) is reported
    /// busy with its holder; a free file is held, and the agent's read lock
    /// keeps a writer out until it is let go.
    #[test]
    fn the_host_probe_reads_a_writer_s_lock_and_holds_a_free_file() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("lock");
        std::fs::write(&lock, b"").unwrap();
        let path = lock.to_str().unwrap();
        // free: held
        let (state, fd) = HostLocks.probe(path);
        assert_eq!(state, LockState::Held);
        let fd = fd.expect("the descriptor that holds it");
        // a writer is kept out while it is held
        let w = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
        let mut fl = whole_file(libc::F_WRLCK);
        // SAFETY: a valid descriptor and flock.
        let rc = unsafe { libc::fcntl(w.as_raw_fd(), libc::F_OFD_SETLK, &mut fl) };
        assert_eq!(rc, -1, "a writer while the read lock is held");
        drop(fd);
        // SAFETY: as above.
        let rc = unsafe { libc::fcntl(w.as_raw_fd(), libc::F_OFD_SETLK, &mut fl) };
        assert_eq!(rc, 0, "let go: the writer takes it");
        // an OFD writer's lock: busy, its holder unnamed
        assert_eq!(HostLocks.probe(path).0, LockState::Busy(None));
        drop(w);
        // a missing file: absent
        let gone = dir.path().join("none");
        assert_eq!(HostLocks.probe(gone.to_str().unwrap()).0, LockState::Absent);
    }
}
