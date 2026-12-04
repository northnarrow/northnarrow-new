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
//! - the fix round of #658 (P1-1): apt's front ends hold dpkg's front-end
//!   lock (`lock-frontend`) for the whole run, above the dpkg that runs our
//!   scriptlet (the window's root), so no root a script can name has them
//!   on its line. That holder is let through, and named in the open
//!   record, only when all of these hold ([`front_end_holder`]): it is the
//!   root's own parent, pinned by its pidfd before it is read; it runs one
//!   of apt's packaged front ends ([`APT_FRONT_ENDS`]); the root runs the
//!   packaged dpkg with `DPKG_FRONTEND_LOCKED` in its environment (what apt
//!   sets for the dpkg it runs under its lock); it passes the line's own
//!   checks (not traced, no seccomp filter, the initial namespaces, not a
//!   kernel thread); and it still holds the lock once read. Any other
//!   holder is still refused. `unattended-upgrade` (a Python program) is
//!   not among them: nothing here can verify its script, and it carries no
//!   key anyway;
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

use super::trusted_installer::{LineReader, ProcFs};

/// The package managers' lock files: dpkg's front end (apt) and its own,
/// rpm's (el8's and el9's database directory, and the newer
/// `/usr/lib/sysimage`).
pub const PACKAGE_LOCKS: &[&str] = &[
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/rpm/.rpm.lock",
    "/usr/lib/sysimage/rpm/.rpm.lock",
];

/// The fix round of #658 (P1-1): dpkg's front-end lock, which apt's front
/// ends hold for their whole run while dpkg runs under them.
pub const DPKG_FRONTEND_LOCK: &str = "/var/lib/dpkg/lock-frontend";

/// The fix round of #658 (P1-1): apt's front ends, by their packaged
/// programs (the executable as the kernel resolves it: `aptitude` is an
/// alternative of `aptitude-curses`).
pub const APT_FRONT_ENDS: &[&str] = &[
    "/usr/bin/apt-get",
    "/usr/bin/apt",
    "/usr/bin/aptitude-curses",
    "/usr/bin/aptitude",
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
    /// The fix round of #658 (P1-1): where a busy lock's holder and the
    /// window's root are read ([`front_end_holder`]); `None`: nowhere, and
    /// no holder off the line is let through.
    fn reader(&self) -> Option<Box<dyn LineReader + '_>> {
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
/// files that could not be checked, the holders let through — the fix
/// round of #658: the root's own apt front end, [`front_end_holder`]).
/// `Err`: an outsider runs a package transaction — "a package transaction
/// is running (pid, comm): wait for it to end, then ask again".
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
                // the fix round of #658 (P1-1): apt above the window's dpkg
                let why_not = match holder {
                    Some(pid) if *path == DPKG_FRONTEND_LOCK => {
                        let judged = match probe.reader() {
                            Some(r) => front_end_holder(&*r, probe, pid, line),
                            None => Err("its process cannot be read here".to_string()),
                        };
                        match judged {
                            Ok(note) => {
                                notes.push(note);
                                continue;
                            }
                            Err(why) => format!("; not the window root's own apt front end: {why}"),
                        }
                    }
                    _ => String::new(),
                };
                let who = match holder {
                    Some(pid) => match probe.comm(pid) {
                        Some(c) => format!("pid {pid}, {c}"),
                        None => format!("pid {pid}"),
                    },
                    None => "a holder the kernel does not name".to_string(),
                };
                return Err(format!(
                    "a package transaction is running ({who}, holding {path}{why_not}): wait for \
                     it to end, then ask for the window again (a package command run by hand: \
                     inside `nn-admin window-run`) — a window opened now would freeze the system \
                     code under it"
                ));
            }
            (LockState::Unchecked(e), _) => notes.push(format!("{path}: not checked ({e})")),
        }
    }
    Ok((hold, notes))
}

/// The fix round of #658 (P1-1): whether `holder`, the process holding
/// [`DPKG_FRONTEND_LOCK`], is the apt front end the window's own dpkg runs
/// under (`line`: the window's pids, root first). Pinned by its pidfd
/// before anything of it is read; then: the root's own parent, the root
/// the packaged dpkg with `DPKG_FRONTEND_LOCKED` in its environment, the
/// holder one of [`APT_FRONT_ENDS`], not a kernel thread, not traced, no
/// seccomp filter, in the initial namespaces, alive after the reads, and
/// still the lock's holder. `Ok`: the open record's note naming it; `Err`:
/// why not.
pub fn front_end_holder(
    reader: &dyn LineReader,
    probe: &dyn LockProbe,
    holder: u32,
    line: &[u32],
) -> std::result::Result<String, String> {
    use nn_core::anti_tamper::trusted_installer::package_manager;
    let &root = line.first().ok_or("the window has no root")?;
    if holder <= 1 || line.contains(&holder) {
        return Err(format!("pid {holder} is not above the window's line"));
    }
    let pin = reader.pin(holder)?;
    let root_hop = reader.hop(root)?;
    if root_hop.ppid != holder {
        return Err(format!(
            "it is not the parent of the window's root {root} (its parent is {})",
            root_hop.ppid
        ));
    }
    let (_, root_exe) = reader.exe(root)?;
    if package_manager(&root_exe, &reader.cmdline(root)?) != Some("dpkg") {
        return Err(format!(
            "the window's root {root} runs {root_exe}, not the packaged dpkg"
        ));
    }
    if !reader
        .environ(root)?
        .iter()
        .any(|e| e.starts_with("DPKG_FRONTEND_LOCKED="))
    {
        return Err(format!(
            "the window's dpkg {root} was not started under its front end's lock \
             (no DPKG_FRONTEND_LOCKED)"
        ));
    }
    let hop = reader.hop(holder)?;
    if hop.kthread {
        return Err(format!("{holder} is a kernel thread"));
    }
    let (_, exe) = reader.exe(holder)?;
    if !APT_FRONT_ENDS.contains(&exe.as_str()) {
        return Err(format!(
            "it runs {exe}, not one of apt's packaged front ends"
        ));
    }
    match reader.guards(holder)? {
        (0, 0) => {}
        (tracer, seccomp) => {
            return Err(format!(
                "it is traced (TracerPid {tracer}) or filtered (Seccomp {seccomp})"
            ));
        }
    }
    if !reader.ns_initial(holder)? {
        return Err("it is outside the initial pid, user or mount namespace".to_string());
    }
    if !pin.alive() {
        return Err("it exited while it was read (its pidfd names no live process)".to_string());
    }
    match probe.probe(DPKG_FRONTEND_LOCK).0 {
        LockState::Busy(Some(p)) if p == holder => {}
        other => {
            return Err(format!(
                "the lock changed hands while it was read ({other:?})"
            ));
        }
    }
    Ok(format!(
        "{DPKG_FRONTEND_LOCK}: held by {holder} ({exe}, start {}), the apt front end the \
         window's dpkg {root} runs under (DPKG_FRONTEND_LOCKED); not a member",
        hop.start_ticks
    ))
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

    fn reader(&self) -> Option<Box<dyn LineReader + '_>> {
        Some(Box::new(ProcFs(Path::new("/proc"))))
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
        // the fix round of #658 (P1-1): the advice is what to do, never a
        // bare "retry later" (under apt a retry never succeeded)
        assert!(
            e.contains("/var/lib/dpkg/lock")
                && e.contains("wait for it to end, then ask for the window again")
                && e.contains("nn-admin window-run")
                && !e.contains("retry later"),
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

    use crate::anti_tamper::trusted_installer::{ProcHop, ProcPin};
    use std::cell::Cell;

    /// The fix round of #658 (P1-1): a host where apt-get (900) holds the
    /// front-end lock and runs the window's dpkg (700, the root), each fact
    /// changeable by a case.
    struct Apt {
        holder_parent_of_root: u32,
        root_exe: &'static str,
        root_env: Vec<String>,
        holder_exe: &'static str,
        guards: (u32, u32),
        ns_initial: bool,
        kthread: bool,
        alive: bool,
        /// the front-end lock's holder at each probe after the first
        relocked: Option<LockState>,
        probes: Cell<u32>,
        with_reader: bool,
    }

    impl Apt {
        fn new() -> Apt {
            Apt {
                holder_parent_of_root: 900,
                root_exe: "/usr/bin/dpkg",
                root_env: vec!["DPKG_FRONTEND_LOCKED=true".into(), "PATH=/usr/bin".into()],
                holder_exe: "/usr/bin/apt-get",
                guards: (0, 0),
                ns_initial: true,
                kthread: false,
                alive: true,
                relocked: None,
                probes: Cell::new(0),
                with_reader: true,
            }
        }
    }

    struct Pin(bool);
    impl ProcPin for Pin {
        fn alive(&self) -> bool {
            self.0
        }
    }

    struct AptReader<'a>(&'a Apt);

    impl LineReader for AptReader<'_> {
        fn census(&self) -> Option<std::sync::Arc<dyn crate::anti_tamper::census::CensusHost>> {
            Some(std::sync::Arc::new(
                crate::anti_tamper::census::NothingFrozen,
            ))
        }
        fn hop(&self, pid: u32) -> std::result::Result<ProcHop, String> {
            Ok(ProcHop {
                ppid: if pid == 700 {
                    self.0.holder_parent_of_root
                } else {
                    1
                },
                start_ticks: u64::from(pid) * 10,
                kthread: pid == 900 && self.0.kthread,
            })
        }
        fn guards(&self, _pid: u32) -> std::result::Result<(u32, u32), String> {
            Ok(self.0.guards)
        }
        fn pin(&self, _pid: u32) -> std::result::Result<Box<dyn ProcPin>, String> {
            Ok(Box::new(Pin(self.0.alive)))
        }
        fn ns_initial(&self, _pid: u32) -> std::result::Result<bool, String> {
            Ok(self.0.ns_initial)
        }
        fn exe(&self, pid: u32) -> std::result::Result<((u64, u64), String), String> {
            let e = if pid == 700 {
                self.0.root_exe
            } else {
                self.0.holder_exe
            };
            Ok(((1, u64::from(pid)), e.to_string()))
        }
        fn cmdline(&self, pid: u32) -> std::result::Result<Vec<String>, String> {
            Ok(vec![
                if pid == 700 { "dpkg" } else { "apt-get" }.to_string(),
            ])
        }
        fn environ(&self, pid: u32) -> std::result::Result<Vec<String>, String> {
            Ok(if pid == 700 {
                self.0.root_env.clone()
            } else {
                Vec::new()
            })
        }
    }

    impl LockProbe for Apt {
        fn probe(&self, path: &str) -> (LockState, Option<OwnedFd>) {
            let n = self.probes.get();
            let state = match path {
                DPKG_FRONTEND_LOCK => {
                    self.probes.set(n + 1);
                    match (&self.relocked, n) {
                        (Some(s), 1..) => s.clone(),
                        _ => LockState::Busy(Some(900)),
                    }
                }
                // dpkg's own lock: the root's
                "/var/lib/dpkg/lock" => LockState::Busy(Some(700)),
                _ => LockState::Absent,
            };
            (state, None)
        }
        fn comm(&self, pid: u32) -> Option<String> {
            (pid == 900).then(|| "apt-get".to_string())
        }
        fn reader(&self) -> Option<Box<dyn LineReader + '_>> {
            self.with_reader
                .then(|| Box::new(AptReader(self)) as Box<dyn LineReader>)
        }
    }

    /// The fix round of #658 (P1-1): `apt-get` holding dpkg's front-end
    /// lock above the window's dpkg — the root's own apt front end — is let
    /// through, named in the open record's notes (pid, program, start).
    #[test]
    fn the_window_root_s_own_apt_front_end_is_let_through_and_recorded() {
        let line = [700, 710, 720];
        for exe in APT_FRONT_ENDS {
            let mut apt = Apt::new();
            apt.holder_exe = exe;
            let (_, notes) = hold_package_locks(&apt, &line).unwrap();
            assert!(
                notes[0].contains("/var/lib/dpkg/lock-frontend: held by 900")
                    && notes[0].contains(exe)
                    && notes[0].contains("start 9000")
                    && notes[0].contains("the window's dpkg 700")
                    && notes[0].contains("not a member"),
                "{notes:?}"
            );
            // dpkg's own lock: the root's, on the line
            assert!(notes[1].contains("window's own line"), "{notes:?}");
        }
    }

    /// The fix round of #658 (P1-1): every condition of the front end's
    /// admission, each broken alone, refuses the window, naming why.
    #[test]
    fn any_other_front_end_lock_holder_is_still_refused() {
        type Case = (&'static str, fn(&mut Apt), &'static str);
        let cases: &[Case] = &[
            (
                "not the root's parent",
                |a| a.holder_parent_of_root = 901,
                "not the parent of the window's root 700",
            ),
            (
                "the root not dpkg",
                |a| a.root_exe = "/usr/bin/bash",
                "not the packaged dpkg",
            ),
            (
                "the root a dpkg copy",
                |a| a.root_exe = "/tmp/dpkg",
                "not the packaged dpkg",
            ),
            (
                "no DPKG_FRONTEND_LOCKED",
                |a| a.root_env = vec!["DPKG_FRONTEND_LOCKEDX=1".into()],
                "no DPKG_FRONTEND_LOCKED",
            ),
            (
                "a copy of apt-get",
                |a| a.holder_exe = "/usr/local/bin/apt-get",
                "not one of apt's packaged front ends",
            ),
            (
                "another program",
                |a| a.holder_exe = "/usr/bin/python3.12",
                "not one of apt's packaged front ends",
            ),
            ("traced", |a| a.guards = (4, 0), "traced (TracerPid 4)"),
            ("filtered", |a| a.guards = (0, 2), "Seccomp 2"),
            (
                "outside the namespaces",
                |a| a.ns_initial = false,
                "outside the initial",
            ),
            ("a kernel thread", |a| a.kthread = true, "kernel thread"),
            (
                "exited during the reads",
                |a| a.alive = false,
                "exited while it was read",
            ),
            (
                "the lock let go",
                |a| a.relocked = Some(LockState::Held),
                "changed hands",
            ),
            (
                "another holder since",
                |a| a.relocked = Some(LockState::Busy(Some(901))),
                "changed hands",
            ),
            (
                "nowhere to read it",
                |a| a.with_reader = false,
                "cannot be read here",
            ),
        ];
        for (what, change, why) in cases {
            let mut apt = Apt::new();
            change(&mut apt);
            let e = hold_package_locks(&apt, &[700, 710]).unwrap_err();
            assert!(
                e.contains("a package transaction is running (pid 900, apt-get, holding /var/lib/dpkg/lock-frontend; not the window root's own apt front end: ")
                    && e.contains(why)
                    && e.contains("wait for it to end"),
                "{what}: {e}"
            );
        }
        // the front end on dpkg's own lock (not the front-end lock): refused
        let other = Fake(HashMap::from([(
            "/var/lib/dpkg/lock",
            LockState::Busy(Some(4242)),
        )]));
        let e = hold_package_locks(&other, &[700]).unwrap_err();
        assert!(!e.contains("front end"), "{e}");
        // a holder on the line is never judged as a front end
        assert!(front_end_holder(&AptReader(&Apt::new()), &Apt::new(), 700, &[700]).is_err());
        assert!(front_end_holder(&AptReader(&Apt::new()), &Apt::new(), 1, &[700]).is_err());
        assert!(front_end_holder(&AptReader(&Apt::new()), &Apt::new(), 900, &[]).is_err());
    }

    /// The fix round of #654 (decision 3), on real files: a write lock of
    /// another process (a traditional record lock, as dpkg's) is reported
    /// busy with its holder; a free file is held, and the agent's read lock
    /// keeps a writer out until it is let go.
    #[test]
    fn the_host_probe_reads_a_writer_s_lock_and_holds_a_free_file() {
        // Lot M18: in a test process of its own (lot M16's helper). An open
        // file description lock lives as long as ANY descriptor of the
        // description: a child another test forks while the read lock below
        // is held keeps a copy until its exec, and the writer is still kept
        // out after `drop(fd)` (463 of 3000 parallel runs).
        if !crate::fuse_testing::alone() {
            return;
        }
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

    /// Lot M18 (the cause of the test above's flake, shown on purpose): the
    /// agent's read lock is an open file description lock, so it ends when
    /// the LAST descriptor of the description is closed — a child forked
    /// while it is held keeps it past the holder's `drop`, until the child
    /// execs or exits. Any test forking in the same process is such a child.
    #[test]
    fn a_forked_child_keeps_the_read_lock_past_the_holder_s_drop() {
        if !crate::fuse_testing::alone() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("lock");
        std::fs::write(&lock, b"").unwrap();
        let (state, fd) = HostLocks.probe(lock.to_str().unwrap());
        assert_eq!(state, LockState::Held);
        let fd = fd.expect("the descriptor that holds it");
        // SAFETY: fork; the child only calls async-signal-safe functions
        // (bounded by alarm, then pause until killed).
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // SAFETY: as above.
            unsafe {
                libc::alarm(30);
                libc::pause();
                libc::_exit(0);
            }
        }
        drop(fd);
        let w = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
        let mut fl = whole_file(libc::F_WRLCK);
        // SAFETY: a valid descriptor and flock.
        let rc = unsafe { libc::fcntl(w.as_raw_fd(), libc::F_OFD_SETLK, &mut fl) };
        let kept = rc == -1;
        // SAFETY: our own child, killed and reaped.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        assert!(
            kept,
            "the forked child's copy keeps the lock after the holder's drop"
        );
        // SAFETY: as above.
        let rc = unsafe { libc::fcntl(w.as_raw_fd(), libc::F_OFD_SETLK, &mut fl) };
        assert_eq!(rc, 0, "the child gone: the writer takes it");
    }
}
