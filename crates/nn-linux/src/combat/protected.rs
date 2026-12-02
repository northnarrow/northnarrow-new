//! The production host-critical process guard of the COMBAT ladder,
//! [`SystemProtectedProcs`]: which processes are PID 1, the agent, its
//! watchdog and the SSH service, read from the live `/proc`.
//!
//! R08c (lab PR 252): why the ladder has a guard, the guard's trait and the
//! reasons it names are nn-core's (`combat::protected`, the ladder's), here
//! under their names; this file keeps the Linux guard, for nn-linux (R09).
//!
//! ## Identity: PID + kernel-resolved exe, never `comm`
//!
//! `comm` is attacker-controllable (`prctl(PR_SET_NAME, …)`), so a guard
//! that keyed on it would let any process rename itself to gain immunity —
//! the exact bypass [`crate::posture::exempt`] and
//! [`nn_core::posture::lineage`] are built to avoid. We therefore key on:
//!
//! - `pid == 1` for init and `pid == agent_pid` for the agent (neither
//!   can be a recycled impostor: PID 1 is init for the life of the boot,
//!   and `agent_pid` is our own live PID), and
//! - the kernel-resolved **`/proc/<pid>/exe`** symlink for the watchdog
//!   and sshd. The watchdog PID comes from the timer-refreshed
//!   `ExemptPids` slot, but that slot is only re-verified every ~30 s —
//!   so we additionally re-check `/proc/<pid>/exe` against the watchdog
//!   binary *inline at the kill/spare decision*. That closes the PID-reuse
//!   race in the gap between refreshes (a recycled PID whose exe no longer
//!   matches is NOT spared); a swapped or ` (deleted)` binary likewise
//!   fails the check — a substituted watchdog/sshd is what we must not
//!   trust.
//!
//! ### The SSH service, not whoever runs its binary (external audit CMB-003)
//!
//! The exe alone was no anchor for sshd: `/usr/sbin/sshd` is
//! world-executable and runs unprivileged on a high port, so any user's
//! process could take its image and with it immunity from the kill — and,
//! as the only offender, push the ladder straight to ISOLATE. An sshd is
//! now spared only when it runs as root inside an SSH unit of systemd
//! (`ssh.service`, `sshd.service`, or a socket-activated `ssh@…`/`sshd@…`
//! instance). On a host without systemd units, exe and uid 0 are the only
//! anchors left, and they still apply. A session's own processes live in
//! the session's scope, not in the unit, and are not spared: when one of
//! them is the offender, killing it is the containment.
//!
//! ### An executable that cannot be read (external audit CMB-022)
//!
//! Without `CAP_SYS_PTRACE` (a unit whose bounding set a drop-in narrowed)
//! the kernel refuses `/proc/<pid>/exe` of every process of another uid,
//! of every non-dumpable one, and of every root process holding a
//! capability the agent lacks — the SSH daemon and the watchdog among
//! them. The guard used to take "could not check" for "not protected", so
//! there it would kill or net-cut the SSH service. The opposite rule,
//! "unreadable means protected", is worse: any process could buy immunity
//! with `prctl(PR_SET_DUMPABLE, 0)`, and as the only offender push the
//! ladder straight to ISOLATE. An unreadable executable is therefore
//! spared only on an anchor the process cannot forge: the watchdog slot's
//! PID with the start time it was verified with (`ExemptPids`,
//! POS-009), or real uid 0 inside the SSH units or the watchdog's own
//! unit of the system manager (`/system.slice/…`; a user's manager can
//! name a unit of its own anything, never run uid 0 in it). Every other
//! unreadable PID is fair game, and a rate-limited WARN says which way
//! each went. The boot declares the missing capability
//! ([`crate::response::caps_preflight`]).
//!
//! ### The system daemons (lot M19)
//!
//! A dirty boot once had the agent net-cut the host's `systemd-journald`.
//! The one comma rule: the product never breaks the host it protects. A
//! short list of system daemons ([`SYSTEM_DAEMONS`]) is spared like the
//! SSH service — by the kernel-resolved executable, real uid 0 and the
//! system manager's unit — and, unlike it, never pushes the ladder to
//! ISOLATE ([`ProtectedReason::escalates`]): `systemd-journald` (its
//! units, the namespace instances included), `systemd-udevd` (its unit;
//! on current systemd its executable is `udevadm`), and a package manager
//! proper while it runs (`dpkg`, `rpm`, `apt-get`, … as root, in any
//! unit: an administrator's session runs it). Only the process itself is
//! spared: a maintainer script, a udev `RUN+=` program or anything else
//! below it is judged as before. Python front ends (`dnf`, `yum`,
//! `unattended-upgrade`) run the interpreter's binary and are not
//! recognised by it. What these processes do is still refused by the
//! kernel's deny hooks and signed; only the kill and the containment are
//! not theirs.
//!
//! ### An administrator's SSH session (lot M19)
//!
//! The SSH service above is its listener. The session an administrator is
//! logged in with runs elsewhere: `pam_systemd` moves the connection's
//! privileged `sshd` (its monitor) into the session's scope
//! (`/user.slice/user-<uid>.slice/session-<id>.scope`), where it forks the
//! unprivileged child that carries the session's traffic — on OpenSSH 9.8
//! and later both run `sshd-session` ([`SSHD_SESSION_EXES`]; Debian 13's
//! lab guest shows them so). Killed or net-cut, either one ends the
//! operator's session. They are spared ([`ProtectedReason::AdminSsh`],
//! never pushing the ladder to ISOLATE) on anchors only root can set:
//! logind's record of the session (`/run/systemd/sessions/<id>`, written
//! by logind) names it an `sshd` session and its leader; the leader is an
//! sshd binary run as root in that scope, and the child is the leader's
//! own child, an sshd binary run as the session's user in the same scope.
//! A root `sshd` started by hand in a session, the user's shell and
//! everything it runs are judged as before (external audit CMB-003).
//!
//! The guard is injected into nn-core's `CombatLadder` as a trait object
//! (like the actuator/evidence) so the ladder stays a pure, deterministic
//! state machine in unit tests while production reads the live `/proc`.

#[cfg(test)]
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tracing::warn;

pub use nn_core::combat::protected::{NoProtectedProcs, ProtectedProcs, ProtectedReason};

use crate::posture::ExemptPids;
use nn_core::response::cgroup::components;

/// Canonical sshd install paths matched against the kernel-resolved
/// `/proc/<pid>/exe`. Mirrors the sshd entries in
/// [`crate::posture::lineage::AUTH_BINARY_EXES`], kept local so this guard
/// names only the SSH service, not the wider PAM-auth set.
pub const SSHD_EXES: &[&str] = &["/usr/sbin/sshd", "/usr/libexec/openssh/sshd"];

/// Lot M19: OpenSSH's per-connection binary since 9.8 (`sshd-session`) —
/// Debian/Ubuntu's, RHEL/Fedora's, SUSE's and Arch's paths. With
/// [`SSHD_EXES`], what an administrator's session may run
/// ([`ProtectedReason::AdminSsh`]).
pub const SSHD_SESSION_EXES: &[&str] = &[
    "/usr/lib/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-session",
    "/usr/libexec/ssh/sshd-session",
    "/usr/lib/ssh/sshd-session",
];

/// Lot M19: where logind records its sessions (`<id>`: `SERVICE=`,
/// `LEADER=`, `UID=`, `SCOPE=` lines), a directory only logind writes.
pub const LOGIND_SESSIONS: &str = "/run/systemd/sessions";

/// Lot M19: a system daemon the agent never kills or contains — its
/// executables (kernel-resolved `/proc/<pid>/exe`) and the units of the
/// system manager it runs in (unit names or `prefix@` instances; empty:
/// any unit, or none).
#[derive(Debug)]
pub struct SystemDaemon {
    pub reason: ProtectedReason,
    pub exes: &'static [&'static str],
    pub units: &'static [&'static str],
}

/// Lot M19 (the one comma rule): the system daemons the host's own
/// logging, devices and maintenance hang on. Documented in
/// docs/operator/COMBAT_RECOVERY.md ("What the agent never kills or
/// contains"); xtask's `operator_docs` keeps the two lists equal.
pub const SYSTEM_DAEMONS: &[SystemDaemon] = &[
    SystemDaemon {
        reason: ProtectedReason::Journald,
        exes: crate::journald_identity::JOURNALD_PATHS,
        units: &["systemd-journald.service", "systemd-journald@"],
    },
    SystemDaemon {
        reason: ProtectedReason::Udevd,
        exes: &[
            "/usr/lib/systemd/systemd-udevd",
            "/lib/systemd/systemd-udevd",
            "/usr/bin/udevadm",
            "/bin/udevadm",
            "/usr/sbin/udevadm",
            "/sbin/udevadm",
        ],
        units: &["systemd-udevd.service"],
    },
    SystemDaemon {
        reason: ProtectedReason::PackageManager,
        exes: &[
            "/usr/bin/dpkg",
            "/usr/bin/apt",
            "/usr/bin/apt-get",
            "/usr/bin/aptitude",
            "/usr/bin/rpm",
            "/usr/bin/dnf5",
            "/usr/bin/zypper",
            "/usr/bin/pacman",
            "/sbin/apk",
        ],
        units: &[],
    },
];

/// Lot M19: `unit` is one of `units` — a name, or an instance of a
/// `<template>@` entry: `<template>@<instance>.service`, judged by its
/// components (the template and the type), never by a prefix.
fn unit_in(unit: &str, units: &[&str]) -> bool {
    units.iter().any(|u| match u.split_once('@') {
        Some((template, "")) => unit
            .rsplit_once('.')
            .and_then(|(stem, kind)| (kind == "service").then_some(stem))
            .and_then(|stem| stem.split_once('@'))
            .is_some_and(|(t, instance)| t == template && !instance.is_empty()),
        _ => unit == *u,
    })
}

/// The package database's answer for a path: `Some(false)` when it
/// disowns the file, `None` when there is no database to ask (lot M19).
pub type PackageDb = Box<dyn Fn(&Path) -> Option<bool> + Send + Sync>;

/// Production guard: PID 1 + the agent + the watchdog (reused
/// `ExemptPids` slot, re-verified inline by exe) + sshd, both identified
/// by kernel-resolved `/proc/<pid>/exe`; lot M19: + the system daemons and
/// an administrator's SSH session.
pub struct SystemProtectedProcs {
    /// The agent's own PID. Held directly (rather than via `ExemptPids`,
    /// which exposes no agent-PID getter) so the reason is precise.
    agent_pid: u32,
    /// Shared agent+watchdog identity handle, refreshed by `main.rs`.
    stack: ExemptPids,
    /// The watchdog binary — `/proc/<watchdog_pid>/exe` must resolve to
    /// this for the watchdog PID to be spared (closes the PID-reuse race
    /// between the 30 s refreshes of the `stack` slot).
    watchdog_exe: PathBuf,
    /// sshd binary paths to match `/proc/<pid>/exe` against.
    sshd_exes: Vec<PathBuf>,
    /// Lot M19: logind's session records ([`LOGIND_SESSIONS`]).
    sessions_root: PathBuf,
    /// `/proc` root — `"/proc"` in production, a fixture tree in tests.
    proc_root: PathBuf,
    /// `readlink(2)` — `fs::read_link` in production; tests make it fail
    /// with `EACCES` (the kernel's answer without `CAP_SYS_PTRACE`).
    read_link: fn(&Path) -> io::Result<PathBuf>,
    /// External audit CMB-022: the WARN for an unreadable executable,
    /// at most once per [`UNREADABLE_WARN_EVERY`].
    unreadable_warn: WarnEvery,
    /// Lot M19 (the review of #678, P1-1 / P2-1): the host's root, where a
    /// system daemon's binary must be the very file the process runs
    /// (`/`; a test's tree) …
    host_root: PathBuf,
    /// … owned by this user (root), written by no one else …
    owner: u32,
    /// … and not disowned by the package database (`None`: no database).
    owned: PackageDb,
    /// The `(dev, ino)` of the file a `/proc/<pid>/exe` link names, the
    /// kernel's encoding (`mm->exe_file`).
    exe_id: fn(&Path) -> io::Result<(u64, u64)>,
}

/// The `(dev, ino)` of the file the link at `link` names, as the kernel
/// encodes the device (`trusted_file_id`'s, the BPF maps').
fn exe_id_of(link: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = antitamper_bpf::kernel_roots::metadata(link)?;
    Ok((
        crate::anti_tamper::filesystem::stat_dev_to_kernel_dev(m.dev()),
        m.ino(),
    ))
}

/// External audit CMB-022: how often the guard says that it judged a PID
/// whose `/proc/<pid>/exe` it could not read (a tree of a thousand
/// processes is judged a thousand times).
const UNREADABLE_WARN_EVERY: Duration = Duration::from_secs(60);

/// A WARN at most once per period; the calls in between are counted into
/// the next one.
struct WarnEvery {
    every: Duration,
    /// When the last WARN was logged, and the calls held back since.
    state: parking_lot::Mutex<(Option<Instant>, u64)>,
}

impl WarnEvery {
    fn new(every: Duration) -> Self {
        Self {
            every,
            state: parking_lot::Mutex::new((None, 0)),
        }
    }

    /// `Some(held back since the last one)` when this call logs.
    fn hit(&self, now: Instant) -> Option<u64> {
        let mut s = self.state.lock();
        if s.0.is_some_and(|t| now.duration_since(t) < self.every) {
            s.1 += 1;
            return None;
        }
        let held = s.1;
        *s = (Some(now), 0);
        Some(held)
    }
}

/// External audit CMB-022: the watchdog's systemd unit. Root inside it is
/// the watchdog (or what it runs): the anchor left when its executable
/// cannot be read — which, without `CAP_SYS_PTRACE`, is also when the
/// refresh task cannot verify it and the slot stays empty.
const WATCHDOG_UNIT: &str = "northnarrow-watchdog.service";

impl SystemProtectedProcs {
    /// Production constructor: reads the live `/proc`, matches the default
    /// [`SSHD_EXES`]. `watchdog_exe` is the verified watchdog binary path
    /// (the same `--watchdog-exe` the posture refresh task verifies
    /// against).
    pub fn new(agent_pid: u32, stack: ExemptPids, watchdog_exe: PathBuf) -> Self {
        Self {
            agent_pid,
            stack,
            watchdog_exe,
            sshd_exes: SSHD_EXES.iter().map(PathBuf::from).collect(),
            sessions_root: PathBuf::from(LOGIND_SESSIONS),
            proc_root: PathBuf::from("/proc"),
            read_link: |p| antitamper_bpf::kernel_roots::read_link(p),
            unreadable_warn: WarnEvery::new(UNREADABLE_WARN_EVERY),
            host_root: PathBuf::from("/"),
            owner: 0,
            owned: {
                let owners = nn_core::impact::trust::ProgramOwners::<
                    crate::chain_host_linux::LinuxHost,
                >::new("/");
                Box::new(move |p| owners.owned(p))
            },
            exe_id: exe_id_of,
        }
    }

    /// Test seam: point `/proc` at a fixture tree and supply the
    /// watchdog/sshd exe(s) to match (lab PR 243: the golden replay of the
    /// posture and the ladder judges its fixture host with it).
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_parts(
        agent_pid: u32,
        stack: ExemptPids,
        proc_root: impl Into<PathBuf>,
        watchdog_exe: impl Into<PathBuf>,
        sshd_exes: Vec<PathBuf>,
    ) -> Self {
        let proc_root = proc_root.into();
        Self {
            agent_pid,
            stack,
            watchdog_exe: watchdog_exe.into(),
            sshd_exes,
            // a fixture host has no logind session unless its test says so
            sessions_root: proc_root.join("no-logind-sessions"),
            proc_root,
            read_link: |p| antitamper_bpf::kernel_roots::read_link(p),
            unreadable_warn: WarnEvery::new(UNREADABLE_WARN_EVERY),
            // a fixture host has no system daemon's binary unless its test
            // installs one (`with_host`)
            host_root: PathBuf::from("/nonexistent-nn-host-root"),
            owner: 0,
            owned: Box::new(|_| None),
            exe_id: exe_id_of,
        }
    }

    /// Test seam: the fixture host's root and its files' owner, the package
    /// database's answers, and how a process's `exe` link gives the file's
    /// `(dev, ino)`.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_host(
        mut self,
        host_root: impl Into<PathBuf>,
        owner: u32,
        owned: PackageDb,
        exe_id: fn(&Path) -> io::Result<(u64, u64)>,
    ) -> Self {
        self.host_root = host_root.into();
        self.owner = owner;
        self.owned = owned;
        self.exe_id = exe_id;
        self
    }

    /// Test seam: logind's session records of the fixture host.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_sessions_root(mut self, sessions_root: impl Into<PathBuf>) -> Self {
        self.sessions_root = sessions_root.into();
        self
    }

    /// Test seam: the `readlink(2)` the guard calls.
    #[cfg(test)]
    fn with_read_link(mut self, read_link: fn(&Path) -> io::Result<PathBuf>) -> Self {
        self.read_link = read_link;
        self
    }

    /// Resolve `/proc/<pid>/exe` (kernel-resolved, NEVER `comm`).
    /// `Ok(None)` when there is no binary to trust: the PID is gone
    /// (`ENOENT`, `ESRCH`), a kernel thread, or its binary carries a
    /// ` (deleted)` suffix (unlinked while running — a swapped/substituted
    /// binary is exactly what we must not trust). External audit CMB-022:
    /// `Err` when the link is there but the kernel refuses it (`EACCES`
    /// from `ptrace_may_access` without `CAP_SYS_PTRACE`) — "could not
    /// check", which is neither protected nor unprotected by itself.
    fn resolve_exe(&self, pid: u32) -> io::Result<Option<PathBuf>> {
        let link = self.proc_root.join(pid.to_string()).join("exe");
        let exe = match (self.read_link)(&link) {
            Ok(exe) => exe,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
            Err(e) => return Err(e),
        };
        // A hint used to distrust only (lot 312: never to decide a file is
        // gone): a binary the kernel marks deleted is not the one to spare.
        if crate::response::inode::kernel_marks_deleted(&exe) {
            return Ok(None);
        }
        Ok(Some(exe))
    }

    /// External audit CMB-003: the SSH service is an sshd (`exe`, read
    /// from `/proc/<pid>/exe`) running as root inside an SSH unit of the
    /// system manager — or, on a host without systemd, an sshd running as
    /// root.
    ///
    /// Lot 312 (external bug hunt 1.4, BUG-114 sibling, N5): the unit was
    /// the deepest `*.service`/`*.scope` of the path, anywhere in it — a
    /// root sshd of a container in `…/docker-<id>.scope/system.slice/
    /// ssh.service` was the host's SSH service — and a path with no unit at
    /// all (a container under cgroupfs, `/docker/<id>`) read as a host
    /// without systemd. Now: a path with units is the SSH service only in
    /// the system manager's own SSH unit ([`system_unit_of`]); one without
    /// any, or unreadable, only where PID 1 is not systemd (the decision is
    /// the host's, not the process's).
    fn is_ssh_service(&self, pid: u32, exe: &Path) -> bool {
        if !self.sshd_exes.iter().any(|p| p.as_path() == exe) || self.real_uid(pid) != Some(0) {
            return false;
        }
        match self.cgroup_path(pid) {
            Some(path) if has_unit(&path) => system_unit_of(&path).is_some_and(is_ssh_unit),
            _ => !self.host_runs_systemd(),
        }
    }

    /// Lot M19: the system daemon `pid` is ([`SYSTEM_DAEMONS`]): one of its
    /// executables, run as root, in one of its units of the system manager
    /// — on a host without systemd, the executable and uid 0 alone (as the
    /// SSH service).
    fn system_daemon(&self, pid: u32, exe: &Path) -> Option<ProtectedReason> {
        let daemon = SYSTEM_DAEMONS
            .iter()
            .find(|d| d.exes.iter().any(|e| Path::new(e) == exe))?;
        if self.real_uid(pid) != Some(0) {
            return None;
        }
        // the review of #678 (P1-1, P2-1): the very file the host installed
        // at that path, not a container's file or a copy at the same name
        if !self.runs_host_image(pid, exe) {
            return None;
        }
        if daemon.units.is_empty() {
            // the package manager has no unit to anchor it: the host's own,
            // in the host's namespaces — never a container's root
            return self.in_host_namespaces(pid).then_some(daemon.reason);
        }
        let in_unit = match self.cgroup_path(pid) {
            Some(path) if has_unit(&path) => {
                daemon_unit_of(&path).is_some_and(|u| unit_in(u, daemon.units))
            }
            _ => !self.host_runs_systemd(),
        };
        in_unit.then_some(daemon.reason)
    }

    /// Lot M19: `pid` carries an administrator's SSH session — logind's
    /// leader of an `sshd` session (real uid 0), or the leader's own child
    /// (the session's user), each an sshd binary in the session's scope.
    /// `exe`: its kernel-resolved executable, `None` when the kernel
    /// refused it (external audit CMB-022: then logind's record, the uid,
    /// the scope and the parent are the anchors, none of which a user can
    /// set).
    fn admin_ssh(&self, pid: u32, exe: Option<&Path>) -> bool {
        if exe.is_some_and(|e| !self.runs_sshd(e)) {
            return false;
        }
        let Some(scope) = self.cgroup_path(pid) else {
            return false;
        };
        let Some(session) = self.ssh_session(&scope) else {
            return false;
        };
        if pid == session.leader {
            return self.real_uid(pid) == Some(0);
        }
        // the privilege-separated child: forked by the leader itself
        self.status_field(pid, "PPid:") == Some(session.leader)
            && self.real_uid(pid) == Some(session.uid)
            && self.real_uid(session.leader) == Some(0)
            && self.cgroup_path(session.leader).as_deref() == Some(scope.as_str())
            && match self.resolve_exe(session.leader) {
                Ok(Some(e)) => self.runs_sshd(&e),
                Ok(None) => false,
                Err(_) => true,
            }
    }

    /// An sshd binary: the SSH service's or OpenSSH's per-connection one.
    fn runs_sshd(&self, exe: &Path) -> bool {
        self.sshd_exes.iter().any(|p| p.as_path() == exe)
            || SSHD_SESSION_EXES.iter().any(|p| Path::new(p) == exe)
    }

    /// Lot M19: logind's record of the `sshd` session whose scope is
    /// `scope` (the cgroup path): its leader and user. A record that does
    /// not name the same scope and user, or another service, is none.
    fn ssh_session(&self, scope: &str) -> Option<SshSession> {
        let (uid, id) = session_scope_of(scope)?;
        let text = crate::state_read::read_state(self.sessions_root.join(id)).ok()?;
        let field = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        };
        let named = field("SCOPE")? == format!("session-{id}.scope");
        let session = SshSession {
            leader: field("LEADER")?.parse().ok()?,
            uid: field("UID")?.parse().ok()?,
        };
        (named && field("SERVICE")? == "sshd" && session.uid == uid).then_some(session)
    }

    /// Lot M19 (the review of #678, P1-1 / P2-1, as `journald_identity`):
    /// the file `pid` runs is the host's file at `exe` — its `(dev, ino)`
    /// the one of the file at that path under the host's root, a file root
    /// owns and no one else may write, in a directory root owns and no one
    /// else may write, that the package database does not disown. A
    /// container's own `/usr/bin/apt`, a copy, or a file replaced since is
    /// another inode.
    fn runs_host_image(&self, pid: u32, exe: &Path) -> bool {
        let Ok(id) = (self.exe_id)(&self.proc_root.join(pid.to_string()).join("exe")) else {
            return false;
        };
        let Some(path) = exe.to_str() else {
            return false;
        };
        let dir_ok = exe.parent().is_some_and(|d| {
            antitamper_bpf::kernel_roots::metadata(
                self.host_root.join(d.strip_prefix("/").unwrap_or(d)),
            )
            .is_ok_and(|m| {
                use std::os::unix::fs::MetadataExt;
                m.is_dir() && m.uid() == self.owner && m.mode() & 0o022 == 0
            })
        });
        dir_ok
            && crate::systemd_executor::packaged(&[path], &self.host_root, self.owner, &*self.owned)
                .contains(&id)
    }

    /// Lot M19 (the review of #678, P1-1): `pid` shares PID 1's mount, PID
    /// and cgroup namespaces (`/proc/<pid>/ns/*`, read as the kernel names
    /// them: `mnt:[<inode>]`). A container's root — its own mount namespace
    /// at least — is not the host's package manager; an unreadable link is
    /// not the host's either.
    fn in_host_namespaces(&self, pid: u32) -> bool {
        ["mnt", "pid", "cgroup"].iter().all(|ns| {
            let of = |p: u32| {
                (self.read_link)(&self.proc_root.join(p.to_string()).join("ns").join(ns)).ok()
            };
            matches!((of(pid), of(1)), (Some(a), Some(b)) if a == b)
        })
    }

    /// Lot 312 (N5): PID 1 runs in systemd's `/init.scope` — a host whose
    /// processes the system manager places in units.
    fn host_runs_systemd(&self) -> bool {
        self.cgroup_path(1)
            .and_then(|p| components(&p).map(|c| c == ["init.scope"]))
            .unwrap_or(false)
    }

    /// External audit CMB-022: `pid`'s executable could not be read
    /// (`err`). Spared only on an anchor it cannot forge — the verified
    /// watchdog slot (PID and start time), or real uid 0 in an SSH unit
    /// or the watchdog's unit of the system manager; otherwise fair game.
    fn judge_unreadable(&self, pid: u32, err: &io::Error) -> Option<ProtectedReason> {
        let (reason, anchor) =
            if self.stack.watchdog_pid() == Some(pid) && self.stack.is_exempt(pid) {
                (
                    Some(ProtectedReason::Watchdog),
                    "the verified watchdog (pid and start time)",
                )
            } else if self.admin_ssh(pid, None) {
                (
                    Some(ProtectedReason::AdminSsh),
                    "logind's sshd session: its leader or the leader's child",
                )
            } else if self.real_uid(pid) == Some(0) {
                // lot M19, the review of #678 (P2-1, P3-5): a system daemon is
                // spared on its image's `(dev, ino)` only, which the kernel
                // refuses with the link — not on its unit alone (a udev
                // `RUN+=` program runs as root in udevd's subtree)
                match self.system_unit(pid) {
                    Some(unit) if is_ssh_unit(&unit) => {
                        (Some(ProtectedReason::SshService), "uid 0 in an SSH unit")
                    }
                    Some(unit) if unit == WATCHDOG_UNIT => (
                        Some(ProtectedReason::Watchdog),
                        "uid 0 in northnarrow-watchdog.service",
                    ),
                    _ => (None, "uid 0 outside the SSH and watchdog units"),
                }
            } else {
                (None, "not uid 0")
            };
        if let Some(held_back) = self.unreadable_warn.hit(Instant::now()) {
            warn!(
                target: "combat.ladder",
                pid,
                error = %err,
                spared = reason.map_or("no", |r| r.as_str()),
                anchor,
                held_back,
                "COMBAT guard: /proc/<pid>/exe unreadable (CAP_SYS_PTRACE missing?) — spared \
                 only on its uid-0 unit, logind's sshd session or the verified watchdog, \
                 otherwise not"
            );
        }
        reason
    }

    /// The real uid of `pid` (`Uid:` in `/proc/<pid>/status`).
    fn real_uid(&self, pid: u32) -> Option<u32> {
        self.status_field(pid, "Uid:")
    }

    /// The first number of the `key` line of `/proc/<pid>/status`.
    fn status_field(&self, pid: u32, key: &str) -> Option<u32> {
        let status =
            crate::state_read::read_state(self.proc_root.join(pid.to_string()).join("status"))
                .ok()?;
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }

    /// `pid`'s cgroup path: the unified hierarchy (`0::/…`), or systemd's
    /// own on a v1 host.
    fn cgroup_path(&self, pid: u32) -> Option<String> {
        let cgroup =
            crate::state_read::read_state(self.proc_root.join(pid.to_string()).join("cgroup"))
                .ok()?;
        super::offender::cgroup_path(&cgroup).map(str::to_string)
    }

    /// External audit CMB-022: the unit of the system manager `pid` runs
    /// in ([`system_unit_of`]) — never one under a user's manager
    /// (`user@<uid>.service`), who names its units as it likes.
    fn system_unit(&self, pid: u32) -> Option<String> {
        system_unit_of(&self.cgroup_path(pid)?).map(str::to_string)
    }
}

/// Lot M19: logind's record of an `sshd` session.
struct SshSession {
    leader: u32,
    uid: u32,
}

/// Lot M19: the user and session id of a logind session scope, as the
/// system manager places it: exactly `/user.slice/user-<uid>.slice/
/// session-<id>.scope` (a user manager's units, below `user@<uid>.service`,
/// are not one; the id names a file: letters and digits only).
fn session_scope_of(path: &str) -> Option<(u32, &str)> {
    let parts = components(path)?;
    let [user, slice, scope] = parts.as_slice() else {
        return None;
    };
    // each a unit's name: `<name>.<type>`, split at its first dot
    let (uid, slice_type) = slice.strip_prefix("user-")?.split_once('.')?;
    let (id, scope_type) = scope.strip_prefix("session-")?.split_once('.')?;
    (*user == "user.slice"
        && slice_type == "slice"
        && scope_type == "scope"
        && !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_alphanumeric()))
    .then_some((uid.parse().ok()?, id))
}

/// The slices the system manager's units of interest live in, from the
/// root (lot 273d: our units' slice of their own, the system manager's
/// too).
const SYSTEM_SLICES: &[&str] = &["system.slice", "northnarrow.slice"];

/// Lot 312 (external bug hunt 1.4, BUG-114, N5): the unit of the system
/// manager a cgroup path places a process in, read by components from the
/// root: one of [`SYSTEM_SLICES`], any sub-slices (`system-sshd.slice`),
/// then ONE unit (`*.service`, `*.scope`), the last component. The deepest
/// unit anywhere in the path was taken: in a container's
/// `/system.slice/docker-<id>.scope/system.slice/ssh.service`, or a
/// service's own subtree `/system.slice/containerd.service/ssh.service`,
/// that was `ssh.service` — a unit the container (or the service) names as
/// it likes. A path with more than one unit is in none of the system
/// manager's.
fn system_unit_of(path: &str) -> Option<&str> {
    let parts = components(path)?;
    let (first, rest) = parts.split_first()?;
    let (unit, slices) = rest.split_last()?;
    (SYSTEM_SLICES.contains(first)
        && slices.iter().all(|c| unit_type(c) == Some("slice"))
        && is_unit(unit))
    .then_some(*unit)
}

/// Lot M19: the unit of the system manager a system daemon runs in — as
/// [`system_unit_of`], and also when the unit delegates a subtree of its
/// own below it (current systemd puts udevd in
/// `systemd-udevd.service/udev`): the first unit after the slices, with
/// no other unit below it.
fn daemon_unit_of(path: &str) -> Option<&str> {
    let parts = components(path)?;
    let (first, rest) = parts.split_first()?;
    if !SYSTEM_SLICES.contains(first) {
        return None;
    }
    let at = rest.iter().position(|c| unit_type(c) != Some("slice"))?;
    let (unit, below) = (rest[at], &rest[at + 1..]);
    (is_unit(unit) && !below.iter().any(|c| is_unit(c))).then_some(unit)
}

/// A unit that runs processes: `*.service` or `*.scope`.
fn is_unit(component: &str) -> bool {
    matches!(unit_type(component), Some("service" | "scope"))
}

/// The type of a unit name (`ssh.service` → `service`), from its last dot.
fn unit_type(component: &str) -> Option<&str> {
    component.rsplit_once('.').map(|(_, t)| t)
}

/// Some component of the path is a unit ([`is_unit`]).
fn has_unit(path: &str) -> bool {
    components(path).is_some_and(|c| c.iter().any(|c| is_unit(c)))
}

/// Lot 312 (external bug hunt 1.4, BUG-122, the coordinator's decision):
/// what sparing a host-critical process covers in a tree kill. The agent,
/// its watchdog and init are protected with their whole tree; the SSH
/// service is spared alone — an offender's process below an sshd is the
/// offender's, and is killed.
pub fn spare_of(reason: ProtectedReason) -> crate::response::kill::Spare {
    use crate::response::kill::Spare;
    match reason {
        ProtectedReason::Init | ProtectedReason::AgentSelf | ProtectedReason::Watchdog => {
            Spare::tree(reason.as_str())
        }
        ProtectedReason::SshService
        | ProtectedReason::Journald
        | ProtectedReason::Udevd
        | ProtectedReason::PackageManager
        | ProtectedReason::AdminSsh => Spare::process(reason.as_str()),
    }
}

/// An SSH unit ([`SSH_UNIT_PREFIXES`]).
fn is_ssh_unit(unit: &str) -> bool {
    SSH_UNIT_PREFIXES.iter().any(|p| unit.starts_with(p))
}

/// External audit CMB-003: the systemd units the SSH service runs in —
/// Debian/Ubuntu's `ssh.service`, everyone else's `sshd.service`, and
/// their per-connection instances under socket activation.
const SSH_UNIT_PREFIXES: &[&str] = &["ssh.service", "sshd.service", "ssh@", "sshd@"];

impl ProtectedProcs for SystemProtectedProcs {
    fn protected_reason(&self, pid: u32) -> Option<ProtectedReason> {
        if pid == 1 {
            return Some(ProtectedReason::Init);
        }
        // `agent_pid` is never 0/1 (own PID), so order vs. init is moot.
        if pid == self.agent_pid {
            return Some(ProtectedReason::AgentSelf);
        }
        let exe = match self.resolve_exe(pid) {
            Ok(Some(exe)) => exe,
            Ok(None) => return None,
            Err(e) => return self.judge_unreadable(pid, &e),
        };
        // Watchdog: the refreshed slot names the PID, but re-verify the exe
        // inline so a PID recycled to a different binary between refreshes
        // does NOT inherit the watchdog's kill/net-cut immunity.
        if self.stack.watchdog_pid() == Some(pid) && exe == self.watchdog_exe {
            return Some(ProtectedReason::Watchdog);
        }
        if self.is_ssh_service(pid, &exe) {
            return Some(ProtectedReason::SshService);
        }
        if self.admin_ssh(pid, Some(&exe)) {
            return Some(ProtectedReason::AdminSsh);
        }
        self.system_daemon(pid, &exe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use tempfile::TempDir;

    const WD_EXE: &str = "/usr/local/bin/northnarrow-watchdog";
    const SSHD_EXE: &str = "/usr/sbin/sshd";

    /// Create `<proc_root>/<pid>/exe` as a symlink to `target`.
    fn link_exe(proc_root: &Path, pid: u32, target: &str) {
        let dir = proc_root.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        symlink(target, dir.join("exe")).unwrap();
    }

    fn guard(proc_root: &Path, agent_pid: u32, stack: ExemptPids) -> SystemProtectedProcs {
        SystemProtectedProcs::with_parts(
            agent_pid,
            stack,
            proc_root,
            PathBuf::from(WD_EXE),
            vec![PathBuf::from(SSHD_EXE)],
        )
    }

    #[test]
    fn recognizes_init_agent_and_watchdog() {
        let tmp = TempDir::new().unwrap();
        link_exe(tmp.path(), 4300, WD_EXE); // the watchdog's verified binary
        let stack = ExemptPids::with_agent(4242);
        stack.set_watchdog(4300, 1);
        let g = guard(tmp.path(), 4242, stack);
        assert_eq!(g.protected_reason(1), Some(ProtectedReason::Init));
        assert_eq!(g.protected_reason(4242), Some(ProtectedReason::AgentSelf));
        assert_eq!(g.protected_reason(4300), Some(ProtectedReason::Watchdog));
        // A normal PID is not protected.
        assert_eq!(g.protected_reason(9999), None);
    }

    #[test]
    fn watchdog_protection_follows_the_refreshed_slot() {
        let tmp = TempDir::new().unwrap();
        link_exe(tmp.path(), 5000, WD_EXE);
        let stack = ExemptPids::with_agent(10);
        let g = guard(tmp.path(), 10, stack.clone());
        // No watchdog verified yet → PID 5000 is fair game.
        assert_eq!(g.protected_reason(5000), None);
        // Refresh task verifies the watchdog → it becomes protected.
        stack.set_watchdog(5000, 1);
        assert_eq!(g.protected_reason(5000), Some(ProtectedReason::Watchdog));
        // Watchdog restart clears the slot → old PID is fair game again.
        stack.clear_watchdog();
        assert_eq!(g.protected_reason(5000), None);
    }

    // PID-reuse race: the refreshed slot still names 5000, but that PID was
    // recycled to a *different* binary in the gap between 30 s refreshes.
    // The inline exe re-check must deny it the watchdog's immunity.
    #[test]
    fn recycled_watchdog_pid_with_wrong_exe_is_not_protected() {
        let tmp = TempDir::new().unwrap();
        link_exe(tmp.path(), 5000, "/usr/bin/attacker");
        let stack = ExemptPids::with_agent(10);
        stack.set_watchdog(5000, 1);
        let g = guard(tmp.path(), 10, stack);
        assert_eq!(
            g.protected_reason(5000),
            None,
            "a recycled watchdog PID whose exe no longer matches must NOT inherit immunity"
        );
    }

    // A dead watchdog PID (slot set, but no /proc entry) is not spared.
    #[test]
    fn watchdog_pid_with_no_proc_entry_is_not_protected() {
        let tmp = TempDir::new().unwrap();
        let stack = ExemptPids::with_agent(10);
        stack.set_watchdog(5000, 1); // nothing linked at <tmp>/5000/exe
        let g = guard(tmp.path(), 10, stack);
        assert_eq!(g.protected_reason(5000), None);
    }

    /// `<proc_root>/<pid>/status` (real uid) and `cgroup` (unified path).
    fn proc_identity(proc_root: &Path, pid: u32, uid: u32, cgroup: &str) {
        let dir = proc_root.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("status"),
            format!("Name:\tsshd\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        fs::write(dir.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
    }

    #[test]
    fn recognizes_sshd_by_kernel_resolved_exe() {
        let tmp = TempDir::new().unwrap();
        link_exe(tmp.path(), 800, SSHD_EXE);
        proc_identity(tmp.path(), 800, 0, "/system.slice/ssh.service");
        link_exe(tmp.path(), 801, "/usr/bin/python3"); // a non-sshd process
        proc_identity(tmp.path(), 801, 0, "/system.slice/ssh.service");
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10));
        assert_eq!(g.protected_reason(800), Some(ProtectedReason::SshService));
        assert_eq!(g.protected_reason(801), None);
        // A PID with no /proc entry resolves to None (not a crash).
        assert_eq!(g.protected_reason(999_999), None);
    }

    /// External audit CMB-003: the SSH service, not whoever runs its
    /// binary — a user's own sshd, or root's sshd outside the unit, is
    /// fair game; socket-activated instances and RHEL's unit name are
    /// the service; with no systemd unit at all, exe and uid 0 decide.
    #[test]
    fn sshd_exe_outside_the_ssh_unit_is_not_protected() {
        let tmp = TempDir::new().unwrap();
        let cases: &[(u32, u32, &str, bool)] = &[
            (
                900,
                1000,
                "/user.slice/user-1000.slice/session-3.scope",
                false,
            ),
            (901, 1000, "/system.slice/ssh.service", false),
            (902, 0, "/user.slice/user-1000.slice/session-3.scope", false),
            (903, 0, "/system.slice/sshd.service", true),
            (
                904,
                0,
                "/system.slice/system-sshd.slice/sshd@1-10.0.0.1:22-10.0.0.2:51515.service",
                true,
            ),
            (905, 0, "/", true),
        ];
        for &(pid, uid, cgroup, _) in cases {
            link_exe(tmp.path(), pid, SSHD_EXE);
            proc_identity(tmp.path(), pid, uid, cgroup);
        }
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10));
        for &(pid, _, cgroup, protected) in cases {
            assert_eq!(
                g.protected_reason(pid).is_some(),
                protected,
                "case {pid} (its real id in the table above) in {cgroup}"
            );
        }
    }

    /// Lot M19 (the brief's "the admin's sshd"): the SSH session an
    /// administrator is logged in with — logind's leader of an `sshd`
    /// session and the leader's own child, `sshd-session` on OpenSSH 9.8+
    /// (the layout Debian 13's lab guest shows) or `sshd` before — is
    /// spared, also when the kernel refuses its executable. A root sshd
    /// started by hand in a session, the session's shell, a user's copy of
    /// the binary, another service's session and every record that does
    /// not match (another scope, user, leader binary or place) are not.
    #[test]
    fn an_administrator_s_ssh_session_is_never_contained_or_killed() {
        use ProtectedReason::{AdminSsh, SshService};
        const SESSION_EXE: &str = "/usr/lib/openssh/sshd-session";
        const S10: &str = "/user.slice/user-1000.slice/session-10.scope";
        let tmp = TempDir::new().unwrap();
        let sessions = tmp.path().join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        // logind's records: (id, UID, SCOPE's id, SERVICE, LEADER)
        for (id, uid, scope, service, leader) in [
            ("10", 1000, "10", "sshd", 1376),
            ("11", 1000, "11", "login", 1600),
            ("12", 1000, "12", "sshd", 1700),
            ("13", 0, "13", "sshd", 1800),
            ("14", 1000, "15", "sshd", 1900),
            ("16", 1000, "16", "sshd", 2000),
            ("17", 1000, "17", "sshd", 2100),
            ("18", 1000, "18", "sshd", 2200),
            ("20", 1000, "20", "sshd", 2300),
            ("21", 1000, "21", "sshd", 2400),
            ("22", 1000, "22", "sshd", 2500),
            ("x.y", 1000, "x.y", "sshd", 2600),
        ] {
            fs::write(
                sessions.join(id),
                format!(
                    "UID={uid}\nUSER=nn\nSTATE=active\nREMOTE=1\nTYPE=tty\nCLASS=user\n\
                     SCOPE=session-{scope}.scope\nSERVICE={service}\nLEADER={leader}\n"
                ),
            )
            .unwrap();
        }
        let s = |id: &str| format!("/user.slice/user-1000.slice/session-{id}.scope");
        type Case<'a> = (u32, u32, u32, &'a str, String, Option<ProtectedReason>);
        let cases: Vec<Case> = vec![
            // the listener: the SSH service
            (
                729,
                1,
                0,
                SSHD_EXE,
                "/system.slice/ssh.service".into(),
                Some(SshService),
            ),
            // session 10: the monitor (leader), its child as the user
            (1376, 729, 0, SESSION_EXE, S10.into(), Some(AdminSsh)),
            (1384, 1376, 1000, SESSION_EXE, S10.into(), Some(AdminSsh)),
            // the shell, a user's copy of the binary, a root sshd by hand
            (1385, 1384, 1000, "/usr/bin/bash", S10.into(), None),
            (1386, 1385, 1000, SESSION_EXE, S10.into(), None),
            (1387, 1385, 0, SSHD_EXE, S10.into(), None),
            // the leader's child as another user, or another binary
            (1388, 1376, 0, SESSION_EXE, S10.into(), None),
            (1389, 1376, 1000, "/usr/bin/python3", S10.into(), None),
            // a console login's leader running sshd
            (1600, 1, 0, SSHD_EXE, s("11"), None),
            // a leader that runs another binary, and its child
            (1700, 1, 0, "/usr/bin/python3", s("12"), None),
            (1701, 1700, 1000, SESSION_EXE, s("12"), None),
            // root's own session, OpenSSH before 9.8
            (
                1800,
                729,
                0,
                SSHD_EXE,
                "/user.slice/user-0.slice/session-13.scope".into(),
                Some(AdminSsh),
            ),
            (
                1801,
                1800,
                0,
                SSHD_EXE,
                "/user.slice/user-0.slice/session-13.scope".into(),
                Some(AdminSsh),
            ),
            // a record naming another scope
            (1900, 1, 0, SSHD_EXE, s("14"), None),
            // another user's slice than the record's
            (
                2000,
                1,
                0,
                SSHD_EXE,
                "/user.slice/user-1001.slice/session-16.scope".into(),
                None,
            ),
            // a user manager's unit named like a session
            (
                2100,
                1,
                0,
                SSHD_EXE,
                "/user.slice/user-1000.slice/user@1000.service/app.slice/session-17.scope".into(),
                None,
            ),
            // the leader outside its scope: its child is not the session's
            (
                2200,
                1,
                0,
                SSHD_EXE,
                "/system.slice/ssh.service".into(),
                Some(SshService),
            ),
            (2201, 2200, 1000, SESSION_EXE, s("18"), None),
            // a leader whose binary was unlinked while it ran, and its child
            (
                2300,
                1,
                0,
                "/usr/lib/openssh/sshd-session (deleted)",
                s("20"),
                None,
            ),
            (2301, 2300, 1000, SESSION_EXE, s("20"), None),
            // a leader that is not root, and its child
            (2400, 1, 1000, SESSION_EXE, s("21"), None),
            (2401, 2400, 1000, SESSION_EXE, s("21"), None),
            // a scope outside the users' slice, an id that is no plain name
            (
                2500,
                1,
                0,
                SSHD_EXE,
                "/machine.slice/user-1000.slice/session-22.scope".into(),
                None,
            ),
            (2600, 1, 0, SSHD_EXE, s("x.y"), None),
        ];
        for (pid, ppid, uid, exe, cgroup, _) in &cases {
            link_exe(tmp.path(), *pid, exe);
            let dir = tmp.path().join(pid.to_string());
            fs::write(
                dir.join("status"),
                format!("Name:\tsshd-session\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
            )
            .unwrap();
            fs::write(dir.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
        }
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10)).with_sessions_root(&sessions);
        for (pid, _, _, _, cgroup, want) in &cases {
            assert_eq!(
                g.protected_reason(*pid),
                *want,
                "case {pid} (its row in the table above) in {cgroup}"
            );
        }
        assert!(
            !AdminSsh.escalates(),
            "an operator's session never isolates the host"
        );
        assert!(
            !spare_of(AdminSsh).tree,
            "only the session's sshd is spared: the shell and what it runs are judged"
        );
        // without the records (no logind), nothing in a session is spared
        let none = guard(tmp.path(), 10, ExemptPids::with_agent(10));
        assert_eq!(none.protected_reason(1376), None);
        assert_eq!(none.protected_reason(1384), None);

        // external audit CMB-022: the kernel refuses every executable — the
        // session's leader and its child stay spared on logind's record, the
        // uid, the scope and the parent; the others do not
        let blind = guard(tmp.path(), 10, ExemptPids::with_agent(10))
            .with_sessions_root(&sessions)
            .with_read_link(|_| Err(io::Error::from_raw_os_error(libc::EACCES)));
        for (pid, want) in [
            (1376, Some(AdminSsh)),
            (1384, Some(AdminSsh)),
            (1385, None),
            (1386, None),
            (1387, None),
            (1388, None),
            (2201, None),
        ] {
            assert_eq!(blind.protected_reason(pid), want, "unreadable case {pid}");
        }
    }

    /// A fixture host under `<root>/host`: the binaries at `paths`, owned
    /// by the test's user (root's stand-in), in directories no one else may
    /// write. Returns the host's root.
    fn host_files(root: &Path, paths: &[&str]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let host = root.join("host");
        for p in paths {
            let f = host.join(p.trim_start_matches('/'));
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            let mut d = f.parent().unwrap();
            while d.starts_with(&host) {
                fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
                d = d.parent().unwrap();
            }
            fs::write(&f, p.as_bytes()).unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        }
        host
    }

    /// The `(dev, ino)` of `path`, the kernel's encoding.
    fn file_id(path: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(path).unwrap();
        (
            crate::anti_tamper::filesystem::stat_dev_to_kernel_dev(m.dev()),
            m.ino(),
        )
    }

    /// The fixture's stand-in for the file a process's `exe` link names:
    /// `<proc>/<pid>/exe.id` (`dev ino`).
    fn exe_id_fixture(link: &Path) -> io::Result<(u64, u64)> {
        let t = fs::read_to_string(link.with_file_name("exe.id"))?;
        let mut n = t.split_whitespace().map(|x| x.parse::<u64>().ok());
        match (n.next().flatten(), n.next().flatten()) {
            (Some(dev), Some(ino)) => Ok((dev, ino)),
            _ => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    /// Process `pid` runs the file whose identity is `id`, in the mount,
    /// PID and cgroup namespaces numbered `ns`.
    fn runs(proc_root: &Path, pid: u32, id: (u64, u64), ns: [u64; 3]) {
        let dir = proc_root.join(pid.to_string());
        fs::create_dir_all(dir.join("ns")).unwrap();
        fs::write(dir.join("exe.id"), format!("{} {}", id.0, id.1)).unwrap();
        for (kind, n) in ["mnt", "pid", "cgroup"].iter().zip(ns) {
            symlink(format!("{kind}:[{n}]"), dir.join("ns").join(kind)).unwrap();
        }
    }

    /// The host's namespaces (PID 1's).
    const HOST_NS: [u64; 3] = [4026531841, 4026531836, 4026531835];

    /// The guard of a fixture host whose binaries are under `host`.
    fn host_guard(proc_root: &Path, host: &Path, owned: PackageDb) -> SystemProtectedProcs {
        use std::os::unix::fs::MetadataExt;
        let owner = fs::metadata(host).unwrap().uid();
        guard(proc_root, 10, ExemptPids::with_agent(10)).with_host(
            host,
            owner,
            owned,
            exe_id_fixture,
        )
    }

    /// Lot M19 (the one comma rule): a dirty boot had the agent net-cut
    /// the host's journald. journald, udevd and a package manager running as
    /// root in their units are spared — the process alone, never pushing
    /// the ladder to ISOLATE; the same binaries elsewhere, as another user,
    /// deleted, or another binary in their units, are not. The review of
    /// #678 (P1-1, P2-1): only the host's own binary — the very file at
    /// that path on the host (`(dev, ino)`), root's, written by no one else
    /// and not disowned by the package database — and, for a package
    /// manager, which has no unit, only in the host's mount, PID and cgroup
    /// namespaces: a container's root with its own `/usr/bin/apt`, a copy
    /// shown at the same path, or a binary another user may write is not.
    #[test]
    fn the_host_s_system_daemons_are_never_contained_or_killed() {
        use ProtectedReason::{Journald, PackageManager, Udevd};
        const JOURNALD: &str = "/usr/lib/systemd/systemd-journald";
        const SESSION: &str = "/user.slice/user-1000.slice/session-3.scope";
        let tmp = TempDir::new().unwrap();
        let host = host_files(
            tmp.path(),
            &[
                JOURNALD,
                "/lib/systemd/systemd-journald",
                "/usr/bin/udevadm",
                "/usr/lib/systemd/systemd-udevd",
                "/usr/bin/dpkg",
                "/usr/bin/rpm",
                "/usr/bin/apt-get",
                "/usr/bin/apt",
                "/usr/bin/pacman",
            ],
        );
        // a directory another user may write: the file at the path is
        // whatever was renamed into it
        let apk = host_files(tmp.path(), &["/sbin/apk"]).join("sbin/apk");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(apk.parent().unwrap(), fs::Permissions::from_mode(0o775)).unwrap();
        }
        // a binary another user may write, and one the database disowns
        let zypper = host_files(tmp.path(), &["/usr/bin/zypper"]).join("usr/bin/zypper");
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&zypper, fs::Permissions::from_mode(0o775)).unwrap();
        }
        // a container's own tree, and a copy of dpkg
        let container = tmp.path().join("container/usr/bin/apt");
        fs::create_dir_all(container.parent().unwrap()).unwrap();
        fs::write(&container, b"payload").unwrap();
        let copy = tmp.path().join("copy-of-dpkg");
        fs::copy(host.join("usr/bin/dpkg"), &copy).unwrap();
        let id = |p: &str| file_id(&host.join(p.trim_start_matches('/')));
        // a host whose PID 1 is systemd
        link_exe(tmp.path(), 1, "/usr/lib/systemd/systemd");
        proc_identity(tmp.path(), 1, 0, "/init.scope");
        runs(tmp.path(), 1, (0, 1), HOST_NS);
        let cases: &[(u32, &str, u32, &str, Option<ProtectedReason>)] = &[
            (
                354,
                JOURNALD,
                0,
                "/system.slice/systemd-journald.service",
                Some(Journald),
            ),
            (
                355,
                "/lib/systemd/systemd-journald",
                0,
                "/system.slice/system-systemd\\x2djournald.slice/systemd-journald@northnarrow.service",
                Some(Journald),
            ),
            (
                400,
                "/usr/bin/udevadm",
                0,
                "/system.slice/systemd-udevd.service/udev",
                Some(Udevd),
            ),
            (
                401,
                "/usr/lib/systemd/systemd-udevd",
                0,
                "/system.slice/systemd-udevd.service",
                Some(Udevd),
            ),
            (500, "/usr/bin/dpkg", 0, SESSION, Some(PackageManager)),
            (
                501,
                "/usr/bin/rpm",
                0,
                "/system.slice/packagekit.service",
                Some(PackageManager),
            ),
            (
                502,
                "/usr/bin/apt-get",
                0,
                "/system.slice/apt-daily-upgrade.service",
                Some(PackageManager),
            ),
            // a copy of journald run from a shell, outside its units
            (600, JOURNALD, 0, SESSION, None),
            // journald's binary as another user, in its unit
            (
                601,
                JOURNALD,
                1000,
                "/system.slice/systemd-journald.service",
                None,
            ),
            // a unit's own subtree naming udevd's unit
            (
                602,
                "/usr/bin/udevadm",
                0,
                "/system.slice/evil.service/systemd-udevd.service",
                None,
            ),
            // a delegated subtree holding another unit
            (
                603,
                "/usr/bin/udevadm",
                0,
                "/system.slice/systemd-udevd.service/x.service",
                None,
            ),
            // a user's dpkg (dpkg --root in a home)
            (604, "/usr/bin/dpkg", 1000, SESSION, None),
            // another binary in journald's unit
            (
                605,
                "/usr/bin/python3",
                0,
                "/system.slice/systemd-journald.service",
                None,
            ),
            // journald's binary swapped while running
            (
                606,
                "/usr/lib/systemd/systemd-journald (deleted)",
                0,
                "/system.slice/systemd-journald.service",
                None,
            ),
            // no unit at all on a systemd host (a cgroup it was moved to)
            (609, JOURNALD, 0, "/", None),
            // journald's template names, not an instance of it
            (
                610,
                JOURNALD,
                0,
                "/system.slice/systemd-journald@.service",
                None,
            ),
            (
                611,
                JOURNALD,
                0,
                "/system.slice/systemd-journald@northnarrow.socket",
                None,
            ),
            // journald's unit name outside the system manager's slices
            (
                608,
                JOURNALD,
                0,
                "/machine.slice/systemd-journald.service",
                None,
            ),
            // another journald namespace instance's binary in a user's unit
            (
                607,
                JOURNALD,
                0,
                "/user.slice/user-1000.slice/user@1000.service/app.slice/systemd-journald.service",
                None,
            ),
            // the review of #678: a container's root running its own apt
            (
                700,
                "/usr/bin/apt",
                0,
                "/system.slice/docker-1a2b.scope",
                None,
            ),
            // a container sharing the host's /usr (the same file), in its
            // own mount namespace
            (
                701,
                "/usr/bin/apt",
                0,
                "/kubepods.slice/kubepods-pod1.slice/cri-containerd-3c4d.scope",
                None,
            ),
            // a copy shown at dpkg's path (a bind mount, the host's
            // namespaces)
            (702, "/usr/bin/dpkg", 0, SESSION, None),
            // the host's dpkg in a PID namespace of its own
            (703, "/usr/bin/dpkg", 0, SESSION, None),
            // a binary another user may write, one the package database
            // disowns
            (704, "/usr/bin/zypper", 0, SESSION, None),
            (705, "/usr/bin/pacman", 0, SESSION, None),
            // the host's file, in a directory another user may write
            (707, "/sbin/apk", 0, SESSION, None),
            // journald's path, another file (a private mount over it)
            (
                706,
                JOURNALD,
                0,
                "/system.slice/systemd-journald.service",
                None,
            ),
        ];
        for &(pid, exe, uid, cgroup, _) in cases {
            link_exe(tmp.path(), pid, exe);
            proc_identity(tmp.path(), pid, uid, cgroup);
            let path = exe.trim_end_matches(" (deleted)");
            let (file, ns) = match pid {
                700 => (file_id(&container), [1, 2, 3]),
                701 => (id("/usr/bin/apt"), [1, HOST_NS[1], HOST_NS[2]]),
                702 | 706 => (file_id(&copy), HOST_NS),
                703 => (id(path), [HOST_NS[0], 2, HOST_NS[2]]),
                704 => (file_id(&zypper), HOST_NS),
                605 => ((0, 605), HOST_NS),
                _ => (id(path), HOST_NS),
            };
            runs(tmp.path(), pid, file, ns);
        }
        let g = host_guard(
            tmp.path(),
            &host,
            Box::new(|p| (p == Path::new("/usr/bin/pacman")).then_some(false)),
        );
        for &(pid, exe, _, cgroup, want) in cases {
            let got = g.protected_reason(pid);
            assert_eq!(got, want, "case {pid}: {exe} in {cgroup}");
            if let Some(reason) = got {
                assert!(
                    !reason.escalates(),
                    "case {pid}: a system daemon must never push the ladder to ISOLATE"
                );
                assert!(
                    !spare_of(reason).tree,
                    "case {pid}: only the daemon itself is spared, not what runs below it"
                );
            }
        }
        // a fixture host with no binaries of its own: nothing is spared
        let bare = guard(tmp.path(), 10, ExemptPids::with_agent(10));
        assert_eq!(bare.protected_reason(354), None);
        assert_eq!(bare.protected_reason(500), None);
        // a host whose PID 1 is not systemd: the executable and uid 0 decide
        let other = TempDir::new().unwrap();
        link_exe(other.path(), 1, "/sbin/init");
        proc_identity(other.path(), 1, 0, "/");
        link_exe(other.path(), 354, JOURNALD);
        proc_identity(other.path(), 354, 0, "/");
        runs(other.path(), 354, id(JOURNALD), HOST_NS);
        let g = host_guard(other.path(), &host, Box::new(|_| None));
        assert_eq!(g.protected_reason(354), Some(Journald));
        // the agent's stack, init and the SSH service still escalate
        for reason in [
            ProtectedReason::Init,
            ProtectedReason::AgentSelf,
            ProtectedReason::Watchdog,
            ProtectedReason::SshService,
        ] {
            assert!(reason.escalates(), "{reason}");
        }
    }

    /// Lot M19, the review of #678 (P2-1, P3-5): without `CAP_SYS_PTRACE`
    /// the kernel refuses journald's and udevd's `exe` link, and their
    /// image's `(dev, ino)` with it. The unit alone is no anchor (a udev
    /// `RUN+=` program runs as root in udevd's subtree): not spared, as a
    /// package manager is not (the boot declares the missing capability).
    #[test]
    fn an_unreadable_system_daemon_is_not_spared_on_its_unit_alone() {
        let tmp = TempDir::new().unwrap();
        link_exe(tmp.path(), 1, "/usr/lib/systemd/systemd");
        proc_identity(tmp.path(), 1, 0, "/init.scope");
        let cases: &[(u32, u32, &str)] = &[
            (354, 0, "/system.slice/systemd-journald.service"),
            (400, 0, "/system.slice/systemd-udevd.service"),
            (401, 0, "/system.slice/systemd-udevd.service/udev"),
            (601, 1000, "/system.slice/systemd-journald.service"),
            (500, 0, "/user.slice/user-1000.slice/session-3.scope"),
        ];
        for &(pid, uid, cgroup) in cases {
            link_exe(tmp.path(), pid, DENIED);
            proc_identity(tmp.path(), pid, uid, cgroup);
        }
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10)).with_read_link(read_link_denying);
        for &(pid, _, cgroup) in cases {
            assert_eq!(g.protected_reason(pid), None, "case {pid} in {cgroup}");
        }
    }

    /// Lot 311: the SSH service whose `status` shows a `comm` that is not
    /// UTF-8 is still told by its real uid. On main its `status` was
    /// unreadable as text: the uid unknown, the service not spared.
    #[test]
    fn sshd_whose_comm_is_not_utf8_is_still_the_ssh_service() {
        let tmp = TempDir::new().unwrap();
        link_exe(tmp.path(), 806, SSHD_EXE);
        proc_identity(tmp.path(), 806, 0, "/system.slice/ssh.service");
        fs::write(
            tmp.path().join("806").join("status"),
            b"Name:\t\xff\xfe\nUid:\t0\t0\t0\t0\n",
        )
        .unwrap();
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10));
        assert_eq!(g.protected_reason(806), Some(ProtectedReason::SshService));
    }

    /// Lot 311: root's sshd in a cgroup named with bytes that are not UTF-8
    /// (outside the SSH unit) is not the service. On main the `cgroup`
    /// read failed and it read as a host without systemd, where exe and
    /// uid 0 decide: spared.
    #[test]
    fn sshd_in_a_cgroup_whose_name_is_not_utf8_is_not_the_ssh_service() {
        let tmp = TempDir::new().unwrap();
        link_exe(tmp.path(), 807, SSHD_EXE);
        proc_identity(tmp.path(), 807, 0, "/");
        fs::write(
            tmp.path().join("807").join("cgroup"),
            b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/\xff.scope\n",
        )
        .unwrap();
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10));
        assert_eq!(g.protected_reason(807), None);
    }

    #[test]
    fn deleted_sshd_binary_is_not_trusted() {
        let tmp = TempDir::new().unwrap();
        // A swapped/unlinked sshd: the kernel appends " (deleted)".
        link_exe(tmp.path(), 802, "/usr/sbin/sshd (deleted)");
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10));
        assert_eq!(
            g.protected_reason(802),
            None,
            "a deleted/substituted sshd binary must NOT earn protection"
        );
    }

    /// External audit CMB-022: the target of an exe link the kernel refuses
    /// to resolve in these tests (`EACCES`, as for a cross-uid,
    /// non-dumpable or more privileged process without `CAP_SYS_PTRACE`).
    const DENIED: &str = "/nn-test/EACCES";

    /// `fs::read_link`, with [`DENIED`] answered `PermissionDenied`.
    fn read_link_denying(link: &Path) -> io::Result<PathBuf> {
        match fs::read_link(link) {
            Ok(t) if t == Path::new(DENIED) => Err(io::Error::from_raw_os_error(libc::EACCES)),
            r => r,
        }
    }

    /// `<proc_root>/<pid>/stat` whose `starttime` (field 22) is `ticks`.
    fn write_started(proc_root: &Path, pid: u32, ticks: u64) {
        let dir = proc_root.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        // `comm` with a space and a parenthesis, as a process may name itself.
        fs::write(
            dir.join("stat"),
            format!("{pid} (wd) x) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {ticks} 0 0\n"),
        )
        .unwrap();
    }

    /// The guard over `proc_root` whose `readlink` refuses [`DENIED`].
    fn denying_guard(proc_root: &Path, stack: ExemptPids) -> SystemProtectedProcs {
        guard(proc_root, 10, stack).with_read_link(read_link_denying)
    }

    /// External audit CMB-022: the watchdog the refresh task verified (its
    /// PID with the start time recorded then) is spared when its exe can no
    /// longer be read; the same PID started later (recycled) is not.
    #[test]
    fn an_unreadable_exe_with_the_watchdog_identity_is_spared() {
        let tmp = TempDir::new().unwrap();
        let stack = ExemptPids::with_agent_on(10, tmp.path());
        link_exe(tmp.path(), 5000, DENIED);
        write_started(tmp.path(), 5000, 777);
        stack.set_watchdog(5000, 777);
        let g = denying_guard(tmp.path(), stack.clone());
        assert_eq!(g.protected_reason(5000), Some(ProtectedReason::Watchdog));
        // A process that drew the PID since (another start) is not.
        write_started(tmp.path(), 5000, 9_000);
        assert_eq!(g.protected_reason(5000), None);
        // Nor any PID while no watchdog is verified.
        write_started(tmp.path(), 5000, 777);
        stack.clear_watchdog();
        assert_eq!(g.protected_reason(5000), None);
    }

    /// External audit CMB-022: an SSH daemon whose exe cannot be read
    /// (`sshd` runs with every capability; its privilege-separation
    /// processes are not dumpable) is spared as uid 0 in an SSH unit of the
    /// system manager; the watchdog likewise in its own unit (its slot is
    /// empty when the refresh cannot read its exe either).
    #[test]
    fn an_unreadable_exe_of_a_root_sshd_unit_is_spared() {
        let tmp = TempDir::new().unwrap();
        let cases: &[(u32, &str, ProtectedReason)] = &[
            (
                800,
                "/system.slice/ssh.service",
                ProtectedReason::SshService,
            ),
            (
                801,
                "/system.slice/sshd.service",
                ProtectedReason::SshService,
            ),
            (
                802,
                "/system.slice/system-sshd.slice/sshd@1-10.0.0.1:22-10.0.0.2:51515.service",
                ProtectedReason::SshService,
            ),
            (
                803,
                "/system.slice/northnarrow-watchdog.service",
                ProtectedReason::Watchdog,
            ),
            // lot 273d: the units' slice of their own
            (
                804,
                "/northnarrow.slice/northnarrow-watchdog.service",
                ProtectedReason::Watchdog,
            ),
        ];
        for &(pid, cgroup, _) in cases {
            link_exe(tmp.path(), pid, DENIED);
            proc_identity(tmp.path(), pid, 0, cgroup);
        }
        let g = denying_guard(tmp.path(), ExemptPids::with_agent_on(10, tmp.path()));
        for &(pid, cgroup, reason) in cases {
            assert_eq!(g.protected_reason(pid), Some(reason), "{cgroup}");
        }
    }

    /// External audit CMB-022: "unreadable" is no immunity — a process
    /// that made itself non-dumpable, any other uid, root outside those
    /// units, a unit a user's manager named `ssh.service`, a host without
    /// systemd units: all fair game.
    #[test]
    fn an_unreadable_exe_elsewhere_is_not_spared() {
        let tmp = TempDir::new().unwrap();
        let cases: &[(u32, u32, &str)] = &[
            (900, 1000, "/user.slice/user-1000.slice/session-3.scope"),
            (901, 1000, "/system.slice/ssh.service"),
            (902, 0, "/user.slice/user-1000.slice/session-3.scope"),
            (903, 0, "/system.slice/cron.service"),
            (
                904,
                0,
                "/user.slice/user-1000.slice/user@1000.service/app.slice/ssh.service",
            ),
            (
                905,
                1000,
                "/user.slice/user-1000.slice/user@1000.service/app.slice/northnarrow-watchdog.service",
            ),
            (906, 0, "/"),
            (907, 0, "/ssh.service"),
            (908, 65534, "/system.slice/northnarrow-watchdog.service"),
        ];
        for &(pid, uid, cgroup) in cases {
            link_exe(tmp.path(), pid, DENIED);
            proc_identity(tmp.path(), pid, uid, cgroup);
        }
        // No status or cgroup readable at all.
        link_exe(tmp.path(), 909, DENIED);
        let g = denying_guard(tmp.path(), ExemptPids::with_agent_on(10, tmp.path()));
        for &(pid, uid, cgroup) in cases {
            assert_eq!(g.protected_reason(pid), None, "uid {uid} in {cgroup}");
        }
        assert_eq!(g.protected_reason(909), None);
        // PID 1 and the agent stay what they are, readable or not.
        link_exe(tmp.path(), 1, DENIED);
        assert_eq!(g.protected_reason(1), Some(ProtectedReason::Init));
        assert_eq!(g.protected_reason(10), Some(ProtectedReason::AgentSelf));
    }

    /// External audit CMB-022: a PID gone between the decision and the
    /// read (`ENOENT`, `ESRCH`) is not "unreadable" — nothing to spare.
    #[test]
    fn a_gone_pid_is_not_unreadable() {
        fn gone(_: &Path) -> io::Result<PathBuf> {
            Err(io::Error::from_raw_os_error(libc::ESRCH))
        }
        let tmp = TempDir::new().unwrap();
        proc_identity(tmp.path(), 800, 0, "/system.slice/ssh.service");
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10)).with_read_link(gone);
        assert!(matches!(g.resolve_exe(800), Ok(None)));
        assert_eq!(g.protected_reason(800), None);
    }

    /// The unreadable-exe WARN: once per period, the calls in between
    /// counted into the next one.
    #[test]
    fn the_unreadable_warning_is_rate_limited() {
        let w = WarnEvery::new(Duration::from_secs(60));
        let t0 = Instant::now();
        assert_eq!(w.hit(t0), Some(0));
        assert_eq!(w.hit(t0 + Duration::from_secs(1)), None);
        assert_eq!(w.hit(t0 + Duration::from_secs(59)), None);
        assert_eq!(w.hit(t0 + Duration::from_secs(60)), Some(2));
        assert_eq!(w.hit(t0 + Duration::from_secs(61)), None);
    }

    /// Lot 312 (external bug hunt 1.4, BUG-114): uid 0, exe unreadable (no
    /// CAP_SYS_PTRACE), in an `ssh.service` nested below another unit of
    /// /system.slice (systemd in a container, or a `mkdir` in a delegated
    /// cgroup). Promise (module doc "of the system manager",
    /// `system_unit` docs): not the host's SSH service.
    #[test]
    fn bug114_unreadable_exe_in_an_ssh_unit_below_a_container_scope_is_not_spared() {
        let tmp = TempDir::new().unwrap();
        let cases: &[(u32, &str)] = &[
            (
                950,
                "/system.slice/docker-abc.scope/system.slice/ssh.service",
            ),
            (951, "/system.slice/containerd.service/ssh.service"),
            (
                952,
                "/system.slice/docker-abc.scope/system.slice/northnarrow-watchdog.service",
            ),
            // the other spellings of the same nesting
            (953, "/system.slice/ssh.service/ssh.service"),
            (
                954,
                "/northnarrow.slice/x.scope/northnarrow-watchdog.service",
            ),
            (
                955,
                "/system.slice/system-sshd.slice/x.service/sshd@1.service",
            ),
            (956, "/system.slice/ssh.service/payload"),
            (957, "/kubepods.slice/system.slice/ssh.service"),
        ];
        for &(pid, cgroup) in cases {
            link_exe(tmp.path(), pid, DENIED);
            proc_identity(tmp.path(), pid, 0, cgroup);
        }
        let g = denying_guard(tmp.path(), ExemptPids::with_agent_on(10, tmp.path()));
        let got: Vec<_> = cases
            .iter()
            .map(|&(pid, _)| g.protected_reason(pid))
            .collect();
        assert_eq!(
            got,
            vec![None; cases.len()],
            "BUG-114: nested units {cases:?} are not the system manager's"
        );
    }

    /// Lot 312, sibling of BUG-114 on the READABLE path (default config,
    /// CAP_SYS_PTRACE held): `is_ssh_service` took the deepest unit too and
    /// had no /system.slice anchor at all. A root process of a container
    /// without a user namespace whose exe resolves to /usr/sbin/sshd (the
    /// path inside its own mount namespace) in a nested `ssh.service` was
    /// spared.
    #[test]
    fn bug114_sibling_readable_sshd_in_a_nested_ssh_unit_is_not_spared() {
        let tmp = TempDir::new().unwrap();
        for (pid, cgroup) in [
            (
                960,
                "/system.slice/docker-abc.scope/system.slice/ssh.service",
            ),
            (
                961,
                "/user.slice/user-1000.slice/user@1000.service/app.slice/ssh.service",
            ),
            (962, "/system.slice/containerd.service/sshd.service"),
        ] {
            link_exe(tmp.path(), pid, SSHD_EXE);
            proc_identity(tmp.path(), pid, 0, cgroup);
            let g = guard(tmp.path(), 10, ExemptPids::with_agent(10));
            assert_eq!(
                g.protected_reason(pid),
                None,
                "BUG-114 sibling: uid 0 sshd in {cgroup} is not the host's SSH service"
            );
        }
    }

    /// Guard (must stay): the host's own SSH and watchdog units.
    #[test]
    fn bug114_guard_the_host_units_stay_spared() {
        let tmp = TempDir::new().unwrap();
        link_exe(tmp.path(), 970, DENIED);
        proc_identity(tmp.path(), 970, 0, "/system.slice/ssh.service");
        link_exe(tmp.path(), 971, DENIED);
        proc_identity(
            tmp.path(),
            971,
            0,
            "/system.slice/system-sshd.slice/sshd@1-10.0.0.1:22-10.0.0.2:51515.service",
        );
        link_exe(tmp.path(), 972, SSHD_EXE);
        proc_identity(tmp.path(), 972, 0, "/system.slice/ssh.service");
        let g = denying_guard(tmp.path(), ExemptPids::with_agent_on(10, tmp.path()));
        assert_eq!(g.protected_reason(970), Some(ProtectedReason::SshService));
        assert_eq!(g.protected_reason(971), Some(ProtectedReason::SshService));
        assert_eq!(g.protected_reason(972), Some(ProtectedReason::SshService));
    }

    /// Lot 312 (N5): a root sshd in a cgroup with no unit at all (a
    /// container under the cgroupfs driver, `/docker/<id>`; the root
    /// cgroup) is spared only on a host without systemd — PID 1 not in
    /// `/init.scope`. It read as "no systemd" on every host. And BUG-121's
    /// host (v1 with cgroup2 mounted: `0::/` for all) is a systemd host by
    /// PID 1's own `name=systemd` line.
    #[test]
    fn n5_a_unitless_cgroup_spares_sshd_only_on_a_host_without_systemd() {
        let tmp = TempDir::new().unwrap();
        for (pid, cgroup) in [(980, "/docker/0123abcd"), (981, "/")] {
            link_exe(tmp.path(), pid, SSHD_EXE);
            proc_identity(tmp.path(), pid, 0, cgroup);
        }
        // unreadable cgroup
        link_exe(tmp.path(), 982, SSHD_EXE);
        proc_identity(tmp.path(), 982, 0, "/");
        fs::remove_file(tmp.path().join("982/cgroup")).unwrap();
        let g = guard(tmp.path(), 10, ExemptPids::with_agent(10));
        // PID 1 unknown, or outside a unit: no systemd — exe and uid 0 decide
        for pid in [980, 981, 982] {
            assert_eq!(
                g.protected_reason(pid),
                Some(ProtectedReason::SshService),
                "{pid}"
            );
        }
        for init in ["/", "/lxc.payload.c1", "/init.scope/x"] {
            proc_identity(tmp.path(), 1, 0, init);
            for pid in [980, 981, 982] {
                assert_eq!(
                    g.protected_reason(pid),
                    Some(ProtectedReason::SshService),
                    "{pid}, PID 1 in {init}"
                );
            }
        }
        // PID 1 in /init.scope: a systemd host, the unit decides
        proc_identity(tmp.path(), 1, 0, "/init.scope");
        for pid in [980, 981, 982] {
            assert_eq!(
                g.protected_reason(pid),
                None,
                "N5: pid {pid} on a systemd host"
            );
        }
        // the v1 host of BUG-121 (cgroup2 mounted once: `0::/` everywhere)
        let v1 = |sys: &str| format!("4:memory:{sys}\n1:name=systemd:{sys}\n0::/\n");
        fs::write(tmp.path().join("1/cgroup"), v1("/init.scope")).unwrap();
        fs::write(
            tmp.path().join("981/cgroup"),
            v1("/user.slice/user-1000.slice/session-3.scope"),
        )
        .unwrap();
        link_exe(tmp.path(), 983, SSHD_EXE);
        proc_identity(tmp.path(), 983, 0, "/");
        fs::write(
            tmp.path().join("983/cgroup"),
            v1("/system.slice/ssh.service"),
        )
        .unwrap();
        assert_eq!(g.protected_reason(981), None, "BUG-121: a session's sshd");
        assert_eq!(g.protected_reason(983), Some(ProtectedReason::SshService));
    }

    /// Lot 312 (BUG-122, the coordinator's decision): the agent, its
    /// watchdog and init are spared with their tree in a tree kill; the SSH
    /// service alone.
    #[test]
    fn bug122_what_a_spared_reason_covers() {
        use crate::response::kill::Spare;
        for r in [
            ProtectedReason::Init,
            ProtectedReason::AgentSelf,
            ProtectedReason::Watchdog,
        ] {
            assert_eq!(spare_of(r), Spare::tree(r.as_str()), "{r}");
        }
        assert_eq!(
            spare_of(ProtectedReason::SshService),
            Spare::process("ssh-service(sshd)")
        );
    }

    /// The system manager's unit, by components (property over the
    /// alphabet of the paths above): never more than one unit, never
    /// outside the system slices, always the last component.
    #[test]
    fn the_system_unit_is_the_one_unit_under_a_system_slice() {
        let alphabet = [
            "system.slice",
            "northnarrow.slice",
            "system-sshd.slice",
            "user.slice",
            "ssh.service",
            "docker-abc.scope",
            "x",
        ];
        let mut layer = vec![String::new()];
        let mut checked = 0;
        for _ in 0..4 {
            let mut next = Vec::new();
            for p in &layer {
                for c in alphabet {
                    let path = format!("{p}/{c}");
                    let parts: Vec<&str> = path[1..].split('/').collect();
                    let units = parts.iter().filter(|c| is_unit(c)).count();
                    let got = system_unit_of(&path);
                    let want = (units == 1
                        && is_unit(parts[parts.len() - 1])
                        && SYSTEM_SLICES.contains(&parts[0])
                        && parts[1..parts.len() - 1]
                            .iter()
                            .all(|c| unit_type(c) == Some("slice")))
                    .then(|| parts[parts.len() - 1]);
                    assert_eq!(got, want, "{path}");
                    checked += 1;
                    next.push(path);
                }
            }
            layer = next;
        }
        assert!(checked > 2000, "{checked}");
    }
}
