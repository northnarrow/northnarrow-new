//! Lot 279: what the exec pump read of an exec of a kernel-module tool, AT
//! the exec — what its event does not carry and R011 judges beside the
//! command line's syntax ([`super::kmod_invocation`]):
//!
//! - **the program**: the file the kernel executed (`exe`'s device and
//!   inode, from the LSM hook) is the system's module tool — the one file
//!   `/usr/bin/kmod` resolves to, as the pump stats it then (the links the
//!   distribution installs execute that file). A copy, a file of its own
//!   under a tool's name, a file of another filesystem, an exec the hook
//!   did not describe (tracepoint mode) is not; nothing is when
//!   `/usr/bin/kmod` and `/bin/kmod` are two different files (one file
//!   under both names, a merged `/usr`, is the tool: the re-check of #498,
//!   N-3);
//! - **the environment**: the process's `/proc/<pid>/environ`, tied to the
//!   exec by a pidfd and its start time, holds neither `MODPROBE_OPTIONS`
//!   (options kmod puts in front of the command line: `-d`, `-C`, `--`…,
//!   which the sensor does not see) nor the dynamic linker's `LD_PRELOAD`,
//!   `LD_AUDIT`, `LD_LIBRARY_PATH` (code of the caller's choosing in the
//!   tool). One read: killed, whatever became of the process — evidence,
//!   not a false positive (the coordinator, 04/11). A RUNNING
//!   process whose environment could not be read, an environment over
//!   1 MiB, an unknown start: killed, nothing told it apart. A process that
//!   had EXITED before its environment could be read — no process with its
//!   pid, its pid another process's (its start not the exec's), a zombie,
//!   past its exit with its memory gone whatever was read then — is not
//!   killed: a kill would reach no one and leave only a false High kill
//!   (the coordinator's decision of 04/11, the re-review's conditions); an
//!   invocation R011 would record otherwise is recorded, its environment
//!   not verified ([`Environment::Exited`]). A leader that exited while
//!   another thread of its process runs on (`pthread_exit`) has not: the
//!   environment is read through that thread, refused when it cannot be
//!   read whole (the re-check of #498, DC-A) — or when no thread is seen
//!   while the kernel counts more than one (DC-B). An empty environment read
//!   from the running process is one (libxtables runs `modprobe` with
//!   none). Best effort: a short-lived `modprobe` may exit before the pump
//!   reads it, the likelier as a burst of execs slows the pump; code
//!   injected into the tool may outlive it in a child it forked, which
//!   R011's kill of the tool would not reach (N-1).
//!
//! The core reads none of it (nn-linux's `sensors::kmod_exec` does, on the
//! exec pump's thread, for the execs of a module tool only); the answer is
//! kept here per exec — (pid, the exec's time) — for the decision. An exec
//! the pump did not read (the replay, a test, an answer evicted) has no
//! facts: R011 kills it, as it killed every exec before lot 279.

use std::collections::{HashMap, VecDeque};
use std::sync::LazyLock;

use nn_model::Event;
use parking_lot::Mutex;

/// Kernel-module load/manage tool comms (design §7.1).
pub const KMOD_TOOLS: &[&str] = &["insmod", "modprobe", "kmod"];

/// What the exec pump read of a module tool's environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Environment {
    /// Read from the running process: no `MODPROBE_OPTIONS`.
    Clean,
    /// The process had exited before its environment could be read (what
    /// was read, if anything, held no `MODPROBE_OPTIONS`): how.
    Exited(String),
    /// Not vouched for (why): R011's kill.
    Refused(String),
}

/// What the exec pump read of one exec of a module tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecFacts {
    /// `Ok` when the executed file is the system's module tool; else why
    /// not.
    pub program: Result<(), String>,
    pub environment: Environment,
    /// Lot 283b: the nearest package manager proper in the exec's lineage
    /// ([`crate::posture::lineage::PACKAGE_MANAGER_EXES`], what the kernel
    /// executed), run by root, as the pump read `/proc` at the exec — the
    /// criterion of [`crate::posture::lineage::AuthSessionTracker::in_package_transaction`],
    /// read while the lineage is alive: a dpkg trigger's `update-initramfs`
    /// runs its hooks from forks of `mkinitramfs` that never execute, gone
    /// by the time the decision walks the lineage (lot 283a's corpus: the
    /// hook `/usr/share/initramfs-tools/hooks/kmod`, comm `kmod`, killed in
    /// an `apt upgrade`). `None`: none found.
    pub package_manager: Option<String>,
    /// Lot 287: the initramfs builder the exec runs under — the nearest
    /// ancestor, from the exec's parent up (`/proc`, read at the exec),
    /// whose own exec the pump saw run, as root, the builder's packaged
    /// file (`/usr/sbin/update-initramfs`, `/usr/sbin/mkinitramfs`,
    /// `/usr/bin/dracut`: the script's device and inode, from the LSM
    /// hook, against that file's — not a copy, not a file under `/tmp`),
    /// and which still runs as root. An administrator's own `sudo
    /// update-initramfs -u` has no package manager in its lineage: its
    /// hook `kmod` was killed (rc 137, lot 283b). `None`: none found, or
    /// the parent not the exec's (its start another).
    pub initramfs_builder: Option<String>,
    /// Lot 287: the interpreter the kernel ran the executed file with,
    /// another file than the one executed (a `#!` script), in a system
    /// tree, not the system's module tool — the process's image
    /// (`/proc/<pid>/exe`, read at the exec, the process still the exec's
    /// by its start); once the process had exited (a kill would reach no
    /// one), the `#!` line of the file the kernel executed, read through a
    /// descriptor with the exec's device and inode (the hook `kmod` run for
    /// its `prereqs` exits within a millisecond). `None`: the file runs as
    /// itself (a tool, a copy of one), or nothing could be read.
    pub interpreter: Option<String>,
    /// Lot 347: the value of `LD_LIBRARY_PATH` when it is the one refused
    /// variable of an environment read whole from the running process
    /// ([`Environment::Refused`] all the same: R011's kill) — containerd's
    /// own `opt` plugin puts it in the environment its children inherit
    /// (`/var/lib/containerd/opt/lib:` on Debian), which R011's runtime
    /// exemption judges. `None` otherwise.
    pub library_path: Option<String>,
    /// Lot 369: what the process's credentials allow, read with its
    /// environment, tied to the exec the same way ([`Credentials`]).
    pub credentials: Credentials,
}

/// Lot 369: the kernel's credentials of a module tool's process, read by
/// the exec pump at the exec (`/proc/<pid>/status`: its four uids and its
/// permitted, effective and ambient capability sets; its user namespace
/// against PID 1's), the process tied to the exec by a pidfd and its start
/// before and after the read. Loading a module takes `CAP_SYS_MODULE` in
/// the initial user namespace (`init_module`, `finit_module`): without it
/// `modprobe` loads nothing (EPERM), and one of a module already loaded
/// exits 0 having done nothing. A process without uid 0 and without that
/// capability in any of its sets cannot gain it but by a new exec (of a
/// set-id or capability-bearing file: an exec judged on its own).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Credentials {
    /// Not read whole from the running exec (it exited first, its start
    /// unknown, a file unreadable): R011 judges it as before.
    #[default]
    NotRead,
    /// It cannot load a module (why).
    CannotLoad(String),
    /// It may: a uid 0 among its ids, or `CAP_SYS_MODULE` in one of its
    /// sets in PID 1's user namespace (or its namespace not known).
    MayLoad,
}

/// `CAP_SYS_MODULE`'s bit (`linux/capability.h`).
pub const CAP_SYS_MODULE: u32 = 16;

/// A `/proc/<pid>/status`'s four uids and its permitted, effective and
/// ambient capability sets; `None` when one does not parse.
fn ids_and_caps(status: &str) -> Option<(Vec<u32>, Vec<u64>)> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(str::trim)
    };
    let uids: Option<Vec<u32>> = field("Uid:")
        .map(|v| v.split_whitespace().map(|u| u.parse().ok()).collect())
        .and_then(|v: Option<Vec<u32>>| v.filter(|v| v.len() == 4));
    let caps: Option<Vec<u64>> = ["CapPrm:", "CapEff:", "CapAmb:"]
        .iter()
        .map(|n| field(n).and_then(|v| u64::from_str_radix(v, 16).ok()))
        .collect();
    Some((uids?, caps?))
}

impl Credentials {
    /// Lot 380 (the rc11 soak on Ubuntu 24.04: `modprobe overlay` as uid
    /// 1000 under `podman info` High once, Low the other times — it had
    /// exited before its credentials were read): what a fork of a process
    /// may do at its first exec, the system's module tool (no set-id bit,
    /// no file capability), from that process's credentials — `threads`,
    /// each of its threads' `status` and whether that thread's user
    /// namespace is not PID 1's (`None`: not known), read while it runs. A
    /// fork starts with its forker's credentials and, before an exec, can
    /// only keep or drop them or move into a new user namespace: it takes a
    /// uid only among its own ids, a capability only from its permitted
    /// set, and the tool's exec grants none. It cannot load a module when
    /// no thread holds a uid 0 and each holds no capability at all in PID
    /// 1's user namespace (not `CAP_SETUID`, which would give it a uid 0,
    /// nor any other) or is in another one, which loads no module. A uid 0,
    /// a capability in PID 1's namespace, a namespace not known: `MayLoad`;
    /// nothing read, a status that does not parse: `NotRead`.
    pub fn of_forker(threads: &[(String, Option<bool>)]) -> Credentials {
        if threads.is_empty() {
            return Credentials::NotRead;
        }
        let mut other_ns = false;
        for (status, other) in threads {
            let Some((uids, caps)) = ids_and_caps(status) else {
                return Credentials::NotRead;
            };
            if uids.contains(&0) {
                return Credentials::MayLoad;
            }
            match other {
                Some(true) => other_ns = true,
                Some(false) if caps.iter().all(|c| *c == 0) => {}
                _ => return Credentials::MayLoad,
            }
        }
        Credentials::CannotLoad(format!(
            "read from the process that forked it, its first exec since: no uid 0 among the ids \
             of any of its threads, and {} — a fork gains no capability before an exec, and the \
             system's tool grants none (lot 380)",
            if other_ns {
                "each holds no capability in PID 1's user namespace (or is in another one, which \
                 loads no module)"
            } else {
                "no capability in any of its sets"
            }
        ))
    }

    /// What `status` (a `/proc/<pid>/status` read from the running exec)
    /// says the process may do; `other_user_ns`: its user namespace is not
    /// PID 1's (`None`: not known).
    pub fn of_status(status: &str, other_user_ns: Option<bool>) -> Credentials {
        let Some((uids, caps)) = ids_and_caps(status) else {
            return Credentials::NotRead;
        };
        if uids.contains(&0) {
            return Credentials::MayLoad;
        }
        let held = caps.iter().any(|c| c & (1 << CAP_SYS_MODULE) != 0);
        if !held {
            return Credentials::CannotLoad(
                "no uid 0 among its ids and no CAP_SYS_MODULE in its permitted, effective or \
                 ambient set: the kernel refuses it any module load"
                    .to_string(),
            );
        }
        if other_user_ns == Some(true) {
            return Credentials::CannotLoad(
                "no uid 0 among its ids, and its CAP_SYS_MODULE is that of a user namespace \
                 other than PID 1's, which loads no module"
                    .to_string(),
            );
        }
        Credentials::MayLoad
    }
}

impl ExecFacts {
    /// Why the exec is not vouched for by what the pump read, if it is not.
    pub fn refusal(&self) -> Option<&str> {
        match (&self.program, &self.environment) {
            (Err(why), _) | (Ok(()), Environment::Refused(why)) => Some(why),
            _ => None,
        }
    }

    /// The process had exited before its environment could be read.
    pub fn exited(&self) -> bool {
        matches!(self.environment, Environment::Exited(_))
    }
}

/// (pid, the exec's time): one exec.
type ExecKey = (u32, u64);

/// The facts the exec pump read, per exec, oldest first out.
#[derive(Default)]
struct Kept {
    facts: HashMap<ExecKey, ExecFacts>,
    order: VecDeque<ExecKey>,
}

impl Kept {
    /// `facts` of the exec `k`, at most `cap` execs kept: past it, the
    /// oldest go.
    fn keep(&mut self, k: ExecKey, facts: ExecFacts, cap: usize) {
        if self.facts.insert(k, facts).is_none() {
            self.order.push_back(k);
        }
        while self.order.len() > cap {
            if let Some(old) = self.order.pop_front() {
                self.facts.remove(&old);
            }
        }
    }
}

static KEPT: LazyLock<Mutex<Kept>> = LazyLock::new(Default::default);

/// The execs [`KEPT`] keeps facts for at most: past it, the oldest go
/// (the decision reads an exec's facts right after its pump sent it).
pub const KEPT_EXECS: usize = 1024;

/// The key of `event`, an exec.
fn key(event: &Event) -> Option<ExecKey> {
    match event {
        Event::ProcessSpawn {
            pid, timestamp_ns, ..
        } => Some((*pid, *timestamp_ns)),
        _ => None,
    }
}

/// The exec pump's call: what it read of `event` (an exec of a module
/// tool), kept for the decision.
pub fn keep(event: &Event, facts: ExecFacts) {
    let Some(k) = key(event) else {
        return;
    };
    KEPT.lock().keep(k, facts, KEPT_EXECS);
}

/// What the exec pump read of `event`, if it read it.
pub fn of(event: &Event) -> Option<ExecFacts> {
    let k = key(event)?;
    KEPT.lock().facts.get(&k).cloned()
}

/// Lot M18 (the review of #676, F1): what a detection record of `event`
/// says it could not verify ([`unverified`]): the environment of a module
/// tool's exec.
pub const UNVERIFIED_ENVIRONMENT: &str = "environment";

/// Lot M18 (the review of #676, F1): what a record of R011 on `event`
/// cannot vouch for, written into the signed record (the agent's
/// `DetectionRecord::unverified`) — [`UNVERIFIED_ENVIRONMENT`] for the exec
/// of a module tool ([`KMOD_TOOLS`]) whose environment the exec pump did not
/// read from the running process: it had exited first
/// ([`Environment::Exited`]), or no facts of the exec are kept (the pump
/// did not read it, or they are no longer kept). Since lot M18 such an exec
/// by root is recorded Low, as one read clean: this field is what tells the
/// two apart in the record, the status and the export. An environment the
/// pump read — clean, or refused (R011's kill) — `None`; not a module
/// tool's exec, `None`.
pub fn unverified(event: &Event) -> Option<&'static str> {
    let Event::ProcessSpawn { comm, .. } = event else {
        return None;
    };
    if !KMOD_TOOLS.contains(&comm.as_str()) {
        return None;
    }
    match of(event).map(|f| f.environment) {
        Some(Environment::Clean | Environment::Refused(_)) => None,
        Some(Environment::Exited(_)) | None => Some(UNVERIFIED_ENVIRONMENT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::rules::testutil::spawn;

    fn exec_at(pid: u32, ts: u64) -> Event {
        let mut e = spawn("modprobe", "/sbin/modprobe");
        if let Event::ProcessSpawn {
            pid: p,
            timestamp_ns,
            ..
        } = &mut e
        {
            (*p, *timestamp_ns) = (pid, ts);
        }
        e
    }

    fn ok() -> ExecFacts {
        ExecFacts {
            program: Ok(()),
            environment: Environment::Clean,
            package_manager: None,
            initramfs_builder: None,
            interpreter: None,
            library_path: None,
            credentials: Default::default(),
        }
    }

    /// Each exec its own facts — (pid, the exec's time): the same pid's
    /// next exec has none until its pump read it.
    #[test]
    fn the_facts_are_kept_per_exec() {
        let e = exec_at(u32::MAX - 1, 279_001);
        assert_eq!(of(&e), None);
        keep(&e, ok());
        assert_eq!(of(&e), Some(ok()));
        assert_eq!(of(&exec_at(u32::MAX - 1, 279_002)), None);
        let env = ExecFacts {
            environment: Environment::Refused("MODPROBE_OPTIONS".into()),
            ..ok()
        };
        keep(&e, env.clone());
        assert_eq!(of(&e), Some(env.clone()));
        assert_eq!(env.refusal(), Some("MODPROBE_OPTIONS"));
        assert!(!env.exited());
        let prog = ExecFacts {
            program: Err("a copy".into()),
            ..env
        };
        assert_eq!(prog.refusal(), Some("a copy"), "the program first");
        assert_eq!(ok().refusal(), None);
        assert!(!ok().exited());
        // exited before its environment could be read: no refusal, noted
        let gone = ExecFacts {
            environment: Environment::Exited("reaped".into()),
            ..ok()
        };
        assert_eq!(gone.refusal(), None);
        assert!(gone.exited());
        let gone_copy = ExecFacts {
            program: Err("a copy".into()),
            ..gone
        };
        assert_eq!(gone_copy.refusal(), Some("a copy"));
        // not an exec: nothing kept, nothing read
        let other = Event::DefenderSignal {
            pid: u32::MAX - 1,
            uid: 0,
            comm: "modprobe".into(),
            target_pid: 1,
            signal: 9,
            timestamp_ns: 279_001,
        };
        keep(&other, ok());
        assert_eq!(of(&other), None);
    }

    /// Named (lot M18, the review of #676, F1): an environment the exec
    /// pump did not read — the process gone first, or no facts kept — is
    /// unverified, said so; one it read, clean or refused, is not; an exec
    /// of another program is not a module tool's.
    #[test]
    fn an_environment_not_read_is_unverified_and_a_read_one_is_not() {
        let e = exec_at(u32::MAX - 3, 676_001);
        assert_eq!(unverified(&e), Some(UNVERIFIED_ENVIRONMENT), "no facts");
        keep(&e, ok());
        assert_eq!(unverified(&e), None, "read clean");
        let refused = ExecFacts {
            environment: Environment::Refused("LD_PRELOAD".into()),
            ..ok()
        };
        keep(&e, refused);
        assert_eq!(unverified(&e), None, "read, refused: R011's kill");
        let gone = ExecFacts {
            environment: Environment::Exited("reaped".into()),
            ..ok()
        };
        keep(&e, gone);
        assert_eq!(unverified(&e), Some(UNVERIFIED_ENVIRONMENT), "exited");
        // not a module tool's exec: nothing to verify
        let mut sh = spawn("sh", "/bin/sh");
        if let Event::ProcessSpawn {
            pid, timestamp_ns, ..
        } = &mut sh
        {
            (*pid, *timestamp_ns) = (u32::MAX - 3, 676_002);
        }
        assert_eq!(unverified(&sh), None);
        let other = Event::DefenderSignal {
            pid: u32::MAX - 3,
            uid: 0,
            comm: "modprobe".into(),
            target_pid: 1,
            signal: 9,
            timestamp_ns: 676_003,
        };
        assert_eq!(unverified(&other), None);
        for tool in KMOD_TOOLS {
            let mut t = spawn(tool, "/usr/bin/kmod");
            if let Event::ProcessSpawn {
                pid, timestamp_ns, ..
            } = &mut t
            {
                (*pid, *timestamp_ns) = (u32::MAX - 3, 676_004);
            }
            assert_eq!(unverified(&t), Some(UNVERIFIED_ENVIRONMENT), "{tool}");
        }
    }

    /// Bounded: past its cap the oldest exec's facts go first, the newest
    /// stay; a key kept again is not counted twice (a local store: the
    /// shared one serves the other tests meanwhile).
    #[test]
    fn the_oldest_facts_go_first() {
        let mut kept = Kept::default();
        for ts in 1..=3 {
            kept.keep((7, ts), ok(), 3);
        }
        kept.keep((7, 3), ok(), 3);
        assert_eq!(kept.order.len(), 3);
        kept.keep((7, 4), ok(), 3);
        assert!(!kept.facts.contains_key(&(7, 1)), "the oldest went");
        for ts in 2..=4 {
            assert_eq!(kept.facts.get(&(7, ts)), Some(&ok()), "{ts}");
        }
        assert_eq!(kept.order, VecDeque::from([(7, 2), (7, 3), (7, 4)]));
    }
}
