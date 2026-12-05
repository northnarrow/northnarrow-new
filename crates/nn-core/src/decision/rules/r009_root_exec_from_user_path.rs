//! R009 — Root execution from a user-writable path.

use std::sync::Arc;

use nn_model::{Event, ResponseAction, Severity, Verdict};

use crate::anti_tamper::trusted_installer::WindowGrant;
use crate::decision::attack::{AttackRef, Tactic};
use crate::decision::host::DecisionHost;
use crate::decision::{Rule, rules::build_verdict};
use crate::posture::AuthSessionTracker;
use crate::posture::host::PostureAgent;
use crate::posture::lineage::AsOf;

/// Lot 2.8j: debconf's preconfigure, the program apt runs before it
/// unpacks (`DPkg::Pre-Install-Pkgs`): it extracts each package's `config`
/// script to `/tmp/<package>.config.XXXXXX` (`apt-extracttemplates`) and
/// runs it as root to ask the package's questions early.
pub use crate::posture::script_args::DEBCONF_PRECONFIGURE;

/// Lot 2.8j: the system's perl, which runs [`DEBCONF_PRECONFIGURE`].
const PERL_EXES: &[&str] = &["/usr/bin/perl"];

/// Lot 2.8j: `path` is a name `apt-extracttemplates` gives a package's
/// `config` script: `/tmp/<package>.config.<six letters or digits>`, the
/// package name a Debian one (lower-case letters, digits, `+`, `-`, `.`;
/// two characters at least, starting with a letter or digit), directly in
/// `/tmp`.
pub fn is_debconf_config_name(path: &str) -> bool {
    let Some(name) = path.strip_prefix("/tmp/") else {
        return false;
    };
    let Some((package, suffix)) = name.rsplit_once(".config.") else {
        return false;
    };
    let package_ok = package.len() >= 2
        && package
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && package
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+-.".contains(c));
    package_ok && suffix.len() == 6 && suffix.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Path prefixes that are user-writable on a typical Linux system.
const USER_WRITABLE_PREFIXES: &[&str] = &["/home/", "/tmp/", "/var/tmp/"];

/// External audit PROC-007: R009 killed every root exec from a home or a
/// temporary directory — `sudo ~/deploy.sh`, a vendor installer unpacked
/// in /tmp, an RPM scriptlet in /var/tmp; it once killed `nn-admin`
/// itself. Two lineages are sanctioned and recorded instead, on the
/// boundaries review 52 drew for the FIM rules: an administrator's sudo/su
/// session at a terminal, and a package manager's transaction. A process
/// that became root any other way — the escalation R009 exists for — has
/// neither, and is still killed.
///
/// Lab PR 166: killed with its tree. The executable is the payload itself;
/// a root dropper from `/tmp` that forked at once kept its child running
/// the same image under init (this rule runs ahead of R001, so the lab saw
/// an R009 kill and no R001 verdict). The record of a sanctioned lineage
/// is unchanged.
///
/// Lab PR 175: the package transaction is the FIM rules' and NN-L-NET-008's
/// ([`AuthSessionTracker::in_package_transaction`]: a package manager
/// proper executed by root whose run covers the exec). It was any `mandb`
/// or package manager in the lineage, whoever ran it and however long
/// before — a record that also kept R001, which runs after this rule, from
/// killing the exec.
///
/// Lot 278: a third lineage is recorded at Low — the process tree of the
/// installer a trusted-installer window was granted to
/// ([`WindowGrant::grantee`]: the process that ran `nn-admin
/// trusted-installer-grant`, by its pid and its start), for what it executes
/// after the grant while the window is open: `install.sh --upgrade`,
/// `uninstall.sh` and their children, run from a checkout in a home or an
/// unpacked tree in `/tmp` by automation without a terminal (Ansible
/// `become`, cloud-init, CI). The tree is found by lineage only, never by a
/// name or a path. The script's own exec comes before its window: outside
/// COMBAT it is recorded, not killed — the engine holds R009's kill below
/// COMBAT ([`crate::decision::posture_floor`]).
pub struct R009RootExecFromUserPath<H: DecisionHost> {
    lineage: Option<AuthSessionTracker<H>>,
    window: Option<Arc<<H as PostureAgent>::InstallerWindow>>,
}

impl<H: DecisionHost> Default for R009RootExecFromUserPath<H> {
    fn default() -> Self {
        Self {
            lineage: None,
            window: None,
        }
    }
}

impl<H: DecisionHost> R009RootExecFromUserPath<H> {
    pub fn new(lineage: AuthSessionTracker<H>) -> Self {
        Self {
            lineage: Some(lineage),
            window: None,
        }
    }

    /// Lot 278: the trusted-installer window whose installer's tree is
    /// recorded at Low.
    pub fn with_installer_window(
        mut self,
        window: Option<Arc<<H as PostureAgent>::InstallerWindow>>,
    ) -> Self {
        self.window = window;
        self
    }

    fn sanctioned(&self, pid: u32, exec_ns: u64) -> bool {
        self.lineage.as_ref().is_some_and(|l| {
            // R-F: as of the exec
            let as_of = AsOf::judged(exec_ns);
            l.is_interactive_admin(pid, as_of) || l.in_package_transaction(pid, as_of)
        })
    }

    /// Lot 2.8j: `pid`'s exec of `filename` at `exec_ns` is debconf's
    /// preconfigure running a package's `config` script, as apt has it before
    /// unpacking ([`DEBCONF_PRECONFIGURE`]): its parent ran the host's file
    /// of the preconfigure (its `#!` exec) or of the system's perl running
    /// it, as root, from a directory root's alone. The review of #690
    /// (F4c, CM-25): and run as its `#!` line has it — the `#!` exec with no
    /// environment that loads code into perl (`PERL5OPT`, `PERL5LIB`, …:
    /// the pump's read, [`kept::ENV_LOADS`]), perl with no option before
    /// the script but `-w` ([`kept::PLAIN_INTERPRETER`]: not `-I/tmp`,
    /// `-M`; its environment already takes the script's identity away).
    fn debconf_preconfigure(&self, pid: u32, ppid: u32, exec_ns: u64, filename: &str) -> bool {
        use crate::posture::lineage::kept;
        let Some(l) = self.lineage.as_ref() else {
            return false;
        };
        if !is_debconf_config_name(filename) {
            return false;
        }
        let as_of = AsOf::judged(exec_ns);
        let Some(parent) = l.parent_identity(pid, as_of) else {
            return false;
        };
        let exe = parent.exe.to_string_lossy();
        // the kernel's exec of the `#!` script itself, as the LSM hook names
        // one (apt's hook runs it by its path; the 22.04 lab), or the
        // system's perl running it (tracepoint mode reads the interpreter)
        let shebang = exe == DEBCONF_PRECONFIGURE && !l.exec_has(ppid, as_of, kept::ENV_LOADS);
        let perl = parent.script() == Some(DEBCONF_PRECONFIGURE)
            && PERL_EXES.contains(&exe.as_ref())
            && l.exec_has(ppid, as_of, kept::PLAIN_INTERPRETER);
        (shebang || perl)
            && l.ran_host_file(ppid, as_of, &exe)
            && l.exec_uid(ppid, as_of) == Some(0)
            && l.is_root_only_host_dir("/usr/sbin")
    }

    /// Lot 278: the open window whose installer `pid` is, or descends
    /// from, for an exec at `exec_ns` after the grant.
    fn installer_window(&self, pid: u32, exec_ns: u64) -> Option<WindowGrant> {
        let lineage = self.lineage.as_ref()?;
        let grant = H::installer_grant(self.window.as_deref()?)?;
        let who = grant.grantee?;
        if exec_ns < who.granted_ns {
            return None;
        }
        lineage
            .descends_from(pid, AsOf::judged(exec_ns), who.pid, who.start_ticks)
            .then_some(grant)
    }
}

impl<H: DecisionHost> Rule for R009RootExecFromUserPath<H> {
    fn id(&self) -> &'static str {
        "R009_RootExecFromUserPath"
    }
    fn name(&self) -> &'static str {
        "Root exec from user-writable path"
    }
    fn category(&self) -> &'static str {
        "privilege_escalation"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[
            AttackRef::new(Tactic::PrivilegeEscalation, "T1548"),
            AttackRef::new(Tactic::PrivilegeEscalation, "T1068"),
        ];
        ATTACK
    }

    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let Event::ProcessSpawn {
            pid,
            ppid,
            uid,
            filename,
            exe,
            timestamp_ns,
            ..
        } = event
        else {
            return None;
        };
        // Review 61: the file the kernel executed, not the caller's string.
        let filename = exe.path_or(filename);
        if *uid != 0 {
            return None;
        }
        if !USER_WRITABLE_PREFIXES
            .iter()
            .any(|p| filename.starts_with(p))
        {
            return None;
        }
        if let Some(g) = self.installer_window(*pid, *timestamp_ns) {
            let who = g.grantee.map_or(0, |w| w.pid);
            return Some(build_verdict(
                self,
                event,
                ResponseAction::Log,
                Severity::Low,
                &format!(
                    "Root execution from user-writable path by the process tree of the \
                     installer the trusted-installer window was granted to (pid {who}, key \
                     {}, until {}) — recorded",
                    g.key_id, g.expires_at
                ),
            ));
        }
        // lot 2.8j: debconf's preconfigure, told by its own identity (the
        // lineage above it may not be read at the agent's start)
        if self.sanctioned(*pid, *timestamp_ns)
            || self.debconf_preconfigure(*pid, *ppid, *timestamp_ns, filename)
        {
            return Some(build_verdict(
                self,
                event,
                ResponseAction::Log,
                Severity::Low,
                "Root execution from user-writable path in an administrator's sudo/su session \
                 or a package transaction — recorded",
            ));
        }
        // Lot 350 (F2-2): why the session was not an administrator's, in the
        // agent's journal (the record's text is unchanged)
        if let Some(why) = self
            .lineage
            .as_ref()
            .and_then(|l| l.not_interactive_admin_because(*pid, AsOf::judged(*timestamp_ns)))
        {
            tracing::info!(
                rule = "R009_RootExecFromUserPath",
                pid = *pid,
                "not an administrator's sudo/su session at a terminal: {why}"
            );
        }
        Some(build_verdict(
            self,
            event,
            ResponseAction::KillProcessTree,
            Severity::High,
            "Root execution from user-writable path — privilege escalation indicator",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // R08b (lab PR 251): on the portable test host.
    use crate::posture::host::testing::TestHost as H;
    type AuthSessionTracker = crate::posture::lineage::AuthSessionTracker<H>;
    type R009RootExecFromUserPath = super::R009RootExecFromUserPath<H>;
    use crate::decision::rules::testutil::spawn_as;

    #[test]
    fn fires_on_root_in_user_path() {
        for path in ["/home/alice/payload", "/tmp/payload", "/var/tmp/payload"] {
            let v = R009RootExecFromUserPath::default()
                .evaluate(&spawn_as(0, "payload", path))
                .unwrap_or_else(|| panic!("should fire on {path}"));
            assert_eq!(v.action, ResponseAction::KillProcessTree);
            assert_eq!(v.severity, Severity::High);
        }
    }

    /// Lab PR 166: a root dropper's forked children die with it.
    #[test]
    fn r009_kills_the_process_tree() {
        let v = R009RootExecFromUserPath::default()
            .evaluate(&spawn_as(0, "dropper", "/tmp/dropper"))
            .expect("fires");
        assert_eq!(v.rule_id, "R009_RootExecFromUserPath");
        assert_eq!(v.action, ResponseAction::KillProcessTree);
    }

    #[test]
    fn ignores_non_root_or_safe_path() {
        // Non-root exec from /tmp is R001's territory, not R009's.
        assert!(
            R009RootExecFromUserPath::default()
                .evaluate(&spawn_as(1000, "payload", "/tmp/payload"))
                .is_none()
        );
        // Root exec from /usr/bin is fine.
        assert!(
            R009RootExecFromUserPath::default()
                .evaluate(&spawn_as(0, "ls", "/usr/bin/ls"))
                .is_none()
        );
    }

    #[test]
    fn does_not_match_lookalike_prefixes() {
        // /var/log is not user-writable in the spec.
        assert!(
            R009RootExecFromUserPath::default()
                .evaluate(&spawn_as(0, "x", "/var/log/syslog"))
                .is_none()
        );
        // "/homefoo/..." is not /home/.
        assert!(
            R009RootExecFromUserPath::default()
                .evaluate(&spawn_as(0, "x", "/homefoo/x"))
                .is_none()
        );
    }

    /// External audit PROC-007: an administrator's sudo session at a
    /// terminal runs a script from their home — recorded, not killed; the
    /// same exec reached without sudo is still killed.
    #[test]
    fn sudo_session_at_a_terminal_is_recorded_not_killed() {
        let tmp = tempfile::TempDir::new().unwrap();
        for (pid, ppid) in [(700u32, 1u32), (710, 700), (720, 710), (800, 700)] {
            let d = tmp.path().join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("loginuid"), "1000").unwrap();
            std::fs::write(
                d.join("stat"),
                format!("{pid} (x) S {ppid} {pid} {pid} 34816 -1 0\n"),
            )
            .unwrap();
        }
        let lineage = AuthSessionTracker::new(tmp.path());
        lineage.ingest_spawn(700, 1, "/usr/bin/bash", 1);
        lineage.ingest_host_exec(710, 700, "/usr/bin/sudo", (2, 2), 1000, 0);
        lineage.ingest_first_exec(720, 710, "/home/alice/deploy.sh", 3, 0);
        lineage.ingest_spawn(800, 700, "/home/alice/deploy.sh", 4);
        let rule = R009RootExecFromUserPath::new(lineage);

        let mut sudo_run = spawn_as(0, "deploy.sh", "/home/alice/deploy.sh");
        let mut other = sudo_run.clone();
        if let Event::ProcessSpawn { pid, ppid, .. } = &mut sudo_run {
            (*pid, *ppid) = (720, 710);
        }
        if let Event::ProcessSpawn { pid, ppid, .. } = &mut other {
            (*pid, *ppid) = (800, 700);
        }
        let v = rule.evaluate(&sudo_run).expect("recorded");
        assert_eq!(v.action, ResponseAction::Log);
        let v = rule.evaluate(&other).expect("fires");
        assert_eq!(v.action, ResponseAction::KillProcessTree);
    }

    /// Lot 351 (named, the review of #559, F2): any user may run sudo, and
    /// `sudo -A` forks the user's `SUDO_ASKPASS` program, as the user,
    /// before any authentication. A user with no sudo right at a terminal
    /// ran `SUDO_ASKPASS=~/x sudo -A true`; `~/x` became root through a
    /// local privilege escalation and ran `/home/alice/payload` as root —
    /// R009 found sudo in its lineage: Low, no kill. Only the process sudo
    /// ran as root after authenticating vouches now: the payload below the
    /// askpass helper, and the payload it executed in its own place, are
    /// High (the kill); the command sudo ran is still Low.
    #[test]
    fn sudo_s_askpass_helper_vouches_for_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        for (pid, ppid) in [
            (700u32, 1u32),
            (710, 700),
            (715, 710),
            (716, 710),
            (720, 715),
        ] {
            let d = tmp.path().join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("loginuid"), "1000").unwrap();
            std::fs::write(
                d.join("stat"),
                format!("{pid} (x) S {ppid} {pid} {pid} 34816 -1 0\n"),
            )
            .unwrap();
        }
        let lineage = AuthSessionTracker::new(tmp.path());
        lineage.ingest_exec(700, 1, "/usr/bin/bash", &[], 1, 1, 1000);
        lineage.ingest_host_exec(710, 700, "/usr/bin/sudo", (2, 2), 1000, 0);
        // the askpass helper sudo forked as the user, and its root payload
        lineage.ingest_first_exec(715, 710, "/home/alice/askpass", 3, 1000);
        lineage.ingest_first_exec(720, 715, "/home/alice/payload", 4, 0);
        // the command sudo ran as root after authenticating
        lineage.ingest_first_exec(716, 710, "/home/alice/deploy.sh", 5, 0);
        let rule = R009RootExecFromUserPath::new(lineage.clone());
        let run = |pid: u32, ppid: u32, path: &str| {
            let mut e = spawn_as(0, "x", path);
            if let Event::ProcessSpawn {
                pid: p, ppid: pp, ..
            } = &mut e
            {
                (*p, *pp) = (pid, ppid);
            }
            e
        };
        let v = rule
            .evaluate(&run(720, 715, "/home/alice/payload"))
            .expect("fires");
        assert_eq!(
            (v.severity, v.action),
            (Severity::High, ResponseAction::KillProcessTree),
            "below the askpass helper"
        );
        let v = rule
            .evaluate(&run(716, 710, "/home/alice/deploy.sh"))
            .expect("recorded");
        assert_eq!((v.severity, v.action), (Severity::Low, ResponseAction::Log));
        // the askpass helper, root now, executes its payload in place: its
        // process is still the one sudo ran as the user
        lineage.ingest_exec(715, 710, "/home/alice/payload", &[], 6, 3, 0);
        let v = rule
            .evaluate(&run(715, 710, "/home/alice/payload"))
            .expect("fires");
        assert_eq!(
            (v.severity, v.action),
            (Severity::High, ResponseAction::KillProcessTree),
            "the askpass helper's own process"
        );
    }

    /// The review of #560 (named, A): root runs sudo with no credential
    /// check. After a local privilege escalation that set every uid to 0,
    /// the user's program ran `/usr/bin/sudo /home/alice/payload` — in its
    /// own place (as sudo -A's askpass helper, and at the user's terminal
    /// with no askpass at all) or from a fork — and sudo's child was "forked
    /// by sudo, real uid 0, no PAM helper": Low, no kill. A sudo whose
    /// caller was already root vouches for nothing now: High, the kill. The
    /// operator's own `sudo ./deploy/uninstall.sh` (sudo run as the user,
    /// its monitor's child) stays Low.
    #[test]
    fn root_s_own_sudo_vouches_for_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        for (pid, ppid) in [
            (700u32, 1u32),
            (710, 700),
            (715, 710),
            (725, 715),
            (730, 700),
            (731, 730),
            (740, 700),
            (741, 740),
            (742, 741),
            (750, 700),
            (751, 750),
            (752, 751),
        ] {
            let d = tmp.path().join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("loginuid"), "1000").unwrap();
            std::fs::write(
                d.join("stat"),
                format!("{pid} (x) S {ppid} {pid} {pid} 34816 -1 0\n"),
            )
            .unwrap();
        }
        let lineage = AuthSessionTracker::new(tmp.path());
        lineage.ingest_exec(700, 1, "/usr/bin/bash", &[], 1, 1, 1000);
        // (the host's sudo, its images: the re-check 1 of #560)
        lineage.ingest_host_exec(710, 700, "/usr/bin/sudo", (2, 2), 1000, 0);
        // (a) sudo -A's askpass helper, root through an LPE, executes sudo
        // in its own place
        lineage.ingest_first_exec(715, 710, "/home/alice/askpass", 3, 1000);
        lineage.ingest_host_exec(715, 710, "/usr/bin/sudo", (4, 3), 0, 0);
        lineage.ingest_first_exec(725, 715, "/home/alice/payload", 5, 0);
        // (b) no askpass: the user's LPE at her terminal, sudo in place
        lineage.ingest_first_exec(730, 700, "/home/alice/lpe", 6, 1000);
        lineage.ingest_host_exec(730, 700, "/usr/bin/sudo", (7, 6), 0, 0);
        lineage.ingest_first_exec(731, 730, "/home/alice/payload", 8, 0);
        // (c) the LPE forks, its child executes sudo as root
        lineage.ingest_first_exec(740, 700, "/home/alice/lpe", 9, 1000);
        lineage.ingest_host_exec(741, 740, "/usr/bin/sudo", (10, 0), 0, 740);
        lineage.ingest_first_exec(742, 741, "/home/alice/payload", 11, 0);
        // the operator's sudo, its monitor (a fork of it that executed
        // nothing, root's: the kernel's fork record), the script it forked
        lineage.ingest_host_exec(750, 700, "/usr/bin/sudo", (12, 12), 1000, 0);
        lineage.ingest_kernel_fork(751, 13, (750, 0), 0, 42);
        lineage.ingest_first_exec(752, 751, "/home/alice/nn/deploy/uninstall.sh", 14, 0);
        let rule = R009RootExecFromUserPath::new(lineage.clone());
        let run = |pid: u32, ppid: u32, path: &str| {
            let mut e = spawn_as(0, "x", path);
            if let Event::ProcessSpawn {
                pid: p, ppid: pp, ..
            } = &mut e
            {
                (*p, *pp) = (pid, ppid);
            }
            e
        };
        for (pid, ppid) in [(725u32, 715u32), (731, 730), (742, 741)] {
            let v = rule
                .evaluate(&run(pid, ppid, "/home/alice/payload"))
                .expect("fires");
            assert_eq!(
                (v.severity, v.action),
                (Severity::High, ResponseAction::KillProcessTree),
                "pid {pid}"
            );
            assert!(!lineage.is_interactive_admin(pid, AsOf::Now), "pid {pid}");
        }
        let v = rule
            .evaluate(&run(752, 751, "/home/alice/nn/deploy/uninstall.sh"))
            .expect("recorded");
        assert_eq!((v.severity, v.action), (Severity::Low, ResponseAction::Log));
    }

    /// The re-check 1 of #560 (named, H(b)): a sudo is recognised by what
    /// the kernel executed, not by its path alone. After a local privilege
    /// escalation, a fake `/usr/bin/sudo` in a chroot or a private mount
    /// namespace (no image: `ROOT_DIR`, PID 1's mount namespace and root),
    /// executed with the user's own real uid — no uid change to see — forks
    /// its payload as root exactly as the host's sudo does: it was Low, no
    /// kill. It is High (the kill), in place and from a fork. The host's
    /// sudo (its image) still vouches: the operator's `sudo
    /// ./deploy/uninstall.sh`, and `sudo -i` then `./deploy/uninstall.sh`
    /// in its root shell, stay Low.
    #[test]
    fn a_sudo_not_of_the_host_s_image_vouches_for_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        let tree = [
            (700u32, 1u32),
            (730, 700),
            (731, 730),
            (740, 700),
            (741, 740),
            (750, 700),
            (751, 750),
            (760, 700),
            (761, 760),
            (762, 761),
        ];
        for (pid, ppid) in tree {
            let d = tmp.path().join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("loginuid"), "1000").unwrap();
            std::fs::write(
                d.join("stat"),
                format!("{pid} (x) S {ppid} {pid} {pid} 34816 -1 0\n"),
            )
            .unwrap();
        }
        let lineage = AuthSessionTracker::new(tmp.path());
        lineage.ingest_exec(700, 1, "/usr/bin/bash", &[], 1, 1, 1000);
        // the LPE executes the fake sudo in its own place, its real uid
        lineage.ingest_first_exec(730, 700, "/home/alice/lpe", 2, 1000);
        lineage.ingest_exec(730, 700, "/usr/bin/sudo", &[], 3, 2, 1000);
        lineage.ingest_first_exec(731, 730, "/home/alice/payload", 4, 0);
        // a fork of the shell executes it
        lineage.ingest_first_exec(740, 700, "/usr/bin/sudo", 5, 1000);
        lineage.ingest_first_exec(741, 740, "/home/alice/payload", 6, 0);
        // the operator's `sudo ./deploy/uninstall.sh`, the host's sudo
        lineage.ingest_host_exec(750, 700, "/usr/bin/sudo", (7, 7), 1000, 700);
        lineage.ingest_first_exec(751, 750, "/home/alice/nn/deploy/uninstall.sh", 8, 0);
        // the operator's `sudo -i`, then the script from its root shell
        lineage.ingest_host_exec(760, 700, "/usr/bin/sudo", (9, 9), 1000, 700);
        lineage.ingest_first_exec(761, 760, "/usr/bin/bash", 10, 0);
        lineage.ingest_first_exec(762, 761, "/home/alice/nn/deploy/uninstall.sh", 11, 0);
        let rule = R009RootExecFromUserPath::new(lineage.clone());
        let run = |pid: u32, ppid: u32, path: &str| {
            let mut e = spawn_as(0, "x", path);
            if let Event::ProcessSpawn {
                pid: p, ppid: pp, ..
            } = &mut e
            {
                (*p, *pp) = (pid, ppid);
            }
            e
        };
        for (pid, ppid) in [(731u32, 730u32), (741, 740)] {
            let v = rule
                .evaluate(&run(pid, ppid, "/home/alice/payload"))
                .expect("fires");
            assert_eq!(
                (v.severity, v.action),
                (Severity::High, ResponseAction::KillProcessTree),
                "pid {pid}"
            );
        }
        for (pid, ppid) in [(751u32, 750u32), (762, 761)] {
            let v = rule
                .evaluate(&run(pid, ppid, "/home/alice/nn/deploy/uninstall.sh"))
                .expect("recorded");
            assert_eq!(
                (v.severity, v.action),
                (Severity::Low, ResponseAction::Log),
                "pid {pid}"
            );
        }
    }

    /// Lot 350 (named, F2-2): Ubuntu 26.04's `sudo` is sudo-rs
    /// (`/usr/lib/cargo/bin/sudo` behind the alternatives; Debian's
    /// `/usr/bin/sudo-rs`). It was no elevation binary: an administrator's
    /// `sudo ./deploy/uninstall.sh` at a terminal there was R009 High at
    /// every run, where the guide says Low. Its session is recorded at Low,
    /// as sudo's; the same exec without a terminal is still High.
    #[test]
    fn a_sudo_rs_session_at_a_terminal_is_recorded_low() {
        for sudo in [
            "/usr/lib/cargo/bin/sudo",
            "/usr/bin/sudo-rs",
            "/usr/lib/cargo/bin/su",
            "/usr/bin/su-rs",
        ] {
            for (tty, severity) in [(34816, Severity::Low), (0, Severity::High)] {
                let tmp = tempfile::TempDir::new().unwrap();
                for (pid, ppid) in [(700u32, 1u32), (710, 700), (720, 710)] {
                    let d = tmp.path().join(pid.to_string());
                    std::fs::create_dir_all(&d).unwrap();
                    std::fs::write(d.join("loginuid"), "1000").unwrap();
                    std::fs::write(
                        d.join("stat"),
                        format!("{pid} (x) S {ppid} {pid} {pid} {tty} -1 0\n"),
                    )
                    .unwrap();
                }
                let lineage = AuthSessionTracker::new(tmp.path());
                lineage.ingest_spawn(700, 1, "/usr/bin/bash", 1);
                lineage.ingest_host_exec(710, 700, sudo, (2, 2), 1000, 0);
                lineage.ingest_first_exec(720, 710, "/home/alice/nn/deploy/uninstall.sh", 3, 0);
                let rule = R009RootExecFromUserPath::new(lineage);
                let mut run = spawn_as(0, "uninstall.sh", "/home/alice/nn/deploy/uninstall.sh");
                if let Event::ProcessSpawn { pid, ppid, .. } = &mut run {
                    (*pid, *ppid) = (720, 710);
                }
                let v = rule.evaluate(&run).expect("recorded");
                assert_eq!(v.severity, severity, "{sudo}");
            }
        }
    }

    /// Lab PR 175: the package transaction is root's package manager while
    /// its run covers the exec. Any `mandb` or package manager in the
    /// lineage was sanctioned — and the record kept R001, which runs after
    /// this rule, from killing the exec.
    #[test]
    fn root_exec_is_sanctioned_only_within_a_root_package_transaction() {
        const S: u64 = 1_000_000_000;
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        // root's mandb (710, running; LD_PRELOAD) → /tmp/payload (711)
        lineage.ingest_exec(710, 1, "/usr/bin/mandb", &[], S, S, 0);
        lineage.ingest_exec(711, 710, "/tmp/payload", &[], 2 * S, 2 * S, 0);
        // root's dpkg (720, running) → a maintainer script's helper (721)
        lineage.ingest_exec(720, 1, "/usr/bin/dpkg", &[], S, S, 0);
        lineage.ingest_exec(721, 720, "/tmp/postinst-helper", &[], 2 * S, 2 * S, 0);
        // root's dpkg (730), gone since its exec at 1 s → a leftover (731)
        // whose child (732) runs a payload from /tmp at 200 s
        lineage.ingest_exec(730, 1, "/usr/bin/dpkg", &[], S, S, 0);
        lineage.ingest_exec(731, 730, "/usr/bin/sh", &[], 2 * S, 2 * S, 0);
        lineage.ingest_exec(732, 731, "/tmp/payload", &[], 200 * S, 200 * S, 0);
        for pid in ["710", "720"] {
            std::fs::create_dir_all(tmp.path().join(pid)).unwrap();
        }
        let rule = R009RootExecFromUserPath::new(lineage);
        let exec = |pid: u32, ppid: u32, path: &str, ts: u64| {
            let mut e = spawn_as(0, "x", path);
            if let Event::ProcessSpawn {
                pid: p,
                ppid: pp,
                timestamp_ns,
                ..
            } = &mut e
            {
                (*p, *pp, *timestamp_ns) = (pid, ppid, ts);
            }
            rule.evaluate(&e).expect("a root exec from /tmp").action
        };
        assert_eq!(
            exec(711, 710, "/tmp/payload", 2 * S),
            ResponseAction::KillProcessTree,
            "under mandb"
        );
        assert_eq!(
            exec(721, 720, "/tmp/postinst-helper", 2 * S),
            ResponseAction::Log,
            "a maintainer script's helper"
        );
        assert_eq!(
            exec(732, 731, "/tmp/payload", 200 * S),
            ResponseAction::KillProcessTree,
            "after the transaction"
        );
    }

    /// Lot 278: the installer a trusted-installer window was granted to
    /// (pid 900, started at tick 5000) runs `install.sh --upgrade` from a
    /// checkout with no terminal (Ansible `become`): what its own tree
    /// executes from the checkout after the grant is recorded at Low, by
    /// lineage — not what it executed before the grant, not a process
    /// outside its tree (a sibling, or a later process given its pid), not
    /// after the window closed, and not with no installer named.
    #[test]
    fn the_installer_s_own_tree_is_recorded_inside_its_window() {
        use crate::anti_tamper::trusted_installer::{WindowGrant, WindowGrantee};
        use crate::posture::host::testing::TestWindow;
        use std::sync::Arc;
        const S: u64 = 1_000_000_000;
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        // ansible's shell (root, no terminal) runs the installer (900)
        lineage.ingest_exec(800, 1, "/usr/bin/python3", &[], S, S, 0);
        lineage.ingest_exec(
            900,
            800,
            "/home/dev/nn/deploy/install.sh",
            &[],
            50 * S,
            50 * S,
            0,
        );
        lineage.ingest_exec(900, 800, "/usr/bin/bash", &[], 50 * S + 1, 50 * S, 0);
        // it runs: `/proc` shows its start (tick 5000)
        let d = tmp.path().join("900");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("stat"),
            "900 (bash) S 800 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n",
        )
        .unwrap();
        // after the grant (at 51 s) the installer runs the new agent's --version
        lineage.ingest_exec(
            901,
            900,
            "/home/dev/nn/target/release/northnarrow-agent",
            &[],
            52 * S,
            52 * S,
            0,
        );
        // a sibling of the installer, started by ansible: not its tree
        lineage.ingest_exec(
            902,
            800,
            "/home/dev/nn/target/release/northnarrow-agent",
            &[],
            52 * S,
            52 * S,
            0,
        );
        let grant = |open: bool, grantee: Option<WindowGrantee>| {
            Arc::new(TestWindow {
                open,
                grant: Some(WindowGrant {
                    key_id: "c2e8f3da".into(),
                    expires_at: "2026-11-03T21:00:00Z".into(),
                    grantee,
                }),
            })
        };
        let installer = WindowGrantee {
            pid: 900,
            start_ticks: 5_000,
            granted_ns: 51 * S,
        };
        let exec = |rule: &R009RootExecFromUserPath, pid: u32, ppid: u32, path: &str, ts: u64| {
            let mut e = spawn_as(0, "x", path);
            if let Event::ProcessSpawn {
                pid: p,
                ppid: pp,
                timestamp_ns,
                ..
            } = &mut e
            {
                (*p, *pp, *timestamp_ns) = (pid, ppid, ts);
            }
            rule.evaluate(&e).expect("a root exec from a home")
        };
        let rule = R009RootExecFromUserPath::new(lineage.clone())
            .with_installer_window(Some(grant(true, Some(installer))));
        let agent = "/home/dev/nn/target/release/northnarrow-agent";
        let v = exec(&rule, 901, 900, agent, 52 * S);
        assert_eq!((v.action, v.severity), (ResponseAction::Log, Severity::Low));
        assert!(
            v.reasoning.contains("granted to (pid 900, key c2e8f3da"),
            "{}",
            v.reasoning
        );
        // the installer's own exec came before its grant
        let v = exec(&rule, 900, 800, "/home/dev/nn/deploy/install.sh", 50 * S);
        assert_eq!(v.action, ResponseAction::KillProcessTree);
        // a sibling is not the installer's tree
        assert_eq!(
            exec(&rule, 902, 800, agent, 52 * S).action,
            ResponseAction::KillProcessTree
        );
        // pid 900 is another process (another start): not the grantee
        let other =
            R009RootExecFromUserPath::new(lineage.clone()).with_installer_window(Some(grant(
                true,
                Some(WindowGrantee {
                    start_ticks: 7_000,
                    ..installer
                }),
            )));
        assert_eq!(
            exec(&other, 901, 900, agent, 52 * S).action,
            ResponseAction::KillProcessTree
        );
        // the window closed, or it names no installer
        let closed = R009RootExecFromUserPath::new(lineage.clone())
            .with_installer_window(Some(grant(false, Some(installer))));
        assert_eq!(
            exec(&closed, 901, 900, agent, 52 * S).action,
            ResponseAction::KillProcessTree
        );
        let nobody =
            R009RootExecFromUserPath::new(lineage).with_installer_window(Some(grant(true, None)));
        assert_eq!(
            exec(&nobody, 901, 900, agent, 52 * S).action,
            ResponseAction::KillProcessTree
        );
    }

    /// A process of the debconf cases: pid, parent, uid, exe, inode, argv.
    type DebconfExec<'a> = (u32, u32, u32, &'a str, u64, &'a [&'a str]);

    /// Lot 2.8j: the debconf cases on a host whose files have identities —
    /// `perl` (inode 21), the preconfigure's script (41) — and the processes
    /// `execs` ([`DebconfExec`]), each executed at 1 s.
    fn debconf_rule(
        execs: &[DebconfExec<'_>],
    ) -> (
        tempfile::TempDir,
        super::R009RootExecFromUserPath<crate::posture::host::testing::IdTestHost>,
    ) {
        debconf_rule_loading(execs, &[])
    }

    /// [`debconf_rule`], the pump having read an environment that loads
    /// code (`ENV_LOADS`: `PERL5OPT`, `PERL5LIB`) for the processes `loads`.
    fn debconf_rule_loading(
        execs: &[DebconfExec<'_>],
        loads: &[u32],
    ) -> (
        tempfile::TempDir,
        super::R009RootExecFromUserPath<crate::posture::host::testing::IdTestHost>,
    ) {
        use crate::posture::host::testing::IdTestHost;
        use common::wire::exe::exe_flags::{ENV_LOADS, KNOWN, ROOT_DIR};
        const STAT_DEV: u64 = 64769;
        const KDEV: u64 = common::wire::exe::kernel_dev(STAT_DEV);
        const S: u64 = 1_000_000_000;
        IdTestHost::set_file_id("/usr/bin/perl", Some((STAT_DEV, 21)));
        IdTestHost::set_file_id(super::DEBCONF_PRECONFIGURE, Some((STAT_DEV, 41)));
        // a preconfigure elsewhere: the host's file (its place is refused)
        IdTestHost::set_file_id("/usr/local/sbin/dpkg-preconfigure", Some((STAT_DEV, 41)));
        IdTestHost::set_dir_root_only("/usr/sbin", true);
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = crate::posture::lineage::AuthSessionTracker::<IdTestHost>::new(tmp.path());
        for &(pid, ppid, uid, exe, ino, argv) in execs {
            let e = Event::ProcessSpawn {
                pid,
                ppid,
                uid,
                gid: uid,
                comm: "x".into(),
                filename: exe.into(),
                timestamp_ns: S + 1,
                argv: argv.iter().map(|a| a.to_string()).collect(),
                parent_comm: String::new(),
                parent_start_ns: 0,
                start_ns: S,
                parent_is_kthread: false,
                exe: nn_model::ExeIdentity {
                    path: exe.into(),
                    dev: KDEV,
                    ino,
                    flags: KNOWN | ROOT_DIR | if loads.contains(&pid) { ENV_LOADS } else { 0 },
                    fork_parent: ppid,
                    fork_anchor: ppid,
                    ..Default::default()
                },
                argv_truncated: false,
                filename_truncated: false,
                stdio: Default::default(),
            };
            assert!(lineage.ingest_spawn_event(&e));
        }
        (tmp, super::R009RootExecFromUserPath::new(lineage))
    }

    /// The `config` script `file` run by root as pid `pid` (parent `ppid`),
    /// at 2 s.
    fn config_run(pid: u32, ppid: u32, file: &str) -> Event {
        let mut e = spawn_as(0, "ca-certificates", file);
        if let Event::ProcessSpawn {
            pid: p,
            ppid: pp,
            timestamp_ns,
            start_ns,
            argv,
            exe,
            ..
        } = &mut e
        {
            (*p, *pp, *timestamp_ns, *start_ns) = (pid, ppid, 2_000_000_001, 2_000_000_000);
            *argv = vec!["/bin/sh".into(), file.into(), "configure".into()];
            exe.path = file.into();
            exe.flags = common::wire::exe::exe_flags::KNOWN;
            (exe.fork_parent, exe.fork_anchor) = (ppid, ppid);
        }
        e
    }

    /// `e` as the agent judges it: the exec cached first.
    fn judged(
        rule: &super::R009RootExecFromUserPath<crate::posture::host::testing::IdTestHost>,
        e: &Event,
    ) -> Verdict {
        assert!(rule.lineage.as_ref().unwrap().ingest_spawn_event(e));
        rule.evaluate(e).expect("recorded")
    }

    /// Named test (lot 2.8j; the 22.04 lab, lot 2.8g's round 13: apt's
    /// debconf preconfigure ran `/tmp/ca-certificates.config.XXXXXX` as
    /// root and R009 signed it High, "no sudo or su in its lineage", its
    /// kill held below COMBAT — in COMBAT the package's questions would have
    /// been killed). The packaged `dpkg-preconfigure`, run by the system's
    /// perl as root, running a package's `config` script under the name
    /// apt-extracttemplates gives it, is recorded Low whatever the lineage
    /// above it (here: none). Fails on main: High, KillProcessTree.
    #[test]
    fn debconf_s_preconfigure_running_a_config_script_is_recorded_low() {
        let preconfigure: &[&str] = &[
            "/usr/bin/perl",
            "-w",
            "/usr/sbin/dpkg-preconfigure",
            "--apt",
        ];
        // the 22.04 lab: apt's hook (or a shell) runs the script by its path
        // — the LSM hook names the `#!` script, its inode the script's
        let (_t, rule) = debconf_rule(&[
            (4108, 4107, 0, "/usr/bin/perl", 21, preconfigure),
            (4109, 4107, 0, DEBCONF_PRECONFIGURE, 41, preconfigure),
        ]);
        for (pid, (ppid, file)) in (4131..).zip([
            (4108, "/tmp/ca-certificates.config.gKcdiv"),
            (4108, "/tmp/libc6.config.Ab12Cd"),
            (4108, "/tmp/g++-12.config.zzzzzz"),
            (4109, "/tmp/ca-certificates.config.uIh98r"),
        ]) {
            let v = judged(&rule, &config_run(pid, ppid, file));
            assert_eq!(
                (v.severity, v.action),
                (Severity::Low, ResponseAction::Log),
                "{file} under {ppid}"
            );
        }
        crate::posture::host::testing::IdTestHost::set_file_id("/usr/bin/perl", None);
        crate::posture::host::testing::IdTestHost::set_file_id(DEBCONF_PRECONFIGURE, None);
        crate::posture::host::testing::IdTestHost::set_file_id(
            "/usr/local/sbin/dpkg-preconfigure",
            None,
        );
    }

    /// Lot 2.8j (named): what is not debconf's preconfigure keeps R009's
    /// High and its kill — another script run by perl, the preconfigure run
    /// by another interpreter (the packaged python) or by a copy of perl, by
    /// a user, a preconfigure of another place, a file of another name or
    /// place, and the preconfigure's script directory not root's alone. The
    /// review of #690 (F4c, CM-25): the real preconfigure run by perl with
    /// an option that loads the caller's code (`-I/tmp`, `-M`, after `-w`
    /// too), or with `PERL5OPT`/`PERL5LIB` in its environment, in the perl
    /// form or the `#!` form (Low on 9dd1c456). Mutation round 5 (its
    /// survivor R2): an option that leaves the script named but changes how
    /// it runs — `-s` (the arguments set its globals), `-n` (wrapped in a
    /// loop), `-i` (in-place edits) — is no `#!` line's either.
    #[test]
    fn a_root_exec_from_tmp_that_is_not_debconf_s_preconfigure_keeps_the_kill() {
        use crate::posture::host::testing::IdTestHost;
        let pre: &[&str] = &[
            "/usr/bin/perl",
            "-w",
            "/usr/sbin/dpkg-preconfigure",
            "--apt",
        ];
        let perl_with = |opts: &'static [&'static str]| -> Vec<&'static str> {
            let mut a = vec!["/usr/bin/perl"];
            a.extend_from_slice(opts);
            a.extend_from_slice(&["/usr/sbin/dpkg-preconfigure", "--apt"]);
            a
        };
        let (inc, module, late) = (
            perl_with(&["-I/tmp"]),
            perl_with(&["-Mx"]),
            perl_with(&["-w", "-I", "/tmp"]),
        );
        let (switches, looped, in_place) = (
            perl_with(&["-s"]),
            perl_with(&["-w", "-n"]),
            perl_with(&["-i.bak"]),
        );
        let (_t, rule) = debconf_rule_loading(
            &[
                (4108, 4107, 0, "/usr/bin/perl", 21, pre),
                (4209, 1, 0, "/usr/bin/perl", 21, &inc),
                (4210, 1, 0, "/usr/bin/perl", 21, &module),
                (4211, 1, 0, "/usr/bin/perl", 21, &late),
                (4214, 1, 0, "/usr/bin/perl", 21, &switches),
                (4215, 1, 0, "/usr/bin/perl", 21, &looped),
                (4216, 1, 0, "/usr/bin/perl", 21, &in_place),
                (4212, 1, 0, DEBCONF_PRECONFIGURE, 41, pre),
                (4213, 1, 0, "/usr/bin/perl", 21, pre),
                (
                    4200,
                    1,
                    0,
                    "/usr/bin/perl",
                    21,
                    &["/usr/bin/perl", "/tmp/dpkg-preconfigure"],
                ),
                (
                    4201,
                    1,
                    0,
                    "/usr/bin/perl",
                    21,
                    &["/usr/bin/perl", "-e", "exec @ARGV"],
                ),
                (
                    4202,
                    1,
                    0,
                    "/usr/bin/python3",
                    31,
                    &["python3", "/usr/sbin/dpkg-preconfigure"],
                ),
                (
                    4205,
                    1,
                    0,
                    "/usr/bin/perl",
                    21,
                    &["/usr/bin/perl", "-w", "/tmp/dpkg-preconfigure"],
                ),
                (4203, 1, 0, "/usr/bin/perl", 99, pre),
                (4204, 1, 1000, "/usr/bin/perl", 21, pre),
                (4206, 1, 0, DEBCONF_PRECONFIGURE, 98, pre),
                (4207, 1, 0, "/usr/local/sbin/dpkg-preconfigure", 41, pre),
                (4208, 1, 1000, DEBCONF_PRECONFIGURE, 41, pre),
            ],
            &[4212, 4213],
        );
        let high = |e: &Event, what: &str| {
            let v = judged(&rule, e);
            assert_eq!(
                (v.severity, v.action),
                (Severity::High, ResponseAction::KillProcessTree),
                "{what}"
            );
        };
        // the packaged python (its own file): still no perl
        IdTestHost::set_file_id("/usr/bin/python3", Some((64769, 31)));
        let file = "/tmp/ca-certificates.config.gKcdiv";
        // each case its own process (a pid's parent is its fork's)
        for (pid, ppid, what) in [
            (4300, 4200, "perl running another script"),
            (4301, 4201, "perl's inline program"),
            (4302, 4202, "the packaged python running the preconfigure"),
            (4303, 4203, "a copy of perl (another inode)"),
            (4304, 4204, "the preconfigure run by a user"),
            (4305, 4205, "a preconfigure of another place"),
            (4306, 4999, "a parent never seen"),
            (
                4307,
                4206,
                "a copy of the preconfigure's script (another inode)",
            ),
            (4308, 4207, "a preconfigure script of another place"),
            (4309, 4208, "the preconfigure's script run by a user"),
            (4310, 4209, "perl -I/tmp running the preconfigure"),
            (4311, 4210, "perl -M running the preconfigure"),
            (4312, 4211, "perl -w -I /tmp running the preconfigure"),
            (4313, 4212, "PERL5OPT in the #! form"),
            (4314, 4213, "PERL5LIB in the perl form"),
            (4315, 4214, "perl -s running the preconfigure"),
            (4316, 4215, "perl -w -n running the preconfigure"),
            (4317, 4216, "perl -i.bak running the preconfigure"),
        ] {
            high(&config_run(pid, ppid, file), what);
        }
        for (pid, name) in (4320..).zip([
            "/tmp/payload",
            "/tmp/x/ca-certificates.config.gKcdiv",
            "/var/tmp/ca-certificates.config.gKcdiv",
            "/tmp/Ca-certificates.config.gKcdiv",
            "/tmp/ca_certificates.config.gKcdiv",
            "/tmp/.ca.config.gKcdiv",
            "/tmp/a.config.gKcdiv",
            "/tmp/ca-certificates.config.gKcdi",
            "/tmp/ca-certificates.config.gKcd-v",
            "/tmp/ca-certificates.config.gKcd/v",
            "/tmp/.config.gKcdiv",
            "/home/alice/ca-certificates.config.gKcdiv",
        ]) {
            high(&config_run(pid, 4108, name), name);
        }
        IdTestHost::set_dir_root_only("/usr/sbin", false);
        high(&config_run(4340, 4108, file), "/usr/sbin not root's alone");
        IdTestHost::set_file_id("/usr/bin/python3", None);
        IdTestHost::set_file_id("/usr/bin/perl", None);
        IdTestHost::set_file_id(DEBCONF_PRECONFIGURE, None);
        IdTestHost::set_file_id("/usr/local/sbin/dpkg-preconfigure", None);
    }
}
