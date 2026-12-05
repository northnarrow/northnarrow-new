//! The signed trusted-installer grant (R11d, lab PR 263: from
//! `admin_socket.rs`): the window an upgrade needs, armed for the signed
//! span.

use std::path::Path;
use std::time::Instant;

use tracing::{info, warn};

use nn_proto::admin_protocol::{AdminResult, TrustedInstallerGrantRequest};

use crate::admin::verify::{Verified, signed};
use crate::anti_tamper::admin_auth::ConnAuth;
use crate::anti_tamper::trusted_installer::{TrustedInstallerOverride, installer_of_requester};

/// FIM-009 self-upgrade (§15.1) — handle one
/// [`TrustedInstallerGrantRequest`]. Verifies the signed grant (M=1
/// quorum carrying `Role::TrustedInstaller`, with the full nonce +
/// agent_id + skew binding the standard `verify_signed_payload_quorum`
/// enforces), then arms the TTL'd FS-pin override + the NN-L-FIM-009
/// own-unit detection downgrade for the (clamped) signed window. The
/// ARM is recorded in the audit chain by `emit_audit_for`; the
/// close/expiry record is written by the override itself.
///
/// M=1 today — like COMBAT reactivation — but expressed through the
/// pipeline's quorum (`verify::Quorum`) so a future hardening can require
/// co-signers without touching this dispatcher.
///
/// Lot 278: asked for by an installer for its own tree (`requester`: the
/// peer's `SO_PEERCRED` pid, from
/// [`AdminMessage::TrustedInstallerGrantForInstallerRequest`] only — review
/// of #493, note a), the window is granted to that installer, the
/// requester's parent ([`installer_of_requester`]), so that R009 records,
/// rather than kills, what its own process tree executes from its source
/// tree. A plain grant (`None`) names no installer.
///
/// [`AdminMessage::TrustedInstallerGrantForInstallerRequest`]: nn_proto::admin_protocol::AdminMessage::TrustedInstallerGrantForInstallerRequest
pub(in crate::admin) fn dispatch_trusted_installer_grant(
    req: TrustedInstallerGrantRequest,
    auth: &ConnAuth<'_>,
    installer_override: Option<&TrustedInstallerOverride>,
    requester: Option<u32>,
    fps_out: &mut Vec<String>,
) -> AdminResult {
    // Required distinct signatures (M of N): 1 today, the pipeline's
    // (`verify::signed`); raise it there to harden.
    signed(
        &req,
        auth,
        fps_out,
        |r| r,
        |v| trusted_installer_grant(v, installer_override, requester),
    )
}

/// The verified grant: the window armed for the (clamped) signed span.
fn trusted_installer_grant(
    v: Verified<'_, TrustedInstallerGrantRequest>,
    installer_override: Option<&TrustedInstallerOverride>,
    requester: Option<u32>,
) -> AdminResult {
    // The op/extra invariant is enforced inside the verify; this pulls
    // the signed window out.
    let window_secs = v.extra().window_secs;

    match installer_override {
        Some(ov) => {
            let installer =
                requester.and_then(|pid| installer_of_requester(Path::new("/proc"), pid));
            let window = ov.arm_for(
                window_secs,
                Instant::now(),
                v.fingerprints()
                    .first()
                    .map(String::as_str)
                    .unwrap_or("(unknown)"),
                installer,
            );
            info!(
                target: "admin.trusted_installer_grant",
                signer_fp = %v.signer_fp(),
                window_secs = window.as_secs(),
                requester,
                installer_pid = installer.map(|(pid, _)| pid),
                "trusted-installer override ARMED via signed grant (FIM-009 §15.1)"
            );
            AdminResult::Success
        }
        None => {
            // Legacy serve path with no override wired — verified but
            // nothing to arm. Surface as UnknownOperation so a stale
            // test fixture doesn't read as a successful arm.
            warn!(
                target: "admin.trusted_installer_grant",
                "trusted-installer grant verified but no override wired (legacy serve path)"
            );
            AdminResult::UnknownOperation
        }
    }
}

// ── Lot 2.3b: the window per process tree, the real handler ────────────

use nn_proto::admin_protocol::{TrustedInstallerTreeGrantRequest, WindowReply};
use nn_proto::admin_signed_payload::{MAX_ACCEPTED_FOREIGN, TrustedInstallerTreeGrantExtra};

use crate::anti_tamper::trusted_installer::{
    LineReader, ProcFs, TreeRoot, TreeRootKind, admit_line,
};

/// Where `--interactive` reads whether an unprivileged `TIOCSTI` is open.
const LEGACY_TIOCSTI: &str = "/proc/sys/dev/tty/legacy_tiocsti";

/// Lot 2.3b (the design's section 1): `--interactive` is refused where
/// `dev.tty.legacy_tiocsti` is 1 or absent (before 6.2): anyone's
/// `TIOCSTI` could then type into the window's terminal. Where it is 0 the
/// window opens marked degraded (the sysctl does not bind a
/// `CAP_SYS_ADMIN` caller, and the terminal's other end is outside the
/// tree). `sysctl`: the file's content, `None` when absent.
pub(in crate::admin) fn interactive_refusal(sysctl: Option<&str>) -> Option<String> {
    match sysctl.map(str::trim) {
        Some("0") => None,
        Some(v) => Some(format!(
            "--interactive is refused while dev.tty.legacy_tiocsti is {v} (any process may type \
             into the window's terminal)"
        )),
        None => Some(
            "--interactive is refused on a kernel without dev.tty.legacy_tiocsti (before 6.2: \
             any process may type into the window's terminal)"
                .to_string(),
        ),
    }
}

/// The installed `nn-admin` a `window-run` root must run: the one beside
/// the agent's own binary, by its `(st_dev, st_ino)`.
fn installed_admin() -> Option<(u64, u64)> {
    let exe = antitamper_bpf::kernel_roots::current_exe().ok()?;
    let f = antitamper_bpf::kernel_roots::open(
        exe.parent()?.join("nn-admin"),
        libc::O_PATH | libc::O_CLOEXEC,
    )
    .ok()?;
    // the kernel's identity, as a process's executable link gives it
    let c = antitamper_bpf::kernel_roots::cached(&f).ok()?;
    Some((c.dev, c.ino))
}

/// What a tree grant reads of its host besides `/proc` (the tests' fakes).
pub(in crate::admin) struct TreeHost<'a> {
    pub reader: &'a dyn LineReader,
    pub installed_admin: Option<(u64, u64)>,
    pub legacy_tiocsti: Option<String>,
    /// The pre-grant check (lot 2.8g's fix round: the places it asks to
    /// hold for the window, through the arming's hold).
    pub pregrant: &'a dyn Fn(&mut super::pregrant::Holder<'_>) -> super::pregrant::PregrantReport,
    /// Lot 2.8e (A1): what holds the frozen code beyond the freeze's hooks
    /// — a cover on a frozen or checked path, an overlay writing to one
    /// (the review of #685: the writable shared mappings are the census's,
    /// `nn_linux::anti_tamper::census`).
    pub holds: &'a dyn Fn() -> super::grant_holds::HoldsReport,
    /// The fix round of #654 (decision 3): the package managers' locks.
    pub locks: &'a dyn nn_linux::anti_tamper::package_lock::LockProbe,
    /// The fix round of #654 (decision 7): the socket's pidfd on the
    /// requester, when there is one.
    pub peer: Option<&'a std::os::fd::OwnedFd>,
    /// The fix round of #654 (decision 7): whether the script a script
    /// root (its pid) runs, with the signed digest, is our package's own
    /// copy, as the package database lists it ([`script_packaged`]).
    pub script_packaged: &'a ScriptPackaged<'a>,
}

/// [`TreeHost::script_packaged`]'s check: a script root's pid and the
/// signed digest.
pub(in crate::admin) type ScriptPackaged<'a> =
    dyn Fn(u32, &[u8; 32]) -> std::result::Result<(), String> + 'a;

/// The fix round of #654 (decision 7): the script `pid` (a script root the
/// admission let through) runs — its script argument, resolved against its
/// working directory — has the signed digest `sha` and is our package's
/// copy, unmodified (dpkg's `md5sums`, rpm's digests). A tarball's script
/// is no package's: refused (the scripts keep the host-wide grant until
/// lot 2.4 moves them).
pub(in crate::admin) fn script_packaged(
    reader: &dyn LineReader,
    pid: u32,
    sha: &[u8; 32],
) -> std::result::Result<(), String> {
    use sha2::Digest;
    let argv = reader.cmdline(pid)?;
    let (_, exe) = reader.exe(pid)?;
    let (script, _) =
        nn_core::anti_tamper::trusted_installer::script_operation(Path::new(&exe), &argv)?;
    let path = if script.starts_with('/') {
        std::path::PathBuf::from(&script)
    } else {
        let cwd = antitamper_bpf::kernel_roots::read_link(format!("/proc/{pid}/cwd"))
            .map_err(|e| format!("/proc/{pid}/cwd: {e}"))?;
        cwd.join(&script)
    };
    let file = antitamper_bpf::kernel_roots::open(&path, libc::O_RDONLY | libc::O_CLOEXEC)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = antitamper_bpf::kernel_roots::read(
        &path,
        nn_linux::anti_tamper::trusted_installer::MAX_SCRIPT_BYTES,
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    let got: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    if &got != sha {
        return Err(format!(
            "the script {} is not the signed one",
            path.display()
        ));
    }
    let real = std::fs::canonicalize(&path).unwrap_or(path.clone());
    match crate::execq::pkgtrust::PackageTrust::default().check(&real.to_string_lossy(), &file) {
        crate::execq::pkgtrust::PkgOutcome::Trusted { .. } => Ok(()),
        other => Err(format!(
            "the script {} is not our package's copy ({other:?}): a window per process tree is \
             given to the packaged scripts only",
            real.display()
        )),
    }
}

/// The fix round of #654 (decisions 3 and 4): the tree grant's gate — the
/// package managers' locks before anything is written (held for the
/// arming), then, while the window is pending, the check of the code
/// planted before it.
struct TreeGate<'a> {
    host: &'a TreeHost<'a>,
    accepted_digests: &'a [[u8; 32]],
    hold: Option<nn_linux::anti_tamper::package_lock::LockHold>,
    /// The files accepted by their signed digest, and the advisories.
    accepted: Vec<super::pregrant::Foreign>,
    advisory: Vec<super::pregrant::Foreign>,
}

impl nn_linux::anti_tamper::trusted_installer::ArmGate for TreeGate<'_> {
    fn before_freeze(
        &mut self,
        line: &[(u32, u64)],
    ) -> std::result::Result<serde_json::Value, String> {
        let pids: Vec<u32> = line.iter().map(|(p, _)| *p).collect();
        let (hold, notes) =
            nn_linux::anti_tamper::package_lock::hold_package_locks(self.host.locks, &pids)?;
        let held = hold.len();
        self.hold = Some(hold);
        Ok(serde_json::json!({ "package_locks": { "held": held, "notes": notes } }))
    }

    fn while_pending(
        &mut self,
        hold: &mut dyn FnMut(&Path) -> std::result::Result<common::wire::InodeKey, String>,
    ) -> std::result::Result<serde_json::Value, String> {
        use super::pregrant::Kind;
        // Lot 2.8e (A1, A6): read first — with a cover in place the check
        // below would read the cover
        let holds = (self.host.holds)();
        if !holds.covers.is_empty() {
            return Err(format!(
                "a mount covers the frozen system code or a checked path, or writes to it: {} \
                 (the pre-grant check would read the cover, not what it hides; unmount it \
                 before the window)",
                holds.covers.join("; ")
            ));
        }
        if !holds.overlays.is_empty() {
            return Err(format!(
                "an overlay writes to the frozen system code from another mount namespace, or a \
                 namespace could not be read: {} (unmount it before the window; {} namespaces \
                 read in {} ms)",
                holds.overlays.join("; "),
                holds.namespaces,
                holds.millis
            ));
        }
        // lot 2.8g's fix round (the review of #688, P2-1, P2-4): what the
        // check holds for the window, through the arming
        let mut held = 0usize;
        let mut holder = |p: &Path| {
            hold(p).map(|_| {
                held += 1;
            })
        };
        let report = (self.host.pregrant)(&mut holder);
        let mut refused = Vec::new();
        for f in &report.foreign {
            match f.kind {
                Kind::Hook if f.sha256 != [0; 32] && self.accepted_digests.contains(&f.sha256) => {
                    self.accepted.push(f.clone());
                }
                Kind::Hook => refused.push(f),
                Kind::Config => self.advisory.push(f.clone()),
            }
        }
        if !refused.is_empty() {
            let named: Vec<String> = refused
                .iter()
                .map(|f| {
                    let what = if f.what.is_empty() {
                        String::new()
                    } else {
                        format!(", {}", f.what)
                    };
                    // lot 2.8g: a link out of the frozen code, a file not
                    // read: no digest to accept (what a link names can
                    // change after the check)
                    if f.sha256 == [0; 32] {
                        format!("{} ({}{what}; not accepted by a digest)", f.path, f.why)
                    } else {
                        format!(
                            "{} ({}{what}, sha256 {})",
                            f.path,
                            f.why,
                            hex::encode(f.sha256)
                        )
                    }
                })
                .collect();
            let unaccepted = refused.iter().any(|f| f.sha256 == [0; 32]);
            return Err(format!(
                "foreign code before the window: {} (checked {} files in {} ms; accept a file \
                 you have verified with --accept-foreign <sha256>{})",
                named.join("; "),
                report.checked,
                report.millis,
                if unaccepted {
                    "; replace a link that leads out of the frozen code with the file it names, \
                     or remove it"
                } else {
                    ""
                }
            ));
        }
        let row = |f: &super::pregrant::Foreign| serde_json::json!({ "path": f.path, "sha256": hex::encode(f.sha256), "why": f.why, "what": f.what });
        Ok(serde_json::json!({
            "holds": { "namespaces": holds.namespaces, "millis": holds.millis, "held_places": held },
            "pregrant": {
                "checked": report.checked,
                "millis": report.millis,
                "accepted_foreign": self.accepted.iter().map(row).collect::<Vec<_>>(),
                // decision 4: modified or unknown configuration, never a refusal
                "advisory": self.advisory.iter().map(row).collect::<Vec<_>>(),
            },
        }))
    }
}

/// Lot 2.3b (D2, D3, D5): the verified tree grant `v` asked by `requester`
/// (the socket's `SO_PEERCRED` peer): the admission policy, the pre-grant
/// check, then the arming (the members, the frozen objects, PID 1's
/// environment, the grant). Every refusal is signed with its reason
/// (`trusted_installer_tree_grant_refused`) and answered `ActionFailed`
/// with it; nothing is armed. Never a host-wide window instead.
pub(in crate::admin) fn dispatch_tree_grant(
    req: &TrustedInstallerTreeGrantRequest,
    auth: &ConnAuth<'_>,
    installer_override: Option<&TrustedInstallerOverride>,
    (requester, peer): (u32, Option<&std::os::fd::OwnedFd>),
    fps_out: &mut Vec<String>,
) -> WindowReply {
    signed(
        req,
        auth,
        fps_out,
        |r| WindowReply::new(r, 0, ""),
        |v| {
            let sigs: Vec<[u8; 64]> = v.request().signatures.iter().map(|s| s.signature).collect();
            let pregrant = |hold: &mut super::pregrant::Holder<'_>| {
                super::pregrant::check(None, &super::pregrant::HostDatabase::open(None), hold)
            };
            // the fix round of #654 (decision 7): the requester pinned by
            // the socket's own pidfd on it
            let proc = ProcFs(Path::new("/proc"));
            let pinned = nn_linux::anti_tamper::trusted_installer::PeerPinned {
                inner: &proc,
                pid: requester,
                pidfd: peer,
            };
            let host = TreeHost {
                reader: &pinned,
                peer,
                installed_admin: installed_admin(),
                // unreadable: refused as absent (fails closed)
                legacy_tiocsti: antitamper_bpf::kernel_roots::read_to_string(LEGACY_TIOCSTI).ok(),
                pregrant: &pregrant,
                holds: &super::grant_holds::check,
                locks: &nn_linux::anti_tamper::package_lock::HostLocks,
                script_packaged: &|pid, sha| script_packaged(&proc, pid, sha),
            };
            let reply = tree_grant(v.extra(), installer_override, requester, &host);
            if let (Some(ov), nn_proto::admin_protocol::AdminResult::Success) =
                (installer_override, &reply.result)
            {
                ov.set_tree_proof(reply.generation, &v.request().payload, &sigs);
            }
            reply
        },
    )
}

/// [`dispatch_tree_grant`]'s decision on the verified `extra`.
pub(in crate::admin) fn tree_grant(
    extra: &TrustedInstallerTreeGrantExtra,
    installer_override: Option<&TrustedInstallerOverride>,
    requester: u32,
    host: &TreeHost<'_>,
) -> WindowReply {
    use nn_proto::admin_protocol::AdminResult;
    let Some(ov) = installer_override else {
        warn!(
            target: "admin.trusted_installer_grant",
            "tree grant verified but no override wired (legacy serve path)"
        );
        return WindowReply::new(AdminResult::UnknownOperation, 0, "");
    };
    let refuse = |why: String| {
        ov.note_tree_refusal(&why);
        WindowReply::new(AdminResult::ActionFailed, 0, &why)
    };
    if extra.accepted_foreign.len() > MAX_ACCEPTED_FOREIGN {
        return refuse(format!(
            "the request accepts {} foreign files, at most {MAX_ACCEPTED_FOREIGN}",
            extra.accepted_foreign.len()
        ));
    }
    // the fix round of #654 (D6, decision 2): a renewal of the open window,
    // asked by one of its members for its root — the deadline moved, never
    // past 600 s from the first grant
    if extra.renew_generation != 0 {
        let g = extra.renew_generation;
        let renewed = ov
            .window_member(requester, host.peer, g)
            .and_then(|member| {
                ov.renew_tree(
                    g,
                    (extra.root_pid, extra.root_start_ticks),
                    extra.window_secs,
                    member,
                )
            });
        return match renewed {
            Ok((deadline, capped)) => {
                let left = deadline
                    .saturating_sub(nn_linux::anti_tamper::trusted_installer::boottime_ns())
                    / 1_000_000_000;
                let mut detail = format!("window {g} renewed: {left} s left");
                if capped {
                    detail.push_str("; its 600 s limit reached, no further renewal");
                }
                WindowReply::new(AdminResult::Success, g, &detail)
            }
            Err(why) => {
                ov.note_member_refusal("renewal", &why);
                WindowReply::new(AdminResult::ActionFailed, 0, &why)
            }
        };
    }
    if extra.interactive {
        if extra.root_kind != TreeRootKind::WindowRun {
            return refuse(format!(
                "an {} window is never interactive",
                extra.root_kind.as_str()
            ));
        }
        if let Some(why) = interactive_refusal(host.legacy_tiocsti.as_deref()) {
            return refuse(why);
        }
    }
    let root = TreeRoot {
        pid: extra.root_pid,
        start_ticks: extra.root_start_ticks,
        root_kind: extra.root_kind,
        script_sha256: extra.script_sha256,
    };
    let line = match ov
        .own_tgids()
        .and_then(|own| admit_line(host.reader, requester, &root, &own, host.installed_admin))
    {
        Ok(line) => line,
        Err(why) => return refuse(why),
    };
    // the fix round of #654 (decision 7): a script root runs our packaged
    // script, unmodified
    if extra.root_kind == TreeRootKind::InstallScript {
        if let Err(why) = (host.script_packaged)(extra.root_pid, &extra.script_sha256) {
            return refuse(why);
        }
    }
    // D5: code planted before the window — the fix round of #654: checked
    // while the window is pending (its freeze in force, nobody lifted), the
    // package managers' locks held for the arming
    let notes = serde_json::json!({
        "root_kind": extra.root_kind.as_str(),
        "interactive": extra.interactive,
        "degraded": extra.interactive,
    });
    let mut gate = TreeGate {
        host,
        accepted_digests: &extra.accepted_foreign,
        hold: None,
        accepted: Vec::new(),
        advisory: Vec::new(),
    };
    let root_pair = (extra.root_pid, extra.root_start_ticks);
    let armed = ov.arm_tree(extra.window_secs, root_pair, &line, notes, &mut gate);
    // the locks let go: the window's own package manager takes them now
    drop(gate.hold.take());
    match armed {
        Ok(generation) => {
            info!(
                target: "admin.trusted_installer_grant",
                generation,
                root_pid = root_pair.0,
                root_kind = extra.root_kind.as_str(),
                requester,
                members = line.len(),
                degraded = extra.interactive,
                advisories = gate.advisory.len(),
                "trusted-installer window per process tree ARMED via signed grant"
            );
            let mut detail = format!(
                "window {generation} armed for the process tree of {} ({}), {} members",
                root_pair.0,
                extra.root_kind.as_str(),
                line.len()
            );
            if extra.interactive {
                detail.push_str(
                    "; DEGRADED: interactive (the terminal's other end is outside the tree)",
                );
            }
            if !gate.accepted.is_empty() {
                detail.push_str(&format!(
                    "; {} foreign file(s) accepted",
                    gate.accepted.len()
                ));
            }
            if !gate.advisory.is_empty() {
                let named: Vec<&str> = gate.advisory.iter().map(|f| f.path.as_str()).collect();
                detail.push_str(&format!(
                    "; advisory: {} configuration file(s) the package database does not vouch \
                     for (recorded, signed): {}",
                    named.len(),
                    named.join(", ")
                ));
            }
            WindowReply::new(AdminResult::Success, generation, &detail)
        }
        // logged and recorded by `arm_tree`
        Err(why) => WindowReply::new(AdminResult::ActionFailed, 0, &why),
    }
}

#[cfg(test)]
mod tree_tests {
    use super::*;
    use crate::admin::handlers::grant_holds::HoldsReport;
    use crate::admin::handlers::pregrant::{Foreign, Holder, Kind, PregrantReport};
    use crate::anti_tamper::trusted_installer::ProcHop;
    use nn_proto::admin_protocol::AdminResult;

    /// A `/proc` of two processes: a login shell 300 (started at 30) ran
    /// nn-admin 301 (31), the requester, running the installed nn-admin.
    struct Fake;

    impl LineReader for Fake {
        fn census(&self) -> Option<std::sync::Arc<dyn nn_linux::anti_tamper::census::CensusHost>> {
            Some(std::sync::Arc::new(
                nn_linux::anti_tamper::census::NothingFrozen,
            ))
        }
        fn hop(&self, pid: u32) -> std::result::Result<ProcHop, String> {
            let (ppid, start_ticks) = match pid {
                300 => (1, 30),
                301 => (300, 31),
                _ => return Err(format!("{pid}: gone")),
            };
            Ok(ProcHop {
                ppid,
                start_ticks,
                kthread: false,
            })
        }
        fn guards(&self, _pid: u32) -> std::result::Result<(u32, u32), String> {
            Ok((0, 0))
        }
        fn exe(&self, _pid: u32) -> std::result::Result<((u64, u64), String), String> {
            Ok(((1, 2), "/usr/bin/nn-admin".to_string()))
        }
    }

    fn extra(root_pid: u32, root_start_ticks: u64) -> TrustedInstallerTreeGrantExtra {
        TrustedInstallerTreeGrantExtra {
            window_secs: 60,
            root_pid,
            root_start_ticks,
            root_kind: TreeRootKind::WindowRun,
            interactive: false,
            script_sha256: [0; 32],
            accepted_foreign: Vec::new(),
            renew_generation: 0,
        }
    }

    /// No package lock held by anyone.
    struct FreeLocks;

    impl nn_linux::anti_tamper::package_lock::LockProbe for FreeLocks {
        fn probe(
            &self,
            _path: &str,
        ) -> (
            nn_linux::anti_tamper::package_lock::LockState,
            Option<std::os::fd::OwnedFd>,
        ) {
            (nn_linux::anti_tamper::package_lock::LockState::Absent, None)
        }
    }

    fn host<'a>(
        pregrant: &'a dyn Fn(&mut Holder<'_>) -> PregrantReport,
        tiocsti: Option<&str>,
    ) -> TreeHost<'a> {
        TreeHost {
            reader: &Fake,
            installed_admin: Some((1, 2)),
            legacy_tiocsti: tiocsti.map(str::to_string),
            pregrant,
            holds: &HoldsReport::default,
            locks: &FreeLocks,
            peer: None,
            script_packaged: &|_, _| Err("not our package's copy".to_string()),
        }
    }

    fn clean(_: &mut Holder<'_>) -> PregrantReport {
        PregrantReport::default()
    }

    /// Lot 2.8g's fix round: an arming's hold that holds nothing.
    fn no_hold(_: &Path) -> std::result::Result<common::wire::InodeKey, String> {
        Err("no hold in this test".to_string())
    }

    fn planted_report(_: &mut Holder<'_>) -> PregrantReport {
        planted()
    }

    fn planted() -> PregrantReport {
        PregrantReport {
            checked: 4,
            foreign: vec![
                Foreign {
                    path: "/etc/apt/apt.conf.d/99planted".to_string(),
                    sha256: [9; 32],
                    why: "owned by no package",
                    kind: Kind::Hook,
                    what: "dpkg::pre-invoke".to_string(),
                },
                Foreign {
                    path: "/etc/apt/apt.conf.d/50unattended-upgrades".to_string(),
                    sha256: [5; 32],
                    why: "differs from the package database",
                    kind: Kind::Config,
                    what: String::new(),
                },
            ],
            millis: 2,
        }
    }

    fn gate<'a>(host: &'a TreeHost<'a>, accepted: &'a [[u8; 32]]) -> TreeGate<'a> {
        TreeGate {
            host,
            accepted_digests: accepted,
            hold: None,
            accepted: Vec::new(),
            advisory: Vec::new(),
        }
    }

    /// Lot 2.8g (the review of #685, F5): a link that leads out of the
    /// frozen code refuses the window, named with where it leads, and no
    /// digest accepts it (what it names can change after the check): the
    /// refusal says to replace it with the file it names.
    #[test]
    fn a_link_out_of_the_frozen_code_is_refused_and_no_digest_accepts_it() {
        use nn_linux::anti_tamper::trusted_installer::ArmGate;
        let linked = |_: &mut Holder<'_>| PregrantReport {
            checked: 1,
            foreign: vec![Foreign {
                path: "/etc/ld.so.conf.d/zz.conf".to_string(),
                sha256: [0; 32],
                why: "a link that leads out of the frozen code",
                kind: Kind::Hook,
                what: "names /var/tmp/x.conf: /var/tmp is outside the frozen code".to_string(),
            }],
            millis: 1,
        };
        let h = host(&linked, None);
        for accepted in [&[][..], &[[0u8; 32]][..]] {
            let e = gate(&h, accepted).while_pending(&mut no_hold).unwrap_err();
            assert!(
                e.contains("/etc/ld.so.conf.d/zz.conf")
                    && e.contains("/var/tmp is outside the frozen code")
                    && e.contains("not accepted by a digest")
                    && e.contains("replace a link that leads out of the frozen code"),
                "{e}"
            );
        }
        // a refusal with digests only keeps its wording
        let h = host(&planted_report, None);
        let e = gate(&h, &[]).while_pending(&mut no_hold).unwrap_err();
        assert!(!e.contains("replace a link"), "{e}");
    }

    /// The fix round of #654 (decision 4): while the window is pending, a
    /// hook no package vouches for refuses it, named with its directive and
    /// digest, unless its digest is accepted; a modified configuration file
    /// is an advisory, never a refusal — and a host with only those opens.
    #[test]
    fn the_gate_refuses_foreign_hooks_and_notes_modified_configuration() {
        use nn_linux::anti_tamper::trusted_installer::ArmGate;
        let h = host(&planted_report, None);
        let e = gate(&h, &[]).while_pending(&mut no_hold).unwrap_err();
        assert!(
            e.contains("99planted") && e.contains("dpkg::pre-invoke"),
            "{e}"
        );
        assert!(e.contains(&hex::encode([9u8; 32])), "{e}");
        assert!(
            !e.contains("50unattended-upgrades"),
            "configuration never refuses: {e}"
        );
        // accepted by its signed digest: passes, the configuration noted
        let ok = [[9u8; 32]];
        let mut g = gate(&h, &ok);
        let notes = g.while_pending(&mut no_hold).expect("accepted");
        assert_eq!(g.accepted.len(), 1);
        assert_eq!(g.advisory.len(), 1);
        assert_eq!(
            notes["pregrant"]["advisory"][0]["path"],
            "/etc/apt/apt.conf.d/50unattended-upgrades"
        );
        // only configuration (a stock host with a modified
        // 50unattended-upgrades and cloud-init's files): it opens
        let only_config = |_: &mut Holder<'_>| PregrantReport {
            foreign: planted()
                .foreign
                .into_iter()
                .filter(|f| f.kind == Kind::Config)
                .collect(),
            ..planted()
        };
        let h = host(&only_config, None);
        assert!(gate(&h, &[]).while_pending(&mut no_hold).is_ok());
        // the locks: held before the freeze
        let mut g = gate(&h, &[]);
        let n = g
            .before_freeze(&[(301, 31)])
            .expect("no transaction running");
        assert_eq!(n["package_locks"]["held"], 0);
        assert!(g.hold.is_some());
    }

    /// Lot 2.8e (A1): a cover on a frozen or checked path, or an overlay
    /// writing to the frozen code from another namespace, refuses the grant
    /// while it is pending — named, before the pre-grant check reads (a
    /// cover would show it the cover); a host with neither opens as before.
    /// The review of #685 (F2): a writable shared mapping is the census's
    /// (`trusted_installer`'s `a_shared_writable_mapping_of_the_frozen_code_
    /// refuses_the_grant_named`), no longer a finding of the `/proc` scan.
    #[test]
    fn a_cover_or_an_overlay_writing_to_the_frozen_code_refuses_the_grant() {
        use nn_linux::anti_tamper::trusted_installer::ArmGate;
        let covered = || HoldsReport {
            covers: vec!["/etc/apt/apt.conf.d (tmpfs, mount 99)".to_string()],
            ..HoldsReport::default()
        };
        let mapped = || HoldsReport {
            overlays: vec![
                "pid 500's mount namespace: the overlay at /mnt/o (mount 91) writes to /usr/lib/u"
                    .to_string(),
            ],
            namespaces: 12,
            millis: 9,
            ..HoldsReport::default()
        };
        let h = TreeHost {
            holds: &covered,
            ..host(&clean, None)
        };
        let e = gate(&h, &[]).while_pending(&mut no_hold).unwrap_err();
        assert!(
            e.contains("covers") && e.contains("/etc/apt/apt.conf.d (tmpfs, mount 99)"),
            "{e}"
        );
        let h = TreeHost {
            holds: &mapped,
            ..host(&clean, None)
        };
        let e = gate(&h, &[]).while_pending(&mut no_hold).unwrap_err();
        assert!(
            e.contains("overlay writes to the frozen system code") && e.contains("pid 500"),
            "{e}"
        );
        // read first: a planted hook beneath a cover is not what is named
        let h = TreeHost {
            holds: &covered,
            ..host(&planted_report, None)
        };
        let e = gate(&h, &[]).while_pending(&mut no_hold).unwrap_err();
        assert!(!e.contains("99planted"), "{e}");
        // neither: it opens, the namespaces read noted
        let quiet = || HoldsReport {
            namespaces: 12,
            millis: 9,
            ..HoldsReport::default()
        };
        let h = TreeHost {
            holds: &quiet,
            ..host(&clean, None)
        };
        let notes = gate(&h, &[]).while_pending(&mut no_hold).expect("opens");
        assert_eq!(notes["holds"]["namespaces"], 12);
    }

    /// Lot 2.3b: a tree grant refused by the admission policy (a root that
    /// is not the requesting nn-admin, a start another, PID 1), by the
    /// interactive rule, or by foreign code before the window, is answered
    /// `ActionFailed` with its reason; one this start cannot arm (no pin
    /// root) too: never a window, never the host-wide one.
    #[test]
    fn a_tree_grant_is_refused_with_its_reason_and_never_falls_back() {
        let ov = TrustedInstallerOverride::new(None, 7, None, std::time::Duration::from_secs(600));
        for (e, why) in [
            (extra(300, 30), "requesting nn-admin itself"),
            (extra(301, 99), "the signed one 99"),
            (extra(1, 1), "PID 1"),
        ] {
            let r = tree_grant(&e, Some(&ov), 301, &host(&clean, None));
            assert_eq!(r.result, AdminResult::ActionFailed);
            assert!(r.detail.contains(why), "{why}: {}", r.detail);
        }
        // interactive: refused where TIOCSTI is open to everyone, or absent
        let mut i = extra(301, 31);
        i.interactive = true;
        for t in [None, Some("1")] {
            let r = tree_grant(&i, Some(&ov), 301, &host(&clean, t));
            assert!(
                r.detail.contains("--interactive is refused"),
                "{}",
                r.detail
            );
        }
        // a script root is never interactive
        let mut s = i.clone();
        s.root_kind = TreeRootKind::InstallScript;
        let r = tree_grant(&s, Some(&ov), 301, &host(&clean, Some("0")));
        assert!(r.detail.contains("never interactive"), "{}", r.detail);
        // the fix round of #654: foreign code is judged while the window is
        // pending, inside the arming (the gate's test above); with no kernel
        // programs this start the arming refuses first (the manifest), and
        // the foreign file is never reached
        let mut a = extra(301, 31);
        a.accepted_foreign.push([9; 32]);
        let r = tree_grant(&a, Some(&ov), 301, &host(&planted_report, None));
        assert_eq!(r.result, AdminResult::ActionFailed);
        assert!(r.detail.contains("window_tree_unavailable"), "{}", r.detail);
        assert!(!r.detail.contains("99planted"), "{}", r.detail);
        // too many accepted digests
        let mut m = extra(301, 31);
        m.accepted_foreign = vec![[1; 32]; MAX_ACCEPTED_FOREIGN + 1];
        let r = tree_grant(&m, Some(&ov), 301, &host(&clean, None));
        assert!(r.detail.contains("at most"), "{}", r.detail);
        assert!(!ov.tree_window_open() && !ov.is_window_open());
        // the fix round of #654: a renewal of no open window is refused
        let mut r = extra(301, 31);
        r.renew_generation = 3;
        let reply = tree_grant(&r, Some(&ov), 301, &host(&clean, None));
        assert_eq!(reply.result, AdminResult::ActionFailed);
        assert!(
            reply.detail.contains("no bpffs") || reply.detail.contains("not open"),
            "{}",
            reply.detail
        );
        // no override wired: as the plain grant's legacy serve path
        let r = tree_grant(&extra(301, 31), None, 301, &host(&clean, None));
        assert_eq!(r.result, AdminResult::UnknownOperation);
    }

    /// The fix round of #654 (decision 7): a script root's script must be
    /// the signed one and our package's copy — a tarball's (no package's)
    /// is refused, so is a digest that differs.
    #[test]
    fn a_script_root_s_script_must_be_the_packaged_copy() {
        use sha2::Digest;
        struct Sh(String);
        impl LineReader for Sh {
            fn census(
                &self,
            ) -> Option<std::sync::Arc<dyn nn_linux::anti_tamper::census::CensusHost>> {
                Some(std::sync::Arc::new(
                    nn_linux::anti_tamper::census::NothingFrozen,
                ))
            }
            fn hop(&self, _pid: u32) -> std::result::Result<ProcHop, String> {
                Err("unused".to_string())
            }
            fn guards(&self, _pid: u32) -> std::result::Result<(u32, u32), String> {
                Ok((0, 0))
            }
            fn cmdline(&self, _pid: u32) -> std::result::Result<Vec<String>, String> {
                Ok(vec![
                    "bash".to_string(),
                    self.0.clone(),
                    "--upgrade".to_string(),
                ])
            }
            fn exe(&self, _pid: u32) -> std::result::Result<((u64, u64), String), String> {
                Ok(((1, 2), "/usr/bin/bash".to_string()))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("install.sh");
        std::fs::write(&script, b"#!/usr/bin/env bash\ntrue\n").unwrap();
        let sha: [u8; 32] = sha2::Sha256::digest(b"#!/usr/bin/env bash\ntrue\n").into();
        let sh = Sh(script.to_string_lossy().into_owned());
        let e = script_packaged(&sh, std::process::id(), &sha).unwrap_err();
        assert!(e.contains("not our package's copy"), "{e}");
        let e = script_packaged(&sh, std::process::id(), &[1; 32]).unwrap_err();
        assert!(e.contains("not the signed one"), "{e}");
        let other = Sh(dir.path().join("other.sh").to_string_lossy().into_owned());
        assert!(
            script_packaged(&other, std::process::id(), &sha)
                .unwrap_err()
                .contains("not one of ours")
        );
    }

    /// The fix round of #654 (decision 7): a script root admitted by the
    /// line's walk is refused all the same when its script is not our
    /// package's copy — and the check is asked with the signed digest.
    #[test]
    fn a_script_root_whose_script_is_no_package_s_is_refused() {
        struct Script;
        impl LineReader for Script {
            fn census(
                &self,
            ) -> Option<std::sync::Arc<dyn nn_linux::anti_tamper::census::CensusHost>> {
                Some(std::sync::Arc::new(
                    nn_linux::anti_tamper::census::NothingFrozen,
                ))
            }
            fn hop(&self, pid: u32) -> std::result::Result<ProcHop, String> {
                let (ppid, start_ticks) = match pid {
                    300 => (1, 30),
                    301 => (300, 31),
                    _ => return Err(format!("{pid}: gone")),
                };
                Ok(ProcHop {
                    ppid,
                    start_ticks,
                    kthread: false,
                })
            }
            fn guards(&self, _pid: u32) -> std::result::Result<(u32, u32), String> {
                Ok((0, 0))
            }
            fn exe(&self, pid: u32) -> std::result::Result<((u64, u64), String), String> {
                Ok(match pid {
                    300 => ((1, 9), "/usr/bin/bash".to_string()),
                    _ => ((1, 2), "/opt/r/nn-admin".to_string()),
                })
            }
            fn cmdline(&self, _pid: u32) -> std::result::Result<Vec<String>, String> {
                Ok(["bash", "./install.sh", "--upgrade"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect())
            }
            fn open_file_digests(&self, _pid: u32) -> std::result::Result<Vec<[u8; 32]>, String> {
                Ok(vec![[7; 32]])
            }
            fn arg_file_digest(&self, _pid: u32, arg: &str) -> Option<[u8; 32]> {
                (arg == "./install.sh").then_some([7; 32])
            }
        }
        let asked = std::cell::Cell::new(None);
        let packaged = |pid: u32, sha: &[u8; 32]| {
            asked.set(Some((pid, *sha)));
            Err("the script ./install.sh is not our package's copy (NotOwned)".to_string())
        };
        let h = TreeHost {
            reader: &Script,
            installed_admin: Some((1, 2)),
            legacy_tiocsti: None,
            pregrant: &clean,
            holds: &HoldsReport::default,
            locks: &FreeLocks,
            peer: None,
            script_packaged: &packaged,
        };
        let ov = TrustedInstallerOverride::new(None, 7, None, std::time::Duration::from_secs(600));
        let mut e = extra(300, 30);
        e.root_kind = TreeRootKind::InstallScript;
        e.script_sha256 = [7; 32];
        let r = tree_grant(&e, Some(&ov), 301, &h);
        assert_eq!(r.result, AdminResult::ActionFailed);
        assert!(r.detail.contains("not our package's copy"), "{}", r.detail);
        assert_eq!(asked.get(), Some((300, [7; 32])));
    }

    #[test]
    fn interactive_is_refused_unless_legacy_tiocsti_is_zero() {
        assert_eq!(interactive_refusal(Some("0\n")), None);
        assert!(interactive_refusal(Some("1\n")).unwrap().contains("is 1"));
        assert!(interactive_refusal(None).unwrap().contains("before 6.2"));
        assert!(interactive_refusal(Some("")).is_some());
    }
}
