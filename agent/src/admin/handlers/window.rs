//! Lot 2.3b (D1, the design's "Trusted-installer window per process tree",
//! section 2): what a member of the open window asks of the agent itself,
//! since PID 1 gets nothing from a window — the controlled stop or restart
//! of the agent, and the single-use leases for PID 1's removal of our
//! units' enablement links. Not signed: the agent authenticates the asker
//! by its pidfd (the socket's peer, pinned before it is read), its member
//! entry and the window's generation
//! ([`TrustedInstallerOverride::window_member`]). An outsider's request is
//! refused, signed with its reason.

use std::path::Path;

use tracing::{info, warn};

use nn_proto::admin_protocol::{
    AdminResult, LeaseAction, WindowAction, WindowControlRequest, WindowLeaseRequest,
    WindowPendingRequest, WindowReply, WindowSuccessorRequest,
};

use crate::admin::ShutdownSignal;
use crate::anti_tamper::trusted_installer::TrustedInstallerOverride;
use crate::shutdown_marker::{self, ShutdownMarker};

/// Lot 2.3b: a member's request refused — signed with its reason, answered
/// `ActionFailed` with it.
fn refused(ov: &TrustedInstallerOverride, what: &str, why: String) -> WindowReply {
    warn!(
        target: "admin.trusted_installer_grant",
        what,
        reason = %why,
        "a window member's request REFUSED"
    );
    ov.note_member_refusal(what, &why);
    WindowReply::new(AdminResult::ActionFailed, 0, &why)
}

/// Lot 2.4b: the manifest of a stop that did not happen removed (inside the
/// state directory's dance: `+i` refuses a plain unlink); a failure said.
fn remove_manifest(state_dir: &dyn crate::chainlog::ProtectionManager) {
    let path = Path::new(nn_linux::anti_tamper::handover::MANIFEST_PATH);
    if let Err(e) = nn_linux::anti_tamper::handover::remove_manifest(path, state_dir) {
        warn!(error = %e, "the handover manifest of a refused stop not removed");
    }
}

/// Lot 2.3b (D1): the controlled stop or restart asked by `requester` (the
/// socket's peer). A member of the window `req.generation` gets it: the
/// record naming it is signed, then — for a stop — the watchdog's
/// stand-down (the window's signed grant, at `marker_path`, which the
/// watchdog verifies against `admin.pub`) is written, and the run loop is
/// woken to exit with the controlled reason; a restart leaves the watchdog
/// to start the agent again at once. PID 1's stop signals stay refused.
pub(in crate::admin) fn dispatch_window_control(
    req: WindowControlRequest,
    installer_override: Option<&TrustedInstallerOverride>,
    (requester, peer): (u32, Option<&std::os::fd::OwnedFd>),
    marker_path: &Path,
    shutdown_signal: Option<&ShutdownSignal>,
    state_dir: &dyn crate::chainlog::ProtectionManager,
) -> WindowReply {
    let Some(ov) = installer_override else {
        return WindowReply::new(AdminResult::UnknownOperation, 0, "");
    };
    let what = match req.action {
        WindowAction::Stop => "controlled_stop",
        WindowAction::Restart => "controlled_restart",
    };
    let member = match ov.window_member(requester, peer, req.generation) {
        Ok(m) => m,
        Err(why) => return refused(ov, what, why),
    };
    let restart = matches!(req.action, WindowAction::Restart);
    // the stand-down's proof is checked before anything is recorded as asked
    let proof = if restart {
        None
    } else {
        match ov.tree_proof(req.generation) {
            Some(p) => Some(p),
            None => {
                return refused(
                    ov,
                    what,
                    "the window's signed grant is not held: no stand-down can be written"
                        .to_string(),
                );
            }
        }
    };
    // Lot 2.4b (the handover's requirement 4): a stop with the upgrade's
    // successors registered writes the signed manifest of this set first —
    // no handover without it: the stop is refused, the installer fails
    // before it switched anything. Written BEFORE the stand-down (lab round
    // 3 of lot 2.4b: after it the roles are vacated, and the agent's own
    // hooks refused it the new entry in /var/lib/northnarrow).
    let handover = if restart || nn_linux::anti_tamper::successor::staged().is_empty() {
        None
    } else {
        let written = ov
            .bpffs_root()
            .ok_or_else(|| "no pin root: nothing to hand over".to_string())
            .and_then(|root| {
                nn_linux::anti_tamper::handover::write_for_stop(
                    root,
                    req.generation,
                    Path::new(nn_linux::anti_tamper::handover::MANIFEST_PATH),
                    state_dir,
                )
            });
        match written {
            Ok(m) => Some(m),
            Err(why) => return refused(ov, what, format!("the handover manifest: {why}")),
        }
    };
    let reason = match ov.controlled_stop(member, req.generation, restart) {
        Ok(r) => r,
        Err(why) => {
            // no stop, no handover: the manifest written for it goes
            if handover.is_some() {
                remove_manifest(state_dir);
            }
            return refused(ov, what, why);
        }
    };
    if let Some((payload, sigs)) = proof {
        let written = ShutdownMarker::new(&payload, &sigs, std::process::id())
            .map_err(|e| format!("encoding the stand-down: {e:?}"))
            .and_then(|m| {
                shutdown_marker::write_marker(marker_path, &m)
                    .map_err(|e| format!("writing the stand-down: {e:#}"))
            });
        if let Err(why) = written {
            ov.withdraw_controlled_stop();
            if handover.is_some() {
                remove_manifest(state_dir);
            }
            return refused(ov, what, why);
        }
    }
    info!(
        target: "admin.trusted_installer_grant",
        reason,
        member = member.0,
        generation = req.generation,
        "controlled stop asked by a member of the window — the agent stops"
    );
    match shutdown_signal {
        Some(s) => s.fire(),
        None => warn!("controlled stop recorded but no shutdown signal wired (legacy serve path)"),
    }
    if let Some(m) = &handover {
        nn_linux::anti_tamper::filesystem::note_handover();
        ov.record_successors(
            serde_json::json!({
                "generation": req.generation,
                "handover_manifest": nn_linux::anti_tamper::handover::MANIFEST_PATH,
                "pins": m.pins.len(),
                "stopped_boot_ns": m.stopped_boot_ns,
            }),
            format!(
                "the handover manifest signed: {} pins of this set, the stop follows",
                m.pins.len()
            ),
        );
    }
    let detail = if restart {
        "the agent restarts (the watchdog starts it again)"
    } else {
        "the agent and the watchdog stand down"
    };
    WindowReply::new(AdminResult::Success, req.generation, detail)
}

/// Lot 2.3b (the single-use leases): a lease for PID 1's removal of our
/// units' enablement link `req.link`, asked by `requester`, a member of the
/// window `req.generation`. A creation (an enable) is never refused, so no
/// lease is armed for it: the reply says so. Each lease armed, and each
/// refusal, is signed.
pub(in crate::admin) fn dispatch_window_lease(
    req: WindowLeaseRequest,
    installer_override: Option<&TrustedInstallerOverride>,
    (requester, peer): (u32, Option<&std::os::fd::OwnedFd>),
) -> WindowReply {
    let Some(ov) = installer_override else {
        return WindowReply::new(AdminResult::UnknownOperation, 0, "");
    };
    let member = match ov.window_member(requester, peer, req.generation) {
        Ok(m) => m,
        Err(why) => return refused(ov, "lease", why),
    };
    if req.action == LeaseAction::Create {
        return WindowReply::new(
            AdminResult::Success,
            req.generation,
            "a link's creation (an enable) is never refused: no lease is armed",
        );
    }
    match ov.arm_lease(member, req.generation, &req.link) {
        Ok(slot) => WindowReply::new(
            AdminResult::Success,
            req.generation,
            &format!(
                "lease armed (slot {slot}) for PID 1's removal of {}, for {} s at most, once",
                req.link,
                common::wire::WINDOW_LEASE_TTL_NS / 1_000_000_000
            ),
        ),
        Err(why) => refused(ov, "lease", why),
    }
}

/// Lot 2.4d (the review of #677, F1): a member of the window `req.generation`
/// hands the running agent the pending install manifest it staged beside
/// the install manifest, with the SHA-256 of the bytes it wrote. The agent
/// adopts it ([`nn_linux::anti_tamper::filesystem::adopt_pending_manifest`]):
/// the digest and the manifest it binds to checked, the bytes copied into a
/// file whose inode is protected before it has a name, put in place. The
/// adoption and each refusal are signed. Without a pin root nothing could
/// protect it: refused, and the hook writes none.
pub(in crate::admin) fn dispatch_window_pending(
    req: WindowPendingRequest,
    installer_override: Option<&TrustedInstallerOverride>,
    (requester, peer): (u32, Option<&std::os::fd::OwnedFd>),
) -> WindowReply {
    const WHAT: &str = "pending_manifest";
    let Some(ov) = installer_override else {
        return WindowReply::new(AdminResult::UnknownOperation, 0, "");
    };
    let member = match ov.window_member(requester, peer, req.generation) {
        Ok(m) => m,
        Err(why) => return refused(ov, WHAT, why),
    };
    let adopted = ov
        .bpffs_root()
        .ok_or_else(|| "no pin root: nothing would protect it".to_string())
        .and_then(|root| {
            nn_linux::anti_tamper::filesystem::adopt_pending_manifest(root, &req.sha256)
        });
    let a = match adopted {
        Ok(a) => a,
        Err(why) => return refused(ov, WHAT, why),
    };
    if let Some(left) = &a.staged_left {
        warn!(reason = %left, "the staged pending install manifest was not removed");
    }
    ov.record_pending_manifest(
        serde_json::json!({
            "generation": req.generation,
            "member_pid": member.0,
            "member_start_ticks": member.1,
            "dev": a.key.0,
            "ino": a.key.1,
            // the fix round 2 of #677 (N1): every protection change named —
            // the copy's entry added (above); an adoption drops none (a
            // name still at the pending manifest's place is refused)
            "protected": [[a.key.0, a.key.1]],
            "dropped": [],
            "sha256": a.sha256,
            "version": a.version,
            "staged_left": a.staged_left,
        }),
        format!(
            "the pending install manifest of {} adopted: protected while the agent runs",
            a.version
        ),
    );
    info!(
        target: "admin.trusted_installer_grant",
        generation = req.generation,
        member = member.0,
        version = %a.version,
        "the pending install manifest adopted and protected"
    );
    WindowReply::new(
        AdminResult::Success,
        req.generation,
        "the pending install manifest is in place, protected while the agent runs",
    )
}

/// Lot 2.4b: a successors' request refused — signed with its reason within
/// the budget ([`successor::REFUSALS`]: a flood is counted, its count
/// signed with the next refusal that is), answered `ActionFailed`.
fn successor_refused(ov: &TrustedInstallerOverride, why: String) -> WindowReply {
    use nn_linux::anti_tamper::successor;
    warn!(
        target: "admin.trusted_installer_grant",
        reason = %why,
        "an upgrade's successors REFUSED"
    );
    if let Some(unsigned) = successor::REFUSALS.lock().admit(std::time::Instant::now()) {
        let signed = if unsigned == 0 {
            why.clone()
        } else {
            format!("{why} (and {unsigned} refusals before this one, not signed: a flood)")
        };
        ov.note_member_refusal("successor", &signed);
    }
    WindowReply::new(AdminResult::ActionFailed, 0, &why)
}

/// Lot 2.4b (the handover): the window's installer names the upgrade's
/// staged successors (`req.agent`, `req.watchdog`). Our installer only:
/// a member of the window `req.generation` ([`TrustedInstallerOverride::window_member`])
/// whose parent is the script the window's root runs
/// ([`successor::requester_line`]; lot 2.4c: a package flow's scriptlet and script held to our manifest by their content). Each file is opened once, judged,
/// hashed through that descriptor against the `MANIFEST.sha256` of that
/// script's tree, and its inode registered with its generation
/// ([`successor::stage`]); the record naming both is signed.
pub(in crate::admin) fn dispatch_window_successor(
    req: WindowSuccessorRequest,
    installer_override: Option<&TrustedInstallerOverride>,
    (requester, peer): (u32, Option<&std::os::fd::OwnedFd>),
) -> WindowReply {
    use nn_linux::anti_tamper::successor;
    let Some(ov) = installer_override else {
        return WindowReply::new(AdminResult::UnknownOperation, 0, "");
    };
    let member = match ov.window_member(requester, peer, req.generation) {
        Ok(m) => m,
        Err(why) => return successor_refused(ov, why),
    };
    let mut gen_offset = 0;
    let staged = (|| -> std::result::Result<Vec<successor::Successor>, String> {
        gen_offset =
            successor::generation_offset(nn_linux::anti_tamper::btf_revalidate::resolved())?;
        let (root_tgid, root_start, kind) = ov
            .tree_root()
            .ok_or_else(|| "no window per process tree is open".to_string())?;
        let proc = nn_linux::anti_tamper::trusted_installer::ProcFs(Path::new("/proc"));
        use nn_linux::anti_tamper::trusted_installer::LineReader;
        let hop = |p: u32| proc.hop(p).map(|h| (h.ppid, h.start_ticks));
        let shell = |p: u32| {
            proc.exe(p)
                .map(|(_, exe)| nn_core::anti_tamper::trusted_installer::is_system_shell(&exe))
        };
        // lot 2.4c: a package's scriptlet — its environment names our
        // package (never the identity on its own: both scripts of its line
        // are held to our manifest by their content, `requester_line`)
        let named = |p: u32| {
            proc.environ(p).map(|env| {
                nn_core::anti_tamper::trusted_installer::is_our_scriptlet_env(
                    env.iter().map(String::as_str),
                )
            })
        };
        let manifest = |p: u32| installer_manifest(&proc, p, &kind);
        let digest = |p: u32| {
            let argv = proc.cmdline(p)?;
            let (_, exe) = proc.exe(p)?;
            successor::file_digest(&successor::shell_file(&exe, &argv)?)
        };
        // the fix round of #674 (P2-C): what the shell holds open, its
        // script's descriptor among them (the content that runs)
        let open = |p: u32| proc.open_file_digests(p);
        let (_, manifest) = successor::requester_line(
            requester,
            (root_tgid, root_start),
            &kind,
            &successor::LineReaders {
                hop: &hop,
                shell: &shell,
                named: &named,
                manifest: &manifest,
                digest: &digest,
                open: &open,
            },
        )?;
        // lot 2.4c: the package flow replaced the running image's path
        // (` (deleted)`); the role binaries are named by that path
        let own = successor::image_path(
            &antitamper_bpf::kernel_roots::current_exe()
                .map_err(|e| format!("the agent's own image: {e}"))?,
        );
        let running = antitamper_bpf::kernel_roots::metadata("/proc/self/exe")
            .map(|m| {
                use std::os::unix::fs::MetadataExt;
                (m.dev(), m.ino())
            })
            .map_err(|e| format!("the agent's own image: {e}"))?;
        let dir = own
            .parent()
            .ok_or_else(|| format!("{} has no directory", own.display()))?;
        let mut out = Vec::new();
        for (role, path, installed) in [
            (successor::ROLE_AGENT, &req.agent, own.clone()),
            (
                successor::ROLE_WATCHDOG,
                &req.watchdog,
                dir.join("northnarrow-watchdog"),
            ),
        ] {
            let name = installed
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| format!("{} has no name", installed.display()))?;
            let want = successor::manifest_digest(&manifest, name)?;
            // the agent's own image is the one this role must not name
            let running = (role == successor::ROLE_AGENT).then_some(running);
            out.push(successor::open_staged(
                role,
                Path::new(path),
                &installed,
                want,
                successor::placement_for(&kind, running),
            )?);
        }
        // fix round of #662 (F2): each inode protected first, then hashed
        // through its descriptor, then committed
        successor::stage_opened(ov.bpffs_root(), req.generation, out)
    })();
    let staged = match staged {
        Ok(s) => s,
        Err(why) => return successor_refused(ov, why),
    };
    let row = |s: &successor::Successor| {
        serde_json::json!({
            "path": s.path.display().to_string(),
            "dev": s.key.dev,
            "ino": s.key.ino,
            "i_generation": s.i_generation,
            "sha256": hex::encode(s.sha256),
        })
    };
    ov.record_successors(
        serde_json::json!({
            "generation": req.generation,
            "member_pid": member.0,
            "member_start_ticks": member.1,
            "i_generation_offset": gen_offset,
            "agent": row(&staged[0]),
            "watchdog": row(&staged[1]),
        }),
        format!(
            "an upgrade's successors registered for window {}: {} and {}",
            req.generation, req.agent, req.watchdog
        ),
    );
    info!(
        target: "admin.trusted_installer_grant",
        generation = req.generation,
        member = member.0,
        "an upgrade's successors registered (the handover)"
    );
    WindowReply::new(
        AdminResult::Success,
        req.generation,
        "the successors are registered: the hooks stay through the stop",
    )
}

/// Lot 2.4b: the `MANIFEST.sha256` of the tree whose script the shell
/// `pid` runs (`<tree>/deploy/install.sh` → `<tree>/MANIFEST.sha256`),
/// read without following a symbolic link, root's and not writable by
/// others. A tree without one (a source tree) gives no handover.
fn installer_manifest(
    proc: &nn_linux::anti_tamper::trusted_installer::ProcFs<'_>,
    pid: u32,
    kind: &str,
) -> std::result::Result<String, String> {
    use nn_linux::anti_tamper::trusted_installer::LineReader;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let argv = proc.cmdline(pid)?;
    let (_, exe) = proc.exe(pid)?;
    let (script, _) =
        nn_core::anti_tamper::trusted_installer::script_operation(Path::new(&exe), &argv)?;
    let script = if script.starts_with('/') {
        std::path::PathBuf::from(&script)
    } else {
        antitamper_bpf::kernel_roots::read_link(format!("/proc/{pid}/cwd"))
            .map_err(|e| format!("/proc/{pid}/cwd: {e}"))?
            .join(&script)
    };
    let tree = script
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| format!("the script {} is in no tree", script.display()))?;
    // lot 2.4c: a package manager's window — our package's own script only
    if kind == "package-manager"
        && tree != Path::new(nn_linux::anti_tamper::successor::PACKAGE_TREE)
    {
        return Err(format!(
            "the script {} is not our package's (a package flow's successors are named from {})",
            script.display(),
            nn_linux::anti_tamper::successor::PACKAGE_TREE
        ));
    }
    let path = tree.join("MANIFEST.sha256");
    // the fix round of #662 (P3): never blocking — a FIFO put there is
    // refused below (not a regular file), never waited on by the handler
    let mut f = antitamper_bpf::kernel_roots::open(
        &path,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
    )
    .map_err(|e| {
        format!(
            "{}: {e} (a tree without a manifest — a source tree — has no handover)",
            path.display()
        )
    })?;
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.file_type().is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is not root's regular file, or others may write it",
            path.display()
        ));
    }
    let mut text = String::new();
    (&mut f)
        .take(4 << 20)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text)
}
