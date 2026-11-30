//! The running agent's tasks (R11a, lab PR 261: from `main.rs`): the
//! watchdog's exemption and systemd-shutdown's identity kept fresh, the
//! posture's decay, the trusted-installer window's deadline, the exec
//! controllers, the shutdown signals.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nn_proto::admin_signed_payload::OverlayKind;
use northnarrow_agent::posture::{
    ExemptPids, PostureMachine, WatchdogResolution, resolve_verified_watchdog_pid,
};
use northnarrow_agent::response::ExecutorConfig;
use tokio::signal::unix::{SignalKind, signal};
use tracing::{debug, error, info, warn};

use super::evidence::{AuditHandle, attest_degraded};

/// SIGINT, SIGTERM and SIGHUP, registered before the event loop.
pub(crate) struct Signals {
    pub(crate) sigint: tokio::signal::unix::Signal,
    pub(crate) sigterm: tokio::signal::unix::Signal,
    pub(crate) sighup: tokio::signal::unix::Signal,
    /// Lot 2.0: the signed trusted-installer window, which makes a stop
    /// signal a requested stop (`crate::run_loop::signal_stop`).
    pub(crate) window:
        Arc<northnarrow_agent::anti_tamper::trusted_installer::TrustedInstallerOverride>,
}

/// What [`start`] started.
pub(crate) struct Tasks {
    pub(crate) execq_handle: Option<northnarrow_agent::execq::Handle>,
    pub(crate) execpol_handle: Option<northnarrow_agent::execpol::Handle>,
    pub(crate) signals: Signals,
}

/// The running agent's tasks: the posture's decay, the trusted-installer
/// window's deadline, the exec quarantine's and the exec policy's
/// controllers (EXPERIMENTAL; one that cannot start is signed); then the
/// shutdown signals, installed before the loop.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start(
    posture: &PostureMachine,
    installer_override: &Arc<
        northnarrow_agent::anti_tamper::trusted_installer::TrustedInstallerOverride,
    >,
    execq_mode: northnarrow_agent::execq::Mode,
    overlay_gate: &Arc<northnarrow_agent::config::overlay_auth::OverlayGate>,
    detection_sink: &Option<northnarrow_agent::detection_store::DetectionSink>,
    audit_log: &AuditHandle,
    execq_exec_cfg: ExecutorConfig,
    journal: &northnarrow_agent::response::journal::ActionJournal,
    execpol_mode: northnarrow_agent::execpol::Mode,
    exec_guards: northnarrow_agent::exec_guards::AgentExecGuards,
) -> Result<Tasks> {
    let northnarrow_agent::exec_guards::AgentExecGuards {
        execq: execq_cfg,
        execpol: execpol_cfg,
        execq_kernel,
        execpol_kernel,
        module_kernel,
    } = exec_guards;
    // Decay loop: walks the posture down (ALERTED→OBSERVING after 1h
    // idle, ENGAGED→ALERTED after 24h idle, and — external audit POS-001 —
    // an unlocked COMBAT, reached on heuristics alone, to ENGAGED after
    // 30 min without a new escalation signal). A locked COMBAT never
    // decays; it requires an admin-signed release. The 60 s cadence is
    // a coarse heartbeat, not a precise deadline.
    let posture_decay = posture.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.tick().await; // skip the immediate first tick
        loop {
            tick.tick().await;
            if let Some(new_state) = posture_decay.tick_decay() {
                info!(state = %new_state.kind(), "posture decay transition");
            }
        }
    });

    // External audit ATP-003: the trusted-installer window is closed — and
    // its close recorded — at its deadline, not at the next event. The
    // kernel grant ends at the same deadline by itself; this keeps the
    // in-memory state, the PID-1 stop grant and the audit chain on time,
    // and retries a zeroing that failed.
    let installer_ticker = installer_override.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            // lot 353 (re-check 1 of #563): the close reads the pins and the
            // units' drop-ins by path — off the runtime's worker
            nn_linux::runtime::off_the_runtime(|| {
                installer_ticker.close_if_expired(Instant::now());
                // lot 2.3a's minimal path (lot 2.3b replaces it): the tree
                // window's heartbeat, and its close at its deadline, at the
                // kernel's close or at its root's end
                installer_ticker.tree_tick(nn_linux::anti_tamper::trusted_installer::boottime_ns());
                // lot 2.4b: an upgrade's successors live only as long as the
                // window they were named in
                if nn_linux::anti_tamper::successor::retain_window(
                    installer_ticker.tree_generation(),
                ) {
                    info!(
                        "anti-tamper: the window closed: an upgrade's staged successors are forgotten"
                    );
                }
            });
        }
    });

    // Lab PR 223 (EXPERIMENTAL): the exec quarantine's controller and
    // scanner, once the detection chain and the audit log are open (every
    // decision is a signed record). Until its first heartbeat the kernel
    // holds nothing; a guard that cannot start is a signed degradation.
    let execq_handle = if execq_mode == northnarrow_agent::execq::Mode::Off {
        None
    } else {
        let (hashes, hashes_source) = match overlay_gate
            .verified(OverlayKind::ExecqHashes, &execq_cfg.hashes_local)
        {
            northnarrow_agent::config::overlay_auth::Verified::Content { path, text } => {
                match nn_proto::execq::parse_hash_list(&text) {
                    Ok(l) => (l, format!("{} (signed)", path.display())),
                    Err(e) => {
                        error!(error = %e, path = %path.display(), "exec quarantine hash list unreadable — empty lists");
                        (
                            nn_proto::execq::HashList::default(),
                            format!("{}: {e}", path.display()),
                        )
                    }
                }
            }
            _ => (nn_proto::execq::HashList::default(), "none".to_string()),
        };
        let posture_for_execq = posture.clone();
        let recorder = northnarrow_agent::execq::record::SinkRecorder {
            sink: detection_sink.clone(),
            audit: audit_log.clone(),
            posture: Box::new(move || posture_for_execq.current_kind()),
        };
        match northnarrow_agent::execq::start(
            &execq_cfg,
            execq_kernel,
            northnarrow_agent::execq::StartDeps {
                hashes,
                hashes_source,
                recorder: Box::new(recorder),
                exec_cfg: execq_exec_cfg,
                journal: journal.clone(),
            },
        ) {
            Ok(h) => Some(h),
            Err(why) => {
                error!(reason = %why, "exec quarantine NOT running — the kernel holds nothing");
                attest_degraded(audit_log.as_ref(), &format!("exec quarantine: {why}"));
                None
            }
        }
    };

    // Lab PR 226 (EXPERIMENTAL): the exec policy's controller — the slices
    // and images published, the kernel's reports into signed records —
    // and each part of the policy that could not start, signed.
    let execpol_handle = if execpol_mode == northnarrow_agent::execpol::Mode::Off {
        None
    } else {
        let posture_for_execpol = posture.clone();
        let recorder = northnarrow_agent::execpol::record::SinkRecorder {
            sink: detection_sink.clone(),
            posture: Box::new(move || posture_for_execpol.current_kind()),
        };
        let execq_on = execq_handle.is_some();
        let handle = match northnarrow_agent::execpol::start(
            &execpol_cfg,
            execpol_kernel,
            Box::new(recorder),
            execq_on,
        ) {
            Ok(h) => Some(h),
            Err(why) => {
                error!(reason = %why, "exec policy controller NOT running — nothing is recorded");
                attest_degraded(audit_log.as_ref(), &format!("exec policy: {why}"));
                None
            }
        };
        for why in northnarrow_agent::execpol::degradations() {
            attest_degraded(audit_log.as_ref(), &why);
        }
        handle
    };

    // Lot 285: the module-load judge's controller — the trust map filled
    // from the running kernel's tree, then the mode the policy asks; one
    // that cannot start leaves the judge unarmed, signed.
    if let Err(why) = northnarrow_agent::module_trust::start(module_kernel) {
        error!(reason = %why, "module-load judge NOT armed — module loads are not judged");
        attest_degraded(audit_log.as_ref(), &format!("module-load judge: {why}"));
    }

    // Install the three shutdown signals up front, before the loop.
    // Re-creating the future inside `select!` every iteration (the
    // old `signal::ctrl_c()` shorthand) re-runs handler registration
    // each tick and interacts badly with `SIG_IGN` inherited from
    // `bash &` + `nohup` (live test 2026-05-12 found SIGINT and
    // SIGHUP silently dropped; only SIGQUIT brought the agent down).
    // A pre-registered `Signal` stream is the documented robust path.
    //
    // SIGTERM reaches the agent only from itself, the watchdog, PID 1
    // inside a signed trusted-installer window, or `systemd-shutdown` at
    // the end of a shutdown (the task_kill hook refuses everyone else) —
    // and from anyone on a kernel without `bpf` in its LSM chain. Lot 2.0:
    // and from the kernel itself, which no signal hook sees — each one's
    // sender is kept (`stop_signal::capture`), and a stop signal outside a
    // signed window and the host's shutdown is no clean stop
    // (`crate::run_loop::signal_stop`).
    for signo in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        if let Err(e) = antitamper_bpf::stop_signal::capture(signo) {
            warn!(signal = signo, error = %e, "a stop signal's sender will not be recorded");
        }
    }
    let sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    let sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let sighup = signal(SignalKind::hangup()).context("installing SIGHUP handler")?;
    Ok(Tasks {
        execq_handle,
        execpol_handle,
        signals: Signals {
            sigint,
            sigterm,
            sighup,
            window: Arc::clone(installer_override),
        },
    })
}

/// External audit MAIN-001: remove a former watchdog pid from
/// PROTECTED_PIDS unless it still runs the watchdog binary.
/// `pid` runs the watchdog binary at `watchdog_exe` (same file identity).
fn runs_watchdog_binary(pid: u32, watchdog_exe: &std::path::Path) -> bool {
    use northnarrow_agent::anti_tamper::ExeIdentity;
    let watchdog = ExeIdentity::of_file(watchdog_exe);
    watchdog.is_some() && ExeIdentity::of_process(pid) == watchdog
}

fn withdraw_watchdog_pid(
    bpffs_root: Option<&std::path::Path>,
    pid: u32,
    watchdog_exe: &std::path::Path,
) {
    use northnarrow_agent::anti_tamper::ExeIdentity;
    let watchdog = ExeIdentity::of_file(watchdog_exe);
    if watchdog.is_some() && ExeIdentity::of_process(pid) == watchdog {
        warn!(
            pid,
            "the watchdog pidfile no longer names the running watchdog — keeping it protected"
        );
        return;
    }
    match northnarrow_agent::anti_tamper::evict_protected_pid(bpffs_root, pid) {
        Ok(()) => info!(pid, "former watchdog pid removed from PROTECTED_PIDS"),
        Err(e) => {
            warn!(pid, error = %e, "could not remove a former watchdog pid from PROTECTED_PIDS")
        }
    }
}

/// External audit EBPF-001: re-record `systemd-shutdown`'s identity every
/// minute (a package upgrade gives it a new inode).
pub(crate) fn spawn_shutdown_exe_refresh() {
    let Some(root) = northnarrow_agent::anti_tamper::prepare_pin_root() else {
        return;
    };
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            // lot 353 (re-check 1 of #563): a pin and two binaries by path —
            // off the runtime's worker
            match nn_linux::runtime::off_the_runtime(|| {
                northnarrow_agent::anti_tamper::refresh_shutdown_exe(root)
            }) {
                Ok(Some(k)) => info!(
                    dev = k.dev,
                    ino = k.ino,
                    "anti-tamper: systemd-shutdown changed on disk — final-stage identity updated"
                ),
                Ok(None) => {}
                Err(e) => warn!(
                    error = format!("{e:#}"),
                    "anti-tamper: SHUTDOWN_EXE refresh failed"
                ),
            }
        }
    });
}

/// The re-check of #567 (N1): the mount guard's peer groups followed at a
/// propagation change, not only at the 30 s watchdog refresh — each second
/// the count of the changes the hooks let through (`MOUNT_GUARD_CONF`) is
/// read, and when it moved every guarded namespace's held mounts and groups
/// are read again (until then the hooks walk a group they do not hold).
pub(crate) fn spawn_mount_guard_regroup_watch(mount_refresh: MountGuardRefresh) {
    let Some(root) = northnarrow_agent::anti_tamper::prepare_pin_root() else {
        return;
    };
    tokio::spawn(async move {
        use northnarrow_agent::anti_tamper::mount_guard::{RegroupWatch, refresh_now};
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut watch: Option<RegroupWatch> = None;
        loop {
            tick.tick().await;
            let Some(w) = watch.as_mut() else {
                // the guard's pins (not attached: nothing to follow)
                watch = RegroupWatch::open(root).ok();
                continue;
            };
            if w.moved() {
                // the mount tables read by path — off the runtime's worker
                let done = nn_linux::runtime::off_the_runtime(|| {
                    let _one = mount_refresh.lock();
                    refresh_now(root)
                });
                if let Err(e) = done {
                    debug!(
                        error = format!("{e:#}"),
                        "anti-tamper mount guard: refresh at a propagation change skipped"
                    );
                }
            }
        }
    });
}

/// Lot 310 (BUG-103): the packaged `systemd-executor`'s identities read
/// again every 10 s — its files at the install paths and the copies the
/// managers hold open — in place of the ones before (the review of #539,
/// finding 3: an identity no one holds any more is gone).
pub(crate) fn spawn_executor_refresh(images: nn_core::decision::rules::ExecutorImages) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.tick().await; // seeded at the start
        loop {
            tick.tick().await;
            let images = images.clone();
            let changed = tokio::task::spawn_blocking(move || {
                nn_linux::systemd_executor::refresh(&images).then(|| images.len())
            })
            .await
            .ok()
            .flatten();
            if let Some(n) = changed {
                info!(
                    identities = n,
                    "R004: systemd-executor's identities changed (an upgrade, a re-exec)"
                );
            }
        }
    });
}

/// Lot 313 (BUG-85, N1): record the host's shells, interpreters and busybox
/// by their identity now, then every minute (an upgrade gives a program a
/// new inode; the old one is kept): R020 tells a shell by the file the
/// kernel executed, and the exec pump compares a running image with them
/// (`nn_linux::program_images`).
pub(crate) fn spawn_program_images_refresh() {
    let n = nn_linux::program_images::seed();
    info!(
        programs = n,
        "R020: the installed shells and interpreters known by their identity"
    );
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.tick().await; // seeded above
        loop {
            tick.tick().await;
            // lot 353 (re-check 1 of #563): the system's bin directories
            // walked by path — off the runtime's worker
            let n = nn_linux::runtime::off_the_runtime(nn_linux::program_images::refresh);
            if n > 0 {
                info!(
                    programs = n,
                    "R020: an installed shell or interpreter changed on disk — its new identity recorded"
                );
            }
        }
    });
}

/// The signed audit log the watchdog refresh signs to. Fix round 5 of #582
/// (its KVM suites): handed to the task at its spawn — the audit log is open
/// by then (the attest phase) — never bound later: the first round, at the
/// agent's start, judges the watchdog it finds (the re-check 3, R2-1), and
/// bound later (`evidence::wire`, a few ms after that round) its verdict on
/// a watchdog not its unit's restart was only logged, never signed, and
/// never again (signed once per pid).
pub(crate) type WatchdogAudit = Option<Arc<parking_lot::Mutex<northnarrow_agent::audit::AuditLog>>>;

/// The re-check of #567 (N1): one refresh of the mount guard's maps at a
/// time — the watchdog refresh's and the regroup watch's each replace a
/// namespace's entries (new ones first, then the stale ones go). Made at
/// the start, handed to both tasks.
pub(crate) type MountGuardRefresh = Arc<parking_lot::Mutex<()>>;

/// Beta Step 3: background task that keeps the watchdog PID slot of
/// `exempt` in sync with the live, exe-verified watchdog.
///
/// Re-resolves every 30 s (the first tick fires immediately so the
/// exemption activates as soon as the watchdog publishes its pidfile).
/// Logs only on a *change* of verified PID so a steady state doesn't
/// flood the journal; any non-`Verified` outcome clears the exemption
/// (fail toward over-triggering).
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_watchdog_exempt_refresh(
    exempt: ExemptPids,
    pidfile: PathBuf,
    expected_exe: PathBuf,
    audit: WatchdogAudit,
    mount_refresh: MountGuardRefresh,
    witness_dir: PathBuf,
    installer_window: Arc<
        northnarrow_agent::anti_tamper::trusted_installer::TrustedInstallerOverride,
    >,
    stop_begun: crate::stop_deadline::StopBegun,
) {
    tokio::spawn(async move {
        let mut tick =
            tokio::time::interval(Duration::from_secs(nn_proto::witness::AGENT_ROUND_SECS));
        // Last verified PID we stored (`None` == exemption cleared).
        let mut last: Option<u32> = None;
        // Lot 374: the watchdog's witness chain read and its key certified;
        // a watchdog death this agent saw, until a successor is judged; the
        // successor refused (its record signed once).
        let mut witness = nn_linux::witness::WitnessReader::new(&witness_dir);
        let mut successor_flagged: Option<u32> = None;
        // Lot 374: the watchdog registered after the last tick (0: none),
        // for the witness round.
        let verified_now = std::sync::atomic::AtomicU32::new(0);
        // A pid the pidfile named while the registered watchdog ran (logged once).
        let mut refused: Option<u32> = None;
        // Lot 273: the keys of the verified watchdog's unit cgroup in
        // PROTECTED_INODES (released when the next watchdog's differ).
        let mut cgroup_keys: Vec<common::wire::InodeKey> = Vec::new();
        // BUG-011 (PHASE 15.1): resolve the bpffs root once. None ⇒
        // no bpffs ⇒ register_protected_observer is a no-op (it
        // logs the degraded mode internally).
        let bpffs_root = northnarrow_agent::anti_tamper::prepare_pin_root();
        // The review of #582 (F6): the watchdog's role vacated earlier this
        // boot (the kernel's sticky mark, which no claim clears): the
        // watchdog this agent finds first is a successor nobody saw take
        // the role — judged as one, as after a death this agent saw. The
        // re-check of #582 (N4): a succession only when it took its role
        // while the agent's was vacant (after the agent role's last exit,
        // the kernel's `ROLE_EXITS`); a long-running watchdog an earlier
        // agent saw start is judged too (the re-check 3, R2-1) but, given,
        // signs nothing; (N5) marks this start could not read are a signed
        // degradation, and the watchdog is a succession.
        let at_start = nn_linux::witness::roles_at_start();
        let mut first_found = true;
        let mut succession_pending = false;
        // The review of #582 (F4 b): both roles found vacated at this start,
        // judged once the chain and the audit log are there.
        let mut gap_judged = false;
        // lot 353 (re-check 1 of #563): one tick — the pidfile, the
        // watchdog's binary and the pins read by path — run off the
        // runtime's worker
        let mut tick_once = || {
            // The review of #567 (the cross-model check): the mount guard's
            // held mounts and peer groups followed (a propagation change, an
            // automounted tracefs)
            if let Some(root) = bpffs_root {
                let _one = mount_refresh.lock();
                if let Err(e) = northnarrow_agent::anti_tamper::mount_guard::refresh(root) {
                    debug!(
                        error = format!("{e:#}"),
                        "anti-tamper mount guard: refresh skipped"
                    );
                }
            }
            let resolution = resolve_verified_watchdog_pid(&pidfile, &expected_exe);
            let new_pid = match &resolution {
                WatchdogResolution::Verified { pid, .. } => Some(*pid),
                _ => None,
            };
            verified_now.store(last.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
            if new_pid == last {
                // External audit POS-009: the posture exemption follows the
                // start of the process verified now (a restart that drew the
                // same PID).
                if let WatchdogResolution::Verified { pid, start_ticks } = &resolution {
                    exempt.set_watchdog(*pid, *start_ticks);
                    // the review of #567: its mount namespace's held mounts
                    // and peer groups followed too (quietly: its findings
                    // were signed at its registration)
                    if let Some(root) = bpffs_root {
                        let _one = mount_refresh.lock();
                        let _ =
                            northnarrow_agent::anti_tamper::mount_guard::guard_watchdog(root, *pid);
                    }
                }
                return; // no change — stay quiet on the hot path
            }
            // External audit EBPF-002: one watchdog at a time. While the
            // registered watchdog still runs, a pidfile naming another
            // process — even one running the watchdog binary, possibly with
            // LD_PRELOAD — is not protected: rewritten or mounted over, it
            // would hand a root shell's process the agent's maps.
            if let (Some(prev), Some(p)) = (last, new_pid) {
                if runs_watchdog_binary(prev, &expected_exe) {
                    if refused != Some(p) {
                        warn!(
                            registered = prev,
                            named = p,
                            "the watchdog pidfile names another process while the registered \
                             watchdog runs — not protected"
                        );
                        refused = Some(p);
                    }
                    return;
                }
            }
            // External audit MAIN-001: PROTECTED_PIDS follows the verified
            // watchdog. The previous pid leaves it once it no longer runs
            // the watchdog binary (dead, or recycled by another program);
            // a deleted or rewritten pidfile alone does not unprotect the
            // watchdog that still runs.
            if let Some(prev) = last {
                // Lab PR 216: a watchdog gone is signed, once per pid. Lot
                // 388 (the triage of #595, a): its clean stop in the host's
                // shutdown (systemd-shutdown signals both roles at once),
                // inside a signed window or during the agent's own stop is a
                // note; any other exit stays its death, held until
                // acknowledged.
                if !runs_watchdog_binary(prev, &expected_exe) {
                    let exit = northnarrow_agent::self_integrity::WatchdogExit {
                        clean: false, // read from the pidfile by the finding
                        host_shutdown: crate::pipeline::pid1_is_systemd_shutdown(),
                        window_open: installer_window.is_window_open(),
                        agent_stopping: stop_begun.has_begun(),
                    };
                    let f = northnarrow_agent::self_integrity::watchdog_exit_finding(
                        prev,
                        &resolution,
                        exit,
                    );
                    let log = audit.as_ref();
                    northnarrow_agent::self_integrity::report_or_note(log, &f);
                    succession_pending = true;
                }
                withdraw_watchdog_pid(bpffs_root, prev, &expected_exe);
            }
            // Lot 374: the process that takes the watchdog's role after a
            // death this agent saw, or while its slot is vacated, gets the
            // agent's registration only as its unit's restart with clean
            // marks and nothing foreign — the vacated role's right, as the
            // kernel's guard gives it; recorded either way (the agent, the
            // surviving role, signs the watchdog's succession). The re-check
            // 3 of #582 (R2-1): the watchdog this start finds first is
            // judged too, whatever an earlier agent concluded — its refusal
            // was in its memory only — and one refused stays judged at
            // every round (`successor_step`).
            if let Some(p) = new_pid {
                let found_first = std::mem::take(&mut first_found);
                if found_first {
                    let (wm, am, ae) = at_start.map_or((None, None, None), |r| {
                        (r.watchdog_mark, r.agent_mark, r.agent_exit_ns)
                    });
                    if bpffs_root.is_some() && (wm.is_none() || am.is_none()) {
                        nn_linux::boot::degradation::report(
                            nn_linux::sensors::multiplexer::ROLE_MARKS_DEGRADATION,
                            "the agent's start did not read the roles' exit marks: the watchdog \
                             it found first is judged as a successor",
                        );
                    }
                    if let Some(why) = antitamper_bpf::succession_to_judge(
                        wm,
                        am,
                        ae,
                        antitamper_bpf::start_check::start_boot_ns(p),
                    ) {
                        debug!(
                            watchdog_pid = p,
                            why, "the watchdog found first is judged as a successor"
                        );
                        succession_pending = true;
                    }
                }
                let vacated = bpffs_root
                    .and_then(|r| {
                        antitamper_bpf::role_slot(r, antitamper_bpf::ROLE_SLOT_WATCHDOG).ok()
                    })
                    .is_some_and(|s| s == antitamper_bpf::ROLE_VACATED);
                let step = nn_linux::witness::successor_step(
                    &mut succession_pending,
                    vacated,
                    found_first,
                    || {
                        nn_linux::witness::judge_watchdog_successor(
                            p,
                            &antitamper_bpf::start_check::identity(p),
                            nn_linux::witness::marks_clean(p),
                            &antitamper_bpf::start_check::inspect(p),
                        )
                    },
                );
                let log = audit.as_ref();
                match step {
                    nn_linux::witness::SuccessorStep::NotJudged => {}
                    nn_linux::witness::SuccessorStep::Foreign(v) => {
                        if successor_flagged != Some(p) {
                            warn!(watchdog_pid = p, detail = %v.detail, "the watchdog's successor is not its unit's clean restart — it holds the role the kernel gave it; the agent does not register it");
                            northnarrow_agent::self_integrity::report_event(
                                log,
                                &northnarrow_agent::self_integrity::Finding {
                                    kind: nn_linux::witness::WATCHDOG_SUCCESSOR_FOREIGN,
                                    detail: v.detail,
                                },
                            );
                            successor_flagged = Some(p);
                        }
                        exempt.clear_watchdog();
                        last = None;
                        verified_now.store(0, std::sync::atomic::Ordering::Relaxed);
                        return;
                    }
                    // the re-check of #582 (N4): a library replaced on disk
                    // whose identity is not confirmed is signed High, the
                    // registration never withheld for it
                    nn_linux::witness::SuccessorStep::Succession(v) => {
                        northnarrow_agent::self_integrity::report_or_note(
                            log,
                            &northnarrow_agent::self_integrity::Finding {
                                kind: v.kind(),
                                detail: v.detail,
                            },
                        );
                        successor_flagged = None;
                    }
                    // the re-check 3 of #582 (R2-1, N4 kept): a long-running
                    // watchdog given — nothing signed
                    nn_linux::witness::SuccessorStep::Held(v) => {
                        debug!(watchdog_pid = p, kind = v.kind(), detail = %v.detail, "the watchdog found at this start took its role while an agent ran: judged again and given");
                        successor_flagged = None;
                    }
                }
            }
            if let Some(p) = new_pid {
                if let Err(e) =
                    northnarrow_agent::anti_tamper::register_protected_pid(bpffs_root, p)
                {
                    warn!(watchdog_pid = p, error = %e, "PROTECTED_PIDS register of the verified watchdog failed");
                    // lot 359 (the re-check 3 of #567, P3 e, its mini-hunt):
                    // the agent's own handle on the pinned map for the
                    // watchdog, a degradation as the watchdog's own
                    northnarrow_agent::boot::degradation::report(
                        northnarrow_agent::self_integrity::PIN_HANDLE_FAILED,
                        &format!(
                            "the agent's register of the verified watchdog {p} in PROTECTED_PIDS: {e:#}"
                        ),
                    );
                }
                // External audit EBPF-002: the verified watchdog is the
                // live one — no second watchdog binary may load beside it.
                if let Err(e) = northnarrow_agent::anti_tamper::claim_watchdog_role(bpffs_root, p) {
                    debug!(watchdog_pid = p, error = %e, "watchdog role not recorded");
                    northnarrow_agent::boot::degradation::report(
                        northnarrow_agent::self_integrity::PIN_HANDLE_FAILED,
                        &format!("the agent's record of the verified watchdog {p}'s role: {e:#}"),
                    );
                }
                // Lot 273: and its unit cgroup protected — the watchdog
                // registers it at its start; this covers one that could
                // not, and a restart's new cgroup.
                cgroup_keys = northnarrow_agent::anti_tamper::cgroup_guard::protect_watchdog_cgroup(
                    bpffs_root,
                    p,
                    &cgroup_keys,
                );
                // The review of #567 (F2): its mount namespace judged as
                // PID 1's, its held mounts registered; a mount there that is
                // not the canonical one is signed (the brainstorm's 3rd point).
                if let Some(root) = bpffs_root {
                    let registered = {
                        let _one = mount_refresh.lock();
                        northnarrow_agent::anti_tamper::mount_guard::guard_watchdog(root, p)
                    };
                    match registered {
                        Ok(g) => {
                            info!(
                                watchdog_pid = p,
                                watchdog_mnt_ns = g.mnt_ns,
                                "anti-tamper mount guard: the watchdog's mount namespace is \
                                 judged as PID 1's"
                            );
                            let log = audit.as_ref();
                            for f in g.not_canonical {
                                northnarrow_agent::self_integrity::report_event(
                                    log,
                                    &northnarrow_agent::self_integrity::Finding {
                                        kind: "mount_not_canonical",
                                        detail: format!("in the watchdog's mount namespace: {f}"),
                                    },
                                );
                            }
                        }
                        Err(e) => warn!(
                            watchdog_pid = p,
                            error = format!("{e:#}"),
                            "anti-tamper mount guard: the watchdog's mount namespace NOT guarded"
                        ),
                    }
                }
            }
            match &resolution {
                WatchdogResolution::Verified {
                    pid: p,
                    start_ticks,
                } => {
                    // External audit POS-009: with its start time — the
                    // exemption ends with that process, not with its PID.
                    exempt.set_watchdog(*p, *start_ticks);
                    // BUG-011: register the verified watchdog PID
                    // in PROTECTED_OBSERVERS so the kernel
                    // ptrace_access_check hook allows it to read
                    // /proc/<agent>/exe (the watchdog's argv
                    // reconstruction path). Eviction of the prior
                    // verified PID (if any) happens first to keep
                    // the map's set semantics tight — a watchdog
                    // restart with a new PID otherwise leaves the
                    // old PID lingering for whatever else might
                    // recycle it.
                    if let Some(prev) = last {
                        if let Err(e) = northnarrow_agent::anti_tamper::evict_protected_observer(
                            bpffs_root, prev,
                        ) {
                            warn!(
                                pid = prev,
                                error = %e,
                                "BUG-011: failed to evict prior watchdog PID from \
                                 PROTECTED_OBSERVERS (continuing; new PID will still register)"
                            );
                        }
                    }
                    match northnarrow_agent::anti_tamper::register_protected_observer(
                        bpffs_root, *p,
                    ) {
                        Ok(()) => info!(
                            watchdog_pid = *p,
                            start_ticks = *start_ticks,
                            exe = %expected_exe.display(),
                            "watchdog PID verified; exempting it from posture triggers + \
                             registering in PROTECTED_OBSERVERS (BUG-011)"
                        ),
                        Err(e) => warn!(
                            watchdog_pid = *p,
                            error = %e,
                            "BUG-011: PROTECTED_OBSERVERS register failed; watchdog \
                             will still be posture-exempt but ptrace_access_check will deny"
                        ),
                    }
                }
                WatchdogResolution::NotPresent => {
                    exempt.clear_watchdog();
                    // BUG-011: withdraw observer rights on watchdog
                    // teardown so a recycled PID can't inherit them.
                    if let Some(prev) = last {
                        let _ = northnarrow_agent::anti_tamper::evict_protected_observer(
                            bpffs_root, prev,
                        );
                    }
                    info!(
                        pidfile = %pidfile.display(),
                        "watchdog pidfile absent; no watchdog exemption active"
                    );
                }
                WatchdogResolution::InvalidPidfile { reason } => {
                    exempt.clear_watchdog();
                    if let Some(prev) = last {
                        let _ = northnarrow_agent::anti_tamper::evict_protected_observer(
                            bpffs_root, prev,
                        );
                    }
                    warn!(%reason, "watchdog pidfile unparseable; watchdog exemption cleared");
                }
                WatchdogResolution::Unverifiable { pid, reason } => {
                    exempt.clear_watchdog();
                    if let Some(prev) = last {
                        let _ = northnarrow_agent::anti_tamper::evict_protected_observer(
                            bpffs_root, prev,
                        );
                    }
                    warn!(pid, %reason, "watchdog exe verification failed; exemption cleared");
                }
                WatchdogResolution::ExeMismatch { pid, resolved } => {
                    exempt.clear_watchdog();
                    if let Some(prev) = last {
                        let _ = northnarrow_agent::anti_tamper::evict_protected_observer(
                            bpffs_root, prev,
                        );
                    }
                    warn!(
                        pid,
                        resolved = %resolved.display(),
                        expected = %expected_exe.display(),
                        "watchdog PID maps to an unexpected binary (PID reuse or \
                         substitution); exemption refused"
                    );
                }
            }
            last = new_pid;
            verified_now.store(new_pid.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
        };
        // Lot 374: the verified watchdog's witness key certified, then the
        // witness rows imported into the signed audit chain — only while the
        // audit log is open (a row is never passed over unsigned).
        let mut witness_round = |verified: Option<u32>| {
            let Some(log) = audit.as_ref() else {
                return;
            };
            if !gap_judged {
                gap_judged = true;
                if let Some(r) = nn_linux::witness::roles_at_start() {
                    let signed = r.both_vacated() && witness.ends_with_signed_release();
                    if let Some(f) = nn_linux::witness::roles_gap(&r, signed) {
                        northnarrow_agent::self_integrity::report_or_note(Some(log), &f);
                    }
                }
            }
            if let Some(p) = verified {
                if let Some(f) = witness.certify(p) {
                    northnarrow_agent::self_integrity::report_or_note(Some(log), &f);
                }
            }
            let (found, position) = witness.pending();
            for f in &found {
                northnarrow_agent::self_integrity::report_or_note(Some(log), f);
            }
            witness.commit(position);
        };
        loop {
            tick.tick().await;
            nn_linux::runtime::off_the_runtime(&mut tick_once);
            let v = verified_now.load(std::sync::atomic::Ordering::Relaxed);
            nn_linux::runtime::off_the_runtime(|| witness_round((v != 0).then_some(v)));
        }
    });
}
