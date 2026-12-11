//! `northnarrow-watchdog` — anti-tamper supervisor daemon (Tappa 7
//! task 6, Watchdog sprint W2).
//!
//! Thin clap dispatcher over the testable library surface in
//! [`northnarrow_watchdog`]. The W2 boot sequence:
//!
//! 1. Parse CLI.
//! 2. [`harden_self`] — `prctl(PR_SET_DUMPABLE, 0)` +
//!    `prctl(PR_SET_NAME, "northnarrow-wat")`.
//! 3. [`open_agent_pidfd_with_retry`] — block until the agent's
//!    pidfile exists and a `pidfd_open(2)` on its PID succeeds,
//!    capped at 30 s (design §F11).
//! 4. [`write_pidfile_atomic`] — publish the watchdog's own PID.
//! 5. [`sd_notify_ready`] — manual NOTIFY_SOCKET datagram so
//!    `Type=notify` units After=northnarrow-watchdog.service
//!    unblock.
//! 6. Wait for SIGTERM/SIGINT. On signal, close the pidfd, unlink
//!    the watchdog pidfile, return.
//!
//! Restart loop, layer-2 PROTECTED_PIDS evict, and the STATUS
//! ping land in W3/W4/W5.
//!
//! Lab PR 216 (capability C23): every failure exits non-zero with a status
//! of its own ([`northnarrow_watchdog::ExitReason`]) after a record the
//! agent signs; `--record-unit-failure` is the unit's `OnFailure=`
//! handler.

use std::os::fd::{IntoRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

use northnarrow_watchdog::{
    BackoffOutcome, Cli, DEFAULT_AGENT_BIN, HOLD_POLL, HoldOutcome, PIDFD_OPEN_RETRY_DEADLINE,
    PingOutcome, RestartBackoff, STATUS_PING_INTERVAL, STATUS_PING_TIMEOUT,
    STUCK_RECOVERY_HARDKILL_GRACE, ShutdownCheck, ShutdownVerdict, StatusPingTracker,
    anchor_run_dir, check_shutdown_marker_bounded, evict_dead_agent, harden_self,
    hold_until_agent_returns, log_tamper_suspected, open_agent_pidfd_with_retry, pidfd_exited,
    pin_handle_failed, process_start_unix, register_own_cgroup, register_self_pid,
    reinsert_new_agent_pid, sd_notify_ready, sd_notify_status, stuck_recovery, unregister_self_pid,
    wait_for_agent_death, write_pidfile_atomic,
};
use northnarrow_watchdog::{
    ExitAs, ExitReason, Failure, HOLD_REMIND_EVERY, HOLD_STATUS_EVERY, HoldRetry, LoopProgress,
    StuckVerdict, event_loop_stalled_record, exit_record, hold_status_line, pidfd_wait_failed,
    ping_agent, read_pid_from_file, stuck_recovery_failed_record, stuck_verdict,
    unit_failure_record, unix_now,
};
use northnarrow_watchdog::{
    FUSE_CONNECTIONS, RestartLoop, abort_fuse, covering_in, fuse_aborted_record, fuse_waiting,
    leave_stuck_marker, restart_loop_record, stuck_marker_path, stuck_unresponsive_record,
    unanswered_pings,
};
use northnarrow_watchdog::{
    PingFailure, Reaped, RespawnBackend, STATUS_PING_ABSENT_ERROR_AFTER,
    STATUS_PING_VANISHED_TAMPER_AFTER, SYSTEMD_RUNTIME_DIR, UNIT_STATE_TIMEOUT,
    classify_ping_error, exec_respawn_argv, hold_record_path, off_runtime, ping_ticker, reap_agent,
    record_hold, respawn_agent_off_runtime, select_backend, systemctl_unit_state,
    systemd_is_booted,
};

/// Deadline budget for the post-respawn pidfile-readiness wait.
/// Same shape as W2's PIDFD_OPEN_RETRY_DEADLINE — the agent's
/// `attach()` + LSM hook attachment takes seconds on a cold
/// host. 30 s is generous.
const NEW_AGENT_PIDFILE_DEADLINE: Duration = Duration::from_secs(30);

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Single-source EnvFilter init mirroring the agent. RUST_LOG
    // env var still wins; default is "info" so the boot-sequence
    // log lines are visible without extra flags.
    // A write to a closed log stream (journald@northnarrow stopped) must
    // not abort the watchdog: the fmt layer's own error report is an
    // `eprintln!` that panics on the same broken pipe (panic = "abort").
    // External audit Wave 3 (journal line injection, lab PR 167): one
    // event is one journal line, as in the agent (nn_model::log_escape).
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_ansi(nn_model::log_escape::stdout_ansi())
        .with_writer(nn_model::log_escape::stdout_one_line)
        .log_internal_errors(false)
        .try_init();

    let cli = Cli::parse();
    if cli.record_unit_failure {
        return record_unit_failure(&cli);
    }
    // Lot 374: first, before it takes its role (its PROTECTED_PIDS entry,
    // its ROLE_TGIDS slot) — its environment and the files it has mapped
    // executable. A loader variable, or a mapping that is neither this
    // binary nor a library the release links, refuses the start: recorded
    // for the live agent (the surviving role) to sign High, and an exit
    // status of its own.
    let self_check = antitamper_bpf::start_check::check_self();
    if !self_check.clean() {
        return refuse_start(&cli, &self_check);
    }
    // Lot 370 (F10-4): no candidate of the OOM killer (the unit's
    // OOMScoreAdjust=-999, written again whoever started it): the process
    // that brings the agent back is the last thing to go.
    match antitamper_bpf::pin_oom_score_adj() {
        Ok(None) => {}
        Ok(Some(from)) => info!(
            target: "watchdog",
            from,
            "oom_score_adj pinned: the host OOM killer's last pick"
        ),
        Err(e) => warn!(
            target: "watchdog",
            error = %e,
            "oom_score_adj NOT pinned: the OOM killer can take the watchdog"
        ),
    }
    info!(
        target: "watchdog",
        agent_pidfile = %cli.agent_pidfile.display(),
        admin_socket = %cli.admin_socket.display(),
        pidfile = %cli.pidfile.display(),
        bpffs_root = %cli.bpffs_root.display(),
        "watchdog starting"
    );
    // Lot 353 (pre-alpha Phase 3, X6): the kernel's views anchored now —
    // the cgroup floors' reads and writes go beneath these roots, so a
    // mount laid over `/sys/fs/cgroup` later cannot hold this one thread.
    for line in antitamper_bpf::kernel_roots::init() {
        warn!(target: "watchdog", detail = %line, "kernel views: a root not anchored at the start");
    }

    let holds = hold_record_path(&cli.shutdown_marker);
    let bpffs_root = cli.bpffs_root.clone();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            // A failure before the restart loop skips its teardown: the pid
            // this watchdog registered at its start must not stay protected
            // for whoever reuses it (idempotent after the teardown).
            let _ = unregister_self_pid(&bpffs_root, std::process::id());
            // The review of #669 (P3-5): and the arm it declared (idempotent
            // after the teardown) — no arm of a gone watchdog lasts into its
            // successor's start
            let _ = northnarrow_watchdog::arm::withdraw(&bpffs_root);
            // Lab PR 216: a status of its own, and a record the agent signs
            // — systemd restarts the watchdog (`Restart=always`).
            error!(
                target: "watchdog.tamper",
                status = failure.reason.code(),
                reason = failure.reason.name(),
                agent_pid = failure.agent_pid,
                error = format!("{:#}", failure.error),
                "watchdog EXITING on a failure — systemd restarts it; the agent signs the record"
            );
            if let Err(e) = record_hold(&holds, &exit_record(&failure, unix_now())) {
                warn!(
                    target: "watchdog.tamper",
                    error = %e,
                    path = %holds.display(),
                    "could not record the exit for the agent's audit chain"
                );
            }
            ExitCode::from(failure.reason.code())
        }
    }
}

/// Lot 374: a start that refused itself ([`check_self`]): an ERROR, the
/// record the live agent signs (`watchdog_start_refused`), and
/// [`ExitReason::StartSelfCheck`] — nothing registered, no pidfile written.
///
/// [`check_self`]: antitamper_bpf::start_check::check_self
fn refuse_start(cli: &Cli, found: &antitamper_bpf::start_check::Findings) -> ExitCode {
    error!(
        target: "watchdog.tamper",
        detail = %found.describe(),
        "watchdog start REFUSED before it took its role — the agent signs the record"
    );
    let agent_pid = read_pid_from_file(&cli.agent_pidfile).unwrap_or(0);
    let path = hold_record_path(&cli.shutdown_marker);
    if let Err(e) = record_hold(
        &path,
        &northnarrow_watchdog::start_refused_record(found, agent_pid, unix_now()),
    ) {
        error!(target: "watchdog.tamper", error = %e, path = %path.display(), "could not record the refused start");
    }
    ExitCode::from(ExitReason::StartSelfCheck.code())
}

/// Lab PR 216: `--record-unit-failure`, the mode
/// `northnarrow-watchdog-failed.service` runs when systemd puts the
/// watchdog unit in its failed state (`OnFailure=`): one
/// `watchdog_failed` record, signed by the agent at its next round, and an
/// ERROR line. Exit 0, or [`ExitReason::RecordFailed`].
fn record_unit_failure(cli: &Cli) -> ExitCode {
    let agent_pid = read_pid_from_file(&cli.agent_pidfile).unwrap_or(0);
    let record = unit_failure_record(|k| std::env::var(k).ok(), agent_pid, unix_now());
    error!(
        target: "watchdog.tamper",
        detail = %record.detail,
        "the watchdog unit FAILED — systemd no longer restarts it; the agent runs unsupervised \
         until `systemctl start northnarrow-watchdog`"
    );
    let path = hold_record_path(&cli.shutdown_marker);
    match record_hold(&path, &record) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!(target: "watchdog.tamper", error = %e, path = %path.display(), "could not record the watchdog's failure");
            ExitCode::from(ExitReason::RecordFailed.code())
        }
    }
}

/// Body of the watchdog boot/wait/teardown cycle, extracted so
/// the binary surface stays a thin error→exit-code mapper.
async fn run(cli: Cli) -> std::result::Result<(), Failure> {
    // Lot 357 (re-check 3 of #563, R3-2): the run directory opened now; its
    // markers and records are resolved beneath it from here on.
    if let Some(dir) = cli.shutdown_marker.parent() {
        anchor_run_dir(dir);
    }
    harden_self()
        .context("harden_self (prctl PR_SET_DUMPABLE + PR_SET_NAME)")
        .exit_as(ExitReason::Harden)?;

    // W4: persist the agent's argv for respawn (design §5.3
    // "first launch's argv is the canonical respawn command").
    // For this commit we capture the agent binary path from
    // the pidfile's `/proc/<pid>/exe` realpath + reconstruct
    // a minimal argv. Production deployment in W7 reads the
    // systemd `ExecStart=` via `systemctl show
    // northnarrow-agent.service --property=ExecStart` — this
    // build keeps the wiring straightforward by using the agent
    // binary's own `--pid-file` flag pointed at the same
    // pidfile path the watchdog reads.
    // External audit WDG-003: the agent is the process the pidfile names
    // only if it runs the agent binary. Checking that reads the agent's
    // /proc/<pid>/exe, which its ptrace_access_check hook allows only to a
    // protected caller: register first (see register_self_pid below).
    let agent_bin = cli
        .agent_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_AGENT_BIN));
    let own_pid = std::process::id();
    // lot 359 (the re-check 3 of #567, P3 e): the role not claimed is a
    // signed degradation once the agent is known (below)
    let mut role_error: Option<String> = None;
    let self_registered = register_self_pid(&cli.bpffs_root, own_pid, |e| {
        role_error = Some(format!("{e:#}"));
    });
    // Lot 374: the agent's witness — its own key and signed chain, opened
    // now that it is a protected pid (the chain is in the agent's state
    // directory), before it waits for the agent.
    // The review of #582 (F2 d): the host as this start reads it — the
    // reference each later start of the agent is judged against, signed in
    // the witness's first row of this life.
    let baseline = northnarrow_watchdog::respawn_gate::Baseline::now();
    let baseline_note = baseline.describe();
    northnarrow_watchdog::respawn_gate::set_baseline(baseline);
    let (mut witness, mut witness_said) = start_witness(&cli, own_pid, &baseline_note);
    let (mut agent_pid, mut agent_pidfd) =
        open_agent_pidfd_with_retry(&cli.agent_pidfile, PIDFD_OPEN_RETRY_DEADLINE, &agent_bin)
            .await
            .context("opening initial agent pidfd")
            .exit_as(ExitReason::NoAgent)?;
    // The review of #582 (F6): the agent's role vacated earlier this boot
    // (the kernel's sticky mark; a vacancy this watchdog's start found
    // included) — the agent this start finds is a successor no watchdog saw
    // take the role: judged now, and signed by the witness. The re-check 3
    // (R2-1): judged at every start, a verdict of foreign signed whatever
    // the timing.
    judge_agent_at_start(&cli, &mut witness, agent_pid);
    // Lot 273c (the review of #490): the agent's cgroup, checked from here.
    northnarrow_watchdog::check_agent_cgroup(
        &cli.bpffs_root,
        agent_pid,
        &hold_record_path(&cli.shutdown_marker),
    );
    // Respawn v2 (docs/design/WATCHDOG_RESPAWN_V2_DESIGN.md): on a
    // systemd host the agent is brought back through ITS OWN unit, so
    // it gets the unit's ExecStart argv, cgroup, caps and ProtectHome —
    // not the watchdog's 64 MiB / 2-cap sandbox it used to inherit as a
    // fork-exec child. The exec backend (non-systemd hosts) now persists
    // the agent's FULL first-launch argv from /proc instead of a
    // `--pid-file`-only reconstruction (combat-avail-1).
    let backend = select_backend(
        cli.respawn_backend,
        systemd_is_booted(std::path::Path::new(SYSTEMD_RUNTIME_DIR)),
        &cli.agent_unit,
        || {
            // External audit WDG-008: the capture is recorded for a later
            // start of the watchdog, and a fallback is signed by the agent.
            Ok(exec_respawn_argv(
                agent_pid,
                cli.agent_bin.as_deref(),
                &agent_bin,
                &cli.agent_pidfile,
                &hold_record_path(&cli.shutdown_marker),
            ))
        },
    )
    .map_err(|e| Failure::new(ExitReason::Backend, e).agent(agent_pid))?;

    write_pidfile_atomic(&cli.pidfile, own_pid)
        .with_context(|| format!("writing watchdog pidfile {}", cli.pidfile.display()))
        .map_err(|e| Failure::new(ExitReason::Pidfile, e).agent(agent_pid))?;

    // Self-protection + signalling rights (see register_self_pid): the
    // task_kill hook only lets a PROTECTED caller signal the protected
    // agent, so without this entry stuck recovery could not fire.
    if let Some(e) = &role_error {
        pin_handle_failed(
            &hold_record_path(&cli.shutdown_marker),
            agent_pid,
            "claim_role",
            &anyhow::anyhow!("{e}"),
        );
    }
    if let Err(e) = self_registered {
        warn!(
            target: "watchdog",
            error = %e,
            "could not register the watchdog PID in PROTECTED_PIDS — no BPF-LSM on this host? \
             stuck recovery will be refused by the task_kill hook until the agent registers us"
        );
        // lot 359 (P3 e): signed by the agent, not only a log line
        pin_handle_failed(
            &hold_record_path(&cli.shutdown_marker),
            agent_pid,
            "register_self_pid",
            &e,
        );
    } else {
        // Lot 273: this unit's cgroup in PROTECTED_INODES as well (its
        // cgroup.kill / cgroup.freeze refused outside a trusted-installer
        // window), at once: the agent's refresh registers it too, up to
        // 30 s later.
        register_own_cgroup(
            &cli.bpffs_root,
            own_pid,
            &hold_record_path(&cli.shutdown_marker),
            agent_pid,
        );
        // Lot 2.5 (A2, R9-1): from now on the agent's vacated role is taken
        // only while this watchdog arms it (its starts, its holds, an
        // upgrade's stand-down); a failure is a signed degradation and
        // leaves the successor's own test as before.
        match northnarrow_watchdog::arm::declare(&cli.bpffs_root) {
            Ok(()) => info!(
                target: "watchdog.arm",
                "the agent's vacated role is taken only while this watchdog arms it"
            ),
            Err(e) => {
                warn!(target: "watchdog.arm", error = %e, "the arm of the agent's role not declared");
                pin_handle_failed(
                    &hold_record_path(&cli.shutdown_marker),
                    agent_pid,
                    "arm_agent_role",
                    &e,
                );
            }
        }
    }

    sd_notify_ready()
        .context("sd_notify(READY=1)")
        .map_err(|e| Failure::new(ExitReason::Notify, e).agent(agent_pid))?;
    sd_notify_status(&format!("supervising agent pid {agent_pid}"));

    info!(
        target: "watchdog",
        own_pid,
        agent_pid,
        bpffs_root = %cli.bpffs_root.display(),
        respawn = %backend.describe(),
        "boot sequence complete — entering restart-backoff loop"
    );

    // Lot 2.0: each stop signal's sender, as the kernel delivered it, kept
    // for the judgement of the stop it ends in (`unrequested_stop`).
    for signo in [libc::SIGINT, libc::SIGTERM] {
        if let Err(e) = antitamper_bpf::stop_signal::capture(signo) {
            warn!(target: "watchdog", signal = signo, error = %e, "a stop signal's sender will not be recorded");
        }
    }
    let mut sigint = signal(SignalKind::interrupt())
        .context("installing SIGINT handler")
        .map_err(|e| Failure::new(ExitReason::Signals, e).agent(agent_pid))?;
    let mut sigterm = signal(SignalKind::terminate())
        .context("installing SIGTERM handler")
        .map_err(|e| Failure::new(ExitReason::Signals, e).agent(agent_pid))?;
    let mut backoff = RestartBackoff::new();
    // Lab PR 216: the hold's bounded retries, counted over this watchdog's
    // life.
    let mut hold_retry = HoldRetry::new();
    // Lab PR 216: how the restart loop ended — a stop it was told to make,
    // or a failure with its own exit status. Teardown is the same.
    let mut failure: Option<Failure> = None;
    // Lot 2.0: the stop signal that ended the loop, judged after it: only a
    // requested stop (a signed window in force, the host's shutdown) is one
    // the watchdog was told to make (exit 0)
    let mut stop_signal: Option<&'static str> = None;
    // External audit WDG-001: a shutdown authorisation must have been
    // signed while the agent it stops was running.
    // The lab round 5 of #582: and the units' slice's OOM kills then, so a
    // SIGKILL vacancy names the kernel's OOM killer (`agent_life`)
    let (mut agent_started, mut agent_oom_kills) = agent_life(agent_pid);

    // W5: spawn the parallel STATUS-ping task. It pings the
    // agent's admin socket every STATUS_PING_INTERVAL (30s),
    // tracks consecutive timeouts, and on two-in-a-row sends
    // a Stuck signal via the channel. The main loop's select
    // arm below picks it up and runs the recovery sequence.
    //
    // Channel capacity 4 is generous — at most one stuck signal
    // per restart cycle, and the main loop drains before the
    // ping task can send a second. Buffer of 4 covers any
    // pathological burst without backpressure-blocking the
    // ping task.
    //
    // External audit WDG-002: a signal names the agent it was raised
    // against, the ping task restarts its count whenever the agent
    // changes (`current_agent`), and the main loop drops a signal for an
    // agent that is gone — a timeout buffered while the old agent was
    // dying used to SIGINT, evict and SIGKILL the healthy new one.
    //
    // External audit WDG-007: `None` while no agent runs (from its death to
    // the next one), so the ping task neither pings a dead agent's socket
    // nor reads a hold's missing socket as a removal.
    // Lot 353: a signal carries what failed (the stuck marker's detail)
    let (stuck_tx, mut stuck_rx) = tokio::sync::mpsc::channel::<(u32, String)>(4);
    // Lot 353: the stuck recoveries of the last window (a restart loop)
    let mut restart_loop = RestartLoop::default();
    let (current_agent, agent_watch) = tokio::sync::watch::channel(Some(agent_pid));
    let ping_socket = cli.admin_socket.clone();
    let ping_holds = hold_record_path(&cli.shutdown_marker);
    let ping_handle = tokio::spawn(run_ping_loop(
        ping_socket,
        ping_holds,
        stuck_tx,
        agent_watch,
    ));

    // W4 restart loop. Each iteration:
    //   1. Park on {SIGTERM, SIGINT, agent pidfd POLLIN}
    //   2. On pidfd POLLIN: layer-2 evict, check shutdown marker,
    //      compute backoff, respawn, reinsert PROTECTED_PIDS,
    //      loop back
    //   3. On signal: break out cleanly
    //   4. On ceiling breach, or a failed respawn: log, then hold —
    //      alive and protected, no respawn — until an operator starts
    //      the agent again (external audit WDG-004; see `hold`)
    // The review of #582 (F2 c): the chain checked against this watchdog's
    // last row every WITNESS_HEAD_EVERY (and before every row it appends).
    let mut witness_tick = tokio::time::interval(WITNESS_HEAD_EVERY);
    witness_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    witness_tick.tick().await;
    'restart_loop: loop {
        let select_outcome = tokio::select! {
            _ = sigint.recv() => SelectOutcome::Signal("SIGINT"),
            _ = sigterm.recv() => SelectOutcome::Signal("SIGTERM"),
            _ = witness_tick.tick() => SelectOutcome::WitnessTick,
            result = wait_agent(&agent_pidfd, &cli.agent_pidfile) => SelectOutcome::AgentDied(result),
            // W5 stuck-recovery arm: the parallel ping task has
            // observed two consecutive STATUS-ping timeouts and
            // decided the agent is wedged. Run the SIGINT →
            // grace → evict + SIGKILL sequence; the subsequent
            // pidfd POLLIN fires inside `stuck_recovery` (it
            // opens its own fresh pidfd), then we fall through
            // to the normal layer-2 evict + respawn path below.
            // We synthesise an `AgentDied(Ok(()))` outcome so
            // the existing match arm handles the rest.
            Some((stuck_pid, stuck_why)) = stuck_rx.recv() => {
                if stuck_pid != agent_pid {
                    SelectOutcome::StaleStuck(stuck_pid)
                } else {
                warn!(
                    target: "watchdog.stuck_recovery",
                    agent_pid,
                    "STATUS-ping stuck signal received from ping task — running recovery"
                );
                let recovery = if debug_refuse_recovery(&cli.agent_pidfile) {
                    Err(anyhow::anyhow!("debug-trigger: stuck recovery refused before its signals"))
                } else {
                    stuck_recovery(
                        agent_pid,
                        &cli.bpffs_root,
                        STUCK_RECOVERY_HARDKILL_GRACE,
                        &agent_bin,
                    )
                    .await
                };
                // Lot 353 (pre-alpha Phase 3, X6): stuck recoveries again
                // and again — a restart loop, signed High by the agent
                if let Some(n) = restart_loop.note(unix_now()) {
                    restart_loop_tripped(&cli, agent_pid, n, &stuck_why);
                }
                // Lab PR 216 (static review C-44 / G-05): a death is what
                // the agent's own pidfd says, never a failed recovery.
                match (stuck_verdict(&agent_pidfd), recovery) {
                    (StuckVerdict::Exited, _) => SelectOutcome::AgentDied(Ok(())),
                    (StuckVerdict::StillRunning, Err(e)) => {
                        SelectOutcome::RecoveryFailed(format!("{e:#}"))
                    }
                    (StuckVerdict::StillRunning, Ok(())) => SelectOutcome::RecoveryFailed(
                        "the recovery reported an exit the agent's pidfd does not show".to_string(),
                    ),
                }
                }
            }
        };

        match select_outcome {
            SelectOutcome::Signal(name) => {
                info!(target: "watchdog", signal = name, "shutting down");
                stop_signal = Some(name);
                break 'restart_loop;
            }
            SelectOutcome::WitnessTick => {
                if let Some(w) = witness.as_mut() {
                    w.check_head();
                }
                reopen_witness(
                    &cli,
                    own_pid,
                    &baseline_note,
                    &mut witness,
                    &mut witness_said,
                )
                .await;
                // The re-check of #582 (N2): a change made inside a signed
                // window becomes the respawn gate's reference, signed
                adopt_in_window(&cli, &mut witness).await;
                continue 'restart_loop;
            }
            SelectOutcome::StaleStuck(pid) => {
                info!(
                    target: "watchdog.stuck_recovery",
                    stale_pid = pid,
                    agent_pid,
                    "dropping a stuck signal raised against an agent that is gone"
                );
                continue 'restart_loop;
            }
            SelectOutcome::AgentDied(Err(e)) => {
                // Lab PR 216 (static review C-44 / G-05): this `break` was
                // a clean exit 0, which `Restart=on-failure` did not
                // restart. A status of its own: systemd restarts the
                // watchdog, which opens a pidfd on the agent again.
                error!(
                    target: "watchdog.pidfd",
                    error = %e,
                    agent_pid,
                    "pidfd wait failed — exiting with status {} for a restart",
                    ExitReason::PidfdWait.code()
                );
                failure = Some(pidfd_wait_failed(e, agent_pid));
                break 'restart_loop;
            }
            SelectOutcome::RecoveryFailed(error) => {
                // Lab PR 216: the agent runs. It keeps its PROTECTED_PIDS
                // entry (written again: idempotent) and its pidfile; the
                // pidfd stays watched and the next stuck signal tries again.
                recovery_failed(&cli, agent_pid, &error);
                continue 'restart_loop;
            }
            SelectOutcome::AgentDied(Ok(())) => {
                info!(
                    target: "watchdog.layer2_evict",
                    agent_pid,
                    "agent pidfd POLLIN — agent has exited; running layer-2 evict"
                );
                // External audit WDG-007: no agent to ping until the next.
                current_agent.send_replace(None);
                // External audit WDG-010: an agent the exec backend started
                // is our child — collect it, or it stays a zombie.
                let reaped = reap_agent(&agent_pidfd);
                match &reaped {
                    Ok(Reaped::Collected { pid, si_code, code }) => info!(
                        target: "watchdog.respawn",
                        pid,
                        si_code,
                        code,
                        "exited agent collected (exec backend child)"
                    ),
                    Ok(Reaped::NotOurChild) => {}
                    Ok(Reaped::Running) => debug!(
                        target: "watchdog.respawn",
                        agent_pid,
                        "agent reported exited but not yet collectable"
                    ),
                    Err(e) => debug!(
                        target: "watchdog.respawn",
                        error = %e,
                        agent_pid,
                        "waitid on the agent pidfd failed"
                    ),
                }
                match evict_dead_agent(&cli.bpffs_root, agent_pid) {
                    Ok(report) => info!(
                        target: "watchdog.layer2_evict",
                        agent_pid = report.agent_pid,
                        latency_us = report.evict_latency.as_micros() as u64,
                        "layer-2 evict complete"
                    ),
                    Err(e) => {
                        warn!(
                            error = %e,
                            agent_pid,
                            bpffs_root = %cli.bpffs_root.display(),
                            "layer-2 evict failed; widens layer-1 race window but next agent will fire evict_stale_pids"
                        );
                        // lot 359 (P3 e): signed by the next agent
                        pin_handle_failed(
                            &hold_record_path(&cli.shutdown_marker),
                            agent_pid,
                            "evict_dead_agent",
                            &e,
                        );
                    }
                }

                // A8 shutdown-authorisation check (Watchdog §13 Q4): stand
                // down only for a shutdown the admin quorum signed for
                // this agent (external audit WDG-001). Anything else on
                // disk is a forgery or a replay: respawn, and count the
                // attempt toward the ceiling like any other death.
                let check = ShutdownCheck {
                    marker: &cli.shutdown_marker,
                    admin_pub: &cli.admin_pub,
                    agent_id_file: &cli.agent_id_file,
                    agent_pid,
                    agent_started,
                };
                // lot 357 (re-check 3 of #563, R3-2): bounded, off this thread
                let verdict = check_shutdown_marker_bounded(&check);
                // Lot 2.5: a window's stand-down follows the window's
                // generation, as the kernel holds it at the exit
                let verdict = match &verdict {
                    ShutdownVerdict::Authorised(h) if h.stand_down.is_some() => {
                        northnarrow_watchdog::follow_window(
                            verdict,
                            northnarrow_watchdog::arm::tree_window(&cli.bpffs_root).ok(),
                            &cli.shutdown_marker,
                            agent_pid,
                        )
                    }
                    _ => verdict,
                };
                // Lot 374: the vacancy, signed by the surviving role, with
                // its cause as the wait or systemd records it and what the
                // shutdown marker said — after the evict, which the wait on
                // systemd's record never delays.
                // The review of #582 (F4 a): inside a signed window the
                // vacancy is the operator's (a note), as NN-L-BPF-002 is Low.
                // The re-check of #582 (N8): the window as the kernel marked
                // the exit itself (the agent slot's mark), not sampled now;
                // a mark not read is not a window's
                let in_window = exit_in_window(&cli.bpffs_root);
                if let Some(w) = witness.as_mut() {
                    // the lab round 5 of #582: the slice's OOM kill count
                    // noted (re-check 7, G2: its cause is not named by it)
                    let cause = northnarrow_watchdog::witness::with_slice_oom_count(
                        &exit_cause(&backend, &reaped, agent_pid).await,
                        agent_oom_kills,
                        northnarrow_watchdog::witness::units_oom_kills(),
                    );
                    let clean = northnarrow_watchdog::witness::clean_stop(&cause);
                    // the review of #582 (F2 d): what the host would give a
                    // successor, as the vacancy begins
                    let (host, adopted, _) = judge_host(&cli.bpffs_root).await;
                    let kind =
                        northnarrow_watchdog::witness::vacancy_kind(&verdict, in_window, clean);
                    w.record_or_log(
                        kind,
                        &format!(
                            "{}; {}{}",
                            northnarrow_watchdog::witness::vacancy_detail(
                                agent_pid, &cause, &verdict, in_window,
                            ),
                            host.detail,
                            // lot 2.5: a release names its
                            // boot, which no clock step moves
                            northnarrow_watchdog::witness::release_boot(kind)
                        ),
                    );
                    record_adopted(w, adopted);
                }
                match verdict {
                    // Lot 2.5: an upgrade's stand-down — the agent alone; the
                    // watchdog keeps watching for the agent the window starts,
                    // within the span the grant signed and the window's life
                    ShutdownVerdict::Authorised(h) if h.keeps_watching() => {
                        match stand_down(
                            &cli,
                            &backend,
                            h,
                            agent_pid,
                            (&mut sigint, &mut sigterm),
                            &agent_bin,
                            &mut witness,
                        )
                        .await
                        {
                            StandDownEnd::Resumed(pid, fd) => {
                                agent_pid = pid;
                                agent_pidfd = fd;
                                (agent_started, agent_oom_kills) = agent_life(pid);
                                new_generation(&current_agent, &mut stuck_rx, pid);
                                backoff = RestartBackoff::new();
                                continue 'restart_loop;
                            }
                            // no agent back: the watchdog's own start, below
                            StandDownEnd::Ended => {}
                            StandDownEnd::Shutdown(name) => {
                                stop_signal = Some(name);
                                break 'restart_loop;
                            }
                        }
                    }
                    ShutdownVerdict::Authorised(h) => {
                        info!(
                            target: "watchdog.shutdown_marker",
                            stop = %h.describe(),
                            "admin-authorised shutdown observed — watchdog standing down (no respawn)"
                        );
                        break 'restart_loop;
                    }
                    ShutdownVerdict::Absent => { /* unsigned exit — proceed with respawn */ }
                    ShutdownVerdict::Refused(reason) => {
                        error!(
                            target: "watchdog.tamper",
                            agent_pid,
                            reason = %reason,
                            "shutdown marker REFUSED — not signed by the admin quorum for this agent; respawning"
                        );
                    }
                }

                // Backoff state machine — compute the per-attempt
                // delay AND detect the per-window ceiling.
                let now = Instant::now();
                let outcome = backoff.next_delay(now);
                let (delay, attempt) = match outcome {
                    BackoffOutcome::Wait { delay, attempt } => (delay, attempt),
                    BackoffOutcome::CeilingExceeded {
                        attempts_in_window,
                        window,
                    } => {
                        log_tamper_suspected(attempts_in_window, window);
                        // External audit WDG-004: hold, never exit 0.
                        let held = Hold {
                            why: "agent restart ceiling tripped (tamper suspected)",
                            detail: format!(
                                "{attempts_in_window} restarts in the last {} s",
                                window.as_secs()
                            ),
                            agent_pid,
                        };
                        match hold(
                            &cli,
                            &backend,
                            &mut sigint,
                            &mut sigterm,
                            &mut stuck_rx,
                            held,
                            &agent_bin,
                            &mut hold_retry,
                            &mut witness,
                        )
                        .await
                        {
                            Ok((pid, fd)) => {
                                agent_pid = pid;
                                agent_pidfd = fd;
                                (agent_started, agent_oom_kills) = agent_life(pid);
                                new_generation(&current_agent, &mut stuck_rx, pid);
                                backoff = RestartBackoff::new();
                                continue 'restart_loop;
                            }
                            Err(name) => {
                                stop_signal = Some(name);
                                break 'restart_loop;
                            }
                        }
                    }
                };

                if !delay.is_zero() {
                    info!(
                        target: "watchdog.respawn",
                        attempt,
                        delay_ms = delay.as_millis() as u64,
                        "backing off before respawn"
                    );
                    if let Some(reason) = sleep_or_signal(delay, &mut sigint, &mut sigterm).await {
                        info!(target: "watchdog", signal = reason, "shutting down during backoff");
                        stop_signal = Some(reason);
                        break 'restart_loop;
                    }
                }

                // Lot 273d (the review of #492): systemd's copy of our units
                // before the start that applies it (a reload when it is
                // below the floors), off the runtime's thread.
                {
                    let hold = hold_record_path(&cli.shutdown_marker);
                    let pid = agent_pid;
                    let _ = tokio::task::spawn_blocking(move || {
                        northnarrow_watchdog::check_systemds_copy(&hold, pid)
                    })
                    .await;
                }

                // The review of #582 (F2 d): the host judged right before
                // the start — a preload or a drop-in that changes our units'
                // code, new since this watchdog's start, holds it (signed
                // by the witness and in the agent's hold records). The
                // re-check of #582 (N2): nothing held inside a signed window,
                // whose host becomes the reference (signed).
                let (host, adopted, judged_in_window) = judge_host(&cli.bpffs_root).await;
                // the re-check of #582 (N3): when the judgement ended — a
                // successor that started before it is not this start's
                let judged_at = antitamper_bpf::start_check::boot_ns_now();
                if let Some(w) = witness.as_mut() {
                    record_adopted(w, adopted);
                }
                if let Some(why) = &host.hold {
                    if let Some(w) = witness.as_mut() {
                        w.record_or_log(
                            nn_proto::witness::KIND_RESPAWN_HELD,
                            &format!("the start of the agent after pid {agent_pid} held: {why}"),
                        );
                    }
                    let held = Hold {
                        why: nn_proto::watchdog_hold::REASON_RESPAWN_HELD,
                        detail: why.clone(),
                        agent_pid,
                    };
                    match hold(
                        &cli,
                        &backend,
                        &mut sigint,
                        &mut sigterm,
                        &mut stuck_rx,
                        held,
                        &agent_bin,
                        &mut hold_retry,
                        &mut witness,
                    )
                    .await
                    {
                        Ok((pid, fd)) => {
                            agent_pid = pid;
                            agent_pidfd = fd;
                            (agent_started, agent_oom_kills) = agent_life(pid);
                            new_generation(&current_agent, &mut stuck_rx, pid);
                            backoff = RestartBackoff::new();
                            continue 'restart_loop;
                        }
                        Err(name) => {
                            stop_signal = Some(name);
                            break 'restart_loop;
                        }
                    }
                }

                // Best-effort: remove the dead agent's pidfile
                // BEFORE respawn so the wait for the new agent
                // doesn't immediately read the dead PID (the review of
                // #669, P3-6: a new agent's is kept).
                northnarrow_watchdog::remove_exited_agent_pidfile(&cli.agent_pidfile, agent_pid);

                // External audit WDG-009: a stop request is honoured while
                // the respawn runs (the start job, then up to 30 s for the
                // new agent's pidfile), not after it.
                let holds = hold_record_path(&cli.shutdown_marker);
                let respawned = tokio::select! {
                    r = respawn_cycle(
                        &backend,
                        &cli.agent_pidfile,
                        &cli.bpffs_root,
                        attempt,
                        &agent_bin,
                        &holds,
                        agent_pid,
                        (!judged_in_window).then_some(judged_at),
                    ) => r,
                    _ = sigint.recv() => {
                        info!(target: "watchdog", signal = "SIGINT", "shutting down during respawn");
                        stop_signal = Some("SIGINT");
                        break 'restart_loop;
                    }
                    _ = sigterm.recv() => {
                        info!(target: "watchdog", signal = "SIGTERM", "shutting down during respawn");
                        stop_signal = Some("SIGTERM");
                        break 'restart_loop;
                    }
                };
                match respawned {
                    Ok((new_pid, new_fd, judged)) => {
                        // Lot 374: the successor, signed by the witness —
                        // with the host the gate judged before its start.
                        // The re-check of #582 (N3): a successor that had
                        // started before that judgement, outside a window,
                        // took the role by a start the watchdog did not
                        // make (High); the host was read after its start.
                        if let Some(w) = witness.as_mut() {
                            if judged.unmade {
                                w.record_or_log(
                                    nn_proto::witness::KIND_UNMADE_START,
                                    &format!(
                                        "the agent's role taken by a start the watchdog did not \
                                         make: pid {new_pid} had started before the watchdog \
                                         judged the host, outside a signed window; {}; the host \
                                         as the watchdog read it after that start: {}",
                                        judged.detail, host.found
                                    ),
                                );
                            } else {
                                w.record_or_log(
                                    northnarrow_watchdog::witness::successor_kind(
                                        judged.given,
                                        judged.confirmed,
                                    ),
                                    &format!("{}; {}", judged.detail, host.detail),
                                );
                            }
                        }
                        agent_pid = new_pid;
                        agent_pidfd = new_fd;
                        // Lot 273c: the respawned agent's fresh cgroup.
                        northnarrow_watchdog::check_agent_cgroup(
                            &cli.bpffs_root,
                            new_pid,
                            &hold_record_path(&cli.shutdown_marker),
                        );
                        (agent_started, agent_oom_kills) = agent_life(new_pid);
                        new_generation(&current_agent, &mut stuck_rx, new_pid);
                        info!(
                            target: "watchdog.respawn",
                            attempt,
                            new_pid,
                            "respawn cycle complete — watching new pidfd"
                        );
                    }
                    Err(e) => {
                        warn!(
                            target: "watchdog.respawn",
                            attempt,
                            error = %e,
                            "respawn cycle failed"
                        );
                        // No new pidfd to wait on. External audit
                        // WDG-004: hold until the agent runs again,
                        // rather than exit 0 and leave the host with
                        // neither agent nor watchdog.
                        let held = Hold {
                            why: "agent respawn failed",
                            detail: format!("{e:#}"),
                            agent_pid,
                        };
                        match hold(
                            &cli,
                            &backend,
                            &mut sigint,
                            &mut sigterm,
                            &mut stuck_rx,
                            held,
                            &agent_bin,
                            &mut hold_retry,
                            &mut witness,
                        )
                        .await
                        {
                            Ok((pid, fd)) => {
                                agent_pid = pid;
                                agent_pidfd = fd;
                                (agent_started, agent_oom_kills) = agent_life(pid);
                                new_generation(&current_agent, &mut stuck_rx, pid);
                                backoff = RestartBackoff::new();
                            }
                            Err(name) => {
                                stop_signal = Some(name);
                                break 'restart_loop;
                            }
                        }
                    }
                }
            }
        }
    }

    // Lot 2.0: a stop signal nobody requested ends the watchdog as a failure
    // of its own, which systemd restarts (and its record, signed High by the
    // agent) — judged before the teardown, while this watchdog still reads
    // the kernel's window grant as a protected pid.
    if failure.is_none() {
        if let Some(name) = stop_signal {
            failure = unrequested_stop(&cli.bpffs_root, name, agent_pid);
        }
    }

    // Lab PR 216: the same teardown after a failure as after a stop — the
    // next watchdog (systemd restarts this one) registers itself again.
    // Lot 2.5: only a stop it was told to make removes its
    // pidfile; a failure leaves it stale, as a crash does, so that the
    // agent reads the watchdog gone, never "stopped by its own stop".
    northnarrow_watchdog::teardown_pidfile(&cli.pidfile, failure.is_some());

    // Abort the ping task so it doesn't outlive the main loop
    // (cleaner shutdown for journald logs).
    ping_handle.abort();

    // Lot 2.5 (A2, R9-1): no arm and no declaration once this watchdog is
    // gone (the successor's own test decides, as before)
    if let Err(e) = northnarrow_watchdog::arm::withdraw(&cli.bpffs_root) {
        warn!(target: "watchdog.arm", error = %e, "the arm of the agent's role not withdrawn");
    }
    if let Err(e) = unregister_self_pid(&cli.bpffs_root, own_pid) {
        debug!(target: "watchdog", error = %e, "own PID not evicted from PROTECTED_PIDS (no pin?)");
    }
    match failure {
        Some(f) => Err(f),
        None => {
            info!(target: "watchdog", "watchdog stopped");
            Ok(())
        }
    }
}

/// Lot 2.0: the stop signal `name` (`"SIGTERM"`, `"SIGINT"`) that ended the
/// loop, judged by the agent's and the watchdog's one rule
/// ([`antitamper_bpf::stop_signal::judge`]): a requested stop — the host's
/// shutdown, the kernel's signed window grant in force at its delivery (an
/// install's, an upgrade's, an uninstall's or the operator's `systemctl
/// kill`) — is one it was told to make (`None`: exit 0, not restarted);
/// any other is [`ExitReason::UnrequestedSignal`], which systemd restarts
/// (`Restart=always`, only 0 kept from a restart), recorded under its own
/// kind for the agent to sign High, with the signal and its sender as the
/// kernel delivered them.
fn unrequested_stop(
    bpffs_root: &std::path::Path,
    name: &'static str,
    agent_pid: u32,
) -> Option<Failure> {
    use antitamper_bpf::stop_signal;
    let signo = if name == "SIGINT" {
        libc::SIGINT
    } else {
        libc::SIGTERM
    };
    let sender = stop_signal::last(signo);
    let at = sender.map_or_else(antitamper_bpf::monotonic_ns, |s| s.at_ns);
    // lot 2.5: PID 1's own stop job while systemd stops is
    // the host's shutdown too (a kernel that refuses no stop signal)
    let stop = stop_signal::judge(
        stop_signal::host_shutdown_for(sender, stop_signal::system_state_now),
        stop_signal::window_in_force(bpffs_root, at),
    );
    let what = sender.map_or_else(
        || format!("{name} (its sender not recorded)"),
        |s| {
            let comm = if s.from_process() && s.pid > 0 {
                antitamper_bpf::read_proc_comm(s.pid as u32)
            } else {
                None
            };
            s.describe(comm.as_deref())
        },
    );
    if stop.requested() {
        info!(target: "watchdog", signal = name, sender = %what, ?stop, "a requested stop");
        return None;
    }
    error!(
        target: "watchdog.tamper",
        signal = name,
        sender = %what,
        "a stop signal the watchdog did not request (no signed window in force, not the host's \
         shutdown) — exiting with status {} for a restart",
        ExitReason::UnrequestedSignal.code()
    );
    Some(
        Failure::new(
            ExitReason::UnrequestedSignal,
            anyhow::anyhow!(
                "stopped by a signal it did not request: {what}; no signed trusted-installer \
                 window was in force and the host was not shutting down"
            ),
        )
        .agent(agent_pid),
    )
}

/// The wait on the agent's pidfd ([`wait_for_agent_death`]). `debug-trigger`
/// builds (the lab's) only: a file `debug-fail-pidfd-wait` beside the agent
/// pidfile makes it fail once — lab check of lab PR 216 (exit status 20, a
/// `watchdog_exit` record, systemd's restart). Polled every second.
async fn wait_agent(pidfd: &OwnedFd, agent_pidfile: &std::path::Path) -> Result<()> {
    #[cfg(feature = "debug-trigger")]
    {
        let trigger = agent_pidfile.with_file_name("debug-fail-pidfd-wait");
        // lot 2.0: and a SIGTERM the watchdog sends itself (one the
        // task_kill hook lets through, outside any window)
        let raise = agent_pidfile.with_file_name("debug-watchdog-raise-sigterm");
        let injected = async {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if std::fs::remove_file(&raise).is_ok() {
                    warn!(target: "watchdog", "debug-trigger: the watchdog sends itself a SIGTERM (lab test of lot 2.0)");
                    // SAFETY: a signal to this process; its SIGTERM is handled.
                    let _ = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
                }
                if std::fs::remove_file(&trigger).is_ok() {
                    warn!(target: "watchdog.pidfd", "debug-trigger: pidfd wait failure injected (lab test of lab PR 216)");
                    return anyhow::anyhow!("debug-trigger: pidfd wait failure injected");
                }
            }
        };
        tokio::select! {
            r = wait_for_agent_death(pidfd) => r,
            e = injected => Err(e),
        }
    }
    #[cfg(not(feature = "debug-trigger"))]
    {
        let _ = agent_pidfile;
        wait_for_agent_death(pidfd).await
    }
}

/// `debug-trigger` builds only: a file `debug-refuse-recovery` beside the
/// agent pidfile makes the next stuck recovery fail before its signals, as
/// a refused SIGINT does — lab check of lab PR 216 (the agent keeps its
/// protection). Consumed by that recovery. Always `false` otherwise.
fn debug_refuse_recovery(agent_pidfile: &std::path::Path) -> bool {
    #[cfg(feature = "debug-trigger")]
    {
        let taken =
            std::fs::remove_file(agent_pidfile.with_file_name("debug-refuse-recovery")).is_ok();
        if taken {
            warn!(target: "watchdog.stuck_recovery", "debug-trigger: stuck recovery refused (lab test of lab PR 216)");
        }
        taken
    }
    #[cfg(not(feature = "debug-trigger"))]
    {
        let _ = agent_pidfile;
        false
    }
}

/// Internal select-arm outcome — folds the three branches of the
/// W4 main loop into one match.
/// External audit WDG-002: a new agent is watched — tell the ping task,
/// and drop the stuck signals raised against the previous one.
fn new_generation(
    current: &tokio::sync::watch::Sender<Option<u32>>,
    stuck_rx: &mut tokio::sync::mpsc::Receiver<(u32, String)>,
    pid: u32,
) {
    current.send_replace(Some(pid));
    while stuck_rx.try_recv().is_ok() {}
    // Lab PR 216: a DEGRADED line from a failed recovery or a hold ends
    // with the agent it was about.
    sd_notify_status(&format!("supervising agent pid {pid}"));
}

enum SelectOutcome {
    Signal(&'static str),
    AgentDied(Result<()>),
    /// External audit WDG-002: a stuck signal for an earlier agent.
    StaleStuck(u32),
    /// Lab PR 216: stuck recovery could not confirm the agent's exit.
    RecoveryFailed(String),
    /// The review of #582 (F2 c): the witness chain's head checked.
    WitnessTick,
}

/// Lab PR 216 (static review C-44 / G-05): stuck recovery failed and the
/// agent still runs. Before, it was handled as a death — evicted from
/// `PROTECTED_PIDS`, its pidfile removed, a respawn queued — with the agent
/// alive, which re-registers its pid only at its start. Now: its entry
/// written again (idempotent; nothing removed it), `DEGRADED` in
/// `systemctl status`, an ERROR, and a record the agent signs
/// (`stuck_recovery_failed`).
fn recovery_failed(cli: &Cli, agent_pid: u32, error: &str) {
    if let Err(e) = reinsert_new_agent_pid(&cli.bpffs_root, agent_pid) {
        debug!(target: "watchdog.stuck_recovery", error = %e, agent_pid, "PROTECTED_PIDS re-assert (no pin?)");
        // lot 359 (P3 e)
        pin_handle_failed(
            &hold_record_path(&cli.shutdown_marker),
            agent_pid,
            "reinsert_new_agent_pid",
            &e,
        );
    }
    sd_notify_status(&format!(
        "DEGRADED: agent pid {agent_pid} unresponsive and could not be stopped — still protected \
         and supervised"
    ));
    error!(
        target: "watchdog.tamper",
        agent_pid,
        error,
        "stuck recovery FAILED and the agent still runs — NOT evicted, pidfile kept, still \
         supervised; the next stuck signal tries again"
    );
    let path = hold_record_path(&cli.shutdown_marker);
    if let Err(e) = record_hold(
        &path,
        &stuck_recovery_failed_record(agent_pid, error, unix_now()),
    ) {
        warn!(
            target: "watchdog.tamper",
            error = %e,
            path = %path.display(),
            "could not record the failed recovery for the agent's audit chain"
        );
    }
    // Lot 353 (pre-alpha Phase 3, X6 on 6.12): an agent that SIGKILL cannot
    // end waits in the kernel; a FUSE request its daemon never answers is
    // such a wait, and only the connection's abort ends it. Self-protection:
    // only a FUSE over /proc, /sys (the cgroup tree) or our own directories,
    // with requests waiting — never a user's FUSE elsewhere.
    let aborted = abort_holding_fuse(&path, agent_pid);
    if aborted > 0 {
        sd_notify_status(&format!(
            "DEGRADED: agent pid {agent_pid} held in a FUSE request over a path it depends on — \
             {aborted} FUSE connection(s) aborted"
        ));
    }
}

/// Lot 353: abort each FUSE connection over a path the agent depends on
/// (its namespace's mounts and PID 1's) that has requests waiting; each
/// one, aborted or not, a hold record the agent signs High
/// (`fuse_aborted`). Returns how many were aborted.
fn abort_holding_fuse(holds: &std::path::Path, agent_pid: u32) -> usize {
    let connections = std::path::Path::new(FUSE_CONNECTIONS);
    // the agent's mount table and PID 1's, beneath the anchored /proc root,
    // as bytes (lot 1.7a)
    let paths = [
        format!("/proc/{agent_pid}/mountinfo"),
        "/proc/1/mountinfo".to_string(),
    ];
    let tables = || northnarrow_watchdog::mount_tables(&paths);
    let found = covering_in(&tables());
    let mut aborted = 0;
    for f in found {
        let Some(waiting) = fuse_waiting(connections, f.conn).filter(|w| *w > 0) else {
            continue;
        };
        // lot 353 (the review of #563, F6): the connection id is a reusable
        // minor — the mount read again right before its abort
        if !northnarrow_watchdog::still_covering(&tables(), &f) {
            info!(
                target: "watchdog.tamper",
                agent_pid,
                mount_point = %f.mount_point,
                connection = f.conn,
                "a covering FUSE is gone from its mount point since it was read — its \
                 connection (a reusable id) is not aborted"
            );
            continue;
        }
        let outcome = abort_fuse(connections, f.conn).map_err(|e| e.to_string());
        error!(
            target: "watchdog.tamper",
            agent_pid,
            mount_point = %f.mount_point,
            fstype = %f.fstype,
            source = %f.source,
            connection = f.conn,
            waiting,
            aborted = outcome.is_ok(),
            "the agent is held in a FUSE request over a path it depends on — aborting that FUSE \
             connection (self-protection)"
        );
        if outcome.is_ok() {
            aborted += 1;
        }
        if let Err(e) = record_hold(
            holds,
            &fuse_aborted_record(agent_pid, &f, waiting, &outcome, unix_now()),
        ) {
            warn!(target: "watchdog.tamper", error = %e, "could not record the FUSE abort");
        }
    }
    aborted
}

/// One full respawn cycle: spawn the agent, wait for its
/// pidfile, open a new pidfd, defensive-reinsert the new PID
/// into PROTECTED_PIDS. Returns the new PID + the new pidfd
/// for the main loop's next select-arm.
#[allow(clippy::too_many_arguments)]
async fn respawn_cycle(
    backend: &RespawnBackend,
    pidfile: &std::path::Path,
    bpffs_root: &std::path::Path,
    attempt: u8,
    agent_bin: &std::path::Path,
    hold_path: &std::path::Path,
    old_pid: u32,
    judged_at: Option<u64>,
) -> Result<(u32, OwnedFd, Judged)> {
    info!(
        target: "watchdog.respawn",
        attempt,
        backend = %backend.describe(),
        "respawning agent"
    );
    // systemd backend: the start job is queued (--no-block) and the
    // agent boots under its own unit; exec backend: fork-exec, child
    // handle dropped (death is observed via the new pidfd, never
    // waitpid — Child::drop is a no-op on Unix). Either way readiness
    // is the pidfile below, written after every LSM hook is attached.
    // Lot 2.5 (A2, R9-1): the role armed for this start only — after the
    // gate's judgement, disarmed once the new agent is found, its start
    // failed, or a stop signal ended the wait (the guard's drop).
    let armed = northnarrow_watchdog::arm::arm_for_start(bpffs_root, hold_path, old_pid);
    // The review of #669 (P3-5): renewed while the start and the wait for
    // its agent run (a start job and a bootstrap past the arm's 30 s on a
    // loaded host were refused the role: a false "tamper suspected" hold)
    let started = async {
        // External audit WDG-009: off the runtime's only thread.
        respawn_agent_off_runtime(backend)
            .await
            .context("starting the agent")?;

        // External audit WDG-003: the new agent is verified before it is
        // protected or watched. External audit DEP-004: a queued start job
        // proves nothing — the unit may fail its bpffs pre-flight, be skipped
        // or be stopped before it runs; the missing pidfile is what says so.
        open_agent_pidfd_with_retry(pidfile, NEW_AGENT_PIDFILE_DEADLINE, agent_bin)
            .await
            .with_context(|| match backend {
                RespawnBackend::SystemdUnit { unit } => format!(
                    "start job for {unit} queued, but no agent within {} s",
                    NEW_AGENT_PIDFILE_DEADLINE.as_secs()
                ),
                RespawnBackend::ForkExec { .. } => format!(
                    "agent spawned, but no verified pidfile within {} s",
                    NEW_AGENT_PIDFILE_DEADLINE.as_secs()
                ),
            })
    };
    let (new_pid, new_fd) = tokio::select! {
        r = started => r?,
        never = northnarrow_watchdog::arm::keep_armed(armed.as_ref()) => match never {},
    };

    // Lot 374: who took the role — where it was started and what it
    // shows. Only the restart of the agent's unit with nothing foreign in it
    // is given the role's rights by the watchdog (its defensive reinsert).
    // The re-check of #582 (N3): never one that started before the gate's
    // judgement (`judged_at`, outside a window): not this start's.
    let mut judged = judge_successor(old_pid, new_pid);
    judged.unmade = judged_at.is_some_and(|at| {
        antitamper_bpf::start_check::started_before(
            antitamper_bpf::start_check::start_boot_ns(new_pid),
            at,
        )
    });
    let given = judged.given && !judged.unmade;
    let successor = judged.detail.clone();
    // Defensive reinsert — never for an agent that already exited (its pid
    // would wait in PROTECTED_PIDS for reuse). Failure here just widens
    // the brief window before the new agent's own register_protected_pids
    // fires — not a fatal restart-cycle error.
    if judged.unmade {
        warn!(
            target: "watchdog.tamper",
            new_pid,
            detail = %successor,
            "the agent's successor started before the watchdog judged the host — a start the \
             watchdog did not make; it does not re-register it"
        );
    } else if !given {
        warn!(
            target: "watchdog.tamper",
            new_pid,
            detail = %successor,
            "the agent's successor is not its unit's clean restart — the kernel gave it the role; \
             the watchdog does not re-register it"
        );
    } else if pidfd_exited(&new_fd) {
        info!(
            target: "watchdog.respawn",
            new_pid,
            "the respawned agent already exited — its death is handled next"
        );
    } else if let Err(e) = reinsert_new_agent_pid(bpffs_root, new_pid) {
        warn!(
            target: "watchdog.respawn",
            error = %e,
            new_pid,
            bpffs_root = %bpffs_root.display(),
            "defensive PROTECTED_PIDS reinsert failed; agent's own register will retry shortly"
        );
        // lot 359 (the re-check 3 of #567, P3 e): signed by the agent
        pin_handle_failed(hold_path, new_pid, "reinsert_new_agent_pid", &e);
    }

    Ok((new_pid, new_fd, judged))
}

/// Lot 2.5: how an upgrade's stand-down ended.
enum StandDownEnd {
    /// The agent the window started took the role: supervised.
    Resumed(u32, OwnedFd),
    /// None came back: the watchdog starts the agent itself.
    Ended,
    /// A stop signal meanwhile.
    Shutdown(&'static str),
}

/// Lot 2.5: how often a stand-down looks for the agent and the window.
const STAND_DOWN_POLL: Duration = Duration::from_secs(1);

/// Lot 2.5 (the stand-down semantics of an upgrade, lot 2.4a's flow): the
/// agent stood down alone under the window's signed grant (`honoured`), the
/// watchdog watching. Its vacancy row (written before) names the verb, the
/// window's generation and the end of the span the grant signed. Meanwhile
/// the agent's role stays armed for the start the window makes. It ends:
/// - with a verified agent at the pidfile — the window's start — judged and
///   signed as the successor of the stand-down ([`StandDownEnd::Resumed`]);
/// - when the span the grant signed ends, or the kernel no longer holds the
///   window it named ([`northnarrow_watchdog::arm::watch`]): signed
///   (`role_stand_down_ended`), and the watchdog starts the agent again
///   itself ([`StandDownEnd::Ended`]) — unless the window's start is under
///   way, whose agent it then waits for;
/// - at a stop signal.
async fn stand_down(
    cli: &Cli,
    backend: &RespawnBackend,
    honoured: northnarrow_watchdog::Honoured,
    old_pid: u32,
    (sigint, sigterm): (&mut Signal, &mut Signal),
    agent_bin: &std::path::Path,
    witness: &mut Option<northnarrow_watchdog::witness::Witness>,
) -> StandDownEnd {
    use northnarrow_watchdog::arm;
    let Some(sd) = honoured.stand_down else {
        return StandDownEnd::Ended;
    };
    let holds = hold_record_path(&cli.shutdown_marker);
    // the dead agent's pidfile would read as live once its pid is reused;
    // the review of #669 (P3-6): one the window's agent wrote already is
    // kept
    northnarrow_watchdog::remove_exited_agent_pidfile(&cli.agent_pidfile, old_pid);
    let started = Instant::now();
    sd_notify_status(&format!(
        "the agent stood down for the window (generation {}): watching for the agent it starts",
        sd.generation
    ));
    info!(
        target: "watchdog.stand_down",
        old_pid,
        generation = sd.generation,
        signed_until = honoured.signed_until,
        "the agent stood down for the window's upgrade — watching for the agent the window starts"
    );
    let armed = arm::arm_for_start(&cli.bpffs_root, &holds, old_pid);
    let mut poll = tokio::time::interval(STAND_DOWN_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut renew = tokio::time::interval(arm::ARM_REFRESH);
    renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    renew.tick().await;
    let looked: std::result::Result<(u32, OwnedFd), &'static str> = loop {
        tokio::select! {
            _ = sigint.recv() => return StandDownEnd::Shutdown("SIGINT"),
            _ = sigterm.recv() => return StandDownEnd::Shutdown("SIGTERM"),
            _ = renew.tick() => {
                if let Some(Err(e)) = armed.as_ref().map(arm::Armed::renew) {
                    warn!(target: "watchdog.arm", error = %e, "the agent's role not armed again");
                }
            }
            _ = poll.tick() => {
                if let Ok((pid, fd)) = northnarrow_watchdog::open_verified_agent(&cli.agent_pidfile, agent_bin) {
                    if pid != old_pid {
                        break Ok((pid, fd));
                    }
                }
                let window = arm::tree_window(&cli.bpffs_root).ok();
                if let arm::Watch::Ended(why) =
                    arm::watch(sd.generation, honoured.signed_until, unix_now(), window)
                {
                    break Err(why);
                }
            }
        }
    };
    // the window's start under way when the stand-down ends: its agent
    let looked = match looked {
        Ok(found) => Ok(found),
        Err(why) => {
            let role =
                antitamper_bpf::role_slot(&cli.bpffs_root, antitamper_bpf::ROLE_SLOT_AGENT).ok();
            let unit = match backend {
                RespawnBackend::SystemdUnit { unit } => {
                    let unit = unit.clone();
                    tokio::time::timeout(
                        UNIT_STATE_TIMEOUT,
                        off_runtime(move || systemctl_unit_state(&unit)),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                }
                RespawnBackend::ForkExec { .. } => None,
            };
            if northnarrow_watchdog::start_under_way(role, unit.as_deref()) {
                tokio::select! {
                    r = open_agent_pidfd_with_retry(&cli.agent_pidfile, NEW_AGENT_PIDFILE_DEADLINE, agent_bin) => r.map_err(|_| why),
                    _ = sigint.recv() => return StandDownEnd::Shutdown("SIGINT"),
                    _ = sigterm.recv() => return StandDownEnd::Shutdown("SIGTERM"),
                }
            } else {
                Err(why)
            }
        }
    };
    drop(armed);
    let held_for = started.elapsed().as_secs();
    let what = format!(
        "the window's stand-down of the agent (`{}`, the window's generation {}, {held_for} s)",
        sd.verb.as_str(),
        sd.generation
    );
    match looked {
        Ok((pid, fd)) => {
            let judged = judge_successor(old_pid, pid);
            if let Some(w) = witness.as_mut() {
                w.record_or_log(
                    northnarrow_watchdog::witness::successor_kind(judged.given, judged.confirmed),
                    &format!("after {what}: {}", judged.detail),
                );
            }
            adopt_in_window(cli, witness).await;
            if !judged.given {
                warn!(
                    target: "watchdog.tamper",
                    pid,
                    detail = %judged.detail,
                    "the agent after the stand-down is not its unit's clean restart — the kernel \
                     gave it the role; the watchdog does not re-register it"
                );
            } else if !pidfd_exited(&fd) {
                if let Err(e) = reinsert_new_agent_pid(&cli.bpffs_root, pid) {
                    warn!(target: "watchdog", error = %e, pid, "PROTECTED_PIDS reinsert after the stand-down failed");
                    pin_handle_failed(&holds, pid, "reinsert_new_agent_pid", &e);
                }
            }
            sd_notify_status(&format!("supervising agent pid {pid}"));
            info!(target: "watchdog.stand_down", pid, held_for_secs = held_for, "the agent is back after the stand-down — supervision resumed");
            StandDownEnd::Resumed(pid, fd)
        }
        Err(why) => {
            warn!(target: "watchdog.stand_down", why, held_for_secs = held_for, "the stand-down ended with no agent back — the watchdog starts it");
            if let Some(w) = witness.as_mut() {
                w.record_or_log(
                    nn_proto::witness::KIND_STAND_DOWN_ENDED,
                    &format!(
                        "{what} ended with no agent back (pid {old_pid} the last): {why}; the \
                         watchdog starts the agent again"
                    ),
                );
            }
            StandDownEnd::Ended
        }
    }
}

/// Lot 374: what the watchdog found of the agent's successor.
struct Judged {
    /// Its unit's clean restart: the watchdog re-registers it.
    given: bool,
    /// The re-check of #582 (N4): and every library's identity confirmed.
    confirmed: bool,
    detail: String,
    /// The re-check of #582 (N3): it started before the gate's judgement,
    /// outside a window — not the watchdog's start.
    unmade: bool,
}

/// Lot 374: the successor `new` of the agent `old` — its identity and its
/// environment and mappings read now (`antitamper_bpf::start_check`):
/// whether it is its unit's clean restart, and the witness row's detail.
fn judge_successor(old: u32, new: u32) -> Judged {
    let id = antitamper_bpf::start_check::identity(new);
    let found = antitamper_bpf::start_check::inspect(new);
    let (given, detail) = northnarrow_watchdog::witness::successor_detail(old, new, &id, &found);
    Judged {
        given,
        confirmed: found.confirmed(),
        detail,
        unmade: false,
    }
}

/// The re-check of #582 (N8): whether the agent's last exit was inside a
/// signed trusted-installer window, as the kernel marked it at the exit
/// (`ROLE_MARKS`' agent word); a mark not read (or not frozen) is not a
/// window's.
fn exit_in_window(bpffs_root: &std::path::Path) -> bool {
    match antitamper_bpf::role_marks(bpffs_root, antitamper_bpf::ROLE_SLOT_AGENT) {
        Ok(m) => m & antitamper_bpf::ROLE_MARK_IN_WINDOW != 0,
        Err(e) => {
            warn!(target: "watchdog.witness", error = format!("{e:#}"), "the agent's exit mark not read: the vacancy is not taken as a window's");
            false
        }
    }
}

/// The re-check of #582 (N2): the respawn gate's reference moved, signed by
/// the witness (never silently); nothing when it did not move.
fn record_adopted(w: &mut northnarrow_watchdog::witness::Witness, adopted: Option<String>) {
    if let Some(what) = adopted {
        w.record_or_log(nn_proto::witness::KIND_GATE_REFERENCE, &what);
    }
}

/// The re-check of #582 (N2): inside a signed trusted-installer window, the
/// host as it is becomes the respawn gate's reference — signed when it
/// moved. Outside a window (or the window not read) nothing moves.
async fn adopt_in_window(cli: &Cli, witness: &mut Option<northnarrow_watchdog::witness::Witness>) {
    if !antitamper_bpf::window_open(&cli.bpffs_root).unwrap_or(false) {
        return;
    }
    let adopted = tokio::task::spawn_blocking(northnarrow_watchdog::respawn_gate::adopt_now)
        .await
        .ok()
        .flatten();
    if let Some(w) = witness.as_mut() {
        record_adopted(w, adopted);
    }
}

/// The review of #582 (F2 c): how often the watchdog checks that its
/// witness chain still ends at the last row it wrote.
const WITNESS_HEAD_EVERY: Duration = Duration::from_secs(30);

/// The review of #582 (F2 d): [`northnarrow_watchdog::respawn_gate::judge_now`]
/// off the runtime's thread (it reads the drop-in directories,
/// `/etc/ld.so.preload` and systemd's copy of the agent's unit). The
/// re-check of #582 (N2): inside a signed trusted-installer window (the
/// kernel's test, read now; not read is outside one) nothing is held, and
/// the host becomes the reference — its description the second value, for
/// the caller to sign. A judgement that could not run holds nothing and
/// says so.
async fn judge_host(
    bpffs_root: &std::path::Path,
) -> (
    northnarrow_watchdog::respawn_gate::Verdict,
    Option<String>,
    bool,
) {
    let in_window = antitamper_bpf::window_open(bpffs_root).unwrap_or(false);
    let (v, adopted) = tokio::task::spawn_blocking(move || {
        northnarrow_watchdog::respawn_gate::judge_now(in_window)
    })
    .await
    .unwrap_or_else(|e| {
        let found = format!("not judged: {e}");
        (
            northnarrow_watchdog::respawn_gate::Verdict {
                hold: None,
                detail: format!("the host before the start {found}"),
                found,
            },
            None,
        )
    });
    (v, adopted, in_window)
}

/// The review of #582 (F6): at this watchdog's start, the agent `pid` it
/// found, judged as a successor when the kernel marked the agent's role
/// vacated earlier this boot ([`antitamper_bpf::ROLE_MARK_VACATED`]): a
/// witness row, `role_succeeded` or `role_successor_foreign`. Recorded,
/// never acted on here: the agent registers itself, and at its start this
/// watchdog re-registers no agent. The re-check 3 of #582 (R2-1): judged at
/// every start ([`antitamper_bpf::at_start`]) — an agent that is not its
/// unit's clean restart is recorded whatever the timing; a given one that
/// took its role while a watchdog ran is not recorded.
fn judge_agent_at_start(
    cli: &Cli,
    witness: &mut Option<northnarrow_watchdog::witness::Witness>,
    pid: u32,
) {
    use antitamper_bpf::{ROLE_SLOT_AGENT, ROLE_SLOT_WATCHDOG, role_exit_ns, role_marks};
    let root = &cli.bpffs_root;
    let mut unread = Vec::new();
    let mut known = |r: anyhow::Result<u64>| match r {
        Ok(v) => Some(v),
        Err(e) => {
            unread.push(format!("{e:#}"));
            None
        }
    };
    // the re-check of #582 (N4): only an agent that took its role while the
    // watchdog's was vacant — a long-running one an earlier watchdog saw
    // start is not judged again
    let agent_mark = known(role_marks(root, ROLE_SLOT_AGENT).map(u64::from)).map(|m| m as u32);
    let own_mark = known(role_marks(root, ROLE_SLOT_WATCHDOG).map(u64::from)).map(|m| m as u32);
    let own_exit = known(role_exit_ns(root, ROLE_SLOT_WATCHDOG));
    let why = antitamper_bpf::succession_to_judge(
        agent_mark,
        own_mark,
        own_exit,
        antitamper_bpf::start_check::start_boot_ns(pid),
    );
    // the re-check of #582 (N5): marks not read are judged, and recorded
    // for the agent to sign — never a silent skip
    let unread = (!unread.is_empty()).then(|| unread.join("; "));
    if let Some(e) = &unread {
        warn!(target: "watchdog.witness", error = %e, "the roles' exit marks not read: the agent found at this start is judged");
        pin_handle_failed(
            &hold_record_path(&cli.shutdown_marker),
            pid,
            "role_marks",
            &anyhow::anyhow!("{e}"),
        );
    }
    let judged = judge_successor(0, pid);
    // the re-check 3 of #582 (R2-1): a verdict of foreign is recorded
    // whatever the timing; a given one only for a succession nobody judged
    let context = match (antitamper_bpf::at_start(why.is_some(), judged.given), why) {
        (antitamper_bpf::AtStart::Held, _) => return,
        (_, Some(why)) => format!("the agent's role was vacated earlier this boot; {why}"),
        (_, None) => "judged at every start, whatever an earlier watchdog concluded".to_string(),
    };
    if let Some(w) = witness.as_mut() {
        w.record_or_log(
            northnarrow_watchdog::witness::successor_kind(judged.given, judged.confirmed),
            &format!(
                "judged at this watchdog's start ({context}{}): {}",
                unread
                    .as_deref()
                    .map(|e| format!("; the marks not read: {e}"))
                    .unwrap_or_default(),
                judged.detail
            ),
        );
    }
}

/// The agent `pid`'s life as the watchdog registers it: its start
/// (`process_start_unix`, external audit WDG-001) and the units' slice's
/// OOM kill count then (the lab round 5 of #582,
/// [`northnarrow_watchdog::witness::with_slice_oom_count`]). One call, so
/// neither is taken without the other.
fn agent_life(pid: u32) -> (Option<u64>, Option<u64>) {
    (
        process_start_unix(pid),
        northnarrow_watchdog::witness::units_oom_kills(),
    )
}

/// Lot 374: why the agent `pid` exited — the wait's status for the exec
/// backend's child, systemd's record of the unit otherwise.
async fn exit_cause(
    backend: &RespawnBackend,
    reaped: &std::io::Result<Reaped>,
    pid: u32,
) -> String {
    use northnarrow_watchdog::witness::{cause_from_wait, unit_exit_cause};
    if let Ok(Reaped::Collected { si_code, code, .. }) = reaped {
        return cause_from_wait(*si_code, *code);
    }
    match backend {
        RespawnBackend::SystemdUnit { unit } => {
            let unit = unit.clone();
            tokio::task::spawn_blocking(move || unit_exit_cause(&unit, pid))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "not known (systemd reported none)".to_string())
        }
        RespawnBackend::ForkExec { .. } => "not known (the wait reported none)".to_string(),
    }
}

/// Lot 374: the witness of this watchdog ([`northnarrow_watchdog::witness`])
/// — its key made and published, its chain opened — and, when the agent's
/// role is already vacated (its holder exited with no watchdog to see it),
/// a row that says so. `None` when no row can be written: recorded for the
/// agent to sign (`witness_unavailable`) when `record`.
fn open_witness(
    cli: &Cli,
    own_pid: u32,
    note: &str,
    record: bool,
) -> Option<northnarrow_watchdog::witness::Witness> {
    let holds = hold_record_path(&cli.shutdown_marker);
    match open_noting_patient(cli, own_pid, note) {
        Ok(mut w) => {
            info!(target: "watchdog.witness", key = %w.key_hex(), dir = %cli.witness_dir.display(), "witness opened");
            // The review of #582 (F2 c): the chain this life writes is the
            // watchdog role's alone (the agent reads it), registered now
            // and for each chain it opens after.
            // The re-check of #582 (N5): not registered is recorded for
            // the agent to sign, and said in the chain's next row
            if let Err(e) = w.protect_with(&cli.bpffs_root) {
                pin_handle_failed(&holds, 0, "witness_chain_role", &anyhow::anyhow!("{e}"));
            }
            if let Ok(slot) =
                antitamper_bpf::role_slot(&cli.bpffs_root, antitamper_bpf::ROLE_SLOT_AGENT)
            {
                if slot == antitamper_bpf::ROLE_VACATED {
                    // The review of #582 (F4, the mini-hunt): its holder's
                    // last exit inside a signed window (the kernel's mark) is
                    // the operator's stop — a note, as the vacancy the
                    // watchdog sees inside one
                    let marks = antitamper_bpf::role_marks(
                        &cli.bpffs_root,
                        antitamper_bpf::ROLE_SLOT_AGENT,
                    )
                    .ok();
                    // the re-check of #582 (the mini-hunt of N8): a clean
                    // stop only, as systemd recorded the agent's last exit
                    let clean = systemd_is_booted(std::path::Path::new(SYSTEMD_RUNTIME_DIR))
                        && northnarrow_watchdog::witness::unit_last_exit(&cli.agent_unit)
                            .is_some_and(|c| northnarrow_watchdog::witness::clean_stop(&c));
                    let (kind, detail) = northnarrow_watchdog::witness::found_vacant(marks, clean);
                    w.record_or_log(kind, detail);
                }
            }
            Some(w)
        }
        Err(e) => {
            error!(target: "watchdog.witness", error = format!("{e:#}"), "the witness is NOT opened: the agent's vacancies are not signed by the watchdog");
            if !record {
                return None;
            }
            let _ = record_hold(
                &holds,
                &nn_proto::watchdog_hold::HoldRecord {
                    at: unix_now(),
                    agent_pid: 0,
                    reason: nn_proto::watchdog_hold::REASON_WITNESS_UNAVAILABLE.to_string(),
                    detail: format!("{e:#}").chars().take(400).collect(),
                    unit_state: None,
                },
            );
            None
        }
    }
}

/// The witness at this watchdog's start, and whether a refusal is recorded
/// already: at once, except inside a signed trusted-installer window
/// (host-wide or per process tree, as the kernel lifts its refusals; not
/// read is outside one), where a set that does not admit this watchdog yet
/// (an upgrade's start of it beside the agent it replaces) admits it by the
/// first witness tick ([`reopen_witness`]).
fn start_witness(
    cli: &Cli,
    own_pid: u32,
    note: &str,
) -> (Option<northnarrow_watchdog::witness::Witness>, bool) {
    let said = !(antitamper_bpf::window_open(&cli.bpffs_root).unwrap_or(false)
        || northnarrow_watchdog::arm::tree_window(&cli.bpffs_root).is_ok_and(|w| w.open));
    (open_witness(cli, own_pid, note, said), said)
}

/// The witness not open tried again (each witness tick): the first refusal
/// not recorded yet is, none after it in this life. Off the runtime's one
/// thread (external audit WDG-009): the open may wait for an upgrade's
/// handover ([`WITNESS_HANDOVER_PATIENCE`]) or ask systemd.
async fn reopen_witness(
    cli: &Cli,
    own_pid: u32,
    note: &str,
    witness: &mut Option<northnarrow_watchdog::witness::Witness>,
    said: &mut bool,
) {
    if witness.is_none() {
        let (cli, note, record) = (cli.clone(), note.to_owned(), !*said);
        *witness = tokio::task::spawn_blocking(move || open_witness(&cli, own_pid, &note, record))
            .await
            .ok()
            .flatten();
        *said = true;
    }
}

/// Lot 2.4b (fix round 3 of #662, HGB): how long the witness's open is
/// tried again while an upgrade's handover directory holds a set beside the
/// agent's own.
const WITNESS_HANDOVER_PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// The witness opened ([`northnarrow_watchdog::witness::Witness::open_noting`]);
/// with a set of an upgrade's handover attached beside the agent's own (its
/// directory beside the bpffs root), a refusal is tried again for
/// [`WITNESS_HANDOVER_PATIENCE`]: that set refuses the chain to a watchdog
/// it does not know until the agent makes it family there (fix round 3 of
/// #662: the restored watchdog's chain refused, EPERM, for good).
fn open_noting_patient(
    cli: &Cli,
    own_pid: u32,
    note: &str,
) -> anyhow::Result<northnarrow_watchdog::witness::Witness> {
    let open =
        || northnarrow_watchdog::witness::Witness::open_noting(&cli.witness_dir, own_pid, note);
    let mut last = open();
    let handover = antitamper_bpf::handover_dir(&cli.bpffs_root).is_some_and(|d| d.is_dir());
    if last.is_ok() || !handover {
        return last;
    }
    let until = std::time::Instant::now() + WITNESS_HANDOVER_PATIENCE;
    while last.is_err() && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(100));
        last = open();
    }
    last
}

/// Why the watchdog holds ([`hold`]).
struct Hold {
    why: &'static str,
    /// The error or count behind it.
    detail: String,
    /// The last agent supervised.
    agent_pid: u32,
}

/// External audit WDG-004: the watchdog never exits on the restart
/// ceiling or a failed respawn. It exited 0 there, and the unit's
/// `Restart=on-failure` neither restarted it nor marked it failed: agent
/// and watchdog gone, silently. It holds instead — alive, still in
/// PROTECTED_PIDS, `DEGRADED` in `systemctl status` — until an operator
/// starts the agent again, then supervises it with a fresh restart
/// window. `Err` (the stop signal's name) when the watchdog is told to stop
/// meanwhile.
///
/// External audit DEP-004: each hold is also recorded for the agent's
/// signed audit chain ([`record_hold`]) — with the agent unit's state on a
/// systemd host — and signed as an `integrity_drift` (`watchdog_hold`) at
/// the agent's next start. The journal line alone stayed on this host.
///
/// Lab PR 216 (static review C-44: the hold was indefinite, and with no
/// agent nothing signed its record): the hold is bounded and stays
/// visible ([`hold_supervision`]) — its `STATUS=` line says for how long
/// and when it retries, an ERROR repeats every 10 minutes, and after
/// [`northnarrow_watchdog::HOLD_RETRY_FIRST`] (then twice as long, up to an
/// hour) it starts the agent once more, recorded as `hold_retry`. Its end
/// is recorded too (`hold_ended`, with its length). The retries supersede
/// WDG-004's "only an operator starts the agent again" (the maintainer's
/// decision); an operator's start still ends the hold at once.
#[allow(clippy::too_many_arguments)]
async fn hold(
    cli: &Cli,
    backend: &RespawnBackend,
    sigint: &mut Signal,
    sigterm: &mut Signal,
    stuck_rx: &mut tokio::sync::mpsc::Receiver<(u32, String)>,
    held: Hold,
    agent_bin: &std::path::Path,
    retry: &mut HoldRetry,
    witness: &mut Option<northnarrow_watchdog::witness::Witness>,
) -> std::result::Result<(u32, OwnedFd), &'static str> {
    let why = held.why;
    // The review of #669 (P2-2): the respawn gate's refusal this hold
    // stands on (its own, or its last retry's), while it stands
    let mut refused =
        (why == nn_proto::watchdog_hold::REASON_RESPAWN_HELD).then(|| held.detail.clone());
    // Once the dead agent's PID is reused its pidfile would read as live
    // (the review of #669, P3-6: a new agent's is kept).
    northnarrow_watchdog::remove_exited_agent_pidfile(&cli.agent_pidfile, held.agent_pid);
    sd_notify_status(&hold_status_line(why, Duration::ZERO, retry.next_wait()));
    let unit_state = match backend {
        RespawnBackend::SystemdUnit { unit } => {
            let unit = unit.clone();
            match tokio::time::timeout(
                UNIT_STATE_TIMEOUT,
                off_runtime(move || systemctl_unit_state(&unit)),
            )
            .await
            {
                Ok(Ok(state)) => Some(state),
                Ok(Err(e)) => {
                    warn!(target: "watchdog", error = %e, "agent unit state unavailable");
                    None
                }
                Err(_) => {
                    warn!(target: "watchdog", "systemctl show timed out; hold recorded without the unit state");
                    None
                }
            }
        }
        RespawnBackend::ForkExec { .. } => None,
    };
    error!(
        target: "watchdog.tamper",
        why,
        detail = %held.detail,
        unit_state = unit_state.as_deref().unwrap_or("-"),
        retry_in_secs = retry.next_wait().as_secs(),
        "watchdog HOLDING: alive and protected, not respawning the agent until an operator \
         starts it or the hold's next retry"
    );
    let record = nn_proto::watchdog_hold::HoldRecord {
        at: unix_now(),
        agent_pid: held.agent_pid,
        reason: why.to_string(),
        detail: held.detail,
        unit_state,
    };
    let path = hold_record_path(&cli.shutdown_marker);
    if let Err(e) = record_hold(&path, &record) {
        warn!(
            target: "watchdog.tamper",
            error = %e,
            path = %path.display(),
            "could not record the hold for the agent's audit chain; the journal line above is the only trace"
        );
    }
    let started = Instant::now();
    let shutdown = async {
        tokio::select! {
            _ = sigint.recv() => "SIGINT",
            _ = sigterm.recv() => "SIGTERM",
        }
    };
    // Lot 2.5 (A2, R9-1): an operator's start ends a hold, and its own
    // retries start the agent: the role stays armed while it holds
    let armed = northnarrow_watchdog::arm::arm_for_start(&cli.bpffs_root, &path, held.agent_pid);
    let outcome = tokio::select! {
        out = hold_until_agent_returns(&cli.agent_pidfile, HOLD_POLL, shutdown, agent_bin) => out,
        never = hold_supervision(why, backend, &path, held.agent_pid, started, (&mut *retry, &mut refused), &cli.bpffs_root) => match never {},
        never = northnarrow_watchdog::arm::keep_armed(armed.as_ref()) => match never {},
    };
    drop(armed);
    match outcome {
        HoldOutcome::Resumed { pid, pidfd } => {
            // Pings failed while no agent ran: those stuck signals are stale.
            while stuck_rx.try_recv().is_ok() {}
            // Lot 374: the agent that ends the hold took the vacated role:
            // signed by the witness; the role's rights only to its unit's
            // clean restart.
            let judged = judge_successor(held.agent_pid, pid);
            let (given, successor) = (judged.given, judged.detail.clone());
            // The review of #669 (P2-2): the hold armed the role while the
            // gate refused the host — a start outside a window then took it
            // unjudged (High; not refused: an operator's start ends a hold)
            let in_window = antitamper_bpf::window_open(&cli.bpffs_root).unwrap_or(false);
            let (kind, detail) = northnarrow_watchdog::witness::hold_successor_row(
                refused.as_deref(),
                in_window,
                (judged.given, judged.confirmed),
                &successor,
            );
            if let Some(w) = witness.as_mut() {
                w.record_or_log(kind, &detail);
            }
            // The re-check of #582 (N2): an operator's start inside a signed
            // window ends the hold with the host as the operator left it as
            // the reference (signed); outside one the reference stays.
            adopt_in_window(cli, witness).await;
            if !given {
                warn!(
                    target: "watchdog.tamper",
                    pid,
                    detail = %successor,
                    "the agent that ends the hold is not its unit's clean restart — the kernel gave it \
                     the role; the watchdog does not re-register it"
                );
            } else if !pidfd_exited(&pidfd) {
                if let Err(e) = reinsert_new_agent_pid(&cli.bpffs_root, pid) {
                    warn!(target: "watchdog", error = %e, pid, "PROTECTED_PIDS reinsert after hold failed");
                    // lot 359 (P3 e)
                    pin_handle_failed(
                        &hold_record_path(&cli.shutdown_marker),
                        pid,
                        "reinsert_new_agent_pid",
                        &e,
                    );
                }
            }
            sd_notify_status(&format!("supervising agent pid {pid}"));
            let held_for = started.elapsed().as_secs();
            info!(
                target: "watchdog",
                pid,
                held_for_secs = held_for,
                "agent running again — supervision resumed with a fresh restart window"
            );
            let ended = nn_proto::watchdog_hold::HoldRecord {
                at: unix_now(),
                agent_pid: pid,
                reason: nn_proto::watchdog_hold::REASON_HOLD_ENDED.to_string(),
                detail: format!(
                    "the hold ({why}) lasted {held_for} s; agent pid {pid} runs again after {} \
                     retries in this watchdog's life",
                    retry.retries()
                ),
                unit_state: None,
            };
            if let Err(e) = record_hold(&path, &ended) {
                warn!(target: "watchdog.tamper", error = %e, "could not record the end of the hold");
            }
            Ok((pid, pidfd))
        }
        HoldOutcome::Shutdown(name) => {
            info!(target: "watchdog", signal = name, "shutting down while holding");
            Err(name)
        }
    }
}

/// Lab PR 216: what a hold does while it waits, never returning — the
/// caller races it against the agent's return. Every
/// [`HOLD_STATUS_EVERY`] it refreshes the `STATUS=` line; every
/// [`HOLD_REMIND_EVERY`] it repeats the ERROR; when [`HoldRetry`] says, it
/// records a `hold_retry` and starts the agent once (its pidfile, polled by
/// the caller, ends the hold).
async fn hold_supervision(
    why: &'static str,
    backend: &RespawnBackend,
    holds: &std::path::Path,
    agent_pid: u32,
    started: Instant,
    (retry, refused): (&mut HoldRetry, &mut Option<String>),
    bpffs_root: &std::path::Path,
) -> std::convert::Infallible {
    let mut tick = ping_ticker(HOLD_STATUS_EVERY);
    tick.tick().await; // the first fires at once
    let mut next_retry = started + retry.next_wait();
    let mut reminders = 0u64;
    loop {
        tick.tick().await;
        let now = Instant::now();
        let held_for = now.saturating_duration_since(started);
        if now >= next_retry {
            retry.record();
            let attempt = retry.retries();
            error!(
                target: "watchdog.tamper",
                why,
                attempt,
                held_for_secs = held_for.as_secs(),
                "hold retry: starting the agent once more"
            );
            let record = nn_proto::watchdog_hold::HoldRecord {
                at: unix_now(),
                agent_pid,
                reason: nn_proto::watchdog_hold::REASON_HOLD_RETRY.to_string(),
                detail: format!(
                    "holding ({why}) for {} s; retry {attempt} starts the agent through {}",
                    held_for.as_secs(),
                    backend.describe()
                ),
                unit_state: None,
            };
            if let Err(e) = record_hold(holds, &record) {
                warn!(target: "watchdog.tamper", error = %e, "could not record the hold retry");
            }
            // The review of #582 (F2 d): a retry is a start too — judged
            // first, skipped (and recorded) while the host stays changed.
            // The re-check of #582 (N2): inside a signed window it is not
            // skipped; the reference moves (signed) once the agent is back.
            let in_window = antitamper_bpf::window_open(bpffs_root).unwrap_or(false);
            let host = tokio::task::spawn_blocking(move || {
                northnarrow_watchdog::respawn_gate::judge_now_keeping(in_window)
            })
            .await
            .unwrap_or_else(|e| {
                let found = format!("not judged: {e}");
                northnarrow_watchdog::respawn_gate::Verdict {
                    hold: None,
                    detail: format!("the host before the start {found}"),
                    found,
                }
            });
            // the review of #669 (P2-2): the gate's refusal the hold
            // stands on, as this retry judged it
            refused.clone_from(&host.hold);
            if let Some(why) = host.hold {
                error!(target: "watchdog.tamper", attempt, why = %why, "hold retry skipped: the host changed during the vacancy");
                let skipped = nn_proto::watchdog_hold::HoldRecord {
                    at: unix_now(),
                    agent_pid,
                    reason: nn_proto::watchdog_hold::REASON_RESPAWN_HELD.to_string(),
                    detail: format!("retry {attempt} skipped: {why}"),
                    unit_state: None,
                };
                if let Err(e) = record_hold(holds, &skipped) {
                    warn!(target: "watchdog.tamper", error = %e, "could not record the skipped retry");
                }
            } else if let Err(e) = respawn_agent_off_runtime(backend).await {
                error!(target: "watchdog.respawn", attempt, error = %e, "hold retry: the start failed");
            }
            next_retry = now + retry.next_wait();
        }
        let due = held_for.as_secs() / HOLD_REMIND_EVERY.as_secs().max(1);
        if due > reminders {
            reminders = due;
            error!(
                target: "watchdog.tamper",
                why,
                held_for_secs = held_for.as_secs(),
                "watchdog STILL HOLDING: the agent is not running"
            );
        }
        sd_notify_status(&hold_status_line(
            why,
            held_for,
            next_retry.saturating_duration_since(now),
        ));
    }
}

/// Sleep `delay`, but bail early if SIGTERM/SIGINT fires —
/// returns Some(name) on signal, None on natural sleep
/// completion. Without this an operator-issued
/// `systemctl stop northnarrow-watchdog` while we're backing
/// off for 800 ms could miss the signal.
async fn sleep_or_signal(
    delay: Duration,
    sigint: &mut Signal,
    sigterm: &mut Signal,
) -> Option<&'static str> {
    tokio::select! {
        _ = tokio::time::sleep(delay) => None,
        _ = sigint.recv() => Some("SIGINT"),
        _ = sigterm.recv() => Some("SIGTERM"),
    }
}

/// W5 STATUS-ping loop. Runs as a parallel tokio task spawned
/// at boot; pings the agent's admin socket every
/// `STATUS_PING_INTERVAL` (30 s), tracks consecutive timeouts
/// via `StatusPingTracker`, and on `StuckDetected` (two-in-a-row)
/// sends a single message on `stuck_tx` to wake the main loop's
/// recovery arm.
///
/// On send failure (the main loop has exited and dropped the
/// receiver), this loop exits cleanly — there's no point in
/// continuing to ping when nobody is listening.
///
/// After signalling Stuck, the tracker is reset so the next
/// respawned agent gets a fresh ping budget. If the new agent
/// never comes up, the next cycle of timeouts will trigger
/// another stuck signal — but in practice the W4 restart loop
/// will hit its 5-in-60s ceiling first and break out, dropping
/// the channel and stopping this task.
///
/// External audit WDG-007 (NN-AUD-358): the ping must be answered by the
/// agent watched (its pid), and an admin socket that leaves the path after
/// the agent answered is reported at `holds` (signed by the agent) and,
/// [`northnarrow_watchdog::STATUS_PING_VANISHED_STUCK_AFTER`] pings in a
/// row, recovered like a hang. Nothing is pinged while no agent runs.
async fn run_ping_loop(
    socket_path: PathBuf,
    holds: PathBuf,
    stuck_tx: tokio::sync::mpsc::Sender<(u32, String)>,
    mut agent: tokio::sync::watch::Receiver<Option<u32>>,
) {
    // External audit WDG-009: `Delay`, so a stall never fires two pings
    // back to back.
    let mut tick = ping_ticker(STATUS_PING_INTERVAL);
    // `interval()` fires immediately on first tick — skip that
    // so the watchdog isn't immediately pinging the agent
    // mid-boot (before the agent's admin socket is even bound).
    tick.tick().await;

    let mut tracker = StatusPingTracker::new();
    let mut watching = *agent.borrow_and_update();
    // Lab PR 216: whether to ask this agent for its loop progress (an agent
    // older than the request is asked once).
    let mut ask_progress = true;
    // Lab PR 216: a stuck signal was sent for this agent; its next healthy
    // answer clears the DEGRADED line a failed recovery leaves.
    let mut signalled = false;
    // Lot 353: since when the pings fail, and the last failure's words
    let mut failing_since: Option<std::time::Instant> = None;
    let mut last_failure = String::new();
    // Lot 353 (the review of #563, F1): the agent's signed records failing
    let mut signing = northnarrow_watchdog::SigningWatch::default();
    loop {
        tick.tick().await;
        // External audit WDG-002: timeouts against the previous agent do
        // not count toward the new one (WDG-007: nor its answers).
        let current = *agent.borrow_and_update();
        if current != watching {
            tracker.reset();
            signing.reset();
            failing_since = None;
            watching = current;
            ask_progress = true;
            signalled = false;
        }
        let Some(agent_pid) = watching else {
            continue;
        };
        let outcome = match ping_agent(
            &socket_path,
            STATUS_PING_TIMEOUT,
            Some(agent_pid),
            ask_progress,
        )
        .await
        {
            Ok(progress) => {
                failing_since = None;
                if ask_progress && progress == LoopProgress::Unreported {
                    info!(
                        target: "watchdog.status_ping",
                        agent_pid,
                        "the agent does not report its event loop's progress (older than \
                         lab PR 216) — its STATUS answer alone counts"
                    );
                    ask_progress = false;
                }
                if let Some(rec) = signing.observe(&progress, agent_pid, unix_now()) {
                    error!(
                        target: "watchdog.tamper",
                        agent_pid,
                        detail = %rec.detail,
                        "the agent's SIGNED RECORDS FAIL — its evidence is not written (a mount \
                         over a path it writes, a full disk?); recorded for the next agent to sign"
                    );
                    if let Err(e) = record_hold(&holds, &rec) {
                        warn!(
                            target: "watchdog.tamper",
                            error = %e,
                            path = %holds.display(),
                            "could not record the agent's failing signed records"
                        );
                    }
                }
                tracker.record_answer(progress)
            }
            Err(e) => {
                failing_since.get_or_insert_with(std::time::Instant::now);
                last_failure = format!("{e:#}");
                match classify_ping_error(&e) {
                    PingFailure::SocketAbsent => tracker.record_socket_absent(),
                    PingFailure::NotTheAgent => {
                        warn!(
                            target: "watchdog.tamper",
                            error = %e,
                            socket = %socket_path.display(),
                            agent_pid,
                            "a process that is not the agent serves the admin socket — not \
                             counted as an answer"
                        );
                        tracker.record_socket_absent()
                    }
                    PingFailure::Unresponsive => {
                        warn!(
                            target: "watchdog.status_ping",
                            error = %e,
                            socket = %socket_path.display(),
                            consecutive = tracker.consecutive_timeouts(),
                            "STATUS ping failed"
                        );
                        tracker.record_timeout()
                    }
                }
            }
        };
        match outcome {
            PingOutcome::Ok => {
                if std::mem::take(&mut signalled) {
                    info!(
                        target: "watchdog.status_ping",
                        agent_pid,
                        "the agent answers again, its event loop moving"
                    );
                    sd_notify_status(&format!("supervising agent pid {agent_pid}"));
                }
            }
            PingOutcome::TimeoutOnce => {}
            PingOutcome::LoopStalled {
                consecutive,
                since_last_ms,
            } => {
                warn!(
                    target: "watchdog.status_ping",
                    agent_pid,
                    consecutive,
                    since_last_ms,
                    "the agent answered, but its event loop made no round since the last ping"
                );
            }
            PingOutcome::LoopStuck {
                pings,
                since_last_ms,
            } => {
                // Lab PR 216 (static review C-44 / TD-08): the socket
                // answers, the loop does not move — a hang all the same.
                error!(
                    target: "watchdog.tamper",
                    agent_pid,
                    pings,
                    since_last_ms,
                    "the agent's event loop stands still while its admin socket answers — \
                     signalling the main loop for stuck recovery"
                );
                let stalled =
                    event_loop_stalled_record(agent_pid, pings, since_last_ms, unix_now());
                if let Err(e) = record_hold(&holds, &stalled) {
                    warn!(target: "watchdog.tamper", error = %e, "could not record the stalled event loop");
                }
                // Lot 353: the recovery's SIGINT named for the agent
                let why = stalled.detail.clone();
                leave_marker(&holds, agent_pid, &why);
                tracker.reset();
                failing_since = None;
                signalled = true;
                if stuck_tx.send((agent_pid, why)).await.is_err() {
                    info!(
                        target: "watchdog.status_ping",
                        "main loop dropped stuck channel; ping task exiting"
                    );
                    return;
                }
            }
            PingOutcome::SocketAbsent { consecutive } => {
                // Not a hang: never feed stuck recovery (it would SIGINT
                // a healthy-but-misconfigured agent every 30 s forever).
                if consecutive >= STATUS_PING_ABSENT_ERROR_AFTER {
                    error!(
                        target: "watchdog.status_ping",
                        socket = %socket_path.display(),
                        consecutive,
                        "admin socket has NEVER come up — agent misconfigured (combat-rules.v4 / \
                         admin.pub missing?), NOT treating as stuck; nn-admin will not work"
                    );
                } else {
                    warn!(
                        target: "watchdog.status_ping",
                        socket = %socket_path.display(),
                        consecutive,
                        "admin socket absent — the agent has not answered yet; not counted as stuck"
                    );
                }
            }
            PingOutcome::SocketVanished { consecutive } => {
                if consecutive == STATUS_PING_VANISHED_TAMPER_AFTER {
                    socket_vanished(&holds, &socket_path, agent_pid, consecutive);
                } else {
                    warn!(
                        target: "watchdog.status_ping",
                        socket = %socket_path.display(),
                        agent_pid,
                        consecutive,
                        "the agent's admin socket is gone after it answered — waiting for the \
                         agent to bind it again"
                    );
                }
            }
            PingOutcome::StuckDetected => {
                warn!(
                    target: "watchdog.status_ping",
                    consecutive_timeouts = tracker.consecutive_timeouts(),
                    agent_pid,
                    "STATUS ping threshold tripped (timeouts, or the admin socket gone after \
                     the agent answered) — signalling main loop for stuck recovery"
                );
                // Lot 353 (pre-alpha Phase 3, X6): which ping failed and for
                // how long — a hold record the agent signs, and the marker
                // that names the recovery's SIGINT (`stuck_unresponsive`)
                let why = unanswered_pings(
                    u32::from(tracker.consecutive_timeouts()).max(1),
                    failing_since.map_or(0, |t| t.elapsed().as_secs()),
                    &last_failure,
                );
                if let Err(e) = record_hold(
                    &holds,
                    &stuck_unresponsive_record(agent_pid, &why, unix_now()),
                ) {
                    warn!(target: "watchdog.tamper", error = %e, "could not record the stuck recovery");
                }
                leave_marker(&holds, agent_pid, &why);
                tracker.reset();
                failing_since = None;
                signalled = true;
                if stuck_tx.send((agent_pid, why)).await.is_err() {
                    // Main loop has dropped the receiver. Exit
                    // cleanly — no listener.
                    info!(
                        target: "watchdog.status_ping",
                        "main loop dropped stuck channel; ping task exiting"
                    );
                    return;
                }
            }
        }
    }
}

/// Lot 353 (pre-alpha Phase 3, X6): the stuck marker that names the
/// recovery's SIGINT for the agent (`why`: what failed), next to the hold
/// records — a WARN when it cannot be left (the stop is then `sigint`, the
/// hold record still names the recovery).
fn leave_marker(holds: &std::path::Path, agent_pid: u32, why: &str) {
    let path = stuck_marker_path(holds);
    if let Err(e) = leave_stuck_marker(
        &path,
        &stuck_unresponsive_record(agent_pid, why, unix_now()),
    ) {
        warn!(
            target: "watchdog.tamper",
            error = %e,
            path = %path.display(),
            "could not leave the stuck marker — the agent's stop will not name the recovery"
        );
    }
}

/// Lot 353 (pre-alpha Phase 3, X6): `n` stuck recoveries within the window
/// — an ERROR, `DEGRADED` in `systemctl status`, and a hold record the
/// agent signs High (`agent_restart_loop`) and keeps as a degradation of
/// its status.
fn restart_loop_tripped(cli: &Cli, agent_pid: u32, n: usize, last: &str) {
    error!(
        target: "watchdog.tamper",
        agent_pid,
        recoveries = n,
        last,
        "the agent is in a restart loop: stuck recoveries again and again (a mount over a path \
         it reads, a starved host?) — it is blind meanwhile"
    );
    sd_notify_status(&format!(
        "DEGRADED: {n} stuck recoveries of the agent within {} min (a restart loop)",
        nn_proto::watchdog_hold::RESTART_LOOP_WINDOW_SECS / 60
    ));
    let path = hold_record_path(&cli.shutdown_marker);
    if let Err(e) = record_hold(&path, &restart_loop_record(agent_pid, n, last, unix_now())) {
        warn!(
            target: "watchdog.tamper",
            error = %e,
            path = %path.display(),
            "could not record the restart loop for the agent's audit chain"
        );
    }
}

/// External audit WDG-007: the agent's admin socket stayed away after the
/// agent answered (removed, replaced, or served by another process) — an
/// ERROR on `watchdog.tamper` and a record the agent signs
/// (`admin_socket_vanished`); a frozen agent signs it after its recovery.
fn socket_vanished(holds: &std::path::Path, socket: &std::path::Path, agent_pid: u32, pings: u32) {
    // Lot 297 (external bug hunt BUG81): the pings counted are those since
    // the agent's last answer — a timeout between them (the socket back,
    // nothing answering) does not start the count over.
    let secs = STATUS_PING_INTERVAL.as_secs() * u64::from(pings.saturating_sub(1));
    error!(
        target: "watchdog.tamper",
        socket = %socket.display(),
        agent_pid,
        pings,
        "the agent's admin socket was missing on {pings} STATUS pings since the agent last \
         answered, the first at least {secs} s ago — removed or replaced while the agent runs, \
         and not bound again (agent frozen or stuck?); stuck recovery follows if it stays away"
    );
    let record = nn_proto::watchdog_hold::HoldRecord {
        at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        agent_pid,
        reason: nn_proto::watchdog_hold::REASON_ADMIN_SOCKET_VANISHED.to_string(),
        detail: format!(
            "{}: nothing that is the agent was there on {pings} STATUS pings since it last \
             answered (the first at least {secs} s before)",
            socket.display()
        ),
        unit_state: None,
    };
    if let Err(e) = record_hold(holds, &record) {
        warn!(
            target: "watchdog.tamper",
            error = %e,
            path = %holds.display(),
            "could not record the vanished admin socket for the agent's audit chain"
        );
    }
}

// The `IntoRawFd` import is kept for forward-compat with W4's
// AgentGuard pattern (it'll consume + re-wrap raw fds for child
// process inheritance during agent respawn).
#[allow(
    dead_code,
    reason = "IntoRawFd is used by W4's respawn path; kept in scope here for forward-compat"
)]
fn _trait_anchor() {
    let _: fn(OwnedFd) -> i32 = |fd| fd.into_raw_fd();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A watchdog's CLI with its witness, holds and pins under `t` (the
    /// witness's directory not made: its open refused).
    fn witness_cli(t: &std::path::Path) -> Cli {
        let arg = |flag: &str, p: &std::path::Path| [flag.into(), p.as_os_str().to_os_string()];
        let mut argv = vec![std::ffi::OsString::from("northnarrow-watchdog")];
        argv.extend(arg("--witness-dir", &t.join("witness")));
        argv.extend(arg("--shutdown-marker", &t.join("marker")));
        argv.extend(arg("--bpffs-root", &t.join("bpf")));
        Cli::try_parse_from(argv).unwrap()
    }

    /// How many `witness_unavailable` the watchdog of `cli` recorded.
    fn unavailable_recorded(cli: &Cli) -> usize {
        std::fs::read_to_string(hold_record_path(&cli.shutdown_marker))
            .unwrap_or_default()
            .matches(nn_proto::watchdog_hold::REASON_WITNESS_UNAVAILABLE)
            .count()
    }

    /// A witness refused at a start inside a signed window (`record` false)
    /// is tried again at each witness tick: a refusal ended by the first
    /// tick is never recorded; one still there is recorded once
    /// (`witness_unavailable`, High), and the witness opens once it can.
    #[tokio::test(flavor = "current_thread")]
    async fn a_witness_refused_at_the_start_is_opened_again_and_recorded_once() {
        let t = tempfile::tempdir().unwrap();
        let cli = witness_cli(t.path());
        let recorded = || unavailable_recorded(&cli);
        let me = std::process::id();
        let (mut w, mut said) = (open_witness(&cli, me, "", false), false);
        assert!(w.is_none());
        assert_eq!(recorded(), 0, "not recorded at the start");
        reopen_witness(&cli, me, "", &mut w, &mut said).await;
        assert_eq!(recorded(), 1, "recorded at the first tick");
        reopen_witness(&cli, me, "", &mut w, &mut said).await;
        assert!(w.is_none());
        assert_eq!(recorded(), 1, "recorded once");
        std::fs::create_dir(&cli.witness_dir).unwrap();
        reopen_witness(&cli, me, "", &mut w, &mut said).await;
        assert!(w.is_some(), "opened once it can be");
        // a refusal ended by the first tick
        let (mut w, mut said) = (None, false);
        reopen_witness(&cli, me, "", &mut w, &mut said).await;
        assert!(w.is_some());
        assert_eq!(recorded(), 1, "nothing more recorded");
    }

    /// Outside a signed window (here no window can be read) a witness
    /// refused at the start is recorded at once; the ticks still try it
    /// again, recording nothing more.
    #[tokio::test(flavor = "current_thread")]
    async fn a_witness_refused_outside_a_window_is_recorded_at_the_start() {
        let t = tempfile::tempdir().unwrap();
        let cli = witness_cli(t.path());
        let me = std::process::id();
        let (mut w, mut said) = start_witness(&cli, me, "");
        assert!(w.is_none());
        assert_eq!(unavailable_recorded(&cli), 1, "recorded at the start");
        reopen_witness(&cli, me, "", &mut w, &mut said).await;
        assert_eq!(unavailable_recorded(&cli), 1, "recorded once");
        std::fs::create_dir(&cli.witness_dir).unwrap();
        reopen_witness(&cli, me, "", &mut w, &mut said).await;
        assert!(w.is_some(), "opened once it can be");
    }

    /// External audit WDG-009: a witness tick's open waiting on an upgrade's
    /// handover leaves the runtime's one thread free — a timer (the STATUS
    /// ping's) keeps its time meanwhile.
    #[tokio::test(flavor = "current_thread")]
    async fn a_stalled_witness_reopen_does_not_hold_the_runtime_s_timers() {
        let t = tempfile::tempdir().unwrap();
        let cli = witness_cli(t.path());
        std::fs::create_dir(antitamper_bpf::handover_dir(&cli.bpffs_root).unwrap()).unwrap();
        let dir = cli.witness_dir.clone();
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            std::fs::create_dir(dir).unwrap();
        });
        let ticks = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counter = ticks.clone();
        let timer = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        let (mut w, mut said) = (None, true);
        reopen_witness(&cli, std::process::id(), "", &mut w, &mut said).await;
        let seen = ticks.load(std::sync::atomic::Ordering::Relaxed);
        timer.abort();
        late.join().unwrap();
        assert!(w.is_some(), "opened once its directory was made");
        assert!(seen >= 10, "only {seen} timer ticks while the open waited");
    }

    /// Lot 2.0: a stop signal that ends the restart loop outside a window
    /// (no grant readable here) and outside the host's shutdown (this
    /// test's PID 1 is no `systemd-shutdown`) is the watchdog's failure of
    /// its own, never the clean stop (exit 0) systemd keeps down.
    #[test]
    fn an_unrequested_stop_signal_is_a_failure_systemd_restarts() {
        assert!(!antitamper_bpf::stop_signal::host_shutdown());
        let none = std::path::Path::new("/nonexistent/nn-lot-2.0-pins");
        for name in ["SIGTERM", "SIGINT"] {
            let f = unrequested_stop(none, name, 4242).expect("a failure");
            assert_eq!(f.reason, ExitReason::UnrequestedSignal, "{name}");
            assert_ne!(f.reason.code(), 0);
            assert_eq!(f.agent_pid, 4242);
            let e = format!("{:#}", f.error);
            assert!(e.contains(name), "{e}");
            assert!(e.contains("no signed trusted-installer window"), "{e}");
            let rec = exit_record(&f, 1);
            assert_eq!(rec.reason, nn_proto::watchdog_hold::REASON_UNREQUESTED_STOP);
        }
    }
}
