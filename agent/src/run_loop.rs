//! The event loop (Wave 4 restructure, R11a, lab PR 261: from `main.rs`):
//! the sensors' events through the pipeline, the telemetry tasks' liveness,
//! the signals and the admin shutdown; the lab builds' triggers.
//!
//! R12b (lab PR 269, plan §3.4): the decision runs on a thread of its own,
//! `nn-decision` ([`decision_loop`]) — it takes each event from the bus
//! (blocked, not awaiting), judges it ([`process_event`], no `await`) and
//! counts its delay; this task keeps the rest: the signals, the admin
//! shutdown, the telemetry tasks' liveness (SNS-001), the lab triggers.
//! Either end ends the other: a stop here stops the thread, the bus closed
//! (or the thread's end) stops the loop here; the thread is joined before
//! the bus is stopped and the stop reported.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use northnarrow_agent::correlation::CorrelationBuffer;
use northnarrow_agent::decision::RuleEngine;
use northnarrow_agent::posture::PostureMachine;
use northnarrow_agent::response::Executor;
use northnarrow_agent::sensors::SensorMultiplexer;
use northnarrow_agent::sensors::bus::{BusReceiver, Recv};
use tracing::{error, info, warn};

use crate::boot::cli::Cli;
use crate::boot::evidence::{AuditHandle, attest_degraded_at};
use crate::boot::posture::Combat;
use crate::boot::ready::Armed;
use crate::boot::tasks::Signals;
use crate::pipeline::dispatch::{Dispatcher, STOP_WAIT};
use crate::pipeline::pid1_is_systemd_shutdown;
use crate::pipeline::process_event::process_event;
use crate::pipeline::slow::SlowWork;
use crate::stop_deadline::{StopDeadline, audit_note};

/// Why the event loop ended (the signed `agent_stop`), and when it began.
pub(crate) struct Stopped {
    pub(crate) stop_reason: &'static str,
    pub(crate) loop_started: Instant,
}

/// What the decision thread judges with (the event loop's handles).
struct Pipeline<'a> {
    engine: &'a RuleEngine,
    executor: &'a Executor,
    correlation: &'a CorrelationBuffer,
    posture: &'a PostureMachine,
    combat: &'a Combat,
    canary_detector: &'a Option<Arc<northnarrow_agent::canary::detector::Detector>>,
    detection_sink: &'a Option<northnarrow_agent::detection_store::DetectionSink>,
    telemetry_probe: &'a Option<northnarrow_agent::telemetry_probe::TelemetryProbe>,
    expected_denial: &'a northnarrow_agent::boot::deny_selftest::ExpectedDenial,
    /// R12c (lab PR 270): where the decisions' responses go.
    dispatcher: &'a Dispatcher,
    /// R12c (lab PR 270): where the ransomware tracker's I/O runs.
    slow: &'a SlowWork,
}

/// R12b: between the event loop and its decision thread.
#[derive(Default)]
struct DecisionControl {
    /// The loop stops: the thread ends at its next turn.
    stop: AtomicBool,
    /// The thread ended (the bus closed, or a panic): the loop stops.
    ended: tokio::sync::Notify,
    /// `debug-trigger` builds: the seconds the decision is to stand still
    /// (lab PR 216's `debug-stall-loop`, read by the loop's check).
    #[cfg(feature = "debug-trigger")]
    stall_secs: std::sync::atomic::AtomicU64,
}

/// Wakes the loop when the decision thread ends, however it ends.
struct Ended<'a>(&'a DecisionControl);

impl Drop for Ended<'_> {
    fn drop(&mut self) {
        self.0.ended.notify_one();
    }
}

/// How long the decision thread waits for an event before it looks at its
/// stop flag and counts a round of the loop (lab PR 216: the watchdog's
/// progress check).
const DECISION_IDLE: Duration = Duration::from_millis(500);

/// The event loop: every 5 s the telemetry tasks checked (SNS-001); a
/// signal or the admin shutdown ends it. The events are judged on the
/// decision thread ([`decision_loop`]): each offered to the telemetry
/// probe, then [`process_event`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    _armed: Armed,
    // the debug triggers' files sit next to the admin socket
    #[cfg_attr(not(feature = "debug-trigger"), allow(unused_variables))] cli: &Cli,
    sensor: &mut SensorMultiplexer,
    engine: &RuleEngine,
    executor: &Executor,
    correlation: &CorrelationBuffer,
    posture: &PostureMachine,
    combat: &Combat,
    canary_detector: &Option<Arc<northnarrow_agent::canary::detector::Detector>>,
    detection_sink: &Option<northnarrow_agent::detection_store::DetectionSink>,
    audit_log: &AuditHandle,
    telemetry_probe: &Option<northnarrow_agent::telemetry_probe::TelemetryProbe>,
    expected_denial: &northnarrow_agent::boot::deny_selftest::ExpectedDenial,
    dispatcher: &Dispatcher,
    ransom_tracker: &Arc<northnarrow_agent::impact::RansomTracker>,
    signals: &mut Signals,
    capability_manifest: &northnarrow_agent::boot::manifest::SignedManifest,
    stop: &StopDeadline,
) -> Stopped {
    // Why the event loop ended — written as the signed `agent_stop` entry
    // below; a run that never writes it is reported by the next boot.
    let loop_started = std::time::Instant::now();
    // Lot 288 (#125): the stop begins when the loop ends — from then on its
    // deadline runs, its note signed in the audit log if it expires.
    let begin = |reason: &'static str| {
        stop.begin(
            reason,
            audit_note(audit_log.clone(), combat.isolator.clone(), loop_started),
        );
    };
    let Some(mut rx) = sensor.take_receiver() else {
        error!("event bus: no receiver to judge from — stopping");
        begin("sensor_pump_exited");
        return Stopped {
            stop_reason: "sensor_pump_exited",
            loop_started,
        };
    };
    let lineage = sensor.lineage();
    // R12c (lab PR 270): the dispatcher of slow work, waking the decision's
    // wait when a burst is prepared.
    let slow = SlowWork::start(Arc::clone(ransom_tracker), Some(rx.waker()));
    let pipeline = Pipeline {
        engine,
        executor,
        correlation,
        posture,
        combat,
        canary_detector,
        detection_sink,
        telemetry_probe,
        expected_denial,
        dispatcher,
        slow: &slow,
    };
    let rt = tokio::runtime::Handle::current();
    let ctl = DecisionControl::default();
    // The decision thread borrows the event loop's handles: a scoped thread,
    // this task's worker handed to the runtime meanwhile (`block_in_place`);
    // the loop below runs on this thread (`Handle::block_on`).
    let stop_reason = northnarrow_agent::runtime::off_the_runtime(|| {
        std::thread::scope(|s| {
            let decider = std::thread::Builder::new()
                .name("nn-decision".to_string())
                .spawn_scoped(s, || {
                    // R12c-3 (review of #477): the decision thread above the
                    // response workers and the pumps when the CPU is short
                    if let Err(e) = northnarrow_agent::response::renice_this_thread(DECISION_NICE) {
                        warn!(error = %e, "the decision thread keeps the agent's CPU priority");
                    }
                    // R14c (plan §3.1): its capabilities, for good, and its
                    // seccomp filter (no capset, execve, bpf)
                    nn_linux::caps::enter_or_report(nn_linux::caps::Role::Decision);
                    let _ended = Ended(&ctl);
                    let _rt = rt.enter();
                    decision_loop(&mut rx, lineage.as_ref(), &rt, &ctl, &pipeline)
                });
            let decider = match decider {
                Ok(d) => d,
                Err(e) => {
                    error!(error = %e, "the decision thread did not start — stopping");
                    begin("decision_thread_failed");
                    return "decision_thread_failed";
                }
            };
            let reason = rt.block_on(watch_loop(
                cli,
                sensor,
                combat,
                audit_log,
                signals,
                &ctl,
                dispatcher,
                capability_manifest,
            ));
            begin(reason);
            // a scoped thread is joined, however long its turn takes: the
            // deadline bounds this wait (lot 288)
            stop.stage("decision");
            ctl.stop.store(true, Ordering::Release);
            match decider.join() {
                Ok(()) => reason,
                Err(panic) => std::panic::resume_unwind(panic),
            }
        })
    });
    // Lab PR 267 (R12a), review #471 M3: the bus is closed, the events it
    // still held counted in a signed row, and every drop not in a signed
    // row yet signed, before the stop is (a queue's window does not hold
    // it back). R12b: the receiver back from the joined decision thread.
    sensor.restore_receiver(rx);
    // R12c (lab PR 270): the responses decided are run (at most
    // `STOP_WAIT`, lot 288: and what the stop's deadline leaves) or signed
    // as not run before the stop.
    stop.stage("dispatcher");
    off_the_runtime_stop(dispatcher, stop);
    // R12b: the canary trips judged are in their chain before the stop.
    stop.stage("canary");
    if let Some(d) = canary_detector {
        if !d.flush(stop.drain_bound(Duration::from_secs(5))) {
            warn!("canary: trips still queued for their access rows at the stop");
        }
        let (per_canary, unwritten) = d.unwritten();
        if unwritten > 0 {
            warn!(
                unwritten,
                canaries = per_canary.len(),
                "canary: trips whose access rows the full writer's queue did not take (counted, \
                 their events judged)"
            );
        }
    }
    stop.stage("bus");
    // lot M13: the pumps' end waited for within the drain's bound, as the
    // stages before it
    sensor.stop_bus(stop.drain_bound(nn_linux::sensors::pump::STOP_WITHIN));
    Stopped {
        stop_reason,
        loop_started,
    }
}

/// R12b (lab PR 269): the decision thread — each event taken from the bus
/// (the execs it overtook taught to the lineage by the receiver, to the
/// rules here, before it is judged), offered to the telemetry probe, judged
/// ([`process_event`]), its delay counted; a round of the loop counted for
/// the watchdog at least every [`DECISION_IDLE`]. Ends on the loop's stop,
/// or when the bus is closed and empty.
fn decision_loop(
    rx: &mut BusReceiver,
    lineage: Option<&northnarrow_agent::posture::lineage::AuthSessionTracker>,
    rt: &tokio::runtime::Handle,
    ctl: &DecisionControl,
    p: &Pipeline<'_>,
) {
    let Combat {
        ladder,
        host_stopping,
        systemd,
        cow_guard,
        ..
    } = p.combat;
    // One event judged: offered to the telemetry probe (Tappa 10.8: every
    // event before the decision engine; R11c, lab PR 264: the probe the late
    // binding started), then `process_event`. Lot 280c: an event of the
    // sensor self-test is taken there — never the rules, the posture or the
    // detection store.
    let judge = |e: nn_model::Event| {
        if let Some(probe) = p.telemetry_probe {
            if probe.observe(&e) {
                // the probe child's exec, judged by being taken: a hold of
                // the exec quarantine (opt-in) released at once
                drop(northnarrow_agent::execq::SpawnGuard::for_event(&e));
                return;
            }
        }
        process_event(
            p.engine,
            p.executor,
            p.correlation,
            p.posture,
            ladder,
            // Tappa 9.5 K6: detector handle wired in. When the canary
            // subsystem boot failed (missing signing key, registry open
            // error), canary_detector is None and process_event
            // short-circuits to the source event without canary filtering.
            p.canary_detector.as_deref(),
            // Tappa 9.0.a: detection-persistence sink (off the hot path).
            p.detection_sink.as_ref(),
            p.expected_denial,
            host_stopping,
            systemd,
            cow_guard,
            p.dispatcher,
            e,
        );
    };
    loop {
        if ctl.stop.load(Ordering::Acquire) {
            // R12c: the bursts still with the dispatcher of slow work are
            // judged before the thread ends (lot 317, BUG-116: those it
            // prepared on their assessment, the others with their I/O here)
            for x in p.slow.stop() {
                judge(p.slow.primed(x));
            }
            return;
        }
        // R12b: the signals PID 1 relayed that the decision handed to the
        // systemd watch, judged now on its answer (`SystemdSnapshot`).
        for e in systemd.take_answered() {
            judge(e);
        }
        // R12c (lab PR 270): the bursts the dispatcher of slow work
        // prepared — their assessment memoised, then judged.
        for x in p.slow.take_ready() {
            judge(p.slow.primed(x));
        }
        // Lab PR 216: one round of the loop, for the watchdog's progress
        // check — the bus's wait brings a round at least every
        // `DECISION_IDLE` on an idle host, so a count that stands still is
        // a decision thread that does.
        northnarrow_agent::loop_progress::tick();
        #[cfg(feature = "debug-trigger")]
        debug_stall_decision(ctl);
        match rx.recv_blocking(rt, lineage, DECISION_IDLE) {
            Recv::Event(received) => {
                let received = *received;
                // Lab PR 267 (R12a): a tamper event taken ahead of execs
                // still queued brings them; the lineage has learned them,
                // the engine's rules learn them here, so the event is
                // judged on the process tree of every exec that reached the
                // bus before it (they are judged in their own turn, which
                // then changes nothing there).
                for exec in &received.overtaken {
                    p.engine.observe_arrival(exec);
                }
                let e = received.envelope.event;
                // R12c (lab PR 270): a burst whose assessment is not
                // prepared goes to the dispatcher of slow work; it comes
                // back prepared and is judged at a later turn
                let e = if p.slow.tracker().needs_preparing(&e) {
                    match p.slow.defer(e) {
                        Ok(()) => {
                            rx.decided();
                            continue;
                        }
                        // lot 353 (re-check 2 of #563, R2-3): not taken
                        // (full, held, not running) — judged without its
                        // I/O, never the sampler's on this thread
                        Err(e) => p.slow.primed((*e, None)),
                    }
                } else {
                    e
                };
                judge(e);
                // Lab PR 267: the event's latency, queue to decision; R12b:
                // its delay from the record's kernel time (stage 5).
                rx.decided();
            }
            Recv::Idle => {}
            Recv::Closed => {
                warn!("sensor pump exited; shutting down");
                for x in p.slow.stop() {
                    judge(p.slow.primed(x));
                }
                return;
            }
        }
    }
}

/// The event loop's own part: the telemetry tasks' liveness (SNS-001)
/// every 5 s, the lab triggers, the signals, the admin shutdown, the
/// decision thread's end. Returns why it ended.
#[allow(clippy::too_many_arguments)]
async fn watch_loop(
    #[cfg_attr(not(feature = "debug-trigger"), allow(unused_variables))] cli: &Cli,
    sensor: &SensorMultiplexer,
    combat: &Combat,
    audit_log: &AuditHandle,
    signals: &mut Signals,
    ctl: &DecisionControl,
    dispatcher: &Dispatcher,
    capability_manifest: &northnarrow_agent::boot::manifest::SignedManifest,
) -> &'static str {
    let Combat {
        #[cfg(feature = "debug-trigger")]
        debug_guard,
        shutdown_signal,
        ..
    } = combat;
    let Signals {
        sigint,
        sigterm,
        sighup,
        window,
    } = signals;
    // External audit SNS-001: a telemetry task that ended (a dead ring
    // pump, a drain, the open-sensor rule refresher) is checked for here;
    // the bus can never report it.
    let mut pump_check = tokio::time::interval(PUMP_CHECK_PERIOD);
    pump_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = ctl.ended.notified() => {
                // the decision thread ended: the bus closed (every sender
                // gone), or it panicked (the join below rethrows)
                return "sensor_pump_exited";
            }
            _ = pump_check.tick() => {
                #[cfg(feature = "debug-trigger")]
                debug_abort_pump(sensor, &cli.admin_socket);
                #[cfg(feature = "debug-trigger")]
                debug_protected_query(debug_guard, &cli.admin_socket);
                #[cfg(feature = "debug-trigger")]
                debug_stall_loop(&cli.admin_socket, ctl);
                #[cfg(feature = "debug-trigger")]
                debug_crash_mid_action(&cli.admin_socket, dispatcher);
                #[cfg(feature = "debug-trigger")]
                debug_hang_next_action(&cli.admin_socket, dispatcher);
                #[cfg(feature = "debug-trigger")]
                debug_walk_on_workers(&cli.admin_socket);
                #[cfg(feature = "debug-trigger")]
                debug_raise_sigterm(&cli.admin_socket);
                // R12c (lab PR 270): the response dispatcher's thread ended —
                // no response runs (each is answered "not run" and counted);
                // as a dead pump: signed, and the agent stops for a restart.
                if !dispatcher.is_running() {
                    error!("the response dispatcher's thread ended — stopping so the watchdog restarts the agent");
                    attest_degraded_at(
                        audit_log.as_ref(),
                        "response dispatcher exited (responses were not run; the agent stops for a watchdog restart)",
                        false,
                    );
                    return "response_dispatcher_exited";
                }
                let dead = sensor.finished_pumps();
                if !dead.is_empty() {
                    // A blind sensor is not hidden behind a silent restart:
                    // signed `subsystem_degraded` naming the task, signed
                    // `agent_stop` (`sensor_pump_exited`), non-zero exit, and
                    // the watchdog respawns the agent (its ceiling bounds a
                    // pump that dies at every start).
                    let names = dead.join(", ");
                    error!(
                        pumps = %names,
                        "sensor pump exited — its telemetry is lost; stopping so the watchdog restarts the agent"
                    );
                    // R13 (lab PR 271): the sources whose adapter ended, in
                    // a signed revision of the capability manifest
                    capability_manifest.adapters_terminated(&dead);
                    attest_degraded_at(
                        audit_log.as_ref(),
                        &format!(
                            "sensor pump exited: {names} (its telemetry was lost; the agent stops for a watchdog restart)"
                        ),
                        false,
                    );
                    return "sensor_pump_exited";
                }
            }
            _ = sigint.recv() => {
                // Lot 353 (pre-alpha Phase 3, X6): the watchdog's stuck
                // recovery names its SIGINT (a marker it left first) — the
                // stop is then no operator's clean `sigint`
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                if let Some(detail) = nn_linux::self_integrity::take_stuck_marker(
                    std::path::Path::new(nn_proto::watchdog_hold::STUCK_PATH),
                    std::process::id(),
                    now,
                ) {
                    warn!(detail = %detail, "SIGINT from the watchdog's stuck recovery; shutting down");
                    return nn_proto::watchdog_hold::STUCK_STOP_REASON;
                }
                return signal_stop(libc::SIGINT, "sigint", window, audit_log);
            }
            _ = sigterm.recv() => {
                // External audit EBPF-001: PID 1's SIGTERM reaches the agent
                // only inside a signed trusted-installer window or from
                // `systemd-shutdown`, the last stage of a shutdown. Lot 2.0:
                // any other SIGTERM (the kernel's own, a kernel without `bpf`
                // in its LSM chain) is no clean stop.
                if pid1_is_systemd_shutdown() {
                    info!(reason = "system_shutdown", "SIGTERM received; shutting down");
                    return "system_shutdown";
                }
                return signal_stop(libc::SIGTERM, "sigterm", window, audit_log);
            }
            _ = sighup.recv() => {
                return signal_stop(libc::SIGHUP, "sighup", window, audit_log);
            }
            // Tappa 8 A8: admin-authorised graceful shutdown. The
            // dispatcher has already (a) verified the
            // ShutdownRequest quorum, (b) written the on-disk
            // marker the watchdog will honour, and (c) replied
            // Success to the client BEFORE firing this signal.
            // Ending the loop runs the existing shutdown
            // sequence (pid_file removal, admin socket
            // unlink), then main() returns Ok(()) and the
            // process exits 0.
            //
            // Design note (§10.3 step 4): we deliberately do NOT
            // release the COMBAT iptables ruleset here. "Shutdown
            // of the agent is orthogonal to network state" — the
            // operator's intent is to stop the agent, not to
            // declare the threat over. The next agent boot
            // inherits the existing iptables state and reports
            // COMBAT in `status`; the operator clears it with a
            // separate `nn-admin unlock` after restart if they
            // want.
            _ = shutdown_signal.wait() => {
                // Lot 2.3b (D1): a member's controlled stop or restart
                // inside a window per process tree woke the loop: its record
                // is signed, and the watchdog's stand-down written for a stop
                if let Some(reason) = window.take_controlled_stop() {
                    info!(reason, "controlled stop asked by a member of the open window; shutting down");
                    return reason;
                }
                info!(
                    target: "admin.shutdown",
                    "admin-authorised shutdown signal received; \
                     beginning graceful exit (COMBAT state preserved \
                     across restart per design §10.3 step 4)"
                );
                return "admin_shutdown";
            }
        }
    }
}

/// Lot 2.0: the stop reason of the stop signal `signo` — `clean` when it
/// was a requested stop (the host's shutdown, a signed trusted-installer
/// window in force at its delivery: the agent's own window, or the
/// kernel's grant at the signal's time), else
/// [`nn_proto::watchdog_hold::UNREQUESTED_STOP_REASON`], a failure the
/// watchdog (or systemd, through the watchdog's unit) restarts, signed High
/// first with the signal and its sender as the kernel delivered them.
fn signal_stop(
    signo: i32,
    clean: &'static str,
    window: &northnarrow_agent::anti_tamper::trusted_installer::TrustedInstallerOverride,
    audit_log: &AuditHandle,
) -> &'static str {
    use antitamper_bpf::stop_signal;
    let sender = stop_signal::last(signo);
    let at = sender.map_or_else(antitamper_bpf::monotonic_ns, |s| s.at_ns);
    let in_window = window.is_window_open()
        || window
            .bpffs_root()
            .is_some_and(|root| stop_signal::window_in_force(root, at));
    let stop = stop_signal::judge(stop_signal::host_shutdown(), in_window);
    let reason = stop_reason_of(stop, clean);
    let what = sender.map_or_else(
        || {
            format!(
                "{} (its sender not recorded)",
                stop_signal::signal_name(signo)
            )
        },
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
        info!(reason, sender = %what, ?stop, "stop signal received; shutting down");
    } else {
        error!(
            reason,
            sender = %what,
            "a stop signal the agent did not request (no signed window in force, not the host's \
             shutdown) — stopping as a failure, for a restart"
        );
        northnarrow_agent::self_integrity::report_event(
            audit_log.as_ref(),
            &northnarrow_agent::self_integrity::Finding {
                kind: northnarrow_agent::self_integrity::UNREQUESTED_STOP,
                detail: format!(
                    "the agent (pid {}) was stopped by a signal it did not request: {what}; no \
                     signed trusted-installer window was in force and the host was not shutting \
                     down — not a clean stop: it exits for a restart",
                    std::process::id()
                ),
            },
        );
    }
    reason
}

/// Lot 2.0: the stop reason of a stop signal judged `stop` (`clean`: the
/// requested one's).
fn stop_reason_of(stop: antitamper_bpf::stop_signal::Stop, clean: &'static str) -> &'static str {
    if stop.requested() {
        clean
    } else {
        nn_proto::watchdog_hold::UNREQUESTED_STOP_REASON
    }
}

/// R12c (lab PR 270): the dispatcher's stop waits (at most `STOP_WAIT`)
/// for the responses still queued — off the runtime's worker. Lot 288:
/// every wait of it ended by the stop's deadline too.
fn off_the_runtime_stop(dispatcher: &Dispatcher, stop: &StopDeadline) {
    northnarrow_agent::runtime::off_the_runtime(|| {
        dispatcher.stop_by(STOP_WAIT, stop.drain_until())
    });
}

/// `debug-trigger` builds only: a file `debug-crash-mid-action` next to the
/// admin socket makes the agent abort after its next response's action and
/// before its outcome row (R12c, lab PR 270: the lab's crash between intent
/// and outcome — the next start must report the intent as interrupted).
#[cfg(feature = "debug-trigger")]
fn debug_crash_mid_action(admin_socket: &std::path::Path, dispatcher: &Dispatcher) {
    if !debug_trigger(admin_socket, "debug-crash-mid-action") {
        return;
    }
    warn!("debug-trigger: the agent aborts after its next action, before the outcome row");
    dispatcher.crash_after_next_action();
}

/// `debug-trigger` builds only: whether the trigger file `name` is next to
/// the admin socket (taken: removed).
#[cfg(feature = "debug-trigger")]
fn debug_trigger(admin_socket: &std::path::Path, name: &str) -> bool {
    let Some(dir) = admin_socket.parent() else {
        return false;
    };
    let trigger = dir.join(name);
    if antitamper_bpf::kernel_roots::symlink_metadata(&trigger).is_err() {
        return false;
    }
    let _ = std::fs::remove_file(&trigger);
    true
}

/// `debug-trigger` builds only: a file `debug-hang-next-action` next to the
/// admin socket makes the next response's action hang past the stall bound
/// before it acts (R12c-3, lab PR 270: the stall watch signs it, a spare
/// worker takes the other responses).
#[cfg(feature = "debug-trigger")]
fn debug_hang_next_action(admin_socket: &std::path::Path, dispatcher: &Dispatcher) {
    if !debug_trigger(admin_socket, "debug-hang-next-action") {
        return;
    }
    warn!("debug-trigger: the next response's action hangs past the stall bound");
    dispatcher.hang_next_action();
}

/// `debug-trigger` builds only (lot 2.0): a file `debug-raise-sigterm` next
/// to the admin socket makes the agent send itself a SIGTERM — a stop signal
/// the `task_kill` hook lets through (a process's own), outside any window:
/// the lab's check that a stop nobody requested is signed and restarted.
#[cfg(feature = "debug-trigger")]
fn debug_raise_sigterm(admin_socket: &std::path::Path) {
    if !debug_trigger(admin_socket, "debug-raise-sigterm") {
        return;
    }
    warn!("debug-trigger: the agent sends itself a SIGTERM");
    // SAFETY: a signal to this process; its SIGTERM is handled.
    let _ = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
}

/// `debug-trigger` builds only: a file `debug-walk-on-workers` next to the
/// admin socket, holding a path, has every runtime worker walk that path by
/// itself (`std::fs::metadata`, no anchored root, no deadline) — rc2's
/// failure (lot 353, pre-alpha Phase 3 X6): a FUSE there that never answers
/// holds the workers, the admin socket stops answering, and the lab sees the
/// watchdog's stuck recovery name its cause, a SIGKILL that cannot end the
/// agent, and the abort of that FUSE's connection.
#[cfg(feature = "debug-trigger")]
fn debug_walk_on_workers(admin_socket: &std::path::Path) {
    let Some(dir) = admin_socket.parent() else {
        return;
    };
    let trigger = dir.join("debug-walk-on-workers");
    let Ok(text) = antitamper_bpf::kernel_roots::read_to_string(&trigger) else {
        return;
    };
    let _ = std::fs::remove_file(&trigger);
    let path = std::path::PathBuf::from(text.trim());
    let workers = antitamper_bpf::kernel_roots::available_parallelism();
    warn!(path = %path.display(), workers, "debug-trigger: every runtime worker walks the path by itself");
    for _ in 0..workers {
        let p = path.clone();
        tokio::spawn(async move {
            let _ = std::fs::metadata(&p);
        });
    }
}

/// R12c-3 (review of #477): the decision thread's nice value, below the
/// agent's own by this much (a higher CPU priority).
const DECISION_NICE: i32 = -5;

/// External audit SNS-001: how often the main loop checks that every
/// telemetry task still runs.
const PUMP_CHECK_PERIOD: Duration = Duration::from_secs(5);

/// `debug-trigger` builds only: a file `debug-protected-query` next to the
/// admin socket, holding PIDs, is answered with one WARN per PID — what the
/// COMBAT guard decides for it, and what `/proc/<pid>/exe` gave. Lab check
/// of CMB-022 (lab PR 181): with `CAP_SYS_PTRACE` removed, sshd and the
/// watchdog spared by their uid-0 unit, a session's root process not.
#[cfg(feature = "debug-trigger")]
fn debug_protected_query(
    guard: &dyn northnarrow_agent::combat::ProtectedProcs,
    admin_socket: &std::path::Path,
) {
    let Some(dir) = admin_socket.parent() else {
        return;
    };
    let trigger = dir.join("debug-protected-query");
    let Ok(text) = antitamper_bpf::kernel_roots::read_to_string(&trigger) else {
        return;
    };
    let _ = std::fs::remove_file(&trigger);
    for pid in text
        .split_whitespace()
        .filter_map(|p| p.parse::<u32>().ok())
        .take(64)
    {
        let exe = match antitamper_bpf::kernel_roots::read_link(format!("/proc/{pid}/exe")) {
            Ok(p) => p.display().to_string(),
            Err(e) => format!("unreadable ({e})"),
        };
        warn!(
            pid,
            exe = %nn_model::log_escape::Escaped(&exe),
            spared = guard.protected_reason(pid).map_or("no", |r| r.as_str()),
            "debug-trigger: COMBAT guard query (lab test of CMB-022)"
        );
    }
}

/// `debug-trigger` builds only: a file `debug-stall-loop` next to the admin
/// socket, holding a number of seconds (at most 600), makes the decision
/// thread stand still that long (R12b: the decision's own thread; the
/// event loop and the admin socket keep answering). Lab check of lab PR
/// 216: the watchdog must see the loop stand still (`event_loop_stalled`)
/// and recover the agent; EXP-13b's stalled loop.
#[cfg(feature = "debug-trigger")]
fn debug_stall_loop(admin_socket: &std::path::Path, ctl: &DecisionControl) {
    let Some(dir) = admin_socket.parent() else {
        return;
    };
    let trigger = dir.join("debug-stall-loop");
    let Ok(text) = antitamper_bpf::kernel_roots::read_to_string(&trigger) else {
        return;
    };
    let _ = std::fs::remove_file(&trigger);
    let secs = text.trim().parse::<u64>().unwrap_or(0).min(600);
    ctl.stall_secs.store(secs, Ordering::Release);
}

/// `debug-trigger` builds only: the decision thread stands still the
/// seconds `debug-stall-loop` asked for (lab PR 216's check, EXP-13b).
#[cfg(feature = "debug-trigger")]
fn debug_stall_decision(ctl: &DecisionControl) {
    let secs = ctl.stall_secs.swap(0, Ordering::AcqRel);
    if secs > 0 {
        warn!(
            secs,
            "debug-trigger: the decision thread stalls on request (lab test of lab PR 216)"
        );
        std::thread::sleep(Duration::from_secs(secs));
    }
}

/// `debug-trigger` builds only: a file `debug-abort-pump` next to the admin
/// socket, holding a pump label (`fs_protect`), aborts that pump; the next
/// liveness check then stops the agent. Lab check of SNS-001 without a
/// way to kill a task from outside the process.
#[cfg(feature = "debug-trigger")]
fn debug_abort_pump(
    sensor: &northnarrow_agent::sensors::SensorMultiplexer,
    admin_socket: &std::path::Path,
) {
    let Some(dir) = admin_socket.parent() else {
        return;
    };
    let trigger = dir.join("debug-abort-pump");
    let Ok(label) = antitamper_bpf::kernel_roots::read_to_string(&trigger) else {
        return;
    };
    let _ = std::fs::remove_file(&trigger);
    let label = label.trim();
    let found = sensor.debug_abort_pump(label);
    warn!(
        pump = label,
        found, "debug-trigger: pump aborted on request (lab test of SNS-001)"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use antitamper_bpf::stop_signal::Stop;

    /// Lot 2.0: a stop signal is a clean stop only when it was requested —
    /// the host's shutdown or a signed window; any other is the failure
    /// reason the heartbeat's verifier and the stop's result take as such.
    #[test]
    fn an_unrequested_stop_signal_is_no_clean_stop() {
        assert_eq!(stop_reason_of(Stop::Window, "sigterm"), "sigterm");
        assert_eq!(stop_reason_of(Stop::HostShutdown, "sighup"), "sighup");
        let r = stop_reason_of(Stop::Unrequested, "sigterm");
        assert_eq!(r, nn_proto::watchdog_hold::UNREQUESTED_STOP_REASON);
        assert!(!nn_evidence::heartbeat::CLEAN_STOP_REASONS.contains(&r));
        for clean in ["sigterm", "sigint", "sighup"] {
            assert_ne!(stop_reason_of(Stop::Unrequested, clean), clean);
        }
    }

    /// Lot 2.0: the agent's judgement of a stop signal — outside a window
    /// (and outside the host's shutdown: this test's PID 1 is no
    /// `systemd-shutdown`) a failure; with the agent's own signed window
    /// open, the clean reason.
    #[test]
    fn a_stop_signal_is_clean_only_inside_a_window() {
        use northnarrow_agent::anti_tamper::trusted_installer::TrustedInstallerOverride;
        assert!(!antitamper_bpf::stop_signal::host_shutdown());
        let window = TrustedInstallerOverride::inert();
        let none: AuditHandle = None;
        assert_eq!(
            signal_stop(libc::SIGHUP, "sighup", &window, &none),
            nn_proto::watchdog_hold::UNREQUESTED_STOP_REASON
        );
        window.arm(60, Instant::now());
        assert!(window.is_window_open());
        assert_eq!(
            signal_stop(libc::SIGHUP, "sighup", &window, &none),
            "sighup"
        );
        assert_eq!(
            signal_stop(libc::SIGTERM, "sigterm", &window, &none),
            "sigterm"
        );
    }
}
