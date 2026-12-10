//! The agent's stop (Wave 4 restructure, R11a, lab PR 261: from `main.rs`'s
//! `run`).

use anyhow::Result;
use northnarrow_agent::admin_socket;
use tracing::{debug, info, warn};

use crate::boot::cli::Cli;
use crate::boot::evidence::{AnchorHandle, AuditHandle};
use crate::run_loop::Stopped;
use crate::stop_deadline::StopDeadline;

/// The stop: the exec guards release what they hold, the BPF self-check
/// is told the links go, the copy guard closes, the signed `agent_stop`,
/// the heads anchored at stop, the pid file and the admin socket removed.
/// A pump that exited is a failure (SNS-001): the watchdog restarts the
/// agent. Lot 288 (#125): each stage named to the stop's deadline, the
/// export's wait bounded by what it leaves.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stop(
    cli: &Cli,
    deadline: &StopDeadline,
    export: Option<northnarrow_agent::export::controller::Running>,
    workers: &nn_linux::worker::Workers,
    heartbeat: &Option<northnarrow_agent::heartbeat::Heartbeat>,
    execq_handle: Option<northnarrow_agent::execq::Handle>,
    execpol_handle: Option<northnarrow_agent::execpol::Handle>,
    bpf_guard: &northnarrow_agent::anti_tamper::bpf_defense::BpfGuard,
    cow_guard: &northnarrow_agent::cow::CowGuard,
    audit_log: &AuditHandle,
    chain_anchor: &AnchorHandle,
    stopped: Stopped,
) -> Result<()> {
    let Stopped {
        stop_reason,
        loop_started,
    } = stopped;
    // R12c-2 (lab PR 270): the heartbeat's signed `stop` beat, with the
    // reason — a verifier off the host tells a stop from a silence.
    deadline.stage("heartbeat");
    if let Some(hb) = heartbeat {
        hb.stop(stop_reason);
    }
    // Lot 276: the export's thread first — its cursors written, its stop
    // row signed — while its worker still answers.
    deadline.stage("export");
    if let Some(e) = export {
        e.stop(deadline.drain_bound(northnarrow_agent::export::controller::STOP_WAIT));
    }
    // R14a: the workers end with their core (they would anyway: their
    // parent-death signal), their pids out of PROTECTED_PIDS first.
    deadline.stage("workers");
    workers.stop();
    // Lab PR 223: nothing stays held by an agent that stops. Lot M4 (#633):
    // the controller's own stop waited for within what the deadline leaves,
    // then the stop's sweep releases what the kernel still holds. Lot M7:
    // the sweep signs what it has released before the deadline's note.
    deadline.stage("guards");
    northnarrow_agent::execq::shutdown(
        execq_handle,
        deadline.drain_bound(northnarrow_agent::execq::STOP_WAIT),
        deadline.left(),
    );
    // Lab PR 226: the kernel keeps the policy until its programs detach.
    northnarrow_agent::execpol::shutdown(execpol_handle);
    // The links go with the agent from here on: the self-check stops
    // reporting them (a spurious signed bpf_link_missing otherwise). R11c
    // (lab PR 264): the object's own record, no longer a process-wide flag.
    bpf_guard.mark_stopping();
    // Lab PR 222: the guard's fanotify group closes first — no open on a
    // protected scope waits on an agent that is leaving.
    cow_guard.shutdown();

    deadline.stage("agent_stop");
    if let Some(log) = &audit_log {
        let uptime = loop_started.elapsed().as_secs();
        let signed = log.lock().stop_entry(stop_reason, uptime);
        match signed {
            Ok(_) => {
                // the deadline's note signs no second one
                deadline.stop_signed();
                info!(
                    reason = stop_reason,
                    uptime_secs = uptime,
                    "audit: agent_stop entry appended"
                )
            }
            Err(e) => warn!(error = format!("{e:#}"), "audit: agent_stop entry failed"),
        }
    }
    // Lab PR 160: the heads as this run leaves them, `agent_stop` included,
    // so a file emptied or cut while the agent is down is found at the
    // next start.
    deadline.stage("anchor");
    if let Some(a) = &chain_anchor {
        // lot 295 (BUG25): a head that went back since the last tick is
        // signed before the stop's snapshot takes the new one (a start
        // record still due is the next start's, as before)
        match northnarrow_agent::chains::refresh_anchor(a, audit_log.as_ref(), true) {
            Ok(_) => info!("chain heads anchored at stop"),
            Err(e) => warn!(
                error = format!("{e:#}"),
                "chain heads: not anchored at stop"
            ),
        }
    }

    // Tappa 7 task 6 #2b-verify: remove our PID file on GRACEFUL
    // shutdown only, so a supervisor/harness reads "file gone =>
    // agent exited cleanly". A crash (panic / SIGKILL — neither
    // reaches here) deliberately leaves it STALE; that is why readers
    // must confirm /proc/<pid> is alive (and is the agent binary)
    // before trusting the contents. Removal failure is logged loudly,
    // never swallowed, but is non-fatal — we are already shutting down.
    deadline.stage("files");
    if let Some(pid_file) = cli.pid_file.as_deref() {
        match std::fs::remove_file(pid_file) {
            Ok(()) => info!(
                target: "anti-tamper",
                path = %pid_file.display(),
                "pid_file removed on graceful shutdown"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => debug!(
                target: "anti-tamper",
                path = %pid_file.display(),
                "pid_file already absent at shutdown (nothing to remove)"
            ),
            Err(e) => warn!(
                target: "anti-tamper",
                path = %pid_file.display(),
                error = %e,
                "pid_file removal failed on shutdown (left stale)"
            ),
        }
    }

    // Best-effort socket cleanup so a future agent process can bind
    // without first encountering a stale file. The accept loop is
    // about to be torn down with the runtime, so this race is between
    // tokio's drop-of-the-listener and our unlink — either order
    // leaves the filesystem clean.
    admin_socket::unlink_socket(&cli.admin_socket);

    info!("NorthNarrow agent stopped.");
    // before the runtime's own stop, which the stop's deadline may end
    nn_linux::anti_tamper::filesystem::hand_over_clean_up();
    let result = stop_result(stop_reason);
    // what follows is the drop of the start's state, then the runtime's
    // own stop (`boot::main`): resources the process's exit releases too
    deadline.evidence_done(if result.is_ok() { 0 } else { 1 });
    result
}

/// The stop's result: a pump that ended, the responses' thread or the
/// decision thread lost are failures (the watchdog restarts the agent).
fn stop_result(stop_reason: &str) -> Result<()> {
    if stop_reason == "sensor_pump_exited" {
        // External audit SNS-001: a failure, not a clean stop.
        anyhow::bail!("a sensor pump exited; the agent stopped so the watchdog restarts it");
    }
    if stop_reason == "response_dispatcher_exited" {
        // R12c (lab PR 270): no thread to run the responses — a failure.
        anyhow::bail!(
            "the response dispatcher's thread ended; the agent stopped so the watchdog restarts it"
        );
    }
    if stop_reason == nn_proto::watchdog_hold::STUCK_STOP_REASON {
        // Lot 353 (pre-alpha Phase 3, X6): the watchdog's stuck recovery —
        // its SIGINT after STATUS pings the agent did not answer — a
        // failure, not a clean stop.
        anyhow::bail!(
            "the watchdog's stuck recovery stopped the agent (it did not answer its STATUS pings)"
        );
    }
    if stop_reason == nn_proto::watchdog_hold::UNREQUESTED_STOP_REASON {
        // Lot 2.0: a stop signal outside a signed window and the host's
        // shutdown (signed High at its arrival) — a failure, not a clean
        // stop: the watchdog, or systemd through its unit, restarts the agent.
        anyhow::bail!(
            "a stop signal the agent did not request stopped it (no signed window in force, not \
             the host's shutdown)"
        );
    }
    if stop_reason == "decision_thread_failed" {
        // R12b: no thread to judge on — a failure, not a clean stop.
        anyhow::bail!(
            "the decision thread did not start; the agent stopped so the watchdog restarts it"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lot 295: the heartbeat's verifier tells a clean stop by its reason
    /// (`CLEAN_STOP_REASONS`): the stops this agent ends with `Ok` are those,
    /// the failures it ends with an error (the watchdog restarts it) are not
    /// — a failed stop followed by the next start is DEGRADED off the host.
    #[test]
    fn the_verifier_s_clean_stops_are_the_agent_s() {
        use nn_evidence::heartbeat::CLEAN_STOP_REASONS;
        for r in [
            "admin_shutdown",
            "system_shutdown",
            "sigterm",
            "sigint",
            "sighup",
            // lot 2.3b: a member's controlled stop and restart
            nn_linux::anti_tamper::trusted_installer::CONTROLLED_STOP_REASON,
            nn_linux::anti_tamper::trusted_installer::CONTROLLED_RESTART_REASON,
        ] {
            assert!(stop_result(r).is_ok(), "{r}");
            assert!(CLEAN_STOP_REASONS.contains(&r), "{r}");
        }
        for r in [
            "sensor_pump_exited",
            "response_dispatcher_exited",
            "decision_thread_failed",
            // lot 353: the watchdog's stuck recovery
            nn_proto::watchdog_hold::STUCK_STOP_REASON,
            // lot 2.0: a stop signal nobody requested
            nn_proto::watchdog_hold::UNREQUESTED_STOP_REASON,
        ] {
            assert!(stop_result(r).is_err(), "{r}");
            assert!(!CLEAN_STOP_REASONS.contains(&r), "{r}");
        }
        assert_eq!(
            nn_proto::watchdog_hold::STUCK_STOP_REASON,
            nn_evidence::heartbeat::STUCK_STOP_REASON
        );
    }
}
