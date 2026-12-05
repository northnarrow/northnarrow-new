//! One event through the agent (R11a, lab PR 261: from `main.rs`): the
//! canaries, the posture and the COMBAT ladder, the correlation buffer, the
//! rules, the executor, the detection store.

use std::time::Instant;

use nn_model::Event;
use northnarrow_agent::correlation::CorrelationBuffer;
use northnarrow_agent::decision::RuleEngine;
use northnarrow_agent::detection_budget::{self, Admit};
use northnarrow_agent::posture::PostureMachine;
use northnarrow_agent::response::Executor;
use tracing::{debug, error, info, warn};

use super::dispatch::{Decided, Dispatcher, ResponseJob};
use super::{HostStopping, SystemdAnswer, SystemdSnapshot};

/// Categorise + log + evaluate + (maybe) execute.
///
/// Tappa 4 ships five sensors; Tappa 2 rules only match `ProcessSpawn`,
/// so non-spawn events flow through as DEBUG telemetry and bypass the
/// engine.
///
/// Tappa 6: every event also lands in the correlation buffer, the recent
/// events the posture triggers read. An event no rule matches gets no
/// verdict: the LLM advisor that judged such execs was removed in Wave 4
/// (lab PR 214).
///
/// R12b (lab PR 269, plan §3.4): the decision thread's — no `await`, and no
/// blocking I/O of its own (the guard: xtask `decision_path_io`): an
/// exec's path is made absolute in its pump, systemd's state is the watch's
/// snapshot, the trusted-installer window's expiry is its tick's (external
/// audit ATP-003), the canary's access row its writer's. R12c (lab PR 270):
/// the responses a decision runs are handed to the response dispatcher
/// (`dispatch`: a queue push, never a wait), which signs each one's intent
/// before it acts and its outcome after; an acting decision's record is
/// never held by the record budget.
#[allow(clippy::too_many_arguments)]
pub(crate) fn process_event(
    engine: &RuleEngine,
    executor: &Executor,
    correlation: &CorrelationBuffer,
    posture: &PostureMachine,
    ladder: &northnarrow_agent::combat::CombatLadder,
    canary_detector: Option<&northnarrow_agent::canary::detector::Detector>,
    // Tappa 9.0.a: detection-persistence sink. `None` ⇒ not persisting
    // this boot (e.g. signing key / store open failed at startup). All
    // record calls are off the hot path (bounded queue + writer task).
    detection_sink: Option<&northnarrow_agent::detection_store::DetectionSink>,
    // R11c (lab PR 264): the run's handles the start gives the event loop
    // (they were process-wide statics): the self-test's own denial, the
    // host's stop, the copy-on-first-write guard.
    expected_denial: &northnarrow_agent::boot::deny_selftest::ExpectedDenial,
    host_stopping: &HostStopping,
    // R12b (lab PR 269): systemd's state, the watch's snapshot.
    systemd: &SystemdSnapshot,
    cow_guard: &northnarrow_agent::cow::CowGuard,
    // R12c (lab PR 270): where the decision's responses go.
    dispatcher: &Dispatcher,
    event: Event,
) {
    // Lab PR 218: the deny self-test's own refused signal is the boot's
    // measurement, not an attempt on the agent — taken before the posture
    // (it would raise COMBAT) and the rules; any other denial goes on.
    if expected_denial.take(&event) {
        return;
    }
    // Tappa 10.9 step 2: an exec event's path is absolute before any
    // consumer reads it (review 61) — R12b: made so in its pump
    // (`multiplexer::resolved`), right after the kernel recorded it.
    // Lab PR 223: the exec quarantine resumes a held process only once
    // this exec has been judged — dropped at the end of this function,
    // after a kill the rules decided was carried out.
    let _execq_judged = northnarrow_agent::execq::SpawnGuard::for_event(&event);
    // FIM-009 self-upgrade (§15.1): a trusted-installer window past its
    // deadline is closed by its tick (external audit ATP-003, every second;
    // the kernel's grant ends at the deadline by itself, and the rule reads
    // the window's own deadline) — R12b: no longer swept here.

    // Lot 378 (the rc10 soak, Ubuntu 26.04: NN-L-EPG-001 High and the
    // posture ENGAGED at a reboot — `blkdeactivate`, lvm2's stop command,
    // re-taken by the exploit guard 0.9 s after the reboot command, before
    // the watch's next answer): the guard's degraded evidence is judged on
    // systemd's answer asked after it, as a relayed signal (lot 344). While
    // systemd stops the host the change is unknown — Medium
    // (`epg::verdict_at_shutdown`) — and the posture and the ladder stand
    // down, as for the shutdown's signals.
    let epg_at_shutdown = if let Event::ExploitPostcondition {
        baseline_lost: true,
        ..
    } = &event
    {
        let stopping = host_stopping.is_stopping()
            || match systemd.judge(&event, Instant::now()) {
                SystemdAnswer::Judge(state) => state.as_deref() == Some("stopping"),
                SystemdAnswer::Deferred => {
                    debug!("exploit guard's degraded evidence: judged once systemd has answered");
                    return;
                }
            };
        if stopping {
            host_stopping.stand_down(ladder);
        }
        stopping
    } else {
        false
    };

    // External audit EBPF-001: while systemd stops the host, its SIGTERM to
    // the agent and the watchdog is refused until `systemd-shutdown` (the
    // units outlive their stop jobs). Expected, so neither an attempt nor a
    // posture signal.
    if let Event::FsProtectDenial {
        pid: 1,
        operation: nn_model::FsProtectOperation::Signal,
        target_dev: sig,
        target_ino: target,
        ..
    } = &event
    {
        // R12b (lab PR 269): the watch's answer, at most a second old; an
        // older one hands the event to the watch, which asks systemd and
        // sends it back on the bus (`SystemdSnapshot`).
        let state = match systemd.judge(&event, Instant::now()) {
            SystemdAnswer::Judge(state) => state,
            SystemdAnswer::Deferred => {
                debug!(
                    signal = sig,
                    target, "signal relayed by systemd: judged once systemd has answered"
                );
                return;
            }
        };
        if state.as_deref() == Some("stopping") {
            info!(
                signal = sig,
                target,
                "systemd is stopping the host — its signal to a protected process is refused \
                 until systemd-shutdown's final stage (expected, not an attempt)"
            );
            host_stopping.stand_down(ladder);
            return;
        }
        info!(
            signal = sig,
            target,
            systemd_state = state.as_deref().unwrap_or("(no answer)"),
            "signal relayed by systemd outside a trusted-installer window — not a shutdown"
        );
    }

    // Lot 273c (the review of #490): PID 1's write of a protected resource
    // file, or its new drop-in, refused — a `systemctl set-property`
    // outside a window, which still set systemd's own copy of the property
    // for the unit's next start: a reload takes that copy back to the
    // unit's files (rate-limited, signed; the denial goes on as before).
    if let Event::FsProtectDenial {
        pid: 1,
        operation,
        target_dev,
        target_ino,
        ..
    } = &event
    {
        let op = match operation {
            nn_model::FsProtectOperation::CgroupLimit => Some("cgroup_limit"),
            nn_model::FsProtectOperation::Create => Some("create"),
            _ => None,
        };
        if let Some(op) = op {
            systemd.reload(northnarrow_agent::systemd_reload::Reason::Refused {
                op,
                dev: *target_dev,
                ino: *target_ino,
            });
        }
    }

    // Tappa 9.5 (K3): canary precedence over FIM rules per
    // §12 Q9 OPTION B inline-filter lock-in. The detector
    // checks the event against the deployed canary registry;
    // on match, it returns Some(Event::CanaryTripped { … }),
    // marks the canary as tripped (idempotent per §12 Q2),
    // and appends to the canary_access.jsonl chain. We
    // REPLACE the source event with the canary event so
    // downstream (correlation buffer push, posture observer,
    // rule engine) routes through the K5 canary rule family
    // instead of the K9 FIM rule layer.
    //
    // When `canary_detector` is `None` (early-boot path
    // before K6 wires the Detector handle), this is a no-op.
    // Lab PR 267 (review #471 A1), R12b (R-F): the event is judged on the
    // lineage as of its own time — on the priority bus an exec of its
    // process may have been taken, or handed over, ahead of it. Each judge
    // takes that time from the event itself
    // (`nn_core::posture::lineage::AsOf::of_event`), explicitly: no scope
    // set around the calls.
    let event = match canary_detector.and_then(|d| d.process_event(&event)) {
        Some(canary_event) => canary_event,
        None => event,
    };
    // Lab PR 163: the close of a connection that tripped a network canary
    // belongs to the trip (its row is in the signed netflow log already);
    // judged again, NN-L-CHAIN-003 answered the one access a second time.
    // Lab PR 246: every row of that connection, as the engine's flow ledger
    // keys it (the trip's accessor and connect time) — a close the flow
    // tracker synthesised included, and a row that follows the close.
    if engine.owned_by_trip(&event) {
        debug!("row of a network canary trip's connection — part of the trip, not judged again");
        return;
    }

    // Run posture detection BEFORE we push the focal event into the
    // correlation buffer — the trigger detector counts the focal as
    // a fresh +1 on top of `recent`, and `recent` already containing
    // the focal would double-count it.
    // Review 72: borrowed under the buffer's read lock, not cloned (up to
    // 1,000 events, for every event, was most of the agent's CPU under an
    // exec burst). Nothing pushes to the buffer until this returns.
    let host_stopping = host_stopping.is_stopping();
    if let Some((new_state, firing_trigger)) = (!host_stopping)
        .then(|| correlation.with_recent(|recent| posture.observe(&event, recent)))
        .flatten()
    {
        // BUG-015 observability: include the firing TriggerType so
        // operators can see in the journal what caused a transition.
        // `firing_trigger` is `Some` for any upward crossing and `None`
        // for same-tier re-arms; the latter case still gets a log line
        // because the kind() display alone is enough to follow state.
        // Lot 376 (the rc9 soak: ALERTED at every boot, the trigger alone
        // named): and the event that raised it — its kind, its process (pid,
        // uid, comm, the image the lineage knows it executed) and its object.
        let subject = nn_core::posture::triggers::event_subject(&event);
        let image = posture.image_of(&event);
        warn!(
            state = %new_state.kind(),
            // External audit POS-001: a COMBAT reached on heuristics alone
            // is unlocked — no isolation, and it decays once quiet.
            locked = new_state.is_combat_locked(),
            trigger = ?firing_trigger,
            event = subject.kind,
            pid = ?subject.pid,
            uid = ?subject.uid,
            comm = %Escaped(subject.comm.as_deref().unwrap_or("-")),
            image = %Escaped(image.as_deref().unwrap_or("-")),
            path = %Escaped(subject.path.as_deref().unwrap_or("-")),
            object = %Escaped(subject.object.as_deref().unwrap_or("-")),
            "POSTURE TRANSITION"
        );
        // On the non-Combat → Combat edge the combat-entry hook, inside
        // `observe`, has opened the ladder's episode (STAGE 1 INVESTIGATE,
        // network up) with the firing trigger, the evidence it cites and
        // the process the event names (lab PR 245: the posture's
        // `CombatEntry`; external audit EBPF-001: never init; CMB-004: with
        // the offender's start and a time it was running). Reaching COMBAT
        // does NOT isolate — the ladder does.
    }
    // While a COMBAT episode is active, feed every event to the ladder
    // for the jump-ahead check: an offender actively exfiltrating or
    // spawning children DURING INVESTIGATE pre-empts the time-bound
    // deadline and advances straight to NEUTRALIZE.
    if !host_stopping && ladder.current_stage().is_some() {
        ladder.observe(&event, Instant::now());
    }
    // Lab PR 222: a mass rewrite of existing files flags its writer for the
    // copy-on-first-write guard (a ransomware verdict's offender).
    cow_guard.observe_event(&event);
    // Lab PR 224: an open flow's rows (its connect, its snapshots, a
    // refused connect) are for the rules; the correlation buffer keeps its
    // `TcpConnect` and its closed row, as before.
    let open_flow_row = matches!(&event, Event::NetFlow(nf) if nf.phase.is_open());
    if !open_flow_row {
        correlation.push(event.clone());
    }

    // Review 71: per-event lines for the frequent events (every exec,
    // every flow, every open) are DEBUG. At INFO, an exec burst made
    // journald rate-limit the agent and drop its other lines (boot, sensor
    // arming, verdict context), and every command line on the host, with
    // any secret in its arguments, was copied into the journal. Exec and
    // flow records live in the detection store and the signed netflow log.
    // External audit Wave 3 (journal line injection, lab PR 167): a value
    // another user names (comm, file name, DNS name, the rule text quoting
    // them) is logged through Escaped, quoted when it holds a separator.
    use nn_model::log_escape::Escaped;
    match &event {
        Event::ProcessSpawn { .. } => debug!(event = ?event, "process spawn detected"),
        Event::ModuleLoad {
            method,
            loader_pid,
            loader_comm,
            path,
            ..
        } => info!(
            loader_pid = *loader_pid,
            loader_comm = %Escaped(loader_comm),
            method = ?method,
            path = path.as_deref().unwrap_or("none"),
            "kernel module load detected (BUG-034)"
        ),
        Event::IoUring {
            created,
            pid,
            comm,
            classes,
            count,
            sq_thread,
            ..
        } => info!(
            pid = *pid,
            comm = %Escaped(comm),
            created = *created,
            classes = ?nn_model::io_uring_class_names(*classes),
            count = *count,
            sq_thread = *sq_thread,
            "io_uring activity"
        ),
        Event::BpfSyscall {
            pid,
            comm,
            cmd,
            arg,
            ..
        } => info!(
            pid = *pid,
            comm = %Escaped(comm),
            cmd = common::wire::bpf_cmd_name(*cmd),
            arg = *arg,
            "bpf() syscall by a non-protected process"
        ),
        Event::FileOpen {
            filename,
            comm,
            pid,
            ..
        } => {
            debug!(pid, comm = %Escaped(comm), filename = %Escaped(filename), "file open")
        }
        Event::MassWrite {
            pid,
            comm,
            count,
            filename,
            cgroup_window: true,
            cgroup_id,
            ..
        } => info!(
            pid = *pid,
            comm = %Escaped(comm),
            overwrites = *count,
            last = %Escaped(filename),
            cgroup = *cgroup_id,
            "mass write: overwrite threshold crossed by the processes of one cgroup (counted in the kernel)"
        ),
        // Lot 282: the kernel counts distinct existing files rewritten and
        // files written new apart (it counted write-opens); the review of
        // #500: the rewrites of files under 4 KiB too (`small_files`), and
        // every crossing names its cgroup (the replacement's halves pair
        // there).
        Event::MassWrite {
            pid,
            comm,
            count,
            filename,
            overwrites: true,
            small_files,
            cgroup_id,
            ..
        } => info!(
            pid = *pid,
            comm = %Escaped(comm),
            rewritten = *count,
            small_files = *small_files,
            last = %Escaped(filename),
            cgroup = *cgroup_id,
            "mass write: distinct existing files rewritten crossed the threshold (counted in the kernel)"
        ),
        Event::MassWrite {
            pid,
            comm,
            count,
            filename,
            cgroup_id,
            ..
        } => info!(
            pid = *pid,
            comm = %Escaped(comm),
            created = *count,
            last = %Escaped(filename),
            cgroup = *cgroup_id,
            "mass write: files created crossed the threshold (files written new — created, or empty when opened; counted in the kernel)"
        ),
        // Lab PR 225: the rename and unlink bursts (NN-L-IMP-001/002 read them).
        Event::FileBurst {
            pid,
            comm,
            kind,
            count,
            filename,
            cgroup_id,
            ..
        } => info!(
            pid = *pid,
            comm = %Escaped(comm),
            kind = kind.as_str(),
            count = *count,
            last = %Escaped(filename),
            cgroup = *cgroup_id,
            "file burst: rename or destroyed-originals threshold crossed (counted in the kernel)"
        ),
        // Lab PR 225: NN-L-EVA-003 reports it.
        Event::DefenderSignal {
            pid,
            comm,
            target_pid,
            signal,
            ..
        } => info!(
            pid = *pid,
            comm = %Escaped(comm),
            target_pid = *target_pid,
            signal = *signal,
            "signal to a security tool's process (task_kill, not refused)"
        ),
        Event::ExecCheck {
            filename,
            comm,
            pid,
            ..
        } => {
            debug!(pid, comm = %Escaped(comm), filename = %Escaped(filename), "exec_check")
        }
        Event::TcpConnect {
            dst_addr,
            dst_port,
            family,
            comm,
            pid,
            ..
        } => {
            debug!(
                pid, comm = %Escaped(comm), family,
                dst = %render_addr(*family, dst_addr),
                dst_port,
                "tcp_connect"
            )
        }
        Event::DnsQuery {
            dns_server,
            family,
            comm,
            pid,
            query_name,
            ..
        } => {
            debug!(
                pid, comm = %Escaped(comm),
                server = %render_addr(*family, dns_server),
                query = %Escaped(query_name),
                "dns_query"
            )
        }
        // Review 78: the rule (NN-L-NET-020) reports it.
        Event::DnsFlood {
            pid,
            comm,
            held,
            uid_level,
            ..
        } => debug!(pid, comm = %Escaped(comm), held, uid_level, "dns_flood"),
        // External audit EBPF-013: the rule (NN-L-NET-021) reports it.
        Event::SensorFlood {
            source,
            pid,
            comm,
            held,
            uid_level,
            ..
        } => debug!(
            pid,
            comm = %Escaped(comm),
            source = source.as_str(),
            held,
            uid_level,
            "sensor_flood"
        ),
        // Tappa 7: kernel-side LSM hook denied a tamper attempt on
        // protected state. The posture machine observed the event
        // at the top of this function and will route it through the
        // ConfirmedIntrusion trigger (anti-tamper denial = strongest
        // possible posture signal, ENGAGED → COMBAT).
        Event::FsProtectDenial {
            pid,
            uid,
            comm,
            target_dev,
            target_ino,
            operation,
            ..
        } => {
            // Short-circuit: a kernel deny is not something the
            // rule engine should re-evaluate. The
            // posture trigger above is the response. The attempt itself
            // is persisted as a signed detection (NN-L-AT-001, Log only:
            // the kernel already refused it) — the adversarial check found
            // refused attempts that left no record in the chain logs.
            use northnarrow_agent::decision::Rule as _;
            let at001 = northnarrow_agent::decision::rules::anti_tamper::NnLAt001AntiTamperDenial;
            // Lot 281: code-injection access to a process (its first: the
            // kernel taints its mark) — signed only when an exemption of the
            // per-rule policy covered it: High, Critical from a non-root
            // injector or one outside an administrator's interactive
            // session. Any other process's is a debug line. Lot 353
            // (re-check 4 of #563): and when whether one covered it could
            // not be judged (a fact it is judged by not read while the
            // process is there: a mount below /proc/<pid>) — signed as for
            // an exempt process, saying so; on 8c1c5d12 a debug line.
            let injection = *operation == nn_model::FsProtectOperation::ExemptInjection;
            let covering = injection
                .then(|| u32::try_from(*target_ino).ok())
                .flatten()
                .map(|t| engine.exempt_covering(t));
            let (covered, unjudged) = {
                use northnarrow_agent::decision::rule_policy::Covering;
                match covering {
                    Some(Covering::Exempt(e)) => (Some(e), None),
                    Some(Covering::Unjudged(why)) => (None, Some(why)),
                    Some(Covering::NotCovered) | None => (None, None),
                }
            };
            if injection && covered.is_none() && unjudged.is_none() {
                debug!(
                    pid, uid, comm = %Escaped(comm),
                    injected_pid = target_ino,
                    detail = target_dev,
                    "code-injection access to a process no exemption covers (its mark tainted)"
                );
                return;
            }
            let verdict = match (&covered, &unjudged) {
                (Some(exemption), _) => {
                    let admin = posture.interactive_admin_status(
                        *pid,
                        northnarrow_agent::posture::lineage::AsOf::of_event(&event),
                    );
                    northnarrow_agent::decision::rules::anti_tamper::exempt_injection(
                        &event, exemption, admin,
                    )
                }
                (None, Some(why)) => {
                    let admin = posture.interactive_admin_status(
                        *pid,
                        northnarrow_agent::posture::lineage::AsOf::of_event(&event),
                    );
                    northnarrow_agent::decision::rules::anti_tamper::unjudged_injection(
                        &event, why, admin,
                    )
                }
                (None, None) => at001.evaluate(&event),
            };
            // Review 75: a loop of denied attempts is logged and stored
            // within the rule's budget for that uid. Lot 356 (pre-alpha
            // F3-8): a sole trace — the only record of what was let through
            // (a window's held load, the kernel-state round's findings) — is
            // logged and stored whatever the budget: a flood of root's
            // refusals spent it, and the held load's record was a held count
            // naming no program.
            let admit = match &verdict {
                Some(v) if operation.is_sole_trace() => budget_admit_sole_trace(&v.rule_id, *uid),
                Some(v) => budget_admit(&v.rule_id, *uid, &event),
                None => Admit::Record {
                    suppressed_before: 0,
                },
            };
            // Lot 277: a move into a cgroup an exemption names is not a
            // refusal: the move went through, the moved tree lost its
            // exemptions by cgroup or unit (the kernel's mark).
            let joined = *operation == nn_model::FsProtectOperation::CgroupJoin;
            // Lot 280a: a write the signed per-sysctl opt-out let through —
            // recorded, not refused.
            let opted_out = *operation == nn_model::FsProtectOperation::SysctlOptOut;
            // Lot 280b: what the kernel-state round found — the kernel's own
            // record, not a refusal.
            // Lot 290: and its BPF cross-view.
            // Lot 349: and the agent's own CPU watch.
            let found = matches!(
                operation,
                nn_model::FsProtectOperation::KernelTaint
                    | nn_model::FsProtectOperation::SysctlRootProg
                    | nn_model::FsProtectOperation::BpfUnseen
                    | nn_model::FsProtectOperation::BpfBaseline
                    | nn_model::FsProtectOperation::CpuConfined
                    // the review of #565 (F2): and its summary of the
                    // findings its quota held back
                    | nn_model::FsProtectOperation::SoleTraceSummary
            );
            // Lot 290: a load the signed per-loader opt-out let through.
            let loader_opted_out = *operation == nn_model::FsProtectOperation::BpfProgOptOut;
            // Lot 349 (the review of #558, F1): a window's load the content
            // judge refuses outside one — let through, held.
            let held_load = *operation == nn_model::FsProtectOperation::BpfHeldLoad;
            let exemption = joined
                .then(|| {
                    nn_linux::cgroup_join::exemption_named(&engine.policy().current(), *target_dev)
                })
                .flatten();
            if admit.record() {
                if let Some(exemption) = &covered {
                    warn!(
                        pid, uid, comm = %Escaped(comm),
                        injected_pid = target_ino,
                        exemption = %exemption,
                        "EXEMPTION REVOKED: code-injection access to an exempt process — not \
                         refused; that process and what it forks are never exempt again"
                    );
                } else if let Some(why) = &unjudged {
                    warn!(
                        pid, uid, comm = %Escaped(comm),
                        injected_pid = target_ino,
                        unjudged = %Escaped(why),
                        "EXEMPTION UNJUDGED: code-injection access to a process whether an \
                         exemption covered which could not be judged — not refused; that \
                         process and what it forks are never exempt again"
                    );
                } else if joined {
                    warn!(
                        pid, uid, comm = %Escaped(comm),
                        moved = target_ino,
                        exemption = exemption.as_deref().unwrap_or("(a path too long to match)"),
                        "CGROUP EXEMPTION SPOOF: a process moved into an exempt cgroup by someone \
                         other than systemd — not refused; it and what it starts are never exempt \
                         by that cgroup or unit"
                    );
                } else if loader_opted_out {
                    warn!(
                        pid, uid, comm = %Escaped(comm),
                        prog_type = target_ino,
                        "BPF LOADER OPT-OUT: a refused program type's load let through by the \
                         signed per-rule policy's bpf-loader-allow (recorded, not refused)"
                    );
                } else if opted_out {
                    let (kind, value) = common::sysctl_judge::record_of(*target_dev, *target_ino);
                    warn!(
                        pid, uid, comm = %Escaped(comm),
                        sysctl = common::sysctl_judge::name_of_kind(kind).unwrap_or("?"),
                        value = ?value,
                        "SYSCTL OPT-OUT: a guarded sysctl's write let through by the signed \
                         per-rule policy's sysctl-allow (recorded, not refused)"
                    );
                } else if held_load {
                    warn!(
                        pid, uid, comm = %Escaped(comm),
                        prog_id = target_ino,
                        target_dev,
                        "BPF HELD: a program the content judge refuses outside a window, loaded \
                         inside one (recorded, not refused; its runs and attaches outside a \
                         window are refused)"
                    );
                } else if found {
                    warn!(
                        op = %operation,
                        target_dev, target_ino,
                        "KERNEL STATE: found by the kernel-state round (not refused)"
                    );
                } else if *operation == nn_model::FsProtectOperation::FatalSignal {
                    // lot 2.3a (lot 330 a): let through, recorded Low
                    info!(
                        pid, uid, comm = %Escaped(comm),
                        signal = target_dev,
                        target = target_ino,
                        "FATAL SIGNAL LET THROUGH: a signal that ends or stops a protected \
                         process, from PID 1 under the window's stop grant or as \
                         systemd-shutdown, the agent's family or the process itself (recorded, \
                         not refused)"
                    );
                } else if matches!(
                    operation,
                    nn_model::FsProtectOperation::BdevWriteNoted
                        | nn_model::FsProtectOperation::BdevPassthroughNoted
                ) {
                    // lot 2.3a (the review of #647): recorded High, let through
                    warn!(
                        pid, uid, comm = %Escaped(comm),
                        op = %operation,
                        target_dev, target_ino,
                        "BLOCK DEVICE RAW WRITE: a write-open or a passthrough command to a disk \
                         under the agent's files (recorded, not refused; refused under \
                         kernel-read-refuse block-device)"
                    );
                } else {
                    warn!(
                        pid, uid, comm = %Escaped(comm),
                        op = %operation,
                        target_dev, target_ino,
                        "ANTI-TAMPER DENIAL"
                    );
                }
            }
            if let Some(verdict) = verdict {
                if let Admit::Record { suppressed_before } = admit {
                    warn!(
                        rule = %verdict.rule_id,
                        severity = ?verdict.severity,
                        reasoning = %Escaped(&verdict.reasoning),
                        "VERDICT (rule)"
                    );
                    if let Some(sink) = detection_sink {
                        // Lot 273: who, by executable too.
                        let outcome = if let Some(exemption) = &covered {
                            format!(
                                "not refused: the exemption ({exemption}) and every other no \
                                 longer hold for pid {target_ino} or what it forks \
                                 (start-in-cgroup tracker, injection taint)"
                            )
                        } else if let Some(why) = &unjudged {
                            format!(
                                "not refused: whether an exemption covered pid {target_ino} \
                                 could not be judged ({why}); none holds for it or what it \
                                 forks again (start-in-cgroup tracker, injection taint)"
                            )
                        } else if joined {
                            format!(
                                "not refused: the moved process and every process it starts are \
                                 never exempt by {} (start-in-cgroup tracker)",
                                exemption.as_deref().unwrap_or("the cgroup or the unit")
                            )
                        } else if opted_out {
                            "not refused: let through by the signed per-rule policy's \
                             sysctl-allow (cgroup/sysctl or the write deny)"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::KernelTaint {
                            "not refused: a taint flag of code entering the kernel, read by the \
                             kernel-state round"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::CpuConfined {
                            "not refused: the agent runs on fewer CPUs than it should, read by \
                             the kernel-state round's CPU watch"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::SoleTraceSummary {
                            // the review of #565 (F2): the counts in the
                            // signed record
                            let s = common::wire::SoleTraceSummary::of(*target_dev, *target_ino);
                            format!(
                                "not refused: {} findings of the kernel-state round past its \
                                 quota of {} per kind, counted (unseen {}, baseline {}, root \
                                 cgroup/sysctl {}, taint {}, cpus {}; {} carried from an \
                                 earlier round) — held back: {}; each carried into the next \
                                 round and listed in /run/northnarrow/bpf-foreign",
                                s.total(),
                                s.quota,
                                s.unseen,
                                s.baseline,
                                s.root_prog,
                                s.taint,
                                s.cpus,
                                s.carried,
                                comm
                            )
                        } else if *operation == nn_model::FsProtectOperation::SysctlRootProg {
                            "not refused: found on the root cgroup's cgroup/sysctl slot by the \
                             kernel-state round"
                                .to_string()
                        } else if loader_opted_out {
                            "not refused: let through by the signed per-rule policy's \
                             bpf-loader-allow (the loader's executable and the type)"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::BpfHeldLoad
                            && common::wire::bpf_held_of(*target_dev).0
                                == common::wire::BPF_HELD_OUTLIVED
                        {
                            // the re-check of #558 (item 2): found by the
                            // round after the window
                            format!(
                                "not refused: program id {target_ino}, held at a trusted-installer \
                                 window's load, still loaded after the window — found by the BPF \
                                 cross-view of the kernel-state round"
                            )
                        } else if *operation == nn_model::FsProtectOperation::BpfHeldLoad {
                            // lot 349 (the review of #558, F1): the program
                            // named in the signed record
                            format!(
                                "not refused: program id {target_ino} loaded inside a \
                                 trusted-installer window, held — its runs, attaches and handles \
                                 outside a window are refused"
                            )
                        } else if *operation == nn_model::FsProtectOperation::BpfHeldUse {
                            let (how, _, _) = common::wire::bpf_held_of(*target_dev);
                            if how == common::wire::BPF_HELD_SLOT_UNREAD {
                                // the re-check of #558 (N1): no program read
                                format!(
                                    "denied in kernel (the BPF guard): {} (prog array map id \
                                     {target_ino}), fail closed",
                                    common::wire::bpf_held_use_name(how)
                                )
                            } else {
                                format!(
                                    "denied in kernel (the BPF guard): {} of program id \
                                     {target_ino}, held at a window's load",
                                    common::wire::bpf_held_use_name(how)
                                )
                            }
                        } else if matches!(
                            operation,
                            nn_model::FsProtectOperation::BpfUnseen
                                | nn_model::FsProtectOperation::BpfBaseline
                        ) {
                            "not refused: found by the BPF cross-view of the kernel-state round"
                                .to_string()
                        } else if let Some(content) = (*operation
                            == nn_model::FsProtectOperation::BpfProgType)
                            .then(|| common::bpf_prog_class::content_response(*target_dev))
                            .flatten()
                        {
                            // lot 345: the content, not the type — named in
                            // the signed record (its reasoning is not)
                            content
                        } else if *operation == nn_model::FsProtectOperation::BpfProgType {
                            "denied in kernel (the bpf LSM hook: a refused program type)"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::BpfHandle {
                            "denied in kernel (the BPF guard: a handle on the agent's own object)"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::SysctlRootAttach {
                            // lot 386: a proven re-attach names the
                            // coexistence policy and what it costs
                            common::bpf_prog_class::root_attach_response(*target_ino)
                        } else if *operation == nn_model::FsProtectOperation::Sigio {
                            "denied in kernel (file_send_sigiotask: a signal through a file's \
                             owner, F_SETOWN / O_ASYNC; the pid raised the I/O, not necessarily \
                             the arming)"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::SysctlValue {
                            "denied in kernel (cgroup/sysctl on the root cgroup, the kernel's \
                             copy of the write)"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::PtraceRead {
                            // Lot 367 (F3b-1): "denied" only when the open
                            // of a memory view was refused; the hook's own
                            // read-mode verdict, which the kernel may let
                            // through, is said as such
                            common::ptrace_read::response(*target_dev).to_string()
                        } else if *operation == nn_model::FsProtectOperation::Mount {
                            // Lot 357: the operation and why, for the record
                            let (_, op, why, _, _) = common::mount_guard::record_of(*target_dev);
                            format!(
                                "denied in kernel (the mount guard: {}, {} — {})",
                                common::mount_guard::op_name(op),
                                common::mount_guard::reach_name(common::mount_guard::reach_of(
                                    *target_dev
                                )),
                                common::mount_guard::why_name(why)
                            )
                        } else if *operation == nn_model::FsProtectOperation::MountNoted {
                            // the review of #567 (F6)
                            let (_, op, _, _, _) = common::mount_guard::record_of(*target_dev);
                            format!(
                                "not refused: {} of a kernel file system the agent reads, \
                                 recorded",
                                common::mount_guard::op_name(op)
                            )
                        } else if *operation == nn_model::FsProtectOperation::SysrqWindow {
                            // lot 2.0: let through by the window, recorded
                            "not refused: a write-open of /proc/sysrq-trigger let through by the \
                             signed trusted-installer window (refused outside one)"
                                .to_string()
                        } else if *operation == nn_model::FsProtectOperation::MountWindow {
                            let (_, op, _, _, _) = common::mount_guard::record_of(*target_dev);
                            format!(
                                "not refused: {} let through by the signed trusted-installer \
                                 window (the mount guard refuses it outside one)",
                                common::mount_guard::op_name(op)
                            )
                        } else if *operation == nn_model::FsProtectOperation::FatalSignal {
                            // lot 2.3a (lot 330 a): every end of a protected
                            // process has its record, the let-through ones too
                            format!(
                                "not refused: signal {target_dev} to protected pid {target_ino} \
                                 let through (PID 1 under the window's stop grant or as \
                                 systemd-shutdown, the agent's family, the process itself)"
                            )
                        } else if matches!(
                            operation,
                            nn_model::FsProtectOperation::BdevWriteNoted
                                | nn_model::FsProtectOperation::BdevPassthroughNoted
                        ) {
                            // lot 2.3a (the review of #647): the default
                            "not refused: a raw write path to a disk under the agent's files, \
                             recorded (refused under the kernel-read option's block-device \
                             class)"
                                .to_string()
                        } else {
                            "denied in kernel (anti-tamper LSM hook)".to_string()
                        };
                        sink.record_denial(
                            &event,
                            &verdict,
                            at001.attack(),
                            posture.current_kind(),
                            outcome,
                            suppressed_before,
                        );
                    }
                }
            }
            return;
        }
        // Lot 2.3a: a record of the trusted-installer window's own ring —
        // an outsider refused while the window is open, a member that left
        // the tree, the window closed by the kernel. The kernel acted
        // already, so neither the rule engine nor the executor runs: it is
        // signed by NN-L-AT-002 (its severity by the record's class, High
        // never lower for a kept refusal, an eviction, an outsider's
        // refusal — lot 2.8h: but an outsider's read-mode access, Low as
        // NN-L-AT-001 signs every one), every
        // one — bounded in the kernel (an outsider's record is written with
        // its denial, past the denial budgets; an eviction or a close once
        // per member), never coalesced (each carries its CPU's sequence
        // number). A refusal is also its own denial record, NN-L-AT-001's,
        // which the posture weighs; this record raises no trigger.
        Event::WindowRecord {
            tgid,
            generation,
            kind,
            class,
            operation,
            detail,
            target_dev,
            seq,
            cpu,
            ..
        } => {
            use northnarrow_agent::decision::Rule as _;
            let at002 = northnarrow_agent::decision::rules::anti_tamper::NnLAt002TreeWindowRecord;
            warn!(
                tgid,
                generation,
                kind = %kind,
                class = %class,
                op = operation.map_or("-", |o| o.as_str()),
                detail,
                dev = target_dev,
                seq,
                cpu,
                "TRUSTED-INSTALLER WINDOW RECORD"
            );
            if let Some(verdict) = at002.evaluate(&event) {
                let uid = northnarrow_agent::detection_store::Principal::from_event(&event).uid;
                let suppressed_before = match budget_admit_sole_trace(&verdict.rule_id, uid) {
                    Admit::Record { suppressed_before } => suppressed_before,
                    Admit::Hold { .. } => 0,
                };
                warn!(
                    rule = %verdict.rule_id,
                    severity = ?verdict.severity,
                    reasoning = %Escaped(&verdict.reasoning),
                    "VERDICT (rule)"
                );
                if let Some(sink) = detection_sink {
                    let outcome = window_record_outcome(*kind, *operation, *detail);
                    sink.record_denial(
                        &event,
                        &verdict,
                        at002.attack(),
                        posture.current_kind(),
                        outcome,
                        suppressed_before,
                    );
                }
            }
            return;
        }
        // Lab PR 219: the exploit post-condition guard. The kernel already
        // did what the mode asks (enforce: SIGKILL before the return to user
        // mode; detect: nothing), so neither the rule engine nor the
        // executor runs: the finding is recorded as a signed detection
        // (NN-L-EPG-001/002) within the rule's budget, and the posture
        // trigger above observed it.
        Event::ExploitPostcondition {
            pid,
            tid,
            uid,
            comm,
            kind,
            killed,
            abi,
            syscall,
            ..
        } => {
            use northnarrow_agent::decision::rules::epg;
            let rule = epg::rule_for(&event);
            // lot 378: degraded evidence at the host's shutdown is unknown
            let verdict = rule.and_then(|r| {
                if epg_at_shutdown {
                    epg::verdict_at_shutdown(r, &event)
                } else {
                    r.evaluate(&event)
                }
            });
            // R12c (lab PR 270): a task the kernel killed is an action —
            // its record is never held by the budget (its lines are).
            let admit = match &verdict {
                Some(v) if *killed => {
                    let a = budget_admit_acted(&v.rule_id, *uid);
                    if a.lines {
                        Admit::Record {
                            suppressed_before: a.suppressed_before,
                        }
                    } else {
                        Admit::Hold { first: false }
                    }
                }
                Some(v) => budget_admit(&v.rule_id, *uid, &event),
                None => Admit::Record {
                    suppressed_before: 0,
                },
            };
            let record_anyway = *killed;
            if admit.record() {
                error!(
                    pid, tid, uid, comm = %Escaped(comm),
                    kind = kind.as_str(),
                    call = %abi.describe_call(*syscall),
                    killed,
                    "EXPLOIT POST-CONDITION"
                );
            }
            if let Some(verdict) = verdict {
                let recorded = match admit {
                    Admit::Record { suppressed_before } => {
                        warn!(
                            rule = %verdict.rule_id,
                            severity = ?verdict.severity,
                            reasoning = %Escaped(&verdict.reasoning),
                            "VERDICT (rule)"
                        );
                        Some(suppressed_before)
                    }
                    Admit::Hold { .. } if record_anyway => Some(0),
                    Admit::Hold { .. } => None,
                };
                if let (Some(suppressed_before), Some(sink)) = (recorded, detection_sink) {
                    sink.record_rule(
                        &event,
                        &verdict,
                        rule.map_or(&[][..], |r| r.attack()),
                        posture.current_kind(),
                        epg::response_line(&event),
                        suppressed_before,
                    );
                }
            }
            return;
        }
        // Tappa 9 (C4): FIM drift events. The drain loop in
        // agent/src/fim/drain.rs already wrote the chained
        // fim_drift.jsonl audit row + emitted Event::Fim
        // here only if NOT rate-limited (§6.5). Log a one-
        // line summary; the rule engine (C5 NN-L-FIM-001..009)
        // picks up the event via the normal `engine.evaluate`
        // path below.
        Event::Fim(fe) => {
            // BUG-012 (v2): a read (op=Opened) is NOT an integrity
            // drift, so it must never be logged as "FIM DRIFT" — that
            // is semantically wrong and just quieter noise. An Opened
            // event reaches this arm ONLY for a credential path the
            // FIM drain forwarded for the NN-L-FIM-011..017 read rules
            // (every other read is dropped at the drain). It flows
            // silently to `engine.evaluate` below; if a cred-read rule
            // fires, THE RULE emits the alert with proper framing.
            // Only integrity-changing ops get the FIM DRIFT line.
            if fe.op == nn_model::telemetry::FimOp::Opened {
                debug!(
                    path = %Escaped(&fe.path),
                    modifier_pid = fe.modifier_pid,
                    modifier_comm = %Escaped(&fe.modifier_comm),
                    "fim credential-path read forwarded to rule engine (not drift)"
                );
            } else if budget_admit("FIM-DRIFT", fe.modifier_uid, &event).record() {
                // Review 76: every drift now reaches the rules; its journal
                // line has the per-uid budget (the signed fim_drift.jsonl
                // row is always written).
                warn!(
                    path = %Escaped(&fe.path),
                    op = ?fe.op,
                    modifier_pid = fe.modifier_pid,
                    modifier_uid = fe.modifier_uid,
                    modifier_comm = %Escaped(&fe.modifier_comm),
                    "FIM DRIFT"
                );
            }
        }
        // Tappa 9.5 (K3): canary trip events. The K3 inline
        // detector intercepts source events BEFORE they reach
        // this match arm and re-emits as `Event::CanaryTripped`
        // ONLY when a canary fires (§12 Q9 OPTION B inline-
        // filter lock-in). Reaching this arm via the regular
        // event-bus path means a downstream component
        // (correlation snapshot replay, future K6 admin
        // synthetic-event injection) re-fed the canary event;
        // we log + let the K5 rule layer fire the standard
        // KillProcessTree + posture→COMBAT response.
        Event::CanaryTripped {
            canary_id,
            canary_name,
            canary_type,
            access_kind,
            accessor_pid,
            accessor_uid,
            accessor_comm,
            ..
        } => {
            warn!(
                canary_id = %canary_id,
                canary_name = %Escaped(canary_name),
                canary_type = ?canary_type,
                access_kind = ?access_kind,
                accessor_pid = %accessor_pid,
                accessor_uid = %accessor_uid,
                accessor_comm = %Escaped(accessor_comm),
                "CANARY TRIPPED"
            );
        }
        // Tappa 10 (N6) — minimal logging arms; the N3 flow
        // tracker + N2 listener kprobe feed these into the rule
        // engine below. Full drain wiring is a follow-up commit.
        Event::NetFlow(nf) => {
            debug!(
                pid = %nf.pid,
                comm = %Escaped(&nf.comm),
                dst_addr = %nf.dst_addr,
                dst_port = %nf.dst_port,
                proto = %nf.proto,
                bytes_sent = %nf.bytes_sent,
                phase = nf.phase.as_str(),
                "net flow"
            );
        }
        Event::NetListener(nl) => {
            info!(
                pid = %nl.pid,
                comm = %Escaped(&nl.comm),
                bind_addr = %nl.bind_addr,
                bind_port = %nl.bind_port,
                "net listener"
            );
        }
        // Lot 275: one line per inbound flow row, DNS response and hello —
        // DEBUG, as the outbound flows (review 71); their records are the
        // netflow log and the rules'.
        Event::NetInbound(nf) => {
            debug!(
                pid = %nf.pid,
                comm = %Escaped(&nf.comm),
                peer = %nf.src_addr,
                peer_port = %nf.src_port,
                local_port = %nf.dst_port,
                phase = nf.phase.as_str(),
                "inbound flow"
            );
        }
        Event::DnsAnswer(a) => {
            debug!(
                pid = %a.pid,
                comm = %Escaped(&a.comm),
                query = %Escaped(a.query_name.as_deref().unwrap_or("")),
                answers = a.addrs.len(),
                rcode = a.rcode,
                "dns answer"
            );
        }
        Event::TlsClientHello(h) => {
            debug!(
                pid = %h.pid,
                comm = %Escaped(&h.comm),
                dst_addr = %h.dst_addr,
                dst_port = %h.dst_port,
                outcome = h.outcome.as_str(),
                ja4 = %Escaped(h.fingerprint.as_ref().map_or("", |f| f.ja4.as_str())),
                "tls client hello"
            );
        }
    }

    // Lab PR 236 (multi-match): every rule judged the event; the decision
    // names the primary rule and every match, and runs, per target, the
    // strongest response the per-rule policy allows. Lot 278: in the
    // posture the event left (observed above) — R009 kills in COMBAT only.
    // Review of #493 (note b): read once — the record and the response
    // name the posture the decision was made in (an admin release on
    // another thread may move it meanwhile).
    let judged_in = posture.current_kind();
    if let Some(decision) = engine.decide_in(&event, judged_in) {
        let verdict = &decision.verdict;
        // Review 75: every verdict is acted on; its log lines and its
        // record count against the primary rule's budget for the acting uid.
        // R12c (lab PR 270; plan §3.4): a decision that acts is always
        // recorded — the budget holds only its journal lines.
        let uid = northnarrow_agent::detection_store::Principal::from_event(&event).uid;
        let acts = !decision.responses.is_empty();
        let (record, lines, suppressed_before) = if acts {
            let a = budget_admit_acted(&verdict.rule_id, uid);
            (true, a.lines, a.suppressed_before)
        } else {
            match budget_admit(&verdict.rule_id, uid, &event) {
                Admit::Record { suppressed_before } => (true, true, suppressed_before),
                Admit::Hold { .. } => (false, false, 0),
            }
        };
        if lines {
            let also: Vec<&str> = decision
                .matches
                .iter()
                .filter(|m| m.rule_id != verdict.rule_id)
                .map(|m| m.rule_id)
                .collect();
            if decision.audit_only() {
                info!(
                    rule = %verdict.rule_id,
                    also = ?also,
                    severity = ?verdict.severity,
                    target_pid = verdict.event_pid,
                    reasoning = %Escaped(&verdict.reasoning),
                    "AUDIT (rule, per-rule policy)"
                );
            } else {
                warn!(
                    rule = %verdict.rule_id,
                    rule_name = %verdict.rule_name,
                    category = %verdict.category,
                    action = ?verdict.action,
                    severity = ?verdict.severity,
                    also = ?also,
                    target_pid = verdict.event_pid,
                    target_filename = %Escaped(&verdict.event_filename),
                    reasoning = %Escaped(&verdict.reasoning),
                    "VERDICT (rule)"
                );
            }
        }

        // Lab PR 222: a ransomware rule's match flags its writer for the
        // copy-on-first-write guard now; the dispatcher tells it the kill
        // that neutralized it once the kill ran.
        for m in &decision.matches {
            cow_guard.after_rule_response(m.rule_id, m.verdict.event_pid, false);
        }
        if !acts {
            // A Log decision runs nothing: no action, so no intent.
            if record {
                let report = executor.log_report(verdict.event_pid);
                if lines {
                    info!(
                        action = ?report.action,
                        primary = ?report.primary,
                        additional_count = report.additional.len(),
                        elapsed_us = report.elapsed.as_micros() as u64,
                        "{}",
                        northnarrow_agent::response::executed_line(&report)
                    );
                }
                // Tappa 9.0.a: persist the rule detection (off the hot path).
                if let Some(sink) = detection_sink {
                    sink.record_decision(
                        &event,
                        &decision,
                        judged_in,
                        northnarrow_agent::detection_store::describe_response(&report),
                        suppressed_before,
                    );
                }
            }
            return;
        }
        // External audit CMB-004: what the event says about the process
        // the verdict is about — its start (an exec), the event's time — so
        // a kill does not reach a process that took the PID after the event.
        let owner = northnarrow_agent::posture::triggers::event_owner_pid(&event);
        let (owner_start_ns, owner_seen_ns) =
            northnarrow_agent::posture::triggers::event_owner_seen(&event);
        // R12c: the responses to the dispatcher — signed intent, the
        // action, signed outcome, then the record — off this thread.
        let decided = Decided::new(event, decision, judged_in, suppressed_before, lines);
        dispatcher.submit(ResponseJob::of(
            &decided,
            owner,
            owner_start_ns,
            owner_seen_ns,
        ));
    }
}

/// [`detection_budget::admit`], plus one WARN when a (rule, uid) runs out
/// of budget (review 75). The counts of what it held back reach the
/// journal and the audit log through the budget's reporter task.
fn budget_admit(rule: &str, uid: u32, event: &Event) -> Admit {
    let admit = detection_budget::admit(rule, uid, || {
        northnarrow_agent::detection_store::held_sample(event)
    });
    if admit == (Admit::Hold { first: true }) {
        warn!(
            rule,
            uid,
            burst = detection_budget::BURST,
            "detections of this rule and uid exceed the record budget: further ones are acted on \
             and counted, one per second is logged and stored, until the rate falls"
        );
    }
    admit
}

/// Lot 356 (pre-alpha F3-8): a sole trace's admission
/// (`FsProtectOperation::is_sole_trace`) — logged and stored past the
/// (rule, uid) budget, never counted as held; it carries the count held
/// since the pair's last record ([`detection_budget::admit_unspent`]). The
/// review of #565 (F2): it spends none of the pair's tokens — root makes
/// BPF objects at will, so the round's findings are bounded by its quota
/// per kind (`nn_linux::kernel_state::ROUND_QUOTA`, the rest in one
/// summary record), the held loads by the held set; their records took
/// uid 0's tokens, and root's next decisive refusals became held counts.
fn budget_admit_sole_trace(rule: &str, uid: u32) -> Admit {
    // the review of #565 (F2): no token taken — bounded by the round's
    // quota and the held set, a flood of them no longer spends the uid's
    // budget (root's: the round's records are uid 0's) and leaves its
    // decisive refusals their records
    Admit::Record {
        suppressed_before: detection_budget::admit_unspent(rule, uid),
    }
}

/// Lot 2.3a: what the kernel did about a window ring's record, as the
/// signed detection's response names it. The review of #687: an outsider's
/// read-mode access is the hook's verdict, as NN-L-AT-001's record of it
/// says (`ptrace_read::response`): from 6.16 the kernel may let it through.
fn window_record_outcome(
    kind: nn_model::WindowRecordKind,
    operation: Option<nn_model::FsProtectOperation>,
    detail: u64,
) -> String {
    use nn_model::WindowRecordKind as K;
    match kind {
        K::OutsiderRefused if operation == Some(nn_model::FsProtectOperation::PtraceRead) => {
            "the hook refused (outside the trusted-installer window's tree); the kernel's \
             outcome not observed (a read-mode access check, which the kernel may let through \
             past the hook)"
                .to_string()
        }
        K::OutsiderRefused => {
            "denied in kernel (outside the trusted-installer window's tree)".to_string()
        }
        K::Eviction if detail & 0xff == common::window_tree::EVICT_FULL => {
            "not refused: left outside the trusted-installer window's tree in kernel (the \
             members' map full: nothing lifted for it)"
                .to_string()
        }
        K::Eviction => "not refused: its lift taken away in kernel (it left the \
                        trusted-installer window's tree)"
            .to_string(),
        K::Close => "not refused: the trusted-installer window closed in kernel".to_string(),
        other => format!("recorded (the trusted-installer window's ring: {other})"),
    }
}

/// R12c (lab PR 270): [`detection_budget::admit_acted`] — an acting
/// decision is always recorded; the WARN when its (rule, uid) runs out of
/// budget for journal lines.
fn budget_admit_acted(rule: &str, uid: u32) -> detection_budget::Acted {
    let a = detection_budget::admit_acted(rule, uid);
    if a.first {
        warn!(
            rule,
            uid,
            burst = detection_budget::BURST,
            "detections of this rule and uid exceed the record budget: their responses run and \
             their records and action rows are written; one journal line per second, until the \
             rate falls"
        );
    }
    a
}

/// Render a 16-byte address according to family (`2` = AF_INET → first
/// 4 bytes; `10` = AF_INET6 → full v6).
fn render_addr(family: u8, bytes: &[u8; 16]) -> String {
    // External audit NET-001: one form in the logs, IPv4-mapped folded.
    if family == 2 || family == 10 {
        nn_model::netaddr::canonical_ip(family, bytes).to_string()
    } else {
        format!("family={family}")
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nn_model::Event;
    use northnarrow_agent::response::journal::{ActionJournal, ActionRow};
    use northnarrow_agent::response::{Executor, ExecutorConfig};

    use super::*;
    use crate::pipeline::dispatch::{Dispatcher, Followups};

    fn exec_from_tmp(pid: u32, uid: u32) -> Event {
        Event::ProcessSpawn {
            pid,
            ppid: 1,
            uid,
            gid: uid,
            comm: "payload".to_string(),
            filename: "/tmp/nn-r12c-test/payload".to_string(),
            timestamp_ns: 1_000 + u64::from(pid),
            argv: Vec::new(),
            parent_comm: String::new(),
            parent_start_ns: 0,
            start_ns: 0,
            parent_is_kthread: false,
            exe: Default::default(),
            argv_truncated: false,
            filename_truncated: false,
            stdio: Default::default(),
        }
    }

    /// R12c (lab PR 270; plan §3.4): the decision hands its responses to
    /// the dispatcher, and an acting decision is recorded past the record
    /// budget — its journal lines held, never its record nor its action's
    /// rows. 150 execs from /tmp of one uid (NN-L-R001, KillProcessTree;
    /// the budget's burst is 100): 150 detection records, 150 intents each
    /// answered by its outcome (detect-only: none touches the host).
    #[test]
    fn an_acting_decision_is_dispatched_and_recorded_past_the_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let exec = Executor::with_config(ExecutorConfig::for_test(tmp.path()));
        assert!(exec.config().dry_run);
        let journal = ActionJournal::memory();
        let sink = northnarrow_agent::detection_store::DetectionSink::for_test(4096, 0);
        let cow = northnarrow_agent::cow::CowGuard::off_for_test();
        let dispatcher = Dispatcher::start(
            exec.clone(),
            journal.clone(),
            Followups {
                sink: Some(sink.clone()),
                cow: cow.clone(),
            },
            None,
        );
        let engine = RuleEngine::with_default_rules();
        let correlation = CorrelationBuffer::with_default_capacity();
        let posture = PostureMachine::new();
        let ladder = northnarrow_agent::combat::CombatLadder::new(
            Box::new(northnarrow_agent::combat::SystemActuator::new(
                exec.clone(),
                None,
                true,
                journal.clone(),
            )),
            Box::new(northnarrow_agent::combat::AuditEvidence::new(None)),
            Box::new(northnarrow_agent::combat::NoProtectedProcs),
            northnarrow_agent::combat::LadderConfig::default(),
        );
        let expected = northnarrow_agent::boot::deny_selftest::ExpectedDenial::default();
        let stopping = HostStopping::default();
        let systemd = SystemdSnapshot::default();
        // a uid of this test's own: the budget is the process's; a system
        // account's (below UID_MIN): lot 283b records a person's exec from
        // /tmp below COMBAT, a system account's stays R001's kill
        let uid = 977;
        for i in 0..150u32 {
            process_event(
                &engine,
                &exec,
                &correlation,
                &posture,
                &ladder,
                None,
                Some(&sink),
                &expected,
                &stopping,
                &systemd,
                &cow,
                &dispatcher,
                exec_from_tmp(910_000 + i, uid),
            );
        }
        dispatcher.stop(Duration::from_secs(10));
        let records = sink.queued_for_test();
        let r001: Vec<_> = records
            .iter()
            .filter(|r| format!("{:?}", r.verdict).contains("KillProcessTree"))
            .collect();
        assert_eq!(r001.len(), 150, "every acting decision is recorded");
        // lot 341: the record names the action that would have run
        assert!(
            r001.iter()
                .all(|r| r.response == "would have: KillProcessTree"),
            "{r001:#?}"
        );
        let rows = journal.rows();
        let rule_intents: Vec<_> = rows
            .iter()
            .filter(|r| {
                r.row == ActionRow::Intent && r.intent.as_ref().is_some_and(|i| i.source == "rule")
            })
            .collect();
        assert_eq!(rule_intents.len(), 150, "an intent per response");
        for i in &rule_intents {
            assert!(
                rows.iter()
                    .any(|o| o.row == ActionRow::Outcome && o.run == i.run && o.action == i.action),
                "intent {} unanswered",
                i.action
            );
        }
        let st = dispatcher.status();
        assert_eq!(st.queue.lost(), 0);
        // recorded, so never counted as held (the signed detections_held
        // rows count what was not recorded)
        let held = northnarrow_agent::detection_budget::take_held();
        assert!(
            !held.iter().any(|h| h.uid == uid),
            "an acting decision counted held: {held:?}"
        );
    }

    /// Lot 356 (pre-alpha F3-8): a sole trace is the only record of what
    /// was let through — a window's held load, its outliving, the
    /// kernel-state round's findings — and was logged and stored within
    /// NN-L-AT-001's budget for the uid: 150 refused uses of a held program
    /// by root spent it (burst 100), and the next window load's record was
    /// a held count whose sample named a process, not the program. Now
    /// each is recorded, naming its program, and none is counted held.
    #[test]
    fn a_sole_trace_is_recorded_past_the_uid_s_budget_and_names_its_program() {
        let tmp = tempfile::tempdir().unwrap();
        let exec = Executor::with_config(ExecutorConfig::for_test(tmp.path()));
        let journal = ActionJournal::memory();
        let sink = northnarrow_agent::detection_store::DetectionSink::for_test(4096, 0);
        let cow = northnarrow_agent::cow::CowGuard::off_for_test();
        let dispatcher = Dispatcher::start(
            exec.clone(),
            journal.clone(),
            Followups {
                sink: Some(sink.clone()),
                cow: cow.clone(),
            },
            None,
        );
        let engine = RuleEngine::with_default_rules();
        let correlation = CorrelationBuffer::with_default_capacity();
        let posture = PostureMachine::new();
        let ladder = northnarrow_agent::combat::CombatLadder::new(
            Box::new(northnarrow_agent::combat::SystemActuator::new(
                exec.clone(),
                None,
                true,
                journal.clone(),
            )),
            Box::new(northnarrow_agent::combat::AuditEvidence::new(None)),
            Box::new(northnarrow_agent::combat::NoProtectedProcs),
            northnarrow_agent::combat::LadderConfig::default(),
        );
        let expected = northnarrow_agent::boot::deny_selftest::ExpectedDenial::default();
        let stopping = HostStopping::default();
        let systemd = SystemdSnapshot::default();
        let judge = |e: Event| {
            process_event(
                &engine,
                &exec,
                &correlation,
                &posture,
                &ladder,
                None,
                Some(&sink),
                &expected,
                &stopping,
                &systemd,
                &cow,
                &dispatcher,
                e,
            )
        };
        // a uid of this test's own (the budget is the process's)
        let uid = 976;
        use nn_model::FsProtectOperation as Op;
        let verdict = (8u64 << 32) | 2; // a kprobe calling bpf_send_signal
        let denial = |pid: u32, op: Op, dev: u64, ino: u64| Event::FsProtectDenial {
            pid,
            uid,
            comm: "racer".to_string(),
            target_dev: dev,
            target_ino: ino,
            operation: op,
            timestamp_ns: 1_000 + u64::from(pid),
        };
        // 150 refused uses (BPF_PROG_RUN) of held program 196, new processes
        for i in 0..150u32 {
            judge(denial(
                930_000 + i,
                Op::BpfHeldUse,
                common::wire::bpf_held_dev(10, verdict),
                196,
            ));
        }
        // then the window's load of program 213, its outliving, and one of
        // each of the round's findings
        judge(denial(
            931_000,
            Op::BpfHeldLoad,
            common::wire::bpf_held_dev(0, verdict),
            213,
        ));
        judge(denial(
            931_001,
            Op::BpfHeldLoad,
            common::wire::bpf_held_dev(common::wire::BPF_HELD_OUTLIVED, verdict),
            213,
        ));
        let found = [
            Op::KernelTaint,
            Op::SysctlRootProg,
            Op::BpfUnseen,
            Op::BpfBaseline,
            Op::CpuConfined,
        ];
        for (i, op) in found.iter().enumerate() {
            judge(denial(931_010 + i as u32, *op, 0, 1));
        }
        dispatcher.stop(Duration::from_secs(10));
        let records = sink.queued_for_test();
        let of =
            |pid: u32| -> Vec<_> { records.iter().filter(|r| r.principal.pid == pid).collect() };
        let uses = records
            .iter()
            .filter(|r| (930_000..930_150).contains(&r.principal.pid))
            .count();
        assert!(uses < 150, "the uses did not spend the budget ({uses})");
        let load = of(931_000);
        assert_eq!(load.len(), 1, "the held load's record: {records:#?}");
        assert!(
            load[0]
                .response
                .contains("program id 213 loaded inside a trusted-installer window"),
            "{}",
            load[0].response
        );
        let outlived = of(931_001);
        assert_eq!(outlived.len(), 1, "the outliving's record");
        assert!(
            outlived[0].response.contains("program id 213, held"),
            "{}",
            outlived[0].response
        );
        for (i, op) in found.iter().enumerate() {
            assert_eq!(of(931_010 + i as u32).len(), 1, "{op:?} not recorded");
        }
        // the held count is the uses' alone (at most: another test of this
        // binary may take the process's counts first)
        let held: u64 = northnarrow_agent::detection_budget::take_held()
            .iter()
            .filter(|h| h.uid == uid)
            .map(|h| h.count)
            .sum();
        assert!(
            held <= 150 - uses as u64,
            "a sole trace counted held ({held})"
        );
    }

    /// The review of #687 (F1): an outsider's read-mode access during a
    /// window is the hook's verdict — the signed response never says the
    /// kernel denied it (from 6.16 the kernel may let it through), as
    /// NN-L-AT-001's record of the same refusal does not; every other
    /// outsider's refusal is still a denial in kernel.
    #[test]
    fn an_outsider_s_read_in_a_window_is_the_hook_s_verdict_not_a_kernel_denial() {
        use nn_model::{FsProtectOperation as Op, WindowRecordKind as K};
        let read = window_record_outcome(K::OutsiderRefused, Some(Op::PtraceRead), 6580);
        assert!(read.starts_with("the hook refused"), "{read}");
        assert!(read.contains("outcome not observed"), "{read}");
        assert!(!read.contains("denied in kernel"), "{read}");
        assert_eq!(
            common::ptrace_read::response(0).split(';').next(),
            Some("the hook refused"),
            "NN-L-AT-001's words"
        );
        for op in [Op::Ptrace, Op::Signal, Op::Unlink, Op::CgroupLimit] {
            let o = window_record_outcome(K::OutsiderRefused, Some(op), 6580);
            assert!(
                o.starts_with("denied in kernel (outside the trusted"),
                "{op}: {o}"
            );
        }
    }

    /// Lot 2.3a (named): a window ring's record is signed by NN-L-AT-002
    /// outside the engine, every one — 300 outsiders refused while a window
    /// is open are 300 records, High, each naming the refused operation and
    /// what the kernel did, as an eviction (High) and the window's close
    /// (Low) are; a fatal signal let through to a protected process is
    /// NN-L-AT-001's Low record saying it was not refused.
    #[test]
    fn the_window_s_records_are_signed_every_one_and_a_fatal_signal_let_through_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let exec = Executor::with_config(ExecutorConfig::for_test(tmp.path()));
        let journal = ActionJournal::memory();
        let sink = northnarrow_agent::detection_store::DetectionSink::for_test(4096, 0);
        let cow = northnarrow_agent::cow::CowGuard::off_for_test();
        let dispatcher = Dispatcher::start(
            exec.clone(),
            journal.clone(),
            Followups {
                sink: Some(sink.clone()),
                cow: cow.clone(),
            },
            None,
        );
        let engine = RuleEngine::with_default_rules();
        let correlation = CorrelationBuffer::with_default_capacity();
        let posture = PostureMachine::new();
        let ladder = northnarrow_agent::combat::CombatLadder::new(
            Box::new(northnarrow_agent::combat::SystemActuator::new(
                exec.clone(),
                None,
                true,
                journal.clone(),
            )),
            Box::new(northnarrow_agent::combat::AuditEvidence::new(None)),
            Box::new(northnarrow_agent::combat::NoProtectedProcs),
            northnarrow_agent::combat::LadderConfig::default(),
        );
        let expected = northnarrow_agent::boot::deny_selftest::ExpectedDenial::default();
        let stopping = HostStopping::default();
        let systemd = SystemdSnapshot::default();
        let judge = |e: Event| {
            process_event(
                &engine,
                &exec,
                &correlation,
                &posture,
                &ladder,
                None,
                Some(&sink),
                &expected,
                &stopping,
                &systemd,
                &cow,
                &dispatcher,
                e,
            )
        };
        use nn_model::{FsProtectOperation as Op, WindowClass, WindowRecordKind as K};
        let record = |tgid: u32, kind: K, class: WindowClass, detail: u64| Event::WindowRecord {
            tgid,
            start_ticks: 77,
            generation: 9,
            kind,
            class,
            operation: (kind == K::OutsiderRefused).then_some(Op::Unlink),
            detail,
            target_dev: 0,
            seq: u64::from(tgid),
            cpu: 0,
            boot_ns: 1,
            frozen_place: None,
            window_root: None,
        };
        for i in 0..300u32 {
            judge(record(
                933_000 + i,
                K::OutsiderRefused,
                WindowClass::Outsider,
                709,
            ));
        }
        judge(record(
            933_500,
            K::Eviction,
            WindowClass::ExecEvicted,
            common::window_tree::EVICT_ENV,
        ));
        judge(record(
            933_501,
            K::Close,
            WindowClass::NoWindow,
            common::window_tree::CLOSE_ROOT_EXIT,
        ));
        judge(Event::FsProtectDenial {
            pid: 1,
            uid: 0,
            comm: "systemd".to_string(),
            target_dev: 15,
            target_ino: 4242,
            operation: Op::FatalSignal,
            timestamp_ns: 5_000,
        });
        dispatcher.stop(Duration::from_secs(10));
        let records = sink.queued_for_test();
        let at002 = |r: &&northnarrow_agent::detection_store::DetectionRecord| {
            r.rule_id.as_deref() == Some("NN-L-AT-002_TreeWindowRecord")
        };
        let outsiders: Vec<_> = records
            .iter()
            .filter(at002)
            .filter(|r| (933_000..933_300).contains(&r.principal.pid))
            .collect();
        assert_eq!(outsiders.len(), 300, "every outsider's record");
        for r in &outsiders {
            assert_eq!(r.severity, nn_model::Severity::High);
            assert_eq!(r.operation.as_deref(), Some("unlink"));
            assert!(
                r.response
                    .starts_with("denied in kernel (outside the trusted-installer"),
                "{}",
                r.response
            );
        }
        let of = |pid: u32| -> Vec<_> {
            records
                .iter()
                .filter(at002)
                .filter(|r| r.principal.pid == pid)
                .collect()
        };
        let evicted = of(933_500);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].severity, nn_model::Severity::High);
        assert!(evicted[0].response.contains("its lift taken away"));
        let closed = of(933_501);
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].severity, nn_model::Severity::Low);
        assert!(closed[0].response.contains("window closed in kernel"));
        let fatal: Vec<_> = records
            .iter()
            .filter(|r| r.operation.as_deref() == Some("fatal_signal"))
            .collect();
        assert_eq!(fatal.len(), 1, "{records:#?}");
        assert_eq!(fatal[0].severity, nn_model::Severity::Low);
        assert!(
            fatal[0]
                .response
                .starts_with("not refused: signal 15 to protected pid 4242 let through"),
            "{}",
            fatal[0].response
        );
    }

    /// The review of #565 (F2): the round's findings spent the budget of
    /// NN-L-AT-001 for uid 0 (the round's records are uid 0's): root made
    /// BPF objects at will, and its next decisive refusals were held counts
    /// naming nothing. A sole trace now takes no token — bounded by the
    /// round's quota, the rest in its summary record — so after 300 of
    /// them a refused unlink of the same uid is recorded by name, and the
    /// summary is recorded with its counts.
    #[test]
    fn a_flood_of_sole_traces_leaves_the_uid_s_decisive_refusals_their_records() {
        let tmp = tempfile::tempdir().unwrap();
        let exec = Executor::with_config(ExecutorConfig::for_test(tmp.path()));
        let journal = ActionJournal::memory();
        let sink = northnarrow_agent::detection_store::DetectionSink::for_test(4096, 0);
        let cow = northnarrow_agent::cow::CowGuard::off_for_test();
        let dispatcher = Dispatcher::start(
            exec.clone(),
            journal.clone(),
            Followups {
                sink: Some(sink.clone()),
                cow: cow.clone(),
            },
            None,
        );
        let engine = RuleEngine::with_default_rules();
        let correlation = CorrelationBuffer::with_default_capacity();
        let posture = PostureMachine::new();
        let ladder = northnarrow_agent::combat::CombatLadder::new(
            Box::new(northnarrow_agent::combat::SystemActuator::new(
                exec.clone(),
                None,
                true,
                journal.clone(),
            )),
            Box::new(northnarrow_agent::combat::AuditEvidence::new(None)),
            Box::new(northnarrow_agent::combat::NoProtectedProcs),
            northnarrow_agent::combat::LadderConfig::default(),
        );
        let expected = northnarrow_agent::boot::deny_selftest::ExpectedDenial::default();
        let stopping = HostStopping::default();
        let systemd = SystemdSnapshot::default();
        let judge = |e: Event| {
            process_event(
                &engine,
                &exec,
                &correlation,
                &posture,
                &ladder,
                None,
                Some(&sink),
                &expected,
                &stopping,
                &systemd,
                &cow,
                &dispatcher,
                e,
            )
        };
        // a uid of this test's own (the budget is the process's)
        let uid = 977;
        use nn_model::FsProtectOperation as Op;
        let event = |pid: u32, op: Op, dev: u64, ino: u64| Event::FsProtectDenial {
            pid,
            uid,
            comm: "kernel".to_string(),
            target_dev: dev,
            target_ino: ino,
            operation: op,
            timestamp_ns: 1_000 + u64::from(pid),
        };
        // ten rounds of a flood at the quota: 32 unseen objects and the
        // summary each
        for i in 0..300u32 {
            judge(event(940_000 + i, Op::BpfUnseen, 0, u64::from(i)));
        }
        let summary = common::wire::SoleTraceSummary {
            unseen: 11_968,
            quota: 32,
            ..Default::default()
        };
        judge(event(
            941_000,
            Op::SoleTraceSummary,
            summary.target_dev(),
            summary.target_ino(),
        ));
        // then a decisive refusal of the same uid
        judge(event(941_001, Op::Unlink, 2049, 77));
        dispatcher.stop(Duration::from_secs(10));
        let records = sink.queued_for_test();
        let of =
            |pid: u32| -> Vec<_> { records.iter().filter(|r| r.principal.pid == pid).collect() };
        let unseen = records
            .iter()
            .filter(|r| (940_000..940_300).contains(&r.principal.pid))
            .count();
        assert_eq!(unseen, 300, "every sole trace recorded");
        let s = of(941_000);
        assert_eq!(s.len(), 1, "the summary's record");
        assert!(
            s[0].response
                .contains("11968 findings of the kernel-state round past its quota of 32"),
            "{}",
            s[0].response
        );
        assert_eq!(
            of(941_001).len(),
            1,
            "the refused unlink held back by the sole traces"
        );
    }

    /// R12c (lab PR 270): the exploit guard's kills in the kernel are
    /// recorded whatever the budget (120 of them, past its burst of 100);
    /// a Log decision runs nothing — no intent — and is recorded within it.
    #[test]
    fn the_kernel_s_kills_are_recorded_past_the_budget_and_a_log_decision_runs_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        // enforcing: nothing here acts (the kernel killed, `nc` is logged)
        let exec = Executor::with_config(ExecutorConfig {
            dry_run: false,
            ..ExecutorConfig::for_test(tmp.path())
        });
        let journal = ActionJournal::memory();
        let sink = northnarrow_agent::detection_store::DetectionSink::for_test(4096, 0);
        let cow = northnarrow_agent::cow::CowGuard::off_for_test();
        let dispatcher = Dispatcher::start(
            exec.clone(),
            journal.clone(),
            Followups {
                sink: Some(sink.clone()),
                cow: cow.clone(),
            },
            None,
        );
        let engine = RuleEngine::with_default_rules();
        let correlation = CorrelationBuffer::with_default_capacity();
        let posture = PostureMachine::new();
        let ladder = northnarrow_agent::combat::CombatLadder::new(
            Box::new(northnarrow_agent::combat::SystemActuator::new(
                exec.clone(),
                None,
                true,
                journal.clone(),
            )),
            Box::new(northnarrow_agent::combat::AuditEvidence::new(None)),
            Box::new(northnarrow_agent::combat::NoProtectedProcs),
            northnarrow_agent::combat::LadderConfig::default(),
        );
        let expected = northnarrow_agent::boot::deny_selftest::ExpectedDenial::default();
        let stopping = HostStopping::default();
        let systemd = SystemdSnapshot::default();
        let judge = |e: Event| {
            process_event(
                &engine,
                &exec,
                &correlation,
                &posture,
                &ladder,
                None,
                Some(&sink),
                &expected,
                &stopping,
                &systemd,
                &cow,
                &dispatcher,
                e,
            )
        };
        use nn_core::decision::rules::epg::testutil::epg_event;
        for _ in 0..120 {
            judge(epg_event(nn_model::EpgKind::CredNoMechanism, true));
        }
        let mut nc = exec_from_tmp(7_777, 77_002);
        if let Event::ProcessSpawn { comm, filename, .. } = &mut nc {
            *comm = "nc".to_string();
            *filename = "/usr/bin/nc".to_string();
        }
        judge(nc);
        dispatcher.stop(Duration::from_secs(10));
        let records = sink.queued_for_test();
        let killed = records
            .iter()
            .filter(|r| r.response.contains("killed in kernel"))
            .count();
        assert_eq!(killed, 120, "every kernel kill recorded");
        let nc_records: Vec<_> = records
            .iter()
            .filter(|r| r.principal.pid == 7_777)
            .collect();
        assert_eq!(nc_records.len(), 1, "{records:#?}");
        assert_eq!(
            nc_records[0].response, "none",
            "a Log decision runs nothing"
        );
        // R12c-3: the run's end is the journal's one row (the stop's)
        assert!(
            journal
                .rows()
                .iter()
                .all(|r| r.row == northnarrow_agent::response::journal::ActionRow::RunEnded),
            "no action: no intent ({:#?})",
            journal.rows()
        );
    }

    /// Lot 378 (named, the rc10 soak on Ubuntu 26.04: NN-L-EPG-001 High and
    /// the posture ENGAGED at a reboot — `blkdeactivate`, lvm2's stop
    /// command, the guard's degraded evidence 0.9 s after the reboot
    /// command, the watch's last answer the `running` of just before): the
    /// degraded evidence waits for systemd's answer asked after it; while
    /// systemd stops the host it is recorded Medium ("UNKNOWN"), the host
    /// stands down and the posture is not driven. The attack shapes keep
    /// their verdicts: a gain the guard saw happen, at the shutdown,
    /// Critical; the same degraded evidence while the host runs, High and
    /// driving the posture.
    #[test]
    fn the_guard_s_degraded_evidence_at_a_shutdown_is_unknown_and_drives_nothing() {
        use nn_core::decision::rules::epg::testutil::epg_event;
        use nn_model::posture_types::PostureKind;
        // `answer`: systemd's, asked after the evidence; `stopped`: the
        // host already known to stop (a shutdown's signal judged before)
        let run = |answer: &str, stopped: bool| {
            let tmp = tempfile::tempdir().unwrap();
            let exec = Executor::with_config(ExecutorConfig::for_test(tmp.path()));
            let journal = ActionJournal::memory();
            let sink = northnarrow_agent::detection_store::DetectionSink::for_test(4096, 0);
            let cow = northnarrow_agent::cow::CowGuard::off_for_test();
            let dispatcher = Dispatcher::start(
                exec.clone(),
                journal.clone(),
                Followups {
                    sink: Some(sink.clone()),
                    cow: cow.clone(),
                },
                None,
            );
            let engine = RuleEngine::with_default_rules();
            let correlation = CorrelationBuffer::with_default_capacity();
            let posture = PostureMachine::new();
            let ladder = northnarrow_agent::combat::CombatLadder::new(
                Box::new(northnarrow_agent::combat::SystemActuator::new(
                    exec.clone(),
                    None,
                    true,
                    journal.clone(),
                )),
                Box::new(northnarrow_agent::combat::AuditEvidence::new(None)),
                Box::new(northnarrow_agent::combat::NoProtectedProcs),
                northnarrow_agent::combat::LadderConfig::default(),
            );
            let expected = northnarrow_agent::boot::deny_selftest::ExpectedDenial::default();
            let stopping = HostStopping::default();
            if stopped {
                stopping.stand_down(&ladder);
            }
            let systemd = SystemdSnapshot::default();
            systemd
                .0
                .watched
                .store(!stopped, std::sync::atomic::Ordering::Release);
            let judge = |e: Event| {
                process_event(
                    &engine,
                    &exec,
                    &correlation,
                    &posture,
                    &ladder,
                    None,
                    Some(&sink),
                    &expected,
                    &stopping,
                    &systemd,
                    &cow,
                    &dispatcher,
                    e,
                )
            };
            // a uid of this test's own (the budget is the process's)
            let task = |pid: u32, ts: u64, lost: bool| {
                let mut e = epg_event(nn_model::EpgKind::CredNoMechanism, false);
                if let Event::ExploitPostcondition {
                    pid: p,
                    tid,
                    uid,
                    comm,
                    before,
                    after,
                    variant,
                    caught_at,
                    baseline_lost,
                    rebaselined,
                    timestamp_ns,
                    ..
                } = &mut e
                {
                    (*p, *tid, *uid, *timestamp_ns) = (pid, pid, 978, ts);
                    *comm = "blkdeactivate".into();
                    *variant = nn_model::GuardVariant::Lite;
                    *caught_at = nn_model::CatchPoint::Capable;
                    if lost {
                        *before = *after;
                        (*baseline_lost, *rebaselined) = (true, true);
                    }
                }
                e
            };
            // the watch's answer asked before the evidence
            let t0 = Instant::now();
            systemd.store(t0, 1_000, Some("running".into()));
            judge(task(978_001, 1_500, true));
            let deferred = std::mem::take(&mut *systemd.0.deferred.lock());
            if stopped {
                // known to stop: judged at once, whatever the snapshot says
                assert!(deferred.is_empty(), "not handed over");
            } else {
                assert_eq!(deferred.len(), 1, "handed to the watch");
                assert!(sink.queued_for_test().is_empty(), "not judged yet");
            }
            // the watch asks at once, after it, and hands it back
            systemd.store(Instant::now(), 1_600, Some(answer.into()));
            for e in &deferred {
                systemd.0.handed.lock().insert(super::super::signal_key(e));
            }
            for e in deferred {
                judge(e);
            }
            let posture_after = posture.current_kind();
            // a gain the guard saw happen, after it
            judge(task(978_002, 1_700, false));
            dispatcher.stop(Duration::from_secs(10));
            let records = sink.queued_for_test();
            let of = |pid: u32| -> Vec<_> {
                records.iter().filter(|r| r.principal.pid == pid).collect()
            };
            let (lost, seen) = (of(978_001), of(978_002));
            assert_eq!((lost.len(), seen.len()), (1, 1), "{records:#?}");
            assert_eq!(
                seen[0].severity,
                nn_model::Severity::Critical,
                "a gain seen"
            );
            (
                lost[0].severity,
                lost[0].confidence,
                posture_after,
                stopping.is_stopping(),
            )
        };
        let (severity, _, posture_at, stood_down) = run("stopping", false);
        assert_eq!(
            severity,
            nn_model::Severity::Medium,
            "unknown at a shutdown"
        );
        assert_eq!(posture_at, PostureKind::Observing, "the posture not driven");
        assert!(stood_down, "the host stood down");
        let (severity, _, posture_at, _) = run("running", true);
        assert_eq!(
            severity,
            nn_model::Severity::Medium,
            "the host known to stop"
        );
        assert_eq!(posture_at, PostureKind::Observing);
        let (severity, _, posture_at, stood_down) = run("running", false);
        assert_eq!(severity, nn_model::Severity::High, "outside a shutdown");
        assert_ne!(posture_at, PostureKind::Observing, "the posture driven");
        assert!(!stood_down);
    }

    /// The review of #672 (F1): `nn-admin feedback-report` counts a record
    /// by the form its response begins with
    /// (`nn_admin::feedback_report::RESPONSE_FORMS`), never by its sensor:
    /// it counted every anti-tamper record as a denial, the let-through
    /// ones (`not refused: …`) too. Every anti-tamper response the agent
    /// writes — one denial record of each operation, the held load's
    /// outliving, a held use of an unread slot, a memory view's open, one
    /// record of each window ring kind — begins with a form the report
    /// knows, and the one it says: a let-through is never a denial. A new
    /// wording fails here until the report knows how to count it.
    #[test]
    fn every_anti_tamper_response_has_a_form_the_feedback_report_knows() {
        use nn_admin::feedback_report::{Outcome, outcome_of, response_form};
        use nn_model::{FsProtectOperation as Op, WindowClass, WindowRecordKind as K};
        let tmp = tempfile::tempdir().unwrap();
        let exec = Executor::with_config(ExecutorConfig::for_test(tmp.path()));
        let journal = ActionJournal::memory();
        let sink = northnarrow_agent::detection_store::DetectionSink::for_test(4096, 0);
        let cow = northnarrow_agent::cow::CowGuard::off_for_test();
        let dispatcher = Dispatcher::start(
            exec.clone(),
            journal.clone(),
            Followups {
                sink: Some(sink.clone()),
                cow: cow.clone(),
            },
            None,
        );
        let engine = RuleEngine::with_default_rules();
        let correlation = CorrelationBuffer::with_default_capacity();
        let posture = PostureMachine::new();
        let ladder = northnarrow_agent::combat::CombatLadder::new(
            Box::new(northnarrow_agent::combat::SystemActuator::new(
                exec.clone(),
                None,
                true,
                journal.clone(),
            )),
            Box::new(northnarrow_agent::combat::AuditEvidence::new(None)),
            Box::new(northnarrow_agent::combat::NoProtectedProcs),
            northnarrow_agent::combat::LadderConfig::default(),
        );
        let expected = northnarrow_agent::boot::deny_selftest::ExpectedDenial::default();
        let stopping = HostStopping::default();
        let systemd = SystemdSnapshot::default();
        let judge = |e: Event| {
            process_event(
                &engine,
                &exec,
                &correlation,
                &posture,
                &ladder,
                None,
                Some(&sink),
                &expected,
                &stopping,
                &systemd,
                &cow,
                &dispatcher,
                e,
            )
        };
        // each record a uid of its own: the record budget is per uid
        let denial = |pid: u32, op: Op, dev: u64| Event::FsProtectDenial {
            pid,
            uid: pid,
            comm: "probe".to_string(),
            target_dev: dev,
            target_ino: 7,
            operation: op,
            timestamp_ns: 1_000 + u64::from(pid),
        };
        let mut pid = 952_000u32;
        let mut operations = 0;
        for byte in 0..=u8::MAX {
            let op = Op::from_wire(byte);
            if matches!(op, Op::Unknown(_)) {
                continue;
            }
            pid += 1;
            operations += 1;
            judge(denial(pid, op, 0));
        }
        // the branches a record's own fields choose
        for (op, dev) in [
            (
                Op::BpfHeldLoad,
                common::wire::bpf_held_dev(common::wire::BPF_HELD_OUTLIVED, 0),
            ),
            (
                Op::BpfHeldUse,
                common::wire::bpf_held_dev(common::wire::BPF_HELD_SLOT_UNREAD, 0),
            ),
            (Op::PtraceRead, common::ptrace_read::VIEW_OPEN),
        ] {
            pid += 1;
            judge(denial(pid, op, dev));
        }
        for byte in 0..=u8::MAX {
            let kind = K::from_wire(byte);
            if matches!(kind, K::Unknown(_)) {
                continue;
            }
            pid += 1;
            let outsider = kind == K::OutsiderRefused;
            judge(Event::WindowRecord {
                tgid: pid,
                start_ticks: 77,
                generation: 9,
                kind,
                class: if outsider {
                    WindowClass::Outsider
                } else {
                    WindowClass::NoWindow
                },
                operation: outsider.then_some(Op::Unlink),
                detail: 0,
                target_dev: 0,
                seq: u64::from(pid),
                cpu: 0,
                boot_ns: 1,
                frozen_place: None,
                window_root: None,
            });
        }
        dispatcher.stop(Duration::from_secs(10));
        let records = sink.queued_for_test();
        let at: Vec<_> = records
            .iter()
            .filter(|r| {
                r.rule_id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("NN-L-AT-"))
            })
            .collect();
        assert!(
            at.len() >= operations,
            "{} anti-tamper records of {operations} operations",
            at.len()
        );
        for r in &at {
            let Some((_, form)) = response_form(&r.response) else {
                panic!(
                    "{:?} ({:?}): a response of no form nn-admin feedback-report knows: {}",
                    r.rule_id, r.operation, r.response
                );
            };
            assert_eq!(outcome_of(Some(&r.response)), form);
            if r.response.starts_with("not refused") {
                assert_eq!(form, Outcome::Alerted, "{}", r.response);
            }
            if r.response.starts_with("denied in kernel") {
                assert_eq!(form, Outcome::Denied, "{}", r.response);
            }
        }
        let count = |o: Outcome| {
            at.iter()
                .filter(|r| outcome_of(Some(&r.response)) == o)
                .count()
        };
        assert!(count(Outcome::Alerted) > 0 && count(Outcome::Denied) > 0);
        // the review's own case: a fatal signal let through
        let fatal = at
            .iter()
            .find(|r| r.operation.as_deref() == Some("fatal_signal"))
            .expect("the fatal signal's record");
        assert_eq!(outcome_of(Some(&fatal.response)), Outcome::Alerted);
    }
}
