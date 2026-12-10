//! `BootPhase::Attach` and `BootPhase::SelfTest` (R11a, lab PR 261: from
//! `main.rs`): the eBPF object, the sensors and the deny hooks attach on
//! the proof the integrity checks gave (R11b, lab PR 262:
//! `IntegrityVerified`, and the state files bootstrapped before), then one
//! deny hook is exercised against the agent itself.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use nn_proto::admin_signed_payload::OverlayKind;
use northnarrow_agent::boot::{BootPhase, BootSequence, BootStep, checks};
use northnarrow_agent::net::dns_cache::DnsCache;
use northnarrow_agent::net::flow_tracker::FlowTracker;
use northnarrow_agent::posture::AuthSessionTracker;
use northnarrow_agent::sensors::SensorMultiplexer;
use tracing::{debug, error, info, warn};

use super::cli::{Cli, DnsSensor, ExecSensor, ExploitGuard, FileOpenSensor};
use super::refusal::{self, Refusal};
use super::state::StateReady;

/// What [`load`] attached.
pub(crate) struct Attached {
    /// The process lineage the posture, the rules and the pumps share.
    pub(crate) lineage: AuthSessionTracker,
    pub(crate) flow_tracker: Arc<parking_lot::Mutex<FlowTracker>>,
    pub(crate) dns_cache: Arc<DnsCache>,
    /// Lot 275 (NN-L-NET-028): the resolved table, and the TLS pump's
    /// ingest the net drain's closes wait on.
    pub(crate) resolved: Arc<northnarrow_agent::net::resolved::ResolvedTable>,
    pub(crate) tls_ingest: Arc<northnarrow_agent::net::dns_ingest::DnsIngest>,
    pub(crate) execq_mode: northnarrow_agent::execq::Mode,
    pub(crate) execpol_mode: northnarrow_agent::execpol::Mode,
    /// R11c (lab PR 264): the exec guards the load installed, with their
    /// configuration and the kernel objects their controllers start on.
    pub(crate) exec_guards: northnarrow_agent::exec_guards::AgentExecGuards,
    /// Where the ids of the agent's BPF programs go (DEP-006).
    pub(crate) own_prog_ids_file: Option<PathBuf>,
    pub(crate) sensor: SensorMultiplexer,
    /// The network drain's rings.
    pub(crate) net_bufs: northnarrow_agent::sensors::multiplexer::NetRingBufs,
    /// The exploit guard off or unavailable, signed once the audit log is
    /// open.
    pub(crate) exploit_guard_degraded: Option<String>,
    /// R11c (lab PR 264): the running exploit guard (`None`: off or
    /// unavailable) — its sampler's audit log, which the attest phase
    /// binds, and its response, which the response phase sets.
    pub(crate) exploit_guard: Option<northnarrow_agent::sensors::epg::ExploitGuard>,
    /// R11c (lab PR 264): what the deny hooks' attach found — the deny
    /// side, for the trust level and the manifest, and the degraded states,
    /// signed by the attest phase (process-wide statics until then).
    pub(crate) anti_tamper: northnarrow_agent::anti_tamper::AttachReport,
    /// R14b: the workers' supervisor, started at the head of this phase.
    pub(crate) workers: nn_linux::worker::Workers,
    /// Lot 2.4b (B4): an upgrade's handover, the predecessor's set adopted
    /// — released by [`spawn_handover_release`] once this start proves
    /// itself.
    pub(crate) handover: Option<PendingHandover>,
    /// Lot 2.4b: a handover directory this start did not take (a
    /// leftover): signed once the audit log is open
    /// ([`note_handover_leftover`]).
    pub(crate) leftover: Option<northnarrow_agent::anti_tamper::handover::Leftover>,
    /// Fix round 4 of #662 (P3-C): the handover family thread's records,
    /// kept until the start opens its audit log, signed from then on
    /// (`handover::open_family_log`). `None`: no family thread.
    pub(crate) handover_family:
        Option<std::sync::Arc<northnarrow_agent::anti_tamper::handover::FamilySink>>,
}

/// Lot 2.4b (B4): the predecessor's set this start adopted per its signed
/// manifest, still attached and enforcing.
pub(crate) struct PendingHandover {
    manifest: northnarrow_agent::anti_tamper::handover::Manifest,
    predecessor: antitamper_bpf::held::Predecessor,
    attached_boot_ns: u64,
    /// The predecessor's window kept alive until the proof.
    renewal: northnarrow_agent::anti_tamper::handover::WindowRenewal,
    /// Fix round 3 of #662 (HGB): the pin root this start proved its own in
    /// place of the predecessor's next root (signed High,
    /// [`note_handover_root_taken`]).
    root_taken: Option<String>,
    /// Lot 2.8i (the lab of #689): said before the release's first unlink —
    /// the family thread's handle (`handover::ReleaseBegun`).
    release_begun: Option<std::sync::Arc<northnarrow_agent::anti_tamper::handover::ReleaseBegun>>,
}

/// Lot 2.4b (B4, requirements 4 and 5, and the coordinator's rule "a
/// leftover never blocks protection"): an upgrade's handover pending — the
/// predecessor's pin root moved aside (`antitamper_bpf::handover_dir`).
/// Taken (`handover::take`) only with its signed manifest verified with
/// the agent's key, the new pin root fresh (or this handover's own after a
/// crash) and only the pins the manifest names adopted (each link held),
/// the rest foreign; then the predecessor's window renewed while the
/// handover is pending. Any of it failing makes the directory a leftover:
/// nothing adopted nor released, this start goes on alone on its own root
/// (its finding signed once the audit log is open). A manifest left
/// without a handover (a rollback's) is removed. Before anything of this
/// start is pinned.
fn adopt_handover(
    refusals: &refusal::Context<'_>,
) -> (
    Option<PendingHandover>,
    Option<northnarrow_agent::anti_tamper::handover::Leftover>,
) {
    use northnarrow_agent::anti_tamper::handover as ho;
    let root = std::path::Path::new(northnarrow_agent::anti_tamper::DEFAULT_BPFFS_ROOT);
    let manifest_path = std::path::Path::new(ho::MANIFEST_PATH);
    let Some(dir) = antitamper_bpf::handover_dir(root) else {
        return (None, None);
    };
    // no handover directory: a manifest there is a finished or rolled-back
    // upgrade's — removed once the state directory's dance is held
    // ([`remove_finished_manifest`])
    if !antitamper_bpf::kernel_roots::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        return (None, None);
    }
    // fix round 2 of #662 (N3): a root this start cannot prove its own —
    // the handover set's protected directory, or made again, protected in
    // that set and empty — is never loaded on
    let taken = ho::with_handover_set(&dir, |proof| {
        ho::take(
            &dir,
            root,
            manifest_path,
            refusals.key.verifying_half(),
            proof,
            |dir, pins| {
                antitamper_bpf::held::adopt_predecessor(dir, pins).map_err(|e| format!("{e:#}"))
            },
        )
    });
    let (manifest, predecessor, root_taken) = match taken {
        ho::Taken::Adopted {
            manifest,
            predecessor,
            root_taken,
        } => (manifest, predecessor, root_taken),
        ho::Taken::Leftover(l) => {
            error!(
                dir = %dir.display(),
                why = %l.why,
                entries = l.total,
                "anti-tamper handover: a leftover, not taken — this start enforces alone on its own pin root; its pins are foreign (signed), never adopted nor released"
            );
            return (None, Some(l));
        }
    };
    ho::note_adopted(predecessor.adopted());
    let (pins, links) = predecessor.counts();
    info!(
        generation = manifest.generation,
        pins,
        links,
        foreign = predecessor.foreign().len(),
        missing = predecessor.missing().len(),
        "anti-tamper handover: the predecessor's set adopted per its signed manifest (it stays enforcing until this start proves itself)"
    );
    // its window kept alive while this start loads (renewed, never past
    // its deadline)
    let renewal = ho::WindowRenewal::start(dir.clone(), manifest.generation);
    (
        Some(PendingHandover {
            manifest,
            predecessor,
            attached_boot_ns: 0,
            renewal,
            root_taken,
            release_begun: None,
        }),
        None,
    )
}

/// Lot 2.4b (lab round 4, H1): no handover taken and no leftover — a
/// manifest in the state directory is a finished or rolled-back upgrade's,
/// removed inside the state directory's dance (`state_dir`; `+i` refuses a
/// plain unlink: the start's own removal was refused, and the next
/// upgrade's rename over the stale manifest with it). No dance (a start
/// without the protected inodes): a plain removal, which `+i` may refuse.
pub(crate) fn remove_finished_manifest(
    state_dir: Option<&dyn northnarrow_agent::chainlog::ProtectionManager>,
) {
    use northnarrow_agent::anti_tamper::handover as ho;
    let path = std::path::Path::new(ho::MANIFEST_PATH);
    match ho::remove_manifest(
        path,
        state_dir.unwrap_or(&northnarrow_agent::chainlog::NoProtection),
    ) {
        Ok(true) => info!(
            "anti-tamper handover: a manifest without a handover directory removed (a finished or rolled-back upgrade)"
        ),
        Ok(false) => {}
        Err(e) => {
            warn!(error = %e, "anti-tamper handover: a finished upgrade's manifest not removed")
        }
    }
}

/// Lot 2.4b (the coordinator's rule): a handover directory this start did
/// not take — one High finding, signed, naming it and its entries (the
/// census signs each as a foreign pin), and the installer's word
/// (`alone`): this start runs on its own set, attached and self-tested;
/// the installer removes the leftover inside its window.
pub(crate) fn note_handover_leftover(
    leftover: Option<northnarrow_agent::anti_tamper::handover::Leftover>,
    audit_log: &super::evidence::AuditHandle,
) {
    use northnarrow_agent::anti_tamper::handover as ho;
    let Some(l) = leftover else {
        return;
    };
    let root = std::path::Path::new(northnarrow_agent::anti_tamper::DEFAULT_BPFFS_ROOT);
    let dir = antitamper_bpf::handover_dir(root).unwrap_or_default();
    northnarrow_agent::self_integrity::report_event(
        audit_log.as_ref(),
        &northnarrow_agent::self_integrity::Finding {
            kind: ho::HANDOVER_LEFTOVER_KIND,
            detail: l.detail(&dir),
        },
    );
    // fix round 4 of #662 (P2-A): no pin root proven — High, its own kind
    if let Some(detail) = l.unproven_detail() {
        northnarrow_agent::self_integrity::report_event(
            audit_log.as_ref(),
            &northnarrow_agent::self_integrity::Finding {
                kind: ho::HANDOVER_ROOT_UNPROVEN_KIND,
                detail,
            },
        );
    }
    if let Err(e) = ho::write_state(
        std::path::Path::new(ho::STATE_PATH),
        &ho::State::Alone(l.generation, l.why.clone()),
    ) {
        warn!(error = %e, "anti-tamper handover: the state not written");
    }
}

/// Lot 2.4b (fix round 3 of #662, HGB): a handover adopted on a pin root
/// that was not the predecessor's next root but one this start proved its
/// own (the name taken by another directory, set aside: its entries are
/// the census's foreign pins) — one High finding, signed.
pub(crate) fn note_handover_root_taken(
    handover: Option<&PendingHandover>,
    audit_log: &super::evidence::AuditHandle,
) {
    use northnarrow_agent::anti_tamper::handover as ho;
    let Some(taken) = handover.and_then(|h| h.root_taken.as_deref()) else {
        return;
    };
    northnarrow_agent::self_integrity::report_event(
        audit_log.as_ref(),
        &northnarrow_agent::self_integrity::Finding {
            kind: ho::HANDOVER_ROOT_TAKEN_KIND,
            detail: format!(
                "the upgrade's handover was adopted on a pin root this start proved its own (made \
                 exclusively, protected in the handover's set, found empty), not the one the \
                 predecessor made: {taken}"
            ),
        },
    );
}

/// `BootPhase::Attach`: the eBPF object loads and the sensors attach
/// (`SensorMultiplexer::start_with_net`), the deny hooks attach and the
/// agent registers in them (`attach_anti_tamper`), the exploit guard
/// attaches. The load, the pins and every attach take `verified`, which
/// only [`crate::boot::integrity::check`] holds (R11b, lab PR 262: the
/// plan's `attach(&IntegrityVerified, &StateReady)`): nothing reaches the
/// kernel before every integrity check has passed, and the state files the
/// deny hooks protect were bootstrapped before (`_state`, which only
/// [`crate::boot::state::bootstrap`] builds). A load or an attach that
/// fails refuses the start, signed (`refusals`, into `audit`, the log the
/// integrity phase opened); what attached before it stays pinned — the deny
/// hooks that did attach keep protecting the agent's files.
/// Lot 2.4b: once the start attached its set (the FIM observers last), a
/// previous start's pin of a program of the set pinned by name that this
/// start does not run (its option off now, its attach refused) is retired:
/// what the operator turned off does not go on running from a pin.
pub(crate) fn retire_unattached_set() {
    let Some(root) = antitamper_bpf::set_root() else {
        return;
    };
    let retired = antitamper_bpf::retire_unattached_set(root);
    if !retired.is_empty() {
        warn!(
            pins = ?retired,
            "a previous start's pins of programs this start does not run retired"
        );
    }
    // Lot 2.4b (part 9): the end of the start's pinning — from here the pin
    // root holds this start's set only (a reader of the pins waits for it)
    let links = antitamper_bpf::held::held_now()
        .into_iter()
        .filter(|(p, kind, _)| {
            *kind == antitamper_bpf::held::Kind::Link
                && p.parent() == Some(root)
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .and_then(antitamper_bpf::previous_set_pin)
                    .is_some()
        })
        .count();
    info!(
        links,
        retired = retired.len(),
        "the start's set pinned by name attached: a previous start's pins of it replaced or retired"
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn load(
    cli: &Cli,
    boot: &mut BootSequence,
    verified: &northnarrow_agent::boot::IntegrityVerified,
    _state: &StateReady,
    overlay_gate: &Arc<northnarrow_agent::config::overlay_auth::OverlayGate>,
    refusals: &refusal::Context<'_>,
    audit: &mut checks::AuditOpen,
    bpf_lsm: &northnarrow_agent::boot::lsm::BpfLsm,
    image: std::io::Result<nn_linux::worker::SelfImage>,
    export_on: bool,
    detect_only: bool,
) -> Result<Attached> {
    // R14b (plan §3.1, §3.5): the workers first — the parse worker ready
    // when the DNS pump's first records come; its pid registered once the
    // deny hooks below are attached (`super::workers::arm`).
    let workers = super::workers::start(cli, image, export_on);
    // Lot 2.4b (B4): an upgrade's handover — adopted before this start pins
    // anything into the fresh root
    let (mut handover, leftover) = adopt_handover(refusals);
    // Lot 2.4b: every LSM program of the set pinned — the observers and
    // guards that lived with the process are pinned by name in the pin root
    // from here on (`antitamper_bpf::attach_set_lsm`): a restart, an
    // upgrade or a crash no longer detaches them
    if let Some(root) = northnarrow_agent::anti_tamper::prepare_pin_root() {
        antitamper_bpf::pin_set_in(root);
    }
    // Process-lineage cache shared by the posture triggers and the FIM
    // rules' package-manager carve-out (review 49): "does this writer
    // descend from dpkg/rpm/dnf?". Fed from Event::ProcessSpawn by the
    // posture trigger detector; reads /proc on a cache miss.
    // External audit POS-003: every cached exec checked against the
    // process its pid names now. External audit NETR-008: built before
    // the sensors so the network pumps name each flow's image with it.
    let lineage = AuthSessionTracker::for_host();

    // Tappa 10 N9 — build the shared net state BEFORE starting the
    // sensor multiplexer so the TcpConnect + DnsQuery pumps can
    // feed the FlowTracker / DnsCache the instant they start
    // pumping. NetWiring is Arc-shared with the net drain task
    // spawned further down.
    let flow_tracker = Arc::new(parking_lot::Mutex::new(FlowTracker::default()));
    let dns_cache = Arc::new(DnsCache::default());
    // Lot 275 (C07, NN-L-NET-028): which process resolved which address,
    // and how far the TLS ClientHello pump has read its ring.
    let resolved = Arc::new(northnarrow_agent::net::resolved::ResolvedTable::default());
    let tls_ingest = Arc::new(northnarrow_agent::net::dns_ingest::DnsIngest::default());
    let net_wiring = northnarrow_agent::sensors::multiplexer::NetWiring {
        flow_tracker: Arc::clone(&flow_tracker),
        dns_cache: Arc::clone(&dns_cache),
        lineage: lineage.clone(),
        resolved: Arc::clone(&resolved),
        tls_ingest: Arc::clone(&tls_ingest),
    };
    // R11c (lab PR 264): what the load is told — it was set in process-wide
    // switches before the multiplexer started.
    let mut plan = northnarrow_agent::sensors::multiplexer::LoadPlan {
        // Tappa 10.9 step 2: which exec sensor the multiplexer attaches.
        exec_lsm: cli.exec_sensor == ExecSensor::Lsm,
        // Review 69: `sys_enter_openat` emits from the start only in
        // tracepoint mode; otherwise `start_open_sensor` decides.
        open_tracepoint: cli.file_open_sensor == FileOpenSensor::Tracepoint,
        // Tappa 10.9 step 3: which DNS sensor the multiplexer attaches.
        dns_skb: cli.dns_sensor == DnsSensor::Skb,
        // R13 (lab PR 271): a start under the degraded-mode opt-in on a
        // kernel without `bpf` in its active LSM list: the exec and file-open
        // sensors take their tracepoints (an LSM program would never run)
        lsm_absent: matches!(bpf_lsm, northnarrow_agent::boot::lsm::BpfLsm::Absent { .. }),
        // R14b: the DNS pump's names go to the parse worker
        parse: Some(workers.clone()),
        ..Default::default()
    };
    // Lab PR 223 (EXPERIMENTAL): the exec quarantine's mode, before the
    // multiplexer writes it into the kernel (lot 341: the start's one gate,
    // the executor's: a detect-only or `alpha` agent observes).
    let execq_cfg = cli.execq_config(detect_only);
    let execq_mode = execq_cfg.mode;
    // Lab PR 226 (EXPERIMENTAL): the exec policy, its signed table read
    // now (the kernel configuration is written and frozen when the
    // multiplexer starts); a detect-only agent audits.
    let execpol_cfg = {
        use northnarrow_agent::execpol::{self as ep, Mode};
        let mode = execpol_mode(cli.exec_policy, detect_only);
        let boot = if mode == Mode::Off {
            ep::boot_table(None, cli.exec_policy_profile)
        } else {
            match overlay_gate.verified(OverlayKind::ExecPolicy, &cli.exec_policy_local) {
                northnarrow_agent::config::overlay_auth::Verified::Content { path, text } => {
                    ep::boot_table(Some((&path, &text)), cli.exec_policy_profile)
                }
                _ => ep::boot_table(None, cli.exec_policy_profile),
            }
        };
        if let Some(detail) = &boot.degraded {
            error!(detail = %detail, "exec policy unreadable — the built-in profile applies");
            // A signed file `overlay set` would refuse (a bad line) found at
            // boot: the operator's table is not in force — a signed
            // degradation, listed by `status --key`, not only a log line.
            northnarrow_agent::boot::degradation::report("exec_policy", detail);
        }
        let ep::BootTable { table, source, .. } = boot;
        ep::Config {
            mode,
            table,
            source,
            env: !cli.exec_policy_no_env,
            map: !cli.exec_policy_no_map,
            // Lot 325: `debug-trigger` builds take the lab's trigger files
            // next to the admin socket.
            debug_dir: if cfg!(feature = "debug-trigger") {
                cli.admin_socket.parent().map(std::path::Path::to_path_buf)
            } else {
                None
            },
        }
    };
    let execpol_mode = execpol_cfg.mode;
    // R11c (lab PR 264): the guards, with their configuration, given to the
    // load, which installs them and leaves them their kernel objects (they
    // were process-wide statics the start configured).
    let mut exec_guards =
        northnarrow_agent::exec_guards::AgentExecGuards::new(execq_cfg, execpol_cfg);
    // External audit DEP-006: the previous boot's program-id list goes before
    // this boot loads anything — its programs are replaced now, and a list
    // that cannot be rewritten must not outlive them (the scripts then fall
    // back to their host-wide wait).
    let own_prog_ids_file = own_prog_ids_file(cli);
    if let Some(path) = own_prog_ids_file.as_deref() {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                warn!(error = %e, path = %path.display(), "stale BPF program-id list not removed")
            }
        }
    }
    // Lab PR 219: the exploit guard's task maps, sized at load.
    plan.epg_task_maps = northnarrow_agent::sensors::epg::TaskMaps::for_variant(
        cli.exploit_guard_tasks,
        cli.exploit_guard.variant(),
    );
    // R14c (plan §3.1): the loader's capabilities while the object loads,
    // its programs attach and its maps are pinned (this thread, which the
    // runtime's `block_on` drives alone); the core's back after. The pumps
    // it starts take the core's at their start.
    let loader = match nn_linux::caps::lower(nn_linux::caps::Role::Loader) {
        Ok(l) => Some(l),
        Err(e) => {
            let detail = format!(
                "the loader's capabilities could not be set ({e}): the load runs with the core's"
            );
            error!("{detail}");
            nn_linux::boot::degradation::report("thread_caps", &detail);
            None
        }
    };
    let started = SensorMultiplexer::start_with_net(net_wiring, &plan, &mut exec_guards, verified)
        .await
        .context("starting the sensor multiplexer (with net observation)");
    drop(loader);
    let (mut sensor, net_bufs) = match started {
        Ok(started) => started,
        // R11b (lab PR 262): a load or a mandatory sensor's attach that
        // fails refuses the start, signed; it needs the loaded object
        Err(e) => {
            let why = format!("{e:#}");
            error!(error = %why, "refusing to start: the eBPF object's load or a sensor's attach failed");
            refusals.refuse(audit.log_mut(), Refusal::new("sensors", why))
        }
    };
    boot.done(BootStep::Sensors)?;
    // Review of #475 (R-F): the processes already running, entered into the
    // lineage once the exec sensors are attached (an exec from now on is
    // seen): a judgement never reads `/proc` for a process the cache does
    // not hold, and a process older than the agent is known by this scan.
    let seeded = lineage.seed_from_proc();
    info!(
        seeded,
        "lineage: the running processes entered at the start"
    );
    // Review of #475: the lineage's sweep, a thread of its own (off the
    // decision thread): the cached processes that exited marked (their
    // entries dropped only past the cache's size and their grace), the
    // forks of cached processes that run their image entered.
    spawn_lineage_sweep(lineage.clone(), sensor.ring_drops().clone());
    info!(
        sensors = "process_spawn, file_open, exec_check, tcp_connect_v4, tcp_connect_v6, dns_query, \
                   inet_csk_listen_start, tcp_close, udp_sendmsg_outbound",
        "sensor multiplexer attached (including Tappa 10 N2 net observation programs)"
    );

    // Tappa 7: turn ourselves opaque to kill(2) and ptrace(2) before
    // anything spawns child tasks or holds resources we'd hate to
    // leak. Per-hook failures are logged WARN inside the call and
    // tolerated so the agent still runs on kernels without BPF-LSM.
    //
    // Watchdog W6: the watchdog is protected too. External audit
    // MAIN-001: never on the word of `/run/northnarrow/watchdog.pid` —
    // membership also lets a pid signal the agent and pass every inode
    // deny hook. The watchdog's own entry (it registers itself) is kept
    // below while it runs the installed watchdog binary, and the refresh
    // task (`spawn_watchdog_exempt_refresh`, first round right after
    // boot) registers a pid it has verified by `/proc/<pid>/exe`.
    // External audit ATP-002: entries a previous agent left in the pinned
    // map are kept only while they run the agent's or the watchdog's
    // executable, no longer while they merely call themselves so.
    // Lot 344 (#554's KVM suites): the same two executables are the `bpf`
    // hook's agent and watchdog roles (its fresh-instance window).
    let agent_pid = std::process::id();
    let own = cli.own_exes();
    // lot 348 (the re-check of #554): never one binary in both roles —
    // lot 367 (pre-alpha Phase 3-bis, F3b-7): a signed refusal, its cause
    // in the audit chain (and in `nn-admin status`'s answer while the agent
    // is down), not only in the journal
    if let Err(e) = cli.refuse_one_binary_in_both_roles(&own) {
        let why = format!("{e:#}");
        error!(error = %why, "refusing to start: one binary in the agent's and the watchdog's roles");
        refusals.refuse(audit.log_mut(), Refusal::new("watchdog_exe", why));
    }
    let pids = vec![agent_pid];
    // Audit `ebpf-lsm-1`: a deny-hook shortfall is fail-closed (the
    // escape hatch is NN_ANTI_TAMPER_ALLOW_DEGRADED=1, handled inside
    // anti_tamper::attach). A kernel without `bpf` in its active LSMs was
    // refused by the preflight above (lab PR 218), or runs under that same
    // opt-in; hooks that attach and never run are the self-test's below.
    let anti_tamper = match sensor
        .attach_anti_tamper(verified, &pids, &own)
        .with_context(|| {
            format!(
                "anti-tamper setup failed (agent_pid={agent_pid}) — \
                 refusing to start with a silently-absent protection"
            )
        }) {
        Ok(report) => report,
        Err(e) => {
            // R11b (lab PR 262): the deny hooks' shortfall refuses the start,
            // signed; it is the attach's own result. The hooks that attached
            // stay pinned: they protect the agent's files until the next
            // start.
            let why = format!("{e:#}");
            error!(error = %why, "refusing to start: the deny hooks did not attach");
            refusals.refuse(audit.log_mut(), Refusal::new("deny_hooks", why));
        }
    };
    boot.done(BootStep::AntiTamper)?;
    // Lot 2.4b (fix round 3 of #662, HGB): a set of the handover attached
    // beside this one (adopted until the proof, or a leftover) never locks
    // out the watchdog this set admits — made family there at each of its
    // starts, for as long as that set stays
    let mut handover_family = None;
    let mut release_begun = None;
    if handover.is_some() || leftover.is_some() {
        let root = std::path::Path::new(northnarrow_agent::anti_tamper::DEFAULT_BPFFS_ROOT);
        if let Some(dir) = antitamper_bpf::handover_dir(root) {
            // fix round 4 of #662 (P3-C): its records signed once the start
            // opens its audit log (a handle handed on, no static)
            let sink =
                std::sync::Arc::new(northnarrow_agent::anti_tamper::handover::FamilySink::new());
            let begun =
                std::sync::Arc::new(northnarrow_agent::anti_tamper::handover::ReleaseBegun::new());
            northnarrow_agent::anti_tamper::handover::spawn_handover_family(
                root.to_path_buf(),
                dir,
                own.watchdog,
                std::sync::Arc::clone(&sink),
                std::sync::Arc::clone(&begun),
            );
            handover_family = Some(sink);
            release_begun = Some(begun);
        }
    }
    // Lot 2.4b (B4): this start's set attached beside the predecessor's —
    // said, so a crash before the release re-adopts (the root is this
    // handover's own)
    if let Some(h) = handover.as_mut() {
        use northnarrow_agent::anti_tamper::handover as ho;
        h.release_begun = release_begun.clone();
        h.attached_boot_ns = nn_linux::anti_tamper::trusted_installer::boottime_ns();
        // fix round of #662 (F4): its word is signed — the key, open to this
        // start now that it is registered with both sets' hooks
        match refusals.key.dyn_signer() {
            Ok(s) => ho::install_signer(s),
            Err(e) => {
                warn!(error = %e, "anti-tamper handover: the agent's key not held: no signed state")
            }
        }
        if let Err(e) = ho::write_state(
            std::path::Path::new(ho::STATE_PATH),
            &ho::State::Attached(h.manifest.generation),
        ) {
            warn!(error = %e, "anti-tamper handover: the state not written");
        }
    }
    // R14b: this boot's hooks attached, the map pinned: the workers' pids go
    // there from now on, the running one at once
    super::workers::arm(&workers);
    // Lab PR 219: the exploit post-condition guard, attached before the
    // agent's programs are recorded as its own (DEP-006), in detect mode
    // until the no-enforcement gate is resolved below. Off or unavailable
    // is attested once the audit log is open.
    let (exploit_guard, exploit_guard_degraded) =
        match sensor.attach_exploit_guard(verified, cli.exploit_guard.variant()) {
            Ok(guard) => (Some(guard), None),
            Err(_) if cli.exploit_guard == ExploitGuard::Off => (
                None,
                Some(
                    "exploit post-condition guard off (--exploit-guard off / \
                     NN_EXPLOIT_GUARD=off): kernel exploit post-conditions are not watched"
                        .to_string(),
                ),
            ),
            Err(e) => (
                None,
                Some(format!(
                    "exploit post-condition guard unavailable on this kernel: {e} — kernel \
                     exploit post-conditions are not watched"
                )),
            ),
        };
    // External audit DEP-006: the ids install.sh / uninstall.sh wait for.
    record_own_prog_ids(own_prog_ids_file.as_deref(), sensor.ebpf_mut());
    Ok(Attached {
        lineage,
        flow_tracker,
        dns_cache,
        resolved,
        tls_ingest,
        execq_mode,
        execpol_mode,
        exec_guards,
        own_prog_ids_file,
        sensor,
        net_bufs,
        exploit_guard_degraded,
        exploit_guard,
        anti_tamper,
        workers,
        handover,
        leftover,
        handover_family,
    })
}

/// What [`self_test`] measured.
pub(crate) struct SelfTested {
    pub(crate) self_test: northnarrow_agent::boot::deny_selftest::SelfTestOutcome,
    /// Lot 2.4b: the handover self-test's outcome (`run_handover`: its
    /// target protected in this start's set only) — `None` without a
    /// handover pending.
    pub(crate) handover_test: Option<northnarrow_agent::boot::deny_selftest::SelfTestOutcome>,
    /// R11c (lab PR 264): the self-test's own denial, which the event loop
    /// takes (a process-wide slot until then).
    pub(crate) expected_denial: northnarrow_agent::boot::deny_selftest::ExpectedDenial,
    /// R11c (lab PR 264): the boot's measurements the trust level is
    /// computed from (the manifest's, the admin socket's status); they were
    /// a process-wide static this phase set.
    pub(crate) trust_inputs: northnarrow_agent::boot::trust::TrustInputs,
}

/// `BootPhase::SelfTest` (lab PR 218, external review AR-09 / G-12): one
/// deny hook exercised against the agent itself; hooks attached but never
/// run refuse the start (signed, `refusals`: into `audit`, the log the
/// integrity phase opened) unless the degraded mode is asked for. It needs
/// the attached hooks: after the attach, by its nature.
#[allow(clippy::too_many_arguments)]
pub(crate) fn self_test(
    boot: &mut BootSequence,
    refusals: &refusal::Context<'_>,
    audit: &mut checks::AuditOpen,
    allow_degraded: bool,
    bpf_lsm_state: &northnarrow_agent::boot::lsm::BpfLsm,
    detect_only: bool,
    anti_tamper: &northnarrow_agent::anti_tamper::AttachReport,
    handover_pending: bool,
) -> Result<SelfTested> {
    // Lab PR 218 (external review AR-09 / G-12): one deny hook exercised
    // against the agent itself — an unprotected child signals it and must
    // be refused. Hooks attached but not run (`bpf` missing from the active
    // LSMs, Ubuntu) refuse the start unless NN_ANTI_TAMPER_ALLOW_DEGRADED=1;
    // an unmeasured test is signed and lowers the trust level to L1.
    boot.enter(BootPhase::SelfTest)?;
    // Lot 353 (re-check 2 of #563): the child executes the agent's image by
    // the path `/proc/self/exe` names, read beneath the `/proc` root the
    // start anchored — an exec of `/proc/self/exe` walked the `/proc`
    // mounted now, and a FUSE over it held the start's self-test
    let own_image = antitamper_bpf::kernel_roots::current_exe();
    let (self_test, expected_denial) = match &own_image {
        Ok(exe) => northnarrow_agent::boot::deny_selftest::run(exe),
        Err(e) => (
            northnarrow_agent::boot::deny_selftest::SelfTestOutcome::Inconclusive(format!(
                "the agent's image cannot be named: {e}"
            )),
            northnarrow_agent::boot::deny_selftest::ExpectedDenial::default(),
        ),
    };
    let self_test_detail = northnarrow_agent::boot::deny_selftest::report(&self_test);
    if self_test == northnarrow_agent::boot::deny_selftest::SelfTestOutcome::NotDenied
        && !allow_degraded
    {
        let detail = self_test_detail.clone().unwrap_or_default();
        error!(
            "refusing to start: {detail}; set {}=1 to start without enforcement. Exiting 78.",
            northnarrow_agent::anti_tamper::ALLOW_DEGRADED_ENV
        );
        refusals.refuse(
            audit.log_mut(),
            Refusal::new("deny_self_test", detail).degraded("deny_self_test"),
        );
    }
    if let Some(detail) = &self_test_detail {
        northnarrow_agent::boot::degradation::report("deny_self_test", detail);
    }
    // Lot 273b (the review of #489): the cgroup move guard attached is not
    // the move guard run — a protected child is moved by an unprotected one
    // and must be refused; a move done, or an unmeasured test, is signed
    // degraded (the guard is one optional deny set: the start goes on).
    if anti_tamper.move_guard_attached {
        let bpffs = std::path::Path::new(northnarrow_agent::anti_tamper::DEFAULT_BPFFS_ROOT);
        let outcome = match (antitamper_bpf::cgroup_guard::cgroup2_root(), &own_image) {
            (Some(root), Ok(exe)) => {
                let (outcome, moved) = northnarrow_agent::boot::deny_selftest::run_move(
                    exe,
                    &root,
                    &northnarrow_agent::boot::deny_selftest::PinnedMoveRoles(bpffs),
                );
                expected_denial.also(&moved);
                outcome
            }
            (_, Err(e)) => northnarrow_agent::boot::deny_selftest::SelfTestOutcome::Inconclusive(
                format!("the agent's image cannot be named: {e}"),
            ),
            (None, Ok(_)) => northnarrow_agent::boot::deny_selftest::SelfTestOutcome::Inconclusive(
                "no cgroup v2 hierarchy mounted".to_string(),
            ),
        };
        if let Some(detail) = northnarrow_agent::boot::deny_selftest::report_move(&outcome) {
            northnarrow_agent::boot::degradation::report("move_guard_self_test", &detail);
        }
    }
    // Lot 2.4b (after lab round r3): with a handover pending, the proof's
    // own self-test — a target protected in this start's set only, which
    // the predecessor's set lets be signalled: its refusal is this start's
    let handover_test = handover_pending.then(|| {
        // lab round r10: the proof read at this start's own denials' ring
        // pump too, before the event bus (open until the release decides)
        nn_linux::anti_tamper::handover::PROOF_TAP.open();
        let bpffs = std::path::Path::new(northnarrow_agent::anti_tamper::DEFAULT_BPFFS_ROOT);
        let target = northnarrow_agent::boot::deny_selftest::handover_target();
        let (outcome, armed) = match (&own_image, target) {
            (Ok(exe), Some(target)) => northnarrow_agent::boot::deny_selftest::run_handover(
                exe,
                target,
                &northnarrow_agent::boot::deny_selftest::PinnedMoveRoles(bpffs),
            ),
            (Err(e), _) => (
                northnarrow_agent::boot::deny_selftest::SelfTestOutcome::Inconclusive(format!(
                    "the agent's image cannot be named: {e}"
                )),
                northnarrow_agent::boot::deny_selftest::ExpectedDenial::default(),
            ),
            (_, None) => (
                northnarrow_agent::boot::deny_selftest::SelfTestOutcome::Inconclusive(
                    "no sleep binary for the handover self-test's target".to_string(),
                ),
                northnarrow_agent::boot::deny_selftest::ExpectedDenial::default(),
            ),
        };
        expected_denial.also(&armed);
        info!(outcome = %outcome.describe(), "anti-tamper handover: the handover self-test ran");
        outcome
    });
    let trust_inputs = {
        let deny = anti_tamper.deny.clone().unwrap_or_default();
        northnarrow_agent::boot::trust::TrustInputs {
            bpf_lsm: bpf_lsm_state.clone(),
            deny_expected: deny.expected,
            deny_attached: deny.attached,
            self_test: self_test.clone(),
            detect_only,
        }
    };
    boot.done(BootStep::DenySelfTest)?;
    Ok(SelfTested {
        self_test,
        handover_test,
        expected_denial,
        trust_inputs,
    })
}

/// Lot 2.4b: how long the release waits for the self-test's refusal read
/// from this start's own ring (the event loop takes it): past it, no proof.
/// Lab round r7 (alma9 under load): 15 s and one probe lost the refusal
/// once (the upgrade rolled back) — 30 s now, the self-test made again
/// every `deny_selftest::HANDOVER_PROBE_EVERY` while it is unread
/// (`deny_selftest::HANDOVER_REPROBES` more at most).
pub(crate) const HANDOVER_PROOF_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Lot 2.4b: what the release thread says when the proof is late or
/// missing — the tamper queue's drops and decisions and the denials'
/// kernel ring's drops since it started waiting (a refusal lost, or the
/// event loop behind): the next failure is attributable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProofLosses {
    pub(crate) p0_dropped: u64,
    pub(crate) p0_decided: u64,
    pub(crate) ring_dropped: u64,
}

impl ProofLosses {
    pub(crate) fn now(bus: Option<&nn_linux::sensors::bus::BusStats>) -> ProofLosses {
        let (p0_dropped, p0_decided) = bus
            .and_then(|b| {
                b.snapshot()
                    .into_iter()
                    .find(|q| q.priority == nn_core::bus::Priority::P0)
            })
            .map_or((0, 0), |q| (q.stats.dropped, q.decided));
        let ring_dropped = nn_linux::sensors::ring_drops::snapshot()
            .into_iter()
            .find(|(n, _)| *n == "fs_protect")
            .map_or(0, |(_, c)| c);
        ProofLosses {
            p0_dropped,
            p0_decided,
            ring_dropped,
        }
    }

    /// The counts since `self`, for a line.
    pub(crate) fn since(&self, later: ProofLosses) -> String {
        format!(
            "tamper queue: {} dropped, {} decided; denials' kernel ring: {} dropped",
            later.p0_dropped.saturating_sub(self.p0_dropped),
            later.p0_decided.saturating_sub(self.p0_decided),
            later.ring_dropped.saturating_sub(self.ring_dropped)
        )
    }
}

/// Lot 2.4b: the handover self-test made again from the release thread —
/// its expectation armed beside the start's (`expected`, shared with the
/// event loop), its outcome returned.
fn reprobe_handover(
    expected: &northnarrow_agent::boot::deny_selftest::ExpectedDenial,
) -> northnarrow_agent::boot::deny_selftest::SelfTestOutcome {
    use northnarrow_agent::boot::deny_selftest as st;
    let exe = match antitamper_bpf::kernel_roots::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            return st::SelfTestOutcome::Inconclusive(format!(
                "the agent's image cannot be named: {e}"
            ));
        }
    };
    let Some(target) = st::handover_target() else {
        return st::SelfTestOutcome::Inconclusive(
            "no sleep binary for the handover self-test's target".to_string(),
        );
    };
    let bpffs = std::path::Path::new(northnarrow_agent::anti_tamper::DEFAULT_BPFFS_ROOT);
    let (outcome, armed) = st::run_handover(&exe, target, &st::PinnedMoveRoles(bpffs));
    expected.also(&armed);
    outcome
}

/// Lot 2.4b (B4, requirements 1 and 5): the predecessor's set released —
/// only on the proof the deny self-test makes (`handover_proof`: every
/// deny hook of this start attached, its own ring's refusal read). Until
/// then the predecessor's rings are drained, each record signed as the
/// predecessor's (the self-test's expected denial never consulted). The
/// state said before the unlinks (`releasing`) and after (`released`),
/// then one signed record names the span, what was released and how many
/// records were drained. No proof (a timeout included): the predecessor's
/// set stays (`kept`, signed), this start's own pins are dropped and it
/// exits [`refusal::EX_CONFIG`] — the installer rolls back.
pub(crate) fn spawn_handover_release(
    pending: Option<PendingHandover>,
    anti_tamper: &northnarrow_agent::anti_tamper::AttachReport,
    self_test: northnarrow_agent::boot::deny_selftest::SelfTestOutcome,
    expected: northnarrow_agent::boot::deny_selftest::ExpectedDenial,
    audit_log: super::evidence::AuditHandle,
    state_dir: Option<std::sync::Arc<dyn northnarrow_agent::chainlog::ProtectionManager>>,
    bus: Option<nn_linux::sensors::bus::BusStats>,
) {
    let Some(pending) = pending else {
        return;
    };
    let deny = anti_tamper.deny.clone().unwrap_or_default();
    let spawned = std::thread::Builder::new()
        .name("nn-handover".into())
        .spawn(move || {
            // the core's set, whoever starts it (the release drains rings,
            // unlinks pins and signs records: the core's work, no role's)
            nn_linux::caps::restore_core();
            let state_dir = state_dir
                .as_deref()
                .unwrap_or(&northnarrow_agent::chainlog::NoProtection);
            let code = run_handover_release(
                pending,
                &deny,
                &self_test,
                &expected,
                &audit_log,
                state_dir,
                bus.as_ref(),
            );
            if let Some(code) = code {
                // the start refused after its attach: the refusal's exit
                refusal::exit_refused(code);
            }
        });
    if let Err(e) = spawned {
        error!(error = %e, "anti-tamper handover: the release thread did not start — the predecessor's set stays");
    }
}

/// The release thread's body; `Some(status)` to exit with (no proof).
fn run_handover_release(
    pending: PendingHandover,
    deny: &northnarrow_agent::anti_tamper::DenyReport,
    self_test: &northnarrow_agent::boot::deny_selftest::SelfTestOutcome,
    expected: &northnarrow_agent::boot::deny_selftest::ExpectedDenial,
    audit_log: &super::evidence::AuditHandle,
    state_dir: &dyn northnarrow_agent::chainlog::ProtectionManager,
    bus: Option<&nn_linux::sensors::bus::BusStats>,
) -> Option<i32> {
    use northnarrow_agent::anti_tamper::handover as ho;
    use northnarrow_agent::boot::deny_selftest as st;
    let PendingHandover {
        manifest,
        predecessor,
        attached_boot_ns,
        renewal,
        root_taken: _,
        release_begun,
    } = pending;
    let g = manifest.generation;
    let state_path = std::path::Path::new(ho::STATE_PATH);
    let mut drain = ho::Drain::open(g, predecessor.adopted());
    for u in &drain.unopened {
        warn!(ring = %u, "anti-tamper handover: a predecessor ring not opened — its records are not drained");
    }
    // every record into the signed audit log (the journal only when the
    // start runs without one, NN_AUDIT_ALLOW_UNWRITABLE)
    let sign = |op: &str, result: &str, v: serde_json::Value| match audit_log {
        Some(log) => ho::sign(log, op, result, v),
        None => {
            warn!(op, record = %v, "anti-tamper handover: no audit log — a record in the journal only")
        }
    };
    let mut sign_one = |v: serde_json::Value| sign(ho::PREDECESSOR_RECORD_OP, "detected", v);
    let started = std::time::Instant::now();
    let until = started + HANDOVER_PROOF_WAIT;
    let losses = ProofLosses::now(bus);
    // the outcome the proof judges: refused only while every probe is
    let mut outcome = self_test.clone();
    let (mut reprobes, mut last_probe) = (0u32, started);
    loop {
        drain.drain(&mut sign_one);
        if expected.handover_refusal_seen() || std::time::Instant::now() >= until {
            break;
        }
        if st::reprobe_due(false, last_probe.elapsed(), reprobes, &outcome) {
            reprobes += 1;
            let again = reprobe_handover(expected);
            warn!(
                probe = reprobes,
                outcome = %again.describe(),
                since = %losses.since(ProofLosses::now(bus)),
                "anti-tamper handover: the self-test's refusal not read yet — the handover self-test made again"
            );
            outcome = st::combined_outcome(&outcome, &again);
            last_probe = std::time::Instant::now();
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    #[allow(unused_mut)]
    let mut proof = northnarrow_agent::boot::deny_selftest::handover_proof(
        deny.attached,
        &deny.missing,
        &outcome,
        expected,
    )
    .map_err(|why| {
        format!(
            "{why}; {} probe(s) in {} s; {}",
            reprobes + 1,
            started.elapsed().as_secs(),
            losses.since(ProofLosses::now(bus))
        )
    });
    // the lab's failure injection (a debug-trigger build only)
    #[cfg(feature = "debug-trigger")]
    if debug_trigger(HANDOVER_REFUSE_TRIGGER) {
        proof = Err(format!(
            "debug trigger {HANDOVER_REFUSE_TRIGGER}: the proof refused"
        ));
    }
    // the proof decided: the pump's tap closed
    nn_linux::anti_tamper::handover::PROOF_TAP.close();
    // the predecessor's window renewed no more: its set goes, or stays for
    // the installer's rollback (the kernel's grace from the last renewal)
    let renewals = renewal.finish();
    let foreign = predecessor.foreign().to_vec();
    let missing = predecessor.missing().to_vec();
    let mut span = ho::Span {
        stopped_boot_ns: manifest.stopped_boot_ns,
        attached_boot_ns,
        released_boot_ns: 0,
    };
    match proof {
        Ok(verified) => {
            // lot 2.8i (the lab of #689): the family thread admits no more
            // into the set going, and signs no refusal for it
            if let Some(r) = &release_begun {
                r.mark();
            }
            if let Err(e) = ho::write_state(state_path, &ho::State::Releasing(g)) {
                warn!(error = %e, "anti-tamper handover: the state not written");
            }
            // the lab's crash between the attach and the release (a
            // debug-trigger build only; one shot: the restart re-adopts)
            #[cfg(feature = "debug-trigger")]
            if debug_trigger(HANDOVER_CRASH_TRIGGER) {
                error!("debug trigger {HANDOVER_CRASH_TRIGGER}: aborting before the release");
                std::process::abort();
            }
            let released = antitamper_bpf::held::release_predecessor(predecessor, verified);
            span.released_boot_ns = nn_linux::anti_tamper::trusted_installer::boottime_ns();
            // what the predecessor's hooks recorded up to their release
            drain.drain(&mut sign_one);
            let count = drain.count;
            // fix round of #662: the records past the signed ones, coalesced
            if let Some(v) = drain.summary_fields() {
                sign(ho::PREDECESSOR_SUMMARY_OP, "detected", v);
            }
            drop(drain);
            ho::forget_adopted();
            if let Err(e) = ho::remove_manifest(std::path::Path::new(ho::MANIFEST_PATH), state_dir)
            {
                warn!(error = %e, "anti-tamper handover: the released set's manifest not removed");
            }
            let mut fields =
                ho::outcome_fields(&manifest, span, Ok(&released), &count, &foreign, &missing);
            fields["window_renewals"] = renewals.fields();
            // the fourth re-check of #685 (NEW-A): the predecessor's mapping
            // calls still in flight at this start, counted (nothing on an
            // idle host)
            fields["mapping_intents"] = nn_linux::anti_tamper::window_tree::intents_check_fields();
            info!(record = %fields, "anti-tamper handover: the predecessor's set released — this start's set alone is attached");
            sign(ho::HANDOVER_OP, "success", fields);
            if let Err(e) = ho::write_state(state_path, &ho::State::Released(g)) {
                warn!(error = %e, "anti-tamper handover: the state not written");
            }
            None
        }
        Err(why) => {
            drain.drain(&mut sign_one);
            let count = drain.count;
            if let Some(v) = drain.summary_fields() {
                sign(ho::PREDECESSOR_SUMMARY_OP, "detected", v);
            }
            if let Err(e) = ho::write_state(state_path, &ho::State::Kept(g, why.clone())) {
                warn!(error = %e, "anti-tamper handover: the state not written");
            }
            let mut fields =
                ho::outcome_fields(&manifest, span, Err(&why), &count, &foreign, &missing);
            fields["window_renewals"] = renewals.fields();
            fields["mapping_intents"] = nn_linux::anti_tamper::window_tree::intents_check_fields();
            error!(record = %fields, "anti-tamper handover: no proof — the predecessor's set stays enforcing; this start drops its own pins and exits");
            sign(ho::HANDOVER_OP, "refused", fields);
            let (n, left) = ho::drop_own_pins(std::path::Path::new(
                northnarrow_agent::anti_tamper::DEFAULT_BPFFS_ROOT,
            ));
            warn!(dropped = n, left = ?left, "anti-tamper handover: this start's own pins dropped");
            Some(refusal::EX_CONFIG)
        }
    }
}

/// Lot 2.4b: the lab's failure injection — with this file present, a
/// debug-trigger build removes it and refuses its handover proof (one
/// shot: the rollback's restored agent proves itself).
#[cfg(feature = "debug-trigger")]
pub(crate) const HANDOVER_REFUSE_TRIGGER: &str = "/run/nn-debug-handover-refuse";

/// Lot 2.4b (lab round r4): a debug trigger file is there — read, never
/// removed (the unit's sandbox leaves `/run` read-only to the agent: a
/// removal failed and the trigger was never taken); the lab's probe
/// removes it.
#[cfg(feature = "debug-trigger")]
fn debug_trigger(path: &str) -> bool {
    std::path::Path::new(path).exists()
}

/// Lot 2.4b: the lab's crash between the attach and the release — with
/// this file present, a debug-trigger build removes it and aborts once its
/// state says `releasing`, before any unlink (its restart re-adopts).
#[cfg(feature = "debug-trigger")]
pub(crate) const HANDOVER_CRASH_TRIGGER: &str = "/run/nn-debug-handover-crash";

/// External audit DEP-006: where the ids of the agent's loaded BPF programs
/// go — next to `--pid-file` (the unit: `/run/northnarrow/bpf-own-ids`).
/// Without `--pid-file` (the e2e fixtures, a manual run) nothing is
/// written, so the installed agent's list is never overwritten by another.
pub(crate) fn own_prog_ids_file(cli: &Cli) -> Option<PathBuf> {
    cli.pid_file
        .as_deref()
        .and_then(std::path::Path::parent)
        .map(|dir| dir.join(northnarrow_agent::anti_tamper::bpf_defense::OWN_IDS_FILE_NAME))
}

/// Write the program-id list (see [`own_prog_ids_file`]); a failure is a
/// WARN: the scripts then fall back to their older, host-wide wait.
pub(crate) fn record_own_prog_ids(path: Option<&std::path::Path>, ebpf: &aya::Ebpf) {
    let Some(path) = path else {
        return;
    };
    match northnarrow_agent::anti_tamper::bpf_defense::write_own_prog_ids(ebpf, path) {
        Ok(n) => debug!(
            path = %path.display(),
            programs = n,
            "own BPF program ids recorded (install.sh / uninstall.sh wait for them)"
        ),
        Err(e) => warn!(
            error = format!("{e:#}"),
            path = %path.display(),
            "own BPF program ids NOT recorded — install.sh --upgrade and uninstall.sh wait on the \
             list written earlier this boot, or fall back to waiting for no LSM program on the host"
        ),
    }
}

/// Review of #475: how often the lineage's sweep runs.
const LINEAGE_SWEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// Review of #475: [`AuthSessionTracker::sweep`] every
/// [`LINEAGE_SWEEP_EVERY`] on a thread of its own (`nn-lineage-sweep`); a
/// live process's entry dropped at the cache's hard bound is WARNed.
fn spawn_lineage_sweep(
    lineage: AuthSessionTracker,
    losses: nn_linux::sensors::ring_drops::RingDrops,
) {
    let spawned = std::thread::Builder::new()
        .name("nn-lineage-sweep".to_string())
        .spawn(move || {
            // review of #482 (R14c-4): the core's set, whoever starts it
            nn_linux::caps::restore_core();
            let mut evicted_live = 0;
            loop {
                std::thread::sleep(LINEAGE_SWEEP_EVERY);
                let r = lineage.sweep();
                if r.evicted_live > evicted_live {
                    let dropped = r.evicted_live - evicted_live;
                    warn!(
                        dropped,
                        total = r.evicted_live,
                        entries = r.entries,
                        "lineage: entries of processes not known to have exited dropped at the \
                         cache's hard bound — their events are judged \"not known\""
                    );
                    // third review of #475: a signal lost, as a full cap table
                    let what = format!("lineage entries of live processes {dropped}");
                    losses.raise_loss_signal(
                        &what,
                        "lineage hard bound",
                        &format!(
                            "lineage: {what} dropped at the cache's hard bound — their events \
                             are judged \"not known\""
                        ),
                    );
                    evicted_live = r.evicted_live;
                }
                debug!(
                    gone = r.gone,
                    forks = r.forks,
                    orphans = r.orphans,
                    entries = r.entries,
                    "lineage: sweep"
                );
            }
        });
    if let Err(e) = spawned {
        warn!(
            error = %e,
            "lineage: the sweep's thread did not start — exited processes' entries are not \
             released, forks not entered"
        );
    }
}

/// Lab PR 226: the exec policy's mode for the one asked for: under the
/// no-enforcement gate (lot 341: `--detect-only`, a detect-only variable,
/// the `alpha` profile) an enforcing policy audits.
pub(crate) fn execpol_mode(
    requested: northnarrow_agent::execpol::Mode,
    detect_only: bool,
) -> northnarrow_agent::execpol::Mode {
    use northnarrow_agent::execpol::Mode;
    match requested {
        Mode::Enforce if detect_only => Mode::Audit,
        m => m,
    }
}

#[cfg(test)]
mod tests {
    /// Review of #475: the start enters the running processes into the
    /// lineage once the sensors are attached, and starts its sweep — read
    /// from the production code (the posture replay seeds its own host, so
    /// no other test would notice either call gone).
    #[test]
    fn the_start_seeds_the_lineage_after_the_attach_and_sweeps_it() {
        let src = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/attach.rs"));
        let code = &src[..src.find("#[cfg(test)]").expect("the tests")];
        let attached = code
            .find("boot.done(BootStep::Sensors)?;")
            .expect("the sensors' step");
        let seeded = code
            .find("let seeded = lineage.seed_from_proc();")
            .expect("the start's scan");
        let swept = code
            .find("spawn_lineage_sweep(lineage.clone(), sensor.ring_drops().clone());")
            .expect("the sweep started");
        assert!(attached < seeded && seeded < swept);
        assert!(code.contains("let r = lineage.sweep();"));
        // third review of #475: the hard bound's drops of live processes'
        // entries raise the posture, not only a WARN
        let sweep = &code[code.find("fn spawn_lineage_sweep(").expect("the sweep")..];
        assert!(sweep.contains("losses.raise_loss_signal("));
    }

    /// Named test (lot 2.4b, the hardened handover B4 and requirements 1,
    /// 4, 5): the start's handover steps, in their order, read from the
    /// production code — the predecessor adopted per its verified manifest
    /// and a fresh root before anything is pinned; the state `attached`
    /// after the deny hooks; the release thread drains the predecessor's
    /// rings until the proof, says `releasing` before the unlinks and
    /// `released` after, signs one record; without the proof it says
    /// `kept`, signs, drops its own pins and exits by the refusal's exit.
    /// Removing any step fails here.
    /// Named test (lot 2.4b, lab round r7): a late or missing proof says
    /// what the tamper queue and the denials' ring lost since the wait
    /// began, and how many tamper events were decided (lost or slow).
    #[test]
    fn a_late_proof_says_what_was_lost_since_the_wait_began() {
        let before = super::ProofLosses {
            p0_dropped: 3,
            p0_decided: 10,
            ring_dropped: 1,
        };
        let after = super::ProofLosses {
            p0_dropped: 7,
            p0_decided: 15,
            ring_dropped: 2,
        };
        assert_eq!(
            before.since(after),
            "tamper queue: 4 dropped, 5 decided; denials' kernel ring: 1 dropped"
        );
        // a counter read as 0 (no bus) never underflows
        assert_eq!(
            after.since(super::ProofLosses::default()),
            "tamper queue: 0 dropped, 0 decided; denials' kernel ring: 0 dropped"
        );
        // no bus: the kernel ring's count alone, never a panic
        let _ = super::ProofLosses::now(None);
    }

    #[test]
    fn the_handover_is_adopted_before_the_load_and_released_only_on_the_proof() {
        fn boot_src() -> &'static str {
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs"))
        }
        let src = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/attach.rs"));
        let code = &src[..src.find("#[cfg(test)]").expect("the tests")];
        let body = |name: &str| {
            let at = code.find(name).unwrap_or_else(|| panic!("{name}"));
            &code[at..]
        };
        let load = body("pub(crate) async fn load(");
        let at = |hay: &str, what: &str| hay.find(what).unwrap_or_else(|| panic!("{what}"));
        let adopted = at(
            load,
            "let (mut handover, leftover) = adopt_handover(refusals);",
        );
        assert!(adopted < at(load, "SensorMultiplexer::start_with_net("));
        let attached = at(load, "&ho::State::Attached(h.manifest.generation)");
        assert!(at(load, ".attach_anti_tamper(") < attached);
        assert!(at(load, "boot.done(BootStep::AntiTamper)?;") < attached);
        let adopt = body("fn adopt_handover(");
        let adopt = &adopt[..adopt.find("\n}\n").unwrap()];
        let taken = at(adopt, "ho::take(");
        let held = at(adopt, "antitamper_bpf::held::adopt_predecessor(dir, pins)");
        let noted = at(adopt, "ho::note_adopted(predecessor.adopted());");
        let renewed = at(
            adopt,
            "ho::WindowRenewal::start(dir.clone(), manifest.generation)",
        );
        assert!(taken < held && held < noted && noted < renewed);
        // the coordinator's rule: a leftover never refuses the start
        for refusal in [
            "refusals.refuse(",
            "exit_refused",
            "process::exit",
            "Refusal::new",
        ] {
            assert!(!adopt.contains(refusal), "adopt_handover: {refusal}");
        }
        let leftover = at(adopt, "ho::Taken::Leftover(l) => {");
        assert!(at(&adopt[leftover..], "return (None, Some(l));") < at(&adopt[leftover..], "}"));
        // the handover module's order: the manifest verified, the root
        // fresh, then the adoption — each failing a leftover
        let ho_src = include_str!(concat!(
            env!("NN_REPO_ROOT"),
            "/crates/nn-linux/src/anti_tamper/handover.rs"
        ));
        let take = &ho_src[at(ho_src, "pub fn take_with<P>(")..];
        let take = &take[..take.find("\n}\n").unwrap()];
        let read = at(take, "let manifest = match read() {");
        // the fix round of #662 (F3): the root fresh = the one the
        // predecessor made (the signed manifest's next root), of this boot
        let boot = at(take, "this_boot(&manifest)");
        let fresh = at(take, "the_next_root(root, &manifest)");
        let adopted = at(take, "match adopt(dir, &manifest.pins) {");
        assert!(read < boot && boot < fresh && fresh < adopted);
        // fix round 2 (N3): each of those two failing a leftover on a root
        // this start proves (`unproven`); fix round 3 (HGB): the next root
        // lost, a root proven adopts it, an unproven one is a leftover
        assert_eq!(take.matches("return unproven(").count(), 2, "{take}");
        let proved = at(take, "Err(why) => match prove_root(root, proof) {");
        let kept = at(take, "return Taken::Leftover(l);");
        assert!(fresh < proved && proved < kept && kept < adopted);
        assert_eq!(take.matches("return Taken::Leftover(l);").count(), 1);
        // the coordinator's rule (fix round 3): the start is never refused
        // for its pin root, and a set of the handover attached beside this
        // one is made to admit its watchdog once this set is attached
        assert!(!load.contains("\"handover_root\""), "a refused start");
        let family = at(load, "handover::spawn_handover_family(");
        assert!(at(load, "boot.done(BootStep::AntiTamper)?;") < family);
        assert!(family < attached);
        let note = at(
            boot_src(),
            "attach::note_handover_leftover(leftover, &audit_log);",
        );
        assert!(at(boot_src(), "} = evidence::attest(") < note);
        // fix round 4 of #662: a start with no pin root proven signs it High
        // apart (P2-A), and the family thread's records are signed once the
        // log is open (P3-C)
        let said = body("fn note_handover_leftover(");
        let said = &said[..said.find("\n}\n").unwrap()];
        assert!(
            at(said, "if let Some(detail) = l.unproven_detail() {")
                < at(said, "kind: ho::HANDOVER_ROOT_UNPROVEN_KIND,")
        );
        let family_log = at(
            boot_src(),
            "anti_tamper::handover::open_family_log(sink, audit_log.clone());",
        );
        assert!(note < family_log);
        assert!(
            at(
                boot_src(),
                "if let Some(sink) = handover_family.as_deref() {"
            ) < family_log
        );
        let handed = at(load, "std::sync::Arc::clone(&sink),");
        assert!(handed < at(load, "handover_family = Some(sink);"));
        let release = body("fn run_handover_release(");
        let release = &release[..release.find("\n}\n").unwrap()];
        let drained = at(release, "drain.drain(&mut sign_one);");
        let waited = at(release, "expected.handover_refusal_seen()");
        let proof = at(release, "deny_selftest::handover_proof(");
        assert!(drained < waited && waited < proof);
        // lab round r7 (alma9 under load): while the refusal is unread the
        // self-test is made again, its outcome joining the one the proof
        // judges (every probe refused, or no proof), the losses said
        let due = at(
            release,
            "st::reprobe_due(false, last_probe.elapsed(), reprobes, &outcome)",
        );
        let again = at(release, "let again = reprobe_handover(expected);");
        let joined = at(release, "outcome = st::combined_outcome(&outcome, &again);");
        assert!(waited < due && due < again && again < joined && joined < proof);
        assert!(
            release.contains("&outcome,\n        expected,"),
            "the joined outcome judged"
        );
        assert!(release.contains("losses.since(ProofLosses::now(bus))"));
        // fix round of #662: the records past the signed ones, coalesced and
        // signed in both outcomes, after the last drain
        assert_eq!(release.matches("drain.summary_fields()").count(), 2);
        for branch in [
            &release[release.find("Ok(verified) => {").unwrap()
                ..release.find("Err(why) => {").unwrap()],
            &release[release.find("Err(why) => {").unwrap()..],
        ] {
            let last = branch.rfind("drain.drain(&mut sign_one);").unwrap();
            let summary = branch
                .find("sign(ho::PREDECESSOR_SUMMARY_OP, \"detected\", v);")
                .unwrap();
            assert!(last < summary, "{branch}");
        }
        // lab round r10: the pump's tap opened before the handover
        // self-test, closed once the proof is decided
        let st_fn = body("pub(crate) fn self_test(");
        assert!(
            at(st_fn, "handover::PROOF_TAP.open();") < at(st_fn, "deny_selftest::run_handover(")
        );
        let closed = at(release, "handover::PROOF_TAP.close();");
        assert!(proof < closed && closed < at(release, "let renewals = renewal.finish();"));
        let rp = body("fn reprobe_handover(");
        assert!(at(rp, "st::run_handover(") < at(rp, "expected.also(&armed);"));
        assert!(
            northnarrow_agent::boot::deny_selftest::HANDOVER_PROBE_EVERY
                * (northnarrow_agent::boot::deny_selftest::HANDOVER_REPROBES + 1)
                < super::HANDOVER_PROOF_WAIT,
            "the last probe's refusal has time to be read"
        );
        // the predecessor's window renewed until the proof, no longer
        let renewals = at(release, "let renewals = renewal.finish();");
        assert!(proof < renewals);
        let releasing = at(release, "&ho::State::Releasing(g)");
        let released = at(release, "release_predecessor(predecessor, verified)");
        let signed = at(release, "sign(ho::HANDOVER_OP, \"success\", fields);");
        let done = at(release, "&ho::State::Released(g)");
        assert!(renewals < releasing);
        assert!(proof < releasing && releasing < released && released < signed && signed < done);
        let kept = at(release, "&ho::State::Kept(g, why.clone())");
        let refused = at(release, "sign(ho::HANDOVER_OP, \"refused\", fields);");
        // the fourth re-check of #685 (NEW-A): both records say what the
        // start counted of the predecessor's mapping calls
        assert_eq!(
            release
                .matches(
                    "fields[\"mapping_intents\"] = \
                     nn_linux::anti_tamper::window_tree::intents_check_fields();"
                )
                .count(),
            2
        );
        let dropped = at(release, "ho::drop_own_pins(");
        let exit = at(release, "Some(refusal::EX_CONFIG)");
        assert!(renewals < kept);
        assert!(proof < kept && kept < refused && refused < dropped && dropped < exit);
        // the predecessor's records never make this start's proof
        assert!(
            !release.contains(".take("),
            "the drain takes no expected denial"
        );
        // the release thread is started before the event loop
        let boot = boot_src();
        let spawn = at(boot, "attach::spawn_handover_release(");
        assert!(spawn < at(boot, "crate::run_loop::run("));
        // lot 2.4b (after lab round r3): the proof is the handover self-test's
        // (a target protected in this start's set only), never the ordinary
        // self-test's (the agent, protected by the predecessor's set too)
        assert!(
            at(
                boot,
                "let handover_self_test = handover.as_ref().and(handover_test);"
            ) < spawn
        );
        assert!(!boot.contains("handover.as_ref().map(|_| self_test.clone())"));
        let st = body("pub(crate) fn self_test(");
        let ran = at(st, "let handover_test = handover_pending.then(|| {");
        let run = at(st, "deny_selftest::run_handover(");
        let armed = at(st, "expected_denial.also(&armed);");
        assert!(ran < run && run < armed);
    }
}
