//! Boot integrity (lab PR 218; external review G-09, G-11, G-12, AR-09,
//! P0 C-13, P0 C-14; `docs/operator/BOOT_INTEGRITY.md`).
//!
//! The agent's start as typed phases, in an order the code enforces
//! instead of comments in `main()`:
//!
//! 1. [`BootPhase::Preflight`] — checks only, nothing is loaded into the
//!    kernel: first (lab PR 265) the agent's own directories not mounted
//!    over and its signing key there or no earlier identity on record —
//!    refused at once and unsigned, before anything is read or written —;
//!    then the embedded eBPF object, the state directory, the BTF
//!    offsets, the capabilities, the install manifest, the audit log's
//!    writability and (R11b, lab PR 262) its chain, opened, the active LSMs
//!    ([`lsm`]), the deny hooks' pin root and BTF. A refusal here leaves
//!    the kernel as it was, and creates no state file but what its
//!    signature needs (review #466 F8): the agent's key and identity when
//!    they are missing, and the chain that takes the refusal.
//! 2. [`BootPhase::Attach`] — the eBPF object, the sensors and the deny
//!    hooks. Only an [`IntegrityVerified`] opens it, and only
//!    [`BootSequence::verify_integrity`] gives one, once every preflight
//!    check has passed — the ones the attach depends on recorded by their
//!    checks alone ([`checks`], R11b, lab PR 262): the load, the pins and
//!    the attaches take it as an argument.
//! 3. [`BootPhase::SelfTest`] — one deny hook exercised against the agent
//!    itself ([`deny_selftest`]): "attached but never run" is measured, not
//!    assumed.
//! 4. [`BootPhase::Attest`] — the signed audit log, opened in the preflight,
//!    takes the boot's rows (`agent_boot`), then every degradation found so
//!    far is signed ([`degradation`]).
//! 5. [`BootPhase::Subsystems`] — what needs the audit log: the FIM
//!    observers, the file-open sensor, the drains, the admin socket.
//! 6. [`BootPhase::Run`] — the capability manifest and the trust level are
//!    signed ([`manifest`], [`trust`]); then the event loop.
//!
//! A step recorded in the wrong phase, a phase skipped or left with a
//! required step missing is a [`BootOrderError`]: the start stops there.
//!
//! Wave 4 restructure, R11a (lab PR 261): the start's code, `main.rs`'s
//! `run` until then, is in the modules below, and `main`'s `run` calls
//! them in the order the code always ran — `logging`, `preflight`, `state`,
//! `identity`, `integrity` (the preflight phase, which ends in the attach
//! permit), `attach` (the attach and the self-test), `evidence` (the
//! attest phase; later the audit log's late binding and the stores), the
//! subsystems `policy`, `response`, `posture`, `fim`, `canary`, `net`,
//! `admin` and `tasks`, then `ready` (the run phase); the event loop and
//! the stop are the crate's `run_loop` and `shutdown`. Each phase takes
//! what the ones before it produced and returns what the ones after it
//! read: the attach takes the proof only the integrity phase holds, the
//! event loop the proof of READY only `ready` makes.

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;

use cli::Cli;

pub mod deny_selftest;
pub mod manifest;
pub mod trust;

// Wave 4 restructure, R11a (lab PR 261): `main.rs`'s start, cut into its
// phases and called by `main` in the order the code always ran.
pub(crate) mod admin;
pub(crate) mod attach;
pub(crate) mod canary;
pub(crate) mod cli;
pub(crate) mod evidence;
pub(crate) mod fim;
pub(crate) mod identity;
pub(crate) mod integrity;
pub(crate) mod logging;
pub(crate) mod net;
pub(crate) mod policy;
pub(crate) mod posture;
pub(crate) mod preflight;
pub(crate) mod ready;
pub(crate) mod refusal;
pub(crate) mod response;
pub(crate) mod state;
pub(crate) mod tasks;
pub(crate) mod workers;

/// R09b shim (lab PR 254; plan §4.1 rule 2, removed in R17): the phases,
/// the integrity proof and the degradations of a run are nn-linux's, with
/// the eBPF loader and the sensors that take and report them; R11b (lab PR
/// 262): the checks that record the steps the proof requires, and the BPF
/// LSM gate among them; lab PR 265: the start's continuity — its
/// directories not mounted over, its signing identity kept.
pub use nn_linux::boot::{
    BootOrderError, BootPhase, BootSequence, BootStep, IntegrityVerified, boots_since, checks,
    continuity, degradation, lsm,
};

/// The agent daemon (R11a, lab PR 261: `main.rs`'s `main`): the command
/// line and its one-shot modes, then the runtime and `run`.
pub fn main() -> Result<()> {
    // R14a (plan §3.5): a worker — this binary, started by the core as
    // `--worker <kind> --ipc-fd 3` — runs nothing of the agent's. Its
    // sandbox first (`nn_linux::worker::serve`), before a command line is
    // parsed, a log opened or a runtime built.
    if std::env::args_os().nth(1).is_some_and(|a| a == "--worker") {
        let args: Vec<String> = std::env::args_os()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        // lot 276: the export worker is the agent's composition of
        // nn-export and nn-linux's sandbox (`northnarrow_agent::export`)
        std::process::exit(nn_linux::worker::serve::main(
            &args,
            northnarrow_agent::export::worker::main,
        ));
    }
    // Lot 359 (the re-check 3 of #567, N4): the unit's `ExecStartPre=-+`
    // step (and the integrity round's transient unit) — the pin directory's
    // lock, in PID 1's mount namespace, before the agent's process exists;
    // nothing of the agent's runs
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == nn_linux::anti_tamper::pin_lock::STEP_ARG)
    {
        std::process::exit(nn_linux::anti_tamper::pin_lock::step_main());
    }
    // Lot 370 (F10-5): a weakening variable the service manager's
    // environment gave (`systemctl set-environment`, no key), not the
    // unit, is ignored before anything reads it — the command line's
    // `env =` arguments included (one thread here).
    let _ = nn_linux::self_integrity::ignore_manager_weakening("northnarrow-agent.service");
    // Pre-v0.2.0 cleanup: a flag of the removed LLM advisor is not accepted
    // (it comes from the protected unit files); the refusal names the
    // removal (clap alone would only say "unexpected argument"). A removed
    // ENVIRONMENT variable never refuses (review of #652, P2): it is
    // ignored, named in a WARN and signed (`self_integrity`).
    if let Some(msg) = northnarrow_agent::removed_settings::refusal(
        &northnarrow_agent::removed_settings::removed_flags_in(std::env::args_os().skip(1)),
    ) {
        eprintln!("{msg}");
        std::process::exit(2);
    }
    let cli = Cli::parse();
    if cli.build_features {
        let features = northnarrow_agent::build_info::build_features();
        if features.is_empty() {
            println!("none");
        } else {
            println!("{}", features.join(","));
        }
        std::process::exit(0);
    }
    if let Some(nonce) = cli.telemetry_probe.as_deref() {
        std::process::exit(northnarrow_agent::telemetry_probe::run_child(nonce));
    }
    if cli.deny_self_test {
        std::process::exit(northnarrow_agent::boot::deny_selftest::run_child());
    }
    if let Some(pid) = &cli.handover_self_test {
        std::process::exit(northnarrow_agent::boot::deny_selftest::run_handover_child(
            pid,
        ));
    }
    if cli.move_guard_self_test_target {
        std::process::exit(northnarrow_agent::boot::deny_selftest::run_move_target());
    }
    if let Some(args) = &cli.move_guard_self_test {
        std::process::exit(northnarrow_agent::boot::deny_selftest::run_move_child(
            args.first().map(String::as_str).unwrap_or_default(),
            args.get(1).map(String::as_str).unwrap_or_default(),
        ));
    }
    if let Some(path) = &cli.btf_check {
        std::process::exit(preflight::btf_check(path));
    }
    if let Some(mode) = &cli.own_dropins {
        std::process::exit(preflight::own_dropins(mode == "quarantine"));
    }
    if cli.sensor_feasibility {
        #[cfg(feature = "test-privileged")]
        {
            std::process::exit(northnarrow_agent::sensor_feasibility::run());
        }
        #[cfg(not(feature = "test-privileged"))]
        {
            eprintln!("--sensor-feasibility exists only in lab builds (feature test-privileged)");
            std::process::exit(2);
        }
    }
    if cli.verifier_check {
        #[cfg(feature = "debug-trigger")]
        {
            std::process::exit(northnarrow_agent::verifier_check::run());
        }
        #[cfg(not(feature = "debug-trigger"))]
        {
            eprintln!("--verifier-check exists only in lab builds (feature debug-trigger)");
            std::process::exit(2);
        }
    }

    // Lot 374: the daemon's start checks itself first, before it maps
    // anything of its own and before it takes its role: its environment
    // (a loader variable) and its executable mappings (a file that is
    // neither this binary nor a library the release links). What it finds
    // refuses the start in the preflight, signed like every refused start.
    let self_check = antitamper_bpf::start_check::check_self();

    // Lab PR 216 (static review C-43 / G-06): from here on the process is
    // the daemon, and it will hold its signing key — no core dump, no
    // `/proc/<agent>/mem` for a reader without CAP_SYS_PTRACE. Before the
    // runtime and before any key is read; reported once logging is up.
    let undumpable = northnarrow_agent::process_hardening::forbid_core_dumps();
    // Lot 353 (pre-alpha Phase 3, X6): the kernel's views (`/proc`, `/sys`,
    // the cgroup2 root) anchored now, before any thread reads them — a
    // mount laid over them later is never walked; one already there is
    // refused and signed below as a degradation.
    let _ = antitamper_bpf::kernel_roots::init();
    // lot 353 (the review of #563, F1): this process's failing signed
    // appends are degradations of its status
    nn_linux::chain_host_linux::tell_degradations();
    // The re-check of #582 (N0): our units' MemoryDenyWriteExecute as
    // systemd's copy holds it — off (any spelling) is a signed degradation
    nn_linux::host_dropins::note_units_mdwe();
    northnarrow_agent::loop_progress::start();
    // R14a (plan §3.5): the binary this process runs, opened now, before
    // anything else: the workers start from this descriptor
    // (`/proc/self/fd/N`), so an upgrade that replaces the file on disk
    // never starts a worker of another version than its core.
    let image = nn_linux::worker::SelfImage::open_own();

    // Lot 288 (#125): the stop's deadline, its thread idle until the event
    // loop ends — started now, before anything could keep a thread from
    // starting.
    let stop = crate::stop_deadline::StopDeadline::start();

    // The runtime is the one `#[tokio::main]` built: multi-thread, every
    // driver. (External audit LLMR-009 built it by hand to pin the LLM
    // advisor's worker count first; the advisor was removed in lab PR 214.)
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // R14c (plan §3.1): a runtime thread holds the core's capabilities,
        // whichever thread made it start (a role's thread's `spawn_blocking`)
        .on_thread_start(nn_linux::caps::restore_core)
        // Lot 353: its worker count without std's walk of /sys/fs/cgroup
        // (tokio's default is `available_parallelism`)
        .worker_threads(antitamper_bpf::kernel_roots::available_parallelism())
        .build()
        .context("building the tokio runtime")?;
    let result = runtime.block_on(run(cli, undumpable, image, &stop, self_check));
    // Lot 288 (#125): the runtime's drop waits for every blocking task with
    // no bound — its shutdown gets what is left of the stop's budget.
    stop.stage("runtime");
    runtime.shutdown_timeout(stop.left());
    stop.finish();
    nn_linux::anti_tamper::filesystem::hand_over_clean_up();
    result
}

/// Lot 353: the degradation's source when a kernel view (`/proc`, `/sys`,
/// the cgroup2 root) was not anchored at the start.
pub const KERNEL_VIEWS_DEGRADATION: &str = "kernel_views";

/// The start: its phases in their order, the event loop, the stop (R11a,
/// lab PR 261: `main.rs`'s `run`).
async fn run(
    cli: Cli,
    undumpable: std::io::Result<()>,
    image: std::io::Result<nn_linux::worker::SelfImage>,
    stop: &crate::stop_deadline::StopDeadline,
    self_check: antitamper_bpf::start_check::Findings,
) -> Result<()> {
    // Wave 4 restructure, R11a (lab PR 261): the start in typed phases,
    // called in the order their code always ran. Each takes what the phases
    // before it produced and returns what the ones after it read; what the
    // agent keeps until it stops is this function's, as it was.
    logging::init(undumpable);
    // Lot 353: a view the start could not anchor (a mount over `/proc`,
    // `/sys` or `/sys/fs/cgroup` before the agent started: a restart under
    // it) — its kernel state is not read, and that is signed.
    for line in antitamper_bpf::kernel_roots::unanchored() {
        tracing::error!(detail = %line, "kernel views: a root not anchored at the start");
        nn_linux::boot::degradation::report(KERNEL_VIEWS_DEGRADATION, &line);
    }
    // R14c (plan §3.1): the decision's errands — what its filter refuses it
    // (an `rpm` query, a `DEFENDER_PIDS` entry) — on a thread started now,
    // from this thread's sets, before the decision thread runs.
    if let Err(e) = nn_linux::caps::errands::start() {
        let detail = format!(
            "the errands thread did not start ({e}): the decision's rpm queries and \
             DEFENDER_PIDS entries are refused by its filter"
        );
        tracing::error!("{detail}");
        nn_linux::boot::degradation::report("thread_caps", &detail);
    }
    let preflight::Preflight {
        refused,
        mut boot,
        signing_key,
        tracepoint_degraded,
        hook_args_degraded,
        heads_file,
        chain_targets,
        boot_chains,
        rollback_floor,
    } = preflight::check(&cli, &self_check)?;
    let state_ready = state::bootstrap(&cli, &heads_file, refused.is_some(), &signing_key);
    let identity::Identity {
        identity,
        agent_id,
        overlay_gate,
        ..
    } = identity::resolve(&cli, &mut boot, rollback_floor)?;
    let integrity::Integrity {
        exec_cfg,
        detect_only,
        detect_only_source,
        profile,
        caps_degraded,
        integrity,
        host_checks,
        allow_degraded,
        bpf_lsm_state,
        mut audit,
        verified,
    } = integrity::check(
        &cli,
        &mut boot,
        &identity,
        &overlay_gate,
        state_ready.early_registration_failed,
        refused,
        &signing_key,
    )?;
    // R11b (lab PR 262): what signs a refusal of the attach and the
    // self-test, which need the loaded object (into the audit log the
    // integrity phase opened).
    let refusals = refusal::Context {
        cli: &cli,
        identity: &identity,
        overlay_gate: &overlay_gate,
        integrity: (integrity.label(), integrity.provenance()),
        key: &signing_key,
    };
    // R14a: how this core starts its workers, which R004 knows (read before
    // the image goes to the workers' start); lot 310: and systemd's
    // executor, by its identities
    let launches = workers::known_launches(workers::own_launch(&image));
    tasks::spawn_executor_refresh(launches.executor.clone());
    // Lot 313: the host's shells, interpreters and busybox by their
    // identity, for R020 (before the sensors attach: the exec pump compares
    // a running image with them)
    tasks::spawn_program_images_refresh();
    // Lot 276: the export's signed configuration — off without it; on, its
    // worker starts with the others
    let export_loaded = northnarrow_agent::export::load(&overlay_gate);
    let export = northnarrow_agent::export::ExportHandle::new(&export_loaded);
    northnarrow_agent::export::report_load(&export_loaded);
    // Lot 2.8j: COMBAT's soft egress drop ruleset checked by `nft` before
    // the programs attach — the kernel loads the modules it needs (EL9's
    // `nft_socket`) while no module-load judge runs yet; a rejection is the
    // boot's signed degradation (`response::build`)
    let soft_egress_check = northnarrow_agent::response::block_outbound::check_at_start(&exec_cfg);
    let attach::Attached {
        lineage,
        flow_tracker,
        dns_cache,
        resolved,
        tls_ingest,
        execq_mode,
        execpol_mode,
        exec_guards,
        own_prog_ids_file,
        mut sensor,
        net_bufs,
        exploit_guard_degraded,
        exploit_guard,
        anti_tamper,
        workers,
        handover,
        leftover,
        handover_family,
    } = attach::load(
        &cli,
        &mut boot,
        &verified,
        &state_ready,
        &overlay_gate,
        &refusals,
        &mut audit,
        &bpf_lsm_state,
        image,
        export_loaded.on().is_some(),
        detect_only,
    )
    .await?;
    // the second review of #495 (R2): NN-L-NET-028's judgements in the beat
    let resolved_for_beat = Arc::clone(&resolved);
    let attach::SelfTested {
        self_test,
        handover_test,
        expected_denial,
        trust_inputs,
    } = attach::self_test(
        &mut boot,
        &refusals,
        &mut audit,
        allow_degraded,
        &bpf_lsm_state,
        detect_only,
        &anti_tamper,
        handover.is_some(),
    )?;
    // Lot 2.4b: the handover self-test's outcome (its target protected in
    // this start's set only), for an upgrade's handover proof
    let handover_self_test = handover.as_ref().and(handover_test);
    let evidence::Attested {
        chain_anchor,
        audit_log,
    } = evidence::attest(
        &cli,
        &mut boot,
        heads_file,
        &chain_targets,
        boot_chains,
        agent_id,
        &overlay_gate,
        identity,
        &detect_only_source,
        &profile,
        integrity,
        tracepoint_degraded,
        hook_args_degraded,
        exploit_guard_degraded,
        &exploit_guard,
        &anti_tamper,
        sensor.dns_mode(),
        caps_degraded,
        audit,
        &signing_key,
    )?;
    let policy::Policy {
        netflow_blocklist,
        installer_override,
        chain_store,
        ransom_tracker,
        defense_detector,
        rule_policy,
        ja3_entries,
        engine,
    } = policy::load(
        &cli,
        &overlay_gate,
        &mut sensor,
        detect_only,
        &audit_log,
        &dns_cache,
        &lineage,
        launches,
    );
    // Lot 273c (the review of #490): the reloads the agent asks systemd for
    // (a refused set-property's copy, a window's opening, a quarantined
    // drop-in), handed to whoever asks.
    // Lot 273d: after a confirmed reload, the files left at their floors
    // back at their configured values.
    let pin_root = northnarrow_agent::anti_tamper::prepare_pin_root().map(|p| p.to_path_buf());
    let reloader = northnarrow_agent::systemd_reload::Reloader::start(
        northnarrow_agent::systemd_state::PRIVATE_SOCKET,
        std::sync::Arc::new(move || {
            northnarrow_agent::anti_tamper::cgroup_guard::back_to_configured(
                pin_root.as_deref(),
                std::path::Path::new(northnarrow_agent::systemd_state::PRIVATE_SOCKET),
            );
        }),
    );
    installer_override.set_reloader(reloader.clone());
    // R14c (plan §3.3): the quarantine vault's key is the key store's: the
    // executor, the exec quarantine and the restore verbs seal and open
    // through its vault, and none of them holds the key.
    let exec_cfg = northnarrow_agent::response::config::ExecutorConfig {
        vault: Some(Arc::new(signing_key.vault())),
        ..exec_cfg
    };
    let response::Response {
        legacy_isolation_removed,
        execq_exec_cfg,
        executor,
        journal,
        correlation,
        isolator,
    } = response::build(
        &cli,
        exec_cfg,
        detect_only,
        &audit_log,
        &overlay_gate,
        &exploit_guard,
        soft_egress_check,
    )?;
    let posture::Posture {
        ladder_slot,
        exempt,
        open_sensor_extras,
        posture,
        stale_combat,
    } = posture::machine(
        &cli,
        &overlay_gate,
        &lineage,
        &isolator,
        &installer_override,
        &ransom_tracker,
        &defense_detector,
        &rule_policy,
        &audit_log,
        stop.begun_handle(),
    );
    // Lot 388: a worker the stop's SIGTERM ends in a window or the agent's
    // own stop is the stop's own (the host's shutdown read by the supervisor)
    workers::stop_facts(&workers, &installer_override, stop.begun_handle());
    let evidence::Wired { telemetry_probe } = evidence::wire(
        &cli,
        &sensor,
        &audit_log,
        &overlay_gate,
        &executor,
        &chain_anchor,
        chain_targets,
        &posture,
        &installer_override,
        &signing_key,
        &reloader,
    );
    let combat = posture::ladder(
        &cli,
        &executor,
        &journal,
        &isolator,
        detect_only,
        &audit_log,
        &exempt,
        &posture,
        &ladder_slot,
        &overlay_gate,
        &lineage,
        &reloader,
    );
    let fim::FimPaths {
        watched_paths_load,
        paths_summary,
    } = fim::paths(
        &cli,
        &overlay_gate,
        &audit_log,
        legacy_isolation_removed,
        &stale_combat,
    );
    let evidence::Stores {
        state_protection,
        rotation_protection,
        fim_drift_rotation,
        netflow_rotation,
        detection_sink,
        detection_admin_state,
    } = evidence::stores(
        &cli,
        &mut sensor,
        &stale_combat,
        &chain_anchor,
        &audit_log,
        &defense_detector,
        &signing_key,
        &journal,
    );
    // Lot 273: an anti-tamper denial's row names its caller's executable
    // from the lineage, which keeps the exec of a process already gone.
    if let Some(sink) = &detection_sink {
        let lineage_for_sink = lineage.clone();
        sink.set_exe_resolver(Box::new(move |pid, ts_ns| {
            lineage_for_sink
                .exec_identity(pid, northnarrow_agent::posture::lineage::AsOf::live(ts_ns))
                .map(|e| e.exe.to_string_lossy().into_owned())
        }));
    }
    // R12c-2 (lab PR 270): the heartbeat's chain rotates as the others.
    let heartbeat_protection = rotation_protection.clone();
    let heartbeat_rotation = state_protection.is_some();
    let fim_admin_state = fim::start(
        &cli,
        agent_id,
        &audit_log,
        &mut sensor,
        open_sensor_extras,
        &posture,
        &own_prog_ids_file,
        watched_paths_load,
        &defense_detector,
        &overlay_gate,
        &rotation_protection,
        fim_drift_rotation,
        &lineage,
        paths_summary,
        &state_protection,
        &signing_key,
        telemetry_probe.as_ref().map(|p| p.tag()),
    );
    // Lot 2.4b: the set attached (the FIM observers last) — a previous
    // start's pins of a program of the set this start does not run retired
    attach::retire_unattached_set();
    // Lot 280c: the sensor self-test's FIM step creates its file in the
    // probe directory, watched through the FIM's own watch.
    if let (Some(probe), Some(fim)) = (&telemetry_probe, &fim_admin_state) {
        probe.watch_fim(fim.watch.clone());
    }
    let canary::Canary {
        canary_admin_state,
        canary_detector,
    } = canary::start(&cli, agent_id, &audit_log, &fim_admin_state, &signing_key);
    net::start(
        &cli,
        agent_id,
        rotation_protection,
        netflow_rotation,
        &audit_log,
        flow_tracker,
        dns_cache,
        resolved,
        tls_ingest,
        &lineage,
        &mut sensor,
        net_bufs,
        netflow_blocklist,
        chain_store,
        &signing_key,
        telemetry_probe.as_ref().map(|p| p.tag()),
    );
    // R12c (lab PR 270): the response dispatcher — the decisions'
    // responses run on its thread, each with its signed intent and outcome.
    let dispatcher = crate::pipeline::dispatch::Dispatcher::start(
        executor.clone(),
        journal.clone(),
        crate::pipeline::dispatch::Followups {
            sink: detection_sink.clone(),
            cow: combat.cow_guard.clone(),
        },
        Some(posture.clone()),
    );
    // R11c (lab PR 264): the boot's signed capability manifest, signed by
    // the run phase and read by the admin socket's status.
    let capability_manifest = northnarrow_agent::boot::manifest::SignedManifest::default();
    // The admin socket is bound once the agent is armed and its start beat
    // written (`admin_armed` below): no admin row before the run's start
    // rows (#482's CI).
    let (admin_armed, armed_for_admin) = tokio::sync::watch::channel(false);
    admin::start(
        &cli,
        &isolator,
        agent_id,
        &audit_log,
        &chain_anchor,
        &posture,
        &combat.shutdown_signal,
        &fim_admin_state,
        &canary_admin_state,
        &installer_override,
        &detection_admin_state,
        &executor,
        &combat.ladder,
        &detect_only_source,
        &exempt,
        northnarrow_agent::admin_socket::AdminHandles {
            rule_policy,
            capability_manifest: capability_manifest.clone(),
            ransom_tracker: Some(Arc::clone(&ransom_tracker)),
            defense_detector: Some(Arc::clone(&defense_detector)),
            cow_guard: Some(combat.cow_guard.clone()),
            overlay_gate: Some(Arc::clone(&overlay_gate)),
            ja3_entries,
            event_bus: Some(sensor.bus_stats()),
            response_dispatch: Some(
                dispatcher
                    .status_source(canary_detector.clone(), Some(Arc::clone(&ransom_tracker))),
            ),
            export: export.clone(),
            // lot 341: the profile and today's records, for the summary
            profile: Some(profile.describe()),
            records_today: detection_sink.clone().map(|sink| {
                Arc::new(move || sink.records_today())
                    as northnarrow_agent::admin_socket::RecordsTodaySource
            }),
            // lot 2.4b: the handover manifest's writes, inside the dance
            state_dir: state_protection
                .clone()
                .map(|p| p as Arc<dyn northnarrow_agent::chainlog::ProtectionManager>),
        },
        armed_for_admin,
    );
    // R13 (the review of #479): the opt-ins configured whose verdict an LSM
    // program gives — the manifest says them inert without the BPF LSM
    let opt_ins: Vec<&'static str> = {
        use northnarrow_agent::sensors::contract as c;
        [
            (
                execq_mode == northnarrow_agent::execq::Mode::Enforce,
                c::OPT_IN_EXEC_QUARANTINE,
            ),
            (
                execpol_mode == northnarrow_agent::execpol::Mode::Enforce,
                c::OPT_IN_EXEC_POLICY,
            ),
            (
                cli.net_connect_deny && !detect_only,
                c::OPT_IN_NET_CONNECT_DENY,
            ),
        ]
        .into_iter()
        .filter_map(|(on, k)| on.then_some(k))
        .collect()
    };
    let tasks::Tasks {
        execq_handle,
        execpol_handle,
        mut signals,
    } = tasks::start(
        &posture,
        &installer_override,
        execq_mode,
        &overlay_gate,
        &detection_sink,
        &audit_log,
        execq_exec_cfg,
        &journal,
        execpol_mode,
        exec_guards,
    )?;
    let armed = ready::arm(
        &mut boot,
        bpf_lsm_state,
        self_test,
        &trust_inputs,
        &anti_tamper,
        host_checks,
        detect_only,
        &audit_log,
        &capability_manifest,
        sensor.attach_points(),
        &telemetry_probe,
        &overlay_gate,
        sensor.pump_labels(),
        opt_ins,
        &workers,
        export.clone(),
    )?;
    // Lot 2.4b: the agent's key, for the handover manifest an upgrade's
    // controlled stop signs (`anti_tamper::handover`; a trait object that
    // only signs, R14c). Not before the attach: during a handover or after
    // a restart the previous set's hooks close the key to this process
    // until it is registered with them (`keys::NoKey::Closed`) — a
    // handover's start installs it at its attach already (attach.rs, before
    // its first signed state).
    if let Ok(s) = signing_key.dyn_signer() {
        northnarrow_agent::anti_tamper::handover::install_signer(s);
    }
    // R12c-2 (lab PR 270): the signed heartbeat, once the agent is armed —
    // its `start` beat first, then one every interval; the stop writes its
    // `stop` beat.
    let heartbeat = evidence::heartbeat(
        &cli,
        &signing_key,
        heartbeat_protection,
        heartbeat_rotation,
        &audit_log,
        northnarrow_agent::heartbeat::Sources {
            agent_id,
            run: journal.run().to_string(),
            posture: posture.clone(),
            ladder: Some(Arc::clone(&combat.ladder)),
            manifest: Some(capability_manifest.clone()),
            bus: Some(sensor.bus_stats()),
            dispatch: Some(
                dispatcher
                    .status_source(canary_detector.clone(), Some(Arc::clone(&ransom_tracker))),
            ),
            journal: journal.clone(),
            audit: audit_log.clone(),
            probe_on: telemetry_probe.is_some(),
            nodns: Some(resolved_for_beat),
            export: export.clone(),
        },
    );
    // Lot 276: the export's thread, once the agent is armed: the chains read
    // as its log, its worker fed (never the decision thread)
    let export_running = northnarrow_agent::export::start_if_on(
        &export_loaded,
        export.as_ref(),
        &workers,
        cli.chain_paths(),
        signing_key.verifying_key(),
        agent_id,
        &audit_log,
        &cli.detections_file,
    );
    // Armed, the start beat written (or the heartbeat off, said): the admin
    // socket is bound now — every admin row follows the run's start rows.
    let _ = admin_armed.send(true);
    // Lot 2.4b (lab round 4, H1): no handover and no leftover — a manifest
    // there is a finished upgrade's, removed inside the state dir's dance
    if handover.is_none() && leftover.is_none() {
        attach::remove_finished_manifest(state_protection.as_deref().map(|p| p as _));
    }
    // Lot 2.4b: a handover directory this start did not take — signed, the
    // installer told (`alone`): this start enforces on its own set
    attach::note_handover_leftover(leftover, &audit_log);
    attach::note_handover_root_taken(handover.as_ref(), &audit_log);
    // fix round 4 of #662 (P3-C): the handover family thread's records
    // (its watchdog admitted into a set of the handover, refused, evicted)
    // signed from now on, the ones kept since the attach first
    if let Some(sink) = handover_family.as_deref() {
        northnarrow_agent::anti_tamper::handover::open_family_log(sink, audit_log.clone());
    }
    // Lot 2.4b (B4): an upgrade's handover — the predecessor's set released
    // once the event loop has read the self-test's refusal from this
    // start's own ring (or kept, signed, and this start exits)
    if let Some(outcome) = handover_self_test {
        attach::spawn_handover_release(
            handover,
            &anti_tamper,
            outcome,
            expected_denial.clone(),
            audit_log.clone(),
            state_protection
                .clone()
                .map(|p| p as std::sync::Arc<dyn northnarrow_agent::chainlog::ProtectionManager>),
            Some(sensor.bus_stats()),
        );
    }
    let stopped = crate::run_loop::run(
        armed,
        &cli,
        &mut sensor,
        &engine,
        &executor,
        &correlation,
        &posture,
        &combat,
        &canary_detector,
        &detection_sink,
        &audit_log,
        &telemetry_probe,
        &expected_denial,
        &dispatcher,
        &ransom_tracker,
        &mut signals,
        &capability_manifest,
        stop,
    )
    .await;
    crate::shutdown::stop(
        &cli,
        stop,
        export_running,
        &workers,
        &heartbeat,
        execq_handle,
        execpol_handle,
        sensor.bpf_guard(),
        &combat.cow_guard,
        &audit_log,
        &chain_anchor,
        stopped,
    )
}

/// Lab PR 231: give the kernel back the heap the boot freed, once, after
/// READY. The attach parses the vmlinux BTF several times (aya's loader, the
/// LSM, fentry and FIM attaches), each a transient of about 15 MB; from aya
/// 0.14 (aya-obj 0.3, whose `BtfType` grew from 48 to 72 bytes) glibc keeps
/// those pages after the free, and the idle agent's RSS rose by about 17 MB
/// (perf gate: `agent_rss_idle_kib` +47 %, `agent_rss_load_kib` +38 %
/// against the same guest's `main`). `malloc_trim(0)` releases only free
/// memory. Returns whether glibc released any; `false` off glibc.
pub fn release_boot_heap() -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: malloc_trim takes glibc's own arena locks and touches only
        // free chunks; no Rust allocation or invariant is involved.
        unsafe { libc::malloc_trim(0) == 1 }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        false
    }
}

/// The start's sources (R11a, lab PR 261: the code `main.rs` held), their
/// test modules left out: `main.rs`, every file of `boot/` and of
/// `pipeline/`, `run_loop.rs`, `shutdown.rs`. A file added there is read
/// too. What the start's order tests and the identity's read-once test
/// scan, as they scanned `main.rs`.
#[cfg(test)]
pub(crate) fn start_sources() -> String {
    let src = std::path::Path::new(concat!(env!("NN_REPO_ROOT"), "/agent/src"));
    let mut files = vec![src.join("main.rs")];
    for dir in ["boot", "pipeline"] {
        let mut in_dir: Vec<_> = std::fs::read_dir(src.join(dir))
            .unwrap_or_else(|e| panic!("agent/src/{dir}: {e}"))
            .map(|e| e.expect("a directory entry").path())
            .filter(|p| p.extension().is_some_and(|x| x == "rs"))
            .collect();
        in_dir.sort();
        files.extend(in_dir);
    }
    files.push(src.join("run_loop.rs"));
    files.push(src.join("shutdown.rs"));
    let mut out = String::new();
    for f in files {
        let text = antitamper_bpf::kernel_roots::read_to_string(&f)
            .unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let code = text
            .find("\n#[cfg(test)]\nmod tests {")
            .map_or(text.as_str(), |end| &text[..end]);
        out.push_str(code);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The phases [`run`] calls, in its order: the call in `run`, the
    /// phase's source and its function's head (R11a, lab PR 261: they were
    /// `main.rs`'s `run`, in this order).
    const PHASES: &[(&str, &str, &str)] = &[
        (
            "logging::init(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/logging.rs")),
            "pub(crate) fn init(",
        ),
        (
            "preflight::check(",
            include_str!(concat!(
                env!("NN_REPO_ROOT"),
                "/agent/src/boot/preflight.rs"
            )),
            "pub(crate) fn check(",
        ),
        (
            "state::bootstrap(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/state.rs")),
            "pub(crate) fn bootstrap(",
        ),
        (
            "identity::resolve(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/identity.rs")),
            "pub(crate) fn resolve(",
        ),
        (
            "integrity::check(",
            include_str!(concat!(
                env!("NN_REPO_ROOT"),
                "/agent/src/boot/integrity.rs"
            )),
            "pub(crate) fn check(",
        ),
        (
            "attach::load(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/attach.rs")),
            "pub(crate) async fn load(",
        ),
        (
            "attach::self_test(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/attach.rs")),
            "pub(crate) fn self_test(",
        ),
        (
            "evidence::attest(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/evidence.rs")),
            "pub(crate) fn attest(",
        ),
        (
            "policy::load(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/policy.rs")),
            "pub(crate) fn load(",
        ),
        (
            "response::build(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/response.rs")),
            "pub(crate) fn build(",
        ),
        (
            "posture::machine(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/posture.rs")),
            "pub(crate) fn machine(",
        ),
        (
            "evidence::wire(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/evidence.rs")),
            "pub(crate) fn wire(",
        ),
        (
            "posture::ladder(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/posture.rs")),
            "pub(crate) fn ladder(",
        ),
        (
            "fim::paths(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/fim.rs")),
            "pub(crate) fn paths(",
        ),
        (
            "evidence::stores(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/evidence.rs")),
            "pub(crate) fn stores(",
        ),
        (
            "fim::start(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/fim.rs")),
            "pub(crate) fn start(",
        ),
        (
            "canary::start(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/canary.rs")),
            "pub(crate) fn start(",
        ),
        (
            "net::start(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/net.rs")),
            "pub(crate) fn start(",
        ),
        (
            "admin::start(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/admin.rs")),
            "pub(crate) fn start(",
        ),
        (
            "tasks::start(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/tasks.rs")),
            "pub(crate) fn start(",
        ),
        (
            "ready::arm(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/ready.rs")),
            "pub(crate) fn arm(",
        ),
        (
            "crate::run_loop::run(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/run_loop.rs")),
            "pub(crate) async fn run(",
        ),
        (
            "crate::shutdown::stop(",
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/shutdown.rs")),
            "pub(crate) fn stop(",
        ),
    ];

    /// The function whose head is `head` in `src`: from the head to the
    /// first line that closes an item (rustfmt's `}` in column 0).
    fn function<'a>(src: &'a str, head: &str) -> &'a str {
        let start = src
            .find(head)
            .unwrap_or_else(|| panic!("`{head}` not found"));
        let end = src[start..]
            .find("\n}\n")
            .unwrap_or_else(|| panic!("`{head}`: no end"));
        &src[start..start + end + 3]
    }

    /// The start's code in the order it runs: [`run`], then each phase in
    /// the order `run` calls it — each call once, after the one before it
    /// (R11a, lab PR 261: `main.rs`'s `run` held this code in this order).
    fn start_in_order() -> String {
        let mut out = function(
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs")),
            "async fn run(",
        )
        .to_string();
        let run = out.clone();
        let mut at = 0;
        for (call, src, head) in PHASES {
            assert_eq!(run.matches(call).count(), 1, "run calls `{call}` once");
            let i = run[at..]
                .find(call)
                .unwrap_or_else(|| panic!("run calls `{call}` before the phase it follows"));
            at += i + call.len();
            out.push_str(function(src, head));
        }
        out
    }

    /// The order of the start's code (R11a, lab PR 261: of `main.rs` until
    /// it was cut into the phases): every preflight check and the proof
    /// come before the first load, the self-test right after the deny
    /// hooks, the audit log before the subsystems, the manifest before the
    /// event loop.
    #[test]
    fn main_runs_the_phases_in_order() {
        let main = start_in_order();
        let at = |needle: &str| {
            main.find(needle)
                .unwrap_or_else(|| panic!("the start: `{needle}` not found"))
        };
        let attach = at("SensorMultiplexer::start_with_net(");
        assert!(at(".attach_anti_tamper(") > attach);
        // R11b (lab PR 262): the checks that record the proof's steps
        // (`boot::checks`), and the proof, before the load.
        for check in [
            "checks::agent_mounts(",
            "checks::signing_identity(",
            "checks::ebpf_object(",
            "checks::state_dir(",
            "checks::btf_offsets(",
            "checks::capabilities(",
            "checks::install_manifest(",
            "checks::audit_log(",
            "checks::bpf_lsm(",
            "checks::pin_root(",
            "checks::vmlinux_btf(",
            "boot.verify_integrity()",
        ] {
            assert!(at(check) < attach, "`{check}` after the attach");
        }
        // lab PR 265 (review #466 F4-bis): the start's continuity first —
        // before the registration, the key's decision and its one load
        // (the review of #468, R4: the mint of a first install), the
        // identity and every other check
        for first in ["checks::agent_mounts(", "checks::signing_identity("] {
            for later in [
                "checks::ebpf_object(",
                "preregister_self(",
                "KeyStore::decided(",
                "signing_key.load()",
                "agent_id::resolve(",
            ] {
                assert!(at(first) < at(later), "`{first}` after `{later}`");
            }
        }
        // the key decided right after its check, loaded once the start
        // registered with the previous agent's hooks, before the identity
        assert!(at("KeyStore::decided(") < at("checks::ebpf_object("));
        assert!(at("preregister_self(") < at("signing_key.load()"));
        assert!(at("signing_key.load()") < at("agent_id::resolve("));
        let selftest = at("boot::deny_selftest::run(");
        assert!(selftest > at(".attach_anti_tamper("));
        // R11b (lab PR 262): the audit chain opens before the load (above,
        // `checks::audit_log`); the boot's own row after the self-test, in
        // the attest phase, and the open deferred by the previous agent's
        // hooks there too, before it
        // lot 345: the row signs the profile too (`boot_probe_profiled`)
        let agent_boot = at(".boot_probe_profiled(");
        assert!(agent_boot > selftest);
        let deferred = at("open_after_attach(&refusals, agent_id)");
        assert!(at("boot.enter(BootPhase::Attest)") < deferred);
        assert!(deferred < agent_boot);
        assert!(at("boot.enter(BootPhase::Subsystems)") > agent_boot);
        assert!(
            at("RuleEngine::with_default_rules_and_net(") > at("boot.enter(BootPhase::Subsystems)"),
            "the rule engine in the subsystems phase, after the audit log"
        );
        // R13 (lab PR 271): the manifest built from the boot's inputs and
        // signed (`SignedManifest::arm`, revision 0)
        let manifest = at("capability_manifest.arm(");
        assert!(manifest > at("boot.enter(BootPhase::Run)"));
        assert!(manifest < at("sd_notify::ready()"));
        assert!(at("boot.done(BootStep::CapabilityManifest)") > manifest);
        // the proof is given once, in the integrity phase, which the
        // attach follows
        let sources = start_sources();
        assert_eq!(sources.matches("boot.verify_integrity()").count(), 1);
        assert!(function(PHASES[4].1, PHASES[4].2).contains("boot.verify_integrity()"));
        // R11b (lab PR 262): the steps the proof requires are recorded by
        // their checks only, never by `done` (which refuses them), and the
        // start holds no test proof
        for step in nn_linux::boot::BootPhase::Preflight.required() {
            assert!(step.is_checked());
            let done = format!("done(BootStep::{step:?})");
            assert!(
                !sources.contains(&done),
                "the start records `{done}` itself"
            );
        }
        assert!(!sources.contains("IntegrityVerified::for_tests"));
        // review #466 F3: the process's one sequence is the preflight's
        assert_eq!(sources.matches("BootSequence::begin()").count(), 1);
        assert!(function(PHASES[1].1, PHASES[1].2).contains("BootSequence::begin()?"));
        assert!(!sources.contains("BootSequence::for_tests"));
    }

    /// Lot 374, fix round 5 of #582 (its KVM suites): the watchdog refresh
    /// has the signed audit log from its spawn (the posture phase, after the
    /// attest phase opened it), never from a slot bound later. Its first
    /// round, at the agent's start, judges the watchdog this start finds (the
    /// re-check 3, R2-1); bound by `evidence::wire` a few ms after that
    /// round, the verdict on a watchdog not its unit's restart was only
    /// logged — never signed, and never again (signed once per pid).
    #[test]
    fn the_watchdog_refresh_signs_from_its_first_round() {
        let source_of = |call: &str| PHASES.iter().find(|p| p.0 == call).unwrap().1;
        let main = start_in_order();
        let at = |needle: &str| {
            main.find(needle)
                .unwrap_or_else(|| panic!("the start: `{needle}` not found"))
        };
        assert!(
            at("spawn_watchdog_exempt_refresh(") > at("boot.enter(BootPhase::Subsystems)"),
            "the refresh spawned once the audit log is open"
        );
        let run = function(
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs")),
            "async fn run(",
        );
        let call = &run[run.find("posture::machine(").expect("posture::machine")..];
        assert!(
            call[..call.find(");").expect("the call's end")].contains("&audit_log,"),
            "posture::machine is handed the audit log"
        );
        let machine = function(source_of("posture::machine("), "pub(crate) fn machine(");
        assert!(
            machine.contains("let watchdog_audit: WatchdogAudit = audit_log.clone();"),
            "and gives it to the refresh"
        );
        let spawn = &machine[machine
            .find("spawn_watchdog_exempt_refresh(")
            .expect("the refresh spawned")..];
        assert!(spawn[..spawn.find(");").expect("the spawn's end")].contains("watchdog_audit,"));
        let tasks = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/tasks.rs"));
        let refresh = function(tasks, "pub(crate) fn spawn_watchdog_exempt_refresh(");
        assert!(
            refresh.contains("    audit: WatchdogAudit,\n"),
            "the refresh takes the log itself"
        );
        assert!(tasks.contains(
            "pub(crate) type WatchdogAudit = Option<Arc<parking_lot::Mutex<northnarrow_agent::audit::AuditLog>>>;"
        ));
        for (name, src) in [
            (
                "mod.rs",
                include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs")),
            ),
            ("tasks.rs", tasks),
            ("posture.rs", source_of("posture::machine(")),
            ("evidence.rs", source_of("evidence::wire(")),
        ] {
            let late = ["OnceLock<", "WatchdogAudit>"].concat();
            assert!(!src.contains(&late), "{name}: the refresh's log bound late");
        }
    }

    /// The review of #468, R4 (the ratchet): the start decides its signing
    /// key once and loads it once. The preflight makes the one
    /// `KeyStore` from `checks::signing_identity`'s decision, the state
    /// bootstrap loads it, and every phase that signs — the audit check,
    /// the refusals, the attest phase, the anchor, the stores, FIM, the
    /// canaries, the network logs — takes a copy of that one key
    /// (`signer()`): no phase of the start reads, loads or mints a key of
    /// its own, so the chains of one boot are signed by exactly one key.
    #[test]
    fn the_start_decides_its_key_once_and_loads_it_once() {
        let sources = start_sources();
        for other in [
            "load_or_bootstrap(",
            "load_existing(",
            "mint_first(",
            "read_signing_key(",
            "KeyDecision::",
            "_for_tests(",
        ] {
            assert!(
                !sources.contains(other),
                "the start loads a key of its own: `{other}`"
            );
        }
        assert_eq!(sources.matches("KeyStore::decided(").count(), 1);
        assert!(
            function(PHASES[1].1, PHASES[1].2).contains(
                "let signing_key = northnarrow_agent::keys::KeyStore::decided(decision);"
            )
        );
        assert_eq!(sources.matches("signing_key.load()").count(), 1);
        assert!(function(PHASES[2].1, PHASES[2].2).contains("signing_key.load()"));
        // the one decision is the check's
        assert!(
            function(PHASES[1].1, PHASES[1].2)
                .contains("checks::KeyVerdict::Decided(decision) => decision,")
        );
        // each phase that signs takes copies of the one key (the network
        // phase through a closure it calls for each of its two logs)
        // R12c (lab PR 270): the stores' third copy signs the actions chain
        for (phase, copies) in [
            ("evidence::stores(", 3),
            ("fim::start(", 2),
            ("canary::start(", 2),
            ("net::start(", 1),
        ] {
            let (_, src, head) = PHASES
                .iter()
                .find(|(call, _, _)| *call == phase)
                .expect("the phase");
            // without whitespace: rustfmt splits a call over lines
            let body: String = function(src, head)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            assert_eq!(
                body.matches("signing_key.signer()").count(),
                copies,
                "{phase}"
            );
        }
        let evidence = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/evidence.rs"));
        assert!(function(evidence, "fn open_after_attach(").contains("refusals.key.signer()"));
        assert!(function(evidence, "fn start_chain_anchor(").contains("signing_key.signer()"));
        let refusal = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/refusal.rs"));
        assert_eq!(
            function(refusal, "pub(crate) fn sign(")
                .matches("key.signer()")
                .count(),
            2
        );
        // and `run` hands the same one to every phase
        let run: String = function(
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs")),
            "async fn run(",
        )
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
        assert!(run.contains("mutboot,signing_key,"));
        // R12c-2 (lab PR 270): the tenth, the heartbeat's
        assert_eq!(run.matches("&signing_key").count(), 10, "{run}");
    }

    /// R11b (lab PR 262): every refusal of the start goes through
    /// `boot::refusal` (signed, the registration withdrawn, exit 78): the
    /// gates before the load refuse before it — the preflight's three at the
    /// start of the integrity phase, once the identity is read —, the ones
    /// that need the loaded object after it, and no other exit of the start
    /// is a refusal's.
    #[test]
    fn every_refusal_is_signed_and_the_pre_load_ones_refuse_before_it() {
        // without whitespace: rustfmt splits a call over lines
        let main: String = start_in_order()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let at = |needle: &str| {
            main.find(needle)
                .unwrap_or_else(|| panic!("the start: `{needle}` not found"))
        };
        let load = at("SensorMultiplexer::start_with_net(");
        for gate in [
            "agent_mounts",
            "signing_identity",
            "ebpf_object",
            "state_dir",
            "btf_offsets",
            "demo_rules",
            "capabilities",
            "install_manifest",
            "audit_log",
            "bpf_lsm",
        ] {
            let refusal = at(&format!("Refusal::new(\"{gate}\""));
            assert!(refusal < load, "the {gate} refusal after the load");
        }
        // the preflight's refusal, signed first thing in the integrity phase
        let deferred = at("unchecked.refuse(None,r)");
        assert!(deferred > at("identity::resolve("));
        assert!(deferred < at("checks::capabilities("));
        for gate in ["sensors", "deny_hooks", "watchdog_exe"] {
            let last = main
                .rfind(&format!("Refusal::new(\"{gate}\""))
                .unwrap_or_else(|| panic!("no {gate} refusal"));
            assert!(last > load, "{gate}");
        }
        // lot 367 (F3b-7): one binary in both roles refuses through the
        // signed refusal, before the deny hooks attach — no `?` left
        assert!(at("Refusal::new(\"watchdog_exe\",why)") < at(".attach_anti_tamper("));
        assert!(!main.contains("refuse_one_binary_in_both_roles(&own)?"));
        // review #466 F6: the deny hooks' pin root and BTF, before the load
        assert!(at("Refusal::new(\"deny_hooks\",why)") < load);
        assert!(at("Refusal::new(\"deny_self_test\"") > at("boot::deny_selftest::run("));
        // the refusals an earlier start left in the fallback chain, recorded
        // in the audit log before this boot's own row
        let recorded = at("refusal::record_fallback(");
        assert!(recorded > at("boot.enter(BootPhase::Attest)"));
        assert!(recorded < at(".boot_probe_profiled("));
        let sources = start_sources();
        assert!(!sources.contains("record_refused_boot("));
        // review #466 F7: no exit of the start but the refusal's — main()'s
        // one-shot modes (`--build-features` and the probes) aside
        let one_shots = function(
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs")),
            "pub fn main() -> Result<()> {",
        );
        let phases = sources.replace(one_shots, "");
        assert_eq!(phases.len() + one_shots.len(), sources.len(), "main() once");
        assert_eq!(
            phases.matches("process::exit(").count(),
            1,
            "an exit of the start that is not the refusal's"
        );
        assert!(
            phases.contains("fn exit_refused(status: i32) -> ! {\n    std::process::exit(status)")
        );
        assert!(
            phases.contains("exit_refused(self.conclude(audit, refusal, withdraw_registration))")
        );
        // lab PR 265: the refusals nothing can sign end the same way, and
        // only the preflight's two continuity gates use them
        assert!(
            phases.contains("exit_refused(conclude_unsigned(refusal, why, withdraw_registration))")
        );
        assert_eq!(main.matches("refusal::refuse_unsigned(").count(), 2);
        assert_eq!(
            sources.matches("refuse_unsigned(").count(),
            3,
            "the two and its own"
        );
        assert!(function(PHASES[1].1, PHASES[1].2).contains("refusal::refuse_unsigned("));
        assert!(!phases.contains("libc::exit(") && !phases.contains("libc::_exit("));
        assert!(
            sources
                .contains("fn refuse(&self, audit: Option<&mut AuditLog>, refusal: Refusal) -> !"),
            "a refusal never returns"
        );
    }

    /// R11c (lab PR 264): the start makes the per-rule policy's handle once,
    /// in the policy phase, with the boot policy in force, and gives that
    /// one to the engine, to the posture and to the admin socket — no other
    /// handle, no process-wide one. That they then see a `policy set` at
    /// once is the admin pipeline's
    /// `a_signed_policy_set_applies_at_once_to_the_engine_the_posture_and_the_executor`.
    #[test]
    fn the_start_shares_one_policy_handle() {
        let sources = start_sources();
        assert_eq!(
            sources.matches("PolicyHandle::new(").count(),
            1,
            "one handle"
        );
        assert!(!sources.contains("PolicyHandle::default("));
        assert!(!sources.contains("rule_policy::global("));
        assert!(!sources.contains("install_global("));
        let (_, src, head) = PHASES
            .iter()
            .find(|(call, _, _)| *call == "policy::load(")
            .expect("the policy phase");
        let policy = function(src, head);
        assert!(policy.contains("rp::PolicyHandle::new(policy)"));
        assert!(policy.contains(".with_policy(rule_policy.clone())"));
        assert!(
            policy
                .contains("        rule_policy,\n        ja3_entries,\n        engine,\n    }\n}")
        );
        let posture = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/posture.rs"));
        assert_eq!(
            posture
                .matches(".with_rule_policy(rule_policy.clone())")
                .count(),
            2,
            "both machines (with and without the isolator)"
        );
        // `run`, without whitespace (rustfmt splits a call over lines): the
        // policy phase's handle goes to the posture and the admin socket.
        let run: String = function(
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs")),
            "async fn run(",
        )
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
        let call = |head: &str| {
            let at = run
                .find(head)
                .unwrap_or_else(|| panic!("run: `{head}` not found"));
            let rest = &run[at..];
            rest[..rest.find(");").expect("the call's end")].to_string()
        };
        assert!(run.contains("rule_policy,ja3_entries,engine,}=policy::load("));
        assert!(
            call("=posture::machine(").contains("&rule_policy"),
            "the posture gets the policy phase's handle"
        );
        assert!(
            call("admin::start(").contains("AdminHandles{rule_policy"),
            "the admin socket gets the policy phase's handle"
        );
    }

    /// Lab PR 231: the boot's heap is released once, after READY — after
    /// every attach (the BTF parses whose pages glibc kept) and only once.
    #[test]
    fn main_releases_the_boot_heap_after_ready() {
        let main = start_in_order();
        let release = main
            .find("boot::release_boot_heap()")
            .expect("the start releases the boot heap");
        assert_eq!(
            start_sources().matches("boot::release_boot_heap()").count(),
            1
        );
        assert!(release > main.find("sd_notify::ready()").expect("READY"));
        assert!(release > main.find("capability_manifest.arm(").expect("manifest"));
    }

    /// Lab PR 231: only free memory goes back: what is still allocated is
    /// intact after the release.
    #[test]
    fn releasing_the_boot_heap_keeps_live_allocations() {
        let live: Vec<u64> = (0..200_000).collect();
        let freed: Vec<Vec<u8>> = (0..64).map(|i| vec![i as u8; 64 * 1024]).collect();
        drop(freed);
        let released = release_boot_heap();
        if cfg!(not(all(target_os = "linux", target_env = "gnu"))) {
            assert!(!released);
        }
        assert!(live.iter().enumerate().all(|(i, v)| *v == i as u64));
    }

    /// Named test (lot 2.8j; AlmaLinux 9, every COMBAT round of the lab:
    /// the soft egress's `nft` load failed, the module its drop rule needs
    /// refused by the module-load judge once the agent ran, and R018 signed
    /// the refusal as a High of the agent's own block): the drop ruleset is
    /// checked by `nft` once, at the start, BEFORE the programs attach (the
    /// kernel loads the module while no judge runs), its result handed to
    /// the response's build, which signs a rejection. Fails on main: no
    /// check.
    #[test]
    fn the_soft_egress_is_checked_before_the_programs_attach() {
        let src = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs"));
        let run = function(src, "async fn run(");
        let at = |needle: &str| {
            run.find(needle)
                .unwrap_or_else(|| panic!("run: `{needle}` not found"))
        };
        assert_eq!(run.matches("block_outbound::check_at_start(").count(), 1);
        assert!(at("block_outbound::check_at_start(") < at("attach::load("));
        assert!(at("attach::load(") < at("soft_egress_check,"));
        let response = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/response.rs"));
        let build = function(response, "pub(crate) fn build(");
        let signed = build
            .find("attest_degraded(audit_log.as_ref(), why)")
            .expect("a rejection is signed");
        assert!(build.find("Err(why) => {").expect("matched") < signed);
    }

    /// Named test (lot 2.4b, the fix round of #662, F4): the handover's
    /// state is signed with the agent's key, and a handover's start writes
    /// its first one (`attached`) in its attach — the key is installed for
    /// it there, before that word, or the word is never written (the
    /// installer reads only signed ones) and every handover would time out.
    /// Not at the preflight (lab, fix round: the previous set's hooks close
    /// the key to a start not yet registered with them, the key was never
    /// installed and every controlled stop with successors was refused).
    #[test]
    fn the_handover_s_key_is_held_before_the_attach_writes_its_state() {
        let src = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs"));
        let run = function(src, "async fn run(");
        let at = |needle: &str| {
            run.find(needle)
                .unwrap_or_else(|| panic!("run: `{needle}` not found"))
        };
        // the stop's manifest: once the start is registered with its hooks
        assert_eq!(run.matches("handover::install_signer(").count(), 1);
        assert!(at("attach::load(") < at("handover::install_signer("));
        // the handover's start: at its attach, before its first word
        let attach = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/attach.rs"));
        let load = function(attach, "pub(crate) async fn load(");
        let key = load
            .find("ho::install_signer(s)")
            .expect("the key installed in the attach");
        let word = load
            .find("&ho::State::Attached(h.manifest.generation)")
            .expect("the attached word");
        assert!(key < word, "the first word written before the key is held");
        assert!(load[..key].contains("refusals.key.dyn_signer()"));
    }

    /// #482's CI (ubuntu2404): a signed shutdown answered before the run's
    /// `telemetry_loss at:start` row. The boot's order: the admin socket is
    /// bound only once the agent is armed (`ready::arm`: `agent_boot`,
    /// `capability_manifest`) and the heartbeat's start beat is written —
    /// no admin command, so no admin row, before the run's start rows.
    #[test]
    fn the_admin_socket_is_bound_after_the_start_beat() {
        let src = include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/mod.rs"));
        let run = function(src, "async fn run(");
        let at = |needle: &str| {
            run.find(needle)
                .unwrap_or_else(|| panic!("run: `{needle}` not found"))
        };
        let gate = at("tokio::sync::watch::channel(false)");
        assert!(gate < at("admin::start("));
        assert!(at("admin::start(") < at("ready::arm("));
        assert!(at("ready::arm(") < at("evidence::heartbeat("));
        let open = at("admin_armed.send(true)");
        assert!(
            open > at("evidence::heartbeat("),
            "opened before the start beat"
        );
        assert!(open < at("crate::run_loop::run("));
        assert_eq!(run.matches("admin_armed.send(").count(), 1, "opened once");
        let admin = function(
            include_str!(concat!(env!("NN_REPO_ROOT"), "/agent/src/boot/admin.rs")),
            "pub(crate) fn start(",
        );
        let wait = admin
            .find("armed.wait_for(|a| *a)")
            .expect("the serve waits");
        let serve = admin
            .find("admin_socket::serve_with_marker_path(")
            .expect("the serve loop");
        assert!(
            wait < serve,
            "the socket is bound before the agent is armed"
        );
        assert_eq!(admin.matches("serve_with_marker_path(").count(), 1);
    }

    /// External review P0 C-14: the network drain is spawned whatever the
    /// netflow log — without it the flows reach the rules unpersisted, and
    /// the gap is signed (`net::drain` tests the record path without a log).
    #[test]
    fn main_runs_the_net_drain_without_its_log() {
        let main = start_in_order();
        assert!(
            !start_sources().contains("if let Some(netflow_db) = netflow_db_opt"),
            "the drain waits for the netflow log again"
        );
        let open = main.find("NetFlowDb::open(").expect("the netflow log");
        let spawn = main[open..]
            .find("drain_loop(")
            .map(|i| open + i)
            .expect("the drain");
        assert!(
            main[open..spawn].contains("\"net_drain\""),
            "a netflow log that cannot be opened is a signed degradation"
        );
    }
}
