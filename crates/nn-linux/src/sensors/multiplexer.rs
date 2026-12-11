//! Single-owner eBPF object loader + per-ringbuf pumps.
//!
//! Loads the compiled eBPF object once, attaches all six programs
//! (one tracepoint exec + two syscall tracepoints + three kprobes),
//! drains each program's dedicated ringbuf, and sends every decoded
//! event onto the event bus. Lab PR 267 (R12a): the bus is a queue per
//! class of events, taken by priority ([`crate::sensors::bus`]), in place
//! of the one `mpsc` channel of 4,096 events every pump shared; the agent
//! main loop reads it through [`SensorMultiplexer::next_event`] and stays
//! oblivious to which sensor produced what. R12b (lab PR 269): each ring's
//! pump is a thread of its own that sends in batches
//! ([`crate::sensors::pump`]), each a source of the bus with its own
//! sequence ([`BusSender::for_source`]).
//!
//! Tappa 10 N9 — [`Self::start_with_net`] additionally attaches the
//! three N2 network observation programs (`inet_csk_listen_start`
//! kprobe, `tcp_close` fexit, `udp_sendmsg_outbound` kprobe) and
//! returns the two new ringbufs ([`NetRingBufs`]) for the caller's
//! [`crate::net::drain::drain_loop`] to consume. The TcpConnect +
//! DnsQuery pumps are routed through the feeder-aware variants
//! ([`pump_tcp_connect`] / [`pump_dns_query`]) so the
//! [`FlowTracker`] + [`DnsCache`] receive every connect / DNS
//! query observation BEFORE the corresponding `Event::*` lands on
//! the bus.

use std::collections::VecDeque;
use std::marker::PhantomData;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use aya::{
    Btf, Ebpf,
    maps::{MapData, ring_buf::RingBuf},
    programs::{BtfTracePoint, FExit, KProbe, TracePoint},
};
use bytemuck::Pod;
use common::wire::{
    BpfSyscallRaw, DnsQueryRaw, ExecCheckRaw, FileOpenRaw, FsProtectDenialRaw, IoUringRaw,
    ModuleLoadRaw, ProcessSpawnRaw, TcpConnectRaw, WINDOW_EVENTS_MAP_NAME, WindowEventRaw,
    dns_flags,
};
use nn_model::Event;
use parking_lot::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::sensors::pump::{PASS_MAX, POLL_MS, Pump, PumpThread, RingSource, run_ring};

use crate::net::dns_cache::DnsCache;
use crate::net::flow_tracker::{FlowTracker, TcpConnectInfo};
use crate::posture::lineage::AuthSessionTracker;
use crate::sensors::bus::{BusLosses, BusReceiver, BusSender, BusStats, Received};

/// eBPF object embedded once in [`crate::sensors::ebpf_object`] (the
/// single embed site + boot preflight). Re-used here so this loader and
/// the Tappa 1 [`super::exec`] loader load byte-identical bytes.
use crate::boot::manifest::Took;
/// The DNS record's decode (R09b, lab PR 254: nn-model's until then).
use crate::sensors::dns_sensor::{name_request, nss_query_name, query_event};
use crate::sensors::ebpf_object::EBPF_BYTES;
use crate::sensors::reject::RejectThrottle;
use crate::worker::parse::ParseClient;

/// Lab PR 267 (R12a): the loss recorder's label among the telemetry tasks
/// (a dead recorder would leave the bus's drops unsigned).
pub const BUS_LOSSES_LABEL: &str = "event_bus_losses";

/// The anti-tamper denials' ring (`agent-ebpf/src/inode_protect.rs`).
pub const FS_PROTECT_RING: &str = "FS_PROTECT_EVENTS";
/// Lot 2.3a: the trusted-installer window's own ring
/// (`agent-ebpf/src/window_maps.rs`): the window closed by the kernel, the
/// members evicted, the outsiders refused while it is open. Its pump is a
/// second pump of the `fs_protect` source (the same deny hooks write it,
/// the same contract), each record an `Event::WindowRecord`.
pub const WINDOW_RING: &str = WINDOW_EVENTS_MAP_NAME;
/// The re-check of #582 (N1, N5): the degradation's source when the
/// kernel's record of the roles' exits (`ROLE_MARKS`, `ROLE_EXITS`) is not
/// frozen, or not read, at a start that needs it.
pub const ROLE_MARKS_DEGRADATION: &str = "role_marks";
/// Lot 269 (R12b-1): the size [`FS_PROTECT_RING`] is loaded with — 256 KiB,
/// 4,096 denials of 64 bytes (the 56-byte record and the ring's 8-byte
/// header) where the object declares 64 KiB, 1,024. Its pump is a thread
/// blocked in `poll(2)` since R12b-1, and on a saturated CPU a woken thread
/// may wait a scheduler slice before it runs (EEVDF's 3 ms with 4 CPUs on
/// 6.8) — about the time one process's loop of refused operations takes to
/// fill 1,024 (EXP-13's bursts of 1,500 under an open flood); on R12a the
/// pump was a task that a runtime worker already running polled. Four times
/// the room rides out four such waits. The loader sizes the map
/// (`EbpfLoader::map_max_entries`); the eBPF object is unchanged.
pub const FS_PROTECT_RING_BYTES: u32 = 256 * 1024;

/// Lot 318 (external bug hunt N9): the io_uring sensor's exit program
/// (`agent-ebpf/src/io_uring.rs`), on `sched/sched_process_exit`: a
/// process's aggregation state goes with its last thread.
pub const IO_URING_EXIT_PROGRAM: &str = "io_uring_exit";

/// Tappa 10 N9 — shared state the multiplexer threads into the
/// TcpConnect + DnsQuery pumps so each kernel observation feeds
/// the userland flow tracker / DNS cache before the corresponding
/// `Event::*` lands on the main-loop bus.
#[derive(Clone)]
pub struct NetWiring {
    pub flow_tracker: Arc<Mutex<FlowTracker>>,
    pub dns_cache: Arc<DnsCache>,
    /// External audit NETR-008: names the connecting process's image on
    /// every TCP connect (the spawn cache, `/proc` as fallback).
    pub lineage: crate::posture::lineage::AuthSessionTracker,
    /// Lot 275 (NN-L-NET-028): which process resolved which address, fed
    /// by the DNS query and response pumps, read by the connect pump and
    /// the net drain.
    pub resolved: Arc<crate::net::resolved::ResolvedTable>,
    /// Lot 275: how far the TLS ClientHello pump has read its ring (the net
    /// drain's closes wait for it, so a closed row carries its
    /// fingerprint).
    pub tls_ingest: Arc<crate::net::dns_ingest::DnsIngest>,
}

/// Tappa 10 N9 — ringbufs the multiplexer surfaces back to the
/// caller for the [`crate::net::drain::drain_loop`] to own. Held
/// outside the multiplexer because the drain task is the only
/// consumer + we want explicit ownership transfer (rather than
/// the multiplexer's auto-pump pattern, which would hide the
/// FlowTracker / DnsCache feeding inside per-ringbuf decoders).
pub struct NetRingBufs {
    pub close_rb: RingBuf<MapData>,
    pub listen_rb: RingBuf<MapData>,
    /// Review 73: the UDP flow records, apart from the TCP closes.
    pub udp_rb: RingBuf<MapData>,
    /// Lot 275 (C07): the inbound connections (accepts and their closes),
    /// for the inbound drain (`crate::net::inbound`).
    pub inbound_rb: RingBuf<MapData>,
}

/// The exec guards' kernel configuration, which the load writes once the
/// exec sensor is attached and before the io_uring, TCP, DNS and network
/// programs attach (R11c, lab PR 264: on the instance the start gives the
/// load, which keeps what it installs; it was a static seam over the
/// guards' process-wide configuration). Wave 4 restructure, R09b (lab PR 254): the seam that
/// lets this loader move to nn-linux while the exec quarantine (lab PR 223)
/// and the exec policy (lab PR 226) stay in the agent, whose
/// `exec_guards::AgentExecGuards` is the one implementation (the agent's
/// `sensors::SensorMultiplexer` names it).
pub trait ExecGuards {
    /// Write the guards' kernel configuration into the loaded object.
    /// `exec_on_lsm`: the exec sensor attached is the LSM one (the guards
    /// hold candidates only then; R11c, lab PR 264: it was a process-wide
    /// `exe_identity::lsm_active`). Not fatal: a guard whose configuration
    /// fails is off, and says so.
    fn install(&mut self, ebpf: &mut Ebpf, exec_on_lsm: bool);
}

/// What the start decided before the load (R11c, lab PR 264): the attach
/// points the command line chose and the exploit guard's task map sizes.
/// They were process-wide switches the start set before the multiplexer
/// started (`exe_identity::want_lsm`, `open_sensor::want_tracepoint`,
/// `dns_sensor::want_skb`, `epg::set_task_map_entries`). `Default` is the
/// command line's defaults.
#[derive(Clone, Debug)]
pub struct LoadPlan {
    /// The exec sensor on LSM `bprm_check_security` (`--exec-sensor lsm`),
    /// else `sys_enter_execve`.
    pub exec_lsm: bool,
    /// `sys_enter_openat` emits from the start (`--file-open-sensor
    /// tracepoint`); otherwise the LSM file-open sensor's start decides
    /// (review 69).
    pub open_tracepoint: bool,
    /// The socket-buffer DNS sensor (`--dns-sensor skb`), else
    /// `udp_sendmsg`.
    pub dns_skb: bool,
    /// The exploit guard's task maps.
    pub epg_task_maps: crate::sensors::epg::TaskMaps,
    /// R13 (lab PR 271): `bpf` is not in the active LSM list (the boot's
    /// gate let the start go on under the degraded-mode opt-in): a BPF LSM
    /// program attaches and never runs, so the exec sensor takes
    /// `sys_enter_execve` (and the start's file-open sensor its tracepoint),
    /// the reason signed with each.
    pub lsm_absent: bool,
    /// R14b (plan §3.1): the parse worker the DNS pump hands its names to
    /// (`None`: none in this run — every name left without a decode).
    pub parse: Option<crate::worker::Workers>,
}

impl Default for LoadPlan {
    fn default() -> Self {
        Self {
            exec_lsm: true,
            open_tracepoint: false,
            dns_skb: true,
            epg_task_maps: crate::sensors::epg::TaskMaps::default(),
            lsm_absent: false,
            parse: None,
        }
    }
}

/// Owns the loaded eBPF object and every attached link. Dropping the
/// multiplexer detaches everything and aborts the pump tasks. `G`: the exec
/// guards its load configures ([`ExecGuards`]).
pub struct SensorMultiplexer<G> {
    ebpf: Ebpf,
    /// Every long-lived task that moves telemetry (ring pumps, drains, the
    /// open-sensor rule refresher), by label. External audit SNS-001: the
    /// main loop polls [`Self::finished_pumps`]; a task that ended is a
    /// blind spot and stops the agent. R12b: the ring pumps are threads.
    pumps: Vec<(&'static str, Pump)>,
    /// Lab PR 267 (R12a): the event bus's receiving end — R12b: the
    /// decision thread's while it runs ([`Self::take_receiver`]).
    rx: Option<BusReceiver>,
    /// The bus's counts (the receiver's, kept while it is taken).
    bus_stats: BusStats,
    /// Tappa 9 C8: cloneable handle to the same event bus the sensor
    /// pumps feed. The FIM drain loop (also spawned at agent boot) clones
    /// this to push `Event::Fim` items into the same main-loop receiver —
    /// no extra `select!` arm needed in `main.rs`. Tappa 10 N9 reuses the
    /// same pattern for the net drain loop.
    event_tx: BusSender,
    /// Lab PR 267 (R12a): the bus's loss recorder's bindings, and the
    /// lineage the receiver teaches the execs a tamper event overtakes
    /// (the net wiring's; none without it).
    bus_losses: BusLosses,
    lineage: Option<AuthSessionTracker>,
    /// R09b (lab PR 254): the exec guards of the load.
    guards: PhantomData<fn() -> G>,
    /// R11c (lab PR 264): the ring-drop and fail-open samplers the load
    /// started, for the start to bind their audit log and posture
    /// ([`Self::ring_drops`], [`Self::fail_open`]; process-wide setters
    /// until then).
    ring_drops: crate::sensors::ring_drops::RingDrops,
    fail_open: crate::anti_tamper::fail_open::FailOpen,
    /// Lot 302: the kernel's mark of the deny self-test's child
    /// ([`Self::selftest_mark`]).
    selftest_mark: Option<crate::telemetry_probe::deny::SelfTestMark>,
    /// Lot 302: the denials' budgets (a debug-trigger build only).
    budget_spender: Option<crate::telemetry_probe::deny::BudgetSpender>,
    /// R11c (lab PR 264): the BPF guard's record of this object's own maps,
    /// programs and links ([`Self::bpf_guard`]; process-wide statics until
    /// then).
    bpf_guard: crate::anti_tamper::bpf_defense::BpfGuard,
    /// R11c (lab PR 264): where each sensor of this object is attached, for
    /// the capability manifest ([`Self::attach_points`]), and what the DNS
    /// sensor armed ([`Self::dns_mode`]); process-wide until then.
    attach_points: crate::boot::manifest::AttachPoints,
    dns_mode: crate::sensors::dns_sensor::DnsMode,
    /// R13 (lab PR 271): the load plan's `lsm_absent`, for the start's
    /// file-open sensor.
    lsm_absent: bool,
}

impl<G: ExecGuards> SensorMultiplexer<G> {
    /// Load + attach + start. The returned multiplexer is hot: events
    /// will already be flowing onto the bus by the time it
    /// returns. Net observation programs (Tappa 10 N2) are NOT
    /// attached — use [`Self::start_with_net`] for those.
    ///
    /// Lab PR 218: `_verified` is the proof that every integrity check
    /// passed ([`crate::boot::BootSequence::verify_integrity`]; R11b, lab PR
    /// 262: the load, and the by-name pins of the maps it makes, take it).
    pub async fn start(
        plan: &LoadPlan,
        guards: &mut G,
        _verified: &crate::boot::IntegrityVerified,
    ) -> Result<Self> {
        let (mux, _) = Self::do_start(None, plan, guards).await?;
        Ok(mux)
    }

    /// Tappa 10 N9 — load + attach + start, including the three
    /// N2 network programs. Returns the multiplexer alongside the
    /// two new ringbufs the caller should hand to
    /// [`crate::net::drain::drain_loop`].
    ///
    /// Lab PR 218: `_verified` is the proof that every integrity check
    /// passed — the eBPF object, the state directory, the BTF offsets, the
    /// capabilities, the install manifest, the audit log, the BPF LSM
    /// ([`crate::boot::BootSequence::verify_integrity`]; R11b, lab PR 262:
    /// the load, and the by-name pins of the maps it makes, take it).
    pub async fn start_with_net(
        net: NetWiring,
        plan: &LoadPlan,
        guards: &mut G,
        _verified: &crate::boot::IntegrityVerified,
    ) -> Result<(Self, NetRingBufs)> {
        let (mux, bufs) = Self::do_start(Some(net), plan, guards).await?;
        let bufs =
            bufs.ok_or_else(|| anyhow!("start_with_net must yield NetRingBufs (invariant)"))?;
        Ok((mux, bufs))
    }

    async fn do_start(
        net: Option<NetWiring>,
        plan: &LoadPlan,
        guards: &mut G,
    ) -> Result<(Self, Option<NetRingBufs>)> {
        if EBPF_BYTES.is_empty() {
            anyhow::bail!(
                "eBPF program not built: crates/nn-linux/build.rs found no artifact. Run \
                 `cargo xtask build-ebpf` first."
            );
        }

        // Tappa 7 task 6 commit #2: pin the anti-tamper STATE maps
        // by-name to bpffs so a restarted agent reuses the SAME
        // kernel map objects the pinned LSM hooks reference (closes
        // the split-brain regression). `prepare_pin_root` returns
        // `None` on a host without bpffs; we then load unpinned so
        // sensors still run. Only maps declared `#[map]` with a
        // `::pinned(..)` constructor are affected.
        //
        // Event RINGBUFS are process-local, one per boot of the agent:
        // a ringbuf carries its consumer/producer positions in the
        // kernel map object, so pinning + reusing one across a restart
        // desyncs the new process's fresh consumer (0-length decode
        // flood — see `FS_FIM_EVENTS` in agent-ebpf/src/fim_watch.rs).
        // Every `*_EVENTS` ring in agent-ebpf is `with_byte_size`
        // (unpinned); `tests::no_event_ring_is_pinned` holds that.
        //
        // External audit SNS-015: `FS_PROTECT_EVENTS`
        // (agent-ebpf/src/inode_protect.rs) is one of them since the
        // BUG-024 fix. Until then it was pinned and reused, and replayed
        // stale denials after a restart (BUG-024). Its producers — the
        // `inode_*` deny hooks, and `task_kill` / `ptrace_access_check`
        // through `emit_task_denial` (review 62) — are attached fresh
        // every boot (`reattach_fresh`, from `anti_tamper::attach` and
        // `filesystem::attach`), bound to this boot's ring, so no
        // program of an earlier boot writes into a ring nobody reads.
        let pin_root = crate::anti_tamper::prepare_pin_root();
        let mut loader = crate::sensors::ebpf_object::object_loader();
        // Lab PR 219: the exploit guard's task maps. Strict's sized from
        // pid_max (or --exploit-guard-tasks), not preallocated; lite's (an
        // LRU map, always preallocated) bounded, one entry unless lite runs.
        loader.map_max_entries(
            crate::sensors::epg::STRICT_TASKS_MAP,
            plan.epg_task_maps.strict,
        );
        loader.map_max_entries(crate::sensors::epg::LITE_TASKS_MAP, plan.epg_task_maps.lite);
        // Lot 269: the denials' ring four times the object's (see
        // `FS_PROTECT_RING_BYTES`: a pump thread's wake-up on a busy CPU).
        loader.map_max_entries(FS_PROTECT_RING, FS_PROTECT_RING_BYTES);
        // Lot 277 (the review of #494, D2): the tracker's marks sized from
        // the host, so they cannot fill by the number of processes.
        let joined_entries = crate::cgroup_join::joined_entries_now();
        loader.map_max_entries(crate::cgroup_join::JOINED_MAP, joined_entries);
        if let Some(root) = pin_root {
            loader.default_map_pin_directory(root);
            debug!(
                path = %root.display(),
                "anti-tamper: anti-tamper maps will be by-name pinned to bpffs"
            );
        }
        // The re-review of #494, R2: the tracker's maps in its own pin
        // directory, beside the pin root — an upgrade's purge of the root
        // leaves the marks.
        crate::cgroup_join::prepare_pins(&mut loader, pin_root, joined_entries);
        // Lot 285: the module files' write history, beside it too.
        crate::module_writes::prepare_pins(&mut loader, pin_root);
        // Lot 2.8e (the third re-check of #685, NEW-2): whether the mapping
        // intents' map is pinned already (a restart reuses it) — read before
        // the load pins a fresh one; the tree's attach counts the intents an
        // earlier set recorded that this start does not carry over.
        crate::anti_tamper::window_tree::note_intents_before_load(pin_root);
        let mut ebpf = loader
            .load(EBPF_BYTES)
            .with_context(|| "loading eBPF object (BTF, maps, programs)")?;
        // The review of #578 (N2): the agent's own succession to its role,
        // read before anything below claims it, rolls the session or zeroes
        // the window — the previous agent's guard judged this load's handles
        // on the pins, and its record went to a ring nobody reads any more.
        let succession = crate::anti_tamper::bpf_defense::succession_record(
            &ebpf,
            crate::telemetry_probe::monotonic_ns(),
        );
        // The re-check of #582 (N1): the kernel's record of the roles'
        // exits frozen before it is read — no descriptor writes it after;
        // what could not be frozen is read as not known (the High paths),
        // and signed
        let frozen = match crate::anti_tamper::bpf_defense::freeze_role_marks(&ebpf) {
            Ok(()) => true,
            Err(e) => {
                warn!(error = %e, "anti-tamper: the roles' exit marks NOT frozen — read as not known");
                crate::boot::degradation::report(
                    ROLE_MARKS_DEGRADATION,
                    &format!(
                        "the kernel's record of the roles' exits not frozen ({e}): the vacated \
                         marks read as not known at this start"
                    ),
                );
                false
            }
        };
        // Lot 374: both roles vacated — the gap this start finds, judged and
        // signed by the witness round (the review of #582, F4 b: not after
        // a signed stop) once the chain and the audit log are there; read
        // now, before anything below claims the agent's role
        if let Some(r) = crate::anti_tamper::bpf_defense::roles_at_start(&ebpf, frozen) {
            if r.both_vacated() {
                warn!(?r, "anti-tamper: both roles found vacated at this start");
            }
            crate::witness::note_roles_at_start(r);
        }
        // Lot 285: the history's maps checked or pinned, and frozen, before
        // the module-load judge's controller takes them.
        let _ = crate::module_writes::after_load(&mut ebpf, pin_root);
        // Lot 302: this process in `PROTECTED_PIDS` (the agent's role, the
        // pinned map the load just reused) before any program of the object
        // is loaded. The bpf() guard is pinned since this lot: the previous
        // start's keeps judging until `anti_tamper::attach` attaches this
        // start's, and it lets an exempt caller's loads through on any thread
        // however long the start takes. Without it the loads before the
        // anti-tamper attach (the sensors') rested on the guard's allowance
        // for a fresh instance (the main thread, its first minute, the same
        // executable as the previous agent's). `anti_tamper::attach`
        // registers the agent again first thing; a failure here is that
        // allowance's only.
        if let Err(e) = crate::anti_tamper::register_self_before_load(&mut ebpf) {
            warn!(
                error = format!("{e:#}"),
                "anti-tamper: the agent not registered in PROTECTED_PIDS before its programs \
                 load — the previous start's bpf() guard judges them as a fresh instance's"
            );
        }
        // External audit ATP-013: every map's id, before the ring buffers
        // and RING_DROPS are taken out of the object below — the BPF guard
        // registers them as the agent's own from this record (R11c, lab PR
        // 264: the object's own record).
        let bpf_guard = crate::anti_tamper::bpf_defense::BpfGuard::new();
        bpf_guard.remember_loaded_maps(&ebpf);

        // Multi-kernel, level 1: hand the programs the offsets resolved
        // from THIS kernel's BTF before anything attaches. 0 = nothing
        // published (no BTF) → the map stays unarmed, compiled-in
        // constants apply.
        let armed = crate::anti_tamper::btf_revalidate::arm_btf_offsets(&mut ebpf)
            .with_context(|| "arming the BTF_OFFSETS map")?;
        if armed > 0 {
            info!(
                slots = armed,
                "BTF_OFFSETS map armed with runtime-resolved kernel offsets"
            );
        } else {
            let btf = antitamper_bpf::kernel_roots::metadata("/sys/kernel/btf/vmlinux").is_ok();
            warn!(
                vmlinux_btf = btf,
                "{}",
                btf_offsets_unarmed_warning(btf, net.is_some())
            );
        }
        // External audit EBPF-004: read-only from here on, for every process.
        if let Err(e) = crate::anti_tamper::btf_revalidate::freeze_btf_offsets(&ebpf) {
            error!(
                error = format!("{e:#}"),
                "BTF_OFFSETS NOT frozen — a root process could rewrite the kernel offsets the \
                 hooks read while the BPF guard only observes"
            );
        }

        let ring_drops = crate::sensors::ring_drops::install(&mut ebpf);
        // Lab PR 215: the deny hooks' fail-open counters.
        let fail_open = crate::anti_tamper::fail_open::install(&mut ebpf);
        // Lot 302: the kernel's mark of the deny self-test's child, and (a
        // debug-trigger build) the denials' budgets the lab spends.
        let selftest_mark = crate::telemetry_probe::deny::install_mark(&mut ebpf);
        let budget_spender = crate::telemetry_probe::deny::install_budget_spender(&mut ebpf);
        // Lab PR 164: FLOW_SOCK_MAP's occupancy for `nn-admin net status`.
        crate::sensors::flow_sock::install(&mut ebpf);

        let attach_points = crate::boot::manifest::AttachPoints::new();
        attach_fork_parent(&mut ebpf);
        attach_tracepoint(
            &mut ebpf,
            "sys_enter_openat",
            "syscalls",
            "sys_enter_openat",
        )?;
        // Review 69: inert in LSM mode until the LSM sensor takes over (or
        // its fallback turns it on, `main::start_open_sensor`).
        if plan.open_tracepoint {
            crate::sensors::open_sensor::set_tracepoint_emitting(&mut ebpf, true)?;
        }
        // the open sensor's fallback until the start arms its LSM sensor
        attach_points.note(
            "file_open",
            crate::sensors::contract::attach::OPEN_TRACEPOINT,
            Took::Fallback,
        );
        // Tappa 10.9 step 2: the exec sensor on LSM `bprm_check_security`
        // (`--exec-sensor`), or `sys_enter_execve` when the LSM program
        // is not wanted, lacks an offset or is refused. Attached here, so
        // the BPF link self-check covers whichever runs.
        let exec_program = crate::sensors::exe_identity::attach(
            &mut ebpf,
            crate::sensors::exe_identity::mode(plan.exec_lsm, plan.lsm_absent),
            &attach_points,
            |ebpf| attach_tracepoint(ebpf, "sys_enter_execve", "syscalls", "sys_enter_execve"),
        )?;
        // Lab PRs 223 and 226 (EXPERIMENTAL): the exec guards' kernel
        // configuration, once the exec sensor's mode is known (R09b, lab PR
        // 254: the agent's, through [`ExecGuards`]).
        guards.install(
            &mut ebpf,
            exec_program == crate::sensors::exe_identity::EXEC_LSM_PROGRAM,
        );
        // Lot 376 (the review of #583, F3): the exec record AFTER the exec
        // sensor. In LSM mode its post-exec record takes the executed file's
        // identity from the LSM program's handoff; attached first, every
        // exec between the two attaches (the agent's start, at a boot:
        // systemd's executor launching the early units by `/proc/self/fd/N`)
        // had none, and a short-lived one, gone before the pump read its
        // `/proc`, was judged by R004's path heuristic (Critical at a 24.04
        // reboot). `xtask/tests/exec_attach_order.rs` keeps the order.
        attach_exec_tracepoint(&mut ebpf, &attach_points)?;
        // io_uring (Tappa 10.8): soft attach — a kernel built without
        // CONFIG_IO_URING has no such tracepoints and nothing to observe.
        // The submit tracepoint was renamed across kernels (`_sqe` ≤ 6.1,
        // `_req` on 6.8 and RHEL 9): load once, try both names.
        match attach_tracepoint(&mut ebpf, "io_uring_create", "io_uring", "io_uring_create") {
            Ok(()) => match attach_tracepoint_any(
                &mut ebpf,
                "io_uring_submit",
                "io_uring",
                &["io_uring_submit_req", "io_uring_submit_sqe"],
            ) {
                Ok(name) => {
                    info!(
                        submit_event = name,
                        "io_uring sensor attached (create + submit tracepoints)"
                    );
                    // Lot 318 (external bug hunt N9): the per-process state
                    // goes with the process's last thread; without it a pid
                    // reused by another process inherits its classes.
                    if let Err(e) = attach_tracepoint(
                        &mut ebpf,
                        IO_URING_EXIT_PROGRAM,
                        "sched",
                        "sched_process_exit",
                    ) {
                        warn!(
                            error = format!("{e:#}"),
                            "io_uring exit tracepoint not attached — a pid reused by another \
                             process inherits the io_uring classes of the process before it"
                        );
                        crate::boot::degradation::report(
                            "io_uring_sensor",
                            "the io_uring sensor's per-process state is not cleared at the \
                             process's exit: a pid reused by another process inherits the \
                             classes of the process before it",
                        );
                    }
                    attach_points.note(
                        "io_uring",
                        &format!("tracepoint:io_uring/io_uring_create+{name}"),
                        Took::Whole,
                    );
                }
                Err(e) => {
                    warn!(
                        error = format!("{e:#}"),
                        "io_uring submit tracepoint not attached — ring creations are still observed"
                    );
                    attach_points.note(
                        "io_uring",
                        crate::sensors::contract::attach::IO_URING_CREATE,
                        Took::Partial {
                            missing: vec![format!(
                                "io_uring_submit_req/io_uring_submit_sqe ({e}): the operations \
                                 submitted through a ring are not observed"
                            )],
                        },
                    );
                    // Lab PR 218 (P0 C-13): a fallback is signed, not only a WARN.
                    crate::boot::degradation::report(
                        "io_uring_sensor",
                        "the io_uring submit tracepoint is not attached: ring creations are observed, \
                         the operations submitted through them are not",
                    );
                }
            },
            Err(e) => {
                warn!(
                    error = format!("{e:#}"),
                    "io_uring tracepoints not available (CONFIG_IO_URING off?) — the asynchronous I/O channel is NOT observed on this kernel"
                );
                attach_points.note(
                    "io_uring",
                    &format!("not attached: no io_uring tracepoint ({e})"),
                    Took::Absent,
                );
                crate::boot::degradation::report(
                    "io_uring_sensor",
                    "no io_uring tracepoint on this kernel: the asynchronous I/O channel is not \
                     observed",
                );
            }
        }
        attach_kprobe(&mut ebpf, "tcp_v4_connect", "tcp_v4_connect")?;
        attach_kprobe(&mut ebpf, "tcp_v6_connect", "tcp_v6_connect")?;
        attach_points.note(
            "tcp_connect",
            crate::sensors::contract::attach::TCP_CONNECT,
            Took::Whole,
        );
        // Tappa 10.9 step 3: the socket-buffer DNS sensor, or `udp_sendmsg`.
        let dns_mode = crate::sensors::dns_sensor::attach(
            &mut ebpf,
            plan.dns_skb,
            &attach_points,
            attach_kprobe,
        )?;

        // Tappa 10 N9 — attach the three N2 network programs only
        // when the caller passed `NetWiring`. Without a drain task
        // the close + listen ringbufs would fill up + drop events,
        // and the kernel-side observation would waste cycles. Keep
        // start() lean for the existing exec_sensor_live test.
        // Lot 275: which of the three network sensors attached.
        let mut net_attached = crate::sensors::net_telemetry::Attached::default();
        let net_bufs = if net.is_some() {
            // Lab PR 229: names resolved through systemd-resolved's NSS
            // module, for the DNS attribution (optional).
            crate::sensors::dns_sensor::attach_nss(&mut ebpf, &attach_points);
            // `tcp_close` is fexit — needs vmlinux BTF for the
            // function signature. Without BTF this fails the start, like
            // the anti-tamper deny hooks do (review 53): BTF is a hard
            // prerequisite, see docs/operator/KERNEL_COMPATIBILITY.md.
            let btf = antitamper_bpf::kernel_roots::vmlinux_btf()
                .with_context(|| "loading vmlinux BTF for net fexit programs")?;
            attach_kprobe(&mut ebpf, "inet_csk_listen_start", "inet_csk_listen_start")?;
            attach_fexit(&mut ebpf, "tcp_close", &btf)?;
            attach_kprobe(&mut ebpf, "udp_sendmsg_outbound", "udp_sendmsg")?;
            // Review 68: datagrams to IPv6 destinations. Soft: a kernel
            // without IPv6 has nothing to observe there.
            let udp6 = match attach_kprobe(&mut ebpf, "udpv6_sendmsg_outbound", "udpv6_sendmsg") {
                Ok(()) => None,
                Err(e) => {
                    warn!(
                        error = format!("{e:#}"),
                        "net: udpv6_sendmsg not attached — UDP flows to IPv6 destinations are NOT observed"
                    );
                    crate::boot::degradation::report(
                        "net_sensor",
                        "udpv6_sendmsg not attached: UDP flows to IPv6 destinations are not observed",
                    );
                    Some(format!(
                        "udpv6_sendmsg ({e:#}): UDP flows to IPv6 destinations are not observed"
                    ))
                }
            };
            match udp6 {
                None => attach_points.note(
                    "net_flows",
                    crate::sensors::contract::attach::NET_FLOWS,
                    Took::Whole,
                ),
                Some(missing) => attach_points.note(
                    "net_flows",
                    crate::sensors::contract::attach::NET_FLOWS_V4,
                    Took::Partial {
                        missing: vec![missing],
                    },
                ),
            }
            let close_rb = take_ringbuf(&mut ebpf, "NET_FLOW_CLOSE_EVENTS")?;
            let listen_rb = take_ringbuf(&mut ebpf, "NET_LISTEN_EVENTS")?;
            let udp_rb = take_ringbuf(&mut ebpf, "NET_UDP_EVENTS")?;
            info!(
                "net: N2 BPF programs attached (inet_csk_listen_start kprobe + tcp_close fexit + udp_sendmsg_outbound kprobes on udp_sendmsg and udpv6_sendmsg)"
            );
            // Lot 275 (C07): the inbound connections, the DNS responses and
            // the TLS ClientHellos (soft: each one missing is signed).
            net_attached = crate::sensors::net_telemetry::attach(&mut ebpf, &btf, &attach_points);
            let inbound_rb = take_ringbuf(&mut ebpf, "INBOUND_EVENTS")?;
            Some(NetRingBufs {
                close_rb,
                listen_rb,
                udp_rb,
                inbound_rb,
            })
        } else {
            None
        };

        let process_spawn_rb = take_ringbuf(&mut ebpf, "EVENTS")?;
        let file_open_rb = take_ringbuf(&mut ebpf, "FILE_OPEN_EVENTS")?;
        let exec_check_rb = take_ringbuf(&mut ebpf, "EXEC_CHECK_EVENTS")?;
        let tcp_connect_rb = take_ringbuf(&mut ebpf, "TCP_CONNECT_EVENTS")?;
        let dns_query_rb = take_ringbuf(&mut ebpf, "DNS_QUERY_EVENTS")?;
        let fs_protect_rb = take_ringbuf(&mut ebpf, FS_PROTECT_RING)?;
        // Lot 2.3a: the window's records (NN-L-AT-002).
        let window_rb = take_ringbuf(&mut ebpf, WINDOW_RING)?;
        // Lot 2.8g (the review of #688, D): what names an outsider's refused
        // change of a file in them — the window's slot, by a descriptor of
        // its own of this object's map
        let window_namer = crate::anti_tamper::window_names::WindowNamer::of_object(&ebpf);
        // BUG-034: module-load observations → Event::ModuleLoad → R018.
        // Maps exist at load time (before attach), so taking it here is safe.
        let module_load_rb = take_ringbuf(&mut ebpf, "MODULE_LOAD_EVENTS")?;
        let iouring_rb = take_ringbuf(&mut ebpf, "IOURING_EVENTS")?;
        let bpf_syscall_rb = take_ringbuf(&mut ebpf, "BPF_SYSCALL_EVENTS")?;

        let (tx, rx) = crate::sensors::bus::channel();
        // the review of #578 (N2): the succession's record, the first event
        // on the bus — NN-L-BPF-002 High for a role its holder left this
        // boot outside a signed window, Low inside one
        if let Some(e) = succession {
            warn!(
                event = ?e,
                "anti-tamper: this start takes the agent's role after its holder exited this \
                 boot — recorded (NN-L-BPF-002)"
            );
            let tx = tx.for_source("role_succession");
            tokio::spawn(async move {
                let _ = tx.send(e).await;
            });
        }
        let bus_losses = BusLosses::default();
        let lineage_for_bus = net.as_ref().map(|w| w.lineage.clone());
        let flow_tracker_for_tcp = net.as_ref().map(|w| ConnectWiring {
            flow_tracker: Arc::clone(&w.flow_tracker),
            lineage: w.lineage.clone(),
            dns_cache: Arc::clone(&w.dns_cache),
            resolved: Arc::clone(&w.resolved),
        });
        let dns_cache_for_dns = net.as_ref().map(|w| Arc::clone(&w.dns_cache));
        let resolved_for_dns = net.as_ref().map(|w| Arc::clone(&w.resolved));
        // Lot 275: the DNS response and TLS ClientHello rings, pumped only
        // with net wiring (their programs attach only then).
        let net_telemetry_rbs = match net.as_ref() {
            Some(_) => Some((
                take_ringbuf(&mut ebpf, "DNS_ANSWER_EVENTS")?,
                take_ringbuf(&mut ebpf, "TLS_HELLO_EVENTS")?,
            )),
            None => None,
        };
        // External audit SNS-014: the DNS pump names a sender through the
        // lineage tracker (its spawn cache, `/proc` checked against the
        // query's time); without net wiring, a tracker of its own on `/proc`.
        let lineage_for_dns = net
            .as_ref()
            .map_or_else(AuthSessionTracker::for_host, |w| w.lineage.clone());

        // R12b (lab PR 269): each ring's pump on a thread of its own, a
        // source of the bus of its own; a wait for room runs on the
        // runtime's timers.
        let rt = tokio::runtime::Handle::current();
        let pumps = vec![
            (
                "process_spawn",
                Pump::Thread(spawn_ring_pump::<ProcessSpawnRaw>(
                    "process_spawn",
                    process_spawn_rb,
                    &tx,
                    &rt,
                    kmod_read_then_resolved,
                )?),
            ),
            (
                "file_open",
                Pump::Thread(spawn_ring_pump::<FileOpenRaw>(
                    "file_open",
                    file_open_rb,
                    &tx,
                    &rt,
                    no_carry::<FileOpenRaw>,
                )?),
            ),
            (
                "exec_check",
                Pump::Thread(spawn_ring_pump::<ExecCheckRaw>(
                    "exec_check",
                    exec_check_rb,
                    &tx,
                    &rt,
                    check_resolved,
                )?),
            ),
            (
                "tcp_connect",
                Pump::Thread(spawn_tcp_connect_pump(
                    tcp_connect_rb,
                    flow_tracker_for_tcp,
                    &tx,
                    &rt,
                )?),
            ),
            (
                "dns_query",
                Pump::Thread(spawn_dns_query_pump(
                    dns_query_rb,
                    dns_cache_for_dns,
                    resolved_for_dns,
                    lineage_for_dns.clone(),
                    ParseClient::new(plan.parse.clone()),
                    // review of #495, D3: its ring's and its budget's losses
                    ring_drops.loss_watch(&[
                        common::ring_drops::ring_slot::DNS,
                        common::ring_drops::ring_slot::DNS_RATE,
                    ]),
                    &tx,
                    &rt,
                )?),
            ),
            (
                "fs_protect",
                Pump::Thread(spawn_ring_pump::<FsProtectDenialRaw>(
                    "fs_protect",
                    fs_protect_rb,
                    &tx,
                    &rt,
                    // the review of #552 (F5a): a known probe is marked after
                    // the bus's lineage barrier ([`mark_known_probe_on_host`]);
                    // lot 2.4b: an upgrade's handover proof read here, before
                    // the bus, from this start's own ring
                    |raw: &FsProtectDenialRaw, e: Event| {
                        crate::anti_tamper::handover::PROOF_TAP.observe(&e);
                        no_carry(raw, e)
                    },
                )?),
            ),
            // Lot 2.3a: the trusted-installer window's own ring, a second
            // pump of the same source (its records are the deny hooks'),
            // each record signed by NN-L-AT-002; never coalesced. Lot 2.8g
            // (the review of #688, D): an outsider's refused change of a
            // file named here, before the bus — its frozen place, the
            // window's root (`anti_tamper::window_names`)
            (
                "fs_protect",
                Pump::Thread(spawn_ring_pump::<WindowEventRaw>(
                    "fs_protect",
                    window_rb,
                    &tx,
                    &rt,
                    move |raw: &WindowEventRaw, mut e: Event| {
                        window_namer.name(&mut e);
                        no_carry(raw, e)
                    },
                )?),
            ),
            (
                "module_load",
                Pump::Thread(spawn_module_load_pump(module_load_rb, &tx, &rt)?),
            ),
            (
                "io_uring",
                Pump::Thread(spawn_iouring_pump(iouring_rb, &tx, &rt)?),
            ),
            (
                "bpf_syscall",
                Pump::Thread(spawn_ring_pump::<BpfSyscallRaw>(
                    "bpf_syscall",
                    bpf_syscall_rb,
                    &tx,
                    &rt,
                    cgroup_attach_wakes_census,
                )?),
            ),
            // Lab PR 267 (R12a): the bus's drops, WARNed, signed, raised.
            (
                BUS_LOSSES_LABEL,
                Pump::Task(crate::sensors::bus::spawn_loss_recorder(
                    tx.stats(),
                    bus_losses.clone(),
                )),
            ),
        ];
        let mut pumps = pumps;
        // Lot 275 (C07): the DNS response and TLS ClientHello pumps.
        if let (Some(w), Some((answer_rb, tls_rb))) = (net.as_ref(), net_telemetry_rbs) {
            pumps.push((
                "dns_answer",
                Pump::Thread(crate::sensors::net_telemetry::spawn_dns_answer_pump(
                    answer_rb,
                    Arc::clone(&w.resolved),
                    net_attached.dns_answer,
                    w.lineage.clone(),
                    ParseClient::new(plan.parse.clone()),
                    // review of #495, D3: its ring's and its budget's losses
                    ring_drops.loss_watch(&[
                        common::ring_drops::ring_slot::DNS_ANSWER,
                        common::ring_drops::ring_slot::DNS_ANSWER_RATE,
                    ]),
                    // the second review of #495, R1: a resolver's uid
                    crate::sensors::dns_sensor::host_resolver_uids(),
                    // R2: the coverage losses, signed
                    ring_drops.audit(),
                    &tx,
                    &rt,
                )?),
            ));
            pumps.push((
                "tls_hello",
                Pump::Thread(crate::sensors::net_telemetry::spawn_tls_pump(
                    tls_rb,
                    Arc::clone(&w.tls_ingest),
                    net_attached.tls_hello,
                    Arc::clone(&w.flow_tracker),
                    w.lineage.clone(),
                    ParseClient::new(plan.parse.clone()),
                    &tx,
                    &rt,
                )?),
            ));
        }

        Ok((
            Self {
                ebpf,
                pumps,
                bus_stats: rx.stats(),
                rx: Some(rx),
                event_tx: tx,
                bus_losses,
                lineage: lineage_for_bus,
                guards: PhantomData,
                ring_drops,
                fail_open,
                selftest_mark,
                budget_spender,
                bpf_guard,
                attach_points,
                dns_mode,
                lsm_absent: plan.lsm_absent,
            },
            net_bufs,
        ))
    }

    /// R11c (lab PR 264): where each sensor of this object is attached: the
    /// start notes the file-open sensor's move there and lists them in the
    /// capability manifest.
    pub fn attach_points(&self) -> &crate::boot::manifest::AttachPoints {
        &self.attach_points
    }

    /// R11c (lab PR 264): what the DNS sensor armed (the start signs the
    /// `udp_sendmsg` fallback's degradation).
    pub fn dns_mode(&self) -> crate::sensors::dns_sensor::DnsMode {
        self.dns_mode
    }

    /// R13 (lab PR 271): `bpf` is not in the active LSM list (the load
    /// plan's): the start's file-open sensor keeps its tracepoint.
    pub fn lsm_absent(&self) -> bool {
        self.lsm_absent
    }

    /// R11c (lab PR 264): the BPF guard's record of this object's own
    /// objects: the start spawns its link self-check and signs its foreign
    /// pins once the audit log exists, retires a link it detaches, and
    /// marks the stop.
    pub fn bpf_guard(&self) -> &crate::anti_tamper::bpf_defense::BpfGuard {
        &self.bpf_guard
    }

    /// R11c (lab PR 264): the ring-drop sampler the load started, whose
    /// audit log and posture the start binds once they exist.
    pub fn ring_drops(&self) -> &crate::sensors::ring_drops::RingDrops {
        &self.ring_drops
    }

    /// R11c (lab PR 264): the deny hooks' fail-open sampler the load
    /// started, whose audit log the start binds once it exists.
    pub fn fail_open(&self) -> &crate::anti_tamper::fail_open::FailOpen {
        &self.fail_open
    }

    /// Lot 302: the kernel's mark of the deny self-test's child (`None`: the
    /// object has no `SELFTEST_TGID`).
    pub fn selftest_mark(&self) -> Option<crate::telemetry_probe::deny::SelfTestMark> {
        self.selftest_mark.clone()
    }

    /// Lot 302: the denials' budgets the lab spends (a debug-trigger build;
    /// `None` otherwise).
    pub fn budget_spender(&self) -> Option<crate::telemetry_probe::deny::BudgetSpender> {
        self.budget_spender.clone()
    }

    /// Tappa 9 C8 — mutable access to the underlying [`Ebpf`] object
    /// for the FIM observe-program attach + the WATCHED_PATHS map
    /// population. Boot-time helper called once from `main.rs` after
    /// `attach_anti_tamper`; not intended for repeated runtime use.
    pub fn ebpf_mut(&mut self) -> &mut Ebpf {
        &mut self.ebpf
    }

    /// Tappa 9 C8 — clone of the cross-sensor event bus's sender.
    /// The FIM drain loop pushes `Event::Fim` items through this so
    /// they land in the same `next_event()` receiver the main loop
    /// already polls.
    pub fn event_tx(&self) -> BusSender {
        self.event_tx.clone()
    }

    /// R12b (lab PR 269): a sender of the bus for the source `name` (the
    /// FIM and network drains, the open sensor): its envelopes name it,
    /// with a sequence of its own.
    pub fn event_tx_for(&self, name: &'static str) -> BusSender {
        self.event_tx.for_source(name)
    }

    /// Lab PR 267 (R12a): the event bus's counts per queue, for the status.
    pub fn bus_stats(&self) -> BusStats {
        self.bus_stats.clone()
    }

    /// R12b (lab PR 269): the bus's receiving end, for the decision thread
    /// (given back with [`Self::restore_receiver`] before the stop);
    /// `None` while taken.
    pub fn take_receiver(&mut self) -> Option<BusReceiver> {
        self.rx.take()
    }

    /// R12b: the receiver back from the decision thread.
    pub fn restore_receiver(&mut self, rx: BusReceiver) {
        self.rx = Some(rx);
    }

    /// R12b: the lineage the receiver teaches the execs an event overtook
    /// (the net wiring's; none without it).
    pub fn lineage(&self) -> Option<AuthSessionTracker> {
        self.lineage.clone()
    }

    /// Lab PR 267 (R12a): the bus's loss recorder, whose audit log and
    /// posture the start binds once they exist (as the ring-drop
    /// sampler's), and which the stop flushes.
    pub fn bus_losses(&self) -> &BusLosses {
        &self.bus_losses
    }

    /// Lab PR 267 (R12a): the event the loop took last is decided (its
    /// latency, queue to decision, is counted).
    pub fn decided(&mut self) {
        if let Some(rx) = self.rx.as_mut() {
            rx.decided();
        }
    }

    /// Review #471 M3: the event loop stops — the bus takes no event any
    /// more and refuses the pumps' sends; the events still queued are
    /// counted in a signed `event_bus_stop` row, and every drop not yet
    /// signed is signed ([`BusLosses::stop`]). The counts, P0 first.
    ///
    /// Lot M13: the pumps' end is waited for at most `wait` — what the
    /// stop's drain bound leaves of [`crate::sensors::pump::STOP_WITHIN`];
    /// the pumps still running then are named (WARN, and in the signed
    /// stop row, `complete: false`): a batch one reads after it is not in
    /// the row's count.
    pub fn stop_bus(&mut self, wait: std::time::Duration) -> [u64; nn_core::bus::QUEUES] {
        let Some(rx) = self.rx.as_mut() else {
            // the receiver is still the decision thread's (a caller that did
            // not give it back): nothing to close or count here
            warn!("event bus: stopped while its receiver was not given back — no stop row");
            debug_assert!(false, "stop_bus without the receiver");
            return [0; nn_core::bus::QUEUES];
        };
        let queued = rx.close();
        // Review of #474: the pump threads end (a batch they read and the
        // closed bus refuses is counted), at most two of their waits, so
        // the stop row counts it too
        for (_, p) in &self.pumps {
            if let Pump::Thread(t) = p {
                t.stop();
            }
        }
        let running = crate::sensors::pump::wait_for_threads(&self.pumps, wait);
        if !running.is_empty() {
            warn!(
                pumps = ?running,
                wait_ms = wait.as_millis() as u64,
                "event bus: pumps still running at the stop's bound — a batch they read after it \
                 is not in the stop row"
            );
        }
        self.bus_losses.stop(&self.bus_stats, queued, &running);
        queued
    }

    /// Tappa 9 C8 — register a spawned telemetry task (the FIM and net
    /// drains; lot 353: the open sensor's rule refresher is a thread,
    /// [`Self::register_pump_thread`]) with the
    /// multiplexer so `Drop` aborts it alongside the sensor pumps, and
    /// [`Self::finished_pumps`] reports it if it ends.
    pub fn register_pump_handle(&mut self, label: &'static str, handle: JoinHandle<()>) {
        self.pumps.push((label, Pump::Task(handle)));
    }

    /// R12b (lab PR 269): register a pump on a thread of its own (the open
    /// sensor's), as [`Self::register_pump_handle`] a task.
    pub fn register_pump_thread(&mut self, label: &'static str, pump: PumpThread) {
        self.pumps.push((label, Pump::Thread(pump)));
    }

    /// R13 (lab PR 271): the labels of every pump and drain registered (the
    /// capability manifest's sources whose adapter runs; a source on its
    /// attach point without one reads nothing).
    pub fn pump_labels(&self) -> Vec<&'static str> {
        self.pumps.iter().map(|(l, _)| *l).collect()
    }

    /// External audit SNS-001: the labels of the telemetry tasks that have
    /// ended (returned, failed or panicked). They never end while the agent
    /// runs, so any entry is a sensor gone blind. `next_event()` cannot
    /// tell: this struct and the drains hold senders of the bus.
    pub fn finished_pumps(&self) -> Vec<&'static str> {
        finished(&self.pumps)
    }

    /// `debug-trigger` builds only: abort the task registered as `label`,
    /// so the lab can check that a dead pump stops the agent. `false` when
    /// no task has that label.
    #[cfg(feature = "debug-trigger")]
    pub fn debug_abort_pump(&self, label: &str) -> bool {
        let mut found = false;
        for (l, h) in &self.pumps {
            if *l == label {
                h.stop();
                found = true;
            }
        }
        found
    }

    /// Drain the next event, by priority (lab PR 267, R12a: the bus). In
    /// practice never `None`: this struct and the drains hold senders (a
    /// dead pump is caught by [`Self::finished_pumps`] instead). A tamper
    /// event comes with the execs it overtook ([`Received::overtaken`]),
    /// which the lineage has learned already; the event loop teaches the
    /// engine's rules (`RuleEngine::observe_arrival`) before judging it.
    pub async fn next_event(&mut self) -> Option<Received> {
        self.rx.as_mut()?.recv_with(self.lineage.as_ref()).await
    }

    /// Lab PR 219: attach the exploit post-condition guard (detect mode)
    /// and pump its records onto the event bus; the running guard goes
    /// to the start (R11c, lab PR 264: its response and its audit log).
    /// `Err(reason)` when it does not run; nothing of it is attached then.
    /// `_verified`: as for [`Self::start_with_net`] (R11b, lab PR 262).
    pub fn attach_exploit_guard(
        &mut self,
        _verified: &crate::boot::IntegrityVerified,
        variant: crate::sensors::epg::Variant,
    ) -> std::result::Result<crate::sensors::epg::ExploitGuard, String> {
        // R13 (lab PR 271): its attach point in the manifest, or why none
        let (ring, guard) = match crate::sensors::epg::attach(&mut self.ebpf, variant) {
            Ok(attached) => attached,
            Err(why) => {
                if variant == crate::sensors::epg::Variant::Off {
                    self.attach_points.note("exploit_guard", &why, Took::Off);
                } else {
                    self.attach_points.note(
                        "exploit_guard",
                        &format!("not attached: {why}"),
                        Took::Absent,
                    );
                }
                return Err(why);
            }
        };
        // strict is lite's equivalent fallback (an operator's choice)
        self.attach_points.note(
            "exploit_guard",
            crate::sensors::epg::attach_note(variant),
            if variant == crate::sensors::epg::Variant::Strict {
                Took::Fallback
            } else {
                Took::Whole
            },
        );
        let pump = spawn_ring_pump::<common::wire::epg::EpgEventRaw>(
            crate::sensors::epg::PUMP_LABEL,
            ring,
            &self.event_tx,
            &tokio::runtime::Handle::current(),
            no_carry::<common::wire::epg::EpgEventRaw>,
        )
        .map_err(|e| {
            let why = format!("its pump's thread did not start: {e:#}");
            self.attach_points.note(
                "exploit_guard",
                &format!("not attached: {why}"),
                Took::Absent,
            );
            why
        })?;
        self.register_pump_thread(crate::sensors::epg::PUMP_LABEL, pump);
        Ok(guard)
    }

    /// Wire up the Tappa 7 anti-tamper LSM hooks: register the
    /// given PID set in `PROTECTED_PIDS` and attach `task_kill` +
    /// `ptrace_access_check`. Lives on the multiplexer because it
    /// owns the only [`Ebpf`] instance — see
    /// [`crate::anti_tamper`] for the rationale.
    ///
    /// `pids` is a slice (not a single PID) so the watchdog can be
    /// registered alongside the agent in the same call once Tappa 7
    /// task 6 commits #3-4 land.
    ///
    /// Lab PR 218: `verified` as for [`Self::start_with_net`] (R11b, lab PR
    /// 262: the pins and the deny hooks' attach take it).
    pub fn attach_anti_tamper(
        &mut self,
        verified: &crate::boot::IntegrityVerified,
        pids: &[u32],
        own: &crate::anti_tamper::OwnExes,
    ) -> Result<crate::anti_tamper::AttachReport> {
        let report =
            crate::anti_tamper::attach(verified, &mut self.ebpf, &self.bpf_guard, pids, own)?;
        // R13 (lab PR 271): the deny hooks and the two observe sensors of
        // the anti-tamper attach, in the manifest's attach points
        if let Some(deny) = &report.deny {
            for (sensor, note, took) in crate::anti_tamper::attach_notes(deny) {
                self.attach_points.note(sensor, &note, took);
            }
        }
        // Lot 280a: which judge of the guarded sysctls runs — cgroup/sysctl
        // on the kernel's copy, or the write deny alone (the fallback)
        let (note, took) = crate::sysctl_cgroup::attach_note();
        self.attach_points.note("sysctl_judge", &note, took);
        Ok(report)
    }
}

impl<G> Drop for SensorMultiplexer<G> {
    fn drop(&mut self) {
        for (_, h) in self.pumps.drain(..) {
            h.stop();
        }
    }
}

/// Labels of the finished handles (a dead pump, see
/// [`SensorMultiplexer::finished_pumps`]).
fn finished(pumps: &[(&'static str, Pump)]) -> Vec<&'static str> {
    pumps
        .iter()
        .filter(|(_, h)| h.is_finished())
        .map(|(l, _)| *l)
        .collect()
}

/// Load `program_name` once and attach it to the first of `names` that
/// exists under `category`; returns the name that took. A tracepoint
/// renamed across kernels must not be retried with a second `load()`
/// (aya: "the program is already loaded").
fn attach_tracepoint_any(
    ebpf: &mut Ebpf,
    program_name: &str,
    category: &str,
    names: &[&'static str],
) -> Result<&'static str> {
    let prog: &mut TracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not a tracepoint"))?;
    prog.load()
        .with_context(|| format!("verifier rejected `{program_name}`"))?;
    let mut last: Option<anyhow::Error> = None;
    for name in names {
        match prog.attach(category, name) {
            Ok(_) => return Ok(name),
            Err(e) => {
                debug!(program = program_name, event = %name, error = %e, "tracepoint name not attachable — trying the next");
                last = Some(anyhow!(e));
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("no tracepoint name given"))).with_context(|| {
        perf_attach_hint(&format!(
            "attaching tracepoint {category}/{{{}}}",
            names.join("|")
        ))
    })
}

/// Lab PR 224: R020's evidence lost when `sched_process_exec` is refused.
pub const STDIO_PROBE_DEGRADED: &str = "R020 (shell or interpreter with its standard streams on a \
     network socket) cannot fire: this kernel's verifier refused the standard-stream probes of \
     sched_process_exec, which runs without them (exec records say \"not read\")";

/// Lot 310 (the re-check of #539, N2): what is lost without the fork-parent
/// record.
pub const FORK_PARENT_DEGRADED: &str = "the exec records carry no fork parent: no unit's inline \
     shell inherits PID 1's vouching, and R004 exempts a launch through systemd's unlinked \
     executor only by a copy PID 1 holds (sched_process_fork's BTF tracepoint refused)";

/// Lot 310 (the re-check of #539, N2): the fork-parent record
/// (`fork_parent_record`, BTF tracepoint `sched_process_fork`), which the
/// exec record reads (`fork_ppid`): who forked a process, for its first
/// exec. Not attached, every exec's fork parent is "not known" — the
/// decisions that need it fail closed; a signed degradation, not fatal.
fn attach_fork_parent(ebpf: &mut Ebpf) {
    const PROGRAM: &str = "fork_parent_record";
    let attached = (|| -> Result<(), String> {
        let btf = antitamper_bpf::kernel_roots::vmlinux_btf().map_err(|e| format!("BTF: {e}"))?;
        // the re-check 4 of #539: the verified executor's identities, which
        // the agent writes at each read (`systemd_executor::refresh`). Lot
        // 359 (the re-check 3 of #567, P3 d): in the kernel before the
        // attach — installed after it, a unit started in between (at each
        // start of the agent) had its executor's exec taken for its own
        // program's, and its program carried `fork_ppid` 0
        let ids = ebpf
            .take_map("EXECUTOR_IDS")
            .ok_or_else(|| "map EXECUTOR_IDS missing from the eBPF object".to_string())?;
        crate::systemd_executor::install_kernel_map(
            aya::maps::HashMap::try_from(ids).map_err(|e| format!("EXECUTOR_IDS: {e}"))?,
        );
        let p: &mut BtfTracePoint = ebpf
            .program_mut(PROGRAM)
            .ok_or_else(|| format!("program {PROGRAM} missing from the eBPF object"))?
            .try_into()
            .map_err(|e| format!("{PROGRAM} is not a BTF tracepoint: {e}"))?;
        p.load("sched_process_fork", &btf)
            .map_err(|e| format!("verifier rejected {PROGRAM}: {e:#}"))?;
        p.attach()
            .map_err(|e| format!("attaching {PROGRAM}: {e:#}"))?;
        // re-check 3 (decision 2): from now on, an exec of a process that
        // started later and finds no record lost it (counted:
        // `fork_record_lost`)
        let map = ebpf
            .map_mut("FORK_PARENT_SINCE")
            .ok_or_else(|| "map FORK_PARENT_SINCE missing from the eBPF object".to_string())?;
        let mut since: aya::maps::Array<_, u64> =
            aya::maps::Array::try_from(map).map_err(|e| format!("FORK_PARENT_SINCE: {e}"))?;
        since
            .set(0, &monotonic_ns(), 0)
            .map_err(|e| format!("FORK_PARENT_SINCE: {e}"))?;
        Ok(())
    })();
    if let Err(e) = attached {
        error!(error = %e, "fork-parent record not attached: {FORK_PARENT_DEGRADED}");
        crate::boot::degradation::report("fork_parent", FORK_PARENT_DEGRADED);
        return;
    }
    // a process's record goes at its exit: a flood of `fork` + `_exit`
    // fills no map, and a missing record is a real loss
    if let Err(e) =
        attach_tracepoint_any(ebpf, "fork_parent_forget", "sched", &["sched_process_exit"])
    {
        warn!(
            error = %e,
            "fork-parent record: exits not seen — an exited process's record stays until the map \
             evicts it (fork_record_lost may count a record a flood evicted)"
        );
    }
}

/// `CLOCK_MONOTONIC` now, ns: the clock of a task's `start_time`.
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid clock id and a timespec to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64).saturating_mul(1_000_000_000) + ts.tv_nsec as u64
}

/// The process-spawn sensor: `sched_process_exec`, or — when the kernel's
/// verifier refuses it — `sched_process_exec_nostdio`, the same program
/// without R020's standard-stream probes (lab PR 224, `crate::stdio` in the
/// eBPF crate). The probes are the only part a refusal costs: the exec
/// record keeps flowing, R020's loss is a signed degradation. An attach
/// failure is fatal, as before.
fn attach_exec_tracepoint(
    ebpf: &mut Ebpf,
    attach_points: &crate::boot::manifest::AttachPoints,
) -> Result<()> {
    const WITH_STDIO: &str = "sched_process_exec";
    const WITHOUT_STDIO: &str = "sched_process_exec_nostdio";
    let program = match load_tracepoint(ebpf, WITH_STDIO).err() {
        None => WITH_STDIO,
        Some(e) => {
            error!(
                error = %crate::sensors::exe_identity::verifier_tail(&e),
                "process spawn sensor: `{WITH_STDIO}` refused — loading it without the standard-stream \
                 probes; R020 cannot fire on this kernel"
            );
            load_tracepoint(ebpf, WITHOUT_STDIO)?;
            crate::boot::degradation::report("stdio_probe", STDIO_PROBE_DEGRADED);
            WITHOUT_STDIO
        }
    };
    let prog: &mut TracePoint = ebpf
        .program_mut(program)
        .ok_or_else(|| anyhow!("program {program} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program} is not a tracepoint"))?;
    prog.attach("sched", "sched_process_exec")
        .with_context(|| perf_attach_hint("attaching tracepoint sched/sched_process_exec"))?;
    if program == WITH_STDIO {
        attach_points.note(
            "process_spawn",
            crate::sensors::contract::attach::PROCESS_SPAWN,
            Took::Whole,
        );
    } else {
        attach_points.note(
            "process_spawn",
            crate::sensors::contract::attach::PROCESS_SPAWN_NO_STDIO,
            Took::Fallback,
        );
    }
    Ok(())
}

fn load_tracepoint(ebpf: &mut Ebpf, program_name: &str) -> Result<()> {
    let prog: &mut TracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not a tracepoint"))?;
    prog.load()
        .with_context(|| format!("verifier rejected `{program_name}`"))
}

fn attach_tracepoint(
    ebpf: &mut Ebpf,
    program_name: &str,
    category: &str,
    name: &str,
) -> Result<()> {
    let prog: &mut TracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not a tracepoint"))?;
    prog.load()
        .with_context(|| format!("verifier rejected `{program_name}`"))?;
    prog.attach(category, name)
        .with_context(|| perf_attach_hint(&format!("attaching tracepoint {category}/{name}")))?;
    Ok(())
}

/// External audit SNS-012 (NN-AUD-355): the WARN when nothing armed
/// `BTF_OFFSETS`, exact about why and about what the start does next. It
/// said only "compiled-in offsets", as if the agent then ran: a start
/// without BTF does not complete. With the net sensor (the agent's start)
/// its `tcp_close` fexit cannot load, and the start fails there at the
/// latest; without it (tests, tools) no LSM hook can attach, so
/// `attach_anti_tamper` refuses unless `NN_ANTI_TAMPER_ALLOW_DEGRADED=1`
/// (review 53).
fn btf_offsets_unarmed_warning(vmlinux_btf: bool, with_net: bool) -> &'static str {
    match (vmlinux_btf, with_net) {
        (true, _) => {
            "BTF_OFFSETS map NOT armed — /sys/kernel/btf/vmlinux exists but no offset was \
             resolved from it before this load (a caller without the boot-time resolution, or a \
             read that failed: see `BTF unavailable` above); the programs read kernel structures \
             at their compiled-in offsets"
        }
        (false, true) => {
            "BTF_OFFSETS map NOT armed — no vmlinux BTF on this kernel, so no offset was \
             resolved; this start fails at the latest when the net sensor's tcp_close fexit \
             loads BTF below (BTF is a prerequisite: docs/operator/KERNEL_COMPATIBILITY.md)"
        }
        (false, false) => {
            "BTF_OFFSETS map NOT armed — no vmlinux BTF on this kernel, so no offset was \
             resolved and the programs read kernel structures at their compiled-in offsets; no \
             LSM hook can attach, so attach_anti_tamper refuses unless \
             NN_ANTI_TAMPER_ALLOW_DEGRADED=1"
        }
    }
}

/// Context for a perf_event_open-based attach failure. EACCES under the
/// systemd unit on a Debian-family kernel means its perf_event_paranoid=3
/// patch wants CAP_SYS_ADMIN (CAP_PERFMON is not enough there): say so,
/// with the fix, instead of a bare "Permission denied".
fn perf_attach_hint(what: &str) -> String {
    let paranoid =
        antitamper_bpf::kernel_roots::read_to_string("/proc/sys/kernel/perf_event_paranoid")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "?".into());
    format!(
        "{what} (kernel.perf_event_paranoid={paranoid}; if this is EACCES under the hardened \
         unit on a Debian-family kernel, the unit needs CAP_SYS_ADMIN there — install.sh \
         ships northnarrow-agent.service.d/10-debian-perf-paranoid.conf — or set \
         kernel.perf_event_paranoid=2; see docs/operator/KERNEL_COMPATIBILITY.md)"
    )
}

fn attach_kprobe(ebpf: &mut Ebpf, program_name: &str, symbol: &str) -> Result<()> {
    let prog: &mut KProbe = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not a kprobe"))?;
    prog.load()
        .with_context(|| format!("verifier rejected `{program_name}`"))?;
    prog.attach(symbol, 0)
        .with_context(|| perf_attach_hint(&format!("attaching kprobe to {symbol}")))?;
    Ok(())
}

/// Attach a BTF-aware fexit program. Tappa 10 N2's `tcp_close`
/// uses fexit (vs. kprobe) for byte-counter accuracy — the
/// counters get bumped during `tcp_close()` execution and are
/// only stable at exit. Mirrors the FIM attach pattern but for
/// non-LSM `FExit` programs.
fn attach_fexit(ebpf: &mut Ebpf, program_name: &str, btf: &Btf) -> Result<()> {
    let prog: &mut FExit = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not an fexit"))?;
    prog.load(program_name, btf)
        .with_context(|| format!("verifier rejected fexit `{program_name}`"))?;
    prog.attach()
        .with_context(|| format!("attaching fexit to {program_name}"))?;
    Ok(())
}

fn take_ringbuf(ebpf: &mut Ebpf, name: &str) -> Result<RingBuf<MapData>> {
    let map = ebpf
        .take_map(name)
        .ok_or_else(|| anyhow!("ringbuf map `{name}` missing from eBPF object"))?;
    RingBuf::try_from(map).map_err(|e| anyhow!("expected `{name}` to be a RINGBUF: {e}"))
}

/// A record that carries no other event.
fn no_carry<T>(_: &T, e: Event) -> (Event, [Option<Event>; 2]) {
    (e, [None, None])
}

/// Lot 2.2 (the review of #644, F4 a): a cgroup attach the kernel let
/// through (its `bpf` row) wakes the census of the agent's cgroups at once
/// — the hook judged the descriptor before the kernel resolved it again.
fn cgroup_attach_wakes_census(raw: &BpfSyscallRaw, e: Event) -> (Event, [Option<Event>; 2]) {
    if crate::anti_tamper::role_watch::is_cgroup_attach_row(raw.cmd, raw.arg) {
        crate::anti_tamper::role_watch::census_soon();
    }
    (e, [None, None])
}

/// Lot 340 (the alpha's daily false positives): a refused load of a program
/// type (`bpf_prog_type`) whose loader the agent proves a known system
/// program's feature probe (the user manager's, networkd's:
/// [`crate::known_system_prog::known_probe`]) is marked in its `target_dev`
/// (`common::bpf_prog_class::known_probe_dev`) before the posture or the
/// rule reads it: NN-L-AT-001 signs it Low and the posture raises nothing.
/// Still refused. Any other record passes unchanged.
///
/// The review of #552 (F5a): the proof is the loader's image as its exec
/// recorded it AS OF THE LOAD, from the lineage — so the record is marked
/// as the decision thread takes it from the bus, once the bus taught the
/// lineage every exec that reached it first (`bus::teach`), never as its
/// pump decodes it from `/proc`.
pub(crate) fn mark_known_probe_on_host(e: &mut Event, lineage: &AuthSessionTracker) {
    mark_known_probe(e, &|pid, ty, at| {
        crate::known_system_prog::known_probe_on_host(lineage, pid, ty, at)
    });
}

/// Lot 373 (the rc7 soak: the bench's `sudo bpftool prog show`, NN-L-AT-001
/// High and ENGAGED at every boot): a refused handle by id on one of the
/// agent's maps or programs (`bpf_handle`, kind 1 or 2) whose taker the
/// agent proves the packaged `bpftool` run by root to list or show objects
/// ([`crate::known_system_prog::bpftool_listing`]) is marked in its
/// `target_dev` (`common::bpf_prog_class::BPF_LISTING_BIT`) before the
/// posture or the rule reads it: NN-L-AT-001 signs it Low and the posture
/// raises nothing. Still refused. The proof is the taker's exec as of the
/// refusal, from the lineage, past the bus's barrier — as
/// [`mark_known_probe_on_host`]'s.
pub(crate) fn mark_bpf_listing_on_host(e: &mut Event, lineage: &AuthSessionTracker) {
    mark_bpf_listing(e, &|pid, kind_id, at| {
        crate::known_system_prog::bpftool_listing_on_host(lineage, pid, kind_id, at)
    });
}

/// Lot 386 (the rc12 soak, R18: networkd restarted by an upgrade while the
/// agent ran, its sysctl monitor's re-attach NN-L-AT-001 High): a refused
/// attach of a `cgroup/sysctl` program to the root cgroup
/// (`sysctl_root_attach`, the program's tag in `target_dev`) whose attacher
/// the agent proves the packaged loader of a known root program
/// re-attaching that same program
/// ([`crate::known_system_prog::known_reattach_on_host`]) is marked in its
/// `target_ino` (`common::bpf_prog_class::root_reattach_known_ino`) before
/// the posture or the rule reads it: NN-L-AT-001 signs it Low and the
/// posture raises nothing. Still refused. The proof is the attacher's exec
/// as of the refusal, from the lineage, past the bus's barrier — as
/// [`mark_known_probe_on_host`]'s.
pub(crate) fn mark_known_reattach_on_host(e: &mut Event, lineage: &AuthSessionTracker) {
    mark_known_reattach(e, &|pid, uid, tag, at| {
        crate::known_system_prog::known_reattach_on_host(lineage, pid, uid, tag, at)
    });
}

/// [`mark_known_reattach_on_host`]'s decision, the proof read by `prove`:
/// only the kernel's own record (the attach type alone in `target_ino`, a
/// tag read) is proven; any other passes unchanged.
fn mark_known_reattach(e: &mut Event, prove: &dyn Fn(u32, u32, u64, u64) -> Result<usize, String>) {
    let Event::FsProtectDenial {
        pid,
        uid,
        operation: nn_model::FsProtectOperation::SysctlRootAttach,
        target_dev,
        target_ino,
        timestamp_ns,
        ..
    } = e
    else {
        return;
    };
    if *target_ino != u64::from(common::bpf_cmd::ATTACH_CGROUP_SYSCTL) || *target_dev == 0 {
        return;
    }
    match prove(*pid, *uid, *target_dev, *timestamp_ns) {
        Ok(entry) => {
            *target_ino = common::bpf_prog_class::root_reattach_known_ino(entry as u16);
        }
        Err(why) => tracing::debug!(
            pid = *pid,
            tag = %common::bpf_prog_class::tag_hex(*target_dev),
            why,
            "sysctl_root_attach: no known program's re-attach"
        ),
    }
}

/// [`mark_bpf_listing_on_host`]'s decision, the proof read by `prove`.
///
/// The lab of lot 373 (observe mode: the kernel lets the handles through and
/// reports `BPF_CMD_FOREIGN_GET_FD` for each program, and
/// `BPF_CMD_FOREIGN_MAP_WRITE` for each of its maps — bpftool opens a
/// program's maps by id, read-write as libbpf does by default, to print its
/// metadata — NN-L-BPF-002 High ×100 for each `bpftool prog show`): such a
/// report, its id given (`arg`), whose taker the agent proves the packaged
/// bpftool's listing of programs or of maps (the record does not say which
/// kind: either listing's command line) is marked `BPF_CMD_LISTING_GET_FD` —
/// NN-L-BPF-002 signs one Low record per listing process. A report not
/// proven, one with no id (a pin), a detach, any other report pass
/// unchanged.
fn mark_bpf_listing(e: &mut Event, prove: &dyn Fn(u32, (u64, u64), u64) -> Result<String, String>) {
    if let Event::BpfSyscall {
        pid,
        cmd,
        arg,
        timestamp_ns,
        ..
    } = e
    {
        if !matches!(
            *cmd,
            common::wire::BPF_CMD_FOREIGN_GET_FD | common::wire::BPF_CMD_FOREIGN_MAP_WRITE
        ) || *arg == 0
        {
            return;
        }
        let proofs = [2u64, 1].map(|kind| prove(*pid, (kind, u64::from(*arg)), *timestamp_ns));
        match proofs.iter().find(|p| p.is_ok()) {
            Some(_) => *cmd = common::wire::BPF_CMD_LISTING_GET_FD,
            None => tracing::debug!(
                pid = *pid,
                id = *arg,
                why = ?proofs.iter().filter_map(|p| p.as_ref().err()).collect::<Vec<_>>(),
                "bpf foreign handle: no listing by the packaged bpftool"
            ),
        }
        return;
    }
    if let Event::FsProtectDenial {
        pid,
        operation: nn_model::FsProtectOperation::BpfHandle,
        target_dev,
        target_ino,
        timestamp_ns,
        ..
    } = e
    {
        if !matches!(*target_dev, 1 | 2) {
            return;
        }
        match prove(*pid, (*target_dev, *target_ino), *timestamp_ns) {
            Ok(_) => *target_dev |= common::bpf_prog_class::BPF_LISTING_BIT,
            Err(why) => tracing::debug!(
                pid = *pid,
                kind = *target_dev,
                id = *target_ino,
                why,
                "bpf_handle: no listing by the packaged bpftool"
            ),
        }
    }
}

/// [`mark_known_probe_on_host`]'s decision, the proof read by `prove`.
fn mark_known_probe(e: &mut Event, prove: &dyn Fn(u32, u32, u64) -> Result<usize, String>) {
    if let Event::FsProtectDenial {
        pid,
        operation: nn_model::FsProtectOperation::BpfProgType,
        target_dev,
        target_ino,
        timestamp_ns,
        ..
    } = e
    {
        let Ok(ty) = u32::try_from(*target_ino) else {
            return;
        };
        if *target_dev != 0 {
            return;
        }
        match prove(*pid, ty, *timestamp_ns) {
            Ok(entry) => {
                *target_dev = common::bpf_prog_class::known_probe_dev(entry as u16);
            }
            Err(why) => tracing::debug!(
                pid = *pid,
                prog_type = ty,
                why,
                "bpf_prog_type: no known system probe"
            ),
        }
    }
}

/// R12b (lab PR 269, plan §3.4: the normalisation in the adapter): an
/// exec's path made absolute in its pump, right after the kernel recorded
/// it ([`crate::sensors::exe_identity::resolve`]: the mount table, and
/// `/proc/<pid>/exe` for a relative path) — every exec delivered, before
/// the bus; the decision reads no `/proc` for it, and the receiver hands
/// over execs already resolved (review #471 B4).
fn resolved<T>(_: &T, mut e: Event) -> (Event, [Option<Event>; 2]) {
    crate::sensors::exe_identity::resolve(&mut e);
    (e, [None, None])
}

/// Lot 355: the exec-check pump's step — the path made absolute as every
/// exec's ([`resolved`]), then a check of an exec of an AppImage's program
/// marked as its image's ([`crate::sensors::app_image`]), as its exec is:
/// the posture's exec arm judges both.
fn check_resolved(raw: &ExecCheckRaw, e: Event) -> (Event, [Option<Event>; 2]) {
    let (mut e, carried) = resolved(raw, e);
    // lot 366 (the review of #573, F1): the check noted in the AppImage
    // record at once, memory only; what its mark needs read of `/proc`
    // read on the pumps' reader, with a deadline, no lock held — not
    // waited for, the check goes on unmarked (its image's program judged)
    if let Some(tie) = crate::sensors::app_image::note(&e) {
        let read = crate::sensors::pump_reads::bounded(
            reader_uid(&e),
            "the exec check's image tie",
            move || crate::sensors::app_image::read_tie(&tie),
        );
        if read == Ok(true) {
            crate::sensors::app_image::mark(&mut e);
        }
    }
    (e, carried)
}

/// The uid an exec's reads are for: its process's real uid (the kernel's
/// credentials) — the exec pumps' reader keeps each uid to its share
/// ([`crate::sensors::pump_reads::ExecReader`]).
fn reader_uid(e: &Event) -> u32 {
    match e {
        Event::ProcessSpawn { uid, .. } | Event::ExecCheck { uid, .. } => *uid,
        _ => 0,
    }
}

/// Lot 366: an exec pump's reads of `e`'s process (`step`) run on the
/// pumps' reader and waited for at most [`pump_reads::READ_DEADLINE`]
/// ([`pump_reads::bounded`]): a file system whose server does not answer
/// (a user's FUSE file system) holds that reader, never the pump. Not
/// waited for — signed by the reader — `e` goes on as `not_read` leaves
/// it: the facts that take trust away set, the ones that give it left out.
///
/// [`pump_reads::READ_DEADLINE`]: crate::sensors::pump_reads::READ_DEADLINE
/// [`pump_reads::bounded`]: crate::sensors::pump_reads::bounded
fn bounded_step(
    what: &str,
    e: Event,
    step: impl FnOnce(Event) -> Event + Send + 'static,
    not_read: impl FnOnce(&mut Event),
) -> Event {
    bounded_step_in(
        &crate::sensors::pump_reads::EXEC_READER,
        what,
        e,
        step,
        not_read,
    )
}

/// [`bounded_step`] on the reader `reader`, for the uid of `e`'s process.
fn bounded_step_in(
    reader: &crate::sensors::pump_reads::ExecReader,
    what: &str,
    e: Event,
    step: impl FnOnce(Event) -> Event + Send + 'static,
    not_read: impl FnOnce(&mut Event),
) -> Event {
    let copy = e.clone();
    match reader.run(reader_uid(&e), what, move || step(copy)) {
        Ok(read) => read,
        Err(_) => {
            let mut e = e;
            not_read(&mut e);
            e
        }
    }
}

/// Lot 279: the exec pump's own step — an exec of a kernel-module tool
/// read first, while the process may still run (its program's device and
/// inode, its environment: [`crate::sensors::kmod_exec`]) and the facts
/// kept for R011; then its path made absolute as every exec's
/// ([`resolved`]). Lot 287: then the exec noted for the initramfs builds
/// the later execs of module tools are read under (an exec of a builder
/// remembered by its process, any other exec forgets its pid) — in the
/// pump's order, before any exec its process forks. Lot 313: an exec with
/// its stdio on an inet socket (R020's shapes) whose file is no installed
/// program has its running image compared with the installed shells and
/// interpreters, first too ([`crate::program_images`]).
fn kmod_read_then_resolved(raw: &ProcessSpawnRaw, e: Event) -> (Event, [Option<Event>; 2]) {
    // lot 366: each step's reads on the pumps' reader, with a deadline —
    // only an exec they read anything of hands its step over
    let e = if crate::sensors::kmod_exec::reads(&e) || crate::program_images::reads(&e) {
        // the review of #588 (F3): a runtime compare finishing past the
        // deadline counts and keeps nothing more — `not_read` settled it
        let settle = crate::program_images::Settle::default();
        let late = settle.clone();
        bounded_step(
            "a module tool's or a socket program's image",
            e,
            move |e| {
                crate::sensors::kmod_exec::read_and_keep(&e);
                crate::program_images::read_and_keep(&e, &late);
                e
            },
            move |e| {
                crate::sensors::kmod_exec::not_read(e);
                crate::program_images::not_read(e, &settle);
            },
        )
    } else {
        e
    };
    let (e, carried) = resolved(raw, e);
    // lot 366 (the review of #573, F1): every exec noted in the AppImage
    // record at once, memory only (an image's exec noted before the
    // exec-check pump asks for it); what its mark needs read of `/proc`,
    // with the facts below — no lock held while it reads
    let tie = crate::sensors::app_image::note(&e);
    // lot 310 (the review of #539): the image, its directory, an
    // interpreter's environment and standard input, read while it runs
    let e = bounded_step(
        "the process's image, directory and environment",
        e,
        move |mut e| {
            crate::sensors::exec_facts::read_under(std::path::Path::new("/proc"), &mut e);
            // the review of #578: an exec of the dynamic loader — its files
            // through a link of /proc placed, its trace mode read
            crate::sensors::loader_files::read_under(std::path::Path::new("/proc"), &mut e);
            if tie.is_some_and(|t| crate::sensors::app_image::read_tie(&t)) {
                crate::sensors::app_image::mark(&mut e);
            }
            crate::sensors::kmod_exec::note_exec(&e);
            e
        },
        crate::sensors::exec_facts::not_read,
    );
    (e, carried)
}

/// R12b (lab PR 269): a ring's pump on a thread of its own, a source of
/// the bus named `label`: each record of type `T` made into its event, and
/// `after` makes it final and adds the events it carries (External audit
/// EBPF-013: the floods a budgeted record reports), sent in batches
/// ([`run_ring`]).
fn spawn_ring_pump<T>(
    label: &'static str,
    rb: RingBuf<MapData>,
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
    mut after: impl FnMut(&T, Event) -> (Event, [Option<Event>; 2]) + Send + 'static,
) -> Result<PumpThread>
where
    T: Pod,
    for<'a> Event: From<&'a T>,
{
    let tx = tx.for_source(label);
    let rt = rt.clone();
    let pump = PumpThread::spawn(label, move |stop| {
        let mut rb = rb;
        let mut decode =
            |bytes: &[u8], out: &mut Vec<Event>| match bytemuck::try_from_bytes::<T>(bytes) {
                Ok(raw) => {
                    let (event, carried) = after(raw, Event::from(raw));
                    out.push(event);
                    out.extend(carried.into_iter().flatten());
                    true
                }
                Err(_) => false,
            };
        run_ring(
            label,
            std::mem::size_of::<T>(),
            &mut rb,
            &tx,
            &rt,
            stop,
            &mut decode,
        )
    })
    .with_context(|| format!("starting the {label} pump's thread"))?;
    Ok(pump)
}

/// External audit EBPF-013: io_uring records, followed by the
/// [`Event::SensorFlood`]s a ring creation carries (creations the kernel's
/// record budgets held back since the process's previous one).
fn spawn_iouring_pump(
    rb: RingBuf<MapData>,
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
) -> Result<PumpThread> {
    let floods = |raw: &IoUringRaw, e: Event| (e, nn_model::io_uring_floods(raw));
    spawn_ring_pump("io_uring", rb, tx, rt, floods)
}

/// External audit PROC-005: module loads, their path made absolute — the
/// kernel's walk stops at the root of the `.ko`'s filesystem, which is put
/// back on its mount point ([`module_path_on_host`]).
fn spawn_module_load_pump(
    rb: RingBuf<MapData>,
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
) -> Result<PumpThread> {
    let mut mounts: Option<crate::sensors::open_sensor::MountTable> = None;
    // R12b (lab PR 269): who installed the module file, asked here — the
    // package database's I/O on this thread — and kept for R018's judgement
    // (`ModuleOwners::refresh`).
    let owners = ModuleOwners::default();
    let place = move |raw: &ModuleLoadRaw, e: Event| {
        let m = mounts.get_or_insert_with(crate::sensors::open_sensor::MountTable::load);
        (placed(raw, e, m, &owners), [None, None])
    };
    spawn_ring_pump("module_load", rb, tx, rt, place)
}

/// The module-load pump's package database (R12b).
type ModuleOwners =
    nn_core::decision::rules::module_provenance::ModuleOwners<crate::chain_host_linux::LinuxHost>;

/// A module load as the pump sends it: its path on the host's mount point
/// (external audit PROC-005) and, R12b, who installed the file asked now
/// and kept for R018 ([`ModuleOwners::refresh`]) — a path the kernel cut
/// is neither.
fn placed(
    raw: &ModuleLoadRaw,
    mut e: Event,
    mounts: &mut crate::sensors::open_sensor::MountTable,
    owners: &ModuleOwners,
) -> Event {
    if let Event::ModuleLoad { path: Some(p), .. } = &mut e {
        if raw.path_truncated == 0 {
            *p = module_path_on_host(mounts, (raw.root_dev, raw.root_ino), p);
            owners.refresh(p);
        }
    }
    e
}

/// A module path relative to its filesystem's root, on the host: under the
/// root's mount point, or — a filesystem no mount of this namespace shows
/// (another namespace's, unmounted since) — under a marker that is no
/// module directory, so the load is judged as one from an unknown place.
pub(crate) fn module_path_on_host(
    mounts: &mut crate::sensors::open_sensor::MountTable,
    root: (u64, u64),
    rel: &str,
) -> String {
    match mounts.absolute(root, rel) {
        Some(p) => p,
        None => format!("/(unplaced filesystem {}:{}){rel}", root.0, root.1),
    }
}

// ── Tappa 10 N9 — feeder-aware TcpConnect + DnsQuery pumps ───────────

/// What the connect pump feeds and reads: the flow tracker, the image of
/// the connecting process, and (lab PR 224) the DNS name of the
/// destination for the connect-time row.
struct ConnectWiring {
    flow_tracker: Arc<Mutex<FlowTracker>>,
    lineage: AuthSessionTracker,
    dns_cache: Arc<DnsCache>,
    /// Lot 275: the connect-time row's DNS judgement (NN-L-NET-028).
    resolved: Arc<crate::net::resolved::ResolvedTable>,
}

/// The connect pump (R12b: a thread of its own, a source of the bus).
fn spawn_tcp_connect_pump(
    rb: RingBuf<MapData>,
    wiring: Option<ConnectWiring>,
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
) -> Result<PumpThread> {
    let tx = tx.for_source("tcp_connect");
    let rt = rt.clone();
    PumpThread::spawn("tcp_connect", move |stop| {
        let mut rb = rb;
        pump_tcp_connect(&mut rb, wiring, &tx, &rt, stop)
    })
    .context("starting the tcp_connect pump's thread")
}

/// Lab PR 246: held by the connect pump while it runs, so the net drain's
/// closes wait for the connects it announces ([`send_connects`]) — and
/// stop waiting when it ends.
struct ConnectPumpClaim(Arc<Mutex<FlowTracker>>);

impl ConnectPumpClaim {
    fn new(tracker: &Arc<Mutex<FlowTracker>>) -> Self {
        tracker.lock().set_connect_pump(true);
        Self(Arc::clone(tracker))
    }
}

impl Drop for ConnectPumpClaim {
    fn drop(&mut self) {
        self.0.lock().set_connect_pump(false);
    }
}

/// Wait until both DNS pumps have read the records made before `newest`
/// (the queries for the attribution, the responses for NN-L-NET-028):
/// `false` when either wait ended first (review of #495, D2).
fn dns_barrier(w: &ConnectWiring, newest: u64, rt: &tokio::runtime::Handle) -> bool {
    let (names, answers) = rt.block_on(async {
        tokio::join!(
            w.dns_cache.ingest().caught_up(newest),
            w.resolved.ingest().caught_up(newest)
        )
    });
    names && answers
}

/// Connect records on the bus ([`connect_events`], in order, in batches),
/// then, lab PR 246, announced to the flow tracker: each one's close, held
/// by the net drain until then, follows it on the bus. `false` when the
/// bus is closed.
fn send_connects(
    raws: &[TcpConnectRaw],
    wiring: Option<&ConnectWiring>,
    caught_up: bool,
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
) -> bool {
    for chunk in raws.chunks(crate::sensors::bus::BATCH_MAX / 2) {
        let events: Vec<Event> = chunk
            .iter()
            .flat_map(|raw| connect_events(raw, wiring, caught_up))
            .collect();
        if tx.send_batch_blocking(rt, events).is_err() {
            return false;
        }
        if let Some(w) = wiring {
            let mut tracker = w.flow_tracker.lock();
            for raw in chunk {
                tracker.announce(&FlowTracker::corr_id(raw.timestamp_ns, raw.sk_ptr));
            }
        }
    }
    true
}

fn pump_tcp_connect(
    ring: &mut dyn RingSource,
    flow_tracker: Option<ConnectWiring>,
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
    stop: &std::sync::atomic::AtomicBool,
) -> std::io::Result<()> {
    let mut reject = RejectThrottle::new();
    let mut batch: Vec<TcpConnectRaw> = Vec::new();
    let _claim = flow_tracker
        .as_ref()
        .map(|w| ConnectPumpClaim::new(&w.flow_tracker));
    let size = std::mem::size_of::<TcpConnectRaw>();
    loop {
        if stop.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        let mut read = 0usize;
        while read < PASS_MAX {
            let got = ring.next_record(
                &mut |bytes| match bytemuck::try_from_bytes::<TcpConnectRaw>(bytes) {
                    Ok(raw) => batch.push(*raw),
                    Err(_e) => reject.record("tcp_connect", size, bytes.len()),
                },
            );
            if !got {
                break;
            }
            read += 1;
        }
        // Lab PR 229: the connect-time rows name the destination's DNS name
        // once the DNS pump has read the queries made before these
        // connects (`DnsIngest`); read later, a query was not there yet.
        let mut caught_up = true;
        if let (Some(w), Some(newest)) = (
            flow_tracker.as_ref(),
            batch.iter().map(|r| r.timestamp_ns).max(),
        ) {
            // Lot 275: and once the DNS response pump has read the responses
            // received before them (NN-L-NET-028's judgement). Review of
            // #495, D2: a wait that ended first leaves the judgement unknown.
            caught_up = dns_barrier(w, newest, rt);
        }
        if !send_connects(&batch, flow_tracker.as_ref(), caught_up, tx, rt) {
            return Ok(());
        }
        batch.clear();
        if read < PASS_MAX {
            reject.flush_idle("tcp_connect", size);
            ring.wait(POLL_MS)?;
        }
    }
}

/// The events one connect record becomes, in bus order.
///
/// - A connect the `socket_connect` deny refused (lab PR 224, CM-02 c):
///   its [`nn_model::telemetry::FlowPhase::Denied`] row only — no flow exists,
///   nothing is pending.
/// - A connect: the flow tracker is fed FIRST, so the matching
///   `tcp_close` fexit (drained on the NET_FLOW_CLOSE_EVENTS task) always
///   finds its pending flow; then `Event::TcpConnect` (posture, canary,
///   fan-out rules); then (lab PR 224, CM-02 a) the flow's connect-time
///   row, with the image named now and the DNS name of its destination,
///   for the rules that need no byte count to judge it while it is open.
///   Once both are on the bus the pump announces the connect (lab PR 246,
///   [`send_connects`]): the net drain holds its close until then.
///   Without net wiring (the exec sensor's live test) only the
///   `TcpConnect`.
///
/// `caught_up`: the DNS pumps read the records made before the batch's
/// connects (NN-L-NET-028's barrier; `false`: unknown, review of #495 D2).
fn connect_events(
    raw: &TcpConnectRaw,
    wiring: Option<&ConnectWiring>,
    caught_up: bool,
) -> Vec<Event> {
    let Some(w) = wiring else {
        return vec![Event::from(raw)];
    };
    teach_connect_fork(raw, &w.lineage);
    // Resolved before the tracker's lock is taken.
    let info = tcp_connect_info_from_raw(raw, &w.lineage);
    if raw.flags & common::wire::tcp_connect_flags::DENIED != 0 {
        crate::sensors::connect_deny::note_denied();
        let mut row = FlowTracker::denied_row(&info);
        row.resolved_hostname =
            w.dns_cache
                .lookup_for_connect(row.pid, row.start_ns, row.proc_start_ns);
        return vec![Event::NetFlow(row)];
    }
    // External bug hunt (edition 1.3), BUG43: the name is looked up now
    // and kept with the pending flow — the DNS cache may have dropped the
    // process by the flow's snapshots and its close (its TTL, 300 s).
    let name = w
        .dns_cache
        .lookup_for_connect(info.pid, info.start_ns, info.proc_start_ns);
    let row = w.flow_tracker.lock().on_tcp_connect_named(&info, name);
    let mut out = vec![Event::from(raw)];
    if let Some(mut row) = row {
        // Lot 275 (NN-L-NET-028): did the lineage resolve the destination
        row.dns_resolution = crate::net::resolved::judge(
            &w.resolved,
            &w.lineage,
            row.pid,
            row.proc_start_ns,
            row.dst_addr,
            row.start_ns,
            caught_up,
        );
        out.push(Event::NetFlow(row));
    }
    out
}

/// Lot 360 (F4b-1): the connect's fork record (lot 352: a process that
/// executed nothing since its fork, its forker and its start, read by the
/// kernel at the connect) taught to `lineage` before the flow's image is
/// named and before any of its events is sent, as the open sensor does
/// for a write (lot 340, `open_sensor::teach_fork`). Such a process has no
/// exec record: it was named from `/proc` at the connect and, in the
/// judgement, known only while `/proc` still showed it — an AppImage's
/// zygote child, which closes its connection and exits at once, was judged
/// as a staged image's (NN-L-NET-008 High), and a staged dropper's fork
/// that exited before the pump read it was not named at all. With the
/// record, it is its forker's exec as of its fork, gone or not.
/// A connect without a record (the process executed since its fork, the
/// record was lost or not attached) teaches nothing. The review of #568
/// (F1): with the forker's start the kernel read at the fork, so a
/// forker's pid an earlier process held lends that process's exec to no
/// fork.
fn teach_connect_fork(raw: &TcpConnectRaw, lineage: &AuthSessionTracker) {
    lineage.ingest_kernel_fork(
        raw.pid,
        raw.fork_start,
        (raw.fork_ppid, raw.fork_parent_start),
        raw.uid,
        raw.timestamp_ns,
    );
}

fn tcp_connect_info_from_raw(raw: &TcpConnectRaw, lineage: &AuthSessionTracker) -> TcpConnectInfo {
    let comm_len = raw
        .comm
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw.comm.len());
    TcpConnectInfo {
        start_ns: raw.timestamp_ns,
        sk_ptr: raw.sk_ptr,
        family: raw.family,
        src_addr: decode_addr(raw.family, raw.src_addr),
        src_port: raw.src_port,
        dst_addr: decode_addr(raw.family, raw.dst_addr),
        dst_port: raw.dst_port,
        // The N2 connect kprobe only fires for TCP, but keep proto
        // explicit so the emitted NetFlowEvent.proto matches the
        // tracker's caller-supplied input (design §4.1 contract). Lab PR
        // 224: a record of the `socket_connect` deny names the socket's
        // protocol (a connected UDP socket is refused too).
        proto: if raw.proto != 0 { raw.proto } else { 6 },
        pid: raw.pid,
        uid: raw.uid,
        comm: String::from_utf8_lossy(&raw.comm[..comm_len]).into_owned(),
        // External audit NETR-008: the image is named here, while the
        // process is alive (a spawn-cache read, `/proc` on a miss). Left
        // `None`, NN-L-NET-008 never fired in production, and a forked
        // child of a staged dropper (no exec event) went unjudged.
        // Review #471 A1: the image at the connect, not a later exec.
        exe: lineage.image_path_at(raw.pid, raw.timestamp_ns),
        // External audit NET-016: who holds the PID, read while the process
        // runs; the DNS attribution at close ignores the queries older than
        // it (an earlier holder's).
        proc_start_ns: lineage.start_floor_ns(raw.pid).unwrap_or(0),
    }
}

/// The canonical address (external audit NET-001).
fn decode_addr(family: u8, bytes: [u8; 16]) -> std::net::IpAddr {
    nn_model::netaddr::canonical_ip(family, &bytes)
}

/// FP-3: the image of a DNS query's sender — never `comm`, which is
/// `prctl(PR_SET_NAME)`-spoofable (a comm match here would grant a forged
/// resolver kill-immunity, the exact bypass the attribution layer must
/// avoid). External audit SNS-014: the ring is drained after the send, and
/// a bare `/proc/<pid>/exe` read then named whatever held the pid at that
/// moment — a later process, or the image the sender executed since. The
/// lineage tracker answers for the sender only
/// ([`AuthSessionTracker::image_at`]): its cached exec when it ran no later
/// than the query, else `/proc/<pid>/exe` when the process `/proc` shows
/// started no later than it. `None` otherwise (gone, reused, executed
/// since): the rule treats an unnamed sender as a non-forwarder and acts on
/// it as before. A positive resolver match only ever REDIRECTS a kill off
/// the forwarder, never silences detection.
fn dns_sender_exe(lineage: &AuthSessionTracker, pid: u32, timestamp_ns: u64) -> Option<String> {
    lineage.image_at(pid, timestamp_ns)
}

/// One DNS record: its `Event::DnsQuery` (the sender's image named, the
/// DNS cache fed), then the `Event::DnsFlood` it carries, if any.
fn dns_events(
    raw: &DnsQueryRaw,
    decoded: Option<&nn_proto::ipc::QnameOut>,
    lineage: &AuthSessionTracker,
    dns_cache: Option<&DnsCache>,
    resolved: Option<&crate::net::resolved::ResolvedTable>,
) -> (Event, Option<Event>) {
    let mut event = query_event(raw, decoded);
    let mut flood = None;
    if let Event::DnsQuery {
        pid,
        uid,
        comm,
        exe,
        query_name,
        query_type,
        dns_server,
        family,
        timestamp_ns,
        known_resolver,
        ..
    } = &mut event
    {
        // FP-3: the UDP/53 SENDER's image. The DNS rule family uses it to
        // tell an originator-issued query apart from a forwarder's relayed
        // leg so a KillProcess verdict never lands on the local stub
        // resolver.
        *exe = dns_sender_exe(lineage, *pid, *timestamp_ns);
        // Lot 340: a forwarder by its identity, never by its name alone.
        *known_resolver =
            crate::net::known_resolver::is_known_resolver(lineage, *pid, exe.as_deref());
        // R14b: a name only the worker decoded feeds the cache; without
        // one there is nothing to attribute a connect to
        if let (Some(cache), false) = (dns_cache, decoded.is_none()) {
            cache.on_dns_query(
                *pid,
                query_name.clone(),
                *query_type,
                nn_model::netaddr::canonical_ip(*family, dns_server),
                *timestamp_ns,
            );
        }
        // Lot 275 (NN-L-NET-028): the name the process asked, for the
        // response to bind (or the response seen already); a lost record
        // of it makes its connects' judgement unknown
        if let Some(t) = resolved {
            if decoded.is_some() {
                t.on_query(*pid, query_name, *timestamp_ns);
            } else {
                // the parse worker did not answer: the name is not known
                t.note_undecoded(*timestamp_ns);
            }
            // review of #495, D3: a user's held queries leave every
            // process's evidence incomplete; a process's, its lineage's
            if raw.held != 0 && raw.flags & dns_flags::RATE_HELD_UID != 0 {
                t.note_coverage_lost(
                    crate::net::resolved::CoverageCause::UserHeld,
                    Some(*pid),
                    Some(*uid),
                    *timestamp_ns,
                );
            } else if raw.held != 0 {
                t.note_held(*pid, *timestamp_ns);
            }
        }
        // Review 78: queries the kernel's DNS budgets held back since this
        // process's previous record.
        if raw.held != 0 {
            flood = Some(Event::DnsFlood {
                pid: *pid,
                uid: *uid,
                comm: comm.clone(),
                exe: exe.clone(),
                held: u32::from(raw.held),
                uid_level: raw.flags & dns_flags::RATE_HELD_UID != 0,
                timestamp_ns: *timestamp_ns,
            });
        }
    }
    (event, flood)
}

/// Lab PR 229: one [`dns_flags::NSS`] record — a name the process asked
/// systemd-resolved for through its NSS module. It feeds the DNS cache
/// only, for the attribution of the process's connects: no
/// `Event::DnsQuery` (no datagram was sent, and the DNS rules judge the
/// queries that go on the wire — systemd-resolved's own for this name),
/// and no server, so the forwarder back-correlation (`originator_for`,
/// local stubs only) does not count it. The `Event::DnsFlood` of the
/// queries the DNS budgets held back, which this record carries as any
/// other would, still goes out.
fn nss_events(
    raw: &DnsQueryRaw,
    decoded: Option<&nn_proto::ipc::QnameOut>,
    lineage: &AuthSessionTracker,
    dns_cache: Option<&DnsCache>,
    resolved: Option<&crate::net::resolved::ResolvedTable>,
) -> Option<Event> {
    let name = nss_query_name(decoded);
    // Lot 275: the name asked through systemd-resolved, for the upstream
    // response (received by the resolver) to bind to this process
    match (resolved, name.as_deref()) {
        (Some(t), Some(name)) => t.on_query(raw.pid, name, raw.timestamp_ns),
        (Some(t), None) if decoded.is_none() => t.note_undecoded(raw.timestamp_ns),
        _ => {}
    }
    if let (Some(t), true) = (resolved, raw.held != 0) {
        if raw.flags & dns_flags::RATE_HELD_UID != 0 {
            t.note_coverage_lost(
                crate::net::resolved::CoverageCause::UserHeld,
                Some(raw.pid),
                Some(raw.uid),
                raw.timestamp_ns,
            );
        } else {
            t.note_held(raw.pid, raw.timestamp_ns);
        }
    }
    if let (Some(cache), Some(name)) = (dns_cache, name) {
        cache.on_dns_query(
            raw.pid,
            name,
            0,
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            raw.timestamp_ns,
        );
    }
    (raw.held != 0).then(|| Event::DnsFlood {
        pid: raw.pid,
        uid: raw.uid,
        comm: common::wire::cstr_lossy(&raw.comm).into_owned(),
        exe: dns_sender_exe(lineage, raw.pid, raw.timestamp_ns),
        held: u32::from(raw.held),
        uid_level: raw.flags & dns_flags::RATE_HELD_UID != 0,
        timestamp_ns: raw.timestamp_ns,
    })
}

/// The DNS pump (R12b: a thread of its own, a source of the bus). Its pass
/// answers the lookups' requests (lab PR 229, `DnsIngest::wanted`) as well
/// as its ring's records, so the thread runs the pump's own loop on the
/// runtime's reactor (`Handle::block_on`): woken by either, it sends a
/// pass's events in batches.
#[allow(clippy::too_many_arguments)]
fn spawn_dns_query_pump(
    rb: RingBuf<MapData>,
    dns_cache: Option<Arc<DnsCache>>,
    resolved: Option<Arc<crate::net::resolved::ResolvedTable>>,
    lineage: AuthSessionTracker,
    parse: ParseClient,
    losses: crate::sensors::ring_drops::LossWatch,
    tx: &BusSender,
    rt: &tokio::runtime::Handle,
) -> Result<PumpThread> {
    // Lab PR 229: the DNS attributions of the net drain and the connect
    // pump wait for this pump's passes while it runs (`DnsIngest`) —
    // claimed here, before any of them can read a record, and released
    // when the pump ends.
    let claim = dns_cache
        .as_ref()
        .map(|c| crate::net::dns_cache::IngestClaim::new(Arc::clone(c)));
    let tx = tx.for_source("dns_query");
    let rt = rt.clone();
    PumpThread::spawn("dns_query", move |stop| {
        let _claim = claim;
        rt.block_on(pump_dns_query(
            rb, dns_cache, resolved, lineage, parse, losses, tx, stop,
        ))
    })
    .context("starting the dns_query pump's thread")
}

#[allow(clippy::too_many_arguments)]
async fn pump_dns_query(
    rb: RingBuf<MapData>,
    dns_cache: Option<Arc<DnsCache>>,
    resolved: Option<Arc<crate::net::resolved::ResolvedTable>>,
    lineage: AuthSessionTracker,
    mut parse: ParseClient,
    mut losses: crate::sensors::ring_drops::LossWatch,
    tx: BusSender,
    stop: &std::sync::atomic::AtomicBool,
) -> std::io::Result<()> {
    let mut async_fd = crate::async_fd::register(rb)?;
    let mut reject = RejectThrottle::new();
    // Lab PR 229: a pass feeds the cache with every record it reads, and a
    // lookup's pass is served while the pass's events go out, in ring
    // order. Lab PR 267 (R12a): the bus never makes a network event wait —
    // a full network queue drops the new event and counts it — so they go
    // out as soon as the pass ends; a full bus no longer holds a record,
    // and the cache, behind the send of the one before it (the outbox lab
    // PR 229 kept for that is gone).
    let mut outbox: VecDeque<Event> = VecDeque::new();
    let mut check_stop = tokio::time::interval(std::time::Duration::from_millis(POLL_MS as u64));
    loop {
        if stop.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        let step = tokio::select! {
            r = async_fd.readable_mut() => {
                let mut guard = r?;
                let drained = dns_pass(
                    guard.get_inner_mut(),
                    &lineage,
                    dns_cache.as_deref(),
                    resolved.as_deref(),
                    &mut parse,
                    &mut losses,
                    &mut reject,
                    &mut outbox,
                );
                guard.clear_ready();
                if drained == 0 { DnsStep::Idle } else { DnsStep::Read }
            }
            () = async {
                match dns_cache.as_deref() {
                    Some(c) => c.ingest().wanted().await,
                    None => std::future::pending().await,
                }
            } => DnsStep::Asked,
            _ = check_stop.tick() => DnsStep::Tick,
        };
        match step {
            // a lookup asked for a pass: the ring is read, ready or not
            DnsStep::Asked => {
                dns_pass(
                    async_fd.get_mut(),
                    &lineage,
                    dns_cache.as_deref(),
                    resolved.as_deref(),
                    &mut parse,
                    &mut losses,
                    &mut reject,
                    &mut outbox,
                );
            }
            DnsStep::Idle => {
                reject.flush_idle("dns_query", std::mem::size_of::<DnsQueryRaw>());
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            DnsStep::Read | DnsStep::Tick => {}
        }
        // R12b: a pass's events in batches
        while !outbox.is_empty() {
            let n = outbox.len().min(crate::sensors::bus::BATCH_MAX);
            if tx.send_batch(outbox.drain(..n).collect()).await.is_err() {
                return Ok(());
            }
        }
    }
}

/// Lab PR 229: what one turn of the DNS pump did.
enum DnsStep {
    /// Read records.
    Read,
    /// Woken with nothing to read.
    Idle,
    /// A lookup asked for a pass.
    Asked,
    /// R12b: the stop flag's check.
    Tick,
}

/// One pass over the DNS ring, to empty: each record's events into
/// `outbox`, the cache fed. Returns the records read. Lab PR 229: the pass
/// is marked in the cache's [`crate::net::dns_cache::DnsIngest`] with the
/// time it began — every record submitted before it has been read.
#[allow(clippy::too_many_arguments)]
fn dns_pass<R: crate::sensors::pump::RingSource>(
    ring: &mut R,
    lineage: &AuthSessionTracker,
    dns_cache: Option<&DnsCache>,
    resolved: Option<&crate::net::resolved::ResolvedTable>,
    parse: &mut ParseClient,
    losses: &mut crate::sensors::ring_drops::LossWatch,
    reject: &mut RejectThrottle,
    outbox: &mut VecDeque<Event>,
) -> u32 {
    let began_ns = crate::net::dns_cache::monotonic_ns();
    // review of #495, D3: a query lost before this pass (the ring full, a
    // process's or a user's budget) leaves every process's evidence
    // incomplete, whoever lost it
    if let (Some(t), true) = (resolved, losses.grew()) {
        t.note_coverage_lost(
            crate::net::resolved::CoverageCause::Losses,
            None,
            None,
            began_ns,
        );
    }
    let mut drained = 0u32;
    // R14b: the pass's records first (copied off the ring), then their
    // names decoded by the parse worker in batches, then the events
    let mut raws: Vec<DnsQueryRaw> = Vec::new();
    while ring.next_record(&mut |bytes: &[u8]| {
        drained += 1;
        match bytemuck::try_from_bytes::<DnsQueryRaw>(bytes) {
            Ok(raw) => raws.push(*raw),
            Err(_e) => reject.record("dns_query", std::mem::size_of::<DnsQueryRaw>(), bytes.len()),
        }
    }) {}
    let decoded = if raws.is_empty() {
        Vec::new()
    } else {
        parse.names(raws.iter().map(name_request).collect())
    };
    // review of #481 (R14b-5): every record gives its event, decoded or
    // not — never paired off by a shorter list (`names` gives one entry
    // per name; a mismatch is counted and said, not dropped)
    if decoded.len() != raws.len() {
        parse.mismatched += raws.len().abs_diff(decoded.len()) as u64;
        tracing::warn!(
            records = raws.len(),
            decodes = decoded.len(),
            "the DNS pass got another count of decodes than records: the records without one carry no name"
        );
    }
    for (i, raw) in raws.iter().enumerate() {
        let d = decoded.get(i).and_then(Option::as_ref);
        if raw.flags & dns_flags::NSS != 0 {
            outbox.extend(nss_events(raw, d, lineage, dns_cache, resolved));
        } else {
            let (event, flood) = dns_events(raw, d, lineage, dns_cache, resolved);
            outbox.push_back(event);
            outbox.extend(flood);
        }
    }
    if let Some(cache) = dns_cache {
        cache.ingest().pass_ended(began_ns);
    }
    drained
}

#[cfg(test)]
mod module_path_tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// R12b (lab PR 269): the module-load pump places the path and asks
    /// the package database who installed the file, keeping the answer R018
    /// judges the load on (no database read on the decision's thread).
    #[test]
    fn the_module_load_pump_asks_who_installed_the_file() {
        use nn_core::decision::rules::module_provenance::Provenance;
        let host = tempfile::tempdir().unwrap();
        let info = host.path().join("var/lib/dpkg/info");
        antitamper_bpf::kernel_roots::create_dir_all(&info).unwrap();
        antitamper_bpf::kernel_roots::write(
            host.path().join("var/lib/dpkg/status"),
            "Package: x\n",
        )
        .unwrap();
        let owners = ModuleOwners::new(host.path());
        let mut mounts = crate::sensors::open_sensor::MountTable::load();
        let m = antitamper_bpf::kernel_roots::metadata("/").unwrap();
        let mut raw = ModuleLoadRaw::zeroed();
        raw.root_dev = crate::anti_tamper::filesystem::stat_dev_to_kernel_dev(m.dev());
        raw.root_ino = m.ino();
        let load = |path: &str| Event::ModuleLoad {
            method: nn_model::ModuleLoadMethod::Finit,
            loader_pid: 1,
            loader_uid: 0,
            loader_comm: "insmod".into(),
            parent_comm: "sh".into(),
            parent_is_kthread: false,
            path: Some(path.into()),
            timestamp_ns: 0,
            verdict: Default::default(),
            file: None,
        };
        let rk = "/lib/modules/6.8.0-1-generic/extra/k269-rk.ko";
        let e = placed(&raw, load(rk), &mut mounts, &owners);
        assert!(matches!(&e, Event::ModuleLoad { path: Some(p), .. } if p == rk));
        // the database now lists it: the rule reads the pump's answer
        antitamper_bpf::kernel_roots::write(info.join("rk.list"), format!("{rk}\n")).unwrap();
        assert_eq!(owners.of(rk), Provenance::Unowned, "asked by the pump");
        // a cut path is not asked about
        raw.path_truncated = 1;
        let cut = "/lib/modules/x/k269-cut.ko";
        let _ = placed(&raw, load(cut), &mut mounts, &owners);
        antitamper_bpf::kernel_roots::write(info.join("cut.list"), format!("{cut}\n")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
        antitamper_bpf::kernel_roots::write(
            host.path().join("var/lib/dpkg/status"),
            "Package: cut\n",
        )
        .unwrap();
        assert_eq!(
            owners.of(cut),
            Provenance::Package,
            "no answer kept: asked here"
        );
    }

    /// External audit PROC-005: a module path is put on its filesystem's
    /// mount point; a filesystem no mount shows is no module directory.
    #[test]
    fn a_module_path_is_put_on_its_mount_point() {
        let mut mounts = crate::sensors::open_sensor::MountTable::load();
        let m = antitamper_bpf::kernel_roots::metadata("/").unwrap();
        let root = (
            crate::anti_tamper::filesystem::stat_dev_to_kernel_dev(m.dev()),
            m.ino(),
        );
        assert_eq!(
            module_path_on_host(&mut mounts, root, "/lib/modules/6.8/kernel/x.ko"),
            "/lib/modules/6.8/kernel/x.ko"
        );
        assert_eq!(
            module_path_on_host(&mut mounts, (999_999, 7), "/lib/modules/6.8/kernel/x.ko"),
            "/(unplaced filesystem 999999:7)/lib/modules/6.8/kernel/x.ko"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lot 366: the exec pump's step notes the exec of a possible image (a
    /// user's file, as the kernel described it) in the AppImage record —
    /// on the pump, at once, before any reader — so that the exec-check
    /// pump finds it when the image's program is checked.
    #[test]
    fn the_exec_pump_notes_an_image_s_exec() {
        let pid = 36_620;
        let mut e =
            nn_core::decision::rules::testutil::spawn("App.AppImage", "/home/u/App.AppImage");
        if let Event::ProcessSpawn {
            pid: p,
            start_ns,
            exe,
            ..
        } = &mut e
        {
            *p = pid;
            *start_ns = 7_000;
            *exe = nn_model::ExeIdentity {
                path: "/home/u/App.AppImage".into(),
                dev: (8 << 20) | 1,
                ino: 77,
                flags: common::wire::exe::exe_flags::KNOWN
                    | common::wire::exe::exe_flags::TASK_ROOT,
                ..Default::default()
            };
        }
        assert_eq!(crate::sensors::app_image::noted(pid), None);
        let _ = kmod_read_then_resolved(&ProcessSpawnRaw::zeroed(), e);
        assert_eq!(
            crate::sensors::app_image::noted(pid).as_deref(),
            Some(std::path::Path::new("/home/u/App.AppImage"))
        );
    }

    /// Lot 366, the review of #573 (F1): the exec-check pump's step — the
    /// check noted at once, its tie read on the reader — marks a check only
    /// when the read ties it: a check whose process is not the image exec's
    /// (here, no such process) goes on unmarked, judged.
    #[test]
    fn a_check_whose_tie_does_not_hold_goes_on_unmarked() {
        use common::wire::exe::exe_flags;
        let pid = 36_630;
        let mut e =
            nn_core::decision::rules::testutil::spawn("App.AppImage", "/home/u/App.AppImage");
        if let Event::ProcessSpawn {
            pid: p,
            start_ns,
            exe,
            ..
        } = &mut e
        {
            *p = pid;
            *start_ns = 7_000;
            *exe = nn_model::ExeIdentity {
                path: "/home/u/App.AppImage".into(),
                dev: (8 << 20) | 1,
                ino: 77,
                flags: exe_flags::KNOWN | exe_flags::TASK_ROOT,
                ..Default::default()
            };
        }
        let _ = kmod_read_then_resolved(&ProcessSpawnRaw::zeroed(), e);
        let check = Event::ExecCheck {
            pid,
            ppid: 1,
            uid: 1000,
            comm: "App.AppImage".into(),
            filename: "/tmp/.mount_k366ab/AppRun".into(),
            timestamp_ns: 40,
            exe: nn_model::ExeIdentity {
                path: "/tmp/.mount_k366ab/AppRun".into(),
                dev: 77,
                ino: 2,
                flags: exe_flags::KNOWN,
                ..Default::default()
            },
        };
        assert!(crate::sensors::app_image::noted(pid).is_some());
        let (out, _) = check_resolved(&ExecCheckRaw::zeroed(), check);
        let Event::ExecCheck { exe, .. } = out else {
            unreachable!()
        };
        assert!(!exe.has(exe_flags::USER_IMAGE), "not tied: unmarked");
        // the exec pump's step the same: its tie read with the facts, the
        // exec marked only when the read ties it
        let mut apprun =
            nn_core::decision::rules::testutil::spawn("AppRun", "/tmp/.mount_k366ab/AppRun");
        if let Event::ProcessSpawn {
            pid: p,
            start_ns,
            exe,
            ..
        } = &mut apprun
        {
            *p = pid;
            *start_ns = 7_000;
            *exe = nn_model::ExeIdentity {
                path: "/tmp/.mount_k366ab/AppRun".into(),
                dev: 77,
                ino: 2,
                flags: exe_flags::KNOWN,
                ..Default::default()
            };
        }
        assert!(crate::sensors::app_image::noted(pid).is_some());
        let (out, _) = kmod_read_then_resolved(&ProcessSpawnRaw::zeroed(), apprun);
        let Event::ProcessSpawn { exe, .. } = out else {
            unreachable!()
        };
        assert!(!exe.has(exe_flags::USER_IMAGE), "not tied: unmarked");
        assert!(
            crate::sensors::app_image::noted(pid).is_some(),
            "the image's exec kept for the process's checks"
        );
    }

    /// Lot 366: an exec step whose reads never answer (a user's FUSE file
    /// system whose daemon stops answering the agent) is not waited for
    /// past the deadline: the event goes on judged as not verified
    /// (`not_read`: an interpreter naming nothing is taken to load the
    /// caller's code), the read signed, the pump free for the next exec —
    /// whose step answers. The review of #573 (F4): the next exec is
    /// another uid's (root's); the same uid's next is refused at once,
    /// judged not verified, never waited for.
    #[test]
    fn an_exec_step_that_never_answers_is_not_waited_for() {
        use crate::sensors::pump_reads::READ_DEADLINE;
        use common::wire::exe::exe_flags::ENV_LOADS;
        const STUCK: u32 = 36_622;
        let python = |of: u32| {
            let mut e = nn_core::decision::rules::testutil::spawn("python3", "/usr/bin/python3");
            if let Event::ProcessSpawn { argv, uid, .. } = &mut e {
                *argv = vec!["python3".into()];
                *uid = of;
            }
            e
        };
        let env_loads = |e: &Event| match e {
            Event::ProcessSpawn { exe, .. } => exe.has(ENV_LOADS),
            _ => unreachable!(),
        };
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let before = crate::sensors::pump_reads::counts().0;
        let t0 = std::time::Instant::now();
        let out = bounded_step(
            "test",
            python(STUCK),
            move |e| {
                let _ = wait.recv();
                e
            },
            crate::sensors::exec_facts::not_read,
        );
        let took = t0.elapsed();
        assert!(
            took >= READ_DEADLINE && took < READ_DEADLINE * 10,
            "{took:?}"
        );
        assert!(env_loads(&out), "not verified: not trusted");
        assert!(
            crate::sensors::pump_reads::counts().0 > before
                && crate::sensors::pump_reads::not_waited(),
            "signed"
        );
        // the next exec's step answers: its own result, not the fallback
        let out = bounded_step(
            "test",
            python(0),
            |e| e,
            crate::sensors::exec_facts::not_read,
        );
        assert!(!env_loads(&out));
        let t0 = std::time::Instant::now();
        let out = bounded_step(
            "test",
            python(STUCK),
            |e| e,
            crate::sensors::exec_facts::not_read,
        );
        assert!(
            env_loads(&out) && t0.elapsed() < READ_DEADLINE,
            "the stuck uid's next: refused at once, not verified"
        );
        release.send(()).unwrap();
    }

    /// Lot 340 (named): a refused program-type load is marked a known
    /// system probe's as it is decoded only when its loader is proven; the
    /// mark is the entry's, for the posture and NN-L-AT-001 to read. A load
    /// not proven, another operation, a record that already carries a
    /// `target_dev` pass unchanged.
    #[test]
    fn a_refused_load_is_marked_a_known_probe_only_when_proven() {
        use common::bpf_prog_class::{PROG_TYPE_KPROBE, known_probe_dev};
        let denial = |op, dev, ino| Event::FsProtectDenial {
            pid: 868,
            uid: 998,
            comm: "systemd-network".into(),
            target_dev: dev,
            target_ino: ino,
            operation: op,
            timestamp_ns: 5,
        };
        let proven = |_: u32, _: u32, _: u64| -> Result<usize, String> { Ok(1) };
        let not = |_: u32, _: u32, _: u64| -> Result<usize, String> { Err("no".into()) };
        let ty = u64::from(PROG_TYPE_KPROBE);
        let bpt = nn_model::FsProtectOperation::BpfProgType;
        let mut marked = denial(bpt, 0, ty);
        mark_known_probe(&mut marked, &proven);
        assert!(
            matches!(marked, Event::FsProtectDenial { target_dev, .. } if target_dev == known_probe_dev(1)),
            "{marked:?}"
        );
        for (e, prove) in [
            (
                denial(bpt, 0, ty),
                &not as &dyn Fn(u32, u32, u64) -> Result<usize, String>,
            ),
            (denial(bpt, 7, ty), &proven),
            (
                denial(nn_model::FsProtectOperation::BpfHandle, 0, ty),
                &proven,
            ),
        ] {
            let before = format!("{e:?}");
            let mut e = e;
            mark_known_probe(&mut e, prove);
            assert_eq!(format!("{e:?}"), before);
        }
    }

    /// Lot 373 (named): a refused handle by id on one of the agent's maps
    /// or programs is marked a bpftool listing only when proven, with the
    /// kind kept; a handle not proven, one under the pin directories (kind
    /// 0), another operation pass unchanged.
    #[test]
    fn a_refused_handle_is_marked_a_bpftool_listing_only_when_proven() {
        use common::bpf_prog_class::{BPF_LISTING_BIT, bpf_listing_kind};
        let denial = |op, dev, ino| Event::FsProtectDenial {
            pid: 1613,
            uid: 0,
            comm: "bpftool".into(),
            target_dev: dev,
            target_ino: ino,
            operation: op,
            timestamp_ns: 5,
        };
        type Prove = dyn Fn(u32, (u64, u64), u64) -> Result<String, String>;
        let proven =
            |_: u32, _: (u64, u64), _: u64| -> Result<String, String> { Ok("bpftool".into()) };
        let not = |_: u32, _: (u64, u64), _: u64| -> Result<String, String> { Err("no".into()) };
        let handle = nn_model::FsProtectOperation::BpfHandle;
        for kind in [1, 2] {
            let mut marked = denial(handle, kind, 48);
            mark_bpf_listing(&mut marked, &proven);
            assert!(
                matches!(marked, Event::FsProtectDenial { target_dev, .. }
                    if target_dev == kind | BPF_LISTING_BIT && bpf_listing_kind(target_dev) == Some(kind)),
                "{marked:?}"
            );
        }
        for (e, prove) in [
            (denial(handle, 2, 48), &not as &Prove),
            (denial(handle, 0, 0), &proven),
            (
                denial(nn_model::FsProtectOperation::BpfLink, 2, 48),
                &proven,
            ),
            (denial(nn_model::FsProtectOperation::BpfMap, 1, 31), &proven),
        ] {
            let before = format!("{e:?}");
            let mut e = e;
            mark_bpf_listing(&mut e, prove);
            assert_eq!(format!("{e:?}"), before);
        }
    }

    /// Lot 386 (named, the rc12 soak's R18): a refused root `cgroup/sysctl`
    /// attach is marked a known program's re-attach only when proven, with
    /// the attacher's pid, uid, the tag and the time given to the proof; one
    /// not proven, one with no tag read, one already marked, another
    /// operation pass unchanged.
    #[test]
    fn a_refused_root_attach_is_marked_a_known_reattach_only_when_proven() {
        use common::bpf_prog_class::{root_reattach_known_ino, root_reattach_known_of};
        let denial = |op, dev, ino| Event::FsProtectDenial {
            pid: 1204,
            uid: 998,
            comm: "systemd-network".into(),
            target_dev: dev,
            target_ino: ino,
            operation: op,
            timestamp_ns: 5,
        };
        type Prove = dyn Fn(u32, u32, u64, u64) -> Result<usize, String>;
        let seen = std::cell::RefCell::new(Vec::new());
        let proven = |pid: u32, uid: u32, tag: u64, at: u64| -> Result<usize, String> {
            seen.borrow_mut().push((pid, uid, tag, at));
            Ok(0)
        };
        let not = |_: u32, _: u32, _: u64, _: u64| -> Result<usize, String> { Err("no".into()) };
        let attach = nn_model::FsProtectOperation::SysctlRootAttach;
        let mut marked = denial(attach, 0x7f3a, 18);
        mark_known_reattach(&mut marked, &proven);
        assert!(
            matches!(marked, Event::FsProtectDenial { target_dev: 0x7f3a, target_ino, .. }
                if target_ino == root_reattach_known_ino(0)
                    && root_reattach_known_of(target_ino) == Some(0)),
            "{marked:?}"
        );
        assert_eq!(*seen.borrow(), vec![(1204, 998, 0x7f3a, 5)]);
        for (e, prove) in [
            (denial(attach, 0x7f3a, 18), &not as &Prove),
            (denial(attach, 0, 18), &proven),
            (denial(attach, 0x7f3a, 17), &proven),
            (denial(attach, 0x7f3a, root_reattach_known_ino(0)), &proven),
            (
                denial(nn_model::FsProtectOperation::SysctlRootProg, 0x7f3a, 18),
                &proven,
            ),
        ] {
            let before = format!("{e:?}");
            let mut e = e;
            mark_known_reattach(&mut e, prove);
            assert_eq!(format!("{e:?}"), before);
        }
    }

    /// Lot 373 (named, the lab of lot 373: `sudo bpftool prog show`, `-j prog
    /// list`, `map show`, `cgroup tree` in observe mode — NN-L-BPF-002 High
    /// ×100 at every boot): a foreign handle the kernel let through is marked
    /// a bpftool listing only when proven (either kind's listing) — a
    /// program's map opened read-write for its metadata too; a handle not
    /// proven, one with no id (a pin), a detach pass unchanged.
    #[test]
    fn a_foreign_handle_is_marked_a_bpftool_listing_only_when_proven() {
        use common::wire::{
            BPF_CMD_FOREIGN_GET_FD, BPF_CMD_FOREIGN_MAP_WRITE, BPF_CMD_LISTING_GET_FD,
        };
        let call = |cmd, arg| Event::BpfSyscall {
            pid: 1613,
            uid: 0,
            comm: "bpftool".into(),
            cmd,
            arg,
            timestamp_ns: 5,
        };
        type Prove = dyn Fn(u32, (u64, u64), u64) -> Result<String, String>;
        let seen = std::cell::RefCell::new(Vec::new());
        let maps_only = |pid: u32, kind_id: (u64, u64), at: u64| -> Result<String, String> {
            seen.borrow_mut().push((pid, kind_id, at));
            if kind_id.0 == 1 {
                Ok("bpftool".into())
            } else {
                Err("no prog listing".into())
            }
        };
        let not = |_: u32, _: (u64, u64), _: u64| -> Result<String, String> { Err("no".into()) };
        let mut e = call(BPF_CMD_FOREIGN_GET_FD, 48);
        mark_bpf_listing(&mut e, &maps_only);
        assert!(
            matches!(e, Event::BpfSyscall { cmd, arg: 48, .. } if cmd == BPF_CMD_LISTING_GET_FD),
            "{e:?}"
        );
        assert_eq!(*seen.borrow(), vec![(1613, (2, 48), 5), (1613, (1, 48), 5)]);
        let proven = |_: u32, _: (u64, u64), _: u64| -> Result<String, String> { Ok("b".into()) };
        let mut e = call(BPF_CMD_FOREIGN_MAP_WRITE, 130);
        mark_bpf_listing(&mut e, &proven);
        assert!(
            matches!(e, Event::BpfSyscall { cmd, arg: 130, .. } if cmd == BPF_CMD_LISTING_GET_FD),
            "a program's map for its metadata: {e:?}"
        );
        for (e, prove) in [
            (call(BPF_CMD_FOREIGN_GET_FD, 48), &not as &Prove),
            (call(BPF_CMD_FOREIGN_MAP_WRITE, 130), &not),
            (call(BPF_CMD_FOREIGN_GET_FD, 0), &proven),
            (call(common::bpf_cmd::BPF_PROG_DETACH, 48), &proven),
            (call(common::bpf_cmd::BPF_LINK_DETACH, 48), &proven),
        ] {
            let before = format!("{e:?}");
            let mut e = e;
            mark_bpf_listing(&mut e, prove);
            assert_eq!(format!("{e:?}"), before);
        }
    }

    /// External audit SNS-001: a pump that ends — returned, failed or
    /// panicked — is reported by its label; running ones are not.
    #[tokio::test]
    async fn finished_pump_is_reported_by_label() {
        let running = tokio::spawn(std::future::pending::<()>());
        let returned = tokio::spawn(async {});
        let panicked = tokio::spawn(async { panic!("pump panicked") });
        let pumps = vec![
            ("exec_check", Pump::Task(running)),
            ("fs_protect", Pump::Task(returned)),
            ("open_sensor", Pump::Task(panicked)),
        ];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while finished(&pumps).len() < 2 && std::time::Instant::now() < deadline {
            tokio::task::yield_now().await;
        }
        assert_eq!(finished(&pumps), vec!["fs_protect", "open_sensor"]);
        pumps[0].1.stop();
    }

    /// R12b (lab PR 269): the exec pumps make an exec's path absolute
    /// before the bus (`resolved`): the string normalised when it is
    /// absolute and the kernel resolved none.
    #[test]
    fn an_exec_is_resolved_in_its_pump() {
        let spawn = Event::ProcessSpawn {
            pid: u32::MAX - 7,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "ls".into(),
            filename: "/usr/bin/./../bin/ls".into(),
            timestamp_ns: 1,
            argv: Vec::new(),
            parent_comm: String::new(),
            parent_start_ns: 0,
            start_ns: 1,
            parent_is_kthread: false,
            exe: Default::default(),
            argv_truncated: false,
            filename_truncated: false,
            stdio: Default::default(),
        };
        let raw = ProcessSpawnRaw::zeroed();
        let (out, carried) = resolved(&raw, spawn);
        assert!(carried.iter().all(Option::is_none));
        let Event::ProcessSpawn { exe, .. } = out else {
            panic!("{out:?}");
        };
        assert_eq!(exe.path, "/usr/bin/ls");
    }

    /// Lot 279: the exec pump reads an exec of a module tool before it
    /// resolves its path, and keeps what it read for R011 (no `/proc` read
    /// on the decision's thread); other execs are none of its business.
    #[test]
    fn the_exec_pump_reads_a_module_tool_s_exec() {
        use nn_core::decision::rules::kmod_exec_facts;
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .env_clear()
            .env("MODPROBE_OPTIONS", "-d /tmp/nn-k279")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let mut start = 0;
        for _ in 0..200 {
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
            // lot 344 (gates2, under load): the exe link names the new image
            // at `exec_mmap`, before the new stack holds the environment —
            // an `environ` read in between was empty ("Clean"). Wait for both.
            let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
            if exe.file_name().is_some_and(|n| n == "sleep")
                && environ
                    .split(|b| *b == 0)
                    .any(|v| v.starts_with(b"MODPROBE_OPTIONS="))
            {
                start = crate::response::proc_ref::proc_start_ns(pid).expect("its start");
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_ne!(start, 0, "sleep never ran");
        let exec = |comm: &str, ts: u64| Event::ProcessSpawn {
            pid,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: comm.into(),
            filename: "/sbin/modprobe".into(),
            timestamp_ns: ts,
            argv: vec!["/sbin/modprobe".into(), "dummy".into()],
            parent_comm: "iptables".into(),
            parent_start_ns: 0,
            start_ns: start,
            parent_is_kthread: false,
            exe: Default::default(),
            argv_truncated: false,
            filename_truncated: false,
            stdio: Default::default(),
        };
        let raw = ProcessSpawnRaw::zeroed();
        let (out, carried) = kmod_read_then_resolved(&raw, exec("modprobe", 279_001));
        assert!(carried.iter().all(Option::is_none));
        let _ = child.kill();
        let _ = child.wait();
        // read while it ran: the environment it had at the exec
        let facts = kmod_exec_facts::of(&out).expect("kept for R011");
        assert!(
            matches!(
                &facts.environment,
                kmod_exec_facts::Environment::Refused(w)
                    if w.contains("MODPROBE_OPTIONS='-d /tmp/nn-k279'")
            ),
            "{facts:?}"
        );
        // another program is none of the pump's business
        let (ls, _) = kmod_read_then_resolved(&raw, exec("ls", 279_002));
        assert_eq!(kmod_exec_facts::of(&ls), None);
    }

    /// Lot 366, the review of #573 (F4, its R011 case): the users' share of
    /// the exec pumps' reader held by reads that do not answer (users'
    /// reads: their own uids, which no range of `/etc/subuid` the other
    /// tests publish can count as one account — the re-check 2 of #573) —
    /// root's module tool's exec is read as ever: its facts are what was
    /// read (a clean environment), never the facts of a read refused, which
    /// R011 kills under ENGAGED. Fails where every read shared one bound
    /// (bad1b957).
    #[test]
    fn root_s_module_tool_is_read_while_users_hold_their_share() {
        use crate::sensors::pump_reads::{ExecReader, READ_DEADLINE};
        use nn_core::decision::rules::kmod_exec_facts;
        let r = ExecReader::new(READ_DEADLINE);
        let mut releases = Vec::new();
        // more users than the share holds at once
        for uid in 1000..1020 {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            releases.push(tx);
            let _ = r.run(uid, "test", move || {
                let _ = rx.recv();
            });
        }
        assert!(r.unanswered() >= 2, "the users' share held");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .env_clear()
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let mut start = 0;
        for _ in 0..200 {
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
            if exe.file_name().is_some_and(|n| n == "sleep") {
                start = crate::response::proc_ref::proc_start_ns(pid).expect("its start");
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_ne!(start, 0, "sleep never ran");
        let e = Event::ProcessSpawn {
            pid,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "modprobe".into(),
            filename: "/sbin/modprobe".into(),
            timestamp_ns: 366_001,
            argv: vec!["/sbin/modprobe".into(), "dummy".into()],
            parent_comm: "systemd-udevd".into(),
            parent_start_ns: 0,
            start_ns: start,
            parent_is_kthread: false,
            exe: Default::default(),
            argv_truncated: false,
            filename_truncated: false,
            stdio: Default::default(),
        };
        let out = bounded_step_in(
            &r,
            "test",
            e,
            |e| {
                crate::sensors::kmod_exec::read_and_keep(&e);
                e
            },
            crate::sensors::kmod_exec::not_read,
        );
        let _ = child.kill();
        let _ = child.wait();
        let facts = kmod_exec_facts::of(&out).expect("kept for R011");
        assert_eq!(
            facts.environment,
            kmod_exec_facts::Environment::Clean,
            "read, not refused"
        );
        drop(releases);
    }

    fn wiring(lineage: AuthSessionTracker) -> ConnectWiring {
        ConnectWiring {
            flow_tracker: Arc::new(Mutex::new(FlowTracker::default())),
            lineage,
            dns_cache: Arc::new(DnsCache::default()),
            resolved: Arc::new(crate::net::resolved::ResolvedTable::default()),
        }
    }

    /// Lab PR 224 (CM-02 a): a connect becomes its `TcpConnect` and then
    /// its connect-time row (image and DNS name read now) for the rules,
    /// A ring of the tests: its records, then empty.
    struct FakeRing(std::collections::VecDeque<Vec<u8>>);

    impl crate::sensors::pump::RingSource for FakeRing {
        fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
            match self.0.pop_front() {
                Some(r) => {
                    f(&r);
                    true
                }
                None => false,
            }
        }
        fn wait(&mut self, _timeout_ms: i32) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Review of #495, D2: the connect pump's barrier is reached only when
    /// both DNS pumps have read the records made before the connects — a
    /// pump not running, or one behind, leaves it unreached.
    #[test]
    fn the_connect_barrier_needs_both_dns_pumps() {
        let tmp = tempfile::TempDir::new().unwrap();
        let w = wiring(AuthSessionTracker::new(tmp.path()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // well past the wait: no waiting in the test
        let old = crate::net::dns_ingest::monotonic_ns() - 2_000_000_000;
        assert!(!dns_barrier(&w, old, rt.handle()), "no pump runs");
        let _names = crate::net::dns_cache::IngestClaim::new(Arc::clone(&w.dns_cache));
        let _answers = crate::net::resolved::ResolvedClaim::new(Arc::clone(&w.resolved), 1);
        assert!(!dns_barrier(&w, old, rt.handle()), "both behind");
        w.dns_cache.ingest().pass_ended(old + 1);
        assert!(
            !dns_barrier(&w, old, rt.handle()),
            "the response pump behind"
        );
        w.resolved.ingest().pass_ended(old + 1);
        assert!(dns_barrier(&w, old, rt.handle()));
        // a connect the queries' pump had not passed
        assert!(!dns_barrier(&w, old + 2, rt.handle()));
    }

    /// Review of #495, D3: a DNS query lost before the pass (its ring, a
    /// budget) degrades the evidence host-wide at the pass's start.
    #[test]
    fn a_query_pass_after_a_loss_degrades_every_process() {
        use nn_model::telemetry::DnsResolution;
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        let c2: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        for (reads, unknown) in [
            (&[Some(5), Some(6)][..], true),
            (&[Some(5), Some(5)][..], false),
            (&[Some(5), None][..], true),
        ] {
            let t = crate::net::resolved::ResolvedTable::default();
            let mut losses = crate::sensors::ring_drops::LossWatch::scripted(reads);
            let mut parse = ParseClient::new(None);
            let mut reject = RejectThrottle::new();
            let mut outbox = VecDeque::new();
            dns_pass(
                &mut FakeRing(Default::default()),
                &lineage,
                None,
                Some(&t),
                &mut parse,
                &mut losses,
                &mut reject,
                &mut outbox,
            );
            let now = crate::net::dns_ingest::monotonic_ns();
            let got = t.check(4242, 1, c2, now, Vec::new);
            assert_eq!(got == DnsResolution::Unknown, unknown, "{reads:?}: {got:?}");
        }
    }

    /// with the flow pending for its close. The starting tree sent the
    /// `TcpConnect` alone: no rule judged an open flow.
    #[test]
    fn a_connect_is_a_tcp_connect_then_its_open_row() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        lineage.ingest_spawn(4500, 1, "/usr/bin/python3.12", 1);
        let w = wiring(lineage);
        w.dns_cache.on_dns_query(
            4500,
            "c2.example".into(),
            1,
            "127.0.0.53".parse().unwrap(),
            9_000,
        );
        let mut raw = TcpConnectRaw::zeroed();
        raw.pid = 4500;
        raw.family = nn_model::netaddr::AF_INET;
        raw.dst_port = 4444;
        raw.dst_addr[..4].copy_from_slice(&[127, 0, 0, 1]);
        raw.timestamp_ns = 10_000;
        raw.sk_ptr = 0xdead;
        let events = connect_events(&raw, Some(&w), true);
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], Event::TcpConnect { pid: 4500, .. }));
        let Event::NetFlow(row) = &events[1] else {
            panic!("{:?}", events[1]);
        };
        assert_eq!(row.phase, nn_model::telemetry::FlowPhase::Connect);
        assert_eq!(row.exe.as_deref(), Some("/usr/bin/python3.12"));
        assert_eq!(row.resolved_hostname.as_deref(), Some("c2.example"));
        assert_eq!(w.flow_tracker.lock().pending_len(), 1);
        // Without net wiring: the `TcpConnect` alone, as before.
        assert_eq!(connect_events(&raw, None, true).len(), 1);
        // Review #471 A1: a later exec of the pid, ingested before the
        // connect is read, does not name it — the image as of the connect.
        w.lineage.ingest_spawn(4500, 1, "/usr/sbin/nginx", 20_000);
        let exe_at = |ts: u64, sk: u64| {
            let mut r = raw;
            r.timestamp_ns = ts;
            r.sk_ptr = sk;
            match &connect_events(&r, Some(&w), true)[1] {
                Event::NetFlow(row) => row.exe.clone(),
                e => panic!("{e:?}"),
            }
        };
        assert_eq!(
            exe_at(10_500, 0xbeef).as_deref(),
            Some("/usr/bin/python3.12")
        );
        assert_eq!(exe_at(30_000, 0xcafe).as_deref(), Some("/usr/sbin/nginx"));
    }

    /// Bug hunt 1.3, BUG43: a flow open 400 s, its process resolving
    /// nothing since its connect while 256 others resolve: the DNS cache
    /// drops the process (its TTL, 300 s), and the flow's snapshot still
    /// names the destination its connect resolved — the connect pump gave
    /// the name to the tracker. Before, the snapshot (and the close) looked
    /// it up again and found nothing.
    #[test]
    fn a_long_flow_keeps_its_connect_name_past_the_cache_ttl() {
        use crate::net::flow_tracker::SnapshotPolicy;
        const S: u64 = 1_000_000_000;
        let tmp = tempfile::TempDir::new().unwrap();
        // a process started at 1 s (100 ticks), its stat as /proc shows it
        let dir = tmp.path().join("4600");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            "4600 (p) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n",
        )
        .unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        lineage.ingest_spawn(4600, 1, "/usr/bin/python3.12", 1);
        let w = wiring(lineage);
        let stub: std::net::IpAddr = "127.0.0.53".parse().unwrap();
        w.dns_cache
            .on_dns_query(4600, "c2.example".into(), 1, stub, 10 * S);
        let mut raw = TcpConnectRaw::zeroed();
        raw.pid = 4600;
        raw.family = nn_model::netaddr::AF_INET;
        raw.dst_port = 443;
        raw.dst_addr[..4].copy_from_slice(&[203, 0, 113, 5]);
        raw.timestamp_ns = 10 * S + 1_000;
        raw.sk_ptr = 0xc2c2;
        let events = connect_events(&raw, Some(&w), true);
        let Event::NetFlow(row) = &events[1] else {
            panic!("{events:?}");
        };
        assert_eq!(row.resolved_hostname.as_deref(), Some("c2.example"));
        // 400 s later: 256 other processes resolve, the cache prunes 4600
        for k in 0..256u64 {
            w.dns_cache.on_dns_query(
                5_000 + k as u32,
                format!("other{k}.example"),
                1,
                stub,
                400 * S + k * 1_000_000,
            );
        }
        assert_eq!(
            w.dns_cache
                .lookup_for_connect(4600, raw.timestamp_ns, row.proc_start_ns),
            None,
            "the cache dropped the process"
        );
        let snaps = crate::net::drain::due_snapshot_rows(
            &w.flow_tracker,
            &w.dns_cache,
            &w.lineage,
            &SnapshotPolicy::default(),
            410 * S,
        );
        assert_eq!(snaps.len(), 1, "{snaps:?}");
        assert_eq!(
            snaps[0].resolved_hostname.as_deref(),
            Some("c2.example"),
            "the snapshot of a flow open 400 s"
        );
    }

    /// Lab PR 246: a connect is announced to the flow tracker only once its
    /// `TcpConnect` and its connect-time row are on the bus, so the close
    /// the net drain holds for it follows both there. While the pump's
    /// claim is held a close waits; when the pump ends, none does.
    #[test]
    fn a_connect_is_announced_after_its_events_are_on_the_bus() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let tmp = tempfile::TempDir::new().unwrap();
        let w = wiring(AuthSessionTracker::new(tmp.path()));
        let claim = ConnectPumpClaim::new(&w.flow_tracker);
        let mut raw = TcpConnectRaw::zeroed();
        raw.pid = 4700;
        raw.family = nn_model::netaddr::AF_INET;
        raw.dst_port = 41147;
        raw.dst_addr[..4].copy_from_slice(&[127, 0, 0, 1]);
        raw.timestamp_ns = 20_000;
        raw.sk_ptr = 0xbeef;
        let corr = FlowTracker::corr_id(raw.timestamp_ns, raw.sk_ptr);
        assert!(!w.flow_tracker.lock().close_may_proceed(&corr));
        let (tx, mut rx) = crate::sensors::bus::channel();
        assert!(send_connects(&[raw], Some(&w), true, &tx, rt.handle()));
        assert!(matches!(
            rx.try_recv().map(|r| r.envelope.event),
            Some(Event::TcpConnect { pid: 4700, .. })
        ));
        assert!(matches!(
            rx.try_recv().map(|r| r.envelope.event),
            Some(Event::NetFlow(_))
        ));
        assert!(w.flow_tracker.lock().close_may_proceed(&corr));
        // Another connect, not sent: its close waits until the pump ends.
        let other = FlowTracker::corr_id(30_000, 0xbeef);
        assert!(!w.flow_tracker.lock().close_may_proceed(&other));
        drop(claim);
        assert!(w.flow_tracker.lock().close_may_proceed(&other));
        // A closed bus: not announced.
        drop(rx);
        raw.timestamp_ns = 40_000;
        assert!(!send_connects(&[raw], Some(&w), true, &tx, rt.handle()));
    }

    /// Lab PR 224 (CM-02 c): a record of the `socket_connect` deny is its
    /// refused row only — no `TcpConnect`, nothing pending — counted, with
    /// the socket's protocol.
    #[test]
    fn a_refused_connect_is_one_denied_row() {
        let tmp = tempfile::TempDir::new().unwrap();
        let w = wiring(AuthSessionTracker::new(tmp.path()));
        let mut raw = TcpConnectRaw::zeroed();
        raw.pid = 4600;
        raw.family = nn_model::netaddr::AF_INET;
        raw.flags = common::wire::tcp_connect_flags::DENIED;
        raw.proto = 17;
        raw.dst_port = 53;
        raw.dst_addr[..4].copy_from_slice(&[192, 0, 2, 7]);
        let events = connect_events(&raw, Some(&w), true);
        assert_eq!(events.len(), 1);
        let Event::NetFlow(row) = &events[0] else {
            panic!("{:?}", events[0]);
        };
        assert_eq!(row.phase, nn_model::telemetry::FlowPhase::Denied);
        assert_eq!(row.proto, 17);
        assert_eq!(w.flow_tracker.lock().pending_len(), 0);
    }

    /// External audit NETR-008: the connect row names the connecting
    /// process's image — the spawn cache first, `/proc` for a process with
    /// no exec event (a forked child) — where it used to be `None`.
    #[test]
    fn a_connect_names_the_connecting_image() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("4242");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink("/dev/shm/dropper", dir.join("exe")).unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        lineage.ingest_spawn(4300, 1, "/usr/bin/curl", 1);

        let mut raw = TcpConnectRaw::zeroed();
        raw.pid = 4242;
        raw.family = nn_model::netaddr::AF_INET;
        raw.dst_port = 8080;
        let info = tcp_connect_info_from_raw(&raw, &lineage);
        assert_eq!(info.exe.as_deref(), Some("/dev/shm/dropper"));

        raw.pid = 4300;
        let info = tcp_connect_info_from_raw(&raw, &lineage);
        assert_eq!(info.exe.as_deref(), Some("/usr/bin/curl"));

        raw.pid = 4301; // gone, never seen
        assert_eq!(tcp_connect_info_from_raw(&raw, &lineage).exe, None);
    }

    /// External audit NET-016: the connect carries the connecting
    /// process's start (here from `/proc`: at most the start it shows) for
    /// the DNS attribution at close; a process already gone carries 0.
    #[test]
    fn a_connect_carries_the_connecting_process_start() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("4242");
        std::fs::create_dir(&dir).unwrap();
        // starttime (field 22) far past any suspended time of the host
        let ticks: u64 = 1_000_000_000;
        std::fs::write(
            dir.join("stat"),
            format!("4242 (a b) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {ticks} 0 0\n"),
        )
        .unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        // SAFETY: sysconf has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let shown = ticks * (1_000_000_000 / hz);

        let mut raw = TcpConnectRaw::zeroed();
        raw.pid = 4242;
        raw.family = nn_model::netaddr::AF_INET;
        let start = tcp_connect_info_from_raw(&raw, &lineage).proc_start_ns;
        assert!(start > 0 && start <= shown, "{start} vs {shown}");

        raw.pid = 4301; // gone
        assert_eq!(tcp_connect_info_from_raw(&raw, &lineage).proc_start_ns, 0);
    }

    /// External audit SNS-014: the DNS pump read `/proc/<pid>/exe` when it
    /// drained the record, so a process that took the pid after the query
    /// named the sender — a forwarder's image there redirected the verdict
    /// off the real sender. A later process's image is not used: the
    /// sender is unnamed (a non-forwarder for the rule), and the flood
    /// record it carries says the same.
    #[test]
    fn exe_of_a_later_process_is_not_used() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("4242");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink("/usr/sbin/dnsmasq", dir.join("exe")).unwrap();
        let stat = |ticks: u64| {
            std::fs::write(
                dir.join("stat"),
                format!(
                    "4242 (dnsmasq) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {ticks} 0 0\n"
                ),
            )
            .unwrap()
        };
        // started far later than the query (field 22, in ticks)
        stat(1_000_000_000_000);
        let lineage = AuthSessionTracker::new(tmp.path());
        let mut raw = DnsQueryRaw::zeroed();
        raw.pid = 4242;
        raw.held = 3;
        raw.timestamp_ns = 5_000_000_000;
        let (event, flood) = dns_events(&raw, None, &lineage, None, None);
        assert!(
            matches!(event, Event::DnsQuery { exe: None, .. }),
            "{event:?}"
        );
        assert!(matches!(
            flood,
            Some(Event::DnsFlood {
                exe: None,
                held: 3,
                ..
            })
        ));
        // the process that holds the pid started before the query: its own
        stat(1);
        let (event, _) = dns_events(&raw, None, &lineage, None, None);
        let Event::DnsQuery { exe, .. } = event else {
            panic!()
        };
        assert_eq!(exe.as_deref(), Some("/usr/sbin/dnsmasq"));
        // gone
        std::fs::remove_dir_all(&dir).unwrap();
        let (event, _) = dns_events(&raw, None, &lineage, None, None);
        assert!(matches!(event, Event::DnsQuery { exe: None, .. }));
    }

    /// R14b: a query's name feeds the connect attribution only when the
    /// parse worker decoded it; a query the worker did not answer (an event
    /// with no name) leaves the cache as it was.
    #[test]
    fn a_query_without_a_decode_leaves_the_attribution_alone() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        let cache = DnsCache::default();
        let mut raw = DnsQueryRaw::zeroed();
        raw.pid = 4800;
        raw.timestamp_ns = 7_000;
        raw.family = 2;
        let name = b"\x03bar\x13northnarrow-e2etest\x07invalid\x00";
        raw.query_name[..name.len()].copy_from_slice(name);
        raw.qname_len = name.len() as u16;
        let (event, _) = dns_events(&raw, None, &lineage, Some(&cache), None);
        assert!(
            matches!(&event, Event::DnsQuery { query_name, qname_partial: true, .. } if query_name.is_empty()),
            "{event:?}"
        );
        assert_eq!(cache.lookup_for_connect(4800, 8_000, 0), None);
        let decoded =
            crate::worker::serve::answer(&nn_proto::ipc::Request::DnsNames(vec![name_request(
                &raw,
            )]));
        let nn_proto::ipc::Answer::DnsNames(mut v) = decoded else {
            panic!("{decoded:?}")
        };
        let d = v.remove(0);
        assert_eq!(d.name, "bar.northnarrow-e2etest.invalid");
        let _ = dns_events(&raw, Some(&d), &lineage, Some(&cache), None);
        assert_eq!(
            cache.lookup_for_connect(4800, 8_000, 0).as_deref(),
            Some("bar.northnarrow-e2etest.invalid")
        );
    }

    /// Lot 275 (NN-L-NET-028): a query's name, decoded, is an ask the
    /// resolved table binds the response to (a datagram's and an NSS
    /// lookup's alike); an undecoded one degrades the evidence (unknown for
    /// a while); a record carrying held queries makes its process's
    /// connects unknown.
    #[test]
    fn the_queries_feed_the_resolved_table() {
        use nn_model::telemetry::DnsResolution;
        const S: u64 = 1_000_000_000;
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        let c2: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let answer = |t: &crate::net::resolved::ResolvedTable, name: &str| {
            t.on_answer(&crate::net::resolved::Answer {
                pid: 1,
                ts_ns: 2 * S,
                qname: name,
                records: &[crate::net::resolved::Record::Addr {
                    name: name.into(),
                    ttl: 60,
                    addr: c2,
                }],
                // a system resolver's, whose names bind their askers
                complete: true,
                resolver: true,
            })
        };
        let decode = |raw: &DnsQueryRaw| -> nn_proto::ipc::QnameOut {
            use nn_proto::ipc::{Answer, Request};
            match crate::worker::serve::answer(&Request::DnsNames(vec![name_request(raw)])) {
                Answer::DnsNames(mut v) => v.remove(0),
                other => panic!("{other:?}"),
            }
        };
        // a datagram's query, decoded
        let mut raw = DnsQueryRaw::zeroed();
        raw.pid = 4800;
        raw.timestamp_ns = S;
        raw.family = 2;
        raw.flags = dns_flags::SKB;
        let name = b"\x02c2\x13northnarrow-e2etest\x07invalid\x00\x00\x01\x00\x01";
        raw.query_name[..name.len()].copy_from_slice(name);
        raw.qname_len = name.len() as u16;
        let t = crate::net::resolved::ResolvedTable::default();
        let d = decode(&raw);
        let _ = dns_events(&raw, Some(&d), &lineage, None, Some(&t));
        answer(&t, "c2.northnarrow-e2etest.invalid");
        assert_eq!(
            t.check(4800, 1, c2, 3 * S, Vec::new),
            DnsResolution::Lineage
        );
        // the same, not decoded: nothing bound, the evidence degraded
        let t = crate::net::resolved::ResolvedTable::default();
        let _ = dns_events(&raw, None, &lineage, None, Some(&t));
        answer(&t, "c2.northnarrow-e2etest.invalid");
        assert_eq!(
            t.check(4800, 1, c2, 3 * S, Vec::new),
            DnsResolution::Unknown
        );
        // an NSS lookup, decoded
        let mut nss = DnsQueryRaw::zeroed();
        nss.pid = 4700;
        nss.flags = dns_flags::NSS;
        nss.timestamp_ns = S;
        let text = b"c2.northnarrow-e2etest.invalid.";
        nss.query_name[..text.len()].copy_from_slice(text);
        nss.qname_len = text.len() as u16;
        let t = crate::net::resolved::ResolvedTable::default();
        let d = decode(&nss);
        let _ = nss_events(&nss, Some(&d), &lineage, None, Some(&t));
        answer(&t, "c2.northnarrow-e2etest.invalid");
        assert_eq!(
            t.check(4700, 1, c2, 3 * S, Vec::new),
            DnsResolution::Lineage
        );
        // ... not decoded: degraded
        let t = crate::net::resolved::ResolvedTable::default();
        let _ = nss_events(&nss, None, &lineage, None, Some(&t));
        assert_eq!(
            t.check(4700, 1, c2, 3 * S, Vec::new),
            DnsResolution::Unknown
        );
        // held queries carried by a decoded record (its name answered with
        // another address): the process unknown; without them, another
        // lineage's address
        let web: std::net::IpAddr = "198.51.100.1".parse().unwrap();
        let held_table = || {
            let t = crate::net::resolved::ResolvedTable::default();
            answer(&t, "other.example");
            t.on_answer(&crate::net::resolved::Answer {
                pid: 1,
                ts_ns: 2 * S,
                qname: "c2.northnarrow-e2etest.invalid",
                records: &[crate::net::resolved::Record::Addr {
                    name: "c2.northnarrow-e2etest.invalid".into(),
                    ttl: 60,
                    addr: web,
                }],
                complete: true,
                resolver: true,
            });
            t
        };
        let d = decode(&raw);
        let t = held_table();
        let _ = dns_events(&raw, Some(&d), &lineage, None, Some(&t));
        assert_eq!(
            t.check(4800, 1, c2, 3 * S, Vec::new),
            DnsResolution::OtherLineage
        );
        let t = held_table();
        let mut held = raw;
        held.held = 9;
        held.flags |= dns_flags::RATE_HELD;
        let _ = dns_events(&held, Some(&d), &lineage, None, Some(&t));
        assert_eq!(
            t.check(4800, 1, c2, 3 * S, Vec::new),
            DnsResolution::Unknown
        );
        assert_eq!(
            t.check(4801, 1, c2, 3 * S, Vec::new),
            DnsResolution::OtherLineage
        );
        // review of #495, D3: a user's held queries degrade every process
        for (q, pid) in [(&raw, 4801u32), (&nss, 4701)] {
            let t = held_table();
            let mut uheld = *q;
            uheld.held = 4;
            uheld.flags |= dns_flags::RATE_HELD | dns_flags::RATE_HELD_UID;
            if q.flags & dns_flags::NSS != 0 {
                let d = decode(&uheld);
                let _ = nss_events(&uheld, Some(&d), &lineage, None, Some(&t));
            } else {
                let d = decode(&uheld);
                let _ = dns_events(&uheld, Some(&d), &lineage, None, Some(&t));
            }
            assert_eq!(
                t.check(pid, 1, c2, 3 * S, Vec::new),
                DnsResolution::Unknown,
                "another process than the reporter"
            );
        }
        let d = decode(&nss);
        let t = held_table();
        let _ = nss_events(&nss, Some(&d), &lineage, None, Some(&t));
        assert_eq!(
            t.check(4700, 1, c2, 3 * S, Vec::new),
            DnsResolution::OtherLineage
        );
        let t = held_table();
        let mut nheld = nss;
        nheld.held = 2;
        nheld.flags |= dns_flags::RATE_HELD;
        let _ = nss_events(&nheld, Some(&d), &lineage, None, Some(&t));
        assert_eq!(
            t.check(4700, 1, c2, 3 * S, Vec::new),
            DnsResolution::Unknown
        );
    }

    /// Lab PR 229: a name asked through systemd-resolved's NSS module (no
    /// datagram: the Debian 13 shape) attributes the asking process's
    /// connect. It is no `Event::DnsQuery`, and the forwarder
    /// back-correlation does not count it; held queries still flag a flood.
    #[test]
    fn an_nss_lookup_feeds_the_attribution_only() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lineage = AuthSessionTracker::new(tmp.path());
        let cache = DnsCache::default();
        let mut raw = DnsQueryRaw::zeroed();
        raw.pid = 4700;
        raw.flags = dns_flags::NSS;
        raw.timestamp_ns = 7_000;
        let name = b"foo.northnarrow-e2etest.invalid.";
        raw.query_name[..name.len()].copy_from_slice(name);
        raw.qname_len = name.len() as u16;
        // R14b: the worker's decode of the text (its code, run here)
        let decoded = |raw: &DnsQueryRaw| -> nn_proto::ipc::QnameOut {
            use nn_proto::ipc::{Answer, Request};
            match crate::worker::serve::answer(&Request::DnsNames(vec![name_request(raw)])) {
                Answer::DnsNames(mut v) => v.remove(0),
                other => panic!("{other:?}"),
            }
        };
        // without a decode nothing feeds the cache
        assert!(nss_events(&raw, None, &lineage, Some(&cache), None).is_none());
        assert_eq!(cache.lookup_for_connect(4700, 8_000, 0), None);
        assert!(nss_events(&raw, Some(&decoded(&raw)), &lineage, Some(&cache), None).is_none());
        assert_eq!(
            cache.lookup_for_connect(4700, 8_000, 0).as_deref(),
            Some("foo.northnarrow-e2etest.invalid")
        );
        assert_eq!(
            cache.originator_for("foo.northnarrow-e2etest.invalid", 8_000, 2_000_000_000, 1),
            None,
            "not a query to a local stub"
        );
        raw.held = 5;
        raw.flags |= dns_flags::RATE_HELD;
        assert!(matches!(
            nss_events(&raw, None, &lineage, Some(&cache), None),
            Some(Event::DnsFlood {
                pid: 4700,
                held: 5,
                ..
            })
        ));
        // an empty name feeds nothing
        let mut empty = DnsQueryRaw::zeroed();
        empty.pid = 4701;
        empty.flags = dns_flags::NSS;
        assert!(nss_events(&empty, Some(&decoded(&empty)), &lineage, Some(&cache), None).is_none());
        assert_eq!(cache.lookup_for_connect(4701, 8_000, 0), None);
    }

    /// External audit SNS-015: every event ring of the eBPF object is
    /// process-local, `FS_PROTECT_EVENTS` included (it was pinned and
    /// reused before the BUG-024 fix, and comments here still said so).
    #[test]
    fn no_event_ring_is_pinned() {
        let src = std::path::Path::new(env!("NN_REPO_ROOT")).join("agent-ebpf/src");
        let mut rings = Vec::new();
        for entry in std::fs::read_dir(&src).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                !text.contains("RingBuf::pinned"),
                "{}: a pinned ring buffer",
                path.display()
            );
            for line in text.lines().map(str::trim) {
                if line.starts_with("//") || !line.contains(": RingBuf =") {
                    continue;
                }
                assert!(
                    line.contains("RingBuf::with_byte_size("),
                    "{}: {line}",
                    path.display()
                );
                let name = line
                    .split(": RingBuf")
                    .next()
                    .and_then(|l| l.split_whitespace().last())
                    .unwrap_or_default();
                rings.push(name.to_string());
            }
        }
        for ring in [
            "FS_PROTECT_EVENTS",
            "OPEN_SENSOR_EVENTS",
            "DNS_QUERY_EVENTS",
            "EVENTS",
            // lot 2.3a: the trusted-installer window's own ring
            WINDOW_RING,
        ] {
            assert!(
                rings.iter().any(|r| r == ring),
                "{ring} not found in {rings:?}"
            );
        }
        assert!(rings.iter().all(|r| r.ends_with("EVENTS")), "{rings:?}");
    }

    /// Lot 2.3a (named): the trusted-installer window's ring is taken by the
    /// object's own name for it and pumped, as a pump of the `fs_protect`
    /// source, into `Event::WindowRecord`s — read from the production code
    /// — and a record of it, as the kernel writes it, decodes to its event
    /// whole (a record of the wrong size does not).
    #[test]
    fn the_window_ring_is_pumped_into_window_records() {
        let text = include_str!("multiplexer.rs");
        let code = &text[..text.find("#[cfg(test)]").expect("the tests")];
        assert!(
            code.contains("let window_rb = take_ringbuf(&mut ebpf, WINDOW_RING)?;"),
            "the window ring is taken"
        );
        let pump = code
            .find("spawn_ring_pump::<WindowEventRaw>(")
            .expect("its pump");
        let args = &code[pump..pump + 200];
        assert!(
            args.contains("\"fs_protect\",") && args.contains("window_rb,"),
            "{args}"
        );
        // lot 2.8g (the review of #688, D): each record named on the pump,
        // by a namer of this object's window slot
        let step = &code[pump..pump + 400];
        assert!(
            step.contains("window_namer.name(&mut e);"),
            "the window pump names its records: {step}"
        );
        assert!(code.contains(
            "let window_namer = crate::anti_tamper::window_names::WindowNamer::of_object(&ebpf);"
        ));
        // the object declares it under that name
        let maps = std::fs::read_to_string(
            std::path::Path::new(env!("NN_REPO_ROOT")).join("agent-ebpf/src/window_maps.rs"),
        )
        .unwrap();
        assert!(
            maps.contains(&format!("pub static {WINDOW_RING}: RingBuf =")),
            "{WINDOW_RING} not in window_maps.rs"
        );
        // the contract says the source sends them
        assert!(
            crate::sensors::contract::source("fs_protect")
                .unwrap()
                .events
                .contains(&nn_core::contract::EventKind::WindowRecord)
        );
        // a record, as the ring hands it over
        let raw = WindowEventRaw {
            seq: 3,
            boot_ns: 11,
            generation: 2,
            start_ticks: 99,
            detail: common::window_tree::CLOSE_ROOT_EXIT,
            tgid: 4242,
            cpu: 1,
            kind: common::wire::WINDOW_EVENT_CLOSE,
            class: common::wire::DENIAL_WINDOW_NONE,
            operation: 0,
            _pad: 0,
            target_dev: 0,
        };
        let bytes = bytemuck::bytes_of(&raw);
        let decoded = bytemuck::try_from_bytes::<WindowEventRaw>(bytes).expect("decodes");
        let (e, carried) = no_carry(decoded, Event::from(decoded));
        assert!(carried.iter().all(Option::is_none));
        assert!(
            matches!(
                e,
                Event::WindowRecord {
                    tgid: 4242,
                    generation: 2,
                    kind: nn_model::WindowRecordKind::Close,
                    seq: 3,
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(bytemuck::try_from_bytes::<WindowEventRaw>(&bytes[..bytes.len() - 1]).is_err());
    }

    /// Lot 269 (R12b-1): the denials' ring is loaded at four times the
    /// size the object declares, a power of two of whole pages (a ring
    /// buffer's size must be), under the object's own name for it.
    #[test]
    fn the_denials_ring_is_loaded_four_times_the_object_s() {
        let src =
            std::path::Path::new(env!("NN_REPO_ROOT")).join("agent-ebpf/src/inode_protect.rs");
        let text = std::fs::read_to_string(&src).unwrap();
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.starts_with("//") && l.contains(&format!("{FS_PROTECT_RING}: RingBuf =")))
            .expect("the object's declaration of the denials' ring");
        let size = line
            .split("with_byte_size(")
            .nth(1)
            .and_then(|r| r.split(',').next())
            .expect("its byte size");
        let declared: u32 = size
            .split('*')
            .map(|f| f.trim().parse::<u32>().expect("a product of integers"))
            .product();
        assert_eq!(declared, 64 * 1024, "{line}");
        assert!(FS_PROTECT_RING_BYTES >= 4 * declared);
        assert!(FS_PROTECT_RING_BYTES.is_power_of_two());
        assert_eq!(FS_PROTECT_RING_BYTES % 4096, 0);
        let record = (std::mem::size_of::<FsProtectDenialRaw>() + 8) as u32;
        assert_eq!(FS_PROTECT_RING_BYTES / record, 4096);
    }

    /// Lot 269 (R12b-1): the loader is given that size before it loads the
    /// object, and the pump reads the ring by that name — read from the
    /// production code, before this file's tests.
    #[test]
    fn the_loader_sizes_the_denials_ring_before_the_load() {
        let text = include_str!("multiplexer.rs");
        let code = &text[..text.find("#[cfg(test)]").expect("the tests")];
        let sized = code
            .find("loader.map_max_entries(FS_PROTECT_RING, FS_PROTECT_RING_BYTES);")
            .expect("the loader sizes the denials' ring");
        let loaded = code.find(".load(EBPF_BYTES)").expect("the load");
        assert!(sized < loaded, "sized after the load");
        assert_eq!(code.matches(".load(EBPF_BYTES)").count(), 1);
        assert!(code.contains("take_ringbuf(&mut ebpf, FS_PROTECT_RING)?"));
        // review of #474: the verifier check loads it as the agent does
        let check = include_str!(concat!(
            env!("NN_REPO_ROOT"),
            "/crates/nn-linux/src/verifier_check.rs"
        ));
        let check = &check[..check.find("#[cfg(test)]").unwrap_or(check.len())];
        let sized = check
            .find("crate::sensors::multiplexer::FS_PROTECT_RING_BYTES")
            .expect("the verifier check sizes the denials' ring");
        assert!(sized < check.find(".load(bytes)").expect("its load"));
    }

    /// External audit SNS-012 (NN-AUD-355): the WARN for an unarmed
    /// `BTF_OFFSETS` says what the start does next, not only that the
    /// compiled-in offsets apply.
    #[test]
    fn the_unarmed_btf_warning_says_what_the_start_does() {
        let agent = btf_offsets_unarmed_warning(false, true);
        assert!(agent.contains("no vmlinux BTF") && agent.contains("start fails"));
        assert!(agent.contains("tcp_close fexit"));
        let no_net = btf_offsets_unarmed_warning(false, false);
        assert!(no_net.contains("attach_anti_tamper refuses"));
        assert!(no_net.contains("NN_ANTI_TAMPER_ALLOW_DEGRADED=1"));
        for net in [true, false] {
            let w = btf_offsets_unarmed_warning(true, net);
            assert!(w.contains("exists") && w.contains("compiled-in offsets"));
            assert!(!w.contains("start fails"));
        }
        for w in [agent, no_net] {
            assert!(w.starts_with("BTF_OFFSETS map NOT armed"));
        }
    }

    /// Lot 360 (F4b-1): the AppImage shapes of the pre-alpha's Phase 4b,
    /// from the connect pump to NN-L-NET-008's judgement. A program of a
    /// user's image (an AppImage's: its exec marked `USER_IMAGE` by the exec
    /// pump, served at its runtime's `/tmp/.mount_*`), its fork+exec child,
    /// its fork-only child (the Electron/Chromium zygote's shape: alive past
    /// 2 s, or closing its connection and exiting at once), and the same
    /// shapes of a binary staged in `/tmp` and of an untied FUSE mount's
    /// program. The connect carries the kernel's fork record of a process
    /// that executed nothing since its fork (lot 352).
    mod fork_only_connects {
        use super::*;
        use common::wire::exe::exe_flags::USER_IMAGE;
        use nn_core::decision::Rule;
        use nn_core::decision::rules::net::NnLNet008OutboundFromTmpExec;
        use nn_model::ResponseAction;
        use std::path::Path;

        const S: u64 = 1_000_000_000;
        /// the AppImage's program, at its runtime's mount
        const APP: &str = "/tmp/.mount_k360ab/usr/bin/app";
        /// a binary staged in `/tmp`
        const STAGED: &str = "/tmp/stage2";
        /// `/proc`'s start of a fork, far past any suspended time of the host
        const TICKS: u64 = 1_000_000_000;

        fn tick_ns() -> u64 {
            // SAFETY: sysconf has no preconditions.
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
            1_000_000_000 / hz
        }

        /// The fork's start as the kernel records it (`task->start_time`).
        fn fork_start() -> u64 {
            TICKS * tick_ns()
        }

        /// `pid`'s exec of `exe` (as the zygote's `/proc/self/exe`) at 1 s, in
        /// a process forked by `ppid` at 0.5 s, as user 1000: a user image's
        /// when `user_image`.
        fn exec(l: &AuthSessionTracker, pid: u32, ppid: u32, exe: &str, user_image: bool) {
            exec_at(l, (pid, ppid), exe, user_image, S);
        }

        /// [`exec`] at `ts` (an exec in place, after the process's first).
        fn exec_at(
            l: &AuthSessionTracker,
            (pid, ppid): (u32, u32),
            exe: &str,
            user_image: bool,
            ts: u64,
        ) {
            let flags = if user_image { USER_IMAGE } else { 0 };
            let mut e =
                nn_core::decision::rules::testutil::spawn_exe("exe", "/proc/self/exe", exe, flags);
            if let Event::ProcessSpawn {
                pid: p,
                ppid: pp,
                timestamp_ns,
                start_ns,
                ..
            } = &mut e
            {
                (*p, *pp, *timestamp_ns, *start_ns) = (pid, ppid, ts, S / 2);
            }
            assert!(l.ingest_spawn_event(&e));
        }

        /// `pid` running in the fixture's `/proc`: forked by `ppid` (at
        /// [`TICKS`]), still running `exe`, as user 1000.
        fn running(proc: &Path, pid: u32, ppid: u32, exe: &str) {
            let d = proc.join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::os::unix::fs::symlink(exe, d.join("exe")).unwrap();
            std::fs::write(
                d.join("stat"),
                format!(
                    "{pid} (exe) S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {TICKS} 0 0\n"
                ),
            )
            .unwrap();
            std::fs::write(
                d.join("status"),
                format!("Name:\texe\nPid:\t{pid}\nPPid:\t{ppid}\nUid:\t1000\t1000\t1000\t1000\n"),
            )
            .unwrap();
        }

        fn exited(proc: &Path, pid: u32) {
            std::fs::remove_dir_all(proc.join(pid.to_string())).unwrap();
        }

        /// The lab's process `pid` (exec'd at 1 s by [`exec`], started at
        /// 0.5 s) shown by the fixture's `/proc`, running `exe`.
        fn shown_since_exec(proc: &Path, pid: u32, ppid: u32, exe: &str) {
            running(proc, pid, ppid, exe);
            let ticks = (S / 2) / tick_ns();
            std::fs::write(
                proc.join(pid.to_string()).join("stat"),
                format!(
                    "{pid} (exe) S {ppid} {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {ticks} 0 0\n"
                ),
            )
            .unwrap();
        }

        /// `pid`'s connect to a listener of the guest's (10.0.2.15:8000) 2 s
        /// after the fork, with the kernel's fork record when `forker` is
        /// not 0 (the process executed nothing since `forker` forked it).
        fn connect(pid: u32, forker: u32) -> TcpConnectRaw {
            let mut raw = TcpConnectRaw::zeroed();
            raw.pid = pid;
            raw.uid = 1000;
            raw.family = nn_model::netaddr::AF_INET;
            raw.dst_port = 8000;
            raw.dst_addr[..4].copy_from_slice(&[10, 0, 2, 15]);
            raw.timestamp_ns = fork_start() + 2 * S;
            raw.sk_ptr = 0x3600_0000 + u64::from(pid);
            if forker != 0 {
                raw.fork_start = fork_start();
                raw.fork_ppid = forker;
                raw.fork_parent_start = S / 2;
                raw.fork_anchor = forker;
            }
            raw
        }

        /// The connect-time row the pump puts on the bus for `raw`.
        fn row(w: &ConnectWiring, raw: &TcpConnectRaw) -> nn_model::telemetry::NetFlowEvent {
            match connect_events(raw, Some(w), true).pop() {
                Some(Event::NetFlow(row)) => row,
                e => panic!("{e:?}"),
            }
        }

        /// NN-L-NET-008's action on `row`, `None`: no verdict.
        fn net_008(
            w: &ConnectWiring,
            row: &nn_model::telemetry::NetFlowEvent,
        ) -> Option<ResponseAction> {
            NnLNet008OutboundFromTmpExec::new(Some(w.lineage.clone()))
                .evaluate(&Event::NetFlow(row.clone()))
                .map(|v| v.action)
        }

        /// The lab's processes: the AppImage's program (4790) and its zygote
        /// (4800, `/proc/self/exe`), both of the image; the staged binary
        /// (4900); an untied FUSE mount's program (5000).
        fn lab() -> (tempfile::TempDir, ConnectWiring) {
            let proc = tempfile::TempDir::new().unwrap();
            let lineage = AuthSessionTracker::new(proc.path());
            exec(&lineage, 4790, 1, APP, true);
            exec(&lineage, 4800, 4790, APP, true);
            exec(&lineage, 4900, 1, STAGED, false);
            exec(&lineage, 5000, 1, APP, false);
            (proc, wiring(lineage))
        }

        #[test]
        fn an_appimage_s_main_process_connecting_draws_no_net_008() {
            let (_proc, w) = lab();
            let r = row(&w, &connect(4790, 0));
            assert_eq!(r.exe.as_deref(), Some(APP));
            assert_eq!(net_008(&w, &r), None);
        }

        #[test]
        fn an_appimage_s_fork_and_exec_child_draws_no_net_008() {
            let (_proc, w) = lab();
            exec(&w.lineage, 4802, 4800, APP, true);
            assert_eq!(net_008(&w, &row(&w, &connect(4802, 0))), None);
        }

        /// The zygote's child alive past 2 s: `/proc` shows it at the
        /// connect and in the judgement.
        #[test]
        fn an_appimage_s_fork_only_child_alive_past_2_s_draws_no_net_008() {
            let (proc, w) = lab();
            running(proc.path(), 4801, 4800, APP);
            let r = row(&w, &connect(4801, 4800));
            assert_eq!(r.exe.as_deref(), Some(APP));
            assert_eq!(net_008(&w, &r), None);
            // its open flow's snapshot (judged too) names the same image
            let policy = crate::net::flow_tracker::SnapshotPolicy::default();
            let snaps = crate::net::drain::due_snapshot_rows(
                &w.flow_tracker,
                &w.dns_cache,
                &w.lineage,
                &policy,
                r.start_ns + policy.interval_ns + policy.min_age_ns + S,
            );
            assert_eq!(snaps.len(), 1, "{snaps:?}");
            assert_eq!(snaps[0].exe.as_deref(), Some(APP));
            assert_eq!(net_008(&w, &snaps[0]), None, "the snapshot");
        }

        /// F4b-1: the zygote's child closes its connection and exits at
        /// once — `/proc` named it at the connect, it is gone by the
        /// judgement (rc3: NN-L-NET-008 High, "would have: KillProcess", on
        /// 5 kernels); or gone before the pump read it. Its image is its
        /// forker's, by the connect's fork record.
        #[test]
        fn an_appimage_s_fork_only_child_exiting_at_once_draws_no_net_008() {
            let (proc, w) = lab();
            running(proc.path(), 4803, 4800, APP);
            let r = row(&w, &connect(4803, 4800));
            exited(proc.path(), 4803);
            assert_eq!(r.exe.as_deref(), Some(APP));
            assert_eq!(net_008(&w, &r), None, "gone by the judgement");
            // gone before the pump read it
            let r = row(&w, &connect(4804, 4800));
            assert_eq!(r.exe.as_deref(), Some(APP), "its forker's image");
            assert_eq!(net_008(&w, &r), None, "gone before the pump");
        }

        /// The record's empty `exe` of F4b-1 is the network records' format
        /// (`exe` is an exec's only); a row whose image is empty is no path
        /// either: the lineage names it, or it is not known — counted, never
        /// judged by a staging path.
        #[test]
        fn a_row_with_an_empty_or_unreadable_image_is_named_or_not_known() {
            let (proc, w) = lab();
            running(proc.path(), 4803, 4800, APP);
            let mut r = row(&w, &connect(4803, 4800));
            exited(proc.path(), 4803);
            r.exe = Some(String::new());
            assert_eq!(net_008(&w, &r), None, "the image's fork");
            running(proc.path(), 4903, 4900, STAGED);
            let mut r = row(&w, &connect(4903, 4900));
            exited(proc.path(), 4903);
            r.exe = Some(String::new());
            assert_eq!(
                net_008(&w, &r),
                Some(ResponseAction::KillProcess),
                "an empty path hides no staged image"
            );
            // a process nothing names: no exec, no fork record, no `/proc`
            let rule = NnLNet008OutboundFromTmpExec::new(Some(w.lineage.clone()));
            let mut r = row(&w, &connect(5999, 0));
            assert_eq!(r.exe, None);
            assert!(rule.evaluate(&Event::NetFlow(r.clone())).is_none());
            r.exe = Some(String::new());
            assert!(rule.evaluate(&Event::NetFlow(r.clone())).is_none());
            assert_eq!(rule.images_not_known(), 2, "recorded as not known");
        }

        /// Not weakened: a binary staged in `/tmp`, its fork+exec child and
        /// its fork-only children (alive, exiting at once, gone before the
        /// pump) keep NN-L-NET-008's kill. Before, the child gone before
        /// the pump read it was not named, and drew nothing.
        #[test]
        fn a_staged_binary_and_its_fork_only_children_keep_net_008() {
            let (proc, w) = lab();
            let kill = Some(ResponseAction::KillProcess);
            assert_eq!(net_008(&w, &row(&w, &connect(4900, 0))), kill, "itself");
            exec(&w.lineage, 4902, 4900, STAGED, false);
            assert_eq!(net_008(&w, &row(&w, &connect(4902, 0))), kill, "fork+exec");
            running(proc.path(), 4901, 4900, STAGED);
            assert_eq!(net_008(&w, &row(&w, &connect(4901, 4900))), kill, "alive");
            running(proc.path(), 4903, 4900, STAGED);
            let r = row(&w, &connect(4903, 4900));
            exited(proc.path(), 4903);
            assert_eq!(net_008(&w, &r), kill, "exiting at once");
            let r = row(&w, &connect(4904, 4900));
            assert_eq!(r.exe.as_deref(), Some(STAGED));
            assert_eq!(net_008(&w, &r), kill, "gone before the pump");
        }

        /// Not weakened (#564): the program of an AppImage-like FUSE mount
        /// the exec pump did not tie (its image not held by its daemon, a
        /// writable mount, `squashfuse`) and its fork-only child stay
        /// judged; so does a fork whose row names another file than its
        /// forker's image (the review of #564, F7).
        #[test]
        fn an_untied_mount_s_fork_only_child_keeps_net_008() {
            let (proc, w) = lab();
            let kill = Some(ResponseAction::KillProcess);
            assert_eq!(net_008(&w, &row(&w, &connect(5000, 0))), kill);
            running(proc.path(), 5003, 5000, APP);
            let r = row(&w, &connect(5003, 5000));
            exited(proc.path(), 5003);
            assert_eq!(net_008(&w, &r), kill, "untied, exiting at once");
            assert_eq!(
                net_008(&w, &row(&w, &connect(5004, 5000))),
                kill,
                "untied, gone"
            );
            let mut r = row(&w, &connect(4805, 4800));
            r.exe = Some(STAGED.into());
            assert_eq!(net_008(&w, &r), kill, "another file than its forker's");
        }

        /// A fork of a fork-only process (a sandboxed zygote's renderer):
        /// the connect's record names its forker, which is read as it can
        /// be — while it runs, by `/proc` as before — and never as the
        /// anchor's image (the anchor may have executed since that fork).
        /// The forker gone, never recorded: not known, the row judged by its
        /// path (fail-closed; the exemption needs the mark).
        #[test]
        fn a_fork_of_a_fork_only_forker_is_its_forker_s_image_while_known() {
            let (proc, w) = lab();
            let kill = Some(ResponseAction::KillProcess);
            // the zygote (4800) forks 4810, which forks 4811
            running(proc.path(), 4810, 4800, APP);
            running(proc.path(), 4811, 4810, APP);
            let mut raw = connect(4811, 4810);
            raw.fork_anchor = 4800;
            assert_eq!(net_008(&w, &row(&w, &raw)), None, "its forker running");
            // its forker gone: the child named by `/proc` at the pump, gone
            // by the judgement — by its path; gone before the pump: not known
            exited(proc.path(), 4810);
            running(proc.path(), 4812, 4810, APP);
            raw.pid = 4812;
            raw.sk_ptr += 1;
            let r = row(&w, &raw);
            exited(proc.path(), 4812);
            assert_eq!(r.exe.as_deref(), Some(APP));
            assert_eq!(net_008(&w, &r), kill, "its forker gone");
            raw.pid = 4813;
            raw.sk_ptr += 1;
            let r = row(&w, &raw);
            assert_eq!(r.exe, None);
            assert_eq!(net_008(&w, &r), None, "nothing names it");
            // the staged binary's: judged both ways
            running(proc.path(), 4910, 4900, STAGED);
            let mut raw = connect(4911, 4910);
            raw.fork_anchor = 4900;
            running(proc.path(), 4911, 4910, STAGED);
            assert_eq!(net_008(&w, &row(&w, &raw)), kill);
        }

        /// The connect's record keeps the connecting process's uid (the
        /// kernel's): a user's fork of a package manager it ran itself is no
        /// root transaction (NN-L-NET-008's and the FIM rules' carve-out),
        /// root's is — the same record a write's teaching then refreshes.
        #[test]
        fn a_connect_s_fork_record_keeps_the_process_s_uid() {
            let (proc, w) = lab();
            for (pm, child, uid, who) in [
                (4960u32, 4961u32, 0u32, "root"),
                (4970, 4971, 1000, "a user"),
            ] {
                let mut e = nn_core::decision::rules::testutil::spawn_exe(
                    "dpkg",
                    "/usr/bin/dpkg",
                    "/usr/bin/dpkg",
                    0,
                );
                if let Event::ProcessSpawn {
                    pid,
                    uid: u,
                    timestamp_ns,
                    start_ns,
                    ..
                } = &mut e
                {
                    (*pid, *u, *timestamp_ns, *start_ns) = (pm, uid, S, S / 2);
                }
                assert!(w.lineage.ingest_spawn_event(&e));
                running(proc.path(), child, pm, "/usr/bin/dpkg");
                let mut raw = connect(child, pm);
                raw.uid = uid;
                let r = row(&w, &raw);
                let judged = nn_core::posture::lineage::AsOf::Judged(r.start_ns);
                assert_eq!(
                    w.lineage.in_package_transaction(child, judged),
                    uid == 0,
                    "{who}'s package manager"
                );
            }
        }

        /// The review of #568 (F1, case a): a shell (its exec read) executes
        /// a staged binary in place and forks; the fork connects before the
        /// event loop has read that exec. Named from `/proc` while it runs
        /// (`/proc` contradicts the record), or not at all when only its
        /// forker is shown — never as the shell, which would leave it
        /// unjudged: NN-L-NET-008 kills, alive or gone, the exec read before
        /// the judgement or not. Before, the row was the shell and NET-008
        /// gave no verdict.
        #[test]
        fn a_staged_binary_executed_in_place_before_its_fork_keeps_net_008() {
            let (proc, w) = lab();
            let kill = Some(ResponseAction::KillProcess);
            exec(&w.lineage, 4950, 1, "/usr/bin/bash", false);
            shown_since_exec(proc.path(), 4950, 1, STAGED);
            running(proc.path(), 4951, 4950, STAGED);
            let r = row(&w, &connect(4951, 4950));
            assert_eq!(r.exe.as_deref(), Some(STAGED), "the fork shown");
            assert_eq!(net_008(&w, &r), kill, "the exec not read");
            // the fork shown at the pump, gone by the judgement, the exec read
            running(proc.path(), 4952, 4950, STAGED);
            let r = row(&w, &connect(4952, 4950));
            exited(proc.path(), 4952);
            exec_at(&w.lineage, (4950, 1), STAGED, false, 3 * S / 2);
            assert_eq!(r.exe.as_deref(), Some(STAGED));
            assert_eq!(net_008(&w, &r), kill, "the exec read after the pump");
            // gone before the pump, its forker shown: named in the judgement
            exec(&w.lineage, 4960, 1, "/usr/bin/bash", false);
            shown_since_exec(proc.path(), 4960, 1, STAGED);
            let r = row(&w, &connect(4961, 4960));
            assert_eq!(r.exe, None, "not the shell");
            exec_at(&w.lineage, (4960, 1), STAGED, false, 3 * S / 2);
            assert_eq!(net_008(&w, &r), kill, "gone before the pump");
        }

        /// The review of #568 (F1, case b): a staged binary forks A (no
        /// exec), A forks C and exits; A's pid had held a process whose exec
        /// the cache keeps (curl, or an AppImage's program). The record names
        /// A's start, which is not that process's: C is named from `/proc`
        /// and NN-L-NET-008 kills — however long after the staged exec.
        /// Before, C was curl (no verdict) or took the AppImage's mark.
        #[test]
        fn a_reused_forker_pid_lends_its_earlier_holder_s_exec_to_no_fork() {
            let (proc, w) = lab();
            let kill = Some(ResponseAction::KillProcess);
            exec(&w.lineage, 4970, 1, "/usr/bin/curl", false);
            running(proc.path(), 4971, 1, STAGED);
            let mut raw = connect(4971, 4970);
            raw.fork_parent_start = fork_start() - S;
            raw.fork_anchor = 4900;
            let r = row(&w, &raw);
            assert_eq!(r.exe.as_deref(), Some(STAGED));
            assert_eq!(net_008(&w, &r), kill, "an earlier curl");
            // the earlier holder an AppImage's program: no mark lent
            exec(&w.lineage, 4975, 1, APP, true);
            running(proc.path(), 4976, 1, APP);
            let mut raw = connect(4976, 4975);
            raw.fork_parent_start = fork_start() - S;
            raw.fork_anchor = 4900;
            let r = row(&w, &raw);
            exited(proc.path(), 4976);
            assert_eq!(net_008(&w, &r), kill, "an earlier AppImage program");
        }

        /// The review of #568 (F2): a staged binary's fork-only child takes a
        /// pid whose earlier holder ran curl (still cached), connects and
        /// exits before the pump reads it. The connect's record (a fork after
        /// that process started) names it: the staged image, NN-L-NET-008
        /// kills. Before (main too), the row was curl.
        #[test]
        fn a_fork_on_a_reused_pid_is_not_named_by_its_earlier_holder_s_exec() {
            let (_proc, w) = lab();
            exec(&w.lineage, 4980, 1, "/usr/bin/curl", false);
            let r = row(&w, &connect(4980, 4900));
            assert_eq!(r.exe.as_deref(), Some(STAGED));
            assert_eq!(net_008(&w, &r), Some(ResponseAction::KillProcess));
        }

        /// The AppImage forms with the zygote shown by `/proc` (its start the
        /// record's forker's): its fork-only child, gone before the pump or
        /// at once, is its image's (no NN-L-NET-008); one whose program name
        /// the walk cut (31 bytes or more) too, named as its exec was.
        #[test]
        fn an_appimage_s_fork_only_child_with_its_zygote_shown_draws_no_net_008() {
            let (proc, w) = lab();
            shown_since_exec(proc.path(), 4800, 4790, APP);
            let r = row(&w, &connect(4807, 4800));
            assert_eq!(r.exe.as_deref(), Some(APP), "gone before the pump");
            assert_eq!(net_008(&w, &r), None);
            running(proc.path(), 4808, 4800, APP);
            let r = row(&w, &connect(4808, 4800));
            exited(proc.path(), 4808);
            assert_eq!(r.exe.as_deref(), Some(APP));
            assert_eq!(net_008(&w, &r), None, "gone at once");
            let long = "an-electron-program-name-of-31-bytes-or-more";
            let cut = format!("/tmp/.mount_k360ab/usr/lib/{}…", &long[..31]);
            exec(&w.lineage, 4820, 4790, &cut, true);
            running(
                proc.path(),
                4821,
                4820,
                &format!("/tmp/.mount_k360ab/usr/lib/{long}"),
            );
            let r = row(&w, &connect(4821, 4820));
            assert_eq!(r.exe.as_deref(), Some(cut.as_str()));
            assert_eq!(net_008(&w, &r), None, "a cut program name");
        }

        /// A fork-only child connects, then executes: judged before or after
        /// that exec is read, its connect is its forker's image (the image's
        /// mark kept), not "not known" and not the later program.
        #[test]
        fn a_fork_only_child_executing_after_its_connect_is_its_forker_s_at_the_connect() {
            let (_proc, w) = lab();
            let r = row(&w, &connect(4806, 4800));
            let mut later =
                nn_core::decision::rules::testutil::spawn_exe("sh", "/bin/sh", "/usr/bin/dash", 0);
            if let Event::ProcessSpawn {
                pid,
                ppid,
                timestamp_ns,
                start_ns,
                ..
            } = &mut later
            {
                (*pid, *ppid, *timestamp_ns, *start_ns) =
                    (4806, 4800, fork_start() + 3 * S, fork_start());
            }
            assert!(w.lineage.ingest_spawn_event(&later));
            assert_eq!(r.exe.as_deref(), Some(APP));
            assert_eq!(net_008(&w, &r), None);
            let mut no_row = r.clone();
            no_row.exe = None;
            assert_eq!(net_008(&w, &no_row), None, "named by the lineage");
            // the staged binary's: judged on its image, not on the later one
            let r = row(&w, &connect(4906, 4900));
            if let Event::ProcessSpawn { pid, ppid, .. } = &mut later {
                (*pid, *ppid) = (4906, 4900);
            }
            assert!(w.lineage.ingest_spawn_event(&later));
            let mut no_row = r.clone();
            no_row.exe = None;
            assert_eq!(net_008(&w, &no_row), Some(ResponseAction::KillProcess));
        }
    }
}
