//! Userland half of the Tappa 7 anti-tamper kernel hooks.
//!
//! The kernel-side `task_kill` and `ptrace_access_check` LSM programs
//! (in `agent-ebpf/src/`) consult the [`PROTECTED_PIDS`] hash map and
//! return `-EPERM` to any caller — including `root` — whose target
//! `tgid` is present. This module is the userland half: at agent
//! startup it registers the agent's PID (and in Tappa 7 task 6 also
//! the watchdog's PID) into that map and attaches both LSM programs.
//!
//! ## Design notes
//!
//! - All LSM programs and anti-tamper maps (`PROTECTED_PIDS`,
//!   `KILL_GRANT`, `PTRACE_OVERRIDE`, `PROTECTED_INODES`,
//!   `FS_GRANT`, `FS_PROTECT_EVENTS`) live in the same
//!   eBPF object as the sensors. Loading that object twice would
//!   create two independent kernel copies of `PROTECTED_PIDS`, only
//!   one of which the in-kernel hooks would read, so attaching
//!   happens on the same [`Ebpf`] instance owned by
//!   [`SensorMultiplexer`].
//! - Per-hook failures are logged at WARN and tolerated. The hooks
//!   require `CONFIG_BPF_LSM=y` plus `bpf` in the kernel's runtime
//!   `lsm=` chain (see `docs/operator/KERNEL_COMPATIBILITY.md`); on a machine that
//!   doesn't have those, the agent still has to run with sensors
//!   active so we don't hard-fail.
//! - The map write happens *before* the attach calls so any time
//!   window in which the hook fires sees the protected set already
//!   populated.
//! - Stale-entry eviction: before registering new PIDs we walk the
//!   existing map and remove entries whose PID either no longer
//!   exists or whose `/proc/<pid>/comm` doesn't match the expected
//!   process name. This matters once eBPF programs and maps get
//!   pinned to bpffs (Tappa 7 task 6 commit #2) — a pinned map
//!   carries the dead agent's PID across the death/respawn gap,
//!   and an attacker who lands a process at the recycled PID
//!   would inherit LSM protection. Eviction closes that window
//!   on agent startup; the watchdog's `bpf_map_delete_elem` on
//!   SIGCHLD closes it during the death itself.

pub mod admin_auth;
pub mod bootstrap;
pub mod bpf_defense;
/// BUG-036: boot-time revalidation of the compiled-in kernel struct
/// offsets against the running kernel's BTF (refuse-to-start on drift).
pub mod btf_revalidate;
/// The review of #685 (lot 2.8e, F2, F3): the census of the frozen code at
/// a tree grant.
pub mod census;
/// Lot 273: the protected units' cgroups (kill, freeze, moves).
pub mod cgroup_guard;
/// R07 shim (lab PR 247; plan §4.1 rule 2, removed in R17): the COMBAT
/// carve-out's list is nn-core's.
pub use nn_core::anti_tamper::combat_allow;
/// Lab PR 215: the deny hooks' fail-open counters (`DENY_FAIL_OPEN`).
pub mod fail_open;
pub mod filesystem;
/// Lot 2.4b: the signed handover manifest (an upgrade with no gap).
pub mod handover;
pub mod mount_guard;
pub mod network_isolate;
/// The fix round of #654 (decision 3): no window opens in the middle of
/// another process's package transaction.
pub mod package_lock;
/// Lot 359 (the re-check 3 of #567, N4): the lock of the pin directory.
pub mod pin_lock;
/// Lot 2.2 (the review of #644): the preloaded libraries in the role
/// processes, the census of the cgroup BPF programs on the agent's cgroups.
pub mod role_watch;
/// Lot 2.4b: an upgrade's staged successors (the handover).
pub mod successor;
/// FIM-009 self-upgrade (§15.1): userland arming path for the
/// trusted-installer FS-pin override (fills the `FS_GRANT`
/// stub the recon flagged).
pub mod trusted_installer;
/// Lot 2.8g (the review of #688, D): an outsider's refused change of a
/// file in the window's ring named for its reader — the frozen place, the
/// window's root — by the window ring's pump.
pub mod window_names;
/// Lot 2.3a: the programs of the trusted-installer window per process tree
/// and what a tree window needs of the kernel.
pub mod window_tree;

/// Test-only mint of an [`network_isolate::UnlockToken`] for unit
/// tests that exercise code paths consuming the capability (e.g.
/// `posture::admin_release_combat_with_token`). The production
/// capability invariant is unaffected — this helper is only
/// compiled under `cfg(test)`. R09a (lab PR 253): and under this crate's
/// `test-util`, for the agent's tests (its posture's and its admin
/// socket's), which enable it as a dev-dependency only: no build of the
/// binaries has it.
#[cfg(any(test, feature = "test-util"))]
pub fn _test_mint_unlock_token() -> network_isolate::UnlockToken {
    network_isolate::mint_unlock_token()
}

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use aya::{
    Ebpf,
    maps::{Array as AyaArray, MapData},
};
use common::wire::{FsGrant, InodeKey, KillGrant};
use rand::Rng;
use tracing::{debug, error, info, warn};

// ISSUE_002: bpffs root / pin / LSM-attach primitives were
// extracted from this module into the `antitamper-bpf` workspace
// crate so the forthcoming watchdog binary can consume them
// without pulling the rest of `agent`. Re-exported here so
// every pre-extraction caller (sensors/multiplexer.rs,
// filesystem.rs, main.rs, tests) keeps compiling byte-identically.
// External audit EBPF-020 (NN-AUD-271): `attach_lsm` — reuse of any pinned
// link without an identity check — and `fresh_attach_and_pin`, its only
// user, are gone; `reattach_fresh` is the one pinned LSM attach.
pub use antitamper_bpf::{
    DEFAULT_BPFFS_ROOT, PROTECTED_OBSERVERS_MAP_NAME, PROTECTED_PIDS_MAP_NAME, attach_transient,
    lsm_pin_paths, pin_root_refusal, prepare_pin_root, purge_stale_pin, read_proc_comm,
    read_self_comm, reattach_fresh,
};

// Watchdog W1: PROTECTED_PIDS userspace manipulation now goes
// through the typed handle in `antitamper-bpf` so both the agent
// (in-process, has the `Ebpf`) and the future watchdog binary
// (cross-process, opens by bpffs path) use the same code path.
use antitamper_bpf::{ProtectedObserversHandle, ProtectedPidsHandle};

/// Watchdog W6: TASK_COMM_LEN-truncated comm of the watchdog
/// binary. The watchdog's W2 boot sequence calls
/// `prctl(PR_SET_NAME, "northnarrow-wat")` (15 chars + NUL fits
/// the kernel's 16-byte field exactly), so this is the literal
/// string `/proc/<watchdog_pid>/comm` produces.
///
/// Adding this to `attach()`'s `allowed_comms` set means
/// `evict_stale_pids` will NOT evict the watchdog's
/// `PROTECTED_PIDS` entry on the agent's next restart —
/// preserves the LSM kill/ptrace protection for the watchdog
/// across the agent death→respawn gap (per design §7.1).
pub const WATCHDOG_COMM: &str = "northnarrow-wat";

/// Watchdog W6: best-effort read of the watchdog's PID file.
/// Returns `Some(pid)` when the file exists AND parses as a
/// `u32`; returns `None` for every failure mode (file absent,
/// permission denied, garbage content, empty) AFTER logging.
/// Failure is NEVER propagated — a deployment that hasn't yet
/// rolled out the watchdog binary must boot the agent
/// unchanged (per design §7.1 "the agent runs without a
/// watchdog before W6 lands").
///
/// Trims a single trailing newline (the watchdog's atomic
/// pidfile writer emits `<pid>\n`); rejects multi-line content
/// because the canonical writer never produces such bytes.
pub fn read_watchdog_pid_optional(path: &Path) -> Option<u32> {
    let raw = match antitamper_bpf::kernel_roots::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            info!(
                target: "anti_tamper.watchdog_pid",
                path = %path.display(),
                "no watchdog pidfile present — agent boots without watchdog co-protection"
            );
            return None;
        }
        Err(e) => {
            warn!(
                target: "anti_tamper.watchdog_pid",
                error = %e,
                path = %path.display(),
                "watchdog pidfile read failed — falling back to agent-only protection"
            );
            return None;
        }
    };
    let trimmed = raw.trim();
    match trimmed.parse::<u32>() {
        Ok(pid) => {
            info!(
                target: "anti_tamper.watchdog_pid",
                path = %path.display(),
                watchdog_pid = pid,
                "watchdog pidfile present — co-registering watchdog PID in PROTECTED_PIDS"
            );
            Some(pid)
        }
        Err(e) => {
            warn!(
                target: "anti_tamper.watchdog_pid",
                error = %e,
                path = %path.display(),
                content = %trimmed,
                "watchdog pidfile content is not a valid u32 — falling back to agent-only"
            );
            None
        }
    }
}

// The override maps (`FS_GRANT`, `PTRACE_OVERRIDE`) and
// `KILL_GRANT` are pinned by name, so slot 0 survives an agent restart:
// [`arm_session`] rolls a fresh per-boot `AGENT_SESSION` nonce, and every
// slot is zeroed at boot and only honoured by the hooks while it carries
// that nonce.

/// Map names mirroring the `#[map] pub static …` declarations in
/// `agent-ebpf/src/task_kill.rs` (aya looks maps up by string).
/// External audit EBPF-001: `KILL_GRANT` replaces BUG-010's
/// `KILL_OVERRIDE`, which was armed at boot for the agent's whole life.
pub(crate) const KILL_GRANT_MAP_NAME: &str = "KILL_GRANT";
pub(crate) const SHUTDOWN_EXE_MAP_NAME: &str = "SHUTDOWN_EXE";
pub(crate) const AGENT_SESSION_MAP_NAME: &str = "AGENT_SESSION";
/// FIM-009 self-upgrade (§15.1): the trusted-installer FS-pin grant map
/// (mirrors `#[map] pub static FS_GRANT` in
/// `agent-ebpf/src/inode_protect.rs`; external audit ATP-003 — it carries
/// the deadline). Boot-zeroed + pinned by-name in
/// [`boot_zero_fs_grant`]; armed/disarmed cross-task by
/// [`trusted_installer::TrustedInstallerOverride`] via its bpffs path.
pub(crate) const FS_GRANT_MAP_NAME: &str = "FS_GRANT";
/// External audit EBPF-003: the ptrace override map (mirrors `#[map] pub
/// static PTRACE_OVERRIDE` in `agent-ebpf/src/ptrace_check.rs`). Boot-zeroed
/// and pinned like [`FS_GRANT_MAP_NAME`].
const PTRACE_OVERRIDE_MAP_NAME: &str = "PTRACE_OVERRIDE";

/// Names mirroring `#[lsm(hook = "…")]` declarations in
/// `agent-ebpf/src/{task_kill,ptrace_check}.rs`. Kept here as
/// constants because aya looks them up by string at runtime. The
/// map-name constant lives in `antitamper-bpf::PROTECTED_PIDS_MAP_NAME`
/// (Watchdog W1) since both agent and watchdog reference it; these
/// hook/program names stay agent-side because only the agent
/// loads the LSM hooks.
const TASK_KILL_PROGRAM: &str = "task_kill";
pub(crate) const TASK_KILL_HOOK: &str = "task_kill";
const PTRACE_PROGRAM: &str = "ptrace_access_check";
/// The re-check 2 of #567 (point 2): the packaged journald's images and
/// its unit's cgroup (`nn_linux::journald_identity`).
const PTRACE_READ_QUIET_MAP_NAME: &str = "PTRACE_READ_QUIET";
pub(crate) const PTRACE_HOOK: &str = "ptrace_access_check";

/// Populate `PROTECTED_PIDS` and attach the two Tappa 7 LSM hooks.
///
/// A failure populating the map is fatal: the hooks would otherwise
/// fail open and we'd silently lose anti-tamper. Failure attaching
/// either LSM hook is logged and tolerated so the agent can still
/// run on kernels without BPF-LSM in the boot `lsm=` chain.
///
/// `pids` is a slice so callers can register multiple PIDs in one
/// call (Tappa 7 task 6: agent + watchdog). Stale entries from a
/// prior pinned-map load are evicted first — every entry whose PID
/// is dead or does not run one of `own` ([`OwnExes`]) is removed before
/// `pids` is inserted.
///
/// Wave 4 restructure, R11b (lab PR 262): `_verified`, the proof that every
/// integrity check of the start passed ([`crate::boot::IntegrityVerified`]):
/// the pins and the deny hooks' attach take it, as the load does.
pub fn attach(
    verified: &crate::boot::IntegrityVerified,
    ebpf: &mut Ebpf,
    bpf_guard: &bpf_defense::BpfGuard,
    pids: &[u32],
    own: &OwnExes,
) -> Result<AttachReport> {
    let mut report = AttachReport::default();
    attach_reporting(verified, ebpf, bpf_guard, pids, own, &mut report)?;
    Ok(report)
}

/// [`attach`], what it found going to `report` (R11c, lab PR 264: it went
/// to process-wide statics the later phases read).
fn attach_reporting(
    _verified: &crate::boot::IntegrityVerified,
    ebpf: &mut Ebpf,
    bpf_guard: &bpf_defense::BpfGuard,
    pids: &[u32],
    own: &OwnExes,
    report: &mut AttachReport,
) -> Result<()> {
    // The agent first: the scan below reads `/proc/<pid>/exe` of protected
    // processes, which the previous agent's pinned ptrace_access_check
    // hook allows only to a protected caller. Unregistered, the agent
    // would read nothing and evict the live watchdog.
    register_protected_pids(ebpf, &[std::process::id()])
        .context("registering the agent in PROTECTED_PIDS before the stale scan")?;
    match evict_stale_pids(ebpf, &own.keep()) {
        Ok(0) => {}
        Ok(n) => info!(
            evicted = n,
            "anti-tamper: stale PIDs evicted from PROTECTED_PIDS"
        ),
        Err(e) => warn!(
            error = %e,
            "anti-tamper: stale-PID eviction failed, continuing (any leftover entries \
             will be overwritten by the registration step)"
        ),
    }
    register_protected_pids(ebpf, pids).context("populating PROTECTED_PIDS before LSM attach")?;
    info!(
        pids = ?pids,
        map = PROTECTED_PIDS_MAP_NAME,
        "anti-tamper: PIDs registered with kernel"
    );

    // PHASE_D_001: pin PROTECTED_PIDS by name to bpffs. The eBPF
    // source declares `HashMap::pinned(16, 0)` and the loader
    // calls `default_map_pin_directory(root)` (aya 0.13's
    // `map_pin_path(root)`), which is documented to handle
    // by-name pinning automatically — empirically on aya 0.13.1 +
    // kernel 6.8 it does not, leaving the watchdog's
    // `ProtectedPidsHandle::open(bpffs_root)` unable to find the
    // map. Explicit pin here closes the gap. purge_stale_pin +
    // pin: a leftover pin from a prior wedged boot may point at a
    // dead kernel map, so we always re-pin against the live map
    // this boot loaded.
    if let Some(root) = prepare_pin_root() {
        let map_pin_path = root.join(PROTECTED_PIDS_MAP_NAME);
        purge_stale_pin(&map_pin_path);
        ebpf.map_mut(PROTECTED_PIDS_MAP_NAME)
            .ok_or_else(|| {
                anyhow::anyhow!("map {PROTECTED_PIDS_MAP_NAME} missing from eBPF object")
            })?
            .pin(&map_pin_path)
            .with_context(|| {
                format!(
                    "pinning {PROTECTED_PIDS_MAP_NAME} to {}",
                    map_pin_path.display()
                )
            })?;
        info!(
            map = PROTECTED_PIDS_MAP_NAME,
            map_pin = %map_pin_path.display(),
            "anti-tamper: PROTECTED_PIDS pinned by-name to bpffs (PHASE_D_001)"
        );

        // BUG-011 (PHASE 15.1): pin PROTECTED_OBSERVERS by-name to
        // bpffs alongside PROTECTED_PIDS. The watchdog never reads
        // this map (it's a CONSUMER of the carve-out, not a writer),
        // so the pin is for survival-across-agent-restart only — the
        // ptrace_access_check hook needs a stable kernel object on
        // every boot. purge_stale_pin handles the leftover-pin case
        // (a prior wedged boot may have pointed at a dead map).
        let obs_pin_path = root.join(PROTECTED_OBSERVERS_MAP_NAME);
        purge_stale_pin(&obs_pin_path);
        ebpf.map_mut(PROTECTED_OBSERVERS_MAP_NAME)
            .ok_or_else(|| {
                anyhow::anyhow!("map {PROTECTED_OBSERVERS_MAP_NAME} missing from eBPF object")
            })?
            .pin(&obs_pin_path)
            .with_context(|| {
                format!(
                    "pinning {PROTECTED_OBSERVERS_MAP_NAME} to {}",
                    obs_pin_path.display()
                )
            })?;
        info!(
            map = PROTECTED_OBSERVERS_MAP_NAME,
            map_pin = %obs_pin_path.display(),
            "anti-tamper: PROTECTED_OBSERVERS pinned by-name to bpffs (BUG-011)"
        );

        // BUG-011: evict any leftover observer PIDs from prior boots.
        // A pinned map survives agent restart; without eviction a
        // recycled PID belonging to some other binary would inherit
        // observer rights. We re-verify each PID's
        // /proc/<pid>/exe against the watchdog binary on the agent's
        // refresh-timer tick (separate task in main.rs) but the
        // boot-time scrub closes the window before the first tick.
        if let Err(e) = evict_stale_observers(ebpf) {
            warn!(
                error = %e,
                "anti-tamper: stale PROTECTED_OBSERVERS eviction failed, continuing \
                 (refresh timer will catch up)"
            );
        }
    }

    // Roll this boot's session nonce, zero `KILL_GRANT` and record
    // `systemd-shutdown`'s identity BEFORE the hooks attach (pinned, so a
    // restarted agent's hooks read them too). External audit EBPF-001:
    // PID 1 no longer gets a carve-out for the agent's whole life — only
    // a grant for a signed trusted-installer window, or the final stage
    // of a shutdown.
    if let Err(e) = arm_session(ebpf) {
        warn!(
            error = %e,
            "anti-tamper: session nonce / KILL_GRANT / SHUTDOWN_EXE setup FAILED — \
             overrides and grants stay dormant this boot (systemctl stop is refused \
             even inside a trusted-installer window)"
        );
    }

    // FIM-009 self-upgrade (§15.1): boot-zero + pin FS_GRANT AFTER
    // arm_session (which rolls AGENT_SESSION) so the window starts closed
    // this boot and the kernel's session compare in
    // inode_protect::override_active has a fresh nonce to anchor against.
    if let Err(e) = boot_zero_fs_grant(ebpf) {
        warn!(
            error = %e,
            "anti-tamper: FS_GRANT boot-zero/pin FAILED — the trusted-installer window may \
             carry a stale grant this boot (FIM-009 §15.1; the kernel's session compare and \
             deadline still bound it)"
        );
    }
    // External audit EBPF-003: the same for the ptrace override. It was
    // never written nor zeroed, and the hook accepted any non-zero value:
    // one write to the pinned map lifted the ptrace protection for every
    // later agent until a reboot. A failure counts as a deny shortfall.
    let ptrace_override_zeroed = boot_zero_override(ebpf, PTRACE_OVERRIDE_MAP_NAME);
    if let Err(e) = &ptrace_override_zeroed {
        warn!(
            error = %e,
            "anti-tamper: PTRACE_OVERRIDE boot-zero/pin FAILED (the kernel's session-nonce \
             compare still keeps a stale value inert)"
        );
    }

    // `antitamper_bpf::kernel_roots::vmlinux_btf()` reads `/sys/kernel/btf/vmlinux`. The Lsm
    // loader resolves `bpf_lsm_<hook>` against it to set the
    // `attach_btf_id` the kernel expects, so without it no deny hook can
    // attach. Review 53: that is the same state as every deny hook
    // failing, so it goes through the same fail-closed decision — it used
    // to be a WARN and an early `Ok`, and only the net sensor's own BTF
    // load kept such an agent from running (a tmpfs over /sys/kernel/btf
    // before a restart is enough to hide the file).
    let btf = match antitamper_bpf::kernel_roots::vmlinux_btf() {
        Ok(b) => b,
        Err(e) => {
            let infra = [format!(
                "vmlinux BTF unavailable ({e:#}) — no LSM hook can attach: kernel built \
                 without CONFIG_DEBUG_INFO_BTF, or /sys/kernel/btf hidden"
            )];
            report.deny = Some(DenyReport {
                expected: LSM_DENY_HOOKS_EXPECTED,
                attached: 0,
                missing: infra.to_vec(),
                observe_missing: Vec::new(),
            });
            return deny_shortfall(LSM_DENY_HOOKS_EXPECTED, 0, &[], &infra, report);
        }
    };

    // Commit #2b: the bpffs root that holds the prog/link pins. Same
    // root the multiplexer handed to `default_map_pin_directory`; `prepare_pin_root`
    // is idempotent (dir already created) and silent on the happy
    // path, so re-deriving it here keeps the change inside
    // `anti_tamper/` without threading a new param through the
    // multiplexer. `None` (no bpffs) ⇒ transient attach, no
    // persistence — `reattach_fresh` handles the degrade + log.
    let pin_root = prepare_pin_root();

    // On success `reattach_fresh` logs the disposition (re-attached fresh,
    // prior pin purged) itself — the call sites only escalate the
    // *failure* case with its operator-facing severity.
    // Audit `ebpf-lsm-1`: every deny-hook attach failure used to be a
    // lone WARN while the agent kept reporting healthy. Collect them all,
    // emit ONE aggregate health line, and fail closed by default.
    // External audit ATP-016 (NN-AUD-264): a missing hook and a failed step
    // that is not a hook are kept apart, so the line counts hooks.
    let mut deny = DenyHealth::default();
    if let Err(e) = ptrace_override_zeroed {
        deny.infra_failure("ptrace_override_boot_zero", format!("{e:#}"));
    }
    // External audit ATP-007 (NN-AUD-260): a pin root that is a symbolic
    // link is not used (`prepare_pin_root` returned `None` without touching
    // its target): every hook below attaches without a pin, and the start
    // is refused.
    if let Some(why) = pin_root_refusal() {
        deny.infra_failure("bpffs pin root", why);
    }

    // Review 62: task_kill and ptrace_access_check emit their denials on
    // the FS_PROTECT_EVENTS ring (`inode_protect::emit_task_denial`), so
    // they are attached fresh every boot like the FS deny hooks (BUG-024).
    // Reusing the prior boot's pinned link kept the prior program bound
    // to the prior ring: after any agent restart, kill and ptrace attempts
    // on the agent were still denied but left no evidence.
    if let Err(e) = reattach_fresh(ebpf, TASK_KILL_PROGRAM, TASK_KILL_HOOK, &btf, pin_root) {
        warn!(
            program = TASK_KILL_PROGRAM,
            hook = TASK_KILL_HOOK,
            error = %e,
            "anti-tamper: LSM hook attach FAILED — agent killable by root"
        );
        deny.missing_hook(TASK_KILL_PROGRAM, format!("{e:#}"));
    }

    // The re-check 2 of #567 (point 2): the packaged journald's identity,
    // whose refused reads of the agent are not recorded (they stay refused);
    // read again every 10 s (`journald_identity::refresh`). Fix round 3: in
    // the kernel before the hook attaches — installed after it, the lab's
    // 6.8 round recorded one read of journald's, made in between (journald
    // reads the agent's image for the attach's own log lines).
    // Lot 2.4b: the map of an upgrade's staged successors, held for the
    // window's member request (its id recorded at the load: the guard
    // refuses a foreign write handle on it)
    match ebpf
        .take_map(successor::SUCCESSOR_MAP_NAME)
        .ok_or_else(|| {
            anyhow!(
                "map {} missing from eBPF object",
                successor::SUCCESSOR_MAP_NAME
            )
        })
        .and_then(|m| {
            aya::maps::HashMap::try_from(m)
                .with_context(|| format!("{} is not a HashMap", successor::SUCCESSOR_MAP_NAME))
        }) {
        Ok(map) => successor::install_kernel_map(map),
        Err(e) => warn!(
            error = format!("{e:#}"),
            "anti-tamper: an upgrade cannot hand over to its successor (its staged binaries \
             cannot be named to the hooks): the upgrade drops the hooks first"
        ),
    }
    match ebpf
        .take_map(PTRACE_READ_QUIET_MAP_NAME)
        .ok_or_else(|| anyhow!("map {PTRACE_READ_QUIET_MAP_NAME} missing from eBPF object"))
        .and_then(|m| {
            aya::maps::HashMap::try_from(m)
                .with_context(|| format!("{PTRACE_READ_QUIET_MAP_NAME} is not a HashMap"))
        }) {
        Ok(map) => crate::journald_identity::install_kernel_map(map),
        Err(e) => warn!(
            error = format!("{e:#}"),
            "anti-tamper: journald's refused reads of the agent are recorded (its identity \
             is not in the kernel)"
        ),
    }
    if let Err(e) = reattach_fresh(ebpf, PTRACE_PROGRAM, PTRACE_HOOK, &btf, pin_root) {
        warn!(
            program = PTRACE_PROGRAM,
            hook = PTRACE_HOOK,
            error = %e,
            "anti-tamper: LSM hook attach FAILED — agent inspectable by root"
        );
        deny.missing_hook(PTRACE_PROGRAM, format!("{e:#}"));
    }

    // Lot 273: the unit cgroups of the agent and of the live watchdog (and
    // their ancestor slices' kill and freeze) in PROTECTED_INODES, before
    // the FS deny hooks attach and before the stale-key prune. The
    // watchdog is the PROTECTED_PIDS entry that survived the stale scan
    // above (it runs the installed watchdog binary); it registered its
    // cgroup itself at its start, and this boot's prune would otherwise
    // drop those keys until the refresh registers them again.
    let live = ProtectedPidsHandle::from_ebpf(ebpf)
        .and_then(|h| h.pids())
        .unwrap_or_default();
    let keep = own.keep();
    let cgroup_pids = cgroup_guard::cgroup_pids(pids, &live, |pid| {
        ExeIdentity::of_process(pid).is_some_and(|id| keep.contains(&id))
    });
    match cgroup_guard::register_unit_cgroups(ebpf, &cgroup_pids) {
        Ok(reg) => {
            for (pid, why) in reg.unavailable {
                report.degraded.push(format!(
                    "anti-tamper cgroup: the unit cgroup of pid {pid} is not protected ({why}): \
                     a write to its cgroup.kill or cgroup.freeze is not refused"
                ));
            }
        }
        Err(e) => deny.infra_failure("cgroup_guard::register_unit_cgroups", format!("{e:#}")),
    }
    // Lot 273b: an optional offset of the cgroup files' checks the kernel
    // lacks is a signed cost.
    if let Some(r) = btf_revalidate::resolved() {
        report.degraded.extend(cgroup_guard::offsets_degraded(
            r.absent.iter().map(|m| m.name),
        ));
    }
    // Lot 273b: cgroup v1 writes refused where systemd runs the unified
    // hierarchy only; elsewhere signed degraded.
    match cgroup_guard::arm_v1_policy(ebpf, pin_root) {
        Ok(cgroup_guard::V1Policy::Refused { .. }) => {}
        Ok(cgroup_guard::V1Policy::NotRefused { why }) => report.degraded.push(format!(
            "anti-tamper cgroup: writes to cgroup v1 hierarchies are not refused ({why}): a root \
             can freeze the agent through a v1 freezer"
        )),
        Err(e) => deny.infra_failure("cgroup_guard::arm_v1_policy", format!("{e:#}")),
    }

    // Tappa 7 task 5: directory + inode protection. A bootstrap failure
    // (no /var/lib, read-only rootfs, permission denied even as root)
    // means EVERY FS deny hook is absent, so it is counted as a deny
    // shortfall like a verifier reject of a single hook.
    let mut observe_failures: Vec<(&'static str, String)> = Vec::new();
    // External audit EBPF-015: the optional deny hooks this kernel has
    // count as expected ones.
    let mut deny_expected = LSM_DENY_HOOKS_EXPECTED;
    // External audit ATP-016: a bootstrap failure is every FS deny hook
    // missing (thirteen, plus the optional ones this kernel has), not one.
    let fs = filesystem::attach(ebpf, &btf, pin_root).unwrap_or_else(|e| {
        warn!(
            error = format!("{e:#}"),
            "anti-tamper FS: bootstrap failed — no FS deny hook attached"
        );
        filesystem::hooks_lost_to_bootstrap_failure(
            btf_revalidate::optional_hook_in_kernel,
            format!("{e:#}"),
        )
    });
    for (program, why) in fs.deny_failures {
        deny.missing_hook(program, why);
    }
    for (step, why) in fs.infra_failures {
        deny.infra_failure(step, why);
    }
    observe_failures.extend(fs.observe_failures);
    deny_expected += fs.optional_present;
    if let Some(note) = fs.module_history_note {
        report.degraded.push(format!("module-load judge: {note}"));
    }

    // Lot 273: the cgroup move guard — an optional deny pair, expected
    // where the kernel's BTF has its attach point in the shape it reads; a
    // kernel without it signs the guard's absence.
    let mg = cgroup_guard::attach_move_guard(ebpf, &btf, pin_root);
    deny_expected += mg.present;
    report.move_guard_attached = mg.present > 0 && mg.failures.is_empty();
    for (program, why) in mg.failures {
        deny.missing_hook(program, why);
    }
    if let Some(why) = mg.absent {
        report.degraded.push(format!(
            "anti-tamper cgroup: {} ({why})",
            cgroup_guard::MOVE_GUARD_ABSENT_EFFECT
        ));
    }

    // Lot 357: the mount guard — a mount on, over or below the paths the
    // agent depends on, refused in PID 1's mount namespace. Not a deny hook
    // of the count: a kernel without it (or part of it) signs the guard's
    // absence and the start goes on; the by-path defences remain.
    report
        .degraded
        .extend(mount_guard::attach(ebpf, &btf, pin_root).degraded);
    // Lot 359 (the re-check 3 of #567, N4): the pin directory's lock, made
    // by the unit's `ExecStartPre=-+ … --pin-lock` step before this process
    // — in place in PID 1's table, or a signed degradation (#567's walk
    // remains); the integrity round keeps one found in place, and makes
    // one the unit's start did not (the review of #569, F3)
    if let Some(root) = pin_root {
        match crate::mountinfo::read_bytes(Path::new("/proc/1/mountinfo")) {
            Ok(text) => match pin_lock::at_start(&text, root) {
                None => info!(
                    pin_root = %root.display(),
                    "anti-tamper: the pin directory is locked (private, unbindable, the host's \
                     bpffs's child)"
                ),
                Some(why) => {
                    warn!(reason = %why, "anti-tamper: the pin directory is NOT locked");
                    report.degraded.push(why);
                }
            },
            Err(e) => {
                pin_lock::at_start_unread();
                report.degraded.push(format!(
                    "pin lock: PID 1's mount table is not read ({e}) ({})",
                    pin_lock::ABSENT_EFFECT
                ))
            }
        }
    }

    // Lot 277: the start-in-cgroup tracker (the per-rule policy's
    // exemptions by cgroup or unit hold for processes started in their
    // cgroup only). Not a deny hook: without it those exemptions are
    // refused, a signed degradation.
    let (tracker, signed) = crate::cgroup_join::attach(ebpf, &btf, pin_root);
    // The re-review of #494, R2, and its third review: marks of before this
    // start dropped (a reset: their pins gone between two agents, not the
    // ones registered, another schema's) or the marks' capacity below the
    // host's — never in silence.
    for why in signed {
        report.degraded.push(format!("cgroup exemptions: {why}"));
    }
    // Lot 281: no sweep of the marks of processes gone — the maps are
    // frozen (no handle writes them); a dead group's mark goes at its
    // tgid's next fork.
    if let crate::cgroup_join::Tracker::Absent(why) = &tracker {
        report.degraded.push(format!(
            "cgroup exemptions: {} ({why})",
            crate::cgroup_join::ABSENT_EFFECT
        ));
    }
    crate::cgroup_join::install(tracker);

    // Lot 280a: the guarded sysctls judged on the kernel's copy of the
    // write — cgroup/sysctl linked to the root cgroup (multi), pinned beside
    // the pin root. Not a deny hook of the count: without it the write deny
    // judges alone (the fallback), a signed degradation.
    // Lot 304: the other programs found on the root are weighed once the
    // BPF cross-view's iterators are set up (below): a known system
    // program, its loader proven, is no degradation.
    let sysctl_others = match crate::sysctl_cgroup::attach(ebpf, pin_root) {
        crate::sysctl_cgroup::Judge::Attached { others } => others,
        crate::sysctl_cgroup::Judge::Fallback(why) => {
            report.degraded.push(format!(
                "sysctl judge: cgroup/sysctl not attached ({why}): {}",
                crate::sysctl_cgroup::FALLBACK_EFFECT
            ));
            Vec::new()
        }
    };

    // BPF self-defence (Tappa 10.8): map guard (deny) + bpf() observer.
    let bd = bpf_defense::attach(bpf_guard, ebpf, &btf, pin_root);
    if let Some(line) = sysctl_others_degraded(&sysctl_others, &|id| {
        let prog = bpf_guard.census_program(id)?;
        // at the attach the hook has seen no load of this start's yet
        crate::known_system_prog::judge_on_host(
            id,
            common::bpf_prog_class::KnownLink::RootCgroupSysctl,
            Some(&prog),
            crate::known_system_prog::agent_start_ns(),
            None,
        )
    }) {
        report.degraded.push(line);
    }
    for (program, why) in bd.deny_failures {
        deny.missing_hook(program, why);
    }
    observe_failures.extend(bd.observe_failures);
    // Lot 2.2 (the design's boot-zero): the per-tree window's maps emptied;
    // a drop count an earlier run left in the window ring is signed.
    match bpf_defense::zero_window_maps(ebpf) {
        Ok(0) => {}
        Ok(n) => report.degraded.push(format!(
            "window ring: {n} record(s) the kernel could not write while no agent drained it"
        )),
        Err(e) => {
            warn!(error = %e, "window maps NOT emptied at the start");
            report
                .degraded
                .push(format!("window maps not emptied at the start: {e}"));
        }
    }
    // Lot 2.3a: the programs of the trusted-installer window per process
    // tree, pinned before the census of the agent's own objects below and
    // before the pin root is protected. Attached after the census, a restart
    // found the previous start's `prog_tree_*` and `link_tree_*` pins, their
    // programs not loaded yet: twenty `foreign_pin` findings signed at every
    // restart, and their link names missing from the frozen `OWN_PIN_NAMES`.
    // Without them no tree window opens (a tree grant is refused); the
    // host-wide grant the flows use until lots 2.3b and 2.4 does not need
    // them.
    if let Err(why) = window_tree::attach(ebpf, &btf, pin_root) {
        report.degraded.push(format!(
            "tree window: not available, tree grants refused ({why})"
        ));
    }
    // Lot 2.2: the role marks — the marks written, then the mapping hooks
    // attached. A failure leaves no role judged by its mappings (the arm
    // flag cleared: the review of #644, F5): signed degraded.
    // Lot 2.4d: armed BEFORE the census below, their hooks beside the
    // previous start's like the guard's (retired with them once the census
    // armed this start). Armed after it, the census found the previous
    // start's `prog_`/`link_` pins of both hooks with no program of this
    // start loaded to vouch for them: four `foreign_pin` findings and an
    // INTEGRITY DRIFT signed at every clean restart. The marks need no
    // registration of the census: they are written from the binaries'
    // identities (`own`), into the pinned maps the previous start's hooks
    // still judge with.
    if let Err(why) = bpf_defense::arm_role_marks(ebpf, &btf, pin_root, own) {
        warn!(reason = %why, "role marks NOT armed — a role is not judged by its executable mappings");
        report.degraded.push(format!("role marks: {why}"));
    }
    // Every program is loaded now: register the agent's own object ids
    // and arm the mode. A failure leaves the guard with an empty set
    // (nothing denied) and counts as a deny-hook failure.
    match bpf_defense::register_own_objects(bpf_guard, ebpf, pin_root, own) {
        Ok(o) => {
            debug!(
                maps = o.maps,
                programs = o.programs,
                links = o.links,
                pin_names = o.pin_names,
                enforce = o.enforce,
                "BPF self-defence armed"
            );
            // External audit ATP-009: a guard that only observes refuses
            // nothing; in a production build it is a missing deny hook,
            // and starts only with the degraded-mode override. (A
            // debug-trigger build observes by design; its signed boot
            // entry says so.)
            if let Some(why) =
                bpf_defense::observe_shortfall(o.enforce, cfg!(feature = "debug-trigger"))
            {
                deny.missing_hook(bpf_defense::GUARD_PROGRAM, why);
            }
        }
        Err(e) => {
            warn!(
                error = format!("{e:#}"),
                "BPF self-defence: own-object registration FAILED — the map guard has nothing to protect"
            );
            // External audit ATP-016: a guard with no own object to
            // recognise refuses nothing — the `bpf_map` deny is missing,
            // like an observing one (ATP-009), and counted once.
            deny.missing_hook(
                bpf_defense::GUARD_PROGRAM,
                format!("own objects not registered, nothing to protect: {e:#}"),
            );
        }
    }
    // Lot 2.4d (S7 of the independent review): only now — this start's own
    // objects registered and its mode armed — the previous start's guard
    // hooks retire and this start's are pinned in their place (attached
    // beside them since `bpf_defense::attach`; the role marks' since
    // `arm_role_marks` above)
    for (program, why) in bpf_defense::retire_previous_guard(ebpf) {
        if program == bpf_defense::GUARD_PROGRAM {
            deny.missing_hook(program, why);
        } else {
            observe_failures.push((program, why));
        }
    }
    // The review of #567 (F2): the agent's role is claimed now — its own
    // mount namespace is judged as PID 1's (the role's liveness watch drops
    // it at the agent's exit).
    if let Some(why) = mount_guard::guard_own_namespace(ebpf) {
        warn!(reason = %why, "anti-tamper mount guard: the agent's namespace not guarded");
        report.degraded.push(why);
    }
    // Review entry 39: now that every pin of this boot exists, protect the
    // pin root against unlink/rename by foreign callers.
    if let Some(root) = pin_root {
        if let Err(e) = filesystem::register_bpffs_pins(ebpf, root) {
            warn!(
                error = format!("{e:#}"),
                "anti-tamper FS: bpffs pins NOT registered — the pin root stays removable by root"
            );
            deny.infra_failure("filesystem::register_bpffs_pins", format!("{e:#}"));
        }
    }
    // The re-review of #494, R2: the tracker's pin directory (beside the
    // root) and its pins alike — no new entry, no unlink or rename by a
    // foreign caller outside the trusted-installer window.
    // Lot 281 (#494's N1/N2): the tracker is armed — its answers given, the
    // exemptions by executable, cgroup or unit honoured — only once its
    // pins and its state are protected (or there is no bpffs: its maps are
    // this process's); until then, and without that, every one is refused.
    let mut tracker_protected = true;
    if let Some(dir) = crate::cgroup_join::pin_dir_now() {
        if let Err(e) = filesystem::register_bpffs_pins(ebpf, dir) {
            tracker_protected = false;
            warn!(
                error = format!("{e:#}"),
                "anti-tamper FS: the tracker's pins NOT registered — removable by root"
            );
            deny.infra_failure(
                "filesystem::register_bpffs_pins (tracker)",
                format!("{e:#}"),
            );
        }
        // The third review of #494 (R2-b): the record of which pins are the
        // tracker's — the next start adopts nothing else.
        // Absent when the tracker did not attach or could not register (the
        // next start then resets: fail closed).
        let state = std::path::Path::new(crate::cgroup_join::STATE_PATH);
        if !state.exists() {
            warn!("anti-tamper FS: no tracker pin state to protect");
        } else if let Err(e) = filesystem::register_agent_file(ebpf, state) {
            tracker_protected = false;
            warn!(
                error = format!("{e:#}"),
                "anti-tamper FS: the tracker's pin state NOT protected — rewritable by root"
            );
            deny.infra_failure(
                "filesystem::register_agent_file (tracker state)",
                format!("{e:#}"),
            );
        }
    }
    if tracker_protected {
        crate::cgroup_join::arm();
    } else if matches!(
        crate::cgroup_join::tracker(),
        Some(crate::cgroup_join::Tracker::Attached(_))
    ) {
        report.degraded.push(
            "cgroup exemptions: the tracker's pins or state are not protected — it is not armed, \
             and every exemption by executable, cgroup or unit is refused this boot"
                .to_string(),
        );
    }
    // Lot 285: the module files' write history's pin directory (beside the
    // root), its pins and its state alike. Not protected: the next start
    // adopts nothing (its state removed) — a reset, never a planted
    // history.
    if let Some(root) = pin_root {
        let dir = crate::module_writes::pin_dir(root);
        if dir.is_dir() {
            let state = std::path::Path::new(crate::module_writes::STATE_PATH);
            let protected = filesystem::register_bpffs_pins(ebpf, &dir)
                .map_err(|e| format!("{e:#}"))
                .and_then(|_| {
                    if state.exists() {
                        filesystem::register_agent_file(ebpf, state).map_err(|e| format!("{e:#}"))
                    } else {
                        Ok(())
                    }
                });
            if let Err(e) = protected {
                crate::module_writes::forget_state();
                warn!(
                    error = %e,
                    "anti-tamper FS: the module write history's pins or state NOT protected — the \
                     next start resets the history"
                );
                report.degraded.push(format!(
                    "module-load judge: the module files' write history's pins or state are not \
                     protected ({e}) — the next start resets it"
                ));
            }
        }
    }
    // Lot 280a: the judge's pin directory (beside the root) and its pins
    // alike — no unlink or rename by a foreign caller outside a window.
    if let (Some(root), Some(crate::sysctl_cgroup::Judge::Attached { .. })) =
        (pin_root, crate::sysctl_cgroup::judge())
    {
        if let Err(e) = filesystem::register_bpffs_pins(ebpf, &crate::sysctl_cgroup::pin_dir(root))
        {
            warn!(
                error = format!("{e:#}"),
                "anti-tamper FS: the sysctl judge's pins NOT registered — removable by root"
            );
            deny.infra_failure(
                "filesystem::register_bpffs_pins (sysctl judge)",
                format!("{e:#}"),
            );
        }
    }
    // Review 63: every inode this boot protects is registered now; the
    // earlier boots' keys go (the map is pinned and used to fill up).
    match filesystem::prune_stale_inodes(ebpf) {
        Ok(0) => {}
        Ok(removed) => info!(
            removed,
            "anti-tamper FS: PROTECTED_INODES keys of earlier boots removed"
        ),
        Err(e) => warn!(
            error = format!("{e:#}"),
            "anti-tamper FS: PROTECTED_INODES keys of earlier boots NOT removed"
        ),
    }
    // Lot 273b: and the values of earlier boots' unit cgroups.
    match cgroup_guard::prune_stale_values(ebpf) {
        Ok(0) => {}
        Ok(removed) => info!(
            removed,
            "anti-tamper cgroup: LIMIT_VALUES keys of earlier boots removed"
        ),
        Err(e) => warn!(
            error = format!("{e:#}"),
            "anti-tamper cgroup: LIMIT_VALUES keys of earlier boots NOT removed"
        ),
    }

    report_lsm_health(deny_expected, &deny, &observe_failures, report)
}

/// External audit ATP-016 (NN-AUD-264): what the boot's deny side lacks,
/// by kind. `missing` holds one entry per deny program that is not
/// attached and armed — a bootstrap failure of the FS protection is one
/// entry per FS deny hook, a BPF guard that refuses nothing (observe mode,
/// no own object registered) the guard's — and `deny_attached` is the
/// expected count less these. `infra` holds the steps that are not hooks:
/// the boot-zeroed ptrace override, the pin registration, a linked agent
/// directory or pin root. They never lower the hook count, and they refuse
/// the start like a missing hook. The line used to subtract every entry,
/// so one bootstrap failure read "15 of 16 attached" with 13 hooks absent.
#[derive(Debug, Default)]
pub(crate) struct DenyHealth {
    pub missing: Vec<(&'static str, String)>,
    pub infra: Vec<(&'static str, String)>,
}

impl DenyHealth {
    /// `program` is not attached or not armed; a second reason for the
    /// same program is added to the first, not counted again.
    pub(crate) fn missing_hook(&mut self, program: &'static str, why: String) {
        match self.missing.iter_mut().find(|(p, _)| *p == program) {
            Some((_, first)) => {
                first.push_str("; ");
                first.push_str(&why);
            }
            None => self.missing.push((program, why)),
        }
    }

    pub(crate) fn infra_failure(&mut self, step: &'static str, why: String) {
        self.infra.push((step, why));
    }

    fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.infra.is_empty()
    }
}

/// Lot 280a / 304: the degradation of the root's other `cgroup/sysctl`
/// programs found at the attach — those `known` does not prove a known
/// system program (systemd-networkd's `sysctl_monitor`, its loader proven:
/// [`crate::known_system_prog`]); none when every one is.
fn sysctl_others_degraded(
    others: &[u32],
    known: &dyn Fn(u32) -> Result<crate::known_system_prog::Known, String>,
) -> Option<String> {
    let unknown: Vec<u32> = others
        .iter()
        .copied()
        .filter(|id| match known(*id) {
            Ok(k) => {
                info!(id, loader_pid = k.pid, loader = %k.comm, "sysctl judge: a known system program on the root cgroup (its loader proven)");
                false
            }
            Err(why) => {
                info!(id, why = %why, "sysctl judge: a root cgroup/sysctl program not proven a known system program");
                true
            }
        })
        .collect();
    (!unknown.is_empty()).then(|| {
        format!(
            "sysctl judge: other cgroup/sysctl programs on the root cgroup (ids {unknown:?}): \
             attached after ours they run after it and could rewrite the value it judged \
             (the integrity round puts a harmful value back within 5 s)"
        )
    })
}

/// What [`attach`] found (R11c, lab PR 264: it returns it, for the start's
/// later phases — the deny side for the trust level and the capability
/// manifest, the degraded states for the signed chain; they were
/// process-wide statics, `DENY_REPORT` and `DEGRADED_BOOT`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachReport {
    /// The deny side of this boot's attach.
    pub deny: Option<DenyReport>,
    /// External audit ATP-016: what this boot runs without — a deny
    /// shortfall started under [`ALLOW_DEGRADED_ENV`], a missing observe
    /// hook — for one signed `subsystem_degraded` each once the audit log
    /// is open. The journal line alone was the only trace of a degraded
    /// start.
    pub degraded: Vec<String>,
    /// Lot 273b: the cgroup move guard's three programs are attached (the
    /// boot's self-test then checks that it refuses a move).
    pub move_guard_attached: bool,
}

/// Lab PR 218: the deny side of this boot's attach, for the trust level and
/// the capability manifest (`crate::boot`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DenyReport {
    /// Deny hooks expected (the 16 of [`DENY_HOOKS`] plus the optional ones
    /// this kernel has) and attached and armed.
    pub expected: usize,
    pub attached: usize,
    /// The missing hooks and the failed protection steps, each with why.
    pub missing: Vec<String>,
    /// The observe hooks that did not attach.
    pub observe_missing: Vec<String>,
}

impl DenyReport {
    /// The report of a health line: `deny_attached` counts hooks, as the
    /// line does (external audit ATP-016).
    pub(crate) fn of(
        expected: usize,
        deny: &DenyHealth,
        observe_failures: &[(&'static str, String)],
    ) -> Self {
        let mut missing = named(&deny.missing);
        missing.extend(named(&deny.infra));
        DenyReport {
            expected,
            attached: expected.saturating_sub(deny.missing.len()),
            missing,
            observe_missing: named(observe_failures),
        }
    }
}

/// R13 (lab PR 271): the anti-tamper attach's sensors as the capability
/// manifest lists them — the deny hooks (the `fs_protect` source), the
/// module-load observers and the `bpf()` observer — from what the attach
/// reported (a missing observe hook is `<program>: <why>`), each with how
/// it was taken (the review of #479, X1: part of the deny hooks is
/// `Partial` with the hooks and steps missing, never whole).
pub fn attach_notes(deny: &DenyReport) -> Vec<(&'static str, String, crate::boot::manifest::Took)> {
    use crate::boot::manifest::Took;
    use crate::sensors::contract::attach as A;
    let lost = |program: &str| {
        deny.observe_missing
            .iter()
            .find(|m| m.starts_with(&format!("{program}: ")))
            .cloned()
    };
    let deny_note = if deny.attached == 0 {
        (
            format!(
                "not attached: none of the {} deny hooks ({})",
                deny.expected,
                deny.missing.first().map(String::as_str).unwrap_or("-")
            ),
            Took::Absent,
        )
    } else if deny.missing.is_empty() && deny.attached == deny.expected {
        (A::DENY_HOOKS.to_string(), Took::Whole)
    } else {
        let mut missing = deny.missing.clone();
        if missing.is_empty() {
            missing.push(format!(
                "{} of {} deny hooks attached",
                deny.attached, deny.expected
            ));
        }
        (A::DENY_HOOKS.to_string(), Took::Partial { missing })
    };
    let missing: Vec<String> = filesystem::MODULE_LOAD_PROGRAMS
        .iter()
        .filter_map(|(p, _)| lost(p))
        .collect();
    let hooks: Vec<&str> = filesystem::MODULE_LOAD_PROGRAMS
        .iter()
        .filter(|(p, _)| lost(p).is_none())
        .map(|(_, h)| *h)
        .collect();
    let module_note = match (hooks.is_empty(), missing.is_empty()) {
        (true, _) => (
            format!("not attached: {}", missing.join("; ")),
            Took::Absent,
        ),
        (false, true) => (A::MODULE_LOAD.to_string(), Took::Whole),
        (false, false) => (
            format!("lsm:{}", hooks.join("+")),
            Took::Partial { missing },
        ),
    };
    let bpf_note = match lost(bpf_defense::OBSERVE_PROGRAM) {
        Some(why) => (format!("not attached: {why}"), Took::Absent),
        None => (A::BPF_OBSERVER.to_string(), Took::Whole),
    };
    vec![
        ("deny_hooks", deny_note.0, deny_note.1),
        ("module_load", module_note.0, module_note.1),
        ("bpf_syscall", bpf_note.0, bpf_note.1),
    ]
}

fn named(entries: &[(&'static str, String)]) -> Vec<String> {
    entries.iter().map(|(p, e)| format!("{p}: {e}")).collect()
}

/// The LSM hooks of the deny set, by the hook name their pins carry
/// (`prog_<hook>` / `link_<hook>`, [`lsm_pin_paths`]): task_kill and
/// ptrace, the thirteen `inode_protect` programs of
/// [`filesystem::LSM_PROGRAMS`] (`protected_open_deny` sits on
/// `file_open`; the create/link/xattr ones since external audit
/// EBPF-015) and the BPF map guard. External audit TST-009: the
/// privileged restart test asserts exactly these pins, where it counted
/// seven LSM programs anywhere on the host.
pub const DENY_HOOKS: [&str; 22] = [
    TASK_KILL_HOOK,
    PTRACE_HOOK,
    "inode_unlink",
    "inode_rmdir",
    "inode_rename",
    "inode_setattr",
    "file_ioctl",
    "file_open",
    "inode_create",
    "inode_mkdir",
    "inode_mknod",
    "inode_symlink",
    "inode_link",
    "inode_setxattr",
    "inode_removexattr",
    bpf_defense::GUARD_HOOK,
    // Lot 273b: the write deny (`protected_write_deny`).
    "file_permission",
    // Lot 273c: another process's change of a protected process's limits,
    // scheduling, nice value and I/O priority.
    "task_setrlimit",
    "task_setscheduler",
    "task_setnice",
    "task_setioprio",
    // Lot 293 (external bug hunt BUG14): a signal through a file's owner.
    "file_send_sigiotask",
];

/// Deny hooks attached only where the kernel has them
/// ([`filesystem::OPTIONAL_LSM_PROGRAMS`]: the ACL hooks, 6.2 and later;
/// `file_ioctl_compat`, 6.8 and the stable releases 6.7.3, 6.6.15, 6.1.76,
/// 5.15.149 and 5.10.210, lab PR 174; `inode_file_setattr`, 6.17, lot
/// 2.8f). Each one the kernel has adds one to the expected deny hooks.
///
/// Lot 273: and the cgroup move guard's programs, attached together where
/// the kernel's BTF has `cgroup_procs_write_start` in the shape its fexit
/// reads and (lot 273b, lot 303) `cgroup_file_write` ([`cgroup_guard`]);
/// where it has not, the guard's absence is signed degraded.
pub const OPTIONAL_DENY_HOOKS: [&str; 7] = [
    "inode_set_acl",
    "inode_remove_acl",
    "file_ioctl_compat",
    cgroup_guard::MOVE_DENY_HOOK,
    cgroup_guard::MOVE_STASH_HOOK,
    cgroup_guard::MOVE_CLEAR_HOOK,
    "inode_file_setattr",
];

/// Deny hooks expected on a healthy boot of every supported kernel; the
/// optional ones a kernel has come on top.
const LSM_DENY_HOOKS_EXPECTED: usize = DENY_HOOKS.len();

/// Escape hatch for a host where a deny hook is known not to attach
/// (e.g. a kernel the eBPF half has not been validated against) and the
/// operator accepts running with partial anti-tamper. Logged at ERROR on
/// every boot it is used.
pub const ALLOW_DEGRADED_ENV: &str = "NN_ANTI_TAMPER_ALLOW_DEGRADED";

/// One aggregate, machine-readable health line (audit `ebpf-lsm-1`), then
/// the fail-closed decision: any missing DENY hook, or failed protection
/// step, refuses to start unless [`ALLOW_DEGRADED_ENV`] is `1`. Missing
/// OBSERVE hooks (module-load, the bpf() observer, the role watch) are
/// reported but never fatal — no protection is absent, only telemetry.
/// The line keeps the keys `release-check.sh` reads (`deny_attached=N
/// deny_expected=N`); `deny_attached` counts hooks (external audit
/// ATP-016).
fn report_lsm_health(
    deny_expected: usize,
    deny: &DenyHealth,
    observe_failures: &[(&'static str, String)],
    report: &mut AttachReport,
) -> Result<()> {
    let deny_attached = deny_expected.saturating_sub(deny.missing.len());
    report.deny = Some(DenyReport::of(deny_expected, deny, observe_failures));
    if deny.is_empty() && observe_failures.is_empty() {
        info!(
            deny_attached,
            deny_expected, "anti-tamper: all LSM hooks attached"
        );
        return Ok(());
    }
    let observe_failed = named(observe_failures);
    if !observe_failed.is_empty() {
        report.degraded.push(format!(
            "anti-tamper observe hooks not attached ({}): their telemetry is absent this boot \
             (module-load records for R018, the bpf() observer, the role liveness watch, the \
             protected entries' clean-up); no deny is missing for it",
            observe_failed.join("; ")
        ));
    }
    if deny.is_empty() {
        warn!(
            deny_attached,
            deny_expected,
            observe_failed = ?observe_failed,
            "anti-tamper: OBSERVE HOOK SHORTFALL — module-load telemetry absent (R018 blind)"
        );
        return Ok(());
    }
    deny_shortfall(
        deny_expected,
        deny_attached,
        &named(&deny.missing),
        &named(&deny.infra),
        report,
    )
}

/// The fail-closed decision on a deny-hook shortfall, shared by the
/// per-hook report and the no-BTF path (review 53): refuse to start
/// unless [`ALLOW_DEGRADED_ENV`] is `1`. `missing` names the deny hooks
/// not attached and armed, `infra` the failed steps that are not hooks
/// (external audit ATP-016).
fn deny_shortfall(
    deny_expected: usize,
    deny_attached: usize,
    missing: &[String],
    infra: &[String],
    report: &mut AttachReport,
) -> Result<()> {
    let allow_degraded = std::env::var(ALLOW_DEGRADED_ENV)
        .map(|v| v == "1")
        .unwrap_or(false);
    decide_shortfall(
        allow_degraded,
        deny_expected,
        deny_attached,
        missing,
        infra,
        report,
    )
}

/// [`deny_shortfall`] with the opt-in read: refuse, or record the degraded
/// start for the signed chain and run.
fn decide_shortfall(
    allow_degraded: bool,
    deny_expected: usize,
    deny_attached: usize,
    missing: &[String],
    infra: &[String],
    report: &mut AttachReport,
) -> Result<()> {
    error!(
        deny_attached,
        deny_expected,
        missing = ?missing,
        infra_failed = ?infra,
        allow_degraded,
        "anti-tamper: DENY HOOK SHORTFALL — a protection is silently absent"
    );
    let mut what = format!("{deny_attached} of {deny_expected} deny hooks attached and armed");
    if !missing.is_empty() {
        what.push_str(&format!("; missing: {}", missing.join("; ")));
    }
    if !infra.is_empty() {
        what.push_str(&format!(
            "; {} protection step(s) failed: {}",
            infra.len(),
            infra.join("; ")
        ));
    }
    if allow_degraded {
        error!(
            "anti-tamper: running DEGRADED because {ALLOW_DEGRADED_ENV}=1 — \
             {} of {} deny hooks attached",
            deny_attached, deny_expected
        );
        report.degraded.push(format!(
            "anti-tamper running degraded ({ALLOW_DEGRADED_ENV}=1): {what}"
        ));
        return Ok(());
    }
    anyhow::bail!(
        "anti-tamper deny hook shortfall: {what}. Refusing to run with a silently-absent \
         protection; set {ALLOW_DEGRADED_ENV}=1 to start degraded."
    )
}

/// Roll this boot's session nonce into `AGENT_SESSION`, zero
/// `KILL_GRANT`, record `systemd-shutdown` in `SHUTDOWN_EXE`, and pin
/// the three maps by name.
///
/// - Every override and grant the hooks honour must carry the nonce, so
///   a value pinned by an earlier run is dead after a restart.
/// - External audit EBPF-001: `KILL_GRANT` starts empty. PID 1 may signal
///   the agent or the watchdog only once a signed trusted-installer
///   window writes it ([`trusted_installer`]), or as `systemd-shutdown`
///   (`SHUTDOWN_EXE`, kept current by [`refresh_shutdown_exe`]).
///
/// The OS CSPRNG ([`crate::os_rng::OsRng`], getrandom) draws the nonce
/// (lab PR 234: rand 0.10 dropped `thread_rng`, and a nonce takes no
/// userland generator); an attacker able to read it already holds BPF
/// write privilege — see `docs/design/ANTITAMPER_TRUST_MODEL.md` §BUG-010.
fn arm_session(ebpf: &mut Ebpf) -> Result<()> {
    // Re-roll on zero: zero is the "disarmed" value of every slot.
    let mut nonce: u32 = 0;
    while nonce == 0 {
        nonce = crate::os_rng::OsRng.next_u32();
    }
    write_array_u32(ebpf, AGENT_SESSION_MAP_NAME, nonce)
        .with_context(|| format!("writing {AGENT_SESSION_MAP_NAME}[0]"))?;
    {
        let map = ebpf
            .map_mut(KILL_GRANT_MAP_NAME)
            .ok_or_else(|| anyhow!("map {KILL_GRANT_MAP_NAME} missing from eBPF object"))?;
        let mut arr: AyaArray<_, AyaKillGrant> = AyaArray::try_from(map)
            .with_context(|| format!("{KILL_GRANT_MAP_NAME} is not an Array<KillGrant>"))?;
        arr.set(0, &AyaKillGrant(KillGrant::default()), 0)
            .with_context(|| format!("zeroing {KILL_GRANT_MAP_NAME}[0]"))?;
    }
    let shutdown = shutdown_exe_key();
    {
        let map = ebpf
            .map_mut(SHUTDOWN_EXE_MAP_NAME)
            .ok_or_else(|| anyhow!("map {SHUTDOWN_EXE_MAP_NAME} missing from eBPF object"))?;
        let mut arr: AyaArray<_, filesystem::AyaInodeKey> = AyaArray::try_from(map)
            .with_context(|| format!("{SHUTDOWN_EXE_MAP_NAME} is not an Array<InodeKey>"))?;
        arr.set(
            0,
            &filesystem::AyaInodeKey(shutdown.unwrap_or(InodeKey { dev: 0, ino: 0 })),
            0,
        )
        .with_context(|| format!("writing {SHUTDOWN_EXE_MAP_NAME}[0]"))?;
    }

    // Pinned so a restarted agent's hooks — and `trusted_installer`,
    // through the bpffs path — use the same kernel objects. No bpffs:
    // the in-process maps serve this run only.
    if let Some(root) = prepare_pin_root() {
        for map_name in [
            AGENT_SESSION_MAP_NAME,
            KILL_GRANT_MAP_NAME,
            SHUTDOWN_EXE_MAP_NAME,
        ] {
            let map_pin_path = root.join(map_name);
            purge_stale_pin(&map_pin_path);
            ebpf.map_mut(map_name)
                .ok_or_else(|| anyhow!("map {map_name} missing from eBPF object"))?
                .pin(&map_pin_path)
                .with_context(|| format!("pinning {map_name} to {}", map_pin_path.display()))?;
        }
    }

    info!(
        systemd_shutdown = ?shutdown.map(|k| (k.dev, k.ino)),
        "anti-tamper: session armed — PID 1 may signal the agent only inside a signed \
         trusted-installer window or as systemd-shutdown (external audit EBPF-001)"
    );
    Ok(())
}

/// Where `systemd-shutdown` lives (merged `/usr` makes the two one file).
const SHUTDOWN_EXE_PATHS: &[&str] = &[
    "/usr/lib/systemd/systemd-shutdown",
    "/lib/systemd/systemd-shutdown",
];

/// `(dev, ino)` of `systemd-shutdown` in the kernel's `s_dev` encoding,
/// or `None` on a host without it (no systemd: no carve-out needed).
fn shutdown_exe_key() -> Option<InodeKey> {
    use std::os::unix::fs::MetadataExt;
    SHUTDOWN_EXE_PATHS.iter().find_map(|p| {
        antitamper_bpf::kernel_roots::metadata(p)
            .ok()
            .map(|m| InodeKey {
                dev: filesystem::stat_dev_to_kernel_dev(m.dev()),
                ino: m.ino(),
            })
    })
}

/// External audit EBPF-001: keep `SHUTDOWN_EXE` on the file a shutdown
/// would run — a systemd upgrade replaces `systemd-shutdown` (new inode),
/// and a stale identity would make the final stage's SIGTERM wait out
/// its timeout. Returns the new identity when it changed.
pub fn refresh_shutdown_exe(bpffs_root: &Path) -> Result<Option<InodeKey>> {
    let want = shutdown_exe_key().unwrap_or(InodeKey { dev: 0, ino: 0 });
    let pin_path = bpffs_root.join(SHUTDOWN_EXE_MAP_NAME);
    let map_data = MapData::from_pin(&pin_path).with_context(|| {
        format!(
            "opening pinned {SHUTDOWN_EXE_MAP_NAME} at {}",
            pin_path.display()
        )
    })?;
    let mut arr: AyaArray<_, filesystem::AyaInodeKey> =
        AyaArray::try_from(aya::maps::Map::Array(map_data))
            .with_context(|| format!("{SHUTDOWN_EXE_MAP_NAME} is not an Array<InodeKey>"))?;
    let have = arr.get(&0, 0).map(|k| k.0).ok();
    if have == Some(want) {
        return Ok(None);
    }
    arr.set(0, &filesystem::AyaInodeKey(want), 0)
        .with_context(|| format!("writing {SHUTDOWN_EXE_MAP_NAME}[0]"))?;
    Ok(Some(want))
}

/// aya view of [`KillGrant`].
#[repr(transparent)]
#[derive(Clone, Copy)]
pub(crate) struct AyaKillGrant(pub(crate) KillGrant);

// SAFETY: `KillGrant` is `#[repr(C)]` over u32, u32, u64 — no padding,
// every bit pattern valid; `AyaKillGrant` is `#[repr(transparent)]`.
unsafe impl aya::Pod for AyaKillGrant {}

/// aya view of [`FsGrant`].
#[repr(transparent)]
#[derive(Clone, Copy)]
pub(crate) struct AyaFsGrant(pub(crate) FsGrant);

// SAFETY: `FsGrant` is `#[repr(C)]` over u32, u32, u64 — no padding,
// every bit pattern valid; `AyaFsGrant` is `#[repr(transparent)]`.
unsafe impl aya::Pod for AyaFsGrant {}

/// FIM-009 self-upgrade (§15.1): boot-zero + pin the trusted-installer
/// FS grant map. A zeroed slot on every boot guarantees a window NEVER
/// survives a restart; a grant must be re-presented. Pinning by name lets
/// the `trusted_installer` userland arm/disarm the SAME kernel object via
/// its bpffs path after boot, without re-borrowing the `Ebpf` instance.
///
/// MUST run after [`arm_session`] (which rolls AGENT_SESSION): the
/// kernel `override_active` compares the grant's nonce against the
/// session nonce, so a fresh nonce must already be in place.
fn boot_zero_fs_grant(ebpf: &mut Ebpf) -> Result<()> {
    {
        let map = ebpf
            .map_mut(FS_GRANT_MAP_NAME)
            .ok_or_else(|| anyhow!("map {FS_GRANT_MAP_NAME} missing from eBPF object"))?;
        let mut arr: AyaArray<_, AyaFsGrant> = AyaArray::try_from(map)
            .with_context(|| format!("{FS_GRANT_MAP_NAME} is not an Array<FsGrant>"))?;
        arr.set(0, &AyaFsGrant(FsGrant::default()), 0)
            .with_context(|| format!("boot-zeroing {FS_GRANT_MAP_NAME}[0]"))?;
    }
    if let Some(root) = prepare_pin_root() {
        let map_pin_path = root.join(FS_GRANT_MAP_NAME);
        purge_stale_pin(&map_pin_path);
        ebpf.map_mut(FS_GRANT_MAP_NAME)
            .ok_or_else(|| anyhow!("map {FS_GRANT_MAP_NAME} missing from eBPF object"))?
            .pin(&map_pin_path)
            .with_context(|| {
                format!("pinning {FS_GRANT_MAP_NAME} to {}", map_pin_path.display())
            })?;
    }
    info!(
        map = FS_GRANT_MAP_NAME,
        "anti-tamper: trusted-installer grant map boot-zeroed + pinned"
    );
    Ok(())
}

/// Zero slot 0 of the override map `map_name` and pin it by name, so an
/// override never survives a restart and userland can arm it through its
/// bpffs path. Runs after [`arm_session`]: the hooks compare the
/// slot against the fresh session nonce.
fn boot_zero_override(ebpf: &mut Ebpf, map_name: &'static str) -> Result<()> {
    write_array_u32(ebpf, map_name, 0).with_context(|| format!("boot-zeroing {map_name}[0]"))?;

    if let Some(root) = prepare_pin_root() {
        let map_pin_path = root.join(map_name);
        purge_stale_pin(&map_pin_path);
        ebpf.map_mut(map_name)
            .ok_or_else(|| anyhow!("map {map_name} missing from eBPF object"))?
            .pin(&map_pin_path)
            .with_context(|| format!("pinning {map_name} to {}", map_pin_path.display()))?;
    }

    info!(
        map = map_name,
        "anti-tamper: override map boot-zeroed + pinned"
    );
    Ok(())
}

/// Internal: write `value` to slot 0 of the named `Array<u32>` map
/// in `ebpf`.
fn write_array_u32(ebpf: &mut Ebpf, map_name: &str, value: u32) -> Result<()> {
    let map = ebpf
        .map_mut(map_name)
        .ok_or_else(|| anyhow!("map {map_name} missing from eBPF object"))?;
    let mut arr: AyaArray<_, u32> =
        AyaArray::try_from(map).with_context(|| format!("{map_name} is not an Array<u32>"))?;
    arr.set(0, &value, 0)
        .with_context(|| format!("setting {map_name}[0] = {value}"))?;
    Ok(())
}

/// Insert each PID into `PROTECTED_PIDS`. Watchdog W1: this is now
/// a thin wrapper over [`ProtectedPidsHandle::insert`] so the agent
/// and the watchdog share one canonical map-mutation code path.
/// `BPF_ANY` upsert semantics are preserved by the handle — an
/// entry that already exists is overwritten.
/// Lot 302: this process in `PROTECTED_PIDS` with the agent's role, right
/// after the object's load and before any of its programs is loaded (the
/// pinned bpf() guard of the previous start judges those loads until this
/// start attaches its own).
pub(crate) fn register_self_before_load(ebpf: &mut Ebpf) -> Result<()> {
    register_protected_pids(ebpf, &[std::process::id()])
}

fn register_protected_pids(ebpf: &mut Ebpf, pids: &[u32]) -> Result<()> {
    let mut handle = ProtectedPidsHandle::from_ebpf(ebpf)?;
    for &pid in pids {
        handle.insert(pid)?;
    }
    Ok(())
}

/// A program's identity: the device and inode of its executable — what
/// `/proc/<pid>/exe` of a process running it resolves to, whatever the
/// process calls itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExeIdentity {
    pub dev: u64,
    pub ino: u64,
}

impl ExeIdentity {
    /// The file at `path` (symlinks followed).
    pub fn of_file(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        antitamper_bpf::kernel_roots::metadata(path)
            .ok()
            .map(|m| Self {
                dev: m.dev(),
                ino: m.ino(),
            })
    }

    /// The program `pid` runs; `None` when it is gone or unreadable.
    pub fn of_process(pid: u32) -> Option<Self> {
        Self::of_file(Path::new(&format!("/proc/{pid}/exe")))
    }

    /// Lot 2.4d: the `i_generation` of this file, read through a
    /// descriptor of `path` that is this identity (its device and inode
    /// checked on that descriptor) — never blocking, a FIFO put there
    /// refused. `None` when `path` is another file now, cannot be opened,
    /// or its file system gives no generation (`OWN_EXE_INODES` then keys
    /// the binary by device and inode only, as before).
    pub fn generation_at(&self, path: &Path) -> Option<u32> {
        use std::os::unix::fs::MetadataExt;
        let file = antitamper_bpf::kernel_roots::open(
            path,
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
        .ok()?;
        let m = file.metadata().ok()?;
        if !m.file_type().is_file() || m.dev() != self.dev || m.ino() != self.ino {
            return None;
        }
        successor::inode_generation(&file).ok()
    }
}

/// The family's two executables, by role: the agent's own and the watchdog
/// the agent verifies (`--watchdog-exe`, else its sibling). Lot 344 (#554's
/// KVM suites): one value for the stale-pid scan of `PROTECTED_PIDS` and the
/// `bpf` hook's roles (`OWN_EXE_INODES`) — the hook named the agent's
/// sibling `northnarrow-watchdog` on its own, so a watchdog the agent was
/// told of elsewhere took the agent's pins at its start as a foreign process
/// (NN-L-BPF-002 High), the false positive the lot closed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnExes {
    pub agent: Option<ExeIdentity>,
    pub watchdog: Option<ExeIdentity>,
    /// Lot 2.4d: each one's `i_generation` ([`ExeIdentity::generation_at`]),
    /// registered with it in `OWN_EXE_INODES`.
    pub agent_generation: Option<u32>,
    pub watchdog_generation: Option<u32>,
}

impl OwnExes {
    /// Both, those that could be read.
    pub fn keep(&self) -> Vec<ExeIdentity> {
        [self.agent, self.watchdog].into_iter().flatten().collect()
    }
}

/// Walk every PID currently in `PROTECTED_PIDS` and evict any entry
/// that is dead or does not run one of `keep` (the agent's and the
/// watchdog's executables).
///
/// External audit ATP-002: the check used to be `/proc/<pid>/comm`
/// against `{agent comm, "northnarrow-wat"}`. A process names itself
/// (`prctl(PR_SET_NAME)`), so one that landed on a recycled pid left in
/// the pinned map kept the entry across agent restarts — immunity to
/// kill and ptrace, and exemption from every inode deny hook.
///
/// Snapshot the PID set up front via [`ProtectedPidsHandle::pids`] (which
/// materialises a `Vec` internally) so the eviction loop can call
/// [`ProtectedPidsHandle::evict`] without fighting an iterator borrow on
/// the underlying map.
fn evict_stale_pids(ebpf: &mut Ebpf, keep: &[ExeIdentity]) -> Result<usize> {
    let mut handle = ProtectedPidsHandle::from_ebpf(ebpf)?;
    let existing = handle.pids()?;
    let mut evicted = 0usize;
    for pid in existing {
        if ExeIdentity::of_process(pid).is_some_and(|id| keep.contains(&id)) {
            continue;
        }
        match handle.evict(pid) {
            Ok(()) => evicted += 1,
            Err(e) => warn!(
                pid, error = %e,
                "anti-tamper: failed to evict stale PID (continuing)"
            ),
        }
    }
    Ok(evicted)
}

/// External audit EBPF-015: register this process in the pinned
/// `PROTECTED_PIDS` before the boot creates anything. A restarted agent
/// runs under its predecessor's pinned deny hooks until [`attach`], and
/// these refuse a new entry in the agent's directories — a key, a log or
/// an `agent_id` the boot recreates, or a map pin the eBPF load makes in
/// the pin root (refused, it would keep the agent from starting until a
/// reboot). `Ok(false)` when there is no pinned map: a first boot, no hook
/// attached. The registration in [`attach`] stays the authoritative one
/// (the stale-pid scan, the pin of this boot's map); the BPF guard lets
/// the successor of an exited agent open the map only from its main
/// thread in its first minute, which is where this is called.
///
/// Lot M9: `own`'s binaries are marked in the pinned `EXEC_MARKS` first
/// ([`bpf_defense::premark_own_images`]): once registered the process
/// holds a role, and the predecessor's mapping hooks judge its executable
/// mappings against its main image's mark. A mark that cannot be written
/// is said, and the registration goes on (as before the lot).
pub fn preregister_self(bpffs_root: &Path, own: &OwnExes) -> Result<bool> {
    if !bpffs_root.join(PROTECTED_PIDS_MAP_NAME).exists() {
        return Ok(false);
    }
    match bpf_defense::premark_own_images(bpffs_root, own) {
        Ok(0) => {}
        Ok(n) => info!(
            marked = n,
            "role marks: this start's binaries marked before it claims its role"
        ),
        Err(e) => warn!(
            error = %e,
            "role marks: this start's binaries NOT marked before it claims its role — a \
             predecessor's mapping hook may take the role from its first executable mapping"
        ),
    }
    register_protected_pid(Some(bpffs_root), std::process::id())?;
    Ok(true)
}

/// Insert `pid` into the pinned `PROTECTED_PIDS` (a watchdog the agent
/// verified). No bpffs ⇒ no pinned map ⇒ no-op.
pub fn register_protected_pid(bpffs_root: Option<&Path>, pid: u32) -> Result<()> {
    let Some(root) = bpffs_root else {
        return Ok(());
    };
    let mut handle = ProtectedPidsHandle::open(root)
        .with_context(|| format!("opening {PROTECTED_PIDS_MAP_NAME} for register"))?;
    handle.insert(pid)?;
    Ok(())
}

/// External audit EBPF-002: record the verified watchdog `pid` as the live
/// watchdog in the pinned `ROLE_TGIDS` (it records itself too; this covers
/// a watchdog that started before the agent pinned the map). No bpffs ⇒
/// no-op.
pub fn claim_watchdog_role(bpffs_root: Option<&Path>, pid: u32) -> Result<()> {
    let Some(root) = bpffs_root else {
        return Ok(());
    };
    antitamper_bpf::claim_role(root, antitamper_bpf::ROLE_SLOT_WATCHDOG, pid)
}

/// Remove `pid` from the pinned `PROTECTED_PIDS` (external audit
/// MAIN-001: a watchdog pid that no longer runs the watchdog binary).
/// No bpffs ⇒ no pinned map ⇒ no-op.
pub fn evict_protected_pid(bpffs_root: Option<&Path>, pid: u32) -> Result<()> {
    let Some(root) = bpffs_root else {
        return Ok(());
    };
    let mut handle = ProtectedPidsHandle::open(root)
        .with_context(|| format!("opening {PROTECTED_PIDS_MAP_NAME} for evict"))?;
    handle.evict(pid)?;
    Ok(())
}

/// BUG-011 (PHASE 15.1): boot-time scrub of PROTECTED_OBSERVERS.
///
/// On a fresh boot of an existing install, the pinned map carries
/// observer PIDs from the prior agent. Each PID was verified at
/// registration time, but PIDs are recycled — the prior watchdog
/// PID may now be some other process. Evict every entry whose
/// `/proc/<pid>/exe` does not still match the watchdog binary; the
/// refresh timer in main.rs will re-register the LIVE watchdog PID
/// on its first tick. Failure here is logged-and-tolerated: the
/// refresh timer's per-tick verification is the authoritative
/// guard, so a missed boot-time scrub at worst widens the
/// recycled-PID window from 0 to 30 seconds.
fn evict_stale_observers(ebpf: &mut Ebpf) -> Result<usize> {
    let mut handle = ProtectedObserversHandle::from_ebpf(ebpf)?;
    let existing = handle.pids()?;
    let mut evicted = 0usize;
    for pid in existing {
        // No exe check here — we don't have the expected_exe path
        // threaded through anti_tamper::attach. The refresh timer
        // in main.rs DOES do the exe check; here we evict
        // unconditionally and let the timer re-register. This is
        // the safer default: a stale-but-still-live PID with the
        // wrong exe would otherwise outlive boot.
        match handle.evict(pid) {
            Ok(()) => evicted += 1,
            Err(e) => warn!(
                pid, error = %e,
                "anti-tamper: failed to evict stale observer (continuing)"
            ),
        }
    }
    if evicted > 0 {
        info!(
            evicted,
            map = PROTECTED_OBSERVERS_MAP_NAME,
            "anti-tamper: stale observer PIDs scrubbed at boot (BUG-011)"
        );
    }
    Ok(evicted)
}

/// BUG-011 (PHASE 15.1): register `pid` as a trusted observer.
///
/// Called by the `spawn_watchdog_exempt_refresh` timer in main.rs
/// AFTER the timer has confirmed `/proc/<pid>/exe` matches the
/// installed watchdog binary via [`crate::posture::exempt::resolve_verified_watchdog_pid`].
/// Opens the pinned map by bpffs path (not the in-process Ebpf
/// handle) so the agent's tokio refresh task doesn't need a borrow
/// on the multiplexer's Ebpf instance — the timer is its own
/// independent writer.
///
/// `bpffs_root` is `None` ⇒ no bpffs ⇒ no-op, silent here (the
/// pinning step was also skipped at boot; the map only exists
/// in-process and the kernel hook has no map binding). The degraded
/// mode is logged by [`prepare_pin_root`], at WARN, which the refresh
/// task calls before its loop; the shipped unit does not start without
/// bpffs (`ExecStartPre=/usr/bin/mountpoint -q /sys/fs/bpf`). External
/// audit ATP-015: this comment used to claim an info line of its own.
pub fn register_protected_observer(bpffs_root: Option<&Path>, pid: u32) -> Result<()> {
    let Some(root) = bpffs_root else {
        // No bpffs ⇒ no pinned map to write. The kernel hook will
        // see an empty PROTECTED_OBSERVERS and deny — watchdog
        // observation degrades, but the agent still runs.
        return Ok(());
    };
    let mut handle = ProtectedObserversHandle::open(root)
        .with_context(|| format!("opening {PROTECTED_OBSERVERS_MAP_NAME} for register"))?;
    handle.insert(pid)?;
    Ok(())
}

/// BUG-011 (PHASE 15.1): symmetric eviction. Called by the refresh
/// timer when the watchdog's verification flips from Verified back
/// to NotPresent / Unverifiable / ExeMismatch — withdraws observer
/// rights so a recycled or substituted PID can't keep them.
///
/// `bpffs_root` is `None` ⇒ a true no-op: without bpffs
/// [`register_protected_observer`] never wrote a pinned map, so there is
/// nothing to withdraw (external audit ATP-015).
pub fn evict_protected_observer(bpffs_root: Option<&Path>, pid: u32) -> Result<()> {
    let Some(root) = bpffs_root else {
        return Ok(());
    };
    let mut handle = ProtectedObserversHandle::open(root)
        .with_context(|| format!("opening {PROTECTED_OBSERVERS_MAP_NAME} for evict"))?;
    handle.evict(pid)?;
    Ok(())
}

// ISSUE_002 extraction note: read_self_comm, read_proc_comm,
// lsm_pin_paths, purge_stale_pin, attach_transient,
// reattach_fresh — plus their unit tests — all moved to
// `northnarrow-antitamper-bpf` and are re-exported via the
// `pub use` block at the top of this module (`attach_lsm` and
// `fresh_attach_and_pin` were removed, external audit EBPF-020).

#[cfg(test)]
mod tests {
    use super::*;

    /// Lot 304 (named): the start's degradation of the root's other
    /// `cgroup/sysctl` programs names only those not proven known system
    /// programs; none when every one is (systemd-networkd's
    /// `sysctl_monitor` alone, as on Debian 13 and Ubuntu 26.04).
    #[test]
    fn a_known_root_program_is_no_degradation_of_the_sysctl_judge() {
        let known = |id: u32| {
            if id == 35 {
                Ok(crate::known_system_prog::Known {
                    id,
                    entry: 0,
                    link_id: 3,
                    pid: 631,
                    uid: 998,
                    comm: "systemd-network".into(),
                    seen: false,
                    tag: 0,
                })
            } else {
                Err("not proven".to_string())
            }
        };
        assert_eq!(sysctl_others_degraded(&[], &known), None);
        assert_eq!(sysctl_others_degraded(&[35], &known), None);
        let line = sysctl_others_degraded(&[35, 812, 900], &known).unwrap();
        assert!(
            line.contains("other cgroup/sysctl programs on the root cgroup (ids [812, 900])"),
            "{line}"
        );
        let line = sysctl_others_degraded(&[812], &known).unwrap();
        assert!(line.contains("(ids [812])"), "{line}");
    }

    /// R13 (lab PR 271): the anti-tamper attach's notes for the manifest —
    /// the deny hooks counted, a missing observe hook named, none attached.
    #[test]
    fn the_attach_notes_say_what_attached() {
        use crate::boot::manifest::Took;
        let all = DenyReport {
            expected: 19,
            attached: 19,
            missing: Vec::new(),
            observe_missing: Vec::new(),
        };
        assert_eq!(
            attach_notes(&all),
            [
                ("deny_hooks", "lsm:deny hooks".to_string(), Took::Whole),
                (
                    "module_load",
                    "lsm:kernel_read_file+kernel_load_data".to_string(),
                    Took::Whole
                ),
                ("bpf_syscall", "lsm:bpf".to_string(), Took::Whole),
            ]
        );
        // the review of #479, X1: part of the deny hooks is partial
        let some = DenyReport {
            expected: 16,
            attached: 12,
            missing: vec!["inode_link: no BTF".to_string()],
            observe_missing: Vec::new(),
        };
        assert_eq!(
            attach_notes(&some)[0],
            (
                "deny_hooks",
                "lsm:deny hooks".to_string(),
                Took::Partial {
                    missing: vec!["inode_link: no BTF".to_string()]
                }
            )
        );
        let counted = DenyReport {
            expected: 16,
            attached: 15,
            ..DenyReport::default()
        };
        assert_eq!(
            attach_notes(&counted)[0].2,
            Took::Partial {
                missing: vec!["15 of 16 deny hooks attached".to_string()]
            }
        );
        let partial = DenyReport {
            expected: 19,
            attached: 0,
            missing: vec!["task_kill: refused".to_string()],
            observe_missing: vec![
                "module_load_data_observe: no BTF".to_string(),
                "bpf_syscall_observe: refused".to_string(),
                "role_exit: x".to_string(),
            ],
        };
        let n = attach_notes(&partial);
        assert_eq!(
            (n[0].1.as_str(), &n[0].2),
            (
                "not attached: none of the 19 deny hooks (task_kill: refused)",
                &Took::Absent
            )
        );
        assert_eq!(
            (n[1].1.as_str(), &n[1].2),
            (
                "lsm:kernel_read_file",
                &Took::Partial {
                    missing: vec!["module_load_data_observe: no BTF".to_string()]
                }
            )
        );
        assert_eq!(
            (n[2].1.as_str(), &n[2].2),
            ("not attached: bpf_syscall_observe: refused", &Took::Absent)
        );
        let none = DenyReport {
            observe_missing: vec![
                "module_read_file_observe: a".to_string(),
                "module_load_data_observe: b".to_string(),
            ],
            ..all
        };
        assert_eq!(
            attach_notes(&none)[1],
            (
                "module_load",
                "not attached: module_read_file_observe: a; module_load_data_observe: b"
                    .to_string(),
                Took::Absent
            )
        );
    }

    /// Lab PR 218: the trust level and the manifest read the deny side as
    /// the health line counts it — hooks, not failed steps.
    #[test]
    fn the_deny_report_counts_hooks_and_names_every_gap() {
        let mut deny = DenyHealth::default();
        deny.missing_hook(TASK_KILL_PROGRAM, "verifier".to_string());
        deny.infra_failure("bpffs pin root", "a link".to_string());
        let r = DenyReport::of(
            LSM_DENY_HOOKS_EXPECTED,
            &deny,
            &[("module_load_observe", "absent".to_string())],
        );
        assert_eq!(r.expected, 22);
        assert_eq!(r.attached, 21, "a failed step is not a missing hook");
        assert_eq!(r.missing, ["task_kill: verifier", "bpffs pin root: a link"]);
        assert_eq!(r.observe_missing, ["module_load_observe: absent"]);
        let healthy = DenyReport::of(18, &DenyHealth::default(), &[]);
        assert_eq!((healthy.attached, healthy.expected), (18, 18));
    }

    /// External audit ATP-002: a protected pid is told by the file it
    /// runs, not by the name it gives itself.
    #[test]
    fn exe_identity_is_the_file_a_process_runs() {
        let me = ExeIdentity::of_process(std::process::id()).expect("own exe");
        assert_eq!(Some(me), ExeIdentity::of_file(Path::new("/proc/self/exe")));
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        // `spawn` can return before the child has exec'd.
        let want = ExeIdentity::of_file(Path::new("/bin/sleep"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while ExeIdentity::of_process(child.id()) != want {
            assert!(std::time::Instant::now() < deadline, "never exec'd sleep");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let other = ExeIdentity::of_process(child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(other, ExeIdentity::of_file(Path::new("/bin/sleep")));
        assert_ne!(other, Some(me));
        assert_eq!(ExeIdentity::of_process(u32::MAX), None);
    }
    use tempfile::TempDir;

    /// External audit EBPF-015: the seven new-entry and xattr denies are
    /// expected on every supported kernel — one that does not attach is a
    /// shortfall, not a quiet gap — and the shortfall names the count this
    /// kernel expects.
    #[test]
    fn deny_hooks_expected_include_the_new_entry_and_xattr_denies() {
        // Lot 273b: the write deny (`file_permission`) is the fourteenth
        // inode_protect program; lot 273c adds the four task-settings denies;
        // lot 293 the SIGIO-path signal deny (`file_send_sigiotask`).
        assert_eq!(LSM_DENY_HOOKS_EXPECTED, 2 + 14 + 4 + 1 + 1);
        if std::env::var(ALLOW_DEGRADED_ENV).as_deref() == Ok("1") {
            return;
        }
        let mut deny = DenyHealth::default();
        deny.missing_hook("protected_create_deny", "verifier rejected".to_string());
        let err = report_lsm_health(
            LSM_DENY_HOOKS_EXPECTED + 2,
            &deny,
            &[],
            &mut AttachReport::default(),
        )
        .expect_err("a missing create deny must refuse to start");
        assert!(format!("{err:#}").contains("23 of 24"), "{err:#}");
    }

    /// External audit ATP-016 (NN-AUD-264): an FS bootstrap failure is the
    /// fourteen FS deny hooks missing (plus the optional ones the kernel
    /// has), so the line reads 3 of 17 — task_kill, ptrace, the BPF guard —
    /// where it read 16 of 17.
    #[test]
    fn fs_bootstrap_failure_counts_every_fs_hook() {
        if std::env::var(ALLOW_DEGRADED_ENV).as_deref() == Ok("1") {
            return;
        }
        // lot 2.8f: a kernel with every optional FS deny hook has four
        // (`inode_file_setattr`, 6.17+, the fourth)
        for (in_kernel, expected, attached) in
            [(None, 22, 3), (Some(false), 22, 3), (Some(true), 26, 3)]
        {
            let fs = filesystem::hooks_lost_to_bootstrap_failure(
                |_| in_kernel,
                "preparing /var/lib/northnarrow: a symbolic link".to_string(),
            );
            assert_eq!(
                fs.observe_failures.len(),
                5,
                "the module-load hooks, the module files' write history (lot 285), the \
                 package locks' observer (lot 370) and the protected entries' clean-up"
            );
            let mut deny = DenyHealth::default();
            for (p, w) in fs.deny_failures {
                deny.missing_hook(p, w);
            }
            for (p, w) in fs.infra_failures {
                deny.infra_failure(p, w);
            }
            let err = report_lsm_health(
                LSM_DENY_HOOKS_EXPECTED + fs.optional_present,
                &deny,
                &fs.observe_failures,
                &mut AttachReport::default(),
            )
            .expect_err("an FS bootstrap failure refuses to start");
            let msg = format!("{err:#}");
            assert!(
                msg.contains(&format!("{attached} of {expected} deny hooks")),
                "{msg}"
            );
            assert!(msg.contains("protected_create_deny"), "{msg}");
            assert!(
                msg.contains("1 protection step(s) failed: filesystem::attach"),
                "{msg}"
            );
            assert!(msg.contains("a symbolic link"), "{msg}");
        }
    }

    /// External audit ATP-016: a failed step that is not a hook refuses the
    /// start without lowering the hook count, and a guard that refuses
    /// nothing for two reasons is one missing hook.
    #[test]
    fn infra_failure_does_not_lower_the_hook_count() {
        if std::env::var(ALLOW_DEGRADED_ENV).as_deref() == Ok("1") {
            return;
        }
        let mut deny = DenyHealth::default();
        deny.infra_failure("ptrace_override_boot_zero", "pin failed".to_string());
        deny.infra_failure("filesystem::register_bpffs_pins", "listing".to_string());
        let msg = format!(
            "{:#}",
            report_lsm_health(
                LSM_DENY_HOOKS_EXPECTED,
                &deny,
                &[],
                &mut AttachReport::default()
            )
            .unwrap_err()
        );
        assert!(msg.contains("22 of 22 deny hooks"), "{msg}");
        assert!(msg.contains("2 protection step(s) failed"), "{msg}");
        assert!(
            msg.contains("ptrace_override_boot_zero: pin failed"),
            "{msg}"
        );

        deny.missing_hook(bpf_defense::GUARD_PROGRAM, "observe mode".to_string());
        deny.missing_hook(bpf_defense::GUARD_PROGRAM, "own objects".to_string());
        assert_eq!(deny.missing.len(), 1, "one hook, two reasons");
        let msg = format!(
            "{:#}",
            report_lsm_health(
                LSM_DENY_HOOKS_EXPECTED,
                &deny,
                &[],
                &mut AttachReport::default()
            )
            .unwrap_err()
        );
        assert!(msg.contains("21 of 22 deny hooks"), "{msg}");
        assert!(
            msg.contains("bpf_map_guard: observe mode; own objects"),
            "{msg}"
        );
    }

    /// External audit ATP-016: a degraded start and a missing observe hook
    /// are kept for the signed chain, with what is missing. R11c (lab PR
    /// 264): in the attach's own report, so the test reads exactly its two.
    #[test]
    fn a_degraded_start_is_kept_for_the_signed_chain() {
        let mut report = AttachReport::default();
        decide_shortfall(
            true,
            16,
            15,
            &["protected_link_deny: nn-test-degraded-264".to_string()],
            &[],
            &mut report,
        )
        .expect("the opt-in starts degraded");
        let deny = DenyHealth::default();
        report_lsm_health(
            16,
            &deny,
            &[(
                "module_load_data_observe",
                "nn-test-observe-264".to_string(),
            )],
            &mut report,
        )
        .expect("an observe shortfall is not fatal");
        let kept = report.degraded;
        assert_eq!(kept.len(), 2, "{kept:?}");
        assert_eq!(
            report.deny,
            Some(DenyReport {
                expected: 16,
                attached: 16,
                missing: Vec::new(),
                observe_missing: vec!["module_load_data_observe: nn-test-observe-264".to_string()],
            })
        );
        assert!(
            kept.iter()
                .any(|d| d.contains("15 of 16 deny hooks attached and armed")
                    && d.contains("nn-test-degraded-264")
                    && d.contains(ALLOW_DEGRADED_ENV)),
            "{kept:?}"
        );
        assert!(
            kept.iter().any(|d| d.contains("nn-test-observe-264")),
            "{kept:?}"
        );
    }

    /// Review 53: the no-BTF path and a per-hook shortfall share one
    /// decision — refuse to start without the explicit degraded opt-in,
    /// naming the cause.
    #[test]
    fn deny_shortfall_refuses_without_the_degraded_opt_in() {
        if std::env::var(ALLOW_DEGRADED_ENV).as_deref() == Ok("1") {
            return; // a dev shell that opted in; nothing to assert here
        }
        let err = deny_shortfall(
            LSM_DENY_HOOKS_EXPECTED,
            0,
            &[],
            &["vmlinux BTF unavailable (test)".to_string()],
            &mut AttachReport::default(),
        )
        .expect_err("a deny-hook shortfall must refuse to start");
        let msg = format!("{err:#}");
        assert!(msg.contains("0 of"), "{msg}");
        assert!(msg.contains("vmlinux BTF unavailable"), "{msg}");
        assert!(msg.contains(ALLOW_DEGRADED_ENV), "{msg}");
    }

    // ── Watchdog W6: pidfile reader + comm constant ────────────────

    /// Required W6 test 1: read_watchdog_pid_optional returns
    /// the PID when the watchdog pidfile is present and contains
    /// a valid u32 (with the canonical `<pid>\n` shape the
    /// watchdog's W2 atomic writer emits).
    #[test]
    fn read_watchdog_pid_optional_returns_pid_when_file_present() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("watchdog.pid");
        std::fs::write(&p, "4242\n").unwrap();
        assert_eq!(read_watchdog_pid_optional(&p), Some(4242));

        // No-newline shape also works (forward-compat with
        // alternate writers).
        let p2 = dir.path().join("watchdog2.pid");
        std::fs::write(&p2, "9999").unwrap();
        assert_eq!(read_watchdog_pid_optional(&p2), Some(9999));
    }

    /// Required W6 test 2: read_watchdog_pid_optional returns
    /// None — NOT an error — when the file is absent. Anchors
    /// the "agent boots without watchdog" no-op contract: a
    /// deployment that hasn't rolled out the watchdog binary
    /// MUST still boot the agent unchanged.
    #[test]
    fn read_watchdog_pid_optional_returns_none_when_file_missing() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("does-not-exist.pid");
        assert!(!p.exists());
        assert_eq!(read_watchdog_pid_optional(&p), None);
    }

    // ── Supplementary W6 tests ─────────────────────────────────────

    /// Garbage content surfaces as None (logged WARN), not an
    /// error. Documents that a corrupted pidfile degrades the
    /// agent to "no watchdog co-protection" rather than
    /// failing boot — a missing or wrong watchdog should never
    /// take the agent down.
    #[test]
    fn read_watchdog_pid_optional_returns_none_on_garbage() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("garbage.pid");
        std::fs::write(&p, "this is definitely not a pid\n").unwrap();
        assert_eq!(read_watchdog_pid_optional(&p), None);

        // Empty file also surfaces as None.
        let p2 = dir.path().join("empty.pid");
        std::fs::write(&p2, "").unwrap();
        assert_eq!(read_watchdog_pid_optional(&p2), None);

        // Whitespace-only also None.
        let p3 = dir.path().join("ws.pid");
        std::fs::write(&p3, "   \n\t\n").unwrap();
        assert_eq!(read_watchdog_pid_optional(&p3), None);
    }

    /// External audit EBPF-001: the grant the agent writes for a window
    /// lets PID 1 stop the units (the predicate itself is tested with
    /// `KillGrant` in `northnarrow_common`), and `systemd-shutdown` is
    /// found where systemd installs it.
    #[test]
    fn the_window_grant_covers_systemds_stop_signals() {
        let g = KillGrant {
            nonce: 7,
            sig_mask: KillGrant::STOP_SIGNALS,
            expires_ns: u64::MAX,
        };
        for (sig, what) in [
            (15, "KillSignal"),
            (18, "SIGCONT after it"),
            (9, "FinalKillSignal"),
        ] {
            assert!(g.allows(sig, 0, 7), "{what} must be granted");
        }
        assert!(!g.allows(19, 0, 7), "SIGSTOP is never part of a stop");
        assert_eq!(
            std::mem::size_of::<KillGrant>(),
            16,
            "the eBPF map value and the userland view must agree"
        );
        assert!(
            SHUTDOWN_EXE_PATHS
                .iter()
                .all(|p| p.ends_with("/systemd-shutdown"))
        );
    }

    /// Cross-crate consistency anchor: WATCHDOG_COMM must match
    /// the literal string the watchdog's W2 `harden_self` sets
    /// via prctl(PR_SET_NAME). TASK_COMM_LEN is 16 bytes
    /// (including NUL terminator), so the value fits exactly
    /// with 15 chars + NUL. A future rename of the watchdog
    /// binary that changes its prctl name MUST update this
    /// constant in lock-step, or evict_stale_pids would silently
    /// evict the watchdog's PROTECTED_PIDS entry.
    #[test]
    fn watchdog_comm_constant_is_task_comm_len_safe() {
        assert_eq!(WATCHDOG_COMM, "northnarrow-wat");
        // 15 chars + implicit NUL = 16 bytes (TASK_COMM_LEN).
        assert_eq!(WATCHDOG_COMM.len(), 15);
        assert!(
            WATCHDOG_COMM.len() < 16,
            "TASK_COMM_LEN is 16 (incl. NUL); name must be ≤15"
        );
    }
}
