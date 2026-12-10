//! Shared aya-handling primitives for the NorthNarrow EDR anti-tamper
//! layer (ISSUE_002 extraction from `agent/src/anti_tamper/mod.rs`).
//!
//! This crate exists so the forthcoming **watchdog binary**
//! (`docs/design/TAPPA7_TASK6_WATCHDOG_DESIGN.md` §2.2) can consume
//! the canonical bpffs pin contract WITHOUT pulling the rest of the
//! agent (tokio, posture machine, decision engine, …).
//! Watchdog needs only a handful of primitives — bpffs presence check,
//! pin-root prep, LSM hook attach, and the ability to delete a
//! PID from the pinned `PROTECTED_PIDS` map by path — and that's
//! exactly what lives here.
//!
//! ## Public surface
//!
//! - [`DEFAULT_BPFFS_ROOT`] — `/sys/fs/bpf/northnarrow`
//! - [`prepare_pin_root`] — verify bpffs + ensure `0700` root dir;
//!   [`pin_root_refusal`] — why a pin root on bpffs is not used (a
//!   symbolic link, external audit ATP-007)
//! - [`read_self_comm`] / [`read_proc_comm`] — `/proc/.../comm` reads
//!   (used by the agent's stale-PID eviction and by the watchdog's
//!   future PID-tracking work; aya-free but kept here so the
//!   anti-tamper helpers cluster in one crate).
//! - [`reattach_fresh`] — the LSM attach with cross-restart
//!   persistence: this boot's program attached before the prior boot's
//!   pins are purged, then pinned (zero-window). It never adopts a
//!   pinned link. External audit EBPF-020 (NN-AUD-271): `attach_lsm`,
//!   which reused any `link_<hook>` pin that re-opened without checking
//!   whose program it held, is removed with `fresh_attach_and_pin`, its
//!   only user. A consumer that ever needs reuse must check the link's
//!   `prog_id` and `attach_btf_id` first, in a new function.
//! - [`attach_transient`] — this boot only (no bpffs, or an observe
//!   hook that must not outlive the agent)
//! - [`lsm_pin_paths`], [`purge_stale_pin`] — pin-path helpers
//!
//! ## What's intentionally NOT here
//!
//! - `AdminAuth`, `NetworkIsolator`, posture machine, decision rules,
//!   sensors — all stay in `agent`.
//! - The agent's eBPF-object program / map name constants
//!   (`PROTECTED_PIDS_MAP`, `TASK_KILL_PROGRAM`, etc) — they belong
//!   alongside the agent-side orchestration that knows about the
//!   specific eBPF object the agent loads.
//! - The agent's `attach()` orchestrator function — it stays in
//!   `crates/nn-linux/src/anti_tamper/mod.rs` as a thin shim that calls into
//!   this crate's helpers with the agent-specific names.
//!
//! ## Re-export contract
//!
//! `crates/nn-linux/src/anti_tamper/mod.rs` `pub use`s every item in this
//! crate's public surface so existing callers
//! (`crate::anti_tamper::reattach_fresh`, `crate::anti_tamper::prepare_pin_root`,
//! `crate::anti_tamper::read_self_comm`, …) compile byte-identically.
//! This is the "zero functional changes" contract from ISSUE_002.
//!
//! ## Linux base shared with the watchdog
//!
//! Wave 4 restructure, R03 (lab PR 240): [`atomic_file`] and
//! [`sd_notify`], which both daemons use, moved here from `common` (plan
//! §2.4), so `common` keeps no Unix-only module and the crates above it
//! build for every target of the CI job `portable-core`.

/// Replacing a file without writing through a planted link (external
/// audit AUT-003, WDG-015).
pub mod atomic_file;

/// The `sd_notify(3)` datagram of the agent and the watchdog (external
/// audit MAIN-016: abstract sockets).
#[cfg(target_os = "linux")]
pub mod sd_notify;

/// Lot 273: the protected units' cgroups as `PROTECTED_INODES` entries,
/// for the agent and the watchdog.
pub mod cgroup_floors;
pub mod cgroup_guard;

/// Lot 311: a configuration file the host names, read bounded, as bytes,
/// a regular file only.
pub mod config_read;
/// The re-check 2 of #567, fix round 3: a descriptor of every link and
/// program the agent pins, held for its life — attached while it runs,
/// whatever happens to the pin.
#[cfg(target_os = "linux")]
pub mod held;
/// Lot 273c/273d: the host's drop-ins judged by their value for our units
/// (the agent's integrity round, its reloads, the watchdog's).
pub mod host_dropins;
/// Lot 353: the kernel's views (`/proc`, `/sys`, the cgroup2 hierarchy)
/// read beneath descriptors of their roots taken at the start — a mount
/// laid over them since cannot hold a reader.
#[cfg(target_os = "linux")]
pub mod kernel_roots;
/// Lot 353 (the review of #563, F2): the per-CPU arrays read and written
/// with the CPU count read once beneath the anchored `/sys` root (aya's
/// `nr_cpus` read it by path on every fresh thread).
#[cfg(target_os = "linux")]
pub mod per_cpu;
/// Lot 377: the dynamic loader's preload list, read as the loader reads
/// it — the watchdog's respawn gate, `nn-admin host-check` and
/// `install.sh`'s preflight judge it by one rule.
#[cfg(target_os = "linux")]
pub mod preload;
/// Lot 374: a start's check of its own environment and mappings before it
/// takes its role, and the same facts of the process that takes the other
/// role, read by the surviving one.
#[cfg(target_os = "linux")]
pub mod start_check;
/// Lot 2.0: a stop signal's sender, as the kernel delivered it, and whether
/// the stop it ends in was requested (the host's shutdown, a signed window
/// in force) — the agent's and the watchdog's one rule.
#[cfg(target_os = "linux")]
pub mod stop_signal;
/// systemd over its private socket, served by PID 1: what it reports the
/// host and our units as, and its reload (external audit EBPF-001; lot
/// 273c; lot 273d: here, so that the watchdog reads our units' properties
/// before a respawn).
#[cfg(target_os = "linux")]
pub mod systemd_bus;

/// Lot 273d: our units' resource properties in systemd's copy, against
/// their floors.
#[cfg(target_os = "linux")]
pub mod unit_props;

use std::borrow::{Borrow, BorrowMut};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use aya::{
    Btf, Ebpf,
    maps::{Array as AyaArray, HashMap as AyaHashMap, Map as AyaMap, MapData},
    programs::{
        FEntry, FExit, Lsm,
        links::{FdLink, PinnedLink},
    },
};
/// Lot 374: `ROLE_TGIDS`' value for a role whose holder exited this boot.
pub use common::wire::ROLE_VACATED;
pub use common::wire::pid_role;
/// The review of #582 (F4, F6): what the kernel recorded of each role's
/// holders' exits this boot.
pub use common::wire::{
    ROLE_EXITS_MAP_NAME, ROLE_MARK_IN_WINDOW, ROLE_MARK_VACATED, ROLE_MARKS_MAP_NAME,
};
use tracing::{error, info, warn};

/// Name of the pinned `PROTECTED_PIDS` map (mirrors the
/// `#[map]` declaration in `agent-ebpf/src/task_kill.rs`). The
/// agent's eBPF object pins this map under [`DEFAULT_BPFFS_ROOT`]
/// via `EbpfLoader::default_map_pin_directory`, and the watchdog opens it by
/// joining this name onto the bpffs root.
pub const PROTECTED_PIDS_MAP_NAME: &str = "PROTECTED_PIDS";

/// External audit EBPF-002: name of the pinned `ROLE_TGIDS` map (mirrors
/// `agent-ebpf/src/bpf_defense.rs`): the tgid of the live watchdog (slot
/// [`ROLE_SLOT_WATCHDOG`]) and agent (slot [`ROLE_SLOT_AGENT`]). While a
/// slot holds a live tgid, a fresh process running that binary takes no
/// write handle on the agent's maps until it is a protected pid.
pub const ROLE_TGIDS_MAP_NAME: &str = "ROLE_TGIDS";
pub const ROLE_SLOT_WATCHDOG: u32 = 0;
pub const ROLE_SLOT_AGENT: u32 = 1;

/// Write `tgid` into slot `slot` of the pinned `ROLE_TGIDS` map at
/// `<bpffs_root>/ROLE_TGIDS`. The caller must already be a protected pid
/// (the map guard denies anyone else a write handle).
pub fn claim_role(bpffs_root: &Path, slot: u32, tgid: u32) -> Result<()> {
    let pin_path = bpffs_root.join(ROLE_TGIDS_MAP_NAME);
    let map_data = MapData::from_pin(&pin_path).with_context(|| {
        format!(
            "opening pinned {ROLE_TGIDS_MAP_NAME} at {}",
            pin_path.display()
        )
    })?;
    let mut arr: AyaArray<MapData, u32> = AyaArray::try_from(AyaMap::Array(map_data))
        .with_context(|| format!("{ROLE_TGIDS_MAP_NAME} is not an Array<u32>"))?;
    arr.set(slot, &tgid, 0)
        .with_context(|| format!("setting {ROLE_TGIDS_MAP_NAME}[{slot}] = {tgid}"))?;
    Ok(())
}

/// Lot 374: slot `slot` of the pinned `ROLE_TGIDS` (0: never held this
/// boot, `common::wire::ROLE_VACATED`: its holder exited, else the
/// holder's tgid). A read handle: the caller must be a protected pid while
/// the guard enforces.
pub fn role_slot(bpffs_root: &Path, slot: u32) -> Result<u32> {
    let pin_path = bpffs_root.join(ROLE_TGIDS_MAP_NAME);
    let map_data = MapData::from_pin(&pin_path).with_context(|| {
        format!(
            "opening pinned {ROLE_TGIDS_MAP_NAME} at {}",
            pin_path.display()
        )
    })?;
    let arr: AyaArray<MapData, u32> = AyaArray::try_from(AyaMap::Array(map_data))
        .with_context(|| format!("{ROLE_TGIDS_MAP_NAME} is not an Array<u32>"))?;
    arr.get(&slot, 0)
        .with_context(|| format!("reading {ROLE_TGIDS_MAP_NAME}[{slot}]"))
}

/// The review of #582 (F4, F6): slot `slot`'s word of the pinned
/// `ROLE_MARKS` (`common::wire::ROLE_MARK_VACATED`: its holder exited at
/// least once this boot; `ROLE_MARK_IN_WINDOW`: the last of those exits was
/// inside a signed trusted-installer window). Written by the kernel's
/// liveness watch only, once the agent's load froze it ([`frozen_pin`]: a
/// map not frozen is an error, its words not known). A read handle: the
/// caller must be a protected pid while the guard enforces.
pub fn role_marks(bpffs_root: &Path, slot: u32) -> Result<u32> {
    let arr: AyaArray<MapData, u32> =
        AyaArray::try_from(AyaMap::Array(frozen_pin(bpffs_root, ROLE_MARKS_MAP_NAME)?))
            .with_context(|| format!("{ROLE_MARKS_MAP_NAME} is not an Array<u32>"))?;
    arr.get(&slot, 0)
        .with_context(|| format!("reading {ROLE_MARKS_MAP_NAME}[{slot}]"))
}

/// The re-check of #582 (N4): when slot `slot`'s holder last exited this
/// boot (`CLOCK_BOOTTIME` ns; 0: never), from the pinned `ROLE_EXITS`, which
/// the kernel's liveness watch writes beside `ROLE_MARKS` ([`frozen_pin`]
/// as [`role_marks`]).
pub fn role_exit_ns(bpffs_root: &Path, slot: u32) -> Result<u64> {
    let arr: AyaArray<MapData, u64> =
        AyaArray::try_from(AyaMap::Array(frozen_pin(bpffs_root, ROLE_EXITS_MAP_NAME)?))
            .with_context(|| format!("{ROLE_EXITS_MAP_NAME} is not an Array<u64>"))?;
    arr.get(&slot, 0)
        .with_context(|| format!("reading {ROLE_EXITS_MAP_NAME}[{slot}]"))
}

/// The re-check of #582 (N1): the pinned map `name` under `bpffs_root`,
/// opened only when the kernel says it is frozen (its descriptor's fdinfo,
/// [`fdinfo_frozen`]): a map no syscall can write any more, whatever
/// descriptor a process holds on it. One not frozen — a pin swapped for
/// another, or a load that failed to freeze it — is an error: what it
/// holds is not known.
pub fn frozen_pin(bpffs_root: &Path, name: &str) -> Result<MapData> {
    use std::os::fd::{AsFd, AsRawFd};
    let pin_path = bpffs_root.join(name);
    let map_data = MapData::from_pin(&pin_path)
        .with_context(|| format!("opening pinned {name} at {}", pin_path.display()))?;
    let fd = map_data.fd().as_fd().as_raw_fd();
    let info = kernel_roots::read_to_string(format!("/proc/self/fdinfo/{fd}"))
        .with_context(|| format!("{name}: its descriptor's fdinfo"))?;
    require_frozen(&info, name)?;
    Ok(map_data)
}

/// The re-check of #582 (N1): `Ok` only when the fdinfo of map `name`'s
/// descriptor says it is frozen.
pub fn require_frozen(fdinfo: &str, name: &str) -> Result<()> {
    match fdinfo_frozen(fdinfo) {
        Some(true) => Ok(()),
        Some(false) => Err(anyhow!(
            "{name} is not frozen: any family handle could have written it, its words are not known"
        )),
        None => Err(anyhow!("{name}: no frozen state in its fdinfo")),
    }
}

/// The `frozen:` line of a map descriptor's fdinfo (`/proc/<pid>/fdinfo/<fd>`).
pub fn fdinfo_frozen(fdinfo: &str) -> Option<bool> {
    fdinfo
        .lines()
        .find_map(|l| l.strip_prefix("frozen:"))
        .and_then(|v| match v.trim() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        })
}

/// The re-check of #582 (N4): how long before its own role's last exit a
/// process of the other role may have started and not been judged by that
/// holder — the agent's round over the watchdog every 30 s, the watchdog's
/// respawn within its start's deadline — with margin. A start judges such
/// a process again.
pub const UNJUDGED_BEFORE_EXIT_NS: u64 = 45 * 1_000_000_000;

/// The re-check of #582 (N4): why the process now in the other role is a
/// successor nobody judged — `Some(reason)` — or `None`: a holder of this
/// role was there when it took its role. `other_mark` is the other role's
/// `ROLE_MARKS` word, `own_mark` and `own_exit_ns` this role's mark and last
/// exit (`ROLE_EXITS`), and `other_start_ns` the other process's start, all
/// `CLOCK_BOOTTIME`. What is not known (`None`) is a succession. The
/// re-check 3 of #582 (R2-1): this says only whether the start's verdict on
/// that process is recorded as a succession ([`at_start`]); the process is
/// judged at every start all the same — an earlier holder's verdict is never
/// inherited.
pub fn succession_to_judge(
    other_mark: Option<u32>,
    own_mark: Option<u32>,
    own_exit_ns: Option<u64>,
    other_start_ns: Option<u64>,
) -> Option<&'static str> {
    let Some(other) = other_mark else {
        return Some("the other role's marks not known");
    };
    if other & ROLE_MARK_VACATED == 0 {
        return None;
    }
    let Some(own) = own_mark else {
        return Some("this role's marks not known");
    };
    if own & ROLE_MARK_VACATED == 0 {
        return Some("no holder of this role before this start");
    }
    let (Some(exit), Some(start)) = (own_exit_ns.filter(|e| *e != 0), other_start_ns) else {
        return Some("this role's last exit, or the other process's start, not known");
    };
    (start.saturating_add(UNJUDGED_BEFORE_EXIT_NS) >= exit)
        .then_some("it took its role while this role was vacant")
}

/// The re-check 3 of #582 (R2-1): what a role's start does with its verdict
/// on the process it finds in the other role, judged at every start. An
/// earlier holder's verdict is not inherited: it was kept in that holder's
/// memory only (a refusal would lapse with it), and a successor that holder
/// never saw was judged by nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtStart {
    /// Not given: recorded (High), whatever [`succession_to_judge`] says —
    /// and the agent's start does not register it.
    Foreign,
    /// Given, a successor nobody judged ([`succession_to_judge`] said
    /// why): its verdict recorded (a note, or High when a library's
    /// identity is not confirmed).
    Succession,
    /// Given, and it took its role while this role was held: nothing
    /// recorded, so a long-running process whose library a package upgrade
    /// replaced on disk since is no High (the re-check of #582, N4).
    Held,
}

/// [`AtStart`] of a verdict: `succession` when [`succession_to_judge`]
/// gave a reason, `given` the verdict's.
pub fn at_start(succession: bool, given: bool) -> AtStart {
    match (given, succession) {
        (false, _) => AtStart::Foreign,
        (true, true) => AtStart::Succession,
        (true, false) => AtStart::Held,
    }
}

/// `FS_GRANT`'s slot as aya reads it (`common::wire::FsGrant`).
#[derive(Clone, Copy)]
#[repr(transparent)]
struct PodFsGrant(common::wire::FsGrant);

// SAFETY: `FsGrant` is `#[repr(C)]` over u32, u32, u64 — no padding, every
// bit pattern valid; `PodFsGrant` is `#[repr(transparent)]`.
unsafe impl aya::Pod for PodFsGrant {}

/// `CLOCK_MONOTONIC` in nanoseconds: the eBPF programs' clock
/// (`bpf_ktime_get_ns`), which a window's deadline is in.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid clock id and a timespec to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// `MEMBARRIER_CMD_GLOBAL` (`linux/membarrier.h`; `MEMBARRIER_CMD_SHARED`
/// before 4.16): `synchronize_rcu()` for the caller.
const MEMBARRIER_CMD_GLOBAL: libc::c_long = 1;

/// How long [`quiesce`] waits where `membarrier` is refused: a program
/// run takes microseconds.
pub const QUIESCE_FALLBACK: std::time::Duration = std::time::Duration::from_millis(50);

/// Return once every run of a non-sleepable eBPF program (a tracepoint's, an
/// LSM hook's) that began before the call has ended: each run is a read-side
/// section of RCU, and `membarrier(2)`'s `MEMBARRIER_CMD_GLOBAL` is
/// `synchronize_rcu()`. Where it is refused (`EINVAL` with `nohz_full` CPUs)
/// a sleep of [`QUIESCE_FALLBACK`] stands in for it. True: the kernel's grace
/// period; false: the sleep.
pub fn quiesce() -> bool {
    // SAFETY: membarrier(2) with a command, flags 0 and cpu 0 (unused
    // without MEMBARRIER_CMD_FLAG_CPU), no pointers.
    let rc = unsafe { libc::syscall(libc::SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0) };
    if rc != 0 {
        std::thread::sleep(QUIESCE_FALLBACK);
    }
    rc == 0
}

/// The re-check of #582 (N2): the last signed trusted-installer window
/// granted this boot (`FS_GRANT[0]` of this boot's session): its deadline
/// (monotonic ns, a new grant's differs) and whether it is open now.
/// `None`: none granted this boot.
pub fn window_grant(bpffs_root: &Path) -> Result<Option<(u64, bool)>> {
    let (grant, session) = read_grant(bpffs_root)?;
    Ok((grant.nonce != 0 && grant.nonce == session)
        .then(|| (grant.expires_ns, grant.active(monotonic_ns(), session))))
}

/// The review of #582 (F4): whether a signed trusted-installer window is
/// open now — the kernel hooks' own test (`FS_GRANT[0]` against this
/// boot's `AGENT_SESSION[0]`, `common::wire::FsGrant::active`), read from
/// the pins under `bpffs_root`. A read handle: the caller must be a
/// protected pid while the guard enforces.
pub fn window_open(bpffs_root: &Path) -> Result<bool> {
    let (grant, session) = read_grant(bpffs_root)?;
    Ok(grant.active(monotonic_ns(), session))
}

/// `FS_GRANT[0]` and `AGENT_SESSION[0]` read from the pins.
fn read_grant(bpffs_root: &Path) -> Result<(common::wire::FsGrant, u32)> {
    let open = |name: &str| -> Result<MapData> {
        let pin = bpffs_root.join(name);
        MapData::from_pin(&pin)
            .with_context(|| format!("opening pinned {name} at {}", pin.display()))
    };
    let session: AyaArray<MapData, u32> =
        AyaArray::try_from(AyaMap::Array(open(AGENT_SESSION_MAP_NAME)?))
            .with_context(|| format!("{AGENT_SESSION_MAP_NAME} is not an Array<u32>"))?;
    let session = session
        .get(&0, 0)
        .with_context(|| format!("reading {AGENT_SESSION_MAP_NAME}[0]"))?;
    let grant: AyaArray<MapData, PodFsGrant> =
        AyaArray::try_from(AyaMap::Array(open(FS_GRANT_MAP_NAME)?))
            .with_context(|| format!("{FS_GRANT_MAP_NAME} is not an Array<FsGrant>"))?;
    let grant = grant
        .get(&0, 0)
        .with_context(|| format!("reading {FS_GRANT_MAP_NAME}[0]"))?;
    Ok((grant.0, session))
}

/// The review of #582 (F2 c): name of the pinned `ROLE_WRITE_INODES` map
/// (mirrors `agent-ebpf/src/inode_protect.rs`): the protected inodes one
/// role alone may change, valued by that role.
pub const ROLE_WRITE_INODES_MAP_NAME: &str = "ROLE_WRITE_INODES";
/// Name of the pinned `PROTECTED_IGEN` map (mirrors
/// `agent-ebpf/src/inode_protect.rs`): the generation a `PROTECTED_INODES`
/// entry was registered with, which its clean-up at the inode's destruction
/// compares.
pub const PROTECTED_IGEN_MAP_NAME: &str = "PROTECTED_IGEN";
/// The watchdog's role as the eBPF object's `OWN_EXE_INODES` values it
/// (`ROLE_WATCHDOG`; the agent is 2).
pub const WATCHDOG_EXE_ROLE: u8 = 1;

/// An inode key as the eBPF maps store it.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct PodInodeKey(common::wire::InodeKey);
// SAFETY: `InodeKey` is `#[repr(C)]`, two `u64`, no padding.
unsafe impl aya::Pod for PodInodeKey {}

/// Lot 2.4b (fix round 3 of #662, HGB): every entry of the pinned
/// `ROLE_WRITE_INODES` at `bpffs_root` withdrawn — in a set this start did
/// not load (the handover's directory), whose roles are by ITS binaries
/// (its frozen `OWN_EXE_INODES`, its window's successors): a rollback's
/// restored copies and an upgrade's new binaries are other inodes, so the
/// watchdog's own chain stayed refused to the watchdog there (EPERM) for as
/// long as that set stayed attached. The family's exemption of that set
/// still applies to them; this start's own set keeps each role's rule (the
/// watchdog registers its chain there at every open). How many.
pub fn withdraw_role_inodes(bpffs_root: &Path) -> Result<usize> {
    let pin = bpffs_root.join(ROLE_WRITE_INODES_MAP_NAME);
    let data = MapData::from_pin(&pin).with_context(|| {
        format!(
            "opening pinned {ROLE_WRITE_INODES_MAP_NAME} at {}",
            pin.display()
        )
    })?;
    let mut roles: AyaHashMap<MapData, PodInodeKey, u8> =
        AyaHashMap::try_from(AyaMap::HashMap(data)).with_context(|| {
            format!("{ROLE_WRITE_INODES_MAP_NAME} is not a HashMap<InodeKey, u8>")
        })?;
    let keys: Vec<PodInodeKey> = roles.keys().filter_map(|k| k.ok()).collect();
    let mut n = 0;
    for k in keys {
        if roles.remove(&k).is_ok() {
            n += 1;
        }
    }
    Ok(n)
}

/// The review of #582 (F2 c): the regular file at `path` (never a link's
/// target) protected for role `role` alone — in the pinned
/// `PROTECTED_INODES` like the agent's other chains (no write, truncation,
/// rename, link or removal by a caller outside the family, outside a
/// trusted-installer window) and in `ROLE_WRITE_INODES`, which takes the
/// family's exemption from every caller but that role's binary. The
/// watchdog's witness chain: the agent reads it, never writes it. Its key.
pub fn protect_for_role(
    bpffs_root: &Path,
    path: &Path,
    role: u8,
) -> Result<common::wire::InodeKey> {
    use std::os::unix::fs::MetadataExt;
    let meta =
        std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(anyhow!("{} is not a regular file", path.display()));
    }
    let key = common::wire::InodeKey {
        dev: cgroup_guard::stat_dev_to_kernel_dev(meta.dev()),
        ino: meta.ino(),
    };
    let open = |name: &str| -> Result<AyaHashMap<MapData, PodInodeKey, u8>> {
        let pin = bpffs_root.join(name);
        let data = MapData::from_pin(&pin)
            .with_context(|| format!("opening pinned {name} at {}", pin.display()))?;
        AyaHashMap::try_from(AyaMap::HashMap(data))
            .with_context(|| format!("{name} is not a HashMap<InodeKey, u8>"))
    };
    let mut roles = open(ROLE_WRITE_INODES_MAP_NAME)?;
    // the re-check of #582 (N6): the role's earlier chains (set aside by a
    // cut or a rotation) leave the small pinned map, as at the agent's start
    let stale: Vec<PodInodeKey> = roles
        .iter()
        .filter_map(|e| e.ok())
        .filter(|(k, v)| *v == role && k.0 != key)
        .map(|(k, _)| k)
        .collect();
    for k in stale {
        let _ = roles.remove(&k);
    }
    roles.insert(&PodInodeKey(key), &role, 0).with_context(|| {
        format!(
            "registering {} in {ROLE_WRITE_INODES_MAP_NAME}",
            path.display()
        )
    })?;
    // no generation recorded: an earlier registration's on this number goes,
    // and a clean-up that read it has ended before the entry is written
    if let Ok(d) = MapData::from_pin(bpffs_root.join(PROTECTED_IGEN_MAP_NAME)) {
        if let Ok(mut g) = AyaHashMap::<MapData, PodInodeKey, u32>::try_from(AyaMap::HashMap(d)) {
            if g.remove(&PodInodeKey(key)).is_ok() {
                quiesce();
            }
        }
    }
    open(cgroup_guard::PROTECTED_INODES_MAP_NAME)?
        .insert(
            &PodInodeKey(key),
            &(common::wire::FS_PROTECT_MUTATE | common::wire::FS_PROTECT_WRITE),
            0,
        )
        .with_context(|| {
            format!(
                "registering {} in {}",
                path.display(),
                cgroup_guard::PROTECTED_INODES_MAP_NAME
            )
        })?;
    Ok(key)
}

/// The pinned map of this boot's session nonce (mirrors the eBPF object's
/// `AGENT_SESSION`).
pub const AGENT_SESSION_MAP_NAME: &str = "AGENT_SESSION";
/// The pinned map of the trusted-installer window's kernel half (mirrors
/// the eBPF object's `FS_GRANT`).
pub const FS_GRANT_MAP_NAME: &str = "FS_GRANT";

/// Lot 370 (F10-4): the `oom_score_adj` the agent and the watchdog hold —
/// the host OOM killer's last pick (its SIGKILL no hook can refuse: a root
/// that exhausts the memory with every other process exempt chose the
/// moment the agent's role fell vacant). Not -1000, which also exempts a
/// process from its own memory cgroup's OOM: a leak past the unit's
/// `MemoryMax` must end in a kill and a restart, not hang or press on the
/// host. The units set it (`OOMScoreAdjust=-999`); each process writes it
/// again at its start ([`pin_oom_score_adj`]), whoever started it.
pub const PINNED_OOM_SCORE_ADJ: i32 = -999;

/// Lot 370 (F10-4): write [`PINNED_OOM_SCORE_ADJ`] to the calling
/// process's `oom_score_adj` unless it holds it already (lowering it takes
/// `CAP_SYS_RESOURCE`). `Ok(None)`: it held it; `Ok(Some(previous))`:
/// written.
pub fn pin_oom_score_adj() -> std::io::Result<Option<i32>> {
    let path = Path::new("/proc/self/oom_score_adj");
    let now = kernel_roots::read_to_string(path)?;
    let now = now.trim().parse::<i32>().map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{path:?}: {e}"))
    })?;
    if now == PINNED_OOM_SCORE_ADJ {
        return Ok(None);
    }
    kernel_roots::write(path, PINNED_OOM_SCORE_ADJ.to_string())?;
    Ok(Some(now))
}

/// BUG-011 (PHASE 15.1): name of the pinned `PROTECTED_OBSERVERS`
/// map (mirrors the `#[map]` declaration in
/// `agent-ebpf/src/ptrace_check.rs`). The agent's
/// `spawn_watchdog_exempt_refresh` timer writes verified observer
/// PIDs here; the `ptrace_access_check` LSM hook reads it on each
/// fire. Pinned by-name so the registration survives agent restart.
pub const PROTECTED_OBSERVERS_MAP_NAME: &str = "PROTECTED_OBSERVERS";

/// Single bpffs directory holding every pinned anti-tamper object.
/// Pre-extraction commit history (Tappa 7 task 6 #2 / #2b) pinned the
/// six anti-tamper maps + the seven LSM programs + links here. One
/// self-contained namespace lets the watchdog and `nn-admin`
/// enumerate the pinned set by listing it, and keeps
/// `EbpfLoader::default_map_pin_directory` (maps) and `FdLink::pin` (links)
/// sharing one root.
pub const DEFAULT_BPFFS_ROOT: &str = "/sys/fs/bpf/northnarrow";

/// Lot 2.4b: the suffix of the handover directory ([`handover_dir`]).
pub const HANDOVER_SUFFIX: &str = "-handover";

/// Lot 2.4b: where an upgrade moves the predecessor's pin root instead of
/// removing it (`<root>-handover`, beside it: under the prefix the BPF
/// guard keeps from foreign handles). Its links stay pinned, its deny hooks
/// enforcing, until the new agent has attached and verified every one of
/// its programs in a fresh `root` and releases them
/// ([`held::release_predecessor`]). `None` for a root with no name.
pub fn handover_dir(root: &Path) -> Option<PathBuf> {
    let name = root.file_name()?;
    let mut n = name.to_os_string();
    n.push(HANDOVER_SUFFIX);
    Some(root.with_file_name(n))
}

/// Lot 2.4b (the fix round of #662, F3): the suffix of the pin root an old
/// agent makes for its successor before its controlled stop
/// ([`next_root_dir`]).
pub const NEXT_SUFFIX: &str = "-next";

/// Lot 2.4b (the fix round of #662, F3): the next pin root's path beside
/// `root` (`<root>-next`): made and kept by the old set, renamed to the
/// root's name by the installer once the root is moved aside.
pub fn next_root_dir(root: &Path) -> Option<PathBuf> {
    let mut n = root.file_name()?.to_os_string();
    n.push(NEXT_SUFFIX);
    Some(root.with_file_name(n))
}

/// `statfs(2)` magic for a BPF filesystem mount (`uapi/linux/magic.h`
/// `BPF_FS_MAGIC`). Used to fail *soft* with an actionable message
/// when `/sys/fs/bpf` isn't a bpffs mount, rather than letting aya
/// surface an opaque `BPF_OBJ_PIN` errno from deep inside `load()`.
const BPF_FS_MAGIC: i64 = 0xcafe_4a11;

/// Mode for [`DEFAULT_BPFFS_ROOT`]. `0700`: only root may list or
/// unlink the pins. This matters beyond hygiene — an unprivileged
/// `unlink` of a pinned *link* would detach a live LSM hook, and
/// unlinking a pinned *map* re-opens the split-brain on the next
/// agent restart.
const PIN_ROOT_MODE: u32 = 0o700;

/// Prepare the bpffs pin directory and return the path to hand to
/// [`aya::EbpfLoader::default_map_pin_directory`]. Returns `None` when bpffs is
/// unavailable: the caller then loads the eBPF object WITHOUT
/// pinning so the sensor half of the agent still runs (anti-tamper
/// cross-restart persistence is forfeited until the host gains a
/// bpffs mount). This mirrors the warn-and-continue stance the rest
/// of anti-tamper takes — losing persistence must not cost the
/// operator their telemetry.
pub fn prepare_pin_root() -> Option<&'static Path> {
    let root = Path::new(DEFAULT_BPFFS_ROOT);
    let mount = root.parent().unwrap_or_else(|| Path::new("/sys/fs/bpf"));

    if !is_bpffs(mount) {
        warn!(
            path = %mount.display(),
            "anti-tamper: {} is not a bpffs mount — anti-tamper maps will NOT \
             persist across restart (split-brain risk on respawn). Mount it: \
             `mount -t bpf bpf /sys/fs/bpf`. Continuing with sensors only.",
            mount.display()
        );
        return None;
    }

    // External audit ATP-007 (NN-AUD-260): a pin root that is a symbolic
    // link is never followed — the chmod below and the agent's
    // registration of every pin under the root would have reached the
    // link's target (another product's pin directory). Not used: the
    // hooks attach without pins, and the agent refuses to start
    // (`pin_root_refusal`).
    if let Some(why) = pin_root_refusal_at(root) {
        error!("anti-tamper: {why}");
        return None;
    }

    match std::fs::DirBuilder::new()
        .mode(PIN_ROOT_MODE)
        .recursive(true)
        .create(root)
    {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            warn!(
                error = %e, path = %root.display(),
                "anti-tamper: could not create bpffs pin dir — continuing \
                 unpinned (sensors only, no anti-tamper persistence)"
            );
            return None;
        }
    }

    // Re-assert mode unconditionally: a pre-existing dir from an
    // older build (or a loosened one) must not keep wider perms.
    // No chown — bpffs inodes are kernel-owned root:root and we
    // already required root to get this far. The directory itself
    // (`lstat`): a link created after the check above is not chmodded
    // through.
    if let Ok(meta) = crate::kernel_roots::symlink_metadata(root) {
        if meta.is_dir() && (meta.permissions().mode() & 0o7777) != PIN_ROOT_MODE {
            if let Err(e) =
                std::fs::set_permissions(root, std::fs::Permissions::from_mode(PIN_ROOT_MODE))
            {
                warn!(
                    error = %e, path = %root.display(),
                    "anti-tamper: could not chmod 0700 the bpffs pin dir \
                     (pins still created; dir perms wider than intended)"
                );
            }
        }
    }

    Some(root)
}

/// External audit ATP-007 (NN-AUD-260): why the pin root is not used
/// although bpffs is mounted — [`DEFAULT_BPFFS_ROOT`] is a symbolic link,
/// or something other than a directory. `None` when it is a directory, is
/// absent (created at the first [`prepare_pin_root`]), or bpffs is not
/// mounted (that degraded mode is logged by [`prepare_pin_root`]). The
/// agent counts `Some` as a failed protection step and refuses to start.
pub fn pin_root_refusal() -> Option<String> {
    let root = Path::new(DEFAULT_BPFFS_ROOT);
    let mount = root.parent().unwrap_or_else(|| Path::new("/sys/fs/bpf"));
    if !is_bpffs(mount) {
        return None;
    }
    pin_root_refusal_at(root)
}

/// [`pin_root_refusal`] for `root`, whatever filesystem holds it.
pub fn pin_root_refusal_at(root: &Path) -> Option<String> {
    let meta = crate::kernel_roots::symlink_metadata(root).ok()?;
    if meta.file_type().is_symlink() {
        let target = crate::kernel_roots::read_link(root)
            .map(|t| t.display().to_string())
            .unwrap_or_else(|_| "?".to_string());
        return Some(format!(
            "the bpffs pin root {} is a symbolic link (-> {target}): not followed — the agent \
             would set its mode on, pin into and protect the link's target. Remove the link (it \
             goes with a remount of /sys/fs/bpf)",
            root.display()
        ));
    }
    (!meta.is_dir()).then(|| {
        format!(
            "the bpffs pin root {} exists and is not a directory: not used",
            root.display()
        )
    })
}

/// `true` iff `p` resides on a bpffs mount. A `statfs` failure or a
/// non-bpffs magic both return `false` — the caller treats either as
/// "pinning unavailable" and degrades gracefully.
fn is_bpffs(p: &Path) -> bool {
    let Ok(c_path) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; `s` is a
    // fully-owned `statfs` out-param the kernel initialises on
    // success. We only read `f_type` and only when the call
    // returned 0.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut s) } != 0 {
        return false;
    }
    s.f_type as i64 == BPF_FS_MAGIC
}

/// Read `/proc/self/comm` and return it as an owned `String` with
/// the trailing newline stripped. Returns an error if the file is
/// missing or unreadable — both shouldn't happen for our own PID.
pub fn read_self_comm() -> Result<String> {
    // lot 311 (N6): read as bytes — a `comm` need not be UTF-8
    let raw =
        crate::kernel_roots::read_all("/proc/self/comm").context("reading /proc/self/comm")?;
    Ok(String::from_utf8_lossy(&raw)
        .trim_end_matches('\n')
        .to_string())
}

/// Read `/proc/<pid>/comm` and return it as an owned `String`.
/// Returns `None` if the file does not exist (process gone) or
/// cannot be read for any other reason — callers treat both
/// outcomes as "this PID is no longer ours."
///
/// `comm` is the kernel-stamped 15-char-plus-NUL `TASK_COMM_LEN`
/// field, set on exec and updatable via `prctl(PR_SET_NAME)`. We
/// use it rather than `cmdline` because comm is the value the
/// kernel itself uses internally; cmdline can be rewritten via
/// `/proc/self/cmdline` write from userland. Neither defeats a
/// motivated attacker — comm is a sanity check for PID recycling
/// race, not a security primitive.
pub fn read_proc_comm(pid: u32) -> Option<String> {
    // lot 311 (N6): read as bytes — a `comm` need not be UTF-8
    crate::kernel_roots::read_all(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| {
            String::from_utf8_lossy(&s)
                .trim_end_matches('\n')
                .to_string()
        })
}

/// bpffs pin paths for one LSM hook. Keeps the path key the
/// **human-readable hook name** (`task_kill`, `ptrace_access_check`,
/// …) so an operator listing [`DEFAULT_BPFFS_ROOT`] sees
/// self-describing names. The kernel truncates aya's program *name*
/// (the Rust fn symbol) to 15 chars, so e.g. `bpftool prog show
/// name` reports `ptrace_access_c` — that truncation is a
/// *verification-harness* concern only; nothing here or in
/// `bpf_get_object` cares about the kernel prog name.
///
/// Two **separate** pins per hook, both required:
/// - `prog_<hook>` keeps the kernel *program* object loaded.
/// - `link_<hook>` keeps the *attachment* live — this is the one
///   that makes the hook keep **firing** across the agent
///   death→respawn gap. A pinned program with no pinned link is a
///   loaded-but-inert program; the link pin is the survivability
///   primitive (see `aya` `programs/links.rs` `FdLink::pin` /
///   `PinnedLink::from_pin`).
pub fn lsm_pin_paths(root: &Path, hook_name: &str) -> (PathBuf, PathBuf) {
    (
        root.join(format!("prog_{hook_name}")),
        root.join(format!("link_{hook_name}")),
    )
}

/// Best-effort unlink of a stale/crashed-state pin. A leftover pin
/// file whose backing kernel object is gone (or is corrupt on disk)
/// must never wedge agent startup: we remove it and fall through to
/// a fresh attach. `NotFound` is success (already gone).
///
/// Fix round 3 of #567: the descriptor the agent holds for that pin (or
/// for the pins below it, a directory) is dropped first ([`held::release`]):
/// the agent's own purge still detaches what it retires.
pub fn purge_stale_pin(path: &Path) {
    #[cfg(target_os = "linux")]
    held::release(path);
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!(
            error = %e, path = %path.display(),
            "anti-tamper: could not unlink stale pin (continuing to fresh attach)"
        ),
    }
}

/// Transient attach used only when bpffs is unavailable: the hook
/// works for *this* boot but is detached on agent exit. Mirrors the
/// "degrade, keep telemetry" stance the rest of anti-tamper takes —
/// no bpffs ⇒ no cross-restart persistence, but the agent still
/// defends itself while it is alive.
pub fn attach_transient(
    ebpf: &mut Ebpf,
    program_name: &str,
    hook_name: &str,
    btf: &Btf,
) -> Result<()> {
    let prog: &mut Lsm = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not an LSM program"))?;
    prog.load(hook_name, btf)
        .with_context(|| format!("verifier rejected LSM program `{program_name}`"))?;
    prog.attach()
        .with_context(|| format!("attaching LSM program `{program_name}` to hook `{hook_name}`"))?;
    Ok(())
}

/// Lot 2.4b: the LSM programs of the agent's set that [`attach_set_lsm`]
/// pins under their own program's name (`prog_<program>`,
/// `link_<program>`) — the observers, sensors and guards that lived with
/// the agent's process until then: about twenty of its LSM links detached
/// at every restart, upgrade or crash, for the seconds until the next start
/// attached its own (6.7 s on 5.15, 10.2 s on 6.8, measured). A start takes
/// a previous start's pin of one of them for that start's
/// ([`previous_set_pin`]): this start replaces it when it attaches the
/// program (attach before purge), or retires it ([`retire_unattached_set`])
/// when it does not; the BPF guard registers their link pins' names from
/// its census on (some attach after it).
pub const SET_PINNED_BY_NAME: [&str; 21] = [
    // before the census: the exec sensor, the exec quarantine's and the
    // exec policy's checks, the kernel-read option's `locked_down` guard
    "exec_check_lsm",
    "execq_exec_failed",
    "exec_env_lsm",
    "execmap_check",
    "kernel_read_guard",
    // after it: the exploit guard, the FIM observers and the file-open
    // sensor's, `task_free`'s buffer release, the connect deny
    "epg_lite_capable",
    "epg_lite_exec",
    "epg_lite_file_open",
    "fim_setattr_observe",
    "fim_create_observe",
    "fim_unlink_observe",
    "fim_rename_observe",
    "fim_link_observe",
    "fim_file_open_observe",
    "fim_file_open_sensor",
    "fim_write_intent_observe",
    "fim_close_emit_observe",
    "open_sensor_rmdir",
    "fim_file_cap_observe",
    "nn_task_free",
    "socket_connect_deny",
];

/// Lot 2.4b (fix round, F1): the hook each program of
/// [`SET_PINNED_BY_NAME`] attaches on, in the same order. [`attach_set_lsm`]
/// refuses any other, and the census loads a program of the set it has not
/// loaded yet on this hook ([`load_set_program`]) to compare a previous
/// start's pinned program with this start's by tag.
pub const SET_HOOKS: [(&str, &str); 21] = [
    ("exec_check_lsm", "bprm_check_security"),
    ("execq_exec_failed", "file_free_security"),
    ("exec_env_lsm", "bprm_check_security"),
    ("execmap_check", "mmap_file"),
    ("kernel_read_guard", "locked_down"),
    ("epg_lite_capable", "capable"),
    ("epg_lite_exec", "bprm_check_security"),
    ("epg_lite_file_open", "file_open"),
    ("fim_setattr_observe", "inode_setattr"),
    ("fim_create_observe", "inode_create"),
    ("fim_unlink_observe", "inode_unlink"),
    ("fim_rename_observe", "inode_rename"),
    ("fim_link_observe", "inode_link"),
    ("fim_file_open_observe", "file_open"),
    ("fim_file_open_sensor", "file_open"),
    ("fim_write_intent_observe", "file_permission"),
    ("fim_close_emit_observe", "file_free_security"),
    ("open_sensor_rmdir", "inode_rmdir"),
    ("fim_file_cap_observe", "inode_post_setxattr"),
    ("nn_task_free", "task_free"),
    ("socket_connect_deny", "socket_connect"),
];

/// Lot 2.4b (fix round, F1): the hook of `program` in [`SET_HOOKS`].
pub fn set_hook(program: &str) -> Option<&'static str> {
    SET_HOOKS
        .iter()
        .find(|(p, _)| *p == program)
        .map(|(_, h)| *h)
}

/// Lot 2.4b (fix round, F1): load — not attach — this start's `program` of
/// the set pinned by name on its hook ([`SET_HOOKS`]), so its kernel tag can
/// be read before the program is attached: the census takes a previous
/// start's pinned program for that start's only when its tag is this
/// start's program's. A program loaded already is left as it is;
/// [`attach_set_lsm`] attaches this load later (no second load).
pub fn load_set_program(ebpf: &mut Ebpf, program: &str, btf: &Btf) -> Result<()> {
    let hook = set_hook(program)
        .ok_or_else(|| anyhow!("{program} is not one of the set's programs pinned by name"))?;
    let prog: &mut Lsm = ebpf
        .program_mut(program)
        .ok_or_else(|| anyhow!("program {program} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program} is not an LSM program"))?;
    if prog.fd().is_err() {
        prog.load(hook, btf)
            .with_context(|| format!("verifier rejected LSM program `{program}`"))?;
    }
    Ok(())
}

/// Lot 2.4b: the pin root the agent's start pins its set in, set once by
/// the start ([`pin_set_in`]) — not set, [`attach_set_lsm`] attaches for
/// the process's life (a test, a tool, a host without bpffs).
static SET_ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Lot 2.4b: the start's pin root for [`attach_set_lsm`] (the first call
/// wins: one start per process).
pub fn pin_set_in(root: &Path) {
    let _ = SET_ROOT.set(root.to_path_buf());
}

/// Lot 2.4b: the pin root [`pin_set_in`] gave, if any.
pub fn set_root() -> Option<&'static Path> {
    SET_ROOT.get().map(PathBuf::as_path)
}

/// Lot 2.4b: attach `program_name` (one of [`SET_PINNED_BY_NAME`]) on
/// `hook_name` the way the deny hooks are: this start's program attached
/// before a previous start's pins of it go, then pinned and held under its
/// own name in the start's pin root — it keeps running through the
/// agent's restart, upgrade or crash. Without a pin root
/// ([`pin_set_in`] not called), or for a program not listed (refused: the
/// census and [`retire_unattached_set`] know only the listed), as
/// before: for the process's life.
pub fn attach_set_lsm(
    ebpf: &mut Ebpf,
    program_name: &str,
    hook_name: &str,
    btf: &Btf,
) -> Result<()> {
    if !SET_PINNED_BY_NAME.contains(&program_name) {
        anyhow::bail!("{program_name} is not one of the set's programs pinned by name");
    }
    // fix round (F1): on its listed hook only — the census may have loaded
    // it there already
    if set_hook(program_name) != Some(hook_name) {
        anyhow::bail!(
            "{program_name} attaches on {:?}, not {hook_name}",
            set_hook(program_name)
        );
    }
    let Some(root) = set_root() else {
        return attach_transient(ebpf, program_name, hook_name, btf);
    };
    reattach_fresh_as(ebpf, program_name, hook_name, btf, root, program_name).map(drop)
}

/// Lot 2.4b: retire `program_name`'s pins in the start's pin root (a
/// caller that unloads the program again: the exploit guard's all or
/// none).
pub fn retire_set_lsm(program_name: &str) {
    if let Some(root) = set_root() {
        retire_set_lsm_in(root, program_name);
    }
}

/// [`retire_set_lsm`] in `root`: the program's link pin, then its program
/// pin.
fn retire_set_lsm_in(root: &Path, program_name: &str) {
    let (prog_path, link_path) = lsm_pin_paths(root, program_name);
    purge_stale_pin(&link_path);
    purge_stale_pin(&prog_path);
}

/// Lot 2.4b: whether `name`, an entry of the pin root, is a pin of one of
/// [`SET_PINNED_BY_NAME`] (`prog_<program>`, `link_<program>`) — what the
/// census takes for a previous start's when its object runs a program of
/// that name, not for a foreign entry.
pub fn previous_set_pin(name: &str) -> Option<&'static str> {
    let program = name
        .strip_prefix("link_")
        .or_else(|| name.strip_prefix("prog_"))?;
    SET_PINNED_BY_NAME.iter().copied().find(|p| *p == program)
}

/// Lot 2.4b: once the start attached its set, the pins of
/// [`SET_PINNED_BY_NAME`] in `root` that this process does not hold — a
/// previous start's program this one does not run (its option is off now,
/// its attach was refused) — unlinked: what the operator turned off does
/// not go on running from a pin. The paths retired.
pub fn retire_unattached_set(root: &Path) -> Vec<PathBuf> {
    let held: std::collections::HashSet<PathBuf> =
        held::held_now().into_iter().map(|(p, _, _)| p).collect();
    let mut retired = Vec::new();
    for program in SET_PINNED_BY_NAME {
        let (prog_path, link_path) = lsm_pin_paths(root, program);
        for path in [link_path, prog_path] {
            if held.contains(&path) || std::fs::symlink_metadata(&path).is_err() {
                continue;
            }
            purge_stale_pin(&path);
            retired.push(path);
        }
    }
    retired
}

/// Attach an LSM **deny** hook with cross-restart persistence, ALWAYS
/// freshly — never reusing the prior boot's pinned link. This is the
/// BUG-024 fix for the `FS_PROTECT_EVENTS` producers (the `inode_*` deny
/// hooks): reusing the pinned link kept the prior boot's program bound to
/// the prior (pinned) ring, desyncing the new boot's consumer. Here each
/// boot loads + attaches a FRESH program (bound to this boot's fresh,
/// process-local ring), then retires the old pin.
///
/// ZERO-WINDOW ORDERING CONTRACT — **attach-NEW strictly precedes
/// purge-OLD**:
///   1. load + attach the fresh program. The prior boot's link pin (if
///      any) is STILL firing across the death→respawn gap (split-brain),
///      so now BOTH the old and new deny programs are attached — overlap,
///      never a gap. (BPF-LSM permits multiple programs per hook; any
///      non-zero verdict denies, so a double-attach is idempotent.)
///   2. ONLY THEN purge the prior boot's link + program pins. Removing the
///      old link pin detaches the OLD program; the NEW one (held by our fd
///      via `link_id`) keeps firing — a deny program is attached at every
///      instant.
///   3. pin the NEW program + link, so THIS boot's hook survives the next
///      death→respawn gap (persistence preserved).
///
/// If purge ever preceded attach, a tamper could slip through the gap — so
/// the 1→2 order is load-bearing. It is also fail-safe: if the fresh attach
/// errors, we return BEFORE purging, leaving the prior boot's pinned hook
/// intact (still protecting).
///
/// `pin_root == None` (no bpffs) ⇒ [`attach_transient`] (this boot only).
pub fn reattach_fresh(
    ebpf: &mut Ebpf,
    program_name: &str,
    hook_name: &str,
    btf: &Btf,
    pin_root: Option<&Path>,
) -> Result<()> {
    reattach_fresh_held(ebpf, program_name, hook_name, btf, pin_root).map(drop)
}

/// Lot 300: [`reattach_fresh`], the fresh link handed back once pinned —
/// its descriptor still open while the caller keeps it (`None` without a
/// pin root: the program object holds the transient link). The agent's
/// links are the ones it holds and the `link_*` pins of its pin root (the
/// BPF guard's registration and the sensor self-test's attach check read
/// those); a caller that pins in a directory of its own keeps the link, or
/// it is "detached" to both.
pub fn reattach_fresh_held(
    ebpf: &mut Ebpf,
    program_name: &str,
    hook_name: &str,
    btf: &Btf,
    pin_root: Option<&Path>,
) -> Result<Option<PinnedLink>> {
    let Some(root) = pin_root else {
        attach_transient(ebpf, program_name, hook_name, btf)?;
        warn!(
            hook = hook_name,
            "anti-tamper: deny hook attached WITHOUT pin (no bpffs) — no \
             cross-restart persistence"
        );
        return Ok(None);
    };
    reattach_fresh_as(ebpf, program_name, hook_name, btf, root, hook_name)
}

/// Lot 2.4b: [`reattach_fresh_held`]'s attach-before-purge, its pins named
/// by `pin_name` (`prog_<pin_name>`, `link_<pin_name>`): the hook's name for
/// the deny hooks, the program's for [`attach_set_lsm`]. A program this
/// process already loaded (an earlier attach of it failed) is attached
/// without a second load.
fn reattach_fresh_as(
    ebpf: &mut Ebpf,
    program_name: &str,
    hook_name: &str,
    btf: &Btf,
    root: &Path,
    pin_name: &str,
) -> Result<Option<PinnedLink>> {
    attach_fresh_beside_as(ebpf, program_name, hook_name, btf, root, pin_name)?.retire_and_pin(ebpf)
}

/// Lot 2.4d (S7 of the independent review): a fresh LSM attach whose prior
/// start's pins are NOT retired yet — both programs attached, the previous
/// one still enforcing with what it knows. The BPF guard's hooks take this
/// path: the previous start's guard keeps refusing foreign handles on the
/// agent's objects until this start's census registered them and armed
/// its mode, and only then retires ([`FreshBeside::retire_and_pin`]).
/// Retired at once, the fresh guard knew no object and observed (mode 0)
/// from the retirement to the census: a restart's foreign handle by id or
/// by pin was given. Dropped without [`FreshBeside::retire_and_pin`], the
/// fresh link lives as long as the program object (this process); the
/// previous pins stay.
#[must_use = "the previous start's pins are retired only by retire_and_pin"]
pub struct FreshBeside {
    program_name: String,
    hook_name: String,
    link_id: aya::programs::lsm::LsmLinkId,
    prog_path: PathBuf,
    link_path: PathBuf,
}

/// [`FreshBeside`] for the hook `hook_name`, pinned by its name under
/// `root` (`prog_<hook>`, `link_<hook>`).
pub fn attach_fresh_beside(
    ebpf: &mut Ebpf,
    program_name: &str,
    hook_name: &str,
    btf: &Btf,
    root: &Path,
) -> Result<FreshBeside> {
    attach_fresh_beside_as(ebpf, program_name, hook_name, btf, root, hook_name)
}

fn attach_fresh_beside_as(
    ebpf: &mut Ebpf,
    program_name: &str,
    hook_name: &str,
    btf: &Btf,
    root: &Path,
    pin_name: &str,
) -> Result<FreshBeside> {
    let (prog_path, link_path) = lsm_pin_paths(root, pin_name);

    // Step 1 — load + attach the FRESH program. A prior boot's pinned link
    // (if present) is still firing here, so old + new overlap: zero gap.
    let prog: &mut Lsm = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not an LSM program"))?;
    if prog.fd().is_err() {
        prog.load(hook_name, btf)
            .with_context(|| format!("verifier rejected LSM program `{program_name}`"))?;
    }
    let link_id = prog.attach().with_context(|| {
        format!("attaching fresh LSM program `{program_name}` to hook `{hook_name}`")
    })?;
    Ok(FreshBeside {
        program_name: program_name.to_string(),
        hook_name: hook_name.to_string(),
        link_id,
        prog_path,
        link_path,
    })
}

impl FreshBeside {
    /// The hook this attach is for.
    pub fn hook(&self) -> &str {
        &self.hook_name
    }

    /// The program this attach is of.
    pub fn program(&self) -> &str {
        &self.program_name
    }

    /// Steps 2 and 3 of [`reattach_fresh`]: the prior start's pins retired,
    /// then this attach's program and link pinned (through `held`, after
    /// the census: registered before they are named).
    pub fn retire_and_pin(self, ebpf: &mut Ebpf) -> Result<Option<PinnedLink>> {
        let FreshBeside {
            program_name,
            hook_name,
            link_id,
            prog_path,
            link_path,
        } = self;
        // Step 2 — ONLY NOW retire the prior boot's pins (MUST follow Step 1 —
        // the zero-window invariant). The new program, held by our fd via
        // `link_id`, keeps firing while the old one detaches.
        purge_stale_pin(&link_path);
        purge_stale_pin(&prog_path);

        // Step 3 — pin the fresh program + link so this boot's hook survives the
        // next death→respawn gap (split-brain persistence preserved). Fix round
        // 3 of #567: both through `held`, a descriptor of each kept for the
        // agent's life — attached while it runs, its pin removed, hidden or its
        // bpffs unmounted.
        let prog: &mut Lsm = ebpf
            .program_mut(&program_name)
            .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
            .try_into()
            .with_context(|| format!("program {program_name} is not an LSM program"))?;
        held::pin_prog(prog.fd()?, &prog_path).with_context(|| {
            format!(
                "pinning fresh LSM program `{program_name}` to {}",
                prog_path.display()
            )
        })?;
        let link = prog
            .take_link(link_id)
            .with_context(|| format!("taking ownership of fresh `{hook_name}` LSM link"))?;
        let fd_link: FdLink = link.into();
        let pinned = held::pin_link(fd_link, &link_path).with_context(|| {
            format!(
                "pinning fresh LSM link `{hook_name}` to {}",
                link_path.display()
            )
        })?;
        info!(
            hook = %hook_name,
            "anti-tamper: deny hook re-attached FRESH (attach-before-purge, zero-window) + re-pinned"
        );
        Ok(pinned)
    }
}

/// Lot 273: [`reattach_fresh`] for an `fexit` program of the deny set (the
/// cgroup move guard's lookup half, on kernel function `function`), under
/// the same zero-window contract — attach the fresh program, then purge
/// the prior boot's pins (`prog_<function>`, `link_<function>`), then pin
/// this boot's. `pin_root == None`: attached for this boot only.
pub fn reattach_fresh_fexit(
    ebpf: &mut Ebpf,
    program_name: &str,
    function: &str,
    btf: &Btf,
    pin_root: Option<&Path>,
) -> Result<()> {
    let prog: &mut FExit = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not an fexit program"))?;
    prog.load(function, btf)
        .with_context(|| format!("verifier rejected fexit program `{program_name}`"))?;
    let link_id = prog.attach().with_context(|| {
        format!("attaching fresh fexit program `{program_name}` to `{function}`")
    })?;
    let Some(root) = pin_root else {
        warn!(
            hook = function,
            "anti-tamper: deny hook attached WITHOUT pin (no bpffs) — no \
             cross-restart persistence"
        );
        return Ok(());
    };
    let (prog_path, link_path) = lsm_pin_paths(root, function);
    purge_stale_pin(&link_path);
    purge_stale_pin(&prog_path);
    held::pin_prog(prog.fd()?, &prog_path).with_context(|| {
        format!(
            "pinning fresh fexit program `{program_name}` to {}",
            prog_path.display()
        )
    })?;
    let link = prog
        .take_link(link_id)
        .with_context(|| format!("taking ownership of fresh `{function}` fexit link"))?;
    let fd_link: FdLink = link.into();
    held::pin_link(fd_link, &link_path).with_context(|| {
        format!(
            "pinning fresh fexit link `{function}` to {}",
            link_path.display()
        )
    })?;
    info!(
        hook = function,
        "anti-tamper: deny hook re-attached FRESH (attach-before-purge, zero-window) + re-pinned"
    );
    Ok(())
}

/// Lot 273b: [`reattach_fresh_fexit`] for an `fentry` program of the deny
/// set (the cgroup move guard's third program, which clears a thread's
/// stashed move at the end of the write), same contract and pins
/// (`prog_<function>`, `link_<function>`).
pub fn reattach_fresh_fentry(
    ebpf: &mut Ebpf,
    program_name: &str,
    function: &str,
    btf: &Btf,
    pin_root: Option<&Path>,
) -> Result<()> {
    let prog: &mut FEntry = ebpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("program {program_name} missing from eBPF object"))?
        .try_into()
        .with_context(|| format!("program {program_name} is not an fentry program"))?;
    prog.load(function, btf)
        .with_context(|| format!("verifier rejected fentry program `{program_name}`"))?;
    let link_id = prog.attach().with_context(|| {
        format!("attaching fresh fentry program `{program_name}` to `{function}`")
    })?;
    let Some(root) = pin_root else {
        warn!(
            hook = function,
            "anti-tamper: deny hook attached WITHOUT pin (no bpffs) — no \
             cross-restart persistence"
        );
        return Ok(());
    };
    let (prog_path, link_path) = lsm_pin_paths(root, function);
    purge_stale_pin(&link_path);
    purge_stale_pin(&prog_path);
    held::pin_prog(prog.fd()?, &prog_path).with_context(|| {
        format!(
            "pinning fresh fentry program `{program_name}` to {}",
            prog_path.display()
        )
    })?;
    let link = prog
        .take_link(link_id)
        .with_context(|| format!("taking ownership of fresh `{function}` fentry link"))?;
    let fd_link: FdLink = link.into();
    held::pin_link(fd_link, &link_path).with_context(|| {
        format!(
            "pinning fresh fentry link `{function}` to {}",
            link_path.display()
        )
    })?;
    info!(
        hook = function,
        "anti-tamper: deny hook re-attached FRESH (attach-before-purge, zero-window) + re-pinned"
    );
    Ok(())
}

// ────────────────────────────────────────────────────────────────────
// Tappa 7 task 6 Watchdog W1 — ProtectedPidsHandle (design §6.3)
// ────────────────────────────────────────────────────────────────────

/// Typed handle to the pinned `PROTECTED_PIDS` BPF map, the
/// kernel-side source of truth for which PIDs the agent's
/// `task_kill` + `ptrace_access_check` LSM hooks treat as
/// "untouchable by root".
///
/// Two construction paths cover the two consumer shapes:
/// - [`Self::open`] opens the map by **bpffs path**
///   (`MapData::from_pin`). No `Ebpf` instance, no aya loader, no
///   eBPF object load — just a path string. This is the
///   **watchdog**-facing API per design §6.3: the watchdog binary
///   never loads any program, but needs to delete the agent's PID
///   from the map on agent death (the layer-2 recycled-PID race
///   close).
/// - [`Self::from_ebpf`] borrows the already-loaded `MapData`
///   from an existing `Ebpf` instance. This is the
///   **agent**-facing API: the agent has already loaded its eBPF
///   object (which contains `PROTECTED_PIDS`); reusing that
///   in-process `MapData` avoids opening a second userspace fd on
///   the same kernel map AND supports the no-bpffs degraded path
///   where the map is loaded but not pinned.
///
/// Both constructors yield the same surface
/// (`insert`/`evict`/`contains`/`pids`); the generic storage
/// parameter [`T`] hides the differing aya borrow shapes from
/// callers.
#[derive(Debug)]
pub struct ProtectedPidsHandle<T = MapData> {
    map: AyaHashMap<T, u32, u8>,
}

impl ProtectedPidsHandle<MapData> {
    /// Watchdog-facing constructor. Opens the pinned
    /// `PROTECTED_PIDS` map at
    /// `<bpffs_root>/PROTECTED_PIDS` (default
    /// `/sys/fs/bpf/northnarrow/PROTECTED_PIDS`). Fails if the
    /// pin file is missing (no agent has loaded a pinned map at
    /// this bpffs yet) or if the file exists but is not a valid
    /// pinned BPF map of shape `HashMap<u32, u8>`.
    ///
    /// The returned handle owns its `MapData` (a fresh userspace
    /// fd on the kernel map); dropping the handle drops the fd
    /// but leaves the pinned kernel object intact — the bpffs
    /// pin is the persistence mechanism, the userspace handle is
    /// just a window onto it.
    pub fn open(bpffs_root: &Path) -> Result<Self> {
        let pin_path = bpffs_root.join(PROTECTED_PIDS_MAP_NAME);
        let map_data = MapData::from_pin(&pin_path).with_context(|| {
            format!(
                "opening pinned {} at {}",
                PROTECTED_PIDS_MAP_NAME,
                pin_path.display()
            )
        })?;
        // aya's `HashMap::try_from` accepts the `Map` enum (not
        // `MapData` directly), so wrap the freshly-opened
        // `MapData` in `Map::HashMap` before the cast. The
        // resulting handle owns the `Map::HashMap(_)` storage
        // — a single `MapData` worth of state, just wrapped.
        let map = AyaMap::HashMap(map_data);
        let map = AyaHashMap::try_from(map)
            .with_context(|| format!("{} is not a HashMap<u32, u8>", PROTECTED_PIDS_MAP_NAME))?;
        Ok(Self { map })
    }
}

impl<'a> ProtectedPidsHandle<&'a mut MapData> {
    /// Agent-facing constructor. Borrows the
    /// already-loaded `PROTECTED_PIDS` map from an existing
    /// `Ebpf` instance. Works regardless of whether the map is
    /// pinned (which matters for the no-bpffs degraded path the
    /// agent supports). Fails if the eBPF object doesn't contain
    /// a map named [`PROTECTED_PIDS_MAP_NAME`] or if the map's
    /// key/value types don't match `HashMap<u32, u8>`.
    pub fn from_ebpf(ebpf: &'a mut Ebpf) -> Result<Self> {
        let map = ebpf
            .map_mut(PROTECTED_PIDS_MAP_NAME)
            .ok_or_else(|| anyhow!("map {PROTECTED_PIDS_MAP_NAME} missing from eBPF object"))?;
        let map = AyaHashMap::try_from(map)
            .with_context(|| format!("{PROTECTED_PIDS_MAP_NAME} is not a HashMap<u32, u8>"))?;
        Ok(Self { map })
    }
}

// Write-side methods require BorrowMut<MapData>. Both Open
// (`MapData` owned) and FromEbpf (`&mut MapData` borrowed)
// satisfy this — owned types impl BorrowMut for themselves.
impl<T> ProtectedPidsHandle<T>
where
    T: BorrowMut<MapData>,
{
    /// Insert `pid` into `PROTECTED_PIDS` as the agent or the watchdog:
    /// protected and exempt ([`pid_role::AGENT`]). `BPF_ANY` upsert
    /// semantics: an entry that already exists is overwritten, so
    /// re-inserting the same PID after an eviction race is fine.
    ///
    /// R14a: the value is the pid's roles (`common::wire::pid_role`); it
    /// was always `1`, which the hooks still read as both roles.
    pub fn insert(&mut self, pid: u32) -> Result<()> {
        self.insert_role(pid, pid_role::AGENT)
    }

    /// R14a: insert `pid` with `role` — [`pid_role::WORKER`] for a worker
    /// of the agent (protected, never exempt). A role that is not a known
    /// one is refused: no write could make a pid exempt by accident.
    pub fn insert_role(&mut self, pid: u32, role: u8) -> Result<()> {
        if role != pid_role::AGENT && role != pid_role::WORKER {
            return Err(anyhow!("role {role:#x} is not a PROTECTED_PIDS role"));
        }
        self.map
            .insert(&pid, &role, 0)
            .with_context(|| format!("inserting PID {pid} into {PROTECTED_PIDS_MAP_NAME}"))?;
        Ok(())
    }

    /// Remove `pid` from `PROTECTED_PIDS`. Returns Ok if the PID
    /// was present and removed, OR if it was already absent
    /// (idempotent eviction — the watchdog's pidfd-driven death
    /// detection may race against the agent's own
    /// `evict_stale_pids` at startup, and either order is fine).
    /// Other errors (e.g. kernel rejecting the syscall) propagate.
    pub fn evict(&mut self, pid: u32) -> Result<()> {
        match self.map.remove(&pid) {
            Ok(()) => Ok(()),
            Err(e) => {
                // aya (0.13 and 0.14) surfaces "key not found" via a
                // SyscallError carrying io_error == NotFound.
                // Treat that as idempotent success.
                if is_not_found_err(&e) {
                    Ok(())
                } else {
                    Err(anyhow!(e)).with_context(|| {
                        format!("evicting PID {pid} from {PROTECTED_PIDS_MAP_NAME}")
                    })
                }
            }
        }
    }
}

// Read-side methods only need Borrow<MapData>.
impl<T> ProtectedPidsHandle<T>
where
    T: Borrow<MapData>,
{
    /// `true` if `pid` is currently in the map. Any aya error
    /// other than "key not found" propagates so callers can
    /// distinguish "definitely absent" from "lookup failed."
    pub fn contains(&self, pid: u32) -> Result<bool> {
        match self.map.get(&pid, 0) {
            Ok(_) => Ok(true),
            Err(e) => {
                if is_not_found_err(&e) {
                    Ok(false)
                } else {
                    Err(anyhow!(e)).with_context(|| {
                        format!("looking up PID {pid} in {PROTECTED_PIDS_MAP_NAME}")
                    })
                }
            }
        }
    }

    /// Snapshot of every PID currently in the map. Materialised
    /// into a `Vec` up front because aya's `keys()` iterator
    /// holds a borrow on the map, and the agent's
    /// `evict_stale_pids` walk needs to call [`Self::evict`]
    /// (which needs `&mut`) for each stale entry. Returning a
    /// `Vec` also matches the watchdog's diagnostic use cases
    /// (dump the protected set to a log line).
    pub fn pids(&self) -> Result<Vec<u32>> {
        Ok(self.map.keys().filter_map(Result::ok).collect())
    }
}

// ────────────────────────────────────────────────────────────────────
// BUG-011 (PHASE 15.1) — ProtectedObserversHandle
// ────────────────────────────────────────────────────────────────────

/// Typed handle to the pinned `PROTECTED_OBSERVERS` BPF map. Same
/// shape as [`ProtectedPidsHandle`] (`HashMap<u32, u8>` with
/// presence-as-signal semantics) but a distinct map name AND a
/// distinct security contract:
///
/// - `PROTECTED_PIDS` ⇒ target may not be killed/ptraced; caller-side
///   reciprocal grants observer rights to other PROTECTED_PIDS members.
/// - `PROTECTED_OBSERVERS` ⇒ caller may ptrace-read PROTECTED_PIDS
///   targets, but is NOT itself shielded from kill/ptrace by anyone.
///
/// Writers: ONLY the agent. The watchdog never writes this map (the
/// watchdog is a CONSUMER — its read of `/proc/<agent>/exe` is what
/// the carve-out exists to permit). Construction mirrors
/// `ProtectedPidsHandle`: [`Self::open`] for path-based callers,
/// [`Self::from_ebpf`] for the agent's in-process Ebpf instance.
#[derive(Debug)]
pub struct ProtectedObserversHandle<T = MapData> {
    map: AyaHashMap<T, u32, u8>,
}

impl ProtectedObserversHandle<MapData> {
    /// Open the pinned `PROTECTED_OBSERVERS` map at
    /// `<bpffs_root>/PROTECTED_OBSERVERS`. Same failure modes as
    /// [`ProtectedPidsHandle::open`] (pin missing, wrong shape).
    pub fn open(bpffs_root: &Path) -> Result<Self> {
        let pin_path = bpffs_root.join(PROTECTED_OBSERVERS_MAP_NAME);
        let map_data = MapData::from_pin(&pin_path).with_context(|| {
            format!(
                "opening pinned {} at {}",
                PROTECTED_OBSERVERS_MAP_NAME,
                pin_path.display()
            )
        })?;
        let map = AyaMap::HashMap(map_data);
        let map = AyaHashMap::try_from(map).with_context(|| {
            format!("{} is not a HashMap<u32, u8>", PROTECTED_OBSERVERS_MAP_NAME)
        })?;
        Ok(Self { map })
    }
}

impl<'a> ProtectedObserversHandle<&'a mut MapData> {
    /// Agent-facing constructor — borrow the `PROTECTED_OBSERVERS`
    /// map from an already-loaded `Ebpf` instance.
    pub fn from_ebpf(ebpf: &'a mut Ebpf) -> Result<Self> {
        let map = ebpf.map_mut(PROTECTED_OBSERVERS_MAP_NAME).ok_or_else(|| {
            anyhow!("map {PROTECTED_OBSERVERS_MAP_NAME} missing from eBPF object")
        })?;
        let map = AyaHashMap::try_from(map)
            .with_context(|| format!("{PROTECTED_OBSERVERS_MAP_NAME} is not a HashMap<u32, u8>"))?;
        Ok(Self { map })
    }
}

impl<T> ProtectedObserversHandle<T>
where
    T: BorrowMut<MapData>,
{
    /// Register `pid` as a trusted observer. `BPF_ANY` upsert; safe
    /// to call repeatedly for the same PID.
    pub fn insert(&mut self, pid: u32) -> Result<()> {
        self.map
            .insert(&pid, &1u8, 0)
            .with_context(|| format!("inserting PID {pid} into {PROTECTED_OBSERVERS_MAP_NAME}"))?;
        Ok(())
    }

    /// Remove `pid`. Absent ⇒ Ok (idempotent — the agent's refresh
    /// timer may race with watchdog teardown).
    pub fn evict(&mut self, pid: u32) -> Result<()> {
        match self.map.remove(&pid) {
            Ok(()) => Ok(()),
            Err(e) => {
                if is_not_found_err(&e) {
                    Ok(())
                } else {
                    Err(anyhow!(e)).with_context(|| {
                        format!("evicting PID {pid} from {PROTECTED_OBSERVERS_MAP_NAME}")
                    })
                }
            }
        }
    }
}

impl<T> ProtectedObserversHandle<T>
where
    T: Borrow<MapData>,
{
    /// `true` if `pid` is currently registered as a trusted observer.
    pub fn contains(&self, pid: u32) -> Result<bool> {
        match self.map.get(&pid, 0) {
            Ok(_) => Ok(true),
            Err(e) => {
                if is_not_found_err(&e) {
                    Ok(false)
                } else {
                    Err(anyhow!(e)).with_context(|| {
                        format!("looking up PID {pid} in {PROTECTED_OBSERVERS_MAP_NAME}")
                    })
                }
            }
        }
    }

    /// Snapshot of every registered observer PID.
    pub fn pids(&self) -> Result<Vec<u32>> {
        Ok(self.map.keys().filter_map(Result::ok).collect())
    }
}

/// Helper: does this aya `MapError` represent "key not found"?
/// aya (0.13 and 0.14) surfaces `ENOENT` from the kernel BPF syscalls
/// through `MapError::SyscallError { io_error, .. }` where
/// `io_error.kind() == NotFound`. Centralised here so both
/// `evict` and `contains` share one check and a future aya
/// upgrade (e.g. an explicit `KeyNotFound` variant) only has
/// one site to update.
fn is_not_found_err(e: &aya::maps::MapError) -> bool {
    match e {
        aya::maps::MapError::SyscallError(syscall_err) => {
            syscall_err.io_error.kind() == std::io::ErrorKind::NotFound
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wait for the programs' runs is the kernel's grace period
    /// (`membarrier` GLOBAL), not the fallback's sleep, where the kernel
    /// offers it (`MEMBARRIER_CMD_QUERY`).
    #[test]
    fn quiesce_waits_on_the_kernel_not_on_a_sleep() {
        // SAFETY: membarrier(2) MEMBARRIER_CMD_QUERY (0), no pointers.
        let cmds = unsafe { libc::syscall(libc::SYS_membarrier, 0, 0, 0) };
        if cmds < 0 || cmds & MEMBARRIER_CMD_GLOBAL == 0 {
            eprintln!("membarrier GLOBAL not offered here ({cmds}): the fallback sleeps");
            return;
        }
        assert!(quiesce(), "membarrier GLOBAL refused: the fallback slept");
    }

    /// Named test (lot 2.4b, the unpinned links): every program of the set
    /// pinned by name is an LSM program of the eBPF object (a name the
    /// census and the sweep could never meet is a program left unpinned),
    /// each listed once.
    #[test]
    fn the_set_pinned_by_name_names_lsm_programs_of_the_object() {
        let dir = Path::new(concat!(env!("NN_REPO_ROOT"), "/agent-ebpf/src"));
        let mut lsm = std::collections::HashSet::new();
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let text = std::fs::read_to_string(e.path()).unwrap_or_default();
            let mut rest = text.as_str();
            while let Some(i) = rest.find("#[lsm(") {
                rest = &rest[i..];
                let f = rest.find("fn ").unwrap() + 3;
                let name: String = rest[f..]
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                lsm.insert(name);
                rest = &rest[f..];
            }
        }
        assert!(lsm.len() > 50, "{lsm:?}");
        let mut seen = std::collections::HashSet::new();
        for p in SET_PINNED_BY_NAME {
            assert!(lsm.contains(p), "{p} is no LSM program of the object");
            assert!(seen.insert(p), "{p} listed twice");
        }
    }

    /// Named test (lot 2.4b): a previous start's pins of a program of the
    /// set that this process does not hold are retired once the start
    /// attached its set; anything else in the root stays.
    #[test]
    fn a_previous_start_s_set_pin_this_start_does_not_run_is_retired() {
        let root = tempfile::tempdir().unwrap();
        for n in [
            "link_socket_connect_deny",
            "prog_socket_connect_deny",
            "link_task_kill",
            "link_other",
            "link_nn_task_free",
            "prog_nn_task_free",
        ] {
            std::fs::write(root.path().join(n), "").unwrap();
        }
        // this start's own pins of the set (held): never retired
        held::keep_for_test(&root.path().join("link_nn_task_free"), held::Kind::Link);
        held::keep_for_test(&root.path().join("prog_nn_task_free"), held::Kind::Prog);
        assert_eq!(
            previous_set_pin("link_socket_connect_deny"),
            Some("socket_connect_deny")
        );
        assert_eq!(previous_set_pin("prog_nn_task_free"), Some("nn_task_free"));
        assert_eq!(previous_set_pin("link_task_kill"), None);
        assert_eq!(previous_set_pin("socket_connect_deny"), None);
        let retired = retire_unattached_set(root.path());
        assert_eq!(retired.len(), 2, "{retired:?}");
        assert!(!root.path().join("link_socket_connect_deny").exists());
        assert!(!root.path().join("prog_socket_connect_deny").exists());
        assert!(root.path().join("link_task_kill").exists());
        assert!(root.path().join("link_other").exists());
        assert!(
            root.path().join("link_nn_task_free").exists(),
            "a held pin retired"
        );
        assert!(
            root.path().join("prog_nn_task_free").exists(),
            "a held pin retired"
        );
        // a program unloaded again (the exploit guard's all or none): both
        // of its pins go, the link's included
        std::fs::write(root.path().join("link_epg_lite_exec"), "").unwrap();
        std::fs::write(root.path().join("prog_epg_lite_exec"), "").unwrap();
        retire_set_lsm_in(root.path(), "epg_lite_exec");
        assert!(
            !root.path().join("link_epg_lite_exec").exists(),
            "its link kept"
        );
        assert!(
            !root.path().join("prog_epg_lite_exec").exists(),
            "its program kept"
        );
    }

    /// The re-check of #582 (N4, N5): the process in the other role is a
    /// succession nobody judged only when it took its role while this role
    /// was vacant — after (or just before) this role's last exit — or when
    /// this role was never held this boot; a process a holder of this role
    /// saw take its role is not, however long it has run. What is not known
    /// (a mark not read or not frozen, an exit time or a start not read) is
    /// one. (The re-check 3, R2-1: the process is judged at every start all
    /// the same, [`at_start`].)
    #[test]
    fn a_succession_is_the_other_role_s_process_taken_while_this_role_was_vacant() {
        const S: u64 = 1_000_000_000;
        let v = Some(ROLE_MARK_VACATED);
        let w = Some(ROLE_MARK_VACATED | ROLE_MARK_IN_WINDOW);
        // the other role never vacated: its first holder, nothing to judge
        assert_eq!(
            succession_to_judge(Some(0), v, Some(100 * S), Some(5 * S)),
            None
        );
        // it took its role after this role's last exit
        assert!(succession_to_judge(v, v, Some(100 * S), Some(101 * S)).is_some());
        assert!(succession_to_judge(w, w, Some(100 * S), Some(100 * S)).is_some());
        // or within the round's period before it (a holder may not have
        // judged it yet)
        assert!(succession_to_judge(v, v, Some(100 * S), Some(60 * S)).is_some());
        // a long-running process an earlier holder of this role saw start
        assert_eq!(succession_to_judge(v, v, Some(100 * S), Some(50 * S)), None);
        assert_eq!(
            succession_to_judge(v, v, Some(3 * 86_400 * S), Some(10 * S)),
            None,
            "days later"
        );
        // this role never held before this start
        assert!(succession_to_judge(v, Some(0), None, Some(10 * S)).is_some());
        // not known: judged
        for (o, m, e, st) in [
            (None, v, Some(100 * S), Some(10 * S)),
            (v, None, Some(100 * S), Some(10 * S)),
            (v, v, None, Some(10 * S)),
            (v, v, Some(0), Some(10 * S)),
            (v, v, Some(100 * S), None),
        ] {
            assert!(
                succession_to_judge(o, m, e, st).is_some(),
                "{o:?} {m:?} {e:?} {st:?}"
            );
        }
    }

    /// The re-check 3 of #582 (R2-1, the reviewer's probe made a test): a
    /// watchdog S took its role at 100 s, agent A1 judged it foreign and
    /// did not register it for its whole life, and exited at 1000 s. The
    /// timing rule says an agent was there when S took its role — but A1's
    /// verdict was in A1's memory only: A2's start judges S again, and a
    /// verdict of foreign is foreign whatever the timing. Only a given
    /// verdict is left unrecorded for a long-running process (N4).
    #[test]
    fn a_successor_refused_by_an_earlier_holder_is_judged_again_at_the_next_start() {
        const S: u64 = 1_000_000_000;
        let v = Some(ROLE_MARK_VACATED);
        let timing = succession_to_judge(v, v, Some(1_000 * S), Some(100 * S));
        assert_eq!(timing, None, "the probe: no succession by timing");
        assert_eq!(
            at_start(timing.is_some(), false),
            AtStart::Foreign,
            "A2's start: still foreign, never registered on A1's word"
        );
        // the other role never vacated (its first holder): the same
        let first = succession_to_judge(Some(0), v, Some(1_000 * S), Some(5 * S));
        assert_eq!(at_start(first.is_some(), false), AtStart::Foreign);
        // a succession nobody judged: foreign too, or its verdict recorded
        let late = succession_to_judge(v, v, Some(1_000 * S), Some(1_001 * S));
        assert_eq!(at_start(late.is_some(), false), AtStart::Foreign);
        assert_eq!(at_start(late.is_some(), true), AtStart::Succession);
        // N4: a long-running process given (a library replaced on disk
        // since, judged by identity): nothing recorded, no High
        assert_eq!(at_start(timing.is_some(), true), AtStart::Held);
    }

    /// The re-check of #582 (N1): a map descriptor's fdinfo says whether the
    /// map is frozen; no such line is not known.
    #[test]
    fn a_map_is_read_as_frozen_only_when_its_fdinfo_says_so() {
        let fdinfo = |f: &str| {
            format!("pos:\t0\nflags:\t02000002\nmap_type:\t2\nmap_id:\t31\nfrozen:\t{f}\n")
        };
        assert_eq!(fdinfo_frozen(&fdinfo("1")), Some(true));
        assert_eq!(fdinfo_frozen(&fdinfo("0")), Some(false));
        assert_eq!(fdinfo_frozen("pos:\t0\nflags:\t02\n"), None);
        assert!(require_frozen(&fdinfo("1"), "M").is_ok());
        let e = require_frozen(&fdinfo("0"), "M").unwrap_err().to_string();
        assert!(e.contains("not frozen"), "{e}");
        assert!(require_frozen("pos:\t0\n", "M").is_err());
        // a pin that is not there is an error, never a word
        let dir = tempfile::tempdir().unwrap();
        assert!(frozen_pin(dir.path(), ROLE_MARKS_MAP_NAME).is_err());
        assert!(role_marks(dir.path(), ROLE_SLOT_AGENT).is_err());
        assert!(role_exit_ns(dir.path(), ROLE_SLOT_AGENT).is_err());
    }

    /// External audit ATP-007 (NN-AUD-260): a pin root that is a link is
    /// refused, naming the link, and its target is not touched; a real
    /// directory and an absent root are used.
    #[test]
    fn pin_root_link_is_refused_and_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("other-product");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("northnarrow");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let why = pin_root_refusal_at(&link).expect("a link must be refused");
        assert!(why.contains("symbolic link"), "{why}");
        assert!(why.contains(&target.display().to_string()), "{why}");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "the target's mode must not change");

        assert_eq!(
            pin_root_refusal_at(&target),
            None,
            "a real directory is used"
        );
        assert_eq!(pin_root_refusal_at(&dir.path().join("absent")), None);
        let file = dir.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(
            pin_root_refusal_at(&file).is_some(),
            "a file is not a pin root"
        );
    }

    #[test]
    fn read_self_comm_returns_non_empty_string() {
        let c = read_self_comm().expect("read_self_comm should succeed for our own /proc");
        assert!(!c.is_empty(), "self comm should be non-empty");
        // Trailing newline must be stripped — every assertion below
        // depends on the trim contract.
        assert!(
            !c.ends_with('\n'),
            "trailing newline must be stripped: {c:?}"
        );
    }

    #[test]
    fn read_proc_comm_for_self_matches_read_self_comm() {
        let mine = std::process::id();
        let via_self = read_self_comm().unwrap();
        let via_pid = read_proc_comm(mine).expect("read_proc_comm should find our own PID");
        assert_eq!(via_self, via_pid);
    }

    #[test]
    fn read_proc_comm_returns_none_for_impossibly_large_pid() {
        // Linux's pid_max ceiling is 2^22 on 64-bit systems; u32::MAX
        // is firmly above that, so /proc/<u32::MAX>/comm cannot exist
        // for any live process.
        let res = read_proc_comm(u32::MAX);
        assert!(res.is_none(), "expected None for u32::MAX, got {res:?}");
    }

    #[test]
    fn read_proc_comm_returns_none_for_pid_zero() {
        // PID 0 is the kernel's swapper, not exposed via /proc.
        let res = read_proc_comm(0);
        assert!(res.is_none(), "expected None for PID 0, got {res:?}");
    }

    /// Named test (lot 2.4b fix round, F1): every program of the set pinned
    /// by name has its hook, in the same order, and the attach refuses any
    /// other hook (the census may have loaded the program on its listed one).
    #[test]
    fn every_program_of_the_set_has_its_one_hook() {
        let names: Vec<&str> = SET_HOOKS.iter().map(|(p, _)| *p).collect();
        assert_eq!(names, SET_PINNED_BY_NAME.to_vec());
        assert_eq!(set_hook("socket_connect_deny"), Some("socket_connect"));
        assert_eq!(set_hook("planted"), None);
        let src = include_str!("lib.rs");
        let body = &src[src.find("pub fn attach_set_lsm(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains("if set_hook(program_name) != Some(hook_name) {"));
    }

    #[test]
    fn lsm_pin_paths_uses_hook_name_for_both_pins() {
        let root = Path::new("/sys/fs/bpf/northnarrow");
        let (prog, link) = lsm_pin_paths(root, "task_kill");
        assert_eq!(prog, Path::new("/sys/fs/bpf/northnarrow/prog_task_kill"));
        assert_eq!(link, Path::new("/sys/fs/bpf/northnarrow/link_task_kill"));
    }

    #[test]
    fn purge_stale_pin_swallows_not_found() {
        // Path that definitely doesn't exist — purge must not panic
        // or error; NotFound is success for the helper's contract.
        let p = std::path::PathBuf::from("/tmp/this-path-does-not-exist-and-never-will");
        purge_stale_pin(&p); // returns ()
    }

    #[test]
    fn purge_stale_pin_removes_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("stale_pin");
        std::fs::write(&f, b"garbage").unwrap();
        assert!(f.exists());
        purge_stale_pin(&f);
        assert!(!f.exists(), "purge_stale_pin should unlink a regular file");
    }

    // ── Watchdog W1: ProtectedPidsHandle (design §6.3, §12 row W1)
    //
    // Full insert/evict/contains/pids round-trips on a real BPF
    // map require root + a kernel with `bpf` in the boot lsm=
    // chain — exercised by `agent/tests/privileged_e2e.rs` today
    // and by the future W8 watchdog privileged e2e test. The
    // unit tests below cover everything that's testable WITHOUT
    // root: error paths (file missing, wrong kind), pin-path
    // construction, and a compile-time guard that both
    // constructors yield a handle satisfying the read-side and
    // write-side trait bounds.

    /// Required W1 test 1 ("open"): a nonexistent bpffs root
    /// surfaces a clear error from [`ProtectedPidsHandle::open`]
    /// rather than panicking. Error chain references both
    /// `PROTECTED_PIDS` (the map name) and the failed path so the
    /// operator log line points at the right thing.
    #[test]
    fn protected_pids_handle_open_fails_when_pin_file_missing() {
        let dir = tempfile::tempdir().unwrap();
        // dir exists but no `PROTECTED_PIDS` pin file inside.
        let err = ProtectedPidsHandle::open(dir.path()).unwrap_err();
        let chain = format!("{err:#}");
        assert!(
            chain.contains(PROTECTED_PIDS_MAP_NAME),
            "error chain should mention the map name, got: {chain}"
        );
        assert!(
            chain.contains(dir.path().to_str().unwrap()),
            "error chain should mention the attempted path, got: {chain}"
        );
    }

    /// Required W1 test 2 ("open"): a path that points to a
    /// regular file (not a valid pinned BPF map) also surfaces
    /// `from_pin`'s error rather than panicking. Documents that
    /// the open() path does NOT silently accept "any file at the
    /// pin location" — only a real pinned BPF map.
    #[test]
    fn protected_pids_handle_open_fails_when_path_is_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let fake_pin = dir.path().join(PROTECTED_PIDS_MAP_NAME);
        std::fs::write(&fake_pin, b"not a pinned bpf map").unwrap();
        let err = ProtectedPidsHandle::open(dir.path()).unwrap_err();
        // The exact error shape depends on aya's from_pin
        // internals — we just assert the chain is non-empty AND
        // mentions the map name (the surrounding context).
        let chain = format!("{err:#}");
        assert!(!chain.is_empty());
        assert!(
            chain.contains(PROTECTED_PIDS_MAP_NAME),
            "context should mention {PROTECTED_PIDS_MAP_NAME}, got: {chain}"
        );
    }

    /// Required W1 test 3 ("path construction"): the pin path
    /// `<bpffs_root>/PROTECTED_PIDS` is built from the published
    /// [`PROTECTED_PIDS_MAP_NAME`] constant. Locks the
    /// constant-name vs the path convention so a future rename
    /// breaks this test loudly (vs silently breaking the
    /// watchdog↔agent contract).
    #[test]
    fn protected_pids_pin_path_is_bpffs_root_joined_with_map_name() {
        assert_eq!(PROTECTED_PIDS_MAP_NAME, "PROTECTED_PIDS");
        assert_eq!(DEFAULT_BPFFS_ROOT, "/sys/fs/bpf/northnarrow");
        // Operator-facing path the watchdog will open at runtime.
        let expected = Path::new(DEFAULT_BPFFS_ROOT).join(PROTECTED_PIDS_MAP_NAME);
        assert_eq!(
            expected,
            Path::new("/sys/fs/bpf/northnarrow/PROTECTED_PIDS")
        );
    }

    /// Required W1 test 4 ("compile-time API shape"): both
    /// constructors (`open` and `from_ebpf`) yield a handle that
    /// supports the full insert/evict/contains/pids surface.
    /// This is a pure compile-test — failure shows up at build
    /// time, not at runtime — guarding against a future trait
    /// constraint regression that would silently strip one side
    /// (e.g. accidentally requiring `BorrowMut` for `contains`).
    #[test]
    fn protected_pids_handle_constructors_and_method_surface_compile() {
        // Owned variant (open path — watchdog).
        fn _exercise_owned(h: &mut ProtectedPidsHandle<MapData>) -> Result<()> {
            h.insert(1)?;
            h.evict(1)?;
            let _: bool = h.contains(1)?;
            let _: Vec<u32> = h.pids()?;
            Ok(())
        }
        // Borrowed variant (from_ebpf path — agent).
        fn _exercise_borrowed(h: &mut ProtectedPidsHandle<&mut MapData>) -> Result<()> {
            h.insert(1)?;
            h.evict(1)?;
            let _: bool = h.contains(1)?;
            let _: Vec<u32> = h.pids()?;
            Ok(())
        }
        // No runtime invocations — these functions exist solely
        // to compile-check the API surface. Reference them so
        // dead-code lint doesn't fire.
        let _ = _exercise_owned as fn(&mut ProtectedPidsHandle<MapData>) -> Result<()>;
        let _ = _exercise_borrowed as fn(&mut ProtectedPidsHandle<&mut MapData>) -> Result<()>;
    }
}
