//! Lot 2.2 (stage S2): the per-tree trusted-installer window's kernel
//! layout, declared before any hook reads it (the design:
//! `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Trusted-installer window per
//! process tree", sections 2, 5 and 7).
//!
//! * [`FS_GRANT_V2`]: the grant slot (`northnarrow_common::wire::FsGrantV2`:
//!   the 64-bit generation, the `CLOCK_BOOTTIME` deadline, the agent's
//!   heartbeat).
//! * [`TREE_MEMBERS`]: the members, by tgid; [`TREE_PENDING`], a member's
//!   child before it has a tgid entry (lot 2.3a, the fork span);
//!   [`TREE_CGROUP_FILES`], the root's cgroup files an outsider may not
//!   write (lot 2.3a, D7).
//! * [`WINDOW_LEASES`]: the single-use leases of PID 1's link actions.
//! * [`FROZEN_INODES`], [`FROZEN_NAMES`]: the system code frozen against
//!   outsiders while a window is open (lot 2.3b, D5); [`FROZEN_ALIASES`],
//!   [`FROZEN_CENSUS`]: its other names and its census (the review of #685);
//!   [`FROZEN_MOUNTS`]: the mounts that hold it (its re-check, N1).
//! * [`WINDOW_EVENTS`]: the window's own ring, with its pinned per-CPU
//!   sequence ([`WINDOW_EVENT_SEQ`]) and drop counters
//!   ([`WINDOW_EVENT_DROPS`]); [`emit_window_event`] is the one writer.
//!
//! All pinned by name but the ring (process-local, as every event ring):
//! a restarted agent zeroes them at its start (boot-zero), and the drops
//! and the sequence counted while no agent ran are read by the next start. The per-tree decisions that read them are
//! lot 2.3's; nothing here lifts or refuses anything.

use aya_ebpf::{
    helpers::{bpf_get_smp_processor_id, bpf_ktime_get_boot_ns},
    macros::map,
    maps::{Array, HashMap, PerCpuArray, RingBuf},
};
use northnarrow_common::window_tree::{CENSUS_SLOT_WORDS, MMAP_INTENT_WORDS};
use northnarrow_common::wire::{
    FrozenName, FsGrantV2, InodeKey, TreeMember, WindowEventRaw, WindowLease, FROZEN_ALIASES_MAX,
    FROZEN_INODES_MAX, FROZEN_MOUNTS_MAX, FROZEN_NAMES_MAX, TREE_CGROUP_FILES_MAX, TREE_MEMBERS_MAX, TREE_PENDING_MAX,
    WINDOW_EVENTS_RING_BYTES, WINDOW_LEASES_MAX,
};

/// `BPF_F_NO_PREALLOC`: a hash map's entries allocated as they are
/// written (a large map mostly empty).
const BPF_F_NO_PREALLOC: u32 = 1;

/// The threads with a shared writable mapping between its two hooks at
/// once (`TREE_MMAP_INTENT`): one each, overwritten at its next call,
/// dropped at the thread's exit (the re-check of #685, N2). Full, a new
/// one is refused and signed (`FS_OP_SHARED_MAP_UNFOLLOWED`).
const TREE_MMAP_INTENT_MAX: u32 = 65_536;

/// The grant slot (one).
#[map]
pub static FS_GRANT_V2: Array<FsGrantV2> = Array::pinned(1, 0);

/// The window's members.
#[map]
pub static TREE_MEMBERS: HashMap<u32, TreeMember> = HashMap::pinned(TREE_MEMBERS_MAX, 0);

/// Lot 2.3a (the fork span): a member's child from `task_alloc` to
/// `sched_process_fork`, by its `task_struct` address, the value the
/// generation it joins (`crate::window_tree::tree_task_alloc`).
#[map]
pub static TREE_PENDING: HashMap<u64, u64> = HashMap::pinned(TREE_PENDING_MAX, 0);

/// Lot 2.3a (D7): the window root's cgroup's and its ancestors'
/// `cgroup.kill` and `cgroup.freeze`, `[generation, operation]`
/// (`crate::window_tree::nn_tree_cgroup_file`).
#[map]
pub static TREE_CGROUP_FILES: HashMap<InodeKey, [u64; 2]> = HashMap::pinned(TREE_CGROUP_FILES_MAX, 0);

/// The single-use leases.
#[map]
pub static WINDOW_LEASES: Array<WindowLease> = Array::pinned(WINDOW_LEASES_MAX, 0);

/// Lot 2.3b (D5): the system code a window freezes against outsiders, by
/// inode (`[generation, FROZEN_*]`), written by the agent at the grant
/// (`crate::window_tree::nn_tree_frozen`).
#[map]
pub static FROZEN_INODES: HashMap<InodeKey, [u64; 2]> = HashMap::pinned(FROZEN_INODES_MAX, 0);

/// Lot 2.3b (D5): the same, by name in its directory (what does not exist
/// at the grant cannot be created).
#[map]
pub static FROZEN_NAMES: HashMap<FrozenName, [u64; 2]> = HashMap::pinned(FROZEN_NAMES_MAX, 0);

/// The review of #685 (F3): the frozen regular files the census found
/// with other names, by inode (the generation), written by the agent while
/// the grant is pending (`crate::window_tree::nn_tree_inode_rule`).
#[map]
pub static FROZEN_ALIASES: HashMap<InodeKey, u64> = HashMap::pinned(FROZEN_ALIASES_MAX, BPF_F_NO_PREALLOC);

/// The re-check of #685 (N1): the mounts of PID 1's namespace that hold the
/// frozen code, by their id and by their place under any peer group
/// (`common::wire::FROZEN_MOUNTS_MAP_NAME`) → the generation that wrote
/// them; read by `tree_frz_umount` (`mount_guard::tree_umount_frozen`).
#[map]
pub static FROZEN_MOUNTS: HashMap<InodeKey, u64> = HashMap::pinned(FROZEN_MOUNTS_MAX, BPF_F_NO_PREALLOC);

/// The review of #685 (F2): the census's slot (`common::window_tree::
/// CENSUS_*`): the two threads the agent writes (one per region), what
/// `crate::window_tree::tree_census` counts.
#[map]
pub static FROZEN_CENSUS: Array<[u64; CENSUS_SLOT_WORDS]> = Array::pinned(1, 0);

/// The review of #685's adversarial pass (B1): a thread's shared mapping of
/// a descriptor opened for writing, from its `mmap_file` to its
/// `mmap_addr` (the file, a scalar; `crate::window_tree::tree_mmap_addr`);
/// the re-check of #685 (N2): and the system call it ran in
/// (`common::window_tree::intent_follows`).
#[map]
pub static TREE_MMAP_INTENT: HashMap<u32, [u64; MMAP_INTENT_WORDS]> =
    HashMap::with_max_entries(TREE_MMAP_INTENT_MAX, 0);

/// The window's records. Process-local, as every event ring of the object
/// (external audit SNS-015): whether lot 2.3 pins it, so that the next
/// start drains what the hooks wrote while no agent ran, is its decision
/// against that audit's fix. Its sequence and drop counters ARE pinned: a
/// gap across a restart stays visible to the next start.
#[map]
pub static WINDOW_EVENTS: RingBuf = RingBuf::with_byte_size(WINDOW_EVENTS_RING_BYTES, 0);

/// Per CPU: the last sequence number written.
#[map]
pub static WINDOW_EVENT_SEQ: PerCpuArray<u64> = PerCpuArray::pinned(1, 0);

/// Per CPU: the records the ring could not take.
#[map]
pub static WINDOW_EVENT_DROPS: PerCpuArray<u64> = PerCpuArray::pinned(1, 0);

/// Write one window record: its fields, with the CPU's next sequence
/// number, the CPU and the time filled here, straight into the ring's
/// reservation (lot 2.3a: no copy of the record on the stack — every byte of
/// the global functions that call it counts in the hooks' 512-byte chains),
/// or, when the ring is full, a drop counted on this CPU (the number is
/// spent all the same, so the gap is visible). The caller's decision never
/// depends on the record (a refusal whose record is lost is still a
/// refusal). Lot 2.3's hooks call it (`crate::window_tree`).
#[inline(always)]
pub fn emit_window_event(kind: u8, class: u8, operation: u8, generation: u64, tgid: u32, start_ticks: u64, detail: u64) {
    let seq = match WINDOW_EVENT_SEQ.get_ptr_mut(0) {
        // SAFETY: this CPU's slot of a per-CPU array, written by this
        // program alone while it runs (no preemption inside a BPF program).
        Some(p) => unsafe {
            *p += 1;
            *p
        },
        None => 0,
    };
    match WINDOW_EVENTS.reserve::<WindowEventRaw>(0) {
        Some(mut entry) => {
            let ev = entry.as_mut_ptr();
            // SAFETY: the reservation is this program's, aligned and the
            // record's size; every field is written before the submit.
            unsafe {
                (*ev).seq = seq;
                (*ev).boot_ns = bpf_ktime_get_boot_ns();
                (*ev).generation = generation;
                (*ev).start_ticks = start_ticks;
                (*ev).detail = detail;
                (*ev).tgid = tgid;
                (*ev).cpu = bpf_get_smp_processor_id();
                (*ev).kind = kind;
                (*ev).class = class;
                (*ev).operation = operation;
                (*ev)._pad = [0; 5];
            }
            entry.submit(0);
        }
        None => {
            if let Some(p) = WINDOW_EVENT_DROPS.get_ptr_mut(0) {
                // SAFETY: as above.
                unsafe { *p += 1 };
            }
        }
    }
}
