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
//! * [`TREE_MMAP_INTENT`]: each thread's shared writable mapping between
//!   its two hooks (BPF task storage, the thread's own value), and
//!   [`TREE_MMAP_LOST`]: the ones whose value the kernel could not make
//!   outside a window (the second re-check of #685, R1).
//!
//! All pinned by name but the ring (process-local, as every event ring)
//! and the intents (process-local, each thread's own): a restarted agent
//! zeroes them at its start (boot-zero), and the drops and the sequence
//! counted while no agent ran are read by the next start; the intents not
//! followed are never zeroed (the next grant judges them). The per-tree
//! decisions that read them are lot 2.3's; nothing here lifts or refuses
//! anything.

use core::ffi::c_void;

use aya_ebpf::{
    bindings::{bpf_map_type::BPF_MAP_TYPE_TASK_STORAGE, BPF_LOCAL_STORAGE_GET_F_CREATE},
    helpers::{
        bpf_get_smp_processor_id, bpf_ktime_get_boot_ns,
        generated::{bpf_get_current_task_btf, bpf_task_storage_delete, bpf_task_storage_get},
    },
    macros::{btf_map, map},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
};
use northnarrow_common::window_tree::{CENSUS_SLOT_WORDS, MMAP_INTENT_WORDS, MMAP_LOST_SLOTS};
use northnarrow_common::wire::{
    FrozenName, FsGrantV2, InodeKey, TreeMember, WindowEventRaw, WindowLease, FROZEN_ALIASES_MAX,
    FROZEN_INODES_MAX, FROZEN_MOUNTS_MAX, FROZEN_NAMES_MAX, TREE_CGROUP_FILES_MAX, TREE_MEMBERS_MAX, TREE_PENDING_MAX,
    WINDOW_EVENTS_RING_BYTES, WINDOW_LEASES_MAX,
};

/// `BPF_F_NO_PREALLOC`: a hash map's entries allocated as they are
/// written (a large map mostly empty).
const BPF_F_NO_PREALLOC: u32 = 1;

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

/// `ENOENT`: no value for the task (the kernel's delete).
const ENOENT: i64 = 2;

/// The second re-check of #685 (R1): a BPF task-storage map
/// (`BPF_MAP_TYPE_TASK_STORAGE`, kernel 5.11 and later): one value per
/// thread, made by the thread's first `get` with
/// `BPF_LOCAL_STORAGE_GET_F_CREATE` and freed with the thread — no
/// capacity a process could fill (a hash of 65,536 threads before it: a
/// flood of idle threads filled it, and every shared writable mapping on
/// the host was refused). aya-ebpf 0.3's BTF maps hold inode, socket and
/// cgroup storage, not task storage: this is their layout (aya-ebpf's
/// `btf_map_def!`), written out for one value type — the loader reads the
/// map from the object's BTF (`.maps`), and aya 0.16 hands it out as
/// `Map::Unsupported`, which `nn_linux::sensors::ebpf_object::object_loader`
/// allows (no user space reads it).
#[repr(C)]
pub struct TaskStorage<T> {
    r#type: *const [i32; BPF_MAP_TYPE_TASK_STORAGE as usize],
    key: *const i32,
    value: *const T,
    max_entries: *const [i32; 0],
    map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
}

// SAFETY: the fields are the BTF layout's placeholders, null and never
// read; a `static` map needs `Sync`.
unsafe impl<T> Sync for TaskStorage<T> {}

impl<T> TaskStorage<T> {
    /// The definition the loader reads from BTF.
    pub const fn new() -> Self {
        Self {
            r#type: core::ptr::null(),
            key: core::ptr::null(),
            value: core::ptr::null(),
            max_entries: core::ptr::null(),
            map_flags: core::ptr::null(),
        }
    }

    /// The running thread's value (`create`: made, zeroed, when it has
    /// none); `None` when it has none — or, `create`, when the kernel could
    /// not make it (memory) — or, before 6.2, when the kernel's lock of
    /// task storage is held on this CPU (a task preempted inside a
    /// task-storage call: a look-up answers nothing either; see
    /// [`TaskStorage::absent`]).
    #[inline(always)]
    pub fn current(&self, create: bool) -> Option<*mut T> {
        let flags = if create {
            u64::from(BPF_LOCAL_STORAGE_GET_F_CREATE)
        } else {
            0
        };
        // SAFETY: the helper takes this map and the running task (a BTF
        // pointer the verifier types) and returns the value or null.
        let p = unsafe {
            bpf_task_storage_get(
                self as *const Self as *mut c_void,
                bpf_get_current_task_btf(),
                core::ptr::null_mut(),
                flags,
            )
        };
        if p.is_null() {
            None
        } else {
            Some(p as *mut T)
        }
    }

    /// Whether the running thread has no value — told by the kernel's
    /// delete (`-ENOENT`), for a look-up that answered nothing: before 6.2
    /// that is also the answer while the kernel's lock of task storage is
    /// held on this CPU (`-EBUSY` here); a value found is deleted (its
    /// call's intent could not be read). The second re-check of #685 (R1).
    #[inline(always)]
    pub fn absent(&self) -> bool {
        // SAFETY: the helper takes this map and the running task (a BTF
        // pointer the verifier types) and returns 0 or an error number.
        let r = unsafe {
            bpf_task_storage_delete(
                self as *const Self as *mut c_void,
                bpf_get_current_task_btf(),
            )
        };
        r == -ENOENT
    }
}

/// The review of #685's adversarial pass (B1): a thread's shared mapping of
/// a descriptor opened for writing, from its `mmap_file` to its
/// `mmap_addr` (the file, a scalar, 0 when none;
/// `crate::window_tree::tree_mmap_addr`); the re-check of #685 (N2): and
/// the system call it ran in (`common::window_tree::intent_follows`). Its
/// second re-check (R1): the thread's own value ([`TaskStorage`]).
#[btf_map]
pub static TREE_MMAP_INTENT: TaskStorage<[u64; MMAP_INTENT_WORDS]> = TaskStorage::new();

/// The second re-check of #685 (R1): per CPU, at
/// `common::window_tree::MMAP_LOST_COUNT`, the shared writable mappings
/// whose intent the kernel could not record and that the freeze did not
/// refuse (`common::window_tree::INTENT_UNRECORDED_COUNT`; increments
/// only); at `MMAP_LOST_ACK`, the count the agent last answered (the
/// agent's alone, the same in every CPU's slot). Read by the agent at each grant once its census has run
/// (`common::wire::TREE_MMAP_LOST_MAP_NAME`): a count past the answer
/// refuses the window, named. Pinned, never zeroed by the agent: the
/// losses while no agent runs are the next grant's.
#[map]
pub static TREE_MMAP_LOST: PerCpuArray<u64> = PerCpuArray::pinned(MMAP_LOST_SLOTS, 0);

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
