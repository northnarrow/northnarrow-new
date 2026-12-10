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
//!   outside a window (the second re-check of #685, R1); [`TREE_MMAP_LIVE`]:
//!   the threads that hold one, at most `MMAP_INTENT_LIVE_MAX` (its third
//!   re-check, NEW-1: a value lives only while its call does; its fourth,
//!   NEW-B: until its second check); [`TREE_CODE_DEVS`]: the devices on
//!   which a file records one (its fourth re-check, NEW-B).
//!
//! All pinned by name but the ring (process-local, as every event ring): a
//! restarted agent zeroes the window's state at its start (boot-zero), and
//! the drops and the sequence counted while no agent ran are read by the
//! next start; the intents, their reservations and the count of those not
//! followed are never zeroed — a call between its two hooks across a
//! restart is judged by the next start's programs on the same values (the
//! third re-check of #685, NEW-2), and the next grant judges the count. The
//! per-tree decisions that read them are lot 2.3's; nothing here lifts or
//! refuses anything.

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
use northnarrow_common::window_tree::{
    CENSUS_SLOT_WORDS, MMAP_INTENT_LIVE_MAX, MMAP_INTENT_USER_MAX, MMAP_INTENT_WORDS, MMAP_LOST_SLOTS,
};
use northnarrow_common::wire::{
    FrozenName, FsGrantV2, InodeKey, TreeMember, WindowEventRaw, WindowLease, FROZEN_ALIASES_MAX,
    FROZEN_INODES_MAX, FROZEN_MOUNTS_MAX, FROZEN_NAMES_MAX, TREE_CGROUP_FILES_MAX, TREE_CODE_DEVS_MAX, TREE_MEMBERS_MAX,
    TREE_PENDING_MAX, WINDOW_EVENTS_RING_BYTES, WINDOW_LEASES_MAX,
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
/// with other names, by inode (the generation; lot 2.8g's fix round: and
/// the file's own `i_generation`, `[generation, FROZEN_IGEN | i_gen << 32]`
/// — a number freed in the window is another file's), written by the agent
/// while the grant is pending (`crate::window_tree::nn_tree_inode_rule`).
#[map]
pub static FROZEN_ALIASES: HashMap<InodeKey, [u64; 2]> = HashMap::pinned(FROZEN_ALIASES_MAX, BPF_F_NO_PREALLOC);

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

/// `LIBBPF_PIN_BY_NAME`: the loader pins the map by its name in the pin
/// root and a later start reuses the pin (aya-obj reads a BTF map's
/// `pinning`).
const LIBBPF_PIN_BY_NAME: usize = 1;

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
/// allows (no user space reads it). The third re-check of #685 (NEW-2):
/// pinned by name with the window's other maps (`pinning`), so a call
/// between its two hooks across an agent restart is judged on its value by
/// the next start's programs.
#[repr(C)]
pub struct TaskStorage<T> {
    r#type: *const [i32; BPF_MAP_TYPE_TASK_STORAGE as usize],
    key: *const i32,
    value: *const T,
    max_entries: *const [i32; 0],
    map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
    pinning: *const [i32; LIBBPF_PIN_BY_NAME],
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
            pinning: core::ptr::null(),
        }
    }

    /// The running thread's value (`create`: made, zeroed, when it has
    /// none); `None` when it has none — or, `create`, when the kernel could
    /// not make it (memory) — or, before 6.2, when the kernel's lock of
    /// task storage is held on this CPU (a task preempted inside a
    /// task-storage call: a look-up answers nothing either; see
    /// [`TaskStorage::delete`]).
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

    /// The third re-check of #685 (NEW-1): the running thread's value
    /// deleted — the kernel's answer: 0 (deleted now), `-ENOENT` (none),
    /// `-EBUSY` (before 6.2, its lock of task storage held on this CPU: the
    /// value stays).
    #[inline(always)]
    pub fn delete(&self) -> i64 {
        // SAFETY: the helper takes this map and the running task (a BTF
        // pointer the verifier types) and returns 0 or an error number.
        unsafe {
            bpf_task_storage_delete(
                self as *const Self as *mut c_void,
                bpf_get_current_task_btf(),
            )
        }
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

/// The third re-check of #685 (NEW-1): the threads that hold an intent, by
/// their `task_struct` (the value unused) — a value lives only while its
/// mapping call is between its two checks (`crate::window_tree::intent_end`:
/// at `mmap_addr`, its fourth re-check, NEW-B; at the end of a call that
/// fails before it) and at most `MMAP_INTENT_LIVE_MAX` live at once: the
/// kernel keeps the hash's entry count (no atomics in this crate), and an
/// insert past `max_entries` fails — no record then, as one the kernel
/// could not make. The agent's memory cgroup pays at most the cap's values
/// and entries (16 MiB), whatever the number of threads. Pinned with the
/// intents (NEW-2), never zeroed: an entry goes with its value, or with its
/// task (`crate::window_tree::tree_task_free`). An upgrade's start reads
/// its predecessor's (NEW-A): the calls still in flight across the change
/// of sets.
#[map]
pub static TREE_MMAP_LIVE: HashMap<u64, u8> = HashMap::pinned(MMAP_INTENT_LIVE_MAX, BPF_F_NO_PREALLOC);

/// Lot 2.8i (the fifth re-check of #685, R-1): the unprivileged callers'
/// share of [`TREE_MMAP_LIVE`] — the tasks of the callers
/// `common::window_tree::intent_user_share` names, each reserved here
/// before its entry there (`crate::window_tree::intent_record`), given back
/// with it (`intent_end`, `tree_task_free`). At most `MMAP_INTENT_USER_MAX`:
/// the last `MMAP_INTENT_ROOT_RESERVE` entries of [`TREE_MMAP_LIVE`] are
/// never a user's. Past it a user's call is refused on its own, never
/// counted against a grant. Pinned with it.
#[map]
pub static TREE_MMAP_LIVE_USER: HashMap<u64, u8> = HashMap::pinned(MMAP_INTENT_USER_MAX, BPF_F_NO_PREALLOC);

/// The fourth re-check of #685 (NEW-B): the devices that hold a mark of the
/// freeze, by the inode key's `dev` (`common::wire::TREE_CODE_DEVS_MAP_NAME`)
/// and, at `common::window_tree::CODE_DEVS_WRITTEN`, the agent's word that
/// it wrote them: a mapping intent is recorded only for a file on one of
/// them (`crate::window_tree::tree_mmap_file`). Pinned, never zeroed.
#[map]
pub static TREE_CODE_DEVS: HashMap<u64, u64> = HashMap::pinned(TREE_CODE_DEVS_MAX, 0);

/// The second re-check of #685 (R1): `common::window_tree::MMAP_LOST_SLOTS`
/// slots, per CPU — the programs' (increments only): at `MMAP_LOST_COUNT`,
/// the shared writable mappings whose intent the kernel could not record
/// and that the freeze did not refuse
/// (`common::window_tree::INTENT_UNRECORDED_COUNT`), and of them (its third
/// and fourth re-checks) at `MMAP_LOST_CAP` those past the cap of live
/// intents, at `MMAP_LOST_ERR` those whose reservation the kernel refused
/// with another errno (the last one at `MMAP_LOST_ERRNO`); the agent's
/// (the same in every CPU's slot): its answer, its own count and the
/// causes' counts it last answered (`common::window_tree`'s slots). Read
/// by the agent at each grant once its census has run
/// (`common::wire::TREE_MMAP_LOST_MAP_NAME`): a count past the answer
/// refuses the window, named by this refusal's causes. Pinned, never
/// zeroed by the agent: the losses while no agent runs are the next
/// grant's.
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
/// refusal). Lot 2.3's hooks call it (`crate::window_tree`). Lot 2.8h:
/// `dev`, a refusal's device (`WindowEventRaw::target_dev`), 0 for a
/// record that refuses nothing.
#[inline(always)]
pub fn emit_window_event(kind: u8, class: u8, operation: u8, generation: u64, tgid: u32, start_ticks: u64, detail: u64, dev: u32) {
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
                (*ev)._pad = 0;
                (*ev).target_dev = dev;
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
