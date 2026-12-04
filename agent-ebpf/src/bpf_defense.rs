//! BPF self-defence (Tappa 10.8; external review 2026-10-10: "the BPF
//! ecosystem is both the agent's tool and the attacker's").
//!
//! Two LSM hooks, available since 5.7:
//!
//! * `bpf_map(struct bpf_map *map, fmode_t fmode)` — every time a process
//!   obtains a map handle (by id, by pinned path, by fd inheritance). If
//!   the map is one of the agent's own ([`OWN_BPF_IDS`], filled by
//!   userland after load), the caller is not a protected pid and the
//!   handle is writable: **deny** (`-EPERM`) and record an anti-tamper
//!   denial (`FS_OP_BPF_MAP`, map id in `target_ino`) in enforce mode;
//!   in observe mode allow and emit a `foreign_map_write` record. Read
//!   handles are left alone (`bpftool map dump` keeps working; the pid
//!   list is not a secret, its integrity is).
//! * `bpf(int cmd, union bpf_attr *attr, unsigned int size)` — the
//!   syscall itself: program load, map create, attach, link create /
//!   update / detach, `*_GET_FD_BY_ID` on the agent's own object ids,
//!   pinned-object open, BTF load by any non-protected process become
//!   `BpfSyscallRaw` records (the baseline of who drives BPF on this
//!   host; the commands are `northnarrow_common::bpf_cmd::observed`, the
//!   numbers that crate's only copy, lab PR 215). Third-party BPF is not
//!   denied: legitimate tooling (systemd, container runtimes, Cilium)
//!   loads and detaches BPF programs, and a blanket deny would break the
//!   host; the rules score the shape and the operator allowlist exempts
//!   known tooling. In enforce mode this hook refuses a handle on one of
//!   the agent's own LINKS (by id, `LINK_GET_FD_BY_ID`, or through a pin,
//!   `OBJ_GET`) and a `LINK_DETACH` / `LINK_UPDATE` of one of them. The
//!   enumeration (`*_GET_NEXT_ID`) gives no handle and is let through.
//!
//!   Lot 280b: and an attach of a `cgroup/sysctl` program to the ROOT
//!   cgroup (`PROG_ATTACH` / `LINK_CREATE`, the target descriptor the
//!   cgroup v2 root) outside a trusted-installer window — after the
//!   agent's sysctl judge it would run after it and could rewrite the value
//!   judged; a target that cannot be read is refused too (that attach type
//!   only: fail closed).
//!
//!   Lot 290: foreign BPF. Outside a trusted-installer window, a caller
//!   outside the family (and not a fresh instance of ours) gets `EPERM` on
//!   a `BPF_PROG_LOAD` of a type that can rewrite user memory, override a
//!   kernel function's return, signal a process or replace a hook
//!   (`northnarrow_common::bpf_prog_class::denied_by_default`: kprobe,
//!   tracing, LSM, extension, struct_ops) unless the signed per-loader
//!   opt-out names its executable and the type ([`BPF_LOADER_OPTOUT`]);
//!   on a handle on one of the agent's maps or programs by id
//!   (`*_GET_FD_BY_ID`) and on `BPF_OBJ_GET` of a path under the agent's
//!   pin directories (`/sys/fs/bpf/northnarrow*`). The two attach and load
//!   refusals (this one and lot 280b's root `cgroup/sysctl` attach) hold in
//!   every mode — the observe mode relaxes only the guard of the agent's
//!   own objects, which the lab's fixtures reach with `bpftool`. A load the
//!   hook lets through marks its thread ([`crate::bpf_census`]) so the
//!   `bpf_prog` hook records the new program's id: the cross-view's "seen".
//! * `bpf_prog(struct bpf_prog *prog)` (lot 290) — every program handle
//!   (the load's own, by id, through any path): a handle on one of the
//!   agent's programs outside a window refused (enforce mode); the
//!   program a load just made recorded as seen.
//! * `bpf_map` (lot 290): a READ handle on one of the agent's maps is
//!   refused outside a window too (enforce mode) — a program cannot be
//!   loaded against a map it cannot get a descriptor of (lot 281's
//!   residual); a write handle stays refused in a window as before.
//!
//! A read either hook needs that fails is a fail-open, counted in
//! `DENY_FAIL_OPEN` (`crate::fail_open`, lab PR 215).
//!
//! Mode ([`BPF_DEFENSE_MODE`][0]): 1 = enforce, 0 = observe. Test builds
//! and `NN_BPF_DEFENSE_OBSERVE=1` run in observe mode — the lab fixtures
//! unprotect pids through `bpftool map delete`, which enforce mode denies
//! by design.

use aya_ebpf::{
    cty::{c_int, c_void},
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_ktime_get_boot_ns, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_user, bpf_probe_read_user_str_bytes,
    },
    macros::{kprobe, lsm, map, raw_tracepoint},
    maps::{Array, HashMap, LruHashMap, RingBuf},
    programs::{LsmContext, ProbeContext, RawTracePointContext},
};
use northnarrow_common::bpf_cmd::{
    attach_target_offset, cgroup_attach_class, judges_attach_target, judges_cgroup_attach, observed,
    prog_fd_offset, root_attach_signed, BPF_LINK_CREATE,
    BPF_LINK_DETACH, BPF_LINK_GET_FD_BY_ID, BPF_LINK_UPDATE, BPF_MAP_GET_FD_BY_ID, BPF_MAP_UPDATE_ELEM,
    BPF_OBJ_GET, BPF_PROG_ATTACH, BPF_PROG_GET_FD_BY_ID, BPF_PROG_LOAD, BPF_RAW_TRACEPOINT_OPEN,
    MAP_TYPE_PROG_ARRAY, MAP_UPDATE_VALUE_OFFSET, slot_value, SlotValue,
};
use northnarrow_common::bpf_prog_class::{
    call_key, denied_by_default, judged_for_every_type, opt_out_refuses_attach, type_bit,
    CALIB_MAX_INSNS, CALIB_NONE, CALL_TARGETS, CONTENT_CALL, CONTENT_CONF_SLOTS,
    CONTENT_EVERY_TYPE_SLOT, CONTENT_FMOD_RET, CONTENT_LOCKDOWN_SLOT, CONTENT_MAX_INSNS,
    CONTENT_STAGE_HANDLE, CONTENT_STAGE_LOAD, CONTENT_STAGE_OFF, CONTENT_UNJUDGED, INSN_CALL,
    PROG_LOAD_ATTACH_TYPE_OFFSET, tag_word,
};
use northnarrow_common::cgroup_limits::{special_fs, SpecialFs};
use northnarrow_common::fail_open::hook as fail_open_hook;
use northnarrow_common::ring_drops::ring_slot;
use northnarrow_common::wire::exe::TaskKey;
use northnarrow_common::wire::{
    bpf_held_dev, BpfSyscallRaw, BPF_CMD_FOREIGN_GET_FD, BPF_CMD_FOREIGN_MAP_WRITE, BPF_CMD_FRESH_INSTANCE_GET_FD,
    BPF_CMD_VACATED_ROLE_GET_FD, ROLE_VACATED, kn_name_words, role_unit_words, OUR_SLICE,
    role_exit_mark,
    BPF_HELD_FULL, BPF_HELD_SLOT_UNREAD, FS_OP_BPF_HANDLE, FS_OP_BPF_HELD_LOAD, FS_OP_BPF_HELD_USE, FS_OP_BPF_LINK, FS_OP_BPF_MAP,
    FS_OP_BPF_PROG_OPT_OUT, FS_OP_BPF_PROG_TYPE, FS_OP_SYSCTL_ROOT_ATTACH,
    // lot 2.2: the cgroup BPF guard, the kernel-read option
    perf_refusal, BPF_CMD_ROOT_CGROUP_ATTACH, FS_OP_BPF_CGROUP_ATTACH, FS_OP_KERNEL_READ,
    FS_OP_PERF_EVENT, KERNEL_READ_CONF_SLOTS, KERNEL_READ_LOCKDOWN, KERNEL_READ_PERF,
    KERNEL_READ_PHYSICAL_MEMORY, KREAD_SLOT_MASK, KREAD_SLOT_REASONS, KREAD_SLOT_UPROBE_PMU,
};
use northnarrow_common::exec_marks::{agent_slot_open, ARM_MAX_NS, ARM_SLOT_DEADLINE, ARM_SLOT_SUPPORTED};

use crate::btf_offsets::{
    BPF_LINK_ID_OFFSET, BPF_MAP_ID_OFFSET, BPF_MAP_MAP_TYPE_OFFSET, BPF_PROG_AUX_ID_OFFSET, BPF_PROG_AUX_OFFSET,
    BPF_PROG_INSNSI_OFFSET, BPF_PROG_TAG_OFFSET, BPF_PROG_LEN_OFFSET, BPF_PROG_TYPE_OFFSET, FDTABLE_FD_OFFSET, FDTABLE_MAX_FDS_OFFSET,
    FILES_STRUCT_FDT_OFFSET, FILE_F_INODE_OFFSET, FILE_PRIVATE_DATA_OFFSET, INODE_I_INO_OFFSET,
    INODE_I_SB_OFFSET, MM_STRUCT_EXE_FILE_OFFSET, SUPER_BLOCK_S_DEV_OFFSET, SUPER_BLOCK_S_MAGIC_OFFSET,
    TASK_STRUCT_FILES_OFFSET, TASK_STRUCT_MM_OFFSET, TASK_STRUCT_REAL_PARENT_OFFSET,
    TASK_STRUCT_START_TIME_OFFSET, TASK_STRUCT_TGID_OFFSET,
    // lot 374: the successor's cgroup
    CGROUP_KN_OFFSET, CSS_SET_DFL_CGRP_OFFSET, KERNFS_NODE_NAME_OFFSET, KERNFS_NODE_PARENT_OFFSET,
    // lot 2.2: a cgroup directory's kernfs node
    INODE_I_PRIVATE_OFFSET,
    TASK_STRUCT_CGROUPS_OFFSET,
};
use northnarrow_common::wire::{InodeKey, OwnExeEntry, SuccessorEntry, PIN_NAME_HASH_PRIME, PIN_NAME_HASH_SEED};

const EPERM: c_int = 1;
/// `FMODE_WRITE` (include/linux/fs.h).
const FMODE_WRITE: u32 = 0x2;

// The uapi `enum bpf_cmd` numbers come from `northnarrow_common::bpf_cmd`
// (lab PR 215): the copy here had `BPF_LINK_GET_FD_BY_ID = 31`, which is
// `BPF_LINK_GET_NEXT_ID` — handles by id on the agent's links were granted
// unrecorded, and `bpftool link list`'s enumeration was refused.

/// Object kinds in [`OWN_BPF_IDS`] values (written by userland: 1 = map,
/// 2 = program, 3 = link). The hooks only test membership.
pub const OWN_KIND_MAP: u8 = 1;
pub const OWN_KIND_PROG: u8 = 2;
pub const OWN_KIND_LINK: u8 = 3;

/// The window of an `OBJ_GET` path read for its final component: our link
/// pins are `link_<hook>` (≤ 25 bytes).
pub const PIN_NAME_LEN: usize = 32;

/// Pathname buffer for `OBJ_GET` (power of two: indexes are masked).
const PATH_BUF_LEN: usize = 256;


/// The `OBJ_GET` pathname's buffer: the calling task's own entry, made and
/// removed by [`nn_obj_get_own_link`]. A 256-byte stack array lowers to a
/// `memset` subprogram, which the 5.15 verifier rejects (see `zero.rs`).
/// Lot 322: it was a per-CPU buffer, read twice around helper calls by a
/// program that runs preemptible (`crate::task_scratch`): another task's
/// `OBJ_GET` on the same CPU could rewrite the name between the reads.
#[map]
static OBJ_GET_PATH_SCRATCH: HashMap<TaskKey, [u8; PATH_BUF_LEN]> =
    HashMap::with_max_entries(crate::task_scratch::TASK_SCRATCH_CAP, 0);

/// Final path components of the agent's own LINK pins, hashed
/// (`northnarrow_common::wire::pin_name_hash`; value = [`OWN_KIND_LINK`]),
/// written by userland after the pins exist. `OBJ_GET` on one of them by a
/// foreign process is the pinned-path route to a link handle; the id route
/// is [`OWN_BPF_IDS`]. Matching the last component (not a prefix) covers
/// relative paths and `..`; a symlink with another name does not match —
/// external audit EBPF-010: what a link handle could do (detach, update) is
/// denied by the link it names in `try_bpf_syscall_observe`.
#[map]
pub static OWN_PIN_NAMES: HashMap<u64, u8> = HashMap::with_max_entries(128, 0);

/// The agent's own maps, programs and links. Key = `(kind << 32) | id`
/// ([`own_key`]): map, program and link ids are three independent kernel
/// id spaces, so the same number routinely names one map AND one program
/// AND one link — keyed by id alone, the later registration overwrote the
/// earlier and some own maps were not recognised (lab: 66 registrations,
/// 48 entries). Value = kind (kept for bpftool readability). Filled by
/// userland right after load/attach; per boot, not pinned. Lot 290: 1024
/// entries — the object's maps, programs and links were within ten of the
/// 256 it had (the lab's first start of this lot: `E2BIG` at the 257th, the
/// start refused); `xtask/tests/foreign_bpf.rs` keeps it at twice the
/// object's maps and programs.
#[map]
pub static OWN_BPF_IDS: HashMap<u64, u8> = HashMap::with_max_entries(OWN_IDS_CAPACITY, 0);

/// [`OWN_BPF_IDS`]' capacity.
pub const OWN_IDS_CAPACITY: u32 = 1024;

/// Key of [`OWN_BPF_IDS`] (mirrored in userland `anti_tamper::bpf_defense`).
#[inline(always)]
pub fn own_key(kind: u8, id: u32) -> u64 {
    ((kind as u64) << 32) | id as u64
}

/// Lot 290: the signed per-loader opt-out (`bpf-loader-allow`): the
/// `(dev, ino)` of a loader's executable → the mask of the refused types
/// it may load outside a window (`bpf_prog_class::type_bit`). Written by
/// the agent from a policy whose signature it verified, at its start and
/// when a signed policy is set; pinned by name so the policy's writer
/// reaches it through the pin root.
#[map]
pub static BPF_LOADER_OPTOUT: HashMap<InodeKey, u32> = HashMap::pinned(64, 0);

/// Slot 0: 1 = enforce (deny), 0 = observe.
#[map]
pub static BPF_DEFENSE_MODE: Array<u32> = Array::with_max_entries(1, 0);

/// Lot 345 (the re-check of #550, point 1 (ii)): the content judge's
/// configuration, written by the agent for the running kernel and frozen
/// before the guard is attached — slot 0 the stage
/// (`bpf_prog_class::CONTENT_STAGE_*`: 0 none, 1 at `bpf_prog_load`, 2 at
/// `bpf_prog`), slots 1 to 9 the call targets
/// (`bpf_prog_class::CALL_TARGETS`), then the lockdown reason
/// (`CONTENT_LOCKDOWN_SLOT`) and the count of kfunc targets read in a load
/// of every type (`CONTENT_EVERY_TYPE_SLOT`, the review of #553).
#[map]
pub static PROG_CONTENT_CONF: Array<u32> = Array::with_max_entries(CONTENT_CONF_SLOTS, 0);

/// Lot 345: the calibration the agent asks while it loads one of its
/// calibration programs (`bpf_prog_class::CALIB_*`; 0 none), before 6.9.
#[map]
pub static PROG_CONTENT_CALIB: Array<u32> = Array::with_max_entries(1, 0);

/// Lot 345: what [`nn_calibrate`] read of a calibration program — by
/// instruction, a helper call's `imm`, 0 for any other instruction. The
/// agent zeroes it before each calibration and reads it after.
#[map]
pub static PROG_CONTENT_SEEN: Array<u32> = Array::with_max_entries(CALIB_MAX_INSNS, 0);

/// Lot 345 (the CI of #553: 5.15 processed 950,584 instructions for the
/// `bpf_prog` hook with seven compares an instruction): the call keys of
/// the judge's targets (`bpf_prog_class::target_key`) → their slot plus
/// one, written by the agent with the configuration and frozen. One lookup
/// an instruction.
#[map]
pub static PROG_CONTENT_KEYS: HashMap<u64, u32> = HashMap::with_max_entries(CALL_TARGETS as u32, 0);

/// Lot 349 (pre-alpha R002): from 6.9 the judge reads a load's content at
/// `bpf_prog_load` only, and a load inside a trusted-installer window is let
/// through whatever it calls — so a program calling a forbidden helper or
/// kfunc, loaded in a window, could be taken later by id or through its pin
/// by any root process and attached or run (the lab on 7.0: a syscall
/// program calling `bpf_send_signal_task`, run by id after the window). Its
/// id and the judge's verdict (`why << 32 | type`) are kept here at the
/// load; a later handle on it outside a window, by a caller outside the
/// family, is refused and signed ([`try_bpf_prog_guard`]), as the `bpf_prog`
/// hook refuses every such handle before 6.9.
///
/// The review of #558: a new handle was not the only way back to it — the
/// loader kept its own descriptor (or passed it, or another root took it
/// with `pidfd_getfd`) and ran or attached the program after the window
/// with no `bpf_prog` hook at all. Now (F1) on every kernel: the load is
/// signed when it is held ([`FS_OP_BPF_HELD_LOAD`], High), and every RUN
/// or ATTACH of a held id outside a window is refused and signed whatever
/// the descriptor ([`nn_held_use`]: the `bpf` hook's run and attach
/// commands, a prog array's update, the `file_ioctl` hook's
/// `PERF_EVENT_IOC_SET_BPF`). (F5) Pinned, so an agent's restart keeps
/// it; the agent's kernel-state round removes the ids no longer loaded;
/// full, the window's load is refused (fail closed, signed).
#[map]
pub static PROG_CONTENT_HELD: HashMap<u32, u64> = HashMap::pinned(PROG_CONTENT_HELD_MAX, 0);

/// Lot 349: the verdict of a window's load between its `bpf_prog_load` hook
/// and the `bpf_prog` hook that hands its descriptor out (thread id →
/// `why << 32 | type`). Overwritten or cleared at the thread's next load.
#[map]
static PROG_CONTENT_HELD_INFLIGHT: LruHashMap<u32, u64> = LruHashMap::with_max_entries(1024, 0);

/// Lot 349: how many window loads with a forbidden call are kept (the ids
/// of programs still loaded: the kernel-state round removes the others).
const PROG_CONTENT_HELD_MAX: u32 = 1024;

/// `(dev, ino)` of the agent's own binaries, registered by userland at
/// boot, valued by role ([`ROLE_WATCHDOG`], [`ROLE_AGENT`]). External audit
/// EBPF-002: running one of them is no longer an exemption by itself —
/// root can start either binary with `LD_PRELOAD` or under `ptrace` and run
/// its own code inside. See [`fresh_instance_may_load`]. `nn-admin` is not
/// registered: it talks to the agent through its socket. Lot 2.4d: with the
/// inode's `i_generation` (`OwnExeEntry`): a reused number is another file.
#[map]
pub static OWN_EXE_INODES: HashMap<InodeKey, OwnExeEntry> = HashMap::with_max_entries(8, 0);

/// Lot 2.4b: the role binaries an upgrade staged for its successor, by
/// `(dev, ino)`, valued by role like [`OWN_EXE_INODES`] (which is frozen at
/// the registration), with the inode's `i_generation` and the window's
/// generation they were named in (`SuccessorEntry`). Written by the agent
/// only (one of its own maps: a foreign write handle is refused), at its
/// installer's request inside the signed trusted-installer window, just
/// before the controlled stop: the new binaries are other inodes, and these
/// hooks — kept pinned through the upgrade — must take the new agent and
/// watchdog for the roles' successors (a fresh instance: its early
/// registration, its loads), never for strangers. One per role. Not
/// pinned: a restart of this build loads it empty.
#[map]
pub static SUCCESSOR_EXE_INODES: HashMap<InodeKey, SuccessorEntry> = HashMap::with_max_entries(2, 0);

/// Lot 2.4b: the role of the executable `k` that `task` runs —
/// [`OWN_EXE_INODES`]', else [`SUCCESSOR_EXE_INODES`]' (an upgrade's staged
/// binaries: only for the inode generation it was named with, and only
/// while the window slot still holds the window it was named in); 0 for
/// none.
#[inline(always)]
pub(crate) fn exe_role(k: &InodeKey, task: *const u8) -> u8 {
    // SAFETY: lookups of this program's maps, the values copied out at once;
    // the task's fields read through `bpf_probe_read_kernel`.
    unsafe {
        // lot 2.4d: ours only for the inode generation it was registered
        // with (a number freed and handed to a new file is another file);
        // a successor may be named on that number since
        if let Some(e) = OWN_EXE_INODES.get(k) {
            let r = e.role_for(task_exe_generation(task));
            if r != 0 {
                return r;
            }
        }
        let Some(e) = SUCCESSOR_EXE_INODES.get(k).copied() else {
            return 0;
        };
        e.role_for(task_exe_generation(task), crate::window_tree::slot_generation())
    }
}

/// Lot 2.4b: `task`'s executable's `inode.i_generation` (`None`: unread, or
/// the field's offset not resolved on this kernel).
#[inline(always)]
unsafe fn task_exe_generation(task: *const u8) -> Option<u32> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        if task.is_null() {
            return None;
        }
        let mm = bpf_probe_read_kernel::<*const u8>(task.add(off!(TASK_STRUCT_MM_OFFSET)) as *const *const u8).ok()?;
        if mm.is_null() {
            return None;
        }
        let file = bpf_probe_read_kernel::<*const u8>(mm.add(off!(MM_STRUCT_EXE_FILE_OFFSET)) as *const *const u8).ok()?;
        if file.is_null() {
            return None;
        }
        let inode = bpf_probe_read_kernel::<*const u8>(file.add(off!(FILE_F_INODE_OFFSET)) as *const *const u8).ok()?;
        inode_generation(inode)
    }
}

/// Lot 2.4b (the fix round's lab, HPR): `inode`'s `i_generation` (`None`:
/// unread, or the field's offset not resolved on this kernel).
#[inline(always)]
pub(crate) unsafe fn inode_generation(inode: *const u8) -> Option<u32> {
    // SAFETY: the inode is read through the helper only.
    unsafe {
        let off = crate::btf_offsets::rt_armed(crate::btf_offsets::slot::INODE_I_GENERATION_OFFSET)?;
        if inode.is_null() {
            return None;
        }
        bpf_probe_read_kernel::<u32>(inode.add(off) as *const u32).ok()
    }
}

/// Lot 2.4b (the fix round's lab, HPR): whether `inode` (its key `k`) is
/// an upgrade's staged successor the F2 refusals hold for — its
/// [`SUCCESSOR_EXE_INODES`] entry, for the inode generation it was named
/// with (`SuccessorEntry::holds`: a number the successor's removal freed
/// and the file system handed to a new file is another file). The one
/// test of every F2 refusal (a ratchet in `xtask/tests` keeps it so).
#[inline(always)]
pub(crate) unsafe fn successor_holds(k: &InodeKey, inode: *const u8) -> bool {
    // SAFETY: a lookup of this program's map, the value copied out at once;
    // the inode read through the helper only.
    unsafe {
        match SUCCESSOR_EXE_INODES.get(k).copied() {
            Some(e) => e.holds(inode_generation(inode)),
            None => false,
        }
    }
}

/// [`successor_live`]'s step, called by the kernel for an entry of
/// [`SUCCESSOR_EXE_INODES`] (`bpf_for_each_map_elem`): 1, stop at the
/// first — one is enough.
#[inline(never)]
extern "C" fn any_successor(_map: *mut c_void, _key: *const InodeKey, _value: *const SuccessorEntry, _ctx: *mut c_void) -> u64 {
    1
}

/// Lot 2.4b (fix round 2 of #662, N1): whether any upgrade's staged
/// successor is registered now (an entry in [`SUCCESSOR_EXE_INODES`],
/// walked with `bpf_for_each_map_elem`, 5.13+: the count of entries it
/// visited) — the ioctls whose changed file is named inside their argument
/// (`wire::CONTENT_IOCTL_ANY_FILE`) are refused while it is so.
#[inline(always)]
pub(crate) fn successor_live() -> bool {
    // SAFETY: the kernel walks this program's own map; the callback reads
    // nothing.
    let visited = unsafe {
        aya_ebpf::helpers::generated::bpf_for_each_map_elem(
            &SUCCESSOR_EXE_INODES as *const HashMap<InodeKey, SuccessorEntry> as *mut c_void,
            any_successor as *const () as *mut c_void,
            core::ptr::null_mut(),
            0,
        )
    };
    visited > 0
}

/// Roles in [`OWN_EXE_INODES`] and slots of [`ROLE_TGIDS`] (slot = role - 1).
pub const ROLE_WATCHDOG: u8 = 1;
pub const ROLE_AGENT: u8 = 2;

/// External audit EBPF-002: the tgid of the live watchdog (slot 0) and
/// agent (slot 1), written by each once it is a protected pid, zeroed by
/// [`role_exit`] when that process exits — lot 370 (F10-4): set to
/// [`ROLE_VACATED`] then, so the next claim is told from a first one. Pinned by name: the guard of an
/// agent that died is still attached (pinned link) when its successor
/// loads, and reads this to know the role is vacant.
#[map]
pub static ROLE_TGIDS: Array<u32> = Array::pinned(2, 0);

/// The review of #582 (F4, F6): per slot of [`ROLE_TGIDS`], what
/// [`role_exit`] recorded of its holders' exits this boot
/// (`northnarrow_common::wire::role_exit_mark`: vacated, and whether the last
/// exit was inside a signed trusted-installer window). A successor's claim
/// of its slot leaves the "vacated this boot" the other role reads at its
/// own start. The re-check of #582 (N1): frozen by the agent's load
/// (`BPF_MAP_FREEZE`, map-wide and for good: no descriptor's update is
/// taken, the family's included), so [`role_exit`] alone writes it — a
/// program's stores are not a syscall's. Pinned by name, as [`ROLE_TGIDS`].
#[map]
pub static ROLE_MARKS: Array<u32> = Array::pinned(2, 0);

/// The re-check of #582 (N4): per slot of [`ROLE_TGIDS`], when its holder
/// last exited — `CLOCK_BOOTTIME` nanoseconds, the clock of a process's
/// start in `/proc/<pid>/stat` — written by [`role_exit`] beside
/// [`ROLE_MARKS`], frozen with it. A role's start judges the other role's
/// process only when it took its role after this role's last exit (no
/// holder of this role saw it start).
#[map]
pub static ROLE_EXITS: Array<u64> = Array::pinned(2, 0);

/// Lot 2.2 (the watchdog's slot): slot `ARM_SLOT_SUPPORTED` 1 once the
/// watchdog arms the agent's vacated slot (lot 2.5 writes it), slot
/// `ARM_SLOT_DEADLINE` the arm's `CLOCK_BOOTTIME` deadline
/// (`northnarrow_common::exec_marks::agent_slot_open`). Pinned by name: the
/// watchdog reaches it through the pin root.
#[map]
pub static WATCHDOG_ARM: Array<u64> = Array::pinned(2, 0);

/// Lot 2.2 (the kernel-read option): the classes in force and the running
/// kernel's lockdown values (`northnarrow_common::wire::KERNEL_READ_CONF_MAP_NAME`'s
/// slots), written by the agent from the signed rule policy whenever it is
/// applied (the start's, a `policy set`). Pinned by name: the policy's
/// writer reaches it through the pin root, as the loader opt-outs'.
#[map]
pub static KERNEL_READ_CONF: Array<u32> = Array::pinned(KERNEL_READ_CONF_SLOTS, 0);

/// How long after its start a fresh agent or watchdog may take write
/// handles before it is a protected pid (the agent registers itself in
/// well under a second; generous for a loaded host).
const FRESH_INSTANCE_NS: u64 = 60_000_000_000;

/// `bpf()` observations to userland.
#[map]
pub static BPF_SYSCALL_EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

/// Dedup of observations keyed by `(pid << 32 | cmd)`: `bpftool prog list`
/// alone issues one GET_FD_BY_ID per program and per map on the host; one
/// record per pid per command per second is plenty for the baseline.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct SeenState {
    pub last_cmd: u32,
    pub _pad: u32,
    pub last_emit_ns: u64,
}

#[map]
pub static BPF_SYSCALL_SEEN: LruHashMap<u64, SeenState> = LruHashMap::with_max_entries(2048, 0);

/// Minimum interval between two records of the same command by the same pid.
const DEDUP_NS: u64 = 1_000_000_000;

/// True when `(pid, cmd)` should be reported now (first time, or more than
/// [`DEDUP_NS`] since the last record of that pair).
#[inline(always)]
fn should_report(pid: u32, cmd: u32) -> bool {
    let now = unsafe { bpf_ktime_get_ns() };
    let key = ((pid as u64) << 32) | cmd as u64;
    match BPF_SYSCALL_SEEN.get_ptr_mut(&key) {
        Some(st) => unsafe {
            let due = now.wrapping_sub((*st).last_emit_ns) >= DEDUP_NS;
            if due {
                (*st).last_emit_ns = now;
            }
            due
        },
        None => {
            let st = SeenState {
                last_cmd: cmd,
                _pad: 0,
                last_emit_ns: now,
            };
            let _ = BPF_SYSCALL_SEEN.insert(&key, &st, 0);
            true
        }
    }
}

#[inline(always)]
fn enforce() -> bool {
    match BPF_DEFENSE_MODE.get(0) {
        Some(v) => *v == 1,
        None => false,
    }
}

/// The caller is the agent or the watchdog (R14a: exempt; a worker is
/// not, and gets none of the agent's BPF objects).
#[inline(always)]
fn caller_is_exempt() -> bool {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    crate::task_kill::is_exempt_pid(tgid)
}

/// Map, program and link ids live in three separate kernel id spaces, so
/// the kind MUST be part of the test: a foreign map whose id equals one of
/// our program ids is not ours.
#[inline(always)]
fn is_own_kind(id: u32, kind: u8) -> bool {
    unsafe { OWN_BPF_IDS.get(&own_key(kind, id)).is_some() }
}

/// The agent's pin root (`DEFAULT_BPFFS_ROOT` in userland), with the
/// trailing slash: a truncated `OBJ_GET` path under it counts as ours.
const PIN_ROOT: &[u8; 24] = b"/sys/fs/bpf/northnarrow/";

/// Lot 290: the prefix every pin directory of the agent's shares — the pin
/// root and the directories kept beside it (`northnarrow-cgroup-join-v*`,
/// `northnarrow-sysctl`, `northnarrow-module-writes`). `BPF_OBJ_GET` of a
/// path that starts with it is refused to a foreign caller outside a
/// window. A path that reaches a pin otherwise (relative, `..`, a symlink,
/// a bind mount of the bpffs) is judged on the object it opens: the
/// `bpf_map` and `bpf_prog` hooks refuse a handle on the agent's maps and
/// programs, the link-name match below the agent's link pins.
const PIN_DIRS_PREFIX: &[u8; 23] = b"/sys/fs/bpf/northnarrow";

/// [`nn_link_id_of_fd`]: the fd names no link here (out of range,
/// closed, not a link) — the kernel refuses the command itself.
const LINK_NONE: u64 = u64::MAX;
/// [`nn_link_id_of_fd`]: the link could not be read (an optional offset
/// absent on this kernel, a failed read) — the hook cannot decide (lab PR
/// 215: a fail-open, counted).
const LINK_UNREADABLE: u64 = u64::MAX - 1;

/// [`link_id_of_fd`] as a global BPF function (exported, never inlined,
/// scalar argument): the verifier checks it once, on its own, and the hook
/// sees one unknown return value — the link id, [`LINK_NONE`] or
/// [`LINK_UNREADABLE`]. Inlined, its six optional offsets multiplied the
/// hook's states.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_link_id_of_fd(fd: u64) -> u64 {
    match unsafe { link_id_of_fd(fd as u32) } {
        Ok(Some(id)) => u64::from(id),
        Ok(None) => LINK_NONE,
        Err(()) => LINK_UNREADABLE,
    }
}

/// External audit EBPF-010: the id of the BPF link `fd` names in the
/// caller's file table (`task->files->fdt->fd[fd]->private_data`).
/// `Ok(None)`: the fd is out of range or closed, or the file has no
/// private data — nothing the kernel would detach. `Err`: a read failed or
/// an optional offset is absent on this kernel (lab PR 215: the deny
/// cannot decide). The file is not checked to be a link: ids are unique,
/// so another link never matches one of ours, and a non-link fd fails in
/// the kernel whatever is read here.
#[inline(always)]
unsafe fn link_id_of_fd(fd: u32) -> Result<Option<u32>, ()> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let o_id = off_opt!(BPF_LINK_ID_OFFSET).ok_or(())?;
        let Some(link) = private_of_fd(fd)? else {
            return Ok(None);
        };
        bpf_probe_read_kernel::<u32>((link as *const u8).add(o_id) as *const u32)
            .map(Some)
            .map_err(|_| ())
    }
}


/// Lot 2.3a (scaffold+): the id of the BPF program `fd` names in the
/// caller's file table (`private_data->aux->id`; the file is not checked to be a
/// program — a descriptor of anything else fails in the kernel whatever is
/// read here), as one number whose every bit is
/// defined — [`PROG_ID_NONE`], [`PROG_ID_UNREAD`], or the id. The
/// `Result<Option<u32>>`'s payload, undefined on its `None` path, was read
/// after `override_active()`'s global call had clobbered its register, and
/// every program that asks [`nn_held_use`] was refused on 5.15 to 7.0
/// (`R4 !read_ok`).
const PROG_ID_NONE: u64 = 1 << 32;
const PROG_ID_UNREAD: u64 = 2 << 32;
#[inline(always)]
unsafe fn prog_id_word(fd: u32) -> u64 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        match private_of_fd(fd) {
            Err(()) => PROG_ID_UNREAD,
            Ok(None) => PROG_ID_NONE,
            Ok(Some(prog)) => match prog_id_of(prog as *const c_void) {
                Some(id) => u64::from(id),
                None => PROG_ID_UNREAD,
            },
        }
    }
}

/// Lot 386: [`prog_tag_of_fd`] as a global BPF function (exported, never
/// inlined, scalar argument), as [`nn_link_id_of_fd`]: the tag of the
/// program `fd` names in the caller's file table (`tag_word`, as the
/// cross-view's records carry it), 0 when there is none or it cannot be
/// read. Only for the record of a refused root `cgroup/sysctl` attach: the
/// refusal never depends on it.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_prog_tag_of_fd(fd: u64) -> u64 {
    unsafe { prog_tag_of_fd(fd as u32) }.unwrap_or(0)
}

/// Lot 386: the tag (`prog->tag`, the kernel's digest of the program's
/// instructions, its maps' descriptors left out) of the BPF program `fd`
/// names in the caller's file table. As [`prog_id_word`]: the file is not
/// checked to be a program — what another file's data reads as is a tag no
/// known program has.
#[inline(always)]
unsafe fn prog_tag_of_fd(fd: u32) -> Option<u64> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let o_tag = off_opt!(BPF_PROG_TAG_OFFSET)?;
        let prog = private_of_fd(fd).ok()??;
        bpf_probe_read_kernel::<[u8; 8]>((prog as *const u8).add(o_tag) as *const [u8; 8])
            .ok()
            .map(tag_word)
    }
}

/// Lot 349 (the review of #558, F1): the id of the BPF map `fd` names and
/// its type (`private_data->id`, `->map_type`).
#[inline(always)]
unsafe fn map_of_fd(fd: u32) -> Result<Option<(u32, u32)>, ()> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let Some(map) = private_of_fd(fd)? else {
            return Ok(None);
        };
        let map = map as *const u8;
        let id = bpf_probe_read_kernel::<u32>(map.add(off!(BPF_MAP_ID_OFFSET)) as *const u32).map_err(|_| ())?;
        let ty = bpf_probe_read_kernel::<u32>(map.add(off!(BPF_MAP_MAP_TYPE_OFFSET)) as *const u32).map_err(|_| ())?;
        Ok(Some((id, ty)))
    }
}

/// External audit EBPF-010 (lot 349: shared by [`link_id_of_fd`],
/// [`prog_id_word`] and [`map_of_fd`]): `fd`'s file's `private_data` in
/// the caller's file table (`task->files->fdt->fd[fd]->private_data`) —
/// `Ok(None)` for an fd out of range or closed, or a file with none.
#[inline(always)]
unsafe fn private_of_fd(fd: u32) -> Result<Option<u64>, ()> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let o_files = off_opt!(TASK_STRUCT_FILES_OFFSET).ok_or(())?;
        let o_fdt = off_opt!(FILES_STRUCT_FDT_OFFSET).ok_or(())?;
        let o_max = off_opt!(FDTABLE_MAX_FDS_OFFSET).ok_or(())?;
        let o_fd = off_opt!(FDTABLE_FD_OFFSET).ok_or(())?;
        let o_priv = off_opt!(FILE_PRIVATE_DATA_OFFSET).ok_or(())?;
        let task = bpf_get_current_task() as *const u8;
        if task.is_null() {
            return Err(());
        }
        let files = bpf_probe_read_kernel::<u64>(task.add(o_files) as *const u64).map_err(|_| ())?;
        if files == 0 {
            return Ok(None);
        }
        let fdt = bpf_probe_read_kernel::<u64>((files as *const u8).add(o_fdt) as *const u64)
            .map_err(|_| ())?;
        if fdt == 0 {
            return Err(());
        }
        let max = bpf_probe_read_kernel::<u32>((fdt as *const u8).add(o_max) as *const u32)
            .map_err(|_| ())?;
        if fd >= max {
            return Ok(None);
        }
        let arr = bpf_probe_read_kernel::<u64>((fdt as *const u8).add(o_fd) as *const u64)
            .map_err(|_| ())?;
        if arr == 0 {
            return Err(());
        }
        let file = bpf_probe_read_kernel::<u64>((arr + 8 * fd as u64) as *const u64).map_err(|_| ())?;
        if file == 0 {
            return Ok(None);
        }
        let private = bpf_probe_read_kernel::<u64>((file as *const u8).add(o_priv) as *const u64)
            .map_err(|_| ())?;
        Ok((private != 0).then_some(private))
    }
}

/// [`nn_held_use`]: let through.
pub const HELD_PASS: u64 = 0;
/// [`nn_held_use`]: refused (signed).
pub const HELD_REFUSED: u64 = 1;

/// Lot 349 (the review of #558, F1): whether the program `fd` names (a
/// descriptor of the caller) is held ([`PROG_CONTENT_HELD`]) and is to be
/// refused — a caller outside the family and a fresh instance of ours,
/// outside a window — then signed ([`FS_OP_BPF_HELD_USE`], `how` the
/// use). The program, not the descriptor, is judged: the loader's own
/// descriptor kept from the window, one passed with `SCM_RIGHTS` or taken
/// with `pidfd_getfd`, all name the same id. [`HELD_REFUSED`] or
/// [`HELD_PASS`]; an unreadable descriptor is a fail-open, counted. A
/// global BPF function (exported, never inlined, scalar arguments): the
/// `bpf` hook and the `file_ioctl` hooks call it, each verifies it once.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_held_use(fd: u64, how: u64) -> u64 {
    if caller_is_exempt() || crate::inode_protect::override_active() {
        return HELD_PASS;
    }
    let id = match unsafe { prog_id_word(fd as u32) } {
        PROG_ID_NONE => return HELD_PASS,
        PROG_ID_UNREAD => {
            crate::fail_open::bump(fail_open_hook::BPF);
            return HELD_PASS;
        }
        id => id as u32,
    };
    let verdict = match unsafe { PROG_CONTENT_HELD.get(&id) } {
        Some(v) => *v,
        None => return HELD_PASS,
    };
    if fresh_instance_may_load() {
        return HELD_PASS;
    }
    emit_held(FS_OP_BPF_HELD_USE, how as u32, verdict, id);
    HELD_REFUSED
}

/// Lot 349 (the review of #558, F1): a `BPF_MAP_UPDATE_ELEM` of map `map_fd`
/// with the value at address `value` — a prog array's value is a program
/// descriptor (a tail call's slot: a clean program loaded after the window
/// would jump into the held one) — judged as [`nn_held_use`]; any other
/// map is let through after two reads. A global BPF function.
///
/// The re-check of #558 (N1): the value read through the user path only
/// was let through when that read failed — a page not resident (the user
/// path is nofault; the kernel's copy after the hook faults it in) or
/// `bpf_sys_bpf`'s kernel pointer (a `syscall` program's update) — and the
/// slot took a held program. Now the kernel path is tried next
/// ([`slot_value`]), and a value neither reads is refused, signed
/// ([`BPF_HELD_SLOT_UNREAD`], the prog array's id): fail closed.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_held_slot(map_fd: u64, value: u64) -> u64 {
    if caller_is_exempt() || crate::inode_protect::override_active() {
        return HELD_PASS;
    }
    let map_id = match unsafe { map_of_fd(map_fd as u32) } {
        Ok(Some((id, ty))) if ty == MAP_TYPE_PROG_ARRAY => id,
        Ok(_) => return HELD_PASS,
        Err(()) => {
            crate::fail_open::bump(fail_open_hook::BPF);
            return HELD_PASS;
        }
    };
    let user = unsafe { bpf_probe_read_user::<u32>(value as *const u32) }.ok();
    let kernel = match user {
        Some(_) => None,
        None => unsafe { bpf_probe_read_kernel::<u32>(value as *const u32) }.ok(),
    };
    match slot_value(user, kernel) {
        SlotValue::Fd(fd) => nn_held_use(u64::from(fd), u64::from(BPF_MAP_UPDATE_ELEM)),
        SlotValue::Unreadable => {
            if fresh_instance_may_load() {
                return HELD_PASS;
            }
            emit_held(FS_OP_BPF_HELD_USE, BPF_HELD_SLOT_UNREAD, 0, map_id);
            HELD_REFUSED
        }
    }
}

/// Lot 349 (the review of #558, F1): a held program's refused use's record
/// ([`FS_OP_BPF_HELD_USE`], through the non-decisive refusals' budget) —
/// with the use, the judge's verdict (`why << 32 | type`) and the program
/// id. Lot 356: never the load's ([`hold`]: a sole trace, no budget).
#[inline(always)]
fn emit_held(operation: u8, how: u32, verdict: u64, id: u32) {
    crate::inode_protect::emit_attempt(
        operation,
        InodeKey {
            dev: bpf_held_dev(how, verdict),
            ino: id as u64,
        },
    );
}

/// Lot 349 (the review of #558, F1, F5): keep window load `id`'s verdict
/// ([`PROG_CONTENT_HELD`]) and sign the load ([`FS_OP_BPF_HELD_LOAD`],
/// High: it is never silent, even through a use no hook sees). False when
/// the held set is full: the caller refuses the load (fail closed, signed
/// with [`BPF_HELD_FULL`]) — a load kept nowhere could be run after the
/// window unrefused.
///
/// Lot 356 (pre-alpha F3-8): the load's record is a sole trace
/// (`northnarrow_common::wire::is_sole_trace`), written through no budget
/// ([`crate::inode_protect::emit_sole_trace`]): it spent the non-decisive
/// refusals' one, and a flood of refused uses of an earlier held program on
/// the CPU held it back that second — the program held, its record a count
/// naming nothing. The ring with no room for it, the load is refused too
/// (fail closed, counted: `held_load_unsigned`).
///
/// The review of #565 (F1): and its id stays HELD. The program has its id
/// before this hook (`bpf_prog_alloc_id`, then `bpf_prog_new_fd`): a handle
/// taken by id in between (outside the family, inside the window, or before
/// the held set names it) keeps the refused program alive. Let go, its runs
/// and attaches after the window were let through and nothing named it;
/// kept, they are refused and signed ([`nn_held_use`]), the round signs it
/// once after the window (`BPF_HELD_OUTLIVED`), and releases the id once no
/// longer loaded. No eBPF program removes a held id
/// (`xtask/tests/kernel_halves.rs`).
#[inline(always)]
unsafe fn hold(id: u32, verdict: u64) -> bool {
    if PROG_CONTENT_HELD.insert(&id, &verdict, 0).is_err() {
        emit_held(FS_OP_BPF_HELD_USE, BPF_HELD_FULL, verdict, id);
        return false;
    }
    let signed = crate::inode_protect::emit_sole_trace(
        FS_OP_BPF_HELD_LOAD,
        InodeKey {
            dev: bpf_held_dev(0, verdict),
            ino: id as u64,
        },
    );
    if !signed {
        crate::drops::bump(northnarrow_common::ring_drops::ring_slot::HELD_LOAD_UNSIGNED);
        return false;
    }
    true
}

/// Lot 349 (pre-alpha R002; the review of #558, F1): a window's load by a
/// caller outside the family that the judge would refuse outside one — its
/// verdict (`why << 32 | type`), from [`content_scan`]; `None` outside a
/// window, for the family, a fresh instance of ours, a clean program.
#[inline(always)]
unsafe fn window_verdict(prog: *const c_void, every_type: bool) -> Option<u64> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        if !crate::inode_protect::override_active() || caller_is_exempt() || fresh_instance_may_load() {
            return None;
        }
        content_scan(prog, every_type).map(|(why, ty)| (u64::from(why) << 32) | u64::from(ty))
    }
}

/// [`nn_fd_is_root_cgroup`]: the descriptor names no cgroup v2 root (out
/// of range, closed, another file).
const ROOT_NO: u64 = 0;
/// [`nn_fd_is_root_cgroup`]: the cgroup v2 hierarchy's root (its kernfs
/// inode 1).
const ROOT_YES: u64 = 1;
/// [`nn_fd_is_root_cgroup`]: the file could not be read.
const ROOT_UNREADABLE: u64 = 2;

/// Lot 280b: [`fd_is_root_cgroup`] as a global BPF function (exported,
/// never inlined, scalar argument), as [`nn_link_id_of_fd`]: checked once,
/// on its own. [`ROOT_NO`], [`ROOT_YES`], [`ROOT_UNREADABLE`].
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_fd_is_root_cgroup(fd: u64) -> u64 {
    match unsafe { fd_is_root_cgroup(fd as u32) } {
        Ok(true) => ROOT_YES,
        Ok(false) => ROOT_NO,
        Err(()) => ROOT_UNREADABLE,
    }
}

/// Lot 280b: whether `fd` in the caller's file table is the root cgroup's
/// directory — a file of a cgroup v2 superblock whose inode is 1 (the
/// kernel names the default hierarchy's root so; a cgroup namespace's top
/// is another node). `Ok(false)`: out of range, closed, another file.
#[inline(always)]
unsafe fn fd_is_root_cgroup(fd: u32) -> Result<bool, ()> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let o_files = off_opt!(TASK_STRUCT_FILES_OFFSET).ok_or(())?;
        let o_fdt = off_opt!(FILES_STRUCT_FDT_OFFSET).ok_or(())?;
        let o_max = off_opt!(FDTABLE_MAX_FDS_OFFSET).ok_or(())?;
        let o_fd = off_opt!(FDTABLE_FD_OFFSET).ok_or(())?;
        let task = bpf_get_current_task() as *const u8;
        if task.is_null() {
            return Err(());
        }
        let files = bpf_probe_read_kernel::<u64>(task.add(o_files) as *const u64).map_err(|_| ())?;
        if files == 0 {
            return Ok(false);
        }
        let fdt = bpf_probe_read_kernel::<u64>((files as *const u8).add(o_fdt) as *const u64)
            .map_err(|_| ())?;
        if fdt == 0 {
            return Err(());
        }
        let max = bpf_probe_read_kernel::<u32>((fdt as *const u8).add(o_max) as *const u32)
            .map_err(|_| ())?;
        if fd >= max {
            return Ok(false);
        }
        let arr = bpf_probe_read_kernel::<u64>((fdt as *const u8).add(o_fd) as *const u64)
            .map_err(|_| ())?;
        if arr == 0 {
            return Err(());
        }
        let file = bpf_probe_read_kernel::<u64>((arr + 8 * fd as u64) as *const u64).map_err(|_| ())?;
        if file == 0 {
            return Ok(false);
        }
        let inode = bpf_probe_read_kernel::<u64>((file as *const u8).add(off!(FILE_F_INODE_OFFSET)) as *const u64)
            .map_err(|_| ())?;
        if inode == 0 {
            return Err(());
        }
        let sb = bpf_probe_read_kernel::<u64>((inode as *const u8).add(off!(INODE_I_SB_OFFSET)) as *const u64)
            .map_err(|_| ())?;
        if sb == 0 {
            return Err(());
        }
        let magic = bpf_probe_read_kernel::<u64>((sb as *const u8).add(off!(SUPER_BLOCK_S_MAGIC_OFFSET)) as *const u64)
            .map_err(|_| ())?;
        if !matches!(special_fs(magic), Some(SpecialFs::Cgroup2)) {
            return Ok(false);
        }
        let ino = bpf_probe_read_kernel::<u64>((inode as *const u8).add(off!(INODE_I_INO_OFFSET)) as *const u64)
            .map_err(|_| ())?;
        Ok(ino == ROOT_CGROUP_INO)
    }
}

/// The kernel's inode number of the cgroup v2 hierarchy's root.
const ROOT_CGROUP_INO: u64 = 1;

/// Lot 2.2 ([`nn_fd_cgroup_place`]): the descriptor names no cgroup v2
/// directory of ours (another cgroup, another file, out of range).
const CG_OTHER: u64 = 0;
/// `northnarrow.slice` (the root's child of that name) or a cgroup below it.
const CG_OURS: u64 = 1;
/// The cgroup v2 hierarchy's root.
const CG_ROOT: u64 = 2;
/// The file, its node or an offset could not be read.
const CG_UNREADABLE: u64 = 3;
/// How many levels above the target the walk looks for our slice (the
/// units sit one level below it).
const CG_WALK_DEPTH: u32 = 8;

/// Lot 2.2 ([`nn_cgroup_attach_verdict`]): nothing to say.
const CGV_NONE: u64 = 0;
/// The attach targets our slice or below it: refused, signed.
const CGV_REFUSED: u64 = 1;
/// A packet or device program on the root cgroup: let through, recorded
/// High (`BPF_CMD_ROOT_CGROUP_ATTACH`).
const CGV_ROOT_SIGNED: u64 = 2;

/// Lot 2.2: the cgroup BPF guard's verdict on an attach of type
/// `attach_type` to the caller's descriptor `fd` (`u64::MAX`: the
/// attribute could not be read) — [`CGV_REFUSED`] (signed here),
/// [`CGV_ROOT_SIGNED`] or [`CGV_NONE`]. A target that cannot be read is a
/// fail-open, counted: every unit's cgroup attach would be refused
/// otherwise. A global BPF function (scalar arguments): verified once, its
/// frame off the hook's.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_cgroup_attach_verdict(attach_type: u64, fd: u64) -> u64 {
    let at = if fd > u64::from(u32::MAX) {
        CG_UNREADABLE
    } else {
        nn_fd_cgroup_place(fd)
    };
    let class = cgroup_attach_class(attach_type as u32);
    if at == CG_OURS {
        emit_denial_kind(FS_OP_BPF_CGROUP_ATTACH, class, attach_type as u32);
        return CGV_REFUSED;
    }
    if at == CG_UNREADABLE {
        crate::fail_open::bump(fail_open_hook::BPF);
    }
    if at == CG_ROOT && root_attach_signed(class) {
        CGV_ROOT_SIGNED
    } else {
        CGV_NONE
    }
}

/// Lot 2.2: where the cgroup that descriptor `fd` of the caller names
/// sits — [`CG_OURS`], [`CG_ROOT`], [`CG_OTHER`] or [`CG_UNREADABLE`]. A
/// global BPF function (exported, never inlined, scalar argument):
/// verified once.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_fd_cgroup_place(fd: u64) -> u64 {
    match unsafe { fd_cgroup_place(fd as u32) } {
        Ok(v) => v,
        Err(()) => CG_UNREADABLE,
    }
}

#[inline(always)]
unsafe fn fd_cgroup_place(fd: u32) -> Result<u64, ()> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let o_files = off_opt!(TASK_STRUCT_FILES_OFFSET).ok_or(())?;
        let o_fdt = off_opt!(FILES_STRUCT_FDT_OFFSET).ok_or(())?;
        let o_max = off_opt!(FDTABLE_MAX_FDS_OFFSET).ok_or(())?;
        let o_fd = off_opt!(FDTABLE_FD_OFFSET).ok_or(())?;
        let o_priv = off_opt!(INODE_I_PRIVATE_OFFSET).ok_or(())?;
        let o_name = off_opt!(KERNFS_NODE_NAME_OFFSET).ok_or(())?;
        let o_parent = off_opt!(KERNFS_NODE_PARENT_OFFSET).ok_or(())?;
        let task = bpf_get_current_task() as *const u8;
        if task.is_null() {
            return Err(());
        }
        let files = bpf_probe_read_kernel::<u64>(task.add(o_files) as *const u64).map_err(|_| ())?;
        if files == 0 {
            return Ok(CG_OTHER);
        }
        let fdt = bpf_probe_read_kernel::<u64>((files as *const u8).add(o_fdt) as *const u64).map_err(|_| ())?;
        if fdt == 0 {
            return Err(());
        }
        let max = bpf_probe_read_kernel::<u32>((fdt as *const u8).add(o_max) as *const u32).map_err(|_| ())?;
        if fd >= max {
            return Ok(CG_OTHER);
        }
        let arr = bpf_probe_read_kernel::<u64>((fdt as *const u8).add(o_fd) as *const u64).map_err(|_| ())?;
        if arr == 0 {
            return Err(());
        }
        let file = bpf_probe_read_kernel::<u64>((arr + 8 * fd as u64) as *const u64).map_err(|_| ())?;
        if file == 0 {
            return Ok(CG_OTHER);
        }
        let inode = bpf_probe_read_kernel::<u64>((file as *const u8).add(off!(FILE_F_INODE_OFFSET)) as *const u64)
            .map_err(|_| ())?;
        if inode == 0 {
            return Err(());
        }
        let sb = bpf_probe_read_kernel::<u64>((inode as *const u8).add(off!(INODE_I_SB_OFFSET)) as *const u64)
            .map_err(|_| ())?;
        if sb == 0 {
            return Err(());
        }
        let magic = bpf_probe_read_kernel::<u64>((sb as *const u8).add(off!(SUPER_BLOCK_S_MAGIC_OFFSET)) as *const u64)
            .map_err(|_| ())?;
        if !matches!(special_fs(magic), Some(SpecialFs::Cgroup2)) {
            return Ok(CG_OTHER);
        }
        let ino = bpf_probe_read_kernel::<u64>((inode as *const u8).add(off!(INODE_I_INO_OFFSET)) as *const u64)
            .map_err(|_| ())?;
        if ino == ROOT_CGROUP_INO {
            return Ok(CG_ROOT);
        }
        // a kernfs inode's node is its `i_private`
        let mut kn = read_ptr(inode as *const u8, o_priv).ok_or(())?;
        const SLICE: [u64; 4] = kn_name_words(OUR_SLICE);
        let mut depth = 0u32;
        while depth < CG_WALK_DEPTH {
            let Some(parent) = read_ptr(kn, o_parent) else {
                // the root itself (a namespace's view ends elsewhere)
                return Ok(if depth == 0 { CG_ROOT } else { CG_OTHER });
            };
            // `kn` is our slice when it is named so and its parent is the
            // root (a node without a parent)
            if kn_named(kn, o_name, &SLICE)
                && matches!(
                    bpf_probe_read_kernel::<*const u8>(parent.add(o_parent) as *const *const u8),
                    Ok(p) if p.is_null()
                )
            {
                return Ok(CG_OURS);
            }
            kn = parent;
            depth += 1;
        }
        Ok(CG_OTHER)
    }
}

/// [`nn_obj_get_own_link`]: the path names one of the agent's link pins.
const PIN_OWN: u64 = 1;
/// [`nn_obj_get_own_link`]: the path could not be read from the caller's
/// memory (lab PR 215: the name check cannot decide, a fail-open counted;
/// the kernel may still read it later, after a page fault this program
/// cannot take).
const PIN_UNREADABLE: u64 = 2;
/// Lot 290 ([`nn_obj_get_own_link`]): the path starts with
/// [`PIN_DIRS_PREFIX`] and its last component is not one of the agent's
/// link pins.
const PIN_UNDER_DIRS: u64 = 3;

/// [`obj_get_names_own_link`] as a global BPF function (exported, never
/// inlined, scalar argument): the verifier checks its loops once, on its
/// own. Inlined, they multiplied with the rest of the hook past the
/// million-instruction budget once the detach/update deny was added (lab,
/// 6.8: "BPF program is too large"). 0: not ours, [`PIN_OWN`],
/// [`PIN_UNREADABLE`], [`PIN_UNDER_DIRS`] (lot 290).
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_obj_get_own_link(user_ptr: u64) -> u64 {
    unsafe {
        let key = crate::task_scratch::key_of(bpf_get_current_task() as *const u8);
        let buf = match crate::task_scratch::make(&OBJ_GET_PATH_SCRATCH, &key) {
            Some(b) => b,
            None => return PIN_UNREADABLE,
        };
        let r = match obj_get_names_own_link(user_ptr, buf) {
            Ok(v) => v,
            Err(()) => PIN_UNREADABLE,
        };
        let _ = OBJ_GET_PATH_SCRATCH.remove(&key);
        r
    }
}

/// `OBJ_GET` whose pathname's final component is one of the agent's own
/// LINK pins ([`PIN_OWN`]), or (lot 290) whose path starts with
/// [`PIN_DIRS_PREFIX`] ([`PIN_UNDER_DIRS`]), else 0. `user_ptr` is the
/// first field of the `OBJ_GET` variant of the kernel's copy of
/// `bpf_attr`: the user pointer to the pathname.
///
/// Verifier budget (5.15): the string is read once only to learn its
/// length `n` (and, lot 290, its head is compared with the prefix there,
/// before the second read overwrites it), then the LAST [`PIN_NAME_LEN`]
/// bytes are read again from user memory into the head of the scratch
/// buffer — our pin names are shorter than that, so a final component that
/// is ours lies entirely in the window. Every map index is then a loop
/// counter in `0..32`: no subtraction reaches a map access (`n - 32` gave
/// "R4 min value is negative" on 5.15), no 256-byte scan (minutes of
/// verification), no stack array (memset subprogram).
#[inline(always)]
unsafe fn obj_get_names_own_link(user_ptr: u64, buf: *mut [u8; PATH_BUF_LEN]) -> Result<u64, ()> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        if user_ptr == 0 {
            return Ok(0);
        }
        // pass 1: length only. A path that does not fit the buffer (truncated
        // read: PATH_BUF_LEN - 1 bytes, the NUL takes the last slot) is not
        // matched: scanning PATH_MAX in chunks blew the 5.15 state budget
        // ("BPF program is too large"), and a link fd cannot detach or update
        // an LSM link anyway — this check is defence in depth behind the pin
        // protection (review entry 39).
        let n = match bpf_probe_read_user_str_bytes(user_ptr as *const u8, &mut *buf) {
            Ok(s) => s.len(),
            Err(_) => return Err(()),
        };
        if n == 0 {
            return Ok(0);
        }
        // Lot 290: the head against the pin directories' prefix, now (the
        // second pass writes the head of the same buffer).
        let mut under = n >= PIN_DIRS_PREFIX.len();
        let mut k: usize = 0;
        while k < PIN_DIRS_PREFIX.len() {
            if (*buf)[k] != PIN_DIRS_PREFIX[k] {
                under = false;
                break;
            }
            k += 1;
        }
        let other: u64 = if under { PIN_UNDER_DIRS } else { 0 };
        // External audit EBPF-010: a path that does not fit the buffer is not
        // let through when it starts at the agent's pin root — padding a pin's
        // path past the buffer (`/sys/fs/bpf/northnarrow/./././…/link_task_kill`)
        // took a link handle in enforce mode. Nothing of a third party lives
        // under that root. (A symlink or a rewritten buffer still gets past a
        // check on the caller's string: the guarantee is the detach/update deny
        // in `try_bpf_syscall_observe`.)
        if n >= PATH_BUF_LEN - 1 {
            let mut i: usize = 0;
            while i < PIN_ROOT.len() {
                if (*buf)[i] != PIN_ROOT[i] {
                    return Ok(other);
                }
                i += 1;
            }
            return Ok(PIN_OWN);
        }
        // pass 2: the last PIN_NAME_LEN bytes plus the terminator (user-pointer
        // arithmetic is a plain scalar add for the verifier)
        let win_ptr: u64 = if n > PIN_NAME_LEN {
            user_ptr + (n - PIN_NAME_LEN) as u64
        } else {
            user_ptr
        };
        let win: &mut [u8] = core::slice::from_raw_parts_mut(buf as *mut u8, PIN_NAME_LEN + 1);
        let m = match bpf_probe_read_user_str_bytes(win_ptr as *const u8, win) {
            Ok(s) => s.len(),
            Err(_) => return Err(()),
        };
        if m == 0 || m > PIN_NAME_LEN {
            return Ok(other);
        }
        // External audit EBPF-010: the final component, hashed in one pass —
        // the hash restarts after every '/'. An empty component (trailing '/')
        // hashes to the seed and a window with no '/' to 32 bytes, neither of
        // which is one of our names.
        let mut h: u64 = PIN_NAME_HASH_SEED;
        let mut j: usize = 0;
        while j < PIN_NAME_LEN {
            if j >= m {
                break;
            }
            let c = (*buf)[j];
            if c == b'/' {
                h = PIN_NAME_HASH_SEED;
            } else {
                h = (h ^ c as u64).wrapping_mul(PIN_NAME_HASH_PRIME);
            }
            j += 1;
        }
        Ok(match OWN_PIN_NAMES.get(&h) {
            Some(kind) if *kind == OWN_KIND_LINK => PIN_OWN,
            _ => other,
        })
    }
}

/// `(dev, ino)` of the calling task's executable (`mm->exe_file`).
#[inline(always)]
pub(crate) unsafe fn caller_exe_key() -> Option<InodeKey> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        task_exe_key(bpf_get_current_task() as *const u8)
    }
}

/// External audit EBPF-002: `task` runs the agent's or the watchdog's
/// binary — protected from `ptrace` before it is a protected pid, so a
/// freshly started instance cannot be injected into.
#[inline(always)]
pub(crate) unsafe fn task_runs_own_binary(task: *const u8) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        match task_exe_key(task) {
            Some(k) => exe_role(&k, task) != 0,
            None => false,
        }
    }
}

/// `(dev, ino)` of `task`'s executable (`mm->exe_file`); `None` for a
/// kernel thread (no `mm`).
#[inline(always)]
pub(crate) unsafe fn task_exe_key(task: *const u8) -> Option<InodeKey> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        if task.is_null() {
            return None;
        }
        let mm = bpf_probe_read_kernel::<*const u8>(task.add(off!(TASK_STRUCT_MM_OFFSET)) as *const *const u8).ok()?;
        if mm.is_null() {
            return None;
        }
        let file = bpf_probe_read_kernel::<*const u8>(mm.add(off!(MM_STRUCT_EXE_FILE_OFFSET)) as *const *const u8).ok()?;
        if file.is_null() {
            return None;
        }
        let inode = bpf_probe_read_kernel::<*const u8>(file.add(off!(FILE_F_INODE_OFFSET)) as *const *const u8).ok()?;
        if inode.is_null() {
            return None;
        }
        let sb = bpf_probe_read_kernel::<*const u8>(inode.add(off!(INODE_I_SB_OFFSET)) as *const *const u8).ok()?;
        if sb.is_null() {
            return None;
        }
        let dev = bpf_probe_read_kernel::<u32>(sb.add(off!(SUPER_BLOCK_S_DEV_OFFSET)) as *const u32).ok()?;
        let dev = crate::inode_dev::stat_dev(inode, sb, dev);
        let ino = bpf_probe_read_kernel::<u64>(inode.add(off!(INODE_I_INO_OFFSET)) as *const u64).ok()?;
        Some(InodeKey {
            dev: dev as u64,
            ino,
        })
    }
}

/// Role of the calling task's executable (0: not one of ours).
#[inline(always)]
pub(crate) fn caller_role() -> u8 {
    match unsafe { caller_exe_key() } {
        Some(k) => exe_role(&k, unsafe { bpf_get_current_task() } as *const u8),
        None => 0,
    }
}

/// External audit EBPF-002: a process that runs the agent's (or the
/// watchdog's) binary may take write handles on the agent's maps before
/// it is a protected pid only while no live process holds that role —
/// the successor of one that exited, which must open the pinned maps to
/// register itself — and only in its first minute. A second instance
/// started beside the live one, `LD_PRELOAD` or not, gets nothing.
///
/// Only the main thread qualifies (both binaries open the pinned maps
/// there before they register): its `start_time` is the process's, while
/// a thread created later is always "fresh" and would keep the window
/// open for as long as the process cares to spawn threads.
///
/// Lot 370 (F10-4): a role whose holder exited this boot
/// ([`ROLE_VACATED`]: the OOM killer, a crash) is taken only by a
/// successor started for it; a first claim this boot is as before. Lot
/// 374: started for it is the restart systemd makes of the role's unit —
/// a child of PID 1, in that unit's own cgroup, with clean lot 277/281
/// marks ([`started_for_the_role`]) — in or out of a trusted-installer
/// window (the window changes the record, never this right).
///
/// Lot 2.2: a global BPF function behind an inline test (no argument): its
/// reads and calls stay off the frames of the hooks that ask it (the `bpf`
/// hook asks it four times, at the stack gate).
#[inline(always)]
fn fresh_instance_may_load() -> bool {
    nn_fresh_instance_may_load() == 1
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_fresh_instance_may_load() -> u64 {
    u64::from(fresh_instance_test())
}

#[inline(always)]
fn fresh_instance_test() -> bool {
    let pid_tgid = bpf_get_current_pid_tgid();
    if (pid_tgid >> 32) as u32 != pid_tgid as u32 {
        return false;
    }
    let role = caller_role();
    if role != ROLE_AGENT && role != ROLE_WATCHDOG {
        return false;
    }
    // lot 2.2: a process that lost its role (D10: an unmarked main image, or a
    // mapping that was not trusted code) has no role to take
    if crate::role_maps::nn_role_lost(pid_tgid >> 32) != 0 {
        return false;
    }
    let slot = (role - 1) as u32;
    let vacated = match ROLE_TGIDS.get(slot) {
        Some(t) if *t == 0 => false,
        Some(t) if *t == ROLE_VACATED => true,
        _ => return false,
    };
    // lot 2.2 (the watchdog's slot): the agent's vacated role, once the
    // watchdog arms it, only while the live watchdog's arm holds
    if vacated && role == ROLE_AGENT && nn_agent_slot_armed() != 1 {
        return false;
    }
    let task = unsafe { bpf_get_current_task() } as *const u8;
    if task.is_null() {
        return false;
    }
    let start = match unsafe {
        bpf_probe_read_kernel::<u64>(task.add(off!(TASK_STRUCT_START_TIME_OFFSET)) as *const u64)
    } {
        Ok(v) => v,
        Err(_) => return false,
    };
    if unsafe { bpf_ktime_get_ns() }.saturating_sub(start) >= FRESH_INSTANCE_NS {
        return false;
    }
    !vacated || unsafe { started_for_the_role(task, slot) }
}

/// Lot 374: `task` (claiming role slot `slot`, vacated) is the restart of
/// its role's unit: a child of PID 1 (no longer the other role's child:
/// the watchdog respawns through systemd), running in that unit's own
/// cgroup ([`nn_in_role_unit`]), with clean lot 277/281 marks — not moved
/// into its cgroup, not born there by another, nothing injected into it
/// (lot 370 asked only the last). A process started anywhere else, a
/// transient unit included, never takes a vacated role.
#[inline(always)]
unsafe fn started_for_the_role(task: *const u8, slot: u32) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let parent = match bpf_probe_read_kernel::<*const u8>(
            task.add(off!(TASK_STRUCT_REAL_PARENT_OFFSET)) as *const *const u8,
        ) {
            Ok(p) if !p.is_null() => p,
            _ => return false,
        };
        let ptgid = match bpf_probe_read_kernel::<u32>(
            parent.add(off!(TASK_STRUCT_TGID_OFFSET)) as *const u32,
        ) {
            Ok(t) => t,
            Err(_) => return false,
        };
        ptgid == 1
            && nn_in_role_unit(task as u64, u64::from(slot)) == 1
            && crate::cgroup_join::caller_marks_clean()
            // lot 2.2: and no role lost to a mapping (D10)
            && crate::role_maps::nn_role_lost(bpf_get_current_pid_tgid() >> 32) == 0
    }
}

/// Lot 2.2 (the watchdog's slot): whether the agent's vacated slot may be
/// taken now (1) — `agent_slot_open` on the watchdog's arm (an arm further
/// than `ARM_MAX_NS` ahead is no arm) and on whether a watchdog holds its
/// role. A global BPF function: its frame off the hooks' (the `bpf` hook's
/// stack chain is at the gate).
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_agent_slot_armed() -> u64 {
    u64::from(agent_slot_armed())
}

#[inline(always)]
fn agent_slot_armed() -> bool {
    let supported = matches!(WATCHDOG_ARM.get(ARM_SLOT_SUPPORTED), Some(v) if *v == 1);
    let live = matches!(ROLE_TGIDS.get(0), Some(t) if *t != 0 && *t != ROLE_VACATED);
    let now = unsafe { bpf_ktime_get_boot_ns() };
    let deadline = match WATCHDOG_ARM.get(ARM_SLOT_DEADLINE) {
        Some(d) if *d <= now.saturating_add(ARM_MAX_NS) => *d,
        _ => 0,
    };
    agent_slot_open(supported, live, deadline, now)
}

/// Lot 374: whether `task`'s cgroup of the default hierarchy is role slot
/// `slot`'s unit's own (`common::wire::role_unit_words`): its kernfs node
/// named as the unit, that node's parent as our slice, the slice's parent
/// the hierarchy's root (a node without a parent). 1 when it is, 0 when
/// it is not or an offset or a read is missing (fail closed). A global
/// BPF function (exported, never inlined, scalar arguments): the verifier
/// checks it once, not in every hook that inlines the successor's right.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_in_role_unit(task: u64, slot: u64) -> u64 {
    u64::from(unsafe { in_role_unit(task as *const u8, slot as u32) })
}

#[inline(always)]
unsafe fn in_role_unit(task: *const u8, slot: u32) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let (Some(o_cgroups), Some(o_dfl), Some(o_kn), Some(o_name), Some(o_parent)) = (
            off_opt!(TASK_STRUCT_CGROUPS_OFFSET),
            off_opt!(CSS_SET_DFL_CGRP_OFFSET),
            off_opt!(CGROUP_KN_OFFSET),
            off_opt!(KERNFS_NODE_NAME_OFFSET),
            off_opt!(KERNFS_NODE_PARENT_OFFSET),
        ) else {
            return false;
        };
        if task.is_null() {
            return false;
        }
        let Some(cset) = read_ptr(task, o_cgroups) else {
            return false;
        };
        let Some(cgrp) = read_ptr(cset, o_dfl) else {
            return false;
        };
        let Some(kn) = read_ptr(cgrp, o_kn) else {
            return false;
        };
        let unit = if slot == 0 {
            role_unit_words(0)
        } else {
            role_unit_words(1)
        };
        if !kn_named(kn, o_name, &unit) {
            return false;
        }
        let Some(slice) = read_ptr(kn, o_parent) else {
            return false;
        };
        const SLICE: [u64; 4] = kn_name_words(OUR_SLICE);
        if !kn_named(slice, o_name, &SLICE) {
            return false;
        }
        let Some(root) = read_ptr(slice, o_parent) else {
            return false;
        };
        matches!(
            bpf_probe_read_kernel::<*const u8>(root.add(o_parent) as *const *const u8),
            Ok(p) if p.is_null()
        )
    }
}

/// The non-null pointer at `base + off`.
#[inline(always)]
unsafe fn read_ptr(base: *const u8, off: usize) -> Option<*const u8> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        match bpf_probe_read_kernel::<*const u8>(base.add(off) as *const *const u8) {
            Ok(p) if !p.is_null() => Some(p),
            _ => None,
        }
    }
}

/// Kernfs node `kn`'s name is `want` (`common::wire::kn_name_words`).
#[inline(always)]
unsafe fn kn_named(kn: *const u8, o_name: usize, want: &[u64; 4]) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let Some(name) = read_ptr(kn, o_name) else {
            return false;
        };
        let mut w = [0u64; 4];
        let n = aya_ebpf::helpers::generated::bpf_probe_read_kernel_str(
            w.as_mut_ptr() as *mut c_void,
            32,
            name as *const c_void,
        );
        n > 1 && w[0] == want[0] && w[1] == want[1] && w[2] == want[2] && w[3] == want[3]
    }
}

/// Lot 370 (F10-4): the record of a fresh instance's handle — a first
/// claim of the role this boot (Low), or one after its holder exited
/// (High: the OOM killer, a crash, the vacancy an attacker induces). The
/// review of #578 (N2): inside a signed trusted-installer window the
/// restart is the installer's (`systemctl restart` during an upgrade) —
/// the family's own start, Low.
#[inline(always)]
fn fresh_instance_cmd() -> u32 {
    let role = caller_role();
    let vacated = (role == ROLE_AGENT || role == ROLE_WATCHDOG)
        && matches!(ROLE_TGIDS.get((role - 1) as u32), Some(t) if *t == ROLE_VACATED);
    if vacated && !crate::inode_protect::override_active() {
        BPF_CMD_VACATED_ROLE_GET_FD
    } else {
        BPF_CMD_FRESH_INSTANCE_GET_FD
    }
}

/// `sched_process_exit` (raw tracepoint): when the group leader of the
/// live agent or watchdog exits, its role is vacant ([`ROLE_TGIDS`]), and
/// its mount namespace is no longer one the mount guard judges as PID 1's
/// (`mount_guard::vacate`). The
/// link is pinned by userland, so it keeps firing after the agent that
/// attached it has released its own objects (a clean exit drops them
/// before the process ends) or died.
#[raw_tracepoint(tracepoint = "sched_process_exit")]
pub fn role_exit(_ctx: RawTracePointContext) -> i32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    if tgid != pid_tgid as u32 {
        return 0; // a thread, not the process
    }
    // lot 2.2: a process that lost its role is forgotten with it
    crate::role_maps::forget(tgid);
    let mut slot = 0u32;
    while slot < 2 {
        if let Some(t) = ROLE_TGIDS.get_ptr_mut(slot) {
            if unsafe { *t } == tgid {
                // lot 370 (F10-4): vacated, not never held
                unsafe { *t = ROLE_VACATED };
                // the review of #567 (F2): its mount namespace is no longer
                // judged as PID 1's
                crate::mount_guard::vacate(slot);
                // the review of #582 (F4, F6): vacated this boot, and
                // whether inside a signed window — kept past the next claim
                if let Some(m) = ROLE_MARKS.get_ptr_mut(slot) {
                    unsafe { *m = role_exit_mark(crate::inode_protect::override_active()) };
                }
                // the re-check of #582 (N4): and when
                if let Some(e) = ROLE_EXITS.get_ptr_mut(slot) {
                    unsafe { *e = bpf_ktime_get_boot_ns() };
                }
            }
        }
        slot += 1;
    }
    0
}

#[lsm(hook = "bpf_map")]
pub fn bpf_map_guard(ctx: LsmContext) -> i32 {
    unsafe { try_bpf_map_guard(&ctx) }
}

#[inline(always)]
unsafe fn try_bpf_map_guard(ctx: &LsmContext) -> i32 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let map: *const c_void = ctx.arg(0);
        if map.is_null() {
            return 0;
        }
        let fmode: u32 = ctx.arg(1);
        let write = fmode & FMODE_WRITE != 0;
        // Lot 290: a read handle is judged too, but only in enforce mode and
        // outside a window — the rest of the read path is left alone.
        if !write && (!enforce() || crate::inode_protect::override_active()) {
            return 0;
        }
        let id_slot = (map as *const u8).add(off!(BPF_MAP_ID_OFFSET)) as *const u32;
        let id = match bpf_probe_read_kernel::<u32>(id_slot) {
            Ok(v) => v,
            Err(_) => {
                // Lab PR 215: a handle the guard could not judge.
                crate::fail_open::bump(fail_open_hook::BPF_MAP);
                return 0;
            }
        };
        if !is_own_kind(id, OWN_KIND_MAP) || caller_is_exempt() || fresh_instance_may_load() {
            return 0;
        }
        if !write {
            // Lot 290: a read handle on one of the agent's maps, through any
            // path (a bind mount of the bpffs, a relative path, a symlink): a
            // program is loaded against a map only through a descriptor of it
            // (lot 281's residual).
            emit_denial_kind(FS_OP_BPF_HANDLE, OWN_KIND_MAP, id);
            return -EPERM;
        }
        if enforce() {
            emit_denial(FS_OP_BPF_MAP, id);
            return -EPERM;
        }
        emit_syscall(BPF_CMD_FOREIGN_MAP_WRITE, id);
        0
    }
}

/// Lot 290: the id of program `prog` (`prog->aux->id`), `None` when a read
/// fails.
#[inline(always)]
pub(crate) unsafe fn prog_id_of(prog: *const c_void) -> Option<u32> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let aux = bpf_probe_read_kernel::<u64>((prog as *const u8).add(off!(BPF_PROG_AUX_OFFSET)) as *const u64).ok()?;
        if aux == 0 {
            return None;
        }
        bpf_probe_read_kernel::<u32>((aux as *const u8).add(off!(BPF_PROG_AUX_ID_OFFSET)) as *const u32).ok()
    }
}

/// Lot 290: `bpf_prog(struct bpf_prog *prog)` — every new program handle:
/// the one a load returns, one by id, one through a path. The program a
/// load the `bpf` hook let through just made is recorded as seen
/// ([`crate::bpf_census::mark_seen`]); a handle on one of the agent's own
/// programs by a caller outside the family, outside a window, is refused
/// (enforce mode) — an `freplace` of one of its functions needs one, as an
/// attach of it elsewhere does.
#[lsm(hook = "bpf_prog")]
pub fn bpf_prog_guard(ctx: LsmContext) -> i32 {
    unsafe { try_bpf_prog_guard(&ctx) }
}

#[inline(always)]
unsafe fn try_bpf_prog_guard(ctx: &LsmContext) -> i32 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let prog: *const c_void = ctx.arg(0);
        if prog.is_null() {
            return 0;
        }
        let loading = crate::bpf_census::take_load_mark();
        let id = match prog_id_of(prog) {
            Some(id) => id,
            None => {
                crate::fail_open::bump(fail_open_hook::BPF);
                return 0;
            }
        };
        // Lot 345: before 6.9 the content is judged here, once verified, on
        // every handle a foreign caller takes — the load's, and one by id or
        // path (the load's program has an id before its descriptor: a second
        // thread could take it by id in between). The agent's own programs
        // (some signal) are the own-object guard's, below. No kfunc before 6.9:
        // the types refused by default only.
        if content_stage() == CONTENT_STAGE_HANDLE && !is_own_kind(id, OWN_KIND_PROG) {
            if let Some((why, ty)) = content_refusal(prog, false) {
                emit_denial_kind(FS_OP_BPF_PROG_TYPE, why, ty);
                return -EPERM;
            }
            // Lot 349 (the review of #558, F1): before 6.9 too, a window's load
            // that the judge refuses outside one is held and signed — its later
            // handles are judged here again, its runs and attaches through the
            // loader's own descriptor by [`nn_held_use`]
            if loading {
                if let Some(v) = window_verdict(prog, false) {
                    if !hold(id, v) {
                        return -EPERM;
                    }
                }
            }
        }
        // Lot 349 (pre-alpha R002): from 6.9, a load inside a window that the
        // judge would refuse outside one — kept at its load ([`PROG_CONTENT_HELD`])
        // — and, on any later handle by id or path outside a window, refused to a
        // caller outside the family, signed as at the load.
        if content_stage() == CONTENT_STAGE_LOAD {
            if loading {
                let tid = bpf_get_current_pid_tgid() as u32;
                if let Some(v) = PROG_CONTENT_HELD_INFLIGHT.get_ptr(&tid) {
                    let v = *v;
                    let _ = PROG_CONTENT_HELD_INFLIGHT.remove(&tid);
                    // the review of #558 (F5): full, the load is refused
                    if !hold(id, v) {
                        return -EPERM;
                    }
                }
            } else if let Some(v) = PROG_CONTENT_HELD.get_ptr(&id) {
                let v = *v;
                if !caller_is_exempt() && !crate::inode_protect::override_active() && !fresh_instance_may_load() {
                    emit_denial_kind(FS_OP_BPF_PROG_TYPE, (v >> 32) as u8, v as u32);
                    return -EPERM;
                }
            }
        }
        // Lot 345: one of the agent's calibration programs, loaded while it
        // asks for a calibration (before 6.9)
        if loading && calibration_armed() && (caller_is_exempt() || fresh_instance_may_load()) {
            if let Some(addr) = ptr_scalar(prog) {
                nn_calibrate(addr);
            }
        }
        if loading {
            crate::bpf_census::mark_seen(id, prog);
            return 0;
        }
        if !is_own_kind(id, OWN_KIND_PROG) || caller_is_exempt() || fresh_instance_may_load() {
            return 0;
        }
        if enforce() && !crate::inode_protect::override_active() {
            emit_denial_kind(FS_OP_BPF_HANDLE, OWN_KIND_PROG, id);
            return -EPERM;
        }
        0
    }
}

/// Lot 345 (the re-check of #550, point 1 (ii)): `bpf_prog_load(struct
/// bpf_prog *prog, union bpf_attr *attr, …)`, 6.9 and later — called with
/// the kernel's copy of the instructions, before the verifier runs: the
/// content of a foreign load is judged here (helper ids as written), and a
/// program refused here never gets an id. Attached only where the kernel
/// has the hook; before 6.9 the `bpf_prog` hook judges.
///
/// The review of #553 (F1): a foreign load of EVERY type is read for the
/// signalling kfuncs this kernel has (`bpf_send_signal_task`, 6.13+; the
/// `bpf_task_work_schedule_*`, 6.18+) — a `syscall` program run by
/// `BPF_PROG_RUN`, an XDP or tc one, which any root loads with no opt-out,
/// signalled the agent past its `task_kill` hook. One scan per load, none
/// per packet; none at all where the kernel has no such kfunc.
#[lsm(hook = "bpf_prog_load")]
pub fn bpf_prog_load_guard(ctx: LsmContext) -> i32 {
    unsafe { try_bpf_prog_load_guard(&ctx) }
}

#[inline(always)]
unsafe fn try_bpf_prog_load_guard(ctx: &LsmContext) -> i32 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        if content_stage() != CONTENT_STAGE_LOAD {
            return 0;
        }
        let prog: *const c_void = ctx.arg(0);
        if prog.is_null() {
            return 0;
        }
        let tid = bpf_get_current_pid_tgid() as u32;
        let _ = PROG_CONTENT_HELD_INFLIGHT.remove(&tid);
        if let Some((why, ty)) = content_refusal(prog, every_type_armed()) {
            emit_denial_kind(FS_OP_BPF_PROG_TYPE, why, ty);
            return -EPERM;
        }
        // Lot 349 (pre-alpha R002): a window lets the load through; what it
        // would refuse outside one is kept for the program's later handles,
        // runs and attaches (the `bpf_prog` hook holds it once it has an id)
        if let Some(v) = window_verdict(prog, every_type_armed()) {
            let _ = PROG_CONTENT_HELD_INFLIGHT.insert(&tid, &v, 0);
        }
        0
    }
}

/// The review of #553 (F1): this kernel has kfunc targets, read in a load
/// of every type ([`CONTENT_EVERY_TYPE_SLOT`]).
#[inline(always)]
fn every_type_armed() -> bool {
    match PROG_CONTENT_CONF.get(CONTENT_EVERY_TYPE_SLOT) {
        Some(n) => *n != 0,
        None => false,
    }
}

/// Lot 345: the agent asks for a calibration ([`PROG_CONTENT_CALIB`]).
#[inline(always)]
fn calibration_armed() -> bool {
    match PROG_CONTENT_CALIB.get(0) {
        Some(k) => *k != CALIB_NONE,
        None => false,
    }
}

/// Lot 345 (before 6.9): the verified `imm` of each helper call of the
/// agent's calibration program at `prog` (its address) — the helper's
/// address less `__bpf_call_base`, which the agent cannot read from
/// `kallsyms` — recorded by instruction in [`PROG_CONTENT_SEEN`] (0 for
/// any other); the agent takes them in order. A global BPF function,
/// verified once.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_calibrate(prog: u64) -> u64 {
    let (Some(len_off), Some(insns_off)) = (off_opt!(BPF_PROG_LEN_OFFSET), off_opt!(BPF_PROG_INSNSI_OFFSET))
    else {
        return 0;
    };
    let len = match unsafe { bpf_probe_read_kernel::<u32>((prog + len_off as u64) as *const u32) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let insns = prog + insns_off as u64;
    let mut i: u32 = 0;
    while i < CALIB_MAX_INSNS {
        if i >= len {
            break;
        }
        let insn = match unsafe { bpf_probe_read_kernel::<u64>((insns + i as u64 * 8) as *const u64) } {
            Ok(v) => v,
            Err(_) => return 0,
        };
        let call = insn as u8 == INSN_CALL && (insn >> 12) & 0xf == 0;
        match PROG_CONTENT_SEEN.get_ptr_mut(i) {
            Some(p) => {
                unsafe { *p = if call { (insn >> 32) as u32 } else { 0 } };
            }
            _ => {}
        }
        i += 1;
    }
    1
}

/// Lot 345: the calibration programs — loaded by the agent, verified, read
/// by [`calibrate`] and unloaded; never attached, so the signal (0: none)
/// is never sent. Each calls its helpers in the order of
/// `bpf_prog_class::calibration_slot`, and nothing else.
#[kprobe]
pub fn nn_calib_signals(_ctx: ProbeContext) -> u32 {
    unsafe {
        let _ = aya_ebpf::helpers::generated::bpf_send_signal(0);
        let _ = aya_ebpf::helpers::generated::bpf_send_signal_thread(0);
    }
    0
}

/// Lot 345: [`nn_calib_signals`]' for the return override (a kernel built
/// without `CONFIG_BPF_KPROBE_OVERRIDE` refuses it: nothing to find).
#[kprobe]
pub fn nn_calib_override(ctx: ProbeContext) -> u32 {
    unsafe {
        let _ = aya_ebpf::helpers::generated::bpf_override_return(ctx.regs, 0);
    }
    0
}

/// Lot 345 (before 6.9): `locked_down(enum lockdown_reason what)` — the
/// verifier asks it with `LOCKDOWN_BPF_WRITE_USER` when a program calls
/// `bpf_probe_write_user`, the one target the agent cannot calibrate. A
/// foreign caller outside a window is refused there (in every mode, as the
/// type is), and the verifier refuses the program; any other reason is not
/// this hook's. Attached only where the content is judged at the handle.
#[lsm(hook = "locked_down")]
pub fn bpf_write_user_guard(ctx: LsmContext) -> i32 {
    unsafe { try_bpf_write_user_guard(&ctx) }
}

#[inline(always)]
unsafe fn try_bpf_write_user_guard(ctx: &LsmContext) -> i32 {
    let want = match PROG_CONTENT_CONF.get(CONTENT_LOCKDOWN_SLOT) {
        Some(v) => *v,
        None => 0,
    };
    let what = ctx.arg::<c_int>(0) as u32;
    if want == 0
        || what != want
        || caller_is_exempt()
        || crate::inode_protect::override_active()
        || fresh_instance_may_load()
    {
        return 0;
    }
    // the slot of bpf_probe_write_user; the type is not known here
    emit_denial_kind(FS_OP_BPF_PROG_TYPE, CONTENT_CALL, 0);
    -EPERM
}

/// Lot 2.2 (the kernel-read option, off by default): `locked_down(enum
/// lockdown_reason what)` — a lockdown question of a class the signed rule
/// policy's `kernel-read-refuse` names (physical memory: `/dev/mem`,
/// `/dev/port`, `/proc/kcore`; tracefs; kprobes; perf's interrupt
/// registers), asked by a caller outside the agent's family, outside a
/// window — refused, signed (`FS_OP_KERNEL_READ`, the class and the
/// reason). The tracefs, kprobes and perf classes honour the signed
/// per-loader opt-out of a kprobe loader (a tracing tool needs all three);
/// physical memory none. Attached only while the option names a lockdown
/// class; the reasons are the running kernel's values, never constants.
#[lsm(hook = "locked_down")]
pub fn kernel_read_guard(ctx: LsmContext) -> i32 {
    unsafe { try_kernel_read_guard(&ctx) }
}

/// `BPF_PROG_TYPE_KPROBE` and `BPF_PROG_TYPE_PERF_EVENT` (uapi), the
/// opt-out's types the kernel-read option honours.
const PROG_TYPE_KPROBE: u64 = 2;
const PROG_TYPE_PERF_EVENT: u64 = 7;

#[inline(always)]
fn kread_conf(slot: u32) -> u32 {
    match KERNEL_READ_CONF.get(slot) {
        Some(v) => *v,
        None => 0,
    }
}

#[inline(always)]
unsafe fn try_kernel_read_guard(ctx: &LsmContext) -> i32 {
    let mask = kread_conf(KREAD_SLOT_MASK);
    if mask == 0 {
        return 0;
    }
    let what = ctx.arg::<c_int>(0) as u32;
    if what == 0 {
        return 0;
    }
    let mut class = 0u32;
    let mut i = 0u32;
    while i < KERNEL_READ_LOCKDOWN.len() as u32 {
        if kread_conf(KREAD_SLOT_REASONS + i) == what {
            class = KERNEL_READ_LOCKDOWN[i as usize].1;
            break;
        }
        i += 1;
    }
    if class & mask == 0
        || caller_is_exempt()
        || crate::inode_protect::override_active()
        || fresh_instance_may_load()
    {
        return 0;
    }
    if class != KERNEL_READ_PHYSICAL_MEMORY && nn_loader_opted_out(PROG_TYPE_KPROBE) == LOADER_OPTED_OUT {
        return 0;
    }
    emit_denial_kind(FS_OP_KERNEL_READ, class as u8, what);
    -EPERM
}

/// Lot 2.2 (the kernel-read option's perf class): `perf_event_open(struct
/// perf_event_attr *attr, int type)` — a uprobe PMU event (its fetches read
/// a process's memory with no BPF) or a CPU-wide event sampling user
/// registers or stacks (every process's, the agent's among them), asked
/// by a caller outside the agent's family outside a window, while the
/// option names perf — refused, signed (`FS_OP_PERF_EVENT`), unless the
/// signed opt-out names the caller for kprobe or perf_event programs. A
/// per-task event asks the ptrace check, which judges its target (the
/// agent's processes, and from lot 2.3 a window's members). Attached only
/// while the option names perf.
#[lsm(hook = "perf_event_open")]
pub fn perf_event_guard(ctx: LsmContext) -> i32 {
    unsafe { try_perf_event_guard(&ctx) }
}

#[inline(always)]
unsafe fn try_perf_event_guard(ctx: &LsmContext) -> i32 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        if kread_conf(KREAD_SLOT_MASK) & KERNEL_READ_PERF == 0 {
            return 0;
        }
        let attr: *const u8 = ctx.arg(0);
        if attr.is_null() {
            return 0;
        }
        let security_type = ctx.arg::<c_int>(1) as u32;
        // uapi `struct perf_event_attr`: `type` at 0, `sample_type` at 24
        let (Ok(ty), Ok(sample)) = (
            bpf_probe_read_kernel::<u32>(attr as *const u32),
            bpf_probe_read_kernel::<u64>(attr.add(24) as *const u64),
        ) else {
            crate::fail_open::bump(fail_open_hook::BPF);
            return 0;
        };
        let what = perf_refusal(ty, sample, security_type, kread_conf(KREAD_SLOT_UPROBE_PMU));
        if what == 0
            || caller_is_exempt()
            || crate::inode_protect::override_active()
            || fresh_instance_may_load()
        {
            return 0;
        }
        let opt = if what == northnarrow_common::wire::PERF_REFUSED_UPROBE_PMU {
            PROG_TYPE_KPROBE
        } else {
            PROG_TYPE_PERF_EVENT
        };
        if nn_loader_opted_out(opt) == LOADER_OPTED_OUT {
            return 0;
        }
        emit_denial_kind(FS_OP_PERF_EVENT, what, ty);
        -EPERM
    }
}

/// Lot 345: the stage the agent armed ([`PROG_CONTENT_CONF`] slot 0).
#[inline(always)]
fn content_stage() -> u32 {
    match PROG_CONTENT_CONF.get(0) {
        Some(v) => *v,
        None => 0,
    }
}

/// Lot 345: why `prog`'s content refuses it to the caller, with its type —
/// a program of a type refused by default (one only the signed per-loader
/// opt-out lets a foreign caller load) that calls a helper or a kfunc of
/// `bpf_prog_class::FORBIDDEN_HELPERS` / `FORBIDDEN_KFUNCS`, or that cannot
/// be read whole (longer than `CONTENT_MAX_INSNS`, a failed read): refused
/// in every mode, as the type itself is. The review of #553 (F1): with
/// `every_type` (the load stage, on a kernel with such a kfunc), a program
/// of any other type that calls one of the kfuncs too — or cannot be read
/// whole. The family, a fresh instance of ours and a trusted-installer
/// window load anything (the agent's own programs signal); `None` then,
/// and for every other program.
#[inline(always)]
unsafe fn content_refusal(prog: *const c_void, every_type: bool) -> Option<(u8, u32)> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let ty = bpf_probe_read_kernel::<u32>((prog as *const u8).add(off!(BPF_PROG_TYPE_OFFSET)) as *const u32)
            .ok()?;
        let kfuncs_only = !denied_by_default(ty);
        if (kfuncs_only && !every_type)
            || caller_is_exempt()
            || crate::inode_protect::override_active()
            || fresh_instance_may_load()
        {
            return None;
        }
        // the lab's first round (6.8): the hook's `struct bpf_prog *` is a
        // BTF pointer to the verifier, which a global function does not take
        // ("R1 is not a scalar") — its address is passed as a plain number
        let Some(addr) = ptr_scalar(prog) else {
            return Some((CONTENT_UNJUDGED, ty));
        };
        match nn_prog_forbidden_call(addr, kfuncs_only as u64) {
            SCAN_CLEAN => None,
            hit if hit <= CALL_TARGETS as u64 => Some((CONTENT_CALL + (hit - 1) as u8, ty)),
            _ => Some((CONTENT_UNJUDGED, ty)),
        }
    }
}

/// Lot 349 (pre-alpha R002): [`content_refusal`]'s verdict on `prog`'s
/// content alone, whoever the caller — a window's load, let through, whose
/// verdict is kept for the program's later handles.
#[inline(always)]
unsafe fn content_scan(prog: *const c_void, every_type: bool) -> Option<(u8, u32)> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let ty = bpf_probe_read_kernel::<u32>((prog as *const u8).add(off!(BPF_PROG_TYPE_OFFSET)) as *const u32)
            .ok()?;
        let kfuncs_only = !denied_by_default(ty);
        if kfuncs_only && !every_type {
            return None;
        }
        // the lab's first round (6.8): the hook's `struct bpf_prog *` is a
        // BTF pointer to the verifier, which a global function does not take
        // ("R1 is not a scalar") — its address is passed as a plain number
        let Some(addr) = ptr_scalar(prog) else {
            return Some((CONTENT_UNJUDGED, ty));
        };
        match nn_prog_forbidden_call(addr, kfuncs_only as u64) {
            SCAN_CLEAN => None,
            hit if hit <= CALL_TARGETS as u64 => Some((CONTENT_CALL + (hit - 1) as u8, ty)),
            _ => Some((CONTENT_UNJUDGED, ty)),
        }
    }
}

/// Lot 345: `p`'s address as a plain number, copied through the stack by
/// `bpf_probe_read_kernel` (whose result the verifier types as a scalar):
/// a global BPF function takes scalars only, and a hook's argument is a BTF
/// pointer to the verifier, `as u64` or not.
#[inline(always)]
unsafe fn ptr_scalar(p: *const c_void) -> Option<u64> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let v: u64 = p as u64;
        bpf_probe_read_kernel::<u64>(&v as *const u64).ok()
    }
}

/// Lot 345: [`nn_prog_forbidden_call`] found no forbidden call.
const SCAN_CLEAN: u64 = 0;
/// Lot 345: … could not read the program whole.
const SCAN_UNJUDGED: u64 = u64::MAX;
/// Lot 345: the fan-out of the scan's four levels — 32 instructions a
/// chunk, 32 chunks a block, 32 blocks a span, 32 spans a program: 32⁴ =
/// `CONTENT_MAX_INSNS`. Four global functions, each verified once on its own
/// (the CI of #553: one level of 256 and two of 64 cost 5.15's verifier
/// 950,584 instructions).
const SCAN_FAN: u64 = 32;

/// Lot 345: the first forbidden call of the program at `prog` (a `struct
/// bpf_prog`'s address): its target's slot plus one, [`SCAN_CLEAN`] or
/// [`SCAN_UNJUDGED`]. A global BPF function (exported, never inlined,
/// scalar argument). The review of #553 (F1): `kfuncs_only` (not 0), a
/// call of a kfunc target only ([`judged_for_every_type`]) — a type let
/// through by default.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_prog_forbidden_call(prog: u64, kfuncs_only: u64) -> u64 {
    let (Some(len_off), Some(insns_off)) = (off_opt!(BPF_PROG_LEN_OFFSET), off_opt!(BPF_PROG_INSNSI_OFFSET))
    else {
        return SCAN_UNJUDGED;
    };
    let len = match unsafe { bpf_probe_read_kernel::<u32>((prog + len_off as u64) as *const u32) } {
        Ok(v) => v as u64,
        Err(_) => return SCAN_UNJUDGED,
    };
    if len > CONTENT_MAX_INSNS as u64 {
        return SCAN_UNJUDGED;
    }
    let insns = prog + insns_off as u64;
    let mut k: u64 = 0;
    while k < SCAN_FAN {
        let from = k * SCAN_FAN * SCAN_FAN * SCAN_FAN;
        if from >= len {
            break;
        }
        let r = nn_scan_span(insns, from, len, kfuncs_only);
        if r != SCAN_CLEAN {
            return r;
        }
        k += 1;
    }
    SCAN_CLEAN
}

/// Lot 345: [`nn_prog_forbidden_call`] over the [`SCAN_FAN`] blocks from
/// instruction `from`.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_scan_span(insns: u64, from: u64, len: u64, kfuncs_only: u64) -> u64 {
    let mut k: u64 = 0;
    while k < SCAN_FAN {
        let at = from + k * SCAN_FAN * SCAN_FAN;
        if at >= len {
            break;
        }
        let r = nn_scan_block(insns, at, len, kfuncs_only);
        if r != SCAN_CLEAN {
            return r;
        }
        k += 1;
    }
    SCAN_CLEAN
}

/// Lot 345: … over the [`SCAN_FAN`] chunks from instruction `from`.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_scan_block(insns: u64, from: u64, len: u64, kfuncs_only: u64) -> u64 {
    let mut k: u64 = 0;
    while k < SCAN_FAN {
        let at = from + k * SCAN_FAN;
        if at >= len {
            break;
        }
        let r = nn_scan_chunk(insns, at, len, kfuncs_only);
        if r != SCAN_CLEAN {
            return r;
        }
        k += 1;
    }
    SCAN_CLEAN
}

/// Lot 345: … over the [`SCAN_FAN`] instructions from `from` (to `len`):
/// each one's call key looked up in [`PROG_CONTENT_KEYS`] (with
/// `kfuncs_only`, a kfunc target's only).
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_scan_chunk(insns: u64, from: u64, len: u64, kfuncs_only: u64) -> u64 {
    let mut j: u64 = 0;
    while j < SCAN_FAN {
        let i = from + j;
        if i >= len {
            break;
        }
        let insn = match unsafe { bpf_probe_read_kernel::<u64>((insns + i * 8) as *const u64) } {
            Ok(v) => v,
            Err(_) => return SCAN_UNJUDGED,
        };
        match unsafe { PROG_CONTENT_KEYS.get(&call_key(insn)) } {
            Some(slot) => {
                if kfuncs_only == 0 || judged_for_every_type(*slot) {
                    return *slot as u64;
                }
            }
            _ => {}
        }
        j += 1;
    }
    SCAN_CLEAN
}

/// Lot 1.4b (stack): the body inline in the program the macro makes. The
/// macro's inner function, called through a 32-byte frame of its own, put
/// the deepest chain (into [`nn_held_slot`] → [`nn_held_use`] →
/// [`nn_in_role_unit`]) at 480 of the verifier's 512 bytes; inline, 448.
#[lsm(hook = "bpf")]
#[inline(always)]
pub fn bpf_syscall_observe(ctx: LsmContext) -> i32 {
    // SAFETY: `try_bpf_syscall_observe` reads the hook's arguments from its
    // context and `bpf_attr` through `bpf_probe_read_kernel` (a failed read
    // is counted as a fail-open where it decides), and writes nothing
    // through them.
    unsafe { try_bpf_syscall_observe(&ctx) }
}

/// Lot 290 ([`nn_loader_opted_out`]): the caller's executable and the type
/// are in the signed per-loader opt-out.
const LOADER_OPTED_OUT: u64 = 1;
/// Lot 290: the dedup key's command of an opt-out's record (one a second
/// per loader and type, the type in its low byte).
const OPT_OUT_REPORT: u32 = 0xFFFF_0100;

/// Lot 290: whether the signed per-loader opt-out ([`BPF_LOADER_OPTOUT`])
/// names the caller's executable, by device and inode, with
/// `prog_type`'s bit. A global BPF function (exported, never inlined,
/// scalar argument): checked once, on its own, like the others here.
///
/// The review of #553 (F4): none is honoured while the content judge is
/// off (its stage not armed: a failed calibration, a configuration not
/// written) — fail closed: an opted-out loader would otherwise get back the
/// signalling helpers, the return override and `bpf_probe_write_user`.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_loader_opted_out(prog_type: u64) -> u64 {
    let bit = type_bit(prog_type as u32);
    if bit == 0 || content_stage() == CONTENT_STAGE_OFF {
        return 0;
    }
    match unsafe { caller_exe_key() } {
        Some(k) => match unsafe { BPF_LOADER_OPTOUT.get(&k) } {
            Some(mask) if *mask & bit != 0 => LOADER_OPTED_OUT,
            _ => 0,
        },
        None => 0,
    }
}

#[inline(always)]
unsafe fn try_bpf_syscall_observe(ctx: &LsmContext) -> i32 {
    // SAFETY: the hook's arguments are its context's slots; `attr` (the
    // kernel's copy of the `bpf_attr`) is tested for null and read only
    // through `bpf_probe_read_kernel`, at offsets within the union (an
    // unreadable value is counted as a fail-open where it decides); the
    // handles and descriptors go to the global functions as plain values;
    // nothing is written through either.
    unsafe {
        let cmd = ctx.arg::<c_int>(0) as u32;
        let attr: *const c_void = ctx.arg(1);
        // Lot 349 (the review of #558, F1): a run or an attach of a program held
        // at a window's load, through whatever descriptor — refused outside a
        // window, signed ([`nn_held_use`]); before the `observed` filter, which
        // leaves out `BPF_PROG_RUN` and the map updates
        if !attr.is_null() && held_use_refused(cmd, attr) {
            return -EPERM;
        }
        // Only the commands worth a record (`bpf_cmd::observed`); the hot ones
        // (MAP_LOOKUP/UPDATE from bpftool, OBJ_GET_INFO, PROG_RUN) and the
        // `*_GET_NEXT_ID` enumerations, which give no handle, are not reported.
        if !observed(cmd) {
            return 0;
        }
        if caller_is_exempt() {
            // Lot 290: the family's loads are seen too — a program the agent
            // loads after its registration of its own objects is never "unseen"
            if cmd == BPF_PROG_LOAD {
                crate::bpf_census::mark_load();
            }
            return 0;
        }
        // bpf_attr is uapi-stable: the first u32 of the union is prog_type
        // (PROG_LOAD), map_type (MAP_CREATE), target_fd (PROG_ATTACH /
        // LINK_CREATE — attach_type sits at +8), start_id / prog_id / map_id /
        // link_id (*_GET_FD_BY_ID).
        // Lab PR 215: the commands whose argument decides a deny here (a link
        // handle by id, a detach or update of one of our links); for them an
        // unreadable argument is a fail-open, counted. Lot 290: and a load's
        // type, a map's or a program's handle by id.
        let decides = matches!(
            cmd,
            BPF_LINK_GET_FD_BY_ID
                | BPF_LINK_DETACH
                | BPF_LINK_UPDATE
                | BPF_PROG_LOAD
                | BPF_MAP_GET_FD_BY_ID
                | BPF_PROG_GET_FD_BY_ID
        );
        let mut arg: u32 = 0;
        if !attr.is_null() {
            let off: usize = match cmd {
                BPF_PROG_ATTACH | BPF_LINK_CREATE => 8,
                // Lot 293 (external bug hunt BUG05): `raw_tracepoint.prog_fd`
                // after the name's pointer.
                BPF_RAW_TRACEPOINT_OPEN => 8,
                _ => 0,
            };
            match bpf_probe_read_kernel::<u32>((attr as *const u8).add(off) as *const u32) {
                Ok(v) => arg = v,
                Err(_) => {
                    if decides {
                        crate::fail_open::bump(fail_open_hook::BPF);
                    }
                }
            }
        }
        let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        // Lot 290: a program type that can rewrite user memory, override a
        // kernel function's return, signal a process or take a hook's place
        // (kprobe, tracepoint, perf_event, raw_tracepoint and its writable
        // form, tracing, struct_ops, extension, LSM), loaded by a caller
        // outside the family (returned above) outside a window — refused, in
        // every mode, unless the signed per-loader opt-out names the caller's
        // executable and the type (let through, recorded once a second). A
        // fresh agent or watchdog before it is a protected pid loads its own.
        // A load let through marks its thread: the `bpf_prog` hook records the
        // program it makes as seen (the cross-view).
        if cmd == BPF_PROG_LOAD {
            if denied_by_default(arg)
                && !crate::inode_protect::override_active()
                && !fresh_instance_may_load()
            {
                if nn_loader_opted_out(u64::from(arg)) != LOADER_OPTED_OUT {
                    emit_denial(FS_OP_BPF_PROG_TYPE, arg);
                    return -EPERM;
                }
                // Lot 345 (the re-check of #550, N2): the opt-out never covers
                // an fmod_ret — it overrides the return of any `security_*`
                // function, and an allowed loader made `security_file_open`
                // fail for the agent (the kernel's copy of the attr: an
                // unreadable attach type is refused too)
                let refused_attach = match bpf_probe_read_kernel::<u32>(
                    (attr as *const u8).add(PROG_LOAD_ATTACH_TYPE_OFFSET) as *const u32,
                ) {
                    Ok(eat) => opt_out_refuses_attach(eat),
                    Err(_) => true,
                };
                if refused_attach {
                    emit_denial_kind(FS_OP_BPF_PROG_TYPE, CONTENT_FMOD_RET, arg);
                    return -EPERM;
                }
                if should_report(pid, OPT_OUT_REPORT | (arg & 0xff)) {
                    emit_denial(FS_OP_BPF_PROG_OPT_OUT, arg);
                }
            }
            crate::bpf_census::mark_load();
        } else if matches!(cmd, BPF_PROG_GET_FD_BY_ID | BPF_OBJ_GET) {
            // a handle the `bpf_prog` hook may see: not a load
            crate::bpf_census::clear_load_mark();
        }
        // A handle to one of the agent's own MAPS or LINKS taken by id: the
        // shape of `bpftool map update id N` / `bpftool link show id N` /
        // `bpftool link detach id N` (and of each NorthNarrow entry `bpftool
        // link list` reaches: it takes a handle by id on every link it prints).
        // Lot 290: and its PROGRAMS (`bpftool prog show id N`; an `freplace`
        // of one of its functions needs a handle on it).
        let own_map_handle = cmd == BPF_MAP_GET_FD_BY_ID && is_own_kind(arg, OWN_KIND_MAP);
        let own_prog_handle = cmd == BPF_PROG_GET_FD_BY_ID && is_own_kind(arg, OWN_KIND_PROG);
        let own_link_handle = cmd == BPF_LINK_GET_FD_BY_ID && is_own_kind(arg, OWN_KIND_LINK);
        let pin = if cmd == BPF_OBJ_GET && !attr.is_null() {
            match bpf_probe_read_kernel::<u64>(attr as *const u64) {
                Ok(p) => nn_obj_get_own_link(p),
                Err(_) => PIN_UNREADABLE,
            }
        } else {
            0
        };
        if pin == PIN_UNREADABLE {
            crate::fail_open::bump(fail_open_hook::BPF);
        }
        let own_link_pin = pin == PIN_OWN;
        let own_dir_pin = pin == PIN_UNDER_DIRS;
        // Second half of the self-defence: a link handle is the only thing
        // that can DETACH or UPDATE one of our LSM hooks (`bpftool link detach
        // id N` / `… pinned <path>`), so in enforce mode a foreign process
        // never gets one — by id or through the pin.
        // External audit EBPF-002: no exemption by executable — a link handle
        // is taken only once the agent is a protected pid.
        if (own_link_handle || own_link_pin) && enforce() {
            emit_denial(FS_OP_BPF_LINK, if own_link_handle { arg } else { 0 });
            return -EPERM;
        }
        // Lot 290: a handle on one of the agent's maps or programs by id, or
        // anything under its pin directories, outside a window (enforce mode):
        // a program cannot be loaded against a map it has no descriptor of,
        // nor replace a function of a program it has none of. The `bpf_map`
        // and `bpf_prog` hooks judge the object a path reaches otherwise.
        if (own_map_handle || own_prog_handle || own_dir_pin)
            && enforce()
            && !crate::inode_protect::override_active()
            && !fresh_instance_may_load()
        {
            let kind = if own_map_handle {
                OWN_KIND_MAP
            } else if own_prog_handle {
                OWN_KIND_PROG
            } else {
                0
            };
            emit_denial_kind(FS_OP_BPF_HANDLE, kind, if kind == 0 { 0 } else { arg });
            return -EPERM;
        }
        // External audit EBPF-010: whatever gave the handle (a pin reached
        // through a symlink, or a buffer rewritten after the name check), a
        // foreign process neither detaches nor replaces one of the agent's
        // links. The kernels the agent supports refuse both on its link types
        // anyway (tracing, raw tracepoint and perf links have no .detach /
        // .update_prog: EOPNOTSUPP / EINVAL in the lab); this keeps it so on a
        // kernel that adds them. `arg` is the link fd for both commands.
        if matches!(cmd, BPF_LINK_DETACH | BPF_LINK_UPDATE) && enforce() {
            let id = nn_link_id_of_fd(u64::from(arg));
            if id == LINK_UNREADABLE {
                crate::fail_open::bump(fail_open_hook::BPF);
            } else if id <= u64::from(u32::MAX) && is_own_kind(id as u32, OWN_KIND_LINK) {
                emit_denial(FS_OP_BPF_LINK, id as u32);
                return -EPERM;
            }
        }
        // Lot 280b: a cgroup/sysctl program attached to the root cgroup outside
        // a window (the family returned above; a fresh agent before it is a
        // protected pid may attach its judge) — refused, signed. `arg` is the
        // attach type for both commands; the target is read only for them.
        // Lot 290: in every mode (it held in enforce mode only).
        if judges_attach_target(cmd, arg)
            && !crate::inode_protect::override_active()
            && !fresh_instance_may_load()
        {
            let target = match attach_target_offset(cmd) {
                Some(off) if !attr.is_null() => {
                    bpf_probe_read_kernel::<u32>((attr as *const u8).add(off) as *const u32).ok()
                }
                _ => None,
            };
            let root = match target {
                Some(fd) => nn_fd_is_root_cgroup(u64::from(fd)),
                None => ROOT_UNREADABLE,
            };
            // Lot 386: the record carries the attached program's tag (user
            // space tells networkd's monitor re-attaching by it), read inside
            // the call for the record alone. Nothing sits between the branch
            // and the refusal — no condition, no return (the review of #594:
            // xtask's blinding_switches pins the block literally).
            if root != ROOT_NO {
                emit_root_attach(attached_prog_tag(cmd, attr), arg);
                return -EPERM;
            }
        }
        // Lot 2.2 (the cgroup BPF guard): a cgroup program attached to the
        // agent's unit cgroups or `northnarrow.slice`, or below them, outside
        // a window — refused, signed, in every mode, PID 1's attach for a
        // unit property included (none of our units declares one). One on
        // the root cgroup of the packet or device class is let through and
        // recorded High. A target that cannot be read is a fail-open,
        // counted: every unit's cgroup attach would be refused otherwise.
        let mut root_cgroup_attach = false;
        if judges_cgroup_attach(cmd, arg)
            && !crate::inode_protect::override_active()
            && !fresh_instance_may_load()
        {
            let fd = match attach_target_offset(cmd) {
                Some(off) if !attr.is_null() => {
                    match bpf_probe_read_kernel::<u32>((attr as *const u8).add(off) as *const u32) {
                        Ok(fd) => u64::from(fd),
                        Err(_) => u64::MAX,
                    }
                }
                _ => u64::MAX,
            };
            match nn_cgroup_attach_verdict(u64::from(arg), fd) {
                CGV_REFUSED => return -EPERM,
                CGV_ROOT_SIGNED => root_cgroup_attach = true,
                _ => {}
            }
        }
        let foreign_handle =
            own_map_handle || own_prog_handle || own_link_handle || own_link_pin || own_dir_pin;
        // Lot 344 (the alpha's false positives): a fresh agent or watchdog —
        // its binary by device and inode, its role vacant, its main thread, its
        // first minute — opening the agent's pins before it is a protected pid
        // is the family's own start (the watchdog registers itself through
        // `PROTECTED_PIDS`' pin), let through above for that reason: not a
        // foreign handle (NN-L-BPF-002 High at every start). The review of #554
        // (F2): recorded on its own (Low), not silenced — a foreign program made
        // "the watchdog by device and inode" (`PR_SET_MM_EXE_FILE`) while the
        // role is vacant takes this path too. A second instance beside the live
        // one, or one past its first minute, is still a foreign handle; a handle
        // on one of the agent's LINKS (by id, or its pin) is never exempt by
        // executable (external audit EBPF-002), nor here.
        let fresh_instance =
            (own_map_handle || own_prog_handle || own_dir_pin) && fresh_instance_may_load();
        let report_cmd = if fresh_instance {
            fresh_instance_cmd()
        } else if root_cgroup_attach {
            BPF_CMD_ROOT_CGROUP_ATTACH
        } else if foreign_handle {
            BPF_CMD_FOREIGN_GET_FD
        } else {
            cmd
        };
        // Lot 290: one record a second per loader and program TYPE (a loader
        // of several types records each).
        let dedup = if cmd == BPF_PROG_LOAD {
            cmd | ((arg & 0xff) << 8)
        } else {
            report_cmd
        };
        if should_report(pid, dedup) {
            emit_syscall(report_cmd, arg);
        }
        0
    }
}

/// Lot 349 (the review of #558, F1): `cmd`, a run or an attach of a held
/// program ([`prog_fd_offset`], a prog array's update) — refused, signed.
/// An unreadable descriptor is a fail-open, counted; a prog array's value
/// neither path reads is refused ([`nn_held_slot`], the re-check of #558,
/// N1).
#[inline(always)]
unsafe fn held_use_refused(cmd: u32, attr: *const c_void) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        if cmd == BPF_MAP_UPDATE_ELEM {
            let a = attr as *const u8;
            let (Ok(map_fd), Ok(value)) = (
                bpf_probe_read_kernel::<u32>(a as *const u32),
                bpf_probe_read_kernel::<u64>(a.add(MAP_UPDATE_VALUE_OFFSET) as *const u64),
            ) else {
                crate::fail_open::bump(fail_open_hook::BPF);
                return false;
            };
            return nn_held_slot(u64::from(map_fd), value) == HELD_REFUSED;
        }
        let Some(off) = prog_fd_offset(cmd) else {
            return false;
        };
        match bpf_probe_read_kernel::<u32>((attr as *const u8).add(off) as *const u32) {
            Ok(fd) => nn_held_use(u64::from(fd), u64::from(cmd)) == HELD_REFUSED,
            Err(_) => {
                crate::fail_open::bump(fail_open_hook::BPF);
                false
            }
        }
    }
}

#[inline(always)]
fn emit_syscall(cmd: u32, arg: u32) {
    let mut entry = match BPF_SYSCALL_EVENTS.reserve::<BpfSyscallRaw>(0) {
        Some(e) => e,
        None => {
            crate::drops::bump(ring_slot::BPF);
            return;
        }
    };
    let raw_ptr: *mut BpfSyscallRaw = entry.as_mut_ptr();
    unsafe {
        crate::zero::zero(raw_ptr);
        (*raw_ptr).timestamp_ns = bpf_ktime_get_ns();
        let pid_tgid = bpf_get_current_pid_tgid();
        (*raw_ptr).pid = (pid_tgid >> 32) as u32;
        (*raw_ptr).uid = (bpf_get_current_uid_gid() & 0xFFFF_FFFF) as u32;
        if let Ok(comm) = bpf_get_current_comm() {
            (*raw_ptr).comm = comm;
        }
        (*raw_ptr).cmd = cmd;
        (*raw_ptr).arg = arg;
    }
    entry.submit(0);
}

/// Anti-tamper denial record on the shared `FS_PROTECT_EVENTS` ring:
/// userland treats it like any other denial (`FS_OP_BPF_MAP`, map id in
/// `target_ino`).
#[inline(always)]
fn emit_denial(operation: u8, object_id: u32) {
    emit_denial_kind(operation, 0, object_id)
}

/// Lot 386: the tag of the program a `cgroup/sysctl` attach names
/// ([`nn_prog_tag_of_fd`]), for the record of its refusal alone — 0 when
/// the attribute or the descriptor cannot be read. A value, never a
/// decision: the refusal is the caller's, unconditional.
#[inline(always)]
unsafe fn attached_prog_tag(cmd: u32, attr: *const c_void) -> u64 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        match prog_fd_offset(cmd) {
            Some(off) if !attr.is_null() => {
                match bpf_probe_read_kernel::<u32>((attr as *const u8).add(off) as *const u32) {
                    Ok(fd) => nn_prog_tag_of_fd(u64::from(fd)),
                    Err(_) => 0,
                }
            }
            _ => 0,
        }
    }
}

/// Lot 386: a refused root `cgroup/sysctl` attach's record — the attached
/// program's tag in `target_dev` (0: not read), the attach type in
/// `target_ino` — through the same budget as [`emit_denial`].
#[inline(always)]
fn emit_root_attach(tag: u64, attach_type: u32) {
    crate::inode_protect::emit_attempt(
        FS_OP_SYSCTL_ROOT_ATTACH,
        InodeKey {
            dev: tag,
            ino: attach_type as u64,
        },
    );
}

/// [`emit_denial`] with the object's kind in `target_dev` (lot 290:
/// `FS_OP_BPF_HANDLE`).
///
/// Lot 318 (external bug hunt BUG37, the residue of lot 293): behind the
/// per-attempt budget, through `crate::inode_protect::emit_attempt` — the
/// same record, the same ring. It wrote the ring itself, with no budget: a
/// root loop of `BPF_MAP_GET_FD_BY_ID` on one of the agent's maps filled
/// the `fs_protect` ring (64 KiB in the object, 256 KiB as the agent loads
/// it: `FS_PROTECT_RING_BYTES`), and the record of a refused `kill` or
/// ptrace was lost with it. A refusal over the budget is counted in
/// `RING_DROPS` (`ring_slot::DENIAL_RATE`: signed, telemetry loss past the
/// threshold); the deny never depends on the record. The deny self-test's
/// refusals stay outside the budget, as every other attempt's. Lot 318
/// (the review of #545, F1): the guard's non-decisive kinds (a handle, a
/// refused program type, a root attach, an opt-out's record) spend a budget
/// of their own (`minor_denial_rate`), never the decisive refusals'.
#[inline(always)]
fn emit_denial_kind(operation: u8, kind: u8, object_id: u32) {
    crate::inode_protect::emit_attempt(
        operation,
        InodeKey {
            dev: kind as u64,
            ino: object_id as u64,
        },
    );
}
