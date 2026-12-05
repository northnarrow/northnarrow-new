//! Lot 2.3a (stage S2): the trusted-installer window per process tree, the
//! kernel side (the design: `docs/design/ANTITAMPER_TRUST_MODEL.md`,
//! "Trusted-installer window per process tree"). The decisions are
//! `northnarrow_common::window_tree`'s, tested there.
//!
//! * **The lift.** [`nn_window_lift`] answers `override_active()` for the
//!   calling process: while a tree grant is in force (`FS_GRANT_V2`), the
//!   caller must be a member of its generation ([`nn_tree_member_now`]:
//!   its `TREE_MEMBERS` entry, its start, the window open on
//!   `CLOCK_BOOTTIME` with a fresh heartbeat, no io_uring worker, not
//!   traced, no seccomp mode, the initial user and pid namespaces). A
//!   member that fails the last three leaves the tree, signed. While no
//!   tree grant is in force, the host-wide grant (`FS_GRANT`) answers as
//!   before: the flows use it until lots 2.3b and 2.4 move them (declared).
//! * **The members.** [`tree_fork`] (`sched_process_fork`, BTF)
//!   writes a member's child's entry; [`tree_exit`] (the thread
//!   group's death) and [`tree_task_free`] (the leader's free)
//!   remove an entry, each only for its own process (its start). The
//!   root's death, or its eviction, closes the window in the kernel at
//!   once ([`TREE_CLOSED`]).
//!   - The fork span. `copy_process` calls `task_alloc` before the child
//!     has its pid (`alloc_pid`) and its start (`start_boottime`), and puts
//!     it in the pid hash (`attach_pid`) before `sched_process_fork`, so
//!     an outsider could name the child between the two (a ptrace attach,
//!     a `/proc/<pid>/mem` open — whose descriptor keeps the child's mm, a
//!     vfork or `posix_spawn` child's being the member's own). So
//!     [`tree_task_alloc`] makes a member's child a member at once,
//!     synchronously, by its `task_struct` ([`TREE_PENDING`]: the
//!     generation, the start unknown yet), and [`tree_fork`] confirms it
//!     under its tgid with its start before `wake_up_new_task`. Until then
//!     the guards of D7 ([`nn_tree_target_guarded`]) also protect a task
//!     still in `TASK_NEW`, and any child of a member (a vfork child a full
//!     map left outside, a `CLONE_VM` child evicted before its exec).
//!     A member's fork after the window closed writes nothing.
//!   - An exec by a thread that is not the leader takes the leader's pid
//!     and its start (`de_thread` copies `start_boottime`), so the pair
//!     stays the process's; every test reads the group leader's start.
//! * **The exec and mapping rule (D4).** A member that executes a file, or
//!   maps one (or anonymous memory) executable, that fails the role's trust
//!   test (`exec_marks::code_verdict`, D10) or lies in a directory writable
//!   by others or sticky, leaves the tree, signed: each pass of an exec at
//!   `bprm_check_security` (a `#!` script and its interpreter, a
//!   `binfmt_misc` handler), the final file at `bprm_committed_creds`, the
//!   new environment at `sched_process_exec` (it is laid out only by then:
//!   `create_elf_tables` runs after `begin_new_exec`), and every executable
//!   `mmap` or `mprotect`.
//! * **The members protected (D7).** While the window is open, an outsider
//!   (PID 1 included) is refused a ptrace check of a member, in either mode
//!   ([`tree_ptrace`]: debuggers, `/proc/<pid>/mem`, `fd`,
//!   `environ`, `maps`, `process_vm_*`, `pidfd_getfd`, `kcmp`, a perf event
//!   on its pid), and a descriptor of an io_uring ring or of a protected
//!   inode crosses no boundary ([`tree_fd_receive`]). Its signals
//!   are `task_kill`'s.
//!
//! Every program returns at its first map lookup on a host with no tree
//! window, the common case. What `override_active()` reaches
//! ([`nn_window_lift`], [`nn_tree_member_now`] and what they call) uses no
//! helper the `cgroup/sysctl` program type lacks on 5.15 (no
//! `bpf_get_current_pid_tgid`: the tgid is read from the task).

use aya_ebpf::{
    cty::{c_int, c_void},
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_current_uid_gid, bpf_ktime_get_boot_ns,
        bpf_ktime_get_ns, bpf_probe_read_kernel, generated,
    },
    bindings::BPF_NOEXIST,
    macros::{btf_tracepoint, fexit, lsm, map},
    maps::{Array, PerCpuArray},
    programs::{BtfTracePointContext, FExitContext, LsmContext},
};
use northnarrow_common::epg::TS_COMPAT;
use northnarrow_common::exec_marks::CODE_ANONYMOUS;
use northnarrow_common::window_tree::{
    caller_state_verdict, child_joins, denial_class, entry_is_process, env_head_dangerous, exec_verdict,
    grant_in_force, in_tree_span, is_root, window_closed, CallerFacts, CLOSE_ROOT_EVICTED, CLOSE_ROOT_EXIT,
    CODE_UNSAFE_DIR, ENV_HEAD, ENV_MAX_BYTES, ENV_MAX_VARS, ENV_VAR_MAX, EVICT_ENV, EVICT_EXEC,
    EVICT_FULL, EVICT_MAP, EVICT_TRACED, MEMBER_LIFT, MEMBER_NONE,
};
use northnarrow_common::window_tree::{
    alias_frozen, canary_word, census_block, census_counts, code_name_tail, code_object, device_frozen, device_mark_key,
    temp_suffix_len, TEMP_SUFFIX,
    freeze_move_word, freeze_refuses, mark_word, moved_refuses, moved_verdict, FREEZE_ASK, FREEZE_PLACE, FREEZE_THROUGH, MOVED_LET,
    MOVED_MARK,
    frozen_umount_sign, frozen_verdict, held_sign, held_verdict, inode_rule_judges, intent_follows, inode_rule_refuses, inode_rule_signs, is_handle_open,
    mark_is_this_inode, kernel_object_fs, lease_applies, pseudo_file, shared_mapping, BINFMTFS_MAGIC, CENSUS_BLOCK_WORDS,
    CENSUS_CANARY, CENSUS_CANARY_READ, CENSUS_CODE, CENSUS_HIT, CENSUS_HITS, CENSUS_SEEN, CENSUS_SUBTREE,
    CENSUS_TID_CODE, CENSUS_TID_SUBTREE, CENSUS_UNREAD, FREEZE_WALK, MMAP_INTENT_NR_UNKNOWN,
};
use northnarrow_common::window_tree::{
    intent_device_judged, intent_end_releases, intent_may_follow, intent_reserved, intent_share_refuses,
    intent_unrecorded, intent_unreserved, intent_user_share, lost_cause, INTENT_SHARE_REFUSED, CODE_DEVS_WRITTEN, INTENT_RESERVED_NEW, INTENT_UNRECORDED_COUNT,
    INTENT_UNRECORDED_REFUSE, LOST_CAUSE_CAP, LOST_CAUSE_ERR, MMAP_LOST_CAP, MMAP_LOST_COUNT, MMAP_LOST_ERR,
    MMAP_LOST_ERRNO,
};
use northnarrow_common::wire::{
    start_ticks, FrozenName, FsGrantV2, InodeKey, TreeMember, DENIAL_WINDOW_EXEC_EVICTED, DENIAL_WINDOW_PID1_LEASE,
    FS_OP_CGROUP_FREEZE, FS_OP_FREEZE_MOUNT, FS_OP_IOCTL, FROZEN_IGEN, LEASE_REMOVE, WINDOW_EVENT_LEASE_USED, WINDOW_LEASES_MAX,
    FS_OP_CGROUP_KILL, FS_OP_READ, FS_OP_SHARED_MAP, FS_OP_SHARED_MAP_UNFOLLOWED, FS_OP_WRITE, FS_OP_FREEZE_MOVE,
    DENIAL_WINDOW_NONE, DENIAL_WINDOW_OUTSIDER, FS_OP_FD_RECEIVE, FS_OP_PTRACE,
    WINDOW_EVENT_CLOSE, WINDOW_EVENT_EVICTION, WINDOW_EVENT_OUTSIDER_REFUSED, WINDOW_EVENT_MEMBER_REFUSED,
    DENIAL_WINDOW_KEPT,
};

use crate::btf_offsets::{
    CRED_USER_NS_OFFSET, DENTRY_D_INODE_OFFSET, DENTRY_D_NAME_OFFSET, DENTRY_D_PARENT_OFFSET,
    FILE_F_INODE_OFFSET, FILE_F_MODE_OFFSET, FILE_F_PATH_OFFSET, INODE_I_MODE_OFFSET,
    LINUX_BINPRM_FILE_OFFSET,
    MM_STRUCT_ENV_END_OFFSET, MM_STRUCT_ENV_START_OFFSET, NSPROXY_PID_NS_FOR_CHILDREN_OFFSET,
    PATH_DENTRY_OFFSET, PATH_MNT_OFFSET, PF_IO_WORKER, PID_NAMESPACE_INUM_OFFSET, QSTR_LEN_OFFSET, QSTR_NAME_OFFSET,
    INODE_I_SB_OFFSET, INODE_I_UID_OFFSET, PT_REGS_ORIG_AX_OFFSET, SUPER_BLOCK_S_MAGIC_OFFSET,
    SIGNAL_STRUCT_LIVE_OFFSET, TASK_STRUCT_CRED_OFFSET, TASK_STRUCT_FLAGS_OFFSET,
    TASK_STRUCT_GROUP_LEADER_OFFSET, TASK_STRUCT_MM_OFFSET, TASK_STRUCT_NSPROXY_OFFSET,
    TASK_STRUCT_PTRACE_OFFSET, TASK_STRUCT_REAL_PARENT_OFFSET, TASK_STRUCT_SECCOMP_MODE_OFFSET,
    TASK_STRUCT_SIGNAL_OFFSET, TASK_STRUCT_START_BOOTTIME_OFFSET, TASK_STRUCT_STATE_OFFSET,
    TASK_STRUCT_TGID_OFFSET, TASK_STRUCT_TI_STATUS_OFFSET, USER_NAMESPACE_INUM_OFFSET, VFSMOUNT_MNT_ROOT_OFFSET,
    VM_AREA_STRUCT_VM_FILE_OFFSET, VM_AREA_STRUCT_VM_FLAGS_OFFSET,
};
use crate::window_maps::{
    emit_window_event, FROZEN_ALIASES, FROZEN_CENSUS, FROZEN_INODES, FROZEN_NAMES, FS_GRANT_V2, TREE_MMAP_INTENT, TREE_CGROUP_FILES, TREE_MEMBERS, TREE_PENDING,
    TREE_CODE_DEVS, TREE_MMAP_LIVE, TREE_MMAP_LIVE_USER, TREE_MMAP_LOST, WINDOW_LEASES,
};

const EPERM: c_int = 1;
/// Lot 2.8i (R-1): `EAGAIN`, an unprivileged mapping call refused for the
/// users' share of the live intents (`common::window_tree::INTENT_SHARE_REFUSED`).
const EAGAIN: c_int = 11;
/// `ENOENT`: no value for the task (the kernel's delete).
const ENOENT: i64 = 2;
/// `PROT_EXEC`, `VM_EXEC`.
const PROT_EXEC: u64 = 0x4;
const VM_EXEC: u64 = 0x4;
/// Lot 2.8e (A6): `PROT_WRITE`, `VM_SHARED` (include/linux/mm.h),
/// `FMODE_WRITE` (include/linux/fs.h).
const PROT_WRITE: u64 = 0x2;
const VM_SHARED: u64 = 0x8;
const FMODE_WRITE: u32 = 0x2;
/// `PTRACE_MODE_ATTACH`, `PTRACE_MODE_NOAUDIT` (include/linux/ptrace.h).
const PTRACE_MODE_ATTACH: u32 = 0x02;
const PTRACE_MODE_NOAUDIT: u32 = 0x04;
/// `PROC_USER_INIT_INO`, `PROC_PID_INIT_INO` (include/linux/proc_ns.h).
const PROC_USER_INIT_INO: u32 = 0xEFFF_FFFD;
const PROC_PID_INIT_INO: u32 = 0xEFFF_FFFC;
/// "[io_urin" and "g]\0" as little-endian words: the name of an io_uring
/// ring's anonymous file (`anon_inode_getfile_secure("[io_uring]", …)`).
const IO_URING_LO: u64 = u64::from_le_bytes(*b"[io_urin");
const IO_URING_HI: u64 = 0x005d_67;
const IO_URING_HI_MASK: u64 = 0xff_ffff;

/// Slot 0: `[session, generation]` of the window the kernel closed (its
/// root's thread group died, or the root left the tree). Written by these
/// programs only; the agent empties it at its start. Pinned by name with
/// the window's other maps.
#[map]
pub static TREE_CLOSED: Array<[u64; 2]> = Array::pinned(1, 0);

/// `SHM_EXEC` (include/uapi/linux/shm.h).
const SHM_EXEC: u64 = 0o100000;

/// `CLONE_THREAD` (include/uapi/linux/sched.h).
const CLONE_THREAD: u64 = 0x0001_0000;

/// A variable's length is read here when its head did not hold it (the
/// helper copies up to the variable's end, the length is all that is used:
/// another program on this CPU writing it meanwhile changes nothing).
#[map]
static TREE_ENV_SCRATCH: PerCpuArray<[u8; ENV_VAR_MAX as usize]> = PerCpuArray::with_max_entries(1, 0);

// ── reads ───────────────────────────────────────────────────────────────

/// A global function's answer as the caller's code may branch on it: read
/// back through a volatile stack slot. LLVM knows such a function returns 0
/// or 1 and folded arithmetic on the raw value that the verifier, which
/// sees an unknown scalar, could not bound (7.0: `mount_guard`'s exit value
/// "should have been in [-4095, 0]"); a volatile load's value has no range
/// LLVM may assume, so the caller compares it. The agent's one barrier,
/// [`crate::opaque::opaque`] (`xtask/tests/ebpf_barriers.rs`).
#[inline(always)]
pub(crate) fn opaque(v: u64) -> u64 {
    crate::opaque::opaque(v)
}

#[inline(always)]
fn session() -> u32 {
    match crate::task_kill::AGENT_SESSION.get(0) {
        Some(v) => *v,
        None => 0,
    }
}

/// The grant slot, in the map (no copy: every byte of a global
/// function's frame counts in the hooks' 512-byte chains).
#[inline(always)]
fn grant_now() -> Option<&'static FsGrantV2> {
    FS_GRANT_V2.get(0)
}

/// Lot 2.4b: the generation the window slot holds (0: none, or a window its
/// agent closed) — what an upgrade's staged successor is bound to
/// (`bpf_defense::exe_role`). Not whether the window is in force: the
/// successor must stay the role's while the new agent loads, after the old
/// agent's heartbeat has stopped.
#[inline(always)]
pub(crate) fn slot_generation() -> u64 {
    match grant_now() {
        Some(g) => g.generation,
        None => 0,
    }
}

#[inline(always)]
fn closed(session: u32, generation: u64) -> bool {
    match TREE_CLOSED.get(0) {
        Some(c) => window_closed(c, session, generation),
        None => false,
    }
}

/// The tree window is open in the kernel: its grant in force and not
/// closed by these programs (the heartbeat is `FsGrantV2::active`'s: a
/// window whose agent is gone lifts nothing, and still guards its members).
#[inline(always)]
fn tree_open(g: &FsGrantV2, now: u64, session: u32) -> bool {
    grant_in_force(g, now, session) && !closed(session, g.generation)
}

#[inline(always)]
unsafe fn read_ptr(p: *const u8) -> Option<*const u8> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        match bpf_probe_read_kernel::<*const u8>(p as *const *const u8) {
            Ok(v) if !v.is_null() => Some(v),
            _ => None,
        }
    }
}

#[inline(always)]
unsafe fn read_u32(p: *const u8) -> Option<u32> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe { bpf_probe_read_kernel::<u32>(p as *const u32).ok() }
}

#[inline(always)]
unsafe fn read_u64(p: *const u8) -> Option<u64> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe { bpf_probe_read_kernel::<u64>(p as *const u64).ok() }
}

/// The process's start (`wire::start_ticks` of its group leader's
/// `start_boottime`); `None` when it cannot be read.
#[inline(always)]
unsafe fn process_start(task: *const u8) -> Option<u64> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let o = off_opt!(TASK_STRUCT_START_BOOTTIME_OFFSET)?;
        let leader = read_ptr(task.add(off!(TASK_STRUCT_GROUP_LEADER_OFFSET)))?;
        Some(start_ticks(read_u64(leader.add(o))?))
    }
}

/// What the per-lift test reads of `task` (`window_tree::CallerFacts`); a
/// field this kernel does not have, or a read that fails, is `read: false`.
/// Each offset is read just before its use (a tuple of the eight offsets
/// took 112 bytes of the step's frame: the hooks' stack chains).
#[inline(always)]
unsafe fn caller_facts(task: *const u8) -> CallerFacts {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let unread = CallerFacts {
            read: false,
            traced: false,
            seccomp_mode: 0,
            ns_initial: false,
        };
        let Some(o) = off_opt!(TASK_STRUCT_PTRACE_OFFSET) else {
            return unread;
        };
        let Some(ptrace) = read_u32(task.add(o)) else {
            return unread;
        };
        let Some(o) = off_opt!(TASK_STRUCT_SECCOMP_MODE_OFFSET) else {
            return unread;
        };
        let Some(seccomp) = read_u32(task.add(o)) else {
            return unread;
        };
        let Some(o) = off_opt!(TASK_STRUCT_CRED_OFFSET) else {
            return unread;
        };
        let Some(cred) = read_ptr(task.add(o)) else {
            return unread;
        };
        let Some(o) = off_opt!(CRED_USER_NS_OFFSET) else {
            return unread;
        };
        let Some(ns) = read_ptr(cred.add(o)) else {
            return unread;
        };
        let Some(o) = off_opt!(USER_NAMESPACE_INUM_OFFSET) else {
            return unread;
        };
        let Some(user) = read_u32(ns.add(o)) else {
            return unread;
        };
        let Some(o) = off_opt!(TASK_STRUCT_NSPROXY_OFFSET) else {
            return unread;
        };
        let Some(nsp) = read_ptr(task.add(o)) else {
            return unread;
        };
        let Some(o) = off_opt!(NSPROXY_PID_NS_FOR_CHILDREN_OFFSET) else {
            return unread;
        };
        let Some(pns) = read_ptr(nsp.add(o)) else {
            return unread;
        };
        let Some(o) = off_opt!(PID_NAMESPACE_INUM_OFFSET) else {
            return unread;
        };
        let Some(pid) = read_u32(pns.add(o)) else {
            return unread;
        };
        CallerFacts {
            read: true,
            traced: ptrace != 0,
            seccomp_mode: seccomp,
            ns_initial: user == PROC_USER_INIT_INO && pid == PROC_PID_INIT_INO,
        }
    }
}

// ── records ─────────────────────────────────────────────────────────────

#[inline(always)]
fn record(kind: u8, class: u8, operation: u8, generation: u64, tgid: u32, start: u64, detail: u64) {
    emit_window_event(kind, class, operation, generation, tgid, start, detail, 0);
}

/// The kernel closes the window `g` (`why`: `CLOSE_ROOT_*`), signed.
#[inline(always)]
fn close(g: &FsGrantV2, why: u64, tgid: u32, start: u64) {
    if let Some(p) = TREE_CLOSED.get_ptr_mut(0) {
        // SAFETY: slot 0 of this program's array; a store of two words.
        unsafe {
            (*p)[0] = u64::from(g.nonce);
            (*p)[1] = g.generation;
        }
    }
    record(WINDOW_EVENT_CLOSE, DENIAL_WINDOW_NONE, 0, g.generation, tgid, start, why);
}

/// Member `tgid` (start `start`) leaves the tree (`reason`: `EVICT_*`;
/// `code` the file's verdict, for an exec or a mapping), signed; the
/// root's eviction closes the window.
#[inline(always)]
fn evict(g: &FsGrantV2, tgid: u32, start: u64, reason: u64, code: u64) {
    let _ = TREE_MEMBERS.remove(&tgid);
    record(
        WINDOW_EVENT_EVICTION,
        DENIAL_WINDOW_EXEC_EVICTED,
        0,
        g.generation,
        tgid,
        start,
        reason | (code << 8),
    );
    if is_root(g, tgid, start) {
        close(g, CLOSE_ROOT_EVICTED, tgid, start);
    }
}

// ── the lift ────────────────────────────────────────────────────────────

/// The calling process's membership of the open window, before its own
/// state is read (`FsGrantV2::lifts_for`: its entry, of this generation and
/// for its own start, the window open with a fresh heartbeat, no io_uring
/// worker): `MEMBER_LIFT` or `MEMBER_NONE`. One of the lift test's three
/// steps, each a global function called in turn — never nested — so that
/// the deepest hook that asks (`mount_guard`'s, 320 bytes of its own) stays
/// within the 448-byte gate. The tgid from the task, not
/// `bpf_get_current_pid_tgid`: the `cgroup/sysctl` guard asks
/// `override_active()`, and 5.15 gives that program type no such helper
/// (lot 280a).
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_member_base() -> u64 {
    // SAFETY: the task and what it points to are read through the helper
    // only; the maps are this object's.
    unsafe {
        let task = bpf_get_current_task() as *const u8;
        let Some(tgid) = read_u32(task.add(off!(TASK_STRUCT_TGID_OFFSET))) else {
            return MEMBER_NONE;
        };
        let Some(m) = TREE_MEMBERS.get(&tgid) else {
            return MEMBER_NONE;
        };
        let s = session();
        let Some(g) = grant_now() else {
            return MEMBER_NONE;
        };
        let now = bpf_ktime_get_boot_ns();
        if closed(s, g.generation) {
            return MEMBER_NONE;
        }
        let Some(start) = process_start(task) else {
            return MEMBER_NONE;
        };
        let flags = read_u32(task.add(off!(TASK_STRUCT_FLAGS_OFFSET))).unwrap_or(PF_IO_WORKER);
        if g.lifts_for(Some(m), start, flags & PF_IO_WORKER != 0, now, s) {
            MEMBER_LIFT
        } else {
            MEMBER_NONE
        }
    }
}

/// The calling task's own state at this very call
/// (`window_tree::caller_state_verdict`: not traced, no seccomp mode, the
/// initial user and pid namespaces, every field read): `MEMBER_LIFT` or the
/// reason a member leaves (`EVICT_*`). The lift test's second step.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_caller_state() -> u64 {
    // SAFETY: as above.
    unsafe { caller_state_verdict(caller_facts(bpf_get_current_task() as *const u8)) }
}

/// The calling process leaves the tree (`reason`: `EVICT_*`, `code` the
/// file's verdict for an exec or a mapping), signed; the root's eviction
/// closes the window. The lift test's third step, and the exec and mapping
/// rule's. Always 0.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_evict_current(reason: u64, code: u64) -> u64 {
    // SAFETY: as above.
    unsafe {
        let task = bpf_get_current_task() as *const u8;
        let Some(tgid) = read_u32(task.add(off!(TASK_STRUCT_TGID_OFFSET))) else {
            return 0;
        };
        let Some(g) = grant_now() else {
            return 0;
        };
        evict(g, tgid, process_start(task).unwrap_or(0), reason, code);
        0
    }
}

/// The lift test's three steps in turn (`window_tree::member_verdict`):
/// `MEMBER_LIFT`, `MEMBER_NONE`, or the reason the caller left the tree —
/// its entry is then gone and the eviction signed.
#[inline(always)]
fn member_now() -> u64 {
    let base = nn_tree_member_base();
    if base != MEMBER_LIFT {
        return base;
    }
    let state = nn_tree_caller_state();
    if state >= EVICT_TRACED {
        let _ = nn_tree_evict_current(state, 0);
    }
    state
}

/// [`member_now`] as a global function, for the tree's own programs.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_member_now() -> u64 {
    member_now()
}

/// `override_active()` for the calling process: 1 when the window lifts
/// its refusal. While a tree grant is in force, the tree's answer (the
/// three steps of [`member_now`], each called from here); otherwise the
/// host-wide grant's (`FS_GRANT`, this boot's session and its deadline) —
/// the flows' window until lots 2.3b and 2.4. A tree grant in force keeps
/// the host-wide grant off (one window at a time), closed or not.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_window_lift() -> u64 {
    let s = session();
    if s == 0 {
        return 0;
    }
    if let Some(g) = grant_now() {
        if grant_in_force(g, unsafe { bpf_ktime_get_boot_ns() }, s) {
            return u64::from(member_now() == MEMBER_LIFT);
        }
    }
    match crate::inode_protect::FS_GRANT.get(0) {
        Some(g) => u64::from(g.active(unsafe { bpf_ktime_get_ns() }, s)),
        None => 0,
    }
}

/// Whether the calling process holds an entry of the open window `g` for
/// itself (its start), without judging it: a refusal's class.
#[inline(always)]
unsafe fn caller_is_member(g: &FsGrantV2) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        let Some(m) = TREE_MEMBERS.get(&tgid) else {
            return false;
        };
        if m.generation != g.generation {
            return false;
        }
        matches!(process_start(bpf_get_current_task() as *const u8), Some(s) if entry_is_process(&m, s))
    }
}

/// A refusal's context class (`window_tree::denial_class`) for the calling
/// process; an outsider's refusal while the window is open is also written
/// to the window's ring (`operation`, `detail`, `dev`: the denial's code,
/// its target and the target's device — lot 2.8h, its low 32 bits), High in
/// the agent (a read-mode access Low). The denial record's `window` byte. A
/// global function: the denial emitter is inlined into every deny program.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_window_class(operation: u64, detail: u64, dev: u64) -> u64 {
    // SAFETY: as above.
    unsafe {
        let s = session();
        let Some(g) = grant_now() else {
            return u64::from(DENIAL_WINDOW_NONE);
        };
        if !tree_open(&g, bpf_ktime_get_boot_ns(), s) {
            return u64::from(DENIAL_WINDOW_NONE);
        }
        let class = denial_class(true, caller_is_member(&g));
        if class == DENIAL_WINDOW_OUTSIDER {
            let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
            let start = process_start(bpf_get_current_task() as *const u8).unwrap_or(0);
            emit_window_event(
                WINDOW_EVENT_OUTSIDER_REFUSED,
                class,
                operation as u8,
                g.generation,
                tgid,
                start,
                detail,
                dev as u32,
            );
        }
        u64::from(class)
    }
}

// ── lot 2.3b: the freeze of the system code (D5) ────────────────────────

/// Lot 2.8g's fix round (a mark dies with its inode): whether the mark of
/// value `value` (a hit of the window's) was written for `inode` (a scalar)
/// — its `i_generation` read only when the mark carries one
/// (`common::window_tree::mark_is_this_inode`: a number the file system
/// freed and handed to a new object is another object; unread, the mark
/// applies). `false` for no value.
#[inline(always)]
fn mark_applies(value: Option<&[u64; 2]>, inode: *const u8) -> bool {
    match value {
        Some(v) => {
            let w = v[1];
            if w & FROZEN_IGEN == 0 {
                return true;
            }
            // SAFETY: the inode is read through the helper only.
            let igen = unsafe { crate::bpf_defense::inode_generation(inode) };
            // lot 2.8g's fix round (5.15's verifier, the final head): the
            // generation a defined word on every path, through the barrier,
            // before the pure rule. With no generation read, LLVM compared a
            // register it never set, knowing the answer did not depend on
            // it — which the verifier refuses ("R1 !read_ok")
            let word = opaque(match igen {
                Some(g) => u64::from(g),
                None => IGEN_UNREAD,
            });
            mark_is_this_inode(w, if word == IGEN_UNREAD { None } else { Some(word as u32) })
        }
        None => false,
    }
}

/// [`mark_applies`]'s word for "no generation read": above every `u32`.
const IGEN_UNREAD: u64 = 1 << 32;

/// Whether `dentry`'s name in its directory `parent` (a dentry) is frozen
/// by `generation` ([`FROZEN_NAMES`]): 1 when it is, the attempt `op`
/// signed with the directory's key (`sign`: lot 2.8g's second re-check, a
/// member's question is answered unsigned).
#[inline(always)]
fn name_frozen(dentry: *const u8, parent: *const u8, generation: u64, op: u8, sign: bool) -> u64 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        // lot 2.8g's fix round: for the directory the mark was written for
        // (a directory on its freed number is another one)
        if opaque(nn_tree_name_frozen_at(dentry as u64, parent as u64, generation)) == 0 {
            return 0;
        }
        if !sign {
            return 1;
        }
        match read_ptr(parent.add(off!(DENTRY_D_INODE_OFFSET)))
            .and_then(|i| crate::inode_protect::read_inode_key(i as *const c_void))
        {
            Some(dir) => crate::inode_protect::emit_attempt(op, dir),
            None => crate::inode_protect::emit_attempt(op, InodeKey { dev: 0, ino: 0 }),
        }
        1
    }
}

/// [`name_frozen_at`] of an object's own name (level 0) as a global
/// function (scalars: `dentry`, `parent` dentries): the name key and the
/// directory's generation read in its own frame, off [`nn_tree_frozen`]'s —
/// the stack chain of the hooks that ask it (`protected_open_deny`'s within
/// the verifier headroom's 448 bytes: lot 2.8g's fix round with lot 2.8h's
/// changes merged in). 1 when frozen. Unsigned: [`name_frozen`] signs.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_name_frozen_at(dentry: u64, parent: u64, generation: u64) -> u64 {
    u64::from(name_frozen_at(dentry as *const u8, parent as *const u8, generation, 0))
}

/// Lot 2.8g's third re-check (N1): an outsider's change of a package
/// manager's temporary of a frozen name — dpkg's `<name>.dpkg-new` (a
/// configuration file between its package's unpack and its configure, a
/// file of a package being unpacked) and `.dpkg-tmp`, rpm's `<name>;<id>`
/// (`window_tree::temp_suffix_len`) — refused as of the frozen name
/// itself: what the package manager wrote there is renamed into the
/// frozen name as it is, and a temporary outside the frozen directories
/// was judged by its own place (a SelfOnly directory, a prefix's code
/// class). Asked for the object `dentry` itself (a scalar), for the walk
/// request `request` ([`walk_request`]: the window's generation) of an
/// outsider's `operation` — never a member's question ([`FREEZE_ASK`]: a
/// member's temporary is its own, and its move into place is marked as
/// before, [`member_moves_in`]). 1 when the stem is frozen: the walk then
/// runs with [`FREEZE_THROUGH`] and refuses the object at its first level,
/// signed there with its own key (the window ring's namer names the frozen
/// name and the temporary) — nothing signed here: one signing site per
/// program, the verifier's totals within the lot's budget. A global
/// function called beside the walk, never inside it (the hooks' stack
/// chains): the stem's key in its own frame.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_temp_frozen(dentry: u64, operation: u64, request: u64) -> u64 {
    // SAFETY: the dentries, the name and the inodes are read through the
    // helper only; the map is this object's.
    unsafe {
        let d = dentry as *const u8;
        if d.is_null() || operation & FREEZE_ASK != 0 || request & 2 == 0 {
            return 0;
        }
        let generation = request >> 2;
        let Some(parent) = read_ptr(d.add(off!(DENTRY_D_PARENT_OFFSET))) else {
            return 0;
        };
        if parent as u64 == dentry {
            return 0;
        }
        let Some(pinode) = read_ptr(parent.add(off!(DENTRY_D_INODE_OFFSET))) else {
            return 0;
        };
        let q = d.add(off!(DENTRY_D_NAME_OFFSET));
        let Some(len) = read_u32(q.add(off!(QSTR_LEN_OFFSET))) else {
            return 0;
        };
        let Some(name) = read_ptr(q.add(off!(QSTR_NAME_OFFSET))) else {
            return 0;
        };
        // the stem at most the 31 bytes a frozen name's key holds
        let len = len as usize;
        if len <= TEMP_SUFFIX || len > TEMP_SUFFIX + 31 {
            return 0;
        }
        if temp_suffix_len(end_word(name, len), end_word(name, len - 8), len) == 0 {
            return 0;
        }
        let Some(dir) = crate::inode_protect::read_inode_key(pinode as *const c_void) else {
            return 0;
        };
        let mut key = FrozenName { dir, name: [0u64; 4] };
        // the stem and its terminating NUL: 2..=32 bytes, a bound the
        // verifier sees
        let size = (((len - TEMP_SUFFIX) & 31) + 1) as u32;
        if generated::bpf_probe_read_kernel_str(key.name.as_mut_ptr() as *mut c_void, size, name as *const c_void) <= 0 {
            return 0;
        }
        let value = FROZEN_NAMES.get(&key);
        u64::from(frozen_verdict(value, generation, 0, false) && mark_applies(value, pinode))
    }
}

/// The fix round of #654 (P2-2): whether `dentry`'s name ends as code's
/// (`window_tree::code_name_tail`): its last 16 bytes read into
/// two words (`byte_from_end`'s layout: no stack byte indexed by a
/// variable, which 5.15's verifier refuses).
#[inline(always)]
fn name_is_code(dentry: *const u8) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let q = dentry.add(off!(DENTRY_D_NAME_OFFSET));
        let Some(len) = read_u32(q.add(off!(QSTR_LEN_OFFSET))) else {
            return false;
        };
        let Some(name) = read_ptr(q.add(off!(QSTR_NAME_OFFSET))) else {
            return false;
        };
        let len = len as usize;
        if len == 0 || len > 255 {
            return false;
        }
        let last = end_word(name, len);
        let prev = if len > 8 { end_word(name, len - 8) } else { 0 };
        // lot 2.8g's third re-check (N1): a package manager's temporary
        // (`x.py.dpkg-new`, `x.py;6578abcd`) by its stem's class — the code
        // it becomes once renamed into place. The tail's rules in a global
        // function of their own ([`nn_tree_code_tail`]): inlined after
        // either end, their byte paths were walked once for each (5.15's
        // verifier, ~6,000 more instructions in every freeze hook)
        if temp_suffix_len(last, prev, len) != 0 {
            let n = len - TEMP_SUFFIX;
            let stem_prev = if n > 8 { end_word(name, n - 8) } else { 0 };
            return opaque(nn_tree_code_tail(end_word(name, n), stem_prev, n as u64)) != 0;
        }
        opaque(nn_tree_code_tail(last, prev, len as u64)) != 0
    }
}

/// Lot 2.8g's third re-check: `window_tree::code_name_tail` of a name's
/// last two words (`last`, `prev`) and its length `n` (scalars) — 1 when
/// it ends as code's. A global function: verified once per program,
/// whatever [`name_is_code`]'s end (a name's, a temporary's stem's).
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_code_tail(last: u64, prev: u64, n: u64) -> u64 {
    u64::from(code_name_tail(last, prev, (n & 0xff) as usize))
}

/// Lot 2.8g's re-check fix (the 22.04 CI's restart ceiling): [`name_is_code`]
/// as a global function (`dentry`, a scalar dentry), 1 when its name is
/// code's — verified once per program. Inlined, its byte loop's paths were
/// walked again for every state of its caller's: the fix round's third
/// copy in [`nn_tree_frozen`] cost 5.15's verifier ~241,000 more
/// instructions in each of the 17 freeze hooks (10.97 million in all, the
/// agent's start in CI ~13 s). Every caller asks it, none inlines
/// [`name_is_code`] (`xtask/tests/self_defense.rs`).
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_name_is_code(dentry: u64) -> u64 {
    u64::from(name_is_code(dentry as *const u8))
}

/// The 8 bytes of `name` that end at its byte `end` (1..=255), as one
/// little-endian word with the last of them in the top byte; fewer than 8
/// (`end` < 8) shifted up the same way, zeros below. Always an 8-byte read
/// (no size in a register: 5.15's verifier refuses one it cannot bound):
/// a name shorter than 8 bytes lies in the dentry's inline name (32
/// bytes), whose bytes past it are masked off. 0 when unreadable.
#[inline(always)]
unsafe fn end_word(name: *const u8, end: usize) -> u64 {
    // SAFETY: the name is read through the helper only, into one stack word.
    unsafe {
        let mut w = 0u64;
        if end >= 8 {
            let from = name.add((end - 8) & 0xff);
            if generated::bpf_probe_read_kernel(&mut w as *mut u64 as *mut c_void, 8, from as *const c_void) != 0 {
                return 0;
            }
            w
        } else {
            if generated::bpf_probe_read_kernel(&mut w as *mut u64 as *mut c_void, 8, name as *const c_void) != 0 {
                return 0;
            }
            let bits = (end as u32 & 7) * 8;
            (w & ((1u64 << bits) - 1)) << ((64 - bits) & 63)
        }
    }
}

/// The fix round of #654: `inode`'s `i_mode` (0 when unreadable: judged by
/// its name only), its owner and its super block's magic.
#[inline(always)]
unsafe fn inode_class(inode: *const u8) -> (u16, u32, u64) {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let mode = bpf_probe_read_kernel::<u16>(inode.add(off!(INODE_I_MODE_OFFSET)) as *const u16).unwrap_or(0);
        let uid = read_u32(inode.add(off!(INODE_I_UID_OFFSET))).unwrap_or(u32::MAX);
        (mode, uid, sb_magic(inode))
    }
}

/// Lot 2.8c: `inode`'s super block's magic (0 when unreadable: judged).
#[inline(always)]
unsafe fn sb_magic(inode: *const u8) -> u64 {
    // SAFETY: the inode and its super block are read through the helper only.
    unsafe {
        match read_ptr(inode.add(off!(INODE_I_SB_OFFSET))) {
            Some(sb) => read_u64(sb.add(off!(SUPER_BLOCK_S_MAGIC_OFFSET))).unwrap_or(0),
            None => 0,
        }
    }
}

/// `S_IFMT`, `S_IFREG` (include/uapi/linux/stat.h).
const S_IFMT_TREE: u16 = 0o170000;
const S_IFREG_TREE: u16 = 0o100000;

/// Lot 2.3b (D5, the design's section 3, "The system's code is frozen"):
/// whether the change `operation` (an `FS_OP_*`) of `dentry` (a scalar
/// pointer; a negative dentry — a name about to be made — included) by the
/// calling process is refused while a window per process tree is open: a
/// caller outside the tree and outside the agent's family (a member the
/// window lifts for changes what it needs) changing a frozen object — any
/// file of a `binfmt_misc` file system (the fix round of #654, P2-3: by its
/// super block, wherever it is mounted), the dentry's name frozen in its
/// directory ([`FROZEN_NAMES`]: a loader configuration file that does not
/// exist yet), or the object below a mark of [`FROZEN_INODES`] met on the
/// walk up its parents to its file system's root: a subtree (`/usr/bin`,
/// the loader's directories, the package managers' hook directories …),
/// the object itself, or a system prefix (`/usr`, `/etc`, `/opt`, `/boot`
/// …) for a code-class object (`window_tree::code_object`: its inode's —
/// `subject`'s, a scalar dentry, when not 0: what a rename or a link moves
/// — or its name's; `force`: a change that makes it code, a mode with an
/// execute bit). A walk that ends before the root (its [`FREEZE_WALK`]
/// bound, a disconnected dentry) refuses code (fails closed). Each mark of
/// the window's generation only. Signed. 1 when refused. One grant lookup
/// on a host with no tree window; a global function: the hooks call it
/// with scalars.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_frozen(dentry: u64, operation: u64, subject: u64, force: u64) -> u64 {
    // SAFETY: the dentries and inodes are read through the helper only; the
    // maps are this object's.
    unsafe {
        let d0 = dentry as *const u8;
        if d0.is_null() {
            return 0;
        }
        // lot 2.8g's second re-check (P1-B): a lifted member's question
        // (`FREEZE_ASK`) — what the freeze would answer an outsider —
        // unsigned; `FREEZE_PLACE`: for any object there
        let ask = operation & FREEZE_ASK != 0;
        let generation = if ask { member_in_window() } else { outsider_in_window() };
        let Some(generation) = generation else {
            return 0;
        };
        let op = operation as u8;
        let inode0 = read_ptr(d0.add(off!(DENTRY_D_INODE_OFFSET)));
        let (mode0, uid0, magic0) = match inode0 {
            Some(i) => inode_class(i),
            None => (0, 0, 0),
        };
        // the fix round of #654 (P2-3): binfmt_misc, by its super block
        if magic0 == BINFMTFS_MAGIC {
            if !ask {
                refuse_binfmt(inode0, op);
            }
            return 1;
        }
        // Lot 2.8c: a kernel object's file system (a pidfd, a namespace, an
        // anonymous inode …), by its super block: never code, never frozen
        if kernel_object_fs(magic0) {
            return 0;
        }
        if let Some(parent) = read_ptr(d0.add(off!(DENTRY_D_PARENT_OFFSET))) {
            if name_frozen(d0, parent, generation, op, !ask) != 0 {
                return 1;
            }
        }
        // the class of what changes: the moved inode for a rename or a link
        let subj = subject as *const u8;
        let (smode, suid) = if subj.is_null() {
            (mode0, uid0)
        } else {
            match read_ptr(subj.add(off!(DENTRY_D_INODE_OFFSET))) {
                Some(i) => {
                    let (m, u, _) = inode_class(i);
                    (m, u)
                }
                None => (0, 0),
            }
        };
        // the object's own name read once: what the rename's `replaced`
        // asks too
        let named0 = opaque(nn_tree_name_is_code(d0 as u64)) != 0;
        let named = named0 || (!subj.is_null() && opaque(nn_tree_name_is_code(subj as u64)) != 0);
        // lot 2.8g's fix round (the review of #688's mini-hunt, P2-1's
        // variant): a rename over a code-class object replaces code, whatever
        // is moved there (a user-owned executable over a root-owned hook
        // below a prefix was judged by the moved inode alone)
        let replaced = !subj.is_null() && inode0.is_some() && code_object(mode0, uid0, named0);
        let code = force != 0 || code_object(smode, suid, named) || replaced;
        // lot 2.8g's second re-check (P1-B): a member's question of a place
        // (`FREEZE_PLACE`) — frozen for any object there, never by a
        // prefix's code mark
        let code = code && operation & FREEZE_PLACE == 0;
        walk_request(generation, code)
    }
}

/// The fix round of #654 (P2-2, decision 6): [`nn_tree_frozen`] for a
/// write itself (`file_permission`'s `MAY_WRITE`: a descriptor opened
/// before the window too) — `binfmt_misc`, the code class and the walk; no
/// name mark, which binds a name made or replaced, never a write. A global
/// function of its own: its frame holds no name key (the hook's stack
/// chain). 1 when refused, signed.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_frozen_write(dentry: u64) -> u64 {
    // SAFETY: as `nn_tree_frozen`'s.
    unsafe {
        let d0 = dentry as *const u8;
        if d0.is_null() {
            return 0;
        }
        let Some(generation) = outsider_in_window() else {
            return 0;
        };
        let op = FS_OP_WRITE;
        let Some(inode0) = read_ptr(d0.add(off!(DENTRY_D_INODE_OFFSET))) else {
            return 0;
        };
        let (mode0, uid0, magic0) = inode_class(inode0);
        if magic0 == BINFMTFS_MAGIC {
            refuse_binfmt(Some(inode0), op);
            return 1;
        }
        // Lot 2.8c: as in `nn_tree_frozen` (an eventfd's write, a pidfd's)
        if kernel_object_fs(magic0) {
            return 0;
        }
        let code = code_object(mode0, uid0, opaque(nn_tree_name_is_code(d0 as u64)) != 0);
        walk_request(generation, code)
    }
}

/// A write of a `binfmt_misc` file system's file refused: signed with its
/// inode's key (the fix round of #654, P2-3).
#[inline(always)]
unsafe fn refuse_binfmt(inode: Option<*const u8>, op: u8) {
    // SAFETY: the inode is read through the helper only.
    unsafe {
        let key = match inode {
            Some(i) => crate::inode_protect::read_inode_key(i as *const c_void).unwrap_or(InodeKey { dev: 0, ino: 0 }),
            None => InodeKey { dev: 0, ino: 0 },
        };
        crate::inode_protect::emit_attempt(op, key);
    }
}

/// The window's generation when one is open in the kernel and the caller
/// is an outsider (not of the agent's family, not a member the window
/// lifts for): what the freeze judges; `None` otherwise.
#[inline(always)]
fn outsider_in_window() -> Option<u64> {
    let s = session();
    if s == 0 {
        return None;
    }
    let g = grant_now()?;
    if !tree_open(g, unsafe { bpf_ktime_get_boot_ns() }, s) {
        return None;
    }
    let generation = g.generation;
    if crate::task_kill::is_exempt_pid((bpf_get_current_pid_tgid() >> 32) as u32) {
        return None;
    }
    if member_now() == MEMBER_LIFT {
        return None;
    }
    Some(generation)
}

/// Lot 2.8g's second re-check (P1-B): the window's generation when one is
/// open in the kernel and the caller is a member it lifts for — whose
/// questions ([`FREEZE_ASK`]) the freeze answers unsigned; `None`
/// otherwise (an outsider, the agent's family, no window).
#[inline(always)]
fn member_in_window() -> Option<u64> {
    let s = session();
    if s == 0 {
        return None;
    }
    let g = grant_now()?;
    if !tree_open(g, unsafe { bpf_ktime_get_boot_ns() }, s) {
        return None;
    }
    if member_now() != MEMBER_LIFT {
        return None;
    }
    Some(g.generation)
}

/// Lot 2.8g's second re-check (P1-B, the class of the temporary renamed
/// into place): whether a lifted member's change `op` that puts the object
/// of `subject` (a scalar dentry) at `dest` — a rename or a link to `dest`,
/// or (`subject == dest`, `force`) a mode or an owner that makes it code
/// where it is — is refused: the freeze asked, unsigned, whether `dest` is
/// frozen for that object as it would be for an outsider, and whether
/// `subject`'s place holds every object; an object put from a place that
/// does not into one that is frozen goes to [`nn_tree_moved_in`] (a file
/// marked by its inode, or the change refused, signed). Each question one
/// of the freeze's global functions called from the hook, never nested:
/// the hook's stack chain is the outsider's.
#[inline(always)]
pub(crate) fn member_moves_in(op: u8, subject: u64, dest: u64, force: bool) -> bool {
    let ask = u64::from(op) | FREEZE_ASK;
    let moved = if subject == dest { 0 } else { subject };
    if !frozen_now(dest, ask, moved, u64::from(force)) {
        return false;
    }
    if frozen_now(subject, ask | FREEZE_PLACE, 0, 0) {
        return false;
    }
    opaque(nn_tree_moved_in(subject, dest, u64::from(op))) != 0
}

/// Lot 2.8g's second re-check (P1-B): the object `dentry` (a scalar) a
/// lifted member puts into the frozen code — moved or linked there, or
/// made code where it is — from a place that does not hold it
/// (`window_tree::moved_verdict`): a regular file is marked frozen
/// by its inode for the window ([`FROZEN_ALIASES`]: the window's generation
/// and the file's `i_generation` — a write, an attribute, an extended
/// attribute or a shared writable mapping through any other name of it is
/// refused to an outsider as through its frozen name, by the inode's own
/// rule); the rename refused, signed `FS_OP_FREEZE_MOVE`, when the file is
/// mapped shared and writable (`i_mmap_writable`: a store through such a
/// mapping reaches the code past every hook; unread, refused) or the mark
/// cannot be written (`window_tree::moved_refuses`). A writer holding a
/// descriptor of it is judged at each write by the descriptor's name
/// (`file_permission`), so the mark holds it too. 1 when refused. A
/// global function: one call per such move.
///
/// Lot 2.8g's third re-check: (N5) a moved object whose inode cannot be
/// read is refused as an unread mapping is — never put into the code
/// unmarked (the hooks ask it of a positive dentry only: the kernel
/// refuses a rename or a link of a name with no inode, and a setattr has
/// one, before their hooks); (N2) the refusal signed with what was
/// refused — the member's operation `op` (`FS_OP_RENAME`, `FS_OP_LINK`,
/// `FS_OP_SETATTR`) in the record's device word above the device
/// (`window_tree::freeze_move_word`), and the window's record of it
/// (`WINDOW_EVENT_MEMBER_REFUSED`) keyed by `dest` (a scalar dentry: the
/// object there, else its directory), whose frozen place the window ring's
/// namer names.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_moved_in(dentry: u64, dest: u64, op: u64) -> u64 {
    // SAFETY: the dentry and its inode are read through the helper only;
    // the map is this object's.
    unsafe {
        let d = dentry as *const u8;
        if d.is_null() {
            return 0;
        }
        let s = session();
        let Some(g) = grant_now() else {
            return 0;
        };
        if s == 0 || !tree_open(g, bpf_ktime_get_boot_ns(), s) {
            return 0;
        }
        let generation = g.generation;
        // N5: unread, a regular file (mode 0) with an unread mapping
        let inode = read_ptr(d.add(off!(DENTRY_D_INODE_OFFSET)));
        let (mode, mapped) = match inode {
            Some(i) => (inode_class(i).0, mapping_count(i)),
            None => (0, None),
        };
        let verdict = moved_verdict(mode, true, false, mapped);
        if verdict == MOVED_LET {
            return 0;
        }
        let key = match inode {
            Some(i) => crate::inode_protect::read_inode_key(i as *const c_void).unwrap_or(InodeKey { dev: 0, ino: 0 }),
            None => InodeKey { dev: 0, ino: 0 },
        };
        let mut marked = false;
        if verdict == MOVED_MARK && key.ino != 0 {
            if let Some(i) = inode {
                let igen = crate::bpf_defense::inode_generation(i);
                let value = [generation, mark_word(0, igen)];
                marked = FROZEN_ALIASES.insert(&key, &value, 0).is_ok();
            }
        }
        if !moved_refuses(verdict, marked) {
            return 0;
        }
        let op = op as u8;
        crate::inode_protect::emit_attempt(
            FS_OP_FREEZE_MOVE,
            InodeKey {
                dev: freeze_move_word(key.dev, op),
                ino: key.ino,
            },
        );
        // N2: the window's record, by the place the file was put
        let dd = dest as *const u8;
        let place = match read_ptr(dd.add(off!(DENTRY_D_INODE_OFFSET))) {
            Some(i) => Some(i),
            None => read_ptr(dd.add(off!(DENTRY_D_PARENT_OFFSET)))
                .and_then(|p| read_ptr(p.add(off!(DENTRY_D_INODE_OFFSET)))),
        };
        let pkey = match place {
            Some(i) => crate::inode_protect::read_inode_key(i as *const c_void).unwrap_or(InodeKey { dev: 0, ino: 0 }),
            None => InodeKey { dev: 0, ino: 0 },
        };
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        let start = process_start(bpf_get_current_task() as *const u8).unwrap_or(0);
        emit_window_event(
            WINDOW_EVENT_MEMBER_REFUSED,
            DENIAL_WINDOW_KEPT,
            op,
            generation,
            tgid,
            start,
            pkey.ino,
            pkey.dev as u32,
        );
        1
    }
}

/// The fix round of #654 (the stack chains): what [`nn_tree_frozen`] and
/// [`nn_tree_frozen_write`] answer — 0, nothing frozen; 1, refused
/// (signed); or a walk to run ([`nn_tree_frozen_walk`]): the window's
/// generation and the object's class, packed (`generation << 2 | 2 |
/// code`; a generation is far below 2^62).
#[inline(always)]
fn walk_request(generation: u64, code: bool) -> u64 {
    (generation << 2) | 2 | u64::from(code)
}

/// The fix round of #654: whether the change `operation` of `dentry` is
/// refused by the freeze — [`nn_tree_frozen`], then its walk when it asks
/// for one. Two global functions called one after the other, never nested:
/// each hook's stack chain holds one of them.
///
/// Lot 2.8g's third re-check (N1): the walk asks first whether the object
/// is a package manager's temporary of a frozen name ([`walk_body`]). This
/// answer's shape is the hooks' (an extra branch here let the compiler fold
/// a hook's `-EPERM` into a negation, an unbounded return 6.12's verifier
/// refuses for an LSM program: `xtask/tests/verifier_headroom.rs`).
#[inline(always)]
pub(crate) fn frozen_now(dentry: u64, operation: u64, subject: u64, force: u64) -> bool {
    let r = opaque(nn_tree_frozen(dentry, operation, subject, force));
    r == 1 || (r >= 2 && opaque(nn_tree_frozen_walk(dentry, operation, r)) != 0)
}

/// The fix round of #654: [`frozen_now`] for a write itself
/// ([`nn_tree_frozen_write`]).
///
/// Its walk runs in the hook itself, each level a call of the global step:
/// `file_permission`'s own frame is the largest, and a walk's global
/// between them would pass the 448-byte chain.
#[inline(always)]
pub(crate) fn frozen_write_now(dentry: u64) -> bool {
    let r = opaque(nn_tree_frozen_write(dentry));
    // SAFETY: the walk reads through the helper only.
    r == 1 || (r >= 2 && unsafe { walk_body(dentry, u64::from(FS_OP_WRITE), r) } != 0)
}

/// The fix round of #654 (P2-2): the freeze's walk from `dentry` (a scalar)
/// up its parents to its file system's root ([`FREEZE_WALK`] levels at
/// most), for the walk request `request` ([`walk_request`]: the window's
/// generation, the object's class): each directory's mark asked
/// ([`nn_tree_freeze_step`]); a walk that ends before the root (the bound,
/// an unreadable parent, a disconnected regular file, a pseudo file — a
/// memfd — aside) refuses code. 1 when refused, signed (`operation`). Each
/// level is one call of a global function, verified once: 5.15's verifier
/// walked 32 inlined levels past its million instructions.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_frozen_walk(dentry: u64, operation: u64, request: u64) -> u64 {
    // SAFETY: the walk reads through the helper only.
    unsafe { walk_body(dentry, operation, request) }
}

/// [`nn_tree_frozen_walk`]'s body: inline in a hook whose frame leaves no
/// room for one more global function's (`file_permission`).
#[inline(always)]
unsafe fn walk_body(dentry: u64, operation: u64, request: u64) -> u64 {
    // SAFETY: the dentries and inodes are read through the helper only.
    unsafe {
        let d0 = dentry as *const u8;
        if d0.is_null() || request & 2 == 0 {
            return 0;
        }
        // lot 2.8g's third re-check (N1): an outsider's object that is a
        // package manager's temporary of a frozen name ([`nn_tree_temp_frozen`],
        // a global function beside the steps) — refused at the first
        // level as the frozen name is ([`FREEZE_THROUGH`])
        let through = opaque(nn_tree_temp_frozen(dentry, operation, request)) != 0;
        let operation = if through { operation | FREEZE_THROUGH } else { operation };
        let generation = request >> 2;
        let code = request & 1 != 0;
        let op = operation as u8;
        let mut d = dentry;
        let mut level: u32 = 0;
        let mut inconclusive = true;
        let mut disconnected = false;
        while level < FREEZE_WALK {
            let r = opaque(nn_tree_freeze_step(d, generation, u64::from(level), u64::from(code), operation));
            if r == STEP_FROZEN {
                return 1;
            }
            if r == STEP_UNREAD {
                break;
            }
            if r == d {
                // its file system's root — or, for a regular file, a
                // disconnected dentry (`open_by_handle_at` of a cold inode),
                // a pseudo file aside (a memfd)
                inconclusive = level == 0 && disconnected_file(d0);
                // lot 2.8e: a pseudo file too — the inode's rule reads its
                // device (a memfd's internal mount holds no mark)
                disconnected = level == 0;
                break;
            }
            d = r;
            level += 1;
        }
        let ask = operation & FREEZE_ASK != 0;
        if freeze_refuses(false, inconclusive, code) {
            if ask {
                return 1;
            }
            let key0 = match read_ptr(d0.add(off!(DENTRY_D_INODE_OFFSET))) {
                Some(i) => crate::inode_protect::read_inode_key(i as *const c_void).unwrap_or(InodeKey { dev: 0, ino: 0 }),
                None => InodeKey { dev: 0, ino: 0 },
            };
            crate::inode_protect::emit_attempt(op, key0);
            return 1;
        }
        // Lot 2.8e (D5's alias model): no mark met — the inode's own rule,
        // for an object the walk could not place (its own parent: a
        // handle's dentry) or placed by one of several names (a hard link).
        // Lot 2.8g's second re-check: a member's question asks the places
        // only
        if ask {
            return 0;
        }
        if opaque(nn_tree_inode_rule(dentry, generation, operation, u64::from(disconnected))) != 0 {
            return 1;
        }
        0
    }
}

/// Lot 2.8e (D5's alias model, A3, A2): the inode's own rule, once the
/// freeze's walk from `dentry` (a scalar) met no mark of `generation`
/// (`window_tree::inode_rule_refuses`). The review of #685 (F3): a frozen
/// regular file the census found with other names ([`FROZEN_ALIASES`]: a
/// hard link made before the window, in a directory no mark covers) is
/// refused a change of its content or attributes by any name, signed with
/// the hook's `operation`; a root-owned regular file on a device that
/// holds the window's code ([`FROZEN_INODES`]' device mark) reached
/// through a handle (`disconnected`: the dentry is its own parent, named
/// "/": an `O_PATH` handle's reopen through `/proc/self/fd`, a
/// `linkat(AT_EMPTY_PATH)`, knfsd's cold handle) is refused a write, a
/// setattr, an extended attribute, a shared mapping and a new name, signed
/// `FS_OP_FREEZE_HANDLE` (`window_tree::inode_rule_signs`: an impairment —
/// no path tells which file it is). 1 when refused. A global function: one
/// call at the end of a walk.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_inode_rule(dentry: u64, generation: u64, operation: u64, disconnected: u64) -> u64 {
    // SAFETY: the dentry and its inode are read through the helper only;
    // the maps are this object's.
    unsafe {
        let d0 = dentry as *const u8;
        let op = operation as u8;
        let disc = disconnected != 0;
        // an operation the rule never judges (an unlink, a rename, a mount,
        // a link by a name …): nothing read
        if d0.is_null() || !inode_rule_judges(op, disc, true) {
            return 0;
        }
        let Some(inode) = read_ptr(d0.add(off!(DENTRY_D_INODE_OFFSET))) else {
            return 0;
        };
        let Some(key) = crate::inode_protect::read_inode_key(inode as *const c_void) else {
            return 0;
        };
        // lot 2.8g's fix round: the file's own inode only (a hard-linked
        // frozen file a package replaced frees its number for a new file)
        let av = FROZEN_ALIASES.get(&key);
        let igen = match av {
            Some(v) if v[1] & FROZEN_IGEN != 0 => crate::bpf_defense::inode_generation(inode),
            _ => None,
        };
        let alias = alias_frozen(av, generation, igen);
        let (mode, uid, _) = inode_class(inode);
        let marked = disc && device_frozen(FROZEN_INODES.get(&device_mark_key(key.dev)), generation);
        if !inode_rule_refuses(op, disc, alias, mode, uid, marked) {
            return 0;
        }
        let signed = inode_rule_signs(op, alias);
        crate::inode_protect::emit_attempt(signed, key);
        1
    }
}

/// Whether `d0`, its own parent, is a disconnected regular file — not a
/// pseudo file (a memfd, a SysV segment, a secret area).
#[inline(always)]
unsafe fn disconnected_file(d0: *const u8) -> bool {
    // SAFETY: the dentry and its inode are read through the helper only.
    unsafe {
        match read_ptr(d0.add(off!(DENTRY_D_INODE_OFFSET))) {
            Some(i) => {
                let (mode, _, magic) = inode_class(i);
                mode & S_IFMT_TREE == S_IFREG_TREE && !pseudo_file(magic)
            }
            None => false,
        }
    }
}

/// [`nn_tree_freeze_step`]'s answers besides a parent dentry (a kernel
/// address, never these): the object frozen at this level (signed), its
/// parent unread.
const STEP_FROZEN: u64 = 1;
const STEP_UNREAD: u64 = 0;

/// The fix round of #654 (P2-2): one level of the freeze's walk — whether
/// `dentry`'s inode (a scalar) carries a mark of `generation` that freezes
/// the object `level` directories below it (`code`: the object is
/// code-class; [`frozen_verdict`]): [`STEP_FROZEN`], the attempt `op`
/// signed; else its parent dentry ([`STEP_UNREAD`] when unreadable). A
/// global function: verified once, whatever the walk's depth.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_freeze_step(dentry: u64, generation: u64, level: u64, code: u64, op: u64) -> u64 {
    // SAFETY: the dentry and its inode are read through the helper only;
    // the map is this object's.
    unsafe {
        let d = dentry as *const u8;
        if d.is_null() {
            return STEP_UNREAD;
        }
        let level = (level & 0xff) as u32;
        if let Some(inode) = read_ptr(d.add(off!(DENTRY_D_INODE_OFFSET))) {
            if let Some(key) = crate::inode_protect::read_inode_key(inode as *const c_void) {
                let value = FROZEN_INODES.get(&key);
                // lot 2.8g's fix round: the inode the mark was written for
                if frozen_verdict(value, generation, level, code != 0) && mark_applies(value, inode) {
                    // lot 2.8g's second re-check: a member's question unsigned
                    if op & FREEZE_ASK == 0 {
                        let operation = op as u8;
                        crate::inode_protect::emit_attempt(operation, key);
                    }
                    return STEP_FROZEN;
                }
            }
        }
        let Some(p) = read_ptr(d.add(off!(DENTRY_D_PARENT_OFFSET))) else {
            return STEP_UNREAD;
        };
        // lot 2.8g's fix round: and its name in its directory — the object
        // a member put at a frozen name in the window (a file a package
        // replaced, a directory it made) is frozen as the name is, whatever
        // its inode (a file system's root, its own parent, has none); lot
        // 2.8g's third re-check (N1): an outsider's object that is a package
        // manager's temporary of a frozen name ([`nn_tree_temp_frozen`]'s
        // answer, [`FREEZE_THROUGH`]) as that name, at its own level
        // (the level's test on a register the compiler cannot reason
        // about: known 0 on one path, it specialised a second copy of the
        // name's check — the verifier's cost of every hook)
        let through = op & FREEZE_THROUGH != 0 && opaque(u64::from(level)) == 0;
        if p as u64 != dentry && (through || name_frozen_at(d, p, generation, level)) {
            if op & FREEZE_ASK == 0 {
                // lot 2.8i (the re-check of #688, P3-1): a name that does
                // not exist yet (a frozen name's, or its package manager's
                // temporary's, made, linked or renamed to) has no inode:
                // signed with its directory's key, as `name_frozen` signs a
                // frozen name's create — the record names the frozen name
                // (`window_names::dir_place_of`), never 0:0
                let key = match read_ptr(d.add(off!(DENTRY_D_INODE_OFFSET)))
                    .or_else(|| read_ptr(p.add(off!(DENTRY_D_INODE_OFFSET))))
                    .and_then(|i| crate::inode_protect::read_inode_key(i as *const c_void))
                {
                    Some(k) => k,
                    None => InodeKey { dev: 0, ino: 0 },
                };
                let operation = op as u8;
                crate::inode_protect::emit_attempt(operation, key);
            }
            return STEP_FROZEN;
        }
        p as u64
    }
}

/// Lot 2.8g's fix round: whether `dentry`'s name in its directory `parent`
/// (dentries) holds a mark of `generation` ([`FROZEN_NAMES`], for the
/// directory it was written for) that freezes the object `level`
/// directories below it ([`frozen_verdict`]: a frozen subtree's name at any
/// level, an object's own at level 0). Unsigned.
#[inline(always)]
fn name_frozen_at(dentry: *const u8, parent: *const u8, generation: u64, level: u32) -> bool {
    // SAFETY: the dentries and the inode are read through the helper only.
    unsafe {
        let Some(pinode) = read_ptr(parent.add(off!(DENTRY_D_INODE_OFFSET))) else {
            return false;
        };
        let Some(dir) = crate::inode_protect::read_inode_key(pinode as *const c_void) else {
            return false;
        };
        let Some(name) = read_ptr(dentry.add(off!(DENTRY_D_NAME_OFFSET) + off!(QSTR_NAME_OFFSET))) else {
            return false;
        };
        let mut key = FrozenName { dir, name: [0u64; 4] };
        if generated::bpf_probe_read_kernel_str(key.name.as_mut_ptr() as *mut c_void, 32, name as *const c_void) <= 0 {
            return false;
        }
        let value = FROZEN_NAMES.get(&key);
        frozen_verdict(value, generation, level, false) && mark_applies(value, pinode)
    }
}

/// Lot 2.8g's fix round (a mark dies with its inode): an ioctl that gives a
/// file a new `i_generation` (`common::window_tree::generation_ioctl`) by a
/// process outside the tree while a window per process tree is open —
/// refused on any file (`inode`, a scalar), signed `deny=ioctl`: the
/// freeze's marks are written for their inodes' generations, and a new
/// one would void the mark of a frozen directory, file or name's
/// directory. Nothing benign sets a generation. 1 when refused. A global
/// function: one grant lookup on a host with no tree window.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_generation_ioctl(inode: u64) -> u64 {
    // SAFETY: the inode is read through the helper only.
    unsafe {
        if outsider_in_window().is_none() {
            return 0;
        }
        let key = match crate::inode_protect::read_inode_key(inode as *const c_void) {
            Some(k) => k,
            None => InodeKey { dev: 0, ino: 0 },
        };
        crate::inode_protect::emit_attempt(FS_OP_IOCTL, key);
        1
    }
}

/// The fix round of #654 (decision 6): an outsider's `open_by_handle_at`
/// while a window per process tree is open — the open of `inode` (a
/// scalar) is refused at its `file_open`, read or write (a handle reaches
/// a file by no path: a disconnected dentry the freeze's walk cannot
/// place). Told by the call's number (`pt_regs.orig_ax`, x86_64 only:
/// elsewhere the walk's fail-closed rule stands alone). Signed as a write
/// (`write` not 0) or a read. 1 when refused. One grant lookup on a host
/// with no tree window.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_handle_open(inode: u64, write: u64) -> u64 {
    // SAFETY: the registers and the inode are read through the helper only.
    unsafe {
        if outsider_in_window().is_none() {
            return 0;
        }
        let Some(ax) = off_opt!(PT_REGS_ORIG_AX_OFFSET) else {
            return 0;
        };
        if ax > 0xff {
            return 0;
        }
        let regs = generated::bpf_task_pt_regs(generated::bpf_get_current_task_btf()) as *const u8;
        if regs.is_null() {
            return 0;
        }
        let Some(nr) = read_u64(regs.add(ax)) else {
            return 0;
        };
        if !is_handle_open(nr) {
            return 0;
        }
        // Lot 2.8c: a handle of a kernel object's file system (a pidfd's, a
        // namespace's) opens a kernel object, never a file of the system
        if kernel_object_fs(sb_magic(inode as *const u8)) {
            return 0;
        }
        // Lot 2.8f (F4): nor a cgroup's (a cgroup id: systemd's
        // `cg_cgroupid_open`), never code; the cgroup files of the agent's
        // units and of the members keep their refusals after this rule
        if northnarrow_common::window_tree::cgroup_fs(sb_magic(inode as *const u8)) {
            return 0;
        }
        let key = match crate::inode_protect::read_inode_key(inode as *const c_void) {
            Some(k) => k,
            None => InodeKey { dev: 0, ino: 0 },
        };
        if write != 0 {
            crate::inode_protect::emit_attempt(FS_OP_WRITE, key);
        } else {
            crate::inode_protect::emit_attempt(FS_OP_READ, key);
        }
        1
    }
}

/// Lot 2.3b (D5): a mount on or over a frozen object by an outsider while
/// a window is open — `sb_mount`'s target path (argument 1). Its own
/// program beside the mount guard's (whose stages are tail calls). The
/// fix round of #654 (P1-1): only where the members run — the target's
/// mount in PID 1's namespace, or propagating into it
/// (`mount_guard::tree_mount_reaches_members`); a unit's sandbox or a
/// container is never judged.
#[lsm(hook = "sb_mount")]
pub fn tree_frz_mount(ctx: LsmContext) -> i32 {
    // SAFETY: the path is read through the helper only.
    unsafe {
        // the review of #685 (F1): a change of propagation alone (`mount
        // --make-rslave /`: the first call of every fresh mount namespace —
        // a unit's sandbox, runc, `unshare -m`, `ip netns exec`) changes no
        // mount's root, place or children, nothing a member sees: let
        // through on every mark, in every namespace (`mount_guard::
        // regroups`, `path_mount`'s order)
        if northnarrow_common::mount_guard::regroups(raw_arg(&ctx, 3)) {
            return 0;
        }
        frozen_path(raw_arg(&ctx, 1))
    }
}

/// Lot 2.3b (D5): `move_mount`'s target (argument 1). Lot 2.8e (A1): and
/// the mount it moves away (argument 0, [`held_mount`]; the review of
/// #685: a detached tree — an `open_tree` clone — moved reveals nothing).
/// Its re-check (N1): and a move of `MOVE_MOUNT_SET_GROUP`'s shape
/// ([`regroup_refused`]).
#[lsm(hook = "move_mount")]
pub fn tree_frz_move(ctx: LsmContext) -> i32 {
    // SAFETY: as above.
    unsafe {
        // the re-check of #685 (N1): a regroup first — signed as what it is
        // (decisive), even from `/`, whose hold of a move is an impairment
        if regroup_refused(raw_arg(&ctx, 0), raw_arg(&ctx, 1)) {
            return -EPERM;
        }
        let from = raw_arg(&ctx, 0) as *const u8;
        if !from.is_null() {
            if let Some(mnt) = read_ptr(from.add(off!(PATH_MNT_OFFSET))) {
                if held_mount(mnt as u64, false, true) != 0 {
                    return -EPERM;
                }
            }
        }
        frozen_path(raw_arg(&ctx, 1))
    }
}

/// The re-check of #685 (N1): an outsider's `move_mount` while a window is
/// open whose shape is `MOVE_MOUNT_SET_GROUP`'s (`mount_guard::
/// tree_move_regroups`: the hook does not see the flag) and whose source or
/// target is in PID 1's namespace or propagates there — the regroup that
/// makes an unmount below the target propagate onto the source's peers (a
/// cover at a place below taken with no LSM call; nothing benign regroups
/// into the members' groups during an upgrade). Signed
/// `FS_OP_FREEZE_MOUNT` (the source's root), decisive.
#[inline(always)]
unsafe fn regroup_refused(from: u64, to: u64) -> bool {
    // SAFETY: the paths are read through the helpers only.
    unsafe {
        if outsider_in_window().is_none() {
            return false;
        }
        if opaque(crate::mount_guard::tree_move_regroups(from, to)) == 0 {
            return false;
        }
        if opaque(crate::mount_guard::tree_mount_reaches_members(from)) == 0
            && opaque(crate::mount_guard::tree_mount_reaches_members(to)) == 0
        {
            return false;
        }
        let f = from as *const u8;
        let key = match read_ptr(f.add(off!(PATH_DENTRY_OFFSET)))
            .and_then(|d| read_ptr(d.add(off!(DENTRY_D_INODE_OFFSET))))
            .and_then(|i| crate::inode_protect::read_inode_key(i as *const c_void))
        {
            Some(k) => k,
            None => InodeKey { dev: 0, ino: 0 },
        };
        crate::inode_protect::emit_attempt(FS_OP_FREEZE_MOUNT, key);
        true
    }
}

/// `MNT_DETACH` (include/linux/fs.h): a lazy unmount, its submounts with it.
const MNT_DETACH: u64 = 0x2;

/// Lot 2.8e (A1): `sb_umount(struct vfsmount *mnt, int flags)` — an
/// outsider's unmount of a mount that holds the frozen code
/// ([`held_mount`]; lazy or not, `flags`) while a window is open: what it
/// covers would show through (a copy bound over a hook directory before
/// the window, hiding a planted hook from the pre-grant check). Its own
/// program beside the mount guard's.
#[lsm(hook = "sb_umount")]
pub fn tree_frz_umount(ctx: LsmContext) -> i32 {
    // SAFETY: the mount is read through the helper only.
    unsafe {
        if held_mount(raw_arg(&ctx, 0), raw_arg(&ctx, 1) & MNT_DETACH != 0, false) != 0 {
            -EPERM
        } else {
            0
        }
    }
}

/// Lot 2.8e (A1): whether the mount `mnt` (a `struct vfsmount *`, a
/// scalar), unmounted (`lazy`: `MNT_DETACH`) or moved away (`moving`) by
/// the caller, holds the frozen code — an outsider while a window is open,
/// the mount's root carrying a subtree's or an object's own mark of the
/// window (`stat` followed the mount at the grant: a cover's root is what
/// was marked; every ancestor of a frozen subtree or hook directory is
/// marked, `/etc`, `/var`, `/run` included), and the mount in PID 1's
/// namespace or propagating there (`mount_guard::tree_umount_reaches_members`).
/// The review of #685 (`window_tree::held_verdict`): a detached tree moved
/// is not held; `/`'s hold alone (a copy of the root, a second mount of the
/// root device) only for a lazy unmount, and (its re-check, N1) the move of
/// an attached one. A prefix's
/// code mark alone (`/boot`, `/opt`: an automount's expiry) holds nothing.
/// Its re-check (N1): an unmount is judged by what it takes, too
/// (`mount_guard::tree_umount_frozen`: a mount of `FROZEN_MOUNTS` — itself,
/// one the kernel's propagation by place takes, one below a lazy unmount),
/// wherever it is and whatever its root. Signed as `window_tree::
/// frozen_umount_sign` decides (N5: `/`'s hold alone an impairment,
/// `FS_OP_FREEZE_HOLD`; what takes a mount that holds the frozen code
/// `FS_OP_FREEZE_MOUNT`), the root's key; the sign returned (0: let
/// through).
#[inline(always)]
unsafe fn held_mount(mnt: u64, lazy: bool, moving: bool) -> u8 {
    // SAFETY: the mount, its root and the root's inode are read through
    // the helper only; the maps are this object's.
    unsafe {
        let m = mnt as *const u8;
        if m.is_null() {
            return 0;
        }
        let Some(generation) = outsider_in_window() else {
            return 0;
        };
        // the root's key (unread: none, and no mark — what the unmount
        // takes is judged all the same)
        let rinode = read_ptr(m.add(off!(VFSMOUNT_MNT_ROOT_OFFSET))).and_then(|r| read_ptr(r.add(off!(DENTRY_D_INODE_OFFSET))));
        let key = match rinode.and_then(|i| crate::inode_protect::read_inode_key(i as *const c_void)) {
            Some(k) => k,
            None => InodeKey { dev: 0, ino: 0 },
        };
        // lot 2.8g's fix round: a mark of the root's own inode only
        let value = match (FROZEN_INODES.get(&key), rinode) {
            (Some(v), Some(i)) if mark_applies(Some(v), i) => Some(v),
            (Some(v), None) => Some(v),
            _ => None,
        };
        let mut root = 0u8;
        // something of the window's on its root: its shape and reach read
        if held_verdict(value, generation, true, false, false) {
            let detached = moving && opaque(crate::mount_guard::tree_mount_detached(mnt)) != 0;
            if held_verdict(value, generation, lazy, moving, detached)
                && opaque(crate::mount_guard::tree_umount_reaches_members(mnt)) != 0
            {
                root = held_sign(value);
            }
        }
        let sign = if moving {
            root
        } else {
            frozen_umount_sign(
                root,
                opaque(crate::mount_guard::tree_umount_frozen(mnt, generation, lazy as u64)),
            )
        };
        if sign != 0 {
            crate::inode_protect::emit_attempt(sign, key);
        }
        sign
    }
}

/// The review of #685 (F2): the census of the frozen code. While a tree
/// grant is pending, the agent's thread named in [`FROZEN_CENSUS`] `stat`s
/// every frozen regular file; each of its `stat`s that reads one
/// (`window_tree::census_counts`, by the region the agent's walk is in) is
/// counted, and the file's own count of the shared mappings of a
/// descriptor opened for writing (`address_space.i_mmap_writable`, kept by
/// the kernel at every map, unmap, fork and exit — no process list read
/// twice) read: above 0, a process can store into the frozen code's pages
/// past every hook, and the grant is refused. Any other thread, or no
/// census: nothing read. Never refuses.
#[lsm(hook = "inode_getattr")]
pub fn tree_census(ctx: LsmContext) -> i32 {
    // SAFETY: the path, its dentry and its inode are read through the
    // helper only; the slot is this object's.
    unsafe { census(raw_arg(&ctx, 0)) };
    0
}

/// [`tree_census`]'s body: the region is the thread's (one walks the
/// subtrees, the other the prefixes), its counts in that region's block.
#[inline(always)]
unsafe fn census(path: u64) {
    // SAFETY: as above; a block is written by its own thread alone (a
    // thread runs one system call at a time).
    unsafe {
        let Some(slot) = FROZEN_CENSUS.get_ptr_mut(0) else {
            return;
        };
        let words = slot as *mut u64;
        let me = bpf_get_current_pid_tgid() & 0xffff_ffff;
        let sub = *words.add(CENSUS_TID_SUBTREE as usize);
        let code = *words.add(CENSUS_TID_CODE as usize);
        let region = if sub != 0 && sub == me {
            CENSUS_SUBTREE
        } else if code != 0 && code == me {
            CENSUS_CODE
        } else {
            return;
        };
        let p = path as *const u8;
        if p.is_null() {
            return;
        }
        let Some(dentry) = read_ptr(p.add(off!(PATH_DENTRY_OFFSET))) else {
            return;
        };
        let Some(inode) = read_ptr(dentry.add(off!(DENTRY_D_INODE_OFFSET))) else {
            return;
        };
        // the review's adversarial pass (B5): the census's own file, its
        // count written as read, not counted
        let canary = *words.add(CENSUS_CANARY as usize + 1);
        if canary != 0 {
            if let Some(key) = crate::inode_protect::read_inode_key(inode as *const c_void) {
                if key.ino == canary && key.dev == *words.add(CENSUS_CANARY as usize) {
                    *words.add(CENSUS_CANARY_READ as usize) = canary_word(mapping_count(inode));
                    return;
                }
            }
        }
        let (mode, uid, _) = inode_class(inode);
        let named = region == CENSUS_CODE && opaque(nn_tree_name_is_code(dentry as u64)) != 0;
        if !census_counts(region, mode, uid, named) {
            return;
        }
        let b = &mut *(words.add(census_block(region)) as *mut [u64; CENSUS_BLOCK_WORDS as usize]);
        b[CENSUS_SEEN as usize] += 1;
        let Some(count) = mapping_count(inode) else {
            b[CENSUS_UNREAD as usize] += 1;
            return;
        };
        if count as i32 <= 0 {
            return;
        }
        let n = b[CENSUS_HITS as usize];
        b[CENSUS_HITS as usize] = n + 1;
        let Some(key) = crate::inode_protect::read_inode_key(inode as *const c_void) else {
            return;
        };
        // each key's two words at a constant place (no index the verifier
        // must bound); `CENSUS_HIT_KEYS` of them
        const H: usize = CENSUS_HIT as usize;
        match n {
            0 => (b[H], b[H + 1]) = (key.dev, key.ino),
            1 => (b[H + 2], b[H + 3]) = (key.dev, key.ino),
            2 => (b[H + 4], b[H + 5]) = (key.dev, key.ino),
            3 => (b[H + 6], b[H + 7]) = (key.dev, key.ino),
            _ => {}
        }
    }
}

/// The inode's (a scalar) count of the shared mappings of a descriptor
/// opened for writing (`address_space.i_mmap_writable`, an `atomic_t`:
/// above 0 such mappings, below 0 a write denied — a sealed memfd);
/// `None` with its offset unknown or the inode unread.
#[inline(always)]
unsafe fn mapping_count(inode: *const u8) -> Option<u32> {
    // SAFETY: read through the helper only.
    unsafe {
        match crate::btf_offsets::rt_armed(crate::btf_offsets::slot::INODE_I_MMAP_WRITABLE_OFFSET) {
            Some(off) => read_u32(inode.add(off & 0xffff)),
            None => None,
        }
    }
}

/// The mount freeze of a `struct path *` (`path`, a scalar): its dentry.
#[inline(always)]
unsafe fn frozen_path(path: u64) -> i32 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let p = path as *const u8;
        if p.is_null() {
            return 0;
        }
        // nothing to judge with no window open (the common case): before the walk
        let s = session();
        let Some(g) = grant_now() else {
            return 0;
        };
        if s == 0 || !tree_open(g, bpf_ktime_get_boot_ns(), s) {
            return 0;
        }
        if opaque(crate::mount_guard::tree_mount_reaches_members(path)) == 0 {
            return 0;
        }
        let Some(dentry) = read_ptr(p.add(off!(PATH_DENTRY_OFFSET))) else {
            return 0;
        };
        if frozen_now(dentry as u64, u64::from(FS_OP_FREEZE_MOUNT), 0, 0) {
            return -EPERM;
        }
        // Lot 2.8e (F3): a mount on a stack — the mount points beneath its
        // top judged too (a mount a member made over a frozen object, an
        // object kernel or pseudo file bound there): the frozen object at
        // the bottom is what changes view
        let mut depth: u32 = 0;
        while depth < MOUNT_STACK {
            let below = opaque(crate::mount_guard::tree_mount_beneath(path, u64::from(depth)));
            if below == 0 {
                break;
            }
            if frozen_now(below, u64::from(FS_OP_FREEZE_MOUNT), 0, 0) {
                return -EPERM;
            }
            depth += 1;
        }
        0
    }
}

/// Lot 2.8e (F3): how many mounts stacked at one point the mount freeze
/// looks beneath (`common::mount_guard::MAX_STACK`'s).
const MOUNT_STACK: u32 = northnarrow_common::mount_guard::MAX_STACK;

// ── lot 2.3b: the single-use leases (the design's section 2) ────────────

/// Lot 2.3b: whether PID 1's removal of the entry `dentry` (a scalar) of
/// the directory `dir` (a scalar inode) is let through by a lease: the
/// directory one of our units' enablement links' (`INODE_EXT`'s
/// `INODE_EXT_UNIT_LINKS`), the entry named after one of our units, and a
/// lease of the window in force for that very directory, name and removal,
/// unused and before its deadline (`WindowLease::usable_for`). The lease is
/// consumed (a plain store: only PID 1 uses a lease, from its one manager
/// thread) and its use signed (PID-1-lease class, with the member that
/// armed it). 1 when let through. A global function.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_lease(dir: u64, dentry: u64) -> u64 {
    // SAFETY: the directory, the entry and its name are read through the
    // helper only; the maps are this object's.
    unsafe {
        let caller = (bpf_get_current_pid_tgid() >> 32) as u32;
        if caller != 1 || dir == 0 || dentry == 0 {
            return 0;
        }
        let s = session();
        let Some(g) = grant_now() else {
            return 0;
        };
        let now = bpf_ktime_get_boot_ns();
        if !tree_open(g, now, s) {
            return 0;
        }
        let Some(key) = crate::inode_protect::read_inode_key(dir as *const c_void) else {
            return 0;
        };
        let ext = crate::inode_protect::INODE_EXT.get(&key).copied();
        let Some(name) = read_ptr((dentry as *const u8).add(off!(DENTRY_D_NAME_OFFSET) + off!(QSTR_NAME_OFFSET))) else {
            return 0;
        };
        let mut w = [0u64; 4];
        if generated::bpf_probe_read_kernel_str(w.as_mut_ptr() as *mut c_void, 32, name as *const c_void) <= 0 {
            return 0;
        }
        let Some(hash) = lease_applies(caller, ext, &w) else {
            return 0;
        };
        let mut i: u32 = 0;
        while i < WINDOW_LEASES_MAX {
            if let Some(l) = WINDOW_LEASES.get_ptr_mut(i) {
                if (*l).usable_for(g, key, hash, LEASE_REMOVE, now, s) {
                    (*l).used = 1;
                    let start = process_start(bpf_get_current_task() as *const u8).unwrap_or(0);
                    record(
                        WINDOW_EVENT_LEASE_USED,
                        DENIAL_WINDOW_PID1_LEASE,
                        0,
                        g.generation,
                        caller,
                        start,
                        (u64::from((*l).member_tgid) << 32) | u64::from(i),
                    );
                    return 1;
                }
            }
            i += 1;
        }
        0
    }
}

/// Whether the process `tgid` (its leader `task`'s start) holds an entry of
/// generation `generation`.
#[inline(always)]
unsafe fn holds_entry(tgid: u32, task: *const u8, generation: u64) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        match TREE_MEMBERS.get(&tgid) {
            Some(m) if m.generation == generation => {
                matches!(process_start(task), Some(st) if entry_is_process(m, st))
            }
            _ => false,
        }
    }
}

/// The fork span's half of the guards (`window_tree::in_tree_span`):
/// `target` (thread group `ttgid`) is a member's child that has no entry
/// yet ([`TREE_PENDING`] of generation `generation`), a task still in
/// `TASK_NEW` (it has not run), or — `parents` — a child of a member (its
/// `real_parent`'s process holds an entry of the window).
#[inline(always)]
unsafe fn target_in_span(target: *const u8, generation: u64, parents: bool) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let pending = matches!(TREE_PENDING.get(&(target as u64)), Some(v) if *v == generation);
        let state = match off_opt!(TASK_STRUCT_STATE_OFFSET) {
            Some(o) => read_u32(target.add(o)),
            None => None,
        };
        let parent_member = parents
            && match read_ptr(target.add(off!(TASK_STRUCT_REAL_PARENT_OFFSET))) {
                Some(p) => match read_u32(p.add(off!(TASK_STRUCT_TGID_OFFSET))) {
                    Some(ptgid) => holds_entry(ptgid, p, generation),
                    None => false,
                },
                None => false,
            };
        in_tree_span(pending, state, parent_member)
    }
}

/// Whether `target` (a `task_struct`) is in the open window's tree — a
/// member ([`TREE_MEMBERS`], its own process), or in the fork span
/// ([`target_in_span`]) — and the calling process is outside the tree and
/// outside the agent's family: the members' protection (D7). The caller is
/// judged by the lift test ([`member_now`]: a traced or filtered member is
/// an outsider, and leaves the tree). 1 when the access or the signal must
/// be refused. A global function: `task_kill`, the ptrace guard, the
/// limits' and the cgroup move's guards ask it.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_target_guarded(target: u64) -> u64 {
    // SAFETY: as above.
    unsafe {
        let target = target as *const u8;
        if target.is_null() {
            return 0;
        }
        let Some(g) = grant_now() else {
            return 0;
        };
        let s = session();
        if !tree_open(&g, bpf_ktime_get_boot_ns(), s) {
            return 0;
        }
        let Some(ttgid) = read_u32(target.add(off!(TASK_STRUCT_TGID_OFFSET))) else {
            return 0;
        };
        let caller = (bpf_get_current_pid_tgid() >> 32) as u32;
        if caller == ttgid || crate::task_kill::is_exempt_pid(caller) {
            return 0;
        }
        let generation = g.generation;
        if !holds_entry(ttgid, target, generation) && !target_in_span(target, generation, true) {
            return 0;
        }
        u64::from(member_now() != MEMBER_LIFT)
    }
}

/// Whether `target` (a `task_struct`) is a member of the open window, its
/// own process (no caller is asked): a signal through a file's owner has no
/// sender to tell an outsider by, so while the window is open such a signal
/// to a member is refused whoever raised it (D7; `crate::sigio_guard`). 1
/// when it is. A global function.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_member_target(target: u64) -> u64 {
    // SAFETY: as above.
    unsafe {
        let target = target as *const u8;
        if target.is_null() {
            return 0;
        }
        let Some(ttgid) = read_u32(target.add(off!(TASK_STRUCT_TGID_OFFSET))) else {
            return 0;
        };
        let s = session();
        let Some(g) = grant_now() else {
            return 0;
        };
        if !tree_open(&g, bpf_ktime_get_boot_ns(), s) {
            return 0;
        }
        u64::from(holds_entry(ttgid, target, g.generation) || target_in_span(target, g.generation, false))
    }
}

// ── the members ─────────────────────────────────────────────────────────

/// `task_alloc(struct task_struct *task, unsigned long clone_flags)`, in
/// the forking process, before the child is in the pid hash: a member's
/// new process is a member from here on, by its `task_struct`
/// ([`TREE_PENDING`]), guarded before it can be named; [`tree_fork`]
/// confirms it. A thread joins nothing (its process's entry is its own).
#[lsm(hook = "task_alloc")]
pub fn tree_task_alloc(ctx: LsmContext) -> i32 {
    unsafe {
        let ptgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&ptgid).is_none() {
            return 0;
        }
        let _ = nn_tree_pending(raw_arg(&ctx, 0), raw_arg(&ctx, 1));
    }
    0
}

/// [`tree_task_alloc`]'s write, a global function: the child `child` (a
/// scalar `task_struct` pointer) of a member the window lifts for, unless
/// `clone_flags` makes it a thread. Always 0.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_pending(child: u64, clone_flags: u64) -> u64 {
    if child == 0 || clone_flags & CLONE_THREAD != 0 {
        return 0;
    }
    if nn_tree_member_now() != MEMBER_LIFT {
        return 0;
    }
    if let Some(g) = grant_now() {
        // full: the TASK_NEW and parent guards still hold the span
        let _ = TREE_PENDING.insert(&child, &g.generation, 0);
    }
    0
}

/// `sched_process_fork(struct task_struct *parent, struct task_struct
/// *child)`, in the forking process: a member's new process joins the
/// tree. A thread joins nothing (it shares its process's entry). A full map
/// leaves the child outside, signed (`EVICT_FULL`).
#[btf_tracepoint(function = "sched_process_fork")]
pub fn tree_fork(ctx: BtfTracePointContext) -> i32 {
    unsafe { try_fork(&ctx) };
    0
}

#[inline(always)]
unsafe fn try_fork(ctx: &BtfTracePointContext) {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let ptgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&ptgid).is_none() {
            return;
        }
        let child = ctx.arg::<*const c_void>(1) as *const u8;
        if child.is_null() {
            return;
        }
        // the span ends here: the entry below, or no membership
        let _ = TREE_PENDING.remove(&(child as u64));
        let v = nn_tree_member_now();
        if v != MEMBER_LIFT {
            return;
        }
        let Some(ctgid) = read_u32(child.add(off!(TASK_STRUCT_TGID_OFFSET))) else {
            return;
        };
        if !child_joins(v, ctgid, ptgid) {
            return;
        }
        let Some(g) = grant_now() else {
            return;
        };
        // the child leads its new thread group: its own start
        let Some(o) = off_opt!(TASK_STRUCT_START_BOOTTIME_OFFSET) else {
            return;
        };
        let Some(cs) = read_u64(child.add(o)) else {
            return;
        };
        let entry = TreeMember {
            start_ticks: start_ticks(cs),
            generation: g.generation,
            flags: 0,
            _pad: 0,
        };
        if TREE_MEMBERS.insert(&ctgid, &entry, 0).is_err() {
            record(
                WINDOW_EVENT_EVICTION,
                DENIAL_WINDOW_OUTSIDER,
                0,
                g.generation,
                ctgid,
                entry.start_ticks,
                EVICT_FULL,
            );
        }
    }
}

/// The entry of `tgid` goes when it is `task`'s own process's; the root's
/// end closes the window.
#[inline(always)]
unsafe fn forget(tgid: u32, task: *const u8) {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let Some(m) = TREE_MEMBERS.get(&tgid) else {
            return;
        };
        let Some(start) = process_start(task) else {
            return;
        };
        if !entry_is_process(&m, start) {
            return;
        }
        let _ = TREE_MEMBERS.remove(&tgid);
        if let Some(g) = grant_now() {
            if m.generation == g.generation && is_root(&g, tgid, start) && !closed(g.nonce, g.generation) {
                close(&g, CLOSE_ROOT_EXIT, tgid, start);
            }
        }
    }
}

/// `sched_process_exit(struct task_struct *p)`: the entry leaves with its
/// thread group (the last thread's exit: `signal->live` is 0 by then). A
/// thread's mapping intent leaves with the thread itself (the second
/// re-check of #685, R1: `TREE_MMAP_INTENT` is the thread's own storage,
/// freed with it; never a reused id's).
#[btf_tracepoint(function = "sched_process_exit")]
pub fn tree_exit(_ctx: BtfTracePointContext) -> i32 {
    unsafe {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&tgid).is_none() {
            return 0;
        }
        let task = bpf_get_current_task() as *const u8;
        let (Some(o_sig), Some(o_live)) = (off_opt!(TASK_STRUCT_SIGNAL_OFFSET), off_opt!(SIGNAL_STRUCT_LIVE_OFFSET)) else {
            return 0;
        };
        let Some(sig) = read_ptr(task.add(o_sig)) else {
            return 0;
        };
        if read_u32(sig.add(o_live)) != Some(0) {
            return 0;
        }
        forget(tgid, task);
    }
    0
}

/// `task_free(struct task_struct *task)`: the leader's free removes what
/// the exit left (an entry never outlives its process).
#[lsm(hook = "task_free")]
pub fn tree_task_free(ctx: LsmContext) -> i32 {
    unsafe {
        let task = ctx.arg::<*const c_void>(0) as *const u8;
        if task.is_null() {
            return 0;
        }
        // the third re-check of #685 (NEW-1): a task freed with an intent's
        // reservation (its value the kernel frees right after this hook: a
        // call whose end could not delete it) gives it back
        if TREE_MMAP_LIVE.get(&(task as u64)).is_some() {
            let _ = TREE_MMAP_LIVE.remove(&(task as u64));
        }
        // lot 2.8i (R-1): and its place in the users' share
        if TREE_MMAP_LIVE_USER.get(&(task as u64)).is_some() {
            let _ = TREE_MMAP_LIVE_USER.remove(&(task as u64));
        }
        // a fork that failed after `task_alloc` (or a task freed before its
        // confirmation): its span goes, while a tree grant is armed
        if matches!(grant_now(), Some(g) if g.generation != 0) {
            let _ = TREE_PENDING.remove(&(task as u64));
        }
        let Some(tgid) = read_u32(task.add(off!(TASK_STRUCT_TGID_OFFSET))) else {
            return 0;
        };
        if TREE_MEMBERS.get(&tgid).is_none() {
            return 0;
        }
        match read_ptr(task.add(off!(TASK_STRUCT_GROUP_LEADER_OFFSET))) {
            Some(l) if l == task => forget(tgid, task),
            _ => {}
        }
    }
    0
}

// ── the exec and mapping rule ───────────────────────────────────────────

/// The mode of `file`'s directory (`f_path.dentry->d_parent->d_inode`).
#[inline(always)]
unsafe fn dir_mode(file: *const u8) -> Option<u32> {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let dentry = read_ptr(file.add(off!(FILE_F_PATH_OFFSET) + off!(PATH_DENTRY_OFFSET)))?;
        let parent = read_ptr(dentry.add(off!(DENTRY_D_PARENT_OFFSET)))?;
        let inode = read_ptr(parent.add(off!(DENTRY_D_INODE_OFFSET)))?;
        bpf_probe_read_kernel::<u16>(inode.add(off!(INODE_I_MODE_OFFSET)) as *const u16)
            .ok()
            .map(u32::from)
    }
}

/// The exec and mapping rule on `file` (a scalar pointer; 0: anonymous
/// memory) for the calling process, when it is a member the window lifts
/// for: a file that fails it evicts the member (`reason`: `EVICT_EXEC` or
/// `EVICT_MAP`), signed with the verdict. Always 0. A global function.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_judge_file(file: u64, reason: u64) -> u64 {
    // SAFETY: the file and what it points to are read through the helper.
    unsafe {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&tgid).is_none() {
            return 0;
        }
        if nn_tree_member_now() != MEMBER_LIFT {
            return 0;
        }
        let code = if file == 0 {
            CODE_ANONYMOUS
        } else {
            let file = file as *const u8;
            match read_ptr(file.add(off!(FILE_F_INODE_OFFSET))) {
                Some(inode) => match crate::role_maps::code_facts(file, inode) {
                    Some(f) => exec_verdict(&f, dir_mode(file)),
                    None => CODE_UNSAFE_DIR,
                },
                None => CODE_UNSAFE_DIR,
            }
        };
        if code == northnarrow_common::exec_marks::CODE_TRUSTED {
            return 0;
        }
        nn_tree_evict_current(reason, u64::from(code))
    }
}

/// Argument `i` of an LSM hook as a scalar (read through the helper: a
/// global function refuses the hook's typed pointer, "R1 is not a scalar",
/// on 5.15 to 7.0). Shared with the hooks that ask the tree's global
/// functions (`task_kill`, `sigio_guard`, `inode_protect`).
#[inline(always)]
pub(crate) unsafe fn raw_arg(ctx: &LsmContext, i: usize) -> u64 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let args = aya_ebpf::EbpfContext::as_ptr(ctx) as *const u64;
        let mut v = 0u64;
        let _ = generated::bpf_probe_read_kernel(&mut v as *mut u64 as *mut c_void, 8, args.add(i) as *const c_void);
        v
    }
}

/// `bprm_check_security(struct linux_binprm *bprm)`: each pass of an exec
/// — a `#!` script's own file, its interpreter, a `binfmt_misc` handler —
/// judged for a member.
#[lsm(hook = "bprm_check_security")]
pub fn tree_bprm_check(ctx: LsmContext) -> i32 {
    unsafe { judge_bprm(&ctx) };
    0
}

/// `bprm_committed_creds(const struct linux_binprm *bprm)`: the final file,
/// past the exec's point of no return.
#[lsm(hook = "bprm_committed_creds")]
pub fn tree_bprm_commit(ctx: LsmContext) -> i32 {
    unsafe { judge_bprm(&ctx) };
    0
}

#[inline(always)]
unsafe fn judge_bprm(ctx: &LsmContext) {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&tgid).is_none() {
            return;
        }
        let bprm = raw_arg(ctx, 0) as *const u8;
        if bprm.is_null() {
            return;
        }
        let file = match read_ptr(bprm.add(off!(LINUX_BINPRM_FILE_OFFSET))) {
            Some(f) => f as u64,
            // no file to judge: fail closed (an anonymous verdict)
            None => 0,
        };
        let _ = nn_tree_judge_file(file, EVICT_EXEC);
    }
}

/// `sched_process_exec`: the new environment of a member's exec, laid out
/// in the new image by now, before its first instruction. A dangerous
/// variable, or an environment the bounded read cannot cover, evicts it.
#[btf_tracepoint(function = "sched_process_exec")]
pub fn tree_exec_env(_ctx: BtfTracePointContext) -> i32 {
    unsafe {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&tgid).is_none() {
            return 0;
        }
        let _ = nn_tree_env();
    }
    0
}

/// [`tree_exec_env`]'s scan, a global function. Always 0.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_env() -> u64 {
    // SAFETY: the environment is read through the user-memory helpers into
    // this program's stack and scratch only.
    unsafe {
        if nn_tree_member_now() != MEMBER_LIFT {
            return 0;
        }
        let task = bpf_get_current_task() as *const u8;
        if env_clean(task) {
            return 0;
        }
        nn_tree_evict_current(EVICT_ENV, 0)
    }
}

/// Whether `task`'s environment (`mm->env_start` to `env_end`) is read
/// whole within the bounds and holds no dangerous variable.
#[inline(always)]
unsafe fn env_clean(task: *const u8) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let (Some(os), Some(oe)) = (off_opt!(MM_STRUCT_ENV_START_OFFSET), off_opt!(MM_STRUCT_ENV_END_OFFSET)) else {
            return false;
        };
        let Some(mm) = read_ptr(task.add(off!(TASK_STRUCT_MM_OFFSET))) else {
            return false;
        };
        let (Some(start), Some(end)) = (read_u64(mm.add(os)), read_u64(mm.add(oe))) else {
            return false;
        };
        if end < start || end - start > ENV_MAX_BYTES {
            return false;
        }
        let Some(scratch) = TREE_ENV_SCRATCH.get_ptr_mut(0) else {
            return false;
        };
        let mut p = start;
        let mut vars = 0u32;
        while vars <= ENV_MAX_VARS {
            if p >= end {
                return true;
            }
            let mut head = [0u64; 3];
            let n = generated::bpf_probe_read_user_str(
                head.as_mut_ptr() as *mut c_void,
                ENV_HEAD as u32,
                p as *const c_void,
            );
            if n <= 0 {
                return false;
            }
            let len = if n as usize == ENV_HEAD {
                generated::bpf_probe_read_user_str(scratch as *mut c_void, ENV_VAR_MAX, p as *const c_void)
            } else {
                n
            };
            if len <= 0 || len as u32 >= ENV_VAR_MAX {
                return false;
            }
            if env_head_dangerous(&head) {
                return false;
            }
            p += len as u64;
            vars += 1;
        }
        false
    }
}

/// The re-check of #685 (N2): the number of the system call the current
/// thread is in (`pt_regs.orig_ax`, x86_64 only:
/// `window_tree::MMAP_INTENT_NR_UNKNOWN` elsewhere, or unread).
#[inline(always)]
unsafe fn syscall_nr() -> u64 {
    // SAFETY: the registers are read through the helper only.
    unsafe {
        let Some(ax) = off_opt!(PT_REGS_ORIG_AX_OFFSET) else {
            return MMAP_INTENT_NR_UNKNOWN;
        };
        if ax > 0xff {
            return MMAP_INTENT_NR_UNKNOWN;
        }
        let regs = generated::bpf_task_pt_regs(generated::bpf_get_current_task_btf()) as *const u8;
        if regs.is_null() {
            return MMAP_INTENT_NR_UNKNOWN;
        }
        read_u64(regs.add(ax)).unwrap_or(MMAP_INTENT_NR_UNKNOWN)
    }
}

/// The inode key of a `struct file *` (a scalar) by its path's dentry;
/// unread: (0, 0).
#[inline(always)]
unsafe fn file_key(file: u64) -> InodeKey {
    // SAFETY: the file, its dentry and inode are read through the helper
    // only.
    unsafe {
        let f = file as *const u8;
        match read_ptr(f.add(off!(FILE_F_PATH_OFFSET) + off!(PATH_DENTRY_OFFSET)))
            .and_then(|d| read_ptr(d.add(off!(DENTRY_D_INODE_OFFSET))))
            .and_then(|i| crate::inode_protect::read_inode_key(i as *const c_void))
        {
            Some(k) => k,
            None => InodeKey { dev: 0, ino: 0 },
        }
    }
}

/// The second re-check of #685 (R1): a shared writable mapping whose intent
/// the kernel could not record (`TREE_MMAP_INTENT` not made: memory; its
/// third re-check, NEW-1: or not reserved — the cap of live intents
/// reached, or, its fourth re-check (P3-1), the reservation refused with
/// another errno) — refused, signed, when the freeze judges the caller now
/// (an outsider in a window, pending or open: [`outsider_in_window`]);
/// otherwise counted (`TREE_MMAP_LOST`, and apart the losses past the cap
/// and those refused with another errno, that errno kept) and let through,
/// and the next window's grant is refused, named — for any process but the
/// agent's family, which the freeze never judges. `rc`: [`intent_record`]'s
/// answer. Counted before the window is read again: a grant made pending in
/// between either reads the count once its census has run (the agent's
/// read comes after its census, milliseconds later), or this call sees the
/// grant and is refused.
#[inline(always)]
fn intent_unrecorded_refuses(rc: i64) -> bool {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let family = crate::task_kill::is_exempt_pid(tgid);
    let mut v = intent_unrecorded(family, outsider_in_window().is_some());
    if v == INTENT_UNRECORDED_COUNT {
        if let Some(p) = TREE_MMAP_LOST.get_ptr_mut(MMAP_LOST_COUNT) {
            // SAFETY: this CPU's slot, increments only (an increment an
            // interleaved run loses still moves the count)
            unsafe { *p += 1 };
        }
        let cause = lost_cause(rc);
        if cause == LOST_CAUSE_CAP {
            if let Some(p) = TREE_MMAP_LOST.get_ptr_mut(MMAP_LOST_CAP) {
                // SAFETY: as above
                unsafe { *p += 1 };
            }
        }
        if cause == LOST_CAUSE_ERR {
            if let Some(p) = TREE_MMAP_LOST.get_ptr_mut(MMAP_LOST_ERR) {
                // SAFETY: as above
                unsafe { *p += 1 };
            }
            if let Some(p) = TREE_MMAP_LOST.get_ptr_mut(MMAP_LOST_ERRNO) {
                // SAFETY: this CPU's slot: the last errno seen on it
                unsafe { *p = rc.unsigned_abs() };
            }
        }
        v = intent_unrecorded(family, outsider_in_window().is_some());
    }
    v == INTENT_UNRECORDED_REFUSE
}

/// The third re-check of #685 (NEW-1): the thread's intent recorded for
/// `mmap_addr` — under the cap of live intents first (its task reserved in
/// `TREE_MMAP_LIVE`: made now, or already the thread's), then in its own
/// value. `None`: recorded; `Some(rc)`: not — the reservation refused (the
/// kernel's errno: `-E2BIG` past the cap, its fourth re-check (P3-1): or
/// another one), or `Some(0)`: the value not made (memory; before 6.2, the
/// kernel's lock of task storage held on this CPU), a reservation made for
/// it given back. Lot 2.8i (the fifth re-check of #685, R-1): an
/// unprivileged caller's (`user`: `common::window_tree::intent_user_share`)
/// is reserved in the users' share first (`TREE_MMAP_LIVE_USER`, short of
/// root's reserve of the cap): refused there, `Some(INTENT_SHARE_REFUSED)`
/// — the call is refused on its own, never counted against a grant; each
/// failure after it gives that place back.
#[inline(always)]
unsafe fn intent_record(intent: u64, user: bool) -> Option<i64> {
    // SAFETY: the running thread's own value and its own task's entries.
    unsafe {
        let task = bpf_get_current_task();
        let mut placed = false;
        if user {
            let urc = match TREE_MMAP_LIVE_USER.insert(&task, &0u8, u64::from(BPF_NOEXIST)) {
                Ok(()) => 0,
                Err(e) => e as i64,
            };
            let ureserved = intent_reserved(urc);
            if intent_unreserved(ureserved) {
                return Some(INTENT_SHARE_REFUSED);
            }
            placed = ureserved == INTENT_RESERVED_NEW;
        }
        let rc = match TREE_MMAP_LIVE.insert(&task, &0u8, u64::from(BPF_NOEXIST)) {
            Ok(()) => 0,
            Err(e) => e as i64,
        };
        let reserved = intent_reserved(rc);
        if intent_unreserved(reserved) {
            if placed {
                let _ = TREE_MMAP_LIVE_USER.remove(&task);
            }
            return Some(rc);
        }
        match TREE_MMAP_INTENT.current(true) {
            Some(p) => {
                *p = [intent, syscall_nr()];
                None
            }
            None => {
                if reserved == INTENT_RESERVED_NEW {
                    let _ = TREE_MMAP_LIVE.remove(&task);
                }
                if placed {
                    let _ = TREE_MMAP_LIVE_USER.remove(&task);
                }
                Some(0)
            }
        }
    }
}

/// The fourth re-check of #685 (NEW-B): whether a shared mapping of `file`
/// (a scalar), opened for writing, records an intent — only on a device the
/// freeze can judge (`TREE_CODE_DEVS`, written by the agent:
/// `window_tree::intent_device_judged`), by the file's device or its super
/// block's (a btrfs subvolume's file below another subvolume's mark: the
/// walk crosses them); every file until the agent wrote the devices, and a
/// file whose device cannot be read (closed).
#[inline(always)]
unsafe fn intent_device_now(file: u64) -> bool {
    // SAFETY: the map's values are only tested for presence; the file, its
    // dentry and inode are read through the helper only.
    unsafe {
        let written = TREE_CODE_DEVS.get(&CODE_DEVS_WRITTEN).is_some();
        if !written {
            return true;
        }
        let devs = read_ptr((file as *const u8).add(off!(FILE_F_PATH_OFFSET) + off!(PATH_DENTRY_OFFSET)))
            .and_then(|d| read_ptr(d.add(off!(DENTRY_D_INODE_OFFSET))))
            .and_then(|i| crate::inode_protect::read_inode_devs(i as *const c_void));
        let (dev, raw) = devs.unwrap_or((0, 0));
        let listed = (dev != 0 && TREE_CODE_DEVS.get(&dev).is_some())
            || (raw != 0 && TREE_CODE_DEVS.get(&raw).is_some());
        intent_device_judged(written, dev, listed)
    }
}

/// The third re-check of #685 (NEW-1): the end of the thread's intent —
/// its value deleted and, for a value deleted now
/// ([`intent_end_releases`]), its reservation given back; the kernel's
/// answer to the delete returned (`-ENOENT`: none; before 6.2, `-EBUSY`:
/// the value and its reservation stay, counted, until the thread's next
/// mapping call ends or it is freed). Run at the second check
/// ([`tree_mmap_addr`]: the fourth re-check, NEW-B — the intent's purpose
/// ends there), at the end of every call that can record one, whatever its
/// outcome ([`tree_mmap_end`], [`tree_vmmap_end`], [`tree_shmat_end`],
/// [`tree_remap_end`], [`tree_remap_ia32`]: a call that fails before its
/// second check), and by a mapping call that records none: an idle thread
/// holds nothing.
#[inline(always)]
fn intent_end() -> i64 {
    let rc = TREE_MMAP_INTENT.delete();
    if intent_end_releases(rc) {
        // SAFETY: a helper call with no argument.
        let task = unsafe { bpf_get_current_task() };
        let _ = TREE_MMAP_LIVE.remove(&task);
        // lot 2.8i (R-1): its place in the users' share with it
        let _ = TREE_MMAP_LIVE_USER.remove(&task);
    }
    rc
}

/// The third re-check of #685 (NEW-3): whether the current call is a
/// 32-bit one (`TS_COMPAT` in `thread_info.status`, set while an `int
/// 0x80` or `sysenter` call runs); `None` unread.
#[inline(always)]
unsafe fn compat_now() -> Option<bool> {
    // SAFETY: the running task's field, read through the helper only.
    unsafe {
        let ti = off_opt!(TASK_STRUCT_TI_STATUS_OFFSET)?;
        let task = bpf_get_current_task() as *const u8;
        read_u32(task.add(ti)).map(|status| status & TS_COMPAT != 0)
    }
}

/// The second re-check of #685 (R1): a look-up of the thread's intent on
/// `mmap_addr` that answered nothing, where the kernel cannot tell none
/// from none readable (before 6.2, its lock of task storage held on this
/// CPU): refused when the call may carry an intent
/// ([`intent_may_follow`]: its third re-check, NEW-3, by the call's ABI —
/// a 32-bit or an x32 call in its own table), the freeze judges the caller
/// (an outsider in a window) and the kernel's delete does not answer that
/// there is none (a value found is deleted, its reservation given back:
/// [`intent_end`]) — a call whose intent cannot be read is never let
/// through unjudged there.
#[inline(always)]
fn intent_unreadable_refuses(nr: u64) -> bool {
    // SAFETY: the running task's field, read through the helper only.
    let compat = unsafe { compat_now() };
    intent_may_follow(nr, compat) && outsider_in_window().is_some() && intent_end() != -ENOENT
}

/// `mmap_file(struct file *file, unsigned long reqprot, unsigned long prot,
/// unsigned long flags)`: an executable mapping by a member. Lot 2.8e
/// (A6): an outsider's shared mapping of the frozen code, of a descriptor
/// opened for writing — whatever its protection (an `mprotect` would make
/// it writable), as the agent's own files' (`role_maps`) — refused while a
/// window is open: no hook sees a store through it.
#[lsm(hook = "mmap_file")]
pub fn tree_mmap_file(ctx: LsmContext) -> i32 {
    unsafe {
        let file = raw_arg(&ctx, 0);
        let mut intent = 0u64;
        if file != 0 && shared_mapping(raw_arg(&ctx, 3)) {
            let f = file as *const u8;
            // unread: judged (fails closed)
            let fmode = read_u32(f.add(off!(FILE_F_MODE_OFFSET))).unwrap_or(FMODE_WRITE);
            if fmode & FMODE_WRITE != 0 {
                if let Some(dentry) = read_ptr(f.add(off!(FILE_F_PATH_OFFSET) + off!(PATH_DENTRY_OFFSET))) {
                    if frozen_now(dentry as u64, u64::from(FS_OP_SHARED_MAP), 0, 0) {
                        return -EPERM;
                    }
                }
                // the fourth re-check of #685 (NEW-B): followed only where
                // the freeze can judge it (a user's FUSE or tmpfs file
                // never takes one of the live intents' slots)
                if intent_device_now(file) {
                    intent = file;
                }
            }
        }
        // the review of #685's adversarial pass (B1): this thread's latest
        // call, judged again at `mmap_addr` ([`tree_mmap_addr`]) — its
        // re-check (N2): in this system call only; its second re-check
        // (R1): in the thread's own storage, no table to fill; its third
        // (NEW-1): under the cap of live intents, until the call's end
        if intent != 0 {
            // lot 2.8i (the fifth re-check of #685, R-1): an unprivileged
            // caller's in the users' share first — past it refused on its
            // own (it maps nothing), signed, never counted: what users hold
            // never refuses a grant (a failed upgrade's rollback)
            let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
            let user = intent_user_share(
                bpf_get_current_uid_gid() as u32,
                crate::task_kill::is_exempt_pid(tgid),
                TREE_MEMBERS.get(&tgid).is_some(),
            );
            if let Some(rc) = intent_record(intent, user) {
                if intent_share_refuses(rc) {
                    crate::inode_protect::emit_attempt(FS_OP_SHARED_MAP_UNFOLLOWED, file_key(intent));
                    return -EAGAIN;
                }
                // not followed to its end: refused and signed inside a
                // window only; outside one, counted for the next grant
                if intent_unrecorded_refuses(rc) {
                    crate::inode_protect::emit_attempt(FS_OP_SHARED_MAP_UNFOLLOWED, file_key(intent));
                    return -EPERM;
                }
            }
        } else {
            // a call that records none: an intent its thread kept (an
            // earlier call's end could not delete it) goes now
            let _ = intent_end();
        }
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&tgid).is_none() {
            return 0;
        }
        if (raw_arg(&ctx, 1) | raw_arg(&ctx, 2)) & PROT_EXEC != 0 {
            let _ = nn_tree_judge_file(raw_arg(&ctx, 0), EVICT_MAP);
        }
    }
    0
}

/// The review of #685's adversarial pass (B1): `mmap_addr(unsigned long
/// addr)` — called by `do_mmap` under the mm's lock, before the mapping is
/// linked (and counted in its file's `i_mmap_writable`). A shared mapping
/// of a descriptor opened for writing that passed `mmap_file`
/// ([`tree_mmap_file`]: this thread's latest call, `TREE_MMAP_INTENT`) is
/// judged again here: one that passed before a window opened and waited
/// for the lock (held by another thread of its process) would be linked
/// after the census read its file's count, and store into the frozen code
/// past every hook. Refused as at `mmap_file` (an outsider, a window open,
/// the file frozen — and a mark written since, an alias's, counts). The
/// re-check of #685 (N2): only in the system call that set it
/// (`window_tree::intent_follows`) — a stale intent (a call that failed
/// before this hook) is dropped by the thread's next `get_unmapped_area`
/// of another call (`brk`, a moving `mremap`, `shmat`), never judged on a
/// file that may be gone; and with the thread (its own storage). Its third
/// re-check (NEW-1): the call's end deletes it ([`intent_end`]): a stale
/// intent is one whose end the kernel could not delete (before 6.2). Its
/// fourth (NEW-B): this check itself ends it, whatever it decides — the
/// intent's purpose ends here, and a populate or a fault the call waits on
/// after it holds no slot.
#[lsm(hook = "mmap_addr")]
pub fn tree_mmap_addr(_ctx: LsmContext) -> i32 {
    // SAFETY: the file (held by the system call for its length) is read
    // through the helper only; the value is the running thread's own.
    unsafe {
        let nr = syscall_nr();
        let Some(p) = TREE_MMAP_INTENT.current(false) else {
            // none made (most calls) — or, before 6.2, none readable (the
            // kernel's lock of task storage held on this CPU): such a call
            // is refused, signed, where the freeze judges the caller and the
            // call may carry an intent (the second re-check of #685, R1)
            if intent_unreadable_refuses(nr) {
                crate::inode_protect::emit_attempt(FS_OP_SHARED_MAP_UNFOLLOWED, InodeKey { dev: 0, ino: 0 });
                return -EPERM;
            }
            return 0;
        };
        let intent = *p;
        if intent[0] == 0 {
            let _ = intent_end();
            return 0;
        }
        (*p)[0] = 0;
        // the fourth re-check of #685 (NEW-B): the second check is the
        // intent's end — its value and its slot go now (a populate, a fault
        // the call then waits on, holds none); the call's end deletes
        // nothing more (or what a busy delete left, before 6.2)
        let _ = intent_end();
        if !intent_follows(intent[1], nr) {
            return 0;
        }
        let f = intent[0] as *const u8;
        if let Some(dentry) = read_ptr(f.add(off!(FILE_F_PATH_OFFSET) + off!(PATH_DENTRY_OFFSET))) {
            if frozen_now(dentry as u64, u64::from(FS_OP_SHARED_MAP), 0, 0) {
                return -EPERM;
            }
        }
    }
    0
}

// ── the third re-check of #685 (NEW-1): an intent ends with its call ────
//
// Each call that can record an intent (`security_mmap_file`'s callers) has
// its end here, success or failure: the thread's value and its reservation
// go ([`intent_end`]). A call the kernel fails between `mmap_file` and
// `mmap_addr` (a zero length, `shmat` over a mapping without `SHM_REMAP`, a
// lock wait cut by a fatal signal, `remap_file_pages` whose mapping changed
// or whose range runs past it) leaves nothing on an idle thread: the values
// live only while their calls are between their two checks (the fourth
// re-check of #685, NEW-B: `mmap_addr` ends them), at most
// `MMAP_INTENT_LIVE_MAX` of them (`TREE_MMAP_LIVE`).

/// `unsigned long vm_mmap_pgoff(struct file *, unsigned long addr, unsigned
/// long len, unsigned long prot, unsigned long flag, unsigned long pgoff)`
/// returned: the end of an `mmap` of every ABI (`mmap`, `mmap2`,
/// `old_mmap`, x32's).
#[fexit(function = "vm_mmap_pgoff")]
pub fn tree_mmap_end(_ctx: FExitContext) -> i32 {
    let _ = intent_end();
    0
}

/// `unsigned long vm_mmap(struct file *, unsigned long addr, unsigned long
/// len, unsigned long prot, unsigned long flag, unsigned long offset)`
/// returned: the end of the kernel's own mappings for a caller (the ELF
/// loader, a driver's mapping ioctl) — where the compiler made
/// `vm_mmap_pgoff` part of it.
#[fexit(function = "vm_mmap")]
pub fn tree_vmmap_end(_ctx: FExitContext) -> i32 {
    let _ = intent_end();
    0
}

/// `long do_shmat(int shmid, char __user *shmaddr, int shmflg, ulong
/// *raddr, unsigned long shmlba)` returned: the end of a `shmat` (and of
/// the 32-bit `ipc`'s `SHMAT`).
#[fexit(function = "do_shmat")]
pub fn tree_shmat_end(_ctx: FExitContext) -> i32 {
    let _ = intent_end();
    0
}

/// `long __x64_sys_remap_file_pages(const struct pt_regs *)` returned: the
/// end of a `remap_file_pages` (x86_64's and x32's), which calls
/// `security_mmap_file` since 6.12 (and where a stable kernel took that
/// fix).
#[fexit(function = "__x64_sys_remap_file_pages")]
pub fn tree_remap_end(_ctx: FExitContext) -> i32 {
    let _ = intent_end();
    0
}

/// `long __ia32_sys_remap_file_pages(const struct pt_regs *)` returned: the
/// end of a 32-bit `remap_file_pages` (absent from a kernel without 32-bit
/// calls: nothing to end there).
#[fexit(function = "__ia32_sys_remap_file_pages")]
pub fn tree_remap_ia32(_ctx: FExitContext) -> i32 {
    let _ = intent_end();
    0
}

/// `shm_shmat(struct kern_ipc_perm *perm, char __user *shmaddr, int
/// shmflg)`: a System V segment attached executable (`SHM_EXEC`) by a
/// member — `do_shmat` maps it through `do_mmap`, past `mmap_file`, with
/// `VM_EXEC` from its birth (no `mprotect` follows): judged as anonymous
/// memory, as an executable mapping of no trusted file is (the review of
/// #647).
#[lsm(hook = "shm_shmat")]
pub fn tree_shmat(ctx: LsmContext) -> i32 {
    unsafe {
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&tgid).is_none() {
            return 0;
        }
        if raw_arg(&ctx, 2) & SHM_EXEC != 0 {
            let _ = nn_tree_judge_file(0, EVICT_MAP);
        }
    }
    0
}

/// `file_mprotect(struct vm_area_struct *vma, unsigned long reqprot,
/// unsigned long prot)`: an `mprotect` that makes a mapping executable,
/// judged on its file (a mapping already executable was judged at its
/// `mmap`). Lot 2.8e (A6): an outsider's `PROT_WRITE` on a shared mapping
/// of the frozen code (one made read-only before the window, of a
/// descriptor opened for writing) refused while a window is open.
#[lsm(hook = "file_mprotect")]
pub fn tree_mprotect(ctx: LsmContext) -> i32 {
    unsafe {
        if (raw_arg(&ctx, 1) | raw_arg(&ctx, 2)) & PROT_WRITE != 0 && shared_write_frozen(raw_arg(&ctx, 0)) {
            return -EPERM;
        }
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        if TREE_MEMBERS.get(&tgid).is_none() {
            return 0;
        }
        if (raw_arg(&ctx, 1) | raw_arg(&ctx, 2)) & PROT_EXEC == 0 {
            return 0;
        }
        let vma = raw_arg(&ctx, 0) as *const u8;
        if vma.is_null() {
            return 0;
        }
        let (Some(o_flags), Some(o_file)) =
            (off_opt!(VM_AREA_STRUCT_VM_FLAGS_OFFSET), off_opt!(VM_AREA_STRUCT_VM_FILE_OFFSET))
        else {
            // the vma cannot be told: judged as anonymous (fail closed)
            let _ = nn_tree_judge_file(0, EVICT_MAP);
            return 0;
        };
        if read_u64(vma.add(o_flags)).unwrap_or(0) & VM_EXEC != 0 {
            return 0;
        }
        let file = read_u64(vma.add(o_file)).unwrap_or(0);
        let _ = nn_tree_judge_file(file, EVICT_MAP);
    }
    0
}

/// Lot 2.8e (A6): whether the shared mapping `vma` (a scalar) is of the
/// frozen code, for an outsider while a window is open
/// ([`frozen_now`], `FS_OP_SHARED_MAP`, signed there). A private or an
/// anonymous mapping is not; the vma's fields unknown: not judged (no tree
/// window opens without them, `REQUIRED_FIELDS`).
#[inline(always)]
unsafe fn shared_write_frozen(vma: u64) -> bool {
    // SAFETY: the vma, its file and its path are read through the helper only.
    unsafe {
        let v = vma as *const u8;
        if v.is_null() {
            return false;
        }
        let (Some(o_flags), Some(o_file)) =
            (off_opt!(VM_AREA_STRUCT_VM_FLAGS_OFFSET), off_opt!(VM_AREA_STRUCT_VM_FILE_OFFSET))
        else {
            return false;
        };
        // unread: judged (fails closed)
        if read_u64(v.add(o_flags)).unwrap_or(VM_SHARED) & VM_SHARED == 0 {
            return false;
        }
        let Some(file) = read_ptr(v.add(o_file)) else {
            return false;
        };
        match read_ptr(file.add(off!(FILE_F_PATH_OFFSET) + off!(PATH_DENTRY_OFFSET))) {
            Some(dentry) => frozen_now(dentry as u64, u64::from(FS_OP_SHARED_MAP), 0, 0),
            None => false,
        }
    }
}

// ── the members protected (D7) ──────────────────────────────────────────

/// `ptrace_access_check(struct task_struct *child, unsigned int mode)`: an
/// outsider's access to a member, in either mode, refused while the window
/// is open. Signed as the agent's own processes' (an ATTACH-mode access at
/// each attempt, a READ-mode one once an hour per caller image, journald's
/// packaged identity quiet; NOAUDIT never).
#[lsm(hook = "ptrace_access_check")]
pub fn tree_ptrace(ctx: LsmContext) -> i32 {
    unsafe {
        let target = raw_arg(&ctx, 0);
        if opaque(nn_tree_target_guarded(target)) == 0 {
            return 0;
        }
        let mode = raw_arg(&ctx, 1) as u32;
        let ttgid = read_u32((target as *const u8).add(off!(TASK_STRUCT_TGID_OFFSET))).unwrap_or(0);
        if mode & PTRACE_MODE_NOAUDIT == 0 {
            if mode & PTRACE_MODE_ATTACH != 0 {
                crate::inode_protect::emit_task_denial(FS_OP_PTRACE, u64::from(mode), ttgid);
            } else {
                crate::inode_protect::emit_task_read_denial(u64::from(mode), ttgid);
            }
        }
        -EPERM
    }
}

/// Lot 2.3a (D7, the review of #647): whether the write-open of `inode` (a
/// scalar pointer) is refused: a `cgroup.kill` or `cgroup.freeze` of the
/// window root's cgroup or of one above it ([`TREE_CGROUP_FILES`], of this
/// generation — the agent writes them when it arms the window), while the
/// window is open, by a caller outside the tree and outside the agent's
/// family: a member killed or frozen with its cgroup, which no `task_kill`
/// sees. Signed (`FS_OP_CGROUP_KILL`, `FS_OP_CGROUP_FREEZE`). 1 when
/// refused. A global function: an array read for any other open while no
/// tree grant is armed.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_tree_cgroup_file(inode: u64) -> u64 {
    // SAFETY: the inode is read through the helper only; the maps are this
    // object's.
    unsafe {
        let Some(g) = grant_now() else {
            return 0;
        };
        if g.generation == 0 || inode == 0 {
            return 0;
        }
        let Some(key) = crate::inode_protect::read_inode_key(inode as *const c_void) else {
            return 0;
        };
        let Some(v) = TREE_CGROUP_FILES.get(&key) else {
            return 0;
        };
        let (generation, op) = (v[0], v[1]);
        if generation != g.generation || !tree_open(g, bpf_ktime_get_boot_ns(), session()) {
            return 0;
        }
        let caller = (bpf_get_current_pid_tgid() >> 32) as u32;
        if crate::task_kill::is_exempt_pid(caller) || member_now() == MEMBER_LIFT {
            return 0;
        }
        if op == u64::from(FS_OP_CGROUP_FREEZE) {
            crate::inode_protect::emit_attempt(FS_OP_CGROUP_FREEZE, key);
        } else {
            crate::inode_protect::emit_attempt(FS_OP_CGROUP_KILL, key);
        }
        1
    }
}

/// `file_receive(struct file *file)`: while the window is open, a
/// descriptor of an io_uring ring or of a protected inode received by a
/// process outside the agent's family is refused (the kernel does not say
/// who sent it: the boundary is closed both ways).
#[lsm(hook = "file_receive")]
pub fn tree_fd_receive(ctx: LsmContext) -> i32 {
    unsafe {
        let Some(g) = grant_now() else {
            return 0;
        };
        let s = session();
        if !tree_open(&g, bpf_ktime_get_boot_ns(), s) {
            return 0;
        }
        let caller = (bpf_get_current_pid_tgid() >> 32) as u32;
        if crate::task_kill::is_exempt_pid(caller) {
            return 0;
        }
        let file = raw_arg(&ctx, 0) as *const u8;
        if file.is_null() {
            return 0;
        }
        let key = match read_ptr(file.add(off!(FILE_F_INODE_OFFSET))) {
            Some(inode) => crate::inode_protect::read_inode_key(inode as *const c_void),
            None => None,
        };
        let protected = match key {
            Some(k) => crate::inode_protect::PROTECTED_INODES.get(&k).is_some(),
            None => false,
        };
        if !protected && !is_io_uring(file) {
            return 0;
        }
        crate::inode_protect::emit_attempt(FS_OP_FD_RECEIVE, key.unwrap_or(InodeKey { dev: 0, ino: 0 }));
        -EPERM
    }
}

/// `file` is an io_uring ring (its anonymous file's name).
#[inline(always)]
unsafe fn is_io_uring(file: *const u8) -> bool {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let Some(dentry) = read_ptr(file.add(off!(FILE_F_PATH_OFFSET) + off!(PATH_DENTRY_OFFSET))) else {
            return false;
        };
        let Some(name) = read_ptr(dentry.add(off!(DENTRY_D_NAME_OFFSET) + off!(QSTR_NAME_OFFSET))) else {
            return false;
        };
        let mut w = [0u64; 2];
        if generated::bpf_probe_read_kernel_str(w.as_mut_ptr() as *mut c_void, 16, name as *const c_void) <= 0 {
            return false;
        }
        w[0] == IO_URING_LO && w[1] & IO_URING_HI_MASK == IO_URING_HI
    }
}
