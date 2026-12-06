//! Lot 2.3a (stage S2, the kernel side): the decisions of the
//! trusted-installer window per process tree, as the eBPF programs take
//! them (`agent-ebpf/src/window_tree.rs`, `inode_protect.rs`,
//! `task_kill.rs`), kept here so that each is tested, and mutated, once.
//!
//! The design: `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Trusted-installer
//! window per process tree" (sections 1, 3, 4, 5 and 6).
//!
//! * [`member_verdict`]: the lift test every hook asks through
//!   `override_active()` — the caller is a member of the window's current
//!   generation (`wire::FsGrantV2::lifts_for`: its entry, its start, no
//!   io_uring worker, the window open and its agent's heartbeat fresh),
//!   and it is not traced, not filtered by seccomp and in the initial
//!   namespaces; a member that fails the last three leaves the tree.
//! * [`exec_verdict`] and [`env_head_dangerous`]: the exec and mapping
//!   rule (D4), judged by the role's trust test (`exec_marks::code_verdict`,
//!   D10) plus the file's directory, and the loader and interpreter
//!   variables of the new environment.
//! * [`bdev_open_refusal`]: the block devices that back the agent's files.
//! * [`ancestor_rename_verdict`], [`window_lift_kept`]: the ancestors of
//!   the agent's paths and the key files (`wire::INODE_EXT`).
//! * [`denial_class`]: a refusal's context class (section 7).
//! * [`fatal_or_stop_by_default`]: the signals whose default action ends
//!   or stops a process (lot 330 a).
//!
//! Shared by the eBPF programs and the agent. NOT `std`-gated.

use crate::exec_marks::{CODE_TRUSTED, CodeFacts, code_verdict};
use crate::wire::{
    DENIAL_WINDOW_KEPT, DENIAL_WINDOW_NONE, DENIAL_WINDOW_OUTSIDER, FS_OP_BDEV_PASSTHROUGH,
    FS_OP_BDEV_PASSTHROUGH_NOTED, FS_OP_BDEV_READ, FS_OP_BDEV_WRITE, FS_OP_BDEV_WRITE_NOTED,
    FsGrantV2, INODE_EXT_DIR_KEPT, INODE_EXT_NO_RENAME, INODE_EXT_UNIT_LINKS,
    INODE_EXT_WINDOW_KEPT, KERNEL_READ_BLOCK_DEVICE, TreeMember,
};

// ── the lift test ───────────────────────────────────────────────────────

/// [`member_verdict`]: the window lifts the refusal for the caller.
pub const MEMBER_LIFT: u64 = 0;
/// [`member_verdict`]: no lift, and nothing to do — the caller has no entry
/// of the window's generation (an outsider, an entry of an earlier
/// window), the window is not open, or the caller is an io_uring worker
/// (`PF_IO_WORKER`: it runs requests any process sharing the ring queued;
/// its process stays a member).
pub const MEMBER_NONE: u64 = 1;
/// The reasons a member leaves the tree, from 2 ([`member_verdict`]'s
/// eviction, and the `detail`'s low byte of a `WINDOW_EVENT_EVICTION`
/// record). The member is traced (`task_struct.ptrace`), by any process:
/// an outsider's tracer, or a member's.
pub const EVICT_TRACED: u64 = 2;
/// It runs under a seccomp mode other than 0: a filter, a user-notify
/// supervisor in particular, can change what its calls do.
pub const EVICT_SECCOMP: u64 = 3;
/// It is outside the initial user or pid namespace.
pub const EVICT_NAMESPACE: u64 = 4;
/// A field of the per-lift test could not be read on this kernel: no lift
/// (a missing field is a missing hook), and the member leaves, signed.
pub const EVICT_UNREAD: u64 = 5;
/// It executed a file that fails the exec rule ([`exec_verdict`]); the
/// `detail`'s second byte is the reason (`exec_marks::CODE_*`,
/// [`CODE_UNSAFE_DIR`]).
pub const EVICT_EXEC: u64 = 6;
/// It mapped executable code that fails the rule (`mmap` with `PROT_EXEC`,
/// an `mprotect` that adds it; anonymous memory included).
pub const EVICT_MAP: u64 = 7;
/// It executed with a dangerous loader or interpreter variable in its
/// environment ([`env_head_dangerous`]), or one the bounded read could not
/// judge (longer than the bounds: counts as dangerous).
pub const EVICT_ENV: u64 = 8;
/// Not an eviction of a member: a member's child that the full members'
/// map could not take — it is outside the tree (fail closed), and the
/// record says why (the design's section 5, `left_outside_full`).
pub const EVICT_FULL: u64 = 9;

/// `WINDOW_EVENT_CLOSE`'s `detail`: the kernel closed the window when its
/// root's thread group died.
pub const CLOSE_ROOT_EXIT: u64 = 1;
/// The kernel closed the window when its root left the tree (evicted).
pub const CLOSE_ROOT_EVICTED: u64 = 2;

/// What the per-lift test reads of the calling task, besides its entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerFacts {
    /// Every field below was read (their BTF slots resolved, the reads
    /// succeeded).
    pub read: bool,
    /// `task_struct.ptrace` is not 0.
    pub traced: bool,
    /// `task_struct.seccomp.mode`.
    pub seccomp_mode: u32,
    /// The task's credentials' user namespace is the initial one, and so
    /// is the pid namespace of its children.
    pub ns_initial: bool,
}

/// The grant in force: this boot's (`session`), numbered, before its
/// deadline — whatever its heartbeat says. While it is, the host-wide
/// grant lifts nothing (one window at a time), and a refusal is classed by
/// the window ([`denial_class`]). A grant whose agent's heartbeat is stale
/// lifts nothing either (`FsGrantV2::active`).
#[inline(always)]
pub const fn grant_in_force(g: &FsGrantV2, now_boot_ns: u64, session: u32) -> bool {
    g.nonce != 0 && g.nonce == session && g.generation != 0 && now_boot_ns < g.expires_boot_ns
}

/// Whether the kernel closed the window `generation` of session
/// `session`: `TREE_CLOSED`'s slot (`closed`: the session, the generation)
/// names it — written by the programs when the root's thread group dies or
/// the root leaves the tree, never by the agent but to empty it at its
/// start. A closed window lifts nothing, and the host-wide grant stays off
/// until the agent clears the slot ([`grant_in_force`]).
#[inline(always)]
pub const fn window_closed(closed: &[u64; 2], session: u32, generation: u64) -> bool {
    generation != 0 && closed[0] == session as u64 && closed[1] == generation
}

/// The lift test (the design's section 1, "the kernel's own test"):
/// [`MEMBER_LIFT`], [`MEMBER_NONE`], or the reason the member leaves the
/// tree (`EVICT_*`). The tree's membership is the grant's test
/// (`FsGrantV2::lifts_for`); a member is then judged on its own state at
/// this very call, so a tracer that attached after the grant's walk, a
/// filter installed since, or a namespace entered since takes the lift
/// away, and the member with it.
#[inline(always)]
pub fn member_verdict(
    grant: &FsGrantV2,
    member: Option<&TreeMember>,
    start_ticks: u64,
    io_worker: bool,
    caller: CallerFacts,
    now_boot_ns: u64,
    session: u32,
) -> u64 {
    if !grant.lifts_for(member, start_ticks, io_worker, now_boot_ns, session) {
        return MEMBER_NONE;
    }
    caller_state_verdict(caller)
}

/// The per-lift test's half on the caller's own state, for a member the
/// grant's test lifts for ([`member_verdict`]): [`MEMBER_LIFT`], or why it
/// leaves the tree. The eBPF lift asks it as a step of its own (the hooks'
/// stack chains).
#[inline(always)]
pub const fn caller_state_verdict(caller: CallerFacts) -> u64 {
    if !caller.read {
        return EVICT_UNREAD;
    }
    if caller.traced {
        return EVICT_TRACED;
    }
    if caller.seccomp_mode != 0 {
        return EVICT_SECCOMP;
    }
    if !caller.ns_initial {
        return EVICT_NAMESPACE;
    }
    MEMBER_LIFT
}

/// Whether a fork's child joins the tree: the forking process is a member
/// the window lifts for ([`MEMBER_LIFT`]), and the child is a new process,
/// not a thread (`CLONE_THREAD` shares its process's entry; one written for
/// it would overwrite the leader's).
#[inline(always)]
pub const fn child_joins(parent_verdict: u64, child_tgid: u32, parent_tgid: u32) -> bool {
    parent_verdict == MEMBER_LIFT && child_tgid != parent_tgid && child_tgid != 0
}

/// `TASK_NEW` (include/linux/sched.h): `sched_fork` sets it, and
/// `wake_up_new_task` clears it — a task that has not run yet.
pub const TASK_NEW: u32 = 0x0800;

/// The fork span's half of the members' guards (D7): a target with no
/// entry of the window is in the tree's span when a member's `task_alloc`
/// made it a member by its `task_struct` (`pending`, of the window's
/// generation), when it is still in `TASK_NEW` (`state`, its `__state`;
/// `None`: unread — the field is in the tree's manifest), or when its
/// `real_parent`'s process is a member of the window (`parent_member`: a
/// vfork child a full map left outside, a `CLONE_VM` child evicted before
/// its exec, which shares the member's memory). Guarded against outsiders,
/// never lifted.
#[inline(always)]
pub const fn in_tree_span(pending: bool, state: Option<u32>, parent_member: bool) -> bool {
    if pending || parent_member {
        return true;
    }
    match state {
        Some(s) => s & TASK_NEW != 0,
        None => false,
    }
}

/// Whether the members' entry of `tgid` is that very process's: its start
/// is the entry's (a reused tgid is another process, whose entry a member's
/// fork wrote over the stale one). The exit and the free remove an entry
/// only then.
#[inline(always)]
pub const fn entry_is_process(entry: &TreeMember, start_ticks: u64) -> bool {
    entry.start_ticks == start_ticks
}

/// Whether the process (`tgid`, `start_ticks`) is the window's root.
#[inline(always)]
pub const fn is_root(grant: &FsGrantV2, tgid: u32, start_ticks: u64) -> bool {
    grant.generation != 0 && grant.root_tgid == tgid && grant.root_start_ticks == start_ticks
}

// ── the exec and mapping rule (D4, judged by D10's test) ───────────────

/// [`exec_verdict`]'s reason beyond `exec_marks::code_verdict`'s: the file
/// lies in a directory writable by others or sticky (`/tmp`, `/var/tmp`,
/// `/dev/shm`, any other), or its directory could not be read.
pub const CODE_UNSAFE_DIR: u32 = 10;

/// `S_ISVTX`, `S_IWOTH` (include/uapi/linux/stat.h).
pub const S_ISVTX: u32 = 0o1000;
pub const S_IWOTH: u32 = 0o002;

/// The exec and mapping rule on one file (the design's section 4): the
/// role's trust test on the file (`exec_marks::code_verdict`: a regular
/// file, owned by root of the initial user namespace, writable by neither
/// its group nor others, with a name, on a local filesystem of the initial
/// user namespace, through a mount that is not idmapped), then its
/// directory's mode (`dir_mode`, `None` when it could not be read: fail
/// closed). [`CODE_TRUSTED`] keeps the member.
#[inline(always)]
pub const fn exec_verdict(facts: &CodeFacts, dir_mode: Option<u32>) -> u32 {
    let v = code_verdict(facts);
    if v != CODE_TRUSTED {
        return v;
    }
    match dir_mode {
        Some(m) if m & (S_ISVTX | S_IWOTH) == 0 => CODE_TRUSTED,
        _ => CODE_UNSAFE_DIR,
    }
}

/// The bounds of the environment's read at an exec: an environment with
/// more variables, more bytes, or a variable longer than these counts as
/// dangerous ([`EVICT_ENV`]).
pub const ENV_MAX_VARS: u32 = 128;
pub const ENV_MAX_BYTES: u64 = 32 * 1024;
pub const ENV_VAR_MAX: u32 = 4096;
/// The bytes of a variable's head the prefix test reads.
pub const ENV_HEAD: usize = 24;

/// How many [`DANGEROUS_ENV`] holds.
pub const ENV_PATTERNS: usize = 46;

/// The variables that change what a member's exec loads or interprets
/// before its own code: the loader's (`LD_*`), the shells' startup files
/// (`BASH_ENV`, `ENV`), the interpreters' module paths (`PYTHONPATH`,
/// `PYTHONSTARTUP`, `PERL5LIB`, `PERL5OPT`, `PERLLIB`), and the others the
/// units unset (`deploy/systemd/northnarrow-agent.service`,
/// `UnsetEnvironment=`). Each with its `=`, but for the two families
/// (`LD_`, `MALLOC_`). Lot 2.3a (the review of #647): bash's exported
/// functions (`BASH_FUNC_*`) and options (`SHELLOPTS`, `BASHOPTS`: `xtrace`
/// runs `PS4`'s expansions), apt's configuration (`APT_CONFIG`), the
/// option and module variables of node, ruby, java, lua, python and perl's
/// debugger, and git's that run a command or load a configuration
/// (`GIT_SSH_COMMAND`, `GIT_CONFIG_*`, …) — `LUA_INIT`, `LUA_PATH`,
/// `LUA_CPATH` and `BASH_FUNC_` as families.
pub const DANGEROUS_ENV: [&[u8]; ENV_PATTERNS] = [
    b"LD_",
    b"BASH_ENV=",
    b"ENV=",
    b"PYTHONPATH=",
    b"PYTHONSTARTUP=",
    b"PERL5LIB=",
    b"PERL5OPT=",
    b"PERLLIB=",
    b"GCONV_PATH=",
    b"GETCONF_DIR=",
    b"GLIBC_TUNABLES=",
    b"HOSTALIASES=",
    b"LOCALDOMAIN=",
    b"LOCPATH=",
    b"MALLOC_",
    b"NIS_PATH=",
    b"NLSPATH=",
    b"RESOLV_HOST_CONF=",
    b"RES_OPTIONS=",
    b"TZDIR=",
    b"BASH_FUNC_",
    b"SHELLOPTS=",
    b"BASHOPTS=",
    b"APT_CONFIG=",
    b"NODE_OPTIONS=",
    b"NODE_PATH=",
    b"RUBYOPT=",
    b"RUBYLIB=",
    b"JAVA_TOOL_OPTIONS=",
    b"_JAVA_OPTIONS=",
    b"JDK_JAVA_OPTIONS=",
    b"LUA_INIT",
    b"LUA_PATH",
    b"LUA_CPATH",
    b"PYTHONHOME=",
    b"PERL5DB=",
    b"GIT_EXEC_PATH=",
    b"GIT_SSH=",
    b"GIT_SSH_COMMAND=",
    b"GIT_ASKPASS=",
    b"GIT_PROXY_COMMAND=",
    b"GIT_EXTERNAL_DIFF=",
    b"GIT_CONFIG_COUNT=",
    b"GIT_CONFIG_PARAMETERS=",
    b"GIT_CONFIG_GLOBAL=",
    b"GIT_CONFIG_SYSTEM=",
];

/// A prefix as three little-endian words and their masks.
type Pattern = ([u64; 3], [u64; 3]);

const fn pattern(p: &[u8]) -> Pattern {
    let mut w = [0u64; 3];
    let mut m = [0u64; 3];
    let mut i = 0;
    while i < p.len() && i < ENV_HEAD {
        w[i / 8] |= (p[i] as u64) << ((i % 8) * 8);
        m[i / 8] |= 0xffu64 << ((i % 8) * 8);
        i += 1;
    }
    (w, m)
}

const PATTERNS: [Pattern; ENV_PATTERNS] = {
    let mut out = [([0u64; 3], [0u64; 3]); ENV_PATTERNS];
    let mut i = 0;
    while i < ENV_PATTERNS {
        out[i] = pattern(DANGEROUS_ENV[i]);
        i += 1;
    }
    out
};

#[inline(always)]
const fn hit(w: &[u64; 3], p: &Pattern) -> bool {
    w[0] & p.1[0] == p.0[0] && w[1] & p.1[1] == p.0[1] && w[2] & p.1[2] == p.0[2]
}

/// Whether a variable whose first [`ENV_HEAD`] bytes are `head` (as three
/// little-endian words; the bytes after the string's end zero) is one of
/// [`DANGEROUS_ENV`]. Unrolled, one immediate per word: the eBPF program
/// reads no table.
#[inline(always)]
pub const fn env_head_dangerous(head: &[u64; 3]) -> bool {
    hit(head, &PATTERNS[0])
        || hit(head, &PATTERNS[1])
        || hit(head, &PATTERNS[2])
        || hit(head, &PATTERNS[3])
        || hit(head, &PATTERNS[4])
        || hit(head, &PATTERNS[5])
        || hit(head, &PATTERNS[6])
        || hit(head, &PATTERNS[7])
        || hit(head, &PATTERNS[8])
        || hit(head, &PATTERNS[9])
        || hit(head, &PATTERNS[10])
        || hit(head, &PATTERNS[11])
        || hit(head, &PATTERNS[12])
        || hit(head, &PATTERNS[13])
        || hit(head, &PATTERNS[14])
        || hit(head, &PATTERNS[15])
        || hit(head, &PATTERNS[16])
        || hit(head, &PATTERNS[17])
        || hit(head, &PATTERNS[18])
        || hit(head, &PATTERNS[19])
        || hit(head, &PATTERNS[20])
        || hit(head, &PATTERNS[21])
        || hit(head, &PATTERNS[22])
        || hit(head, &PATTERNS[23])
        || hit(head, &PATTERNS[24])
        || hit(head, &PATTERNS[25])
        || hit(head, &PATTERNS[26])
        || hit(head, &PATTERNS[27])
        || hit(head, &PATTERNS[28])
        || hit(head, &PATTERNS[29])
        || hit(head, &PATTERNS[30])
        || hit(head, &PATTERNS[31])
        || hit(head, &PATTERNS[32])
        || hit(head, &PATTERNS[33])
        || hit(head, &PATTERNS[34])
        || hit(head, &PATTERNS[35])
        || hit(head, &PATTERNS[36])
        || hit(head, &PATTERNS[37])
        || hit(head, &PATTERNS[38])
        || hit(head, &PATTERNS[39])
        || hit(head, &PATTERNS[40])
        || hit(head, &PATTERNS[41])
        || hit(head, &PATTERNS[42])
        || hit(head, &PATTERNS[43])
        || hit(head, &PATTERNS[44])
        || hit(head, &PATTERNS[45])
}

/// [`env_head_dangerous`] of a byte string (the tests', and the agent's).
pub fn env_var_dangerous(var: &[u8]) -> bool {
    let mut w = [0u64; 3];
    for (i, b) in var.iter().take(ENV_HEAD).enumerate() {
        w[i / 8] |= u64::from(*b) << ((i % 8) * 8);
    }
    env_head_dangerous(&w)
}

/// The environment's bounds ([`ENV_MAX_VARS`], [`ENV_MAX_BYTES`],
/// [`ENV_VAR_MAX`]): `bytes` its size, `vars` the variables read before
/// the end, `longest` the longest one read (with its NUL), `ended` whether
/// the read reached the end of the region. An environment the read could
/// not cover counts as dangerous.
pub const fn env_within_bounds(bytes: u64, vars: u32, longest: u32, ended: bool) -> bool {
    bytes <= ENV_MAX_BYTES && vars <= ENV_MAX_VARS && longest < ENV_VAR_MAX && ended
}

// ── the block devices ──────────────────────────────────────

/// `PROTECTED_BDEVS`' value: the block device backs a filesystem the
/// agent's files live on (or holds it: the whole disk of a partition, a
/// device under a device-mapper or md device).
pub const BDEV_BACKS_PROTECTED: u8 = 1;
/// Lot 2.3a (the review of #647): `PROTECTED_BDEVS`' value for a character
/// device that reaches such a disk's blocks — its SCSI generic node
/// (`/dev/sg*`), its bsg node, its NVMe generic node (`/dev/ngXnY`) or
/// its NVMe controller (`/dev/nvmeX`). The map is keyed by the device
/// number alone: a block and a character device of one number share the
/// entry, each matching its own bit ([`bdev_entry_bit`]).
pub const BDEV_PASSTHROUGH_NODE: u8 = 2;

/// The entry bit an inode matches: [`BDEV_BACKS_PROTECTED`] for a block
/// device, [`BDEV_PASSTHROUGH_NODE`] for a character device.
#[inline(always)]
pub const fn bdev_entry_bit(block: bool) -> u8 {
    if block {
        BDEV_BACKS_PROTECTED
    } else {
        BDEV_PASSTHROUGH_NODE
    }
}

/// A raw access judged by [`bdev_verdict`]: a read-open, a write-open, a
/// passthrough command (`SG_IO`, an NVMe command: [`is_passthrough_ioctl`]).
pub const BDEV_ACCESS_READ: u8 = 0;
pub const BDEV_ACCESS_WRITE: u8 = 1;
pub const BDEV_ACCESS_PASSTHROUGH: u8 = 2;

/// `SG_IO`, `SCSI_IOCTL_SEND_COMMAND` (include/scsi/sg.h,
/// include/uapi/linux/../scsi/scsi_ioctl.h).
pub const SG_IO: u32 = 0x2285;
pub const SCSI_IOCTL_SEND_COMMAND: u32 = 1;
/// The NVMe ioctls' type (`'N'`) and the numbers of those that carry a
/// command (include/uapi/linux/nvme_ioctl.h: `ADMIN_CMD` 0x41,
/// `SUBMIT_IO` 0x42, `IO_CMD` 0x43, `ADMIN64_CMD` 0x47, `IO64_CMD` 0x48,
/// `IO64_CMD_VEC` 0x49), whatever the size their encoding carries.
pub const NVME_IOCTL_TYPE: u32 = 0x4E;

/// Whether `cmd` sends a device a command of its own: SCSI's `SG_IO` and
/// `SCSI_IOCTL_SEND_COMMAND` (a CAP_SYS_RAWIO caller's, whatever the open
/// mode), or one of NVMe's command ioctls (a CAP_SYS_ADMIN caller's, on a
/// read-only descriptor too) — each a write of any block, past the open's
/// mode.
#[inline(always)]
pub const fn is_passthrough_ioctl(cmd: u32) -> bool {
    if cmd == SG_IO || cmd == SCSI_IOCTL_SEND_COMMAND {
        return true;
    }
    (cmd >> 8) & 0xff == NVME_IOCTL_TYPE
        && matches!(cmd & 0xff, 0x41 | 0x42 | 0x43 | 0x47 | 0x48 | 0x49)
}

/// The verdict on a raw `access` ([`BDEV_ACCESS_READ`], `_WRITE`,
/// `_PASSTHROUGH`) to a device whose `PROTECTED_BDEVS` entry is `entry`
/// (`None`: not one of them), matched on `bit` ([`bdev_entry_bit`]), by a
/// caller outside the agent's family the window does not lift for
/// (`lifted`): the record's operation, 0 when nothing is recorded.
///
/// The decision of the review of #647 (a self-DoS otherwise: grub-install
/// on a BIOS host, LVM metadata, cryptsetup, tune2fs and resize2fs write
/// the disk of a mounted root): by default a write-open or a passthrough
/// command is let through and RECORDED ([`FS_OP_BDEV_WRITE_NOTED`],
/// [`FS_OP_BDEV_PASSTHROUGH_NOTED`], High), a read-open is nothing; under
/// the kernel-read option's block-device class (`kread_mask`:
/// `kernel-read-refuse`, the operator's strict choice) each is REFUSED
/// ([`FS_OP_BDEV_WRITE`], [`FS_OP_BDEV_PASSTHROUGH`], [`FS_OP_BDEV_READ`]).
/// A character node is judged at its write-open and its commands, never
/// at a read-open.
#[inline(always)]
pub const fn bdev_verdict(
    entry: Option<u8>,
    bit: u8,
    access: u8,
    kread_mask: u32,
    lifted: bool,
) -> u8 {
    let matched = match entry {
        Some(f) => f & bit != 0,
        None => false,
    };
    if !matched || lifted {
        return 0;
    }
    let strict = kread_mask & KERNEL_READ_BLOCK_DEVICE != 0;
    match access {
        BDEV_ACCESS_WRITE => {
            if strict {
                FS_OP_BDEV_WRITE
            } else {
                FS_OP_BDEV_WRITE_NOTED
            }
        }
        BDEV_ACCESS_PASSTHROUGH => {
            if strict {
                FS_OP_BDEV_PASSTHROUGH
            } else {
                FS_OP_BDEV_PASSTHROUGH_NOTED
            }
        }
        _ => {
            if strict && bit == BDEV_BACKS_PROTECTED {
                FS_OP_BDEV_READ
            } else {
                0
            }
        }
    }
}

/// Whether [`bdev_verdict`]'s operation refuses the access (the others
/// are recorded and let through).
#[inline(always)]
pub const fn bdev_refuses(op: u8) -> bool {
    matches!(
        op,
        FS_OP_BDEV_WRITE | FS_OP_BDEV_PASSTHROUGH | FS_OP_BDEV_READ
    )
}

// ── the ancestors and the key files (the ancestors, the key files) ────────────────────

/// Whether the rename or exchange of an inode whose `INODE_EXT` word is
/// `ext` (`None`: no entry) is refused for its own sake: an ancestor of
/// the agent's paths ([`INODE_EXT_NO_RENAME`]), for a caller outside the
/// agent's family (`family`), unless the window lifts it for the caller
/// (`lifted`) and the inode is not one the window keeps
/// ([`INODE_EXT_DIR_KEPT`]: the key files' directory and its ancestors).
#[inline(always)]
pub const fn ancestor_rename_verdict(ext: Option<u8>, lifted: bool, family: bool) -> bool {
    let ext = match ext {
        Some(e) => e,
        None => return false,
    };
    if ext & INODE_EXT_NO_RENAME == 0 || family {
        return false;
    }
    !lifted || ext & INODE_EXT_DIR_KEPT != 0
}

/// Whether the window keeps refusing what it lifts on an inode whose
/// `INODE_EXT` word is `ext` (the key files: `admin.pub`, the agent's signing
/// key): no window lifts their write, rename, removal or the key's read,
/// for anyone but the agent's family (who is let through before). The key
/// files' directory carries [`INODE_EXT_DIR_KEPT`] instead: a window keeps
/// its own rename, never what is done to its entries.
#[inline(always)]
pub const fn window_lift_kept(ext: Option<u8>) -> bool {
    match ext {
        Some(e) => e & INODE_EXT_WINDOW_KEPT != 0,
        None => false,
    }
}

/// The fix round 2 of #677 (N1): the protection of an inode with no
/// `PROTECTED_INODES` entry, by its `INODE_EXT` word. A key file
/// ([`INODE_EXT_WINDOW_KEPT`]) whose entry is gone stays refused, fail
/// closed — every write, change and (the key's: its number is one of the
/// read-protected ones) read — to all but the agent's family, inside a
/// window or not: a missing entry never leaves a key file open. Any other
/// inode with no entry is not protected (an enablement link's entry a
/// refused start withdrew lets the operator's `systemctl disable`
/// through; a masked boot has no hook at all).
#[inline(always)]
pub const fn kept_without_entry(ext: Option<u8>) -> Option<u8> {
    if window_lift_kept(ext) {
        Some(
            crate::wire::FS_PROTECT_MUTATE
                | crate::wire::FS_PROTECT_WRITE
                | crate::wire::FS_PROTECT_READ,
        )
    } else {
        None
    }
}

/// Lot 2.3a (the review of #647): the names of our units' enablement
/// links (`nn_linux`'s `ENABLEMENT_LINK_NAMES`, the same list).
pub const UNIT_LINK_NAMES: [&[u8]; 2] = [
    b"northnarrow-agent.service",
    b"northnarrow-watchdog.service",
];

/// A name of at most 31 bytes as four little-endian words, zero after its
/// end (as `bpf_probe_read_kernel_str` leaves a zeroed buffer).
pub const fn name_words4(n: &[u8]) -> [u64; 4] {
    let mut w = [0u64; 4];
    let mut i = 0;
    while i < n.len() && i < 31 {
        w[i / 8] |= (n[i] as u64) << ((i % 8) * 8);
        i += 1;
    }
    w
}

const UNIT_LINK_WORDS: [[u64; 4]; 2] = [
    name_words4(UNIT_LINK_NAMES[0]),
    name_words4(UNIT_LINK_NAMES[1]),
];

#[inline(always)]
const fn words_eq(a: &[u64; 4], b: &[u64; 4]) -> bool {
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
}

/// Whether a directory entry's name (`w`: [`name_words4`]) is one of
/// [`UNIT_LINK_NAMES`].
#[inline(always)]
pub const fn is_unit_link_name(w: &[u64; 4]) -> bool {
    words_eq(w, &UNIT_LINK_WORDS[0]) || words_eq(w, &UNIT_LINK_WORDS[1])
}

/// Whether the removal or the rename (in or out) of an entry named
/// `ours` ([`is_unit_link_name`]) in a directory whose `INODE_EXT` word is
/// `ext` is refused: a directory of our units' links
/// ([`INODE_EXT_UNIT_LINKS`]), for a caller outside the agent's family
/// (`family`) the window does not lift for (`lifted`) — the enablement
/// links' MUTATE protection, by name.
#[inline(always)]
pub const fn unit_link_verdict(ext: Option<u8>, ours: bool, lifted: bool, family: bool) -> bool {
    let ext = match ext {
        Some(e) => e,
        None => return false,
    };
    ext & INODE_EXT_UNIT_LINKS != 0 && ours && !lifted && !family
}

// ── lot 2.3b: the leases and the freeze ─────────────────────────────────

/// [`crate::wire::pin_name_hash`] of `n`, at compile time.
const fn name_hash(n: &[u8]) -> u64 {
    let mut h = crate::wire::PIN_NAME_HASH_SEED;
    let mut i = 0;
    while i < n.len() {
        h = (h ^ n[i] as u64).wrapping_mul(crate::wire::PIN_NAME_HASH_PRIME);
        i += 1;
    }
    h
}

/// The lease key of each of [`UNIT_LINK_NAMES`] (`WindowLease::name_hash`).
pub const UNIT_LINK_HASHES: [u64; 2] =
    [name_hash(UNIT_LINK_NAMES[0]), name_hash(UNIT_LINK_NAMES[1])];

/// The lease key of an entry named `w` ([`name_words4`]): one of our units'
/// enablement links' hashes ([`UNIT_LINK_HASHES`]), or `None` for any other
/// name (no lease names it).
#[inline(always)]
pub const fn unit_link_hash(w: &[u64; 4]) -> Option<u64> {
    if words_eq(w, &UNIT_LINK_WORDS[0]) {
        Some(UNIT_LINK_HASHES[0])
    } else if words_eq(w, &UNIT_LINK_WORDS[1]) {
        Some(UNIT_LINK_HASHES[1])
    } else {
        None
    }
}

/// Lot 2.3b (the single-use leases, the design's section 2): whether the
/// removal of an entry of one of our units' enablement links' directories
/// (`ext`: its directory's `INODE_EXT` word) named `w` by `caller` may use
/// a lease: PID 1 only (the leases are for its file actions; a member gets
/// the window's lift instead), a directory of our links, one of our links'
/// names. The lease itself is `WindowLease::usable_for`'s.
#[inline(always)]
pub const fn lease_applies(caller: u32, ext: Option<u8>, w: &[u64; 4]) -> Option<u64> {
    let ext = match ext {
        Some(e) => e,
        None => return None,
    };
    if caller != 1 || ext & INODE_EXT_UNIT_LINKS == 0 {
        return None;
    }
    unit_link_hash(w)
}

/// Lot 2.3b (D5): how many directories the kernel walks up from the object
/// an outsider changes (its own included), looking for a frozen mark. The
/// fix round of #654 (P2-2): the walk goes on to the file system's root,
/// at most this many levels; a walk that ends before it (this bound, a
/// disconnected dentry) is inconclusive, and refuses a code-class object
/// ([`freeze_refuses`]).
pub const FREEZE_WALK: u32 = 32;

/// The fix round of #654 (P2-2): how many of a name's last bytes the kernel
/// reads to judge its class ([`code_name_tail`]).
pub const CODE_TAIL: usize = 16;

/// A name's last bytes as the kernel reads them, in two registers (no
/// stack byte is indexed by a variable: 5.15's verifier refuses that) —
/// `last`, its last 8 bytes, `prev`, the 8 before them, each with the
/// byte nearer the end in the higher bits (the name's last byte in bits
/// 56..63 of `last`); a name shorter than 8 fills the low bits with zeros.
/// The `j`-th byte from the end (0: the last).
#[inline(always)]
pub const fn byte_from_end(last: u64, prev: u64, j: usize) -> u8 {
    if j < 8 {
        ((last >> (56 - 8 * j as u32)) & 0xff) as u8
    } else if j < 16 {
        ((prev >> (56 - 8 * (j as u32 - 8))) & 0xff) as u8
    } else {
        0
    }
}

/// `s` (at most 8 bytes) as a little-endian word: its first byte lowest.
const fn le(s: &[u8]) -> u64 {
    let mut v = 0u64;
    let mut i = 0;
    while i < s.len() && i < 8 {
        v |= (s[i] as u64) << (8 * i);
        i += 1;
    }
    v
}

/// Whether the name of `n` bytes, its end in `last`, ends with the suffix
/// whose little-endian word is `value` and whose length is `k` (1..=7).
#[inline(always)]
const fn ends_with_word(last: u64, n: usize, value: u64, k: u32) -> bool {
    n >= k as usize && (last >> (64 - 8 * k)) == value
}

/// The name suffixes of the code a member loads without executing the file
/// itself: shared objects, kernel modules (compressed too), the
/// interpreters' modules and `.pth` start-up files, shell libraries — each
/// as its little-endian word and its length (compared one by one, no table
/// indexed in the kernel).
const SO: (u64, u32) = (le(b".so"), 3);
const KO: (u64, u32) = (le(b".ko"), 3);
const KO_XZ: (u64, u32) = (le(b".ko.xz"), 6);
const KO_GZ: (u64, u32) = (le(b".ko.gz"), 6);
const KO_ZST: (u64, u32) = (le(b".ko.zst"), 7);
const PY: (u64, u32) = (le(b".py"), 3);
const PYC: (u64, u32) = (le(b".pyc"), 4);
const PYO: (u64, u32) = (le(b".pyo"), 4);
const PTH: (u64, u32) = (le(b".pth"), 4);
const PL: (u64, u32) = (le(b".pl"), 3);
const PM: (u64, u32) = (le(b".pm"), 3);
const RB: (u64, u32) = (le(b".rb"), 3);
const SH: (u64, u32) = (le(b".sh"), 3);
const LUA: (u64, u32) = (le(b".lua"), 4);

/// Whether a name of `n` bytes whose end is `last` and `prev`
/// ([`byte_from_end`]) ends with one of the code suffixes, or with a
/// versioned shared object's (`.so.6`, `.so.6.0.30`: `.so` then digits and
/// dots only, a digit among them).
#[inline(always)]
pub fn code_name_tail(last: u64, prev: u64, n: usize) -> bool {
    if n == 0 {
        return false;
    }
    let e = |w: (u64, u32)| ends_with_word(last, n, w.0, w.1);
    if e(SO)
        || e(KO)
        || e(KO_XZ)
        || e(KO_GZ)
        || e(KO_ZST)
        || e(PY)
        || e(PYC)
        || e(PYO)
        || e(PTH)
        || e(PL)
        || e(PM)
        || e(RB)
        || e(SH)
        || e(LUA)
    {
        return true;
    }
    // a versioned shared object: the trailing digits and dots stripped
    let seen = if n < CODE_TAIL { n } else { CODE_TAIL };
    let mut j = 0;
    let mut digit = false;
    while j < CODE_TAIL {
        if j >= seen {
            return false;
        }
        let b = byte_from_end(last, prev, j);
        if b.is_ascii_digit() {
            digit = true;
        } else if b != b'.' {
            break;
        }
        j += 1;
    }
    // `j` bytes stripped; the first of them a dot, `.so` right before
    digit
        && j > 0
        && j + 3 <= seen
        && byte_from_end(last, prev, j - 1) == b'.'
        && byte_from_end(last, prev, j) == b'o'
        && byte_from_end(last, prev, j + 1) == b's'
        && byte_from_end(last, prev, j + 2) == b'.'
}

/// Lot 2.8g's third re-check (N1): how long a package manager's temporary
/// suffix is — dpkg's `.dpkg-new` (a file of a package unpacked and not yet
/// renamed into place: a configuration file kept so until the package is
/// configured) and `.dpkg-tmp` (its backup of the file it replaces), rpm's
/// `;` and the transaction's id in 8 lowercase hexadecimal digits (rpm's
/// `";%08x"`: each file written so, then renamed into place).
pub const TEMP_SUFFIX: usize = 9;

/// dpkg's two temporary suffixes after their dot, each as a little-endian
/// word ([`le`]): the last 8 bytes of a name, as the kernel reads them.
const DPKG_NEW: u64 = le(b"dpkg-new");
const DPKG_TMP: u64 = le(b"dpkg-tmp");

/// Lot 2.8g's third re-check (N1): the length of the package manager's
/// temporary suffix ([`TEMP_SUFFIX`]) a name of `n` bytes whose end is
/// `last` and `prev` ([`byte_from_end`]) ends with — `.dpkg-new`,
/// `.dpkg-tmp`, or `;` and 8 lowercase hexadecimal digits — after a stem of
/// one byte at least; 0 for any other name. The freeze judges such a
/// temporary of a frozen name as the name itself (the kernel's
/// `name_frozen_at`), and its stem's class as the code's
/// ([`code_name_tail`]): a package manager writes the new content there
/// before it renames it into place, and what another process wrote into it
/// would be installed as it is.
#[inline(always)]
pub fn temp_suffix_len(last: u64, prev: u64, n: usize) -> usize {
    if n <= TEMP_SUFFIX {
        return 0;
    }
    let mark = byte_from_end(last, prev, 8);
    if mark == b'.' && (last == DPKG_NEW || last == DPKG_TMP) {
        return TEMP_SUFFIX;
    }
    if mark != b';' {
        return 0;
    }
    let mut j = 0;
    while j < 8 {
        let b = byte_from_end(last, prev, j);
        if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return 0;
        }
        j += 1;
    }
    TEMP_SUFFIX
}

/// [`temp_suffix_len`] of `name` as the host reads it: its stem (the name
/// without the package manager's temporary suffix), `None` for any other
/// name (the window ring's namer: a refused change of a frozen name's
/// temporary named with the frozen name).
pub fn temp_stem(name: &[u8]) -> Option<&[u8]> {
    let (last, prev, n) = name_words_from_end(name);
    match temp_suffix_len(last, prev, n) {
        0 => None,
        cut => Some(&name[..n - cut]),
    }
}

/// Whether the freeze judges `name` as code's (the kernel's
/// `name_is_code`, the host's tests): [`code_name_tail`] of the name, or of
/// its stem when it is a package manager's temporary ([`temp_stem`]: dpkg's
/// `x.py.dpkg-new`, rpm's `x.py;6578abcd`, code below a system prefix
/// before it is renamed into place).
pub fn freeze_name_is_code(name: &[u8]) -> bool {
    let named = temp_stem(name).unwrap_or(name);
    let (last, prev, n) = name_words_from_end(named);
    code_name_tail(last, prev, n)
}

/// [`code_name_tail`]'s two words of `name` (the host's tests, and what
/// the kernel reads).
pub const fn name_words_from_end(name: &[u8]) -> (u64, u64, usize) {
    let len = name.len();
    let mut last = 0u64;
    let mut prev = 0u64;
    let mut j = 0;
    while j < len && j < CODE_TAIL {
        let b = name[len - 1 - j] as u64;
        if j < 8 {
            last |= b << (56 - 8 * j);
        } else {
            prev |= b << (56 - 8 * (j - 8));
        }
        j += 1;
    }
    (last, prev, len)
}

/// `S_IFMT`, `S_IFREG` (include/uapi/linux/stat.h).
const S_IFMT: u16 = 0o170000;
const S_IFREG: u16 = 0o100000;

/// The fix round of #654 (P2-2, decision 6): a code-class object — a
/// regular file (`mode`, its `i_mode`; 0 for a name about to be made, then
/// only `name_code` decides) owned by root (`uid`) that is executable by
/// anyone, or whose name is code's ([`code_name_tail`]).
#[inline(always)]
pub const fn code_object(mode: u16, uid: u32, name_code: bool) -> bool {
    if mode == 0 {
        return name_code;
    }
    mode & S_IFMT == S_IFREG && uid == 0 && (mode & 0o111 != 0 || name_code)
}

/// `TMPFS_MAGIC`, `HUGETLBFS_MAGIC`, `SECRETMEM_MAGIC`, `BINFMTFS_MAGIC`
/// (include/uapi/linux/magic.h).
pub const TMPFS_MAGIC: u64 = 0x0102_1994;
pub const HUGETLBFS_MAGIC: u64 = 0x9584_58f6;
pub const SECRETMEM_MAGIC: u64 = 0x5345_434d;
pub const BINFMTFS_MAGIC: u64 = 0x4249_4e4d;

/// Whether a regular file whose dentry is its own parent (`IS_ROOT`) on a
/// super block of `magic` is a pseudo file — a `memfd`, a SysV segment, a
/// secret memory area: never a path's file, never frozen — rather than a
/// disconnected dentry (`open_by_handle_at` of a cold inode), whose place
/// the walk cannot read.
#[inline(always)]
pub const fn pseudo_file(magic: u64) -> bool {
    matches!(magic, TMPFS_MAGIC | HUGETLBFS_MAGIC | SECRETMEM_MAGIC)
}

/// `PIDFS_MAGIC`, `NSFS_MAGIC`, `ANON_INODE_FS_MAGIC`, `SOCKFS_MAGIC`,
/// `PIPEFS_MAGIC`, `DMA_BUF_MAGIC` (include/uapi/linux/magic.h) and the
/// aio rings' file system's (`AIO_RING_MAGIC`, fs/aio.c).
pub const PIDFS_MAGIC: u64 = 0x5049_4446;
pub const NSFS_MAGIC: u64 = 0x6e73_6673;
pub const ANON_INODE_FS_MAGIC: u64 = 0x0904_1934;
pub const SOCKFS_MAGIC: u64 = 0x534f_434b;
pub const PIPEFS_MAGIC: u64 = 0x5049_5045;
pub const DMA_BUF_MAGIC: u64 = 0x444d_4142;
pub const AIO_RING_MAGIC: u64 = 0xa10a_10a1;

/// Lot 2.8c: whether a super block of `magic` is one of the kernel's
/// internal file systems of kernel objects — a process (pidfs: a pidfd), a
/// namespace (nsfs), an anonymous inode (an eventfd, a timerfd, an
/// io_uring, a userfaultfd …), a socket, a pipe, a dma-buf, an aio ring, a
/// secret memory area — mounted by the kernel alone, whose files are
/// handles to those objects, never the system's code: the freeze (D5)
/// never judges them. By the super block (the kernel sets its magic), not
/// by the mode: inside a kernel that types its inodes (upstream 6.9+, so
/// Debian 13's 6.12 and Ubuntu 26.04's 7.0, and backports such as
/// AlmaLinux 9's 5.14) a pidfs inode is a root-owned regular file with
/// mode 0700 (`stat` hides the type), which [`code_object`] alone calls
/// code, and its dentry is its own parent, which the walk reads as a
/// disconnected file (fail closed): every pidfd open (`O_RDWR`) by an
/// outsider was refused while a window was open. A memfd and a SysV
/// segment (tmpfs, hugetlbfs) are not here: their magic is the one of the
/// file systems real code lives on ([`pseudo_file`] tells them apart).
#[inline(always)]
pub const fn kernel_object_fs(magic: u64) -> bool {
    matches!(
        magic,
        PIDFS_MAGIC
            | NSFS_MAGIC
            | ANON_INODE_FS_MAGIC
            | SOCKFS_MAGIC
            | PIPEFS_MAGIC
            | DMA_BUF_MAGIC
            | AIO_RING_MAGIC
            | SECRETMEM_MAGIC
    )
}

/// Lot 2.8f (F4 of the review of #682): whether a super block of `magic`
/// is a cgroup hierarchy's (cgroup2, or a v1 hierarchy;
/// `crate::wire::CGROUP2_SUPER_MAGIC`, `CGROUP_SUPER_MAGIC`): kernfs,
/// mounted by the kernel's cgroup code alone, whose entries are cgroup
/// directories and their control files, never the system's code, and
/// where no frozen path lives. A cgroup's id is its handle: an
/// `open_by_handle_at` of one is everyday work (systemd's
/// `cg_cgroupid_open`, the container runtimes, the tools that resolve a
/// cgroup id), and an outsider's was refused and signed `deny=read` while a
/// window per process tree was open. Asked by the handle rule only
/// (`nn_tree_handle_open`): [`kernel_object_fs`] stays the freeze's list,
/// which judges a cgroup2 object by its marks (the review of #682 pinned
/// it), and the cgroup files of the agent's units and of the window's
/// members keep their own refusals, judged after the handle rule.
#[inline(always)]
pub const fn cgroup_fs(magic: u64) -> bool {
    matches!(
        magic,
        crate::wire::CGROUP2_SUPER_MAGIC | crate::wire::CGROUP_SUPER_MAGIC
    )
}

/// The fix round of #654 (P2-2): the freeze's verdict once the walk has
/// ended — `marked`: a mark of the window froze the object on the way;
/// `inconclusive`: the walk ended before the file system's root (its bound,
/// a disconnected dentry, an unreadable parent); `code`: the object is
/// code-class ([`code_object`]). An inconclusive walk refuses code only.
#[inline(always)]
pub const fn freeze_refuses(marked: bool, inconclusive: bool, code: bool) -> bool {
    marked || (inconclusive && code)
}

/// `open_by_handle_at` on x86_64 (304), its x32 number, and on i386 (342,
/// a number x86_64 does not use): refused to an outsider while a window is
/// open (the fix round of #654, decision 6), at its `file_open`.
pub const NR_OPEN_BY_HANDLE_AT: u64 = 304;
pub const NR_OPEN_BY_HANDLE_AT_X32: u64 = 304 | 0x4000_0000;
pub const NR_OPEN_BY_HANDLE_AT_I386: u64 = 342;

/// Whether the system call `nr` (`pt_regs.orig_ax`) is `open_by_handle_at`.
/// Lot 2.8e (the mini-hunt of the third re-check of #685, NEW-3's
/// sibling): read as the kernel dispatches it — its low 32 bits (a 64-bit
/// call's upper bits are ignored by the entry, a 32-bit call's are zero);
/// the whole register compared let a call with upper bits set through
/// unjudged.
#[inline(always)]
pub const fn is_handle_open(nr: u64) -> bool {
    let nr = nr as u32 as u64;
    nr == NR_OPEN_BY_HANDLE_AT || nr == NR_OPEN_BY_HANDLE_AT_X32 || nr == NR_OPEN_BY_HANDLE_AT_I386
}

/// Lot 2.3b (D5, the freeze): whether the object at `level` directories
/// above what an outsider changes (0: the object itself) is frozen by the
/// window `generation`, its map value being `value` (`[generation,
/// FROZEN_*]`): a subtree at any level, the object alone at level 0, the
/// code below a system prefix (the fix round of #654: `code`, the object
/// is code-class, [`code_object`]) at any level, and only for the
/// generation in force (an earlier window's mark freezes nothing).
#[inline(always)]
pub const fn frozen_verdict(
    value: Option<&[u64; 2]>,
    generation: u64,
    level: u32,
    code: bool,
) -> bool {
    let v = match value {
        Some(v) => v,
        None => return false,
    };
    generation != 0
        && v[0] == generation
        && (v[1] & crate::wire::FROZEN_SUBTREE != 0
            || (level == 0 && v[1] & crate::wire::FROZEN_SELF != 0)
            || (code && v[1] & crate::wire::FROZEN_CODE != 0))
}

/// Lot 2.8g's fix round (a mark dies with its inode): a mark's value word —
/// its reach bits (`FROZEN_*`) and, when the file system gives one
/// (`igen`, `FS_IOC_GETVERSION`), the inode's `i_generation` above
/// [`crate::wire::FROZEN_IGEN`]. `None`: the mark is by number.
#[inline(always)]
pub const fn mark_word(reach: u64, igen: Option<u32>) -> u64 {
    let reach = reach & 0xffff_ffff & !crate::wire::FROZEN_IGEN;
    match igen {
        Some(g) => reach | crate::wire::FROZEN_IGEN | ((g as u64) << 32),
        None => reach,
    }
}

/// Lot 2.8g's fix round: whether a mark whose value word is `word` was
/// written for the inode the kernel holds, whose `i_generation` reads
/// `igen` — a number the file system freed (a frozen file a member
/// replaced in the window) and handed to a new object is another object,
/// which the mark never freezes. A mark by number (no
/// [`crate::wire::FROZEN_IGEN`]) applies to the number; a generation the
/// kernel cannot read applies the mark (fails closed).
#[inline(always)]
pub const fn mark_is_this_inode(word: u64, igen: Option<u32>) -> bool {
    if word & crate::wire::FROZEN_IGEN == 0 {
        return true;
    }
    match igen {
        Some(g) => (word >> 32) as u32 == g,
        None => true,
    }
}

/// Lot 2.8g's fix round: [`frozen_verdict`] for the inode the kernel holds
/// (`igen`, its `i_generation`; [`mark_is_this_inode`]).
#[inline(always)]
pub const fn frozen_verdict_of(
    value: Option<&[u64; 2]>,
    generation: u64,
    level: u32,
    code: bool,
    igen: Option<u32>,
) -> bool {
    match value {
        Some(v) => frozen_verdict(value, generation, level, code) && mark_is_this_inode(v[1], igen),
        None => false,
    }
}

/// Lot 2.8g's fix round: an ioctl that gives a file a new `i_generation`
/// (`FS_IOC_SETVERSION` `'v'` 2, ext4's own `SETVERSION` `'f'` 4 and
/// `SWAP_BOOT` `'f'` 17; by type and number: their 32-bit layouts too) —
/// which would void a mark written for the inode's generation: refused to
/// a process outside the tree while a window is open, on any file.
#[inline(always)]
pub const fn generation_ioctl(cmd: u32) -> bool {
    let ty = ((cmd >> 8) & 0xff) as u8;
    let nr = (cmd & 0xff) as u8;
    matches!((ty, nr), (b'v', 2) | (b'f', 4) | (b'f', 17))
}

// ── lot 2.8e: the freeze by the inode (D5's alias model) ───────────────

/// Whether `op` changes a file's content or attributes — a write, a
/// setattr, an extended attribute, a shared mapping of a descriptor opened
/// for writing — what the inode's own rule judges by the inode.
#[inline(always)]
pub const fn inode_content_op(op: u8) -> bool {
    matches!(
        op,
        crate::wire::FS_OP_WRITE
            | crate::wire::FS_OP_SETATTR
            | crate::wire::FS_OP_XATTR
            | crate::wire::FS_OP_SHARED_MAP
    )
}

/// Lot 2.8e (D5's alias model): the operations of `op` the inode's own
/// rule ([`inode_rule_refuses`]) judges once the walk has met no mark —
/// for a frozen file the census found with other names (`alias`, the
/// review of #685: [`alias_frozen`]: a hard link made before the window,
/// in a directory no mark covers) a change of its content or attributes
/// ([`inode_content_op`]) — removing, moving or linking one of its names
/// changes no frozen file; for a dentry that is its own parent
/// (`disconnected`: a handle's, named "/", whose place no walk reads) a
/// new name too (`linkat(AT_EMPTY_PATH)`).
#[inline(always)]
pub const fn inode_rule_judges(op: u8, disconnected: bool, alias: bool) -> bool {
    let content = inode_content_op(op);
    (alias && content) || (disconnected && (content || op == crate::wire::FS_OP_LINK))
}

/// Lot 2.8e: the inode's own rule. The review of #685 (F3): a frozen
/// regular file the census found with other names (`alias`) is judged by
/// its inode alone, whatever its owner, mode or device — the exact set,
/// no longer every root-owned file with several names on a device that
/// holds code (a container's layers, a backup's link tree, stay free). A
/// handle's dentry (`disconnected`), whose file no path can tell, falls
/// back to the owner and the device: a regular file (`mode`) owned by root
/// (`uid`) on a device that holds the window's code (`device_marked`:
/// [`device_frozen`]) — the system's code is root's, and a device with no
/// mark of the window has nothing frozen to reach (a memfd, a SysV
/// segment, a secret area: the kernel's internal mounts hold no mark).
#[inline(always)]
pub const fn inode_rule_refuses(
    op: u8,
    disconnected: bool,
    alias: bool,
    mode: u16,
    uid: u32,
    device_marked: bool,
) -> bool {
    (alias && inode_content_op(op))
        || (disconnected
            && device_marked
            && mode & S_IFMT == S_IFREG
            && uid == 0
            && inode_rule_judges(op, true, false))
}

/// The review of #685 (F3): the operation the inode's rule signs a
/// refusal with — the hook's own for a frozen file the census named
/// (`alias`: its change is a tamper of the code); for a handle's file, of
/// a class only (no path tells which file), its own code
/// ([`crate::wire::FS_OP_FREEZE_HANDLE`]: an impairment, never a COMBAT
/// lock on its own — knfsd writes an export through a cold handle too).
#[inline(always)]
pub const fn inode_rule_signs(op: u8, alias: bool) -> u8 {
    if alias && inode_content_op(op) {
        op
    } else {
        crate::wire::FS_OP_FREEZE_HANDLE
    }
}

/// The review of #685 (F3): whether an alias mark (`FROZEN_ALIASES`'
/// value: the generation that wrote it, and — lot 2.8g's fix round — the
/// file's own `i_generation`, [`mark_word`]) is the window's, for the inode
/// the kernel holds (`igen`: [`mark_is_this_inode`] — a hard-linked frozen
/// file a package replaces in the window frees its number for a new file).
#[inline(always)]
pub const fn alias_frozen(value: Option<&[u64; 2]>, generation: u64, igen: Option<u32>) -> bool {
    match value {
        Some(v) => generation != 0 && v[0] == generation && mark_is_this_inode(v[1], igen),
        None => false,
    }
}

// ── lot 2.8g's second re-check (P1-B): a member's move into the code ──

/// A freeze question's flag, above the `FS_OP_*` byte of its `operation`
/// word: the question a lifted member of the open window asks — whether
/// the change would be frozen for a process outside the tree — answered
/// with nothing signed.
pub const FREEZE_ASK: u64 = 1 << 8;
/// With [`FREEZE_ASK`]: the place only — frozen for any object there (a
/// subtree's mark met on the walk, a frozen name), whatever the object's
/// class: no prefix's code mark counts.
pub const FREEZE_PLACE: u64 = 1 << 9;
/// Lot 2.8g's third re-check (N1): an outsider's change of an object that is
/// a package manager's temporary of a frozen name ([`temp_suffix_len`]),
/// judged so before the walk — refused at the walk's first level as the
/// frozen name is, signed with the object's own key. Never with
/// [`FREEZE_ASK`].
pub const FREEZE_THROUGH: u64 = 1 << 10;

/// [`moved_verdict`]'s answers: nothing to do; mark the moved file by its
/// inode (`FROZEN_ALIASES`, the window's generation and the file's
/// `i_generation`); refuse the rename, signed `FS_OP_FREEZE_MOVE`.
pub const MOVED_LET: u8 = 0;
pub const MOVED_MARK: u8 = 1;
pub const MOVED_REFUSE: u8 = 2;

/// Lot 2.8g's second re-check (P1-B): a lifted member's rename of the
/// object whose `i_mode` is `mode` (0: unread, judged as a regular file)
/// to a place frozen for it (`into_frozen`: as the freeze judges an
/// outsider's change there — a frozen name, a subtree, a prefix's code for
/// a code-class file) from a place that holds every object (`from_frozen`:
/// a subtree's mark or a frozen name — an earlier name of a file there was
/// marked by the census, and no outsider can make one inside the window).
/// A regular file moved from anywhere else may have a second name an
/// outsider made before the move (ldconfig reuses its temporary cache; a
/// link made between a temporary's creation and its mode), or a writable
/// shared mapping of it: once frozen by its new name, a write through the
/// second name would be judged by that name's place, and a store through
/// the mapping by nothing. So the file is marked frozen by its inode for
/// the rest of the window ([`MOVED_MARK`]) — and the move refused when its
/// count of writable shared mappings (`mapped`, `i_mmap_writable`; `None`
/// unread) is above 0 or cannot be read ([`MOVED_REFUSE`]). A directory, a
/// link or a device moves no content another name could change.
#[inline(always)]
pub const fn moved_verdict(
    mode: u16,
    into_frozen: bool,
    from_frozen: bool,
    mapped: Option<u32>,
) -> u8 {
    let regular = mode == 0 || mode & S_IFMT == S_IFREG;
    if !regular || !into_frozen || from_frozen {
        return MOVED_LET;
    }
    match mapped {
        Some(n) if (n as i32) <= 0 => MOVED_MARK,
        _ => MOVED_REFUSE,
    }
}

/// Lot 2.8g's third re-check (N2): a refused move's record word
/// (`FS_OP_FREEZE_MOVE`'s `target_dev`): the moved file's device (the
/// kernel's, 32 bits) and, above it, the member's operation refused —
/// `FS_OP_RENAME`, `FS_OP_LINK` or `FS_OP_SETATTR` (a mode or an owner that
/// makes the file code where it is). [`freeze_move_parts`] reads it.
#[inline(always)]
pub const fn freeze_move_word(dev: u64, op: u8) -> u64 {
    (dev & 0xffff_ffff) | ((op as u64) << 32)
}

/// [`freeze_move_word`]'s device and operation (0: a record of a build
/// that did not carry it).
pub const fn freeze_move_parts(word: u64) -> (u32, u8) {
    ((word & 0xffff_ffff) as u32, ((word >> 32) & 0xff) as u8)
}

/// Whether the move [`moved_verdict`] answered `verdict` for is refused,
/// its mark written (`marked`) or not: a mark the kernel could not write
/// (the map full) refuses — never a file put into the code unmarked.
#[inline(always)]
pub const fn moved_refuses(verdict: u8, marked: bool) -> bool {
    verdict == MOVED_REFUSE || (verdict == MOVED_MARK && !marked)
}

/// The review of #685 (F1, F9): whether an outsider's unmount (`lazy`:
/// `MNT_DETACH`) or move (`moving`) of a mount whose root's mark is
/// `value` changes what holds the frozen code, for the window
/// `generation`: a root carrying a subtree's or an object's own mark (a
/// cover laid over a frozen or held path before the window, or a copy of
/// one) — except a `detached` tree that is moved (an `open_tree` clone:
/// moving it reveals nothing any attached namespace sees); a root carrying
/// only the root's hold ([`crate::wire::FROZEN_HOLD`]: a copy of `/`, a
/// second mount of the root device) only for a lazy unmount — which takes
/// the copies of other mounts with it, and reaches PID 1's by propagation —
/// and (the re-check of #685, N1) for the move of an attached one: `/`
/// itself, which the kernel never moves, is the source of a
/// `MOVE_MOUNT_SET_GROUP` (the hook cannot tell the flag), the regroup
/// that lets an unmount elsewhere propagate onto a cover. Whatever
/// submounts it has when the hook runs: the hook runs before the
/// kernel locks the namespace, and a submount added meanwhile would be
/// taken too (the review's adversarial pass, A7); a plain unmount of a
/// mount with submounts fails (`EBUSY`) under that lock. Where the mount
/// sits is the caller's (`mount_guard::tree_umount_reaches_members`); what
/// a hold of `/` alone is signed as, [`held_sign`].
#[inline(always)]
pub const fn held_verdict(
    value: Option<&[u64; 2]>,
    generation: u64,
    lazy: bool,
    moving: bool,
    detached: bool,
) -> bool {
    let v = match value {
        Some(v) => v,
        None => return false,
    };
    if generation == 0 || v[0] != generation || (moving && detached) {
        return false;
    }
    if v[1] & (crate::wire::FROZEN_SUBTREE | crate::wire::FROZEN_SELF) != 0 {
        return true;
    }
    v[1] & crate::wire::FROZEN_HOLD != 0 && (lazy || moving)
}

/// The re-check of #685 (N5): what a mount [`held_verdict`] holds is signed
/// as — a cover's root (a subtree's or an object's own mark)
/// [`crate::wire::FS_OP_FREEZE_MOUNT`], decisive; the root's hold alone (a
/// second view of `/`: a backup's bind, a chroot helper's) an impairment,
/// [`crate::wire::FS_OP_FREEZE_HOLD`] — refused all the same, never a
/// COMBAT lock on its own.
#[inline(always)]
pub const fn held_sign(value: Option<&[u64; 2]>) -> u8 {
    match value {
        Some(v) if v[1] & (crate::wire::FROZEN_SUBTREE | crate::wire::FROZEN_SELF) != 0 => {
            crate::wire::FS_OP_FREEZE_MOUNT
        }
        _ => crate::wire::FS_OP_FREEZE_HOLD,
    }
}

/// The re-check of #685 (N1): `mount_guard::tree_umount_frozen` — the
/// unmount takes a mount that holds the frozen code (`FROZEN_MOUNTS`): the
/// mount itself, one at its place by propagation, or one of either below
/// it (a lazy unmount).
pub const FROZEN_MOUNT_TAKES: u64 = 1;
/// … or a lazy unmount's subtree was not read whole
/// (`mount_guard::SUBTREE_MAX`) where what lies past the mounts read can
/// reach a held mount ([`frozen_below`]).
pub const FROZEN_MOUNT_UNREAD: u64 = 2;

/// The re-check of #685 (N1, N5): what an outsider's unmount in a window
/// is refused and signed as (0: let through) — `root` the sign of its
/// root's hold ([`held_sign`], 0 when [`held_verdict`] holds nothing or the
/// mount reaches no member), `takes` what `tree_umount_frozen` found. One
/// that takes a mount holding the frozen code is decisive
/// ([`crate::wire::FS_OP_FREEZE_MOUNT`]), whatever its root; a subtree not
/// read whole that can reach one an impairment
/// ([`crate::wire::FS_OP_FREEZE_HOLD`]: refused, fails closed — more than
/// `SUBTREE_MAX` mounts lazily unmounted in a window, [`frozen_below`]).
#[inline(always)]
pub const fn frozen_umount_sign(root: u8, takes: u64) -> u8 {
    if takes == FROZEN_MOUNT_TAKES {
        return crate::wire::FS_OP_FREEZE_MOUNT;
    }
    if root != 0 {
        return root;
    }
    if takes == FROZEN_MOUNT_UNREAD {
        return crate::wire::FS_OP_FREEZE_HOLD;
    }
    0
}

/// The re-check of #685 (N1): whether a `FROZEN_MOUNTS` entry (its value:
/// the generation that wrote it) is the window's.
#[inline(always)]
pub const fn frozen_mount(value: Option<&u64>, generation: u64) -> bool {
    match value {
        Some(g) => generation != 0 && *g == generation,
        None => false,
    }
}

/// The re-check of #685 (N1): what the unmount of one mount takes, for the
/// freeze (`mount_guard::Tree::below`, read only as far as needed): it is a
/// mount that holds the frozen code (`by_id`: its id in `FROZEN_MOUNTS`),
/// or it sits at such a mount's place (`at_place`: its place under any
/// group) under a parent in a peer group (`group`, 0: none) — the kernel
/// takes the mount at that place under every peer and slave of the parent,
/// whatever mount it is ([`crate::mount_guard::BELOW_TAKES`]); else the
/// parent's group.
#[inline(always)]
pub fn frozen_below_of(
    by_id: impl FnOnce() -> bool,
    group: u32,
    at_place: impl FnOnce() -> bool,
) -> u64 {
    if by_id() || (group != 0 && at_place()) {
        return crate::mount_guard::BELOW_TAKES;
    }
    group as u64
}

/// The re-check of #685 (N1): a lazy unmount's subtree as the freeze
/// judges it (`mount_guard::umount_below` with [`frozen_below_of`]):
/// [`FROZEN_MOUNT_TAKES`]; [`FROZEN_MOUNT_UNREAD`] when it was not read
/// whole and can reach a held mount — the mount guard's rule
/// (`mount_guard::below_takes_held`): in a guarded namespace (`guarded`:
/// PID 1's, where a copy may lie behind private mounts), or past a mount
/// read under a parent in a peer group; or 0. A container runtime's old
/// root (`pivot_root`, then `umount2(MNT_DETACH)`: every mount a slave or
/// private, in a namespace of its own) is let through, however many
/// mounts it has — and so is a subtree whose first `SUBTREE_MAX` mounts
/// are private in a namespace the guard does not watch (declared: the
/// known limitations).
#[inline(always)]
pub const fn frozen_below(b: crate::mount_guard::Below, guarded: bool) -> u64 {
    match b {
        crate::mount_guard::Below::Takes => FROZEN_MOUNT_TAKES,
        crate::mount_guard::Below::Unread { reaches } if guarded || reaches => FROZEN_MOUNT_UNREAD,
        crate::mount_guard::Below::Unread { .. } | crate::mount_guard::Below::Clear => 0,
    }
}

/// The re-check of #685 (N1): a `move_mount` the kernel could take as
/// `MOVE_MOUNT_SET_GROUP` (`do_set_group`: both paths a mount's root, one
/// super block, the target private, the source in a peer group; the hook
/// does not see the flag) — the regroup that makes an unmount at a place
/// below the target propagate onto the source's peers: a cover there taken
/// with no LSM call. A source only a slave (`from_group` 0) makes the
/// target a slave: nothing propagates back. A plain move of that shape
/// (onto a mount's root) is refused with it, in a window, by an outsider.
#[inline(always)]
pub const fn regroup_shape(
    from_root: bool,
    to_root: bool,
    same_sb: bool,
    from_group: u32,
    to_group: u32,
) -> bool {
    from_root && to_root && same_sb && from_group != 0 && to_group == 0
}

/// The re-check of #685 (N1): a detached tree, for the move judge — a
/// mount its own parent (its namespace's root) in no guarded namespace: an
/// `open_tree` clone's anonymous one, whose move reveals nothing. PID 1's
/// `/` (the guard's `GUARD_HOST`), the agent's and the watchdog's roots
/// are never detached: their move is the source of a regroup.
#[inline(always)]
pub const fn tree_detached(parent_is_self: bool, guarded: bool) -> bool {
    parent_is_self && !guarded
}

/// The re-check of #685 (N2): `TREE_MMAP_INTENT`'s value — the file
/// `mmap_file` judged (0: none) and the number of the system call it ran
/// in ([`MMAP_INTENT_NR_UNKNOWN`] where the registers cannot be read). Its
/// second re-check (R1): the thread's own value (BPF task storage).
pub const MMAP_INTENT_WORDS: usize = 2;
/// The system call's number where it cannot be read (no
/// `pt_regs.orig_ax` offset: x86_64 only).
pub const MMAP_INTENT_NR_UNKNOWN: u64 = u64::MAX;

/// The re-check of #685 (N2): whether `mmap_addr` judges the thread's
/// intent again — only in the system call that set it (`set_nr`, `now_nr`
/// the current one): a stale intent (a call that failed between the two
/// hooks) is never judged by a later `brk`, `mremap`, `shmat` or stack
/// growth on a file that may be gone; dropped there.
#[inline(always)]
pub const fn intent_follows(set_nr: u64, now_nr: u64) -> bool {
    set_nr == now_nr
}

/// The system calls whose `mmap_file` can record an intent, in x86_64's
/// table (x32's are the same numbers with `epg::X32_SYSCALL_BIT`):
/// `mmap`, `shmat` and `remap_file_pages` (which calls the hook since 6.12,
/// and where a stable kernel took that fix).
pub const MMAP_INTENT_CALLS: [u64; 3] = [9, 30, 216];

/// The third re-check of #685 (NEW-3): the same calls in the 32-bit table
/// (`int 0x80`, `sysenter`: `TS_COMPAT` set while one runs) — `old_mmap`
/// (90), `mmap2` (192), `ipc` (117: its `SHMAT`), `remap_file_pages` (257)
/// and `shmat` (397, a call of its own since 5.1)
/// (arch/x86/entry/syscalls/syscall_32.tbl).
pub const MMAP_INTENT_CALLS_IA32: [u64; 5] = [90, 117, 192, 257, 397];

#[inline(always)]
const fn x64_intent_call(nr: u64) -> bool {
    nr == MMAP_INTENT_CALLS[0] || nr == MMAP_INTENT_CALLS[1] || nr == MMAP_INTENT_CALLS[2]
}

#[inline(always)]
const fn ia32_intent_call(nr: u64) -> bool {
    nr == MMAP_INTENT_CALLS_IA32[0]
        || nr == MMAP_INTENT_CALLS_IA32[1]
        || nr == MMAP_INTENT_CALLS_IA32[2]
        || nr == MMAP_INTENT_CALLS_IA32[3]
        || nr == MMAP_INTENT_CALLS_IA32[4]
}

/// The second re-check of #685 (R1): whether the current system call may
/// carry an intent to judge on `mmap_addr` — `now_nr`, the thread's
/// `pt_regs.orig_ax` ([`MMAP_INTENT_NR_UNKNOWN`]: unread, any call:
/// closed); `compat`, `TS_COMPAT` (`None`: unread — a call of either table
/// may). Its third re-check (NEW-3): by the call's ABI, as the kernel
/// dispatches it (`epg::split_abi` on the number's low 32 bits — the
/// kernel's `(int)orig_ax`, whatever a 64-bit caller left in the high
/// ones): a 32-bit call's numbers ([`MMAP_INTENT_CALLS_IA32`]), an x32
/// call's (the x86_64 ones with the x32 bit), x86_64's
/// ([`MMAP_INTENT_CALLS`]). A call that cannot (`mremap`, `brk`, an exec's
/// own mappings, in any table) is never refused for an intent that could
/// not be read.
#[inline(always)]
pub const fn intent_may_follow(now_nr: u64, compat: Option<bool>) -> bool {
    if now_nr == MMAP_INTENT_NR_UNKNOWN {
        return true;
    }
    let raw = now_nr as u32;
    match compat {
        None => {
            let (_, nr) = crate::epg::split_abi(raw, false);
            x64_intent_call(nr as u64) || ia32_intent_call(raw as u64)
        }
        Some(compat) => {
            let (abi_, nr) = crate::epg::split_abi(raw, compat);
            if abi_ == crate::epg::abi::IA32 {
                ia32_intent_call(nr as u64)
            } else {
                x64_intent_call(nr as u64)
            }
        }
    }
}

/// The third re-check of #685 (NEW-1): at most this many intents live at
/// once on the host — the threads in a mapping call between its
/// `mmap_file` and its second check (`TREE_MMAP_LIVE`, a hash of their
/// tasks whose entry count the kernel keeps: the cap is its
/// `max_entries`). Each costs the agent's memory cgroup its task-storage
/// value and its entry (at most 512 bytes): at most 16 MiB, whatever the
/// number of threads. Past it no intent is recorded: as a record the
/// kernel could not make ([`intent_unrecorded`]). Its fourth re-check
/// (NEW-B): an intent lives from `mmap_file` to `mmap_addr` only (the
/// second check ends it; the call's end, for a call that fails before),
/// and only for a file on a device the freeze can judge
/// ([`intent_device_judged`]).
pub const MMAP_INTENT_LIVE_MAX: u32 = 32_768;

/// Lot 2.8i (the fifth re-check of #685, R-1): the live intents kept for
/// the callers of uid 0 — the unprivileged callers' calls share the rest
/// ([`MMAP_INTENT_USER_MAX`]). A user who held every slot (threads kept
/// between the two checks of a mapping of a file of their own on a device
/// the freeze judges, `/var/tmp`) made every later call's record fail, so
/// every grant was refused while they held them — a failed upgrade's
/// rollback included. Now the users' calls never take these slots: root's
/// (the package managers', the installer's, journald's) are recorded
/// whatever users hold, and a lost mapping is never a user's.
pub const MMAP_INTENT_ROOT_RESERVE: u32 = 4_096;

/// Lot 2.8i (R-1): at most this many of the live intents are unprivileged
/// callers' at once (`TREE_MMAP_LIVE_USER`, a hash of their tasks whose
/// entry count the kernel keeps, reserved before the one of every intent:
/// [`intent_user_share`]). Past it the call is refused on its own
/// ([`INTENT_SHARE_REFUSED`]) — never let through unfollowed, never counted
/// against a grant. Its entries cost the agent's memory cgroup at most
/// 64 bytes each (2 MiB more).
pub const MMAP_INTENT_USER_MAX: u32 = MMAP_INTENT_LIVE_MAX - MMAP_INTENT_ROOT_RESERVE;

/// Lot 2.8i (R-1): whether a shared writable mapping call's intent is
/// reserved in the unprivileged callers' share first — a caller whose real
/// uid (the initial namespace's: a user namespace's root is its owner's
/// uid) is not 0, neither one of the agent's family nor a member of a
/// window's tree (a maintainer script run as another user keeps the path
/// it had: its mapping is never refused for the share).
#[inline(always)]
pub const fn intent_user_share(uid: u32, family: bool, member: bool) -> bool {
    uid != 0 && !family && !member
}

/// Lot 2.8i (R-1): `intent_record`'s answer when the unprivileged callers'
/// share refused the reservation (full: `-E2BIG`, or the kernel's insert
/// failed): the call is refused on its own (`-EAGAIN`), signed
/// `FS_OP_SHARED_MAP_UNFOLLOWED` — never counted (`TREE_MMAP_LOST`). A
/// positive value, which no kernel errno and no other answer (0, an
/// errno's negative) is.
pub const INTENT_SHARE_REFUSED: i64 = 1;

/// Lot 2.8i (R-1): whether `intent_record`'s answer refuses the call for
/// the unprivileged callers' share ([`INTENT_SHARE_REFUSED`]).
#[inline(always)]
pub const fn intent_share_refuses(rc: i64) -> bool {
    rc == INTENT_SHARE_REFUSED
}

/// The third re-check of #685 (NEW-1): a thread's reservation of one of
/// the [`MMAP_INTENT_LIVE_MAX`] live intents, from the kernel's answer to
/// the insert of its task (`BPF_NOEXIST`): made now ([`INTENT_RESERVED_NEW`]:
/// 0), already the thread's ([`INTENT_RESERVED_HELD`]: `-EEXIST`), or none
/// — no record then: the cap reached ([`INTENT_RESERVE_FULL`]: `-E2BIG`),
/// or (its fourth re-check, P3-1) the entry not made for another reason
/// ([`INTENT_RESERVE_FAILED`]: `-ENOMEM`, a bucket busy on that CPU — named
/// by its errno, never as the cap).
pub const INTENT_RESERVED_NEW: u8 = 0;
pub const INTENT_RESERVED_HELD: u8 = 1;
pub const INTENT_RESERVE_FULL: u8 = 2;
pub const INTENT_RESERVE_FAILED: u8 = 3;
/// `EEXIST` (include/uapi/asm-generic/errno-base.h).
pub const EEXIST: i64 = 17;
/// `E2BIG`: a hash map's insert past its `max_entries`.
pub const E2BIG: i64 = 7;

#[inline(always)]
pub const fn intent_reserved(insert_rc: i64) -> u8 {
    if insert_rc == 0 {
        INTENT_RESERVED_NEW
    } else if insert_rc == -EEXIST {
        INTENT_RESERVED_HELD
    } else if insert_rc == -E2BIG {
        INTENT_RESERVE_FULL
    } else {
        INTENT_RESERVE_FAILED
    }
}

/// The fourth re-check of #685 (P3-1): whether a reservation's answer
/// ([`intent_reserved`]) leaves the call without a record.
#[inline(always)]
pub const fn intent_unreserved(reserved: u8) -> bool {
    reserved == INTENT_RESERVE_FULL || reserved == INTENT_RESERVE_FAILED
}

/// The third re-check of #685 (NEW-1): whether the end of a mapping call
/// gives the thread's reservation back, from the kernel's answer to the
/// delete of its intent — only for a value deleted now (0): none
/// (`-ENOENT`) means nothing of it was reserved by this call, and a value
/// the kernel could not delete (before 6.2, its lock of task storage held
/// on this CPU: `-EBUSY`) stays reserved, counted, until the thread's next
/// mapping call ends or the thread is freed.
#[inline(always)]
pub const fn intent_end_releases(delete_rc: i64) -> bool {
    delete_rc == 0
}

/// The fourth re-check of #685 (NEW-B): the key of `TREE_CODE_DEVS` that
/// says the agent wrote the set (0 is no super block's device: the
/// kernel's anonymous devices start at minor 1).
pub const CODE_DEVS_WRITTEN: u64 = 0;

/// The fourth re-check of #685 (NEW-B): whether a shared mapping of a file
/// opened for writing records an intent — only where the freeze could
/// judge it at `mmap_addr`: a file on a device that holds a mark of the
/// freeze (`TREE_CODE_DEVS`, the devices of every mark of the plan: the
/// walk's marks, the names' directories, the devices' own and the census's
/// aliases all sit on the file's own device). `written`: the agent wrote
/// the set (until then every file records one: closed); `dev`: the file's
/// device as the inode key reads it (0: unread — closed); `listed`: the
/// device is in the set. A user's FUSE file, a tmpfs of `/dev/shm`,
/// `/run/user` or `/tmp`, a SysV segment or a memfd never takes one of the
/// [`MMAP_INTENT_LIVE_MAX`] slots.
#[inline(always)]
pub const fn intent_device_judged(written: bool, dev: u64, listed: bool) -> bool {
    !written || dev == 0 || listed
}

/// The second re-check of #685 (R1): an intent the kernel could not record
/// — the thread's own value (`TREE_MMAP_INTENT`, BPF task storage, freed
/// with the thread: no table any process can fill) not made (memory); its
/// third re-check (NEW-1): or not reserved, [`MMAP_INTENT_LIVE_MAX`]
/// intents live — for the agent's own family: nothing, the freeze never
/// judges it.
pub const INTENT_UNRECORDED_PASS: u8 = 0;
/// Anyone else the freeze does not judge now (outside a window, or a
/// member the window lifts for): the mapping let through and counted
/// (`TREE_MMAP_LOST`); the next window's grant is refused, named — the
/// fail-closed point is the window, never a mapping made outside one.
pub const INTENT_UNRECORDED_COUNT: u8 = 1;
/// A caller the freeze judges now (an outsider in a window, pending or
/// open): this call refused, signed `FS_OP_SHARED_MAP_UNFOLLOWED`.
pub const INTENT_UNRECORDED_REFUSE: u8 = 2;

/// The second re-check of #685 (R1): what a shared writable mapping whose
/// intent could not be recorded gets ([`INTENT_UNRECORDED_PASS`],
/// [`INTENT_UNRECORDED_COUNT`], [`INTENT_UNRECORDED_REFUSE`]): `family`,
/// the caller one of the agent's own processes; `judged`, the freeze judges
/// the caller now (an outsider in a window: never the family).
#[inline(always)]
pub const fn intent_unrecorded(family: bool, judged: bool) -> u8 {
    if family {
        INTENT_UNRECORDED_PASS
    } else if judged {
        INTENT_UNRECORDED_REFUSE
    } else {
        INTENT_UNRECORDED_COUNT
    }
}

/// The fourth re-check of #685 (P3-1): why an intent was not recorded,
/// from `intent_record`'s answer (the reservation's insert errno, or 0
/// when the reservation was made and the thread's value was not): the
/// value not made ([`LOST_CAUSE_VALUE`]: no memory; before 6.2, the
/// kernel's lock of task storage busy on that CPU — the helper cannot tell
/// which), the cap ([`LOST_CAUSE_CAP`]: `-E2BIG`), or another errno
/// ([`LOST_CAUSE_ERR`]: counted with it, the errno kept).
pub const LOST_CAUSE_VALUE: u8 = 0;
pub const LOST_CAUSE_CAP: u8 = 1;
pub const LOST_CAUSE_ERR: u8 = 2;

#[inline(always)]
pub const fn lost_cause(rc: i64) -> u8 {
    if rc == 0 {
        LOST_CAUSE_VALUE
    } else if rc == -E2BIG {
        LOST_CAUSE_CAP
    } else {
        LOST_CAUSE_ERR
    }
}

/// The second re-check of #685 (R1): `TREE_MMAP_LOST`'s slots. The
/// programs' (per CPU, increments only): [`MMAP_LOST_COUNT`], the mappings
/// counted ([`INTENT_UNRECORDED_COUNT`]); of them (its third and fourth
/// re-checks) [`MMAP_LOST_CAP`], past the cap, and [`MMAP_LOST_ERR`],
/// whose reservation the kernel refused with another errno (the last one
/// at [`MMAP_LOST_ERRNO`]). The agent's (its own writes, the same in every
/// CPU's slot): [`MMAP_LOST_ACK`], the count it last answered;
/// [`MMAP_LOST_AGENT`], the mappings it counted itself
/// ([`mmap_lost_lowered`]: at a start that did not carry an earlier set's
/// intents over, at a change of the code's devices) with their causes'
/// bits at [`MMAP_LOST_AGENT_CAUSES`] ([`LOST_BY_IN_FLIGHT`] …) since its
/// last answer; the causes' counts at its last answer
/// ([`MMAP_LOST_CAP_ACK`], [`MMAP_LOST_ERR_ACK`], [`MMAP_LOST_AGENT_ACK`]:
/// a refusal names its own causes, never an earlier one's); and
/// [`MMAP_LOST_HANDOVER`], 1 once a start of this pin root checked its
/// predecessor's intents (a restart in it does not count them again).
pub const MMAP_LOST_SLOTS: u32 = 11;
/// The programs' count.
pub const MMAP_LOST_COUNT: u32 = 0;
/// The agent's answer.
pub const MMAP_LOST_ACK: u32 = 1;
/// The programs' count of the losses past the cap.
pub const MMAP_LOST_CAP: u32 = 2;
/// The agent's own count.
pub const MMAP_LOST_AGENT: u32 = 3;
/// The programs' count of the reservations refused with another errno.
pub const MMAP_LOST_ERR: u32 = 4;
/// The last such errno (positive), per CPU.
pub const MMAP_LOST_ERRNO: u32 = 5;
/// [`MMAP_LOST_CAP`]'s sum at the agent's last answer.
pub const MMAP_LOST_CAP_ACK: u32 = 6;
/// [`MMAP_LOST_ERR`]'s sum at the agent's last answer.
pub const MMAP_LOST_ERR_ACK: u32 = 7;
/// [`MMAP_LOST_AGENT`] at the agent's last answer.
pub const MMAP_LOST_AGENT_ACK: u32 = 8;
/// The causes of the agent's own counts since its last answer (bits).
pub const MMAP_LOST_AGENT_CAUSES: u32 = 9;
/// 1: a start of this pin root checked its predecessor's intents.
pub const MMAP_LOST_HANDOVER: u32 = 10;

/// The fourth re-check of #685: the causes of the agent's own counts
/// ([`MMAP_LOST_AGENT_CAUSES`]) — a mapping call still between its two
/// checks across a change of sets (NEW-A: an upgrade's handover, or the
/// intents' pin gone), the predecessor's own count not yet answered by a
/// grant (carried over), an earlier set's count that could not be read
/// (one counted: closed), a device added to the code's devices (NEW-B:
/// calls on it were not recorded before).
pub const LOST_BY_IN_FLIGHT: u64 = 1;
pub const LOST_BY_CARRIED: u64 = 2;
pub const LOST_BY_UNREAD: u64 = 4;
pub const LOST_BY_DEVICES: u64 = 8;

/// The fourth re-check of #685 (NEW-A): the answer that makes the next
/// grant refuse `n` more mappings ([`mmap_lost_refuses`]) — the agent's own
/// count, lowered from its last answer (`answered`), so that what the
/// programs counted since stays counted too.
#[inline(always)]
pub const fn mmap_lost_lowered(answered: u64, n: u64) -> u64 {
    answered.wrapping_sub(n)
}

/// The fourth re-check of #685 (NEW-A, b): the words every refusal for the
/// lost mappings' count begins with (`mmap_lost` in the agent): what the
/// installer's rollback reads to ask for its window once more — the count
/// is answered with the refusal, so asking again opens the window when no
/// other mapping is lost (deploy/install.sh `txn_new_window`;
/// xtask/tests/install_scripts.rs keeps the two equal).
pub const MMAP_LOST_REFUSAL_MARK: &str = "the lost-mapping count moved:";

/// The second re-check of #685 (R1): whether a grant is refused for the
/// shared writable mappings whose second check was lost — `counted`, the
/// programs' sum (every CPU's [`MMAP_LOST_COUNT`]) read once the grant's
/// census has run; `answered`, the agent's ([`MMAP_LOST_ACK`], one CPU's
/// slot). Any
/// difference (a wrapped sum included) refuses: one such mapping since the
/// last refusal could have been linked after the census.
#[inline(always)]
pub const fn mmap_lost_refuses(counted: u64, answered: u64) -> bool {
    counted != answered
}

// ── the review of #685 (F2): the census of the frozen code ─────────────

/// `FROZEN_CENSUS`' words (`[u64; CENSUS_SLOT_WORDS]`, one slot): the
/// two threads whose `stat`s the kernel counts, written by the agent (0:
/// none) — one walks the subtrees' regions ([`CENSUS_SUBTREE`]), the
/// other the prefixes' ([`CENSUS_CODE`]): the region is the thread's, no
/// word changed during a walk — then one block of
/// [`CENSUS_BLOCK_WORDS`] per region ([`census_block`]) of what
/// `tree_census` counted there: the frozen regular files seen, those
/// whose count could not be read, those with a shared mapping of a
/// descriptor opened for writing (`address_space.i_mmap_writable` above
/// 0), and the first [`CENSUS_HIT_KEYS`] of these by `(dev, ino)`. Then
/// (the review's adversarial pass, B5) the census's own file by `(dev,
/// ino)` ([`CENSUS_CANARY`], the agent's: a `memfd` it maps shared and
/// writable [`CENSUS_CANARY_MAPS`] times) and what the kernel read of its
/// count ([`CENSUS_CANARY_READ`], [`canary_word`]): the count, its offset
/// and this kernel's accounting proved on a file whose count is known.
pub const CENSUS_TID_SUBTREE: u32 = 0;
pub const CENSUS_TID_CODE: u32 = 1;
pub const CENSUS_SEEN: u32 = 0;
pub const CENSUS_UNREAD: u32 = 1;
pub const CENSUS_HITS: u32 = 2;
pub const CENSUS_HIT: u32 = 3;
pub const CENSUS_HIT_KEYS: u32 = 4;
pub const CENSUS_BLOCK_WORDS: u32 = CENSUS_HIT + 2 * CENSUS_HIT_KEYS;
pub const CENSUS_CANARY: u32 = 2 + 2 * CENSUS_BLOCK_WORDS;
pub const CENSUS_CANARY_READ: u32 = CENSUS_CANARY + 2;
pub const CENSUS_SLOT_WORDS: usize = (CENSUS_CANARY_READ + 1) as usize;
pub const CENSUS_CANARY_MAPS: u32 = 2;

/// What the kernel writes of the census's own file's count
/// ([`CENSUS_CANARY_READ`]): the count plus one (0: the file not seen),
/// all ones when it could not be read.
#[inline(always)]
pub const fn canary_word(count: Option<u32>) -> u64 {
    match count {
        Some(c) => c as u64 + 1,
        None => u64::MAX,
    }
}

/// The first word of `region`'s block in the census's slot.
#[inline(always)]
pub const fn census_block(region: u64) -> usize {
    if region == CENSUS_CODE {
        (2 + CENSUS_BLOCK_WORDS) as usize
    } else {
        2
    }
}

/// The census's regions: below a subtree's mark (every regular file is
/// frozen), below a prefix's mark only (the code-class objects,
/// [`code_object`]).
pub const CENSUS_NONE: u64 = 0;
pub const CENSUS_SUBTREE: u64 = 1;
pub const CENSUS_CODE: u64 = 2;

/// The review of #685 (F2): whether the census counts the object of
/// `mode`, `uid` and code name (`name_code`) its walk `stat`ed in
/// `region` — a frozen regular file, as the freeze's marks freeze it. The
/// kernel's count and the agent's are the same function of the same
/// object: they differ only when the kernel did not see a `stat` (the
/// program not attached) or read another object (an unread field: a mode
/// read 0 is no regular file).
#[inline(always)]
pub const fn census_counts(region: u64, mode: u16, uid: u32, name_code: bool) -> bool {
    if mode & S_IFMT != S_IFREG {
        return false;
    }
    match region {
        CENSUS_SUBTREE => true,
        CENSUS_CODE => code_object(mode, uid, name_code),
        _ => false,
    }
}

/// Lot 2.8e: the `FROZEN_INODES` key of a device's mark (`ino` 0: no file
/// system gives it to a file).
#[inline(always)]
pub const fn device_mark_key(dev: u64) -> crate::wire::InodeKey {
    crate::wire::InodeKey { dev, ino: 0 }
}

/// Lot 2.8e: whether a device's mark (`value`, [`device_mark_key`]'s) is
/// the window's (`generation`): the device holds the code it freezes.
#[inline(always)]
pub const fn device_frozen(value: Option<&[u64; 2]>, generation: u64) -> bool {
    match value {
        Some(v) => generation != 0 && v[0] == generation && v[1] & crate::wire::FROZEN_DEVICE != 0,
        None => false,
    }
}

/// `MAP_TYPE`, `MAP_SHARED`, `MAP_SHARED_VALIDATE` (include/uapi/linux/mman.h).
pub const MAP_TYPE: u64 = 0x0f;
pub const MAP_SHARED: u64 = 0x01;
pub const MAP_SHARED_VALIDATE: u64 = 0x03;

/// Lot 2.8e (A6): whether an `mmap` of `flags` is a shared mapping — its
/// stores reach the file, and no hook sees one: judged at the `mmap` (a
/// descriptor opened for writing) and at an `mprotect` adding `PROT_WRITE`.
#[inline(always)]
pub const fn shared_mapping(flags: u64) -> bool {
    matches!(flags & MAP_TYPE, MAP_SHARED | MAP_SHARED_VALIDATE)
}

// ── records ────────────────────────────────────────────────────────────

/// A refusal's context class (the design's section 7): no tree window in
/// force ([`DENIAL_WINDOW_NONE`]); one in force, and the caller outside its
/// tree ([`DENIAL_WINDOW_OUTSIDER`], High — lot 2.8h: a read-mode access
/// Low, as outside a window) or a member it keeps the refusal for
/// ([`DENIAL_WINDOW_KEPT`]).
#[inline(always)]
pub const fn denial_class(tree_in_force: bool, member: bool) -> u8 {
    if !tree_in_force {
        DENIAL_WINDOW_NONE
    } else if member {
        DENIAL_WINDOW_KEPT
    } else {
        DENIAL_WINDOW_OUTSIDER
    }
}

/// Whether a record of `operation` takes a window class
/// ([`denial_class`]; an outsider's also a window record, High): a refusal
/// only. A record of what was let through (`wire::is_let_through`: a fatal
/// signal to the agent's family, a mount or an unmount noted, a block
/// device's raw write recorded) is no "outsider refused".
#[inline(always)]
pub const fn window_classes(operation: u8) -> bool {
    !crate::wire::is_let_through(operation)
}

// ── a new instance (task_kill) ─────────────────────────────────────────

/// How long a process running the agent's or the watchdog's binary is
/// protected by `task_kill` before it registers, at most: until it
/// registers in the pinned `PROTECTED_PIDS` (into its predecessor's map,
/// before its bootstraps: a second or two) or exits, capped at 60 s (the
/// review of #647: a fixed 10 s did not hold under load — one vCPU, a
/// real-time spinner, a slow verifier — and left a start killable).
pub const NEW_INSTANCE_NS: u64 = 60_000_000_000;

/// Whether `task_kill` protects a target that is not a protected pid: it
/// runs one of our binaries (`role`: `OWN_EXE_INODES`' role of its
/// executable, 0 for none), it is not that role's live holder (`holder`:
/// the role's `ROLE_TGIDS` slot; `tgid`: the target's), it was started
/// for its role (`for_role`: systemd's start of the role's unit — a child
/// of PID 1 in that unit's own cgroup, lot 374's test), and it has not
/// registered yet within [`NEW_INSTANCE_NS`] (`age_ns`; `None`: its start
/// unread, protected). A holder that is no longer a protected pid, a
/// process run by hand or by a test or by `install.sh` (not systemd's
/// start of the unit), and one past the cap, are signalled as before; the
/// window lifts the protection for the processes it lifts. The new
/// binary's inode after an upgrade (`OWN_EXE_INODES`) is marked by the
/// new instance's own start, re-marked by the upgrade flow in lot 2.4.
#[inline(always)]
pub const fn new_instance_protected(
    role: u8,
    holder: Option<u32>,
    tgid: u32,
    for_role: bool,
    age_ns: Option<u64>,
) -> bool {
    if role == 0 || !for_role {
        return false;
    }
    if matches!(holder, Some(h) if h == tgid) {
        return false;
    }
    match age_ns {
        Some(a) => a < NEW_INSTANCE_NS,
        None => true,
    }
}

// ── the fatal signals (lot 330 a) ──────────────────────────────────────

/// Whether `sig`'s default action ends the process (terminate, or core
/// dump) or stops it: every signal but `SIGCHLD`, `SIGCONT`, `SIGURG` and
/// `SIGWINCH` (ignored or continue by default), and 0 (no signal). The
/// real-time signals (32 to 64) terminate by default.
#[inline(always)]
pub const fn fatal_or_stop_by_default(sig: i32) -> bool {
    matches!(sig, 1..=16 | 19..=22 | 24..=27 | 29..=64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Named test (the fix round 2 of #677, N1): a key file whose
    /// `PROTECTED_INODES` entry is gone is still refused every write,
    /// change and read (fail closed); an inode that is no key file and has
    /// no entry is not protected — an ancestor, the key files' directory,
    /// an enablement links' directory (whose withdrawn entries are the
    /// operator's way out after a refused start).
    #[test]
    fn a_key_file_without_its_entry_stays_refused() {
        use crate::wire::{
            FS_OP_READ, FS_OP_RENAME, FS_OP_SETATTR, FS_OP_UNLINK, FS_OP_WRITE, fs_protect_required,
        };
        let flags = kept_without_entry(Some(INODE_EXT_WINDOW_KEPT)).expect("kept");
        for op in [
            FS_OP_WRITE,
            FS_OP_READ,
            FS_OP_UNLINK,
            FS_OP_RENAME,
            FS_OP_SETATTR,
        ] {
            assert_ne!(flags & fs_protect_required(op), 0, "op {op}");
        }
        assert!(kept_without_entry(Some(INODE_EXT_WINDOW_KEPT | INODE_EXT_NO_RENAME)).is_some());
        for ext in [
            None,
            Some(0),
            Some(INODE_EXT_NO_RENAME),
            Some(INODE_EXT_DIR_KEPT | INODE_EXT_NO_RENAME),
            Some(INODE_EXT_UNIT_LINKS | INODE_EXT_NO_RENAME),
        ] {
            assert_eq!(kept_without_entry(ext), None, "{ext:?}");
        }
    }
    use crate::exec_marks::{CODE_NOT_ROOT, CODE_WRITABLE, S_IFREG};
    use crate::wire::{TREE_MEMBER_ROOT, WINDOW_AGENT_GRACE_NS};

    /// A session nonce no literal names (CodeQL
    /// `rust/hard-coded-cryptographic-value`, as lot 2.2's `test_nonce`).
    fn test_nonce() -> u32 {
        let pid = std::process::id();
        pid.rotate_left(7) ^ pid
    }
    const NOW: u64 = 1_000_000_000_000;

    fn grant() -> FsGrantV2 {
        FsGrantV2 {
            nonce: test_nonce(),
            root_tgid: 4242,
            generation: 7,
            expires_boot_ns: NOW + 60_000_000_000,
            root_start_ticks: 1234,
            heartbeat_boot_ns: NOW - 1_000_000_000,
            first_grant_boot_ns: NOW - 2_000_000_000,
        }
    }

    fn member(start: u64, generation: u64) -> TreeMember {
        TreeMember {
            start_ticks: start,
            generation,
            flags: 0,
            _pad: 0,
        }
    }

    const CLEAN: CallerFacts = CallerFacts {
        read: true,
        traced: false,
        seccomp_mode: 0,
        ns_initial: true,
    };

    #[test]
    fn a_member_of_the_generation_is_lifted() {
        let g = grant();
        let m = member(99, 7);
        assert_eq!(
            member_verdict(&g, Some(&m), 99, false, CLEAN, NOW, test_nonce()),
            MEMBER_LIFT
        );
    }

    #[test]
    fn an_outsider_or_a_stale_entry_is_not_lifted_nor_evicted() {
        let g = grant();
        assert_eq!(
            member_verdict(&g, None, 99, false, CLEAN, NOW, test_nonce()),
            MEMBER_NONE
        );
        // an entry of an earlier window
        let old = member(99, 6);
        assert_eq!(
            member_verdict(&g, Some(&old), 99, false, CLEAN, NOW, test_nonce()),
            MEMBER_NONE
        );
        // a reused tgid: another start
        let m = member(99, 7);
        assert_eq!(
            member_verdict(&g, Some(&m), 100, false, CLEAN, NOW, test_nonce()),
            MEMBER_NONE
        );
        // an io_uring worker of a member: no lift, its process stays
        assert_eq!(
            member_verdict(&g, Some(&m), 99, true, CLEAN, NOW, test_nonce()),
            MEMBER_NONE
        );
        // another boot's session
        assert_eq!(
            member_verdict(
                &g,
                Some(&m),
                99,
                false,
                CLEAN,
                NOW,
                test_nonce().wrapping_add(1)
            ),
            MEMBER_NONE
        );
        // past the deadline
        assert_eq!(
            member_verdict(
                &g,
                Some(&m),
                99,
                false,
                CLEAN,
                g.expires_boot_ns,
                test_nonce()
            ),
            MEMBER_NONE
        );
        // the agent's heartbeat stale: the window closed itself
        let late = g.heartbeat_boot_ns + WINDOW_AGENT_GRACE_NS;
        let mut g2 = g;
        g2.expires_boot_ns = late + 1;
        assert_eq!(
            member_verdict(&g2, Some(&m), 99, false, CLEAN, late, test_nonce()),
            MEMBER_NONE
        );
    }

    #[test]
    fn a_traced_filtered_or_namespaced_member_leaves() {
        let g = grant();
        let m = member(99, 7);
        let traced = CallerFacts {
            traced: true,
            ..CLEAN
        };
        assert_eq!(
            member_verdict(&g, Some(&m), 99, false, traced, NOW, test_nonce()),
            EVICT_TRACED
        );
        let filtered = CallerFacts {
            seccomp_mode: 2,
            ..CLEAN
        };
        assert_eq!(
            member_verdict(&g, Some(&m), 99, false, filtered, NOW, test_nonce()),
            EVICT_SECCOMP
        );
        let strict = CallerFacts {
            seccomp_mode: 1,
            ..CLEAN
        };
        assert_eq!(
            member_verdict(&g, Some(&m), 99, false, strict, NOW, test_nonce()),
            EVICT_SECCOMP
        );
        let ns = CallerFacts {
            ns_initial: false,
            ..CLEAN
        };
        assert_eq!(
            member_verdict(&g, Some(&m), 99, false, ns, NOW, test_nonce()),
            EVICT_NAMESPACE
        );
        let unread = CallerFacts {
            read: false,
            ..CLEAN
        };
        assert_eq!(
            member_verdict(&g, Some(&m), 99, false, unread, NOW, test_nonce()),
            EVICT_UNREAD
        );
        // an outsider's facts never evict anything
        assert_eq!(
            member_verdict(&g, None, 99, false, traced, NOW, test_nonce()),
            MEMBER_NONE
        );
    }

    #[test]
    fn the_reasons_are_distinct_and_above_the_verdicts() {
        let r = [
            EVICT_TRACED,
            EVICT_SECCOMP,
            EVICT_NAMESPACE,
            EVICT_UNREAD,
            EVICT_EXEC,
            EVICT_MAP,
            EVICT_ENV,
            EVICT_FULL,
        ];
        for (i, a) in r.iter().enumerate() {
            assert!(*a > MEMBER_NONE && *a < 0x100);
            for b in &r[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_ne!(MEMBER_LIFT, MEMBER_NONE);
    }

    #[test]
    fn grant_in_force_ignores_the_heartbeat_only() {
        let g = grant();
        assert!(grant_in_force(&g, NOW, test_nonce()));
        assert!(!grant_in_force(&g, NOW, test_nonce().wrapping_add(1)));
        assert!(!grant_in_force(&g, g.expires_boot_ns, test_nonce()));
        assert!(grant_in_force(&g, g.expires_boot_ns - 1, test_nonce()));
        let none = FsGrantV2 { generation: 0, ..g };
        assert!(!grant_in_force(&none, NOW, test_nonce()));
        let unset = FsGrantV2 {
            nonce: FsGrantV2::default().nonce,
            ..g
        };
        assert!(!grant_in_force(&unset, NOW, 0));
        // a stale heartbeat: still in force (the host-wide grant stays off)
        let stale = FsGrantV2 {
            heartbeat_boot_ns: 0,
            ..g
        };
        assert!(grant_in_force(&stale, NOW, test_nonce()));
        assert!(!stale.active(NOW, test_nonce()));
    }

    #[test]
    fn a_window_the_kernel_closed() {
        assert!(window_closed(
            &[u64::from(test_nonce()), 7],
            test_nonce(),
            7
        ));
        assert!(!window_closed(
            &[u64::from(test_nonce()), 6],
            test_nonce(),
            7
        ));
        assert!(!window_closed(
            &[u64::from(test_nonce()) + 1, 7],
            test_nonce(),
            7
        ));
        assert!(!window_closed(&[0, 0], 0, 0));
        assert!(!window_closed(
            &[u64::from(test_nonce()), 0],
            test_nonce(),
            0
        ));
    }

    #[test]
    fn a_child_joins_only_from_a_lifted_member_and_not_as_a_thread() {
        assert!(child_joins(MEMBER_LIFT, 11, 10));
        assert!(!child_joins(MEMBER_NONE, 11, 10));
        assert!(!child_joins(EVICT_TRACED, 11, 10));
        assert!(!child_joins(MEMBER_LIFT, 10, 10));
        assert!(!child_joins(MEMBER_LIFT, 0, 10));
    }

    #[test]
    fn an_entry_is_removed_only_for_its_own_process() {
        let m = member(500, 7);
        assert!(entry_is_process(&m, 500));
        assert!(!entry_is_process(&m, 501));
    }

    #[test]
    fn the_root_is_its_tgid_and_its_start() {
        let g = grant();
        assert!(is_root(&g, 4242, 1234));
        assert!(!is_root(&g, 4242, 1235));
        assert!(!is_root(&g, 4243, 1234));
        let none = FsGrantV2 { generation: 0, ..g };
        assert!(!is_root(&none, 4242, 1234));
        let _ = TREE_MEMBER_ROOT;
    }

    fn file(mode: u32, uid: u32) -> CodeFacts {
        CodeFacts {
            mode,
            uid,
            nlink: Some(1),
            magic: 0xef53,
            virtiofs: false,
            foreign_sb: false,
            idmapped: false,
        }
    }

    #[test]
    fn the_exec_rule_judges_the_file_then_its_directory() {
        let sys = file(S_IFREG | 0o755, 0);
        assert_eq!(exec_verdict(&sys, Some(0o040755)), CODE_TRUSTED);
        // /tmp: sticky and writable by others
        assert_eq!(exec_verdict(&sys, Some(0o041777)), CODE_UNSAFE_DIR);
        // sticky only, or writable by others only
        assert_eq!(exec_verdict(&sys, Some(0o041755)), CODE_UNSAFE_DIR);
        assert_eq!(exec_verdict(&sys, Some(0o040757)), CODE_UNSAFE_DIR);
        // a group-writable directory is the file test's business, not this one
        assert_eq!(exec_verdict(&sys, Some(0o040775)), CODE_TRUSTED);
        // unread: fail closed
        assert_eq!(exec_verdict(&sys, None), CODE_UNSAFE_DIR);
        // the file's own reasons first
        assert_eq!(
            exec_verdict(&file(S_IFREG | 0o755, 1000), Some(0o040755)),
            CODE_NOT_ROOT
        );
        assert_eq!(
            exec_verdict(&file(S_IFREG | 0o777, 0), Some(0o041777)),
            CODE_WRITABLE
        );
        const { assert!(CODE_UNSAFE_DIR > crate::exec_marks::CODE_IDMAPPED) };
    }

    #[test]
    fn the_dangerous_variables_are_matched_by_their_names() {
        for v in [
            &b"LD_PRELOAD=/tmp/x.so"[..],
            b"LD_LIBRARY_PATH=/opt",
            b"LD_AUDIT=a",
            b"BASH_ENV=/tmp/rc",
            b"ENV=/tmp/rc",
            b"PYTHONPATH=/tmp",
            b"PYTHONSTARTUP=/tmp/s.py",
            b"PERL5LIB=/tmp",
            b"PERL5OPT=-Mx",
            b"PERLLIB=/tmp",
            b"GCONV_PATH=/tmp",
            b"GETCONF_DIR=/tmp",
            b"GLIBC_TUNABLES=glibc.malloc.x=1",
            b"HOSTALIASES=/tmp/h",
            b"LOCALDOMAIN=x",
            b"LOCPATH=/tmp",
            b"MALLOC_ARENA_MAX=2",
            b"MALLOC_CHECK_=3",
            b"NIS_PATH=x",
            b"NLSPATH=/tmp",
            b"RESOLV_HOST_CONF=/tmp/r",
            b"RES_OPTIONS=debug",
            b"TZDIR=/tmp",
            b"ENV=",
        ] {
            assert!(env_var_dangerous(v), "{}", String::from_utf8_lossy(v));
        }
        for v in [
            &b"PATH=/usr/bin"[..],
            b"HOME=/root",
            b"LANG=C.UTF-8",
            b"ENVIRONMENT=prod",
            b"LD=ld.gold",
            b"XLD_PRELOAD=x",
            b"PYTHONPATHS=x",
            b"PYTHONDONTWRITEBYTECODE=1",
            b"TZ=UTC",
            b"MALLOC=x",
            b"BASH_ENVX=1",
            b"RESOLV_HOST_CONFX=1",
            b"DEBIAN_FRONTEND=noninteractive",
            b"",
        ] {
            assert!(!env_var_dangerous(v), "{}", String::from_utf8_lossy(v));
        }
    }

    #[test]
    fn every_dangerous_name_fits_the_head() {
        for p in DANGEROUS_ENV {
            assert!(p.len() <= ENV_HEAD);
            assert!(env_var_dangerous(p));
            // one byte short is not the name (the families aside)
            let short = &p[..p.len() - 1];
            if p.ends_with(b"=") {
                assert!(!env_var_dangerous(short), "{}", String::from_utf8_lossy(p));
            }
        }
    }

    #[test]
    fn the_environment_bounds() {
        assert!(env_within_bounds(2048, 40, 300, true));
        assert!(env_within_bounds(
            ENV_MAX_BYTES,
            ENV_MAX_VARS,
            ENV_VAR_MAX - 1,
            true
        ));
        assert!(!env_within_bounds(ENV_MAX_BYTES + 1, 40, 300, true));
        assert!(!env_within_bounds(2048, ENV_MAX_VARS + 1, 300, true));
        assert!(!env_within_bounds(2048, 40, ENV_VAR_MAX, true));
        assert!(!env_within_bounds(2048, 40, 300, false));
    }

    #[test]
    fn a_protected_block_device_records_foreign_writes_and_refuses_them_under_the_option() {
        let p = Some(BDEV_BACKS_PROTECTED);
        let b = BDEV_BACKS_PROTECTED;
        let strict = KERNEL_READ_BLOCK_DEVICE;
        // by default: a write-open and a passthrough command recorded, let through
        assert_eq!(
            bdev_verdict(p, b, BDEV_ACCESS_WRITE, 0, false),
            FS_OP_BDEV_WRITE_NOTED
        );
        assert_eq!(
            bdev_verdict(p, b, BDEV_ACCESS_PASSTHROUGH, 0, false),
            FS_OP_BDEV_PASSTHROUGH_NOTED
        );
        assert_eq!(bdev_verdict(p, b, BDEV_ACCESS_READ, 0, false), 0);
        assert!(!bdev_refuses(FS_OP_BDEV_WRITE_NOTED));
        assert!(!bdev_refuses(FS_OP_BDEV_PASSTHROUGH_NOTED));
        // under the kernel-read option's block-device class: each refused
        assert_eq!(
            bdev_verdict(p, b, BDEV_ACCESS_WRITE, strict, false),
            FS_OP_BDEV_WRITE
        );
        assert_eq!(
            bdev_verdict(p, b, BDEV_ACCESS_PASSTHROUGH, strict, false),
            FS_OP_BDEV_PASSTHROUGH
        );
        assert_eq!(
            bdev_verdict(p, b, BDEV_ACCESS_READ, strict, false),
            FS_OP_BDEV_READ
        );
        assert!(bdev_refuses(FS_OP_BDEV_WRITE));
        assert!(bdev_refuses(FS_OP_BDEV_PASSTHROUGH));
        assert!(bdev_refuses(FS_OP_BDEV_READ));
        // another class of the option is not the block devices'
        assert_eq!(
            bdev_verdict(p, b, BDEV_ACCESS_WRITE, !KERNEL_READ_BLOCK_DEVICE, false),
            FS_OP_BDEV_WRITE_NOTED
        );
        assert_eq!(
            bdev_verdict(p, b, BDEV_ACCESS_READ, !KERNEL_READ_BLOCK_DEVICE, false),
            0
        );
        // lifted for a member of the window
        for a in [BDEV_ACCESS_READ, BDEV_ACCESS_WRITE, BDEV_ACCESS_PASSTHROUGH] {
            assert_eq!(bdev_verdict(p, b, a, strict, true), 0);
            assert_eq!(bdev_verdict(p, b, a, 0, true), 0);
        }
        // another device, or an entry without the bit
        assert_eq!(bdev_verdict(None, b, BDEV_ACCESS_WRITE, strict, false), 0);
        assert_eq!(
            bdev_verdict(Some(0), b, BDEV_ACCESS_WRITE, strict, false),
            0
        );
    }

    #[test]
    fn a_disk_s_passthrough_nodes_are_judged_at_their_commands_and_writes_not_their_reads() {
        let c = bdev_entry_bit(false);
        assert_eq!(c, BDEV_PASSTHROUGH_NODE);
        assert_eq!(bdev_entry_bit(true), BDEV_BACKS_PROTECTED);
        let node = Some(BDEV_PASSTHROUGH_NODE);
        let strict = KERNEL_READ_BLOCK_DEVICE;
        assert_eq!(
            bdev_verdict(node, c, BDEV_ACCESS_PASSTHROUGH, 0, false),
            FS_OP_BDEV_PASSTHROUGH_NOTED
        );
        assert_eq!(
            bdev_verdict(node, c, BDEV_ACCESS_PASSTHROUGH, strict, false),
            FS_OP_BDEV_PASSTHROUGH
        );
        // the sg node's write interface sends commands too
        assert_eq!(
            bdev_verdict(node, c, BDEV_ACCESS_WRITE, strict, false),
            FS_OP_BDEV_WRITE
        );
        assert_eq!(bdev_verdict(node, c, BDEV_ACCESS_READ, strict, false), 0);
        // one number, two devices: each matches its own bit
        assert_eq!(
            bdev_verdict(node, BDEV_BACKS_PROTECTED, BDEV_ACCESS_WRITE, strict, false),
            0
        );
        assert_eq!(
            bdev_verdict(
                Some(BDEV_BACKS_PROTECTED),
                c,
                BDEV_ACCESS_PASSTHROUGH,
                strict,
                false
            ),
            0
        );
        let both = Some(BDEV_BACKS_PROTECTED | BDEV_PASSTHROUGH_NODE);
        assert_eq!(
            bdev_verdict(both, c, BDEV_ACCESS_WRITE, 0, false),
            FS_OP_BDEV_WRITE_NOTED
        );
    }

    #[test]
    fn the_passthrough_ioctls_are_scsi_s_and_nvme_s_commands() {
        // NVME_IOCTL_ADMIN_CMD, SUBMIT_IO, IO_CMD, ADMIN64_CMD, IO64_CMD, IO64_CMD_VEC
        for cmd in [
            0xC048_4E41u32,
            0x4030_4E42,
            0xC048_4E43,
            0xC050_4E47,
            0xC050_4E48,
            0xC050_4E49,
        ] {
            assert!(is_passthrough_ioctl(cmd), "{cmd:#x}");
        }
        assert!(is_passthrough_ioctl(SG_IO));
        assert!(is_passthrough_ioctl(SCSI_IOCTL_SEND_COMMAND));
        // NVME_IOCTL_ID, RESET, RESCAN; BLKGETSIZE64, BLKFLSBUF; FS_IOC_SETFLAGS; SG_GET_VERSION_NUM
        for cmd in [
            0x4E40u32,
            0x4E44,
            0x4E46,
            0x8008_1272,
            0x1261,
            0x4008_6602,
            0x2282,
            0,
        ] {
            assert!(!is_passthrough_ioctl(cmd), "{cmd:#x}");
        }
    }

    #[test]
    fn an_ancestor_rename_is_refused_and_kept_for_the_key_directories() {
        let anc = Some(INODE_EXT_NO_RENAME);
        let kept = Some(INODE_EXT_NO_RENAME | INODE_EXT_DIR_KEPT);
        assert!(ancestor_rename_verdict(anc, false, false));
        assert!(!ancestor_rename_verdict(anc, true, false));
        assert!(!ancestor_rename_verdict(anc, false, true));
        assert!(ancestor_rename_verdict(kept, true, false));
        assert!(!ancestor_rename_verdict(kept, true, true));
        assert!(!ancestor_rename_verdict(None, false, false));
        // a key file is no ancestor: its rename is the protected file's
        assert!(!ancestor_rename_verdict(
            Some(INODE_EXT_WINDOW_KEPT),
            false,
            false
        ));
        // a file's kept bit keeps no directory's rename
        assert!(!ancestor_rename_verdict(
            Some(INODE_EXT_NO_RENAME | INODE_EXT_WINDOW_KEPT),
            true,
            false
        ));
    }

    #[test]
    fn the_key_files_are_kept_by_any_window() {
        assert!(window_lift_kept(Some(INODE_EXT_WINDOW_KEPT)));
        assert!(window_lift_kept(Some(
            INODE_EXT_WINDOW_KEPT | INODE_EXT_NO_RENAME
        )));
        assert!(!window_lift_kept(Some(INODE_EXT_NO_RENAME)));
        // the key files' directory: what is done to its entries is lifted
        assert!(!window_lift_kept(Some(
            INODE_EXT_NO_RENAME | INODE_EXT_DIR_KEPT
        )));
        assert!(!window_lift_kept(None));
    }

    #[test]
    fn the_denial_class() {
        assert_eq!(denial_class(false, false), DENIAL_WINDOW_NONE);
        assert_eq!(denial_class(false, true), DENIAL_WINDOW_NONE);
        assert_eq!(denial_class(true, false), DENIAL_WINDOW_OUTSIDER);
        assert_eq!(denial_class(true, true), DENIAL_WINDOW_KEPT);
    }

    /// Lot 2.3a: a new instance is protected before it registers; the
    /// role's live holder, a process of no binary of ours and one past its
    /// first seconds are not (the fixtures' teardown, a helper left behind).
    #[test]
    fn a_new_instance_is_protected_until_it_registers_capped_and_only_as_its_unit_s_start() {
        let young = Some(NEW_INSTANCE_NS - 1);
        // past the former fixed 10 s, still protected (a slow start)
        assert!(new_instance_protected(
            2,
            Some(100),
            200,
            true,
            Some(30_000_000_000)
        ));
        assert!(new_instance_protected(2, Some(100), 200, true, young));
        assert!(new_instance_protected(1, None, 200, true, Some(0)));
        assert!(
            new_instance_protected(2, Some(100), 200, true, None),
            "its start unread"
        );
        assert!(
            !new_instance_protected(0, Some(100), 200, true, young),
            "not our binary"
        );
        assert!(
            !new_instance_protected(2, Some(200), 200, true, young),
            "the role's holder"
        );
        assert!(
            !new_instance_protected(2, Some(100), 200, true, Some(NEW_INSTANCE_NS)),
            "past the cap"
        );
        assert!(
            !new_instance_protected(2, Some(100), 200, false, young),
            "not systemd's start of the role's unit (a test agent, install.sh's check)"
        );
        assert!(!new_instance_protected(2, Some(100), 200, false, None));
        assert_eq!(NEW_INSTANCE_NS, 60_000_000_000);
    }

    #[test]
    fn the_fatal_signals() {
        for s in [
            1, 2, 3, 6, 9, 10, 11, 12, 13, 14, 15, 16, 19, 20, 21, 22, 24, 27, 29, 30, 31, 32, 34,
            64,
        ] {
            assert!(fatal_or_stop_by_default(s), "{s}");
        }
        for s in [0, 17, 18, 23, 28, 65, -1] {
            assert!(!fatal_or_stop_by_default(s), "{s}");
        }
    }

    #[test]
    fn the_fork_span_guards_a_pending_child_a_new_task_and_a_member_s_child() {
        // a member's child made a member at task_alloc, before its entry
        assert!(in_tree_span(true, Some(0), false));
        // a task that has not run (TASK_NEW), whoever forked it
        assert!(in_tree_span(false, Some(TASK_NEW), false));
        assert!(in_tree_span(false, Some(TASK_NEW | 0x1), false));
        // a member's child the map left outside, or evicted before its exec
        assert!(in_tree_span(false, Some(0), true));
        assert!(in_tree_span(false, None, true));
        // none of them: not in the tree
        assert!(!in_tree_span(false, Some(0), false));
        assert!(!in_tree_span(false, Some(0x1), false));
        assert!(!in_tree_span(false, None, false));
        assert_eq!(TASK_NEW, 0x0800);
    }

    #[test]
    fn a_let_through_record_takes_no_window_class() {
        use crate::wire::{
            FS_OP_FATAL_SIGNAL, FS_OP_MOUNT_NOTED, FS_OP_MOUNT_WINDOW, FS_OP_PTRACE, FS_OP_SIGNAL,
            FS_OP_SYSRQ_WINDOW, FS_OP_UNLINK, FS_OP_WRITE, is_sole_trace,
        };
        for op in [
            FS_OP_FATAL_SIGNAL,
            FS_OP_MOUNT_NOTED,
            FS_OP_MOUNT_WINDOW,
            FS_OP_SYSRQ_WINDOW,
            FS_OP_BDEV_WRITE_NOTED,
            FS_OP_BDEV_PASSTHROUGH_NOTED,
        ] {
            assert!(!window_classes(op), "{op}");
        }
        for op in 1..=crate::wire::FS_OP_LAST {
            if is_sole_trace(op) {
                assert!(!window_classes(op), "{op}");
            }
        }
        for op in [
            FS_OP_SIGNAL,
            FS_OP_PTRACE,
            FS_OP_UNLINK,
            FS_OP_WRITE,
            FS_OP_BDEV_WRITE,
            FS_OP_BDEV_PASSTHROUGH,
            FS_OP_BDEV_READ,
        ] {
            assert!(window_classes(op), "{op}");
        }
    }

    #[test]
    fn our_units_links_are_kept_by_name_in_their_directories() {
        for n in UNIT_LINK_NAMES {
            assert!(n.len() < 32);
            assert!(
                is_unit_link_name(&name_words4(n)),
                "{}",
                String::from_utf8_lossy(n)
            );
        }
        for n in [
            &b"northnarrow-agent.servic"[..],
            b"northnarrow-agent.service~",
            b"northnarrow-agent.socket",
            b"getty@tty1.service",
            b"",
        ] {
            assert!(
                !is_unit_link_name(&name_words4(n)),
                "{}",
                String::from_utf8_lossy(n)
            );
        }
        let d = Some(INODE_EXT_UNIT_LINKS | INODE_EXT_NO_RENAME);
        assert!(unit_link_verdict(d, true, false, false));
        assert!(
            !unit_link_verdict(d, false, false, false),
            "another unit's link"
        );
        assert!(
            !unit_link_verdict(d, true, true, false),
            "lifted by a window"
        );
        assert!(
            !unit_link_verdict(d, true, false, true),
            "the agent's family"
        );
        assert!(!unit_link_verdict(
            Some(INODE_EXT_NO_RENAME),
            true,
            false,
            false
        ));
        assert!(!unit_link_verdict(None, true, false, false));
    }

    #[test]
    fn the_shell_apt_interpreter_and_git_variables_evict() {
        for v in [
            &b"BASH_FUNC_ls%%=() { id; }"[..],
            b"SHELLOPTS=xtrace",
            b"BASHOPTS=extdebug",
            b"APT_CONFIG=/tmp/apt.conf",
            b"NODE_OPTIONS=--require /tmp/x.js",
            b"RUBYOPT=-r/tmp/x",
            b"JAVA_TOOL_OPTIONS=-javaagent:/tmp/a.jar",
            b"_JAVA_OPTIONS=-Dx=y",
            b"LUA_INIT=@/tmp/x.lua",
            b"LUA_INIT_5_4=os.execute('id')",
            b"PYTHONHOME=/tmp/py",
            b"PERL5DB=exec id",
            b"GIT_SSH_COMMAND=id",
            b"GIT_CONFIG_COUNT=1",
            b"GIT_CONFIG_PARAMETERS='core.fsmonitor=id'",
            b"GIT_EXEC_PATH=/tmp",
        ] {
            assert!(env_var_dangerous(v), "{}", String::from_utf8_lossy(v));
        }
        for v in [
            &b"PATH=/usr/bin"[..],
            b"HOME=/root",
            b"LANG=C.UTF-8",
            b"GIT_AUTHOR_NAME=x",
            b"SHELL=/bin/bash",
            b"DEBIAN_FRONTEND=noninteractive",
            b"BASH=/bin/bash",
        ] {
            assert!(!env_var_dangerous(v), "{}", String::from_utf8_lossy(v));
        }
    }

    /// Lot 2.3b: a lease's key is one of our two links' names, hashed as
    /// userland hashes it; it applies to PID 1's removal in a directory of
    /// our links only.
    #[test]
    fn a_lease_applies_to_pid1_s_removal_of_our_link_only() {
        for (i, n) in UNIT_LINK_NAMES.iter().enumerate() {
            assert_eq!(UNIT_LINK_HASHES[i], crate::wire::pin_name_hash(n));
            assert_eq!(unit_link_hash(&name_words4(n)), Some(UNIT_LINK_HASHES[i]));
        }
        assert_ne!(UNIT_LINK_HASHES[0], UNIT_LINK_HASHES[1]);
        let ours = name_words4(UNIT_LINK_NAMES[0]);
        let other = name_words4(b"sshd.service");
        let ext = Some(INODE_EXT_UNIT_LINKS);
        assert_eq!(lease_applies(1, ext, &ours), Some(UNIT_LINK_HASHES[0]));
        assert_eq!(lease_applies(2, ext, &ours), None, "not PID 1");
        assert_eq!(
            lease_applies(1, Some(INODE_EXT_NO_RENAME), &ours),
            None,
            "not a links directory"
        );
        assert_eq!(lease_applies(1, None, &ours), None);
        assert_eq!(lease_applies(1, ext, &other), None, "not our link");
    }

    /// Lot 2.3b (D5): a subtree is frozen at every level, the object alone
    /// at its own, and only by the window in force.
    #[test]
    fn a_frozen_mark_binds_its_generation_and_its_reach() {
        use crate::wire::{FROZEN_SELF, FROZEN_SUBTREE};
        let sub = [5u64, FROZEN_SUBTREE];
        let own = [5u64, FROZEN_SELF];
        assert!(frozen_verdict(Some(&sub), 5, 0, false) && frozen_verdict(Some(&sub), 5, 7, false));
        assert!(frozen_verdict(Some(&own), 5, 0, false));
        assert!(
            !frozen_verdict(Some(&own), 5, 1, true),
            "an ancestor's own mark binds itself only"
        );
        assert!(
            !frozen_verdict(Some(&sub), 6, 0, false),
            "another window's mark"
        );
        assert!(
            !frozen_verdict(Some(&[0, FROZEN_SUBTREE]), 0, 0, true),
            "no window"
        );
        assert!(!frozen_verdict(None, 5, 0, true));
        assert!(!frozen_verdict(Some(&[5, 0]), 5, 0, true), "no flag");
    }

    /// The fix round of #654 (P2-2): a system prefix's mark freezes the
    /// code below it at any level, and nothing else.
    #[test]
    fn a_code_mark_freezes_code_only_at_any_depth() {
        use crate::wire::FROZEN_CODE;
        let code = [5u64, FROZEN_CODE];
        assert!(frozen_verdict(Some(&code), 5, 0, true));
        assert!(frozen_verdict(Some(&code), 5, FREEZE_WALK - 1, true));
        assert!(!frozen_verdict(Some(&code), 5, 3, false), "not code");
        assert!(
            !frozen_verdict(Some(&code), 5, 0, false),
            "the prefix itself: a directory"
        );
        assert!(!frozen_verdict(Some(&code), 4, 3, true), "another window's");
    }

    /// Lot 2.8e (A3): a handle's dentry (no name, no place) of a root-owned
    /// regular file on the code's device is judged by its inode — a write,
    /// a setattr, an extended attribute, a shared mapping and a new name
    /// (`linkat(AT_EMPTY_PATH)`) — whatever its mode: a 0644 library was
    /// writable through an `O_PATH` handle's reopen.
    #[test]
    fn a_disconnected_root_file_on_the_codes_device_is_judged_by_its_inode() {
        use crate::wire::{
            FS_OP_FREEZE_HANDLE, FS_OP_LINK, FS_OP_MOUNT, FS_OP_RENAME, FS_OP_SETATTR,
            FS_OP_SHARED_MAP, FS_OP_UNLINK, FS_OP_WRITE, FS_OP_XATTR,
        };
        for op in [
            FS_OP_WRITE,
            FS_OP_SETATTR,
            FS_OP_XATTR,
            FS_OP_SHARED_MAP,
            FS_OP_LINK,
        ] {
            assert!(
                inode_rule_refuses(op, true, false, 0o100644, 0, true),
                "{op}"
            );
            // the review of #685 (F3): signed as a handle's, an impairment
            assert_eq!(inode_rule_signs(op, false), FS_OP_FREEZE_HANDLE, "{op}");
        }
        // the device holds no code of the window: a memfd, a data disk
        assert!(!inode_rule_refuses(
            FS_OP_WRITE,
            true,
            false,
            0o100644,
            0,
            false
        ));
        // not root's, not a regular file
        assert!(!inode_rule_refuses(
            FS_OP_WRITE,
            true,
            false,
            0o100644,
            1000,
            true
        ));
        assert!(!inode_rule_refuses(
            FS_OP_WRITE,
            true,
            false,
            0o040755,
            0,
            true
        ));
        // what moves or unmounts no file's content
        for op in [FS_OP_UNLINK, FS_OP_RENAME, FS_OP_MOUNT] {
            assert!(
                !inode_rule_refuses(op, true, false, 0o100644, 0, true),
                "{op}"
            );
        }
    }

    /// Lot 2.8e (A2): a frozen file with other names (a hard link made
    /// before the window) is judged by its inode for its content and
    /// attributes; removing, moving or linking a name is free. The review
    /// of #685 (F3): "with other names" is now the census's exact set (an
    /// alias mark of the window: [`alias_frozen`]), no longer every
    /// root-owned file with several names on a device that holds code — so
    /// the input of the old cases is the mark, and the mark alone decides:
    /// an aliased frozen file is refused whatever its owner, mode or device,
    /// and a root-owned file with several names that the census did not
    /// mark (a container's layer, a backup's link tree) is free.
    #[test]
    fn an_aliased_root_file_is_judged_for_its_content_and_its_names_stay_free() {
        use crate::wire::{
            FS_OP_LINK, FS_OP_RENAME, FS_OP_SETATTR, FS_OP_SHARED_MAP, FS_OP_UNLINK, FS_OP_WRITE,
            FS_OP_XATTR,
        };
        for op in [FS_OP_WRITE, FS_OP_SETATTR, FS_OP_XATTR, FS_OP_SHARED_MAP] {
            assert!(
                inode_rule_refuses(op, false, true, 0o100644, 0, true),
                "{op}"
            );
            assert!(
                inode_rule_refuses(op, false, true, 0o100755, 33, false),
                "{op}: the mark alone decides"
            );
            assert!(
                !inode_rule_refuses(op, false, false, 0o100644, 0, true),
                "{op}: not marked (a layer's link, a backup's tree)"
            );
            // signed as the hook's own operation: a tamper of the code
            assert_eq!(inode_rule_signs(op, true), op, "{op}");
        }
        for op in [FS_OP_UNLINK, FS_OP_RENAME, FS_OP_LINK] {
            assert!(
                !inode_rule_refuses(op, false, true, 0o100644, 0, true),
                "{op}"
            );
        }
        // an alias mark is its window's only
        assert!(alias_frozen(Some(&[7, 0]), 7, None));
        assert!(!alias_frozen(Some(&[7, 0]), 8, None), "another window's");
        assert!(!alias_frozen(Some(&[0, 0]), 0, None), "no window");
        assert!(!alias_frozen(None, 7, None));
    }

    /// The review of #685 (F1, F9): the unmount and move judge — a cover's
    /// root (a subtree's or an object's own mark) is held, unless a detached
    /// tree is moved; the root's hold alone only for a lazy unmount (with
    /// or without submounts at the hook: one added before the namespace's
    /// lock would be taken too — its adversarial pass, A7); another
    /// window's mark, or none, holds nothing.
    #[test]
    fn a_mount_is_held_by_its_root_s_mark_and_the_root_s_hold_by_a_lazy_unmount() {
        use crate::wire::{FROZEN_CODE, FROZEN_DEVICE, FROZEN_HOLD, FROZEN_SELF, FROZEN_SUBTREE};
        for bits in [FROZEN_SELF, FROZEN_SUBTREE, FROZEN_SELF | FROZEN_HOLD] {
            let v = [7, bits];
            for lazy in [false, true] {
                assert!(
                    held_verdict(Some(&v), 7, lazy, false, false),
                    "{bits} {lazy}"
                );
                assert!(
                    held_verdict(Some(&v), 7, lazy, false, true),
                    "{bits}: an unmount"
                );
            }
            assert!(
                held_verdict(Some(&v), 7, false, true, false),
                "{bits}: an attached move"
            );
            assert!(
                !held_verdict(Some(&v), 7, false, true, true),
                "{bits}: a clone moved"
            );
            assert!(
                !held_verdict(Some(&v), 8, true, false, false),
                "{bits}: another window"
            );
            assert!(
                !held_verdict(Some(&v), 0, true, false, false),
                "{bits}: no window"
            );
        }
        let root = [7, FROZEN_HOLD];
        assert!(held_verdict(Some(&root), 7, true, false, false), "lazy");
        assert!(
            held_verdict(Some(&root), 7, true, false, true),
            "lazy, detached"
        );
        assert!(
            !held_verdict(Some(&root), 7, false, false, false),
            "plain: EBUSY or nothing"
        );
        // the re-check of #685 (N1): stricter — `/` (or an attached copy
        // of it) moved is the source of a regroup the hook cannot tell
        assert!(held_verdict(Some(&root), 7, false, true, false), "moved");
        assert!(
            held_verdict(Some(&root), 7, true, true, false),
            "a move of an attached `/` is the hold's"
        );
        assert!(
            !held_verdict(Some(&root), 7, false, true, true),
            "a detached clone of `/` moved"
        );
        for bits in [FROZEN_CODE, FROZEN_DEVICE] {
            assert!(
                !held_verdict(Some(&[7, bits]), 7, true, false, false),
                "{bits}"
            );
        }
        assert!(!held_verdict(None, 7, true, false, false));
        // the root's hold is never the walk's: a mount over `/`, a change of
        // its propagation, are not the freeze's
        for level in [0, 1, FREEZE_WALK - 1] {
            for code in [false, true] {
                assert!(
                    !frozen_verdict(Some(&root), 7, level, code),
                    "{level} {code}"
                );
            }
        }
    }

    /// The re-check of #685 (N5): a cover's root is signed decisive, the
    /// root's hold alone an impairment; what an unmount takes decides first
    /// — a mount that holds the frozen code is decisive whatever its root,
    /// a subtree not read whole an impairment, nothing found and no hold
    /// let through.
    #[test]
    fn a_hold_of_the_root_alone_is_an_impairment_what_takes_a_cover_is_decisive() {
        use crate::wire::{
            FROZEN_HOLD, FROZEN_SELF, FROZEN_SUBTREE, FS_OP_FREEZE_HOLD, FS_OP_FREEZE_MOUNT,
        };
        for bits in [FROZEN_SELF, FROZEN_SUBTREE, FROZEN_SELF | FROZEN_HOLD] {
            assert_eq!(held_sign(Some(&[7, bits])), FS_OP_FREEZE_MOUNT, "{bits}");
        }
        assert_eq!(held_sign(Some(&[7, FROZEN_HOLD])), FS_OP_FREEZE_HOLD);
        for root in [0, FS_OP_FREEZE_HOLD, FS_OP_FREEZE_MOUNT] {
            assert_eq!(
                frozen_umount_sign(root, FROZEN_MOUNT_TAKES),
                FS_OP_FREEZE_MOUNT,
                "{root}: takes"
            );
        }
        assert_eq!(
            frozen_umount_sign(FS_OP_FREEZE_MOUNT, 0),
            FS_OP_FREEZE_MOUNT
        );
        assert_eq!(
            frozen_umount_sign(FS_OP_FREEZE_MOUNT, FROZEN_MOUNT_UNREAD),
            FS_OP_FREEZE_MOUNT
        );
        assert_eq!(frozen_umount_sign(FS_OP_FREEZE_HOLD, 0), FS_OP_FREEZE_HOLD);
        assert_eq!(
            frozen_umount_sign(0, FROZEN_MOUNT_UNREAD),
            FS_OP_FREEZE_HOLD
        );
        assert_eq!(frozen_umount_sign(0, 0), 0, "nothing found, no hold");
        assert!(frozen_mount(Some(&7), 7));
        assert!(!frozen_mount(Some(&7), 8), "another window's");
        assert!(!frozen_mount(Some(&0), 0), "no window");
        assert!(!frozen_mount(None, 7));
    }

    /// A tree of mounts for [`crate::mount_guard::umount_below`]: each
    /// mount's parent and children (in the kernel's order), and what its
    /// unmount takes ([`frozen_below_of`] of its id's entry, its parent's
    /// group, its place's entry).
    struct Mounts {
        parent: Vec<usize>,
        kids: Vec<Vec<usize>>,
        // (by id, the parent's group, at a held mount's place)
        what: Vec<(bool, u32, bool)>,
    }

    impl Mounts {
        fn new() -> Self {
            Self {
                parent: vec![0],
                kids: vec![Vec::new()],
                what: vec![(false, 0, false)],
            }
        }
        fn add(&mut self, parent: usize, by_id: bool, at_place: bool) -> usize {
            let n = self.parent.len();
            self.parent.push(parent);
            self.kids.push(Vec::new());
            self.kids[parent].push(n);
            self.what.push((by_id, 0, at_place));
            n
        }
        fn group(&mut self, m: usize, group: u32) {
            for k in self.kids[m].clone() {
                self.what[k].1 = group;
            }
        }
    }

    impl crate::mount_guard::Tree for Mounts {
        type M = usize;
        fn first_child(&self, m: usize) -> Option<usize> {
            self.kids[m].first().copied()
        }
        fn next_sibling(&self, m: usize) -> Option<usize> {
            let up = &self.kids[self.parent[m]];
            let i = up.iter().position(|k| *k == m)?;
            up.get(i + 1).copied()
        }
        fn parent(&self, m: usize) -> usize {
            self.parent[m]
        }
        fn below(&self, m: usize) -> u64 {
            let (by_id, group, at_place) = self.what[m];
            frozen_below_of(|| by_id, group, || at_place)
        }
    }

    fn takes(t: &Mounts) -> u64 {
        frozen_below(crate::mount_guard::umount_below(t, 0), false)
    }

    fn takes_guarded(t: &Mounts) -> u64 {
        frozen_below(crate::mount_guard::umount_below(t, 0), true)
    }

    /// The re-check of #685 (N1): an unmount propagates by place — the
    /// kernel takes the mount at the unmounted one's place under every peer
    /// and slave of its parent, whatever mount it is. A mount at a held
    /// mount's place under a parent in a peer group is taken (a regroup
    /// made it a peer of the cover's parent: `MOVE_MOUNT_SET_GROUP`); under
    /// a private parent it takes nothing; a held mount itself, below the
    /// unmounted one, is taken whatever its parent; past the mounts read,
    /// nothing is known: refused in a guarded namespace, or past a mount
    /// under a peer group; let through past private mounts in a namespace
    /// of its own (a container runtime's old root).
    #[test]
    fn an_unmount_takes_what_sits_at_a_held_mount_s_place_under_a_peer_group() {
        use crate::mount_guard::{BELOW_TAKES, SUBTREE_MAX};
        assert_eq!(frozen_below_of(|| false, 9, || true), BELOW_TAKES);
        assert_eq!(frozen_below_of(|| false, 0, || true), 0, "a private parent");
        assert_eq!(frozen_below_of(|| true, 0, || false), BELOW_TAKES, "by id");
        assert_eq!(frozen_below_of(|| false, 9, || false), 9);
        let mut t = Mounts::new();
        assert_eq!(takes(&t), 0, "no submounts");
        let q = t.add(0, false, false);
        let m = t.add(q, false, true);
        assert_eq!(takes(&t), 0, "the place's mount under a private parent");
        t.group(q, 9);
        assert_eq!(
            takes(&t),
            FROZEN_MOUNT_TAKES,
            "under a peer of the cover's parent"
        );
        t.what[m].2 = false;
        assert_eq!(takes(&t), 0, "elsewhere under that group");
        t.what[m].0 = true;
        assert_eq!(takes(&t), FROZEN_MOUNT_TAKES, "a held mount below");
        assert_eq!(takes_guarded(&t), FROZEN_MOUNT_TAKES, "guarded");
        // more mounts than read: what lies past them is not known
        let mut t = Mounts::new();
        for _ in 0..SUBTREE_MAX + 1 {
            t.add(0, false, false);
        }
        let q = t.add(0, false, false);
        t.add(q, false, true);
        t.group(q, 9);
        assert_eq!(
            takes_guarded(&t),
            FROZEN_MOUNT_UNREAD,
            "in a guarded namespace"
        );
        assert_eq!(
            takes(&t),
            0,
            "past private mounts, in a namespace of its own"
        );
        t.group(0, 9);
        assert_eq!(
            takes(&t),
            FROZEN_MOUNT_UNREAD,
            "past mounts under a peer group"
        );
        t.group(0, 0);
        let mut c = Mounts::new();
        for _ in 0..SUBTREE_MAX + 1 {
            c.add(0, false, false);
        }
        assert_eq!(takes(&c), 0, "a container runtime's old root");
        assert_eq!(takes_guarded(&c), FROZEN_MOUNT_UNREAD);
        assert_eq!(
            frozen_below(crate::mount_guard::Below::Clear, true),
            0,
            "read whole"
        );
        let mut t = Mounts::new();
        for _ in 0..SUBTREE_MAX - 2 {
            t.add(0, false, false);
        }
        let q = t.add(0, false, false);
        t.add(q, false, true);
        t.group(q, 9);
        assert_eq!(takes(&t), FROZEN_MOUNT_TAKES, "within the mounts read");
    }

    /// The re-check of #685 (N1): `MOVE_MOUNT_SET_GROUP`'s shape — each
    /// condition the kernel needs, one at a time — and a detached tree,
    /// which never PID 1's `/` is.
    #[test]
    fn a_regroup_is_told_by_its_shape_and_pid_1_s_root_is_never_detached() {
        assert!(regroup_shape(true, true, true, 9, 0));
        assert!(
            !regroup_shape(false, true, true, 9, 0),
            "the source no root"
        );
        assert!(
            !regroup_shape(true, false, true, 9, 0),
            "the target no root"
        );
        assert!(!regroup_shape(true, true, false, 9, 0), "two super blocks");
        assert!(
            !regroup_shape(true, true, true, 0, 0),
            "a private or slave source"
        );
        assert!(!regroup_shape(true, true, true, 9, 4), "a shared target");
        assert!(tree_detached(true, false), "an open_tree clone");
        assert!(!tree_detached(true, true), "PID 1's root");
        assert!(!tree_detached(false, false), "attached");
        assert!(!tree_detached(false, true));
    }

    /// The re-check of #685 (N2): the intent is judged again only in the
    /// system call that set it — never a stale one by a later `brk`.
    #[test]
    fn an_intent_is_judged_again_only_in_the_call_that_set_it() {
        assert!(intent_follows(9, 9));
        assert!(!intent_follows(9, 12), "a later brk");
        assert!(intent_follows(
            MMAP_INTENT_NR_UNKNOWN,
            MMAP_INTENT_NR_UNKNOWN
        ));
        assert!(!intent_follows(9, MMAP_INTENT_NR_UNKNOWN));
    }

    /// The second re-check of #685 (R1): an intent that cannot be read on
    /// `mmap_addr` (before 6.2, the kernel's lock of task storage held on
    /// that CPU) is judged only in a call that may carry one — `mmap`,
    /// `shmat`, `remap_file_pages` (x86_64's numbers), or a number unread.
    /// Its third re-check (NEW-3): in each ABI's own table, as the kernel
    /// dispatches the call.
    #[test]
    fn an_unreadable_intent_is_judged_only_in_a_call_that_may_carry_one() {
        // x86_64's system call table (arch/x86/entry/syscalls/syscall_64.tbl)
        let (mmap, shmat, remap_file_pages) = (9u64, 30u64, 216u64);
        let (munmap, brk, mremap, execve, mprotect) = (11u64, 12u64, 25u64, 59u64, 10u64);
        assert_eq!(MMAP_INTENT_CALLS, [mmap, shmat, remap_file_pages]);
        for nr in [mmap, shmat, remap_file_pages, MMAP_INTENT_NR_UNKNOWN] {
            assert!(intent_may_follow(nr, Some(false)), "{nr}");
        }
        for nr in [
            munmap, brk, mremap, execve, mprotect, 0, 8, 10, 29, 31, 215, 217,
        ] {
            assert!(!intent_may_follow(nr, Some(false)), "{nr}");
        }
    }

    /// The third re-check of #685 (NEW-3): a 32-bit call (`int 0x80`,
    /// `TS_COMPAT`) is judged by the 32-bit table — `old_mmap`, `mmap2`,
    /// `ipc` (its `SHMAT`), `remap_file_pages`, `shmat` — and never by
    /// x86_64's numbers (its 9 is `link`, its 30 `utime`).
    #[test]
    fn a_32_bit_call_is_judged_by_the_32_bit_table() {
        // arch/x86/entry/syscalls/syscall_32.tbl
        let (old_mmap, ipc, mmap2, remap_file_pages, shmat) =
            (90u64, 117u64, 192u64, 257u64, 397u64);
        assert_eq!(
            MMAP_INTENT_CALLS_IA32,
            [old_mmap, ipc, mmap2, remap_file_pages, shmat]
        );
        for nr in [old_mmap, ipc, mmap2, remap_file_pages, shmat] {
            assert!(intent_may_follow(nr, Some(true)), "ia32 {nr}");
            assert!(!intent_may_follow(nr, Some(false)), "x86_64 {nr}");
        }
        // ia32's munmap, brk, mremap, execve, mprotect, link, utime
        let (munmap, brk, mremap, execve, mprotect, link, utime) =
            (91u64, 45u64, 163u64, 11u64, 125u64, 9u64, 30u64);
        for nr in [
            munmap, brk, mremap, execve, mprotect, link, utime, 216, 0, 89, 118, 191, 193, 256,
            258, 396, 398,
        ] {
            assert!(!intent_may_follow(nr, Some(true)), "ia32 {nr}");
        }
        assert!(intent_may_follow(MMAP_INTENT_NR_UNKNOWN, Some(true)));
    }

    /// The third re-check of #685 (NEW-3): an x32 call carries the x32 bit
    /// over x86_64's numbers; the high 32 bits of `orig_ax` (what a 64-bit
    /// caller leaves there, which the kernel's `(int)` drops) change
    /// nothing; `TS_COMPAT` unread: a call of either table may follow.
    #[test]
    fn an_x32_call_and_the_high_bits_are_judged_as_the_kernel_dispatches() {
        use crate::epg::X32_SYSCALL_BIT;
        let x32 = |nr: u64| nr | u64::from(X32_SYSCALL_BIT);
        for nr in [9u64, 30, 216] {
            assert!(intent_may_follow(x32(nr), Some(false)), "x32 {nr}");
            assert!(
                intent_may_follow(nr | (0xdead_u64 << 32), Some(false)),
                "high bits {nr}"
            );
            assert!(intent_may_follow(nr, None), "unread compat {nr}");
            // an x32 call where `TS_COMPAT` cannot be read: still split
            assert!(intent_may_follow(x32(nr), None), "x32, unread compat {nr}");
        }
        for nr in [11u64, 12, 25, 59, 520, 545] {
            assert!(!intent_may_follow(x32(nr), Some(false)), "x32 {nr}");
            assert!(!intent_may_follow(x32(nr), None), "x32, unread compat {nr}");
        }
        for nr in [90u64, 117, 192, 257, 397] {
            assert!(intent_may_follow(nr, None), "unread compat, ia32 {nr}");
            assert!(
                intent_may_follow(nr | (1u64 << 40), Some(true)),
                "high bits, ia32 {nr}"
            );
        }
        for nr in [12u64, 25, 45, 163] {
            assert!(!intent_may_follow(nr, None), "unread compat {nr}");
        }
        // no call (an exception entry: orig_ax -1) reads as unread: closed
        assert_eq!(MMAP_INTENT_NR_UNKNOWN, u64::MAX);
        assert!(intent_may_follow(u64::MAX, None));
    }

    /// The third re-check of #685 (NEW-1): a thread reserves one of the
    /// live intents with the insert of its task — made, already its own,
    /// or refused: no record then; the end of its call gives it back only
    /// for a value deleted then. Its fourth re-check (P3-1): refused by the
    /// cap (`-E2BIG`) apart from any other errno (memory, a bucket busy),
    /// each named as what it is.
    #[test]
    fn an_intent_is_reserved_under_the_cap_and_given_back_at_the_call_s_end() {
        const ENOMEM: i64 = 12;
        const EBUSY: i64 = 16;
        const ENOENT: i64 = 2;
        assert_eq!(intent_reserved(0), INTENT_RESERVED_NEW);
        assert_eq!(intent_reserved(-EEXIST), INTENT_RESERVED_HELD);
        assert_eq!(intent_reserved(-E2BIG), INTENT_RESERVE_FULL);
        for rc in [-ENOMEM, -EBUSY, -ENOENT, -1, 1, EEXIST, E2BIG] {
            assert_eq!(intent_reserved(rc), INTENT_RESERVE_FAILED, "{rc}");
        }
        let all = [
            INTENT_RESERVED_NEW,
            INTENT_RESERVED_HELD,
            INTENT_RESERVE_FULL,
            INTENT_RESERVE_FAILED,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
            assert_eq!(
                intent_unreserved(*a),
                *a == INTENT_RESERVE_FULL || *a == INTENT_RESERVE_FAILED,
                "{a}"
            );
        }
        assert!(intent_end_releases(0), "a value deleted now");
        assert!(
            !intent_end_releases(-ENOENT),
            "none: nothing of this call reserved"
        );
        assert!(!intent_end_releases(-EBUSY), "not deleted: still counted");
        // the cap bounds the agent's memory: at most 512 bytes an intent
        assert_eq!(MMAP_INTENT_LIVE_MAX, 32_768);
        let bound = u64::from(MMAP_INTENT_LIVE_MAX) * 512;
        assert_eq!(bound, 16 << 20, "{bound} bytes at most: 16 MiB");
    }

    /// Lot 2.8i (the fifth re-check of #685, R-1): the unprivileged
    /// callers share the live intents short of root's reserve — a user who
    /// holds all of their share leaves root's calls their slots, so a
    /// grant (a failed upgrade's rollback) is never refused for what users
    /// hold; past the share a user's call is refused on its own, never
    /// counted.
    #[test]
    fn the_users_never_take_root_s_slots() {
        assert_eq!(MMAP_INTENT_ROOT_RESERVE, 4_096);
        assert_eq!(
            MMAP_INTENT_USER_MAX + MMAP_INTENT_ROOT_RESERVE,
            MMAP_INTENT_LIVE_MAX
        );
        assert!(std::hint::black_box(MMAP_INTENT_USER_MAX) < MMAP_INTENT_LIVE_MAX);
        // at most 64 bytes a user's entry: 2 MiB more
        assert!(u64::from(MMAP_INTENT_USER_MAX) * 64 <= 2 << 20);
        // who reserves in the share: a uid other than 0, neither the
        // agent's family nor a member of a window's tree
        assert!(intent_user_share(1000, false, false));
        assert!(intent_user_share(65_534, false, false));
        assert!(!intent_user_share(0, false, false), "root: the whole cap");
        assert!(!intent_user_share(1000, true, false), "the agent's family");
        assert!(
            !intent_user_share(1000, false, true),
            "a member keeps its path"
        );
        assert!(!intent_user_share(0, true, true));
        // the share's refusal: no kernel answer is it
        assert!(intent_share_refuses(INTENT_SHARE_REFUSED));
        for rc in [0i64, -E2BIG, -EEXIST, -12, -16, -1, E2BIG, EEXIST] {
            assert!(!intent_share_refuses(rc), "{rc}");
        }
        assert_eq!(intent_reserved(INTENT_SHARE_REFUSED), INTENT_RESERVE_FAILED);
    }

    /// The fourth re-check of #685 (P3-1): a record not made is named by
    /// its cause — the thread's value (no errno: memory, or before 6.2 the
    /// task-storage lock), the cap (`-E2BIG`), any other errno.
    #[test]
    fn a_record_not_made_is_named_by_its_cause() {
        assert_eq!(lost_cause(0), LOST_CAUSE_VALUE);
        assert_eq!(lost_cause(-E2BIG), LOST_CAUSE_CAP);
        for rc in [-12i64, -16, -1, -2, E2BIG] {
            assert_eq!(lost_cause(rc), LOST_CAUSE_ERR, "{rc}");
        }
        assert_ne!(LOST_CAUSE_VALUE, LOST_CAUSE_CAP);
        assert_ne!(LOST_CAUSE_CAP, LOST_CAUSE_ERR);
        assert_ne!(LOST_CAUSE_VALUE, LOST_CAUSE_ERR);
        let bits = [
            LOST_BY_IN_FLIGHT,
            LOST_BY_CARRIED,
            LOST_BY_UNREAD,
            LOST_BY_DEVICES,
        ];
        let mut all = 0;
        for b in bits {
            assert_eq!(b.count_ones(), 1, "{b}: one bit");
            assert_eq!(all & b, 0, "{b}: its own bit");
            all |= b;
        }
    }

    /// The fourth re-check of #685 (NEW-B): an intent is recorded only for
    /// a file on a device that holds a mark of the freeze — once the agent
    /// wrote the devices; before that, and for a device it could not read,
    /// every file (closed).
    #[test]
    fn an_intent_is_recorded_only_on_a_device_the_freeze_can_judge() {
        assert!(intent_device_judged(true, 2049, true), "a code device");
        assert!(
            !intent_device_judged(true, 41, false),
            "a FUSE or tmpfs device: never a slot"
        );
        assert!(
            intent_device_judged(false, 41, false),
            "not written: every file"
        );
        assert!(intent_device_judged(true, 0, false), "unread: closed");
        assert_eq!(CODE_DEVS_WRITTEN, 0, "no super block's device");
    }

    /// The second re-check of #685 (R1): an intent the kernel could not
    /// record never refuses a mapping the freeze does not judge — it is
    /// counted, and the next grant refuses — refuses the call of one it
    /// judges (an outsider in a window), and is nothing for the agent's own
    /// family, whatever the window.
    #[test]
    fn an_unrecorded_intent_is_counted_unless_judged_and_refused_only_when_judged() {
        assert_eq!(
            intent_unrecorded(false, false),
            INTENT_UNRECORDED_COUNT,
            "not judged (outside a window, a lifted member): never refused"
        );
        assert_eq!(
            intent_unrecorded(false, true),
            INTENT_UNRECORDED_REFUSE,
            "an outsider in a window: this call refused"
        );
        assert_eq!(intent_unrecorded(true, true), INTENT_UNRECORDED_PASS);
        assert_eq!(intent_unrecorded(true, false), INTENT_UNRECORDED_PASS);
        let all = [
            INTENT_UNRECORDED_PASS,
            INTENT_UNRECORDED_COUNT,
            INTENT_UNRECORDED_REFUSE,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    /// The second re-check of #685 (R1): a grant is refused when the lost
    /// mappings' count moved past the agent's last answer — by one, by
    /// many, or wrapped — and only then.
    #[test]
    fn a_grant_is_refused_when_the_lost_mappings_count_moved() {
        assert!(!mmap_lost_refuses(0, 0), "nothing lost");
        assert!(!mmap_lost_refuses(7, 7), "all answered");
        assert!(mmap_lost_refuses(1, 0), "one lost since");
        assert!(mmap_lost_refuses(8, 7));
        assert!(mmap_lost_refuses(0, u64::MAX), "a wrapped sum");
        assert!(mmap_lost_refuses(3, 5), "an answer past the count");
        let slots = [
            MMAP_LOST_COUNT,
            MMAP_LOST_ACK,
            MMAP_LOST_CAP,
            MMAP_LOST_AGENT,
            MMAP_LOST_ERR,
            MMAP_LOST_ERRNO,
            MMAP_LOST_CAP_ACK,
            MMAP_LOST_ERR_ACK,
            MMAP_LOST_AGENT_ACK,
            MMAP_LOST_AGENT_CAUSES,
            MMAP_LOST_HANDOVER,
        ];
        for (i, a) in slots.iter().enumerate() {
            assert!(*a < MMAP_LOST_SLOTS, "slot {a} inside the map");
            for b in &slots[i + 1..] {
                assert_ne!(a, b, "one slot each");
            }
        }
        assert_eq!(MMAP_LOST_SLOTS as usize, slots.len());
    }

    /// The fourth re-check of #685 (NEW-A): the agent's own count lowers
    /// its last answer by what it counted — the next grant is refused for
    /// exactly those mappings and the programs' unanswered ones, at any
    /// count (a wrapped one included); answering it opens the next one.
    #[test]
    fn the_agent_s_own_count_refuses_one_grant_for_what_it_counted() {
        for (counted, answered) in [(0, 0), (1, 1), (7, 5), (0, u64::MAX), (u64::MAX, 3)] {
            for n in [1u64, 2, 40] {
                let lowered = mmap_lost_lowered(answered, n);
                assert!(
                    mmap_lost_refuses(counted, lowered),
                    "{counted}/{answered}/{n}"
                );
                assert_eq!(
                    counted.wrapping_sub(lowered),
                    counted.wrapping_sub(answered).wrapping_add(n),
                    "{counted}/{answered}/{n}: the programs' and the agent's"
                );
                assert!(!mmap_lost_refuses(counted, counted), "answered: open");
            }
            assert_eq!(mmap_lost_lowered(answered, 0), answered, "nothing counted");
        }
        // the installer's rollback reads these words (deploy/install.sh)
        assert!(MMAP_LOST_REFUSAL_MARK.ends_with(':'));
        assert!(!MMAP_LOST_REFUSAL_MARK.contains('"'));
    }

    /// The review of #685's adversarial pass (B4): the census counts what
    /// the freeze's walk refuses, by the same functions — for every class
    /// of regular file, below a subtree's mark every one, below a prefix's
    /// the code-class ones (at any height of the walk), and nothing that
    /// is not a regular file.
    #[test]
    fn the_census_counts_exactly_what_the_walk_freezes() {
        use crate::wire::{FROZEN_CODE, FROZEN_SUBTREE};
        let names: [&[u8]; 4] = [b"libx.so.6", b"tool", b"README", b"x.py"];
        for mode in [
            0o100644u16,
            0o100755,
            0o104755,
            0o100600,
            0o040755,
            0o120777,
            0,
        ] {
            for uid in [0u32, 1000] {
                for name in names {
                    let (l, p, k) = name_words_from_end(name);
                    let named = code_name_tail(l, p, k);
                    let code = code_object(mode, uid, named);
                    let regular = mode & 0o170000 == 0o100000;
                    for level in [1, FREEZE_WALK - 1] {
                        let sub = frozen_verdict(Some(&[7, FROZEN_SUBTREE]), 7, level, code);
                        let pre = frozen_verdict(Some(&[7, FROZEN_CODE]), 7, level, code);
                        assert_eq!(
                            census_counts(CENSUS_SUBTREE, mode, uid, named),
                            regular && sub
                        );
                        assert_eq!(census_counts(CENSUS_CODE, mode, uid, named), regular && pre);
                    }
                }
            }
        }
    }

    /// The review of #685 (F2): the census counts a frozen regular file as
    /// the marks freeze it — every one below a subtree, the code-class ones
    /// below a prefix — and nothing else (a directory, a link, a data file
    /// below a prefix, a mode left unread).
    #[test]
    fn the_census_counts_the_frozen_regular_files_as_the_marks_freeze_them() {
        assert!(census_counts(CENSUS_SUBTREE, 0o100644, 1000, false));
        assert!(census_counts(CENSUS_CODE, 0o100755, 0, false));
        assert!(census_counts(CENSUS_CODE, 0o100644, 0, true));
        assert!(
            !census_counts(CENSUS_CODE, 0o100644, 0, false),
            "a data file"
        );
        assert!(
            !census_counts(CENSUS_CODE, 0o100755, 1000, false),
            "not root's"
        );
        for region in [CENSUS_SUBTREE, CENSUS_CODE] {
            assert!(!census_counts(region, 0o040755, 0, true), "a directory");
            assert!(!census_counts(region, 0o120777, 0, true), "a link");
            assert!(!census_counts(region, 0, 0, true), "a mode unread");
        }
        assert!(!census_counts(CENSUS_NONE, 0o100755, 0, true));
        // two tids, two blocks of seen, unread, hits and four keys, the
        // census's own file and its count as read
        assert_eq!(CENSUS_SLOT_WORDS, 27);
        assert_eq!(census_block(CENSUS_SUBTREE), 2);
        assert_eq!(census_block(CENSUS_CODE), 13);
        assert_eq!(
            census_block(CENSUS_CODE) + CENSUS_BLOCK_WORDS as usize,
            CENSUS_CANARY as usize
        );
        assert_eq!(CENSUS_CANARY_READ as usize + 1, CENSUS_SLOT_WORDS);
        // the count plus one; unseen 0; unread all ones
        assert_eq!(canary_word(Some(CENSUS_CANARY_MAPS)), 3);
        assert_eq!(canary_word(Some(0)), 1);
        assert_eq!(canary_word(None), u64::MAX);
    }

    /// Lot 2.8e: a device's mark is the window's only, and no object's.
    #[test]
    fn a_device_mark_binds_its_generation_and_freezes_no_object() {
        use crate::wire::{FROZEN_CODE, FROZEN_DEVICE};
        let dev = [7u64, FROZEN_DEVICE];
        assert!(device_frozen(Some(&dev), 7));
        assert!(!device_frozen(Some(&dev), 8), "another window's");
        assert!(!device_frozen(Some(&[0, FROZEN_DEVICE]), 0), "no window");
        assert!(
            !device_frozen(Some(&[7, FROZEN_CODE]), 7),
            "a prefix's mark"
        );
        assert!(!device_frozen(None, 7));
        for level in [0, 1, FREEZE_WALK - 1] {
            for code in [false, true] {
                assert!(
                    !frozen_verdict(Some(&dev), 7, level, code),
                    "{level} {code}"
                );
            }
        }
        assert_eq!(device_mark_key(9).ino, 0);
    }

    /// Lot 2.8e (A6): shared mappings, validated or not, are told from
    /// private ones.
    #[test]
    fn shared_mappings_are_told_by_their_type() {
        assert!(shared_mapping(MAP_SHARED) && shared_mapping(MAP_SHARED_VALIDATE));
        assert!(shared_mapping(MAP_SHARED | 0x20), "MAP_ANONYMOUS aside");
        assert!(!shared_mapping(0x02), "MAP_PRIVATE");
        assert!(!shared_mapping(0x02 | 0x20));
    }

    fn words(name: &str) -> (u64, u64, usize) {
        name_words_from_end(name.as_bytes())
    }

    /// The fix round of #654 (P2-2, decision 6): the names of shared
    /// objects (versioned too), kernel modules (compressed too) and the
    /// interpreters' modules are code; data and look-alikes are not.
    #[test]
    fn code_names_are_told_by_their_last_bytes() {
        for n in [
            "libc.so.6",
            "libstdc++.so.6.0.30",
            "libfoo.so",
            "e1000e.ko",
            "e1000e.ko.zst",
            "nvme.ko.xz",
            "x.ko.gz",
            "sitecustomize.py",
            "usercustomize.py",
            "distutils-precedence.pth",
            "x.cpython-312.pyc",
            "Debconf.pm",
            "sitecustomize.pl",
            "x.rb",
            "lib.sh",
            "init.lua",
            "a-very-long-module-name-for-the-tail.py",
            "libx.so.1.2.3",
        ] {
            let (l, p, k) = words(n);
            assert!(code_name_tail(l, p, k), "{n}");
        }
        for n in [
            "libc.so.bak",
            "README",
            "x.json",
            "so",
            ".so.6x",
            "x.py.orig",
            "x.kobj",
            "notes.6",
            "x.so.",
            "a.6",
            "",
        ] {
            let (l, p, k) = words(n);
            assert!(!code_name_tail(l, p, k), "{n}");
        }
        // the bytes from the end, as the kernel's two words hold them
        let (l, p, _) = words("0123456789abcdefXYZ");
        assert_eq!(byte_from_end(l, p, 0), b'Z');
        assert_eq!(byte_from_end(l, p, 7), b'b');
        assert_eq!(byte_from_end(l, p, 8), b'a');
        assert_eq!(byte_from_end(l, p, 15), b'3');
        assert_eq!(byte_from_end(l, p, 16), 0);
    }

    /// Lot 2.8g's third re-check (N2, named): a refused move's record word
    /// carries the moved file's device (the kernel's 32 bits) and the
    /// member's operation above it, read back whole; a word of a build
    /// that carried no operation reads 0.
    #[test]
    fn a_refused_move_s_word_carries_the_device_and_the_operation() {
        use crate::wire::{FS_OP_LINK, FS_OP_RENAME, FS_OP_SETATTR};
        let dev = (259u64 << 20) | 0x1_0002;
        for op in [FS_OP_RENAME, FS_OP_LINK, FS_OP_SETATTR] {
            let w = freeze_move_word(dev, op);
            assert_eq!(freeze_move_parts(w), (dev as u32, op), "{op}");
            assert_eq!(w & 0xffff_ffff, dev, "{op}");
        }
        assert_eq!(freeze_move_parts(dev), (dev as u32, 0));
        // a device word with high bits set keeps only the kernel's 32
        assert_eq!(
            freeze_move_parts(freeze_move_word(u64::MAX, FS_OP_LINK)),
            (u32::MAX, FS_OP_LINK)
        );
    }

    /// Lot 2.8g's third re-check (N1, named): a package manager's
    /// temporary of a name — dpkg's `.dpkg-new` and `.dpkg-tmp`, rpm's `;`
    /// and its transaction's id in 8 lowercase hexadecimal digits — is told
    /// by its last 9 bytes, after a stem of one byte at least, and judged
    /// by its stem; dpkg's and rpm's final names (`.dpkg-old`,
    /// `.dpkg-dist`, `.rpmnew`), look-alikes and a suffix alone are not.
    #[test]
    fn a_package_manager_s_temporary_is_judged_by_its_stem() {
        for (n, stem) in [
            ("su.dpkg-new", "su"),
            ("login.defs.dpkg-tmp", "login.defs"),
            ("runuser;6578abcd", "runuser"),
            ("a;00000000", "a"),
            ("nsswitch.conf;deadbeef", "nsswitch.conf"),
            ("x.dpkg-new.dpkg-new", "x.dpkg-new"),
            (
                "a-frozen-name-of-thirty-one-byt.dpkg-new",
                "a-frozen-name-of-thirty-one-byt",
            ),
        ] {
            assert_eq!(temp_stem(n.as_bytes()), Some(stem.as_bytes()), "{n}");
            let (l, p, k) = words(n);
            assert_eq!(temp_suffix_len(l, p, k), TEMP_SUFFIX, "{n}");
        }
        for n in [
            "su.dpkg-old",
            "su.dpkg-dist",
            "su.rpmnew",
            "su.rpmsave",
            "su;6578ABCD",
            "su;6578abc",
            "su;6578abcg",
            "su;;578abcd",
            "su:6578abcd",
            ".dpkg-new",
            ";6578abcd",
            "dpkg-new",
            "su.dpkg-newx",
            "su_dpkg-new",
            "su-dpkg-tmp",
            "su.ucf-new",
            "su",
            "",
        ] {
            assert_eq!(temp_stem(n.as_bytes()), None, "{n}");
        }
        // the code class through the temporary: its stem's
        for n in [
            "x.py.dpkg-new",
            "Debconf.pm.dpkg-tmp",
            "lib.sh;6578abcd",
            "libx.so.6.dpkg-new",
            "libstdc++.so.6.0.30;deadbeef",
            "e1000e.ko.zst.dpkg-new",
        ] {
            assert!(freeze_name_is_code(n.as_bytes()), "{n}");
        }
        for n in [
            "README.dpkg-new",
            "x.json;6578abcd",
            "x.py.dpkg-old",
            "x.py.rpmnew",
            "x.dpkg-new",
        ] {
            assert!(!freeze_name_is_code(n.as_bytes()), "{n}");
        }
        assert!(freeze_name_is_code(b"x.py") && !freeze_name_is_code(b"x.txt"));
    }

    /// The fix round of #654: a code-class object is a root-owned regular
    /// file, executable or named as code; a name about to be made is
    /// judged by its name.
    #[test]
    fn a_code_object_is_a_root_owned_regular_file_executable_or_named_as_code() {
        assert!(code_object(0o100755, 0, false));
        assert!(code_object(0o100644, 0, true));
        assert!(code_object(0o100001, 0, false), "any x bit");
        assert!(!code_object(0o100644, 0, false), "data");
        assert!(!code_object(0o100755, 1000, true), "not root's");
        assert!(!code_object(0o040755, 0, true), "a directory");
        assert!(!code_object(0o120777, 0, true), "a symlink inode");
        assert!(
            code_object(0, 0, true) && !code_object(0, 0, false),
            "a name to be made"
        );
    }

    /// The fix round of #654: an inconclusive walk refuses code only; a
    /// pseudo file is no disconnected dentry; the handle-open numbers.
    #[test]
    fn an_inconclusive_walk_refuses_code_and_pseudo_files_are_told_apart() {
        assert!(freeze_refuses(true, false, false));
        assert!(freeze_refuses(false, true, true));
        assert!(!freeze_refuses(false, true, false));
        assert!(!freeze_refuses(false, false, true));
        assert!(
            pseudo_file(TMPFS_MAGIC)
                && pseudo_file(HUGETLBFS_MAGIC)
                && pseudo_file(SECRETMEM_MAGIC)
        );
        assert!(!pseudo_file(0xEF53) && !pseudo_file(BINFMTFS_MAGIC));
        assert!(
            !pseudo_file(PIDFS_MAGIC),
            "a pidfd is no memfd: the freeze leaves it before"
        );
        assert!(is_handle_open(304) && is_handle_open(342) && is_handle_open(304 | 0x4000_0000));
        assert!(!is_handle_open(257) && !is_handle_open(303) && !is_handle_open(2));
    }

    /// Lot 2.8e (the mini-hunt of the third re-check of #685, NEW-3's
    /// sibling): `open_by_handle_at` is read as the kernel dispatches it,
    /// on the low 32 bits of `orig_ax` — a 64-bit call with the register's
    /// upper half set runs `open_by_handle_at` all the same, and was let
    /// through unjudged by an outsider in a window.
    #[test]
    fn a_handle_open_is_read_as_the_kernel_dispatches_it() {
        for high in [1u64 << 32, 0xffff_ffff_0000_0000, 0x8000_0000_0000_0000] {
            assert!(is_handle_open(304 | high), "{high:#x}");
            assert!(is_handle_open(304 | 0x4000_0000 | high), "x32 {high:#x}");
            assert!(!is_handle_open(257 | high), "{high:#x}");
        }
    }

    /// The kernel's own file systems of kernel objects, by their magic.
    const KERNEL_OBJECT_FS: [(u64, &str); 8] = [
        (PIDFS_MAGIC, "pidfs"),
        (NSFS_MAGIC, "nsfs"),
        (ANON_INODE_FS_MAGIC, "anon_inodefs"),
        (SOCKFS_MAGIC, "sockfs"),
        (PIPEFS_MAGIC, "pipefs"),
        (DMA_BUF_MAGIC, "dmabuf"),
        (AIO_RING_MAGIC, "aio"),
        (SECRETMEM_MAGIC, "secretmem"),
    ];

    /// File systems real code lives on (or is mounted from), by their
    /// magic: ext4, xfs, btrfs, tmpfs, overlayfs, squashfs, erofs, fuse,
    /// nfs, ramfs, hugetlbfs, f2fs, zfs, vfat — and the mounted pseudo
    /// file systems the freeze judges by their marks (binfmt_misc, proc,
    /// sysfs, cgroup2, bpf).
    const REAL_FS: [(u64, &str); 19] = [
        (0xEF53, "ext4"),
        (0x5846_5342, "xfs"),
        (0x9123_683E, "btrfs"),
        (TMPFS_MAGIC, "tmpfs"),
        (0x794C_7630, "overlayfs"),
        (0x7371_7368, "squashfs"),
        (0xE0F5_E1E2, "erofs"),
        (0x6573_5546, "fuse"),
        (0x6969, "nfs"),
        (0x8584_58f6, "ramfs"),
        (HUGETLBFS_MAGIC, "hugetlbfs"),
        (0xF2F5_2010, "f2fs"),
        (0x2FC1_2FC1, "zfs"),
        (0x4d44, "vfat"),
        (BINFMTFS_MAGIC, "binfmt_misc"),
        (0x9fa0, "proc"),
        (0x6265_6572, "sysfs"),
        (0x6367_7270, "cgroup2"),
        (0xcafe_4a11, "bpf"),
    ];

    /// Lot 2.8c: a pidfs (or any kernel-object file system's) inode is not
    /// code, whatever its mode: inside the kernel a pidfs inode is a
    /// root-owned regular file with mode 0700, which the mode and owner
    /// alone call code — only its super block tells.
    #[test]
    fn a_pidfs_or_pseudo_fs_inode_is_not_code() {
        // what the kernel holds for a pidfd's inode: the mode alone says code
        assert!(code_object(0o100700, 0, false), "the mode cannot tell");
        for (magic, fs) in KERNEL_OBJECT_FS {
            assert!(
                kernel_object_fs(magic),
                "{fs}: a kernel object's file system"
            );
        }
        // a name about to be made (no inode, no super block read) is judged
        assert!(!kernel_object_fs(0));
    }

    /// Lot 2.8c: the magics are the kernel's (include/uapi/linux/magic.h,
    /// fs/aio.c), most of them four ASCII letters.
    #[test]
    fn the_kernel_object_fs_magics_are_the_kernel_s() {
        let ascii = |b: &[u8; 4]| u64::from(u32::from_be_bytes(*b));
        assert_eq!(PIDFS_MAGIC, ascii(b"PIDF"));
        assert_eq!(NSFS_MAGIC, ascii(b"nsfs"));
        assert_eq!(SOCKFS_MAGIC, ascii(b"SOCK"));
        assert_eq!(PIPEFS_MAGIC, ascii(b"PIPE"));
        assert_eq!(DMA_BUF_MAGIC, ascii(b"DMAB"));
        assert_eq!(SECRETMEM_MAGIC, ascii(b"SECM"));
        assert_eq!(ANON_INODE_FS_MAGIC, 0x0904_1934);
        assert_eq!(AIO_RING_MAGIC, 0xa10a_10a1);
    }

    /// Lot 2.8f (F4): a cgroup's handle (cgroup2's, a v1 hierarchy's) is
    /// no code, and the handle rule lets it through; every other real file
    /// system's handle stays refused (a real code handle), an unread magic
    /// is judged, and the freeze's own list is unchanged — a cgroup2 object
    /// is still judged by its marks there (the review of #682).
    #[test]
    fn a_cgroup_handle_is_not_code_and_every_other_real_fs_handle_is_judged() {
        assert!(cgroup_fs(0x6367_7270), "cgroup2");
        assert!(cgroup_fs(0x0027_e0eb), "a cgroup v1 hierarchy");
        assert_eq!(crate::wire::CGROUP2_SUPER_MAGIC, ascii4(b"cgrp"));
        for (magic, fs) in REAL_FS {
            if fs == "cgroup2" {
                assert!(!kernel_object_fs(magic), "the freeze still judges cgroup2");
                continue;
            }
            assert!(!cgroup_fs(magic), "{fs}: its handle stays judged");
        }
        assert!(!cgroup_fs(0), "an unread magic is judged");
        // sysfs and proc are kernfs/pseudo file systems too, but not a
        // cgroup's: no handle of theirs is let through by this rule
        assert!(!cgroup_fs(0x6265_6572) && !cgroup_fs(0x9fa0));
    }

    fn ascii4(b: &[u8; 4]) -> u64 {
        u64::from(u32::from_be_bytes(*b))
    }

    /// Lot 2.8c: a regular root-owned 0700 code file on a real file system
    /// opened for write by an outsider stays refused — its file system is
    /// judged, it is code, and an inconclusive walk refuses it.
    #[test]
    fn a_root_0700_code_file_on_a_real_fs_is_still_frozen() {
        for (magic, fs) in REAL_FS {
            assert!(!kernel_object_fs(magic), "{fs}: real code can live there");
        }
        assert!(code_object(0o100700, 0, false));
        assert!(freeze_refuses(false, true, code_object(0o100700, 0, false)));
        // its mark refuses it whatever its class
        assert!(freeze_refuses(
            true,
            false,
            code_object(0o100600, 1000, false)
        ));
    }

    /// Lot 2.8g's fix round (a mark dies with its inode): a mark written
    /// for an inode's generation freezes that inode only — a number the
    /// file system freed (a frozen file a member replaced in the window)
    /// and handed to a new object (an outsider's directory) is another
    /// object; a mark by number, and a generation unread, apply as before.
    #[test]
    fn a_mark_never_freezes_a_new_object_on_its_freed_number() {
        use crate::wire::{FROZEN_CODE, FROZEN_IGEN, FROZEN_SELF, FROZEN_SUBTREE};
        let w = mark_word(FROZEN_SUBTREE, Some(0xdead_beef));
        assert_eq!(w & 0xffff_ffff, FROZEN_SUBTREE | FROZEN_IGEN);
        assert_eq!(w >> 32, 0xdead_beef);
        assert!(mark_is_this_inode(w, Some(0xdead_beef)));
        assert!(
            !mark_is_this_inode(w, Some(0xdead_bef0)),
            "the freed number's new object"
        );
        assert!(
            !mark_is_this_inode(w, Some(0)),
            "a new object of generation 0"
        );
        assert!(mark_is_this_inode(w, None), "unread: fails closed");
        // by number (a file system with no generation): as before
        let n = mark_word(FROZEN_SELF, None);
        assert_eq!(n, FROZEN_SELF);
        assert!(mark_is_this_inode(n, Some(1)) && mark_is_this_inode(n, None));
        // the reach is kept whole, the bit never taken from a caller's reach
        assert_eq!(mark_word(FROZEN_IGEN | FROZEN_CODE, None), FROZEN_CODE);
        // the walk's verdict: the subtree freezes below it for its own inode only
        let v = [7u64, w];
        assert!(frozen_verdict_of(Some(&v), 7, 3, false, Some(0xdead_beef)));
        assert!(!frozen_verdict_of(Some(&v), 7, 3, false, Some(0x1234)));
        assert!(
            !frozen_verdict_of(Some(&v), 8, 3, false, Some(0xdead_beef)),
            "another window's"
        );
        assert!(!frozen_verdict_of(None, 7, 0, true, None));
        let s = [7u64, mark_word(FROZEN_SELF, Some(5))];
        assert!(frozen_verdict_of(Some(&s), 7, 0, false, Some(5)));
        assert!(
            !frozen_verdict_of(Some(&s), 7, 1, false, Some(5)),
            "its own place only"
        );
        assert!(!frozen_verdict_of(Some(&s), 7, 0, false, Some(6)));
        // an alias of the file's own inode only
        let a = [7u64, mark_word(0, Some(9))];
        assert!(alias_frozen(Some(&a), 7, Some(9)));
        assert!(
            !alias_frozen(Some(&a), 7, Some(10)),
            "a new file on the freed number"
        );
        assert!(alias_frozen(Some(&a), 7, None), "unread: fails closed");
    }

    /// Lot 2.8g's fix round: the ioctls that give a file a new generation —
    /// which would void a mark — by type and number, whatever the size or
    /// direction bits (their 32-bit layouts); nothing else.
    #[test]
    fn the_ioctls_that_change_an_inode_s_generation_are_named() {
        // _IOW('v', 2, long), _IOW('v', 2, int)
        assert!(generation_ioctl(0x4008_7602));
        assert!(generation_ioctl(0x4004_7602));
        // ext4: _IOW('f', 4, long) SETVERSION_OLD, its 32-bit form; SWAP_BOOT _IO('f', 17)
        assert!(generation_ioctl(0x4008_6604));
        assert!(generation_ioctl(0x4004_6604));
        assert!(generation_ioctl(0x0000_6611));
        // reads of it, and the attribute ioctls, are not
        assert!(!generation_ioctl(0x8008_7601), "FS_IOC_GETVERSION");
        assert!(!generation_ioctl(0x8008_6603), "EXT4_IOC_GETVERSION");
        assert!(!generation_ioctl(0x8008_6601), "FS_IOC_GETFLAGS");
        assert!(!generation_ioctl(0x4008_6602), "FS_IOC_SETFLAGS");
        assert!(
            !generation_ioctl(0x4004_9409),
            "FICLONE: a content ioctl, judged elsewhere"
        );
    }

    /// Lot 2.8g's second re-check (P1-B): a lifted member's rename of a
    /// regular file (or one whose mode is unread) from a place that does not
    /// hold every object onto a place frozen for it marks the file by its
    /// inode — refused when it is mapped shared and writable, when that count
    /// cannot be read, or when the mark cannot be written; a move from a held
    /// place, a move to a place not frozen for it, and a directory, a link or
    /// a device are let through unmarked.
    #[test]
    fn a_member_s_move_into_the_frozen_code_marks_the_file_or_is_refused() {
        const DIR: u16 = 0o040_755;
        const LNK: u16 = 0o120_777;
        const CHR: u16 = 0o020_644;
        let reg: u16 = 0o100_644;
        assert_eq!(moved_verdict(reg, true, false, Some(0)), MOVED_MARK);
        assert_eq!(
            moved_verdict(0, true, false, Some(0)),
            MOVED_MARK,
            "unread mode"
        );
        // a sealed memfd's count is below 0: no writable mapping
        assert_eq!(moved_verdict(reg, true, false, Some(u32::MAX)), MOVED_MARK);
        assert_eq!(moved_verdict(reg, true, false, Some(1)), MOVED_REFUSE);
        assert_eq!(
            moved_verdict(reg, true, false, None),
            MOVED_REFUSE,
            "unread count"
        );
        for (mode, into, from) in [
            (reg, false, false),
            (reg, true, true),
            (reg, false, true),
            (DIR, true, false),
            (LNK, true, false),
            (CHR, true, false),
        ] {
            assert_eq!(
                moved_verdict(mode, into, from, Some(1)),
                MOVED_LET,
                "{mode:o} {into} {from}"
            );
            assert_eq!(
                moved_verdict(mode, into, from, None),
                MOVED_LET,
                "{mode:o} {into} {from}"
            );
        }
        assert!(!moved_refuses(MOVED_LET, false));
        assert!(!moved_refuses(MOVED_MARK, true));
        assert!(moved_refuses(MOVED_MARK, false), "no room for the mark");
        assert!(moved_refuses(MOVED_REFUSE, false));
        assert!(moved_refuses(MOVED_REFUSE, true));
        // the question's flags sit above the operation's byte, apart
        assert_eq!(FREEZE_ASK & 0xff, 0);
        assert_eq!(FREEZE_PLACE & 0xff, 0);
        assert_eq!(FREEZE_ASK & FREEZE_PLACE, 0);
        assert_eq!((FREEZE_ASK | FREEZE_PLACE) >> 16, 0, "both below bit 16");
        // lot 2.8g's third re-check: and the walk's see-through flag
        assert_eq!(FREEZE_THROUGH & 0xff, 0);
        assert_eq!(FREEZE_THROUGH & (FREEZE_ASK | FREEZE_PLACE), 0);
        assert_eq!(FREEZE_THROUGH >> 16, 0, "below bit 16");
    }
}
