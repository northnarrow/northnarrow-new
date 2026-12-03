//! Fail-open accounting of the anti-tamper deny hooks, shared by the eBPF
//! programs and the agent (lab PR 215, capability C23).
//!
//! A deny hook decides from what it reads in the kernel: the target's
//! tgid, the inode behind a dentry or a file, the map id, the link a file
//! descriptor names. When a read it needs fails, or a position it needs
//! is not known, the hook cannot decide and lets the operation through:
//! an LSM program cannot wait or retry, and refusing every such operation
//! on the host would break it. Until lab PR 215 nothing counted those
//! cases, so an operation the hook let through undecided left no trace.
//! Each one now bumps the per-CPU counter of its hook in the
//! `DENY_FAIL_OPEN` map. The agent sums the counters every few seconds,
//! logs every increase at WARN, writes a signed `deny_fail_open` audit
//! entry and reports the totals in the signed `nn-admin status`.
//!
//! What is not a fail-open, and not counted: a NULL the kernel holds
//! where the hook looks (a negative dentry, the target of a rename that
//! does not exist yet), an fd that names no link (the kernel refuses the
//! command itself), an operation outside the hook's scope.
//!
//! Slot order is wire-stable: append only.

/// Number of counted hooks (map size).
pub const FAIL_OPEN_SLOTS: u32 = 35;

/// Slot of each deny hook in `DENY_FAIL_OPEN`: the agent's `DENY_HOOKS`,
/// then its optional deny hooks, then the `bpf` hook (an observer that
/// also refuses link handles), then the cgroup move guard's (lot 273).
pub mod hook {
    pub const TASK_KILL: u32 = 0;
    pub const PTRACE_ACCESS_CHECK: u32 = 1;
    pub const INODE_UNLINK: u32 = 2;
    pub const INODE_RMDIR: u32 = 3;
    pub const INODE_RENAME: u32 = 4;
    pub const INODE_SETATTR: u32 = 5;
    pub const FILE_IOCTL: u32 = 6;
    pub const FILE_OPEN: u32 = 7;
    pub const INODE_CREATE: u32 = 8;
    pub const INODE_MKDIR: u32 = 9;
    pub const INODE_MKNOD: u32 = 10;
    pub const INODE_SYMLINK: u32 = 11;
    pub const INODE_LINK: u32 = 12;
    pub const INODE_SETXATTR: u32 = 13;
    pub const INODE_REMOVEXATTR: u32 = 14;
    pub const BPF_MAP: u32 = 15;
    pub const INODE_SET_ACL: u32 = 16;
    pub const INODE_REMOVE_ACL: u32 = 17;
    pub const FILE_IOCTL_COMPAT: u32 = 18;
    pub const BPF: u32 = 19;
    /// Lot 273: the cgroup move guard's two programs (optional deny hooks:
    /// attached where the kernel's BTF has `cgroup_procs_write_start` in
    /// the shape the program reads). `inode_permission` decides from a map
    /// and has no read to fail; the fexit counts a task it cannot tell.
    pub const INODE_PERMISSION: u32 = 20;
    pub const CGROUP_PROCS_WRITE_START: u32 = 21;
    /// Lot 273b: the write deny (`protected_write_deny`): a descriptor
    /// opened before its inode was registered, a resource file's value.
    pub const FILE_PERMISSION: u32 = 22;
    /// Lot 273b: the move guard's third program, which clears a thread's
    /// stashed move when the write ends (lot 303: at `cgroup_file_write`'s
    /// return; the constant keeps its name, the slot its number).
    pub const CGROUP_PROCS_WRITE_FINISH: u32 = 23;
    /// Lot 273c (the review of #490): another process's change of a
    /// protected process's limits, scheduling, nice value or I/O priority;
    /// each counts a target it cannot tell.
    pub const TASK_SETRLIMIT: u32 = 24;
    pub const TASK_SETSCHEDULER: u32 = 25;
    pub const TASK_SETNICE: u32 = 26;
    pub const TASK_SETIOPRIO: u32 = 27;
    /// Lot 293 (external bug hunt BUG14): a signal through a file's owner
    /// (SIGIO, SIGURG, the `F_SETSIG` signal) to a target it cannot tell.
    pub const FILE_SEND_SIGIOTASK: u32 = 28;
    /// Lot 357: the mount guard's four hooks (`agent-ebpf/src/mount_guard.rs`):
    /// a mount, move, unmount or pivot let through because a read of its
    /// target, its mount or the caller failed.
    pub const SB_MOUNT: u32 = 29;
    pub const MOVE_MOUNT: u32 = 30;
    pub const SB_UMOUNT: u32 = 31;
    pub const SB_PIVOTROOT: u32 = 32;
    /// The review of #567 (F3): a super block's reconfigure let through
    /// because a read of it or of the caller failed.
    pub const SB_REMOUNT: u32 = 33;
    /// Lot 2.8f: the inode flags through `file_setattr(2)` (an optional
    /// deny hook, 6.17+), let through because its dentry's inode was unread.
    pub const INODE_FILE_SETATTR: u32 = 34;
}

/// LSM hook names, indexed by slot (the names `DENY_HOOKS` uses).
pub const FAIL_OPEN_HOOKS: [&str; FAIL_OPEN_SLOTS as usize] = [
    "task_kill",
    "ptrace_access_check",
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
    "bpf_map",
    "inode_set_acl",
    "inode_remove_acl",
    "file_ioctl_compat",
    "bpf",
    "inode_permission",
    "cgroup_procs_write_start",
    "file_permission",
    // Lot 303: the move guard's clear, at `cgroup_file_write`'s return
    // (lot 273b: `cgroup_procs_write_finish`); the slot itself unchanged.
    "cgroup_file_write",
    "task_setrlimit",
    "task_setscheduler",
    "task_setnice",
    "task_setioprio",
    "file_send_sigiotask",
    "sb_mount",
    "move_mount",
    "sb_umount",
    "sb_pivotroot",
    "sb_remount",
    "inode_file_setattr",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Slot order is wire-stable: the agent reads the map by slot. A new
    /// hook goes at the end; this pins every slot to its number and name.
    #[test]
    fn fail_open_slots_append_only() {
        let pinned: [(u32, &str); FAIL_OPEN_SLOTS as usize] = [
            (hook::TASK_KILL, "task_kill"),
            (hook::PTRACE_ACCESS_CHECK, "ptrace_access_check"),
            (hook::INODE_UNLINK, "inode_unlink"),
            (hook::INODE_RMDIR, "inode_rmdir"),
            (hook::INODE_RENAME, "inode_rename"),
            (hook::INODE_SETATTR, "inode_setattr"),
            (hook::FILE_IOCTL, "file_ioctl"),
            (hook::FILE_OPEN, "file_open"),
            (hook::INODE_CREATE, "inode_create"),
            (hook::INODE_MKDIR, "inode_mkdir"),
            (hook::INODE_MKNOD, "inode_mknod"),
            (hook::INODE_SYMLINK, "inode_symlink"),
            (hook::INODE_LINK, "inode_link"),
            (hook::INODE_SETXATTR, "inode_setxattr"),
            (hook::INODE_REMOVEXATTR, "inode_removexattr"),
            (hook::BPF_MAP, "bpf_map"),
            (hook::INODE_SET_ACL, "inode_set_acl"),
            (hook::INODE_REMOVE_ACL, "inode_remove_acl"),
            (hook::FILE_IOCTL_COMPAT, "file_ioctl_compat"),
            (hook::BPF, "bpf"),
            (hook::INODE_PERMISSION, "inode_permission"),
            (hook::CGROUP_PROCS_WRITE_START, "cgroup_procs_write_start"),
            (hook::FILE_PERMISSION, "file_permission"),
            (hook::CGROUP_PROCS_WRITE_FINISH, "cgroup_file_write"),
            (hook::TASK_SETRLIMIT, "task_setrlimit"),
            (hook::TASK_SETSCHEDULER, "task_setscheduler"),
            (hook::TASK_SETNICE, "task_setnice"),
            (hook::TASK_SETIOPRIO, "task_setioprio"),
            (hook::FILE_SEND_SIGIOTASK, "file_send_sigiotask"),
            (hook::SB_MOUNT, "sb_mount"),
            (hook::MOVE_MOUNT, "move_mount"),
            (hook::SB_UMOUNT, "sb_umount"),
            (hook::SB_PIVOTROOT, "sb_pivotroot"),
            (hook::SB_REMOUNT, "sb_remount"),
            (hook::INODE_FILE_SETATTR, "inode_file_setattr"),
        ];
        for (i, (slot, name)) in pinned.iter().enumerate() {
            assert_eq!(*slot as usize, i, "slot {name} moved");
            assert_eq!(FAIL_OPEN_HOOKS[i], *name);
        }
        assert_eq!(hook::INODE_FILE_SETATTR + 1, FAIL_OPEN_SLOTS);
    }
}
