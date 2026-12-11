//! Ring-buffer drop accounting shared by the eBPF programs and the agent.
//!
//! Every producer reserves an entry in its ring buffer and, when the
//! reservation fails (consumer too slow, burst too large), bumps the
//! per-CPU counter of its slot in the `RING_DROPS` map instead of
//! dropping silently. The agent sums the per-CPU values every few
//! seconds, logs an increase at WARN, exposes the totals through
//! `nn-admin status`, and the lab soak reads the same map. Before this,
//! only the exec ring counted its drops and nothing read the counter
//! (ROADMAP Tappa 10.8, external review of 2026-10-10: "drop detection
//! must be explicit").
//!
//! Slot order is wire-stable: append only.

/// Number of counted ring buffers (map size).
pub const RING_DROP_SLOTS: u32 = 33;

/// Slot of each ring buffer in `RING_DROPS`.
pub mod ring_slot {
    pub const EXEC: u32 = 0;
    pub const EXEC_CHECK: u32 = 1;
    pub const FILE_OPEN: u32 = 2;
    pub const FIM: u32 = 3;
    pub const LISTEN: u32 = 4;
    pub const FS_PROTECT: u32 = 5;
    pub const MODULE_LOAD: u32 = 6;
    pub const TCP_CLOSE: u32 = 7;
    pub const TCP_CONNECT: u32 = 8;
    pub const UDP: u32 = 9;
    pub const DNS: u32 = 10;
    pub const IOURING: u32 = 11;
    pub const BPF: u32 = 12;
    /// Tappa 10.9 step 1: the file-open sensor on LSM `file_open`.
    pub const OPEN_SENSOR: u32 = 13;
    /// Review 78: DNS queries over a process's budget, not recorded (not
    /// a ring overflow: the kernel holds them back before the ring).
    pub const DNS_RATE: u32 = 14;
    /// External audit EBPF-009: a write-then-close marker the kernel could
    /// not store (`FIM_DIRTY_INODES` full), so the close emits no
    /// `Modified` for that inode.
    pub const FIM_DIRTY_FULL: u32 = 15;
    /// External audit EBPF-013: `listen()` calls over a process's or a
    /// user's record budget, not recorded (held back before the ring).
    pub const LISTEN_RATE: u32 = 16;
    /// External audit EBPF-013: io_uring ring creations over a process's or
    /// a user's record budget, not recorded (held back before the ring).
    pub const IOURING_RATE: u32 = 17;
    /// External audit EBPF-017: anti-tamper task denials (a refused
    /// signal or ptrace attach on a protected pid) over the per-CPU record
    /// budget, not recorded (held back before the `fs_protect` ring; the
    /// deny itself still applies).
    pub const TASK_DENIAL_RATE: u32 = 18;
    /// Lab PR 219: the exploit post-condition guard's ring (an anomaly
    /// record lost; the guard's kill in enforce mode does not depend on it).
    pub const EXPLOIT_GUARD: u32 = 19;
    /// Lab PR 223 (EXPERIMENTAL): an exec quarantine candidate the
    /// `EXECQ_EVENTS` ring could not hold. It is not stopped (fail-open)
    /// and nobody scans it; the guard's own counter says the same.
    pub const EXECQ: u32 = 20;
    /// Lab PR 226 (EXPERIMENTAL): an exec policy report (a deny, a "would
    /// deny", an environment finding, an executable mapping) the
    /// `EXECPOL_EVENTS` ring could not hold. The decision still applied;
    /// its record is lost.
    pub const EXECPOL: u32 = 21;
    /// Lot 275 (C07): an accepted connection, or its close, the
    /// `INBOUND_EVENTS` ring could not hold.
    pub const INBOUND: u32 = 22;
    /// Lot 275: accepts over a process's or a user's record budget, not
    /// recorded (held back before the ring; their closes are not either).
    pub const INBOUND_RATE: u32 = 23;
    /// Lot 275: a DNS response the `DNS_ANSWER_EVENTS` ring could not hold.
    pub const DNS_ANSWER: u32 = 24;
    /// Lot 275: DNS responses over a process's or a user's record budget,
    /// not recorded (held back before the ring).
    pub const DNS_ANSWER_RATE: u32 = 25;
    /// Lot 275: a ClientHello the `TLS_HELLO_EVENTS` ring could not hold.
    pub const TLS: u32 = 26;
    /// Lot 275: ClientHellos over a process's or a user's record budget,
    /// not recorded (held back before the ring).
    pub const TLS_RATE: u32 = 27;
    /// Lot 293 (external bug hunt BUG37): the anti-tamper refusals signed
    /// at every attempt — a protected inode's unlink, rename, change, new
    /// entry, write-open or read-open, a refused open of a protected cgroup
    /// file — over their per-CPU record budget, not recorded (held back before the `fs_protect` ring,
    /// apart from the task denials' budget so that a loop of them never
    /// buries a refused signal or ptrace; the deny itself still applies).
    pub const DENIAL_RATE: u32 = 28;
    /// Lot 318 (the review of #545, F1 and F7): the refusals signed at each
    /// attempt that are not decisive (`wire::is_minor_denial`: a refused
    /// read of the agent's key, a handle on its BPF objects, a refused
    /// program type or root `cgroup/sysctl` attach) over their own per-CPU
    /// record budget, not recorded. Apart from [`DENIAL_RATE`], whose
    /// budget is the decisive refusals' alone: an administrator's `bpftool
    /// map list` spends this one, never theirs. Not a security loss.
    pub const MINOR_DENIAL_RATE: u32 = 29;
    /// Lot 310 (re-check 3, decision 2): an exec whose process the agent
    /// saw forked (it started after the fork-parent record was attached)
    /// found no record — the LRU map evicted it under a flood of forks. Its
    /// fork parent is "not known": the decisions that need it fail closed
    /// (no unit shell vouches); R004 exempts PID 1's executor copies by
    /// identity alone. Counted and signed, not a security ring. The
    /// re-check 4 of #539: a later exec of the same process finds its
    /// record used, not missing, and is not counted; a record goes at its
    /// process's exit (`common::fork_record`).
    pub const FORK_RECORD_LOST: u32 = 30;
    /// Lot 356 (pre-alpha F3-8): a trusted-installer window's load that the
    /// content judge refuses outside one, refused because the `fs_protect`
    /// ring had no room for its record (`wire::FS_OP_BPF_HELD_LOAD`, a sole
    /// trace: no budget holds it back). Fail closed; the lost reservation
    /// itself is counted in [`FS_PROTECT`], a security ring. Counted and
    /// signed, not a loss: the load's descriptor was never handed out, and
    /// (the review of #565, F1) its id stays held — a handle taken by id
    /// before the refusal keeps the program, but its runs and attaches
    /// outside a window are refused and signed, and the kernel-state round
    /// signs it once after the window (`BPF_HELD_OUTLIVED`).
    pub const HELD_LOAD_UNSIGNED: u32 = 31;
    /// Lot 2.8n: a destroyed protected inode's report the
    /// `PROTECTED_FREE_EVENTS` ring could not hold. Not a security loss:
    /// its entry stays until the agent's next start.
    pub const PROTECTED_FREE: u32 = 32;
}

/// Human names, indexed by slot.
pub const RING_DROP_NAMES: [&str; RING_DROP_SLOTS as usize] = [
    "exec",
    "exec_check",
    "file_open",
    "fim",
    "listen",
    "fs_protect",
    "module_load",
    "tcp_close",
    "tcp_connect",
    "udp",
    "dns",
    "io_uring",
    "bpf",
    "open_sensor",
    "dns_rate",
    "fim_dirty_full",
    "listen_rate",
    "io_uring_rate",
    "task_denial_rate",
    "exploit_guard",
    "execq",
    "execpol",
    "inbound",
    "inbound_rate",
    "dns_answer",
    "dns_answer_rate",
    "tls",
    "tls_rate",
    "denial_rate",
    "minor_denial_rate",
    "fork_record_lost",
    "held_load_unsigned",
    "protected_free",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cover_every_slot_in_order() {
        assert_eq!(RING_DROP_NAMES.len() as u32, RING_DROP_SLOTS);
        assert_eq!(RING_DROP_NAMES[ring_slot::EXEC as usize], "exec");
        assert_eq!(RING_DROP_NAMES[ring_slot::DNS as usize], "dns");
        assert_eq!(RING_DROP_NAMES[ring_slot::IOURING as usize], "io_uring");
        assert_eq!(RING_DROP_NAMES[ring_slot::BPF as usize], "bpf");
        assert_eq!(
            RING_DROP_NAMES[ring_slot::OPEN_SENSOR as usize],
            "open_sensor"
        );
        assert_eq!(RING_DROP_NAMES[ring_slot::DNS_RATE as usize], "dns_rate");
        assert_eq!(
            RING_DROP_NAMES[ring_slot::FIM_DIRTY_FULL as usize],
            "fim_dirty_full"
        );
        assert_eq!(
            RING_DROP_NAMES[ring_slot::LISTEN_RATE as usize],
            "listen_rate"
        );
        assert_eq!(
            RING_DROP_NAMES[ring_slot::IOURING_RATE as usize],
            "io_uring_rate"
        );
        assert_eq!(
            RING_DROP_NAMES[ring_slot::TASK_DENIAL_RATE as usize],
            "task_denial_rate"
        );
        assert_eq!(
            RING_DROP_NAMES[ring_slot::EXPLOIT_GUARD as usize],
            "exploit_guard"
        );
        assert_eq!(RING_DROP_NAMES[ring_slot::EXECQ as usize], "execq");
        assert_eq!(RING_DROP_NAMES[ring_slot::EXECPOL as usize], "execpol");
        assert_eq!(RING_DROP_NAMES[ring_slot::INBOUND as usize], "inbound");
        assert_eq!(RING_DROP_NAMES[ring_slot::TLS_RATE as usize], "tls_rate");
        assert_eq!(
            RING_DROP_NAMES[ring_slot::DENIAL_RATE as usize],
            "denial_rate"
        );
        assert_eq!(
            RING_DROP_NAMES[ring_slot::MINOR_DENIAL_RATE as usize],
            "minor_denial_rate"
        );
        assert_eq!(
            RING_DROP_NAMES[ring_slot::FORK_RECORD_LOST as usize],
            "fork_record_lost"
        );
        assert_eq!(
            RING_DROP_NAMES[ring_slot::HELD_LOAD_UNSIGNED as usize],
            "held_load_unsigned"
        );
        assert_eq!(
            RING_DROP_NAMES[ring_slot::PROTECTED_FREE as usize],
            "protected_free"
        );
        assert_eq!(ring_slot::PROTECTED_FREE + 1, RING_DROP_SLOTS);
    }

    /// Slot order is wire-stable: the lab soak and older status readers
    /// index the map by slot. A new ring goes at the end; this pins every
    /// existing slot to its number and name.
    #[test]
    fn ring_drop_slots_append_only() {
        let pinned: [(u32, &str); RING_DROP_SLOTS as usize] = [
            (ring_slot::EXEC, "exec"),
            (ring_slot::EXEC_CHECK, "exec_check"),
            (ring_slot::FILE_OPEN, "file_open"),
            (ring_slot::FIM, "fim"),
            (ring_slot::LISTEN, "listen"),
            (ring_slot::FS_PROTECT, "fs_protect"),
            (ring_slot::MODULE_LOAD, "module_load"),
            (ring_slot::TCP_CLOSE, "tcp_close"),
            (ring_slot::TCP_CONNECT, "tcp_connect"),
            (ring_slot::UDP, "udp"),
            (ring_slot::DNS, "dns"),
            (ring_slot::IOURING, "io_uring"),
            (ring_slot::BPF, "bpf"),
            (ring_slot::OPEN_SENSOR, "open_sensor"),
            (ring_slot::DNS_RATE, "dns_rate"),
            (ring_slot::FIM_DIRTY_FULL, "fim_dirty_full"),
            (ring_slot::LISTEN_RATE, "listen_rate"),
            (ring_slot::IOURING_RATE, "io_uring_rate"),
            (ring_slot::TASK_DENIAL_RATE, "task_denial_rate"),
            (ring_slot::EXPLOIT_GUARD, "exploit_guard"),
            (ring_slot::EXECQ, "execq"),
            (ring_slot::EXECPOL, "execpol"),
            (ring_slot::INBOUND, "inbound"),
            (ring_slot::INBOUND_RATE, "inbound_rate"),
            (ring_slot::DNS_ANSWER, "dns_answer"),
            (ring_slot::DNS_ANSWER_RATE, "dns_answer_rate"),
            (ring_slot::TLS, "tls"),
            (ring_slot::TLS_RATE, "tls_rate"),
            (ring_slot::DENIAL_RATE, "denial_rate"),
            (ring_slot::MINOR_DENIAL_RATE, "minor_denial_rate"),
            (ring_slot::FORK_RECORD_LOST, "fork_record_lost"),
            (ring_slot::HELD_LOAD_UNSIGNED, "held_load_unsigned"),
            (ring_slot::PROTECTED_FREE, "protected_free"),
        ];
        for (i, (slot, name)) in pinned.iter().enumerate() {
            assert_eq!(*slot as usize, i, "slot {name} moved");
            assert_eq!(RING_DROP_NAMES[i], *name);
        }
    }
}
