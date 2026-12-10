//! Plain-Old-Data wire types that cross the kernel↔userland boundary.
//!
//! Every struct here is `#[repr(C)]`, fixed-size, contains only
//! primitive types or fixed arrays, and never holds a heap pointer.
//! Both the eBPF program and the userland sensor must agree on the
//! exact byte layout — bytemuck's `Pod`/`Zeroable` derives (userland
//! only, behind the `std` feature) provide a compile-time check that
//! the struct really is plain-old-data.

/// `TASK_COMM_LEN` — the fixed length of the kernel `comm` field.
pub const TASK_COMM_LEN: usize = 16;

/// Maximum length stored for the executable path. Paths longer than
/// this are truncated; they always end with a `\0` if there is room.
pub const FILENAME_LEN: usize = 256;

/// Maximum length of a DNS QNAME we record (RFC 1035 §2.3.4).
pub const QNAME_LEN: usize = 253;

/// Bytes of a DNS query the socket-buffer sensor copies, from the start
/// of the name (Tappa 10.9 step 3): the longest legal name in wire form
/// (255 bytes, RFC 1035 §3.1), its type and its class fit.
pub const QNAME_WIRE_LEN: usize = 288;
const _: () = assert!(QNAME_WIRE_LEN >= 255 + 4);

/// `DnsQueryRaw::flags` (Tappa 10.9 step 3).
pub mod dns_flags {
    /// Read from the socket buffer the kernel built (`udp_send_skb` /
    /// `udp_v6_send_skb`): `query_name` holds `qname_len` wire bytes from
    /// the start of the name, and userland finds the name's end and the
    /// type. Without it the record comes from the `udp_sendmsg` kprobe: a
    /// string read from user memory, with `qtype` filled in the kernel.
    pub const SKB: u8 = 1 << 0;
    /// Part of the payload is in page fragments (`skb->data_len != 0`): a
    /// corked send, UDP GSO or zero copy. Only the linear part is read.
    pub const NONLINEAR: u8 = 1 << 1;
    /// Review 78: `held` counts queries of this process the kernel held
    /// back since its previous record (its own DNS budget ran out).
    pub const RATE_HELD: u8 = 1 << 2;
    /// Review 78: `held` includes queries of this process's user held back
    /// because the user's DNS budget ran out (counted on whichever of its
    /// processes records next).
    pub const RATE_HELD_UID: u8 = 1 << 3;
    /// Lab PR 229: a name the process asked systemd-resolved for through
    /// its NSS module (`agent-ebpf/src/dns_nss.rs`, a uprobe on
    /// `libnss_resolve.so.2`): `query_name` holds `qname_len` bytes of the
    /// name as the process passed it (text, not wire labels); no datagram
    /// was sent, so there is no server, family or type. It feeds the DNS
    /// attribution of the process's connects only.
    pub const NSS: u8 = 1 << 4;
}

/// IPv6 / padded-IPv4 address byte length.
pub const ADDR_LEN: usize = 16;

/// One process exec event as captured by the eBPF tracepoint.
///
/// Maximum bytes of the NUL-separated argv blob captured per spawn
/// (Tappa 10.6 §13 Q1). One bounded `bpf_probe_read_user` of
/// `[mm->arg_start, mm->arg_end)`; userland splits on NUL. 512 B covers
/// the overwhelming majority of real command lines.
pub const ARGV_LEN: usize = 512;

/// Layout MUST stay identical between the eBPF program and userland.
/// **Strict APPEND only** (Tappa 10.6 §13 Q5): the kernel↔userland
/// boundary is `bytemuck::Pod` validated by a size-checked
/// `try_from_bytes`, and the eBPF object is embedded in + rebuilt
/// atomically with the agent, so new fields go at the END and existing
/// fields are NEVER reordered (a reorder would silently corrupt the
/// cast). Explicit trailing padding keeps the struct free of implicit
/// padding bytes (a `bytemuck::Pod` requirement).
///
/// Tappa 10.6 D1 APPENDED `parent_comm` / `parent_start_ns` / `argv` /
/// `argv_len` (the argv + parent-context refit). The BPF side keeps
/// emitting zero for these until D2 wires the reads; userland decodes a
/// zeroed tail into empty/`0` defaults (mixed-fleet safe).
///
/// Cluster 15.3 APPENDED `parent_is_kthread` (one byte + 5 trailing
/// pad bytes reclaimed from the old 6-byte pad → total size
/// unchanged at 840). BPF reads
/// `parent->flags & PF_KTHREAD` and writes `1`/`0`; userland decodes
/// `0` → "false / unknown" → R011 fires (fail-secure). An old-BPF /
/// new-userland combination naturally surfaces a zeroed byte which is
/// the safe default — no fleet-wide upgrade required.
///
/// External audit EBPF-021 took the next pad byte for `trunc_flags`
/// ([`spawn_trunc`]); size and offsets unchanged.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct ProcessSpawnRaw {
    pub pid: u32,
    pub ppid: u32, // parent tgid — populated in D2 (was hard-coded 0)
    pub uid: u32,
    pub gid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    pub filename: [u8; FILENAME_LEN],
    pub timestamp_ns: u64,
    // ── Tappa 10.6 APPENDED (never reorder the above) ──
    /// `real_parent->comm`, NUL-terminated (D2).
    pub parent_comm: [u8; TASK_COMM_LEN],
    /// `real_parent->group_leader->start_time` — PID-reuse-safe ancestry
    /// key (D2): the parent process's start, the `start_ns` its own exec
    /// reported, also when a thread other than its main one forked (lab
    /// PR 238; `real_parent->start_time`, the forking thread's, before).
    pub parent_start_ns: u64,
    /// NUL-separated argv blob from `[mm->arg_start, mm->arg_end)` (D2).
    pub argv: [u8; ARGV_LEN],
    /// Bytes written into `argv` (at most `ARGV_LEN - 1`). Whether the
    /// command line was longer is `trunc_flags` ([`spawn_trunc::ARGV`],
    /// external audit EBPF-021): the length alone cannot say it. `argc`
    /// is derived userland-side by counting NULs.
    pub argv_len: u16,
    /// Cluster 15.3 / R011: `1` iff the kernel marked the parent task
    /// with `PF_KTHREAD` at exec time (real kernel thread — kworker
    /// running udev/hardware-probe modprobe). `0` means either "not a
    /// kthread" OR "BPF could not read parent->flags" — both are
    /// treated identically by R011 (fail-secure FIRE). Non-forgeable
    /// from userspace: PF_KTHREAD is set by the kernel on kthread
    /// creation and cannot be cleared via `prctl(PR_SET_NAME)` or
    /// any other unprivileged op.
    pub parent_is_kthread: u8,
    /// External audit EBPF-021: [`spawn_trunc`] bits — what of the
    /// record is not the kernel's whole value (`argv` cut at
    /// `ARGV_LEN - 1` bytes or unread, `filename` cut at
    /// `FILENAME_LEN`). The first byte of the former `_pad`: an older
    /// eBPF object leaves it 0 ("not known to be cut").
    pub trunc_flags: u8,
    /// Lot 310 (the re-check of #539, N2): the thread-group id of the
    /// process that FORKED this one — recorded at `sched_process_fork`
    /// (`FORK_PARENTS`), never the parent at exec time (an orphan's is its
    /// reaper) — when this exec is the first since that fork; 0 when not
    /// known (a fork older than the agent, the map's eviction, a later
    /// exec, an older eBPF object). The former 4-byte `_pad` (size and
    /// offsets unchanged).
    pub fork_ppid: u32,
    // ── Tappa 10.9 step 2 APPENDED (never reorder the above) ──
    /// The file the caller named, as the LSM `bprm_check_security`
    /// program found it (pass 0, handed over through `EXEC_HANDOFF`):
    /// the canonical path the exec rules match (review 61). Zero in
    /// tracepoint mode.
    pub exe: exe::ExeIdentityRaw,
    // ── External audit POS-003 APPENDED (never reorder the above) ──
    /// The process's own `task->start_time` (its fork, CLOCK_MONOTONIC ns,
    /// the clock of `timestamp_ns`; exec keeps it): with `timestamp_ns`,
    /// what the lineage tracker orders an ancestor's exec against.
    pub start_ns: u64,
    // ── Lab PR 224 (CM-03) APPENDED (never reorder the above) ──
    /// The new image's standard streams (fds 0..2) as `sched_process_exec`
    /// found them: which are inet sockets, and the first one's peer
    /// ([`StdioRaw`]). Zero from an older eBPF object ("not read").
    pub stdio: StdioRaw,
    /// The same for the exec'ing task's real parent: a shell spawned on a
    /// pty by a process whose own stdio is a connected socket (the
    /// `pty.spawn` reverse shell: connect, `dup2` onto 0..2, spawn).
    pub parent_stdio: StdioRaw,
    // ── Lot 352 APPENDED (never reorder the above) ──
    /// Lot 352: with [`Self::fork_ppid`] (0 when that is 0), the forker's
    /// own start (its thread-group leader's `task->start_time`, read at the
    /// fork): the forker's identity once it has exited (a daemon's
    /// intermediate), for the cross-PID chains' ancestry.
    pub fork_parent_start: u64,
    /// Lot 352: with [`Self::fork_ppid`], the nearest process up the forks
    /// that had executed when this one was forked
    /// ([`crate::fork_record::fork_anchor`]): the forker itself, or, when
    /// the forker executed nothing since its own fork (a daemon's
    /// intermediate, a shell's subshell), its anchor. 0 when not known.
    pub fork_anchor: u32,
    pub _pad_fork: u32,
}

/// Lab PR 224 (CM-03): `StdioRaw::flags`.
pub mod stdio_flags {
    /// The task's file table was read (every offset resolved, the table
    /// reachable): the other bits are meaningful. Unset = unknown.
    pub const READ: u8 = 1 << 0;
    /// fd 0 (stdin) is an `AF_INET` / `AF_INET6` socket.
    pub const FD0_INET: u8 = 1 << 1;
    /// fd 1 (stdout) is an inet socket.
    pub const FD1_INET: u8 = 1 << 2;
    /// fd 2 (stderr) is an inet socket.
    pub const FD2_INET: u8 = 1 << 3;
    /// One of those sockets was connected out by a local process: its
    /// `struct sock` is in `FLOW_SOCK_MAP` (the `tcp_v[46]_connect`
    /// kprobe put it there). An accepted socket, a UDP socket, or a
    /// connect older than the agent is not.
    pub const OUTBOUND: u8 = 1 << 4;
    /// Any of fds 0..2 is an inet socket.
    pub const ANY_INET: u8 = FD0_INET | FD1_INET | FD2_INET;
}

/// Lab PR 224 (CM-03): one task's standard streams at an exec, read by
/// `sched_process_exec` through `task->files->fdt->fd[0..2]`: for a socket
/// (`S_IFSOCK`), `file->private_data` is the `struct socket`, whose `sk`
/// names the family, the protocol and the peer. 24 bytes, no implicit
/// padding.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct StdioRaw {
    /// [`stdio_flags`] bits.
    pub flags: u8,
    /// `sk_family` of the first inet socket on fds 0..2 (2 or 10), else 0.
    pub family: u8,
    /// Its peer port, host order (0 when not connected).
    pub peer_port: u16,
    /// Its `sk_protocol` (6 TCP, 17 UDP), 0 when unread.
    pub proto: u8,
    pub _pad: [u8; 3],
    /// Its peer address (IPv4 in the first four bytes).
    pub peer_addr: [u8; ADDR_LEN],
}

impl StdioRaw {
    pub const fn zeroed() -> Self {
        Self {
            flags: 0,
            family: 0,
            peer_port: 0,
            proto: 0,
            _pad: [0u8; 3],
            peer_addr: [0u8; ADDR_LEN],
        }
    }
}

impl ProcessSpawnRaw {
    /// Zeroed instance, suitable as a starting point inside an eBPF
    /// program where stack memory is not implicitly zero-initialised.
    pub const fn zeroed() -> Self {
        Self {
            pid: 0,
            ppid: 0,
            uid: 0,
            gid: 0,
            comm: [0u8; TASK_COMM_LEN],
            filename: [0u8; FILENAME_LEN],
            timestamp_ns: 0,
            parent_comm: [0u8; TASK_COMM_LEN],
            parent_start_ns: 0,
            argv: [0u8; ARGV_LEN],
            argv_len: 0,
            parent_is_kthread: 0,
            trunc_flags: 0,
            fork_ppid: 0,
            exe: exe::ExeIdentityRaw::zeroed(),
            start_ns: 0,
            stdio: StdioRaw::zeroed(),
            parent_stdio: StdioRaw::zeroed(),
            fork_parent_start: 0,
            fork_anchor: 0,
            _pad_fork: 0,
        }
    }
}

/// External audit EBPF-021: `ProcessSpawnRaw::trunc_flags`. Before them
/// the record could not say that a field was cut: an argument pushed past
/// byte 511 by filler options simply was not there, and the argv looked
/// complete.
pub mod spawn_trunc {
    /// `argv` is not the whole command line: `arg_end - arg_start` was
    /// over `ARGV_LEN - 1`, the bytes read ([`super::argv_read`]: the last
    /// argument kept may itself be cut, or lost its NUL), or the user read
    /// failed (`argv_len` 0).
    pub const ARGV: u8 = 1 << 0;
    /// `filename` (the caller's string, `bprm->filename`) was longer than
    /// `FILENAME_LEN` bytes with its NUL, and was cut.
    pub const FILENAME: u8 = 1 << 1;
}

/// External audit EBPF-021, the review of #555 (F5): the bytes the exec
/// sensor reads of an argv block of `block` bytes (`arg_end - arg_start`),
/// and whether that cuts it ([`spawn_trunc::ARGV`]). At most
/// `ARGV_LEN - 1` are read (the verifier's bound on the slice), so a
/// block of exactly `ARGV_LEN` bytes is cut too: it loses its last NUL,
/// which is a whole argument when the last one is empty (`""`) — the
/// parser drops a block's final NUL, and the argv looked complete
/// without it.
#[inline(always)]
pub const fn argv_read(block: usize) -> (usize, bool) {
    if block > ARGV_LEN - 1 {
        (ARGV_LEN - 1, true)
    } else {
        (block, false)
    }
}

/// File open event (LSM `file_open` hook).
///
/// `flags` is the kernel `f_flags` (O_RDONLY etc.) at open time; it
/// is reduced to a `u32` because BPF helpers don't expose the full
/// `int` width portably across architectures.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct FileOpenRaw {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub flags: u32,
    pub comm: [u8; TASK_COMM_LEN],
    pub filename: [u8; FILENAME_LEN],
    pub timestamp_ns: u64,
}

impl FileOpenRaw {
    pub const fn zeroed() -> Self {
        Self {
            pid: 0,
            uid: 0,
            gid: 0,
            flags: 0,
            comm: [0u8; TASK_COMM_LEN],
            filename: [0u8; FILENAME_LEN],
            timestamp_ns: 0,
        }
    }
}

/// Pre-exec event: one per binfmt pass of LSM `bprm_check_security`
/// (Tappa 10.9 step 2), or one per `execve` from `sys_enter_execve` in
/// tracepoint mode (the old sensor: user-memory filename, `exe` zero).
///
/// Distinct from `ProcessSpawnRaw` (post-exec tracepoint): this fires
/// before the new image runs, which is the kernel's last opportunity
/// to refuse the exec (the 10.9 inline-enforcement item).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct ExecCheckRaw {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    /// The caller's `comm` (the hook runs before the exec takes effect).
    pub comm: [u8; TASK_COMM_LEN],
    /// `bprm->filename`: the caller's string, as the kernel copied it.
    pub filename: [u8; FILENAME_LEN],
    pub timestamp_ns: u64,
    /// The file this pass examines.
    pub exe: exe::ExeIdentityRaw,
}

impl ExecCheckRaw {
    pub const fn zeroed() -> Self {
        Self {
            pid: 0,
            ppid: 0,
            uid: 0,
            gid: 0,
            comm: [0u8; TASK_COMM_LEN],
            filename: [0u8; FILENAME_LEN],
            timestamp_ns: 0,
            exe: exe::ExeIdentityRaw::zeroed(),
        }
    }
}

/// Outbound TCP connect attempt (kprobe `tcp_v[46]_connect`).
///
/// `src_addr`/`dst_addr` are 16 bytes regardless of family: IPv4
/// addresses are stored in the first 4 bytes with the rest zeroed.
/// Ports are network-order shorts converted to host order before
/// emission so userland doesn't have to know.
///
/// Tappa 10 (N2) — appended `sk_ptr` field. The kernel-side
/// `struct sock` pointer is what `FLOW_SOCK_MAP` keys on, so
/// userland needs it to correlate this connect event with the
/// later `NetFlowCloseRaw` emitted by the `tcp_close` fexit
/// (which carries `flow_id` looked up from `FLOW_SOCK_MAP[sk_ptr]`).
/// Wire-size grew from 72 → 80 bytes; both kernel + userland are
/// rebuilt in the same N2 commit so there's no straddle window.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct TcpConnectRaw {
    pub pid: u32,
    pub uid: u32,
    pub family: u8,
    /// Lab PR 224: [`tcp_connect_flags`] (the former `_pad0`; 0 from the
    /// connect kprobe).
    pub flags: u8,
    pub src_port: u16,
    pub dst_port: u16,
    /// Lab PR 224: the socket's protocol for a record of the
    /// `socket_connect` deny (6, 17), 0 from the kprobe (TCP by
    /// construction). The former `_pad1[0]`.
    pub proto: u8,
    pub _pad1: [u8; 1],
    pub src_addr: [u8; ADDR_LEN],
    pub dst_addr: [u8; ADDR_LEN],
    pub comm: [u8; TASK_COMM_LEN],
    pub timestamp_ns: u64,
    /// Tappa 10 N2 — kernel `struct sock *` address. Opaque on
    /// the userland side (don't dereference); used as the key
    /// into `FLOW_SOCK_MAP` to correlate connect ↔ close.
    pub sk_ptr: u64,
    // ── Lot 352 APPENDED (never reorder the above) ──
    /// Lot 352: the connecting process's fork record when it has executed
    /// nothing since its fork (a Python `os.fork()` child, a shell's
    /// subshell, a daemon's grandchild): its own start
    /// (`task->start_time` of its thread-group leader); 0 otherwise. Such a
    /// process has no exec record, so the cross-PID chains' ancestry had
    /// no edge for it.
    pub fork_start: u64,
    /// Lot 352: the forker's start, read at the fork (0 with `fork_start`).
    pub fork_parent_start: u64,
    /// Lot 352: the forker's thread-group id (0 with `fork_start`).
    pub fork_ppid: u32,
    /// Lot 352: the nearest process up the forks that had executed when
    /// this one was forked ([`crate::fork_record::fork_anchor`]).
    pub fork_anchor: u32,
}

impl TcpConnectRaw {
    pub const fn zeroed() -> Self {
        Self {
            pid: 0,
            uid: 0,
            family: 0,
            flags: 0,
            src_port: 0,
            dst_port: 0,
            proto: 0,
            _pad1: [0; 1],
            src_addr: [0; ADDR_LEN],
            dst_addr: [0; ADDR_LEN],
            comm: [0u8; TASK_COMM_LEN],
            timestamp_ns: 0,
            sk_ptr: 0,
            fork_start: 0,
            fork_parent_start: 0,
            fork_ppid: 0,
            fork_anchor: 0,
        }
    }
}

/// Lab PR 224 (CM-02 c): entries of each of the `socket_connect` deny's
/// LPM tries (`NET_BLOCK_V4`, `NET_BLOCK_V6`). A blocklist with more is
/// loaded up to the bound (the rest is judged by NN-L-NET-001 at connect).
pub const NET_BLOCK_MAX_ENTRIES: u32 = 16_384;

/// Lab PR 224 (CM-02 c): `TcpConnectRaw::flags`.
pub mod tcp_connect_flags {
    /// The LSM `socket_connect` program refused this connect (`-EPERM`):
    /// its destination is in the operator blocklist and
    /// `--net-connect-deny` is on. No flow exists (`sk_ptr` is 0).
    pub const DENIED: u8 = 1 << 0;
}

// ── Tappa 10 (N2) — Network Observability BPF wire types ──────────────
//
// These are the `#[repr(C)]` POD records the new BPF programs emit
// into their ringbufs. Userland decodes via bytemuck, same pattern
// as `TcpConnectRaw` + `DnsQueryRaw` + `FimDriftRaw`.
//
// Capacity constants are shared with the eBPF crate (which is
// `no_std` but reads them via `northnarrow_common::wire::*`) so
// the byte sizing for ringbuf reservations + map max_entries is
// defined in ONE place — bumping a size doesn't require an
// out-of-band coordinated edit across two crates.

/// Tappa 10 (N2) — capacity of the `NET_FLOW_CLOSE_EVENTS` ringbuf
/// shared by `tcp_close` (TCP fexit) and `udp_sendmsg_outbound`
/// (UDP kprobe). Sized per design §5.3 — 256 KiB buffers ~3000
/// close events/s burst before back-pressure.
pub const NET_FLOW_CLOSE_EVENTS_BYTES: u32 = 256 * 1024;

/// Tappa 10 (N2) — capacity of the `NET_LISTEN_EVENTS` ringbuf.
/// Listener changes are rare; 64 KiB per §5.3.
pub const NET_LISTEN_EVENTS_BYTES: u32 = 64 * 1024;

/// Tappa 10 (N2) — `FLOW_SOCK_MAP` LRU HashMap entry cap: the outbound
/// TCP sockets the kernel remembers between their connect and their
/// close. Beyond it the LRU forgets the least recently used socket (a
/// long session first) and that socket's close is never recorded. Lab PR
/// 164: 65,536, the userland flow tracker's capacity
/// (`DEFAULT_PENDING_CAPACITY` in `agent/src/net/flow_tracker.rs`); it was
/// 4,096 (design §5.3). Kernel memory, preallocated when the map is
/// created: 72 bytes per element (a 48-byte `htab_elem` with its LRU node,
/// the 8-byte key, the 16-byte value) and a 16-byte bucket per element,
/// 65,536 × 88 B ≈ 5.5 MiB (was ≈ 0.34 MiB).
pub const FLOW_SOCK_MAP_MAX_ENTRIES: u32 = 65_536;

/// Lab PR 164 — size of the `FLOW_SOCK_COUNTS` per-CPU array: how many
/// sockets entered `FLOW_SOCK_MAP` as a new key, and how many a close
/// took out. An LRU does not say what it evicts. The difference is the
/// sockets whose close has not been seen, open sessions and forgotten
/// ones together; beyond the capacity, at least the excess was forgotten
/// (`nn-admin net status`).
pub const FLOW_SOCK_COUNT_SLOTS: u32 = 2;

/// Slots of `FLOW_SOCK_COUNTS`.
pub mod flow_sock_slot {
    /// A socket entered `FLOW_SOCK_MAP` (a new key: a reconnect of the
    /// same socket overwrites its entry and is not counted).
    pub const INSERTED: u32 = 0;
    /// A close found the socket and took it out.
    pub const REMOVED: u32 = 1;
}

/// Tappa 10 (N2) — `inet_csk_listen_start` kprobe event. Emitted
/// once per listen() syscall on a TCP/UDP socket, unconditionally
/// per design §13 Q6 (operator-visible filter happens rule-side
/// in N6 NN-L-NET-006 against the comm + port allowlist).
///
/// `bind_port` is host-order (the kernel stores `skc_num` host-order
/// after the bind syscall converts it). `bind_addr` is 16 bytes
/// regardless of family — IPv4 in bytes 0..4, IPv6 in bytes 0..16,
/// same pattern as `TcpConnectRaw`.
///
/// Layout chosen for natural u64 alignment with no implicit
/// padding before the trailing arrays: 8 + 4 + 4 + 1 + 1 + 2 + 2 +
/// 2 + 16 + 16 = 56 bytes, then the appended `held` / `held_uid`
/// (external audit EBPF-013): 64 bytes, 8-aligned (struct alignment =
/// u64).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct NetListenRaw {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub family: u8,
    pub proto: u8,
    pub _pad0: [u8; 2],
    pub bind_port: u16,
    pub _pad1: [u8; 2],
    pub bind_addr: [u8; ADDR_LEN],
    pub comm: [u8; TASK_COMM_LEN],
    /// External audit EBPF-013: `listen()` calls of this process the
    /// kernel held back since its previous record (its own budget ran
    /// out); saturates at `u32::MAX`. Appended: older fields keep their
    /// offsets.
    pub held: u32,
    /// External audit EBPF-013: as `held`, for the budget of this
    /// process's user (across its processes).
    pub held_uid: u32,
}

impl NetListenRaw {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            pid: 0,
            uid: 0,
            family: 0,
            proto: 0,
            _pad0: [0; 2],
            bind_port: 0,
            _pad1: [0; 2],
            bind_addr: [0; ADDR_LEN],
            comm: [0u8; TASK_COMM_LEN],
            held: 0,
            held_uid: 0,
        }
    }
}

// ── Lot 275 (C07 1→2): inbound connections, DNS answers, TLS hellos ─────

/// Lot 275 — capacity of the `INBOUND_EVENTS` ring (accepted connections
/// and their closes; 112-byte records, about 2,300).
pub const INBOUND_EVENTS_BYTES: u32 = 256 * 1024;
/// Lot 275 — capacity of the `DNS_ANSWER_EVENTS` ring (576-byte records,
/// about 900).
pub const DNS_ANSWER_EVENTS_BYTES: u32 = 512 * 1024;
/// Lot 275 — capacity of the `TLS_HELLO_EVENTS` ring (4,176-byte records,
/// about 250).
pub const TLS_HELLO_EVENTS_BYTES: u32 = 1024 * 1024;
/// Lot 275 — `INBOUND_SOCK_MAP` entry cap: the accepted sockets the kernel
/// remembers between their accept and their close, apart from the outbound
/// ones (`FLOW_SOCK_MAP`), so an inbound flood never evicts an outbound
/// flow's close.
pub const INBOUND_SOCK_MAP_MAX_ENTRIES: u32 = 65_536;
/// Lot 275 — `TLS_PENDING` entry cap: the outbound sockets whose first send
/// has not been seen yet (the ClientHello candidate).
pub const TLS_PENDING_MAX_ENTRIES: u32 = 65_536;
/// Lot 275 — the most of a DNS response a record carries: the classic
/// 512-byte UDP message (RFC 1035 §4.2.1). A longer one is cut there
/// ([`answer_flags::TRUNCATED`]); its answers come first in the message, so
/// the records the cut leaves whole are still read.
pub const DNS_ANSWER_CAP: usize = 512;
/// Lot 275 — the most of a ClientHello a record carries (design §6.3 of
/// Tappa 10: the first 4,096 bytes of the flow). A post-quantum key share
/// makes a browser's hello about 1,800 bytes; a longer one is cut
/// ([`tls_flags::TRUNCATED`]) and its fingerprint is `incomplete`.
pub const TLS_HELLO_CAP: usize = 4096;

/// Lot 275 — what an [`NetInboundRaw`] is.
pub mod inbound_kind {
    /// `inet_csk_accept` returned the socket to the accepting process.
    pub const ACCEPT: u8 = 1;
    /// `tcp_close` of an accepted socket the accept recorded.
    pub const CLOSE: u8 = 2;
}

/// Lot 275 — the budget flags of the new records (as `dns_flags`).
pub mod held_flags {
    /// `held` counts records of this process the kernel held back since
    /// its previous record (its own budget ran out).
    pub const TASK: u8 = 1 << 0;
    /// `held_uid` counts records of this process's user held back (the
    /// user's budget, across its processes).
    pub const UID: u8 = 1 << 1;
}

/// Lot 275 — flags of a [`DnsAnswerRaw`] (bits 0 and 1 are
/// [`held_flags`]).
pub mod answer_flags {
    /// The datagram was longer than [`super::DNS_ANSWER_CAP`]: the record
    /// holds its first bytes.
    pub const TRUNCATED: u8 = 1 << 2;
    /// The receiver's buffer could not be read (`captured` is 0).
    pub const UNREAD: u8 = 1 << 3;
}

/// Lot 275 — flags of a [`TlsHelloRaw`] (bits 0 and 1 are [`held_flags`]).
pub mod tls_flags {
    /// The send was longer than [`super::TLS_HELLO_CAP`]: the record holds
    /// its first bytes.
    pub const TRUNCATED: u8 = 1 << 2;
}

/// Lot 275 (C07) — an accepted TCP connection (`inet_csk_accept`, fexit:
/// the accepting process's context) or its close (`tcp_close`, fexit), one
/// ring for both so a close always follows its accept. `remote_*` is the
/// peer that connected, `local_*` the listener's end. `flow_id` is the
/// correlator the accept wrote in `INBOUND_SOCK_MAP` (its time, then the
/// socket's address), read back by the close; the close carries the byte
/// counters and `sk_err`. Only an accept within the accepting process's
/// and user's budgets is recorded, and only a recorded accept has a close.
///
/// Layout: 8 + 8 + 8 + 16 + 4 + 4 + 16 + 16 + 16 + 4 + 4 + 4 + 4 = 112
/// bytes, 8-aligned.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct NetInboundRaw {
    pub timestamp_ns: u64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub flow_id: [u8; ADDR_LEN],
    pub pid: u32,
    pub uid: u32,
    pub remote_addr: [u8; ADDR_LEN],
    pub local_addr: [u8; ADDR_LEN],
    pub comm: [u8; TASK_COMM_LEN],
    pub family: u8,
    /// [`inbound_kind`].
    pub kind: u8,
    /// Low 8 bits of `sk->sk_err` at the close; 0 at the accept.
    pub close_reason: u8,
    /// [`held_flags`].
    pub flags: u8,
    pub remote_port: u16,
    pub local_port: u16,
    /// Accepts of this process held back by its budget since its previous
    /// record (saturating).
    pub held: u16,
    /// As `held`, by its user's budget.
    pub held_uid: u16,
    pub _pad: [u8; 4],
}

impl NetInboundRaw {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            bytes_sent: 0,
            bytes_recv: 0,
            flow_id: [0; ADDR_LEN],
            pid: 0,
            uid: 0,
            remote_addr: [0; ADDR_LEN],
            local_addr: [0; ADDR_LEN],
            comm: [0; TASK_COMM_LEN],
            family: 0,
            kind: 0,
            close_reason: 0,
            flags: 0,
            remote_port: 0,
            local_port: 0,
            held: 0,
            held_uid: 0,
            _pad: [0; 4],
        }
    }
}

/// Lot 275 (C07) — a DNS response a process received: `udp_recvmsg` /
/// `udpv6_recvmsg` (fexit, the receiver's context) of a datagram from port
/// 53, read from the receiver's own buffer after the kernel copied it
/// there (so a response in page fragments reads as well as a linear one).
/// `server` is the datagram's source (the `msg_name` the kernel filled, or
/// the connected socket's peer). The parse worker decodes `payload`.
///
/// Layout: 8 + 4 + 4 + 16 + 16 + 4 + 2 + 2 + 2 + 1 + 1 + 2 + 2 + 512 = 576
/// bytes, 8-aligned.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct DnsAnswerRaw {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    pub server: [u8; ADDR_LEN],
    /// The receive's return value: the bytes copied, or — `MSG_TRUNC` —
    /// the datagram's length, longer than the buffer (review of #495, N1:
    /// what is read is at most the buffer's length, and a datagram longer
    /// than what was read is `TRUNCATED`).
    pub datagram_len: u32,
    /// The bytes of `payload` read (at most [`DNS_ANSWER_CAP`]).
    pub captured: u16,
    pub server_port: u16,
    pub held: u16,
    pub family: u8,
    /// [`held_flags`] and [`answer_flags`].
    pub flags: u8,
    pub held_uid: u16,
    pub _pad: [u8; 2],
    pub payload: [u8; DNS_ANSWER_CAP],
}

impl DnsAnswerRaw {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            pid: 0,
            uid: 0,
            comm: [0; TASK_COMM_LEN],
            server: [0; ADDR_LEN],
            datagram_len: 0,
            captured: 0,
            server_port: 0,
            held: 0,
            family: 0,
            flags: 0,
            held_uid: 0,
            _pad: [0; 2],
            payload: [0; DNS_ANSWER_CAP],
        }
    }
}

/// Lot 275 (C07) — the first send of an outbound TCP flow when it is shaped
/// as a TLS ClientHello (`tcp_sendmsg`, fentry: a handshake record, version
/// 3.x, a ClientHello message), copied from the sender's buffer. `flow_id`
/// is the flow's correlator (`FLOW_SOCK_MAP`), so the fingerprint joins the
/// flow's record; the destination is the socket's peer.
///
/// Layout: 8 + 16 + 4 + 4 + 16 + 16 + 4 + 2 + 2 + 2 + 1 + 1 + 2 + 2 + 4096
/// = 4,176 bytes, 8-aligned.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct TlsHelloRaw {
    pub timestamp_ns: u64,
    pub flow_id: [u8; ADDR_LEN],
    pub pid: u32,
    pub uid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    pub dst_addr: [u8; ADDR_LEN],
    /// The bytes the send carried.
    pub send_len: u32,
    /// The bytes of `data` read (at most [`TLS_HELLO_CAP`]).
    pub captured: u16,
    pub dst_port: u16,
    pub held: u16,
    pub family: u8,
    /// [`held_flags`] and [`tls_flags`].
    pub flags: u8,
    pub held_uid: u16,
    pub _pad: [u8; 2],
    pub data: [u8; TLS_HELLO_CAP],
}

impl TlsHelloRaw {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            flow_id: [0; ADDR_LEN],
            pid: 0,
            uid: 0,
            comm: [0; TASK_COMM_LEN],
            dst_addr: [0; ADDR_LEN],
            send_len: 0,
            captured: 0,
            dst_port: 0,
            held: 0,
            family: 0,
            flags: 0,
            held_uid: 0,
            _pad: [0; 2],
            data: [0; TLS_HELLO_CAP],
        }
    }
}

/// Tappa 10 (N2) — flow close / outbound emission. UNIFIED record
/// across `tcp_close` (fexit, accurate byte counters via
/// `tcp_sock` reads) AND `udp_sendmsg_outbound` (kprobe, per-send
/// abbreviated). `proto` byte (IPPROTO_TCP / IPPROTO_UDP)
/// discriminates which kernel hook produced the row; both share
/// one ringbuf per design §13 Q3 lock-in ("UDP flow close is
/// conceptually equivalent to TCP flow close, single drain task").
///
/// TCP path populates:
///   - `flow_id` from `FLOW_SOCK_MAP[sk_ptr]` (set by the
///     connect kprobe at flow start).
///   - `bytes_sent` / `bytes_recv` from `tcp_sock` fields.
///   - `close_reason` from `sk->sk_err & 0xFF`: 0 = graceful
///     FIN exchange, 104 (ECONNRESET) = RST received, 110
///     (ETIMEDOUT) = keepalive timeout, other = errored close.
///
/// UDP path populates:
///   - `flow_id` = zeros (no sock-lifetime; N3 synthesises one
///     per (pid, five_tuple) burst window).
///   - `bytes_sent` = `len` arg of the udp_sendmsg call (this
///     send only — N3 accumulates across the burst window).
///   - `bytes_recv` = 0.
///   - `close_reason` = 0.
///
/// Layout: 8 + 8 + 8 + 16 + 4 + 4 + 16 + 16 + 16 + 1 + 1 + 1 +
/// 1 + 2 + 2 + 8 = 112 bytes, 8-aligned.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct NetFlowCloseRaw {
    pub timestamp_ns: u64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    /// 16-byte correlation ID. TCP: copied from `FLOW_SOCK_MAP[sk_ptr]`
    /// (written by the connect kprobe). UDP: zeros.
    pub flow_id: [u8; ADDR_LEN],
    pub pid: u32,
    pub uid: u32,
    pub src_addr: [u8; ADDR_LEN],
    pub dst_addr: [u8; ADDR_LEN],
    pub comm: [u8; TASK_COMM_LEN],
    pub family: u8,
    pub proto: u8,
    /// Low 8 bits of `sock->sk_err` for TCP fexit; 0 for UDP.
    /// 0 = graceful, 104 = ECONNRESET, 110 = ETIMEDOUT.
    pub close_reason: u8,
    pub _pad0: [u8; 1],
    pub src_port: u16,
    pub dst_port: u16,
    pub _pad1: [u8; 8],
}

impl NetFlowCloseRaw {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            bytes_sent: 0,
            bytes_recv: 0,
            flow_id: [0u8; ADDR_LEN],
            pid: 0,
            uid: 0,
            src_addr: [0; ADDR_LEN],
            dst_addr: [0; ADDR_LEN],
            comm: [0u8; TASK_COMM_LEN],
            family: 0,
            proto: 0,
            close_reason: 0,
            _pad0: [0; 1],
            src_port: 0,
            dst_port: 0,
            _pad1: [0; 8],
        }
    }
}

/// DNS query: one per UDP datagram to port 53. From the kprobes on
/// `udp_send_skb` / `udp_v6_send_skb` (the kernel's copy, IPv4 and IPv6;
/// [`dns_flags::SKB`]) or, in `--dns-sensor sendmsg` mode, the kprobe on
/// `udp_sendmsg` (user memory, IPv4).
///
/// `query_name` is the **raw label-encoded QNAME** copied from the
/// UDP payload — the userland sensor decodes it to dotted notation.
/// Doing the decoding outside eBPF keeps the verifier happy and the
/// hot path bounded. 344 bytes.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct DnsQueryRaw {
    pub pid: u32,
    pub uid: u32,
    pub qtype: u16,
    /// Review 78: queries held back by the kernel's DNS budgets since the
    /// previous record ([`dns_flags::RATE_HELD`],
    /// [`dns_flags::RATE_HELD_UID`]); saturates at `u16::MAX`. The bytes
    /// were padding, so the layout is unchanged.
    pub held: u16,
    pub dns_server: [u8; ADDR_LEN],
    pub family: u8,
    /// [`dns_flags`].
    pub flags: u8,
    pub qname_len: u16,
    pub query_name: [u8; QNAME_WIRE_LEN],
    pub comm: [u8; TASK_COMM_LEN],
    pub timestamp_ns: u64,
}

impl DnsQueryRaw {
    pub const fn zeroed() -> Self {
        Self {
            pid: 0,
            uid: 0,
            qtype: 0,
            held: 0,
            dns_server: [0; ADDR_LEN],
            family: 0,
            flags: 0,
            qname_len: 0,
            query_name: [0u8; QNAME_WIRE_LEN],
            comm: [0u8; TASK_COMM_LEN],
            timestamp_ns: 0,
        }
    }
}

/// Composite key for the Tappa 7 `PROTECTED_INODES` BPF map.
///
/// Userland keys come from `stat(2)` (`st_dev`, `st_ino`); the eBPF
/// LSM hooks rebuild the same pair from `inode->i_sb->s_dev` and
/// `inode->i_ino`. We use `u64` for `dev` on both sides even though
/// the kernel `dev_t` is 32 bits — the wider type guarantees the
/// BPF map's key blob is naturally 8-aligned with no implicit pad.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "std",
    derive(
        bytemuck::Pod,
        bytemuck::Zeroable,
        serde::Serialize,
        serde::Deserialize
    )
)]
pub struct InodeKey {
    pub dev: u64,
    pub ino: u64,
}

/// External audit EBPF-010: the keys of the eBPF `OWN_PIN_NAMES` map —
/// FNV-1a (64-bit) of a link pin's final path component. The `bpf` LSM hook
/// hashes the final component of an `OBJ_GET` path in one pass, a loop the
/// verifier checks in linear time (copying it into a 32-byte key made it
/// explore every length and `/` position, past the million-instruction
/// budget); userland registers each pin name with [`pin_name_hash`].
pub const PIN_NAME_HASH_SEED: u64 = 0xcbf2_9ce4_8422_2325;
pub const PIN_NAME_HASH_PRIME: u64 = 0x0000_0100_0000_01b3;

/// [`PIN_NAME_HASH_SEED`] folded with `name`, byte by byte, as the hook does.
pub fn pin_name_hash(name: &[u8]) -> u64 {
    let mut h = PIN_NAME_HASH_SEED;
    let mut i = 0;
    while i < name.len() {
        h = (h ^ name[i] as u64).wrapping_mul(PIN_NAME_HASH_PRIME);
        i += 1;
    }
    h
}

/// External audit EBPF-001: the one slot of the pinned `KILL_GRANT` map —
/// when PID 1 (systemd) may signal a protected process. The agent writes
/// it only while a signed trusted-installer window is open (`systemctl
/// stop`/`restart` of the units during an upgrade or maintenance) and
/// zeroes it when the window closes and at every boot. The hook honours it
/// for a signal in `sig_mask` (bit `n` = signal `n`), before `expires_ns`
/// (`bpf_ktime_get_ns`, CLOCK_MONOTONIC), with `nonce` equal to this
/// boot's non-zero session nonce.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct KillGrant {
    pub nonce: u32,
    pub sig_mask: u32,
    pub expires_ns: u64,
}

impl KillGrant {
    /// The signals systemd sends to stop a unit: `KillSignal=` (SIGTERM),
    /// the SIGCONT that follows it, and `FinalKillSignal=` (SIGKILL).
    pub const STOP_SIGNALS: u32 = (1 << 15) | (1 << 18) | (1 << 9);

    /// Whether this grant lets PID 1 send `sig` at monotonic `now_ns`
    /// under session `session` — the kernel hook's test, kept here so it
    /// is unit-tested once.
    pub fn allows(&self, sig: i32, now_ns: u64, session: u32) -> bool {
        self.nonce != 0
            && self.nonce == session
            && (1..32).contains(&sig)
            && self.sig_mask & (1u32 << sig) != 0
            && now_ns < self.expires_ns
    }
}

/// External audit ATP-003: the one slot of the pinned `FS_GRANT` map —
/// the kernel half of the trusted-installer window. While active, the
/// filesystem deny hooks (and the kexec refusal, and the pin root's)
/// let a protected inode be changed. It replaces `FS_PROTECT_OVERRIDE`,
/// whose value was the session nonce alone: zeroing it on expiry was the
/// agent's job, done on the event path — a host whose events had stopped
/// kept every file unprotected past the deadline. The hooks now test the
/// deadline themselves (`bpf_ktime_get_ns`, CLOCK_MONOTONIC), as for
/// [`KillGrant`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct FsGrant {
    pub nonce: u32,
    pub _pad: u32,
    pub expires_ns: u64,
}

impl FsGrant {
    /// Whether the window is open at monotonic `now_ns` under session
    /// `session` — the kernel hooks' test, kept here so it is unit-tested
    /// once.
    pub fn active(&self, now_ns: u64, session: u32) -> bool {
        self.nonce != 0 && self.nonce == session && now_ns < self.expires_ns
    }
}

// ── Lot 2.1 (S2 scaffold): the trusted-installer window per process tree ──
//
// Design: `docs/design/ANTITAMPER_TRUST_MODEL.md`, "Trusted-installer window
// per process tree". Declarations and their pure tests only: no program and
// no agent code reads or writes these maps yet (lot 2.3 does).

/// `USER_HZ`: the unit of a process's start in `/proc/<pid>/stat`
/// (`starttime`, field 22), 100 on every architecture the agent builds for.
pub const USER_HZ: u64 = 100;

/// Nanoseconds in one [`USER_HZ`] tick.
pub const NS_PER_USER_TICK: u64 = 1_000_000_000 / USER_HZ;

/// A process's start as `/proc/<pid>/stat` gives it to a reader in the
/// initial time namespace: `task->start_boottime` (`CLOCK_BOOTTIME` ns) in
/// [`USER_HZ`] ticks, divided as procfs divides it (`nsec_to_clock_t`). The
/// eBPF programs compute it from the group leader's `start_boottime`, the
/// agent reads it from `/proc` (lot 278's `WindowGrantee::start_ticks`):
/// one identity on both sides. With the tgid it names one process: a pid
/// reused within the same 10 ms tick would need the whole pid space to
/// wrap in that time.
pub const fn start_ticks(start_boottime_ns: u64) -> u64 {
    start_boottime_ns / NS_PER_USER_TICK
}

/// The pinned map of [`FsGrantV2`] (one slot). A map of its own, not
/// `FS_GRANT` grown: aya reuses a by-name pin at load, and the 16-byte pin
/// an older agent left would fail every deny hook's verification
/// (`FS_GRANT`'s own lesson, external audit ATP-003).
pub const FS_GRANT_V2_MAP_NAME: &str = "FS_GRANT_V2";

/// Lot 2.1 (FsGrant v2): the trusted-installer window bound to the
/// process tree that asked for it. Its root is a process — its tgid and its
/// start ([`start_ticks`]) — and the window lifts its refusals only for the
/// members ([`TreeMember`]): the root, the processes on the line from the
/// root down to the requester (forked before the grant), and every process
/// a member forks while the window is open, until the window closes.
///
/// Lot 2.2 (the layout the design hands it, before any hook reads it):
/// `generation` is 64-bit and never reused within a boot (the session
/// nonce separates boots); the deadline is on `CLOCK_BOOTTIME`
/// (`bpf_ktime_get_boot_ns` in the hooks, `CLOCK_BOOTTIME` in the agent),
/// so time spent in suspend counts; the agent writes its heartbeat into the
/// slot every few seconds, and the window lifts nothing once the heartbeat
/// is [`WINDOW_AGENT_GRACE_NS`] old (a window whose agent is gone closes
/// itself in the kernel); `first_grant_boot_ns` bounds a renewal
/// ([`WINDOW_MAX_NS`] from the first grant).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct FsGrantV2 {
    /// This boot's session nonce (`AGENT_SESSION[0]`), as [`FsGrant`].
    pub nonce: u32,
    /// The root's tgid.
    pub root_tgid: u32,
    /// The grant's number this boot, from 1; 0 is no grant.
    pub generation: u64,
    /// `CLOCK_BOOTTIME` deadline (ns).
    pub expires_boot_ns: u64,
    /// The root's start ([`start_ticks`]).
    pub root_start_ticks: u64,
    /// The agent's last heartbeat (`CLOCK_BOOTTIME` ns).
    pub heartbeat_boot_ns: u64,
    /// When this generation was first granted (`CLOCK_BOOTTIME` ns).
    pub first_grant_boot_ns: u64,
}

/// Lot 2.4b: an upgrade's staged successor in `SUCCESSOR_EXE_INODES`
/// (keyed by the file's [`InodeKey`]): its role (as `OWN_EXE_INODES`
/// values it), the inode's `i_generation` (read by the agent through the
/// descriptor it hashed: an inode number freed and handed out again is
/// another file, with another generation) and the window's generation it
/// was named in — the hooks take the file for the role's successor only
/// while `FS_GRANT_V2[0]` still holds that generation (a window closed by
/// its agent zeroes the slot: the entry is void at once).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct SuccessorEntry {
    pub role: u32,
    pub i_generation: u32,
    pub window_generation: u64,
}

impl SuccessorEntry {
    /// The role this entry gives the executable whose inode has
    /// `i_generation` (`None`: the field cannot be read on this kernel),
    /// while the window slot holds `slot_generation`: 0 for none.
    #[inline(always)]
    pub fn role_for(&self, i_generation: Option<u32>, slot_generation: u64) -> u8 {
        match i_generation {
            Some(g)
                if g == self.i_generation
                    && self.window_generation != 0
                    && self.window_generation == slot_generation
                    && self.role <= u8::MAX as u32 =>
            {
                self.role as u8
            }
            _ => 0,
        }
    }

    /// Lot 2.4b (the fix round's lab, HPR): whether this entry protects
    /// the inode whose `i_generation` is `i_generation` (the F2 refusals:
    /// its writes, its attributes, its shared mappings, its names). Only
    /// the inode it was named with: a successor removed (a rollback's
    /// `rm` of the staged binary, a window member's) frees its number, and
    /// the file system hands it to the next file made (ext4 at once: the
    /// rollback's own copy of `nn-admin` was refused, ROLLBACK INCOMPLETE)
    /// — another file, with another generation. Unread (`None`): the
    /// entry's, as before (fail closed).
    #[inline(always)]
    pub const fn holds(&self, i_generation: Option<u32>) -> bool {
        match i_generation {
            Some(g) => g == self.i_generation,
            None => true,
        }
    }
}

/// Lot 2.4d: an entry of `OWN_EXE_INODES` (keyed by the binary's
/// [`InodeKey`]): the role (as before), and the inode's `i_generation` the
/// agent read through the descriptor of the binary it registered
/// (`generation_known`: 1 when its file system gave one). A number the
/// binary's removal freed and the file system handed to a new file is
/// another file, with another generation: it never takes the role
/// (rev674 P2-A, the root cause: the entries were `(dev, ino)` only).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct OwnExeEntry {
    pub role: u32,
    pub i_generation: u32,
    pub generation_known: u32,
    pub _pad: u32,
}

impl OwnExeEntry {
    /// The role this entry gives the executable whose inode has
    /// `i_generation` (`None`: the field cannot be read on this kernel —
    /// its offset not resolved —, where the entry is the `(dev, ino)` one
    /// it was before, as when the file system gave no generation): 0 for
    /// none.
    #[inline(always)]
    pub fn role_for(&self, i_generation: Option<u32>) -> u8 {
        if self.role > u8::MAX as u32 {
            return 0;
        }
        match i_generation {
            Some(g) if self.generation_known != 0 && g != self.i_generation => 0,
            _ => self.role as u8,
        }
    }
}

/// Lot 2.2: the agent-absent grace (N = 60 s, the design's section 5).
pub const WINDOW_AGENT_GRACE_NS: u64 = 60_000_000_000;

/// Lot 2.2: the longest a window lives from its first grant, renewals
/// included (600 s).
pub const WINDOW_MAX_NS: u64 = 600_000_000_000;

impl FsGrantV2 {
    /// Whether the window is open at boot-time `now_boot_ns` under session
    /// `session`: this boot's grant, numbered, before its deadline, and its
    /// agent's heartbeat younger than [`WINDOW_AGENT_GRACE_NS`] (a
    /// heartbeat from the future — a slot written by hand — is no
    /// heartbeat).
    #[inline(always)]
    pub fn active(&self, now_boot_ns: u64, session: u32) -> bool {
        self.nonce != 0
            && self.nonce == session
            && self.generation != 0
            && now_boot_ns < self.expires_boot_ns
            && self.heartbeat_boot_ns <= now_boot_ns
            && now_boot_ns - self.heartbeat_boot_ns < WINDOW_AGENT_GRACE_NS
    }

    /// Whether the window lifts its refusals for the calling process: its
    /// [`TreeMember`] entry (`member`, `None` when its tgid has none) was
    /// made for this grant and for this process (`start_ticks`, the
    /// caller's own start: a reused tgid is another process), the caller is
    /// no io_uring worker (`io_worker`: a kernel thread that runs another
    /// process's queued requests), and the window is open. The kernel
    /// hooks' test (lot 2.3), kept here so that it is unit-tested once.
    #[inline(always)]
    pub fn lifts_for(
        &self,
        member: Option<&TreeMember>,
        start_ticks: u64,
        io_worker: bool,
        now_boot_ns: u64,
        session: u32,
    ) -> bool {
        match member {
            Some(m) => {
                !io_worker
                    && !self.pending()
                    && m.generation == self.generation
                    && m.start_ticks == start_ticks
                    && self.active(now_boot_ns, session)
            }
            None => false,
        }
    }

    /// The fix round of #654 (decision 4): a grant written before its
    /// arming is complete — no first grant time yet. The window is in force
    /// (its freeze of the system code against outsiders, its members'
    /// guards) and lifts for no one, while the agent checks the code
    /// planted before it; the agent then writes the grant whole, or zeroes
    /// it.
    #[inline(always)]
    pub const fn pending(&self) -> bool {
        self.first_grant_boot_ns == 0
    }

    /// Lot 2.2: the deadline a renewal to `want_boot_ns` gets — never past
    /// [`WINDOW_MAX_NS`] from the first grant, never earlier than the
    /// deadline in force (a renewal moves the deadline only, later).
    pub fn renewed_deadline(&self, want_boot_ns: u64) -> u64 {
        let cap = self.first_grant_boot_ns.saturating_add(WINDOW_MAX_NS);
        want_boot_ns.min(cap).max(self.expires_boot_ns)
    }
}

/// The pinned map of the window's members, keyed by tgid ([`TreeMember`]).
pub const TREE_MEMBERS_MAP_NAME: &str = "TREE_MEMBERS";

/// Its capacity. A full map takes no new member: the child of a member is
/// then outside the tree (its lifted operations refused, fail closed) and
/// the refusal says why (lot 2.3).
pub const TREE_MEMBERS_MAX: u32 = 4096;

/// Lot 2.3a (the review of #647, the fork span): the pinned map of a
/// member's children between `task_alloc` and `sched_process_fork`, keyed
/// by the child's `task_struct` address, the value the generation it
/// joins (`agent-ebpf/src/window_maps.rs`). Emptied at the agent's start.
pub const TREE_PENDING_MAP_NAME: &str = "TREE_PENDING";
/// Its capacity: the forks in flight at once in the tree (a full map
/// leaves the child to the `TASK_NEW` and parent guards).
pub const TREE_PENDING_MAX: u32 = 1024;

/// Lot 2.3a (D7, the review of #647): the pinned map of the `cgroup.kill`
/// and `cgroup.freeze` files of the window root's cgroup and of its
/// ancestors, written by the agent when it arms a tree window: key the
/// file's inode, value `[generation, operation]` (`FS_OP_CGROUP_KILL` or
/// `FS_OP_CGROUP_FREEZE`). While that window is open an outsider's
/// write-open of one is refused. Emptied at the agent's start and when the
/// window closes; an entry of another generation is nothing.
pub const TREE_CGROUP_FILES_MAP_NAME: &str = "TREE_CGROUP_FILES";
/// Its capacity: two files per level of a deep cgroup path.
pub const TREE_CGROUP_FILES_MAX: u32 = 64;

/// A member of the window's tree: written for the root at the grant (by
/// the agent), and for each child a member forks while its grant is
/// active (by the kernel's fork program); removed at the process's exit.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct TreeMember {
    /// The member's start ([`start_ticks`]).
    pub start_ticks: u64,
    /// The [`FsGrantV2::generation`] it joined (lot 2.2: 64-bit).
    pub generation: u64,
    /// [`TREE_MEMBER_ROOT`] or 0.
    pub flags: u32,
    pub _pad: u32,
}

/// [`TreeMember::flags`]: the entry is the window's root.
pub const TREE_MEMBER_ROOT: u32 = 1;

// ── Lot 2.2: the window's records and leases (the design's sections 2, 7) ─

/// The ring of the window's records ([`WindowEventRaw`]): separate from
/// telemetry and from the denial ring, with its own budget. Process-local
/// in lot 2.2, as every event ring of the object; its sequence and drop
/// counters are pinned (a gap across a restart stays visible).
pub const WINDOW_EVENTS_MAP_NAME: &str = "WINDOW_EVENTS";
/// Its size (a power of two, as a ring's must be).
pub const WINDOW_EVENTS_RING_BYTES: u32 = 64 * 1024;
/// The pinned per-CPU drop counters of [`WINDOW_EVENTS_MAP_NAME`]: the
/// records a full ring could not take, signed by the agent as a record of
/// their own.
pub const WINDOW_EVENT_DROPS_MAP_NAME: &str = "WINDOW_EVENT_DROPS";
/// The pinned per-CPU sequence of [`WINDOW_EVENTS_MAP_NAME`]: each record
/// carries its CPU's next number, so a gap is visible.
pub const WINDOW_EVENT_SEQ_MAP_NAME: &str = "WINDOW_EVENT_SEQ";

/// A window record, as the hooks write it into [`WINDOW_EVENTS_MAP_NAME`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct WindowEventRaw {
    /// The CPU's sequence number ([`WINDOW_EVENT_SEQ_MAP_NAME`]), from 1.
    pub seq: u64,
    /// `CLOCK_BOOTTIME` ns.
    pub boot_ns: u64,
    /// The window's generation (0: none open).
    pub generation: u64,
    /// The actor's start ([`start_ticks`]).
    pub start_ticks: u64,
    /// What the record is about (a protected object, a lease slot).
    pub detail: u64,
    /// The actor's tgid.
    pub tgid: u32,
    /// The CPU that wrote it (the sequence's).
    pub cpu: u32,
    /// [`WINDOW_EVENT_KINDS`].
    pub kind: u8,
    /// The record's context class ([`DENIAL_WINDOW_NONE`] …).
    pub class: u8,
    /// The denial code, when the record is a refusal.
    pub operation: u8,
    pub _pad: u8,
    /// Lot 2.8h (the review of #687): a refusal's `target_dev`, its low 32
    /// bits — an inode's device, a signal's number, a ptrace access mode
    /// (the memory view's bit, `ptrace_read::VIEW_OPEN`, is above them), a
    /// BPF object's kind. 0 in a record that refuses nothing, and in one an
    /// object older than this field wrote (it was padding, zeroed).
    pub target_dev: u32,
}

/// [`WindowEventRaw::kind`]: the window's lifecycle and its refusals, by
/// the name their records carry.
pub const WINDOW_EVENT_GRANT: u8 = 1;
pub const WINDOW_EVENT_RENEWAL: u8 = 2;
pub const WINDOW_EVENT_CLOSE: u8 = 3;
pub const WINDOW_EVENT_CONTROLLED_STOP: u8 = 4;
pub const WINDOW_EVENT_LEASE_ARMED: u8 = 5;
pub const WINDOW_EVENT_LEASE_USED: u8 = 6;
pub const WINDOW_EVENT_EVICTION: u8 = 7;
pub const WINDOW_EVENT_GRACE_CLOSE: u8 = 8;
pub const WINDOW_EVENT_OUTSIDER_REFUSED: u8 = 9;
/// Lot 2.8g's third re-check (N2): a lifted member's change refused by the
/// freeze (`FS_OP_FREEZE_MOVE`: a file put into the frozen code while it is
/// mapped shared and writable, or unmarkable) — `operation` the member's
/// own (`FS_OP_RENAME`, `FS_OP_LINK`, `FS_OP_SETATTR`), `detail` and
/// `target_dev` the place it was put (the object there, else its
/// directory), class `DENIAL_WINDOW_KEPT`.
pub const WINDOW_EVENT_MEMBER_REFUSED: u8 = 10;
pub const WINDOW_EVENT_KINDS: [(u8, &str); 10] = [
    (WINDOW_EVENT_GRANT, "grant"),
    (WINDOW_EVENT_RENEWAL, "renewal"),
    (WINDOW_EVENT_CLOSE, "close"),
    (WINDOW_EVENT_CONTROLLED_STOP, "controlled_stop"),
    (WINDOW_EVENT_LEASE_ARMED, "lease_armed"),
    (WINDOW_EVENT_LEASE_USED, "lease_used"),
    (WINDOW_EVENT_EVICTION, "eviction"),
    (WINDOW_EVENT_GRACE_CLOSE, "grace_close"),
    (WINDOW_EVENT_OUTSIDER_REFUSED, "outsider_refused"),
    (WINDOW_EVENT_MEMBER_REFUSED, "member_refused"),
];

/// The name of a [`WindowEventRaw::kind`].
pub fn window_event_kind_name(kind: u8) -> Option<&'static str> {
    WINDOW_EVENT_KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, n)| *n)
}

/// The pinned slots of the single-use leases for PID 1's file actions on
/// our units' enablement links ([`WindowLease`]).
pub const WINDOW_LEASES_MAP_NAME: &str = "WINDOW_LEASES";
/// Their number: a small number per window (the flows need one per link).
pub const WINDOW_LEASES_MAX: u32 = 8;
/// How long an unused lease lives at most (a few seconds).
pub const WINDOW_LEASE_TTL_NS: u64 = 5_000_000_000;

/// [`WindowLease::action`].
pub const LEASE_CREATE: u32 = 1;
pub const LEASE_REMOVE: u32 = 2;

/// A single-use lease: one exact link (its directory's inode and its
/// name, hashed as [`pin_name_hash`] hashes a name), one action, the
/// window's generation, consumed by its first use and void after its
/// deadline. Written by the agent for a member (lot 2.2's writer); consumed
/// by the hook that judges PID 1's link action (lot 2.3).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct WindowLease {
    pub generation: u64,
    pub dir: InodeKey,
    pub name_hash: u64,
    /// `CLOCK_BOOTTIME` deadline (ns).
    pub expires_boot_ns: u64,
    /// The member that armed it.
    pub member_tgid: u32,
    /// [`LEASE_CREATE`] or [`LEASE_REMOVE`].
    pub action: u32,
    /// 1 once used: a used lease is void.
    pub used: u32,
    pub _pad: u32,
}

impl WindowLease {
    /// Whether this lease lets `action` on the link `name_hash` in `dir`
    /// through, under the window `grant` at boot-time `now_boot_ns` and
    /// session `session`: unused, of this generation, before its deadline,
    /// for that very link and action, with the window open.
    pub fn usable_for(
        &self,
        grant: &FsGrantV2,
        dir: InodeKey,
        name_hash: u64,
        action: u32,
        now_boot_ns: u64,
        session: u32,
    ) -> bool {
        self.used == 0
            && self.generation != 0
            && self.generation == grant.generation
            && now_boot_ns < self.expires_boot_ns
            && self.dir == dir
            && self.name_hash == name_hash
            && self.action == action
            && (action == LEASE_CREATE || action == LEASE_REMOVE)
            && grant.active(now_boot_ns, session)
    }
}

// ── Lot 2.3b: the system code frozen against outsiders (D5) ─────────────

/// The pinned map of the objects a window freezes by their inode
/// (`InodeKey` → `[generation, FROZEN_*]`): written by the agent at the
/// grant, emptied at the close. A value of another generation than the
/// grant's freezes nothing.
pub const FROZEN_INODES_MAP_NAME: &str = "FROZEN_INODES";
/// Its size: the design's classes, each a directory or a file. The re-check
/// of #688 (N1, N3): 128 → 256, with the configuration the members'
/// programs apply (a pinned map: an upgrade loads it in a fresh pin root);
/// a plan with more inodes than this leaves for the pre-grant check's holds
/// refuses the window before any mark is written, named.
pub const FROZEN_INODES_MAX: u32 = 256;
/// The pinned map of the objects a window freezes by their name in their
/// parent ([`FrozenName`] → `[generation, FROZEN_*]`): what does not exist
/// at the grant (`/etc/ld.so.preload`) cannot be created, and what does
/// cannot be replaced.
pub const FROZEN_NAMES_MAP_NAME: &str = "FROZEN_NAMES";
/// Its size. Lot 2.8g's fix round (the review of #688, P3-2): 64 → 128, a
/// headroom the boot chain's and the window members' configuration fit in
/// with room to spare (a pinned map: an upgrade loads it in a fresh pin
/// root); a plan with more names than this refuses the window before any
/// is written, named (`nn_linux::anti_tamper::trusted_installer`). Its
/// re-check (N1, N3): 128 → 256, a quarter still left over with the
/// configuration the members' programs apply.
pub const FROZEN_NAMES_MAX: u32 = 256;
/// The object and everything below it (the kernel walks up its parents).
pub const FROZEN_SUBTREE: u64 = 1;
/// The object itself only (an ancestor that would move a frozen subtree).
pub const FROZEN_SELF: u64 = 2;
/// The fix round of #654 (P2-2): the code-class objects below it, at any
/// depth (`window_tree::code_object`; a system prefix: `/usr`, `/etc` …).
pub const FROZEN_CODE: u64 = 4;
/// Lot 2.8e (D5's alias model): a device holding the window's code — the
/// device of a subtree's or a prefix's mark, keyed `{dev, ino: 0}`
/// (`window_tree::device_mark_key`). It freezes no object by itself: the
/// inode's own rule (`window_tree::inode_rule_refuses`) reads it for an
/// object the walk cannot place (a handle's dentry) or placed by another
/// of its names (a hard link).
pub const FROZEN_DEVICE: u64 = 8;
/// The review of #685 (F1): the root of the root file system (`/`) —
/// read only by the unmount and move judge (`window_tree::held_verdict`),
/// never by the freeze's walk: a mount over `/`, a change of its
/// propagation, change no running process's view. A mount whose root
/// carries only this bit (a copy of `/`, a second mount of the root
/// device) is held only for a lazy unmount (which takes its submounts: the
/// copies of covers, whose unmount propagates to PID 1's) and — the
/// re-check of #685 (N1) — for the move of an attached one (`/` itself is
/// the source of a `MOVE_MOUNT_SET_GROUP`): signed as an impairment
/// ([`FS_OP_FREEZE_HOLD`]) unless what it takes holds the frozen code.
pub const FROZEN_HOLD: u64 = 16;
/// Lot 2.8g's fix round (a mark dies with its inode): the value word's
/// upper 32 bits carry the inode's `i_generation` — the object the mark
/// was written for (`FS_IOC_GETVERSION` on a descriptor of it). A file
/// system hands a freed inode's number to its next new object (xfs, ext4:
/// a frozen file a member replaces in the window, `ldconfig`'s
/// `/etc/ld.so.cache`), never with the same generation: the kernel applies
/// the mark only to the inode whose generation it reads there
/// (`window_tree::mark_is_this_inode`). Without this bit (a file system
/// that gives no generation: tmpfs, whose numbers are not handed out
/// again) the mark is by number, as before. An earlier build's programs
/// test the reach bits one by one and ignore it.
pub const FROZEN_IGEN: u64 = 32;

/// The review of #685 (F3): the pinned map of the frozen regular files that
/// had other names when the window was armed (`InodeKey` → `[generation,
/// FROZEN_IGEN | i_generation << 32]`: lot 2.8g's fix round, the file's own
/// inode only — `window_tree::alias_frozen`),
/// found by the census (`window_tree::census_*`): an outsider is refused
/// a change of their content or attributes by any name. Written while the
/// grant is pending, emptied at the close.
pub const FROZEN_ALIASES_MAP_NAME: &str = "FROZEN_ALIASES";
/// Its size: more refuses the window, named.
pub const FROZEN_ALIASES_MAX: u32 = 65_536;
/// The re-check of #685 (N1): the pinned map of the mounts of PID 1's
/// namespace that hold the frozen code — every mount a lookup of a frozen
/// subtree or object crosses, its namespace's root aside (a cover laid at
/// an ancestor before the window, a `/usr` or a `/var` of their own) — by
/// their id (`mount_guard::held_by_id`) and by their place under any peer
/// group (`mount_guard::held_by_place(PLACE_ANY_GROUP, …)`) → the
/// generation that wrote them. An outsider's unmount that would take one —
/// itself, or by the kernel's propagation of an unmount at its place
/// (`propagate_umount`: the mount at the same place under every peer and
/// slave of the parent, whatever mount it is) — is refused in the window
/// (`tree_frz_umount`). Written before the grant is pending, emptied at
/// the close.
pub const FROZEN_MOUNTS_MAP_NAME: &str = "FROZEN_MOUNTS";
/// Its size (two keys a mount): more refuses the window, named.
pub const FROZEN_MOUNTS_MAX: u32 = 1_024;
/// The review of #685 (F2): the pinned slot of the census of the frozen
/// code (one `[u64; CENSUS_SLOT_WORDS]`, `window_tree::CENSUS_*`): the
/// arming thread's id and region, written by the agent; what the kernel
/// counted, written by `tree_census` (`inode_getattr`).
pub const FROZEN_CENSUS_MAP_NAME: &str = "FROZEN_CENSUS";

/// A name frozen in its directory: the directory's inode and the name's
/// first 31 bytes as four little-endian words
/// (`window_tree::name_words4`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct FrozenName {
    pub dir: InodeKey,
    pub name: [u64; 4],
}

// ── Lot 2.1 (S2 scaffold): the second word of a protected inode ─────────

/// The pinned map of the inodes' second flag word, keyed by [`InodeKey`]:
/// `PROTECTED_INODES`' `u8` has no bit left (bit 7 is
/// [`FS_PROTECT_LIMIT_DIR`]), and an ancestor of the agent's paths is no
/// member there (a member's [`FS_PROTECT_MUTATE`] would refuse every
/// `chmod` of `/etc`). Read by the rename hook for its four dentries, and
/// by a lifted refusal before it is lifted (lot 2.3).
pub const INODE_EXT_MAP_NAME: &str = "INODE_EXT";

/// Its capacity: the ancestors of the agent's directories, binaries, units
/// and drop-in directories (two dozen on a merged `/usr`), and the two key
/// files.
pub const INODE_EXT_SLOTS: u32 = 64;

/// The inode is an ancestor of the agent's paths (`/etc`,
/// `/var/lib`, the binaries' and the units' directories): its own rename or
/// exchange is refused outside a window, as it moves the agent's tree from
/// under the paths it is read by.
pub const INODE_EXT_NO_RENAME: u8 = 0b01;

/// The inode is `admin.pub` or the agent's signing key: no
/// window lifts its write, rename, removal or read (the key's) for anyone
/// but the agent's family, whose own path the key rotation is.
pub const INODE_EXT_WINDOW_KEPT: u8 = 0b10;

/// Lot 2.3a: the inode is the key files' directory or one of its ancestors
/// (`/etc/northnarrow`, `/etc`): its own rename, exchange or removal is
/// kept by any window, members included (the agent loads `admin.pub` by
/// its path). Not [`INODE_EXT_WINDOW_KEPT`]: the entries inside the
/// directory stay the window's to lift (an installer writes there).
pub const INODE_EXT_DIR_KEPT: u8 = 0b100;
/// Lot 2.3a (the review of #647, the enablement links): a `*.wants` or
/// `*.requires` directory of the unit search path holding our units'
/// links — its entries NAMED after our units
/// (`window_tree::UNIT_LINK_NAMES`) are refused their removal and their
/// rename, in or out (a link made after the start included), outside the
/// agent's family and a window's lift; set with [`INODE_EXT_NO_RENAME`]
/// (the directory moved aside takes the links with it).
pub const INODE_EXT_UNIT_LINKS: u8 = 0b1000;

/// Whether the rename or exchange of an inode whose second word is `ext`
/// is refused for its own sake (an ancestor), outside a window.
pub const fn ancestor_rename_refused(ext: u8) -> bool {
    ext & INODE_EXT_NO_RENAME != 0
}

/// Whether a window keeps refusing what it would lift on an inode whose
/// second word is `ext`, to a member of its tree.
pub const fn window_keeps(ext: u8) -> bool {
    ext & INODE_EXT_WINDOW_KEPT != 0
}

// ── Lot 2.1 (S2 scaffold): the kernel-read option ─────────────
//
// Off by default (the signed rule policy's `kernel-read-refuse`). The
// classes of reads a foreign process is refused outside a window once the
// operator turns them on; the lots that refuse them read the mask (2.2: the
// lockdown questions; 2.3: a block device's read-open).

/// `/dev/mem`, `/dev/port`, `/proc/kcore` (the kernel's
/// `LOCKDOWN_DEV_MEM`, `LOCKDOWN_KCORE`).
pub const KERNEL_READ_PHYSICAL_MEMORY: u32 = 1 << 0;
/// A read-open of a block device that backs a protected file (lot 2.3:
/// udev and blkid read them, hence off by default).
pub const KERNEL_READ_BLOCK_DEVICE: u32 = 1 << 1;
/// tracefs (`LOCKDOWN_TRACEFS`): its `uprobe_events` / `kprobe_events`
/// fetch arguments read memory with no BPF.
pub const KERNEL_READ_TRACEFS: u32 = 1 << 2;
/// kprobes (`LOCKDOWN_KPROBES`).
pub const KERNEL_READ_KPROBES: u32 = 1 << 3;
/// perf (`LOCKDOWN_PERF`): CPU-wide sampling of user registers and stacks.
pub const KERNEL_READ_PERF: u32 = 1 << 4;
/// Every class.
pub const KERNEL_READ_ALL: u32 = 0b1_1111;

/// The classes by the name the policy gives them.
pub const KERNEL_READ_CLASSES: [(&str, u32); 5] = [
    ("physical-memory", KERNEL_READ_PHYSICAL_MEMORY),
    ("block-device", KERNEL_READ_BLOCK_DEVICE),
    ("tracefs", KERNEL_READ_TRACEFS),
    ("kprobes", KERNEL_READ_KPROBES),
    ("perf", KERNEL_READ_PERF),
];

/// The kernel's `enum lockdown_reason` enumerators the classes refuse at
/// the `locked_down` question, each with its class (none for a block
/// device: its open is judged at `file_open`). Their values move with the
/// kernel: the agent resolves them from the running kernel's BTF
/// (`btf_revalidate`), never from a constant.
pub const KERNEL_READ_LOCKDOWN: [(&str, u32); 5] = [
    ("LOCKDOWN_DEV_MEM", KERNEL_READ_PHYSICAL_MEMORY),
    ("LOCKDOWN_KCORE", KERNEL_READ_PHYSICAL_MEMORY),
    ("LOCKDOWN_TRACEFS", KERNEL_READ_TRACEFS),
    ("LOCKDOWN_KPROBES", KERNEL_READ_KPROBES),
    ("LOCKDOWN_PERF", KERNEL_READ_PERF),
];

/// Lot 2.2: the kernel-read option's configuration array (`Array<u32>`,
/// pinned, written by the agent whenever a signed policy is applied — at
/// its start and by `nn-admin policy set`; not frozen): slot [`KREAD_SLOT_MASK`] the
/// classes in force, slots [`KREAD_SLOT_REASONS`].. the running kernel's
/// value of each [`KERNEL_READ_LOCKDOWN`] enumerator in its order (0: not
/// resolved, never matched — `LOCKDOWN_NONE` is 0), slot
/// [`KREAD_SLOT_UPROBE_PMU`] the uprobe PMU's perf type (0: none).
pub const KERNEL_READ_CONF_MAP_NAME: &str = "KERNEL_READ_CONF";
pub const KREAD_SLOT_MASK: u32 = 0;
pub const KREAD_SLOT_REASONS: u32 = 1;
pub const KREAD_SLOT_UPROBE_PMU: u32 = KREAD_SLOT_REASONS + KERNEL_READ_LOCKDOWN.len() as u32;
pub const KERNEL_READ_CONF_SLOTS: u32 = KREAD_SLOT_UPROBE_PMU + 1;

/// Lot 2.2: `FS_OP_PERF_EVENT`'s `target_dev` — what the perf hook refused.
pub const PERF_REFUSED_UPROBE_PMU: u8 = 1;
pub const PERF_REFUSED_USER_SAMPLING: u8 = 2;

/// Lot 2.2: what the perf hook refuses under [`KERNEL_READ_PERF`], from the
/// event's attributes: a uprobe PMU event (`attr.type` the uprobe PMU's
/// type, `uprobe_pmu` 0 when the kernel has none), or a CPU-wide event
/// (`security_type` `PERF_SECURITY_CPU`, 1) sampling user registers or
/// stacks (`sample_type`'s `PERF_SAMPLE_REGS_USER` or
/// `PERF_SAMPLE_STACK_USER`). 0: nothing. A per-task event asks the ptrace
/// check, which judges its target.
#[inline(always)]
pub const fn perf_refusal(
    attr_type: u32,
    sample_type: u64,
    security_type: u32,
    uprobe_pmu: u32,
) -> u8 {
    const PERF_SECURITY_CPU: u32 = 1;
    const PERF_SAMPLE_REGS_USER: u64 = 1 << 12;
    const PERF_SAMPLE_STACK_USER: u64 = 1 << 13;
    if uprobe_pmu != 0 && attr_type == uprobe_pmu {
        PERF_REFUSED_UPROBE_PMU
    } else if security_type == PERF_SECURITY_CPU
        && sample_type & (PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER) != 0
    {
        PERF_REFUSED_USER_SAMPLING
    } else {
        0
    }
}

/// The class named `name` in [`KERNEL_READ_CLASSES`].
pub fn kernel_read_class(name: &str) -> Option<u32> {
    KERNEL_READ_CLASSES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, bit)| *bit)
}

// Tappa 7 filesystem-protection denial codes. The eBPF inode hooks
// write one of these into `FsProtectDenialRaw.operation` when they
// return `-EPERM`. Userland inflates the byte into the typed
// `model::FsProtectOperation`.
/// `_IOC(dir, type, nr, size)` as `<asm-generic/ioctl.h>` builds it.
const fn ioc(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((ty as u32) << 8) | nr as u32
}
const IOC_WRITE: u32 = 1;

/// `FS_IOC_SETFLAGS = _IOW('f', 2, long)`: `chattr +i/-i/+a`.
pub const FS_IOC_SETFLAGS: u32 = ioc(IOC_WRITE, b'f', 2, 8);
/// `FS_IOC32_SETFLAGS = _IOW('f', 2, int)`: the same from a 32-bit binary.
pub const FS_IOC32_SETFLAGS: u32 = ioc(IOC_WRITE, b'f', 2, 4);
/// `FS_IOC_FSSETXATTR = _IOW('X', 32, struct fsxattr)` (28 bytes): the
/// same flags (`FS_XFLAG_IMMUTABLE`, `FS_XFLAG_APPEND`, ...) by the fsxattr
/// interface — `xfs_io -c 'chattr -i'`, and some `chattr` builds.
/// External audit EBPF-008: the eBPF side had `0x40285821` here, a number
/// no ioctl uses, and did not filter it anyway.
pub const FS_IOC_FSSETXATTR: u32 = ioc(IOC_WRITE, b'X', 32, 28);

/// Lot 2.4b (fix round 2 of #662, N1): [`content_ioctl`] — not an ioctl
/// that changes a file's content or its inode generation.
pub const CONTENT_IOCTL_NONE: u8 = 0;
/// [`content_ioctl`]: it changes the file of the descriptor the ioctl runs
/// on (a clone, a range or space operation, a boot-loader swap, a new inode
/// generation) — judged on that file's inode.
pub const CONTENT_IOCTL_ON_FILE: u8 = 1;
/// [`content_ioctl`]: the file it changes is named by a descriptor INSIDE
/// its argument (an extent swap or exchange, a move of extents, a dedupe's
/// destinations), which the hook cannot read soundly (the argument is user
/// memory, read again by the kernel after the hook) — judged by whether any
/// staged successor exists at all.
pub const CONTENT_IOCTL_ANY_FILE: u8 = 2;

/// Lot 2.4b (fix round 2 of #662, N1: an extent swap rewrote the staged
/// successor after its hash, with no `file_permission` and its
/// `i_generation` kept): the ioctls that change a regular file's content —
/// or the inode generation the successor is bound by — without a write the
/// `file_permission` hook judges, by `_IOC_TYPE` and `_IOC_NR` (the size and
/// the direction left out: the 32-bit layouts of the same command, which
/// `file_ioctl_compat` sees as the caller passed them, are covered too):
/// - `FICLONE` / `FICLONERANGE` (`0x94`, 9 / 13; btrfs' `CLONE`), btrfs'
///   `ENCODED_WRITE` (`0x94`, 64): on the file (the destination is the
///   ioctl's descriptor);
/// - `FIDEDUPERANGE` (`0x94`, 54): its destinations are in the argument;
/// - ext4's `MOVE_EXT` (`'f'`, 15: the donor in the argument), `SWAP_BOOT`
///   (`'f'`, 17), `SETVERSION_OLD` (`'f'`, 4) and `FS_IOC_SETVERSION`
///   (`'v'`, 2: a new `i_generation`, through a read-only descriptor);
/// - XFS' `SWAPEXT` (`'X'`, 109), `EXCHANGE_RANGE` (129) and
///   `COMMIT_RANGE` (131): the other file in the argument; its
///   `ALLOCSP`/`FREESP` (10, 11, 36, 37), `RESVSP`/`UNRESVSP` (40–43) and
///   `ZERO_RANGE` (57): on the file;
/// - f2fs' `MOVE_RANGE` (`0xf5`, 9): the destination in the argument.
pub const fn content_ioctl(cmd: u32) -> u8 {
    let ty = ((cmd >> 8) & 0xff) as u8;
    let nr = (cmd & 0xff) as u8;
    match (ty, nr) {
        (0x94, 9) | (0x94, 13) | (0x94, 64) => CONTENT_IOCTL_ON_FILE,
        (0x94, 54) => CONTENT_IOCTL_ANY_FILE,
        (b'f', 15) => CONTENT_IOCTL_ANY_FILE,
        (b'f', 17) | (b'f', 4) | (b'v', 2) => CONTENT_IOCTL_ON_FILE,
        (b'X', 109) | (b'X', 129) | (b'X', 131) => CONTENT_IOCTL_ANY_FILE,
        (b'X', 10) | (b'X', 11) | (b'X', 36) | (b'X', 37) => CONTENT_IOCTL_ON_FILE,
        (b'X', 40..=43) | (b'X', 57) => CONTENT_IOCTL_ON_FILE,
        (0xf5, 9) => CONTENT_IOCTL_ANY_FILE,
        _ => CONTENT_IOCTL_NONE,
    }
}

pub const FS_OP_UNLINK: u8 = 1;
pub const FS_OP_RMDIR: u8 = 2;
pub const FS_OP_RENAME: u8 = 3;
pub const FS_OP_SETATTR: u8 = 4;
pub const FS_OP_IOCTL: u8 = 5;
/// at-authz-1: a write-intent `open(2)` (`file->f_mode & FMODE_WRITE`)
/// of a WRITE-protected inode. Denied by the `file_open` deny hook so an
/// `O_WRONLY|O_APPEND` / in-place `pwrite` (which touches no metadata, so
/// `inode_setattr` never fires) cannot mutate admin.pub / agent.sig.key /
/// the integrity chains.
pub const FS_OP_WRITE: u8 = 6;
/// BPF self-defence (Tappa 10.8): a foreign process opened one of the
/// agent's own BPF maps for writing (`bpf_map` LSM hook). `target_ino`
/// carries the map id, `target_dev` is 0.
pub const FS_OP_BPF_MAP: u8 = 7;
/// A handle to one of the agent's own BPF *links* refused to a foreign
/// process (`bpftool link show id N`, `bpftool link detach id N` / `…
/// pinned <path>`): by id through `LINK_GET_FD_BY_ID` (`target_ino` = link
/// id) or through `OBJ_GET` on the link's pin (`target_ino` = 0), or a
/// `LINK_DETACH` / `LINK_UPDATE` on a handle that names one of them
/// (`target_ino` = link id). Emitted by the `bpf` LSM observer in enforce
/// mode (Tappa 10.8 BPF self-defence, second half). The enumeration
/// (`LINK_GET_NEXT_ID`) gives no handle and is neither refused nor
/// recorded (lab PR 215).
pub const FS_OP_BPF_LINK: u8 = 8;
/// A signal to a protected pid refused by the `task_kill` LSM hook
/// (`target_ino` = target tgid, `target_dev` = signal number). Rate-limited
/// in the kernel (per caller and globally): evidence, not a flood channel.
pub const FS_OP_SIGNAL: u8 = 9;
/// A ptrace ATTACH-mode access to a protected pid refused by the
/// `ptrace_access_check` hook — debugger attach, `/proc/<pid>/mem`,
/// `process_vm_readv/writev` (`target_ino` = target tgid, `target_dev` = the
/// ptrace mode bits). A READ-mode refusal is [`FS_OP_PTRACE_READ`]; NOAUDIT
/// checks (`ps` reading `/proc/<pid>/stat`) are denied silently.
pub const FS_OP_PTRACE: u8 = 10;
/// Review 82: a kexec kernel image load refused by the `kernel_read_file`
/// (`kexec_file_load`) or `kernel_load_data` (`kexec_load`) hook outside
/// the trusted-installer window (`target_dev` = the kernel's read/load id,
/// `target_ino` = 0). A loaded image lets root reboot straight into a
/// kernel without the agent.
pub const FS_OP_KEXEC: u8 = 11;
/// External audit EVD-001: an open of a READ-protected inode — the agent's
/// private signing key — by a process outside the agent's family, read
/// access included. Recorded, not a COMBAT trigger: a backup of `/etc`
/// meets it too.
pub const FS_OP_READ: u8 = 12;
/// External audit EBPF-015: a new entry in a NOCREATE directory, refused
/// by `inode_create` — `open(O_CREAT)`, `creat(2)`, `mknod(S_IFREG)`, a
/// bpffs pin (`target_*` = the directory).
pub const FS_OP_CREATE: u8 = 13;
/// A hard link made in a NOCREATE directory (`inode_link`; `target_*` =
/// the directory). Also how an `O_TMPFILE` file would get a name there.
pub const FS_OP_LINK: u8 = 14;
/// A symlink made in a NOCREATE directory (`inode_symlink`).
pub const FS_OP_SYMLINK: u8 = 15;
/// A subdirectory made in a NOCREATE directory (`inode_mkdir`).
pub const FS_OP_MKDIR: u8 = 16;
/// A device node, FIFO or socket made in a NOCREATE directory
/// (`inode_mknod`).
pub const FS_OP_MKNOD: u8 = 17;
/// An extended attribute set or removed on a protected inode
/// (`inode_setxattr` / `inode_removexattr`, and `inode_set_acl` /
/// `inode_remove_acl` where the kernel has them). `security.selinux` is
/// not refused: `restorecon` relabels the agent's files on SELinux hosts.
pub const FS_OP_XATTR: u8 = 18;
/// Lot 273: a protected process (the agent, the watchdog, a worker) moved
/// to another cgroup through `cgroup.procs` / `cgroup.threads`, refused by
/// the `inode_permission` deny on the migration's permission check
/// (`target_ino` = the moved tgid, `target_dev` = 0). Moved out of its
/// unit, the process could be killed or frozen through a cgroup nobody
/// protects, or frozen by a frozen destination. Rate-limited like a signal.
pub const FS_OP_CGROUP_MOVE: u8 = 19;
/// Lot 273: a write-open of a protected unit's `cgroup.kill` (or of an
/// ancestor slice's), refused by the `file_open` deny: the kernel's
/// SIGKILL of every process in the cgroup, which no `task_kill` hook sees —
/// `systemctl kill -s SIGKILL` writes it on systemd 257 and later.
/// `target_*` = the file.
pub const FS_OP_CGROUP_KILL: u8 = 20;
/// Lot 273: a write-open of a protected unit's `cgroup.freeze` (or of an
/// ancestor slice's): `systemctl freeze`, or a direct write, stops every
/// process of the cgroup. `target_*` = the file.
pub const FS_OP_CGROUP_FREEZE: u8 = 21;
/// Lot 273b: a write of a resource file ([`crate::cgroup_limits`]) of a
/// protected unit's cgroup or of an ancestor slice's — a write-open by a
/// caller that is not PID 1, or a write by PID 1 of another value than
/// the one the file held at its registration (`systemctl set-property`) —
/// outside a trusted-installer window. `target_*` = the file.
pub const FS_OP_CGROUP_LIMIT: u8 = 22;
/// Lot 273b: a write to a cgroup v1 hierarchy (`freezer.state`, a v1
/// `cgroup.procs` / `tasks`, any controller's file) on a host whose systemd
/// runs the unified hierarchy, outside a trusted-installer window. A root
/// can mount the v1 `freezer` there, move the agent into it and freeze it;
/// the v1 move path checks no inode the move guard sees. `target_*` = the
/// file.
pub const FS_OP_CGROUP_V1: u8 = 23;
/// Lot 273b: a write of a protected process's `/proc/<pid>/oom_score_adj`
/// (or `oom_adj`): `1000` makes the agent the OOM killer's first choice,
/// whose SIGKILL no `task_kill` hook sees (`target_ino` = the protected
/// tgid, `target_dev` = 0).
pub const FS_OP_OOM_ADJ: u8 = 24;
/// Lot 273c (the review of #490): a resource limit of a protected process
/// changed by another (`prlimit(2)`, `task_setrlimit`): `--cpu=1:1` is a
/// SIGKILL from the kernel once the hard limit is passed, which no
/// `task_kill` hook sees; a small `--as` / `--nofile` / `--memlock` breaks
/// it (`target_ino` = the protected tgid, `target_dev` = the resource).
pub const FS_OP_RLIMIT: u8 = 25;
/// Lot 273c: the scheduling policy, priority or CPU affinity of a protected
/// process changed by another (`sched_setattr`, `sched_setscheduler`,
/// `sched_setaffinity`: `task_setscheduler`) — `SCHED_IDLE`, or one busy
/// CPU, starve it (`target_ino` = the tgid, `target_dev` = 0).
pub const FS_OP_SCHED: u8 = 26;
/// Lot 273c: the nice value of a protected process changed by another
/// (`setpriority`: `task_setnice`; `target_dev` = the nice value).
pub const FS_OP_NICE: u8 = 27;
/// Lot 273c: the I/O priority of a protected process changed by another
/// (`ioprio_set`: `task_setioprio`; `target_dev` = the ioprio value).
pub const FS_OP_IOPRIO: u8 = 28;
/// Lot 277: NOT a refusal — a process moved by `cgroup.procs` /
/// `cgroup.threads` into a cgroup the per-rule policy's exemptions name (a
/// cgroup path, or a unit's name, matched by hash:
/// [`crate::cgroup_join`]), by anyone but systemd's placement. The move
/// goes through; the moved process and every process it starts are never
/// exempt by cgroup or unit (`target_ino` = the moved tgid, `target_dev` =
/// the hash of the name matched, 0 for a destination path too long to
/// hash).
pub const FS_OP_CGROUP_JOIN: u8 = 29;

/// Lot 273d (the review of #492; 30 since lot 277 took 29): a write of a global sysctl that aborts
/// or starves the agent with the host (`vm.overcommit_memory=2`, a cut
/// `pid_max` / `threads-max` / `max_map_count`, real-time throttling off)
/// (`common::cgroup_limits::sysctl_write_harmful`), and any write of
/// `kernel.ftrace_enabled` (0 blinds it: R1 of the external review of
/// 04/11), refused outside a window (`target_dev`/`target_ino` = the
/// file's inode).
pub const FS_OP_SYSCTL: u8 = 30;

/// Lot 280a: a write of a guarded sysctl refused by the `cgroup/sysctl`
/// program on the root cgroup, judged on the kernel's copy of the write
/// (`crate::sysctl_judge`) — after lot 273d's write deny let its bytes
/// through (a second thread changed them, or they are harmless only as
/// that deny reads them) or where that deny is not armed. `target_dev` =
/// the sysctl's kind (`crate::sysctl_judge::record_dev`: with
/// `SYSCTL_RECORD_UNREAD` when the value was no integer), `target_ino` =
/// the value (`i64`).
pub const FS_OP_SYSCTL_VALUE: u8 = 31;

/// Lot 280a: NOT a refusal — a write of a guarded sysctl the signed
/// per-sysctl opt-out alone let through (the per-rule policy's
/// `sysctl-allow`): recorded, every one. `target_dev` = the kind,
/// `target_ino` = the value, as [`FS_OP_SYSCTL_VALUE`].
pub const FS_OP_SYSCTL_OPT_OUT: u8 = 32;

/// Lot 280b: a write of `/sys/kernel/debug/kprobes/enabled` (debugfs) —
/// 0 disarms every kprobe on the host, the agent's among them — refused
/// outside a window whatever it carries, at the write-open and at the
/// write (`target_dev`/`target_ino` = the file's inode).
pub const FS_OP_KPROBES: u8 = 33;

/// Lot 280b: a write of `/sys/kernel/security/lockdown` (securityfs) — a
/// raise to `confidentiality` takes the helpers that read kernel memory
/// from every BPF program loaded after it, the agent's next start among
/// them — refused outside a window whatever it carries (`target_dev`/
/// `target_ino` = the file's inode).
pub const FS_OP_LOCKDOWN: u8 = 34;

/// Lot 280b: NOT a refusal — a taint flag of the kernel that says foreign
/// code entered it (`common::kernel_taint::CODE_ENTRY`: a proprietary,
/// forced, staging, out-of-tree or unsigned module, a forced unload, a
/// livepatch, an auxiliary or test taint) appeared while the agent runs,
/// read by its kernel-state round (`target_dev` = the new flags,
/// `target_ino` = the whole mask).
pub const FS_OP_KERNEL_TAINT: u8 = 35;

/// Lot 280b: an attach of a `cgroup/sysctl` program to the ROOT cgroup
/// (`BPF_PROG_ATTACH` or `BPF_LINK_CREATE`, `BPF_CGROUP_SYSCTL`, the
/// target the cgroup v2 root) by a caller outside the agent's family and
/// outside a window, refused by the `bpf` LSM hook: attached after the
/// agent's judge, such a program runs after it and may rewrite the value
/// it judged (`target_ino` = the attach type).
pub const FS_OP_SYSCTL_ROOT_ATTACH: u8 = 36;

/// Lot 280b: NOT a refusal — a `cgroup/sysctl` program not the agent's,
/// found on the ROOT cgroup by its kernel-state round (`BPF_PROG_QUERY`):
/// attached after the judge, it runs after it (`target_ino` = its id).
pub const FS_OP_SYSCTL_ROOT_PROG: u8 = 37;

/// Lot 281: NOT a refusal — code-injection access to a process outside the
/// agent's family was first given to another (a debugger's attach, a write
/// handle on its `/proc/<pid>/mem`, `process_vm_writev`, `pidfd_getfd`, or
/// `PTRACE_TRACEME`: `crate::cgroup_join::injection`), by a caller outside
/// the family: the start-in-cgroup tracker marked it, and no exemption of
/// the per-rule policy holds for it or what it forks any more
/// (`target_ino` = its tgid, `target_dev` =
/// `crate::cgroup_join::inject_detail`). The agent signs it when an
/// exemption covered the process.
pub const FS_OP_EXEMPT_INJECT: u8 = 38;

/// Lot 290: a handle on one of the agent's own BPF objects refused by the
/// BPF guard outside a window — a map by id or through any path (a read
/// handle too: the `bpf_map` guard), a program by id or through any path
/// (the `bpf_prog` guard), or `BPF_OBJ_GET` of a path under the agent's
/// pin directories (`/sys/fs/bpf/northnarrow*`). `target_dev` = the kind
/// (1 map, 2 program, 0 a path), `target_ino` = the object's id (0 for a
/// path). A link handle keeps [`FS_OP_BPF_LINK`].
pub const FS_OP_BPF_HANDLE: u8 = 39;

/// Lot 290: a `BPF_PROG_LOAD` of a program type that can rewrite user
/// memory, override a kernel function's return, signal a process or
/// replace a hook (`crate::bpf_prog_class::denied_by_default`: kprobe,
/// tracepoint, perf_event, raw_tracepoint, raw_tracepoint_writable,
/// tracing, struct_ops, extension, LSM) by a caller outside the agent's
/// family, outside a window and without the signed per-loader opt-out —
/// refused by the `bpf` hook (`target_ino` = the program type).
pub const FS_OP_BPF_PROG_TYPE: u8 = 40;

/// Lot 290: NOT a refusal — such a load let through by the signed
/// per-loader opt-out (`bpf-loader-allow`: the loader's executable by
/// device and inode, and the type), recorded (`target_ino` = the type).
pub const FS_OP_BPF_PROG_OPT_OUT: u8 = 41;

/// Lot 290: NOT a refusal — the kernel-state round's cross-view: a BPF
/// program (or a link) the `bpf` hook never saw loading since the agent's
/// start, enumerated by the agent's iterator (`target_ino` = type << 32 |
/// id, `target_dev` = its tag; the program's name and attach point in the
/// event's `comm`, `name@attach`).
pub const FS_OP_BPF_UNSEEN: u8 = 42;

/// Lot 290: NOT a refusal — a BPF program present when the agent started
/// (loaded while it was not running), the cross-view's baseline, signed
/// once; the fields as [`FS_OP_BPF_UNSEEN`].
pub const FS_OP_BPF_BASELINE: u8 = 43;

/// Lot 293 (external bug hunt BUG14): a signal to a protected pid through a
/// file's owner — `F_SETOWN`/`F_SETOWN_EX`/`FIOSETOWN`/`SIOCSPGRP` and
/// `O_ASYNC`/`FIOASYNC` (SIGIO, or the `F_SETSIG` signal), a lease break,
/// a dnotify event, SIGURG — refused by the `file_send_sigiotask` hook: the
/// kernel delivers it without `task_kill`, so root killed the agent and the
/// watchdog with it. `target_ino` = the target tgid, `target_dev` = the
/// signal (SIGIO, 29, for the plain one). The event's pid is the process
/// whose I/O raised it, which may be any process (a socket's data arrives
/// in a softirq): the arming process is not known.
pub const FS_OP_SIGIO: u8 = 44;

/// Lot 349 (pre-alpha R001): NOT a refusal — the agent runs on fewer CPUs
/// than it should (a sibling cgroup in `cpuset.cpus.partition` root or
/// isolated, its own cgroup's `cpuset.cpus`, a thread's affinity, a move),
/// read by its kernel-state round (`nn_linux::own_cpus`): `target_dev` =
/// the cause | CPUs left << 8 | CPUs expected << 24 | threads confined <<
/// 40, `target_ino` = the mask of the CPUs left below 64. The kernel never
/// emits it.
pub const FS_OP_CPU_CONFINED: u8 = 45;

/// Lot 349: the causes of an [`FS_OP_CPU_CONFINED`] record (`target_dev`'s
/// low byte): a cgroup partition took the CPUs, the agent's own cgroup's
/// `cpuset.cpus`, a thread's affinity, a move to another cgroup.
pub const CPU_CAUSE_PARTITION: u64 = 1;
pub const CPU_CAUSE_CGROUP_CPUSET: u64 = 2;
pub const CPU_CAUSE_AFFINITY: u64 = 3;
pub const CPU_CAUSE_CGROUP_MOVE: u64 = 4;
/// The review of #558 (F2, F3): the watch could not judge the agent's CPUs
/// for several rounds in a row (`comm` why; the threads count is the number
/// of rounds, the CPUs left those every thread may run on, the CPUs
/// expected the online ones it read).
pub const CPU_CAUSE_UNJUDGED: u64 = 5;

/// Lot 349: an [`FS_OP_CPU_CONFINED`] record's `target_dev` — the cause,
/// the CPUs left, the CPUs expected and the threads confined (each count
/// capped at 0xffff).
pub const fn cpu_confined_dev(cause: u64, left: u64, expected: u64, threads: u64) -> u64 {
    const fn cap(v: u64) -> u64 {
        if v > 0xffff { 0xffff } else { v }
    }
    (cause & 0xff) | cap(left) << 8 | cap(expected) << 24 | cap(threads) << 40
}

/// Lot 349: [`cpu_confined_dev`] told back: (cause, CPUs left, CPUs
/// expected, threads confined).
pub const fn cpu_confined_of(target_dev: u64) -> (u64, u64, u64, u64) {
    (
        target_dev & 0xff,
        (target_dev >> 8) & 0xffff,
        (target_dev >> 24) & 0xffff,
        (target_dev >> 40) & 0xffff,
    )
}

/// `SIGIO` (x86-64 and aarch64 alike).
pub const SIGIO: i32 = 29;

/// Lot 293 (external bug hunt BUG14): the signal a `file_send_sigiotask`
/// check is about, from the `sig` the hook receives — the owner's
/// `F_SETSIG` signal, SIGURG for out-of-band data, or 0, which the kernel
/// delivers as SIGIO. The hook judges, and the record carries, this one.
#[inline(always)]
pub const fn sigio_signal(sig: i32) -> i32 {
    if sig == 0 { SIGIO } else { sig }
}

/// Lot 349 (the review of #558, F1): NOT a refusal — a program loaded
/// inside a trusted-installer window, by a caller outside the agent's
/// family, that the content judge refuses outside one (it calls a helper or
/// a kfunc that signals a process, overrides a return or writes user
/// memory, or cannot be read whole): let through, as the window promises,
/// signed at its load and held by id (`PROG_CONTENT_HELD`), so that every
/// later run, attach or handle of it outside a window is refused
/// ([`FS_OP_BPF_HELD_USE`]). `target_dev` = [`bpf_held_dev`] (use 0),
/// `target_ino` = the program id.
pub const FS_OP_BPF_HELD_LOAD: u8 = 46;

/// Lot 349 (the review of #558, F1): a run or an attach of a held program
/// ([`FS_OP_BPF_HELD_LOAD`]) outside a window, by a caller outside the
/// family, through any descriptor (the loader's own, one passed or taken
/// with `pidfd_getfd`) — refused by the `bpf` hook (`BPF_PROG_TEST_RUN`,
/// `BPF_PROG_ATTACH`, `BPF_RAW_TRACEPOINT_OPEN`, `BPF_LINK_CREATE`,
/// `BPF_LINK_UPDATE`, a prog array's `BPF_MAP_UPDATE_ELEM`) or the
/// `file_ioctl` hook (a perf event's `PERF_EVENT_IOC_SET_BPF`,
/// [`BPF_HELD_SET_BPF`]); and a window's such load when the held set is
/// full ([`BPF_HELD_FULL`]: fail closed). `target_dev` = [`bpf_held_dev`]
/// (the use: the `bpf` command, or one of those two), `target_ino` = the
/// program id.
pub const FS_OP_BPF_HELD_USE: u8 = 47;

/// Lot 349: an [`FS_OP_BPF_HELD_USE`]'s use — `PERF_EVENT_IOC_SET_BPF` on a
/// perf event (no `bpf` command; the `bpf` commands are their own numbers,
/// all below 0x100).
pub const BPF_HELD_SET_BPF: u32 = 0x100;
/// Lot 349: an [`FS_OP_BPF_HELD_USE`]'s use — a window's load that the held
/// set has no room for, refused (fail closed: kept nowhere, it could be
/// run after the window unrefused).
pub const BPF_HELD_FULL: u32 = 0x101;
/// Lot 349 (the re-check of #558, N1): an [`FS_OP_BPF_HELD_USE`]'s use — a
/// prog array's `BPF_MAP_UPDATE_ELEM` whose value (the program's
/// descriptor) neither the user nor the kernel path could read: refused
/// (fail closed), `target_ino` the prog array's map id (the program is not
/// known).
pub const BPF_HELD_SLOT_UNREAD: u32 = 0x102;
/// Lot 349 (the re-check of #558, item 2): an [`FS_OP_BPF_HELD_LOAD`]'s use
/// — NOT a refusal: a program held at a window's load still loaded after
/// the window (attached, pinned, or a descriptor kept), signed once by the
/// kernel-state round's cross-view.
pub const BPF_HELD_OUTLIVED: u32 = 0x103;

/// Lot 349: a held program's record's `target_dev` — the use (low 16
/// bits), the judge's reason (`bpf_prog_class::CONTENT_*`, bits 16 to 23)
/// and the program type (the high 32 bits); `verdict` as the kernel keeps
/// it (`reason << 32 | type`).
pub const fn bpf_held_dev(how: u32, verdict: u64) -> u64 {
    (how as u64 & 0xffff) | ((verdict >> 32) & 0xff) << 16 | (verdict & 0xffff_ffff) << 32
}

/// Lot 349: [`bpf_held_dev`] told back: (use, reason, program type).
pub const fn bpf_held_of(target_dev: u64) -> (u32, u8, u32) {
    (
        (target_dev & 0xffff) as u32,
        ((target_dev >> 16) & 0xff) as u8,
        (target_dev >> 32) as u32,
    )
}

/// Lot 349: the use a [`bpf_held_dev`] names, as the signed record says it.
pub const fn bpf_held_use_name(how: u32) -> &'static str {
    match how {
        BPF_HELD_SET_BPF => "PERF_EVENT_IOC_SET_BPF",
        BPF_HELD_FULL => "a window's load with the held set full",
        BPF_HELD_SLOT_UNREAD => "BPF_MAP_UPDATE_ELEM of a prog array with a value not read",
        BPF_HELD_OUTLIVED => "a window's load still loaded after the window",
        crate::bpf_cmd::BPF_PROG_TEST_RUN => "BPF_PROG_RUN",
        crate::bpf_cmd::BPF_PROG_ATTACH => "BPF_PROG_ATTACH",
        crate::bpf_cmd::BPF_RAW_TRACEPOINT_OPEN => "BPF_RAW_TRACEPOINT_OPEN",
        crate::bpf_cmd::BPF_LINK_CREATE => "BPF_LINK_CREATE",
        crate::bpf_cmd::BPF_LINK_UPDATE => "BPF_LINK_UPDATE",
        crate::bpf_cmd::BPF_MAP_UPDATE_ELEM => "BPF_MAP_UPDATE_ELEM of a prog array",
        _ => "a use",
    }
}

/// The review of #565 (F2): NOT a refusal — the kernel-state round's
/// findings past its quota of named records per kind (`nn_linux::
/// kernel_state::ROUND_QUOTA`), ONE record per round that held some back,
/// with their counts ([`SoleTraceSummary`]: `target_dev`, `target_ino`).
/// Its re-check (R2): `comm` names, per kind, the highest-ranked held back
/// and the first and the last (`bpf_unseen 968 top=prog:1040:cgroup_sock
/// first=prog:33:socket_filter last=prog:1000:socket_filter`, the kinds
/// apart by `; `), and each held back is carried into the next round until
/// named. Each object held back is listed in `/run/northnarrow/bpf-foreign`
/// (state `suppressed`) and counted in `nn-admin status`. The kernel never
/// emits it.
pub const FS_OP_SOLE_TRACE_SUMMARY: u8 = 48;

/// The review of #565 (F2): what one round's quota held back, per kind —
/// an [`FS_OP_SOLE_TRACE_SUMMARY`]'s fields. `target_dev` = the unseen
/// objects (low 32 bits) | the baseline objects (high 32 bits);
/// `target_ino` = how many of those counted an earlier round carried
/// (bits 0–15; the re-check of #565, R2: a held program's outliving, which
/// they counted before, is never held back) | the root `cgroup/sysctl`
/// programs (16–31) | the taint findings (32–39) | the CPU confinements
/// (40–47) | the quota per kind (48–63). Each count saturates at its
/// field's maximum (far above what a kind can reach in a round: 1,024
/// carried, 64 programs on a cgroup slot, one taint and one confinement
/// finding).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SoleTraceSummary {
    pub unseen: u32,
    pub baseline: u32,
    /// Of the counted, those an earlier round carried (not in [`Self::total`]).
    pub carried: u16,
    pub root_prog: u16,
    pub taint: u8,
    pub cpus: u8,
    pub quota: u16,
}

impl SoleTraceSummary {
    /// The record's `target_dev`.
    pub const fn target_dev(&self) -> u64 {
        self.unseen as u64 | (self.baseline as u64) << 32
    }

    /// The record's `target_ino`.
    pub const fn target_ino(&self) -> u64 {
        self.carried as u64
            | (self.root_prog as u64) << 16
            | (self.taint as u64) << 32
            | (self.cpus as u64) << 40
            | (self.quota as u64) << 48
    }

    /// A record's fields told back.
    pub const fn of(target_dev: u64, target_ino: u64) -> Self {
        Self {
            unseen: target_dev as u32,
            baseline: (target_dev >> 32) as u32,
            carried: target_ino as u16,
            root_prog: (target_ino >> 16) as u16,
            taint: (target_ino >> 32) as u8,
            cpus: (target_ino >> 40) as u8,
            quota: (target_ino >> 48) as u16,
        }
    }

    /// Every finding held back (the carried among them).
    pub const fn total(&self) -> u64 {
        self.unseen as u64
            + self.baseline as u64
            + self.root_prog as u64
            + self.taint as u64
            + self.cpus as u64
    }
}

/// Lot 357: a mount refused by the mount guard (`agent-ebpf/src/mount_guard.rs`,
/// `crate::mount_guard`) in PID 1's mount namespace — on or over a
/// protected point (a kernel view, the agent's directories, binaries,
/// units, a directory above them), below the agent's directories, below a
/// view and not the kernel's own pseudo-filesystem there, an unmount or a
/// move of a protected mount, an old-API move, a pivot of the root.
/// `target_dev` = `crate::mount_guard::record_dev` (the target's device,
/// the operation, the reason, the view, the mounts covered), `target_ino`
/// = the target dentry's inode (the mount's root for an unmount or a move
/// away). Decisive.
pub const FS_OP_MOUNT: u8 = 49;

/// Lot 357: NOT a refusal — what [`FS_OP_MOUNT`] refuses, let through by
/// the signed trusted-installer window (the fields as its). Minor: a
/// window's mounts spend the minor budget, never a decisive record's.
pub const FS_OP_MOUNT_WINDOW: u8 = 50;

/// The review of #567 (F6): NOT a refusal — an unmount of the tracefs,
/// debugfs or securityfs the agent reads, let through and recorded (the
/// fields as [`FS_OP_MOUNT`]'s). Minor.
pub const FS_OP_MOUNT_NOTED: u8 = 51;

/// The re-check of #567 (b): a READ-mode ptrace access to one of the
/// agent's processes refused by the `ptrace_access_check` hook (without
/// `PTRACE_MODE_NOAUDIT`): its `/proc/<pid>/ns/*` links (`nsenter`,
/// `systemctl bind` or `mount-image` entering the agent's namespace), `exe`,
/// `root`, `cwd`, `fd/`, `environ`, `maps`, `io` — the fields as
/// [`FS_OP_PTRACE`]'s. The re-check 2 of #567: recorded once an hour per
/// caller image and target (`lsof`, `htop`, a monitoring agent's process
/// collector meet it too), never for the packaged journald in its units'
/// cgroups (`crate::ptrace_read`). Minor.
pub const FS_OP_PTRACE_READ: u8 = 52;

/// Lot 2.0: a write of `/proc/sysrq-trigger` (procfs) — each request
/// letter acts on the whole host, outside every other hook — refused
/// outside a signed trusted-installer window, for every caller outside
/// the agent's family, root included, whatever it carries: at the
/// write-open and at the write (`target_dev`/`target_ino` = the file's
/// inode). The physical keyboard's SysRq is not a file and not judged.
pub const FS_OP_SYSRQ: u8 = 53;

/// Lot 2.0: NOT a refusal — what [`FS_OP_SYSRQ`] refuses, let through by
/// the signed trusted-installer window at its write-open (the fields as
/// its). Minor, as [`FS_OP_MOUNT_WINDOW`].
pub const FS_OP_SYSRQ_WINDOW: u8 = 54;

/// Lot 280b: the last denial code (the tests' loops).
pub const FS_OP_LAST: u8 = FS_OP_FREEZE_MOVE;

// Lot 2.1 (S2 scaffold): the denial codes stage S2's lots will emit,
// reserved here in their lots' order, so that two lots never take the same
// number. [`FS_OP_LAST`] moves to a code with the lot that emits it and
// names it (nn-model's operation, the posture's class); until then a record
// that carried one would be read as unknown. Lot 2.2 emits 55 to 59.

/// Lot 2.2: a process that claims a role with an executable mapping of
/// an image without the role mark (`crate::exec_marks`), refused the role.
pub const FS_OP_ROLE_UNMARKED: u8 = 55;
/// Lot 2.2: a foreign cgroup BPF attach on the agent's unit cgroups
/// or `northnarrow.slice`, refused.
pub const FS_OP_BPF_CGROUP_ATTACH: u8 = 56;
/// Lot 2.2: a lockdown question of a class the kernel-read
/// option refuses, refused (`KERNEL_READ_*`).
pub const FS_OP_KERNEL_READ: u8 = 57;
/// Lot 2.2: a foreign `perf_event_open` of a uprobe or kprobe PMU, or
/// of user-stack sampling, refused.
pub const FS_OP_PERF_EVENT: u8 = 58;
/// Lot 2.2: a shared writable mapping of a WRITE-protected inode,
/// refused at the mapping.
pub const FS_OP_SHARED_MAP: u8 = 59;
/// Lot 2.3: a rename or exchange of an ancestor of the agent's paths
/// ([`INODE_EXT_NO_RENAME`]), refused.
pub const FS_OP_ANCESTOR_RENAME: u8 = 60;
/// Lot 2.3: a write-open of a block device that backs a protected
/// file (or of its SCSI generic node), refused under the kernel-read
/// option's block-device class (lot 2.3a, the review of #647: recorded
/// and let through otherwise, [`FS_OP_BDEV_WRITE_NOTED`]).
pub const FS_OP_BDEV_WRITE: u8 = 61;
/// Lot 2.3: a read-open of such a block device, refused under the
/// kernel-read option ([`KERNEL_READ_BLOCK_DEVICE`]).
pub const FS_OP_BDEV_READ: u8 = 62;
/// Lot 2.3a (lot 330 a): NOT a refusal — a signal whose default action
/// ends or stops a process (`window_tree::fatal_or_stop_by_default`), let
/// through to a protected process (PID 1 under the window's stop grant or
/// as `systemd-shutdown`, the agent's family, the process itself):
/// `target_dev` the signal, `target_ino` the target's tgid. Minor; the
/// refused ones are [`FS_OP_SIGNAL`].
pub const FS_OP_FATAL_SIGNAL: u8 = 63;
/// Lot 2.3a (the design's section 4, "Descriptors"): while a tree window is
/// open, a descriptor of an io_uring ring or of a protected inode received
/// (`file_receive`: `SCM_RIGHTS`, `pidfd_getfd`, binder) by a process
/// outside the agent's family, refused — the kernel does not say who sent
/// it, so the tree's boundary is closed both ways. The target the inode
/// (0:0 for a ring).
pub const FS_OP_FD_RECEIVE: u8 = 64;
/// Lot 2.3a (the review of #647): NOT a refusal — what
/// [`FS_OP_BDEV_WRITE`] refuses under the kernel-read option, let through
/// and recorded by default (High: the disk under the agent's files written
/// past every inode hook; grub-install, LVM, cryptsetup, tune2fs meet
/// it). Minor: a tool's many opens spend the non-decisive budget.
pub const FS_OP_BDEV_WRITE_NOTED: u8 = 65;
/// Lot 2.3a (the review of #647): a passthrough command (`SG_IO`,
/// `SCSI_IOCTL_SEND_COMMAND`, an NVMe command ioctl:
/// `window_tree::is_passthrough_ioctl`) to a block device that backs a
/// protected file or to one of its disk's passthrough nodes (sg, bsg, NVMe
/// generic or controller), refused under the kernel-read option's
/// block-device class: `target_dev` the device's number (`MKDEV`),
/// `target_ino` the ioctl's command.
pub const FS_OP_BDEV_PASSTHROUGH: u8 = 66;
/// Lot 2.3a (the review of #647): NOT a refusal — such a command let
/// through and recorded by default (High; minor, as
/// [`FS_OP_BDEV_WRITE_NOTED`]).
pub const FS_OP_BDEV_PASSTHROUGH_NOTED: u8 = 67;
/// The review of #685 (F1, lot 2.8e): an outsider's mount, unmount or move
/// that would change what holds the system code a tree window freezes (a
/// mount over a frozen object, the unmount or move of a mount whose root
/// is one: a cover laid before the window), refused while the window is
/// open — the freeze's own record, not the mount guard's (`target_dev`/
/// `target_ino` = the frozen object's inode). Its re-check (N1): also an
/// unmount that would take a mount the frozen paths lie on (itself, one
/// at its place the kernel's propagation would reach, one below a lazy
/// unmount), and a move of `MOVE_MOUNT_SET_GROUP`'s shape into the
/// members' propagation — the target then the unmounted or moved mount's
/// root. Decisive.
pub const FS_OP_FREEZE_MOUNT: u8 = 68;
/// The review of #685 (F3, lot 2.8e): an outsider's change (a write, a
/// setattr, an extended attribute, a shared writable mapping, a new name)
/// of a root-owned regular file on a device that holds the frozen code,
/// reached through a handle (a disconnected dentry: no path places it),
/// refused while a tree window is open. Weighs an impairment, not a
/// decisive tamper: knfsd writes an export's file through a cold handle
/// too (`target_dev`/`target_ino` = the file's inode). Minor in the
/// kernel's budget ([`is_minor_denial`]).
pub const FS_OP_FREEZE_HANDLE: u8 = 69;
/// The re-check of #685 (N5, lot 2.8e): an outsider's unmount or move, in
/// a tree window, the freeze cannot tell from a change of what holds the
/// frozen code — a copy of `/` lazily unmounted or moved (a backup's or a
/// chroot helper's second view of the root meets it), a lazy unmount of
/// more mounts than the hook reads — refused while the window is open.
/// An impairment, never a COMBAT lock on its own; what would take a mount
/// that holds the frozen code is [`FS_OP_FREEZE_MOUNT`] (`target_dev`/
/// `target_ino` = the unmounted or moved mount's root). Minor in the
/// kernel's budget ([`is_minor_denial`]).
pub const FS_OP_FREEZE_HOLD: u8 = 70;
/// The re-check of #685 (N2, lot 2.8e): a shared mapping of a descriptor
/// opened for writing whose second judgement (`mmap_addr`, the
/// adversarial pass's B1) cannot be recorded — the kernel did not make the
/// thread's record (its second re-check, R1: BPF task storage, no table to
/// fill) — refused for a process the freeze judges in a window (pending or
/// open: an outsider; neither the agent's family nor a lifted member of the
/// window's tree). Anyone else's but the family's is let through and
/// counted ([`TREE_MMAP_LOST_MAP_NAME`]), and the next window's grant is
/// refused, named: unfollowed, a mapping made before a window opened
/// could be linked after its census. Its third re-check (NEW-1): or not
/// recorded because `window_tree::MMAP_INTENT_LIVE_MAX` intents were live
/// (mapping calls between their two hooks), the same way. Also, at
/// `mmap_addr`, a mapping call of such an outsider (`mmap`, `shmat`,
/// `remap_file_pages`, in any ABI's table: the third re-check, NEW-3) whose
/// record cannot be read back (before 6.2, the kernel's lock of task
/// storage held on that CPU), `target_dev`/`target_ino` 0. An impairment
/// (`target_dev`/`target_ino` = the file's inode). Minor
/// ([`is_minor_denial`]).
pub const FS_OP_SHARED_MAP_UNFOLLOWED: u8 = 71;
/// Lot 2.8g's second re-check (P1-B): a lifted member's rename of a regular
/// file, from a place the freeze does not hold for every object, onto a
/// place frozen for it (`ldconfig`'s new cache over `/etc/ld.so.cache`,
/// dpkg's `.dpkg-new` over a package's code), refused while the window is
/// open — the file is mapped shared and writable (a store through such a
/// mapping, made before the rename, would reach the frozen code past every
/// hook; the count unread fails closed), or the kernel could not mark it
/// frozen by its inode for the rest of the window (`FROZEN_ALIASES` full).
/// Every other such rename marks the file by its inode: a write through
/// any other name of it is judged as through its frozen one. An impairment
/// (the actor signed is the member, not the mapping's holder), never a
/// COMBAT lock on its own (`target_dev`/`target_ino` = the moved file's
/// inode). Minor ([`is_minor_denial`]).
pub const FS_OP_FREEZE_MOVE: u8 = 72;

/// The second re-check of #685 (R1, lot 2.8e): the pinned per-CPU count of
/// the shared writable mappings made outside a window whose second check
/// could not be recorded (`window_tree::INTENT_UNRECORDED_COUNT`): summed
/// by the agent at each grant, once its census has run — any since the
/// last grant refuses the window, named. Never zeroed by the agent.
pub const TREE_MMAP_LOST_MAP_NAME: &str = "TREE_MMAP_LOST";

/// The third re-check of #685 (NEW-2, lot 2.8e): the intents' map (BPF task
/// storage), pinned by this name in the pin root: a later start in the
/// same root reuses it, so a call between its two hooks across a restart
/// keeps its value.
pub const TREE_MMAP_INTENT_MAP_NAME: &str = "TREE_MMAP_INTENT";

/// The fourth re-check of #685 (NEW-A, lot 2.8e): the threads between the
/// two checks of a mapping call (`window_tree::MMAP_INTENT_LIVE_MAX` at
/// most), pinned by this name: an upgrade's start reads its predecessor's
/// in the handover directory, and counts only the calls still in flight
/// there once its own set is attached.
pub const TREE_MMAP_LIVE_MAP_NAME: &str = "TREE_MMAP_LIVE";

/// Lot 2.8i (the fifth re-check of #685, R-1): the unprivileged callers'
/// share of [`TREE_MMAP_LIVE_MAP_NAME`]'s entries (their tasks, at most
/// `window_tree::MMAP_INTENT_USER_MAX`; `window_tree::intent_user_share`),
/// pinned beside it.
pub const TREE_MMAP_LIVE_USER_MAP_NAME: &str = "TREE_MMAP_LIVE_USER";

/// The fourth re-check of #685 (NEW-B, lot 2.8e): the devices that hold a
/// mark of the freeze (`window_tree::intent_device_judged`), keyed by the
/// inode key's `dev`, with `window_tree::CODE_DEVS_WRITTEN` once the agent
/// wrote them — only a file on one of them records a mapping intent.
/// Pinned, never zeroed: written at the agent's start and at each grant,
/// devices only added (a device added to a written set is counted as one
/// lost mapping: calls on it were not recorded before).
pub const TREE_CODE_DEVS_MAP_NAME: &str = "TREE_CODE_DEVS";
/// Its capacity: the sentinel and the devices of the frozen paths (a host
/// whose code spans more is filtered no more: every file records, as
/// before the filter).
pub const TREE_CODE_DEVS_MAX: u32 = 64;

/// Lot 2.3a: the pinned map of the block devices that back the agent's
/// files, keyed by the kernel's `dev_t` (`MKDEV`: major << 20 | minor), as
/// a device node's `i_rdev` holds it; the value
/// `window_tree::BDEV_BACKS_PROTECTED`. Written by the agent at its start.
pub const PROTECTED_BDEVS_MAP_NAME: &str = "PROTECTED_BDEVS";
/// Its capacity: a filesystem's device, the disk it is a partition of, and
/// the devices under a device-mapper or md stack, for the few filesystems
/// the agent's paths live on — and their disks' passthrough nodes (sg,
/// bsg, NVMe generic and controller: the review of #647).
pub const PROTECTED_BDEVS_MAX: u32 = 64;

/// The S2 codes, with the name their records carry and the lot that emits
/// them; those of a lot that has landed are at or below [`FS_OP_LAST`].
pub const S2_RESERVED_FS_OPS: [(u8, &str, &str); 18] = [
    (FS_OP_ROLE_UNMARKED, "role_unmarked", "2.2"),
    (FS_OP_BPF_CGROUP_ATTACH, "bpf_cgroup_attach", "2.2"),
    (FS_OP_KERNEL_READ, "kernel_read", "2.2"),
    (FS_OP_PERF_EVENT, "perf_event", "2.2"),
    (FS_OP_SHARED_MAP, "shared_map", "2.2"),
    (FS_OP_ANCESTOR_RENAME, "ancestor_rename", "2.3"),
    (FS_OP_BDEV_WRITE, "bdev_write", "2.3"),
    (FS_OP_BDEV_READ, "bdev_read", "2.3"),
    (FS_OP_FATAL_SIGNAL, "fatal_signal", "2.3"),
    (FS_OP_FD_RECEIVE, "fd_receive", "2.3"),
    (FS_OP_BDEV_WRITE_NOTED, "bdev_write_noted", "2.3"),
    (FS_OP_BDEV_PASSTHROUGH, "bdev_passthrough", "2.3"),
    (
        FS_OP_BDEV_PASSTHROUGH_NOTED,
        "bdev_passthrough_noted",
        "2.3",
    ),
    (FS_OP_FREEZE_MOUNT, "freeze_mount", "2.8e"),
    (FS_OP_FREEZE_HANDLE, "freeze_handle", "2.8e"),
    (FS_OP_FREEZE_HOLD, "freeze_hold", "2.8e"),
    (FS_OP_SHARED_MAP_UNFOLLOWED, "shared_map_unfollowed", "2.8e"),
    (FS_OP_FREEZE_MOVE, "freeze_move", "2.8g"),
];

/// Lot 318 (the review of #545, F1 and F7; its re-check, R1 and R2): the
/// kernel's records that are not decisive — every operation whose record
/// the posture does not take as `AntiTamperDenial`: its
/// `SensitiveFileAccess` (a refused read of the agent's key: a backup of
/// `/etc` meets it), its `DefenseImpairment` (a handle on the agent's BPF
/// objects, a refused program type or root `cgroup/sysctl` attach, a
/// refused write of the kprobes or lockdown switch, a refused scheduling,
/// nice or I/O priority change, a refused sysctl write, a signal through a
/// file's owner: an administrator's `bpftool prog list`, a debugging
/// script, a tuning daemon meet them), and the records that refuse nothing
/// (a move into an exempt cgroup, a sysctl opt-out's write, a loader
/// opt-out's load, code-injection access, the kernel-state round's
/// findings). The kernel counts them against a per-CPU budget of their own
/// (`MINOR_DENIAL_RATE`), never a decisive budget's — the refusals signed
/// at each attempt (an unlink, a rename, a write-open of a protected file,
/// a write handle on or a detach of the agent's BPF objects) nor the task
/// denials' (a refused signal, ptrace, kexec, cgroup move, limit change):
/// a flood of these never takes a decisive record's room. Their held-back
/// count is its own `RING_DROPS` slot (`minor_denial_rate`), not a security
/// loss. `nn_core`'s posture test pins the equivalence both ways: minor
/// here exactly when not `AntiTamperDenial` there and not a sole trace
/// ([`is_sole_trace`]).
///
/// Lot 356 (pre-alpha F3-8): a window's held load ([`FS_OP_BPF_HELD_LOAD`])
/// and the kernel-state round's findings left this list — each is the only
/// trace of something let through (see [`is_sole_trace`]); every kind left
/// here is refused whatever its record, or is let through by the signed
/// per-rule policy of the operator, or keeps its defence in the kernel's
/// mark (a move into an exempt cgroup, code-injection access).
pub const fn is_minor_denial(operation: u8) -> bool {
    matches!(
        operation,
        FS_OP_READ
            | FS_OP_BPF_HANDLE
            | FS_OP_BPF_PROG_TYPE
            | FS_OP_BPF_PROG_OPT_OUT
            // lot 349: a held program's refused uses, like a refused
            // program type (lot 356: its load is a sole trace)
            | FS_OP_BPF_HELD_USE
            | FS_OP_SYSCTL_ROOT_ATTACH
            // the re-check of #545, R1: refused at the write-open, signed
            // at each attempt (`cgroup_files::sign`, `Phase::Open`)
            | FS_OP_KPROBES
            | FS_OP_LOCKDOWN
            // R2: the task denials' budget is the decisive ones' alone
            | FS_OP_SCHED
            | FS_OP_NICE
            | FS_OP_IOPRIO
            | FS_OP_SYSCTL
            | FS_OP_SYSCTL_VALUE
            | FS_OP_SYSCTL_OPT_OUT
            | FS_OP_SIGIO
            | FS_OP_CGROUP_JOIN
            | FS_OP_EXEMPT_INJECT
            // lot 357: a mount the window let through
            | FS_OP_MOUNT_WINDOW
            // the review of #567: an unmount let through and recorded
            | FS_OP_MOUNT_NOTED
            // its re-check (b): a read-mode access to the agent refused
            | FS_OP_PTRACE_READ
            // lot 2.0: the SysRq trigger refused at the write-open, signed
            // at each attempt as the switches are; and a window's write
            | FS_OP_SYSRQ
            | FS_OP_SYSRQ_WINDOW
            // lot 2.2: a foreign cgroup BPF attach on our cgroups, refused
            // as the root `cgroup/sysctl` attach is; a lockdown question
            // or a perf event the kernel-read option refuses (a tracing
            // tool's loop meets them)
            | FS_OP_BPF_CGROUP_ATTACH
            | FS_OP_KERNEL_READ
            // lot 2.3a: a block device's read-open refused under the
            // kernel-read option (a backup tool's loop meets it), as the
            // key's read; a fatal signal let through (a record of what was
            // allowed, not a refusal)
            | FS_OP_BDEV_READ
            | FS_OP_FATAL_SIGNAL
            | FS_OP_PERF_EVENT
            // the review of #647: a block device's raw write or command let
            // through and recorded (High by its rule; a tool's opens are many)
            | FS_OP_BDEV_WRITE_NOTED
            | FS_OP_BDEV_PASSTHROUGH_NOTED
            // the review of #685 (F3): a change through a handle the freeze
            // refused — an impairment (knfsd's cold handles meet it), its
            // flood never a decisive record's room
            | FS_OP_FREEZE_HANDLE
            // its re-check (N5, N2): what the freeze could not tell from a
            // change of what holds the frozen code (a second view of `/`),
            // and a shared mapping it could not follow — impairments
            | FS_OP_FREEZE_HOLD
            | FS_OP_SHARED_MAP_UNFOLLOWED
            // lot 2.8g's second re-check (P1-B): a member's move into the
            // frozen code refused (a mapping of it, or no room for its mark)
            // — an impairment, the member signed
            | FS_OP_FREEZE_MOVE
    )
}

/// Lot 2.3a (the review of #647): the records that refuse nothing — each
/// kind documented "NOT a refusal" above, the sole traces
/// ([`is_sole_trace`]) among them. A tree window classes only the
/// refusals (`window_tree::window_classes`): the agent's supervision
/// signals, let through, are no outsider's refused attempt.
pub const fn is_let_through(operation: u8) -> bool {
    is_sole_trace(operation)
        || matches!(
            operation,
            FS_OP_CGROUP_JOIN
                | FS_OP_SYSCTL_OPT_OUT
                | FS_OP_EXEMPT_INJECT
                | FS_OP_BPF_PROG_OPT_OUT
                | FS_OP_MOUNT_WINDOW
                | FS_OP_MOUNT_NOTED
                | FS_OP_SYSRQ_WINDOW
                | FS_OP_FATAL_SIGNAL
                | FS_OP_BDEV_WRITE_NOTED
                | FS_OP_BDEV_PASSTHROUGH_NOTED
        )
}

/// Lot 356 (pre-alpha F3-8): the records that are the ONLY trace of a
/// self-protection event the agent let through — nothing was refused, and
/// nothing else names what now exists:
///
/// - [`FS_OP_BPF_HELD_LOAD`]: a program the content judge refuses outside
///   a window, loaded inside one and held (its runs and attaches outside a
///   window are refused; one attached inside it keeps running), and the
///   kernel-state round's [`BPF_HELD_OUTLIVED`] of it;
/// - the kernel-state round's findings: a taint flag of code entering the
///   kernel ([`FS_OP_KERNEL_TAINT`]), a foreign program on the root
///   cgroup's `cgroup/sysctl` slot ([`FS_OP_SYSCTL_ROOT_PROG`]), a program
///   or link the `bpf` hook never saw ([`FS_OP_BPF_UNSEEN`]) or present at
///   the start ([`FS_OP_BPF_BASELINE`]), the agent confined to fewer CPUs
///   ([`FS_OP_CPU_CONFINED`]);
/// - the review of #565 (F2): the round's summary of the findings its quota
///   held back ([`FS_OP_SOLE_TRACE_SUMMARY`], their counts).
///
/// Bounded by construction, not by a budget: a held load is one per
/// program kept in the held set (`PROG_CONTENT_HELD`, 1,024 ids, a
/// window's loads only). The round's findings are NOT bounded by what
/// they see — root makes BPF objects at will, and the cross-view's unseen
/// and baseline objects are one record each (the review of #565, F2: 20,000
/// tiny programs loaded faster than the hook's seen map keeps them were
/// thousands of High records a round) — so the round names at most
/// `nn_linux::kernel_state::ROUND_QUOTA` of each kind, the most dangerous
/// first, and signs the rest in ONE summary record with their counts
/// (never a silent drop: the counts are in the signed record and in
/// `nn-admin status`, each object in `/run/northnarrow/bpf-foreign`). So
/// they spend no budget at all — neither the kernel's per-CPU ones (the
/// held load was minor until lot 356: 50 refused uses of a held program
/// on a CPU held back, that second, the next window load's record, the
/// program never named) nor the agent's record budget per rule and uid
/// (they take no token from it: a flood of them leaves root's decisive
/// refusals their records), nor the bus's cap; the bus never coalesces
/// them. A held load whose record the ring cannot take is refused (fail
/// closed, counted: `held_load_unsigned`) and its id stays held. Never
/// decisive (the posture takes none as `AntiTamperDenial`) and never minor
/// ([`is_minor_denial`]): `nn_core`'s posture test pins the three classes.
pub const fn is_sole_trace(operation: u8) -> bool {
    matches!(
        operation,
        FS_OP_BPF_HELD_LOAD
            | FS_OP_KERNEL_TAINT
            | FS_OP_SYSCTL_ROOT_PROG
            | FS_OP_BPF_UNSEEN
            | FS_OP_BPF_BASELINE
            | FS_OP_CPU_CONFINED
            | FS_OP_SOLE_TRACE_SUMMARY
    )
}

/// at-authz-1 PROTECTED_INODES value flag-mask. The map value (formerly an
/// unused `1u8` presence sentinel) now records WHICH deny classes apply to
/// each registered inode, so the WRITE-open deny can cover a secret/integrity
/// SUBSET without write-denying operator-tunable config files (which would be
/// an enforce-mode COMBAT footgun). Userland registration helpers set the bits
/// per file class; `deny_if_protected` is op-aware against them.
///
/// `FS_PROTECT_MUTATE` (bit0): the legacy modification denies
/// (unlink/rmdir/rename/setattr/ioctl) — set on EVERY registered member, so
/// "presence" semantics are preserved for the existing five hooks.
pub const FS_PROTECT_MUTATE: u8 = 0b01;
/// `FS_PROTECT_WRITE` (bit1): the new write-open deny (`FS_OP_WRITE`) — set
/// only on the secret/integrity subset (admin.pub, agent_id, audit.log,
/// agent.sig.key, the state chains, the agent binaries/units).
pub const FS_PROTECT_WRITE: u8 = 0b10;
/// `FS_PROTECT_READ` (bit2, external audit EVD-001): any open, read-only
/// included (`FS_OP_READ`) — set only on the agent's private signing key,
/// whose inode number also sits in `READ_PROTECTED_INOS` so the common
/// read path pays no map lookup.
pub const FS_PROTECT_READ: u8 = 0b100;
/// `FS_PROTECT_NOCREATE` (bit3, external audit EBPF-015): no new entry —
/// create, link, symlink, mkdir, mknod — in this directory. Set only on the
/// agent's own directories (`/etc/northnarrow`, `/var/lib/northnarrow` and
/// its chain sub-directory, the unit drop-in directory, the bpffs pin
/// root), never on the ordinary parent of a protected file.
pub const FS_PROTECT_NOCREATE: u8 = 0b1000;
/// `FS_PROTECT_INIT_RMDIR` (bit4, lot 273): PID 1 may remove this
/// directory — set only on a protected unit's cgroup directory. systemd
/// removes a unit's cgroup once its processes are gone (the kernel refuses
/// to remove a populated one), and `systemd-shutdown` trims the tree at the
/// end of a shutdown: refusing it would only leave the directory behind and
/// sign a refused attempt for every restart. Any other caller's `rmdir` is
/// refused and signed.
pub const FS_PROTECT_INIT_RMDIR: u8 = 0b1_0000;
/// `FS_PROTECT_CGROUP_KILL` (bit5, lot 273): the inode is a protected
/// `cgroup.kill`; a refused write-open is signed as [`FS_OP_CGROUP_KILL`]
/// rather than [`FS_OP_WRITE`] ([`fs_protect_denied_op`]).
pub const FS_PROTECT_CGROUP_KILL: u8 = 0b10_0000;
/// `FS_PROTECT_CGROUP_FREEZE` (bit6, lot 273): the inode is a protected
/// `cgroup.freeze`; a refused write-open is signed as
/// [`FS_OP_CGROUP_FREEZE`].
pub const FS_PROTECT_CGROUP_FREEZE: u8 = 0b100_0000;
/// `FS_PROTECT_LIMIT_DIR` (bit7, lot 273b): the inode is a protected
/// cgroup directory (a unit's or an ancestor slice's) whose resource files
/// ([`crate::cgroup_limits::LIMIT_FILES`]) are protected by name: a file
/// that appears later (a controller enabled after the registration) is
/// protected from its first write. Required by no operation on the
/// directory itself.
pub const FS_PROTECT_LIMIT_DIR: u8 = 0b1000_0000;

/// `CGROUP2_SUPER_MAGIC` (include/uapi/linux/magic.h).
pub const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
/// `CGROUP_SUPER_MAGIC`: a cgroup v1 hierarchy.
pub const CGROUP_SUPER_MAGIC: u64 = 0x0027_e0eb;
/// `PROC_SUPER_MAGIC`.
pub const PROC_SUPER_MAGIC: u64 = 0x9fa0;
/// Lot 280b: `DEBUGFS_MAGIC` (`kprobes/enabled`).
pub const DEBUGFS_MAGIC: u64 = 0x6462_6720;
/// Lot 280b: `SECURITYFS_MAGIC` (`lockdown`).
pub const SECURITYFS_MAGIC: u64 = 0x7363_6673;

/// Lot 273b: bit of `CGROUP_POLICY[0]` — writes to cgroup v1 hierarchies are
/// refused outside a trusted-installer window ([`FS_OP_CGROUP_V1`]). The
/// agent sets it on a host whose systemd runs the unified hierarchy only.
pub const CGROUP_POLICY_V1_REFUSE: u32 = 0b1;
/// Slots of the `READ_PROTECTED_INOS` array (inode numbers; 0 = empty).
pub const READ_PROTECTED_SLOTS: u32 = 4;

/// The `PROTECTED_INODES` flag a denial of `operation` requires — the
/// kernel deny's op-aware test (`deny_if_protected`), kept here so it is
/// unit-tested once. A write-open needs `FS_PROTECT_WRITE`, a read-open
/// `FS_PROTECT_READ`, a new entry `FS_PROTECT_NOCREATE` on the directory;
/// every other operation (unlink, rmdir, rename, setattr, the flag ioctls,
/// an extended attribute) `FS_PROTECT_MUTATE`, which every member has.
pub const fn fs_protect_required(operation: u8) -> u8 {
    match operation {
        FS_OP_WRITE => FS_PROTECT_WRITE,
        FS_OP_READ => FS_PROTECT_READ,
        FS_OP_CREATE | FS_OP_LINK | FS_OP_SYMLINK | FS_OP_MKDIR | FS_OP_MKNOD => {
            FS_PROTECT_NOCREATE
        }
        _ => FS_PROTECT_MUTATE,
    }
}

/// Lot 273: whether `caller_tgid` may do `operation` on an inode carrying
/// `flags` although the inode is protected for it — only PID 1 removing a
/// protected unit's cgroup directory ([`FS_PROTECT_INIT_RMDIR`]). The kernel
/// deny's test, kept here so it is unit-tested once.
///
/// Lot 273b: and PID 1 changing an extended attribute of that directory —
/// systemd keeps its own on every unit cgroup (`trusted.invocation_id`,
/// `trusted.delegate`, `user.oomd_avoid` / `user.oomd_omit`,
/// `trusted.survive_final_kill_signal`) and rewrites them when it realises
/// a sibling unit (a `systemctl restart` of any service of the slice on
/// systemd 255): refused, each was a failed write in systemd's log and a
/// relayed attempt signed for nothing.
pub const fn fs_protect_init_may(operation: u8, flags: u8, caller_tgid: u32) -> bool {
    (operation == FS_OP_RMDIR || operation == FS_OP_XATTR)
        && flags & FS_PROTECT_INIT_RMDIR != 0
        && caller_tgid == 1
}

/// Lot 273b: whether PID 1's write-open of a protected `cgroup.freeze` is
/// let through to its write, which is then judged by its value
/// ([`fs_protect_thaw_value`]): systemd 254 and 255 thaw a unit's slices —
/// a write of `0` to each `cgroup.freeze` up the tree, the protected
/// slices' included — at every start and stop of every unit
/// (`unit_cgroup_freezer_action(u, FREEZER_THAW)`, unconditional there).
/// Refused at the open, each start and stop on the host was a failed thaw
/// in systemd's log and a relayed attempt signed. A freeze (`1`) is still
/// refused, at the write.
pub const fn fs_protect_init_may_open(denied_op: u8, caller_tgid: u32) -> bool {
    denied_op == FS_OP_CGROUP_FREEZE && caller_tgid == 1
}

/// Lot 273b: the one write PID 1 makes to a protected `cgroup.freeze` that
/// is let through — `0`, a thaw — as the eBPF programs read a write
/// (`crate::cgroup_limits::limit_value` of its bytes).
pub const fn fs_protect_thaw_value() -> [u64; 4] {
    match crate::cgroup_limits::limit_value(b"0") {
        Some(v) => v,
        None => [0; 4],
    }
}

/// Lot 273: the operation a refused `operation` on an inode carrying
/// `flags` is signed as — a write-open of a protected `cgroup.kill` or
/// `cgroup.freeze` by what it would have done, any other by itself.
pub const fn fs_protect_denied_op(operation: u8, flags: u8) -> u8 {
    if operation != FS_OP_WRITE {
        operation
    } else if flags & FS_PROTECT_CGROUP_KILL != 0 {
        FS_OP_CGROUP_KILL
    } else if flags & FS_PROTECT_CGROUP_FREEZE != 0 {
        FS_OP_CGROUP_FREEZE
    } else {
        FS_OP_WRITE
    }
}

/// Whether an inode the kernel destroys takes its protected entry with it:
/// no name left (`nlink`) and the generation the entry was registered with
/// (`recorded`). A field unread: kept.
pub const fn fs_protect_entry_dies(nlink: Option<u32>, igen: Option<u32>, recorded: u32) -> bool {
    matches!((nlink, igen), (Some(0), Some(g)) if g == recorded)
}

/// A protected inode destroyed with no name left, of the generation its
/// entry recorded: the clean-up's report to the agent, which removes the
/// entry while that generation is still the one recorded.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct InodeFreed {
    pub key: InodeKey,
    pub generation: u32,
    pub _pad: u32,
}

/// Audit record emitted whenever a Tappa 7 inode-protection LSM hook
/// returns `-EPERM`. The denial is the security event — userland
/// raises a WARN and feeds the agent's posture machine.
///
/// Field order chosen for natural u64 alignment with no implicit
/// padding gaps before `_pad`: 8 + 8 + 8 + 4 + 4 + 16 + 1 + 7 = 56.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct FsProtectDenialRaw {
    pub timestamp_ns: u64,
    pub target_dev: u64,
    pub target_ino: u64,
    pub attacker_pid: u32,
    pub attacker_uid: u32,
    pub attacker_comm: [u8; TASK_COMM_LEN],
    pub operation: u8,
    /// Lot 2.1 (S2 scaffold): the trusted-installer window's part in the
    /// refusal ([`DENIAL_WINDOW_NONE`], [`DENIAL_WINDOW_OUTSIDER`],
    /// [`DENIAL_WINDOW_KEPT`]); the first byte of what was padding, so an
    /// older program's record reads as `NONE`. Written by lot 2.3.
    pub window: u8,
    pub _pad: [u8; 6],
}

/// [`FsProtectDenialRaw::window`]: no window was open (or the program did
/// not say).
pub const DENIAL_WINDOW_NONE: u8 = 0;
/// A window was open, and the caller is outside its tree: what the window
/// lifts for its tree stays refused for this caller (lot 2.3).
pub const DENIAL_WINDOW_OUTSIDER: u8 = 1;
/// The caller is a member of the open window's tree, and the window keeps
/// this refusal: a key file ([`INODE_EXT_WINDOW_KEPT`]), an io_uring
/// worker, a member traced from outside the tree.
pub const DENIAL_WINDOW_KEPT: u8 = 2;
/// Lot 2.2 (the design's section 7, the context class): a member's act
/// the window let through (Low).
pub const DENIAL_WINDOW_IN_TREE: u8 = 3;
/// Lot 2.2: PID 1's action through a lease, with the member that armed
/// it (Low).
pub const DENIAL_WINDOW_PID1_LEASE: u8 = 4;
/// Lot 2.2: a member that left the tree, with the file or the variable
/// (High, never lower).
pub const DENIAL_WINDOW_EXEC_EVICTED: u8 = 5;

/// Lot 2.2: the context classes, by the name the records carry.
pub const DENIAL_WINDOW_CLASSES: [(u8, &str); 6] = [
    (DENIAL_WINDOW_NONE, "no-window"),
    (DENIAL_WINDOW_OUTSIDER, "outsider-during-window"),
    (DENIAL_WINDOW_KEPT, "kept-in-window"),
    (DENIAL_WINDOW_IN_TREE, "in-tree"),
    (DENIAL_WINDOW_PID1_LEASE, "pid1-lease"),
    (DENIAL_WINDOW_EXEC_EVICTED, "exec-evicted"),
];

/// Lot 2.2: a record of this class is never softened below High by the
/// window: an outsider's refusal, a kept refusal, an eviction.
pub const fn window_class_never_softened(class: u8) -> bool {
    matches!(
        class,
        DENIAL_WINDOW_OUTSIDER | DENIAL_WINDOW_KEPT | DENIAL_WINDOW_EXEC_EVICTED
    )
}

impl FsProtectDenialRaw {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            target_dev: 0,
            target_ino: 0,
            attacker_pid: 0,
            attacker_uid: 0,
            attacker_comm: [0u8; TASK_COMM_LEN],
            operation: 0,
            window: DENIAL_WINDOW_NONE,
            _pad: [0u8; 6],
        }
    }
}

// ── bpf() syscall observation (Tappa 10.8, BPF self-defence) ────────────
/// Synthetic `cmd` values for [`BpfSyscallRaw`] beyond the uapi `bpf_cmd`
/// numbers: emitted by the `bpf_map` hook in observe mode when a foreign
/// process opens one of the agent's maps for writing (would be denied in
/// enforce mode).
pub const BPF_CMD_FOREIGN_MAP_WRITE: u32 = 0xFFFF_0001;
/// A foreign process obtained a handle to one of the agent's own objects
/// by id (`BPF_*_GET_FD_BY_ID`) — observe-mode counterpart of the deny.
pub const BPF_CMD_FOREIGN_GET_FD: u32 = 0xFFFF_0002;
/// The review of #554 (F2): a fresh instance of the agent or the watchdog —
/// its binary by device and inode, its role vacant, its main thread, its
/// first minute — took a handle to one of the agent's maps, programs or pin
/// directories before it is a protected pid: the family's own start, let
/// through. Recorded (Low), not silent: a foreign program that made itself
/// "the watchdog by device and inode" (`prctl(PR_SET_MM,
/// PR_SET_MM_EXE_FILE)`) while the role was vacant takes the same path.
pub const BPF_CMD_FRESH_INSTANCE_GET_FD: u32 = 0xFFFF_0003;
/// Lot 370 (F10-4): [`BPF_CMD_FRESH_INSTANCE_GET_FD`] for a role whose
/// holder exited this boot ([`ROLE_VACATED`]): the successor's handle,
/// recorded High — the OOM killer or a crash took the agent or the
/// watchdog, and the vacancy is the moment a preloaded instance would take.
pub const BPF_CMD_VACATED_ROLE_GET_FD: u32 = 0xFFFF_0004;
/// Lot 373 (the lab of lot 373: `sudo bpftool prog show` in observe mode,
/// NN-L-BPF-002 High ×100 at every boot): a [`BPF_CMD_FOREIGN_GET_FD`] that
/// the agent proved, at the bus's barrier, the packaged bpftool's
/// read-only listing (`nn_linux::sensors::multiplexer::mark_bpf_listing_on_host`).
/// Userland only: the kernel never emits it, and a raw record that carries
/// it is read as [`BPF_CMD_FOREIGN_GET_FD`] (`nn_model`'s decoding).
pub const BPF_CMD_LISTING_GET_FD: u32 = 0xFFFF_0005;
/// Lot 2.2 (the cgroup BPF guard): a foreign packet or device program
/// attached to the ROOT cgroup (`BPF_PROG_ATTACH` / `BPF_LINK_CREATE`, a
/// cgroup attach type of the packet or device class) — let through (it
/// governs the whole host, not the agent's cgroups alone, and container
/// runtimes and firewalls attach there), recorded High: a drop-all egress
/// program there cuts the heartbeat and the export too. The attach type is
/// the record's argument.
pub const BPF_CMD_ROOT_CGROUP_ATTACH: u32 = 0xFFFF_0006;
/// Lot 370 (F10-4): `ROLE_TGIDS`' value for a role whose holder exited this
/// boot (0: never held). No thread group has this number.
pub const ROLE_VACATED: u32 = u32::MAX;

/// The review of #582 (F4, F6): the pinned map of what the kernel's
/// liveness watch (`role_exit`) recorded of each role's holders' exits this
/// boot — one word per `ROLE_TGIDS` slot, [`ROLE_MARK_VACATED`] and
/// [`ROLE_MARK_IN_WINDOW`]. A successor's claim of its slot leaves it as it
/// is — the sticky "vacated this boot" the other role reads at its own
/// start. The re-check of #582 (N1): the agent's load freezes it
/// (`BPF_MAP_FREEZE`); from then on that program alone writes it, and a
/// reader that finds it not frozen takes its words as not known.
pub const ROLE_MARKS_MAP_NAME: &str = "ROLE_MARKS";
/// The re-check of #582 (N4): the pinned map of when each role's holder
/// last exited this boot (`CLOCK_BOOTTIME` ns, one `u64` per `ROLE_TGIDS`
/// slot; 0: never), written by `role_exit` beside [`ROLE_MARKS_MAP_NAME`]
/// and frozen with it.
pub const ROLE_EXITS_MAP_NAME: &str = "ROLE_EXITS";
/// [`ROLE_MARKS_MAP_NAME`]: the slot's holder exited at least once this
/// boot (never cleared until the next boot).
pub const ROLE_MARK_VACATED: u32 = 1;
/// [`ROLE_MARKS_MAP_NAME`]: the slot's holder's last exit was inside a
/// signed trusted-installer window (the operator's stop or restart).
pub const ROLE_MARK_IN_WINDOW: u32 = 2;
/// The review of #582 (F4, F6): the mark `role_exit` writes for a holder's
/// exit — vacated, and inside a window or not.
pub const fn role_exit_mark(in_window: bool) -> u32 {
    if in_window {
        ROLE_MARK_VACATED | ROLE_MARK_IN_WINDOW
    } else {
        ROLE_MARK_VACATED
    }
}

/// Lot 374: the slice both our units run in (their `Slice=`).
pub const OUR_SLICE: &str = "northnarrow.slice";
/// Lot 374: the agent's unit.
pub const AGENT_UNIT: &str = "northnarrow-agent.service";
/// Lot 374: the watchdog's unit.
pub const WATCHDOG_UNIT: &str = "northnarrow-watchdog.service";

/// Lot 374: a cgroup's kernfs name as the eBPF programs compare it — its
/// first 31 bytes in four little-endian words, zero past its end (the NUL
/// the kernel's string read writes included). A name of 32 bytes or more
/// never equals one of ours (all shorter).
pub const fn kn_name_words(name: &str) -> [u64; 4] {
    let b = name.as_bytes();
    let mut w = [0u64; 4];
    let mut i = 0;
    while i < b.len() && i < 31 {
        w[i / 8] |= (b[i] as u64) << ((i % 8) * 8);
        i += 1;
    }
    w
}

/// Lot 374: the unit whose own cgroup a successor of role slot `slot`
/// (`ROLE_TGIDS`: 0 the watchdog, 1 the agent) must run in to take the
/// role its holder vacated, as [`kn_name_words`].
pub const fn role_unit_words(slot: u32) -> [u64; 4] {
    if slot == 0 {
        kn_name_words(WATCHDOG_UNIT)
    } else {
        kn_name_words(AGENT_UNIT)
    }
}

/// Kernel→userland record of the `bpf()` syscall observer (40 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct BpfSyscallRaw {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    /// uapi `enum bpf_cmd` value, or a `BPF_CMD_*` synthetic value.
    pub cmd: u32,
    /// Command-specific argument: `prog_type` (PROG_LOAD), `map_type`
    /// (MAP_CREATE), `attach_type` (PROG_ATTACH / LINK_CREATE), object id
    /// (`*_GET_FD_BY_ID`, synthetic cmds), 0 otherwise.
    pub arg: u32,
}

/// Name of a uapi `bpf_cmd` value (the ones the observer reports). Lab PR
/// 215: the numbers come from [`crate::bpf_cmd`]; this match had its own
/// copy, with `link_get_fd_by_id` at 31 (`BPF_LINK_GET_NEXT_ID`) and the
/// real 30 named "other".
pub const fn bpf_cmd_name(cmd: u32) -> &'static str {
    use crate::bpf_cmd::*;
    match cmd {
        BPF_MAP_CREATE => "map_create",
        BPF_PROG_LOAD => "prog_load",
        BPF_OBJ_PIN => "obj_pin",
        BPF_OBJ_GET => "obj_get",
        BPF_PROG_ATTACH => "prog_attach",
        BPF_PROG_DETACH => "prog_detach",
        BPF_PROG_GET_FD_BY_ID => "prog_get_fd_by_id",
        BPF_MAP_GET_FD_BY_ID => "map_get_fd_by_id",
        // External bug hunt BUG05: an attach the `bpf` hook now records.
        BPF_RAW_TRACEPOINT_OPEN => "raw_tracepoint_open",
        BPF_BTF_LOAD => "btf_load",
        BPF_LINK_CREATE => "link_create",
        BPF_LINK_UPDATE => "link_update",
        BPF_LINK_GET_FD_BY_ID => "link_get_fd_by_id",
        BPF_LINK_DETACH => "link_detach",
        BPF_CMD_FOREIGN_MAP_WRITE => "foreign_map_write",
        BPF_CMD_FOREIGN_GET_FD => "foreign_get_fd",
        BPF_CMD_FRESH_INSTANCE_GET_FD => "fresh_instance_get_fd",
        BPF_CMD_VACATED_ROLE_GET_FD => "vacated_role_get_fd",
        BPF_CMD_LISTING_GET_FD => "listing_get_fd",
        BPF_CMD_ROOT_CGROUP_ATTACH => "root_cgroup_attach",
        _ => "other",
    }
}

// ── io_uring sensor (Tappa 10.8, the blind channel) ────────────────────
/// `IoUringRaw.kind`: a ring was created (`io_uring_setup`).
pub const IOURING_KIND_CREATE: u8 = 1;
/// `IoUringRaw.kind`: submissions on an existing ring, aggregated per pid
/// in kernel (emitted when a new opcode class appears or once per second).
pub const IOURING_KIND_ACTIVITY: u8 = 2;
/// Opcode classes (`IoUringRaw.classes` bitmap), one bit per `IORING_OP_*` family.
pub const IOURING_CLASS_FILE_OPEN: u32 = 1 << 0;
pub const IOURING_CLASS_FILE_RW: u32 = 1 << 1;
pub const IOURING_CLASS_NET_CONNECT: u32 = 1 << 2;
pub const IOURING_CLASS_NET_SENDRECV: u32 = 1 << 3;
pub const IOURING_CLASS_FS_MUTATE: u32 = 1 << 4;
pub const IOURING_CLASS_OTHER: u32 = 1 << 5;

/// Map an `IORING_OP_*` number (uapi/linux/io_uring.h, ABI-stable) to its class bit.
pub const fn io_uring_opcode_class(op: u8) -> u32 {
    match op {
        // OPENAT, OPENAT2
        18 | 28 => IOURING_CLASS_FILE_OPEN,
        // READV WRITEV READ_FIXED WRITE_FIXED READ WRITE SPLICE TEE READ_MULTISHOT
        // READV_FIXED WRITEV_FIXED (6.15; external bug hunt BUG68: they were
        // OTHER, and NN-L-IOU-002 never saw the file half)
        1 | 2 | 4 | 5 | 22 | 23 | 30 | 33 | 49 | 60 | 61 => IOURING_CLASS_FILE_RW,
        // ACCEPT CONNECT SOCKET BIND LISTEN
        13 | 16 | 45 | 56 | 57 => IOURING_CLASS_NET_CONNECT,
        // SENDMSG RECVMSG SEND RECV SEND_ZC SENDMSG_ZC RECV_ZC (6.15, BUG68)
        9 | 10 | 26 | 27 | 47 | 48 | 58 => IOURING_CLASS_NET_SENDRECV,
        // FALLOCATE RENAMEAT UNLINKAT MKDIRAT SYMLINKAT LINKAT FSETXATTR SETXATTR FTRUNCATE
        17 | 35 | 36 | 37 | 38 | 39 | 41 | 42 | 55 => IOURING_CLASS_FS_MUTATE,
        _ => IOURING_CLASS_OTHER,
    }
}

/// Kernel→userland record of the io_uring sensor (56 bytes, no implicit
/// padding; 48 before the appended `held` / `held_uid`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct IoUringRaw {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub comm: [u8; TASK_COMM_LEN],
    /// [`IOURING_KIND_CREATE`] | [`IOURING_KIND_ACTIVITY`].
    pub kind: u8,
    /// Last `IORING_OP_*` seen (ACTIVITY); 0 for CREATE.
    pub last_opcode: u8,
    /// `sq_thread` of the last submission (SQPOLL kernel thread submitting).
    pub sq_thread: u8,
    pub _pad: u8,
    /// Classes seen by this pid since its first submission (ACTIVITY), or
    /// the ring `flags` (CREATE).
    pub classes: u32,
    /// Submissions since the previous ACTIVITY record, or `sq_entries` (CREATE).
    pub count: u32,
    /// Explicit tail padding: 44 → 48 bytes so `Pod` holds (8-byte alignment).
    pub _pad2: u32,
    /// External audit EBPF-013: ring creations of this process the kernel
    /// held back since its previous CREATE record (its own budget ran
    /// out); saturates at `u32::MAX`. Always 0 on ACTIVITY records.
    /// Appended: older fields keep their offsets.
    pub held: u32,
    /// External audit EBPF-013: as `held`, for the budget of this
    /// process's user (across its processes).
    pub held_uid: u32,
}

/// `ModuleLoadRaw.method` — `finit_module(2)` via the `kernel_read_file`
/// LSM hook (modern path; carries the source `.ko` path, filled in
/// stage 1b).
pub const MODULE_LOAD_FINIT: u8 = 1;
/// `ModuleLoadRaw.method` — `init_module(2)` via the `kernel_load_data`
/// LSM hook (legacy userspace-buffer path; no file, so no path).
pub const MODULE_LOAD_INIT: u8 = 2;
/// Max source-path bytes captured for a finit_module load (stage 1b):
/// 16 leaf→root components × 32-byte slots. Audit `abi-modpath-1`: with
/// 8 slots, ~20% of the modules under `/usr/lib/modules/<ver>/kernel/…`
/// (≥10 named components) lost the `/usr/lib/modules` prefix and R018
/// SIGKILLed + COMBATed benign loads. 16 covers every path in a stock
/// 6.8 tree; deeper paths are flagged via [`ModuleLoadRaw::path_truncated`].
pub const MODULE_PATH_LEN: usize = 512;
/// [`ModuleLoadRaw::path_truncated`]: the path is deeper than the walk's
/// slots — deeper than any module directory.
pub const MODULE_PATH_TOO_DEEP: u8 = 1;
/// [`ModuleLoadRaw::path_truncated`]: a kernel read failed during the walk.
pub const MODULE_PATH_UNREADABLE: u8 = 2;

/// Kernel module-load observation (BUG-034). Emitted by the
/// `kernel_read_file` / `kernel_load_data` BPF-LSM hooks
/// (`agent-ebpf/src/module_load.rs`) onto `MODULE_LOAD_EVENTS`. The
/// LOAD is the rootkit-LKM chokepoint that FIM-008 (file path) and
/// R011 (tool exec) both miss.
///
/// Field order chosen for natural u64 alignment with no implicit
/// padding: 8 + 4 + 4 + 16 + 16 + 1 + 1 + 2 + 1 + 1 + 2 + 512 + 8 + 8
/// + 8 + 8 + 8 + 4 + 4 + 4 + 4 + 8 = 632 (8-aligned).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct ModuleLoadRaw {
    pub timestamp_ns: u64,
    pub loader_pid: u32,
    pub loader_uid: u32,
    pub loader_comm: [u8; TASK_COMM_LEN],
    /// Real-parent comm — stage 1b (pairs with the PF_KTHREAD exemption).
    pub parent_comm: [u8; TASK_COMM_LEN],
    /// [`MODULE_LOAD_FINIT`] | [`MODULE_LOAD_INIT`].
    pub method: u8,
    /// `1` if the real parent is a kernel thread (PF_KTHREAD) — a boot
    /// hardware-probe load. Stage 1b; `0` this commit.
    pub parent_is_kthread: u8,
    /// Bytes of `path` populated (`0` for init_module / stage 1).
    pub path_len: u16,
    /// `1` when the dentry walk ran out of slots BEFORE reaching the
    /// filesystem root: `path` then holds only the leaf-most components
    /// and its prefix is unknown. Userland reconstructs such a path
    /// WITHOUT a leading `/` so consumers can tell it apart.
    /// 0: the path reached the filesystem root. [`MODULE_PATH_TOO_DEEP`]:
    /// every slot was used first. [`MODULE_PATH_UNREADABLE`]: a kernel
    /// read failed (external audit PROC-004 tells the two apart).
    pub path_truncated: u8,
    /// Lot 285: what the kernel made of the load
    /// (`crate::module_judge::verdict`; 0, not judged, from an older
    /// object).
    pub verdict: u8,
    pub _pad: [u8; 2],
    /// Source `.ko` path for a finit_module load (stage 1b); zeroed otherwise.
    pub path: [u8; MODULE_PATH_LEN],
    /// External audit PROC-005: the inode key of the filesystem root the
    /// walk reached (`path_truncated == 0`), which userland maps to its
    /// mount point: `path` is relative to that filesystem, so a `.ko` on a
    /// mount whose own tree reads `lib/modules/…` looked standard. Zero
    /// when the root was not reached.
    pub root_dev: u64,
    pub root_ino: u64,
    /// Lot 285: the file the kernel read (finit_module), as the judge read
    /// it: its `InodeKey`, change time, size, owner and mode, and the trust
    /// map entry's flags (`crate::module_judge::trust_flag`; 0 for none).
    /// Zero for init_module.
    pub file_dev: u64,
    pub file_ino: u64,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub file_uid: u32,
    pub file_mode: u32,
    pub trust_flags: u32,
    pub file_size: i64,
}

impl ModuleLoadRaw {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            loader_pid: 0,
            loader_uid: 0,
            loader_comm: [0u8; TASK_COMM_LEN],
            parent_comm: [0u8; TASK_COMM_LEN],
            method: 0,
            parent_is_kthread: 0,
            path_len: 0,
            path_truncated: 0,
            verdict: 0,
            _pad: [0u8; 2],
            path: [0u8; MODULE_PATH_LEN],
            root_dev: 0,
            root_ino: 0,
            file_dev: 0,
            file_ino: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
            file_uid: 0,
            file_mode: 0,
            trust_flags: 0,
            file_size: 0,
        }
    }
}

// Tappa 9 (C1) — FIM drift detection codes. The kernel-side
// observe-only LSM hooks (agent-ebpf/src/fim_watch.rs, C2) write
// one of these into `FimDriftRaw.op` when they reserve a ringbuf
// slot. Userland inflates the byte into the typed
// `wire::FimOp` enum.
//
// Discriminants are stable wire bytes — never renumber; appending
// only. Mirrors the Tappa 7 `FS_OP_*` style.
pub const FIM_OP_MODIFIED: u8 = 1;
pub const FIM_OP_CREATED: u8 = 2;
pub const FIM_OP_DELETED: u8 = 3;
pub const FIM_OP_RENAMED: u8 = 4;
pub const FIM_OP_LINKED: u8 = 5;
/// Tappa 9 (C5.2): `file_open` LSM observation. Emitted by
/// `fim_file_open_observe` on EVERY open of a watched inode
/// (read or write). Userland C5.3 cred-read rules classify
/// downstream — the BPF layer doesn't filter by access mode
/// since the WATCHED_PATHS set is already operator-curated.
pub const FIM_OP_OPENED: u8 = 6;
/// Review 86: a file capability (`security.capability`) was set on the
/// file, by any route. Built in userland from the file-open sensor's
/// `inode_post_setxattr` record; never sent by the FIM watch.
pub const FIM_OP_CAPABILITY_SET: u8 = 7;
/// Wave 2 (TST-004): a watched file's mode, owner or group changed while
/// its content did not (`chmod u+s`, `chmod o+r /etc/shadow`, `chown`).
/// The kernel reports such a setattr as [`FIM_OP_MODIFIED`]; userland
/// tells it apart from a content change against the baseline. Never sent
/// by the FIM watch.
pub const FIM_OP_ATTR_CHANGED: u8 = 8;

/// Tappa 9 (BUG-022) — max bytes of a created/renamed-in child's
/// leaf name carried inline in [`FimDriftRaw::child_name`]. A NUL
/// terminator is included, so the longest fully-represented leaf is
/// `FIM_CHILD_NAME_LEN - 1` bytes; a longer leaf sets
/// [`FIM_CHILD_TRUNCATED`]. 64 covers every real `.ko` / `.service`
/// / `pam_*.so` / cron leaf; a >63-byte leaf in a system
/// persistence directory is itself anomalous and still fires the
/// rule (via the truncated flag) even though its suffix is lost.
pub const FIM_CHILD_NAME_LEN: usize = 64;

/// [`FimDriftRaw::child_name_flags`] bit: the child leaf was longer
/// than [`FIM_CHILD_NAME_LEN`] and was truncated into the buffer.
/// Userland mirrors it into [`FimEvent::child_truncated`] so the
/// dir-rooted persistence rules (NN-L-FIM-021/023) fire on a suffix
/// they can no longer see.
pub const FIM_CHILD_TRUNCATED: u8 = 0x01;

/// [`FimDriftRaw::op_flags`] bit (external audit FIMR-004): a rename put
/// another file over this watched inode — the watched path's content was
/// replaced in one call (`rename(2)` of a prepared file over a binary, a
/// PAM module, a unit), not moved away.
pub const FIM_RENAME_REPLACED: u8 = 0x01;

/// [`FimDriftRaw::op_flags`] bit (lab PR 225): a watched inode was renamed
/// and [`FimDriftRaw::child_name`] carries its NEW leaf name, with
/// `dest_dev`/`dest_ino` naming the directory it went to. Without the bit a
/// leaf in a `Renamed` record is the name of a file renamed INTO a watched
/// directory (BUG-022). NN-L-FIM-010 matched the destination directory's
/// path instead of the file's new name, so `x → x.locked` did not fire.
pub const FIM_RENAME_DEST_LEAF: u8 = 0x02;

/// Tappa 9 (C1) — kernel↔userland record emitted by the FIM
/// observation hooks (design §5). One record per watched-inode
/// drift event. Userland's `agent/src/fim/drain.rs` (C4) decodes
/// these into the richer userland [`FimEvent`].
///
/// Layout: timestamp + (dev,ino) target + (dev,ino) dest +
/// modifier triple + op byte + pad + child-name tail + the writer's fork
/// records. **168 bytes**, 8-byte aligned (lot 344: 144 → 168). Tappa 9 polish #3 (rename dest-path resolution)
/// grew this from 56 → 72 bytes by appending `dest_dev` + `dest_ino`
/// for `Renamed` events; BUG-022 (dir child-leaf reconstruction)
/// grew it 72 → 144 by appending `child_name` + flags. All additions
/// are strict-append (Tappa 10.6 §13 Q5) and older emitters zero the
/// tail. The layout stays a strict superset of the Tappa 7
/// [`FsProtectDenialRaw`] prefix so the C4 drain decode logic
/// is still byte-symmetric on the leading 56 bytes.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct FimDriftRaw {
    pub timestamp_ns: u64,
    pub target_dev: u64,
    pub target_ino: u64,
    pub modifier_pid: u32,
    pub modifier_uid: u32,
    pub modifier_comm: [u8; TASK_COMM_LEN],
    /// One of the `FIM_OP_*` discriminants above. Inflated by
    /// userland into [`FimOp`].
    pub op: u8,
    /// External audit FIMR-004: [`FIM_RENAME_REPLACED`] when the
    /// rename put another file over the watched inode (`new_dentry`).
    pub op_flags: u8,
    pub _pad: [u8; 6],
    /// Polish #3 — rename DEST `(dev, ino)`. Populated by
    /// `fim_rename_observe` when the SOURCE inode is in
    /// WATCHED_PATHS (and the dest dentry's inode is reachable
    /// from the kernel hook args). Userland's drain then
    /// attempts to resolve `(dest_dev, dest_ino)` → path via
    /// [`crate::wire::InodeKey`]; success populates
    /// `FimEvent::dest_path` so the NN-L-FIM-010 rule (and
    /// future dest-aware rules) can match on the destination
    /// extension. Zero for non-Rename ops AND for renames
    /// where the kernel-side couldn't extract a dest inode.
    pub dest_dev: u64,
    pub dest_ino: u64,
    /// Tappa 9 (BUG-022) — leaf name of the child created in (or
    /// renamed into) a watched DIRECTORY, NUL-terminated, decoded
    /// UTF-8-lossy by userland. Populated by `fim_create_observe`
    /// (the new child dentry) and the dest arm of
    /// `fim_rename_observe`; all-zero for every other op and for a
    /// create/rename whose target directory is not itself watched.
    /// Userland reconstructs `dir + "/" + leaf` so the child-prefix
    /// rules (NN-L-FIM-007/008/009/021/023) can match — without it
    /// the event carries only the bare watched-directory path, which
    /// no child-prefix rule matches (the BUG-022 dead-rule root).
    pub child_name: [u8; FIM_CHILD_NAME_LEN],
    /// Bit flags describing `child_name`; currently only
    /// [`FIM_CHILD_TRUNCATED`]. Zero when `child_name` is empty.
    pub child_name_flags: u8,
    pub _pad2: [u8; 7],
    /// Lot 344 (the alpha's false positives): the writer's fork record when
    /// it has executed nothing since its fork (`fork_parent::
    /// unexecuted_forks`, the open sensor's since lot 340) — its forker's
    /// tgid and its own start; 0 otherwise. A writer that never executes
    /// has no exec record, and a drift judged after it exited had no
    /// lineage (`/proc` gone): userland teaches these to the lineage first.
    /// For a write seen at close, the writer's at its write.
    pub fork_ppid: u32,
    /// Lot 344: the forker's own fork record when it has executed nothing
    /// either (rsync's receiver, a fork of its generator, a fork of rsync):
    /// its forker's tgid; 0 otherwise.
    pub fork_pppid: u32,
    /// Lot 344: the writer's start (`task->start_time`) of its fork record.
    pub fork_start: u64,
    /// Lot 344: the forker's start of its own fork record.
    pub fork_parent_start: u64,
    /// Lot 344, the review of #554 (F1): for a `Modified` seen at close, the
    /// writer's start (its thread group leader's `task->start_time`,
    /// `CLOCK_MONOTONIC` ns) at its last write; lot 352 (the re-check of
    /// #561, N1): for an `Opened`, the reader's; 0 otherwise (or unread). The
    /// record leaves the kernel when the file closes, and its writer may be
    /// gone by then: userland reads `/proc/<modifier_pid>` only for the
    /// process that started then, never the next holder of the pid. An open's
    /// start is the one the chains tag its credential read or canary trip
    /// with (`FimEvent::modifier_start`).
    pub modifier_start: u64,
    /// Lot 373 (the rc7 soak: rsyslogd's last flush and
    /// `systemd-update-utmp`'s shutdown record, High at the host's
    /// shutdown): for a `Modified` seen at close, the writer's executable at
    /// its last write — the device (the kernel's form, as [`InodeKey`]'s)
    /// and inode of its `mm->exe_file` — and its cgroup v2 id
    /// (`bpf_get_current_cgroup_id`); 0 otherwise (or unread). The writer
    /// has often exited when the record is judged: its `/proc` entry and
    /// its unit's cgroup are gone, its exec may not be in the lineage yet.
    pub writer_exe_dev: u64,
    pub writer_exe_ino: u64,
    pub writer_cgroup: u64,
}

/// [`FimDriftRaw::op_flags`] bit (lot 344) of a `Modified` seen at close:
/// every write to the inode since its last record went through a file
/// opened with `O_APPEND`. Not a proof that nothing shrank (the review of
/// #554, F1): `fallocate(FALLOC_FL_COLLAPSE_RANGE)` on an `O_APPEND` file
/// removes a range through the same write check, with no setattr — see
/// [`FIM_WRITE_TRUNCATED_BY_ANOTHER`].
pub const FIM_WRITE_APPEND_ONLY: u8 = 0x04;

/// [`FimDriftRaw::op_flags`] bit (lot 344) of a `Modified` seen at close:
/// every write to the inode since its last record the marker saw was by the
/// record's process (one process: its pid and its start — the marker is
/// last-writer-wins) running one image (lot 373, the review of #580, F3: its
/// `mm->exe_file`'s device and inode, read at each write — a write before an
/// exec is another writer's; an image not read clears it). Not exact (the review of #554, F3): the marker's
/// update is not atomic, so a write racing another can be lost from it; a
/// record read smaller is exempt only with [`FIM_WRITE_TRUNCATED_BY_ANOTHER`].
pub const FIM_WRITE_ONE_WRITER: u8 = 0x08;

/// Lot 373 (the review of #580, F3): a writer of a watched inode as the FIM
/// marker keeps it at each write — its pid, its start, and its image's
/// device (the kernel's form) and inode (`mm->exe_file`; 0: not read).
pub type FimWriter = (u32, u64, u64, u64);

/// Lot 373 (the review of #580, F3): [`FIM_WRITE_ONE_WRITER`] may stay set
/// at a write by `now`, the marker holding `prev`'s write (`None`: none
/// pending) — `now`'s image is known, and `prev`, when there is one, is the
/// same process (pid and start) running the same image. An exec keeps the
/// pid and the start: a rewrite made before it, through a descriptor the
/// new image inherits, is not the new image's write. Shared by the eBPF
/// marker and its tests.
#[inline(always)]
pub fn fim_one_writer_keeps(prev: Option<FimWriter>, now: FimWriter) -> bool {
    if now.3 == 0 {
        return false;
    }
    match prev {
        None => true,
        Some(p) => p.0 == now.0 && p.1 == now.1 && p.2 == now.2 && p.3 == now.3,
    }
}

/// [`FimDriftRaw::op_flags`] bit (the review of #554, F1) of a `Modified`
/// seen at close: while the record's writes were pending, ANOTHER process
/// (another tgid, or the same pid at another start) changed the file's size
/// by a setattr (`truncate`, `ftruncate`, an `O_TRUNC` open: `logrotate`'s
/// `copytruncate`) — a size the drain reads smaller than before is that
/// truncation's, recorded on its own ([`FIM_SETATTR_SIZE`]) with its own
/// writer.
pub const FIM_WRITE_TRUNCATED_BY_ANOTHER: u8 = 0x10;

/// [`FimDriftRaw::op_flags`] bit (the review of #554, F1) of a `Modified`
/// sent by `inode_setattr`: the setattr changes the size (`ATTR_SIZE`).
pub const FIM_SETATTR_SIZE: u8 = 0x20;

/// [`FimDriftRaw::op_flags`] bit (lot 376, the review of #583, F1) — USERLAND
/// ONLY: the kernel never sets it, and the FIM drain clears it from every
/// record it decodes. The drain's check of the file now at a watched path
/// whose watched file was renamed away (its content kept under another
/// name) and another file put there, by the renamer — not a rename over it
/// ([`FIM_RENAME_REPLACED`]), not a write or truncation in place.
pub const FIM_RENAMED_AWAY: u8 = 0x40;

impl FimDriftRaw {
    pub const fn zeroed() -> Self {
        Self {
            timestamp_ns: 0,
            target_dev: 0,
            target_ino: 0,
            modifier_pid: 0,
            modifier_uid: 0,
            modifier_comm: [0u8; TASK_COMM_LEN],
            op: 0,
            op_flags: 0,
            _pad: [0u8; 6],
            dest_dev: 0,
            dest_ino: 0,
            child_name: [0u8; FIM_CHILD_NAME_LEN],
            child_name_flags: 0,
            _pad2: [0u8; 7],
            fork_ppid: 0,
            fork_pppid: 0,
            fork_start: 0,
            fork_parent_start: 0,
            modifier_start: 0,
            writer_exe_dev: 0,
            writer_exe_ino: 0,
            writer_cgroup: 0,
        }
    }
}

/// Lot 352 (pre-alpha Phase 4, NN-L-FIM-002): the record `fim_link_observe`
/// sends for a hard link made to a WATCHED file — its [`FimDriftRaw`]
/// (`op` `FIM_OP_LINKED`, the watched source's `(dev, ino)`), then the NEW
/// link's path as the kernel's dentries name it: the walk up from the new
/// dentry, the leaf first, in the open sensor's slot layout
/// ([`open_sensor::OPEN_PATH_SLOTS`] names of
/// [`open_sensor::OPEN_PATH_SLOT_LEN`] bytes), and the filesystem root it
/// reached, which userland maps to its mount point. The drift record alone
/// named only the source (`/usr/bin/passwd`): the link's directory is
/// rarely watched (`/var/tmp`), so NN-L-FIM-002 never saw where the link
/// went. Sent on the FIM ring beside the drift records, told apart by its
/// size. 736 bytes, 8-aligned (lot 373: the drift record grew by 24).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "std", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct FimLinkRaw {
    pub drift: FimDriftRaw,
    /// The top of the walk (a filesystem root), `(0, 0)` when the walk
    /// stopped before it (`path_truncated`).
    pub root_dev: u64,
    pub root_ino: u64,
    /// Names written in `path`.
    pub path_n: u16,
    /// The walk ended before a filesystem root.
    pub path_truncated: u8,
    pub _pad: [u8; 5],
    pub path: [u8; open_sensor::OPEN_PATH_SLOTS * open_sensor::OPEN_PATH_SLOT_LEN],
}

/// R14a (plan §3.1, §3.3): the value of a `PROTECTED_PIDS` entry — the
/// roles of a pid the agent registered, read by the deny hooks
/// (`agent-ebpf`'s `task_kill`, `ptrace_check`, `inode_protect`,
/// `bpf_defense`, `fim_watch`, `execq`) and written by the agent, the
/// watchdog (`antitamper-bpf`) and the worker supervisor.
///
/// - [`PROTECTED`]: the pid is defended — a signal, a ptrace from a caller
///   that is not [`EXEMPT`] is refused.
/// - [`EXEMPT`]: the pid is trusted as a caller — the deny hooks let it
///   open the keys and the protected paths, signal or trace a protected
///   pid, use the agent's BPF objects. An exempt pid is protected too.
///
/// The agent's core and the watchdog are both ([`AGENT`]); a worker is
/// protected and NOT exempt ([`WORKER`]): the hooks deny it the keys and
/// the protected paths, as they deny any other process.
///
/// The map's ABI is unchanged (`HashMap<u32, u8>`, the same name, pin and
/// size): before R14a every entry held `1` and meant both roles; `1` is
/// [`EXEMPT`]'s bit, so an entry an earlier agent or watchdog wrote still
/// means both under these hooks. These values are this repository's ABI
/// between the eBPF object and userland, not a kernel uapi:
/// `xtask/tests/pid_roles.rs` checks that every lookup of the map in the
/// eBPF sources goes through [`is_protected`] or [`is_exempt`].
pub mod pid_role {
    /// Trusted as a caller (and therefore protected); the only value
    /// written before R14a.
    pub const EXEMPT: u8 = 0x01;
    /// Defended as a target.
    pub const PROTECTED: u8 = 0x02;
    /// The agent's core and the watchdog.
    pub const AGENT: u8 = PROTECTED | EXEMPT;
    /// A worker of the agent (R14a): defended, never trusted.
    pub const WORKER: u8 = PROTECTED;

    /// The pid whose entry holds `role` is defended as a target.
    #[inline(always)]
    pub const fn is_protected(role: u8) -> bool {
        role & (PROTECTED | EXEMPT) != 0
    }

    /// The pid whose entry holds `role` is trusted as a caller.
    #[inline(always)]
    pub const fn is_exempt(role: u8) -> bool {
        role & EXEMPT != 0
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_worker_is_protected_and_never_exempt() {
            assert!(is_protected(WORKER));
            assert!(!is_exempt(WORKER));
            assert!(is_protected(AGENT) && is_exempt(AGENT));
            // what every entry held before R14a keeps both roles
            assert!(is_protected(1) && is_exempt(1));
            // no entry, no role
            assert!(!is_protected(0) && !is_exempt(0));
            // an unknown bit grants nothing
            assert!(!is_protected(0x80) && !is_exempt(0x80));
            assert_eq!(WORKER & EXEMPT, 0);
        }
    }
}

/// Tappa 10.9 step 0 — sensor-feasibility probe records.
/// Lab PR 219 — the exploit post-condition guard's record.
pub mod epg;
pub mod exe;
/// Lab PR 226 (EXPERIMENTAL): synchronous exec policies and the exec
/// environment / executable mapping checks.
pub mod execpol;
/// Lab PR 223 (EXPERIMENTAL): exec quarantine at first sight.
pub mod execq;
pub mod open_sensor;
pub mod sensor_probe;

/// Decode a fixed-size, possibly NUL-terminated byte buffer into a
/// borrowed `&str`, stopping at the first NUL or at the end of the
/// buffer. Invalid UTF-8 is replaced lossily by the caller.
#[cfg(feature = "std")]
pub fn cstr_lossy(buf: &[u8]) -> alloc::borrow::Cow<'_, str> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    alloc::string::String::from_utf8_lossy(&buf[..end])
}

#[cfg(test)]
mod tests {
    /// Named test (lot 2.4d; rev674 P2-A, the root cause): our binaries'
    /// role is given only to the inode generation registered with it — a
    /// number freed and handed to a new file (another generation) takes
    /// none; where no generation was registered (its file system gives
    /// none), or the kernel cannot read the field (its offset unresolved),
    /// the entry is the `(dev, ino)` one it was. A role past `u8` is none.
    #[test]
    fn our_binaries_role_is_their_inode_generation_s_only() {
        use super::OwnExeEntry;
        let e = OwnExeEntry {
            role: 2,
            i_generation: 7,
            generation_known: 1,
            _pad: 0,
        };
        assert_eq!(e.role_for(Some(7)), 2);
        assert_eq!(e.role_for(Some(8)), 0);
        assert_eq!(e.role_for(None), 2);
        let unknown = OwnExeEntry {
            generation_known: 0,
            ..e
        };
        assert_eq!(unknown.role_for(Some(8)), 2);
        assert_eq!(OwnExeEntry { role: 258, ..e }.role_for(Some(7)), 0);
        assert_eq!(core::mem::size_of::<OwnExeEntry>(), 16);
    }

    /// The review of #582 (F4, F6): the mark `role_exit` writes for a
    /// holder's exit — vacated always, inside a window or not; the two bits
    /// apart, neither ever a slot's value.
    #[test]
    fn an_exit_s_mark_says_vacated_and_whether_inside_a_window() {
        use super::{ROLE_MARK_IN_WINDOW, ROLE_MARK_VACATED, ROLE_VACATED, role_exit_mark};
        assert_eq!(role_exit_mark(false), ROLE_MARK_VACATED);
        assert_eq!(
            role_exit_mark(true),
            ROLE_MARK_VACATED | ROLE_MARK_IN_WINDOW
        );
        assert_eq!(ROLE_MARK_VACATED & ROLE_MARK_IN_WINDOW, 0);
        assert_ne!(role_exit_mark(true), ROLE_VACATED);
    }

    /// Lot 374: a cgroup's name as the eBPF programs compare it — the
    /// bytes of the kernel's string read (at most 31 and a NUL) in
    /// little-endian words; slot 0 the watchdog's unit, slot 1 the agent's.
    #[test]
    fn a_role_unit_s_name_is_compared_as_the_kernel_s_string_read_gives_it() {
        use super::{AGENT_UNIT, OUR_SLICE, WATCHDOG_UNIT, kn_name_words, role_unit_words};
        let words = |w: [u64; 4]| {
            let mut b = [0u8; 32];
            for (i, x) in w.iter().enumerate() {
                b[i * 8..i * 8 + 8].copy_from_slice(&x.to_le_bytes());
            }
            b
        };
        let b = words(kn_name_words(OUR_SLICE));
        assert_eq!(&b[..OUR_SLICE.len()], OUR_SLICE.as_bytes());
        assert!(b[OUR_SLICE.len()..].iter().all(|x| *x == 0));
        assert_eq!(
            role_unit_words(0),
            kn_name_words("northnarrow-watchdog.service")
        );
        assert_eq!(
            role_unit_words(1),
            kn_name_words("northnarrow-agent.service")
        );
        assert_ne!(role_unit_words(0), role_unit_words(1));
        // a name that only starts with ours is not ours: ours end before 31
        // bytes, where the kernel's read of a longer one does not
        for n in [OUR_SLICE, AGENT_UNIT, WATCHDOG_UNIT] {
            assert!(n.len() < 31, "{n}");
            assert_ne!(kn_name_words(&alloc::format!("{n}x")), kn_name_words(n));
        }
        assert_ne!(
            kn_name_words("northnarrow-agent.servic"),
            role_unit_words(1)
        );
    }
    /// Named test (the review of #555, F5): the exec sensor's argv read —
    /// a block of exactly `ARGV_LEN` bytes is read as `ARGV_LEN - 1` and
    /// marked cut. On 61e15d9a the mark was set only past `ARGV_LEN`, and
    /// a block ending in an empty argument (`…\0\0`) lost that argument
    /// unmarked.
    #[test]
    fn an_argv_block_the_sensor_cannot_read_whole_is_marked_cut() {
        use super::{ARGV_LEN, argv_read};
        assert_eq!(argv_read(0), (0, false));
        assert_eq!(argv_read(1), (1, false));
        assert_eq!(argv_read(ARGV_LEN - 1), (ARGV_LEN - 1, false));
        assert_eq!(argv_read(ARGV_LEN), (ARGV_LEN - 1, true));
        assert_eq!(argv_read(ARGV_LEN + 1), (ARGV_LEN - 1, true));
        assert_eq!(argv_read(usize::MAX), (ARGV_LEN - 1, true));
    }
    use super::*;

    /// External audit EBPF-001: PID 1 may signal a protected process only
    /// with a live grant of this boot, for a stop signal, before expiry.
    #[test]
    fn a_kill_grant_is_bounded_by_session_signal_and_time() {
        let g = KillGrant {
            nonce: 0xABCD,
            sig_mask: KillGrant::STOP_SIGNALS,
            expires_ns: 1_000,
        };
        assert!(g.allows(15, 999, 0xABCD), "SIGTERM inside the window");
        assert!(g.allows(9, 0, 0xABCD), "SIGKILL inside the window");
        assert!(g.allows(18, 0, 0xABCD), "SIGCONT inside the window");
        assert!(!g.allows(15, 1_000, 0xABCD), "expired");
        assert!(!g.allows(15, 0, 0x1234), "another boot's session");
        assert!(!g.allows(19, 0, 0xABCD), "SIGSTOP is not a stop signal");
        assert!(!g.allows(2, 0, 0xABCD), "SIGINT is not a stop signal");
        assert!(!g.allows(0, 0, 0xABCD) && !g.allows(32, 0, 0xABCD) && !g.allows(-1, 0, 0xABCD));
        assert!(
            !KillGrant::default().allows(15, 0, 0),
            "the zeroed slot grants nothing"
        );
    }
    /// Lot 293 (external bug hunt BUG14): what the `file_send_sigiotask`
    /// hook judges — the plain SIGIO arrives as 0 and is SIGIO; inside a
    /// window the grant lets through its stop signals only, so the plain
    /// SIGIO, SIGURG and a real-time `F_SETSIG` signal stay refused there.
    #[test]
    fn a_sigio_delivery_is_judged_as_the_signal_it_delivers() {
        assert_eq!(sigio_signal(0), SIGIO);
        assert_eq!(SIGIO, 29);
        for s in [9, 15, 23, 29, 34, 64] {
            assert_eq!(sigio_signal(s), s);
        }
        let g = KillGrant {
            nonce: 7,
            sig_mask: KillGrant::STOP_SIGNALS,
            expires_ns: 1_000,
        };
        let let_through = |sig: i32| g.allows(sigio_signal(sig), 10, 7);
        assert!(let_through(9) && let_through(15) && let_through(18));
        for refused in [0, SIGIO, 23, 2, 19, 34] {
            assert!(!let_through(refused), "{refused} let through in a window");
        }
        // outside the window nothing passes
        assert!(!g.allows(sigio_signal(9), 1_000, 7));
    }

    /// External audit ATP-003: the window is bounded by its session and
    /// its deadline in the kernel itself.
    #[test]
    fn fs_grant_inactive_after_expiry_or_other_session() {
        let g = FsGrant {
            nonce: 0xABCD,
            _pad: 0,
            expires_ns: 1_000,
        };
        assert!(g.active(999, 0xABCD), "inside the window");
        assert!(!g.active(1_000, 0xABCD), "expired");
        assert!(!g.active(0, 0x1234), "another boot's session");
        assert!(
            !FsGrant::default().active(0, 0),
            "the zeroed slot grants nothing"
        );
        assert_eq!(core::mem::size_of::<FsGrant>(), 16);
    }

    /// Lot 2.1 (S2 scaffold): a v2 grant is FsGrant's test plus a grant
    /// number, in a slot of its own size. Lot 2.2: the layout the design
    /// hands it — a 64-bit number, a boot-time deadline, the agent's
    /// heartbeat.
    /// Lot 2.2: a session nonce no literal names (CodeQL
    /// `rust/hard-coded-cryptographic-value`, as lot 379's `test_nonce`).
    fn test_nonce() -> u32 {
        let pid = std::process::id();
        pid.rotate_left(7) ^ pid
    }

    fn grant(nonce: u32, generation: u64, expires: u64, beat: u64) -> FsGrantV2 {
        FsGrantV2 {
            nonce,
            root_tgid: 4242,
            generation,
            expires_boot_ns: expires,
            root_start_ticks: 77,
            heartbeat_boot_ns: beat,
            // the fix round of #654: a whole grant (0 is a pending one)
            first_grant_boot_ns: 1,
        }
    }

    #[test]
    fn fs_grant_v2_is_bound_to_its_session_deadline_and_number() {
        let n = test_nonce();
        let g = grant(n, 3, 1_000, 0);
        assert!(g.active(999, n));
        assert!(!g.active(1_000, n), "expired");
        assert!(!g.active(0, n.wrapping_add(1)), "another boot's session");
        assert!(
            !FsGrantV2 { generation: 0, ..g }.active(0, n),
            "no grant number"
        );
        assert!(!FsGrantV2::default().active(0, 0));
        // lot 2.2: a number past 32 bits is a number
        assert!(grant(n, 1 << 40, 1_000, 0).active(10, n));
        assert_eq!(core::mem::size_of::<FsGrantV2>(), 48);
        assert_eq!(core::mem::align_of::<FsGrantV2>(), 8);
        assert_eq!(core::mem::size_of::<TreeMember>(), 24);
        assert_ne!(FS_GRANT_V2_MAP_NAME, "FS_GRANT");
    }

    /// Lot 2.2: the agent-absent grace — a window lifts nothing once its
    /// agent's heartbeat is 60 s old, or from the future (a slot written by
    /// hand), whatever its deadline.
    #[test]
    fn a_v2_window_closes_itself_without_its_agent() {
        let n = test_nonce();
        let far = 10 * WINDOW_MAX_NS;
        let g = grant(n, 1, far, 5_000);
        assert!(g.active(5_000, n));
        assert!(g.active(5_000 + WINDOW_AGENT_GRACE_NS - 1, n));
        assert!(!g.active(5_000 + WINDOW_AGENT_GRACE_NS, n), "headless");
        assert!(!g.active(4_999, n), "a heartbeat from the future");
        assert_eq!(WINDOW_AGENT_GRACE_NS, 60_000_000_000);
    }

    /// Named test (lot 2.4b): a staged successor is the role's only for its
    /// own inode generation (an inode number handed out again is another
    /// file), only while the window slot holds the generation it was named
    /// in (a closed window, 0, or a later one voids it), and never with the
    /// generation unreadable.
    #[test]
    fn a_successor_is_void_for_a_reused_inode_or_a_closed_window() {
        let e = SuccessorEntry {
            role: 2,
            i_generation: 0xdead_beef,
            window_generation: 7,
        };
        assert_eq!(e.role_for(Some(0xdead_beef), 7), 2);
        assert_eq!(e.role_for(Some(0xdead_bef0), 7), 0, "a reused inode number");
        assert_eq!(e.role_for(None, 7), 0, "the generation cannot be read");
        assert_eq!(e.role_for(Some(0xdead_beef), 0), 0, "the window closed");
        assert_eq!(e.role_for(Some(0xdead_beef), 8), 0, "another window");
        let unnamed = SuccessorEntry {
            window_generation: 0,
            ..e
        };
        assert_eq!(unnamed.role_for(Some(0xdead_beef), 0), 0, "no window named");
        let wide = SuccessorEntry { role: 256, ..e };
        assert_eq!(wide.role_for(Some(0xdead_beef), 7), 0, "no such role");
        assert_eq!(core::mem::size_of::<SuccessorEntry>(), 16);
    }

    /// Named test (lot 2.4b, the fix round's lab: HPR and a refused stop
    /// ended ROLLBACK INCOMPLETE on 6.8 and 5.14): the F2 refusals hold for
    /// the staged successor's own inode only. The rollback removed the
    /// staged binaries, ext4 handed their inode numbers to its next copies
    /// (`nn-admin.nn-rollback`, `northnarrow-scan.nn-rollback`), and the
    /// entry, keyed by number, refused their write-open to the installer.
    /// Another generation is another file; an unread one stays refused.
    #[test]
    fn a_successor_s_protection_ends_with_its_inode() {
        let e = SuccessorEntry {
            role: 2,
            i_generation: 0x1234_5678,
            window_generation: 3,
        };
        assert!(e.holds(Some(0x1234_5678)), "the staged binary itself");
        assert!(
            !e.holds(Some(0x1234_5679)),
            "its number handed to a new file"
        );
        assert!(!e.holds(Some(0)), "a new file of generation 0");
        assert!(e.holds(None), "unread: refused, as before");
        // the window's state is the role's test, not the protection's
        let closed = SuccessorEntry {
            window_generation: 0,
            ..e
        };
        assert!(closed.holds(Some(0x1234_5678)));
    }

    /// Lot 2.2: a renewal moves the deadline later only, never past
    /// 600 s from the first grant.
    #[test]
    fn a_renewal_never_passes_the_maximum_window() {
        let n = test_nonce();
        let g = FsGrantV2 {
            first_grant_boot_ns: 1_000,
            ..grant(n, 1, 1_000 + 100, 0)
        };
        assert_eq!(g.renewed_deadline(2_000), 2_000);
        assert_eq!(g.renewed_deadline(u64::MAX), 1_000 + WINDOW_MAX_NS);
        assert_eq!(g.renewed_deadline(10), 1_100, "never earlier");
        assert_eq!(WINDOW_MAX_NS, 600_000_000_000);
    }

    /// Lot 2.1: the window lifts for a member of this grant, the same
    /// process, no io_uring worker, while it is open — and for no one else.
    #[test]
    fn a_v2_window_lifts_only_for_its_members() {
        let n = test_nonce();
        let g = grant(n, 2, 1_000, 0);
        let m = TreeMember {
            start_ticks: 600,
            generation: 2,
            flags: 0,
            _pad: 0,
        };
        assert!(g.lifts_for(Some(&m), 600, false, 10, n));
        // the fix round of #654 (decision 4): a pending grant lifts for no
        // one, its members' included, while it is in force
        let pending = FsGrantV2 {
            first_grant_boot_ns: 0,
            ..g
        };
        assert!(pending.pending() && !g.pending());
        assert!(!pending.lifts_for(Some(&m), 600, false, 10, n));
        assert!(pending.active(10, n), "in force all the same");
        assert!(!g.lifts_for(None, 600, false, 10, n), "no entry");
        assert!(!g.lifts_for(Some(&m), 601, false, 10, n), "a reused tgid");
        assert!(
            !g.lifts_for(Some(&m), 600, true, 10, n),
            "an io_uring worker"
        );
        let old = TreeMember { generation: 1, ..m };
        assert!(
            !g.lifts_for(Some(&old), 600, false, 10, n),
            "an earlier window's"
        );
        // lot 2.2: the generation compares all 64 bits
        let wrapped = TreeMember {
            generation: 2 + (1 << 32),
            ..m
        };
        assert!(
            !g.lifts_for(Some(&wrapped), 600, false, 10, n),
            "a generation equal in its low half only"
        );
        assert!(!g.lifts_for(Some(&m), 600, false, 1_000, n), "expired");
        assert!(
            !g.lifts_for(Some(&m), 600, false, 10, n.wrapping_add(1)),
            "another session"
        );
    }

    /// Lot 2.2: a lease lets through one action on one link, once, in its
    /// window's generation, before its deadline, while the window is open.
    #[test]
    fn a_lease_is_single_use_and_bound() {
        let n = test_nonce();
        let g = grant(n, 4, 1_000_000, 0);
        let dir = InodeKey { dev: 8, ino: 99 };
        let l = WindowLease {
            generation: 4,
            dir,
            name_hash: pin_name_hash(b"northnarrow-agent.service"),
            expires_boot_ns: 500,
            member_tgid: 42,
            action: LEASE_REMOVE,
            used: 0,
            _pad: 0,
        };
        let h = l.name_hash;
        assert!(l.usable_for(&g, dir, h, LEASE_REMOVE, 10, n));
        assert!(
            !WindowLease { used: 1, ..l }.usable_for(&g, dir, h, LEASE_REMOVE, 10, n),
            "used"
        );
        assert!(
            !l.usable_for(&g, dir, h, LEASE_CREATE, 10, n),
            "another action"
        );
        assert!(
            !l.usable_for(&g, dir, h ^ 1, LEASE_REMOVE, 10, n),
            "another link"
        );
        let other = InodeKey { dev: 8, ino: 100 };
        assert!(
            !l.usable_for(&g, other, h, LEASE_REMOVE, 10, n),
            "another directory"
        );
        assert!(!l.usable_for(&g, dir, h, LEASE_REMOVE, 500, n), "expired");
        assert!(
            !WindowLease { generation: 3, ..l }.usable_for(&g, dir, h, LEASE_REMOVE, 10, n),
            "an earlier window's"
        );
        assert!(
            !WindowLease { generation: 0, ..l }.usable_for(
                &FsGrantV2 { generation: 0, ..g },
                dir,
                h,
                LEASE_REMOVE,
                10,
                n
            ),
            "no window"
        );
        assert!(
            !WindowLease { action: 3, ..l }.usable_for(&g, dir, h, 3, 10, n),
            "no such action"
        );
        assert!(
            !l.usable_for(&g, dir, h, LEASE_REMOVE, 10, n.wrapping_add(1)),
            "another session"
        );
        assert_eq!(core::mem::size_of::<WindowLease>(), 56);
        const { assert!(WINDOW_LEASES_MAX >= 2 && WINDOW_LEASES_MAX <= 16) };
        const { assert!(WINDOW_LEASE_TTL_NS <= 10_000_000_000) };
    }

    /// Lot 2.2: the window ring's record — its kinds named once each, its
    /// size fixed, the ring a power of two.
    #[test]
    fn the_window_records_are_named_and_sized() {
        for (i, (k, name)) in WINDOW_EVENT_KINDS.iter().enumerate() {
            assert_eq!(usize::from(*k), i + 1, "{name}");
            assert_eq!(window_event_kind_name(*k), Some(*name));
        }
        assert_eq!(window_event_kind_name(0), None);
        // the first number past the kinds (lot 2.8g's third re-check named
        // 10, `member_refused`)
        assert_eq!(
            window_event_kind_name(WINDOW_EVENT_KINDS.len() as u8 + 1),
            None
        );
        assert_eq!(
            window_event_kind_name(WINDOW_EVENT_MEMBER_REFUSED),
            Some("member_refused")
        );
        assert_eq!(core::mem::size_of::<WindowEventRaw>(), 56);
        // lot 2.8h: the refusal's device took four bytes of the padding —
        // the size and every older field's place unchanged
        assert_eq!(core::mem::offset_of!(WindowEventRaw, operation), 50);
        assert_eq!(core::mem::offset_of!(WindowEventRaw, target_dev), 52);
        assert!(WINDOW_EVENTS_RING_BYTES.is_power_of_two());
        assert_ne!(WINDOW_EVENTS_MAP_NAME, "FS_PROTECT_EVENTS");
    }

    /// Lot 2.1: the start in ticks is procfs's division of the boot-time
    /// start.
    #[test]
    fn start_ticks_divide_as_procfs() {
        assert_eq!(NS_PER_USER_TICK, 10_000_000);
        assert_eq!(start_ticks(0), 0);
        assert_eq!(start_ticks(9_999_999), 0);
        assert_eq!(start_ticks(10_000_000), 1);
        assert_eq!(start_ticks(123_456_789_012), 12_345);
    }

    /// Lot 2.1: the inode's second word — its two bits apart, each read
    /// alone; and room left in no `PROTECTED_INODES` bit.
    #[test]
    fn the_second_inode_word_reads_each_bit_alone() {
        assert_eq!(INODE_EXT_NO_RENAME & INODE_EXT_WINDOW_KEPT, 0);
        assert!(ancestor_rename_refused(INODE_EXT_NO_RENAME));
        assert!(!ancestor_rename_refused(INODE_EXT_WINDOW_KEPT));
        assert!(!ancestor_rename_refused(0));
        assert!(window_keeps(INODE_EXT_WINDOW_KEPT));
        assert!(window_keeps(INODE_EXT_WINDOW_KEPT | INODE_EXT_NO_RENAME));
        assert!(!window_keeps(INODE_EXT_NO_RENAME));
        assert_eq!(
            FS_PROTECT_LIMIT_DIR, 0x80,
            "PROTECTED_INODES' last bit is taken"
        );
    }

    /// Lot 2.1: the kernel-read classes — one bit each, all of them in
    /// `ALL`, found by name, every lockdown name a lockdown enumerator.
    #[test]
    fn the_kernel_read_classes_are_one_bit_each() {
        let mut seen = 0u32;
        for (name, bit) in KERNEL_READ_CLASSES {
            assert_eq!(bit.count_ones(), 1, "{name}");
            assert_eq!(seen & bit, 0, "{name}");
            seen |= bit;
            assert_eq!(kernel_read_class(name), Some(bit));
        }
        assert_eq!(seen, KERNEL_READ_ALL);
        // every lockdown question is a class's; every class but the block
        // device's has one
        for (reason, bit) in KERNEL_READ_LOCKDOWN {
            assert!(reason.starts_with("LOCKDOWN_"), "{reason}");
            assert_eq!(bit.count_ones(), 1, "{reason}");
            assert_ne!(bit & KERNEL_READ_ALL, 0, "{reason}");
        }
        for (name, bit) in KERNEL_READ_CLASSES {
            let asked = KERNEL_READ_LOCKDOWN.iter().any(|(_, b)| *b == bit);
            assert_eq!(asked, bit != KERNEL_READ_BLOCK_DEVICE, "{name}");
        }
        assert_eq!(kernel_read_class("kcore"), None);
        assert_eq!(kernel_read_class(""), None);
    }

    /// Lot 2.2: the perf hook refuses a uprobe PMU event and CPU-wide
    /// sampling of user registers or stacks, nothing else; the
    /// configuration's slots follow the lockdown list.
    #[test]
    fn the_perf_refusals_are_the_uprobe_pmu_and_user_sampling() {
        const REGS_USER: u64 = 1 << 12;
        const STACK_USER: u64 = 1 << 13;
        const CALLCHAIN: u64 = 1 << 5;
        assert_eq!(perf_refusal(9, 0, 0, 9), PERF_REFUSED_UPROBE_PMU);
        assert_eq!(perf_refusal(9, 0, 0, 0), 0, "no uprobe PMU on this kernel");
        assert_eq!(
            perf_refusal(0, STACK_USER, 1, 9),
            PERF_REFUSED_USER_SAMPLING
        );
        assert_eq!(perf_refusal(0, REGS_USER, 1, 9), PERF_REFUSED_USER_SAMPLING);
        assert_eq!(
            perf_refusal(0, STACK_USER, 0, 9),
            0,
            "per-task: the ptrace check's"
        );
        assert_eq!(perf_refusal(0, CALLCHAIN, 1, 9), 0, "kernel call chains");
        assert_eq!(perf_refusal(1, 0, 2, 9), 0);
        assert_eq!(KREAD_SLOT_REASONS + 5, KREAD_SLOT_UPROBE_PMU);
        assert_eq!(KERNEL_READ_CONF_SLOTS, 7);
        assert_ne!(PERF_REFUSED_UPROBE_PMU, PERF_REFUSED_USER_SAMPLING);
    }

    /// Lot 2.1: the reserved codes follow the last one emitted, in order,
    /// once each, under names of their own.
    #[test]
    fn the_s2_codes_are_reserved_after_the_last() {
        for (i, (code, name, lot)) in S2_RESERVED_FS_OPS.iter().enumerate() {
            assert_eq!(
                usize::from(*code),
                usize::from(FS_OP_SYSRQ_WINDOW) + 1 + i,
                "{name}"
            );
            assert!(
                *lot == "2.2" || *lot == "2.3" || *lot == "2.8e" || *lot == "2.8g",
                "{name}"
            );
            // lot 2.2's, lot 2.3a's, lot 2.8e's and lot 2.8g's codes are
            // emitted (named, classed)
            assert!(*code <= FS_OP_LAST, "{name}");
            assert_eq!(
                S2_RESERVED_FS_OPS
                    .iter()
                    .filter(|(_, n, _)| n == name)
                    .count(),
                1,
                "{name}"
            );
        }
        // the last code emitted is lot 2.8g's (its second re-check, P1-B: a
        // member's move into the frozen code refused)
        assert_eq!(FS_OP_LAST, FS_OP_FREEZE_MOVE);
        // the review of #685: the freeze's mount refusal is decisive (never
        // minor), its refusal through a handle an impairment (minor: its
        // flood never takes a decisive record's room); neither a sole trace
        assert!(!is_minor_denial(FS_OP_FREEZE_MOUNT));
        assert!(is_minor_denial(FS_OP_FREEZE_HANDLE));
        // its re-check (N5, N2): a second view of `/`, a mapping not
        // followed — impairments
        assert!(is_minor_denial(FS_OP_FREEZE_HOLD));
        assert!(is_minor_denial(FS_OP_SHARED_MAP_UNFOLLOWED));
        // lot 2.8g's second re-check (P1-B): the member's move refused — an
        // impairment
        assert!(is_minor_denial(FS_OP_FREEZE_MOVE));
        for c in [
            FS_OP_FREEZE_MOUNT,
            FS_OP_FREEZE_HANDLE,
            FS_OP_FREEZE_HOLD,
            FS_OP_SHARED_MAP_UNFOLLOWED,
            FS_OP_FREEZE_MOVE,
        ] {
            assert!(!is_sole_trace(c), "{c}");
        }
        // lot 2.3a: what refuses nothing, and the read under the option, are
        // minor; the refusals that move or write the agent's files are not
        for c in [
            FS_OP_FATAL_SIGNAL,
            FS_OP_BDEV_READ,
            FS_OP_BDEV_WRITE_NOTED,
            FS_OP_BDEV_PASSTHROUGH_NOTED,
        ] {
            assert!(is_minor_denial(c) && !is_sole_trace(c), "{c}");
        }
        for c in [
            FS_OP_ANCESTOR_RENAME,
            FS_OP_BDEV_WRITE,
            FS_OP_FD_RECEIVE,
            FS_OP_BDEV_PASSTHROUGH,
        ] {
            assert!(!is_minor_denial(c) && !is_sole_trace(c), "{c}");
        }
        // the review of #647: the records of a block device's raw write or
        // command let through are let through; the refused ones are not
        for c in [
            FS_OP_FATAL_SIGNAL,
            FS_OP_BDEV_WRITE_NOTED,
            FS_OP_BDEV_PASSTHROUGH_NOTED,
        ] {
            assert!(is_let_through(c), "{c}");
        }
        for c in [
            FS_OP_BDEV_WRITE,
            FS_OP_BDEV_READ,
            FS_OP_BDEV_PASSTHROUGH,
            FS_OP_ANCESTOR_RENAME,
            FS_OP_FD_RECEIVE,
        ] {
            assert!(!is_let_through(c), "{c}");
        }
    }

    /// Lot 2.1: the window's byte is the first of the old padding — the
    /// record's size and every other field's place unchanged.
    #[test]
    fn the_denial_window_byte_takes_the_padding() {
        let r = FsProtectDenialRaw::zeroed();
        assert_eq!(r.window, DENIAL_WINDOW_NONE);
        assert_eq!(core::mem::offset_of!(FsProtectDenialRaw, operation), 48);
        assert_eq!(core::mem::offset_of!(FsProtectDenialRaw, window), 49);
        assert_eq!(core::mem::size_of::<FsProtectDenialRaw>(), 56);
        assert_ne!(DENIAL_WINDOW_OUTSIDER, DENIAL_WINDOW_KEPT);
    }

    /// Lot 2.2: the context classes — distinct, named once each; the
    /// window never softens an outsider's, a kept or an eviction record,
    /// and softens nothing else by this test.
    #[test]
    fn the_window_classes_are_distinct_and_never_soften_an_outsider() {
        for (i, (c, name)) in DENIAL_WINDOW_CLASSES.iter().enumerate() {
            assert_eq!(usize::from(*c), i, "{name}");
        }
        assert!(window_class_never_softened(DENIAL_WINDOW_OUTSIDER));
        assert!(window_class_never_softened(DENIAL_WINDOW_KEPT));
        assert!(window_class_never_softened(DENIAL_WINDOW_EXEC_EVICTED));
        assert!(!window_class_never_softened(DENIAL_WINDOW_NONE));
        assert!(!window_class_never_softened(DENIAL_WINDOW_IN_TREE));
        assert!(!window_class_never_softened(DENIAL_WINDOW_PID1_LEASE));
        assert!(!window_class_never_softened(6));
    }
    use core::mem::{align_of, size_of};

    #[test]
    fn process_spawn_raw_layout_is_stable() {
        // Existing prefix: 4 u32 + 16 + 256 + u64 = 296 (offset of the
        // T10.6 APPEND). Appended: parent_comm 16 + parent_start_ns 8 +
        // argv 512 + argv_len 2 + _pad 6 = 544. Total 840, align 8.
        // The trailing _pad keeps the Pod free of implicit padding.
        // Tappa 10.9 step 2 appended `exe` (552) at 840: 1,392; POS-003
        // `start_ns` at 1,392: 1,400. Lab PR 224 appended `stdio` and
        // `parent_stdio` (24 each) at 1,400: 1,448. Lot 352 appended
        // `fork_parent_start`, `fork_anchor` and its pad at 1,448: 1,464.
        assert_eq!(size_of::<ProcessSpawnRaw>(), 1464);
        assert_eq!(
            core::mem::offset_of!(ProcessSpawnRaw, fork_parent_start),
            1448
        );
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, fork_anchor), 1456);
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, start_ns), 1392);
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, stdio), 1400);
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, parent_stdio), 1424);
        assert_eq!(size_of::<StdioRaw>(), 24);
        assert_eq!(align_of::<ProcessSpawnRaw>(), 8);
        // The existing-field prefix must not have shifted (strict APPEND).
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, parent_comm), 296);
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, exe), 840);
        // External audit EBPF-021: `trunc_flags` is the first byte of the
        // former 5-byte pad, after `parent_is_kthread`; nothing moved.
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, argv_len), 832);
        assert_eq!(
            core::mem::offset_of!(ProcessSpawnRaw, parent_is_kthread),
            834
        );
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, trunc_flags), 835);
        // lot 310: `fork_ppid`, the former 4-byte `_pad`
        assert_eq!(core::mem::offset_of!(ProcessSpawnRaw, fork_ppid), 836);
    }

    #[test]
    fn exec_check_raw_layout_is_stable() {
        assert_eq!(size_of::<ExecCheckRaw>(), 848);
        assert_eq!(align_of::<ExecCheckRaw>(), 8);
        assert_eq!(core::mem::offset_of!(ExecCheckRaw, exe), 296);
    }

    /// Tappa 10.9 step 3: the pad byte after `family` became `flags`, and
    /// `query_name` grew from 253 bytes (+3 pad) to 288, so the longest
    /// wire name, its type and its class fit. Nothing before it moved.
    #[test]
    fn dns_query_raw_layout_is_stable() {
        assert_eq!(size_of::<DnsQueryRaw>(), 344);
        assert_eq!(align_of::<DnsQueryRaw>(), 8);
        assert_eq!(core::mem::offset_of!(DnsQueryRaw, family), 28);
        assert_eq!(core::mem::offset_of!(DnsQueryRaw, flags), 29);
        assert_eq!(core::mem::offset_of!(DnsQueryRaw, qname_len), 30);
        assert_eq!(core::mem::offset_of!(DnsQueryRaw, query_name), 32);
        assert_eq!(core::mem::offset_of!(DnsQueryRaw, comm), 320);
        assert_eq!(core::mem::offset_of!(DnsQueryRaw, timestamp_ns), 336);
    }

    #[test]
    fn process_spawn_raw_round_trips_via_bytes() {
        let original = ProcessSpawnRaw {
            pid: 42,
            ppid: 7,
            uid: 1000,
            gid: 1000,
            comm: *b"ls\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            filename: {
                let mut f = [0u8; FILENAME_LEN];
                f[..8].copy_from_slice(b"/bin/ls\0");
                f
            },
            timestamp_ns: 1_700_000_000_000_000_000,
            parent_comm: *b"bash\0\0\0\0\0\0\0\0\0\0\0\0",
            parent_start_ns: 1_699_999_000_000_000_000,
            start_ns: 0,
            argv: {
                let mut a = [0u8; ARGV_LEN];
                a[..7].copy_from_slice(b"ls\0-la\0");
                a
            },
            argv_len: 7,
            parent_is_kthread: 0,
            trunc_flags: spawn_trunc::ARGV,
            fork_ppid: 0,
            exe: exe::ExeIdentityRaw::zeroed(),
            stdio: StdioRaw {
                flags: stdio_flags::READ | stdio_flags::FD0_INET | stdio_flags::OUTBOUND,
                family: 2,
                peer_port: 44401,
                proto: 6,
                _pad: [0; 3],
                peer_addr: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            },
            parent_stdio: StdioRaw::zeroed(),
            fork_parent_start: 0,
            fork_anchor: 0,
            _pad_fork: 0,
        };

        let bytes: &[u8] = bytemuck::bytes_of(&original);
        assert_eq!(bytes.len(), size_of::<ProcessSpawnRaw>());
        let restored: ProcessSpawnRaw = *bytemuck::from_bytes::<ProcessSpawnRaw>(bytes);
        assert_eq!(restored.pid, original.pid);
        assert_eq!(restored.ppid, original.ppid);
        assert_eq!(restored.uid, original.uid);
        assert_eq!(restored.gid, original.gid);
        assert_eq!(restored.comm, original.comm);
        assert_eq!(restored.filename, original.filename);
        assert_eq!(restored.timestamp_ns, original.timestamp_ns);
        assert_eq!(restored.parent_comm, original.parent_comm);
        assert_eq!(restored.parent_start_ns, original.parent_start_ns);
        assert_eq!(restored.argv, original.argv);
        assert_eq!(restored.argv_len, original.argv_len);
        assert_eq!(restored.trunc_flags, spawn_trunc::ARGV);
        assert_eq!(restored.stdio, original.stdio);
        assert_eq!(restored.parent_stdio, StdioRaw::zeroed());
    }

    #[test]
    fn fs_protect_denial_raw_layout_is_stable() {
        // 8+8+8+4+4+16+1+7 = 56, aligned to 8.
        assert_eq!(size_of::<FsProtectDenialRaw>(), 56);
        assert_eq!(align_of::<FsProtectDenialRaw>(), 8);
    }

    #[test]
    fn cstr_lossy_stops_at_nul() {
        let mut buf = [0u8; 16];
        buf[..2].copy_from_slice(b"ls");
        let s = cstr_lossy(&buf);
        assert_eq!(s, "ls");

        let s = cstr_lossy(b"abc\0xyz");
        assert_eq!(s, "abc");

        let s = cstr_lossy(b"no-nul-here");
        assert_eq!(s, "no-nul-here");
    }

    // ── Tappa 9 C1 — FIM wire types ────────────────────────────────

    /// C1 (+ polish #3) test #1: [`FimDriftRaw`] layout matches
    /// the kernel↔userland ABI exactly. **200 bytes**, 8-aligned (lot 344; the
    /// review of #554 appended `modifier_start`; lot 373 the writer's image
    /// and cgroup).
    /// Polish #3 grew this from 56 → 72 bytes by appending
    /// `dest_dev` + `dest_ino` (each `u64`); BUG-022 grew it
    /// 72 → 144 by appending the `child_name` tail so
    /// `fim_create_observe` / `fim_rename_observe` can communicate
    /// the dropped child's leaf to userland. Wire-byte stability
    /// matters — any change here is a coordinated kernel+user upgrade.
    /// Lot 373 (named, the review of #580, F3: the marker's one writer was
    /// its pid and start, which an exec keeps — python's in-place rewrite of
    /// `/var/log/wtmp` through a descriptor it then handed to the packaged
    /// `systemd-update-utmp` it executed was folded into that binary's
    /// append): one writer is one process running one image; an image not
    /// read is never the same.
    #[test]
    fn an_exec_between_two_writes_is_another_writer() {
        const PY: FimWriter = (4_242, 9_000, 0x0080_0001, 1_234);
        const UTMP: FimWriter = (4_242, 9_000, 0x0080_0001, 5_678);
        assert!(fim_one_writer_keeps(None, UTMP), "the first write");
        assert!(fim_one_writer_keeps(Some(UTMP), UTMP), "the same image");
        assert!(!fim_one_writer_keeps(Some(PY), UTMP), "an exec between");
        assert!(
            !fim_one_writer_keeps(Some((4_242, 9_000, 0x0080_0002, 5_678)), UTMP),
            "the same inode on another device"
        );
        assert!(
            !fim_one_writer_keeps(Some((4_243, 9_000, 0x0080_0001, 5_678)), UTMP),
            "another pid"
        );
        assert!(
            !fim_one_writer_keeps(Some((4_242, 9_001, 0x0080_0001, 5_678)), UTMP),
            "a pid reused"
        );
        assert!(
            !fim_one_writer_keeps(None, (4_242, 9_000, 0, 0)),
            "no image read"
        );
        assert!(
            !fim_one_writer_keeps(Some((4_242, 9_000, 0, 0)), (4_242, 9_000, 0, 0)),
            "two writes with no image read"
        );
    }

    #[test]
    fn fim_drift_raw_layout_is_stable() {
        // 8 + 8 + 8 + 4 + 4 + 16 + 1 + 7 + 8 + 8 (= 72, polish #3)
        // + 64 + 1 + 7 (= 144, BUG-022 child-name tail)
        // + 4 + 4 + 8 + 8 (= 168, lot 344: the writer's fork records), 8-aligned
        // + 8 (= 176, modifier_start) + 8 + 8 + 8 (= 200, lot 373: the
        // writer's image and cgroup at its write).
        assert_eq!(size_of::<FimDriftRaw>(), 200);
        assert_eq!(core::mem::offset_of!(FimDriftRaw, fork_ppid), 144);
        assert_eq!(core::mem::offset_of!(FimDriftRaw, fork_parent_start), 160);
        assert_eq!(core::mem::offset_of!(FimDriftRaw, modifier_start), 168);
        assert_eq!(core::mem::offset_of!(FimDriftRaw, writer_exe_dev), 176);
        assert_eq!(core::mem::offset_of!(FimDriftRaw, writer_exe_ino), 184);
        assert_eq!(core::mem::offset_of!(FimDriftRaw, writer_cgroup), 192);
        assert_eq!(align_of::<FimDriftRaw>(), 8);
        // lot 352: the link record, the drift record then the walk
        assert_eq!(size_of::<FimLinkRaw>(), 200 + 16 + 8 + 512);
        assert_eq!(core::mem::offset_of!(FimLinkRaw, root_dev), 200);
        assert_eq!(core::mem::offset_of!(FimLinkRaw, path), 224);
        assert_eq!(align_of::<FimLinkRaw>(), 8);
        // FsProtectDenialRaw stays at the original 56-byte
        // shape; the FIM drift record is now a SUPERSET (first
        // 56 bytes identical, dest_dev + dest_ino appended).
        assert_eq!(size_of::<FsProtectDenialRaw>(), 56);
    }

    /// C1 (+ polish #3) test #2: [`FimDriftRaw`] bytemuck
    /// round-trip with the new dest fields populated. The
    /// kernel-side BPF serialises via `bytes_of`; userland
    /// decodes via `from_bytes`. Anchors the Pod/Zeroable
    /// derive on the expanded layout.
    #[test]
    fn fim_drift_raw_round_trips_via_bytes() {
        let original = FimDriftRaw {
            timestamp_ns: 1_700_000_000_000_000_000,
            target_dev: 0x800002,
            target_ino: 12345,
            modifier_pid: 42,
            modifier_uid: 0,
            modifier_comm: *b"sshd\0\0\0\0\0\0\0\0\0\0\0\0",
            op: FIM_OP_RENAMED,
            op_flags: 0,
            _pad: [0u8; 6],
            dest_dev: 0x800003,
            dest_ino: 67890,
            child_name: {
                let mut c = [0u8; FIM_CHILD_NAME_LEN];
                c[..7].copy_from_slice(b"evil.ko");
                c
            },
            child_name_flags: 0,
            _pad2: [0u8; 7],
            fork_ppid: 7,
            fork_pppid: 3,
            fork_start: 11,
            fork_parent_start: 5,
            modifier_start: 13,
            writer_exe_dev: 0x800001,
            writer_exe_ino: 373,
            writer_cgroup: 4242,
        };
        let bytes: &[u8] = bytemuck::bytes_of(&original);
        assert_eq!(bytes.len(), size_of::<FimDriftRaw>());
        let restored: FimDriftRaw = *bytemuck::from_bytes::<FimDriftRaw>(bytes);
        assert_eq!(restored.timestamp_ns, original.timestamp_ns);
        assert_eq!(restored.target_dev, original.target_dev);
        assert_eq!(restored.target_ino, original.target_ino);
        assert_eq!(restored.modifier_pid, original.modifier_pid);
        assert_eq!(restored.modifier_comm, original.modifier_comm);
        assert_eq!(restored.op, original.op);
        assert_eq!(restored.dest_dev, original.dest_dev);
        assert_eq!(restored.dest_ino, original.dest_ino);
        assert_eq!(restored.modifier_start, 13);
        assert_eq!(
            (
                restored.writer_exe_dev,
                restored.writer_exe_ino,
                restored.writer_cgroup
            ),
            (0x800001, 373, 4242)
        );
        assert_eq!(
            (
                restored.fork_ppid,
                restored.fork_pppid,
                restored.fork_start,
                restored.fork_parent_start
            ),
            (7, 3, 11, 5)
        );
    }

    /// C1 test #3: [`FimOp`] discriminants lock in the wire bytes
    /// 1..=5. Variant order MUST track `FIM_OP_*` discriminant
    /// order — a reorder would silently change the byte semantics
    /// of every kernel-emitted `FimDriftRaw` record.
    /// External audit EBPF-008: the ioctl numbers the file_ioctl deny
    /// filters are the uapi ones (`<linux/fs.h>`, x86-64 and arm64).
    #[test]
    fn fs_ioctl_numbers_match_uapi() {
        assert_eq!(FS_IOC_SETFLAGS, 0x4008_6602);
        assert_eq!(FS_IOC32_SETFLAGS, 0x4004_6602);
        assert_eq!(FS_IOC_FSSETXATTR, 0x401c_5820);
    }

    /// Named test (lot 2.4b, fix round 2 of #662, N1): the content-changing
    /// ioctls by their uapi numbers (x86-64, from the uapi structs' sizes;
    /// the 32-bit layouts by the same type and number), and the classes: the extent swaps and moves whose
    /// other file is in the argument are judged whatever descriptor they run
    /// on; the chattr family and an ordinary ioctl are not content ones.
    #[test]
    fn the_content_changing_ioctls_by_their_uapi_numbers() {
        let on = [
            0x4004_9409u32, // FICLONE = _IOW(0x94, 9, int)
            0x4020_940d,    // FICLONERANGE = _IOW(0x94, 13, struct file_clone_range)
            0x0000_6611,    // EXT4_IOC_SWAP_BOOT = _IO('f', 17)
            0x4008_7602,    // FS_IOC_SETVERSION = _IOW('v', 2, long)
            0x4004_7602,    // FS_IOC32_SETVERSION
            0x4008_6604,    // EXT4_IOC_SETVERSION_OLD
            0x4030_582b,    // XFS_IOC_UNRESVSP64 = _IOW('X', 43, struct xfs_flock64)
            0x402c_582b,    // ... its i386 layout
            0x4030_5839,    // XFS_IOC_ZERO_RANGE
            0x4030_580b,    // XFS_IOC_FREESP
        ];
        for c in on {
            assert_eq!(content_ioctl(c), CONTENT_IOCTL_ON_FILE, "{c:#x}");
        }
        let any = [
            0xc018_9436u32, // FIDEDUPERANGE = _IOWR(0x94, 54, struct file_dedupe_range)
            0xc028_660f,    // EXT4_IOC_MOVE_EXT = _IOWR('f', 15, struct move_extent)
            0xc0c0_586d,    // XFS_IOC_SWAPEXT = _IOWR('X', 109, struct xfs_swapext)
            0xc0a4_586d,    // XFS_IOC_SWAPEXT_32 (i386: struct compat_xfs_swapext)
            0x4028_5881,    // XFS_IOC_EXCHANGE_RANGE = _IOW('X', 129, struct xfs_exchange_range)
            0x4058_5883,    // XFS_IOC_COMMIT_RANGE = _IOW('X', 131, struct xfs_commit_range)
            0xc020_f509,    // F2FS_IOC_MOVE_RANGE = _IOWR(0xf5, 9, struct f2fs_move_range)
        ];
        for c in any {
            assert_eq!(content_ioctl(c), CONTENT_IOCTL_ANY_FILE, "{c:#x}");
        }
        for c in [
            FS_IOC_SETFLAGS,
            FS_IOC32_SETFLAGS,
            FS_IOC_FSSETXATTR,
            0x8008_6601, // FS_IOC_GETFLAGS
            0x8008_7601, // FS_IOC_GETVERSION
            0x5401,      // TCGETS
            0xc020_660b, // FS_IOC_FIEMAP
            0xc004_5877, // FIFREEZE
        ] {
            assert_eq!(content_ioctl(c), CONTENT_IOCTL_NONE, "{c:#x}");
        }
    }

    /// Lab PR 215: each command the observer reports has its uapi name,
    /// the link handle by id included (it was "other", and the
    /// enumeration `BPF_LINK_GET_NEXT_ID` was named as the handle).
    #[test]
    fn bpf_cmd_names_follow_the_uapi_names() {
        use crate::bpf_cmd::{UAPI, observed};
        for (name, value) in UAPI {
            let want = name.trim_start_matches("BPF_").to_ascii_lowercase();
            if observed(value) {
                assert_eq!(bpf_cmd_name(value), want, "{name}");
            } else {
                assert_eq!(bpf_cmd_name(value), "other", "{name}");
            }
        }
        assert_eq!(bpf_cmd_name(30), "link_get_fd_by_id");
        assert_eq!(bpf_cmd_name(31), "other");
        assert_eq!(bpf_cmd_name(BPF_CMD_FOREIGN_GET_FD), "foreign_get_fd");
        assert_eq!(bpf_cmd_name(BPF_CMD_LISTING_GET_FD), "listing_get_fd");
        assert_eq!(
            bpf_cmd_name(BPF_CMD_FRESH_INSTANCE_GET_FD),
            "fresh_instance_get_fd"
        );
        assert_eq!(
            bpf_cmd_name(BPF_CMD_VACATED_ROLE_GET_FD),
            "vacated_role_get_fd"
        );
        assert_eq!(
            bpf_cmd_name(BPF_CMD_ROOT_CGROUP_ATTACH),
            "root_cgroup_attach"
        );
    }

    /// External audit EBPF-015: a new entry is refused only in a NOCREATE
    /// directory — never on the MUTATE bit every protected directory has,
    /// which would refuse every file created next to a protected one — and
    /// an extended attribute like any other change of a protected inode.
    #[test]
    fn fs_protect_required_matches_each_op_to_its_bit() {
        for op in [
            FS_OP_CREATE,
            FS_OP_LINK,
            FS_OP_SYMLINK,
            FS_OP_MKDIR,
            FS_OP_MKNOD,
        ] {
            assert_eq!(fs_protect_required(op), FS_PROTECT_NOCREATE, "op {op}");
        }
        for op in [
            FS_OP_UNLINK,
            FS_OP_RMDIR,
            FS_OP_RENAME,
            FS_OP_SETATTR,
            FS_OP_IOCTL,
            FS_OP_XATTR,
        ] {
            assert_eq!(fs_protect_required(op), FS_PROTECT_MUTATE, "op {op}");
        }
        assert_eq!(fs_protect_required(FS_OP_WRITE), FS_PROTECT_WRITE);
        assert_eq!(fs_protect_required(FS_OP_READ), FS_PROTECT_READ);
        let bits = [
            FS_PROTECT_MUTATE,
            FS_PROTECT_WRITE,
            FS_PROTECT_READ,
            FS_PROTECT_NOCREATE,
            FS_PROTECT_INIT_RMDIR,
            FS_PROTECT_CGROUP_KILL,
            FS_PROTECT_CGROUP_FREEZE,
            FS_PROTECT_LIMIT_DIR,
        ];
        for (i, a) in bits.iter().enumerate() {
            assert_eq!(a.count_ones(), 1);
            for b in &bits[i + 1..] {
                assert_eq!(a & b, 0, "flag bits overlap");
            }
        }
        // Lot 273: the new bits mark, they never require (no operation is
        // refused for carrying one).
        for op in 1..=FS_OP_LAST {
            let r = fs_protect_required(op);
            assert_eq!(
                r & (FS_PROTECT_INIT_RMDIR
                    | FS_PROTECT_CGROUP_KILL
                    | FS_PROTECT_CGROUP_FREEZE
                    | FS_PROTECT_LIMIT_DIR),
                0,
                "op {op}"
            );
        }
    }

    /// An entry dies with its own inode only: unnamed, of the recorded
    /// generation; an evicted cached inode, a number handed out again or a
    /// field unread keeps it.
    #[test]
    fn a_protected_entry_dies_only_with_its_own_unnamed_inode() {
        for (nlink, igen, dies) in [
            (Some(0), Some(7), true),
            (Some(1), Some(7), false),
            (Some(2), Some(7), false),
            (Some(0), Some(8), false),
            (None, Some(7), false),
            (Some(0), None, false),
            (None, None, false),
        ] {
            assert_eq!(
                fs_protect_entry_dies(nlink, igen, 7),
                dies,
                "{nlink:?} {igen:?}"
            );
        }
    }

    /// Lot 273: PID 1 may remove a protected unit's cgroup directory, and
    /// nothing else: not another caller, not another operation, not
    /// another directory.
    #[test]
    fn only_init_removes_a_unit_cgroup_directory() {
        let dir = FS_PROTECT_MUTATE | FS_PROTECT_NOCREATE | FS_PROTECT_INIT_RMDIR;
        assert!(fs_protect_init_may(FS_OP_RMDIR, dir, 1));
        for caller in [0, 2, 1000, u32::MAX] {
            assert!(!fs_protect_init_may(FS_OP_RMDIR, dir, caller), "{caller}");
        }
        for op in 1..=FS_OP_LAST {
            if op != FS_OP_RMDIR && op != FS_OP_XATTR {
                assert!(!fs_protect_init_may(op, dir, 1), "op {op}");
            }
        }
        // lot 273b: systemd's own xattrs on the unit's cgroup, PID 1's only
        assert!(fs_protect_init_may(FS_OP_XATTR, dir, 1));
        assert!(!fs_protect_init_may(FS_OP_XATTR, dir, 4242));
        assert!(!fs_protect_init_may(FS_OP_XATTR, FS_PROTECT_MUTATE, 1));
        assert!(!fs_protect_init_may(
            FS_OP_RMDIR,
            FS_PROTECT_MUTATE | FS_PROTECT_NOCREATE,
            1
        ));
    }

    /// Lot 273: a refused write-open of `cgroup.kill` / `cgroup.freeze` is
    /// signed by what it would have done; every other refusal as itself.
    #[test]
    fn a_refused_cgroup_write_is_signed_by_its_effect() {
        let kill = FS_PROTECT_MUTATE | FS_PROTECT_WRITE | FS_PROTECT_CGROUP_KILL;
        let freeze = FS_PROTECT_MUTATE | FS_PROTECT_WRITE | FS_PROTECT_CGROUP_FREEZE;
        assert_eq!(fs_protect_denied_op(FS_OP_WRITE, kill), FS_OP_CGROUP_KILL);
        assert_eq!(
            fs_protect_denied_op(FS_OP_WRITE, freeze),
            FS_OP_CGROUP_FREEZE
        );
        assert_eq!(
            fs_protect_denied_op(FS_OP_WRITE, FS_PROTECT_MUTATE | FS_PROTECT_WRITE),
            FS_OP_WRITE
        );
        for op in [FS_OP_SETATTR, FS_OP_UNLINK, FS_OP_RENAME, FS_OP_XATTR] {
            assert_eq!(fs_protect_denied_op(op, kill), op);
            assert_eq!(fs_protect_denied_op(op, freeze), op);
        }
    }

    /// Lot 273b: PID 1 opens a protected cgroup.freeze to write `0` (a
    /// thaw); nothing else is let through to the write.
    #[test]
    fn only_init_may_thaw_through_a_protected_freeze() {
        assert!(fs_protect_init_may_open(FS_OP_CGROUP_FREEZE, 1));
        assert!(!fs_protect_init_may_open(FS_OP_CGROUP_FREEZE, 2));
        for op in [FS_OP_CGROUP_KILL, FS_OP_WRITE, FS_OP_CGROUP_LIMIT] {
            assert!(!fs_protect_init_may_open(op, 1), "op {op}");
        }
        let thaw = fs_protect_thaw_value();
        assert_eq!(thaw, crate::cgroup_limits::limit_value(b"0").unwrap());
        assert!(!crate::cgroup_limits::same_value(
            &crate::cgroup_limits::limit_value(b"1").unwrap(),
            &thaw
        ));
    }

    /// The denial codes are distinct: the record carries one byte.
    #[test]
    fn fs_op_codes_are_distinct() {
        let ops = [
            FS_OP_UNLINK,
            FS_OP_RMDIR,
            FS_OP_RENAME,
            FS_OP_SETATTR,
            FS_OP_IOCTL,
            FS_OP_WRITE,
            FS_OP_BPF_MAP,
            FS_OP_BPF_LINK,
            FS_OP_SIGNAL,
            FS_OP_PTRACE,
            FS_OP_KEXEC,
            FS_OP_READ,
            FS_OP_CREATE,
            FS_OP_LINK,
            FS_OP_SYMLINK,
            FS_OP_MKDIR,
            FS_OP_MKNOD,
            FS_OP_XATTR,
            FS_OP_CGROUP_MOVE,
            FS_OP_CGROUP_KILL,
            FS_OP_CGROUP_FREEZE,
            FS_OP_CGROUP_LIMIT,
            FS_OP_CGROUP_V1,
            FS_OP_OOM_ADJ,
            FS_OP_RLIMIT,
            FS_OP_SCHED,
            FS_OP_NICE,
            FS_OP_IOPRIO,
            FS_OP_CGROUP_JOIN,
            FS_OP_SYSCTL,
            FS_OP_SYSCTL_VALUE,
            FS_OP_SYSCTL_OPT_OUT,
            FS_OP_KPROBES,
            FS_OP_LOCKDOWN,
            FS_OP_KERNEL_TAINT,
            FS_OP_SYSCTL_ROOT_ATTACH,
            FS_OP_SYSCTL_ROOT_PROG,
            FS_OP_EXEMPT_INJECT,
            FS_OP_BPF_HANDLE,
            FS_OP_BPF_PROG_TYPE,
            FS_OP_BPF_PROG_OPT_OUT,
            FS_OP_BPF_UNSEEN,
            FS_OP_BPF_BASELINE,
            FS_OP_SIGIO,
            FS_OP_CPU_CONFINED,
            FS_OP_BPF_HELD_LOAD,
            FS_OP_BPF_HELD_USE,
            FS_OP_SOLE_TRACE_SUMMARY,
            FS_OP_MOUNT,
            FS_OP_MOUNT_WINDOW,
            FS_OP_MOUNT_NOTED,
            FS_OP_PTRACE_READ,
            FS_OP_SYSRQ,
            FS_OP_SYSRQ_WINDOW,
            FS_OP_ROLE_UNMARKED,
            FS_OP_BPF_CGROUP_ATTACH,
            FS_OP_KERNEL_READ,
            FS_OP_PERF_EVENT,
            FS_OP_SHARED_MAP,
            // lot 2.3a
            FS_OP_ANCESTOR_RENAME,
            FS_OP_BDEV_WRITE,
            FS_OP_BDEV_READ,
            FS_OP_FATAL_SIGNAL,
            FS_OP_FD_RECEIVE,
            // the review of #647
            FS_OP_BDEV_WRITE_NOTED,
            FS_OP_BDEV_PASSTHROUGH,
            FS_OP_BDEV_PASSTHROUGH_NOTED,
            FS_OP_FREEZE_MOUNT,
            FS_OP_FREEZE_HANDLE,
            FS_OP_FREEZE_HOLD,
            FS_OP_SHARED_MAP_UNFOLLOWED,
            FS_OP_FREEZE_MOVE,
        ];
        assert_eq!(ops.len(), FS_OP_LAST as usize);
        // lot 349 (the review of #558, F1): a held program's fields go and
        // come back; a use never collides with a bpf command
        let dev = bpf_held_dev(BPF_HELD_SET_BPF, (9u64 << 32) | 2);
        assert_eq!(bpf_held_of(dev), (BPF_HELD_SET_BPF, 9, 2));
        assert_eq!(
            bpf_held_of(bpf_held_dev(10, (8u64 << 32) | 28)),
            (10, 8, 28)
        );
        const { assert!(BPF_HELD_SET_BPF > 0xff && BPF_HELD_FULL > 0xff) };
        const { assert!(BPF_HELD_SET_BPF != BPF_HELD_FULL) };
        // the re-check of #558 (N1, item 2): two more uses, distinct
        const { assert!(BPF_HELD_SLOT_UNREAD > 0xff && BPF_HELD_OUTLIVED > 0xff) };
        for (i, a) in [
            BPF_HELD_SET_BPF,
            BPF_HELD_FULL,
            BPF_HELD_SLOT_UNREAD,
            BPF_HELD_OUTLIVED,
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(bpf_held_of(bpf_held_dev(*a, 0)).0, *a);
            for b in &[
                BPF_HELD_SET_BPF,
                BPF_HELD_FULL,
                BPF_HELD_SLOT_UNREAD,
                BPF_HELD_OUTLIVED,
            ][i + 1..]
            {
                assert_ne!(a, b);
            }
        }
        assert_eq!(bpf_held_use_name(10), "BPF_PROG_RUN");
        assert_eq!(
            bpf_held_use_name(BPF_HELD_SET_BPF),
            "PERF_EVENT_IOC_SET_BPF"
        );
        // lot 349: a CPU confinement's fields go and come back
        let dev = cpu_confined_dev(CPU_CAUSE_AFFINITY, 1, 4, 70_000);
        assert_eq!(cpu_confined_of(dev), (CPU_CAUSE_AFFINITY, 1, 4, 0xffff));
        assert_eq!(
            cpu_confined_of(cpu_confined_dev(CPU_CAUSE_PARTITION, 0, 2, 0)),
            (1, 0, 2, 0)
        );
        for (i, a) in ops.iter().enumerate() {
            assert_ne!(*a, 0);
            for b in &ops[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    /// Lot 356 (pre-alpha F3-8): a window's held load spent the per-CPU
    /// budget of the non-decisive refusals, and 50 refused uses of a held
    /// program on a CPU held back, that second, the next window load's
    /// record (the program never named). It and the kernel-state round's
    /// findings — the only trace of something let through — are sole
    /// traces now, never minor: the two classes are disjoint, and every
    /// sole trace is one of these six.
    #[test]
    fn a_held_load_and_the_round_s_findings_are_sole_traces_never_minor() {
        for op in [
            FS_OP_BPF_HELD_LOAD,
            FS_OP_KERNEL_TAINT,
            FS_OP_SYSCTL_ROOT_PROG,
            FS_OP_BPF_UNSEEN,
            FS_OP_BPF_BASELINE,
            FS_OP_CPU_CONFINED,
            // the review of #565 (F2): the round's summary of what its
            // quota held back
            FS_OP_SOLE_TRACE_SUMMARY,
        ] {
            assert!(is_sole_trace(op), "{op} is not a sole trace");
            assert!(!is_minor_denial(op), "{op} still spends the minor budget");
        }
        let mut sole = 0;
        for op in 0..=u8::MAX {
            assert!(
                !(is_sole_trace(op) && is_minor_denial(op)),
                "{op}: both a sole trace and minor"
            );
            sole += usize::from(is_sole_trace(op));
        }
        assert_eq!(sole, 7);
        // a held program's refused uses (and the held set full, a slot not
        // read) are refusals a caller repeats at will: they stay minor
        assert!(is_minor_denial(FS_OP_BPF_HELD_USE) && !is_sole_trace(FS_OP_BPF_HELD_USE));
    }

    /// The review of #565 (F2): the round's summary carries each kind's
    /// count — they go and come back, a count past its field saturates
    /// there (the callers saturate), and the total is their sum.
    #[test]
    fn a_sole_trace_summary_s_counts_go_and_come_back() {
        let s = SoleTraceSummary {
            unseen: 12_000,
            baseline: u32::MAX,
            carried: 1_024,
            root_prog: 64,
            taint: 1,
            cpus: 1,
            quota: 32,
        };
        assert_eq!(SoleTraceSummary::of(s.target_dev(), s.target_ino()), s);
        // the carried are among the counted: not counted twice
        assert_eq!(s.total(), 12_000 + u64::from(u32::MAX) + 64 + 2);
        let z = SoleTraceSummary::default();
        assert_eq!((z.target_dev(), z.target_ino(), z.total()), (0, 0, 0));
        let only = |f: fn(&mut SoleTraceSummary)| {
            let mut s = SoleTraceSummary::default();
            f(&mut s);
            SoleTraceSummary::of(s.target_dev(), s.target_ino())
        };
        assert_eq!(only(|s| s.taint = 0xff).taint, 0xff);
        assert_eq!(only(|s| s.cpus = 0xff).cpus, 0xff);
        assert_eq!(only(|s| s.quota = 0xffff).quota, 0xffff);
        assert_eq!(only(|s| s.root_prog = 0xffff).root_prog, 0xffff);
        assert_eq!(only(|s| s.carried = 0xffff).carried, 0xffff);
        assert_eq!(only(|s| s.carried = 0xffff).root_prog, 0);
        assert_eq!(
            only(|s| s.cpus = 0xff).taint,
            0,
            "no field spills into another"
        );
    }

    // ── Tappa 10 N2 — BPF emission wire types ──────────────────────

    /// N2 test #1: [`TcpConnectRaw`] layout after the N2 `sk_ptr`
    /// extension. The struct grew from 72 → 80 bytes; userland +
    /// kernel rebuild together in this commit so the wire change
    /// is atomic. Anchor the new size + 8-alignment so a future
    /// reorder fails fast.
    #[test]
    fn tcp_connect_raw_layout_is_stable_after_sk_ptr_extension() {
        // 4+4+1+1+2+2+2+16+16+16+8+8 = 80 bytes; lot 352 appended the
        // fork record (8+8+4+4): 104.
        assert_eq!(size_of::<TcpConnectRaw>(), 104);
        assert_eq!(core::mem::offset_of!(TcpConnectRaw, sk_ptr), 72);
        assert_eq!(core::mem::offset_of!(TcpConnectRaw, fork_start), 80);
        assert_eq!(core::mem::offset_of!(TcpConnectRaw, fork_anchor), 100);
        assert_eq!(align_of::<TcpConnectRaw>(), 8);
    }

    /// N2 test #2: [`TcpConnectRaw`] round-trip with the new
    /// `sk_ptr` field populated. Bytemuck-decoded record on
    /// userland MUST observe the same `sk_ptr` value the BPF
    /// kprobe stored — that's the load-bearing property for the
    /// userland `connect_event_by_sk_ptr` correlation map.
    #[test]
    fn tcp_connect_raw_round_trips_via_bytes() {
        let original = TcpConnectRaw {
            pid: 12345,
            uid: 1000,
            family: 2, // AF_INET
            flags: tcp_connect_flags::DENIED,
            src_port: 0,
            dst_port: 443,
            proto: 6,
            _pad1: [0; 1],
            src_addr: [0; ADDR_LEN],
            dst_addr: {
                let mut a = [0u8; ADDR_LEN];
                a[0] = 1;
                a[1] = 2;
                a[2] = 3;
                a[3] = 4;
                a
            },
            comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
            timestamp_ns: 1_700_000_000_000_000_000,
            sk_ptr: 0xFFFF_FFFF_DEAD_BEEF,
            fork_start: 7,
            fork_parent_start: 5,
            fork_ppid: 41,
            fork_anchor: 40,
        };
        let bytes: &[u8] = bytemuck::bytes_of(&original);
        assert_eq!(bytes.len(), size_of::<TcpConnectRaw>());
        let restored: TcpConnectRaw = *bytemuck::from_bytes::<TcpConnectRaw>(bytes);
        assert_eq!(restored.pid, original.pid);
        assert_eq!(restored.dst_port, original.dst_port);
        assert_eq!(restored.dst_addr, original.dst_addr);
        assert_eq!(restored.timestamp_ns, original.timestamp_ns);
        // Lab PR 224: the former pad bytes carry the deny flag and the
        // protocol; nothing else moved.
        assert_eq!(restored.flags, tcp_connect_flags::DENIED);
        assert_eq!(restored.proto, 6);
        assert_eq!(core::mem::offset_of!(TcpConnectRaw, flags), 9);
        assert_eq!(core::mem::offset_of!(TcpConnectRaw, dst_port), 12);
        assert_eq!(core::mem::offset_of!(TcpConnectRaw, proto), 14);
        assert_eq!(core::mem::offset_of!(TcpConnectRaw, src_addr), 16);
        assert_eq!(
            restored.sk_ptr, original.sk_ptr,
            "sk_ptr round-trip MUST preserve the kernel pointer bits"
        );
    }

    /// N2 test #3: [`NetListenRaw`] layout. 64 bytes, 8-aligned
    /// — anchor the wire size so an inadvertent field reorder
    /// surfaces here before reaching the BPF verifier.
    #[test]
    fn net_listen_raw_layout_is_stable() {
        // 8 + 4 + 4 + 1 + 1 + 2 + 2 + 2 + 16 + 16 = 56 bytes, then the
        // appended held counters (external audit EBPF-013) = 64.
        assert_eq!(size_of::<NetListenRaw>(), 64);
        assert_eq!(align_of::<NetListenRaw>(), 8);
        // The pre-EBPF-013 fields keep their offsets.
        assert_eq!(core::mem::offset_of!(NetListenRaw, bind_port), 20);
        assert_eq!(core::mem::offset_of!(NetListenRaw, bind_addr), 24);
        assert_eq!(core::mem::offset_of!(NetListenRaw, comm), 40);
        assert_eq!(core::mem::offset_of!(NetListenRaw, held), 56);
        assert_eq!(core::mem::offset_of!(NetListenRaw, held_uid), 60);
    }

    /// External audit EBPF-013: [`IoUringRaw`] layout, with the held
    /// counters appended after the former 48-byte record.
    #[test]
    fn io_uring_raw_layout_is_stable() {
        assert_eq!(size_of::<IoUringRaw>(), 56);
        assert_eq!(align_of::<IoUringRaw>(), 8);
        assert_eq!(core::mem::offset_of!(IoUringRaw, comm), 16);
        assert_eq!(core::mem::offset_of!(IoUringRaw, kind), 32);
        assert_eq!(core::mem::offset_of!(IoUringRaw, classes), 36);
        assert_eq!(core::mem::offset_of!(IoUringRaw, count), 40);
        assert_eq!(core::mem::offset_of!(IoUringRaw, held), 48);
        assert_eq!(core::mem::offset_of!(IoUringRaw, held_uid), 52);
    }

    /// N2 test #4: [`NetListenRaw`] bytemuck round-trip. The BPF
    /// program builds the record in ringbuf-reserved memory;
    /// userland decodes via `from_bytes`. This test pins the
    /// Pod / Zeroable derives on the wire shape.
    #[test]
    fn net_listen_raw_round_trips_via_bytes() {
        let original = NetListenRaw {
            timestamp_ns: 1_700_000_000_000_000_000,
            pid: 1234,
            uid: 0,
            family: 2, // AF_INET
            proto: 6,  // IPPROTO_TCP
            _pad0: [0; 2],
            bind_port: 22,
            _pad1: [0; 2],
            bind_addr: [0u8; ADDR_LEN],
            comm: *b"sshd\0\0\0\0\0\0\0\0\0\0\0\0",
            held: 300,
            held_uid: 7,
        };
        let bytes: &[u8] = bytemuck::bytes_of(&original);
        assert_eq!(bytes.len(), size_of::<NetListenRaw>());
        let restored: NetListenRaw = *bytemuck::from_bytes::<NetListenRaw>(bytes);
        assert_eq!(restored.held, 300);
        assert_eq!(restored.held_uid, 7);
        assert_eq!(restored.bind_port, original.bind_port);
        assert_eq!(restored.proto, original.proto);
        assert_eq!(restored.family, original.family);
        assert_eq!(restored.pid, original.pid);
        assert_eq!(restored.comm, original.comm);
    }

    /// N2 test #5: [`NetFlowCloseRaw`] layout. 112 bytes,
    /// 8-aligned. This struct is the LARGEST of the N2 wire
    /// types (carries 5-tuple + byte counters + correlation
    /// ID); an unexpected size regression here likely means a
    /// field reorder broke bytemuck Pod's no-padding contract.
    #[test]
    fn net_flow_close_raw_layout_is_stable() {
        // 8 + 8 + 8 + 16 + 4 + 4 + 16 + 16 + 16 + 1 + 1 + 1 + 1 +
        // 2 + 2 + 8 = 112 bytes.
        assert_eq!(size_of::<NetFlowCloseRaw>(), 112);
        assert_eq!(align_of::<NetFlowCloseRaw>(), 8);
    }

    /// N2 test #6: [`NetFlowCloseRaw`] bytemuck round-trip,
    /// exercising the unified TCP + UDP shape — populate
    /// every "TCP-only" field (`flow_id`, `bytes_recv`,
    /// `close_reason`) plus the shared 5-tuple so the test
    /// fixture covers both code paths' contributions to the
    /// wire bytes.
    #[test]
    fn net_flow_close_raw_round_trips_via_bytes() {
        let mut flow_id = [0u8; ADDR_LEN];
        for (i, b) in flow_id.iter_mut().enumerate() {
            *b = i as u8;
        }
        let original = NetFlowCloseRaw {
            timestamp_ns: 1_700_000_000_500_000_000,
            bytes_sent: 12_345,
            bytes_recv: 67_890,
            flow_id,
            pid: 8888,
            uid: 0,
            src_addr: [0; ADDR_LEN],
            dst_addr: {
                let mut a = [0u8; ADDR_LEN];
                a[0] = 1;
                a[1] = 2;
                a[2] = 3;
                a[3] = 4;
                a
            },
            comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
            family: 2,
            proto: 6,
            close_reason: 104, // ECONNRESET
            _pad0: [0; 1],
            src_port: 54321,
            dst_port: 443,
            _pad1: [0; 8],
        };
        let bytes: &[u8] = bytemuck::bytes_of(&original);
        assert_eq!(bytes.len(), size_of::<NetFlowCloseRaw>());
        let restored: NetFlowCloseRaw = *bytemuck::from_bytes::<NetFlowCloseRaw>(bytes);
        assert_eq!(restored.flow_id, original.flow_id);
        assert_eq!(restored.bytes_sent, original.bytes_sent);
        assert_eq!(restored.bytes_recv, original.bytes_recv);
        assert_eq!(restored.close_reason, original.close_reason);
        assert_eq!(restored.proto, original.proto);
        assert_eq!(restored.dst_port, original.dst_port);
    }

    /// Lot 275: the new records' sizes and capacities (the eBPF programs
    /// reserve them; the drains decode them by size).
    #[test]
    fn lot_275_records_and_capacities_lock_in() {
        assert_eq!(size_of::<NetInboundRaw>(), 112);
        assert_eq!(size_of::<DnsAnswerRaw>(), 576);
        assert_eq!(size_of::<TlsHelloRaw>(), 4176);
        assert_eq!(core::mem::align_of::<TlsHelloRaw>(), 8);
        assert_eq!(INBOUND_EVENTS_BYTES, 256 * 1024);
        assert_eq!(DNS_ANSWER_EVENTS_BYTES, 512 * 1024);
        assert_eq!(TLS_HELLO_EVENTS_BYTES, 1024 * 1024);
        assert_eq!(DNS_ANSWER_CAP, 512);
        assert_eq!(TLS_HELLO_CAP, 4096);
        // the flags of a record do not overlap
        assert_eq!(held_flags::TASK | held_flags::UID, 0b11);
        assert_eq!(answer_flags::TRUNCATED & 0b11, 0);
        assert_eq!(answer_flags::UNREAD & (0b11 | answer_flags::TRUNCATED), 0);
        assert_eq!(tls_flags::TRUNCATED & 0b11, 0);
        assert_ne!(inbound_kind::ACCEPT, inbound_kind::CLOSE);
    }

    /// N2 test #7: capacity-constant lock-in. The byte sizes
    /// of the new ringbufs + the LRU map entry cap are
    /// design-doc literals (§5.3); a future "tune them" PR
    /// must update both the constant AND this test in the
    /// same commit so review catches sizing changes.
    #[test]
    fn n2_map_capacity_constants_lock_in() {
        assert_eq!(NET_FLOW_CLOSE_EVENTS_BYTES, 256 * 1024);
        assert_eq!(NET_LISTEN_EVENTS_BYTES, 64 * 1024);
        // Lab PR 164: the userland flow tracker's capacity (4,096 before).
        assert_eq!(FLOW_SOCK_MAP_MAX_ENTRIES, 65_536);
        assert_eq!(FLOW_SOCK_COUNT_SLOTS, 2);
        assert_eq!(flow_sock_slot::INSERTED, 0);
        assert_eq!(flow_sock_slot::REMOVED, 1);
    }

    // ── external bug hunt (editions 1.2/1.3) ────────────────────────

    /// BUG68: IORING_OP_READV_FIXED (60) and IORING_OP_WRITEV_FIXED (61),
    /// uapi 6.15, are file read/write — the eBPF sensor classifies with this
    /// function, and NN-L-IOU-002 wants the file half and the network half.
    #[test]
    fn readv_writev_fixed_are_file_rw() {
        assert_eq!(
            io_uring_opcode_class(60),
            IOURING_CLASS_FILE_RW,
            "READV_FIXED"
        );
        assert_eq!(
            io_uring_opcode_class(61),
            IOURING_CLASS_FILE_RW,
            "WRITEV_FIXED"
        );
    }

    /// BUG68, the same gap on the network side: IORING_OP_RECV_ZC (58,
    /// 6.15) receives from a socket. EPOLL_WAIT (59) and PIPE (62, 6.16)
    /// stay OTHER: neither reads nor writes a file or a socket.
    #[test]
    fn recv_zc_is_net_sendrecv() {
        assert_eq!(io_uring_opcode_class(58), IOURING_CLASS_NET_SENDRECV);
        assert_eq!(io_uring_opcode_class(59), IOURING_CLASS_OTHER);
        assert_eq!(io_uring_opcode_class(62), IOURING_CLASS_OTHER);
    }
}
