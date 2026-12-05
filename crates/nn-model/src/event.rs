//! Userland event/verdict model.
//!
//! These are the rich, owned types the daemon and CLI manipulate.
//! Sensors convert raw kernel events (see [`crate::wire`]) into the
//! variants of [`Event`]; the decision engine produces a [`Verdict`]
//! describing what response the executors should run.

use alloc::string::String;
use serde::{Deserialize, Serialize};

use crate::wire::{
    ADDR_LEN, ExecCheckRaw, FS_OP_BPF_LINK, FS_OP_BPF_MAP, FS_OP_CGROUP_FREEZE, FS_OP_CGROUP_JOIN,
    FS_OP_CGROUP_KILL, FS_OP_CGROUP_LIMIT, FS_OP_CGROUP_MOVE, FS_OP_CGROUP_V1, FS_OP_CREATE,
    FS_OP_IOCTL, FS_OP_KEXEC, FS_OP_LINK, FS_OP_MKDIR, FS_OP_MKNOD, FS_OP_OOM_ADJ, FS_OP_PTRACE,
    FS_OP_READ, FS_OP_RENAME, FS_OP_RMDIR, FS_OP_SETATTR, FS_OP_SIGNAL, FS_OP_SYMLINK,
    FS_OP_UNLINK, FS_OP_WRITE, FS_OP_XATTR, FileOpenRaw, FsProtectDenialRaw, ProcessSpawnRaw,
    TcpConnectRaw,
};

/// Serde default of `Event::CanaryTripped::first_trip`.
/// Lot 283c: an own-data summary of none is not written (the records
/// written before it read the same).
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn canary_first_trip_default() -> bool {
    true
}

/// Canonical event emitted by a sensor.
///
/// Tappa 4 turns the placeholder variants into rich data carriers,
/// each populated from a corresponding `*Raw` Pod struct in
/// [`crate::wire`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Event {
    /// Post-exec event (sched_process_exec tracepoint).
    ProcessSpawn {
        pid: u32,
        ppid: u32,
        uid: u32,
        gid: u32,
        comm: String,
        filename: String,
        timestamp_ns: u64,
        /// Tappa 10.6: argument vector (decoded from the NUL-separated
        /// wire blob). Empty until D2 wires the BPF read, and on
        /// older-agent / mixed-fleet serialized records (`serde` default).
        #[serde(default)]
        argv: Vec<String>,
        /// Tappa 10.6: resolved parent `comm` (empty until D2 / older
        /// records).
        #[serde(default)]
        parent_comm: String,
        /// Tappa 10.6: parent `start_time` — PID-reuse-safe ancestry key
        /// for the correlation engine (0 until D2 / older records). The
        /// parent process's: its thread-group leader's, the start its own
        /// exec reported as `start_ns` (lab PR 238; a child forked by a
        /// thread other than the parent's main one named the thread's
        /// start before).
        #[serde(default)]
        parent_start_ns: u64,
        /// External audit POS-003: the process's own `start_time` (its
        /// fork; exec keeps it), on the clock of `timestamp_ns`. 0 on
        /// older records.
        #[serde(default)]
        start_ns: u64,
        /// Cluster 15.3 / R011: BPF read `parent->flags & PF_KTHREAD`
        /// at exec time. `true` iff the parent was a kernel thread —
        /// non-forgeable from userspace (no prctl / unshare / ns trick
        /// can flip this bit). `false` covers BOTH "real userspace
        /// parent" AND "BPF read failed" — R011 treats both identically
        /// (fail-secure FIRE) so a mis-validated offset / older BPF /
        /// flag-unset event never silently exempts. `#[serde(default)]`
        /// preserves backward compat with pre-cluster-15.3 serialized
        /// records (they decode as `false` → fail-secure).
        #[serde(default)]
        parent_is_kthread: bool,
        /// Tappa 10.9 step 2: the file the caller named, as the kernel
        /// opened it (review 61). Empty in tracepoint mode.
        #[serde(default)]
        exe: ExeIdentity,
        /// External audit EBPF-021: `argv` is not the whole command line —
        /// the kernel's was longer than `wire::ARGV_LEN - 1` bytes (the
        /// last argument kept may itself be cut), or it could not be read
        /// (`argv` empty). A rule that decides on an argument must not
        /// read its absence as "not there". `false` on older records and
        /// from an older eBPF object ("not known to be cut").
        #[serde(default)]
        argv_truncated: bool,
        /// External audit EBPF-021: `filename` (the caller's string) was
        /// cut at `wire::FILENAME_LEN` bytes; it names no path (a `..`
        /// past the cut may lead anywhere). `false` on older records.
        #[serde(default)]
        filename_truncated: bool,
        /// Lab PR 224 (CM-03): the new image's standard streams and its
        /// parent's, as the kernel found them at the exec: which are inet
        /// sockets, connected out or not, and to which peer. Unread
        /// (`read: false`) on older records and older eBPF objects.
        #[serde(default)]
        stdio: StdioSockets,
    },
    /// File open event (LSM `file_open`).
    FileOpen {
        pid: u32,
        uid: u32,
        gid: u32,
        comm: String,
        filename: String,
        flags: u32,
        timestamp_ns: u64,
        /// External audit POS-004: `filename` is the string the caller
        /// passed, read from its memory at syscall entry (tracepoint mode),
        /// before any permission check and unresolved — not the path the
        /// kernel opened (LSM mode). `false` on older records.
        #[serde(default)]
        path_from_user: bool,
        /// External audit SNS-005: why the LSM file-open sensor emitted the
        /// open (`wire::open_sensor::open_reason` bits: the kernel's class of
        /// the file, by inode). Consumers use it when `filename` cannot be
        /// compared with a host path (an unplaced mount root, a cut or
        /// unread component). 0 in tracepoint mode and on older records.
        #[serde(default)]
        kernel_class: u32,
        /// Lot 376: the opener's executable at the open, as the LSM
        /// file-open sensor read it (`mm->exe_file`: the device in the
        /// kernel's form, the inode) — the image the process ran when it
        /// opened, whether or not its exec has reached the lineage. `(0, 0)`
        /// when not read: tracepoint mode, older records.
        #[serde(default)]
        exe_file: (u64, u64),
        /// Lot 378: the opener's cgroup v2 id at the open, as the LSM
        /// file-open sensor read it (`bpf_get_current_cgroup_id`: the inode
        /// number of the cgroup's directory) — the unit the process ran in
        /// when it opened, whether or not it runs still. 0 when not read:
        /// tracepoint mode, older records.
        #[serde(default)]
        cgroup_id: u64,
    },
    /// Tappa 10.9 step 1: one process crossed the mass-write threshold
    /// (`OPEN_MASS_WRITE_MIN` write-opens within the window), counted in
    /// the kernel by the file-open sensor on LSM `file_open`. Replaces
    /// counting every write `FileOpen` in userland; carve-outs (sysfs,
    /// procfs, …, `/run/systemd`, the writer's own runtime dir) are
    /// applied in the kernel.
    MassWrite {
        pid: u32,
        uid: u32,
        comm: String,
        /// Write-opens in the window when the threshold was crossed.
        count: u32,
        /// The write-open that crossed it (absolute path when resolved).
        filename: String,
        timestamp_ns: u64,
        /// External audit POS-002: the threshold crossed is the one of
        /// write-opens of files that existed before the open (no
        /// `FMODE_CREATED`) — rewriting files in place, the shape of
        /// encryption — not only of write-opens.
        #[serde(default)]
        overwrites: bool,
        /// External audit EBPF-011: the overwrites crossed the threshold of
        /// the writer's cgroup — its processes together, each below its own
        /// — and `count` is the cgroup's overwrites in the window.
        #[serde(default)]
        cgroup_window: bool,
        /// Lot 282 (the review of #500, C1): an overwrite crossing that
        /// needed files under 4 KiB (`MASS_OVERWRITE_SMALL`) — encryption in
        /// place of small documents, or a build rewriting its own small
        /// outputs: the posture counts it outside an authenticated session
        /// only, the ransomware tracker not at all.
        #[serde(default)]
        small_files: bool,
        /// Lot 282 (the review of #500, C1): the writer's cgroup v2 id, as
        /// the kernel read it (0 when unknown, 1 the root): the posture
        /// pairs a replacement's halves within one cgroup.
        #[serde(default)]
        cgroup_id: u64,
        /// Lot 283c: whose own data every file the crossing's window
        /// counted was, as the kernel judged each
        /// (`common::wire::open_sensor::own_data`: 0 none, 1 a service
        /// account's, 2 a person's cache, 3 and up a listed daemon's
        /// directory). Only the posture's mass-write arm reads it; the
        /// ransomware tracker counts every crossing.
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        own_data: u8,
    },
    /// Lab PR 225: one process crossed a rename or an unlink burst
    /// threshold, counted in the kernel on `inode_rename` / `inode_unlink`
    /// for regular files, while the LSM file-open sensor is armed
    /// (`wire::open_sensor::open_reason::MASS_RENAME`, `MASS_UNLINK`). Read
    /// by the ransomware signal (NN-L-IMP-001/002).
    FileBurst {
        pid: u32,
        uid: u32,
        comm: String,
        kind: FileBurstKind,
        /// Renames of the streak, or unlinks, in the window when the
        /// threshold was crossed.
        count: u32,
        /// [`FileBurstKind::RenameExtension`]: the renames that appended
        /// the extension to the whole old name. 0 otherwise.
        appended: u32,
        /// [`FileBurstKind::RenameExtension`]: how often the old extension
        /// changed from one counted rename to the next — originals of
        /// different kinds. 0 otherwise.
        sources: u32,
        /// The file that crossed it: the renamed file's new name, or the
        /// unlinked file (absolute path when resolved).
        filename: String,
        timestamp_ns: u64,
        /// Lot 282 (the review of #500, C1): the process's cgroup v2 id, as
        /// the kernel read it (0 when unknown, 1 the root).
        #[serde(default)]
        cgroup_id: u64,
        /// Lot 283c: an unlink burst's own-data summary, as `MassWrite`'s
        /// (the originals destroyed in the window); 0 for a rename burst.
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        own_data: u8,
    },
    /// Lab PR 225 (CM-18): a signal that stops or ends a process, sent to
    /// the main process of another security tool of the host (the list
    /// `security-tools.v1`), seen on `task_kill` and never refused
    /// (`wire::open_sensor::open_reason::DEFENDER_SIGNAL`). `pid` is the
    /// sender. Read by NN-L-EVA-003.
    DefenderSignal {
        pid: u32,
        uid: u32,
        comm: String,
        target_pid: u32,
        signal: u32,
        timestamp_ns: u64,
    },
    /// Pre-exec event: one per binfmt pass of LSM `bprm_check_security`
    /// (Tappa 10.9 step 2), or one per `execve` in tracepoint mode.
    ExecCheck {
        pid: u32,
        ppid: u32,
        uid: u32,
        comm: String,
        /// The caller's string (`bprm->filename`).
        filename: String,
        timestamp_ns: u64,
        /// The file this pass examines (empty in tracepoint mode).
        #[serde(default)]
        exe: ExeIdentity,
    },
    /// Kernel module load (BUG-034) — BPF-LSM `kernel_read_file`
    /// (finit_module) / `kernel_load_data` (init_module). The LOAD is
    /// the rootkit-LKM chokepoint that FIM-008 (file path) + R011 (tool
    /// exec) both miss. Scored by R018.
    ModuleLoad {
        method: ModuleLoadMethod,
        loader_pid: u32,
        loader_uid: u32,
        loader_comm: String,
        parent_comm: String,
        /// Non-forgeable `PF_KTHREAD` on the loader's real parent — a
        /// kernel-driven (boot / hot-plug) load. R018 exempts it.
        #[serde(default)]
        parent_is_kthread: bool,
        /// Reconstructed source `.ko` path (finit_module). `None` for
        /// init_module (legacy buffer load — no file).
        path: Option<String>,
        timestamp_ns: u64,
        /// Lot 285: what the kernel made of the load, judging the file
        /// (`common::module_judge`). `NotJudged` on older records and
        /// from an older eBPF object.
        #[serde(default)]
        verdict: ModuleLoadVerdict,
        /// Lot 285: the file the kernel judged (finit_module), as it read
        /// it. `None` for init_module and on older records.
        #[serde(default)]
        file: Option<ModuleFileFacts>,
    },
    /// A `bpf()` syscall of interest by a process that is not the agent or
    /// the watchdog (LSM hook `bpf`): program load, attach, link create /
    /// detach, handle-by-id on the agent's own objects. The BPF ecosystem is
    /// both the agent's tool and an attacker's (rootkits, map tampering);
    /// scored by NN-L-BPF-001/002. Denials of writes to the agent's maps
    /// travel as `FsProtectDenial` with `FS_OP_BPF_MAP`.
    BpfSyscall {
        pid: u32,
        uid: u32,
        comm: String,
        /// uapi `bpf_cmd` or a synthetic `BPF_CMD_*` value.
        cmd: u32,
        /// Command-specific argument (see `BpfSyscallRaw::arg`).
        arg: u32,
        timestamp_ns: u64,
    },
    /// io_uring ring created or used (tracepoints `io_uring_create`,
    /// `io_uring_submit_{req,sqe}`), aggregated per pid in kernel: the
    /// asynchronous I/O channel syscall-centric sensors miss — file and
    /// network operations queued through a ring never pass through
    /// `openat`/`connect`/`sendto`. Scored by NN-L-IOU-001/002.
    IoUring {
        /// `true` = ring creation; `false` = activity on an existing ring.
        created: bool,
        pid: u32,
        uid: u32,
        comm: String,
        /// Opcode classes seen since the pid's first submission
        /// (`IOURING_CLASS_*` bitmap); ring `flags` for a creation.
        classes: u32,
        /// Submissions since the previous record; `sq_entries` for a creation.
        count: u32,
        /// Last `IORING_OP_*` number.
        last_opcode: u8,
        /// Submitted by the SQPOLL kernel thread on behalf of the process.
        sq_thread: bool,
        timestamp_ns: u64,
    },
    /// Outbound TCP connect attempt (kprobe `tcp_v[46]_connect`).
    TcpConnect {
        pid: u32,
        uid: u32,
        comm: String,
        family: u8,
        src_addr: [u8; ADDR_LEN],
        src_port: u16,
        dst_addr: [u8; ADDR_LEN],
        dst_port: u16,
        timestamp_ns: u64,
        /// Lot 352: the connecting process's fork record when it executed
        /// nothing since its fork ([`ForkRecord`]).
        #[serde(default, skip_serializing_if = "ForkRecord::is_unknown")]
        fork: ForkRecord,
    },
    /// DNS query (kprobe `udp_sendmsg` filtered to dest port 53).
    DnsQuery {
        pid: u32,
        uid: u32,
        comm: String,
        /// FP-3 (NN-L-NET-004/-005/-014 originator attribution):
        /// kernel-resolved `/proc/<pid>/exe` of the UDP/53 *sender*,
        /// populated best-effort in
        /// [`crate`]'s `pump_dns_query` (mirrors the FIM drain's
        /// `modifier_exe` — NEVER `comm`, which is
        /// `prctl(PR_SET_NAME)`-spoofable and here would grant a forged
        /// resolver kill-immunity). `None` on a resolve miss (sender
        /// already exited / link unreadable) → the attribution layer
        /// treats a `None` sender as a non-forwarder, failing toward
        /// today's behaviour. `#[serde(default)]` keeps pre-FP-3
        /// serialized `DnsQuery` records deserialisable.
        #[serde(default)]
        exe: Option<String>,
        query_name: String,
        query_type: u16,
        dns_server: [u8; ADDR_LEN],
        family: u8,
        timestamp_ns: u64,
        /// Tappa 10.9 step 3: the name does not end inside the bytes the
        /// socket-buffer sensor could read — the rest is in page fragments
        /// (a corked send, UDP GSO, zero copy) or the datagram is not a DNS
        /// query. `query_name` holds the part that was read. Resolvers send
        /// a query in one piece; NET-004 records it. Always `false` in
        /// `--dns-sensor sendmsg` mode.
        #[serde(default)]
        qname_partial: bool,
        /// Lot 340 (the alpha's daily false positives): the sender is a
        /// known resolver proven by its identity, not by its name — the
        /// host's packaged resolver (`exe`'s basename one of
        /// `KNOWN_RESOLVER_PROGRAMS`, its image the host's file at that path:
        /// device and inode), or the cluster's CoreDNS as its container
        /// runtime records it (namespace `kube-system`, a `coredns` image,
        /// `/coredns`). NN-L-NET-004/-005/-014 treat its queries as forwarded
        /// legs; a process that only bears a resolver's name is judged as
        /// any sender. Set by the DNS pump; `false` in older records.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        known_resolver: bool,
    },
    /// Tappa 7 inode-protection LSM hook denied a modification of a
    /// protected filesystem object. By construction this means
    /// someone (often root) attempted to delete, rename, chmod,
    /// chown, or `chattr` the agent's own state directory.
    FsProtectDenial {
        pid: u32,
        uid: u32,
        comm: String,
        target_dev: u64,
        target_ino: u64,
        operation: FsProtectOperation,
        timestamp_ns: u64,
    },
    /// Tappa 9 (C4) — file-integrity drift detected by the
    /// observe-only FIM LSM hooks. The drain loop has already
    /// re-hashed the target + diffed against the baseline DB;
    /// emission here means the file actually changed. C5 rule
    /// matchers consume this variant.
    Fim(crate::wire::FimEvent),
    /// Tappa 9.5 (K3) — canary token access detected by the
    /// inline detector filter. The filter has already
    /// (a) verified the (dev,ino) / exe path / port matches a
    /// deployed canary in the K2 registry, (b) marked the
    /// canary as `tripped` (idempotent per §12 Q2), and
    /// (c) appended a `CanaryAccessEntry` to the chained
    /// `canary_access.jsonl` access log. The K5 rule layer
    /// (NN-L-CANARY-001..004) consumes this variant —
    /// always Critical + KillProcessTree + posture→COMBAT
    /// by design §6 zero-FP contract.
    ///
    /// **Precedence over `Event::Fim`** (§12 Q9 OPTION B
    /// inline-filter lock-in): when the detector returns
    /// `Some(CanaryTripped)` for an inbound `Event::Fim` /
    /// `Event::ProcessSpawn`, `main::process_event` REPLACES
    /// the source event with the canary event AND skips the
    /// FIM rule layer — so an NN-L-CANARY-004 trip on a
    /// credential canary never double-fires alongside an
    /// NN-L-FIM-011 read alert.
    CanaryTripped {
        /// Per-canary stable ID from the K2 registry (`SHA-256
        /// (name || ":" || deployed_at_unix)[..16]` rendered as
        /// 32 hex chars).
        canary_id: String,
        /// Operator-supplied human-readable canary name.
        canary_name: String,
        /// Kind of canary that tripped — drives K5 rule
        /// selection (NN-L-CANARY-001 File / -002 Process /
        /// -003 Network / -004 Credential).
        canary_type: CanaryTypeTag,
        /// What the agent observed the accessor doing.
        access_kind: CanaryAccessKind,
        /// Process triple at access time. The K5 rules use
        /// these to dispatch the `KillProcessTree` response.
        accessor_pid: u32,
        accessor_uid: u32,
        accessor_comm: alloc::string::String,
        /// `/proc/<pid>/exe` of the accessor if userland
        /// could resolve it at detect time. Best-effort.
        accessor_exe: Option<alloc::string::String>,
        /// Monotonic-clock ns from the source event
        /// (`Event::Fim::timestamp_ns` or
        /// `Event::ProcessSpawn::timestamp_ns`). Preserved
        /// across the canary-precedence remap so the trip
        /// record's wall-clock context isn't lost.
        timestamp_ns: u64,
        /// External audit DEC-004: the first access to this canary since it
        /// was deployed (design §7.5, §12 Q2). Only the first one is a trip
        /// the K5 rules respond to; every access is in the signed
        /// `canary_access.jsonl` chain all the same. A record written before
        /// the field existed reads as a first trip.
        #[serde(default = "canary_first_trip_default")]
        first_trip: bool,
        /// Lot 352 (the re-check of #561, N1): the accessor's start
        /// (`task->start_time`, `CLOCK_MONOTONIC` ns) when the source event
        /// said it — an open's reader (`FimEvent::modifier_start`), an exec's
        /// process, a connect of a process that executed nothing since its
        /// fork — else 0. The chains tag the trip with it, as a credential
        /// read.
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        accessor_start_ns: u64,
    },
    /// Tappa 10 (N3) — userland-finalised network flow. The
    /// agent's `net::flow_tracker` stitches the BPF-side
    /// connect kprobe + tcp_close fexit (N2) into one
    /// [`crate::wire::NetFlowEvent`] per closed flow, OR
    /// emits one per outbound UDP send. N6 rules
    /// (NN-L-NET-001..009) consume this variant.
    NetFlow(crate::wire::NetFlowEvent),
    /// Tappa 10 (N2) — TCP listener observation (kprobe on
    /// `inet_csk_listen_start`). Emitted unconditionally per
    /// §13 Q6 (forensic-visibility lock-in); the rule layer
    /// (NN-L-NET-006) applies the operator-tunable comm + port
    /// allowlist filter.
    NetListener(crate::wire::NetListenerEvent),
    /// Review 78: DNS queries the kernel held back from one process (its
    /// DNS budget ran out) or from its user (`uid_level`: the user's
    /// budget ran out, across processes). Carried by the process's next
    /// DNS record, so it is attributed and never silent: a process that
    /// floods DNS to keep its own tunnel queries out of the records is
    /// itself flagged (NN-L-NET-020).
    DnsFlood {
        pid: u32,
        uid: u32,
        comm: String,
        /// Kernel-resolved `/proc/<pid>/exe` (best-effort), as for
        /// `DnsQuery`.
        #[serde(default)]
        exe: Option<String>,
        held: u32,
        uid_level: bool,
        timestamp_ns: u64,
    },
    /// External audit EBPF-013: records the kernel held back from one
    /// process (its record budget for `source` ran out) or from its user
    /// (`uid_level`: the user's budget ran out, across processes). Carried
    /// by the process's next record of the same sensor, so the loss is
    /// attributed: a process that loops `listen()` or `io_uring_setup()`
    /// to push another process's records out of the ring is itself
    /// flagged (NN-L-NET-021).
    SensorFlood {
        source: FloodSource,
        pid: u32,
        uid: u32,
        comm: String,
        /// Kernel-resolved `/proc/<pid>/exe` (best-effort).
        #[serde(default)]
        exe: Option<String>,
        held: u32,
        uid_level: bool,
        timestamp_ns: u64,
    },
    /// Lab PR 219 — an exploit post-condition found by the guard at the
    /// system-call boundary (`raw_syscalls/sys_enter`, `sys_exit` and the
    /// `commit_creds` / `switch_task_namespaces` / `set_fs_root` hooks): a
    /// task that was not fully privileged gained credentials, or left its
    /// namespaces or its root, with no legitimate mechanism for that call.
    /// Recorded by NN-L-EPG-001 (credentials) and NN-L-EPG-002 (namespaces
    /// and root) outside the engine: in enforce mode the kernel already
    /// sent `SIGKILL` before the task returned to user mode.
    ExploitPostcondition {
        kind: EpgKind,
        /// Enforce mode: `SIGKILL` was sent at the hook (`false` in detect
        /// mode, and when the signal could not be sent: `kill_failed`).
        killed: bool,
        #[serde(default)]
        kill_failed: bool,
        /// Thread group and thread.
        pid: u32,
        tid: u32,
        /// Host real uid at the snapshot.
        uid: u32,
        comm: String,
        /// The call the change happened in, by number in its ABI.
        abi: SyscallAbi,
        syscall: u32,
        /// `epg::mech` bits seen during the call.
        mechanisms: u32,
        before: CredView,
        after: CredView,
        /// `ns.inum` before → after (0 when not read).
        mnt_ns: (u32, u32),
        pid_ns: (u32, u32),
        net_ns: (u32, u32),
        /// Another `struct cred` (a replaced pointer) rather than a write
        /// into the same one.
        cred_replaced: bool,
        root_changed: bool,
        fs_changed: bool,
        /// Found at the next `sys_enter`: the call never reached `sys_exit`.
        exit_bypassed: bool,
        timestamp_ns: u64,
        /// Lab fault injection (`debug-trigger` build): nothing changed.
        #[serde(default)]
        injected: bool,
        /// Which guard caught it (lite, the default, or strict).
        #[serde(default)]
        variant: GuardVariant,
        /// Where: a system-call boundary (strict), a mechanism hook, or a
        /// use point (lite: `capable`, exec, `file_open`).
        #[serde(default)]
        caught_at: CatchPoint,
        /// Lite, degraded evidence: the task's record was lost (task map
        /// eviction) and re-taken here, and what it holds (`after`, equal
        /// to `before`) holds privilege no mechanism is known to have
        /// given. Recorded only, never refused or killed.
        #[serde(default)]
        baseline_lost: bool,
        /// Lite: `before` is a snapshot re-taken after a lost record (here
        /// or earlier), not the one fork and the mechanisms kept.
        #[serde(default)]
        rebaselined: bool,
    },
    /// Lot 275 (C07), appended (the variants before keep their place in
    /// every encoding) — an inbound TCP connection, with the same flow
    /// attribution as an outbound one: its row at the accept
    /// ([`crate::telemetry::FlowPhase::Connect`], the accepting process)
    /// and at the close ([`crate::telemetry::FlowPhase::Closed`], the byte
    /// counters). `src_*` is the peer that connected, `dst_*` the local
    /// listener's end (the initiator first, as the outbound rows have it).
    /// A variant of its own: the rules of outbound flows never read it.
    NetInbound(crate::wire::NetFlowEvent),
    /// Lot 275 (C07) — a DNS response a process received (the receiver's
    /// context: the application on a stub-resolver host, the local
    /// resolver for its upstream leg), decoded by the parse worker.
    DnsAnswer(crate::telemetry::DnsAnswerEvent),
    /// Lot 275 (C07) — the TLS ClientHello an outbound flow began with, its
    /// JA3 and JA4 computed by the parse worker (NN-L-NET-003 judges it).
    TlsClientHello(crate::telemetry::TlsHelloEvent),
    /// Lot 2.3a, appended (the variants before keep their place in every
    /// encoding) — a record of the trusted-installer window's own ring
    /// (`wire::WINDOW_EVENTS_MAP_NAME`, [`crate::wire::WindowEventRaw`]):
    /// the window closed by the kernel, a member that left the tree, an
    /// outsider refused while the window is open (the design's section 7).
    /// NN-L-AT-002 signs each one, outside the engine as a denial is; a
    /// refusal is also its own denial record ([`Event::FsProtectDenial`],
    /// which the posture weighs), so this record raises no trigger.
    WindowRecord {
        /// The actor's tgid: the outsider refused, the member that left the
        /// tree (or the child left outside it), the root whose exit or
        /// eviction closed the window.
        tgid: u32,
        /// The actor's start (`wire::start_ticks`: `USER_HZ` ticks of
        /// `CLOCK_BOOTTIME`, as `/proc/<pid>/stat` gives it).
        start_ticks: u64,
        /// The window's generation (0: none open).
        generation: u64,
        /// What the record is.
        kind: WindowRecordKind,
        /// Its context class (the design's section 7).
        class: WindowClass,
        /// The denial code of a refusal ([`WindowRecordKind::OutsiderRefused`]);
        /// `None` for a record that refuses nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation: Option<FsProtectOperation>,
        /// What the record is about, by its kind: a refusal's target (an
        /// inode, a tgid), an eviction's reason (low byte,
        /// `window_tree::EVICT_*`) and file verdict (second byte), a
        /// close's cause (`window_tree::CLOSE_*`).
        detail: u64,
        /// Lot 2.8h: a refusal's device, the low 32 bits of its denial's
        /// `target_dev` (`wire::WindowEventRaw::target_dev`); 0 for a record
        /// that refuses nothing.
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        target_dev: u32,
        /// The ring's per-CPU sequence number, from 1: a gap is a record the
        /// ring could not take (`wire::WINDOW_EVENT_DROPS_MAP_NAME`).
        seq: u64,
        /// The CPU that wrote it (the sequence's).
        cpu: u32,
        /// `CLOCK_BOOTTIME` ns.
        boot_ns: u64,
        /// Lot 2.8g (the review of #688, D): an outsider's refused change of
        /// a file ([`FsProtectOperation::changes_a_file`]) — the frozen
        /// place its object is (`target_dev`, `detail`: the frozen object
        /// itself, the frozen directory the kernel's walk met above it, or
        /// the directory that holds a frozen name), one of the window's
        /// frozen paths as the window's pump found it on this host when the
        /// record came. `None`: not one of them (an object below a frozen
        /// place, one put at a frozen name inside the window, a file the
        /// agent protects outside any window too), or not a file's refusal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frozen_place: Option<String>,
        /// Lot 2.8g (the review of #688, D): the root of the window an
        /// outsider's change of a file was refused in, as the window's pump
        /// read it while the window of the record's generation was open
        /// (`None`: not read — the window closed since, no slot to read, or
        /// not a file's refusal).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_root: Option<WindowRoot>,
    },
}

/// Lot 2.8g (the review of #688, D): the root of a trusted-installer window
/// per process tree, as an outsider's refusal names it
/// ([`Event::WindowRecord`]'s `window_root`): the process the window's
/// grant names — what the window is for (`unattended-upgr`, `dnf-automatic`,
/// `apt`) — so that the owner of the refused change (configuration
/// management) knows whose window it met.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRoot {
    /// Its tgid, as the window's grant names it.
    pub tgid: u32,
    /// Its start (`wire::start_ticks`), as the grant names it.
    pub start_ticks: u64,
    /// Its name (`/proc/<tgid>/stat`'s `comm`), read while the process of
    /// that tgid had the grant's start; `None`: not read (gone, another
    /// process on its tgid, unreadable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
}

/// Lot 2.3a: [`Event::WindowRecord`]'s kind (`wire::WINDOW_EVENT_*`, by the
/// names of `wire::WINDOW_EVENT_KINDS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WindowRecordKind {
    Grant,
    Renewal,
    /// The kernel closed the window (its root exited or left the tree).
    Close,
    ControlledStop,
    LeaseArmed,
    LeaseUsed,
    /// A member left the tree (or, `window_tree::EVICT_FULL`, a member's
    /// child was left outside it).
    Eviction,
    GraceClose,
    /// A process outside the tree refused while the window is open.
    OutsiderRefused,
    /// Lot 2.8g's third re-check (N2): a member's change refused by the
    /// freeze of the system code (a file put there while mapped shared
    /// and writable, or unmarkable), by the place it was put.
    MemberRefused,
    /// A kind this build does not know (forward-compatible).
    Unknown(u8),
}

impl WindowRecordKind {
    pub fn from_wire(byte: u8) -> Self {
        use crate::wire::{
            WINDOW_EVENT_CLOSE, WINDOW_EVENT_CONTROLLED_STOP, WINDOW_EVENT_EVICTION,
            WINDOW_EVENT_GRACE_CLOSE, WINDOW_EVENT_GRANT, WINDOW_EVENT_LEASE_ARMED,
            WINDOW_EVENT_LEASE_USED, WINDOW_EVENT_MEMBER_REFUSED, WINDOW_EVENT_OUTSIDER_REFUSED,
            WINDOW_EVENT_RENEWAL,
        };
        match byte {
            WINDOW_EVENT_GRANT => Self::Grant,
            WINDOW_EVENT_RENEWAL => Self::Renewal,
            WINDOW_EVENT_CLOSE => Self::Close,
            WINDOW_EVENT_CONTROLLED_STOP => Self::ControlledStop,
            WINDOW_EVENT_LEASE_ARMED => Self::LeaseArmed,
            WINDOW_EVENT_LEASE_USED => Self::LeaseUsed,
            WINDOW_EVENT_EVICTION => Self::Eviction,
            WINDOW_EVENT_GRACE_CLOSE => Self::GraceClose,
            WINDOW_EVENT_OUTSIDER_REFUSED => Self::OutsiderRefused,
            WINDOW_EVENT_MEMBER_REFUSED => Self::MemberRefused,
            other => Self::Unknown(other),
        }
    }

    /// The name the records carry (`wire::window_event_kind_name`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Renewal => "renewal",
            Self::Close => "close",
            Self::ControlledStop => "controlled_stop",
            Self::LeaseArmed => "lease_armed",
            Self::LeaseUsed => "lease_used",
            Self::Eviction => "eviction",
            Self::GraceClose => "grace_close",
            Self::OutsiderRefused => "outsider_refused",
            Self::MemberRefused => "member_refused",
            Self::Unknown(_) => "unknown",
        }
    }
}

impl core::fmt::Display for WindowRecordKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown(b) => write!(f, "unknown({b})"),
            other => f.write_str(other.as_str()),
        }
    }
}

/// Lot 2.3a: a window record's context class (`wire::DENIAL_WINDOW_*`, by
/// the names of `wire::DENIAL_WINDOW_CLASSES`; the design's section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WindowClass {
    /// No window was open.
    NoWindow,
    /// An outsider refused while a window is open (High; lot 2.8h: a
    /// read-mode access Low, as NN-L-AT-001 signs every one — of the
    /// agent's family or of a member, the record does not tell which).
    Outsider,
    /// A member the window keeps a refusal for (High, never lower).
    Kept,
    /// A member's act the window let through (Low).
    InTree,
    /// PID 1's action through a lease (Low).
    Pid1Lease,
    /// A member that left the tree (High, never lower).
    ExecEvicted,
    /// A class this build does not know (forward-compatible).
    Unknown(u8),
}

impl WindowClass {
    pub fn from_wire(byte: u8) -> Self {
        use crate::wire::{
            DENIAL_WINDOW_EXEC_EVICTED, DENIAL_WINDOW_IN_TREE, DENIAL_WINDOW_KEPT,
            DENIAL_WINDOW_NONE, DENIAL_WINDOW_OUTSIDER, DENIAL_WINDOW_PID1_LEASE,
        };
        match byte {
            DENIAL_WINDOW_NONE => Self::NoWindow,
            DENIAL_WINDOW_OUTSIDER => Self::Outsider,
            DENIAL_WINDOW_KEPT => Self::Kept,
            DENIAL_WINDOW_IN_TREE => Self::InTree,
            DENIAL_WINDOW_PID1_LEASE => Self::Pid1Lease,
            DENIAL_WINDOW_EXEC_EVICTED => Self::ExecEvicted,
            other => Self::Unknown(other),
        }
    }

    /// The wire byte.
    pub const fn to_wire(&self) -> u8 {
        use crate::wire::{
            DENIAL_WINDOW_EXEC_EVICTED, DENIAL_WINDOW_IN_TREE, DENIAL_WINDOW_KEPT,
            DENIAL_WINDOW_NONE, DENIAL_WINDOW_OUTSIDER, DENIAL_WINDOW_PID1_LEASE,
        };
        match self {
            Self::NoWindow => DENIAL_WINDOW_NONE,
            Self::Outsider => DENIAL_WINDOW_OUTSIDER,
            Self::Kept => DENIAL_WINDOW_KEPT,
            Self::InTree => DENIAL_WINDOW_IN_TREE,
            Self::Pid1Lease => DENIAL_WINDOW_PID1_LEASE,
            Self::ExecEvicted => DENIAL_WINDOW_EXEC_EVICTED,
            Self::Unknown(b) => *b,
        }
    }

    /// The name the records carry.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NoWindow => "no-window",
            Self::Outsider => "outsider-during-window",
            Self::Kept => "kept-in-window",
            Self::InTree => "in-tree",
            Self::Pid1Lease => "pid1-lease",
            Self::ExecEvicted => "exec-evicted",
            Self::Unknown(_) => "unknown",
        }
    }

    /// `wire::window_class_never_softened`: a record of this class is never
    /// below High — an outsider's refusal, a kept refusal, an eviction.
    pub const fn never_softened(&self) -> bool {
        crate::wire::window_class_never_softened(self.to_wire())
    }
}

impl core::fmt::Display for WindowClass {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown(b) => write!(f, "unknown({b})"),
            other => f.write_str(other.as_str()),
        }
    }
}

/// Lab PR 219: what the exploit post-condition guard found (`epg::kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpgKind {
    CredNoMechanism,
    CredFromSyscall,
    NsNoMechanism,
    NsFromSyscall,
    RootNoMechanism,
    RootFromSyscall,
    FsSwapped,
    CredBetweenSyscalls,
    CredOutsideSyscall,
    Unknown(u8),
}

impl EpgKind {
    pub fn from_wire(k: u8) -> Self {
        use crate::epg::kind as k_;
        match k {
            k_::CRED_NO_MECHANISM => Self::CredNoMechanism,
            k_::CRED_FROM_SYSCALL => Self::CredFromSyscall,
            k_::NS_NO_MECHANISM => Self::NsNoMechanism,
            k_::NS_FROM_SYSCALL => Self::NsFromSyscall,
            k_::ROOT_NO_MECHANISM => Self::RootNoMechanism,
            k_::ROOT_FROM_SYSCALL => Self::RootFromSyscall,
            k_::FS_SWAPPED => Self::FsSwapped,
            k_::CRED_BETWEEN_SYSCALLS => Self::CredBetweenSyscalls,
            k_::CRED_OUTSIDE_SYSCALL => Self::CredOutsideSyscall,
            other => Self::Unknown(other),
        }
    }

    /// Credentials (NN-L-EPG-001, T1068) rather than namespaces or root
    /// (NN-L-EPG-002, T1611). An unknown byte counts as credentials: the
    /// stronger rule records it.
    pub fn is_credential(&self) -> bool {
        !matches!(
            self,
            Self::NsNoMechanism
                | Self::NsFromSyscall
                | Self::RootNoMechanism
                | Self::RootFromSyscall
                | Self::FsSwapped
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CredNoMechanism => "cred_no_mechanism",
            Self::CredFromSyscall => "cred_from_syscall",
            Self::NsNoMechanism => "ns_no_mechanism",
            Self::NsFromSyscall => "ns_from_syscall",
            Self::RootNoMechanism => "root_no_mechanism",
            Self::RootFromSyscall => "root_from_syscall",
            Self::FsSwapped => "fs_swapped",
            Self::CredBetweenSyscalls => "cred_between_syscalls",
            Self::CredOutsideSyscall => "cred_outside_syscall",
            Self::Unknown(_) => "unknown",
        }
    }

    /// One line for the verdict's reasoning.
    pub fn describe(&self) -> &'static str {
        match self {
            Self::CredNoMechanism => {
                "credentials gained with no commit_creds during the call (a write into the \
                 task's struct cred, or its pointer replaced)"
            }
            Self::CredFromSyscall => {
                "commit_creds gave privileges on behalf of a system call that never changes \
                 them (the commit_creds(prepare_kernel_cred(...)) of a kernel exploit)"
            }
            Self::NsNoMechanism => "namespaces replaced with no switch_task_namespaces",
            Self::NsFromSyscall => {
                "switch_task_namespaces on behalf of a system call that never switches them"
            }
            Self::RootNoMechanism => {
                "filesystem root changed with no set_fs_root, no pivot_root and no root change \
                 elsewhere on the host"
            }
            Self::RootFromSyscall => {
                "set_fs_root on behalf of a system call that never sets a root"
            }
            Self::FsSwapped => "the task's fs_struct replaced outside unshare(CLONE_FS)",
            Self::CredBetweenSyscalls => {
                "credentials gained between two system calls, or in a call that never reached \
                 its exit (an exploit's return path)"
            }
            Self::CredOutsideSyscall => {
                "commit_creds gave privileges outside any system call of a task that was not \
                 fully privileged"
            }
            Self::Unknown(_) => "an anomaly this agent does not know (newer eBPF object)",
        }
    }
}

/// Lab PR 219: which guard ran ([`Event::ExploitPostcondition`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardVariant {
    #[default]
    Lite,
    Strict,
}

impl GuardVariant {
    pub fn from_wire(v: u8) -> Self {
        if v == crate::epg::variant::STRICT {
            Self::Strict
        } else {
            Self::Lite
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Lite => "lite",
            Self::Strict => "strict",
        }
    }
}

/// Lab PR 219: where the guard caught it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatchPoint {
    SysEnter,
    SysExit,
    CommitCreds,
    SwitchNs,
    SetFsRoot,
    Capable,
    Exec,
    FileOpen,
    #[default]
    Unknown,
}

impl CatchPoint {
    pub fn from_wire(p: u8) -> Self {
        use crate::epg::point as p_;
        match p {
            p_::SYS_ENTER => Self::SysEnter,
            p_::SYS_EXIT => Self::SysExit,
            p_::COMMIT_CREDS => Self::CommitCreds,
            p_::SWITCH_NS => Self::SwitchNs,
            p_::SET_FS_ROOT => Self::SetFsRoot,
            p_::CAPABLE => Self::Capable,
            p_::EXEC => Self::Exec,
            p_::FILE_OPEN => Self::FileOpen,
            _ => Self::Unknown,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SysEnter => "sys_enter",
            Self::SysExit => "sys_exit",
            Self::CommitCreds => "commit_creds",
            Self::SwitchNs => "switch_task_namespaces",
            Self::SetFsRoot => "set_fs_root",
            Self::Capable => "capable()",
            Self::Exec => "exec (bprm_check_security)",
            Self::FileOpen => "file_open",
            Self::Unknown => "unknown",
        }
    }
    /// A lite use point: in enforce the use itself was refused.
    pub fn is_use_point(&self) -> bool {
        matches!(self, Self::Capable | Self::Exec | Self::FileOpen)
    }
}

/// Lab PR 219: the system-call ABI of [`Event::ExploitPostcondition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyscallAbi {
    X64,
    Ia32,
    X32,
    /// No system call (task work, interrupt context).
    None,
}

impl SyscallAbi {
    pub fn from_wire(a: u8) -> Self {
        match a {
            crate::epg::abi::X64 => Self::X64,
            crate::epg::abi::IA32 => Self::Ia32,
            crate::epg::abi::X32 => Self::X32,
            _ => Self::None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::X64 => "x86_64",
            Self::Ia32 => "i386",
            Self::X32 => "x32",
            Self::None => "none",
        }
    }

    fn wire(&self) -> u8 {
        match self {
            Self::X64 => crate::epg::abi::X64,
            Self::Ia32 => crate::epg::abi::IA32,
            Self::X32 => crate::epg::abi::X32,
            Self::None => crate::epg::abi::NONE,
        }
    }

    /// The name of a call the guard knows, else `None`.
    pub fn syscall_name(&self, nr: u32) -> Option<&'static str> {
        use crate::epg::{nr as n, nr32 as n32};
        let name = match (self, nr) {
            (Self::X64 | Self::X32, n::READ) => "read",
            (Self::X64 | Self::X32, n::WRITE) => "write",
            (Self::X64 | Self::X32, n::IOCTL) => "ioctl",
            (Self::X64 | Self::X32, n::SETSOCKOPT) => "setsockopt",
            (Self::X64 | Self::X32, n::CLONE) => "clone",
            (Self::X64 | Self::X32, n::FORK) => "fork",
            (Self::X64 | Self::X32, n::VFORK) => "vfork",
            (Self::X64, n::EXECVE) | (Self::X32, crate::epg::X32_EXECVE) => "execve",
            (Self::X64 | Self::X32, n::SETUID) => "setuid",
            (Self::X64 | Self::X32, n::SETGID) => "setgid",
            (Self::X64 | Self::X32, n::SETREUID) => "setreuid",
            (Self::X64 | Self::X32, n::SETREGID) => "setregid",
            (Self::X64 | Self::X32, n::SETGROUPS) => "setgroups",
            (Self::X64 | Self::X32, n::SETRESUID) => "setresuid",
            (Self::X64 | Self::X32, n::SETRESGID) => "setresgid",
            (Self::X64 | Self::X32, n::SETFSUID) => "setfsuid",
            (Self::X64 | Self::X32, n::SETFSGID) => "setfsgid",
            (Self::X64 | Self::X32, n::CAPSET) => "capset",
            (Self::X64 | Self::X32, n::PIVOT_ROOT) => "pivot_root",
            (Self::X64 | Self::X32, n::PRCTL) => "prctl",
            (Self::X64 | Self::X32, n::CHROOT) => "chroot",
            (Self::X64 | Self::X32, n::KEYCTL) => "keyctl",
            (Self::X64 | Self::X32, n::UNSHARE) => "unshare",
            (Self::X64 | Self::X32, n::SETNS) => "setns",
            (Self::X64 | Self::X32, n::BPF) => "bpf",
            (Self::X64, n::EXECVEAT) | (Self::X32, crate::epg::X32_EXECVEAT) => "execveat",
            (Self::X64 | Self::X32, n::IO_URING_ENTER) => "io_uring_enter",
            (Self::X64 | Self::X32, n::CLONE3) => "clone3",
            // Lot 292 (BUG-82): every i386 call the guard knows (`epg::nr32`),
            // the 16-bit uid calls under the name of the 32-bit one.
            (Self::Ia32, n32::FORK) => "fork",
            (Self::Ia32, n32::VFORK) => "vfork",
            (Self::Ia32, n32::CLONE) => "clone",
            (Self::Ia32, n32::CLONE3) => "clone3",
            (Self::Ia32, n32::IOCTL) => "ioctl",
            (Self::Ia32, n32::EXECVE) => "execve",
            (Self::Ia32, n32::EXECVEAT) => "execveat",
            (Self::Ia32, n32::CHROOT) => "chroot",
            (Self::Ia32, n32::PIVOT_ROOT) => "pivot_root",
            (Self::Ia32, n32::PRCTL) => "prctl",
            (Self::Ia32, n32::SETUID | n32::SETUID16) => "setuid",
            (Self::Ia32, n32::SETGID | n32::SETGID16) => "setgid",
            (Self::Ia32, n32::SETREUID | n32::SETREUID16) => "setreuid",
            (Self::Ia32, n32::SETREGID | n32::SETREGID16) => "setregid",
            (Self::Ia32, n32::SETGROUPS | n32::SETGROUPS16) => "setgroups",
            (Self::Ia32, n32::SETRESUID | n32::SETRESUID16) => "setresuid",
            (Self::Ia32, n32::SETRESGID | n32::SETRESGID16) => "setresgid",
            (Self::Ia32, n32::SETFSUID | n32::SETFSUID16) => "setfsuid",
            (Self::Ia32, n32::SETFSGID | n32::SETFSGID16) => "setfsgid",
            (Self::Ia32, n32::CAPSET) => "capset",
            (Self::Ia32, n32::UNSHARE) => "unshare",
            (Self::Ia32, n32::SETNS) => "setns",
            _ => return None,
        };
        Some(name)
    }

    /// `name(nr)` or `nr <n> (<abi>)` for the reasoning.
    pub fn describe_call(&self, nr: u32) -> String {
        if *self == Self::None || nr == crate::epg::NO_SYSCALL {
            return "no system call".to_string();
        }
        match self.syscall_name(nr) {
            Some(name) if *self == Self::X64 => format!("{name} ({nr})"),
            Some(name) => format!("{name} ({nr}, {})", self.as_str()),
            None => format!("system call {nr} ({})", self.as_str()),
        }
    }

    /// The changes this call may make legitimately (`epg::allowed`).
    pub fn allowed_changes(&self, nr: u32) -> u32 {
        crate::epg::allowed(self.wire(), nr)
    }
}

/// Lab PR 219: the credential the guard compares, as recorded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredView {
    pub uid: u32,
    pub gid: u32,
    pub suid: u32,
    pub sgid: u32,
    pub euid: u32,
    pub egid: u32,
    pub fsuid: u32,
    pub fsgid: u32,
    pub cap_permitted: u64,
    pub cap_effective: u64,
    /// `ns.inum` of the user namespace (0 when not read).
    pub user_ns: u32,
}

impl CredView {
    fn from_wire(ids: &[u32; 8], cap_permitted: u64, cap_effective: u64, user_ns: u32) -> Self {
        Self {
            uid: ids[0],
            gid: ids[1],
            suid: ids[2],
            sgid: ids[3],
            euid: ids[4],
            egid: ids[5],
            fsuid: ids[6],
            fsgid: ids[7],
            cap_permitted,
            cap_effective,
            user_ns,
        }
    }

    /// `uid=…/euid=…/suid=…/fsuid=… caps=…` for the reasoning.
    pub fn summary(&self) -> String {
        format!(
            "uid={} euid={} suid={} fsuid={} gid={} egid={} cap_eff={:#x} cap_prm={:#x} userns={}",
            self.uid,
            self.euid,
            self.suid,
            self.fsuid,
            self.gid,
            self.egid,
            self.cap_effective,
            self.cap_permitted,
            self.user_ns
        )
    }
}

impl From<&crate::wire::epg::EpgEventRaw> for Event {
    fn from(raw: &crate::wire::epg::EpgEventRaw) -> Self {
        use crate::wire::epg::flags as f;
        Event::ExploitPostcondition {
            kind: EpgKind::from_wire(raw.kind),
            killed: raw.action == crate::epg::action::KILLED,
            kill_failed: raw.action == crate::epg::action::KILL_FAILED,
            pid: raw.pid,
            tid: raw.tid,
            uid: raw.before_ids[0],
            comm: crate::wire::cstr_lossy(&raw.comm).into_owned(),
            abi: SyscallAbi::from_wire(raw.abi),
            syscall: raw.nr,
            mechanisms: raw.mechanisms,
            before: CredView::from_wire(
                &raw.before_ids,
                raw.before_cap_permitted,
                raw.before_cap_effective,
                raw.before_user_ns,
            ),
            after: CredView::from_wire(
                &raw.after_ids,
                raw.after_cap_permitted,
                raw.after_cap_effective,
                raw.after_user_ns,
            ),
            mnt_ns: (raw.before_mnt_ns, raw.after_mnt_ns),
            pid_ns: (raw.before_pid_ns, raw.after_pid_ns),
            net_ns: (raw.before_net_ns, raw.after_net_ns),
            cred_replaced: raw.flags & f::CRED_REPLACED != 0,
            root_changed: raw.flags & f::ROOT_CHANGED != 0,
            fs_changed: raw.flags & f::FS_CHANGED != 0,
            exit_bypassed: raw.flags & f::EXIT_BYPASSED != 0,
            timestamp_ns: raw.timestamp_ns,
            injected: raw.flags & f::INJECTED != 0,
            variant: GuardVariant::from_wire(raw.variant),
            caught_at: CatchPoint::from_wire(raw.point),
            baseline_lost: raw.flags & f::BASELINE_LOST != 0,
            rebaselined: raw.flags & f::REBASELINED != 0,
        }
    }
}

/// External audit EBPF-013: the sensor whose kernel record budget held
/// records back ([`Event::SensorFlood`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloodSource {
    /// `inet_csk_listen_start` (TCP `listen()`).
    Listen,
    /// `io_uring_create` (`io_uring_setup()`).
    IoUringCreate,
    /// Lot 275: `inet_csk_accept` (an inbound connection accepted).
    Accept,
    /// Lot 275: a DNS response received.
    DnsAnswer,
    /// Lot 275: a TLS ClientHello sent.
    TlsHello,
}

impl FloodSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Listen => "listen",
            Self::IoUringCreate => "io_uring_create",
            Self::Accept => "accept",
            Self::DnsAnswer => "dns_answer",
            Self::TlsHello => "tls_hello",
        }
    }
}

/// External audit EBPF-013: the [`Event::SensorFlood`]s a record carries —
/// one for the process's held count, one for its user's, each only when
/// nonzero.
pub fn sensor_floods(
    source: FloodSource,
    pid: u32,
    uid: u32,
    comm: &str,
    held: u32,
    held_uid: u32,
    timestamp_ns: u64,
) -> [Option<Event>; 2] {
    let flood = |held: u32, uid_level: bool| {
        (held != 0).then(|| Event::SensorFlood {
            source,
            pid,
            uid,
            comm: comm.to_string(),
            exe: None,
            held,
            uid_level,
            timestamp_ns,
        })
    };
    [flood(held, false), flood(held_uid, true)]
}

/// External audit EBPF-013: the floods an io_uring record carries (CREATE
/// records only; ACTIVITY records are aggregated, not budgeted).
pub fn io_uring_floods(raw: &crate::wire::IoUringRaw) -> [Option<Event>; 2] {
    if raw.kind != crate::wire::IOURING_KIND_CREATE {
        return [None, None];
    }
    sensor_floods(
        FloodSource::IoUringCreate,
        raw.pid,
        raw.uid,
        &crate::wire::cstr_lossy(&raw.comm),
        raw.held,
        raw.held_uid,
        raw.timestamp_ns,
    )
}

/// Std-side mirror of [`crate::wire::admin_signed_payload::
/// CanaryTypeWire`] for `Event::CanaryTripped`. Same 4
/// variants in the same order; identical serde wire bytes.
/// Distinct type so the std-only `Event` enum doesn't pull in
/// the wire-protocol `SignedPayloadError` dependency tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanaryTypeTag {
    File,
    Process,
    Network,
    Credential,
}

/// What kind of access tripped a canary. Drives K3 detector
/// dispatch + K5 rule reasoning text. Mirrors design §4.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanaryAccessKind {
    /// File or credential canary — `inode_file_open` LSM hook
    /// fired on the watched inode (the K3 detector intercepts
    /// the `Event::Fim` emit BEFORE the rule layer sees it
    /// per §12 Q9 inline-filter lock-in).
    FileOpen,
    /// Process canary — `sched_process_exec` tracepoint fired
    /// on the canary binary's path.
    ProcessExec,
    /// Network listener canary — the agent's own
    /// `TcpListener::accept()` returned (immediate-close per
    /// §12 Q6 lock-in; the connect itself is the signal).
    NetworkConnect,
}

/// Which inode operation the LSM hook denied. Wire-side these are
/// the `FS_OP_*` byte constants in [`crate::wire`]. Ordered and hashable:
/// the bus's per-uid cap counts each (operation, target) apart (R12b).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FsProtectOperation {
    /// `unlink(2)` — `rm` of a file inside or pointing at the
    /// protected set.
    Unlink,
    /// `rmdir(2)` — removal of a protected directory.
    Rmdir,
    /// `rename(2)` / `renameat2(2)` involving a protected inode on
    /// either side.
    Rename,
    /// `chmod` / `chown` / `truncate` via `notify_change`.
    Setattr,
    /// `ioctl(FS_IOC_SETFLAGS, ...)` — the `chattr -i` defense.
    Ioctl,
    /// at-authz-1: a write-intent `open(2)` of a WRITE-protected inode —
    /// the `file_open` deny that closes the `tee -a admin.pub` /
    /// in-place-`pwrite` gap.
    Write,
    /// Write handle on one of the agent's own BPF maps (BPF self-defence).
    BpfMap,
    /// A handle to one of the agent's own BPF links (by id or by pin)
    /// refused to a foreign process: the shape of `bpftool link detach`.
    BpfLink,
    /// A signal to a protected pid refused by the `task_kill` hook.
    Signal,
    /// A ptrace ATTACH-mode access to a protected pid refused.
    Ptrace,
    /// A kexec kernel image load refused (review 82).
    Kexec,
    /// External audit EVD-001: an open of the agent's private signing key
    /// by a process outside its family, a read included.
    Read,
    /// External audit EBPF-015: a new entry in one of the agent's
    /// directories (`open(O_CREAT)`, `creat`, a bpffs pin); the target is
    /// the directory.
    Create,
    /// A hard link made in one of the agent's directories.
    Link,
    /// A symlink made in one of the agent's directories.
    Symlink,
    /// A subdirectory made in one of the agent's directories.
    Mkdir,
    /// A device node, FIFO or socket made in one of the agent's
    /// directories.
    Mknod,
    /// An extended attribute (or, on 6.2+, a POSIX ACL) set or removed on
    /// a protected inode; `security.selinux` is not refused.
    Xattr,
    /// Lot 273: a protected process moved to another cgroup
    /// (`cgroup.procs` / `cgroup.threads`); the target is the moved tgid.
    CgroupMove,
    /// Lot 273: a write-open of a protected unit's `cgroup.kill` (or an
    /// ancestor slice's): the kernel kill of the whole cgroup.
    CgroupKill,
    /// Lot 273: a write-open of a protected unit's `cgroup.freeze` (or an
    /// ancestor slice's).
    CgroupFreeze,
    /// Lot 273b: a write of a resource file (`memory.max`, `cpu.max`,
    /// `pids.max`, …) of a protected unit's cgroup or of an ancestor
    /// slice's — any caller's but PID 1's, or PID 1's of another value than
    /// the one the file held at its registration (`systemctl set-property`).
    CgroupLimit,
    /// Lot 273b: a write to a cgroup v1 hierarchy (a v1 `freezer`) on a
    /// host whose systemd runs the unified hierarchy.
    CgroupV1,
    /// Lot 273b: a write of a protected process's `oom_score_adj` /
    /// `oom_adj`; the target is the protected tgid.
    OomAdj,
    /// Lot 273c: a protected process's resource limit changed by another
    /// (`prlimit`); `target_dev` is the resource, the target the tgid.
    Rlimit,
    /// Lot 273c: a protected process's scheduling policy, priority or CPU
    /// affinity changed by another (`chrt`, `taskset`).
    Sched,
    /// Lot 273c: a protected process's nice value changed by another
    /// (`renice`); `target_dev` is the value.
    Nice,
    /// Lot 273c: a protected process's I/O priority changed by another
    /// (`ionice`); `target_dev` is the value.
    Ioprio,
    /// Lot 277: NOT a refusal — a process moved into a cgroup the per-rule
    /// policy's exemptions name, by anyone but systemd's placement; the
    /// target is the moved tgid, `target_dev` the hash of the exemption's
    /// name (0: a destination too long to hash). The move went through;
    /// the moved process and what it starts are never exempt by cgroup or
    /// unit.
    CgroupJoin,
    /// Lot 273d: a global sysctl's write that aborts or starves the agent
    /// (overcommit, `pid_max`, `threads-max`, `max_map_count`, real-time
    /// throttling).
    Sysctl,
    /// Lot 280a: the same, refused by the `cgroup/sysctl` program on the
    /// kernel's copy of the write; `target_dev` the kind
    /// (`common::sysctl_judge::record_of`), `target_ino` the value.
    SysctlValue,
    /// Lot 280a: NOT a refusal — a guarded sysctl's write the signed
    /// per-sysctl opt-out alone let through; the target as
    /// [`Self::SysctlValue`]'s.
    SysctlOptOut,
    /// Lot 280b: a write of `/sys/kernel/debug/kprobes/enabled` (0 disarms
    /// every kprobe), refused whatever it carries; the target its inode.
    Kprobes,
    /// Lot 280b: a write of `/sys/kernel/security/lockdown` (a raise to
    /// `confidentiality` takes the kernel-memory helpers from the BPF
    /// programs loaded after it), refused whatever it carries; the target
    /// its inode.
    Lockdown,
    /// Lot 280b: NOT a refusal — a taint flag of foreign code entering the
    /// kernel appeared while the agent runs (`common::kernel_taint`):
    /// `target_dev` the new flags, `target_ino` the whole mask.
    KernelTaint,
    /// Lot 280b: an attach of a `cgroup/sysctl` program to the root cgroup
    /// outside the family and a window, refused by the `bpf` hook.
    SysctlRootAttach,
    /// Lot 280b: NOT a refusal — a `cgroup/sysctl` program not the
    /// agent's found on the root cgroup; `target_ino` its id.
    SysctlRootProg,
    /// Lot 281: NOT a refusal — code-injection access to a process was
    /// first given to another (`common::cgroup_join::injection`): no
    /// exemption of the per-rule policy holds for it or what it forks any
    /// more. `target_ino` its tgid, `target_dev` the access
    /// (`common::cgroup_join::inject_detail`).
    ExemptInjection,
    /// Lot 290: a handle on one of the agent's own BPF objects refused
    /// outside a window — a map or program by id or through any path, or a
    /// path under its pin directories (`target_dev` the kind: 1 map, 2
    /// program, 0 a path; `target_ino` the id).
    BpfHandle,
    /// Lot 290: a load of a program type refused by default (kprobe,
    /// tracepoint, perf_event, raw_tracepoint, raw_tracepoint_writable,
    /// tracing, struct_ops, extension, LSM) outside the family and a window,
    /// without the signed per-loader opt-out (`target_ino` the type).
    BpfProgType,
    /// Lot 290: NOT a refusal — such a load let through by the signed
    /// per-loader opt-out (`target_ino` the type).
    BpfProgOptOut,
    /// Lot 290: NOT a refusal — the cross-view: a BPF program or link the
    /// `bpf` hook never saw loading since the agent's start (`target_ino`
    /// type << 32 | id, `target_dev` its tag, `comm` `name@attach`).
    BpfUnseen,
    /// Lot 290: NOT a refusal — a BPF program present at the agent's start,
    /// the cross-view's baseline, signed once (fields as `BpfUnseen`).
    BpfBaseline,
    /// Lot 293 (external bug hunt BUG14): a signal to a protected pid
    /// through a file's owner (`F_SETOWN` / `O_ASYNC`: SIGIO or the
    /// `F_SETSIG` signal, SIGURG) refused by the `file_send_sigiotask`
    /// hook; `target_ino` the tgid, `target_dev` the signal. The event's
    /// pid is the process whose I/O raised it, not necessarily the one
    /// that armed it.
    Sigio,
    /// Lot 349 (pre-alpha R001): NOT a refusal — the agent runs on fewer
    /// CPUs than it should, found by its kernel-state round
    /// (`nn_linux::own_cpus`): `target_dev` the cause and the counts
    /// (`own_cpus::of_target_dev`), `target_ino` the CPUs left (a mask of
    /// those below 64), `comm` the partition, cgroup or thread named.
    CpuConfined,
    /// Lot 349 (the review of #558, F1): NOT a refusal — a program loaded
    /// inside a trusted-installer window that the content judge refuses
    /// outside one, let through and held by id: `target_ino` the program
    /// id, `target_dev` the reason and type (`common::wire::bpf_held_of`).
    BpfHeldLoad,
    /// Lot 349 (the review of #558, F1): a run or an attach of a held
    /// program outside a window, refused (or a window's load the held set
    /// has no room for): `target_dev` the use, reason and type
    /// (`common::wire::bpf_held_of`), `target_ino` the program id.
    BpfHeldUse,
    /// The review of #565 (F2): NOT a refusal — the kernel-state round's
    /// findings past its quota of named records per kind, one record per
    /// round with their counts (`common::wire::SoleTraceSummary::of`
    /// `target_dev`, `target_ino`); each object listed in the cross-view's
    /// status file.
    SoleTraceSummary,
    /// Lot 357: a mount refused by the mount guard in PID 1's mount
    /// namespace — on, over or below the paths the agent depends on, an
    /// unmount or move of a protected mount, an old-API move, a pivot:
    /// `target_dev` the target's device, the operation, the reason, the view
    /// and the mounts covered (`common::mount_guard::record_of`),
    /// `target_ino` the target's inode.
    Mount,
    /// Lot 357: NOT a refusal — what [`Self::Mount`] refuses, let through by
    /// the signed trusted-installer window (the fields as its).
    MountWindow,
    /// The review of #567 (F6): NOT a refusal — an unmount of the tracefs,
    /// debugfs or securityfs the agent reads, let through and recorded.
    MountNoted,
    /// The re-check of #567 (b): a READ-mode ptrace access to one of the
    /// agent's processes refused (its `/proc/<pid>/ns/*`, `exe`, `fd/` …),
    /// recorded once an hour per caller image and target (the re-check 2:
    /// never for the packaged journald in its units). `target_dev` the
    /// ptrace mode, `target_ino` the target tgid.
    PtraceRead,
    /// Lot 2.0: a write of `/proc/sysrq-trigger` refused outside a signed
    /// trusted-installer window, whatever it carries; the target its inode.
    Sysrq,
    /// Lot 2.0: NOT a refusal — a write-open of `/proc/sysrq-trigger` let
    /// through by the signed trusted-installer window; the target its inode.
    SysrqWindow,
    /// Lot 2.2: a process running the agent's or the watchdog's binary,
    /// or holding a role, mapped an executable image without the role mark
    /// (or anonymous memory): it has no role from then on. `target_dev`
    /// the image's device (0: anonymous), `target_ino` its inode.
    RoleUnmarked,
    /// Lot 2.2: a foreign cgroup BPF attach on the agent's unit cgroups or
    /// `northnarrow.slice`, refused outside a window (PID 1's included).
    /// `target_dev` the attach type's class, `target_ino` the attach type.
    BpfCgroupAttach,
    /// Lot 2.2: a lockdown question of a class the kernel-read option
    /// refuses (physical memory, tracefs, kprobes, perf), refused.
    /// `target_dev` the class bit, `target_ino` the lockdown reason.
    KernelRead,
    /// Lot 2.2: a foreign `perf_event_open` of a uprobe PMU, or CPU-wide
    /// sampling of user registers or stacks, refused under the
    /// kernel-read option. `target_dev` what (1 uprobe PMU, 2 user-stack
    /// sampling), `target_ino` the event's type.
    PerfEvent,
    /// Lot 2.2: a shared writable mapping of a WRITE-protected inode,
    /// refused at the mapping (`mmap`, or `mprotect` adding the write),
    /// inside a window too. The target the inode.
    SharedMap,
    /// Lot 2.3: a rename or exchange of an ancestor directory of the
    /// agent's paths (`wire::INODE_EXT_NO_RENAME`), refused outside the
    /// agent's family and a window's lift: moved, the paths the agent, its
    /// units and its keys are found by would lead elsewhere. The target the
    /// directory's inode.
    AncestorRename,
    /// Lot 2.3: a write-open of a block device that backs the agent's
    /// files (`wire::PROTECTED_BDEVS_MAP_NAME`), or of its disk's SCSI
    /// generic node, refused under the kernel-read option's block-device
    /// class (`kernel-read-refuse`; lot 2.3a, the review of #647: let
    /// through and recorded otherwise, [`Self::BdevWriteNoted`]) — its
    /// blocks written under the filesystem, past every inode hook. The
    /// target the device node's inode.
    BdevWrite,
    /// Lot 2.3: a read-open of such a block device, refused under the
    /// kernel-read option (`wire::KERNEL_READ_BLOCK_DEVICE`): the agent's
    /// key read from the raw blocks. The target the device node's inode.
    BdevRead,
    /// Lot 2.3a (lot 330 a): NOT a refusal — a signal whose default action
    /// ends or stops a process, let through to a protected one (PID 1
    /// under the window's stop grant or as `systemd-shutdown`, the agent's
    /// family, the process itself). `target_dev` the signal, `target_ino`
    /// the target's tgid; the refused ones are [`Self::Signal`].
    FatalSignal,
    /// Lot 2.3a: while a tree window is open, a descriptor of an io_uring
    /// ring or of a protected inode received (`SCM_RIGHTS`, `pidfd_getfd`,
    /// binder) by a process outside the agent's family, refused. The target
    /// the inode (0:0 for a ring).
    FdReceive,
    /// Lot 2.3a (the review of #647): NOT a refusal — what
    /// [`Self::BdevWrite`] refuses under the kernel-read option, let
    /// through and recorded by default (grub-install, LVM, cryptsetup,
    /// tune2fs meet it). The target the device node's inode.
    BdevWriteNoted,
    /// Lot 2.3a (the review of #647): a passthrough command (`SG_IO`,
    /// `SCSI_IOCTL_SEND_COMMAND`, an NVMe command ioctl) to a block device
    /// that backs the agent's files or to one of its disk's passthrough
    /// nodes (sg, bsg, NVMe generic or controller), refused under the
    /// kernel-read option's block-device class. `target_dev` the device's
    /// number (the kernel's `MKDEV`: major << 20 | minor), `target_ino` the
    /// ioctl's command.
    BdevPassthrough,
    /// Lot 2.3a (the review of #647): NOT a refusal — such a command let
    /// through and recorded by default; the fields as
    /// [`Self::BdevPassthrough`]'s.
    BdevPassthroughNoted,
    /// The review of #685 (lot 2.8e): an outsider's mount, unmount or move
    /// that would change what holds the system code a tree window freezes,
    /// refused while the window is open (the freeze's own record). The
    /// target the frozen object's inode.
    FreezeMount,
    /// The review of #685 (lot 2.8e): an outsider's change of a root-owned
    /// regular file on a device that holds the frozen code, reached through
    /// a handle (no path places it), refused while a tree window is open.
    /// The target the file's inode.
    FreezeHandle,
    /// The re-check of #685 (N5, lot 2.8e): an outsider's unmount or move in
    /// a tree window the freeze cannot tell from a change of what holds the
    /// frozen code (a second view of `/`, a lazy unmount of more mounts
    /// than the hook reads), refused — an impairment. The target the
    /// mount's root.
    FreezeHold,
    /// The re-check of #685 (N2, lot 2.8e): a shared writable mapping whose
    /// second judgement could not be recorded (its map full), refused — an
    /// impairment. The target the file's inode.
    SharedMapUnfollowed,
    /// Lot 2.8g's second re-check (P1-B): a lifted member's rename of a file
    /// onto the frozen code, refused while the window is open — the file
    /// mapped shared and writable, or no room left to mark it frozen by its
    /// inode — an impairment. The target the moved file's inode.
    FreezeMove,
    /// Wire byte the agent does not recognise (forward-compatible
    /// safety net).
    Unknown(u8),
}

impl FsProtectOperation {
    pub fn from_wire(byte: u8) -> Self {
        match byte {
            FS_OP_UNLINK => Self::Unlink,
            FS_OP_RMDIR => Self::Rmdir,
            FS_OP_RENAME => Self::Rename,
            FS_OP_SETATTR => Self::Setattr,
            FS_OP_IOCTL => Self::Ioctl,
            FS_OP_WRITE => Self::Write,
            FS_OP_BPF_MAP => Self::BpfMap,
            FS_OP_BPF_LINK => Self::BpfLink,
            FS_OP_SIGNAL => Self::Signal,
            FS_OP_PTRACE => Self::Ptrace,
            FS_OP_KEXEC => Self::Kexec,
            FS_OP_READ => Self::Read,
            FS_OP_CREATE => Self::Create,
            FS_OP_LINK => Self::Link,
            FS_OP_SYMLINK => Self::Symlink,
            FS_OP_MKDIR => Self::Mkdir,
            FS_OP_MKNOD => Self::Mknod,
            FS_OP_XATTR => Self::Xattr,
            FS_OP_CGROUP_MOVE => Self::CgroupMove,
            FS_OP_CGROUP_KILL => Self::CgroupKill,
            FS_OP_CGROUP_FREEZE => Self::CgroupFreeze,
            FS_OP_CGROUP_LIMIT => Self::CgroupLimit,
            FS_OP_CGROUP_V1 => Self::CgroupV1,
            FS_OP_OOM_ADJ => Self::OomAdj,
            crate::wire::FS_OP_RLIMIT => Self::Rlimit,
            crate::wire::FS_OP_SCHED => Self::Sched,
            crate::wire::FS_OP_NICE => Self::Nice,
            crate::wire::FS_OP_IOPRIO => Self::Ioprio,
            FS_OP_CGROUP_JOIN => Self::CgroupJoin,
            crate::wire::FS_OP_SYSCTL => Self::Sysctl,
            crate::wire::FS_OP_SYSCTL_VALUE => Self::SysctlValue,
            crate::wire::FS_OP_SYSCTL_OPT_OUT => Self::SysctlOptOut,
            crate::wire::FS_OP_KPROBES => Self::Kprobes,
            crate::wire::FS_OP_LOCKDOWN => Self::Lockdown,
            crate::wire::FS_OP_KERNEL_TAINT => Self::KernelTaint,
            crate::wire::FS_OP_SYSCTL_ROOT_ATTACH => Self::SysctlRootAttach,
            crate::wire::FS_OP_SYSCTL_ROOT_PROG => Self::SysctlRootProg,
            crate::wire::FS_OP_EXEMPT_INJECT => Self::ExemptInjection,
            crate::wire::FS_OP_BPF_HANDLE => Self::BpfHandle,
            crate::wire::FS_OP_BPF_PROG_TYPE => Self::BpfProgType,
            crate::wire::FS_OP_BPF_PROG_OPT_OUT => Self::BpfProgOptOut,
            crate::wire::FS_OP_BPF_UNSEEN => Self::BpfUnseen,
            crate::wire::FS_OP_BPF_BASELINE => Self::BpfBaseline,
            crate::wire::FS_OP_SIGIO => Self::Sigio,
            crate::wire::FS_OP_CPU_CONFINED => Self::CpuConfined,
            crate::wire::FS_OP_BPF_HELD_LOAD => Self::BpfHeldLoad,
            crate::wire::FS_OP_BPF_HELD_USE => Self::BpfHeldUse,
            crate::wire::FS_OP_SOLE_TRACE_SUMMARY => Self::SoleTraceSummary,
            crate::wire::FS_OP_MOUNT => Self::Mount,
            crate::wire::FS_OP_MOUNT_WINDOW => Self::MountWindow,
            crate::wire::FS_OP_MOUNT_NOTED => Self::MountNoted,
            crate::wire::FS_OP_PTRACE_READ => Self::PtraceRead,
            crate::wire::FS_OP_SYSRQ => Self::Sysrq,
            crate::wire::FS_OP_SYSRQ_WINDOW => Self::SysrqWindow,
            crate::wire::FS_OP_ROLE_UNMARKED => Self::RoleUnmarked,
            crate::wire::FS_OP_BPF_CGROUP_ATTACH => Self::BpfCgroupAttach,
            crate::wire::FS_OP_KERNEL_READ => Self::KernelRead,
            crate::wire::FS_OP_PERF_EVENT => Self::PerfEvent,
            crate::wire::FS_OP_SHARED_MAP => Self::SharedMap,
            crate::wire::FS_OP_ANCESTOR_RENAME => Self::AncestorRename,
            crate::wire::FS_OP_BDEV_WRITE => Self::BdevWrite,
            crate::wire::FS_OP_BDEV_READ => Self::BdevRead,
            crate::wire::FS_OP_FATAL_SIGNAL => Self::FatalSignal,
            crate::wire::FS_OP_FD_RECEIVE => Self::FdReceive,
            crate::wire::FS_OP_BDEV_WRITE_NOTED => Self::BdevWriteNoted,
            crate::wire::FS_OP_BDEV_PASSTHROUGH => Self::BdevPassthrough,
            crate::wire::FS_OP_BDEV_PASSTHROUGH_NOTED => Self::BdevPassthroughNoted,
            crate::wire::FS_OP_FREEZE_MOUNT => Self::FreezeMount,
            crate::wire::FS_OP_FREEZE_HANDLE => Self::FreezeHandle,
            crate::wire::FS_OP_FREEZE_HOLD => Self::FreezeHold,
            crate::wire::FS_OP_SHARED_MAP_UNFOLLOWED => Self::SharedMapUnfollowed,
            crate::wire::FS_OP_FREEZE_MOVE => Self::FreezeMove,
            other => Self::Unknown(other),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unlink => "unlink",
            Self::Rmdir => "rmdir",
            Self::Rename => "rename",
            Self::Setattr => "setattr",
            Self::Ioctl => "ioctl",
            Self::BpfMap => "bpf_map",
            Self::BpfLink => "bpf_link",
            Self::Signal => "signal",
            Self::Ptrace => "ptrace",
            Self::Kexec => "kexec",
            Self::Write => "write",
            Self::Read => "read",
            Self::Create => "create",
            Self::Link => "link",
            Self::Symlink => "symlink",
            Self::Mkdir => "mkdir",
            Self::Mknod => "mknod",
            Self::Xattr => "xattr",
            Self::CgroupMove => "cgroup_move",
            Self::CgroupKill => "cgroup_kill",
            Self::CgroupFreeze => "cgroup_freeze",
            Self::CgroupLimit => "cgroup_limit",
            Self::CgroupV1 => "cgroup_v1",
            Self::OomAdj => "oom_adj",
            Self::Rlimit => "rlimit",
            Self::Sched => "sched",
            Self::Nice => "nice",
            Self::Ioprio => "ioprio",
            Self::CgroupJoin => "cgroup_join",
            Self::Sysctl => "sysctl",
            Self::SysctlValue => "sysctl_value",
            Self::SysctlOptOut => "sysctl_opt_out",
            Self::Kprobes => "kprobes",
            Self::Lockdown => "lockdown",
            Self::KernelTaint => "kernel_taint",
            Self::SysctlRootAttach => "sysctl_root_attach",
            Self::SysctlRootProg => "sysctl_root_prog",
            Self::ExemptInjection => "exempt_injection",
            Self::BpfHandle => "bpf_handle",
            Self::BpfProgType => "bpf_prog_type",
            Self::BpfProgOptOut => "bpf_prog_opt_out",
            Self::BpfUnseen => "bpf_unseen",
            Self::BpfBaseline => "bpf_baseline",
            Self::Sigio => "sigio",
            Self::CpuConfined => "cpu_confined",
            Self::BpfHeldLoad => "bpf_held_load",
            Self::BpfHeldUse => "bpf_held_use",
            Self::SoleTraceSummary => "sole_trace_summary",
            Self::Mount => "mount",
            Self::MountWindow => "mount_window",
            Self::MountNoted => "mount_noted",
            Self::PtraceRead => "ptrace_read",
            Self::Sysrq => "sysrq",
            Self::SysrqWindow => "sysrq_window",
            Self::RoleUnmarked => "role_unmarked",
            Self::BpfCgroupAttach => "bpf_cgroup_attach",
            Self::KernelRead => "kernel_read",
            Self::PerfEvent => "perf_event",
            Self::SharedMap => "shared_map",
            Self::AncestorRename => "ancestor_rename",
            Self::BdevWrite => "bdev_write",
            Self::BdevRead => "bdev_read",
            Self::FatalSignal => "fatal_signal",
            Self::FdReceive => "fd_receive",
            Self::BdevWriteNoted => "bdev_write_noted",
            Self::BdevPassthrough => "bdev_passthrough",
            Self::BdevPassthroughNoted => "bdev_passthrough_noted",
            Self::FreezeMount => "freeze_mount",
            Self::FreezeHandle => "freeze_handle",
            Self::FreezeHold => "freeze_hold",
            Self::SharedMapUnfollowed => "shared_map_unfollowed",
            Self::FreezeMove => "freeze_move",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Lot 2.8g (the review of #688, D): whether this is a change of a file
    /// system object named by its inode (`target_dev`, `target_ino`: the
    /// object's device and inode, as the kernel keys them) — what the
    /// trusted-installer window's freeze of the system code refuses a
    /// process outside its tree (lot 2.3b, D5), as the agent's own files'
    /// changes are. A process's tgid, a signal, a BPF object's id, a
    /// sysctl's value, a read are not. Exhaustive on purpose: a new
    /// operation decides.
    pub fn changes_a_file(&self) -> bool {
        match self {
            Self::Unlink
            | Self::Rmdir
            | Self::Rename
            | Self::Setattr
            | Self::Ioctl
            | Self::Write
            | Self::Create
            | Self::Link
            | Self::Symlink
            | Self::Mkdir
            | Self::Mknod
            | Self::Xattr
            | Self::SharedMap
            | Self::SharedMapUnfollowed
            | Self::AncestorRename
            | Self::FreezeMount
            | Self::FreezeHandle
            | Self::FreezeHold
            | Self::FreezeMove => true,
            Self::BpfMap
            | Self::BpfLink
            | Self::Signal
            | Self::Ptrace
            | Self::Kexec
            | Self::Read
            | Self::CgroupMove
            | Self::CgroupKill
            | Self::CgroupFreeze
            | Self::CgroupLimit
            | Self::CgroupV1
            | Self::OomAdj
            | Self::Rlimit
            | Self::Sched
            | Self::Nice
            | Self::Ioprio
            | Self::CgroupJoin
            | Self::Sysctl
            | Self::SysctlValue
            | Self::SysctlOptOut
            | Self::Kprobes
            | Self::Lockdown
            | Self::KernelTaint
            | Self::SysctlRootAttach
            | Self::SysctlRootProg
            | Self::ExemptInjection
            | Self::BpfHandle
            | Self::BpfProgType
            | Self::BpfProgOptOut
            | Self::BpfUnseen
            | Self::BpfBaseline
            | Self::Sigio
            | Self::CpuConfined
            | Self::BpfHeldLoad
            | Self::BpfHeldUse
            | Self::SoleTraceSummary
            | Self::Mount
            | Self::MountWindow
            | Self::MountNoted
            | Self::PtraceRead
            | Self::Sysrq
            | Self::SysrqWindow
            | Self::RoleUnmarked
            | Self::BpfCgroupAttach
            | Self::KernelRead
            | Self::PerfEvent
            | Self::BdevWrite
            | Self::BdevRead
            | Self::FatalSignal
            | Self::FdReceive
            | Self::BdevWriteNoted
            | Self::BdevPassthrough
            | Self::BdevPassthroughNoted
            | Self::Unknown(_) => false,
        }
    }

    /// Lot 356 (pre-alpha F3-8): `common::wire::is_sole_trace` of this
    /// operation — the only trace of something the agent let through (a
    /// window's held load or its outliving, the kernel-state round's
    /// findings): never held back by a budget, the bus's cap or its
    /// coalescing, always recorded.
    pub const fn is_sole_trace(&self) -> bool {
        matches!(
            self,
            Self::BpfHeldLoad
                | Self::KernelTaint
                | Self::SysctlRootProg
                | Self::BpfUnseen
                | Self::BpfBaseline
                | Self::CpuConfined
                | Self::SoleTraceSummary
        )
    }
}

impl core::fmt::Display for FsProtectOperation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unknown(b) => write!(f, "unknown({b})"),
            other => f.write_str(other.as_str()),
        }
    }
}

/// Decode the NUL-separated argv blob (Tappa 10.6 §13 Q1) into argument
/// strings. `len` is the kernel-reported byte count (`argv_len`: the
/// process's `[arg_start, arg_end)`, cut at the buffer). Each arg is UTF-8
/// lossy-decoded. A zeroed blob (older BPF / mixed fleet) yields an empty
/// `Vec`.
///
/// Lot 346 (the re-check of #552, N2): the last argument's NUL is dropped
/// and no other — an empty argument is one, as `/proc/<pid>/cmdline` reads
/// it (`script_args::argv_of_cmdline`, lot 310). The empty segments were
/// dropped: `execve("/usr/sbin/logrotate", ["", "logrotate",
/// "/etc/logrotate.conf"])` read as the packaged invocation (its argv
/// digest), while logrotate also read `./logrotate` as a configuration. A
/// cut argument (no final NUL) is kept as it is. Only a length past the
/// buffer (no kernel's: it cuts at the buffer) leaves a zero tail that is
/// the buffer's, not the process's: it is dropped. A blob with no byte but
/// NULs names nothing (an argv of empty words, an older BPF's zeroed one).
pub fn parse_argv_blob(blob: &[u8], len: u16) -> Vec<String> {
    let end = core::cmp::min(len as usize, blob.len());
    let mut body = &blob[..end];
    if body.iter().all(|&b| b == 0) {
        return Vec::new();
    }
    if len as usize > blob.len() {
        while let [rest @ .., 0] = body {
            body = rest;
        }
    } else if let [rest @ .., 0] = body {
        body = rest;
    }
    body.split(|&b| b == 0)
        .map(|seg| String::from_utf8_lossy(seg).into_owned())
        .collect()
}

impl From<&ProcessSpawnRaw> for Event {
    fn from(raw: &ProcessSpawnRaw) -> Self {
        Event::ProcessSpawn {
            pid: raw.pid,
            ppid: raw.ppid,
            uid: raw.uid,
            gid: raw.gid,
            comm: crate::wire::cstr_lossy(&raw.comm).into_owned(),
            filename: crate::wire::cstr_lossy(&raw.filename).into_owned(),
            timestamp_ns: raw.timestamp_ns,
            argv: parse_argv_blob(&raw.argv, raw.argv_len),
            parent_comm: crate::wire::cstr_lossy(&raw.parent_comm).into_owned(),
            parent_start_ns: raw.parent_start_ns,
            start_ns: raw.start_ns,
            // Cluster 15.3 / R011: any non-zero byte from the BPF side
            // is "parent IS a kthread". Zero (the default for a BPF
            // read failure OR an older BPF that doesn't set this
            // field) decodes to `false` → R011 fail-secure path.
            parent_is_kthread: raw.parent_is_kthread != 0,
            exe: ExeIdentity {
                // lot 310: who forked the process, for its first exec
                fork_parent: raw.fork_ppid,
                // lot 352: the forker's start and the anchor of that fork
                fork_parent_start: raw.fork_parent_start,
                fork_anchor: raw.fork_anchor,
                ..ExeIdentity::from_raw(&raw.exe)
            },
            argv_truncated: raw.trunc_flags & crate::wire::spawn_trunc::ARGV != 0,
            filename_truncated: raw.trunc_flags & crate::wire::spawn_trunc::FILENAME != 0,
            stdio: StdioSockets {
                own: StdioSocket::from_raw(&raw.stdio),
                parent: StdioSocket::from_raw(&raw.parent_stdio),
            },
        }
    }
}

impl From<&FileOpenRaw> for Event {
    fn from(raw: &FileOpenRaw) -> Self {
        Event::FileOpen {
            pid: raw.pid,
            uid: raw.uid,
            gid: raw.gid,
            comm: crate::wire::cstr_lossy(&raw.comm).into_owned(),
            filename: crate::wire::cstr_lossy(&raw.filename).into_owned(),
            flags: raw.flags,
            timestamp_ns: raw.timestamp_ns,
            path_from_user: true,
            kernel_class: 0,
            exe_file: (0, 0),
            cgroup_id: 0,
        }
    }
}

impl From<&ExecCheckRaw> for Event {
    fn from(raw: &ExecCheckRaw) -> Self {
        Event::ExecCheck {
            pid: raw.pid,
            ppid: raw.ppid,
            uid: raw.uid,
            comm: crate::wire::cstr_lossy(&raw.comm).into_owned(),
            filename: crate::wire::cstr_lossy(&raw.filename).into_owned(),
            timestamp_ns: raw.timestamp_ns,
            exe: ExeIdentity::from_raw(&raw.exe),
        }
    }
}

/// Lab PR 224 (CM-03): the standard streams of an exec's process and of
/// its parent ([`Event::ProcessSpawn::stdio`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdioSockets {
    #[serde(default)]
    pub own: StdioSocket,
    #[serde(default)]
    pub parent: StdioSocket,
}

/// Lab PR 224 (CM-03): one task's fds 0..2 at an exec, decoded from
/// [`crate::wire::StdioRaw`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StdioSocket {
    /// The kernel read the task's file table: the fields below say what
    /// is there. `false`: unknown (an offset missing on this kernel, an
    /// older eBPF object), never "no socket".
    #[serde(default)]
    pub read: bool,
    /// Bit `n` set: fd `n` (0 stdin, 1 stdout, 2 stderr) is an
    /// `AF_INET` / `AF_INET6` socket.
    #[serde(default)]
    pub inet_fds: u8,
    /// One of those sockets was connected out by a local process (the
    /// connect kprobe recorded it).
    #[serde(default)]
    pub outbound: bool,
    /// `sk_protocol` of the first one (6 TCP, 17 UDP), 0 when unknown.
    #[serde(default)]
    pub proto: u8,
    /// The first one's peer, when it has one.
    #[serde(default)]
    pub peer: Option<std::net::SocketAddr>,
}

impl StdioSocket {
    pub fn from_raw(raw: &crate::wire::StdioRaw) -> Self {
        use crate::wire::stdio_flags;
        if raw.flags & stdio_flags::READ == 0 {
            return Self::default();
        }
        let inet_fds = (raw.flags & stdio_flags::ANY_INET) >> 1;
        let peer =
            (inet_fds != 0 && raw.peer_port != 0 && matches!(raw.family, 2 | 10)).then(|| {
                std::net::SocketAddr::new(
                    crate::netaddr::canonical_ip(raw.family, &raw.peer_addr),
                    raw.peer_port,
                )
            });
        Self {
            read: true,
            inet_fds,
            outbound: inet_fds != 0 && raw.flags & stdio_flags::OUTBOUND != 0,
            proto: raw.proto,
            peer,
        }
    }

    /// stdin or stdout is an inet socket: the shell's input or output
    /// is the network.
    pub fn stdin_or_stdout_inet(&self) -> bool {
        self.read && self.inet_fds & 0b011 != 0
    }

    /// `tcp`, `udp`, or `inet` when the protocol is unknown.
    pub fn proto_name(&self) -> &'static str {
        match self.proto {
            6 => "tcp",
            17 => "udp",
            _ => "inet",
        }
    }
}

/// Tappa 10.9 step 2: what the kernel executed (`wire::exe`), decoded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExeIdentity {
    /// Canonical path of the executed file, rebuilt from its dentry:
    /// the exec'ing task's own view, or absolute once userland mapped the
    /// filesystem root to its mount point. Empty when unknown.
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub dev: u64,
    #[serde(default)]
    pub ino: u64,
    /// `wire::exe::exe_flags`.
    #[serde(default)]
    pub flags: u32,
    /// binfmt pass: 0 = the file the caller named, 1+ = interpreters.
    #[serde(default)]
    pub pass: u8,
    /// Filesystem root `path` is relative to, until userland maps it to
    /// a mount point; `(0, 0)` once `path` is the task's view or absolute.
    #[serde(skip)]
    pub root: (u64, u64),
    /// Lot 310 (the re-check of #539, N2): the thread-group id of the
    /// process that forked this one, when this exec is the first since that
    /// fork (`ProcessSpawnRaw::fork_ppid`, recorded at `sched_process_fork`;
    /// never the parent at exec time); 0 when not known. `1` is the host's
    /// PID 1.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub fork_parent: u32,
    /// Lot 352: with `fork_parent`, the forker's own start, read at the fork
    /// (`ProcessSpawnRaw::fork_parent_start`); 0 when not known.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub fork_parent_start: u64,
    /// Lot 352: with `fork_parent`, the nearest process up the forks that
    /// had executed when this one was forked — the forker, or the forker's
    /// own anchor when the forker executed nothing since its fork
    /// (`ProcessSpawnRaw::fork_anchor`); 0 when not known.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub fork_anchor: u32,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Lot 352: the kernel's fork record of a process that executed nothing
/// since its fork (`TcpConnectRaw::fork_*`): a Python `os.fork()` child, a
/// shell's subshell, a daemon's grandchild. It has no exec record, so this
/// is the only place the process tree names it: the cross-PID chains'
/// ancestry learns its edge to its forker, and the forker's to the anchor
/// when the forker executed nothing either. All zero when not known (the
/// process executed since its fork, the record was lost or not attached).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkRecord {
    /// The process's own start (`task->start_time`).
    pub start_ns: u64,
    /// The forker's tgid.
    pub parent: u32,
    /// The forker's start, read at the fork.
    pub parent_start_ns: u64,
    /// The nearest process up the forks that had executed at the fork.
    pub anchor: u32,
}

impl ForkRecord {
    /// No record carried.
    pub fn is_unknown(&self) -> bool {
        self.parent == 0 || self.start_ns == 0
    }
}

impl ExeIdentity {
    pub fn from_raw(raw: &crate::wire::exe::ExeIdentityRaw) -> Self {
        use crate::wire::exe::exe_flags;
        let path = crate::wire::exe::relative_path(raw);
        let root = if path.is_empty() || raw.flags & exe_flags::TASK_ROOT != 0 {
            (0, 0)
        } else {
            (raw.root_dev, raw.root_ino)
        };
        ExeIdentity {
            path,
            dev: raw.dev,
            ino: raw.ino,
            flags: raw.flags,
            pass: raw.pass,
            root,
            fork_parent: 0,
            fork_parent_start: 0,
            fork_anchor: 0,
        }
    }

    /// The canonical path, or `fallback` (the caller's string) when it is
    /// unknown or not yet mapped to a mount point.
    pub fn path_or<'a>(&'a self, fallback: &'a str) -> &'a str {
        if self.path.is_empty() || self.root != (0, 0) {
            fallback
        } else {
            &self.path
        }
    }

    pub fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }
}

/// How a kernel module was loaded (BUG-034). Decoded from
/// [`crate::wire::ModuleLoadRaw::method`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ModuleLoadMethod {
    /// `finit_module(2)` via the `kernel_read_file` LSM hook — carries a source path.
    Finit,
    /// `init_module(2)` via the `kernel_load_data` LSM hook — legacy buffer, no path.
    Init,
    /// Unrecognised method byte (forward-compat).
    Unknown,
}

/// Lot 285: what the kernel made of a module load
/// ([`crate::wire::ModuleLoadRaw::verdict`], `common::module_judge::verdict`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ModuleLoadVerdict {
    /// The judge was not armed (the agent had not filled its trust map),
    /// or an older eBPF object.
    #[default]
    NotJudged,
    /// A file the agent vouches for.
    Trusted,
    /// Untrusted (or a buffer), let through by a signed trusted-installer
    /// window.
    Window,
    /// A file a signed per-module opt-out names.
    OptOut,
    /// Untrusted (or a buffer), let through: the record mode.
    Recorded,
    /// Untrusted (or a buffer), refused.
    Denied,
    /// A DKMS or akmods build its registry vouches for, written since boot
    /// outside a recognised package transaction: let through by the
    /// default policy, recorded (`common::module_judge::trust_flag::UNATTESTED`).
    DkmsUnattested,
}

impl ModuleLoadVerdict {
    pub fn from_wire(v: u8) -> Self {
        use common::module_judge::verdict as w;
        match v {
            w::TRUSTED => Self::Trusted,
            w::WINDOW => Self::Window,
            w::OPT_OUT => Self::OptOut,
            w::RECORDED => Self::Recorded,
            w::DENIED => Self::Denied,
            w::UNATTESTED => Self::DkmsUnattested,
            _ => Self::NotJudged,
        }
    }

    /// The kernel refused the load.
    pub fn refused(self) -> bool {
        self == Self::Denied
    }
}

/// Lot 285: the file a `finit_module` named, as the kernel's judge read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ModuleFileFacts {
    /// `stat()`'s device and inode.
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
    /// `i_mode` (type and permission bits).
    pub mode: u32,
    pub ctime_sec: i64,
    pub size: i64,
    /// The trust map entry's flags (`common::module_judge::trust_flag`; 0:
    /// no entry).
    pub trust_flags: u32,
}

impl From<&crate::wire::BpfSyscallRaw> for Event {
    fn from(raw: &crate::wire::BpfSyscallRaw) -> Self {
        // lot 373: a listing is the agent's own proof, never the record's
        let cmd = if raw.cmd == crate::wire::BPF_CMD_LISTING_GET_FD {
            crate::wire::BPF_CMD_FOREIGN_GET_FD
        } else {
            raw.cmd
        };
        Event::BpfSyscall {
            pid: raw.pid,
            uid: raw.uid,
            comm: crate::wire::cstr_lossy(&raw.comm).into_owned(),
            cmd,
            arg: raw.arg,
            timestamp_ns: raw.timestamp_ns,
        }
    }
}

impl From<&crate::wire::IoUringRaw> for Event {
    fn from(raw: &crate::wire::IoUringRaw) -> Self {
        Event::IoUring {
            created: raw.kind == crate::wire::IOURING_KIND_CREATE,
            pid: raw.pid,
            uid: raw.uid,
            comm: crate::wire::cstr_lossy(&raw.comm).into_owned(),
            classes: raw.classes,
            count: raw.count,
            last_opcode: raw.last_opcode,
            sq_thread: raw.sq_thread != 0,
            timestamp_ns: raw.timestamp_ns,
        }
    }
}

/// Human names of the classes set in an `IoUring` bitmap, in bit order.
pub fn io_uring_class_names(classes: u32) -> alloc::vec::Vec<&'static str> {
    let table = [
        (crate::wire::IOURING_CLASS_FILE_OPEN, "file_open"),
        (crate::wire::IOURING_CLASS_FILE_RW, "file_rw"),
        (crate::wire::IOURING_CLASS_NET_CONNECT, "net_connect"),
        (crate::wire::IOURING_CLASS_NET_SENDRECV, "net_sendrecv"),
        (crate::wire::IOURING_CLASS_FS_MUTATE, "fs_mutate"),
        (crate::wire::IOURING_CLASS_OTHER, "other"),
    ];
    table
        .iter()
        .filter(|(bit, _)| classes & bit != 0)
        .map(|(_, n)| *n)
        .collect()
}

impl From<&crate::wire::ModuleLoadRaw> for Event {
    fn from(raw: &crate::wire::ModuleLoadRaw) -> Self {
        let method = match raw.method {
            crate::wire::MODULE_LOAD_FINIT => ModuleLoadMethod::Finit,
            crate::wire::MODULE_LOAD_INIT => ModuleLoadMethod::Init,
            _ => ModuleLoadMethod::Unknown,
        };
        Event::ModuleLoad {
            method,
            loader_pid: raw.loader_pid,
            loader_uid: raw.loader_uid,
            loader_comm: crate::wire::cstr_lossy(&raw.loader_comm).into_owned(),
            parent_comm: crate::wire::cstr_lossy(&raw.parent_comm).into_owned(),
            parent_is_kthread: raw.parent_is_kthread != 0,
            path: reconstruct_module_path(&raw.path, raw.path_len as usize, raw.path_truncated),
            timestamp_ns: raw.timestamp_ns,
            verdict: ModuleLoadVerdict::from_wire(raw.verdict),
            file: (method == ModuleLoadMethod::Finit && (raw.file_dev != 0 || raw.file_ino != 0))
                .then_some(ModuleFileFacts {
                    dev: raw.file_dev,
                    ino: raw.file_ino,
                    uid: raw.file_uid,
                    mode: raw.file_mode,
                    ctime_sec: raw.ctime_sec,
                    size: raw.file_size,
                    trust_flags: raw.trust_flags,
                }),
        }
    }
}

/// Reverse the leaf→root component slots the `kernel_read_file` hook
/// wrote (each in a fixed 32-byte slot of [`crate::wire::ModuleLoadRaw::path`])
/// into a forward path. `slots` = `path_len` (component count).
/// Returns `None` when nothing resolved (init_module, or a failed walk).
/// `truncated` (wire `path_truncated`) means the kernel walk ran out of
/// slots before the filesystem root: the result is then RELATIVE (no
/// leading `/`) so a consumer can tell "prefix unknown" from a real
/// absolute path. Audit `abi-modpath-1`: the old code always prepended
/// `/`, turning `…/<ver>/kernel/…/e1000e.ko.zst` into a bogus
/// non-standard absolute path that R018 killed on.
fn reconstruct_module_path(
    path: &[u8; crate::wire::MODULE_PATH_LEN],
    slots: usize,
    truncated: u8,
) -> Option<String> {
    const SLOT: usize = 32;
    let n = slots.min(crate::wire::MODULE_PATH_LEN / SLOT);
    let mut comps: Vec<String> = Vec::with_capacity(n);
    for i in 0..n {
        let s = &path[i * SLOT..i * SLOT + SLOT];
        let end = s.iter().position(|&b| b == 0).unwrap_or(SLOT);
        if end == 0 {
            continue;
        }
        // External audit PROC-005: a component that is not UTF-8 was
        // dropped, and `<bytes>/lib/modules/…` collapsed into a standard
        // path. It is kept, lossily, and the path is no module directory.
        let mut comp = String::from_utf8_lossy(&s[..end]).into_owned();
        // Lot 292 (BUG-52): the kernel's string read keeps SLOT - 1 bytes
        // and the NUL, and a longer name reads the same: a component that
        // long may have been cut, so it ends in a cut mark and the path
        // names no file exactly ([`module_path_is_cut`]; as
        // `wire::exe::relative_path` does since EBPF-021).
        if end >= SLOT - 1 {
            comp.push(MODULE_PATH_CUT);
        }
        comps.push(comp);
    }
    if comps.is_empty() {
        return None;
    }
    comps.reverse(); // kernel wrote leaf→root; flip to root→leaf
    let joined = comps.join("/");
    if truncated != 0 {
        // Prefix unknown: keep it relative, strip any stray leading '/'.
        // External audit PROC-004: a path deeper than the walk's slots
        // reads "…/<components>" — see `module_path_too_deep`.
        let rel = joined.trim_start_matches('/');
        return Some(if truncated == crate::wire::MODULE_PATH_TOO_DEEP {
            format!("{MODULE_PATH_DEEPER}{rel}")
        } else {
            rel.to_string()
        });
    }
    Some(if joined.starts_with("//") {
        joined[1..].to_string()
    } else if joined.starts_with('/') {
        joined
    } else {
        format!("/{joined}")
    })
}

/// `true` when a [`Event::ModuleLoad`] path came back truncated (see
/// [`reconstruct_module_path`]): relative, i.e. no leading `/`.
pub fn module_path_is_truncated(path: &str) -> bool {
    !path.starts_with('/')
}

/// Lot 292 (BUG-52): the mark a component of a [`Event::ModuleLoad`] path
/// ends with when the kernel's read may have cut it (31 bytes, the slot's).
pub const MODULE_PATH_CUT: char = '…';

/// Lot 292 (BUG-52): `true` when a component of a [`Event::ModuleLoad`]
/// path may have been cut ([`MODULE_PATH_CUT`]): the path, absolute or
/// not, names no file exactly — its directories are what they read, its
/// file is not known.
pub fn module_path_is_cut(path: &str) -> bool {
    path.split('/').any(|c| c.ends_with(MODULE_PATH_CUT))
}

/// What a module path deeper than the kernel walk's slots starts with:
/// "there is more above".
const MODULE_PATH_DEEPER: &str = "…/";

/// External audit PROC-004: `true` when a truncated module path is so only
/// because it is deeper than the walk's slots (16 components) — deeper
/// than any module directory, so not a legitimate location, whatever lies
/// above. `false` for a complete path, and for one a failed read left
/// unknown.
pub fn module_path_too_deep(path: &str) -> bool {
    path.starts_with(MODULE_PATH_DEEPER)
}

impl From<&TcpConnectRaw> for Event {
    fn from(raw: &TcpConnectRaw) -> Self {
        Event::TcpConnect {
            pid: raw.pid,
            uid: raw.uid,
            comm: crate::wire::cstr_lossy(&raw.comm).into_owned(),
            family: raw.family,
            src_addr: raw.src_addr,
            src_port: raw.src_port,
            dst_addr: raw.dst_addr,
            dst_port: raw.dst_port,
            timestamp_ns: raw.timestamp_ns,
            fork: ForkRecord {
                start_ns: raw.fork_start,
                parent: raw.fork_ppid,
                parent_start_ns: raw.fork_parent_start,
                anchor: raw.fork_anchor,
            },
        }
    }
}

/// Lot 2.3a: a window ring's record.
impl From<&crate::wire::WindowEventRaw> for Event {
    fn from(raw: &crate::wire::WindowEventRaw) -> Self {
        Event::WindowRecord {
            tgid: raw.tgid,
            start_ticks: raw.start_ticks,
            generation: raw.generation,
            kind: WindowRecordKind::from_wire(raw.kind),
            class: WindowClass::from_wire(raw.class),
            operation: (raw.operation != 0).then(|| FsProtectOperation::from_wire(raw.operation)),
            detail: raw.detail,
            target_dev: raw.target_dev,
            seq: raw.seq,
            cpu: raw.cpu,
            boot_ns: raw.boot_ns,
            // named by the window's pump (nn-linux), not the ring
            frozen_place: None,
            window_root: None,
        }
    }
}

impl From<&FsProtectDenialRaw> for Event {
    fn from(raw: &FsProtectDenialRaw) -> Self {
        Event::FsProtectDenial {
            pid: raw.attacker_pid,
            uid: raw.attacker_uid,
            comm: crate::wire::cstr_lossy(&raw.attacker_comm).into_owned(),
            target_dev: raw.target_dev,
            target_ino: raw.target_ino,
            operation: FsProtectOperation::from_wire(raw.operation),
            timestamp_ns: raw.timestamp_ns,
        }
    }
}

/// Severity assigned to a verdict. (Lot 314: `Hash`, a key of the exec
/// policy's repeat table.)
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Action the response layer should take in reaction to a verdict.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ResponseAction {
    Log,
    KillProcess,
    KillProcessTree,
    BlockOutbound,
    FullNetworkIsolation,
    Quarantine,
    ThrottleProcess,
    /// Review 86: remove the `security.capability` xattr from the
    /// verdict's file, undoing a capability grant. Acts on the file, not
    /// on the process.
    StripFileCapability,
}

/// Lab PR 225: what an [`Event::FileBurst`] counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileBurstKind {
    /// Renames of regular files to one new extension, appended to the
    /// whole old name or in place of the old one.
    RenameExtension,
    /// Unlinks of regular files of at least 4 KiB.
    Unlink,
}

impl FileBurstKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FileBurstKind::RenameExtension => "rename_extension",
            FileBurstKind::Unlink => "unlink",
        }
    }
}

/// Decision produced by the engine for a given event.
///
/// `rule_id` is the stable identifier (e.g. `"R001_ExecFromTmp"`) used
/// for telemetry and correlation; `event_pid` / `event_filename` /
/// `timestamp_ns` snapshot the relevant pieces of the triggering
/// event so a verdict can be logged or routed without keeping the
/// original `Event` around.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub action: ResponseAction,
    pub severity: Severity,
    pub reasoning: String,
    pub event_pid: u32,
    pub event_filename: String,
    pub timestamp_ns: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lot 373 (named): a raw `bpf()` record that carries the userland's
    /// listing mark is read as the foreign handle the kernel reports — the
    /// listing is the agent's own proof, never the record's.
    #[test]
    fn a_raw_record_cannot_claim_a_bpftool_listing() {
        use crate::wire::{BPF_CMD_FOREIGN_GET_FD, BPF_CMD_LISTING_GET_FD};
        let raw = |cmd| crate::wire::BpfSyscallRaw {
            timestamp_ns: 1,
            pid: 2,
            uid: 0,
            comm: [0; crate::wire::TASK_COMM_LEN],
            cmd,
            arg: 48,
        };
        for (sent, read) in [
            (BPF_CMD_LISTING_GET_FD, BPF_CMD_FOREIGN_GET_FD),
            (BPF_CMD_FOREIGN_GET_FD, BPF_CMD_FOREIGN_GET_FD),
            (13, 13),
        ] {
            assert!(
                matches!(Event::from(&raw(sent)), Event::BpfSyscall { cmd, arg: 48, .. } if cmd == read),
                "{sent:#x}"
            );
        }
    }

    /// External audit EBPF-015: the six denial codes of the new-entry and
    /// extended-attribute hooks decode to their own operation (not
    /// `Unknown`), with the names the journal line and the tamper check
    /// print.
    #[test]
    fn fs_protect_new_entry_and_xattr_ops_decode() {
        use crate::wire::{
            FS_OP_CREATE, FS_OP_LINK, FS_OP_MKDIR, FS_OP_MKNOD, FS_OP_SYMLINK, FS_OP_XATTR,
        };
        let cases = [
            (FS_OP_CREATE, FsProtectOperation::Create, "create"),
            (FS_OP_LINK, FsProtectOperation::Link, "link"),
            (FS_OP_SYMLINK, FsProtectOperation::Symlink, "symlink"),
            (FS_OP_MKDIR, FsProtectOperation::Mkdir, "mkdir"),
            (FS_OP_MKNOD, FsProtectOperation::Mknod, "mknod"),
            (FS_OP_XATTR, FsProtectOperation::Xattr, "xattr"),
        ];
        for (byte, op, name) in cases {
            assert_eq!(FsProtectOperation::from_wire(byte), op);
            assert_eq!(op.as_str(), name);
            assert_eq!(op.to_string(), name);
        }
        let mut raw = FsProtectDenialRaw::zeroed();
        raw.operation = FS_OP_MKDIR;
        raw.target_ino = 42;
        match Event::from(&raw) {
            Event::FsProtectDenial {
                operation,
                target_ino,
                ..
            } => {
                assert_eq!(operation, FsProtectOperation::Mkdir);
                assert_eq!(target_ino, 42);
            }
            other => panic!("{other:?}"),
        }
    }
    /// Lot 273 (and 273b): the cgroup denial codes decode to their own
    /// operation, with the names the detection and the tamper check print.
    #[test]
    fn fs_protect_cgroup_ops_decode() {
        use crate::wire::{FS_OP_CGROUP_FREEZE, FS_OP_CGROUP_KILL, FS_OP_CGROUP_MOVE};
        let cases = [
            (
                FS_OP_CGROUP_MOVE,
                FsProtectOperation::CgroupMove,
                "cgroup_move",
            ),
            (
                FS_OP_CGROUP_KILL,
                FsProtectOperation::CgroupKill,
                "cgroup_kill",
            ),
            (
                FS_OP_CGROUP_FREEZE,
                FsProtectOperation::CgroupFreeze,
                "cgroup_freeze",
            ),
            // Lot 273b
            (
                crate::wire::FS_OP_CGROUP_LIMIT,
                FsProtectOperation::CgroupLimit,
                "cgroup_limit",
            ),
            (
                crate::wire::FS_OP_CGROUP_V1,
                FsProtectOperation::CgroupV1,
                "cgroup_v1",
            ),
            (
                crate::wire::FS_OP_OOM_ADJ,
                FsProtectOperation::OomAdj,
                "oom_adj",
            ),
            // Lot 273c
            (
                crate::wire::FS_OP_RLIMIT,
                FsProtectOperation::Rlimit,
                "rlimit",
            ),
            (crate::wire::FS_OP_SCHED, FsProtectOperation::Sched, "sched"),
            (crate::wire::FS_OP_NICE, FsProtectOperation::Nice, "nice"),
            (
                crate::wire::FS_OP_IOPRIO,
                FsProtectOperation::Ioprio,
                "ioprio",
            ),
            // Lot 277
            (
                crate::wire::FS_OP_CGROUP_JOIN,
                FsProtectOperation::CgroupJoin,
                "cgroup_join",
            ),
            (
                crate::wire::FS_OP_SYSCTL,
                FsProtectOperation::Sysctl,
                "sysctl",
            ),
            // Lot 280a
            (
                crate::wire::FS_OP_SYSCTL_VALUE,
                FsProtectOperation::SysctlValue,
                "sysctl_value",
            ),
            (
                crate::wire::FS_OP_SYSCTL_OPT_OUT,
                FsProtectOperation::SysctlOptOut,
                "sysctl_opt_out",
            ),
            // Lot 280b
            (
                crate::wire::FS_OP_KPROBES,
                FsProtectOperation::Kprobes,
                "kprobes",
            ),
            (
                crate::wire::FS_OP_LOCKDOWN,
                FsProtectOperation::Lockdown,
                "lockdown",
            ),
            (
                crate::wire::FS_OP_KERNEL_TAINT,
                FsProtectOperation::KernelTaint,
                "kernel_taint",
            ),
            (
                crate::wire::FS_OP_SYSCTL_ROOT_ATTACH,
                FsProtectOperation::SysctlRootAttach,
                "sysctl_root_attach",
            ),
            (
                crate::wire::FS_OP_SYSCTL_ROOT_PROG,
                FsProtectOperation::SysctlRootProg,
                "sysctl_root_prog",
            ),
            // Lot 281
            (
                crate::wire::FS_OP_EXEMPT_INJECT,
                FsProtectOperation::ExemptInjection,
                "exempt_injection",
            ),
            // Lot 290
            (
                crate::wire::FS_OP_BPF_HANDLE,
                FsProtectOperation::BpfHandle,
                "bpf_handle",
            ),
            (
                crate::wire::FS_OP_BPF_PROG_TYPE,
                FsProtectOperation::BpfProgType,
                "bpf_prog_type",
            ),
            (
                crate::wire::FS_OP_BPF_PROG_OPT_OUT,
                FsProtectOperation::BpfProgOptOut,
                "bpf_prog_opt_out",
            ),
            (
                crate::wire::FS_OP_BPF_UNSEEN,
                FsProtectOperation::BpfUnseen,
                "bpf_unseen",
            ),
            (
                crate::wire::FS_OP_BPF_BASELINE,
                FsProtectOperation::BpfBaseline,
                "bpf_baseline",
            ),
            // Lot 293
            (crate::wire::FS_OP_SIGIO, FsProtectOperation::Sigio, "sigio"),
            // Lot 349
            (
                crate::wire::FS_OP_CPU_CONFINED,
                FsProtectOperation::CpuConfined,
                "cpu_confined",
            ),
            // Lot 349 (the review of #558, F1)
            (
                crate::wire::FS_OP_BPF_HELD_LOAD,
                FsProtectOperation::BpfHeldLoad,
                "bpf_held_load",
            ),
            (
                crate::wire::FS_OP_BPF_HELD_USE,
                FsProtectOperation::BpfHeldUse,
                "bpf_held_use",
            ),
            // the review of #565 (F2)
            (
                crate::wire::FS_OP_SOLE_TRACE_SUMMARY,
                FsProtectOperation::SoleTraceSummary,
                "sole_trace_summary",
            ),
            // lot 357
            (crate::wire::FS_OP_MOUNT, FsProtectOperation::Mount, "mount"),
            (
                crate::wire::FS_OP_MOUNT_WINDOW,
                FsProtectOperation::MountWindow,
                "mount_window",
            ),
            // the review of #567 (F6)
            (
                crate::wire::FS_OP_MOUNT_NOTED,
                FsProtectOperation::MountNoted,
                "mount_noted",
            ),
            // its re-check (b)
            (
                crate::wire::FS_OP_PTRACE_READ,
                FsProtectOperation::PtraceRead,
                "ptrace_read",
            ),
            // lot 2.0: the SysRq trigger, refused, and a window's write
            (crate::wire::FS_OP_SYSRQ, FsProtectOperation::Sysrq, "sysrq"),
            (
                crate::wire::FS_OP_SYSRQ_WINDOW,
                FsProtectOperation::SysrqWindow,
                "sysrq_window",
            ),
            // lot 2.2: the role marks, the BPF guard, the kernel-read
            // option, the shared mappings
            (
                crate::wire::FS_OP_ROLE_UNMARKED,
                FsProtectOperation::RoleUnmarked,
                "role_unmarked",
            ),
            (
                crate::wire::FS_OP_BPF_CGROUP_ATTACH,
                FsProtectOperation::BpfCgroupAttach,
                "bpf_cgroup_attach",
            ),
            (
                crate::wire::FS_OP_KERNEL_READ,
                FsProtectOperation::KernelRead,
                "kernel_read",
            ),
            (
                crate::wire::FS_OP_PERF_EVENT,
                FsProtectOperation::PerfEvent,
                "perf_event",
            ),
            (
                crate::wire::FS_OP_SHARED_MAP,
                FsProtectOperation::SharedMap,
                "shared_map",
            ),
            // lot 2.3a: the ancestors, the block devices, the fatal signals
            // let through, the descriptors across a tree window's boundary
            (
                crate::wire::FS_OP_ANCESTOR_RENAME,
                FsProtectOperation::AncestorRename,
                "ancestor_rename",
            ),
            (
                crate::wire::FS_OP_BDEV_WRITE,
                FsProtectOperation::BdevWrite,
                "bdev_write",
            ),
            (
                crate::wire::FS_OP_BDEV_READ,
                FsProtectOperation::BdevRead,
                "bdev_read",
            ),
            (
                crate::wire::FS_OP_FATAL_SIGNAL,
                FsProtectOperation::FatalSignal,
                "fatal_signal",
            ),
            (
                crate::wire::FS_OP_FD_RECEIVE,
                FsProtectOperation::FdReceive,
                "fd_receive",
            ),
            // the review of #647: a block device's raw write let through and
            // recorded; a passthrough command refused, or let through and
            // recorded
            (
                crate::wire::FS_OP_BDEV_WRITE_NOTED,
                FsProtectOperation::BdevWriteNoted,
                "bdev_write_noted",
            ),
            (
                crate::wire::FS_OP_BDEV_PASSTHROUGH,
                FsProtectOperation::BdevPassthrough,
                "bdev_passthrough",
            ),
            (
                crate::wire::FS_OP_BDEV_PASSTHROUGH_NOTED,
                FsProtectOperation::BdevPassthroughNoted,
                "bdev_passthrough_noted",
            ),
            // the review of #685: the freeze's own mount refusal, and its
            // refusal of a change through a handle
            (
                crate::wire::FS_OP_FREEZE_MOUNT,
                FsProtectOperation::FreezeMount,
                "freeze_mount",
            ),
            (
                crate::wire::FS_OP_FREEZE_HANDLE,
                FsProtectOperation::FreezeHandle,
                "freeze_handle",
            ),
            // its re-check (N5, N2): a second view of `/`, a mapping not
            // followed
            (
                crate::wire::FS_OP_FREEZE_HOLD,
                FsProtectOperation::FreezeHold,
                "freeze_hold",
            ),
            (
                crate::wire::FS_OP_SHARED_MAP_UNFOLLOWED,
                FsProtectOperation::SharedMapUnfollowed,
                "shared_map_unfollowed",
            ),
            // lot 2.8g's second re-check (P1-B): a member's move into the
            // frozen code refused
            (
                crate::wire::FS_OP_FREEZE_MOVE,
                FsProtectOperation::FreezeMove,
                "freeze_move",
            ),
        ];
        for (byte, op, name) in cases {
            assert_eq!(FsProtectOperation::from_wire(byte), op);
            assert_eq!(op.as_str(), name);
            assert_eq!(op.to_string(), name);
        }
        assert_eq!(
            FsProtectOperation::from_wire(crate::wire::FS_OP_LAST + 1),
            FsProtectOperation::Unknown(crate::wire::FS_OP_LAST + 1)
        );
    }

    /// Lot 2.3a: every S2 denial code that has landed (at or below
    /// `FS_OP_LAST`) decodes to its own operation, under the name the wire
    /// reserved for it — none read as unknown.
    #[test]
    fn every_landed_s2_code_decodes_to_its_reserved_name() {
        let mut landed = 0;
        for (code, name, _lot) in crate::wire::S2_RESERVED_FS_OPS {
            if code > crate::wire::FS_OP_LAST {
                continue;
            }
            landed += 1;
            let op = FsProtectOperation::from_wire(code);
            assert!(!matches!(op, FsProtectOperation::Unknown(_)), "{code}");
            assert_eq!(op.as_str(), name, "{code}");
        }
        // lot 2.2's five and lot 2.3a's eight (the review of #647: three
        // more, the block devices' records let through and their commands);
        // the review of #685 two more (the freeze's mount and handle
        // refusals); its re-check two more (a second view of `/`, a mapping
        // the freeze could not follow); lot 2.8g's second re-check of #688
        // one more (a member's move into the frozen code refused)
        assert_eq!(landed, 18);
    }

    /// Lot 2.3a: the window record's kinds and classes are the wire's, byte
    /// for byte — the names the records carry, the classes never softened.
    #[test]
    fn the_window_record_kinds_and_classes_are_the_wire_s() {
        for byte in 0..=u8::MAX {
            let kind = WindowRecordKind::from_wire(byte);
            assert_eq!(
                kind.as_str(),
                crate::wire::window_event_kind_name(byte).unwrap_or("unknown"),
                "{byte}"
            );
            let class = WindowClass::from_wire(byte);
            let wire_name = crate::wire::DENIAL_WINDOW_CLASSES
                .iter()
                .find(|(c, _)| *c == byte)
                .map(|(_, n)| *n);
            assert_eq!(class.as_str(), wire_name.unwrap_or("unknown"), "{byte}");
            assert_eq!(class.to_wire(), byte);
            assert_eq!(
                class.never_softened(),
                crate::wire::window_class_never_softened(byte),
                "{byte}"
            );
        }
        assert_eq!(
            WindowRecordKind::from_wire(crate::wire::WINDOW_EVENT_OUTSIDER_REFUSED),
            WindowRecordKind::OutsiderRefused
        );
        assert_eq!(WindowRecordKind::Unknown(77).to_string(), "unknown(77)");
        assert_eq!(WindowClass::Unknown(9).to_string(), "unknown(9)");
    }

    /// Lot 2.3a: a window ring record becomes an [`Event::WindowRecord`]
    /// field for field — a refusal with its denial code, a record that
    /// refuses nothing without one — and survives the JSON encoding.
    #[test]
    fn a_window_ring_record_becomes_a_window_record_event() {
        let raw = crate::wire::WindowEventRaw {
            seq: 41,
            boot_ns: 9_000,
            generation: 7,
            start_ticks: 1234,
            detail: 0xabcd,
            tgid: 4242,
            cpu: 3,
            kind: crate::wire::WINDOW_EVENT_OUTSIDER_REFUSED,
            class: crate::wire::DENIAL_WINDOW_OUTSIDER,
            operation: crate::wire::FS_OP_FD_RECEIVE,
            _pad: 0,
            target_dev: 0x0803,
        };
        let e = Event::from(&raw);
        match &e {
            Event::WindowRecord {
                tgid,
                start_ticks,
                generation,
                kind,
                class,
                operation,
                detail,
                target_dev,
                seq,
                cpu,
                boot_ns,
                frozen_place,
                window_root,
            } => {
                assert_eq!((frozen_place, window_root), (&None, &None));
                assert_eq!(
                    (
                        *tgid,
                        *start_ticks,
                        *generation,
                        *detail,
                        *seq,
                        *cpu,
                        *boot_ns
                    ),
                    (4242, 1234, 7, 0xabcd, 41, 3, 9_000)
                );
                assert_eq!(*target_dev, 0x0803);
                assert_eq!(*kind, WindowRecordKind::OutsiderRefused);
                assert_eq!(*class, WindowClass::Outsider);
                assert_eq!(*operation, Some(FsProtectOperation::FdReceive));
            }
            other => panic!("{other:?}"),
        }
        let json = serde_json::to_string(&e).unwrap();
        let back: Event = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            Event::WindowRecord {
                operation: Some(FsProtectOperation::FdReceive),
                class: WindowClass::Outsider,
                target_dev: 0x0803,
                seq: 41,
                ..
            }
        ));
        // a close refuses nothing: no operation, no device, none written
        let close = crate::wire::WindowEventRaw {
            kind: crate::wire::WINDOW_EVENT_CLOSE,
            class: crate::wire::DENIAL_WINDOW_NONE,
            operation: 0,
            target_dev: 0,
            ..raw
        };
        let e = Event::from(&close);
        assert!(matches!(
            e,
            Event::WindowRecord {
                kind: WindowRecordKind::Close,
                class: WindowClass::NoWindow,
                operation: None,
                ..
            }
        ));
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains("operation"), "{json}");
        assert!(!json.contains("target_dev"), "{json}");
        // lot 2.8g (the review of #688, D): nor the names the pump gives
        assert!(!json.contains("frozen_place"), "{json}");
        assert!(!json.contains("window_root"), "{json}");
    }

    /// Lot 2.8g (the review of #688, D, named): the frozen place and the
    /// window's root the pump names survive the JSON encoding; a record of
    /// an older agent (neither written) reads back with neither.
    #[test]
    fn a_window_record_s_place_and_root_survive_the_json_encoding() {
        let raw = crate::wire::WindowEventRaw {
            seq: 2,
            boot_ns: 9,
            generation: 5,
            start_ticks: 77,
            detail: 1234,
            tgid: 4242,
            cpu: 0,
            kind: crate::wire::WINDOW_EVENT_OUTSIDER_REFUSED,
            class: crate::wire::DENIAL_WINDOW_OUTSIDER,
            operation: crate::wire::FS_OP_WRITE,
            _pad: 0,
            target_dev: 0x0080_0001,
        };
        let older = serde_json::to_string(&Event::from(&raw)).unwrap();
        let mut e = Event::from(&raw);
        if let Event::WindowRecord {
            frozen_place,
            window_root,
            ..
        } = &mut e
        {
            *frozen_place = Some("/etc/login.defs".to_string());
            *window_root = Some(WindowRoot {
                tgid: 812,
                start_ticks: 4711,
                comm: Some("unattended-upgr".to_string()),
            });
        }
        let json = serde_json::to_string(&e).unwrap();
        assert!(
            json.contains("\"frozen_place\":\"/etc/login.defs\"")
                && json.contains("\"comm\":\"unattended-upgr\""),
            "{json}"
        );
        match serde_json::from_str::<Event>(&json).unwrap() {
            Event::WindowRecord {
                frozen_place,
                window_root,
                ..
            } => {
                assert_eq!(frozen_place.as_deref(), Some("/etc/login.defs"));
                assert_eq!(
                    window_root,
                    Some(WindowRoot {
                        tgid: 812,
                        start_ticks: 4711,
                        comm: Some("unattended-upgr".to_string()),
                    })
                );
            }
            other => panic!("{other:?}"),
        }
        match serde_json::from_str::<Event>(&older).unwrap() {
            Event::WindowRecord {
                frozen_place,
                window_root,
                ..
            } => assert_eq!((frozen_place, window_root), (None, None)),
            other => panic!("{other:?}"),
        }
    }

    /// Lot 2.8g (the review of #688, D): a change of a file is what the
    /// freeze's hooks sign (an inode's key); a process's, a signal's, a BPF
    /// object's or a read's record is not.
    #[test]
    fn a_change_of_a_file_is_the_freeze_s_operations() {
        use crate::wire::{
            FS_OP_BPF_MAP, FS_OP_CGROUP_MOVE, FS_OP_CREATE, FS_OP_FREEZE_HANDLE, FS_OP_FREEZE_HOLD,
            FS_OP_FREEZE_MOUNT, FS_OP_FREEZE_MOVE, FS_OP_IOCTL, FS_OP_LINK, FS_OP_MKDIR,
            FS_OP_MKNOD, FS_OP_MOUNT, FS_OP_OOM_ADJ, FS_OP_PTRACE, FS_OP_PTRACE_READ, FS_OP_READ,
            FS_OP_RENAME, FS_OP_RMDIR, FS_OP_SETATTR, FS_OP_SHARED_MAP,
            FS_OP_SHARED_MAP_UNFOLLOWED, FS_OP_SIGNAL, FS_OP_SYMLINK, FS_OP_SYSCTL_VALUE,
            FS_OP_UNLINK, FS_OP_WRITE, FS_OP_XATTR,
        };
        for byte in [
            FS_OP_UNLINK,
            FS_OP_RMDIR,
            FS_OP_RENAME,
            FS_OP_SETATTR,
            FS_OP_IOCTL,
            FS_OP_WRITE,
            FS_OP_CREATE,
            FS_OP_LINK,
            FS_OP_SYMLINK,
            FS_OP_MKDIR,
            FS_OP_MKNOD,
            FS_OP_XATTR,
            FS_OP_SHARED_MAP,
            FS_OP_SHARED_MAP_UNFOLLOWED,
            FS_OP_FREEZE_MOUNT,
            FS_OP_FREEZE_HANDLE,
            FS_OP_FREEZE_HOLD,
            FS_OP_FREEZE_MOVE,
        ] {
            assert!(
                FsProtectOperation::from_wire(byte).changes_a_file(),
                "{byte}"
            );
        }
        for byte in [
            FS_OP_SIGNAL,
            FS_OP_PTRACE,
            FS_OP_PTRACE_READ,
            FS_OP_READ,
            FS_OP_CGROUP_MOVE,
            FS_OP_OOM_ADJ,
            FS_OP_BPF_MAP,
            FS_OP_SYSCTL_VALUE,
            FS_OP_MOUNT,
            0xfe,
        ] {
            assert!(
                !FsProtectOperation::from_wire(byte).changes_a_file(),
                "{byte}"
            );
        }
    }

    /// Lot 356: the model's sole traces are the wire's, byte for byte.
    #[test]
    fn the_sole_traces_are_the_wire_s() {
        for byte in 0..=u8::MAX {
            assert_eq!(
                FsProtectOperation::from_wire(byte).is_sole_trace(),
                crate::wire::is_sole_trace(byte),
                "{byte}"
            );
        }
    }
    use crate::wire::{FILENAME_LEN, ProcessSpawnRaw, TASK_COMM_LEN};

    #[test]
    fn file_open_raw_to_event() {
        let mut raw = FileOpenRaw::zeroed();
        raw.pid = 42;
        raw.uid = 1000;
        raw.gid = 1000;
        raw.flags = 0o2; // O_RDWR
        raw.comm[..3].copy_from_slice(b"cat");
        raw.filename[..11].copy_from_slice(b"/etc/passwd");
        raw.timestamp_ns = 7;
        match Event::from(&raw) {
            Event::FileOpen {
                pid,
                comm,
                filename,
                flags,
                ..
            } => {
                assert_eq!(pid, 42);
                assert_eq!(comm, "cat");
                assert_eq!(filename, "/etc/passwd");
                assert_eq!(flags, 0o2);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn tcp_connect_raw_to_event_carries_addresses_and_ports() {
        let mut raw = TcpConnectRaw::zeroed();
        raw.pid = 11;
        raw.family = 2; // AF_INET
        raw.src_addr[..4].copy_from_slice(&[10, 0, 0, 5]);
        raw.dst_addr[..4].copy_from_slice(&[8, 8, 8, 8]);
        raw.src_port = 54321;
        raw.dst_port = 53;
        raw.comm[..4].copy_from_slice(b"curl");
        match Event::from(&raw) {
            Event::TcpConnect {
                family,
                src_addr,
                dst_addr,
                src_port,
                dst_port,
                comm,
                ..
            } => {
                assert_eq!(family, 2);
                assert_eq!(&src_addr[..4], &[10, 0, 0, 5]);
                assert_eq!(&dst_addr[..4], &[8, 8, 8, 8]);
                assert_eq!(src_port, 54321);
                assert_eq!(dst_port, 53);
                assert_eq!(comm, "curl");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn process_spawn_raw_to_event_is_lossy_safe() {
        let mut raw = ProcessSpawnRaw::zeroed();
        raw.pid = 4242;
        raw.ppid = 1;
        raw.uid = 1000;
        raw.gid = 1000;
        raw.timestamp_ns = 123_456_789;
        raw.comm[..2].copy_from_slice(b"ls");
        raw.filename[..7].copy_from_slice(b"/bin/ls");

        let evt: Event = (&raw).into();
        match evt {
            Event::ProcessSpawn {
                pid,
                ppid,
                uid,
                gid,
                comm,
                filename,
                timestamp_ns,
                ..
            } => {
                assert_eq!(pid, 4242);
                assert_eq!(ppid, 1);
                assert_eq!(uid, 1000);
                assert_eq!(gid, 1000);
                assert_eq!(comm, "ls");
                assert_eq!(filename, "/bin/ls");
                assert_eq!(timestamp_ns, 123_456_789);
            }
            _ => panic!("expected ProcessSpawn"),
        }
        // Sanity: the consts we rely on did not silently drift.
        assert_eq!(TASK_COMM_LEN, 16);
        assert_eq!(FILENAME_LEN, 256);
    }

    // ── Tappa 10.6 D1 — argv blob + parent context ──────────────────

    #[test]
    fn parse_argv_blob_empty_is_empty_vec() {
        assert!(parse_argv_blob(&[0u8; crate::wire::ARGV_LEN], 0).is_empty());
        // A fully-zeroed blob with a stray len still yields nothing.
        assert!(parse_argv_blob(&[0u8; crate::wire::ARGV_LEN], 10).is_empty());
    }

    #[test]
    fn parse_argv_blob_single_arg() {
        let mut b = [0u8; crate::wire::ARGV_LEN];
        b[..3].copy_from_slice(b"ls\0");
        assert_eq!(parse_argv_blob(&b, 3), vec!["ls".to_string()]);
    }

    #[test]
    fn parse_argv_blob_multiple_args() {
        let mut b = [0u8; crate::wire::ARGV_LEN];
        let blob = b"bash\0-c\0id; whoami\0";
        b[..blob.len()].copy_from_slice(blob);
        assert_eq!(
            parse_argv_blob(&b, blob.len() as u16),
            vec![
                "bash".to_string(),
                "-c".to_string(),
                "id; whoami".to_string()
            ]
        );
    }

    #[test]
    fn parse_argv_blob_truncated_non_nul_terminated() {
        // Kernel hit the cap mid-arg: last segment has no trailing NUL.
        let mut b = [0u8; crate::wire::ARGV_LEN];
        let blob = b"curl\0http://very-long";
        b[..blob.len()].copy_from_slice(blob);
        // `argv_len` clamps the slice; the dangling segment is still
        // returned (best-effort), no panic.
        assert_eq!(
            parse_argv_blob(&b, blob.len() as u16),
            vec!["curl".to_string(), "http://very-long".to_string()]
        );
    }

    #[test]
    fn parse_argv_blob_invalid_utf8_is_lossy() {
        let mut b = [0u8; crate::wire::ARGV_LEN];
        // "a" + invalid byte 0xFF + NUL.
        b[0] = b'a';
        b[1] = 0xFF;
        b[2] = 0;
        let out = parse_argv_blob(&b, 3);
        assert_eq!(out.len(), 1);
        assert!(out[0].starts_with('a'));
        assert!(out[0].contains('\u{FFFD}')); // lossy replacement char
    }

    /// Named test (lot 346, the re-check of #552, N2): an empty argument
    /// is one — first, between two, last — and the last argument's NUL is
    /// the only one dropped; a cut argument stays as it was cut.
    #[test]
    fn parse_argv_blob_keeps_empty_arguments() {
        let parse = |blob: &[u8]| {
            let mut b = [0u8; crate::wire::ARGV_LEN];
            b[..blob.len()].copy_from_slice(blob);
            parse_argv_blob(&b, blob.len() as u16)
        };
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse(b"\0logrotate\0/etc/logrotate.conf\0"),
            v(&["", "logrotate", "/etc/logrotate.conf"])
        );
        assert_eq!(
            parse(b"python3\0-W\0\0/tmp/x.py\0"),
            v(&["python3", "-W", "", "/tmp/x.py"])
        );
        assert_eq!(
            parse(b"logrotate\0/etc/logrotate.conf\0\0"),
            v(&["logrotate", "/etc/logrotate.conf", ""])
        );
        assert_eq!(parse(b"a\0\0\0b"), v(&["a", "", "", "b"]));
        // an argv of empty words names nothing, as a zeroed blob
        assert!(parse(b"\0\0").is_empty());
    }

    #[test]
    fn parse_argv_blob_len_clamped_to_buffer() {
        // A bogus len larger than the buffer must not panic.
        let mut b = [0u8; crate::wire::ARGV_LEN];
        b[..3].copy_from_slice(b"ls\0");
        assert_eq!(parse_argv_blob(&b, u16::MAX), vec!["ls".to_string()]);
    }

    #[test]
    fn process_spawn_event_roundtrips_with_new_fields() {
        let mut raw = ProcessSpawnRaw::zeroed();
        raw.pid = 100;
        raw.ppid = 50;
        raw.timestamp_ns = 7;
        raw.comm[..4].copy_from_slice(b"curl");
        raw.parent_comm[..4].copy_from_slice(b"bash");
        raw.parent_start_ns = 999;
        let blob = b"curl\0-s\0http://x\0";
        raw.argv[..blob.len()].copy_from_slice(blob);
        raw.argv_len = blob.len() as u16;

        let evt: Event = (&raw).into();
        let json = serde_json::to_string(&evt).unwrap();
        let back: Event = serde_json::from_str(&json).unwrap();
        match back {
            Event::ProcessSpawn {
                argv,
                parent_comm,
                parent_start_ns,
                ppid,
                ..
            } => {
                assert_eq!(argv, vec!["curl", "-s", "http://x"]);
                assert_eq!(parent_comm, "bash");
                assert_eq!(parent_start_ns, 999);
                assert_eq!(ppid, 50);
            }
            _ => panic!("expected ProcessSpawn"),
        }
    }

    #[test]
    fn process_spawn_event_deserializes_old_record_via_serde_default() {
        // Mixed-fleet: an older agent's serialized record has none of the
        // T10.6 fields. `#[serde(default)]` must fill them gracefully.
        let old = r#"{"ProcessSpawn":{
            "pid":1,"ppid":0,"uid":0,"gid":0,
            "comm":"sh","filename":"/bin/sh","timestamp_ns":42}}"#;
        let evt: Event = serde_json::from_str(old).unwrap();
        match evt {
            Event::ProcessSpawn {
                argv,
                parent_comm,
                parent_start_ns,
                argv_truncated,
                filename_truncated,
                ..
            } => {
                assert!(argv.is_empty());
                assert_eq!(parent_comm, "");
                assert_eq!(parent_start_ns, 0);
                // External audit EBPF-021: an older record is "not known
                // to be cut".
                assert!(!argv_truncated);
                assert!(!filename_truncated);
            }
            _ => panic!("expected ProcessSpawn"),
        }
    }

    /// External audit EBPF-021: the kernel's cut marks reach the event and
    /// survive a round trip; a record without them reads as whole.
    #[test]
    fn trunc_flags_decode() {
        use crate::wire::spawn_trunc;
        let decode = |flags: u8| {
            let mut raw = ProcessSpawnRaw::zeroed();
            raw.comm[..5].copy_from_slice(b"socat");
            let blob = b"socat\0-d\0-d\0";
            raw.argv[..blob.len()].copy_from_slice(blob);
            raw.argv_len = blob.len() as u16;
            raw.trunc_flags = flags;
            let evt: Event = (&raw).into();
            let back: Event = serde_json::from_str(&serde_json::to_string(&evt).unwrap()).unwrap();
            match back {
                Event::ProcessSpawn {
                    argv,
                    argv_truncated,
                    filename_truncated,
                    ..
                } => (argv, argv_truncated, filename_truncated),
                _ => panic!("expected ProcessSpawn"),
            }
        };
        let (argv, a, f) = decode(0);
        assert_eq!(argv, vec!["socat", "-d", "-d"]);
        assert_eq!((a, f), (false, false));
        let (_, a, f) = decode(spawn_trunc::ARGV);
        assert_eq!((a, f), (true, false));
        let (_, a, f) = decode(spawn_trunc::FILENAME);
        assert_eq!((a, f), (false, true));
        let (_, a, f) = decode(spawn_trunc::ARGV | spawn_trunc::FILENAME);
        assert_eq!((a, f), (true, true));
        // Bits the decoder does not know are ignored.
        let (_, a, f) = decode(0x80);
        assert_eq!((a, f), (false, false));
    }

    /// External audit EBPF-013: a ring-creation record with held counts
    /// carries one flood per budget; an ACTIVITY record or a record with
    /// nothing held carries none.
    #[test]
    fn io_uring_create_record_carries_its_floods() {
        let mut raw = crate::wire::IoUringRaw {
            timestamp_ns: 9,
            pid: 77,
            uid: 1000,
            comm: *b"looper\0\0\0\0\0\0\0\0\0\0",
            kind: crate::wire::IOURING_KIND_CREATE,
            last_opcode: 0,
            sq_thread: 0,
            _pad: 0,
            classes: 0,
            count: 8,
            _pad2: 0,
            held: 0,
            held_uid: 0,
        };
        assert!(io_uring_floods(&raw).iter().all(Option::is_none));
        raw.held = 300;
        raw.held_uid = 5;
        let [task, user] = io_uring_floods(&raw);
        match task {
            Some(Event::SensorFlood {
                source: FloodSource::IoUringCreate,
                pid: 77,
                uid: 1000,
                ref comm,
                held: 300,
                uid_level: false,
                timestamp_ns: 9,
                ..
            }) if comm == "looper" => {}
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            user,
            Some(Event::SensorFlood {
                held: 5,
                uid_level: true,
                ..
            })
        ));
        raw.kind = crate::wire::IOURING_KIND_ACTIVITY;
        assert!(io_uring_floods(&raw).iter().all(Option::is_none));
    }

    /// The new variant's wire form, and an old record without `exe`.
    #[test]
    fn sensor_flood_serde_round_trips() {
        let [Some(e), None] = sensor_floods(FloodSource::Listen, 1, 2, "x", 3, 0, 4) else {
            panic!("one flood expected");
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"listen\""));
        let back: Event = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
        let legacy = json.replace(",\"exe\":null", "");
        assert_ne!(legacy, json);
        assert!(serde_json::from_str::<Event>(&legacy).is_ok());
    }

    // ── Lot 292 (external bug hunt, editions 1.2/1.3): BUG-52, BUG-82 ──

    /// The slots `walk_components` writes for `path` (agent-ebpf
    /// module_load.rs): leaf first, each name read by
    /// `bpf_probe_read_kernel_str_bytes` into 32 bytes (31 and the NUL),
    /// the root dentry's "/" last; the root reached (`truncated` 0).
    fn kernel_walk(path: &str) -> ([u8; crate::wire::MODULE_PATH_LEN], usize) {
        let mut out = [0u8; crate::wire::MODULE_PATH_LEN];
        let mut names: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        names.reverse();
        names.push("/");
        for (i, n) in names.iter().enumerate() {
            let b = n.as_bytes();
            let len = b.len().min(31);
            out[i * 32..i * 32 + len].copy_from_slice(&b[..len]);
        }
        (out, names.len())
    }

    /// BUG-52: a component of 32 bytes or more comes back cut to 31 inside a
    /// path that reads as complete and absolute: it carries the cut mark,
    /// and the path names no file exactly — not even the packaged file a
    /// longer name's first 31 bytes spell.
    #[test]
    fn long_component_is_not_returned_as_a_complete_path() {
        let mut wrong = Vec::new();
        for real in [
            "/usr/lib/modules/5.14.0-427.42.1.el9_4.x86_64+debug/kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz",
            "/usr/lib/modules/6.8.0-45-generic/kernel/sound/soc/intel/boards/snd-soc-intel-sof-cirrus-common.ko.zst",
            "/usr/lib/modules/6.8.0-45-generic/extra/vendor-storage-controller-hb.ko.backdoor",
        ] {
            let (slots, n) = kernel_walk(real);
            let got = reconstruct_module_path(&slots, n, 0).expect("a path");
            if got == real || !module_path_is_cut(&got) || module_path_is_truncated(&got) {
                wrong.push(got);
            }
        }
        assert!(
            wrong.is_empty(),
            "cut paths returned as complete: {wrong:#?}"
        );
        let (slots, n) = kernel_walk(
            "/usr/lib/modules/6.8.0-45-generic/extra/vendor-storage-controller-hb.ko.backdoor",
        );
        assert_eq!(
            reconstruct_module_path(&slots, n, 0).as_deref(),
            Some("/usr/lib/modules/6.8.0-45-generic/extra/vendor-storage-controller-hb.ko…")
        );
        // control: short components come back exact and unmarked, a
        // 30-byte one too
        for ok in [
            "/lib/modules/6.8.0/kernel/net/tls/tls.ko.zst",
            "/lib/modules/6.8.0/extra/abcdefghijklmnopqrstuvwxyz0.ko",
        ] {
            let (slots, n) = kernel_walk(ok);
            let got = reconstruct_module_path(&slots, n, 0);
            assert_eq!(got.as_deref(), Some(ok));
            assert!(!module_path_is_cut(ok));
        }
        // a name of exactly 31 bytes reads like a cut one: marked too
        let (slots, n) = kernel_walk("/lib/modules/6.8.0/extra/abcdefghijklmnopqrstuvwxyz01.ko");
        assert!(module_path_is_cut(
            &reconstruct_module_path(&slots, n, 0).unwrap()
        ));
    }

    /// BUG-82: every i386 call the guard knows (`epg::nr32`) has its name.
    #[test]
    fn every_ia32_call_the_guard_knows_is_named() {
        use crate::epg::nr32 as n;
        let all = [
            ("fork", n::FORK),
            ("execve", n::EXECVE),
            ("setuid", n::SETUID16),
            ("setgid", n::SETGID16),
            ("ioctl", n::IOCTL),
            ("chroot", n::CHROOT),
            ("setreuid", n::SETREUID16),
            ("setregid", n::SETREGID16),
            ("setgroups", n::SETGROUPS16),
            ("clone", n::CLONE),
            ("setfsuid", n::SETFSUID16),
            ("setfsgid", n::SETFSGID16),
            ("setresuid", n::SETRESUID16),
            ("setresgid", n::SETRESGID16),
            ("prctl", n::PRCTL),
            ("capset", n::CAPSET),
            ("vfork", n::VFORK),
            ("setreuid", n::SETREUID),
            ("setregid", n::SETREGID),
            ("setgroups", n::SETGROUPS),
            ("setresuid", n::SETRESUID),
            ("setresgid", n::SETRESGID),
            ("setuid", n::SETUID),
            ("setgid", n::SETGID),
            ("setfsuid", n::SETFSUID),
            ("setfsgid", n::SETFSGID),
            ("pivot_root", n::PIVOT_ROOT),
            ("unshare", n::UNSHARE),
            ("setns", n::SETNS),
            ("execveat", n::EXECVEAT),
            ("clone3", n::CLONE3),
        ];
        let missing: Vec<String> = all
            .iter()
            .filter(|(name, nr)| SyscallAbi::Ia32.syscall_name(*nr) != Some(*name))
            .map(|(name, nr)| format!("{name}({nr})"))
            .collect();
        assert!(missing.is_empty(), "i386 calls without a name: {missing:?}");
        // the reasoning names them with their ABI
        assert_eq!(
            SyscallAbi::Ia32.describe_call(n::SETGID16),
            "setgid (46, i386)"
        );
        // a number the guard does not know stays a number
        assert_eq!(SyscallAbi::Ia32.syscall_name(3), None);
    }
}
