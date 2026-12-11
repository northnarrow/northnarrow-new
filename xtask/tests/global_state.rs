//! Wave 4 restructure, R11c (lab PR 264): the agent's process-wide state,
//! a ratchet.
//!
//! R11c replaced the global setters the start used to wire its state into
//! deep code (the per-rule policy's `install_global`, the audit log's
//! `set_audit_log`s, the published trackers, the boot's measurements, the
//! load's switches, the exec guards' configuration, the guards' and the
//! stop's flags) by handles the typed phases hand on, and made per-instance
//! the statics two instances in one process shared. What stays process-wide
//! is listed here, each with why it is one per process. Two rules:
//!
//! 1. every `static` of the agent's code — the agent's `src/` and the
//!    crates it is built from (`crates/*/src`, `common/src`,
//!    `antitamper-bpf/src`), test code aside — is in [`STATICS`], with its
//!    [`Class`] and its reason; a new one fails until it is listed, or made
//!    an instance, and an entry whose static is gone fails too;
//! 2. the start (`agent/src/main.rs`, `boot/`, `pipeline/`, `run_loop.rs`,
//!    `shutdown.rs`) calls a free function that names a static of its own
//!    module — a global setter, or a global read — only when
//!    [`START_CALLS`] lists it with its reason. A setter the start would call
//!    to hand its state to deep code is what this lot removed: hand it on as
//!    a handle instead.
//!
//! Test code is a test file (`tests.rs`, `*_tests.rs`) or an item under
//! `#[cfg(test)]` / `#[cfg(any(test, …))]`. The scan is lexical: comments
//! blanked, strings kept; a static's type that is a reference (`&'static
//! str`, `&[…]`) holds nothing mutable and is not one. A call through a
//! `use` alias of the module (`use … as rp`) is not seen. Each rule is
//! shown failing on a planted violation.

mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use support::{is_test_file, matching_brace, production, repo_root, rs_files, strip_comments};

/// Why a static is one per process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// The process itself: its event loop, its one boot, its random keys,
    /// the descriptors and names it holds.
    Process,
    /// A fact of the host or the running kernel, read once and kept.
    HostFact,
    /// The state of the process's one eBPF object and the kernel objects
    /// its boot made (one boot per process, `BootSequence::begin`), as the
    /// status reads it.
    Kernel,
    /// A process total the signed status reports (`status --key`), summed
    /// over the instances that count into it (one in production).
    Telemetry,
    /// A record any part of the process appends to, like the journal: the
    /// signed degradations, the filesystems keyed on, the evidence lost.
    Log,
    /// Keyed by the instance's own path (a vault, a socket, a file): two
    /// instances never share an entry.
    PerKey,
    /// Per thread, the scratch of one call: set and taken within it.
    Scratch,
    /// A fixture of the fuzz harness (`fuzz_api`), immutable once built.
    Fixture,
}

/// A static that stays process-wide.
struct Kept {
    file: &'static str,
    name: &'static str,
    class: Class,
    why: &'static str,
}

const fn kept(file: &'static str, name: &'static str, class: Class, why: &'static str) -> Kept {
    Kept {
        file,
        name,
        class,
        why,
    }
}

use Class::*;

/// Every static of the agent's code that stays one per process, and why.
const STATICS: &[Kept] = &[
    // ── the agent ──
    kept(
        "agent/src/fuzz_api.rs",
        "KEYS",
        Fixture,
        "the shutdown fuzz target's fixed admin keys, built once",
    ),
    kept(
        "agent/src/loop_progress.rs",
        "ANCHOR",
        Process,
        "the event loop's heartbeat for the watchdog (lab PR 216): one event loop per agent \
         process; its origin",
    ),
    kept(
        "agent/src/loop_progress.rs",
        "ITERATIONS",
        Process,
        "the event loop's heartbeat: its rounds",
    ),
    kept(
        "agent/src/loop_progress.rs",
        "LAST_MS",
        Process,
        "the event loop's heartbeat: its last round",
    ),
    kept(
        "agent/src/execq/mod.rs",
        "STATE",
        Kernel,
        "the exec quarantine's state as `status` reports it: one kernel configuration per eBPF \
         object (the configuration and the kernel objects are the start's, AgentExecGuards)",
    ),
    kept(
        "agent/src/execq/mod.rs",
        "ACTIVE",
        Kernel,
        "the exec quarantine's controller runs: the spawn ledger records",
    ),
    kept(
        "agent/src/execq/mod.rs",
        "STOPPING",
        Kernel,
        "the exec quarantine controller thread's stop flag, set by the stop",
    ),
    kept(
        "agent/src/execq/mod.rs",
        "LAST_BEAT_NS",
        Kernel,
        "lot 2.8q: the exec quarantine controller's last beat to the one eBPF object, read by the \
         agent's heartbeat, a thread the controller never holds",
    ),
    kept(
        "agent/src/execq/mod.rs",
        "STALLED",
        Log,
        "lot 2.8q: the signed degradation `execq_stalled` of the one controller, held and ended \
         by the agent's heartbeat",
    ),
    kept(
        "agent/src/execq/mod.rs",
        "EXIT_SWEEPER",
        Kernel,
        "lot M4 (#633): the release of what the one eBPF object's exec quarantine holds, for \
         the stop deadline's exit (a thread of the process's own, past any stage that blocks)",
    ),
    kept(
        "agent/src/execq/mod.rs",
        "COUNTERS",
        Telemetry,
        "the exec quarantine's counters in `status --key`",
    ),
    kept(
        "agent/src/execq/mod.rs",
        "LEDGER",
        Kernel,
        "the execs the kernel holds, which the event loop and the controller share: the one \
         kernel queue of held execs",
    ),
    kept(
        "agent/src/execpol/mod.rs",
        "STATE",
        Kernel,
        "the exec policy's state as `status` reports it (its configuration and kernel objects \
         are the start's)",
    ),
    kept(
        "agent/src/execpol/mod.rs",
        "NOTES",
        Log,
        "what the exec policy runs without, signed once its controller starts",
    ),
    kept(
        "agent/src/execpol/mod.rs",
        "STOPPING",
        Kernel,
        "the exec policy controller thread's stop flag, set by the stop",
    ),
    kept(
        "agent/src/execpol/mod.rs",
        "COUNTERS",
        Telemetry,
        "the exec policy's counters in `status --key`",
    ),
    kept(
        "agent/src/admin/socket_watch.rs",
        "RETIRED",
        PerKey,
        "the admin sockets whose watch stops, by path: the stop's unlink retires its own \
         socket",
    ),
    kept(
        "agent/src/cow/journal.rs",
        "REACHABLE",
        HostFact,
        "whether `/proc/1/root` is reachable",
    ),
    // ── nn-core ──
    kept(
        "crates/nn-core/src/detection_budget.rs",
        "BUDGET",
        Process,
        "the budget of the process's one detection log: every producer of detections shares it \
         by design (the pipeline, the exec guards' records, the security-tool judge), and its \
         reporter signs what it held",
    ),
    kept(
        "crates/nn-core/src/decision/engine.rs",
        "CONNECT_VERDICTS",
        Telemetry,
        "verdicts given at a connect, `net status`",
    ),
    kept(
        "crates/nn-core/src/decision/response_policy.rs",
        "HELD",
        Scratch,
        "a thread-local: what a rule's hold held back, taken by the engine before and after that \
         rule",
    ),
    kept(
        "crates/nn-core/src/decision/rules/net.rs",
        "DNS_BURST_LIVE_EVICTIONS",
        Telemetry,
        "a rule window's evictions, `status --key`",
    ),
    kept(
        "crates/nn-core/src/decision/rules/net.rs",
        "BEACON_LIVE_EVICTIONS",
        Telemetry,
        "a rule window's evictions, `status --key`",
    ),
    kept(
        "crates/nn-core/src/decision/rules/net.rs",
        "BEACON_QUOTA_EVICTIONS",
        Telemetry,
        "a rule window's evictions, `status --key`",
    ),
    kept(
        "crates/nn-core/src/decision/rules/net.rs",
        "DNS_TUNNEL_LIVE_EVICTIONS",
        Telemetry,
        "a rule window's evictions, `status --key`",
    ),
    kept(
        "crates/nn-core/src/decision/rules/net.rs",
        "FLOOD_LIVE_EVICTIONS",
        Telemetry,
        "a rule window's evictions, `status --key` (bug hunt 1.3, BUG65)",
    ),
    kept(
        "crates/nn-core/src/decision/rules/net.rs",
        "QNAME_HASH_KEYS",
        Process,
        "the process's random SipHash keys of the qname hash (NETR-012): stable within the \
         process, unknowable outside it",
    ),
    kept(
        "crates/nn-core/src/decision/rules/net_fanout.rs",
        "FANOUT_LIVE_EVICTIONS",
        Telemetry,
        "a rule window's evictions, `status --key`",
    ),
    kept(
        "crates/nn-core/src/decision/correlation/ancestry.rs",
        "LIVE_EDGE_EVICTIONS",
        Telemetry,
        "the ancestry tree's evictions, `status --key`",
    ),
    kept(
        "crates/nn-core/src/decision/correlation/store.rs",
        "LOST_PRECURSOR_KEYS",
        Telemetry,
        "the chain rules' lost precursors, `status --key`",
    ),
    kept(
        "crates/nn-core/src/net/flow_tracker.rs",
        "PENDING_EVICTIONS",
        Telemetry,
        "the flow tracker's evictions, `net status`",
    ),
    kept(
        "crates/nn-core/src/net/flow_tracker.rs",
        "SNAPSHOTS_SENT",
        Telemetry,
        "open-flow snapshots, `net status`",
    ),
    kept(
        "crates/nn-core/src/net/flow_tracker.rs",
        "SNAPSHOTS_DEFERRED",
        Telemetry,
        "open-flow snapshots deferred, `net status`",
    ),
    kept(
        "crates/nn-core/src/net/limiter.rs",
        "ROWS_SKIPPED",
        Telemetry,
        "netflow rows the limiter skipped, `net status`",
    ),
    kept(
        "crates/nn-core/src/posture/host.rs",
        "MEMORY_VIEW_READERS",
        Process,
        "lot 2.8i: the reads of a process's memory view running now, the given-up ones that \
         still wait on a held memory-map lock among them: threads of this process, capped for \
         the whole process so that no holder keeps more of them",
    ),
    // ── nn-linux ──
    kept(
        "crates/nn-linux/src/accounts.rs",
        "TABLE",
        HostFact,
        "lot 283b: the host's account database (`login.defs`' UID_MIN, `passwd`'s shells), \
         read again when either file changes",
    ),
    kept(
        "crates/nn-linux/src/anchored.rs",
        "DIRS",
        Process,
        "the directory descriptors the process holds for its anchored paths, by path",
    ),
    kept(
        "crates/nn-linux/src/anchored.rs",
        "UNANCHORED",
        Log,
        "the parents already reported unanchored (one ERROR each)",
    ),
    kept(
        "crates/nn-linux/src/fs_type.rs",
        "LEDGER",
        Log,
        "the filesystems the process keyed inodes on, noted by every part that keys one, at \
         boot and after (EBPF-016)",
    ),
    kept(
        "crates/nn-linux/src/posture_host_linux.rs",
        "TICK",
        HostFact,
        "the host's clock tick (`sysconf(_SC_CLK_TCK)`)",
    ),
    kept(
        "crates/nn-linux/src/telemetry_probe.rs",
        "GAPS_TOTAL",
        Telemetry,
        "telemetry gaps since boot",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/btf_revalidate.rs",
        "RESOLVED",
        HostFact,
        "the running kernel's BTF offsets, resolved once by the preflight (which refuses on \
         them) and armed into the one eBPF object; immutable after",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/window_tree.rs",
        "INTENTS_BEFORE",
        HostFact,
        "what the pin root held of the mapping intents before the one eBPF object's load \
         (the third re-check of #685, NEW-2), read once before that load and kept: a second \
         read after a load that pinned the maps would hide an earlier set's intents",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/window_tree.rs",
        "INTENTS_CHECK",
        Kernel,
        "the fourth re-check of #685 (NEW-A): what the one eBPF object's start counted of an \
         earlier set's mapping calls still in flight at its attach (and the count it carried), \
         set once there and read by that start's handover records",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/fail_open.rs",
        "TOTALS",
        Kernel,
        "the deny hooks' fail-open counters of the one eBPF object, as sampled",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/fail_open.rs",
        "ARMED",
        Kernel,
        "the fail-open counters are read (the object exports them)",
    ),
    kept(
        "crates/nn-linux/src/sensors/open_sensor.rs",
        "PER_CALL_TOTAL",
        Kernel,
        "the file-open sensor's opens judged without the task's buffer (the review of #547, \
         F6), a counter of the one eBPF object, as sampled for the status",
    ),
    kept(
        "crates/nn-linux/src/sensors/share_subuid.rs",
        "STARTED",
        Kernel,
        "the one eBPF object's subordinate uid trie taken out of it and its publisher started \
         (the review of #551, F1): the quarantine and the file-open sensor each ensure it, once \
         per object",
    ),
    kept(
        "antitamper-bpf/src/kernel_roots.rs",
        "VIEWS",
        Process,
        "lot 353: the descriptors of the kernel's views' roots (/proc, /sys, the cgroup2 root) \
         the process anchored at its start, before any mount laid over them — one start per \
         process; the tests build their own `Views`",
    ),
    kept(
        "antitamper-bpf/src/kernel_roots.rs",
        "FD_DIR",
        Process,
        "lot 353 (re-check 4 of #563, R4-1): a thread-local — the thread's own descriptor \
         directory (`thread-self/fd` beneath the anchored /proc root, every name checked) the \
         reopen of a descriptor goes through, opened once per thread (its tid's: again in a \
         forked child)",
    ),
    kept(
        "antitamper-bpf/src/stop_signal.rs",
        "SLOTS",
        Process,
        "lot 2.0: the siginfo of the process's last stop signals (SIGTERM, SIGINT, SIGHUP), \
         stored by the signal action the kernel runs for the process — a signal disposition is \
         one per process, so is what it delivered",
    ),
    kept(
        "antitamper-bpf/src/kernel_roots.rs",
        "CPUS",
        HostFact,
        "lot 353 (the review of #563, F2): the host's possible CPUs, read once beneath the \
         anchored /sys root (aya re-read them by path on every fresh thread)",
    ),
    kept(
        "crates/nn-linux/src/chain_host_linux.rs",
        "FAILING",
        Process,
        "lot 353 (the review of #563, F1): the process's signed logs whose appends fail now — \
         one agent's evidence, told to its status and to the watchdog",
    ),
    kept(
        "crates/nn-linux/src/chain_host_linux.rs",
        "UNSIGNED_SINCE_MS",
        Process,
        "lot 353: when the oldest failing signed append of the process began (FAILING's), for \
         the watchdog's LoopProgress",
    ),
    kept(
        "crates/nn-linux/src/chain_host_linux.rs",
        "TELL_DEGRADATIONS",
        Process,
        "lot 353: the agent process's start turned its signing degradations on (a test \
         process leaves them off)",
    ),
    kept(
        "crates/nn-linux/src/chain_host_linux.rs",
        "EPOCH",
        Process,
        "lot 353: the process's clock origin of UNSIGNED_SINCE_MS",
    ),
    kept(
        "antitamper-bpf/src/kernel_roots.rs",
        "WALKS",
        Process,
        "lot 353: the helper threads a path crossing a mount below a view holds blocked are the \
         process's, bounded once for it (WALKS_MAX)",
    ),
    kept(
        "antitamper-bpf/src/kernel_roots.rs",
        "STALLED",
        Telemetry,
        "lot 353: the process's count of reads crossing a mount below a view that did not answer",
    ),
    kept(
        "antitamper-bpf/src/kernel_roots.rs",
        "REFUSED",
        Telemetry,
        "lot 353: the process's count of view paths refused for reaching a file system not the \
         kernel's",
    ),
    kept(
        "crates/nn-linux/src/mountinfo.rs",
        "ROOTS_READER",
        Process,
        "lot 2.8q: the mount roots' bounded reader of what the kernel's path cache does not give: \
         every table of the process (the sensors', the exec guards') reads through it, and the \
         helper threads a file system that does not answer leaves blocked are the process's, \
         bounded once for it",
    ),
    kept(
        "crates/nn-linux/src/mountinfo.rs",
        "ROOTS_IN_FLIGHT",
        Process,
        "lot 2.8q: the reads of mount roots under way on ROOTS_READER: one per point in the \
         whole process, its answer shared by every caller that asks meanwhile, so that one point \
         that does not answer holds one helper",
    ),
    kept(
        "crates/nn-linux/src/mountinfo.rs",
        "ROOTS_UNANSWERED",
        Log,
        "lot 2.8q: the signed degradation `mount_roots_unanswered` of ROOTS_READER's reads",
    ),
    kept(
        "crates/nn-linux/src/state_read.rs",
        "ROUND_READER",
        Process,
        "the kernel-state round's reader with a deadline (the re-check of #558, F7): one round \
         per agent process, and the helper threads a FUSE file leaves blocked are the process's, \
         bounded once for it (STALLED_MAX); the tests make their own TimedReader",
    ),
    kept(
        "agent/src/pipeline/mod.rs",
        "IN_FLIGHT",
        Process,
        "lot 353 (re-check 2 of #563, R2-5): whether a question to systemd's private socket is \
         unanswered — one systemd and one blocking pool per agent process; the test hands its \
         own flag to `systemd_state_with`",
    ),
    kept(
        "crates/nn-linux/src/accounts.rs",
        "READER",
        Process,
        "lot 353 (re-check 2 of #563): the bounded reader of the host's account files (one look \
         unanswered at a time), beside the process's one account table (`TABLE`)",
    ),
    kept(
        "crates/nn-linux/src/decision_host_linux.rs",
        "EXE_READER",
        Process,
        "lot 357 (item 5, on #563's code): the reader of a `trusted_exe` exemption's image \
         checks and digest, with a deadline (500 ms), off the decision thread: one decision \
         host per agent process, and a check a FUSE over a system directory leaves blocked is \
         the process's helper thread, bounded once for it (4)",
    ),
    kept(
        "crates/nn-linux/src/posture_host_linux.rs",
        "HOST_FILE_READER",
        Process,
        "lot 357 (item 5, on #563's code): the reader of a host file's identity for the \
         lineage's `ran_host_file`, with a deadline (200 ms), off the decision thread: one \
         host per agent process, a read a FUSE leaves blocked the process's helper thread, \
         bounded once for it (4)",
    ),
    kept(
        "crates/nn-linux/src/sensors/open_sensor.rs",
        "BUILD_READER",
        Process,
        "lot 353 (re-check 1 of #563): the reader of the file-open sensor's rule builds, with a \
         deadline, one unanswered at a time: one sensor per agent process, and a build a mount \
         leaves blocked is the process's helper thread, bounded once for it; the tests make \
         their own TimedReader",
    ),
    kept(
        "crates/nn-linux/src/self_integrity.rs",
        "WSL",
        HostFact,
        "lot 353 (re-check 1 of #563, N5): whether the running kernel is WSL's (its release, \
         `uname`), read once",
    ),
    kept(
        "crates/nn-linux/src/self_integrity.rs",
        "WSL_FOR_TESTS",
        Scratch,
        "lot 353 (re-check 1 of #563, N5): a test's answer for `on_wsl` on its own thread, set \
         and cleared within the test; never set outside the module's tests",
    ),
    kept(
        "crates/nn-linux/src/sensors/task_free.rs",
        "ATTACHED",
        Kernel,
        "the one eBPF object's `task_free` program attached and armed (the review of #547, \
         F9): the sensor, the quarantine and the policy each ensure it, once per object",
    ),
    kept(
        "antitamper-bpf/src/lib.rs",
        "SET_ROOT",
        Kernel,
        "lot 2.4b: the pin root this boot pins its set of LSM programs in (one boot per process, \
         set once by the attach): not set, a test's or a tool's attach lives with its process",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/handover.rs",
        "SIGNER",
        Process,
        "lot 2.4b: the agent's own key (a trait object that only signs), for the one handover \
         manifest its controlled stop signs; one key per process",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/handover.rs",
        "RING_FDS",
        Kernel,
        "lot 2.4b: the descriptors of the one eBPF object's rings an upgrade hands over, \
         duplicated at the load (a handle taken again by id at the stop was refused on 5.15/6.8)",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/handover.rs",
        "PROOF_TAP",
        Kernel,
        "lot 2.4b (lab round r10): the handover self-test's refusal read at the one eBPF \
         object's denials' ring pump, before the event bus (one handover per boot; open only \
         while it is pending)",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/handover.rs",
        "NEXT_ROOT",
        Kernel,
        "lot 2.4b (the fix round of #662, F3): the one next pin root this agent made for its \
         successor and registered in its own set (one controlled stop per process), released \
         when a later stop makes it again",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/handover.rs",
        "ADOPTED",
        Kernel,
        "lot 2.4b: the predecessor's pins this boot adopted (one handover per boot), which the \
         census reports as the predecessor's until they are released",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/successor.rs",
        "MAP",
        Kernel,
        "lot 2.4b: the one eBPF object's pinned map of an upgrade's successor inodes, written \
         by the admin verb and cleared by the one-second ticker",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/successor.rs",
        "STAGED",
        Kernel,
        "lot 2.4b: what that map holds (the window's generation, the successors), the stop's \
         and the ticker's view of it: one map per process",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/successor.rs",
        "REFUSALS",
        Telemetry,
        "lot 2.4b: the budget of the successors' signed refusals, one per process (a flood of \
         refused requests is counted, not signed one by one)",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/filesystem.rs",
        "BOOT_KEYS",
        Kernel,
        "the inodes this boot registered in the pinned PROTECTED_INODES",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/filesystem.rs",
        "ENTRY_WRITES",
        Kernel,
        "lot 2.8n: held by every registration of this process in the pinned PROTECTED_INODES \
         and PROTECTED_IGEN and by its clean-up of a destroyed inode's entry",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/filesystem.rs",
        "ADMIN_SOCKET",
        Kernel,
        "lot 2.3b: the admin socket's key this start registered in the pinned \
         PROTECTED_INODES (one socket per agent process), released before the agent removes it",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/filesystem.rs",
        "ENABLEMENT_KEYS",
        Kernel,
        "lot 2.3a: the units' enablement links this start registered in the pinned \
         PROTECTED_INODES, withdrawn by its refusal's tail (one start per process)",
    ),
    kept(
        "crates/nn-linux/src/journald_identity.rs",
        "KERNEL",
        Kernel,
        "the re-check 2 of #567: the ptrace guard's PTRACE_READ_QUIET map of the one eBPF object \
         and the packaged journald's identity last read (its images, its unit's cgroup), written \
         to it at the start and at each 10 s read",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/pin_lock.rs",
        "AT_START",
        Kernel,
        "lot 359 (the re-check 3 of #567, N4): whether this boot's start found the pin \
         directory's lock in place in PID 1's table — the one start of the process; the \
         integrity round keeps a lock the start found",
    ),
    kept(
        "crates/nn-linux/src/known_system_prog.rs",
        "REATTACH_REFERENCE",
        HostFact,
        "lot 386: the tags of the root cgroup/sysctl programs this agent's kernel-state round \
         proved attached by a known loader before the agent started (networkd's monitor at \
         boot) — a fact of the host's boot, noted by the one round, read by the decision \
         thread to tell that program's re-attach; at most 8",
    ),
    kept(
        "crates/nn-linux/src/systemd_executor.rs",
        "KERNEL",
        Kernel,
        "lot 310 (the re-check 4 of #539): the fork record's executor map (EXECUTOR_IDS) of the \
         one eBPF object and the verified executor identities last read (the packaged file's, \
         PID 1's copies), written to it at the start and at each 10 s read",
    ),
    kept(
        "antitamper-bpf/src/cgroup_floors.rs",
        "PENDING",
        Log,
        "the floor restorations this process's registrations made, reported once by its \
         integrity round (the agent) or its journal (the watchdog) (lot 273c)",
    ),
    kept(
        "antitamper-bpf/src/cgroup_floors.rs",
        "AT_FLOOR",
        Log,
        "the files this process restored to their floors, until they are back at their \
         configured value after a confirmed reload (lot 273d)",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/cgroup_guard.rs",
        "BOOT_VALUE_KEYS",
        Kernel,
        "the resource files whose values this boot registered in the pinned LIMIT_VALUES (lot 273b)",
    ),
    kept(
        "crates/nn-linux/src/cgroup_join.rs",
        "TRACKER",
        Kernel,
        "lot 277: the start-in-cgroup tracker this boot attached (its pinned maps) or why not — one eBPF object per agent, read by the exemption check of every engine",
    ),
    kept(
        "crates/nn-linux/src/cgroup_join.rs",
        "PLAN",
        Kernel,
        "lot 277 (the re-review of #494, R2, and its third review): what this start does with the tracker's pins (the registered directory adopted, or a reset), decided before the one eBPF object's load and read by its attach and the pins' registration",
    ),
    kept(
        "crates/nn-linux/src/cgroup_join.rs",
        "ADOPTED",
        Kernel,
        "lot 281 (#494's N1): the registered state an adoption verified before the one eBPF object's load, against which its attach checks the maps the load took",
    ),
    kept(
        "crates/nn-linux/src/cgroup_join.rs",
        "PLANNED_AT",
        Kernel,
        "lot 281: when this start planned the tracker's pins, the arming's measure of the window in which no exemption is honoured (one start per process)",
    ),
    kept(
        "crates/nn-linux/src/cgroup_join.rs",
        "FINAL_DIR",
        Kernel,
        "lot 281 (#494's N1): the directory the one tracker's pins went to (the plan's, or a later generation's past a plant), read by the pins' protection and registration",
    ),
    kept(
        "crates/nn-linux/src/sysctl_cgroup.rs",
        "JUDGE",
        Kernel,
        "lot 280a: the cgroup/sysctl judge this boot linked to the root cgroup (the one eBPF object's program) or why not, read by the manifest's note and the BPF guard's registration",
    ),
    kept(
        "antitamper-bpf/src/held.rs",
        "HELD",
        Kernel,
        "fix round 3 of #567: a descriptor of every link and program the one eBPF object's attach pinned, held for the agent's life so that a pin removed or hidden, or the bpffs's last mount gone, detaches nothing while it runs (the integrity round reads their pins and pins them again)",
    ),
    kept(
        "antitamper-bpf/src/held.rs",
        "REGISTRAR",
        Kernel,
        "lot 2.4b (part 9): the one eBPF object's BPF guard registrar, set by its census, through which every later pin registers its objects in that object's OWN_BPF_IDS before the pin names them",
    ),
    kept(
        "crates/nn-linux/src/sysctl_cgroup.rs",
        "LINK",
        Kernel,
        "lot 280a: the judge's link on the root cgroup, held open for the agent's life so the BPF guard registers it as the agent's own (a foreign handle, detach or update refused) and an unpinned link stays attached",
    ),
    kept(
        "crates/nn-linux/src/cgroup_join.rs",
        "MARKS_WATCH",
        Kernel,
        "lot 280b: since when the one tracker's marks are lost (ftrace off, a birth its fentry missed) and the births it missed as last read, kept between the manifest's builds until the epoch reset",
    ),
    kept(
        "crates/nn-linux/src/sysctl_cgroup.rs",
        "OWN_PROG",
        Kernel,
        "lot 280b: the id of the judge's program this boot linked to the root cgroup (the one eBPF object's), read by the kernel-state round to tell the root's other programs from it",
    ),
    kept(
        "crates/nn-linux/src/module_writes.rs",
        "PLAN",
        Kernel,
        "lot 285: what this start does with the module files' write history's pins (the registered history adopted, or a new one), decided before the one eBPF object's load and read by its after-load step and its attach",
    ),
    kept(
        "crates/nn-linux/src/module_writes.rs",
        "LOADED",
        Kernel,
        "lot 285: the ids of the write history's new maps the one eBPF object's load made and pinned, registered by the attach in the boot's state",
    ),
    kept(
        "crates/nn-linux/src/module_writes.rs",
        "LOAD_OUTCOME",
        Kernel,
        "lot 285: whether the one eBPF object's load took the registered history's maps (or pinned new ones), read by its attach to sign a history that is not kept",
    ),
    kept(
        "crates/nn-linux/src/module_writes.rs",
        "LINK",
        Kernel,
        "lot 300: the write history's link the one eBPF object's attach pinned beside the pin root, held open for the agent's life so the self-test's attach check sees it and the BPF guard registers it as the agent's own",
    ),
    kept(
        "crates/nn-linux/src/module_writes.rs",
        "HISTORY",
        Kernel,
        "lot 285: from when the one eBPF object's write history covers every write, set by its attach and read by the module-load judge's controller thread",
    ),
    kept(
        "crates/nn-linux/src/module_writes.rs",
        "LOCKS_OBSERVED",
        Kernel,
        "lot 370: whether the one eBPF object's package-locks observer attached, set by its attach and read by the module-load judge's controller thread (which then tells the kernel and samples the locks itself)",
    ),
    kept(
        "agent/src/module_trust/mod.rs",
        "DESIRED",
        Kernel,
        "lot 285: the module-load judge's mode and signed opt-outs for the one eBPF object's trust map, written at the start and by `policy set`, read by its controller thread",
    ),
    kept(
        "agent/src/module_trust/mod.rs",
        "STATE",
        Kernel,
        "lot 285: the module-load judge's controller's last report on the one eBPF object's trust map (the journal and the status read it)",
    ),
    kept(
        "crates/nn-linux/src/witness.rs",
        "ROLES_AT_START",
        Kernel,
        "the review of #582 (F4 b): both roles' ROLE_TGIDS slots and ROLE_MARKS words as the one eBPF object's load reused them, read once before the start claims its role; the witness round judges the gap from them",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/window_tree.rs",
        "ATTACHED",
        Kernel,
        "lot 2.3a: which of the per-tree window's programs the one eBPF object's start attached, read by the tree grant's manifest",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/window_tree.rs",
        "HELD",
        Kernel,
        "lot 2.3a: the per-tree window's links attached without a bpffs, held for the one eBPF object's life",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/bpf_defense.rs",
        "KERNEL_READ_POLICY",
        Kernel,
        "lot 2.2: the signed policy's kernel-read classes, set where the per-loader opt-outs are, armed in the one eBPF object at its start (its configuration frozen there)",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/bpf_defense.rs",
        "GUARD_BESIDE",
        Kernel,
        "lot 2.4d (S7): the guard hooks the one eBPF object's start attached beside the previous start's pinned ones, retired once by that start after its census armed it",
    ),
    kept(
        "crates/nn-linux/src/install_manifest.rs",
        "ONE_AT_A_TIME",
        Process,
        "lot 2.4d (the fix round 2 of #677, N3): one adoption of the pending install manifest at a time — two share the `.nn-adopt` name of the host's one /etc/northnarrow, and one's failure would drop the other's entry",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/bpf_defense.rs",
        "KERNEL_READ_GUARDS",
        Kernel,
        "lot 2.2: which kernel-read guards the one eBPF object's start attached, read when a policy is applied",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/bpf_defense.rs",
        "KERNEL_READ_ARMED",
        Kernel,
        "lot 2.2: the kernel-read classes the one eBPF object's start armed, for status",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/bpf_defense.rs",
        "ROLE_MARKS_WRITTEN",
        Kernel,
        "lot 2.2: how many images the pinned EXEC_MARKS of the one eBPF object names, as last written, for status",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/bpf_defense.rs",
        "ROLE_MARK_EXES",
        Kernel,
        "lot 2.2: the agent's and the watchdog's executables the start registered in the one eBPF object, for the refresh of its role marks",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/role_watch.rs",
        "FOREIGN",
        Telemetry,
        "lot 2.2 (the review of #644, F4): the cgroup BPF programs not the agent's its census found last round, for status",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/role_watch.rs",
        "PRELOADED",
        Telemetry,
        "lot 2.2 (the review of #644, F3): the preloaded libraries the last round found mapped into a role process, for status",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/role_watch.rs",
        "SOON",
        Process,
        "lot 2.2 (the review of #644, F4 a): the process's one link self-check round, woken by its one bpf ring pump at a cgroup attach",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/bpf_defense.rs",
        "LOADER_OPT_OUTS",
        Kernel,
        "lot 290: the signed per-loader opt-outs in force (an executable's device and inode, the refused BPF program types it may load), the mirror of the pinned BPF_LOADER_OPTOUT of the one eBPF object, written at the start and by `policy set`, read by its registration",
    ),
    kept(
        "crates/nn-linux/src/sysctl_cgroup.rs",
        "OPT_OUTS",
        Kernel,
        "lot 280a: the signed per-sysctl opt-outs in force, the mirror of the pinned SYSCTL_OPTOUT slots of the one eBPF object, written at the start and by `policy set`, read by the integrity round",
    ),
    kept(
        "crates/nn-linux/src/anti_tamper/cgroup_guard.rs",
        "REGISTERED_UNITS",
        Kernel,
        "the unit cgroups this agent registered, whose values a window's close registers again in the pinned LIMIT_VALUES (lot 273b)",
    ),
    kept(
        "crates/nn-linux/src/sensors/connect_deny.rs",
        "ARMED",
        Kernel,
        "the kernel's connect deny is armed",
    ),
    kept(
        "crates/nn-linux/src/sensors/connect_deny.rs",
        "DENIED",
        Telemetry,
        "connects the kernel refused, `net status`",
    ),
    kept(
        "crates/nn-linux/src/sensors/epg.rs",
        "MODE_LINE",
        Kernel,
        "the exploit guard's mode as `status` prints it",
    ),
    kept(
        "crates/nn-linux/src/sensors/epg.rs",
        "COUNTERS",
        Kernel,
        "the exploit guard's counters of the one eBPF object, as sampled",
    ),
    kept(
        "crates/nn-core/src/decision/rules/module_provenance.rs",
        "OWNERSHIP",
        HostFact,
        "R12b (lab PR 269): the package database's answer for each kernel module file the \
         module-load pump read a load of, which R018 judges the load on (one host, one package \
         database; bounded, asked again at every load)",
    ),
    kept(
        "crates/nn-core/src/decision/rules/kmod_exec_facts.rs",
        "KEPT",
        HostFact,
        "lot 279: what the exec pump read of each exec of a kernel-module tool at the exec (the \
         executed file's device and inode against the system's tool, MODPROBE_OPTIONS in its \
         environment), which R011 judges the exec on (one host; keyed by exec, bounded, the \
         oldest out first)",
    ),
    kept(
        "crates/nn-core/src/decision/rules/program_identity.rs",
        "KNOWN",
        HostFact,
        "lot 313: the host's installed shells, interpreters and busybox by their identity (the \
         agent records them at its start and every minute; an upgrade's new image added, the \
         old kept, bounded), and the execs the exec pump found to be a copy of one, which R020 \
         and the posture's reverse-shell shape judge on (one host; keyed by exec, bounded, the \
         oldest out first)",
    ),
    kept(
        "crates/nn-core/src/fim/unknown_writer.rs",
        "FACTS",
        HostFact,
        "lot 373: what the FIM drain read of a bait created with no kernel record of its \
         writer (its content the bait's own or not), which NN-L-FIM-024 and the posture's \
         ControlSurfaceTamper judge the creation on (one host; keyed by creation, bounded, \
         the oldest out first)",
    ),
    kept(
        "crates/nn-core/src/fim/unit_writers.rs",
        "KEPT",
        HostFact,
        "lot 347: the writes of a login record (wtmp, btmp) the FIM drain found made by the \
         host's packaged systemd-update-utmp in its unit's own cgroup, read while the writer \
         ran, which NN-L-FIM-019 judges the write on (one host; keyed by write, bounded, the \
         oldest out first)",
    ),
    kept(
        "crates/nn-linux/src/sensors/loader_files.rs",
        "MAP_WAITS",
        HostFact,
        "the review of #578 (N1, re-check R1-3): the waits the exec pump's reads of a \
         dynamic loader's mappings may spend in the current second — root's own, each other \
         account's share, all of them together (one host, one exec pump): a flood of loaders \
         that never map their program slows the pump by that much at most, and no uid spends \
         root's waits or another account's",
    ),
    kept(
        "crates/nn-linux/src/program_images.rs",
        "RUNTIMES",
        HostFact,
        "lot 347: the exec pump's compare of a memfd exec with the installed OCI runtimes — \
         its budget of bytes for the current second, its counts, and the time it last \
         recorded the runtimes again (one host, one exec pump)",
    ),
    kept(
        "crates/nn-linux/src/program_images.rs",
        "LOADERS_RECORDED",
        HostFact,
        "lot 2.8j (the re-check 1 of #690, N1): when the exec pump last recorded the host's \
         dynamic loaders again for an exec of a loader it did not know (one host, one exec \
         pump: at most once a second, whatever runs a program named as the loader)",
    ),
    kept(
        "crates/nn-linux/src/program_images.rs",
        "BOUNDS",
        HostFact,
        "lot 313 (the review of #549, F1): the exec pump's content check's bounds — its \
         answers by file (dev, ino, size, ctime; bounded, the oldest out), the bytes read in \
         the current second, and its counts for `status` (one host, one exec pump)",
    ),
    kept(
        "crates/nn-linux/src/sensors/kmod_exec.rs",
        "BUILDERS",
        HostFact,
        "lot 287: the host's processes whose last exec the exec pump saw run an initramfs \
         builder (the packaged file, as root), which it reads an exec of a module tool's lineage \
         against (one host, one exec pump; keyed by pid and start, forgotten at the pid's next \
         exec, bounded, the oldest out first)",
    ),
    kept(
        "crates/nn-linux/src/sensors/kmod_exec.rs",
        "FORKER_BUDGET",
        HostFact,
        "lot 380 (the review of #587, F2): the exec pump's reads of a module tool's forker in \
         the current second — all forkers' and each forker's (by pid and start), which bound \
         what a user's loop of exits costs the pump (one host, one exec pump; cleared each \
         second, at most a few entries)",
    ),
    kept(
        "crates/nn-linux/src/sensors/app_image.rs",
        "PUMP",
        HostFact,
        "lot 355: the host's processes whose latest exec ran a possible program image (a user's \
         file outside the system trees and the staging directories), and the FUSE filesystems \
         the exec pumps tied to their image (an AppImage's mount under /tmp, by device), which \
         the exec and exec-check pumps read an exec of a file of such a mount against (one host; \
         keyed by pid and start / by device, bounded, the oldest out first)",
    ),
    kept(
        "crates/nn-linux/src/sensors/exe_identity.rs",
        "MOUNTS",
        HostFact,
        "the host's mount table, read again when it changes — lot 366 (the review of #573, \
         F1): each pump thread's own (thread-local), no lock the pumps share",
    ),
    kept(
        "crates/nn-linux/src/sensors/share_subuid.rs",
        "PUBLISHED",
        HostFact,
        "lot 366 (the re-check of #573, N3): the subordinate uid ranges as last published (the \
         shares' table, read at the start and again when `/etc/subuid` or `/etc/passwd` \
         changes), by which the exec pumps' reader counts a subordinate id as its owner's",
    ),
    kept(
        "crates/nn-linux/src/sensors/pump_reads.rs",
        "PID1",
        HostFact,
        "lot 366 (the review of #573, F2): PID 1's mount table by mount id, read again when the \
         kernel flags a change (no lock held while it is read), which the exec pumps judge a \
         process's files against before they ask a file system anything",
    ),
    kept(
        "crates/nn-linux/src/sensors/pump_reads.rs",
        "OWN",
        HostFact,
        "lot 366 (the review of #573, F2): the agent's own mount table (its unit's namespace: \
         a walk from its own root) by mount id, read again when it changes",
    ),
    kept(
        "crates/nn-linux/src/sensors/pump_reads.rs",
        "PID1_READ",
        Process,
        "lot 366: the signed condition while PID 1's mount table cannot be read (the last one \
         read stays in force)",
    ),
    kept(
        "crates/nn-linux/src/sensors/pump_reads.rs",
        "OWN_READ",
        Process,
        "lot 366: the signed condition while the agent's own mount table cannot be read",
    ),
    kept(
        "crates/nn-linux/src/sensors/pump_reads.rs",
        "STALE",
        Process,
        "lot 366 (the review of #573, F7): the signed condition while files are judged not \
         verified because the mounts changed and their tables were not read again yet",
    ),
    kept(
        "crates/nn-linux/src/sensors/pump_reads.rs",
        "EXEC_READER",
        Process,
        "lot 366: the exec pumps' bounded reader (#563's, its helpers reused; the review of #573, \
         F4: a share per pool — root, the system's accounts, the users — one read per uid at \
         once, the slow reads' budget), which runs an exec's reads under a deadline so that a \
         read that does not answer holds a helper, never a pump",
    ),
    kept(
        "crates/nn-linux/src/sensors/pump_reads.rs",
        "NOT_WAITED_COUNT",
        Telemetry,
        "lot 366: the exec reads not waited for since the start (a process total)",
    ),
    kept(
        "crates/nn-linux/src/sensors/pump_reads.rs",
        "JUDGED_STALE",
        Telemetry,
        "lot 366: the files the exec pumps judged not verified because the mounts had changed \
         and their tables were not read again yet (a process total)",
    ),
    kept(
        "crates/nn-linux/src/sensors/flow_sock.rs",
        "ARMED",
        Kernel,
        "FLOW_SOCK_MAP's occupancy is read",
    ),
    kept(
        "crates/nn-linux/src/sensors/flow_sock.rs",
        "PENDING",
        Kernel,
        "FLOW_SOCK_MAP's occupancy",
    ),
    kept(
        "crates/nn-linux/src/sensors/flow_sock.rs",
        "FORGOTTEN_MIN",
        Kernel,
        "FLOW_SOCK_MAP's forgotten entries",
    ),
    kept(
        "crates/nn-linux/src/sensors/reject.rs",
        "REJECTED",
        Telemetry,
        "malformed records the pumps rejected, per ring",
    ),
    kept(
        "crates/nn-linux/src/kernel_state.rs",
        "HELD_BACK",
        Telemetry,
        "the review of #565 (F2): the kernel-state round's findings its quota held back, per \
         kind (`nn-admin status`) — the one round of the process",
    ),
    kept(
        "crates/nn-linux/src/sensors/ring_drops.rs",
        "TOTALS",
        Kernel,
        "the rings' drop counters of the one eBPF object, as sampled",
    ),
    kept(
        "crates/nn-linux/src/caps/errands.rs",
        "ERRANDS",
        Process,
        "the decision thread's errands (R14c): one thread per process, started by the start's \
         thread before the decision runs — a thread inherits its creator's capabilities and \
         filter, so it cannot be made on the decision's first errand",
    ),
    kept(
        "crates/nn-linux/src/boot/degradation.rs",
        "REGISTRY",
        Log,
        "the run's signed degradations: any part reports one as it logs (the signed \
         counterpart of the journal); the start binds its audit log once, as it installs the \
         logger",
    ),
    kept(
        "crates/nn-linux/src/boot/mod.rs",
        "BEGUN",
        Process,
        "one boot sequence per process (review #466 F3)",
    ),
    kept(
        "crates/nn-linux/src/response/block_outbound.rs",
        "RULESET",
        Kernel,
        "the nftables ruleset the process applied, once",
    ),
    kept(
        "crates/nn-linux/src/response/containment.rs",
        "LOCK",
        Process,
        "orders the read-modify-writes of the containment record",
    ),
    kept(
        "crates/nn-linux/src/response/executor.rs",
        "KILL_CGROUPS",
        Process,
        "makes each kill cgroup's name unique in the process (with its pid)",
    ),
    kept(
        "crates/nn-linux/src/response/mod.rs",
        "REACHABLE",
        HostFact,
        "whether `/proc/1/root` is reachable",
    ),
    kept(
        "crates/nn-linux/src/response/quarantine.rs",
        "INDEX_NOTES",
        PerKey,
        "the repairs of a vault's index, by the vault's directory (lab PR 258)",
    ),
    kept(
        "crates/nn-linux/src/net/known_resolver.rs",
        "RESOLVER_PROOFS",
        PerKey,
        "lot 340: a process proven the cluster's CoreDNS (its runtime's record) or a resolver's \
         system service (the review of #552, F4), by its pid, start and image, kept 60 s (at \
         most 64): a fact of that process, read again after",
    ),
    kept(
        "crates/nn-linux/src/net/blind_spots.rs",
        "COUNTERS",
        Telemetry,
        "the rows no DNS or TLS reader sees into, `net status`",
    ),
    kept(
        "crates/nn-linux/src/fim/drain.rs",
        "WATCH_PRESSURE",
        Kernel,
        "the pressure on the pinned WATCHED_PATHS map: its totals and their pacing",
    ),
    kept(
        "crates/nn-linux/src/fim/drain.rs",
        "RESTORED",
        PerKey,
        "the writes found to restore a critical path's baseline, by path",
    ),
    kept(
        "crates/nn-linux/src/fim/drain.rs",
        "LOST",
        Log,
        "FIM evidence lost since boot",
    ),
    kept(
        "crates/nn-linux/src/fim/drain.rs",
        "LAST_REPORT",
        Log,
        "the evidence loss's ERROR, once a minute",
    ),
    kept(
        "crates/nn-linux/src/fim/drain.rs",
        "HASHED",
        PerKey,
        "the content hash of each path the drain read, by path",
    ),
    // ── nn-model ──
    kept(
        "crates/nn-model/src/log_escape.rs",
        "ANSI",
        HostFact,
        "whether the process's stdout is a terminal",
    ),
    kept(
        "crates/nn-linux/src/self_integrity.rs",
        "STATE_PROTECTION",
        Process,
        "lot 2.6 (the lab): the state directory's one `chattr +i` dance (the rotating logs' \
         shared manager, its mutex), for the integrity round's own files there (its kernel \
         record, its storage reserve); set once by the start after the round is spawned",
    ),
];

/// The free functions the start calls that name a static of their module,
/// and why each may: `module::function`.
const START_CALLS: &[(&str, &str)] = &[
    (
        "witness::roles_at_start",
        "the review of #582 (F4 b): both roles as the one eBPF load found them (kept once, \
         before the start claimed its role), read by the witness round to judge the gap",
    ),
    (
        "degradation::note",
        "lot 353 (re-check 2 of #563, R2-3): the dispatcher of slow work's hold, a degradation \
         of this process's status (noted without I/O from the decision thread)",
    ),
    (
        "degradation::withdraw",
        "lot 353 (re-check 2 of #563, R2-3): that hold withdrawn once its preparation answers",
    ),
    (
        "filesystem::withdraw_enablement_links",
        "lot 2.3a: a refused start withdraws the enablement links it registered in the pinned \
         PROTECTED_INODES (its one start's), before its own pid leaves PROTECTED_PIDS",
    ),
    (
        "ring_drops::snapshot",
        "lot 2.4b: the denials' kernel ring's drop total READ (never written) by the handover's \
         release thread, for what a late or missing proof says; the totals are one per process",
    ),
    (
        "window_tree::intents_check_fields",
        "the fourth re-check of #685 (NEW-A): what the one eBPF object's start counted of the \
         predecessor's mapping calls still in flight, READ (never written) by the handover's \
         release thread for both its records",
    ),
    (
        "handover::install_signer",
        "lot 2.4b: the agent's key handed once to the handover manifest's signer (a trait \
         object that only signs), the controlled stop's, deep in the admin verb",
    ),
    (
        "successor::retain_window",
        "lot 2.4b: the one-second ticker drops an upgrade's successors once the window they \
         were named in is no longer the one open (the map is the one eBPF object's)",
    ),
    (
        "loop_progress::start",
        "fixes the event loop's heartbeat origin at the process's start",
    ),
    (
        "chain_host_linux::tell_degradations",
        "lot 353 (the review of #563, F1): the agent process's failing signed appends are \
         degradations of its status from its start (a test process leaves them off)",
    ),
    ("loop_progress::tick", "one round of the event loop"),
    (
        "errands::start",
        "starts the decision thread's errands thread (R14c) from the start's thread, whose \
         capabilities it inherits: once per process",
    ),
    (
        "execq::start",
        "starts the exec quarantine's controller (its configuration and kernel objects passed \
         in) and says so in its status",
    ),
    (
        "execq::shutdown",
        "stops the exec quarantine's controller thread",
    ),
    (
        "bpf_defense::apply_loader_policy",
        "the rule policy's signed bpf-loader-allow lines, resolved to devices and inodes for the \
         bpf hook of the one eBPF object (as sysctl_cgroup::apply_policy for its opt-outs)",
    ),
    (
        "module_trust::apply_policy",
        "the rule policy's mode for R018 and its signed module-allow lines, for the module-load \
         judge of the one eBPF object (as sysctl_cgroup::apply_policy for its opt-outs)",
    ),
    (
        "execpol::start",
        "starts the exec policy's controller (its configuration and kernel objects passed in)",
    ),
    (
        "execpol::degradations",
        "what the exec policy runs without, signed by the start",
    ),
    (
        "execpol::shutdown",
        "stops the exec policy's controller thread",
    ),
    (
        "cgroup_join::watch_marks",
        "lot 280b: the manifest's build reads the one tracker's ftrace check and resets its epoch once ftrace runs again (the tracker's own state, kept between builds)",
    ),
    (
        "degradation::report",
        "a degradation, into the run's signed log",
    ),
    (
        "degradation::report_signed",
        "a degradation signed now, into the run's signed log",
    ),
    (
        "degradation::keep",
        "lot 345: the start's unsigned profile downgrade, signed by its own row, kept in the run's degradations for the status",
    ),
    (
        "degradation::attach_audit_log",
        "binds the run's signed log to the audit log, once, as the logger is installed",
    ),
    (
        "degradation::mark_boot_over",
        "the event loop starts: later degradations are not the boot's",
    ),
    (
        "degradation::snapshot",
        "the manifest lists the run's degradations",
    ),
    (
        "degradation::count",
        "the trust level counts the run's degradations",
    ),
    (
        "degradation::entries",
        "the manifest's sources name the run's degradations about them (R13)",
    ),
    (
        "fs_type::take_identity_report",
        "the boot's record of the filesystems keyed on, taken once",
    ),
    (
        "connect_deny::arm",
        "arms the kernel's connect deny of the one eBPF object",
    ),
    (
        "btf_revalidate::resolved",
        "the running kernel's offsets, for the manifest",
    ),
    (
        "btf_revalidate::publish_resolved",
        "the preflight resolves the running kernel's offsets, once",
    ),
    (
        "detection_budget::admit",
        "a detection against the process's one detection log's budget",
    ),
    (
        "detection_budget::admit_acted",
        "R12c (lab PR 270): an acting detection against the same budget — its record \
         always written, its journal lines the budget's",
    ),
    (
        "detection_budget::admit_unspent",
        "the review of #565 (F2): a sole trace's record against the same budget — the \
         pair's held count taken, no token spent",
    ),
    (
        "log_escape::stdout_ansi",
        "the logger's setup: whether the process's stdout is a terminal",
    ),
    (
        "self_integrity::set_state_protection",
        "lot 2.6 (the lab): the state directory's protection, made by the evidence stores after \
         the integrity round started (its files there made in the same dance as the logs')",
    ),
];

// ── the scan ──────────────────────────────────────────────────────────────

/// The directories of the agent's code, relative to the root.
fn agent_dirs(root: &Path) -> Vec<String> {
    let mut dirs = vec![
        "agent/src".to_string(),
        "common/src".to_string(),
        "antitamper-bpf/src".to_string(),
    ];
    let mut crates: Vec<String> = std::fs::read_dir(root.join("crates"))
        .expect("crates/")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| root.join("crates").join(n).join("src").is_dir())
        .map(|n| format!("crates/{n}/src"))
        .collect();
    crates.sort();
    dirs.extend(crates);
    dirs
}

/// The statics of `code` (production code): their names, in order. A
/// static whose type is a reference holds nothing mutable.
fn statics(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in code.lines() {
        let t = line.trim_start();
        let t = t
            .strip_prefix("pub(crate) ")
            .or_else(|| t.strip_prefix("pub(super) "))
            .or_else(|| t.strip_prefix("pub "))
            .unwrap_or(t);
        let Some(rest) = t.strip_prefix("static ") else {
            continue;
        };
        let rest = rest.strip_prefix("mut ").unwrap_or(rest);
        let Some((name, ty)) = rest.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            continue;
        }
        if ty.trim_start().starts_with('&') {
            continue;
        }
        out.push(name.to_string());
    }
    out
}

/// The module path segment a file's free functions are called through:
/// its stem, or its directory's name for `mod.rs` (a crate root has none).
fn module_name(rel: &str) -> Option<String> {
    let p = Path::new(rel);
    let stem = p.file_stem()?.to_string_lossy().into_owned();
    match stem.as_str() {
        "lib" | "main" => None,
        "mod" => Some(p.parent()?.file_name()?.to_string_lossy().into_owned()),
        _ => Some(stem),
    }
}

/// The free functions (column 0) of `code` whose body names one of
/// `names`.
fn functions_naming(code: &str, names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0;
    for line in code.split_inclusive('\n') {
        let start = at;
        at += line.len();
        let mut t = line;
        for p in ["pub(crate) ", "pub(super) ", "pub "] {
            if let Some(r) = t.strip_prefix(p) {
                t = r;
                break;
            }
        }
        for p in ["const ", "async ", "unsafe "] {
            t = t.strip_prefix(p).unwrap_or(t);
        }
        let Some(r) = t.strip_prefix("fn ") else {
            continue;
        };
        let name: String = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let Some(open) = code[start..].find('{').map(|i| start + i) else {
            continue;
        };
        let body = &code[open..open + matching_brace(&code[open..])];
        if names.iter().any(|n| contains_word(body, n)) {
            out.push(name);
        }
    }
    out
}

fn contains_word(text: &str, word: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

/// `code` with each `use a::b::{c, d};` written out as `a::b::c a::b::d`
/// (one level of braces), so a function imported by name is found by its
/// path.
fn uses_written_out(code: &str) -> String {
    let mut out = String::new();
    for stmt in code.split(';') {
        let t = stmt.trim();
        let Some(path) = t
            .strip_prefix("use ")
            .or_else(|| t.strip_prefix("pub use "))
        else {
            continue;
        };
        let path: String = path.chars().filter(|c| !c.is_whitespace()).collect();
        if let Some((prefix, rest)) = path.split_once('{') {
            for item in rest.trim_end_matches('}').split(',') {
                if !item.is_empty() {
                    out.push_str(&format!("{prefix}{item} "));
                }
            }
        } else {
            out.push_str(&path);
            out.push(' ');
        }
    }
    out
}

/// Each production file of the agent's code: its path and its production
/// code.
fn agent_code(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for dir in agent_dirs(root) {
        let mut files: Vec<PathBuf> = Vec::new();
        rs_files(&root.join(&dir), &mut files);
        for f in files {
            let rel = f
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if is_test_file(&rel) {
                continue;
            }
            let text = std::fs::read_to_string(&f).unwrap();
            out.push((rel, production(&strip_comments(&text))));
        }
    }
    out
}

/// The start's code: `main.rs`, `boot/`, `pipeline/`, `run_loop.rs`,
/// `shutdown.rs`, with its `use`s written out.
fn start_code(code: &[(String, String)]) -> String {
    let mut out = String::new();
    for (rel, text) in code {
        let start = rel == "agent/src/main.rs"
            || rel == "agent/src/run_loop.rs"
            || rel == "agent/src/shutdown.rs"
            || rel.starts_with("agent/src/boot/")
            || rel.starts_with("agent/src/pipeline/");
        if start {
            out.push_str(text);
            out.push('\n');
            out.push_str(&uses_written_out(text));
            out.push('\n');
        }
    }
    out
}

/// The statics found: `(file, name)`.
fn found_statics(code: &[(String, String)]) -> BTreeSet<(String, String)> {
    code.iter()
        .flat_map(|(rel, text)| statics(text).into_iter().map(move |n| (rel.clone(), n)))
        .collect()
}

/// The free functions naming a static of their module that `start`
/// calls (a function of the start's own files aside): `module::function`.
fn start_calls(code: &[(String, String)], start: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (rel, text) in code {
        let names = statics(text);
        if names.is_empty() {
            continue;
        }
        let Some(module) = module_name(rel) else {
            continue;
        };
        let in_start = rel.starts_with("agent/src/pipeline/") || rel.starts_with("agent/src/boot/");
        for f in functions_naming(text, &names) {
            let path = format!("{module}::{f}");
            if contains_word(start, &path) || (in_start && calls(start, &f)) {
                out.insert(if in_start { f } else { path });
            }
        }
    }
    out
}

/// `start` calls `f` by its bare name.
fn calls(start: &str, f: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    start.match_indices(&format!("{f}(")).any(|(i, _)| {
        let before = start[..i].chars().next_back();
        !before.is_some_and(|c| ident(c) || c == ':' || c == '.')
            && !start[..i].trim_end().ends_with("fn")
    })
}

// ── the rules ─────────────────────────────────────────────────────────────

/// Rule 1: every static of the agent's code is listed, with a reason, and
/// every entry still names one.
#[test]
fn every_static_of_the_agent_is_listed_with_why_it_is_one_per_process() {
    let root = repo_root();
    let found = found_statics(&agent_code(&root));
    let listed: BTreeSet<(String, String)> = STATICS
        .iter()
        .map(|k| (k.file.to_string(), k.name.to_string()))
        .collect();
    assert_eq!(listed.len(), STATICS.len(), "an entry listed twice");
    let new: Vec<_> = found.difference(&listed).collect();
    assert!(
        new.is_empty(),
        "process-wide statics not in STATICS (xtask/tests/global_state.rs): {new:?} — hand the \
         value on as an explicit handle (an instance's field, a phase's output), or list it \
         with why it is one per process"
    );
    let gone: Vec<_> = listed.difference(&found).collect();
    assert!(
        gone.is_empty(),
        "STATICS lists statics that are gone: {gone:?}"
    );
    for k in STATICS {
        assert!(
            k.why.len() >= 12,
            "{}::{}: say why it is one per process",
            k.file,
            k.name
        );
    }
    // Every class is used (an unused one is a stale explanation).
    for class in [
        Process, HostFact, Kernel, Telemetry, Log, PerKey, Scratch, Fixture,
    ] {
        assert!(STATICS.iter().any(|k| k.class == class), "{class:?} unused");
    }
}

/// Rule 2: the start calls a free function naming a static of its module
/// only when it is listed, with a reason; every entry is still called.
#[test]
fn the_start_calls_no_global_setter_but_the_listed_ones() {
    let root = repo_root();
    let code = agent_code(&root);
    let found = start_calls(&code, &start_code(&code));
    let listed: BTreeSet<String> = START_CALLS.iter().map(|(f, _)| f.to_string()).collect();
    assert_eq!(listed.len(), START_CALLS.len(), "an entry listed twice");
    let new: Vec<_> = found.difference(&listed).collect();
    assert!(
        new.is_empty(),
        "the start calls free functions that read or write a process-wide static: {new:?} — \
         hand the state on as an explicit handle from the phase that makes it (R11c), or list \
         the call in START_CALLS with why it is per process"
    );
    let gone: Vec<_> = listed.difference(&found).collect();
    assert!(
        gone.is_empty(),
        "START_CALLS lists calls the start no longer makes: {gone:?}"
    );
}

/// The setters and globals R11c removed stay gone from the agent's code.
#[test]
fn the_setters_r11c_removed_stay_gone() {
    let root = repo_root();
    let code = agent_code(&root);
    let all: String = code
        .iter()
        .map(|(_, t)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for gone in [
        "fn install_global",
        "rule_policy::global(",
        "fn set_posture",
        "fn set_boot_inputs",
        "fn set_runtime_deny",
        "fn set_task_map_entries",
        "fn want_lsm",
        "fn want_skb",
        "fn want_tracepoint",
        "fn set_pin_root",
        "fn note_ja3_entries",
        "fn take_expected_denial(event",
        "HOST_STOPPING",
        "fn published_counts",
        "fn note_sensor",
    ] {
        assert!(!all.contains(gone), "`{gone}` is back in the agent's code");
    }
    // A free `set_audit_log` (a module's slot the start fills) is gone; an
    // instance's (`&self`) late binding is an explicit handle.
    for (rel, text) in &code {
        for line in text.lines() {
            if line.starts_with("pub fn set_audit_log") || line.starts_with("pub fn publish(") {
                panic!(
                    "{rel}: `{}` — a module-wide slot the start fills",
                    line.trim()
                );
            }
        }
    }
}

/// Each rule fails on a planted violation, and the scan sees through
/// what it must.
#[test]
fn the_rules_fail_on_planted_violations() {
    let planted = production(&strip_comments(
        "use std::sync::OnceLock;\n\
         // static IN_A_COMMENT: OnceLock<u8> = OnceLock::new();\n\
         static NAME: &str = \"a reference holds nothing\";\n\
         pub(crate) static SLOT: OnceLock<u32> = OnceLock::new();\n\
         pub fn set_slot(v: u32) {\n    let _ = SLOT.set(v);\n}\n\
         pub fn unrelated() -> u32 {\n    7\n}\n\
         fn inner() {\n    static LOCAL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);\n    let _ = &LOCAL;\n}\n\
         #[cfg(test)]\nstatic TEST_ONLY: OnceLock<u8> = OnceLock::new();\n\
         #[cfg(test)]\nmod tests {\n    static IN_TESTS: u8 = 0;\n    fn f() { let _ = IN_TESTS; }\n}\n",
    ));
    assert_eq!(statics(&planted), ["SLOT", "LOCAL"]);
    let names = statics(&planted);
    assert_eq!(functions_naming(&planted, &names), ["set_slot", "inner"]);
    // a start that calls the setter, by its path or through a `use`
    let code = vec![("planted/src/slots.rs".to_string(), planted.clone())];
    for start in [
        "fn run() { crate::slots::set_slot(1); }",
        "use crate::slots::{other, set_slot};\nfn run() { set_slot(1); }",
    ] {
        let start = format!("{start}\n{}", uses_written_out(start));
        assert_eq!(
            start_calls(&code, &start),
            BTreeSet::from(["slots::set_slot".to_string()])
        );
    }
    assert!(start_calls(&code, "fn run() { crate::slots::unrelated(); }").is_empty());
    // rule 1's listing: a new static is not in STATICS
    let found = found_statics(&code);
    assert!(found.contains(&("planted/src/slots.rs".to_string(), "SLOT".to_string())));
    assert!(!STATICS.iter().any(|k| k.file == "planted/src/slots.rs"));
    assert_eq!(
        module_name("crates/nn-linux/src/boot/mod.rs").as_deref(),
        Some("boot")
    );
    assert_eq!(module_name("agent/src/lib.rs"), None);
    assert!(is_test_file("agent/src/admin/pipeline_tests.rs"));
}
