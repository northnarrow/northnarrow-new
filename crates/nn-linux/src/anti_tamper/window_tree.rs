//! Lot 2.3a (stage S2, the kernel side): the programs of the
//! trusted-installer window per process tree (`agent-ebpf/src/window_tree.rs`)
//! and what the kernel needs for a tree window (the design's section 8,
//! "Kernel manifest").
//!
//! [`attach`] loads and attaches the twenty-two programs ([`PROGRAMS`]), each pinned
//! under its own name in the pin root (`prog_<program>`, `link_<program>`:
//! several share their hook with another program of the agent, and a deny
//! hook's pin is named by its hook), the fresh one attached before the prior
//! boot's pin goes. [`manifest_missing`] names what this kernel or this
//! start lacks for a tree window — a program not attached, a field of the
//! per-lift test the kernel does not have, a key file `INODE_EXT` does not
//! keep (lot 2.3a, the key files) — and a tree grant is refused
//! while it names anything: the window never falls back to host-wide.
//!
//! Not a deny hook of the start's count: without them no tree window opens
//! (a signed degradation); the host-wide grant, the flows' until lots 2.3b
//! and 2.4, does not need them.

use std::path::Path;
use std::sync::OnceLock;

use aya::maps::{Array, MapData};
use aya::programs::links::FdLink;
use aya::programs::{BtfTracePoint, FExit, Lsm, ProgramError};
use aya::{Btf, BtfError, Ebpf};
use tracing::{info, warn};

/// How a program attaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Lsm,
    /// A BTF tracepoint.
    TpBtf,
    /// The third re-check of #685 (NEW-1): an fexit program, at a kernel
    /// function's return.
    FExit,
}

/// The tree's programs: `(program, how, hook or tracepoint)`, in the order
/// a start attaches them — the removal first (an entry never outlives its
/// process), the judges, the guards, then the fork's two halves (a child
/// joins only once what judges it runs; lot 2.3a's review of #647: its
/// `task_alloc` half before the confirmation at `sched_process_fork`).
pub const PROGRAMS: [(&str, Kind, &str); 22] = [
    ("tree_exit", Kind::TpBtf, "sched_process_exit"),
    ("tree_task_free", Kind::Lsm, "task_free"),
    ("tree_bprm_check", Kind::Lsm, "bprm_check_security"),
    ("tree_bprm_commit", Kind::Lsm, "bprm_committed_creds"),
    ("tree_exec_env", Kind::TpBtf, "sched_process_exec"),
    ("tree_mmap_file", Kind::Lsm, "mmap_file"),
    ("tree_mprotect", Kind::Lsm, "file_mprotect"),
    ("tree_shmat", Kind::Lsm, "shm_shmat"),
    ("tree_ptrace", Kind::Lsm, "ptrace_access_check"),
    ("tree_fd_receive", Kind::Lsm, "file_receive"),
    // lot 2.3b (D5): a mount on or over the system code frozen against
    // outsiders (programs of their own beside the mount guard's stages)
    ("tree_frz_mount", Kind::Lsm, "sb_mount"),
    ("tree_frz_move", Kind::Lsm, "move_mount"),
    // lot 2.8e (A1): an unmount of a mount that holds the frozen code
    ("tree_frz_umount", Kind::Lsm, "sb_umount"),
    // the review of #685 (F2): the census of the frozen code at the grant
    // (the agent's own `stat`s only; never refuses)
    ("tree_census", Kind::Lsm, "inode_getattr"),
    // its adversarial pass (B1): a shared writable mapping that passed
    // `mmap_file` judged again where `do_mmap` links it
    ("tree_mmap_addr", Kind::Lsm, "mmap_addr"),
    // its third re-check (NEW-1): the intent `mmap_file` records ends with
    // its call, whatever the call's outcome (`security_mmap_file`'s
    // callers' returns)
    ("tree_mmap_end", Kind::FExit, "vm_mmap_pgoff"),
    ("tree_vmmap_end", Kind::FExit, "vm_mmap"),
    ("tree_shmat_end", Kind::FExit, "do_shmat"),
    ("tree_remap_end", Kind::FExit, "__x64_sys_remap_file_pages"),
    ("tree_remap_ia32", Kind::FExit, IA32_REMAP_FILE_PAGES),
    ("tree_task_alloc", Kind::Lsm, "task_alloc"),
    ("tree_fork", Kind::TpBtf, "sched_process_fork"),
];

/// The third re-check of #685 (NEW-1): the 32-bit `remap_file_pages`'s
/// entry — on a kernel without 32-bit system calls (no IA32 emulation) the
/// function is not there, and no call can record an intent through it:
/// [`tree_remap_ia32`'s](PROGRAMS) absence is then nothing missing
/// ([`optional_absent`]).
pub const IA32_REMAP_FILE_PAGES: &str = "__ia32_sys_remap_file_pages";

/// The third re-check of #685 (NEW-1): whether program `target`'s absence
/// from this kernel is nothing missing — only [`IA32_REMAP_FILE_PAGES`],
/// and only where the kernel's BTF has no such function (`absent`: its
/// look-up's answer). Any other target, or a look-up that failed otherwise,
/// is attached or missing.
pub fn optional_absent(target: &str, absent: bool) -> bool {
    target == IA32_REMAP_FILE_PAGES && absent
}

/// The fields the kernel reads for the lift test and the tree's judges
/// (`common::btf_offsets`), each one a missing hook when this kernel does
/// not have it: no lift, and no tree window.
/// Lot 2.3a (the review of #647): the task's `__state` (the fork span's
/// `TASK_NEW` guard; its `real_parent` is a field every start needs), and
/// the vma's flags and file (the `mprotect` judge: without them every
/// executable `mprotect` would be judged anonymous) are among them.
pub const REQUIRED_FIELDS: [&str; 18] = [
    "TASK_STRUCT_START_BOOTTIME_OFFSET",
    "TASK_STRUCT_PTRACE_OFFSET",
    "TASK_STRUCT_SECCOMP_MODE_OFFSET",
    "TASK_STRUCT_CRED_OFFSET",
    "CRED_USER_NS_OFFSET",
    "USER_NAMESPACE_INUM_OFFSET",
    "TASK_STRUCT_NSPROXY_OFFSET",
    "NSPROXY_PID_NS_FOR_CHILDREN_OFFSET",
    "PID_NAMESPACE_INUM_OFFSET",
    "TASK_STRUCT_SIGNAL_OFFSET",
    "SIGNAL_STRUCT_LIVE_OFFSET",
    "MM_STRUCT_ENV_START_OFFSET",
    "MM_STRUCT_ENV_END_OFFSET",
    "TASK_STRUCT_STATE_OFFSET",
    "VM_AREA_STRUCT_VM_FLAGS_OFFSET",
    "VM_AREA_STRUCT_VM_FILE_OFFSET",
    // the review of #685 (F2): the census's count of a frozen file's
    // shared writable mappings — without it no grant could tell
    "INODE_I_MMAP_WRITABLE_OFFSET",
    // lot 2.8g's fix round (a mark dies with its inode): the freeze's
    // marks name their inodes' generations — without it a mark would
    // outlive its inode on the number a file system hands out again
    "INODE_I_GENERATION_OFFSET",
];

/// Lot 2.3b (D9, the design's section 8): the kernels a tree window is
/// built for — AlmaLinux 9's 5.14 el9 to 7.0 — in [`KERNEL_MANIFEST`]'s
/// columns.
pub const MANIFEST_KERNELS: [&str; 6] = ["5.14 el9", "5.15", "6.1", "6.8", "6.12", "7.0"];

/// Lot 2.3b (D9): how a kernel has one of the tree window's hooks or
/// facilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Has {
    /// Present: the window uses it.
    Yes,
    /// Absent, and the window works without it in the way the row says
    /// (never a host-wide window instead).
    Without,
}

/// Lot 2.3b (D9): every hook and facility a tree window needs, per kernel
/// of [`MANIFEST_KERNELS`] — `(hook or facility, what for, per kernel)`.
/// A program of [`PROGRAMS`] or a field of [`REQUIRED_FIELDS`] the running
/// kernel lacks refuses tree windows ([`manifest_missing`]); the rows whose
/// column says [`Has::Without`] name the fallback the window itself takes.
/// The lab's verifier rounds confirm each column (5.14 el9, 5.15, 6.1, 7.0
/// for lot 2.3b).
pub const KERNEL_MANIFEST: &[(&str, &str, [Has; 6])] = {
    use Has::{Without as N, Yes as Y};
    &[
        (
            "sched_process_fork",
            "a member's child joins the tree",
            [Y; 6],
        ),
        (
            "sched_process_exit",
            "an entry leaves with its process",
            [Y; 6],
        ),
        (
            "sched_process_exec",
            "the eviction rule's environment",
            [Y; 6],
        ),
        ("task_alloc", "the fork span", [Y; 6]),
        ("task_free", "an entry leaves with its leader", [Y; 6]),
        (
            "bprm_check_security",
            "the exec rule, a script's own file",
            [Y; 6],
        ),
        ("bprm_committed_creds", "the exec rule's final file", [Y; 6]),
        ("mmap_file", "the mapping rule", [Y; 6]),
        ("file_mprotect", "the mapping rule", [Y; 6]),
        ("shm_shmat", "an executable System V segment", [Y; 6]),
        (
            "ptrace_access_check",
            "the members' ptrace, kcmp, pidfd_getfd",
            [Y; 6],
        ),
        (
            "file_receive",
            "descriptors across the tree's boundary",
            [Y; 6],
        ),
        (
            "sb_mount",
            "the freeze: a mount on or over the system code",
            [Y; 6],
        ),
        (
            "move_mount",
            "the freeze: a moved mount onto the system code, or one that holds it moved away",
            [Y; 6],
        ),
        (
            "sb_umount",
            "the freeze: an unmount of a mount that holds the system code",
            [Y; 6],
        ),
        (
            "inode_getattr",
            "the census of the system code at the grant: no shared writable mapping of it",
            [Y; 6],
        ),
        (
            "mmap_addr",
            "a shared writable mapping judged again where it is linked (one that waited for the lock)",
            [Y; 6],
        ),
        (
            "vm_mmap_pgoff",
            "an mmap's intent ends with its call (fexit)",
            [Y; 6],
        ),
        (
            "vm_mmap",
            "the kernel's own mappings' intents end with their call (fexit)",
            [Y; 6],
        ),
        (
            "do_shmat",
            "a shmat's intent ends with its call (fexit)",
            [Y; 6],
        ),
        (
            "__x64_sys_remap_file_pages",
            "a remap_file_pages's intent ends with its call (fexit)",
            [Y; 6],
        ),
        (
            IA32_REMAP_FILE_PAGES,
            "a 32-bit remap_file_pages's intent ends with its call (fexit; absent without 32-bit calls, and nothing to end)",
            [Y; 6],
        ),
        (
            "file_open, inode_* (the deny hooks)",
            "the freeze of the system code, PID 1's leased link removal",
            [Y; 6],
        ),
        (
            "task_struct.start_boottime, ptrace, seccomp.mode, __state",
            "identity and the per-lift test",
            [Y; 6],
        ),
        (
            "cred.user_ns, nsproxy.pid_ns_for_children, ns inums",
            "the per-lift namespaces",
            [Y; 6],
        ),
        (
            "mm_struct.env_start, env_end",
            "the eviction rule's environment",
            [Y; 6],
        ),
        (
            "vm_area_struct.vm_flags, vm_file",
            "the mprotect judge",
            [Y; 6],
        ),
        (
            "inode.i_data.i_mmap_writable",
            "the census's count of a frozen file's shared writable mappings",
            [Y; 6],
        ),
        (
            "pidfd_open, pidfd_send_signal",
            "the admission's pidfds (taken before each read)",
            [Y; 6],
        ),
        (
            "SO_PEERPIDFD (6.5)",
            "the requester's pidfd: without it, a pidfd of the SO_PEERCRED pid, its start compared",
            [N, N, N, Y, Y, Y],
        ),
        (
            "dev.tty.legacy_tiocsti (6.2)",
            "window-run --interactive: refused without it (and where it is 1)",
            [N, N, N, Y, Y, Y],
        ),
    ]
};

/// The pinned slot of the window the kernel closed
/// (`agent-ebpf/src/window_tree.rs`'s `TREE_CLOSED`).
pub const TREE_CLOSED_MAP_NAME: &str = "TREE_CLOSED";

/// What the start attached: `Ok` every program, `Err` the ones it could
/// not, with why. Unset before [`attach`] ran (no deny hook this boot).
static ATTACHED: OnceLock<Result<(), String>> = OnceLock::new();

/// The pin paths of program `name` in `root`.
pub fn pin_paths(root: &Path, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    (
        root.join(format!("prog_{name}")),
        root.join(format!("link_{name}")),
    )
}

/// Attach the tree's programs (see the module), empty the kernel's closed
/// slot (a window an earlier agent opened is closed by this start — boot
/// zero), and record the outcome for [`manifest_missing`]. `Err` names the
/// programs not attached: the caller signs it as a degradation.
pub fn attach(ebpf: &mut Ebpf, btf: &Btf, pin_root: Option<&Path>) -> Result<(), String> {
    let zeroed = zero_closed(ebpf);
    let mut missing = Vec::new();
    for (name, kind, target) in PROGRAMS {
        match attach_one(ebpf, btf, pin_root, name, kind, target) {
            Ok(Attached::Yes) => {}
            // the third re-check of #685 (NEW-1): the 32-bit entry's end, on
            // a kernel without 32-bit calls — nothing to end, nothing missing
            Ok(Attached::NotOnThisKernel) => info!(
                program = name,
                function = target,
                "trusted-installer window per process tree: the kernel has no such function \
                 (no 32-bit calls) — nothing to end there"
            ),
            Err(e) => {
                dump_verifier_log(name, &e);
                missing.push(format!("{name} ({target}): {e}"));
            }
        }
    }
    if let Err(e) = zeroed {
        missing.push(format!("{TREE_CLOSED_MAP_NAME} not emptied: {e}"));
    }
    // the fourth re-check of #685 (NEW-B): the devices of the frozen code,
    // on which alone a shared mapping records its intent
    let devices = start_code_devices(pin_root, &mut missing);
    // the third re-check of #685 (NEW-2), its fourth (NEW-A): the calls an
    // earlier set followed, counted only when still in flight
    match count_intents_not_carried(pin_root, INTENTS_BEFORE.get().copied(), devices.as_deref()) {
        Ok(check) => {
            let _ = INTENTS_CHECK.set(check);
        }
        Err(e) => missing.push(format!(
            "{}: the mapping intents not carried over by this start not counted ({e})",
            common::wire::TREE_MMAP_LOST_MAP_NAME
        )),
    }
    let outcome = if missing.is_empty() {
        info!(
            programs = PROGRAMS.len(),
            "trusted-installer window per process tree: kernel programs attached"
        );
        Ok(())
    } else {
        let why = missing.join("; ");
        warn!(reason = %why, "trusted-installer window per process tree: NOT available (tree grants refused)");
        Err(why)
    };
    let _ = ATTACHED.set(outcome.clone());
    outcome
}

/// A debug-trigger build keeps a refused program's verifier log (the lab's
/// verifier check), as the BPF guard does for its own.
fn dump_verifier_log(program: &str, e: &str) {
    if !cfg!(feature = "debug-trigger") {
        return;
    }
    let path = format!("/run/northnarrow/verifier-{program}.log");
    if let Err(w) = antitamper_bpf::kernel_roots::write(&path, e) {
        warn!(error = %w, path, "tree window: could not write the verifier log");
    }
}

/// The links attached without a pin (no bpffs), held for the agent's life.
static HELD: parking_lot::Mutex<Vec<FdLink>> = parking_lot::Mutex::new(Vec::new());

fn zero_closed(ebpf: &mut Ebpf) -> Result<(), String> {
    let m = ebpf
        .map_mut(TREE_CLOSED_MAP_NAME)
        .ok_or_else(|| format!("{TREE_CLOSED_MAP_NAME} missing from the eBPF object"))?;
    let mut a: Array<&mut MapData, [u64; 2]> = Array::try_from(m).map_err(|e| e.to_string())?;
    a.set(0, &[0u64; 2], 0).map_err(|e| e.to_string())
}

/// What [`attach_one`] did with a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attached {
    Yes,
    /// The third re-check of #685 (NEW-1): an [`optional_absent`] target
    /// this kernel's BTF does not have.
    NotOnThisKernel,
}

fn attach_one(
    ebpf: &mut Ebpf,
    btf: &Btf,
    pin_root: Option<&Path>,
    name: &str,
    kind: Kind,
    target: &str,
) -> Result<Attached, String> {
    let prog = ebpf
        .program_mut(name)
        .ok_or_else(|| format!("program {name} missing from the eBPF object"))?;
    // load and attach the fresh program: a prior boot's pinned one still
    // runs beside it (never a moment without the judge)
    let fd_link: FdLink = match kind {
        Kind::Lsm => {
            let p = <&mut Lsm>::try_from(prog).map_err(|e| e.to_string())?;
            p.load(target, btf).map_err(|e| format!("{e:#}"))?;
            let id = p.attach().map_err(|e| format!("{e:#}"))?;
            p.take_link(id).map_err(|e| format!("{e:#}"))?.into()
        }
        Kind::TpBtf => {
            let p = <&mut BtfTracePoint>::try_from(prog).map_err(|e| e.to_string())?;
            p.load(target, btf).map_err(|e| format!("{e:#}"))?;
            let id = p.attach().map_err(|e| format!("{e:#}"))?;
            p.take_link(id).map_err(|e| format!("{e:#}"))?.into()
        }
        Kind::FExit => {
            let p = <&mut FExit>::try_from(prog).map_err(|e| e.to_string())?;
            match p.load(target, btf) {
                Ok(()) => {}
                Err(ProgramError::Btf(BtfError::UnknownBtfTypeName { .. }))
                    if optional_absent(target, true) =>
                {
                    return Ok(Attached::NotOnThisKernel);
                }
                Err(e) => return Err(format!("{e:#}")),
            }
            let id = p.attach().map_err(|e| format!("{e:#}"))?;
            p.take_link(id).map_err(|e| format!("{e:#}"))?.into()
        }
    };
    let Some(root) = pin_root else {
        // no bpffs: attached for this start (the descriptor kept for the
        // agent's life)
        HELD.lock().push(fd_link);
        return Ok(Attached::Yes);
    };
    let (prog_path, link_path) = pin_paths(root, name);
    antitamper_bpf::purge_stale_pin(&link_path);
    antitamper_bpf::purge_stale_pin(&prog_path);
    let prog = ebpf
        .program_mut(name)
        .ok_or_else(|| format!("program {name} missing from the eBPF object"))?;
    let fd = prog.fd().map_err(|e| format!("{name}: {e}"))?;
    antitamper_bpf::held::pin_prog(fd, &prog_path)
        .map_err(|e| format!("pinning {name} to {}: {e:#}", prog_path.display()))?;
    antitamper_bpf::held::pin_link(fd_link, &link_path)
        .map_err(|e| format!("pinning {name}'s link to {}: {e:#}", link_path.display()))?;
    Ok(Attached::Yes)
}

/// The third re-check of #685 (NEW-2): what the pin root held of the
/// mapping intents before the object's load ([`note_intents_before_load`]).
/// The intents' map (`TREE_MMAP_INTENT`, BPF task storage) is pinned by
/// name: a restart in the same root reuses it, and a call between its two
/// hooks keeps its value. An upgrade's start makes it fresh (a fresh root,
/// the predecessor's set in the handover beside it, with its own maps).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IntentsBefore {
    /// A pin root at all (without one the tree window is refused).
    pub pinned: bool,
    /// The intents' map pinned in the root: the load reuses it.
    pub intent_pin: bool,
    /// An earlier set's `tree_mmap_file` pinned in the root.
    pub recorder_in_root: bool,
    /// An earlier set's `tree_mmap_file` pinned in the upgrade's handover
    /// beside the root (the predecessor's set).
    pub recorder_in_handover: bool,
    /// The fourth re-check of #685 (NEW-A): the predecessor's
    /// `tree_mmap_addr` pinned in the handover — a set that followed its
    /// mapping calls to their second check (0.1.1-alpha and earlier had
    /// none: they judged a mapping at `mmap_file` only).
    pub follower_in_handover: bool,
}

/// The fourth re-check of #685 (NEW-A): the earlier set whose mapping
/// calls this start checks ([`earlier_set`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlierSet {
    /// None: a boot's first start, a restart in the same root (its
    /// intents' pin carried), or a handover this root checked already.
    None,
    /// The upgrade's predecessor, in the handover beside the root.
    Handover,
    /// The fourth re-check of #685 (NEW-A): an upgrade's start whose
    /// predecessor follows no mapping call to its second check
    /// (0.1.1-alpha and earlier: no `tree_mmap_addr` pinned) — none of its
    /// calls can be lost: nothing is counted.
    HandoverUnfollowed,
    /// This root's own earlier set, whose intents' pin is gone.
    Root,
}

/// The fourth re-check of #685 (NEW-A): which earlier set's mapping calls
/// this start checks — the predecessor's while no start of this root
/// checked it (`handover_checked`: `TREE_MMAP_LOST`'s HANDOVER slot; a
/// start stopped before checking is followed by one that does), or this
/// root's own set when its intents' pin is gone while its recorder is
/// pinned there.
pub fn earlier_set(before: IntentsBefore, handover_checked: bool) -> EarlierSet {
    if !before.pinned {
        EarlierSet::None
    } else if before.recorder_in_handover && !handover_checked {
        if before.follower_in_handover {
            EarlierSet::Handover
        } else {
            EarlierSet::HandoverUnfollowed
        }
    } else if !before.intent_pin && before.recorder_in_root {
        EarlierSet::Root
    } else {
        EarlierSet::None
    }
}

/// [`IntentsBefore`] from what `pin_root` holds now (before the load).
pub fn intents_before(pin_root: Option<&Path>) -> IntentsBefore {
    let Some(root) = pin_root else {
        return IntentsBefore::default();
    };
    let there = |p: &Path| antitamper_bpf::kernel_roots::symlink_metadata(p).is_ok();
    let link = |dir: &Path, prog: &str| there(&pin_paths(dir, prog).1);
    let handover = antitamper_bpf::handover_dir(root);
    IntentsBefore {
        pinned: true,
        intent_pin: there(&root.join(common::wire::TREE_MMAP_INTENT_MAP_NAME)),
        recorder_in_root: link(root, "tree_mmap_file"),
        recorder_in_handover: handover
            .as_deref()
            .is_some_and(|d| link(d, "tree_mmap_file")),
        follower_in_handover: handover
            .as_deref()
            .is_some_and(|d| link(d, "tree_mmap_addr")),
    }
}

/// [`intents_before`], read by the multiplexer before the object's load
/// (which pins a map it makes), for [`attach`].
static INTENTS_BEFORE: OnceLock<IntentsBefore> = OnceLock::new();

/// The third re-check of #685 (NEW-2): [`intents_before`] kept for this
/// start's [`attach`] — called before the object's load.
pub fn note_intents_before_load(pin_root: Option<&Path>) -> IntentsBefore {
    let before = intents_before(pin_root);
    let _ = INTENTS_BEFORE.set(before);
    before
}

/// The fourth re-check of #685 (NEW-A): how long a start waits for the
/// earlier set's mapping calls to reach their second check, and how often
/// it looks. A call between its two checks takes microseconds; one still
/// there after this is held (a lock its process holds, a fault it waits
/// on) — counted.
pub const INTENTS_DRAIN: std::time::Duration = std::time::Duration::from_secs(1);
pub const INTENTS_POLL: std::time::Duration = std::time::Duration::from_millis(20);

/// The fourth re-check of #685 (NEW-A): a set's live intents
/// (`TREE_MMAP_LIVE`: the threads between the two checks of a mapping
/// call, by their task) as [`in_flight_not_carried`] reads them.
pub trait LiveKeys {
    /// Every thread's key (a walk of the map).
    fn keys(&self) -> Result<Vec<u64>, String>;
    /// Whether `key` holds one now.
    fn has(&self, key: u64) -> Result<bool, String>;
}

impl LiveKeys for aya::maps::HashMap<MapData, u64, u8> {
    fn keys(&self) -> Result<Vec<u64>, String> {
        // a walk the kernel restarts when its cursor goes: bounded, and a
        // walk cut short is no answer
        let bound = 2 * common::window_tree::MMAP_INTENT_LIVE_MAX as usize;
        let mut out = Vec::new();
        for (i, k) in aya::maps::HashMap::keys(self).enumerate() {
            if i >= bound {
                return Err(format!("the walk did not end after {bound} keys"));
            }
            out.push(k.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }
    fn has(&self, key: u64) -> Result<bool, String> {
        match self.get(&key, 0) {
            Ok(_) => Ok(true),
            Err(aya::maps::MapError::KeyNotFound) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// The fourth re-check of #685 (NEW-A): how many mapping calls an earlier
/// set recorded (`earlier`) that this start's set does not hold (`own`;
/// `None`: the same map — a restart in the root, whose own calls cannot be
/// told apart) are still between their two checks after `polls` waits
/// (`wait`) — a call counted only when present at every look and absent
/// from this set's (one that ended once was a call that ended: a later
/// call of the same thread is this set's own too). The first look walks
/// the earlier map; the others ask each candidate.
pub fn in_flight_not_carried(
    earlier: &dyn LiveKeys,
    own: Option<&dyn LiveKeys>,
    polls: u32,
    wait: &mut dyn FnMut(),
) -> Result<u64, String> {
    let held_by_own = |k: u64| own.map_or(Ok(false), |o| o.has(k));
    let mut candidates = Vec::new();
    for k in earlier.keys()? {
        if !held_by_own(k)? && !candidates.contains(&k) {
            candidates.push(k);
        }
    }
    for _ in 0..polls {
        if candidates.is_empty() {
            break;
        }
        wait();
        let mut still = Vec::with_capacity(candidates.len());
        for k in candidates {
            if earlier.has(k)? && !held_by_own(k)? {
                still.push(k);
            }
        }
        candidates = still;
    }
    Ok(candidates.len() as u64)
}

/// The fourth re-check of #685 (NEW-A, NEW-B): what a start counted of the
/// mapping calls an earlier set followed and this start's cannot — signed
/// in the handover record (`mapping_intents`), and named by the next
/// grant's refusal when anything was counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MappingIntentsCheck {
    /// The earlier set checked: "none", "handover", "root".
    pub earlier: &'static str,
    /// It followed its mapping calls to their second check.
    pub followed: bool,
    /// Its calls still between their two checks, which this set's do not
    /// hold ([`in_flight_not_carried`]).
    pub in_flight: u64,
    /// Its own lost count its last grant had not answered.
    pub carried: u64,
    /// This start's devices of the frozen code hold one the predecessor's
    /// written set did not (a call on it was not followed before).
    pub devices_added: bool,
    /// What could not be read (one counted for all: closed).
    pub unread: Vec<String>,
    /// How long the start waited for the calls to end.
    pub waited_ms: u64,
}

impl MappingIntentsCheck {
    /// The mappings counted.
    pub fn counted(&self) -> u64 {
        self.in_flight
            .saturating_add(self.carried)
            .saturating_add(u64::from(self.devices_added))
            .saturating_add(u64::from(!self.unread.is_empty()))
    }

    /// Their causes (`common::window_tree::LOST_BY_*`).
    pub fn causes(&self) -> u64 {
        use common::window_tree::{
            LOST_BY_CARRIED, LOST_BY_DEVICES, LOST_BY_IN_FLIGHT, LOST_BY_UNREAD,
        };
        let mut bits = 0;
        if self.in_flight > 0 {
            bits |= LOST_BY_IN_FLIGHT;
        }
        if self.carried > 0 {
            bits |= LOST_BY_CARRIED;
        }
        if self.devices_added {
            bits |= LOST_BY_DEVICES;
        }
        if !self.unread.is_empty() {
            bits |= LOST_BY_UNREAD;
        }
        bits
    }

    /// The handover record's `mapping_intents` field.
    pub fn fields(&self) -> serde_json::Value {
        serde_json::json!({
            "earlier": self.earlier,
            "followed": self.followed,
            "in_flight": self.in_flight,
            "carried": self.carried,
            "devices_added": self.devices_added,
            "unread": self.unread,
            "waited_ms": self.waited_ms,
            "counted": self.counted(),
        })
    }
}

/// This start's [`MappingIntentsCheck`], for the handover record.
static INTENTS_CHECK: OnceLock<MappingIntentsCheck> = OnceLock::new();

/// The fourth re-check of #685 (NEW-A): the handover record's
/// `mapping_intents` field — what this start counted of the predecessor's
/// mapping calls (null: not checked, the tree window refused).
pub fn intents_check_fields() -> serde_json::Value {
    INTENTS_CHECK
        .get()
        .map_or(serde_json::Value::Null, MappingIntentsCheck::fields)
}

fn pinned_live(dir: &Path) -> Result<aya::maps::HashMap<MapData, u64, u8>, String> {
    let name = common::wire::TREE_MMAP_LIVE_MAP_NAME;
    let md = MapData::from_pin(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
    aya::maps::HashMap::try_from(aya::maps::Map::HashMap(md)).map_err(|e| format!("{name}: {e}"))
}

fn pinned_lost(dir: &Path) -> Result<aya::maps::PerCpuArray<MapData, u64>, String> {
    let name = common::wire::TREE_MMAP_LOST_MAP_NAME;
    let md = MapData::from_pin(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
    aya::maps::PerCpuArray::try_from(aya::maps::Map::PerCpuArray(md))
        .map_err(|e| format!("{name}: {e}"))
}

/// The fourth re-check of #685 (NEW-B): whether the predecessor's written
/// set of devices (in `dir`) lacks one of `devices` (this start's): a call
/// on it the predecessor did not follow. No set there, or one not written
/// (every file recorded): none.
fn devices_not_followed(dir: &Path, devices: &[u64]) -> Result<bool, String> {
    let name = common::wire::TREE_CODE_DEVS_MAP_NAME;
    let path = dir.join(name);
    if antitamper_bpf::kernel_roots::symlink_metadata(&path).is_err() {
        return Ok(false);
    }
    let md = MapData::from_pin(&path).map_err(|e| format!("{name}: {e}"))?;
    let set: aya::maps::HashMap<MapData, u64, u64> =
        aya::maps::HashMap::try_from(aya::maps::Map::HashMap(md))
            .map_err(|e| format!("{name}: {e}"))?;
    let has = |k: u64| match set.get(&k, 0) {
        Ok(_) => Ok(true),
        Err(aya::maps::MapError::KeyNotFound) => Ok(false),
        Err(e) => Err(format!("{name}: {e}")),
    };
    device_not_followed(&has, devices)
}

/// The fourth re-check of #685 (NEW-B): whether a set of devices
/// (`has`: listed in it) left one of `devices` unrecorded — written (its
/// sentinel listed: only its devices record) and lacking one. A set not
/// written recorded every file.
pub fn device_not_followed(
    has: &dyn Fn(u64) -> Result<bool, String>,
    devices: &[u64],
) -> Result<bool, String> {
    if !has(common::window_tree::CODE_DEVS_WRITTEN)? {
        return Ok(false);
    }
    for d in devices {
        if !has(*d)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The third re-check of #685 (NEW-2), its fourth (NEW-A): at a start whose
/// earlier set's mapping calls this start's set cannot judge
/// ([`earlier_set`]), those still between their two checks once
/// [`INTENTS_DRAIN`] passed are counted lost — and, for an upgrade's
/// predecessor, its own count its last grant had not answered, and a
/// device of the frozen code its written set lacked (`devices`: this
/// start's, `None` when they could not be read). Nothing in flight,
/// nothing counted: an upgrade of an idle host refuses no grant. What
/// cannot be read counts one (closed); a predecessor that followed no
/// mapping call (0.1.1-alpha and earlier) leaves nothing to count. The
/// answer lowered first (a start stopped before marking the handover
/// checked counts again: one refusal still), then the mark. `Err`: the
/// tree window is refused for this start ([`attach`]: a loss that cannot
/// be counted is never let through).
fn count_intents_not_carried(
    pin_root: Option<&Path>,
    before: Option<IntentsBefore>,
    devices: Option<&[u64]>,
) -> Result<MappingIntentsCheck, String> {
    let before = before.ok_or("the pin root not read before the object's load")?;
    let Some(root) = pin_root.filter(|_| before.pinned) else {
        return Ok(MappingIntentsCheck {
            earlier: "none",
            ..MappingIntentsCheck::default()
        });
    };
    let mut lost = pinned_lost(root)?;
    let started = std::time::Instant::now();
    let polls = (INTENTS_DRAIN.as_millis() / INTENTS_POLL.as_millis()) as u32;
    let mut wait = || std::thread::sleep(INTENTS_POLL);
    let mut look = |earlier: EarlierSet, check: &mut MappingIntentsCheck| {
        look_at_earlier_set(earlier, check, root, devices, polls, &mut wait)?;
        check.waited_ms = started.elapsed().as_millis() as u64;
        Ok(())
    };
    let (earlier, check) = check_earlier_set(before, &mut lost, &mut look)?;
    if earlier == EarlierSet::None {
        return Ok(check);
    }
    if check.counted() > 0 {
        warn!(
            record = %check.fields(),
            "trusted-installer window per process tree: mapping calls an earlier set followed \
             are not carried over by this start — counted as lost, the next tree grant is \
             refused once, named"
        );
    } else {
        info!(
            record = %check.fields(),
            "trusted-installer window per process tree: no mapping call of the earlier set in \
             flight — nothing counted"
        );
    }
    Ok(check)
}

/// The fifth re-check of #685 (P3-f): `TREE_MMAP_LOST` as a start's check
/// of an earlier set uses it ([`check_earlier_set`]) — the agent's own
/// writes, the same in every CPU's slot.
pub trait LostSlots {
    /// The value of `slot` (the first CPU's).
    fn first(&self, slot: u32) -> Result<u64, String>;
    /// `slot` set to `v` on every CPU.
    fn put(&mut self, slot: u32, v: u64) -> Result<(), String>;
    /// The agent's own count of `n` mappings, with their causes
    /// (`trusted_installer::count_agent_lost`).
    fn count(&mut self, n: u64, causes: u64) -> Result<(), String>;
}

impl LostSlots for aya::maps::PerCpuArray<MapData, u64> {
    fn first(&self, slot: u32) -> Result<u64, String> {
        antitamper_bpf::per_cpu::get(self, slot)
            .map_err(|e| e.to_string())?
            .first()
            .copied()
            .ok_or_else(|| "no CPU's slot".to_string())
    }
    fn put(&mut self, slot: u32, v: u64) -> Result<(), String> {
        antitamper_bpf::per_cpu::set(self, slot, v, 0).map_err(|e| e.to_string())
    }
    fn count(&mut self, n: u64, causes: u64) -> Result<(), String> {
        super::trusted_installer::count_agent_lost(self, n, causes)
    }
}

/// The fourth re-check of #685 (NEW-A), its fifth (P3-f): a start's check
/// of the earlier set ([`earlier_set`]: the predecessor's while
/// `TREE_MMAP_LOST`'s HANDOVER slot is not set) — what `look` finds of it
/// counted by the agent, then, for a predecessor, the slot set: a restart
/// during the handover (the predecessor's set still beside the root) does
/// not count its calls again. The count first: a start stopped before the
/// mark is followed by one that counts again (one refusal still). `None`:
/// nothing looked at, nothing counted.
pub fn check_earlier_set(
    before: IntentsBefore,
    lost: &mut dyn LostSlots,
    look: &mut dyn FnMut(EarlierSet, &mut MappingIntentsCheck) -> Result<(), String>,
) -> Result<(EarlierSet, MappingIntentsCheck), String> {
    use common::window_tree::MMAP_LOST_HANDOVER;
    let mut check = MappingIntentsCheck {
        earlier: "none",
        ..MappingIntentsCheck::default()
    };
    let checked = lost.first(MMAP_LOST_HANDOVER)? != 0;
    let earlier = earlier_set(before, checked);
    if earlier == EarlierSet::None {
        return Ok((earlier, check));
    }
    look(earlier, &mut check)?;
    lost.count(check.counted(), check.causes())?;
    if matches!(
        earlier,
        EarlierSet::Handover | EarlierSet::HandoverUnfollowed
    ) {
        lost.put(MMAP_LOST_HANDOVER, 1)?;
    }
    Ok((earlier, check))
}

/// What a start finds of the earlier set it checks
/// ([`count_intents_not_carried`]): its calls still in flight, and, for a
/// predecessor, its count not answered and the devices it did not record.
fn look_at_earlier_set(
    earlier: EarlierSet,
    check: &mut MappingIntentsCheck,
    root: &Path,
    devices: Option<&[u64]>,
    polls: u32,
    wait: &mut dyn FnMut(),
) -> Result<(), String> {
    use antitamper_bpf::per_cpu;
    match earlier {
        EarlierSet::None => {}
        EarlierSet::HandoverUnfollowed => {
            check.earlier = "handover";
        }
        EarlierSet::Handover => {
            check.earlier = "handover";
            check.followed = true;
            let dir = antitamper_bpf::handover_dir(root).ok_or("no handover directory")?;
            match (pinned_live(&dir), pinned_live(root)) {
                (Ok(old), Ok(own)) => {
                    match in_flight_not_carried(&old, Some(&own as &dyn LiveKeys), polls, wait) {
                        Ok(n) => check.in_flight = n,
                        Err(e) => check.unread.push(format!("the predecessor's calls: {e}")),
                    }
                }
                (Err(e), _) => check.unread.push(format!("the predecessor's {e}")),
                (_, Err(e)) => check.unread.push(format!("this start's {e}")),
            }
            let carried = pinned_lost(&dir).and_then(|m| {
                let count = per_cpu::sum(&m, common::window_tree::MMAP_LOST_COUNT)
                    .map_err(|e| e.to_string())?;
                let answered = per_cpu::get(&m, common::window_tree::MMAP_LOST_ACK)
                    .map_err(|e| e.to_string())?
                    .first()
                    .copied()
                    .ok_or("no CPU's slot")?;
                Ok(count.wrapping_sub(answered))
            });
            match carried {
                Ok(n) => check.carried = n,
                Err(e) => check.unread.push(format!("the predecessor's count: {e}")),
            }
            match devices {
                Some(d) => match devices_not_followed(&dir, d) {
                    Ok(added) => check.devices_added = added,
                    Err(e) => check.unread.push(format!("the predecessor's devices: {e}")),
                },
                None => check
                    .unread
                    .push("this start's devices of the frozen code".to_string()),
            }
        }
        EarlierSet::Root => {
            check.earlier = "root";
            check.followed = true;
            match pinned_live(root).and_then(|live| in_flight_not_carried(&live, None, polls, wait))
            {
                Ok(n) => check.in_flight = n,
                Err(e) => check.unread.push(format!("the earlier set's calls: {e}")),
            }
        }
    }
    Ok(())
}

/// The fourth re-check of #685 (NEW-B): this start's devices of the frozen
/// code written into the pin root (`TREE_CODE_DEVS`, once the programs are
/// attached: until then every file records) — one added to a set an
/// earlier start of this root wrote counts one lost mapping. `None` when
/// they could not be read (every file records, or the earlier start's set
/// stays: each grant writes them again, and refuses when it cannot).
fn start_code_devices(pin_root: Option<&Path>, missing: &mut Vec<String>) -> Option<Vec<u64>> {
    let root = pin_root?;
    let devices = match super::trusted_installer::code_devices_now() {
        Ok(d) => d,
        Err(e) => {
            warn!(
                error = %e,
                "trusted-installer window per process tree: the devices of the frozen code \
                 unread at the start — every file records a mapping intent until a grant \
                 writes them"
            );
            return None;
        }
    };
    match super::trusted_installer::write_code_devices(root, &devices) {
        Ok(0) => {}
        Ok(_) => {
            if let Err(e) = super::trusted_installer::count_agent_lost_at(
                root,
                1,
                common::window_tree::LOST_BY_DEVICES,
            ) {
                missing.push(format!(
                    "{}: a device added to the devices of the frozen code not counted ({e})",
                    common::wire::TREE_MMAP_LOST_MAP_NAME
                ));
            }
        }
        Err(e) => warn!(
            error = %e,
            "trusted-installer window per process tree: the devices of the frozen code not \
             written at the start — each grant writes them, and refuses when it cannot"
        ),
    }
    Some(devices)
}

/// What a tree window lacks on this kernel and this start (`[]`: nothing):
/// the programs not attached ([`attach`]), and the [`REQUIRED_FIELDS`] the
/// running kernel's BTF does not have (`absent`). A tree grant is refused
/// while it names anything.
pub fn missing_from(attached: Option<&Result<(), String>>, absent: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    match attached {
        Some(Ok(())) => {}
        Some(Err(why)) => out.push(format!("programs: {why}")),
        None => out.push("programs: not attached this start (no deny hook)".to_string()),
    }
    for f in REQUIRED_FIELDS {
        if absent.contains(&f) {
            out.push(format!("kernel field {f} absent"));
        }
    }
    out
}

/// [`missing_from`] for this start, and (lot 2.3a, the key files, the review of
/// #647: fail-closed) the key files the pinned `INODE_EXT` under
/// `pin_root` does not keep now (`filesystem::key_files_not_kept`: a key
/// rotated or bootstrapped since the start is registered first). No pin
/// root: the arming refuses on its own.
pub fn manifest_missing(pin_root: Option<&Path>) -> Vec<String> {
    let absent: Vec<&str> = super::btf_revalidate::resolved()
        .map(|r| r.absent.iter().map(|m| m.name).collect())
        .unwrap_or_default();
    let mut out = missing_from(ATTACHED.get(), &absent);
    if let Some(root) = pin_root {
        out.extend(super::filesystem::key_files_not_kept(root));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_program_has_a_unique_name_within_the_kernel_s_fifteen_bytes() {
        let mut seen = std::collections::BTreeSet::new();
        for (name, _, _) in PROGRAMS {
            let short: String = name.chars().take(15).collect();
            assert!(seen.insert(short), "{name}");
            assert!(name.starts_with("tree_"), "{name}");
        }
    }

    /// Lot 2.3b (D9): the manifest names every program's hook, and every
    /// one of them, and every field the per-lift test reads, is present on
    /// each kernel the window is built for — a kernel without one refuses
    /// tree windows, never falls back to the host-wide one.
    #[test]
    fn the_manifest_names_every_hook_and_each_is_on_every_supported_kernel() {
        for (name, _, hook) in PROGRAMS {
            let row = KERNEL_MANIFEST
                .iter()
                .find(|(h, _, _)| h == &hook)
                .unwrap_or_else(|| panic!("{name}'s hook {hook} is not in the manifest"));
            assert_eq!(row.2, [Has::Yes; 6], "{hook}");
        }
        for (h, why, cols) in KERNEL_MANIFEST {
            assert!(!why.is_empty(), "{h}");
            if cols.contains(&Has::Without) {
                assert!(
                    h.contains("SO_PEERPIDFD") || h.contains("legacy_tiocsti"),
                    "{h}: only the two optional facilities may be absent"
                );
            }
        }
        assert_eq!(MANIFEST_KERNELS.len(), 6);
    }

    /// The third re-check of #685 (NEW-1): an intent ends with every call
    /// that can record one — each caller of `security_mmap_file` has its
    /// end (fexit) among the programs; only the 32-bit entry's may be
    /// absent, and only where the kernel has no such function.
    #[test]
    fn every_call_that_records_an_intent_has_its_end() {
        let ends: Vec<&str> = PROGRAMS
            .iter()
            .filter(|(_, k, _)| *k == Kind::FExit)
            .map(|(_, _, t)| *t)
            .collect();
        assert_eq!(
            ends,
            [
                "vm_mmap_pgoff",
                "vm_mmap",
                "do_shmat",
                "__x64_sys_remap_file_pages",
                IA32_REMAP_FILE_PAGES
            ]
        );
        assert!(optional_absent(IA32_REMAP_FILE_PAGES, true));
        assert!(
            !optional_absent(IA32_REMAP_FILE_PAGES, false),
            "present: attached"
        );
        for (_, _, t) in PROGRAMS {
            if t != IA32_REMAP_FILE_PAGES {
                assert!(!optional_absent(t, true), "{t}: never optional");
            }
        }
        // the ends attach before the fork's halves, after the judges
        let pos = |n: &str| PROGRAMS.iter().position(|(p, _, _)| *p == n).unwrap();
        assert!(pos("tree_mmap_file") < pos("tree_mmap_end"));
        assert!(pos("tree_remap_ia32") < pos("tree_task_alloc"));
    }

    /// The third re-check of #685 (NEW-2), its fourth (NEW-A): the earlier
    /// set a start checks — an upgrade's predecessor until a start of the
    /// root checked it, this root's own when its intents' pin is gone; at
    /// a boot's first start, at a restart in the same root, or once
    /// checked, none.
    #[test]
    fn a_device_the_predecessor_did_not_record_is_found() {
        let set = |listed: &'static [u64]| move |k: u64| Ok::<bool, String>(listed.contains(&k));
        let written = set(&[common::window_tree::CODE_DEVS_WRITTEN, 2049, 2050]);
        assert_eq!(device_not_followed(&written, &[2049, 2050]), Ok(false));
        assert_eq!(
            device_not_followed(&written, &[2049, 2051]),
            Ok(true),
            "2051 lacking"
        );
        assert_eq!(device_not_followed(&written, &[]), Ok(false));
        // a set not written recorded every file
        assert_eq!(device_not_followed(&set(&[2049]), &[2051]), Ok(false));
        let unread = |_k: u64| Err::<bool, String>("unread".to_string());
        assert!(device_not_followed(&unread, &[2049]).is_err());
    }

    #[test]
    fn the_earlier_set_a_start_checks() {
        let b = |intent_pin, recorder_in_root, recorder_in_handover| IntentsBefore {
            pinned: true,
            intent_pin,
            recorder_in_root,
            recorder_in_handover,
            follower_in_handover: recorder_in_handover,
        };
        assert_eq!(
            earlier_set(b(false, false, false), false),
            EarlierSet::None,
            "a boot"
        );
        assert_eq!(
            earlier_set(b(true, true, false), false),
            EarlierSet::None,
            "a restart"
        );
        assert_eq!(
            earlier_set(b(false, true, false), false),
            EarlierSet::Root,
            "the pin gone"
        );
        assert_eq!(
            earlier_set(b(false, true, false), true),
            EarlierSet::Root,
            "again"
        );
        assert_eq!(
            earlier_set(b(false, false, true), false),
            EarlierSet::Handover,
            "an upgrade's start"
        );
        assert_eq!(
            earlier_set(b(true, true, true), false),
            EarlierSet::Handover,
            "a start stopped before checking"
        );
        assert_eq!(
            earlier_set(b(true, true, true), true),
            EarlierSet::None,
            "checked"
        );
        assert_eq!(earlier_set(b(false, false, true), true), EarlierSet::None);
        assert_eq!(
            earlier_set(IntentsBefore::default(), false),
            EarlierSet::None
        );
        // the fourth re-check of #685 (NEW-A): a predecessor with no second
        // check (0.1.1-alpha) has no call to lose
        let unfollowed = IntentsBefore {
            follower_in_handover: false,
            ..b(false, false, true)
        };
        assert_eq!(
            earlier_set(unfollowed, false),
            EarlierSet::HandoverUnfollowed
        );
        assert_eq!(earlier_set(unfollowed, true), EarlierSet::None, "checked");
        let unpinned = IntentsBefore {
            pinned: false,
            ..b(false, true, true)
        };
        assert_eq!(earlier_set(unpinned, false), EarlierSet::None);
        // the pins' names are the maps'
        let src = include_str!(concat!(
            env!("NN_REPO_ROOT"),
            "/agent-ebpf/src/window_maps.rs"
        ));
        assert!(src.contains(&format!(
            "pub static {}: TaskStorage<",
            common::wire::TREE_MMAP_INTENT_MAP_NAME
        )));
        for (name, ty) in [
            (common::wire::TREE_MMAP_LIVE_MAP_NAME, "HashMap<u64, u8>"),
            // lot 2.8i (R-1): the users' share, pinned beside it
            (
                common::wire::TREE_MMAP_LIVE_USER_MAP_NAME,
                "HashMap<u64, u8>",
            ),
            (common::wire::TREE_CODE_DEVS_MAP_NAME, "HashMap<u64, u64>"),
            (common::wire::TREE_MMAP_LOST_MAP_NAME, "PerCpuArray<u64>"),
        ] {
            assert!(
                src.contains(&format!("pub static {name}: {ty} =")),
                "{name}"
            );
        }
        // read from the pin root
        assert_eq!(intents_before(None), IntentsBefore::default());
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("northnarrow");
        std::fs::create_dir(&root).unwrap();
        let with = |before: IntentsBefore, follower| IntentsBefore {
            follower_in_handover: follower,
            ..before
        };
        assert_eq!(intents_before(Some(&root)), b(false, false, false));
        std::fs::write(pin_paths(&root, "tree_mmap_file").1, b"").unwrap();
        assert_eq!(intents_before(Some(&root)), b(false, true, false));
        std::fs::write(root.join(common::wire::TREE_MMAP_INTENT_MAP_NAME), b"").unwrap();
        assert_eq!(intents_before(Some(&root)), b(true, true, false));
        let handover = antitamper_bpf::handover_dir(&root).unwrap();
        std::fs::create_dir(&handover).unwrap();
        assert_eq!(intents_before(Some(&root)), b(true, true, false));
        std::fs::write(pin_paths(&handover, "tree_mmap_file").1, b"").unwrap();
        assert_eq!(
            intents_before(Some(&root)),
            with(b(true, true, true), false),
            "a predecessor that followed no mapping call (0.1.1-alpha's kind)"
        );
        std::fs::write(pin_paths(&handover, "tree_mmap_addr").1, b"").unwrap();
        assert_eq!(intents_before(Some(&root)), b(true, true, true));
        // not read before the load: refused, never let through
        assert!(count_intents_not_carried(Some(&root), None, None).is_err());
        let none = count_intents_not_carried(None, Some(IntentsBefore::default()), None).unwrap();
        assert_eq!((none.earlier, none.counted()), ("none", 0));
    }

    /// `TREE_MMAP_LOST`'s slots for [`check_earlier_set`]: what was written,
    /// the agent's count, and the order of the writes.
    #[derive(Default)]
    struct Slots {
        slot: std::collections::HashMap<u32, u64>,
        counted: u64,
        steps: Vec<&'static str>,
        count_fails: bool,
    }

    impl LostSlots for Slots {
        fn first(&self, slot: u32) -> Result<u64, String> {
            Ok(self.slot.get(&slot).copied().unwrap_or(0))
        }
        fn put(&mut self, slot: u32, v: u64) -> Result<(), String> {
            self.steps.push("put");
            self.slot.insert(slot, v);
            Ok(())
        }
        fn count(&mut self, n: u64, _causes: u64) -> Result<(), String> {
            if self.count_fails {
                return Err("EPERM".into());
            }
            self.steps.push("count");
            self.counted += n;
            Ok(())
        }
    }

    /// The fifth re-check of #685 (P3-f): the HANDOVER slot. The start that
    /// checked its predecessor sets it, after its count; a restart during
    /// the handover (the predecessor's set still beside the root, this
    /// root's intents' pin carried) reads it and neither looks at nor
    /// counts the predecessor's calls again — one refused grant per
    /// upgrade, never one per restart. A start whose count failed sets
    /// nothing (the next counts again: closed); this root's own earlier
    /// set never sets it.
    #[test]
    fn a_restart_during_the_handover_does_not_count_the_predecessor_again() {
        use common::window_tree::MMAP_LOST_HANDOVER;
        let upgrade = IntentsBefore {
            pinned: true,
            intent_pin: false,
            recorder_in_root: false,
            recorder_in_handover: true,
            follower_in_handover: true,
        };
        let restart = IntentsBefore {
            intent_pin: true,
            recorder_in_root: true,
            ..upgrade
        };
        let mut looked = Vec::new();
        let mut one_held = |e: EarlierSet, c: &mut MappingIntentsCheck| {
            looked.push(e);
            c.earlier = "handover";
            c.followed = true;
            c.in_flight = 1;
            Ok(())
        };
        let mut lost = Slots::default();
        let (e, c) = check_earlier_set(upgrade, &mut lost, &mut one_held).unwrap();
        assert_eq!((e, c.counted()), (EarlierSet::Handover, 1));
        assert_eq!(
            lost.slot.get(&MMAP_LOST_HANDOVER).copied(),
            Some(1),
            "the slot set by the start that checked the predecessor"
        );
        assert_eq!(lost.steps, ["count", "put"], "counted first, then marked");
        // the restart during the handover: the slot read, nothing again
        let (e, c) = check_earlier_set(restart, &mut lost, &mut one_held).unwrap();
        assert_eq!((e, c.earlier, c.counted()), (EarlierSet::None, "none", 0));
        assert_eq!(lost.counted, 1, "the held call counted once, not per start");
        assert_eq!(looked, [EarlierSet::Handover], "looked at once");
        // a start stopped before its mark (none written): the next counts
        let mut unmarked = Slots::default();
        let (e, _) = check_earlier_set(restart, &mut unmarked, &mut |_, c| {
            c.in_flight = 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((e, unmarked.counted), (EarlierSet::Handover, 1));
        // a predecessor with no second check (0.1.1-alpha): nothing
        // counted, and checked all the same
        let mut lost = Slots::default();
        let unfollowed = IntentsBefore {
            follower_in_handover: false,
            ..upgrade
        };
        let (e, c) = check_earlier_set(unfollowed, &mut lost, &mut |_, _| Ok(())).unwrap();
        assert_eq!((e, c.counted()), (EarlierSet::HandoverUnfollowed, 0));
        assert_eq!(lost.slot.get(&MMAP_LOST_HANDOVER).copied(), Some(1));
        // the count refused: no mark, the error the start's
        let mut lost = Slots {
            count_fails: true,
            ..Slots::default()
        };
        assert!(check_earlier_set(upgrade, &mut lost, &mut |_, _| Ok(())).is_err());
        assert_eq!(lost.slot.get(&MMAP_LOST_HANDOVER), None);
        // what could not be looked at: neither counted nor marked here
        // (the start's tree window refused)
        let mut lost = Slots::default();
        assert!(
            check_earlier_set(upgrade, &mut lost, &mut |_, _| Err(
                "no handover directory".into()
            ))
            .is_err()
        );
        assert!(lost.steps.is_empty());
        // this root's own earlier set (its intents' pin gone): counted,
        // the slot left as it was
        let mut lost = Slots::default();
        let own = IntentsBefore {
            pinned: true,
            recorder_in_root: true,
            ..IntentsBefore::default()
        };
        let (e, _) = check_earlier_set(own, &mut lost, &mut |_, c| {
            c.in_flight = 2;
            Ok(())
        })
        .unwrap();
        assert_eq!((e, lost.counted), (EarlierSet::Root, 2));
        assert_eq!(lost.slot.get(&MMAP_LOST_HANDOVER), None);
    }

    /// A set's live intents for [`in_flight_not_carried`]: `looks[i]` the
    /// keys at its `i`-th look (the last one again), a read that fails.
    struct Looks {
        looks: Vec<Vec<u64>>,
        at: std::cell::Cell<usize>,
        fails: bool,
    }

    impl Looks {
        fn new(looks: &[&[u64]]) -> Self {
            Self {
                looks: looks.iter().map(|l| l.to_vec()).collect(),
                at: std::cell::Cell::new(0),
                fails: false,
            }
        }
        fn now(&self) -> &[u64] {
            &self.looks[self.at.get().min(self.looks.len() - 1)]
        }
        fn next(&self) {
            self.at.set(self.at.get() + 1);
        }
    }

    impl LiveKeys for Looks {
        fn keys(&self) -> Result<Vec<u64>, String> {
            if self.fails {
                return Err("EPERM".into());
            }
            Ok(self.now().to_vec())
        }
        fn has(&self, key: u64) -> Result<bool, String> {
            if self.fails {
                return Err("EPERM".into());
            }
            Ok(self.now().contains(&key))
        }
    }

    /// The fourth re-check of #685 (NEW-A): only the calls the earlier set
    /// recorded and this set does not hold, still there at every look, are
    /// counted — none on an idle host (an upgrade's first grant opens); a
    /// call that ends is not, a later call of the same thread (this set's
    /// too) is not, one held across the wait is.
    #[test]
    fn only_the_calls_still_in_flight_are_counted() {
        let run = |earlier: &Looks, own: Option<&Looks>, polls| {
            let mut waits = 0;
            let mut wait = || {
                waits += 1;
                earlier.next();
                if let Some(o) = own {
                    o.next();
                }
            };
            let n =
                in_flight_not_carried(earlier, own.map(|o| o as &dyn LiveKeys), polls, &mut wait);
            (n, waits)
        };
        // an idle host: nothing, no wait
        let (n, waits) = run(&Looks::new(&[&[]]), Some(&Looks::new(&[&[]])), 50);
        assert_eq!((n, waits), (Ok(0), 0));
        // a call of both sets (begun after this set's attach): carried
        let (n, waits) = run(&Looks::new(&[&[1]]), Some(&Looks::new(&[&[1]])), 50);
        assert_eq!((n, waits), (Ok(0), 0));
        // a call that ends during the wait
        let (n, waits) = run(
            &Looks::new(&[&[1], &[1], &[]]),
            Some(&Looks::new(&[&[]])),
            50,
        );
        assert_eq!((n, waits), (Ok(0), 2));
        // the same thread's next call, this set's too: not the same call
        let (n, _) = run(
            &Looks::new(&[&[1], &[1], &[1]]),
            Some(&Looks::new(&[&[], &[1], &[]])),
            50,
        );
        assert_eq!(n, Ok(0));
        // held across the whole wait: counted, each once
        let (n, waits) = run(
            &Looks::new(&[&[1, 2, 2], &[1, 2]]),
            Some(&Looks::new(&[&[]])),
            50,
        );
        assert_eq!((n, waits), (Ok(2), 50));
        // the same map (a restart in the root): whatever stays is counted
        let (n, _) = run(&Looks::new(&[&[4, 5], &[5]]), None, 50);
        assert_eq!(n, Ok(1));
        // a read that fails: no answer (the caller counts one, closed)
        let mut broken = Looks::new(&[&[1]]);
        broken.fails = true;
        assert!(run(&broken, None, 50).0.is_err());
        assert!(run(&Looks::new(&[&[1]]), Some(&broken), 50).0.is_err());
        // the drain's bound: a second at most
        assert_eq!(INTENTS_DRAIN.as_millis() / INTENTS_POLL.as_millis(), 50);
    }

    /// The fourth re-check of #685 (NEW-A): what a start counted — each
    /// cause once, its bit, one for all that could not be read — and the
    /// handover record's field.
    #[test]
    fn a_start_s_count_names_its_causes() {
        use common::window_tree::{
            LOST_BY_CARRIED, LOST_BY_DEVICES, LOST_BY_IN_FLIGHT, LOST_BY_UNREAD,
        };
        let none = MappingIntentsCheck::default();
        assert_eq!((none.counted(), none.causes()), (0, 0));
        let c = MappingIntentsCheck {
            earlier: "handover",
            followed: true,
            in_flight: 2,
            carried: 3,
            devices_added: true,
            unread: vec!["a".into(), "b".into()],
            waited_ms: 1000,
        };
        assert_eq!(c.counted(), 2 + 3 + 1 + 1);
        assert_eq!(
            c.causes(),
            LOST_BY_IN_FLIGHT | LOST_BY_CARRIED | LOST_BY_DEVICES | LOST_BY_UNREAD
        );
        let f = c.fields();
        assert_eq!(f["counted"], 7);
        assert_eq!(f["in_flight"], 2);
        assert_eq!(f["earlier"], "handover");
        let idle = MappingIntentsCheck {
            earlier: "handover",
            followed: true,
            ..MappingIntentsCheck::default()
        };
        assert_eq!((idle.counted(), idle.causes()), (0, 0), "an idle upgrade");
        let old = MappingIntentsCheck {
            earlier: "handover",
            ..MappingIntentsCheck::default()
        };
        assert_eq!(old.counted(), 0, "a predecessor that followed none");
    }

    #[test]
    fn the_fork_is_attached_last_and_the_exit_first() {
        assert_eq!(PROGRAMS[0].0, "tree_exit");
        assert_eq!(PROGRAMS[PROGRAMS.len() - 1].0, "tree_fork");
    }

    #[test]
    fn a_tree_window_needs_every_program_and_every_field() {
        assert!(missing_from(Some(&Ok(())), &[]).is_empty());
        let m = missing_from(
            Some(&Err("tree_fork (sched_process_fork): EINVAL".into())),
            &[],
        );
        assert_eq!(m.len(), 1);
        assert!(m[0].contains("tree_fork"));
        let m = missing_from(None, &[]);
        assert_eq!(m.len(), 1);
        let m = missing_from(
            Some(&Ok(())),
            &["TASK_STRUCT_SECCOMP_MODE_OFFSET", "UNRELATED"],
        );
        assert_eq!(
            m,
            vec!["kernel field TASK_STRUCT_SECCOMP_MODE_OFFSET absent".to_string()]
        );
    }

    #[test]
    fn the_required_fields_are_revalidated_optional_entries() {
        for f in REQUIRED_FIELDS {
            let spec = common::btf_offsets::REVALIDATE
                .iter()
                .find(|s| s.name == f)
                .unwrap_or_else(|| panic!("{f} not revalidated"));
            assert!(spec.optional, "{f}");
        }
    }

    #[test]
    fn the_programs_are_the_object_s() {
        let src = include_str!(concat!(
            env!("NN_REPO_ROOT"),
            "/agent-ebpf/src/window_tree.rs"
        ));
        for (name, kind, target) in PROGRAMS {
            let attr = match kind {
                Kind::Lsm => format!("#[lsm(hook = \"{target}\")]\npub fn {name}("),
                Kind::TpBtf => {
                    format!("#[btf_tracepoint(function = \"{target}\")]\npub fn {name}(")
                }
                Kind::FExit => format!("#[fexit(function = \"{target}\")]\npub fn {name}("),
            };
            assert!(src.contains(&attr), "{attr}");
        }
        assert!(src.contains(&format!(
            "pub static {TREE_CLOSED_MAP_NAME}: Array<[u64; 2]> = Array::pinned(1, 0);"
        )));
    }
}
