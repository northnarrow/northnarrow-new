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
pub const REQUIRED_FIELDS: [&str; 17] = [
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
    // the third re-check of #685 (NEW-2)
    if let Err(e) = count_intents_not_carried(pin_root, INTENTS_BEFORE.get().copied()) {
        missing.push(format!(
            "{}: the mapping intents not carried over by this start not counted ({e})",
            common::wire::TREE_MMAP_LOST_MAP_NAME
        ));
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
}

/// The third re-check of #685 (NEW-2): whether this start counts one
/// mapping lost (the answer of `TREE_MMAP_LOST` one short of its count:
/// the next grant refused once, named) — when an earlier set recorded
/// intents this start's map does not hold: its pin gone from the root
/// while the set's recorder is pinned there, or the predecessor's set in
/// the handover while no start of this root counted it yet
/// (`starts_counted`, `TREE_MMAP_LOST`'s START slot: a start that stopped
/// before counting is followed by one that does). A call held between its
/// two hooks across the change of sets is judged by no set's values.
pub fn intents_not_carried(before: IntentsBefore, starts_counted: u64) -> bool {
    before.pinned
        && ((!before.intent_pin && before.recorder_in_root)
            || (before.recorder_in_handover && starts_counted == 0))
}

/// [`IntentsBefore`] from what `pin_root` holds now (before the load).
pub fn intents_before(pin_root: Option<&Path>) -> IntentsBefore {
    let Some(root) = pin_root else {
        return IntentsBefore::default();
    };
    let there = |p: &Path| antitamper_bpf::kernel_roots::symlink_metadata(p).is_ok();
    let recorder = |dir: &Path| there(&pin_paths(dir, "tree_mmap_file").1);
    IntentsBefore {
        pinned: true,
        intent_pin: there(&root.join(common::wire::TREE_MMAP_INTENT_MAP_NAME)),
        recorder_in_root: recorder(root),
        recorder_in_handover: antitamper_bpf::handover_dir(root).is_some_and(|d| recorder(&d)),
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

/// The third re-check of #685 (NEW-2): at a start whose intents are not
/// carried over ([`intents_not_carried`]), one mapping counted lost — the
/// answer written first (a start stopped before the START slot's write
/// counts again: one refusal still), then the count of such starts.
/// `Ok(true)`: counted. `Err`: the tree window is refused for this start
/// ([`attach`]: a loss that cannot be counted is never let through).
fn count_intents_not_carried(
    pin_root: Option<&Path>,
    before: Option<IntentsBefore>,
) -> Result<bool, String> {
    use antitamper_bpf::per_cpu;
    use common::window_tree::{
        MMAP_LOST_ACK, MMAP_LOST_COUNT, MMAP_LOST_START, mmap_lost_answer_not_carried,
    };
    let before = before.ok_or("the pin root not read before the object's load")?;
    let Some(root) = pin_root.filter(|_| before.pinned) else {
        return Ok(false);
    };
    let name = common::wire::TREE_MMAP_LOST_MAP_NAME;
    let md =
        MapData::from_pin(root.join(name)).map_err(|e| format!("opening pinned {name}: {e}"))?;
    let lost: aya::maps::PerCpuArray<MapData, u64> =
        aya::maps::PerCpuArray::try_from(aya::maps::Map::PerCpuArray(md))
            .map_err(|e| e.to_string())?;
    let starts = per_cpu::get(&lost, MMAP_LOST_START)
        .map_err(|e| e.to_string())?
        .first()
        .copied()
        .ok_or("no CPU's slot")?;
    if !intents_not_carried(before, starts) {
        return Ok(false);
    }
    let counted = per_cpu::sum(&lost, MMAP_LOST_COUNT).map_err(|e| e.to_string())?;
    per_cpu::set(
        &lost,
        MMAP_LOST_ACK,
        mmap_lost_answer_not_carried(counted),
        0,
    )
    .map_err(|e| e.to_string())?;
    per_cpu::set(&lost, MMAP_LOST_START, starts.wrapping_add(1), 0).map_err(|e| e.to_string())?;
    warn!(
        "trusted-installer window per process tree: the mapping intents an earlier set recorded \
         are not carried over by this start (an upgrade's handover, or their pin gone) — counted \
         as one lost, the next tree grant is refused once"
    );
    Ok(true)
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

    /// The third re-check of #685 (NEW-2): the intents' map pinned is
    /// carried; made fresh while an earlier set recorded intents — its pin
    /// gone from the root, or an upgrade's predecessor in the handover not
    /// counted yet by this root — one mapping is counted lost; at a boot's
    /// first start, at a restart in the same root, or once counted, none.
    #[test]
    fn intents_not_carried_across_a_change_of_sets_are_counted_once() {
        let b = |intent_pin, recorder_in_root, recorder_in_handover| IntentsBefore {
            pinned: true,
            intent_pin,
            recorder_in_root,
            recorder_in_handover,
        };
        assert!(
            !intents_not_carried(b(false, false, false), 0),
            "a boot's first start"
        );
        assert!(
            !intents_not_carried(b(true, true, false), 0),
            "a restart: carried"
        );
        assert!(
            intents_not_carried(b(false, true, false), 0),
            "the pin gone"
        );
        assert!(
            intents_not_carried(b(false, true, false), 3),
            "the pin gone again"
        );
        assert!(
            intents_not_carried(b(false, false, true), 0),
            "an upgrade's start"
        );
        assert!(
            intents_not_carried(b(true, true, true), 0),
            "a start stopped before counting"
        );
        assert!(
            !intents_not_carried(b(true, true, true), 1),
            "counted once for the root"
        );
        assert!(!intents_not_carried(b(false, false, true), 1));
        assert!(
            !intents_not_carried(IntentsBefore::default(), 0),
            "no pin root"
        );
        let unpinned = IntentsBefore {
            pinned: false,
            ..b(false, true, true)
        };
        assert!(!intents_not_carried(unpinned, 0));
        // the pin's name is the map's
        let src = include_str!(concat!(
            env!("NN_REPO_ROOT"),
            "/agent-ebpf/src/window_maps.rs"
        ));
        assert!(src.contains(&format!(
            "pub static {}: TaskStorage<",
            common::wire::TREE_MMAP_INTENT_MAP_NAME
        )));
        // read from the pin root
        assert_eq!(intents_before(None), IntentsBefore::default());
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("northnarrow");
        std::fs::create_dir(&root).unwrap();
        assert_eq!(intents_before(Some(&root)), b(false, false, false));
        std::fs::write(pin_paths(&root, "tree_mmap_file").1, b"").unwrap();
        assert_eq!(intents_before(Some(&root)), b(false, true, false));
        std::fs::write(root.join(common::wire::TREE_MMAP_INTENT_MAP_NAME), b"").unwrap();
        assert_eq!(intents_before(Some(&root)), b(true, true, false));
        let handover = antitamper_bpf::handover_dir(&root).unwrap();
        std::fs::create_dir(&handover).unwrap();
        assert_eq!(intents_before(Some(&root)), b(true, true, false));
        std::fs::write(pin_paths(&handover, "tree_mmap_file").1, b"").unwrap();
        assert_eq!(intents_before(Some(&root)), b(true, true, true));
        // not read before the load: refused, never let through
        assert!(count_intents_not_carried(Some(&root), None).is_err());
        assert_eq!(
            count_intents_not_carried(None, Some(IntentsBefore::default())),
            Ok(false)
        );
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
