//! NN-L-AT-001 — every anti-tamper denial becomes a signed detection.
//!
//! The kernel refuses the action either way (`task_kill`, `ptrace`,
//! `inode_*`, `bpf_map`, `bpf` hooks); this rule makes the attempt part of
//! the signed detection chain instead of a journal line only, so the
//! adversarial check (`deploy/lab/adversarial/anti-tamper.sh`) finds every
//! refused case in `detections.jsonl`. Posture still reacts through the
//! `AntiTamperDenial` trigger (COMBAT / INVESTIGATE) — or, for a signal
//! systemd relayed, `RelayedTamperAttempt` (ENGAGED). Log only: the attempt
//! already failed, and killing the actor is the ladder's call.
//!
//! Not in the engine's rule list: `process_event` short-circuits every
//! `FsProtectDenial` before the engine (a kernel deny is not re-evaluated)
//! and calls this rule directly in that arm.
//!
//! NN-L-AT-002 (lot 2.3a) — every record of the trusted-installer window's
//! own ring (`Event::WindowRecord`) becomes a signed detection too, its
//! severity by its context class; outside the engine as well, called by
//! `process_event` in that event's arm.

use nn_model::{
    Event, FsProtectOperation, ResponseAction, Severity, Verdict, WindowClass, WindowRecordKind,
    WindowRoot,
};

use crate::decision::attack::{AttackRef, Tactic};
use crate::decision::{Rule, rules::build_verdict};

pub struct NnLAt001AntiTamperDenial;

impl Rule for NnLAt001AntiTamperDenial {
    fn id(&self) -> &'static str {
        "NN-L-AT-001_AntiTamperDenial"
    }
    fn name(&self) -> &'static str {
        "Attempt on the agent refused by an anti-tamper hook"
    }
    fn category(&self) -> &'static str {
        "anti_tamper"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[
            AttackRef::new(Tactic::DefenseImpairment, "T1685"),
            AttackRef::new(Tactic::Stealth, "T1055.008"),
            AttackRef::new(Tactic::Stealth, "T1055.009"),
            AttackRef::new(Tactic::CredentialAccess, "T1552.004"),
        ];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let Event::FsProtectDenial {
            pid,
            comm,
            target_dev,
            target_ino,
            operation,
            ..
        } = event
        else {
            return None;
        };
        let what = match operation {
            // External audit EBPF-001: systemd only relays root's request.
            FsProtectOperation::Signal if *pid == 1 => format!(
                "to deliver signal {target_dev} to protected pid {target_ino} on behalf of a \
                 `systemctl stop` / `kill` / `restart` outside a trusted-installer window"
            ),
            FsProtectOperation::Signal => {
                format!("signal {target_dev} to protected pid {target_ino} (kill / pkill)")
            }
            FsProtectOperation::Ptrace => format!(
                "ptrace attach (mode {target_dev:#x}) on protected pid {target_ino} — debugger, \
                 /proc/<pid>/mem or process_vm_readv/writev"
            ),
            FsProtectOperation::BpfMap => {
                format!("write handle on the agent's BPF map id {target_ino}")
            }
            FsProtectOperation::BpfLink => {
                format!("handle to the agent's BPF link (id {target_ino}, 0 = through the pin)")
            }
            // Review 82: a loaded image lets root reboot at once into a
            // kernel without the agent.
            FsProtectOperation::Kexec => "to load a kexec kernel image (kexec -l / -p / \
                 systemctl kexec) outside the trusted-installer window: a loaded image \
                 boots a kernel without the agent"
                .to_string(),
            // External audit EVD-001: the key that signs every evidence chain.
            FsProtectOperation::Read => format!(
                "to read the agent's private signing key (inode {target_dev}:{target_ino}), which \
                 signs every evidence chain"
            ),
            // External audit EBPF-015: the target of a new entry is the
            // directory it was to be made in.
            FsProtectOperation::Create
            | FsProtectOperation::Link
            | FsProtectOperation::Symlink
            | FsProtectOperation::Mkdir
            | FsProtectOperation::Mknod => format!(
                "a new entry ({operation}) in the agent's protected directory (inode \
                 {target_dev}:{target_ino}) outside a trusted-installer window"
            ),
            FsProtectOperation::Xattr => format!(
                "to change an extended attribute or ACL of protected inode \
                 {target_dev}:{target_ino}"
            ),
            // Lot 273: the kernel kill of a whole cgroup, which no signal
            // hook sees; systemd 257 and later write it for `systemctl kill
            // -s SIGKILL` once the main process refused the signal.
            FsProtectOperation::CgroupKill if *pid == 1 => format!(
                "to kill a protected unit's cgroup through cgroup.kill (inode \
                 {target_dev}:{target_ino}) on behalf of a `systemctl kill -s SIGKILL` outside \
                 a trusted-installer window"
            ),
            FsProtectOperation::CgroupKill => format!(
                "to kill every process of a protected unit's cgroup through cgroup.kill (inode \
                 {target_dev}:{target_ino}), a kernel SIGKILL no signal hook sees"
            ),
            FsProtectOperation::CgroupFreeze if *pid == 1 => format!(
                "to freeze a protected unit's cgroup through cgroup.freeze (inode \
                 {target_dev}:{target_ino}) on behalf of a `systemctl freeze` outside a \
                 trusted-installer window"
            ),
            FsProtectOperation::CgroupFreeze => format!(
                "to freeze every process of a protected unit's cgroup through cgroup.freeze \
                 (inode {target_dev}:{target_ino})"
            ),
            FsProtectOperation::CgroupMove if *pid == 1 => format!(
                "to move protected pid {target_ino} to another cgroup on behalf of a systemd \
                 request outside a trusted-installer window"
            ),
            FsProtectOperation::CgroupMove => format!(
                "to move protected pid {target_ino} out of its unit's cgroup (cgroup.procs / \
                 cgroup.threads), where it could be killed or frozen through a cgroup nobody \
                 protects"
            ),
            // Lot 273b: a resource limit that kills or starves the agent
            // (a low memory.max is an OOM kill inside the write; cpu.max,
            // cpu.idle, pids.max starve it as a freeze does).
            FsProtectOperation::CgroupLimit if *pid == 1 => format!(
                "to change a resource limit of a protected unit's cgroup or of its slice (inode \
                 {target_dev}:{target_ino}) from the value it started with, on behalf of a \
                 `systemctl set-property` outside a trusted-installer window"
            ),
            FsProtectOperation::CgroupLimit => format!(
                "to write a resource limit of a protected unit's cgroup or of its slice (inode \
                 {target_dev}:{target_ino}) — memory.max, cpu.max, pids.max and the like kill \
                 or starve the agent without a signal"
            ),
            FsProtectOperation::CgroupV1 => format!(
                "to write a cgroup v1 hierarchy (inode {target_dev}:{target_ino}) on a host whose \
                 systemd runs the unified one — a v1 freezer stops the agent where no v2 hook sees \
                 it"
            ),
            FsProtectOperation::OomAdj => format!(
                "to change the OOM score of protected pid {target_ino} (oom_score_adj), which would \
                 make it the OOM killer's first victim — a SIGKILL no signal hook sees"
            ),
            // Lot 273c (the review of #490): a limit, a priority, an
            // affinity — another process's settings of the agent.
            FsProtectOperation::Rlimit => format!(
                "to change resource limit {target_dev} of protected pid {target_ino} (prlimit) — \
                 an RLIMIT_CPU passed is a SIGKILL from the kernel, a small address space or \
                 descriptor limit breaks it"
            ),
            FsProtectOperation::Sched => format!(
                "to change the scheduling policy, priority or CPU affinity of protected pid \
                 {target_ino} (chrt, taskset, sched_setattr) — SCHED_IDLE or one busy CPU \
                 starves it"
            ),
            FsProtectOperation::Nice => format!(
                "to set the nice value of protected pid {target_ino} to {} (renice)",
                *target_dev as i64
            ),
            FsProtectOperation::Ioprio => format!(
                "to set the I/O priority of protected pid {target_ino} to {target_dev:#x} (ionice)"
            ),
            FsProtectOperation::Sysctl => format!(
                "to write a global sysctl (inode {target_dev}:{target_ino}) with a value that aborts \
                 or starves the agent with the host (overcommit, pid_max, threads-max, \
                 max_map_count or real-time throttling), or kernel.ftrace_enabled, refused whatever \
                 it carries (0 stops the BPF trampolines, the agent's hooks among them), or a \
                 kernel.sysrq mask that lets the keyboard signal processes"
            ),
            // Lot 280a: the cgroup/sysctl program on the root cgroup judged
            // the kernel's copy of the write (no second thread changes it).
            FsProtectOperation::SysctlValue => {
                let (kind, value) = common::sysctl_judge::record_of(*target_dev, *target_ino);
                let name = common::sysctl_judge::name_of_kind(kind).unwrap_or("a guarded sysctl");
                let value = match value {
                    Some(v) => format!("= {v}"),
                    None => "with a value that is no integer the program could read".to_string(),
                };
                format!(
                    "to write {name} {value} (judged on the kernel's copy of the write by the \
                     cgroup/sysctl program on the root cgroup) — a value that aborts or starves \
                     the agent with the host (overcommit, pid_max, threads-max, max_map_count, \
                     real-time throttling), a kernel.sysrq mask that lets the keyboard signal \
                     processes, or a write of kernel.ftrace_enabled or kernel.sched_rt_period_us, \
                     refused whatever it carries"
                )
            }
            // Lot 280a: not refused — the signed per-sysctl opt-out let it
            // through; every such write is recorded, none raises the posture.
            FsProtectOperation::SysctlOptOut => {
                let (kind, value) = common::sysctl_judge::record_of(*target_dev, *target_ino);
                let name = common::sysctl_judge::name_of_kind(kind).unwrap_or("a guarded sysctl");
                let value = value.map_or_else(|| "?".to_string(), |v| v.to_string());
                let reasoning = format!(
                    "`{comm}` wrote {name} = {value}, a value the agent refuses outside a \
                     trusted-installer window; the signed per-rule policy's `sysctl-allow` \
                     {name} let it through (not refused, recorded)."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            // Lot 277: not refused — a process put in a cgroup the per-rule
            // policy exempts, by someone other than systemd: it and every
            // process it starts are never exempt by that cgroup or unit.
            FsProtectOperation::CgroupJoin => {
                let reasoning = format!(
                    "`{comm}` moved pid {target_ino} into a cgroup an exemption of the per-rule \
                     policy names (name hash {target_dev:#018x}) — not systemd starting it there. \
                     The move went through; that process and every process it starts are never \
                     exempt by the cgroup or the unit: posing as an exempt service is an attempt \
                     on the policy."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::High,
                    &reasoning,
                ));
            }
            // Lot 281: not refused — code-injection access to a process
            // (`exempt_injection` signs it when an exemption covered it).
            FsProtectOperation::ExemptInjection => {
                return Some(injection_verdict(self, event, Cover::None, None));
            }
            // Lot 280b: the switches that blind the sensors.
            FsProtectOperation::Kprobes => format!(
                "to write /sys/kernel/debug/kprobes/enabled (inode {target_dev}:{target_ino}) \
                 outside a trusted-installer window — 0 disarms every kprobe on the host, the \
                 agent's among them"
            ),
            FsProtectOperation::Lockdown => format!(
                "to write /sys/kernel/security/lockdown (inode {target_dev}:{target_ino}) outside \
                 a trusted-installer window — a raise to confidentiality takes the helpers that \
                 read kernel memory from every BPF program loaded after it, the agent's next \
                 start among them"
            ),
            // Lot 2.0: the SysRq trigger file, every caller outside a window.
            FsProtectOperation::Sysrq => format!(
                "to write /proc/sysrq-trigger (inode {target_dev}:{target_ino}) outside a \
                 trusted-installer window — each request letter acts on the whole host (its \
                 processes, its file systems, its power), outside every other hook"
            ),
            FsProtectOperation::SysrqWindow => {
                let reasoning = format!(
                    "`{comm}` (pid {pid}) opened /proc/sysrq-trigger for writing (inode \
                     {target_dev}:{target_ino}), which is refused outside a trusted-installer \
                     window; the signed window let it through (recorded, not refused). Check \
                     that the installer or the operator meant it: each request letter acts on \
                     the whole host."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            // Lot 386: a known root program's packaged loader re-attaching
            // that same program after the agent started (networkd's sysctl
            // monitor, at a restart), proven at the bus: refused all the
            // same, Low.
            FsProtectOperation::SysctlRootAttach
                if common::bpf_prog_class::root_reattach_known_of(*target_ino).is_some() =>
            {
                return Some(known_reattach_verdict(
                    self,
                    event,
                    *pid,
                    comm,
                    *target_dev,
                    *target_ino,
                ));
            }
            FsProtectOperation::SysctlRootAttach => format!(
                "to attach a cgroup/sysctl program{} to the root cgroup (attach type \
                 {target_ino}) outside a trusted-installer window — attached after the agent's \
                 sysctl judge, it would run after it and could rewrite the value it judged",
                // lot 386: the program by its tag, as the hook read it
                if *target_dev == 0 {
                    String::new()
                } else {
                    format!(" (tag {})", common::bpf_prog_class::tag_hex(*target_dev))
                }
            ),
            // Lot 280b: not refused — the kernel-state round's finding.
            FsProtectOperation::KernelTaint => {
                let new = *target_dev;
                let meaning = common::kernel_taint::meaning(new).join(", ");
                let critical = common::kernel_taint::is_critical(new);
                let reasoning = format!(
                    "The kernel's taint flags gained {} ({meaning}) while the agent runs (taint \
                     mask now {target_ino}: {}): foreign code entered the kernel, beside the \
                     agent's hooks — a module the distribution did not ship{}, or a livepatch, \
                     which replaces kernel functions, those a hook is attached to included. Not \
                     refused: the kernel's own record, read every 5 s.",
                    common::kernel_taint::letters(new),
                    common::kernel_taint::letters(*target_ino),
                    if critical {
                        ", one the kernel could not vouch for (unsigned) or forced in or out"
                    } else {
                        ""
                    }
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    if critical {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    &reasoning,
                ));
            }
            // Lot 304: a known system program, its loader proven by the
            // kernel-state round (`nn_linux::known_system_prog`): Low.
            FsProtectOperation::SysctlRootProg
                if common::bpf_prog_class::root_prog_known_of(*target_dev).is_some() =>
            {
                return Some(known_root_program_verdict(
                    self,
                    event,
                    *pid,
                    comm,
                    *target_dev,
                    *target_ino,
                ));
            }
            FsProtectOperation::SysctlRootProg => {
                let reasoning = format!(
                    "A cgroup/sysctl program not the agent's (id {target_ino}) is attached to the \
                     root cgroup: attached after the agent's sysctl judge, it runs after it on \
                     every sysctl write and may rewrite the value the judge let through. Not \
                     refused — found by the kernel-state round (attached inside a window, or \
                     before the agent started); `bpftool prog show id {target_ino}` names it."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::High,
                    &reasoning,
                ));
            }
            // Lot 373: the packaged bpftool, run by root, listing or
            // showing objects (proven at the bus): refused all the same, Low.
            FsProtectOperation::BpfHandle
                if common::bpf_prog_class::bpf_listing_kind(*target_dev).is_some() =>
            {
                let object = match common::bpf_prog_class::bpf_listing_kind(*target_dev) {
                    Some(1) => format!("map id {target_ino}"),
                    _ => format!("program id {target_ino}"),
                };
                let reasoning = format!(
                    "A handle on the agent's own BPF {object}, refused: `{comm}` (pid {pid}) is \
                     the packaged bpftool run by root (its device and inode, read by the agent \
                     at the record) listing or showing objects (`prog show`, `map list`, \
                     `cgroup tree`), which takes a handle by id on each only to read its \
                     information. The refusal stands (the agent's objects are not listed); \
                     recorded Low, and raises no posture (lot 373). A dump, an update, a pin, a \
                     detach or any other program's handle stays High."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            // Lot 290: foreign BPF.
            FsProtectOperation::BpfHandle => {
                let object = match *target_dev {
                    1 => format!("map id {target_ino}"),
                    2 => format!("program id {target_ino}"),
                    _ => "object under its pin directories (/sys/fs/bpf/northnarrow*)".to_string(),
                };
                format!(
                    "to take a handle on the agent's own BPF {object} outside a trusted-installer \
                     window — a program is loaded against a map, or replaces a function of a \
                     program, only through a descriptor of it"
                )
            }
            // Lot 340: a known system program's feature probe, its loader
            // proven by the agent (`nn_linux::known_system_probe`): refused
            // all the same, Low.
            FsProtectOperation::BpfProgType
                if common::bpf_prog_class::known_probe_of(*target_dev, *target_ino).is_some() =>
            {
                return Some(known_probe_verdict(
                    self,
                    event,
                    *pid,
                    comm,
                    *target_dev,
                    *target_ino,
                ));
            }
            // Lot 345 (the re-check of #550, N2 and point 1 (ii)): the
            // content refused a load the type alone would let through (a
            // signed per-loader opt-out names its loader and type)
            FsProtectOperation::BpfProgType
                if common::bpf_prog_class::content_refusal(*target_dev).is_some() =>
            {
                content_refusal_text(*target_dev, *target_ino)
            }
            FsProtectOperation::BpfProgType => {
                let t = u32::try_from(*target_ino).unwrap_or(u32::MAX);
                format!(
                    "to load a `{}` BPF program (program type {target_ino}) outside a \
                     trusted-installer window — a type that can rewrite a process's memory \
                     (bpf_probe_write_user), override a kernel function's return, signal a \
                     process or take a hook's place; the signed per-rule policy's \
                     `bpf-loader-allow` names the loaders allowed one",
                    common::bpf_prog_class::prog_type_name(t)
                )
            }
            FsProtectOperation::BpfProgOptOut => {
                let t = u32::try_from(*target_ino).unwrap_or(u32::MAX);
                let reasoning = format!(
                    "`{comm}` loaded a `{}` BPF program, a type refused outside a \
                     trusted-installer window; the signed per-rule policy's `bpf-loader-allow` \
                     names its executable and that type (not refused, recorded).",
                    common::bpf_prog_class::prog_type_name(t)
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            FsProtectOperation::BpfUnseen | FsProtectOperation::BpfBaseline => {
                // Lot 304: a baseline program proven a known system
                // program (its loader the record's pid and uid): Low.
                if let Some(v) = known_baseline_verdict(
                    self,
                    event,
                    *operation,
                    *pid,
                    comm,
                    *target_dev,
                    *target_ino,
                ) {
                    return Some(v);
                }
                return Some(crossview_verdict(
                    self,
                    event,
                    *operation,
                    comm,
                    *target_dev,
                    *target_ino,
                ));
            }
            // Lot 293 (external bug hunt BUG14): the kernel delivers it
            // without `task_kill`; the process named is the one whose I/O
            // raised it, which may not be the one that armed the file.
            FsProtectOperation::Sigio => {
                let reasoning = format!(
                    "Signal {target_dev} to protected pid {target_ino} through a file's owner \
                     (F_SETOWN / F_SETOWN_EX / FIOSETOWN with O_ASYNC or F_SETSIG: SIGIO, \
                     SIGURG, a lease or dnotify signal) — a path to kill the agent that no \
                     `kill` takes; the kernel refused it. Raised by the I/O of `{comm}` (pid \
                     {pid}), which is not necessarily the process that armed the file: a \
                     socket's data arrives in whatever process the kernel interrupted. The \
                     armed descriptor is one whose owner is pid {target_ino} (`fdinfo` flags \
                     with O_ASYNC, 020000)."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::High,
                    &reasoning,
                ));
            }
            // Lot 349 (pre-alpha R001): not refused — the agent's own CPU
            // watch (`nn_linux::own_cpus`), read by the kernel-state round.
            FsProtectOperation::CpuConfined => {
                return Some(cpu_confined_verdict(
                    self,
                    event,
                    comm,
                    *target_dev,
                    *target_ino,
                ));
            }
            // Lot 349 (the review of #558, F1): a window's load of a program
            // the content judge refuses outside one — let through, held.
            // the re-check of #558 (item 2): still loaded after the window
            FsProtectOperation::BpfHeldLoad
                if common::wire::bpf_held_of(*target_dev).0 == common::wire::BPF_HELD_OUTLIVED =>
            {
                let reasoning = format!(
                    "{} (program id {target_ino}), loaded inside a trusted-installer window and \
                     held, is still loaded after the window closed ({comm}): attached by a link or \
                     an attach made inside the window, pinned, or kept by a descriptor. Every run, \
                     attach or handle of it outside a window is refused, but what the window \
                     attached keeps running it — check `bpftool prog show id {target_ino}` and \
                     `bpftool link`, and the window's own record of its load.",
                    held_program_text(*target_dev)
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::High,
                    &reasoning,
                ));
            }
            FsProtectOperation::BpfHeldLoad => {
                let reasoning = format!(
                    "`{comm}` loaded, inside a trusted-installer window, {} (program id \
                     {target_ino}) — let through, as the window promises, and held: every run, \
                     attach or handle of it outside a window, by any caller outside the agent's \
                     family and through any descriptor, is refused and signed. A link attached \
                     inside the window keeps running it: check `bpftool link` for program id \
                     {target_ino}.",
                    held_program_text(*target_dev)
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::High,
                    &reasoning,
                ));
            }
            FsProtectOperation::BpfHeldUse => held_use_text(*target_dev, *target_ino),
            // The review of #565 (F2): not a refusal — the kernel-state
            // round's findings past its quota, counted
            FsProtectOperation::SoleTraceSummary => {
                return Some(sole_trace_summary_verdict(
                    self,
                    event,
                    *target_dev,
                    *target_ino,
                ));
            }
            // Lot 357: the mount guard, in PID 1's mount namespace.
            FsProtectOperation::Mount => mount_text(*target_dev, *target_ino),
            FsProtectOperation::MountWindow => {
                let reasoning = format!(
                    "`{comm}` (pid {pid}) made {}, which the mount guard refuses outside a \
                     trusted-installer window; the signed window let it through (recorded, not \
                     refused). Check that the installer or the operator meant it: a mount there \
                     hides what the agent reads by path.",
                    mount_text(*target_dev, *target_ino)
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            // The review of #567 (F6): not refused — the tracefs, debugfs
            // or securityfs the agent reads, unmounted.
            FsProtectOperation::MountNoted => {
                let reasoning = format!(
                    "`{comm}` (pid {pid}) made {} (let through and recorded, not refused). \
                     The agent reads the tracepoint formats, the kprobes switch or the lockdown \
                     state there: until the kernel's own file system is mounted back, those \
                     reads find nothing.",
                    mount_text(*target_dev, *target_ino)
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            // The re-check of #567 (b): a read-mode access refused, recorded
            // — Low; the re-check 2 (point 2): once an hour per caller image
            // and target, never for the packaged journald in its units'
            // cgroups (its metadata reads of the agent's log lines, all day).
            // Lot 367 (F3b-1): the open of a memory view, refused at the
            // open (a real denial), apart from the hook's own verdict.
            FsProtectOperation::PtraceRead if *target_dev & common::ptrace_read::VIEW_OPEN != 0 => {
                let reasoning = format!(
                    "`{comm}` (pid {pid}) was refused the open of a memory view of the agent's \
                     process {target_ino} (/proc/<pid>/environ, auxv, maps, smaps, smaps_rollup, \
                     numa_maps or pagemap, its own or a thread's): the open failed, nothing was \
                     read. Recorded once an hour per caller program and process; a monitoring \
                     agent's process collector is refused the same way."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            FsProtectOperation::PtraceRead => {
                let reasoning = format!(
                    "`{comm}` (pid {pid}) was refused a read-mode access (ptrace mode \
                     {target_dev:#x}) to process {target_ino} by the anti-tamper hook — a \
                     process the agent protects: the agent's own (the agent, its watchdog, a \
                     process that runs their binary) or, while a trusted-installer window is \
                     open, a member of its tree (lot 2.8h: the record does not tell which): \
                     for example one of its /proc/<pid>/ entries — ns/* (nsenter, \
                     `systemctl bind` or `mount-image` entering its namespace), exe, root, cwd, \
                     fd/, io. The kernel's outcome is not observed: from 6.16 it lets a caller \
                     with CAP_PERFMON or CAP_SYS_ADMIN through some read-mode checks the hook \
                     refused (the agent's own memory views are refused at their open instead, \
                     whatever its access mode; a window member's are not). Recorded once an \
                     hour per caller program and process; lsof, \
                     htop and a monitoring agent's process collector are refused the same way, \
                     and journald (its reads of the agent's executable for its log lines) \
                     unrecorded."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            // Lot 2.2: the role marks, the BPF guard, the kernel-read
            // option, the shared mappings.
            FsProtectOperation::RoleUnmarked => format!(
                "to map executable code into a process that runs the agent's or the watchdog's \
                 binary that is not trusted code when it is mapped (inode \
                 {target_dev}:{target_ino}; 0:0 is anonymous memory): a main image without the \
                 role mark, or a file that is not a regular file owned by root and writable by \
                 nobody else, with a name, on a local filesystem of the host's user namespace \
                 through a mount that is not idmapped — the process has no role from then on: it \
                 is protected as a target, exempt from nothing, and never takes a vacant role"
            ),
            FsProtectOperation::BpfCgroupAttach => format!(
                "to attach a cgroup BPF program (attach type {target_ino}, class {target_dev}) \
                 to the agent's unit cgroups or northnarrow.slice outside a trusted-installer \
                 window — a packet program there cuts the heartbeat and the export, a device \
                 program the agent's /dev opens"
            ),
            FsProtectOperation::KernelRead => format!(
                "a read the kernel-read option refuses (class {target_dev:#x}, lockdown reason \
                 {target_ino}: physical memory, tracefs, kprobes or perf) outside a \
                 trusted-installer window — each reads kernel or process memory, the agent's \
                 keys among it"
            ),
            FsProtectOperation::PerfEvent => format!(
                "a perf event the kernel-read option refuses (what {target_dev}: 1 a uprobe \
                 PMU, 2 CPU-wide sampling of user registers or stacks; event type {target_ino}) \
                 outside a trusted-installer window — each reads the memory of every process, \
                 the agent's among them"
            ),
            FsProtectOperation::SharedMap => format!(
                "to map a protected file (inode {target_dev}:{target_ino}) shared and writable \
                 — its page stores would reach the file with no further check, inside a \
                 trusted-installer window too"
            ),
            // The review of #685: the freeze of the system code while a
            // tree window is open (D5), recorded as itself.
            FsProtectOperation::FreezeMount => format!(
                "to mount over, unmount or move what holds the system code a \
                 trusted-installer window's tree runs (the frozen object, inode \
                 {target_dev}:{target_ino}), from outside the tree while the window is open — \
                 the freeze of the system code, not the mount guard"
            ),
            FsProtectOperation::FreezeHandle => format!(
                "to change a root-owned file on a file system that holds the frozen system \
                 code (inode {target_dev}:{target_ino}), reached through a handle — no path \
                 tells where it is — from outside a trusted-installer window's tree while the \
                 window is open (knfsd writing an export through a cold handle meets it too)"
            ),
            // Its re-check (N5, N2): what the freeze refused as an
            // impairment.
            FsProtectOperation::FreezeHold => format!(
                "to unmount or move, from outside a trusted-installer window's tree while the \
                 window is open, a mount the freeze cannot tell from what holds the system code \
                 (a second view of the root, or a lazy unmount of more mounts than are read; its \
                 root inode {target_dev}:{target_ino}) — refused as an impairment: a backup's or \
                 a chroot helper's copy of `/` meets it"
            ),
            FsProtectOperation::SharedMapUnfollowed => format!(
                "to map a file (inode {target_dev}:{target_ino}) shared and writable when the \
                 freeze could not follow the mapping to its end (its table full) — refused: \
                 unfollowed, one made before a trusted-installer window could store into the \
                 frozen system code"
            ),
            // Lot 2.8g's second re-check (P1-B): a member's move of a file
            // into the frozen code, refused as an impairment.
            // Its third re-check (N2): the operation refused, by the
            // record's word, and the file by its device and inode.
            FsProtectOperation::FreezeMove => freeze_move_text(*target_dev, *target_ino),
            // Lot 2.3: the ancestors of the agent's paths, the block devices
            // under its files.
            FsProtectOperation::AncestorRename => format!(
                "to rename or exchange an ancestor directory of the agent's paths (inode \
                 {target_dev}:{target_ino}) outside the agent's family and a trusted-installer \
                 window's lift — moved, the paths its binaries, units and keys are found by \
                 would lead to another tree"
            ),
            // Lot 2.3a (the review of #647): refused only under the
            // kernel-read option's block-device class; recorded otherwise.
            FsProtectOperation::BdevWrite => format!(
                "to open for writing a block device that backs the agent's files, or its disk's \
                 SCSI generic node (device node inode {target_dev}:{target_ino}), under {BDEV_OPTION} \
                 — its blocks written under the filesystem, past every inode hook"
            ),
            FsProtectOperation::BdevPassthrough => format!(
                "to send {} to {}, under {BDEV_OPTION} — the device's own command writes any \
                 block, past the open's mode and every inode hook",
                passthrough_command_text(*target_ino),
                passthrough_device_text(*target_dev)
            ),
            FsProtectOperation::BdevWriteNoted => {
                let reasoning = format!(
                    "`{comm}` (pid {pid}) opened for writing a block device that backs the \
                     agent's files, or its disk's SCSI generic node (device node inode \
                     {target_dev}:{target_ino}): let through and recorded, not refused — the \
                     kernel refuses it only under {BDEV_OPTION}. Its blocks can be written under \
                     the filesystem, past every inode hook, the agent's binaries, units and keys \
                     among them. grub-install, LVM, cryptsetup, tune2fs and resize2fs open a \
                     mounted disk this way: check that the operator meant it."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::High,
                    &reasoning,
                ));
            }
            FsProtectOperation::BdevPassthroughNoted => {
                let reasoning = format!(
                    "`{comm}` (pid {pid}) sent {} to {}: let through and recorded, not refused — \
                     the kernel refuses it only under {BDEV_OPTION}. The device's own command \
                     writes any block, past the open's mode and every inode hook, the agent's \
                     binaries, units and keys among them. A disk tool (smartctl, sg3_utils, \
                     nvme-cli) sends such commands too: check that the operator meant it.",
                    passthrough_command_text(*target_ino),
                    passthrough_device_text(*target_dev)
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::High,
                    &reasoning,
                ));
            }
            FsProtectOperation::BdevRead => format!(
                "to open for reading a block device that backs the agent's files (device node \
                 inode {target_dev}:{target_ino}) under the kernel-read option — the agent's \
                 signing key read from the raw blocks, past the key's own read deny"
            ),
            // Lot 2.3a (lot 330 a): not refused — a fatal signal let through.
            FsProtectOperation::FatalSignal => {
                let reasoning = format!(
                    "`{comm}` (pid {pid}) sent signal {target_dev}, whose default action ends or \
                     stops a process, to protected pid {target_ino}; let through (not refused): \
                     PID 1 under the trusted-installer window's stop grant or as \
                     systemd-shutdown, the agent's own family, or the process itself. Recorded \
                     so that every end or stop of a protected process has its record."
                );
                return Some(build_verdict(
                    self,
                    event,
                    ResponseAction::Log,
                    Severity::Low,
                    &reasoning,
                ));
            }
            // Lot 2.3a: the tree window's boundary, both ways.
            FsProtectOperation::FdReceive => format!(
                "to receive, while a trusted-installer window's tree is open, {} from across \
                 the tree's boundary (SCM_RIGHTS, pidfd_getfd, binder) — the kernel does not \
                 say who sent it, so the boundary is closed both ways",
                if *target_dev == 0 && *target_ino == 0 {
                    "a descriptor of an io_uring ring".to_string()
                } else {
                    format!("a descriptor of protected inode {target_dev}:{target_ino}")
                }
            ),
            other => format!("{other} on protected inode {target_dev}:{target_ino}"),
        };
        let reasoning = format!(
            "`{comm}` attempted {what}; the kernel refused it. An attempt on the sensor itself is \
             the clearest intent signal there is."
        );
        Some(build_verdict(
            self,
            event,
            ResponseAction::Log,
            Severity::High,
            &reasoning,
        ))
    }
}

/// Lot 2.3a (the review of #647): the option under which the kernel refuses
/// a block device's raw write or command, named as the operator writes it.
const BDEV_OPTION: &str =
    "the kernel-read option's block-device class (`kernel-read-refuse block-device` or `all`)";

/// Lot 2.3a (the review of #647): a passthrough record's command
/// (`target_ino`), in hex with its name.
fn passthrough_command_text(cmd: u64) -> String {
    use common::window_tree::{NVME_IOCTL_TYPE, SCSI_IOCTL_SEND_COMMAND, SG_IO};
    let name = match u32::try_from(cmd) {
        Ok(SG_IO) => "SG_IO",
        Ok(SCSI_IOCTL_SEND_COMMAND) => "SCSI_IOCTL_SEND_COMMAND",
        Ok(c) if (c >> 8) & 0xff == NVME_IOCTL_TYPE => "an NVMe command ioctl",
        _ => "a passthrough ioctl",
    };
    format!("passthrough command {cmd:#x} ({name})")
}

/// Lot 2.3a (the review of #647): a passthrough record's device
/// (`target_dev`, the kernel's `MKDEV`: major << 20 | minor), as
/// major:minor.
fn passthrough_device_text(dev: u64) -> String {
    format!(
        "device {}:{} (a block device that backs the agent's files, or one of its disk's \
         passthrough nodes: sg, bsg, NVMe generic or controller)",
        dev >> 20,
        dev & 0xf_ffff
    )
}

/// Lot 2.3a — NN-L-AT-002: every record of the trusted-installer window's
/// own ring (`Event::WindowRecord`) becomes a signed detection, its
/// severity by its context class (`docs/design/ANTITAMPER_TRUST_MODEL.md`,
/// "Trusted-installer window per process tree", section 7): an outsider
/// refused while the window is open, a member the window keeps a refusal
/// for, a member that left the tree — High, never lower
/// ([`window_record_severity`]); the window's close by the kernel and its
/// other lifecycle records — Low. Log only: what the record names already
/// happened in the kernel (the refusal, the member's lift gone, the window
/// closed). An outsider's refusal is also its own denial record, signed by
/// NN-L-AT-001 with the caller's name and weighed by the posture; this one
/// is the window's account of it, never coalesced.
///
/// Not in the engine's rule list, as NN-L-AT-001: `process_event` calls it
/// in the `WindowRecord` arm.
pub struct NnLAt002TreeWindowRecord;

impl Rule for NnLAt002TreeWindowRecord {
    fn id(&self) -> &'static str {
        "NN-L-AT-002_TreeWindowRecord"
    }
    fn name(&self) -> &'static str {
        "Trusted-installer window record: outsider refused, member evicted, window closed"
    }
    fn category(&self) -> &'static str {
        "anti_tamper"
    }
    fn attack(&self) -> &'static [AttackRef] {
        const ATTACK: &[AttackRef] = &[
            // an outsider's attempt on the agent or the installer's tree
            AttackRef::new(Tactic::DefenseImpairment, "T1685"),
            // a member traced, its lift taken away
            AttackRef::new(Tactic::Stealth, "T1055.008"),
            // a member executed with a loader variable in its environment
            AttackRef::new(Tactic::Stealth, "T1574.006"),
        ];
        ATTACK
    }
    fn evaluate(&self, event: &Event) -> Option<Verdict> {
        let Event::WindowRecord {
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
            frozen_place,
            window_root,
            ..
        } = event
        else {
            return None;
        };
        let who = format!("process {tgid} (start {start_ticks})");
        // Lot 2.8h: an outsider's read-mode access of a process the agent
        // protects, Low as the same read outside a window; the review of
        // #687: only an outsider's record of the class this build knows (a
        // class it does not know is never below what it may be), and its
        // target named as the record knows it — the agent's family or a
        // member of the window's tree, which one the record does not tell
        let read_low = *kind == WindowRecordKind::OutsiderRefused
            && *class == WindowClass::Outsider
            && read_mode_access(*operation);
        let what = match kind {
            WindowRecordKind::OutsiderRefused if read_low => format!(
                "{who}, outside the tree of the open trusted-installer window (generation \
                 {generation}), was refused {} of process {detail} by the anti-tamper hook: a \
                 read-mode access (its /proc/<pid>/ links and views: exe, cwd, root, fd/, \
                 ns/*, environ, maps). Process {detail} is one the agent protects — the \
                 agent's own (the agent, its watchdog, a process that runs their binary) or a \
                 member of the window's tree, the installer's; this record does not tell \
                 which. Low, as the same read of the agent's process outside a window: no \
                 window lifts that read for its own tree, and a member's read is refused only \
                 while its window is open, where process monitors meet it (`ps`, `top`, \
                 `lsof`, `fuser` read every process). An attach-mode access of either, a \
                 signal and every other refusal of an outsider stay High. The kernel's \
                 outcome is not observed here (from 6.16 it lets a caller with CAP_PERFMON or \
                 CAP_SYS_ADMIN through some read-mode checks the hook refused); \
                 NN-L-AT-001's record of the refusal names its caller, and whether the open \
                 of a memory view of the agent's process was refused.",
                operation.map_or_else(|| "an operation".to_string(), |op| format!("`{op}`"))
            ),
            // Lot 2.8g (the review of #688, D): a change of a file — the
            // freeze of the system code above all — named: the frozen place
            // and the window's root, as the window's pump found them
            WindowRecordKind::OutsiderRefused
                if operation.is_some_and(|op| op.changes_a_file()) =>
            {
                outsider_file_text(
                    &who,
                    *generation,
                    operation.map_or("an operation", |op| op.as_str()),
                    (*target_dev, *detail),
                    frozen_place.as_deref(),
                    window_root.as_ref(),
                )
            }
            // Its third re-check (N2): a member's move into the frozen code
            // refused, by the place it was put
            WindowRecordKind::MemberRefused => member_refused_text(
                &who,
                *generation,
                operation.map_or("an operation", |op| op.as_str()),
                (*target_dev, *detail),
                frozen_place.as_deref(),
                window_root.as_ref(),
            ),
            WindowRecordKind::OutsiderRefused => format!(
                "{who}, outside the tree of the open trusted-installer window (generation \
                 {generation}), was refused {} (target {detail}: an inode number, or a \
                 process's tgid) — what the window lifts for its tree stays refused for every \
                 other process. The refusal is signed by NN-L-AT-001 too, with its caller's name.",
                operation.map_or_else(|| "an operation".to_string(), |op| format!("`{op}`"))
            ),
            WindowRecordKind::Eviction if *detail & 0xff == common::window_tree::EVICT_FULL => {
                format!(
                    "{who}, a child of a member of the trusted-installer window's tree \
                     (generation {generation}), was left outside the tree: the members' map is \
                     full (fail closed: the window lifts nothing for it, and the installer may \
                     fail where it needs it)."
                )
            }
            WindowRecordKind::Eviction => format!(
                "{who} left the tree of the trusted-installer window (generation {generation}): \
                 {}. The window lifts nothing for it any more, nor for what it forks from now \
                 on: what it does is refused as any other process's.",
                eviction_words(*detail)
            ),
            WindowRecordKind::Close => format!(
                "The kernel closed the trusted-installer window (generation {generation}): {}. \
                 Nothing is lifted for its tree from now on.",
                match *detail {
                    common::window_tree::CLOSE_ROOT_EXIT => format!("its root, {who}, exited"),
                    common::window_tree::CLOSE_ROOT_EVICTED => {
                        format!("its root, {who}, left the tree")
                    }
                    d => format!("cause {d}, {who}"),
                }
            ),
            other => format!(
                "Trusted-installer window record `{other}` of {who} (generation {generation}, \
                 detail {detail})."
            ),
        };
        let reasoning = format!(
            "{what} Context: {class}. Window ring record {seq} of CPU {cpu} (a gap in a CPU's \
             numbers is a record the ring could not take)."
        );
        Some(build_verdict(
            self,
            event,
            ResponseAction::Log,
            if read_low {
                Severity::Low
            } else {
                window_record_severity(*kind, *class)
            },
            &reasoning,
        ))
    }
}

/// Lot 2.8g's third re-check (N2): what a member's refused move into the
/// frozen code (`FS_OP_FREEZE_MOVE`) was — its operation and the moved
/// file's device (the record's word, `window_tree::freeze_move_parts`) and
/// inode — and what to do; the window's own record of it (NN-L-AT-002)
/// names the frozen place the file was put.
fn freeze_move_text(word: u64, ino: u64) -> String {
    let (dev, op) = common::window_tree::freeze_move_parts(word);
    let what = match op {
        common::wire::FS_OP_RENAME => "to rename a file",
        common::wire::FS_OP_LINK => "to give a file a new name (a hard link)",
        common::wire::FS_OP_SETATTR => {
            "to change the mode or the owner of a file in a way that makes it code (an execute \
             bit, root as its owner)"
        }
        _ => "to rename, link or make code a file (this record's build does not say which)",
    };
    format!(
        "{what} (inode {ino} on device {}:{}), as a member of an open trusted-installer \
         window's tree, onto the frozen system code while the file is mapped shared and \
         writable (a store through that mapping would change the code past every check), or \
         with no room left to mark it frozen by its inode — refused as an impairment: the member \
         is signed, not the mapping's holder. The window's record of the same refusal \
         (NN-L-AT-002) names the frozen place; the package manager's own error names the file \
         (`find <its mount> -xdev -inum {ino}` finds it too). Find the process that maps it \
         shared and writable, end that, and run the package operation again",
        dev >> 20,
        dev & 0xf_ffff
    )
}

/// Lot 2.8g (the review of #688, D): an outsider's refused change of a
/// file in the window's ring ([`FsProtectOperation::changes_a_file`]),
/// named for the one whose change it was — configuration management
/// (Ansible, Puppet, Salt) editing `/etc/login.defs`, `/etc/pam.d/su` or
/// `/etc/profile.d` while someone's `unattended-upgrades` or
/// `dnf-automatic` window is open: the frozen place (`place`, the pump's:
/// the object itself, the frozen directory the kernel's walk met above it,
/// or the directory that holds a frozen name), else the object's device
/// (the kernel's `MKDEV`, major:minor) and inode with what it may be; the
/// window, by its generation and its root (`root`, the pump's); where the
/// guide says what to do.
fn outsider_file_text(
    who: &str,
    generation: u64,
    op: &str,
    (dev, ino): (u32, u64),
    place: Option<&str>,
    root: Option<&WindowRoot>,
) -> String {
    let device = format!("device {}:{}", dev >> 20, dev & 0xf_ffff);
    let window = match root {
        Some(r) => format!("generation {generation}; its root: {}", window_root_text(r)),
        None => format!("generation {generation}; its root not read"),
    };
    let object = match place {
        Some(p) => format!(
            "of the frozen system code at {p} (target {ino} on {device}: the frozen object \
             itself, the frozen directory above the object changed, the directory that holds \
             a frozen name, or a package manager's temporary of a frozen name, which it renames \
             into place as it is) — frozen against every process outside the window's tree while \
             the window is open"
        ),
        None => format!(
            "(target {ino} on {device}: an inode the agent did not find among the frozen \
             places — an object below a frozen directory or a system prefix, one put at a frozen \
             name inside the window, or a file the agent protects outside any window too)"
        ),
    };
    format!(
        "{who}, outside the tree of the open trusted-installer window ({window}), was refused \
         `{op}` {object}. What the window lifts for its tree stays refused for every other \
         process. The refusal is signed by NN-L-AT-001 too, with its caller's name. Run \
         configuration management (Ansible, Puppet, Salt) outside package windows, or inside \
         one (`nn-admin window-run`): NN_ADMIN.md, \"The window per process tree\"."
    )
}

/// Lot 2.8g's third re-check (N2): a member's move of a file into the
/// frozen code refused (`member_refused`: the file mapped shared and
/// writable by some process, or no room to mark it), named for the
/// operator — its operation, the frozen place the file was put (`place`,
/// the pump's: the object there, or the directory that holds it), else
/// the place's device and inode; the window and its root.
fn member_refused_text(
    who: &str,
    generation: u64,
    op: &str,
    (dev, ino): (u32, u64),
    place: Option<&str>,
    root: Option<&WindowRoot>,
) -> String {
    let device = format!("device {}:{}", dev >> 20, dev & 0xf_ffff);
    let window = match root {
        Some(r) => format!("generation {generation}; its root: {}", window_root_text(r)),
        None => format!("generation {generation}; its root not read"),
    };
    let at = match place {
        Some(p) => format!("at {p} (target {ino} on {device}: the object there, or its directory)"),
        None => format!(
            "(the place: target {ino} on {device}, the object there or its directory, not found \
             among the frozen places — below a frozen directory or a system prefix)"
        ),
    };
    format!(
        "{who}, a member of the open trusted-installer window's tree ({window}), was refused \
         `{op}` of a file into the frozen system code {at}: the file is mapped shared and \
         writable by some process (a store through that mapping would change the code past \
         every check), or could not be marked frozen by its inode — refused as an impairment. \
         NN-L-AT-001's record of it (deny=freeze_move) names the file's inode and device; find \
         the process that maps the file shared and writable, end that, and run the package \
         operation again."
    )
}

/// Lot 2.8g (the review of #688, D): a window's root as an outsider's
/// refusal names it — its tgid, its name when the pump read it, its start.
fn window_root_text(r: &WindowRoot) -> String {
    match &r.comm {
        Some(comm) => format!("process {} `{comm}` (start {})", r.tgid, r.start_ticks),
        None => format!(
            "process {} (start {}; its name not read: gone, or another process on its tgid)",
            r.tgid, r.start_ticks
        ),
    }
}

/// Lot 2.8h: whether `operation` is a read-mode access (`ptrace_read`: a
/// process's `/proc/<pid>/` links and memory views, `exe`, `ns/*`), which
/// NN-L-AT-002 signs Low in an outsider's record of the window's ring, as
/// NN-L-AT-001 signs every one. The record's target is a process the agent
/// protects, and the record does not tell which:
/// - the agent's own (the agent, the watchdog, a process that runs their
///   binary): no window lifts that read for its own tree either, so the
///   refusal inside a window is the one outside it;
/// - a member of the window's tree (the review of #687, decided): its read
///   is refused only while the window is open (D7), and process monitors
///   (`ps`, `top`, `lsof`, `fuser`) read every process, the installer's
///   too — a High there was a benign tool's every time.
///
/// Any other operation — an attach-mode `ptrace` of either, a signal, any
/// other refusal of an outsider — keeps its High ([`window_record_severity`]).
pub fn read_mode_access(operation: Option<FsProtectOperation>) -> bool {
    matches!(operation, Some(FsProtectOperation::PtraceRead))
}

/// Lot 2.3a: a window record's severity (the design's section 7). A class
/// the window never softens (an outsider's refusal, a kept refusal, an
/// eviction: `wire::window_class_never_softened`) is High; so is an
/// outsider's refusal or an eviction whatever its class says, and a kind
/// or a class this build does not know (never below what it may be). The
/// window's close and its other lifecycle records (the in-tree, PID-1-lease
/// and no-window classes) are Low. Lot 2.8h: the rule signs an outsider's
/// read-mode access ([`read_mode_access`], of the outsider's class) Low
/// before it asks.
pub fn window_record_severity(kind: WindowRecordKind, class: WindowClass) -> Severity {
    let never_softened = class.never_softened()
        || matches!(
            kind,
            WindowRecordKind::OutsiderRefused
                | WindowRecordKind::MemberRefused
                | WindowRecordKind::Eviction
                | WindowRecordKind::Unknown(_)
        )
        || matches!(class, WindowClass::Unknown(_));
    if never_softened {
        Severity::High
    } else {
        Severity::Low
    }
}

/// Lot 2.3a: why a member left the tree — the eviction record's `detail`:
/// its low byte the reason (`common::window_tree::EVICT_*`), its second
/// byte the file's verdict for an exec or a mapping.
fn eviction_words(detail: u64) -> String {
    use common::window_tree::{
        EVICT_ENV, EVICT_EXEC, EVICT_MAP, EVICT_NAMESPACE, EVICT_SECCOMP, EVICT_TRACED,
        EVICT_UNREAD,
    };
    let code = ((detail >> 8) & 0xff) as u32;
    match detail & 0xff {
        EVICT_TRACED => "it is traced (ptrace), by an outsider's tracer or a member's".to_string(),
        EVICT_SECCOMP => "it runs under a seccomp filter, which can change what its calls do \
                          (a user-notify supervisor in particular)"
            .to_string(),
        EVICT_NAMESPACE => "it is outside the initial user or pid namespace".to_string(),
        EVICT_UNREAD => "a field of the per-lift test could not be read on this kernel (no lift: \
                         a missing field is a missing hook)"
            .to_string(),
        EVICT_EXEC => format!(
            "it executed a file that fails the exec rule: {}",
            exec_code_words(code)
        ),
        EVICT_MAP => format!(
            "it mapped executable code that fails the rule: {}",
            exec_code_words(code)
        ),
        EVICT_ENV => "it executed with a loader or interpreter variable in its environment \
                      (LD_PRELOAD and the like), or one the bounded read could not judge"
            .to_string(),
        r => format!("reason {r} (file verdict {code})"),
    }
}

/// Lot 2.3a: an exec or mapping verdict (`common::exec_marks::CODE_*`,
/// `common::window_tree::CODE_UNSAFE_DIR`) in words.
fn exec_code_words(code: u32) -> String {
    use common::exec_marks::{
        CODE_ANONYMOUS, CODE_FOREIGN_SB, CODE_IDMAPPED, CODE_MAIN_UNMARKED, CODE_NO_NAME,
        CODE_NOT_REGULAR, CODE_NOT_ROOT, CODE_REMOTE_FS, CODE_WRITABLE,
    };
    match code {
        CODE_ANONYMOUS => "anonymous memory".to_string(),
        CODE_MAIN_UNMARKED => "a main image without the role mark".to_string(),
        CODE_NOT_REGULAR => "not a regular file".to_string(),
        CODE_NOT_ROOT => "a file not owned by root of the initial user namespace".to_string(),
        CODE_WRITABLE => "a file writable by its group or by others".to_string(),
        CODE_NO_NAME => {
            "a file with no name (a memfd, an O_TMPFILE, a file deleted before its use)".to_string()
        }
        CODE_REMOTE_FS => "a file on FUSE or a network filesystem".to_string(),
        CODE_FOREIGN_SB => "a file on a filesystem of another user namespace".to_string(),
        CODE_IDMAPPED => "a file reached through an idmapped mount".to_string(),
        common::window_tree::CODE_UNSAFE_DIR => {
            "a file in a directory writable by others or sticky (/tmp, /var/tmp, /dev/shm), or \
             one whose directory could not be read"
                .to_string()
        }
        c => format!("verdict {c}"),
    }
}

/// Lot 357: a mount guard record's words — the operation, why it is
/// refused, the view and the mounts covered, the target by device and
/// inode (`common::mount_guard::record_of`).
fn mount_text(target_dev: u64, target_ino: u64) -> String {
    use common::mount_guard::{op_name, reach_name, reach_of, record_of, view_name, why_name};
    let (dev, op, why, view, stack) = record_of(target_dev);
    let reach = reach_name(reach_of(target_dev));
    let view = match view_name(view) {
        "" => String::new(),
        v => format!(", in {v}"),
    };
    let stacked = match stack {
        0 => String::new(),
        1 => ", stacked over one mount".to_string(),
        n => format!(", stacked over {n} mounts"),
    };
    format!(
        "a {} ({reach}) — {}{view}{stacked} (target inode {dev}:{target_ino}); such a mount \
         would hide or stall what the agent reads by path",
        op_name(op),
        why_name(why)
    )
}

/// The review of #565 (F2): one kernel-state round's findings past its
/// quota of named records per kind, counted
/// (`common::wire::SoleTraceSummary`). High when any of them is an object
/// the `bpf` hook never saw, a held program outliving its window, a root
/// `cgroup/sysctl` program, a taint or a confinement; Medium when all are
/// the start's baseline (a host with thousands of BPF programs — Cilium,
/// Calico — meets it at the agent's start).
fn sole_trace_summary_verdict(
    rule: &NnLAt001AntiTamperDenial,
    event: &Event,
    target_dev: u64,
    target_ino: u64,
) -> Verdict {
    let s = common::wire::SoleTraceSummary::of(target_dev, target_ino);
    let mut kinds = Vec::new();
    for (n, what) in [
        (
            u64::from(s.unseen),
            "BPF objects the `bpf` hook never saw load (bpf_unseen)",
        ),
        (
            u64::from(s.baseline),
            "BPF objects present at the agent's start (bpf_baseline)",
        ),
        (
            u64::from(s.root_prog),
            "programs on the root cgroup's cgroup/sysctl slot (sysctl_root_prog)",
        ),
        (u64::from(s.taint), "taint findings (kernel_taint)"),
        (u64::from(s.cpus), "CPU confinements (cpu_confined)"),
    ] {
        if n > 0 {
            kinds.push(format!("{n} {what}"));
        }
    }
    // the re-check of #565 (R2): the record names each kind's
    // highest-ranked, first and last held back
    let named = match event {
        Event::FsProtectDenial { comm, .. } if !comm.is_empty() && comm != "kernel" => {
            format!(" Held back: {comm}.")
        }
        _ => String::new(),
    };
    let reasoning = format!(
        "The kernel-state round found more than {} of one kind this round: {} more were not \
         signed one by one ({} in all, {} of them carried from an earlier round; each kind's \
         first {} were, the most dangerous first — a held program, an fmod_ret, a link whose \
         program is hidden, then the types run in the kernel or on the host's traffic, socket \
         filters and cgroup_skb last).{named} Each is carried into the next round until it is \
         signed by name, listed in /run/northnarrow/bpf-foreign (state `suppressed`) and \
         counted in `nn-admin status`. A host with many BPF programs meets it at the agent's \
         start; appearing later, it is a flood of objects made to bury one — check `bpftool \
         prog` and `bpftool link`.",
        s.quota,
        kinds.join(", "),
        s.total(),
        s.carried,
        s.quota,
    );
    let severity = if s.total() == u64::from(s.baseline) {
        Severity::Medium
    } else {
        Severity::High
    };
    build_verdict(rule, event, ResponseAction::Log, severity, &reasoning)
}

/// Lot 349 (pre-alpha R001): the agent runs on fewer CPUs than it should —
/// High, not a refusal (nothing was asked of a hook: a sibling partition
/// takes the CPUs of every cgroup of its parent). `target_dev` the cause and
/// the counts (`common::wire::cpu_confined_of`), `target_ino` the mask of
/// the CPUs left below 64, `comm` what the cause names.
fn cpu_confined_verdict(
    rule: &NnLAt001AntiTamperDenial,
    event: &Event,
    comm: &str,
    target_dev: u64,
    target_ino: u64,
) -> Verdict {
    use common::wire::{
        CPU_CAUSE_AFFINITY, CPU_CAUSE_CGROUP_CPUSET, CPU_CAUSE_CGROUP_MOVE, CPU_CAUSE_PARTITION,
        CPU_CAUSE_UNJUDGED, cpu_confined_of,
    };
    let (cause, left, expected, threads) = cpu_confined_of(target_dev);
    let cpus: Vec<String> = (0..64u32)
        .filter(|c| target_ino & (1u64 << c) != 0)
        .map(|c| c.to_string())
        .collect();
    let cpus = if cpus.is_empty() {
        "none below 64".to_string()
    } else {
        cpus.join(",")
    };
    // the review of #558 (F2, F3): the watch could not judge for
    // `threads` rounds in a row — what the agent may run on is unknown
    if cause == CPU_CAUSE_UNJUDGED {
        let reasoning = format!(
            "The agent's own CPU watch could not judge the CPUs it may run on for {threads} \
             rounds in a row (`{comm}`): a mount crossed in the cgroup tree (a file bound over a \
             cpuset file, a directory over a cgroup), no online CPU read, or online CPUs moving \
             at every round. Its threads may run on {left} CPUs (CPUs {cpus}{}) of the {expected} \
             it read online. A partition taking its CPUs would not be told; `nn-admin status` \
             shows it (degradation `own_cpus`) until a round judges again.",
            if left > 64 { ", those below 64" } else { "" }
        );
        return build_verdict(rule, event, ResponseAction::Log, Severity::High, &reasoning);
    }
    let why = match cause {
        CPU_CAUSE_PARTITION => format!(
            "a cgroup in cpuset.cpus.partition root or isolated (`{comm}`) took them from every \
             other cgroup of its parent — the agent's among them; no hook is asked"
        ),
        CPU_CAUSE_CGROUP_CPUSET => format!(
            "its own cgroup's cpuset.cpus was narrowed (`{comm}`; its floor is its parent's CPUs)"
        ),
        CPU_CAUSE_AFFINITY => format!(
            "the CPU affinity of {threads} of its threads was narrowed (`{comm}` among them)"
        ),
        CPU_CAUSE_CGROUP_MOVE => format!("it was moved to another cgroup (`{comm}`)"),
        _ => format!("cause {cause} (`{comm}`)"),
    };
    let reasoning = format!(
        "The agent may run on {left} of the {expected} CPUs it should (CPUs {cpus}{}): {why}. \
         Confined to one busy CPU its sensors' rings overflow and its responses come late. Not \
         refused — the agent's own CPU watch, read every 5 s; `nn-admin status` shows it \
         (degradation `own_cpus`) while it holds.",
        if left > 64 { ", those below 64" } else { "" }
    );
    build_verdict(rule, event, ResponseAction::Log, Severity::High, &reasoning)
}

/// Lot 345 (the re-check of #550, N2 and point 1 (ii)): the reason of a
/// load the content refused (`target_dev` a `bpf_prog_class::CONTENT_*`
/// code, `target_ino` the program type — 0 when the verifier's lockdown
/// question refused it, before the type is known).
/// Lot 349 (the review of #558, F1): a held program as a record names it —
/// its type and what its content does (`common::wire::bpf_held_of`).
fn held_program_text(target_dev: u64) -> String {
    use common::bpf_prog_class::{
        ContentRefusal, call_target_name, content_refusal, prog_type_name,
    };
    let (_, why, ty) = common::wire::bpf_held_of(target_dev);
    let program = if ty != 0 {
        format!("a `{}` BPF program", prog_type_name(ty))
    } else {
        "a BPF program".to_string()
    };
    match content_refusal(u64::from(why)) {
        Some(ContentRefusal::Call(n)) => format!(
            "{program} that calls {} (it kills the agent past its task_kill hook, rewrites a \
             process's memory or overrides a kernel function's return)",
            call_target_name(n)
        ),
        _ => format!(
            "{program} whose instructions the judge could not read whole (refused outside a \
             window as if it called a helper that kills or blinds the agent)"
        ),
    }
}

/// Lot 349 (the review of #558, F1): a refused use of a held program, or a
/// window's load that the held set had no room for.
fn held_use_text(target_dev: u64, target_ino: u64) -> String {
    let (how, _, _) = common::wire::bpf_held_of(target_dev);
    let program = held_program_text(target_dev);
    // the re-check of #558 (N1): a tail call's slot whose value the hook
    // could not read — refused, the prog array named (no program known)
    if how == common::wire::BPF_HELD_SLOT_UNREAD {
        return format!(
            "to put a program in a tail call's slot (a BPF_MAP_UPDATE_ELEM of prog array map id \
             {target_ino}) with a value the agent's bpf hook could read through neither the user \
             nor the kernel path (a page not resident, an address that is no value) — refused, \
             fail closed: the slot could take a program held at a trusted-installer window's \
             load, which a clean program's tail call would run with no hook at all"
        );
    }
    if how == common::wire::BPF_HELD_FULL {
        return format!(
            "to load, inside a trusted-installer window, {program} (program id {target_ino}) \
             while the agent's held set is full — refused (fail closed: a load the agent cannot \
             hold could be run after the window unrefused)"
        );
    }
    let using = match how {
        common::wire::BPF_HELD_SET_BPF => {
            "attach it to a perf event (ioctl PERF_EVENT_IOC_SET_BPF: a kprobe, a tracepoint)"
                .to_string()
        }
        c => format!(
            "{} it",
            match c {
                common::bpf_cmd::BPF_PROG_TEST_RUN => "run (BPF_PROG_RUN)",
                common::bpf_cmd::BPF_PROG_ATTACH => "attach (BPF_PROG_ATTACH)",
                common::bpf_cmd::BPF_RAW_TRACEPOINT_OPEN => "attach (BPF_RAW_TRACEPOINT_OPEN)",
                common::bpf_cmd::BPF_LINK_CREATE => "attach (BPF_LINK_CREATE)",
                common::bpf_cmd::BPF_LINK_UPDATE => "swap a link onto (BPF_LINK_UPDATE)",
                common::bpf_cmd::BPF_MAP_UPDATE_ELEM => {
                    "put in a tail call's slot (a prog array's BPF_MAP_UPDATE_ELEM)"
                }
                _ => "use",
            }
        ),
    };
    format!(
        "to {using}: {program}, program id {target_ino}, loaded inside a trusted-installer \
         window and held since — refused outside a window to every caller outside the agent's \
         family, through any descriptor (the loader's own, one passed or taken with pidfd_getfd)"
    )
}

fn content_refusal_text(target_dev: u64, target_ino: u64) -> String {
    use common::bpf_prog_class::{
        ContentRefusal, call_target_name, content_refusal, prog_type_name,
    };
    let program = match u32::try_from(target_ino) {
        Ok(t) if t != 0 => format!("a `{}` BPF program", prog_type_name(t)),
        _ => "a BPF program".to_string(),
    };
    let what = match content_refusal(target_dev) {
        Some(ContentRefusal::FmodRet) => {
            "attached as fmod_ret (BPF_MODIFY_RETURN): it overrides the \
             return of the function it is attached to, any security_* hook's (security_file_open \
             failing for the agent blinds it)"
                .to_string()
        }
        Some(ContentRefusal::Call(n)) => format!(
            "that calls {}: it kills the agent past its task_kill hook, rewrites a process's \
             memory or overrides a kernel function's return",
            call_target_name(n)
        ),
        _ => "whose instructions could not be read whole (longer than the judge reads, or a \
             failed read): refused as if it called a helper that kills or blinds the agent"
            .to_string(),
    };
    format!(
        "to load {program} {what} (or to take a handle on one) — refused to every loader outside \
         the agent's family and a trusted-installer window, even one the signed per-rule policy's \
         `bpf-loader-allow` names"
    )
}

/// Lot 340: a known system program's feature probe
/// ([`common::bpf_prog_class::KNOWN_SYSTEM_PROBES`]) — refused by the `bpf`
/// hook as every load of its type outside a window, recorded Low with the
/// proof the agent read at the record: the loader runs the packaged file
/// (its device and inode).
fn known_probe_verdict(
    rule: &NnLAt001AntiTamperDenial,
    event: &Event,
    pid: u32,
    comm: &str,
    target_dev: u64,
    prog_type: u64,
) -> Verdict {
    use common::bpf_prog_class::{KNOWN_SYSTEM_PROBES, known_probe_of, prog_type_name};
    let k = KNOWN_SYSTEM_PROBES[known_probe_of(target_dev, prog_type).unwrap_or(0)];
    let reasoning = format!(
        "A known system program's BPF load, refused: `{comm}` (pid {pid}) loaded a `{}` \
         BPF program (program type {prog_type}), a type the agent's bpf hook refuses outside a \
         trusted-installer window — {}. The loader proven: it runs the packaged {} (its device \
         and inode, read by the agent at the record). A probe learns whether the kernel \
         supports the type and attaches nothing; the refusal stands, recorded Low, and \
         raises no posture (never a corroborating signal).",
        prog_type_name(u32::try_from(prog_type).unwrap_or(u32::MAX)),
        k.what,
        k.loader
    );
    build_verdict(rule, event, ResponseAction::Log, Severity::Low, &reasoning)
}

/// Lot 386: a refused attach to the root cgroup's `cgroup/sysctl` slot that
/// the bus proved a known root program's packaged loader re-attaching that
/// same program (`root_reattach_known_of`) — Low, refused by the coexistence
/// policy, with the proof and what the refusal costs; raises no posture.
fn known_reattach_verdict(
    rule: &NnLAt001AntiTamperDenial,
    event: &Event,
    pid: u32,
    comm: &str,
    tag: u64,
    target_ino: u64,
) -> Verdict {
    use common::bpf_prog_class::{KNOWN_SYSTEM_PROGRAMS, root_reattach_known_of, tag_hex};
    let entry = root_reattach_known_of(target_ino).unwrap_or(0);
    let k = KNOWN_SYSTEM_PROGRAMS[entry];
    let reasoning = format!(
        "Refused by the coexistence policy: {}. `{comm}` (pid {pid}) attempted to attach `{}` \
         (tag {}), {}, to the root cgroup's cgroup/sysctl slot — the program its packaged \
         loader attached before the agent started (the same tag). The attacher proven: it runs \
         the packaged {} (its device and inode, as it executed it), as `{}`, forked by PID 1, \
         in its own unit's cgroup ({}). The refusal stands — a cgroup/sysctl program after the \
         agent's sysctl judge could rewrite what it judged; recorded Low, and raises no posture \
         (lot 386). The same attach by any other process, or of any other program, stays High.",
        k.reattach,
        k.name,
        tag_hex(tag),
        k.what,
        k.loader,
        k.user,
        k.unit
    );
    build_verdict(rule, event, ResponseAction::Log, Severity::Low, &reasoning)
}

/// Lot 304: a known system program on the root cgroup's `cgroup/sysctl`
/// slot — Low, with the proof the kernel-state round established (the
/// loader's uid is the record's principal, not repeated here).
fn known_root_program_verdict(
    rule: &NnLAt001AntiTamperDenial,
    event: &Event,
    pid: u32,
    comm: &str,
    target_dev: u64,
    id: u64,
) -> Verdict {
    use common::bpf_prog_class::{KNOWN_SYSTEM_PROGRAMS, root_prog_known_of};
    let (entry, seen, link) = root_prog_known_of(target_dev).unwrap_or((0, false, 0));
    let k = KNOWN_SYSTEM_PROGRAMS[entry];
    let when = if seen {
        "the agent's `bpf` hook saw that process load it, and its attach to the root was \
         let through, as the hook does only inside a trusted-installer window"
    } else {
        "it was loaded before the agent started"
    };
    let reasoning = format!(
        "A known system program on the root cgroup's cgroup/sysctl slot: `{}` (id {id}), {}. \
         The loader proven: pid {pid} (`{comm}`, the record's principal) holds its link to the \
         root cgroup (link id {link}), runs the packaged {} (its device and inode), and was \
         running when the program was loaded; {when}. Not refused; the same program from any \
         other loader is High.",
        k.name, k.what, k.loader
    );
    build_verdict(rule, event, ResponseAction::Log, Severity::Low, &reasoning)
}

/// Lot 290: the severity of a cross-view finding — High for an object the
/// `bpf` hook never saw loading after the start; for one present at the
/// start (the baseline, loaded while the agent was not running), High when
/// it is of a type refused outside a window (kprobe, tracepoint,
/// perf_event, raw_tracepoint, raw_tracepoint_writable, tracing,
/// struct_ops, extension, LSM), Low otherwise (systemd's and the container
/// runtimes' cgroup programs).
pub fn crossview_severity(
    operation: FsProtectOperation,
    is_link: bool,
    early: bool,
    object_type: u32,
) -> Severity {
    match operation {
        FsProtectOperation::BpfBaseline
            if is_link || early || !common::bpf_prog_class::denied_by_default(object_type) =>
        {
            Severity::Low
        }
        _ => Severity::High,
    }
}

/// Lot 304: a cross-view baseline program the kernel-state round proved a
/// known system program (`CROSSVIEW_KNOWN_BIT`; the entry told again here by
/// the record's name, type and attach point) — Low, with the proof. `None`
/// for any other record: an unseen one, a link, one without the bit, one
/// whose traits name no entry.
#[allow(clippy::too_many_arguments)]
fn known_baseline_verdict(
    rule: &NnLAt001AntiTamperDenial,
    event: &Event,
    operation: FsProtectOperation,
    pid: u32,
    comm: &str,
    target_dev: u64,
    target_ino: u64,
) -> Option<Verdict> {
    use common::bpf_prog_class as c;
    if operation != FsProtectOperation::BpfBaseline || target_ino & c::CROSSVIEW_KNOWN_BIT == 0 {
        return None;
    }
    let (is_link, _, t, id) = c::crossview_of(target_ino);
    let (name, attach) = c::object_of_comm(comm);
    let entry = [c::KnownLink::Lsm, c::KnownLink::RootCgroupSysctl]
        .into_iter()
        .find_map(|link| c::known_system_program(name, t, attach, link))
        .filter(|_| !is_link)?;
    let k = c::KNOWN_SYSTEM_PROGRAMS[entry];
    let reasoning = format!(
        "A known system program: BPF program id {id} `{name}` (type `{}`, tag {}, attached at \
         {attach}), {}. The loader proven: pid {pid} (the record's principal) holds its link, runs the \
         packaged {} (its device and inode), and was running when the program was loaded, \
         before the agent started — the cross-view's baseline, signed once. Not refused; the \
         same program from any other loader is signed as before.",
        c::prog_type_name(t),
        c::tag_hex(target_dev),
        k.what,
        k.loader
    );
    Some(build_verdict(
        rule,
        event,
        ResponseAction::Log,
        Severity::Low,
        &reasoning,
    ))
}

/// Lot 290: a cross-view finding's verdict (NN-L-AT-001, not a refusal).
fn crossview_verdict(
    rule: &NnLAt001AntiTamperDenial,
    event: &Event,
    operation: FsProtectOperation,
    comm: &str,
    target_dev: u64,
    target_ino: u64,
) -> Verdict {
    use common::bpf_prog_class as c;
    let (is_link, early, t, id) = c::crossview_of(target_ino);
    let (name, attach) = c::object_of_comm(comm);
    let what = if is_link {
        format!(
            "BPF link id {id} (link type `{}`, {attach})",
            c::link_type_name(t)
        )
    } else {
        format!(
            "BPF program id {id} `{name}` (type `{}`, tag {}, attached at {attach})",
            c::prog_type_name(t),
            c::tag_hex(target_dev)
        )
    };
    let reasoning = if operation == FsProtectOperation::BpfUnseen {
        format!(
            "The {what} is loaded and the agent's `bpf` hook never saw it load since the agent \
             started: it was loaded through a path the hook does not see, or is hidden from it — \
             the shape of a BPF rootkit. Found by the cross-view (the agent's own enumeration of \
             the kernel's programs and links every 5 s); not refused."
        )
    } else if early {
        format!(
            "The {what} was loaded by the kernel itself before user space started (its load \
             time before PID 1's start): the kernel's own program, the cross-view's baseline, \
             signed once. Not refused."
        )
    } else {
        format!(
            "The {what} was loaded while the agent was not running (present at its start): \
             the cross-view's baseline, signed once. Not refused{}.",
            if crossview_severity(operation, is_link, early, t) == Severity::High {
                "; its type is one the agent refuses outside a trusted-installer window"
            } else {
                ""
            }
        )
    };
    build_verdict(
        rule,
        event,
        ResponseAction::Log,
        crossview_severity(operation, is_link, early, t),
        &reasoning,
    )
}

/// Lot 281: the severity of code-injection access to a process an
/// exemption of the per-rule policy covered — at least High; Critical when
/// the injector is not root, or does not come from an administrator's
/// interactive sudo/su session (`interactive_admin`: the lineage's
/// `interactive_admin_status`, `None` while it cannot be told — counted as
/// unusual).
pub fn injection_severity(injector_uid: u32, interactive_admin: Option<bool>) -> Severity {
    if injector_uid != 0 || interactive_admin != Some(true) {
        Severity::Critical
    } else {
        Severity::High
    }
}

/// What a record's access detail (`common::cgroup_join::inject_detail`)
/// was, in words.
fn access_words(detail: u64) -> String {
    use common::cgroup_join::{
        PTRACE_MODE_FSCREDS, SYS_OPEN, SYS_OPENAT, SYS_OPENAT2, inject_detail_parts,
    };
    let (mode, nr) = inject_detail_parts(detail);
    let what = match nr {
        Some(101) => "a debugger's attach (ptrace PTRACE_ATTACH / PTRACE_SEIZE)",
        Some(311) => "process_vm_writev",
        Some(438) => "pidfd_getfd (a descriptor of the process taken)",
        Some(SYS_OPEN | SYS_OPENAT | SYS_OPENAT2) if mode & PTRACE_MODE_FSCREDS != 0 => {
            "a write handle on its /proc/<pid>/mem"
        }
        Some(_) => "an attach-mode access",
        None => "an attach-mode access whose system call was not read",
    };
    match nr {
        Some(n) => format!("{what}; mode {mode:#x}, system call {n}"),
        None => format!("{what}; mode {mode:#x}"),
    }
}

/// Lot 281: NN-L-AT-001's verdict on code-injection access to a process
/// (`FsProtectOperation::ExemptInjection`) — `exemption` the policy's
/// exemption that covered the process (the agent signs the record only
/// then), `interactive_admin` the injector's lineage
/// ([`injection_severity`]). Not refused: the process and what it forks
/// lose every exemption for the rest of their lives.
pub fn exempt_injection(
    event: &Event,
    exemption: &str,
    interactive_admin: Option<bool>,
) -> Option<Verdict> {
    match event {
        Event::FsProtectDenial {
            operation: FsProtectOperation::ExemptInjection,
            ..
        } => Some(injection_verdict(
            &NnLAt001AntiTamperDenial,
            event,
            Cover::Exempt(exemption),
            interactive_admin,
        )),
        _ => None,
    }
}

/// Lot 353 (re-check 4 of #563): NN-L-AT-001's verdict on code-injection
/// access to a process whether an exemption covered which could not be
/// judged — `why` names it and the fact that could not be read
/// (`rule_policy::Covering::Unjudged`: a mount laid below `/proc/<pid>`).
/// Signed as for an exempt process ([`exempt_injection`]), at its severity:
/// on 8c1c5d12 it was a debug line.
pub fn unjudged_injection(
    event: &Event,
    why: &str,
    interactive_admin: Option<bool>,
) -> Option<Verdict> {
    match event {
        Event::FsProtectDenial {
            operation: FsProtectOperation::ExemptInjection,
            ..
        } => Some(injection_verdict(
            &NnLAt001AntiTamperDenial,
            event,
            Cover::Unjudged(why),
            interactive_admin,
        )),
        _ => None,
    }
}

/// What the per-rule policy said of the process an injection reached.
enum Cover<'a> {
    /// Not asked (the rule's own verdict).
    None,
    /// This exemption covered it.
    Exempt(&'a str),
    /// Whether one did could not be judged (`rule: what — why`).
    Unjudged(&'a str),
}

fn injection_verdict(
    rule: &NnLAt001AntiTamperDenial,
    event: &Event,
    cover: Cover<'_>,
    interactive_admin: Option<bool>,
) -> Verdict {
    let (uid, comm, detail, target) = match event {
        Event::FsProtectDenial {
            uid,
            comm,
            target_dev,
            target_ino,
            ..
        } => (*uid, comm.as_str(), *target_dev, *target_ino),
        _ => (0, "", 0, 0),
    };
    let covered = match cover {
        Cover::Exempt(e) => format!("the per-rule policy exempted it ({e}); "),
        Cover::Unjudged(why) => format!(
            "whether the per-rule policy exempted it could not be judged ({why}): signed as for \
             an exempt process; "
        ),
        Cover::None => String::new(),
    };
    // Not the uid's number: the record's principal carries it.
    let who = if uid != 0 {
        "not root".to_string()
    } else {
        match interactive_admin {
            Some(true) => "root, from an administrator's interactive sudo/su session".to_string(),
            Some(false) => {
                "root, not from an administrator's interactive sudo/su session".to_string()
            }
            None => "root, from a lineage that could not be told".to_string(),
        }
    };
    let reasoning = format!(
        "`{comm}` ({who}) gained code-injection access to pid {target} — {}. Not refused;          {covered}that exemption, and every other, no longer holds for that process or for what          it forks, for the rest of their lives: what they do is judged like any other process's.",
        access_words(detail)
    );
    build_verdict(
        rule,
        event,
        ResponseAction::Log,
        injection_severity(uid, interactive_admin),
        &reasoning,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denial(op: FsProtectOperation) -> Event {
        Event::FsProtectDenial {
            pid: 4242,
            uid: 0,
            comm: "bash".into(),
            target_dev: 9,
            target_ino: 709,
            operation: op,
            timestamp_ns: 1,
        }
    }

    /// Lot 357: a refused mount names the operation, the reason, the view
    /// and the target; High. The same mount let through by the window is
    /// Low, never a refusal.
    #[test]
    fn a_refused_mount_names_what_it_would_have_hidden() {
        use common::mount_guard::{
            MG_OP_MOUNT, MG_OP_UMOUNT, MG_WHY_BELOW_VIEW, MG_WHY_UMOUNT, record_dev,
        };
        let mut e = denial(FsProtectOperation::Mount);
        if let Event::FsProtectDenial { target_dev, .. } = &mut e {
            *target_dev = record_dev(0x803, MG_OP_MOUNT, MG_WHY_BELOW_VIEW, 1, 1);
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert_eq!(v.severity, Severity::High);
        for words in [
            "`bash` attempted a mount(2) of a new file system (made in PID 1's mount namespace)",
            "below a kernel view",
            "in /proc",
            "stacked over one mount",
            "target inode 2051:709",
            "the kernel refused it",
        ] {
            assert!(v.reasoning.contains(words), "{words}: {}", v.reasoning);
        }
        let mut e = denial(FsProtectOperation::MountWindow);
        if let Event::FsProtectDenial { target_dev, .. } = &mut e {
            *target_dev = record_dev(0x803, MG_OP_UMOUNT, MG_WHY_UMOUNT, 0, 0);
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert_eq!(v.severity, Severity::Low);
        assert!(v.reasoning.contains("umount(2)"), "{}", v.reasoning);
        assert!(v.reasoning.contains("the signed window let it through"));
        assert!(!v.reasoning.contains("the kernel refused it"));
    }

    /// The review of #567 (F2, F3, F6): a refusal in the agent's own
    /// namespace and a super block's remount say so; an unmount of the
    /// tracefs the agent reads is Low, recorded, never a refusal.
    #[test]
    fn a_mount_in_the_agents_namespace_and_a_noted_unmount_say_what_they_are() {
        use common::mount_guard::{
            MG_OP_REMOUNT, MG_OP_UMOUNT, MG_WHY_REMOUNT_SB, MG_WHY_UMOUNT_NOTED, REACH_AGENT_NS,
            record_dev,
        };
        let mut e = denial(FsProtectOperation::Mount);
        if let Event::FsProtectDenial { target_dev, .. } = &mut e {
            *target_dev = record_dev(
                0x16,
                MG_OP_REMOUNT,
                MG_WHY_REMOUNT_SB,
                1,
                REACH_AGENT_NS << 4,
            );
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert_eq!(v.severity, Severity::High);
        for words in [
            "remount of a super block",
            "made in the agent's own mount namespace",
            "subset=pid",
            "the kernel refused it",
        ] {
            assert!(v.reasoning.contains(words), "{words}: {}", v.reasoning);
        }
        let mut e = denial(FsProtectOperation::MountNoted);
        if let Event::FsProtectDenial { target_dev, .. } = &mut e {
            *target_dev = record_dev(0x0c, MG_OP_UMOUNT, MG_WHY_UMOUNT_NOTED, 5, 0);
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert_eq!(v.severity, Severity::Low);
        assert!(
            v.reasoning.contains("let through and recorded"),
            "{}",
            v.reasoning
        );
        assert!(v.reasoning.contains("in the tracefs"), "{}", v.reasoning);
        assert!(!v.reasoning.contains("the kernel refused it"));
    }

    /// The re-check of #567 (b): a refused read-mode access to the agent's
    /// process (`nsenter -t <agent> -m`, `systemctl bind` into its
    /// namespace) is a signed record — Low, the mode and the target named,
    /// never the attach's words — and an attach stays High.
    #[test]
    fn a_refused_read_mode_access_to_the_agent_is_a_low_record() {
        let mut e = denial(FsProtectOperation::PtraceRead);
        if let Event::FsProtectDenial { target_dev, .. } = &mut e {
            *target_dev = 0x09; // PTRACE_MODE_READ_FSCREDS
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert_eq!(v.severity, Severity::Low);
        for words in ["read-mode access", "0x9", "process 709", "ns/*", "nsenter"] {
            assert!(v.reasoning.contains(words), "{words}: {}", v.reasoning);
        }
        assert!(!v.reasoning.contains("ptrace attach"), "{}", v.reasoning);
        let v = NnLAt001AntiTamperDenial
            .evaluate(&denial(FsProtectOperation::Ptrace))
            .expect("verdict");
        assert_eq!(v.severity, Severity::High);
    }

    /// Lot 367 (F3b-1): a memory view refused at its open says so, and
    /// says nothing was read; the hook's own read-mode refusal says the
    /// kernel's outcome was not observed — never that the kernel denied.
    #[test]
    fn a_memory_view_refused_at_its_open_is_told_apart_from_the_hooks_verdict() {
        let mut e = denial(FsProtectOperation::PtraceRead);
        if let Event::FsProtectDenial { target_dev, .. } = &mut e {
            *target_dev = common::ptrace_read::VIEW_OPEN | 0x09;
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert_eq!(v.severity, Severity::Low);
        assert_eq!(v.action, ResponseAction::Log);
        for words in [
            "open of a memory view",
            "environ",
            "pagemap",
            "nothing was read",
        ] {
            assert!(v.reasoning.contains(words), "{words}: {}", v.reasoning);
        }
        let mut e = denial(FsProtectOperation::PtraceRead);
        if let Event::FsProtectDenial { target_dev, .. } = &mut e {
            *target_dev = 0x09;
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert!(
            v.reasoning.contains("outcome is not observed"),
            "{}",
            v.reasoning
        );
        assert!(!v.reasoning.contains("nothing was read"), "{}", v.reasoning);
    }

    /// Review 82: the kexec wire byte decodes to `Kexec`, and an unknown
    /// byte stays unknown (a missing import once turned the arm into a
    /// catch-all binding).
    #[test]
    fn kexec_wire_byte_decodes_and_unknown_stays_unknown() {
        use common::wire::FS_OP_KEXEC;
        assert_eq!(
            FsProtectOperation::from_wire(FS_OP_KEXEC),
            FsProtectOperation::Kexec
        );
        assert_eq!(
            FsProtectOperation::from_wire(200),
            FsProtectOperation::Unknown(200)
        );
    }

    #[test]
    fn every_denial_kind_is_a_high_log_verdict() {
        for op in [
            FsProtectOperation::Signal,
            FsProtectOperation::Ptrace,
            FsProtectOperation::Unlink,
            FsProtectOperation::BpfMap,
            FsProtectOperation::BpfLink,
            FsProtectOperation::Kexec,
            FsProtectOperation::Create,
            FsProtectOperation::Link,
            FsProtectOperation::Symlink,
            FsProtectOperation::Mkdir,
            FsProtectOperation::Mknod,
            FsProtectOperation::Xattr,
            FsProtectOperation::CgroupMove,
            FsProtectOperation::CgroupKill,
            FsProtectOperation::CgroupFreeze,
            FsProtectOperation::CgroupLimit,
            FsProtectOperation::CgroupV1,
            FsProtectOperation::OomAdj,
            FsProtectOperation::Rlimit,
            FsProtectOperation::Sched,
            FsProtectOperation::Nice,
            FsProtectOperation::Ioprio,
            FsProtectOperation::CgroupJoin,
            FsProtectOperation::Sysctl,
            FsProtectOperation::SysctlValue,
            FsProtectOperation::Kprobes,
            FsProtectOperation::Lockdown,
            FsProtectOperation::SysctlRootAttach,
            FsProtectOperation::SysctlRootProg,
            FsProtectOperation::Sigio,
            // lot 2.0
            FsProtectOperation::Sysrq,
            // lot 2.2
            FsProtectOperation::RoleUnmarked,
            FsProtectOperation::BpfCgroupAttach,
            FsProtectOperation::KernelRead,
            FsProtectOperation::PerfEvent,
            FsProtectOperation::SharedMap,
            // lot 2.3a
            FsProtectOperation::AncestorRename,
            FsProtectOperation::BdevWrite,
            FsProtectOperation::BdevRead,
            FsProtectOperation::FdReceive,
            // the review of #647: refused under the option, or let through
            // and recorded — High either way
            FsProtectOperation::BdevPassthrough,
            FsProtectOperation::BdevWriteNoted,
            FsProtectOperation::BdevPassthroughNoted,
            // the review of #685
            FsProtectOperation::FreezeMount,
            FsProtectOperation::FreezeHandle,
            // its re-check
            FsProtectOperation::FreezeHold,
            FsProtectOperation::SharedMapUnfollowed,
            // its second re-check (P1-B)
            FsProtectOperation::FreezeMove,
        ] {
            let v = NnLAt001AntiTamperDenial
                .evaluate(&denial(op))
                .expect("verdict");
            assert_eq!(v.severity, Severity::High);
            assert!(matches!(v.action, ResponseAction::Log));
        }
        let v = NnLAt001AntiTamperDenial
            .evaluate(&denial(FsProtectOperation::Signal))
            .unwrap();
        assert!(v.reasoning.contains("signal 9 to protected pid 709"));
    }

    /// Lot 293 (external bug hunt BUG14): a refused SIGIO-path signal is
    /// signed with the signal, the target and the process whose I/O raised
    /// it — named as such, not as the one that armed the file — and never
    /// as a relayed `systemctl` when that process is PID 1 (a softirq can
    /// interrupt it).
    #[test]
    fn a_refused_sigio_names_the_path_and_not_an_arming_process() {
        let v = NnLAt001AntiTamperDenial
            .evaluate(&denial(FsProtectOperation::Sigio))
            .expect("verdict");
        assert!(
            v.reasoning
                .contains("Signal 9 to protected pid 709 through a file's owner"),
            "{}",
            v.reasoning
        );
        assert!(
            v.reasoning
                .contains("Raised by the I/O of `bash` (pid 4242)")
        );
        assert!(
            v.reasoning
                .contains("not necessarily the process that armed the file")
        );
        let mut e = denial(FsProtectOperation::Sigio);
        if let Event::FsProtectDenial { pid, .. } = &mut e {
            *pid = 1;
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).unwrap();
        assert!(!v.reasoning.contains("systemctl"), "{}", v.reasoning);
        assert!(v.reasoning.contains("through a file's owner"));
    }

    /// Lot 277: a move into an exempt cgroup is signed as what it is — not
    /// refused, the exemptions lost — with the moved pid and the name's
    /// hash, never as a refusal.
    #[test]
    fn a_move_into_an_exempt_cgroup_is_signed_not_refused() {
        let r = NnLAt001AntiTamperDenial
            .evaluate(&denial(FsProtectOperation::CgroupJoin))
            .expect("verdict")
            .reasoning;
        assert!(r.contains("moved pid 709 into a cgroup"), "{r}");
        assert!(r.contains("0x0000000000000009"), "{r}");
        assert!(r.contains("never exempt"), "{r}");
        assert!(!r.contains("the kernel refused it"), "{r}");
    }

    /// Lot 280a: a refusal on the kernel's copy names the sysctl and the
    /// value the kernel would have stored; an opt-out's write is recorded
    /// as let through (Low), never as a refusal.
    #[test]
    fn a_sysctl_judged_on_the_kernel_copy_names_its_value() {
        use common::cgroup_limits::{SYSCTL_PID_MAX, SYSCTL_SCHED_RT_RUNTIME};
        use common::sysctl_judge::record_dev;
        let ev = |op, dev, ino| Event::FsProtectDenial {
            pid: 4242,
            uid: 0,
            comm: "tuned".into(),
            target_dev: dev,
            target_ino: ino,
            operation: op,
            timestamp_ns: 1,
        };
        let r = NnLAt001AntiTamperDenial
            .evaluate(&ev(
                FsProtectOperation::SysctlValue,
                record_dev(SYSCTL_PID_MAX, true),
                16384,
            ))
            .unwrap()
            .reasoning;
        assert!(r.contains("to write kernel.pid_max = 16384"), "{r}");
        assert!(r.contains("kernel's copy"), "{r}");
        assert!(r.contains("the kernel refused it"), "{r}");
        let r = NnLAt001AntiTamperDenial
            .evaluate(&ev(
                FsProtectOperation::SysctlValue,
                record_dev(SYSCTL_PID_MAX, false),
                0,
            ))
            .unwrap()
            .reasoning;
        assert!(r.contains("no integer the program could read"), "{r}");
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(
                FsProtectOperation::SysctlOptOut,
                record_dev(SYSCTL_SCHED_RT_RUNTIME, true),
                (-1i64) as u64,
            ))
            .unwrap();
        assert_eq!(v.severity, Severity::Low);
        assert!(matches!(v.action, ResponseAction::Log));
        assert!(
            v.reasoning
                .contains("wrote kernel.sched_rt_runtime_us = -1"),
            "{}",
            v.reasoning
        );
        assert!(v.reasoning.contains("sysctl-allow"), "{}", v.reasoning);
        assert!(!v.reasoning.contains("refused it"), "{}", v.reasoning);
        // lot 2.0: the keyboard's SysRq mask widened to the signalling of
        // processes, named with its value, refused (High)
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(
                FsProtectOperation::SysctlValue,
                record_dev(common::cgroup_limits::SYSCTL_SYSRQ, true),
                1,
            ))
            .unwrap();
        assert!(
            v.reasoning.contains("to write kernel.sysrq = 1"),
            "{}",
            v.reasoning
        );
        assert!(
            v.reasoning
                .contains("kernel.sysrq mask that lets the keyboard signal processes"),
            "{}",
            v.reasoning
        );
        assert_eq!(v.severity, Severity::High);
    }

    /// External audit EBPF-015: a refused new entry names the directory as
    /// where it was to be made, and the operation by its kernel name.
    #[test]
    fn a_refused_new_entry_names_the_directory() {
        let v = NnLAt001AntiTamperDenial
            .evaluate(&denial(FsProtectOperation::Mkdir))
            .expect("verdict");
        assert!(v.reasoning.contains("new entry (mkdir)"), "{}", v.reasoning);
        assert!(
            v.reasoning.contains("directory (inode 9:709)"),
            "{}",
            v.reasoning
        );
        let v = NnLAt001AntiTamperDenial
            .evaluate(&denial(FsProtectOperation::Xattr))
            .expect("verdict");
        assert!(
            v.reasoning.contains("extended attribute"),
            "{}",
            v.reasoning
        );
    }

    /// External audit EBPF-001: a signal PID 1 relayed names the request,
    /// not systemd, as what was refused.
    #[test]
    fn a_relayed_signal_names_the_systemctl_request() {
        let mut e = denial(FsProtectOperation::Signal);
        if let Event::FsProtectDenial { pid, comm, .. } = &mut e {
            *pid = 1;
            *comm = "systemd".into();
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert!(v.reasoning.contains("systemctl stop"), "{}", v.reasoning);
        assert!(v.reasoning.contains("trusted-installer window"));
    }

    /// Lot 273: a refused cgroup kill, freeze or move names what it would
    /// have done — for PID 1 the `systemctl` request it relayed — and a
    /// move names the protected pid.
    #[test]
    fn a_refused_cgroup_operation_names_its_effect() {
        let relayed = |op| {
            let mut e = denial(op);
            if let Event::FsProtectDenial { pid, comm, .. } = &mut e {
                *pid = 1;
                *comm = "systemd".into();
            }
            NnLAt001AntiTamperDenial
                .evaluate(&e)
                .expect("verdict")
                .reasoning
        };
        let direct = |op| {
            NnLAt001AntiTamperDenial
                .evaluate(&denial(op))
                .expect("verdict")
                .reasoning
        };
        // Lot 273c: another process's limits and priorities of the agent
        let r = direct(FsProtectOperation::Rlimit);
        assert!(
            r.contains("resource limit 9 of protected pid 709 (prlimit)"),
            "{r}"
        );
        let r = direct(FsProtectOperation::Sched);
        assert!(r.contains("CPU affinity of protected pid 709"), "{r}");
        let r = direct(FsProtectOperation::Nice);
        assert!(
            r.contains("nice value of protected pid 709 to 9 (renice)"),
            "{r}"
        );
        let r = direct(FsProtectOperation::Ioprio);
        assert!(
            r.contains("I/O priority of protected pid 709 to 0x9 (ionice)"),
            "{r}"
        );
        let r = direct(FsProtectOperation::Sysctl);
        assert!(r.contains("global sysctl (inode 9:709)"), "{r}");
        assert!(
            r.contains("kernel.ftrace_enabled, refused whatever it carries"),
            "{r}"
        );
        let r = relayed(FsProtectOperation::CgroupKill);
        assert!(r.contains("systemctl kill -s SIGKILL"), "{r}");
        assert!(r.contains("cgroup.kill (inode 9:709)"), "{r}");
        let r = direct(FsProtectOperation::CgroupKill);
        assert!(r.contains("no signal hook sees"), "{r}");
        assert!(!r.contains("systemctl"), "{r}");
        let r = relayed(FsProtectOperation::CgroupFreeze);
        assert!(r.contains("systemctl freeze"), "{r}");
        let r = direct(FsProtectOperation::CgroupFreeze);
        assert!(r.contains("cgroup.freeze (inode 9:709)"), "{r}");
        let r = direct(FsProtectOperation::CgroupMove);
        assert!(
            r.contains("protected pid 709 out of its unit's cgroup"),
            "{r}"
        );
        let r = relayed(FsProtectOperation::CgroupMove);
        assert!(r.contains("protected pid 709"), "{r}");
        assert!(r.contains("systemd request"), "{r}");
        // Lot 273b
        let r = relayed(FsProtectOperation::CgroupLimit);
        assert!(r.contains("systemctl set-property"), "{r}");
        assert!(r.contains("from the value it started with"), "{r}");
        let r = direct(FsProtectOperation::CgroupLimit);
        assert!(r.contains("memory.max, cpu.max, pids.max"), "{r}");
        assert!(r.contains("(inode 9:709)"), "{r}");
        let r = direct(FsProtectOperation::CgroupV1);
        assert!(r.contains("cgroup v1 hierarchy (inode 9:709)"), "{r}");
        let r = direct(FsProtectOperation::OomAdj);
        assert!(r.contains("protected pid 709 (oom_score_adj)"), "{r}");
    }

    /// Lot 349 (pre-alpha R001, named): the agent confined to fewer CPUs is
    /// a signed High detection naming the cause and the CPUs left, never
    /// worded as a refusal.
    #[test]
    fn the_agent_confined_to_fewer_cpus_is_high_and_names_the_cause() {
        use common::wire::{
            CPU_CAUSE_AFFINITY, CPU_CAUSE_CGROUP_CPUSET, CPU_CAUSE_CGROUP_MOVE,
            CPU_CAUSE_PARTITION, cpu_confined_dev,
        };
        let confined = |dev: u64, mask: u64, comm: &str| Event::FsProtectDenial {
            pid: 0,
            uid: 0,
            comm: comm.into(),
            target_dev: dev,
            target_ino: mask,
            operation: FsProtectOperation::CpuConfined,
            timestamp_ns: 1,
        };
        for (cause, comm, says) in [
            (
                CPU_CAUSE_PARTITION,
                "/k349part",
                "cpuset.cpus.partition root or isolated (`/k349part`)",
            ),
            (
                CPU_CAUSE_CGROUP_CPUSET,
                "/northnarrow.slice/northnarrow-agent.service",
                "own cgroup's cpuset.cpus",
            ),
            (CPU_CAUSE_AFFINITY, "tid 7", "affinity of 2 of its threads"),
            (
                CPU_CAUSE_CGROUP_MOVE,
                "/pen",
                "moved to another cgroup (`/pen`)",
            ),
        ] {
            let v = NnLAt001AntiTamperDenial
                .evaluate(&confined(cpu_confined_dev(cause, 1, 4, 2), 0b1, comm))
                .expect("verdict");
            assert_eq!(v.severity, Severity::High, "{cause}");
            assert!(matches!(v.action, ResponseAction::Log));
            assert!(
                v.reasoning
                    .contains("may run on 1 of the 4 CPUs it should (CPUs 0)"),
                "{}",
                v.reasoning
            );
            assert!(v.reasoning.contains(says), "{}", v.reasoning);
            assert!(v.reasoning.contains("Not refused"), "{}", v.reasoning);
            assert!(!v.reasoning.contains("refused it"), "{}", v.reasoning);
        }
        let v = NnLAt001AntiTamperDenial
            .evaluate(&confined(
                cpu_confined_dev(CPU_CAUSE_PARTITION, 2, 96, 0),
                0b1010,
                "/p",
            ))
            .unwrap();
        assert!(v.reasoning.contains("(CPUs 1,3)"), "{}", v.reasoning);
    }

    /// The review of #558 (F2, F3): rounds of the CPU watch that could not
    /// judge, signed — High, the rounds and the reason named, never worded
    /// as a confinement told nor as a refusal.
    #[test]
    fn a_cpu_watch_that_could_not_judge_is_high_and_says_so() {
        use common::wire::{CPU_CAUSE_UNJUDGED, cpu_confined_dev};
        let v = NnLAt001AntiTamperDenial
            .evaluate(&Event::FsProtectDenial {
                pid: 0,
                uid: 0,
                comm: "a mount over /northnarrow.slice/cpuset.cpus".into(),
                target_dev: cpu_confined_dev(CPU_CAUSE_UNJUDGED, 1, 4, 3),
                target_ino: 0b1,
                operation: FsProtectOperation::CpuConfined,
                timestamp_ns: 1,
            })
            .expect("verdict");
        assert_eq!(v.severity, Severity::High);
        assert!(matches!(v.action, ResponseAction::Log));
        for says in [
            "could not judge the CPUs it may run on for 3 rounds in a row",
            "(`a mount over /northnarrow.slice/cpuset.cpus`)",
            "may run on 1 CPUs (CPUs 0) of the 4",
        ] {
            assert!(v.reasoning.contains(says), "{says}: {}", v.reasoning);
        }
        assert!(!v.reasoning.contains("cause 5"), "{}", v.reasoning);
        assert!(!v.reasoning.contains("refused it"), "{}", v.reasoning);
    }

    /// Lot 280b (named): a new taint of code entering the kernel is a
    /// signed detection — Critical for an unsigned or forced module, High
    /// for an out-of-tree module or a livepatch — named by its flags, and
    /// never worded as a refusal.
    #[test]
    fn a_new_kernel_taint_is_critical_when_unsigned_or_forced() {
        use common::kernel_taint::{
            TAINT_FORCED_MODULE, TAINT_FORCED_RMMOD, TAINT_LIVEPATCH, TAINT_OOT_MODULE,
            TAINT_UNSIGNED_MODULE,
        };
        let taint = |new: u64, mask: u64| Event::FsProtectDenial {
            pid: 0,
            uid: 0,
            comm: "kernel".into(),
            target_dev: new,
            target_ino: mask,
            operation: FsProtectOperation::KernelTaint,
            timestamp_ns: 1,
        };
        for (new, sev) in [
            (TAINT_UNSIGNED_MODULE, Severity::Critical),
            (TAINT_FORCED_MODULE, Severity::Critical),
            (TAINT_FORCED_RMMOD, Severity::Critical),
            (TAINT_OOT_MODULE | TAINT_UNSIGNED_MODULE, Severity::Critical),
            (TAINT_OOT_MODULE, Severity::High),
            (TAINT_LIVEPATCH, Severity::High),
        ] {
            let v = NnLAt001AntiTamperDenial
                .evaluate(&taint(new, new | 1))
                .expect("verdict");
            assert_eq!(v.severity, sev, "{new:#x}");
            assert!(matches!(v.action, ResponseAction::Log));
            assert!(!v.reasoning.contains("refused it"), "{}", v.reasoning);
            assert!(v.reasoning.contains("Not refused"), "{}", v.reasoning);
        }
        let v = NnLAt001AntiTamperDenial
            .evaluate(&taint(
                TAINT_UNSIGNED_MODULE,
                TAINT_OOT_MODULE | TAINT_UNSIGNED_MODULE,
            ))
            .unwrap();
        assert!(
            v.reasoning.contains("gained E (E: an unsigned module)"),
            "{}",
            v.reasoning
        );
        assert!(
            v.reasoning.contains("mask now 12288: OE"),
            "{}",
            v.reasoning
        );
        let v = NnLAt001AntiTamperDenial
            .evaluate(&taint(TAINT_LIVEPATCH, TAINT_LIVEPATCH))
            .unwrap();
        assert!(v.reasoning.contains("K: a livepatch"), "{}", v.reasoning);
    }

    /// Lot 280b (named): the switches refused by name, and a foreign
    /// program on the root's slot signed as found, not refused.
    /// Lot 281 (named): code-injection access to an exempt process is at
    /// least High, Critical when the injector is not root or not an
    /// administrator's interactive session (unknown counts as unusual);
    /// signed as not refused, naming the exemption and the access.
    #[test]
    fn an_injection_into_an_exempt_process_is_high_or_critical() {
        assert_eq!(injection_severity(0, Some(true)), Severity::High);
        assert_eq!(injection_severity(0, Some(false)), Severity::Critical);
        assert_eq!(injection_severity(0, None), Severity::Critical);
        assert_eq!(injection_severity(1000, Some(true)), Severity::Critical);
        assert_eq!(injection_severity(1000, None), Severity::Critical);
        let ev = |uid, detail| Event::FsProtectDenial {
            pid: 4242,
            uid,
            comm: "gdb".into(),
            target_dev: detail,
            target_ino: 709,
            operation: FsProtectOperation::ExemptInjection,
            timestamp_ns: 1,
        };
        let attach = common::cgroup_join::inject_detail(0x12, Some(101));
        let v = exempt_injection(&ev(0, attach), "exe /usr/bin/x sha256 aa", Some(true))
            .expect("verdict");
        assert_eq!(v.severity, Severity::High);
        assert!(matches!(v.action, ResponseAction::Log));
        for needle in [
            "pid 709",
            "debugger's attach",
            "exe /usr/bin/x sha256 aa",
            "Not refused",
            "no longer holds",
        ] {
            assert!(v.reasoning.contains(needle), "{needle}: {}", v.reasoning);
        }
        assert!(!v.reasoning.contains("the kernel refused it"));
        let v = exempt_injection(&ev(1000, attach), "unit y.service", Some(true)).unwrap();
        assert_eq!(v.severity, Severity::Critical);
        assert!(v.reasoning.contains("(not root)"));
        let mem = common::cgroup_join::inject_detail(0x0a, Some(257));
        let v = exempt_injection(&ev(0, mem), "unit x.service", None).unwrap();
        assert_eq!(v.severity, Severity::Critical);
        assert!(
            v.reasoning
                .contains("a write handle on its /proc/<pid>/mem")
        );
        let w = common::cgroup_join::inject_detail(0x12, Some(311));
        assert!(
            exempt_injection(&ev(0, w), "e", None)
                .unwrap()
                .reasoning
                .contains("process_vm_writev")
        );
        // another operation is not this verdict
        assert!(exempt_injection(&denial(FsProtectOperation::Ptrace), "e", None).is_none());
        // the rule alone (no exemption context): severity by uid only
        let plain = NnLAt001AntiTamperDenial.evaluate(&ev(0, attach)).unwrap();
        assert_eq!(plain.severity, Severity::Critical);
        assert!(!plain.reasoning.contains("exempted it"));
        // lot 353 (re-check 4 of #563): an exemption that could not be
        // judged — signed as for an exempt process, saying so
        let why = "NN-L-IMP-001: exe /usr/bin/x sha256 aa — /proc/709/exe: not read";
        let v = unjudged_injection(&ev(0, attach), why, Some(true)).expect("verdict");
        assert_eq!(v.severity, Severity::High);
        assert!(matches!(v.action, ResponseAction::Log));
        for needle in [why, "could not be judged", "Not refused", "no longer holds"] {
            assert!(v.reasoning.contains(needle), "{needle}: {}", v.reasoning);
        }
        assert!(!v.reasoning.contains("exempted it ("));
        assert_eq!(
            unjudged_injection(&ev(1000, attach), why, Some(true))
                .unwrap()
                .severity,
            Severity::Critical
        );
        assert!(unjudged_injection(&denial(FsProtectOperation::Ptrace), why, None).is_none());
    }

    #[test]
    fn the_blinding_switches_and_a_foreign_root_program_are_named() {
        let r = |op| {
            NnLAt001AntiTamperDenial
                .evaluate(&denial(op))
                .unwrap()
                .reasoning
        };
        let k = r(FsProtectOperation::Kprobes);
        assert!(
            k.contains("kprobes/enabled") && k.contains("refused it"),
            "{k}"
        );
        let l = r(FsProtectOperation::Lockdown);
        assert!(
            l.contains("security/lockdown") && l.contains("refused it"),
            "{l}"
        );
        // lot 2.0: the SysRq trigger refused; a window's write let through
        let q = r(FsProtectOperation::Sysrq);
        assert!(
            q.contains("/proc/sysrq-trigger") && q.contains("refused it"),
            "{q}"
        );
        let w = r(FsProtectOperation::SysrqWindow);
        assert!(
            w.contains("/proc/sysrq-trigger") && w.contains("the signed window let it through"),
            "{w}"
        );
        assert!(!w.contains("refused it"), "{w}");
        let v = NnLAt001AntiTamperDenial
            .evaluate(&denial(FsProtectOperation::SysrqWindow))
            .unwrap();
        assert_eq!(v.severity, Severity::Low);
        let a = r(FsProtectOperation::SysctlRootAttach);
        assert!(a.contains("root cgroup") && a.contains("refused it"), "{a}");
        let p = r(FsProtectOperation::SysctlRootProg);
        assert!(p.contains("(id 709)") && p.contains("Not refused"), "{p}");
        assert!(!p.contains("refused it"), "{p}");
    }

    /// Lot 2.3a (named): the lot's refusals are named by what they would
    /// have done — an ancestor of the agent's paths moved, a block device
    /// under its files opened, a descriptor taken across a tree window's
    /// boundary (an io_uring ring said as such) — High; a fatal signal let
    /// through to a protected process refuses nothing and is Low.
    #[test]
    fn the_window_tree_s_refusals_are_named_and_a_fatal_signal_let_through_is_low() {
        let r = |e: &Event| NnLAt001AntiTamperDenial.evaluate(e).expect("verdict");
        for (op, words) in [
            (FsProtectOperation::AncestorRename, "an ancestor directory"),
            (FsProtectOperation::BdevWrite, "block device"),
            (FsProtectOperation::BdevRead, "kernel-read option"),
            (FsProtectOperation::FdReceive, "protected inode 9:709"),
            // the review of #685 (F1, F3): the freeze's own records, named as
            // the freeze — not as the mount guard
            (
                FsProtectOperation::FreezeMount,
                "the freeze of the system code, not the mount guard",
            ),
            (FsProtectOperation::FreezeHandle, "reached through a handle"),
            // its re-check (N5, N2)
            (FsProtectOperation::FreezeHold, "refused as an impairment"),
            (
                FsProtectOperation::SharedMapUnfollowed,
                "could not follow the mapping",
            ),
            // lot 2.8g's second re-check (P1-B)
            (
                FsProtectOperation::FreezeMove,
                "onto the frozen system code while the file is mapped shared and writable",
            ),
        ] {
            let v = r(&denial(op));
            assert_eq!(v.severity, Severity::High, "{op}");
            assert!(
                v.reasoning.contains(words) && v.reasoning.contains("the kernel refused it"),
                "{op}: {}",
                v.reasoning
            );
        }
        let mut ring = denial(FsProtectOperation::FdReceive);
        if let Event::FsProtectDenial {
            target_dev,
            target_ino,
            ..
        } = &mut ring
        {
            (*target_dev, *target_ino) = (0, 0);
        }
        assert!(r(&ring).reasoning.contains("an io_uring ring"));
        let v = r(&denial(FsProtectOperation::FatalSignal));
        assert_eq!(v.severity, Severity::Low);
        assert!(matches!(v.action, ResponseAction::Log));
        assert!(
            v.reasoning.contains("sent signal 9")
                && v.reasoning.contains("protected pid 709")
                && v.reasoning.contains("let through (not refused)"),
            "{}",
            v.reasoning
        );
        assert!(!v.reasoning.contains("the kernel refused it"));
    }

    /// Lot 2.3a (named, the review of #647): a block device under the
    /// agent's files written raw, or sent a passthrough command, is High
    /// whether the kernel refused it or not, and the record says which — a
    /// refusal names the option it was refused under (`kernel-read-refuse`,
    /// its block-device class), a record let through says so and never
    /// "the kernel refused it". A command's device is its major:minor, the
    /// command in hex with its name.
    #[test]
    fn a_block_device_s_raw_write_or_command_says_whether_the_kernel_refused_it() {
        let r = |op, dev, ino| {
            let mut e = denial(op);
            if let Event::FsProtectDenial {
                target_dev,
                target_ino,
                ..
            } = &mut e
            {
                (*target_dev, *target_ino) = (dev, ino);
            }
            NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict")
        };
        // /dev/sda (8:0, MKDEV 8 << 20) sent SG_IO; an NVMe namespace
        // (259:3) sent NVME_IOCTL_IO_CMD (_IOWR('N', 0x43, 72))
        let sda = 8u64 << 20;
        let nvme = (259u64 << 20) | 3;
        for (op, dev, ino, refused, words) in [
            (
                FsProtectOperation::BdevWrite,
                9,
                709,
                true,
                &["for writing a block device", "device node inode 9:709"][..],
            ),
            (
                FsProtectOperation::BdevWriteNoted,
                9,
                709,
                false,
                &["for writing a block device", "device node inode 9:709"][..],
            ),
            (
                FsProtectOperation::BdevPassthrough,
                sda,
                0x2285,
                true,
                &["passthrough command 0x2285 (SG_IO)", "device 8:0 "][..],
            ),
            (
                FsProtectOperation::BdevPassthroughNoted,
                nvme,
                0xc048_4e43,
                false,
                &[
                    "passthrough command 0xc0484e43 (an NVMe command ioctl)",
                    "device 259:3 ",
                ][..],
            ),
            (
                FsProtectOperation::BdevPassthroughNoted,
                sda,
                1,
                false,
                &["passthrough command 0x1 (SCSI_IOCTL_SEND_COMMAND)"][..],
            ),
        ] {
            let v = r(op, dev, ino);
            assert_eq!(v.severity, Severity::High, "{op}");
            assert!(matches!(v.action, ResponseAction::Log), "{op}");
            for w in words {
                assert!(v.reasoning.contains(w), "{op}: {w}: {}", v.reasoning);
            }
            // the option is named either way: what refuses it, or what would
            assert!(
                v.reasoning
                    .contains("`kernel-read-refuse block-device` or `all`")
                    && v.reasoning.contains("block-device class"),
                "{op}: {}",
                v.reasoning
            );
            assert_eq!(
                v.reasoning.contains("the kernel refused it"),
                refused,
                "{op}: {}",
                v.reasoning
            );
            assert_eq!(
                v.reasoning
                    .contains("let through and recorded, not refused"),
                !refused,
                "{op}: {}",
                v.reasoning
            );
        }
    }

    fn window_record(kind: WindowRecordKind, class: WindowClass, detail: u64) -> Event {
        Event::WindowRecord {
            tgid: 4242,
            start_ticks: 77,
            generation: 7,
            kind,
            class,
            operation: (kind == WindowRecordKind::OutsiderRefused)
                .then_some(FsProtectOperation::Unlink),
            detail,
            target_dev: 0,
            seq: 12,
            cpu: 1,
            boot_ns: 5,
            frozen_place: None,
            window_root: None,
        }
    }

    /// Lot 2.8g: an outsider's refused `write` of inode 1234 on device 8:1
    /// in window 7, named by the pump as `place` and `root`.
    fn outsider_write(place: Option<&str>, root: Option<WindowRoot>) -> Event {
        let mut e = window_record(
            WindowRecordKind::OutsiderRefused,
            WindowClass::Outsider,
            1234,
        );
        if let Event::WindowRecord {
            operation,
            target_dev,
            frozen_place,
            window_root,
            ..
        } = &mut e
        {
            *operation = Some(FsProtectOperation::Write);
            *target_dev = (8 << 20) | 1;
            *frozen_place = place.map(str::to_string);
            *window_root = root;
        }
        e
    }

    /// Lot 2.8g (the review of #688, D, named): configuration management's
    /// edit of `/etc/login.defs` refused during someone's
    /// `unattended-upgrades` window — the record names the file (the
    /// frozen place, its device and inode), the window (its generation and
    /// its root's tgid, name and start) and what to do, in the guide's
    /// section that exists; High as every outsider's refusal.
    #[test]
    fn an_outsider_s_refused_change_of_frozen_code_names_the_file_and_the_window() {
        let v = NnLAt002TreeWindowRecord
            .evaluate(&outsider_write(
                Some("/etc/login.defs"),
                Some(WindowRoot {
                    tgid: 812,
                    start_ticks: 4711,
                    comm: Some("unattended-upgr".to_string()),
                }),
            ))
            .expect("signed");
        assert_eq!(v.severity, Severity::High);
        for words in [
            "process 4242 (start 77), outside the tree of the open trusted-installer window",
            "(generation 7; its root: process 812 `unattended-upgr` (start 4711))",
            "was refused `write` of the frozen system code at /etc/login.defs (target 1234 on \
             device 8:1: the frozen object itself",
            "while the window is open",
            "signed by NN-L-AT-001 too",
            "Run configuration management (Ansible, Puppet, Salt) outside package windows",
            "NN_ADMIN.md, \"The window per process tree\"",
            "Context: outsider-during-window.",
        ] {
            assert!(v.reasoning.contains(words), "{words}: {}", v.reasoning);
        }
        assert!(
            !v.reasoning.contains("did not find among the frozen places"),
            "{}",
            v.reasoning
        );
        // the section the text sends the reader to is the guide's: held by
        // xtask/tests/operator_docs.rs (section_references_after_a_guide_name_exist
        // reads this file), not by an include here — the privileged suites
        // are built from nn-core and would rebuild on every guide edit
    }

    /// Lot 2.8g (the review of #688, D, named): a change the pump could
    /// not place among the frozen paths (below a frozen directory, at a
    /// frozen name inside the window, one of the agent's own files) names
    /// its device as major:minor and its inode, and says what it may be;
    /// a window whose root was not read says so; a root whose name was not
    /// read is named by its tgid and start.
    #[test]
    fn an_outsider_s_refused_change_of_an_unplaced_file_names_its_device_and_inode() {
        let v = NnLAt002TreeWindowRecord
            .evaluate(&outsider_write(None, None))
            .expect("signed");
        assert_eq!(v.severity, Severity::High);
        for words in [
            "(generation 7; its root not read)",
            "was refused `write` (target 1234 on device 8:1: an inode the agent did not find \
             among the frozen places",
            "below a frozen directory or a system prefix",
            "at a frozen name inside the window",
            "a file the agent protects outside any window too",
            "NN_ADMIN.md, \"The window per process tree\"",
        ] {
            assert!(v.reasoning.contains(words), "{words}: {}", v.reasoning);
        }
        assert!(
            !v.reasoning.contains("of the frozen system code at"),
            "{}",
            v.reasoning
        );
        let v = NnLAt002TreeWindowRecord
            .evaluate(&outsider_write(
                None,
                Some(WindowRoot {
                    tgid: 812,
                    start_ticks: 4711,
                    comm: None,
                }),
            ))
            .expect("signed");
        assert!(
            v.reasoning.contains(
                "its root: process 812 (start 4711; its name not read: gone, or another \
                 process on its tgid)"
            ),
            "{}",
            v.reasoning
        );
        // a large device number decoded as the kernel's MKDEV
        let mut e = outsider_write(None, None);
        if let Event::WindowRecord { target_dev, .. } = &mut e {
            *target_dev = (259 << 20) | 0x1_0002;
        }
        let v = NnLAt002TreeWindowRecord.evaluate(&e).expect("signed");
        assert!(
            v.reasoning.contains("on device 259:65538"),
            "{}",
            v.reasoning
        );
    }

    /// Lot 2.8g's third re-check (N2, named): a member's move into the
    /// frozen code refused names the operation the member was refused — a
    /// rename, a new name, a mode or an owner that makes the file code (a
    /// record without one says so) — and the moved file by its device
    /// (major:minor) and inode; the window's record of it names the
    /// operation, the frozen place the file was put (or its device and
    /// inode, not found) and the window's root, High as a kept refusal.
    #[test]
    fn a_member_s_refused_move_names_its_operation_the_file_and_the_place() {
        use common::wire::{FS_OP_LINK, FS_OP_RENAME, FS_OP_SETATTR};
        let dev = (8u64 << 20) | 1;
        for (op, words) in [
            (FS_OP_RENAME, "to rename a file (inode 77 on device 8:1)"),
            (
                FS_OP_LINK,
                "to give a file a new name (a hard link) (inode 77 on device 8:1)",
            ),
            (
                FS_OP_SETATTR,
                "to change the mode or the owner of a file in a way that makes it code",
            ),
            (0, "this record's build does not say which"),
        ] {
            let mut e = denial(FsProtectOperation::FreezeMove);
            if let Event::FsProtectDenial {
                target_dev,
                target_ino,
                ..
            } = &mut e
            {
                *target_dev = common::window_tree::freeze_move_word(dev, op);
                *target_ino = 77;
            }
            let v = NnLAt001AntiTamperDenial.evaluate(&e).expect("signed");
            assert_eq!(v.severity, Severity::High, "{op}");
            for w in [
                words,
                "onto the frozen system code while the file is mapped shared and writable",
                "names the frozen place",
                "-inum 77",
            ] {
                assert!(v.reasoning.contains(w), "{op} {w}: {}", v.reasoning);
            }
            assert!(!v.reasoning.contains("4294967296"), "{}", v.reasoning);
        }
        let member = |place: Option<&str>| {
            let mut e = window_record(WindowRecordKind::MemberRefused, WindowClass::Kept, 1234);
            if let Event::WindowRecord {
                operation,
                target_dev,
                frozen_place,
                window_root,
                ..
            } = &mut e
            {
                *operation = Some(FsProtectOperation::Rename);
                *target_dev = (8 << 20) | 1;
                *frozen_place = place.map(str::to_string);
                *window_root = Some(WindowRoot {
                    tgid: 812,
                    start_ticks: 4711,
                    comm: Some("dpkg".to_string()),
                });
            }
            NnLAt002TreeWindowRecord.evaluate(&e).expect("signed")
        };
        let v = member(Some("/etc/pam.d/su"));
        assert_eq!(v.severity, Severity::High);
        for w in [
            "process 4242 (start 77), a member of the open trusted-installer window's tree",
            "its root: process 812 `dpkg` (start 4711)",
            "was refused `rename` of a file into the frozen system code at /etc/pam.d/su (target \
             1234 on device 8:1",
            "mapped shared and writable by some process",
            "deny=freeze_move",
        ] {
            assert!(v.reasoning.contains(w), "{w}: {}", v.reasoning);
        }
        let v = member(None);
        assert!(
            v.reasoning
                .contains("(the place: target 1234 on device 8:1")
                && v.reasoning.contains("not found among the frozen places"),
            "{}",
            v.reasoning
        );
    }

    /// Lot 2.8g (the review of #688, D): a refusal whose target is not a
    /// file (a signal, an attach, a cgroup move: a process's tgid) keeps
    /// its text — never a device and inode, never a frozen place.
    #[test]
    fn an_outsider_s_refusal_of_a_process_keeps_its_target_text() {
        for op in [
            FsProtectOperation::Signal,
            FsProtectOperation::Ptrace,
            FsProtectOperation::CgroupMove,
        ] {
            let mut e = window_record(WindowRecordKind::OutsiderRefused, WindowClass::Outsider, 9);
            if let Event::WindowRecord { operation, .. } = &mut e {
                *operation = Some(op);
            }
            let v = NnLAt002TreeWindowRecord.evaluate(&e).expect("signed");
            assert!(
                v.reasoning.contains(&format!(
                    "was refused `{op}` (target 9: an inode number, or a process's tgid)"
                )),
                "{op}: {}",
                v.reasoning
            );
            assert!(!v.reasoning.contains("on device"), "{op}: {}", v.reasoning);
        }
    }

    /// Lot 2.3a (named): NN-L-AT-002 signs every window ring record, its
    /// severity by its class — an outsider refused, a kept refusal, a
    /// member evicted (the reason and the file's verdict named) or a child
    /// left outside a full tree High; the kernel's close of the window Low.
    /// It judges nothing else, and NN-L-AT-001 judges no window record.
    #[test]
    fn a_window_record_is_signed_high_by_its_class_and_the_close_low() {
        use common::window_tree::{
            CLOSE_ROOT_EVICTED, CLOSE_ROOT_EXIT, CODE_UNSAFE_DIR, EVICT_ENV, EVICT_EXEC,
            EVICT_FULL, EVICT_TRACED,
        };
        let rule = NnLAt002TreeWindowRecord;
        let v = |e: &Event| rule.evaluate(e).expect("verdict");
        let out = v(&window_record(
            WindowRecordKind::OutsiderRefused,
            WindowClass::Outsider,
            709,
        ));
        assert_eq!(out.rule_id, "NN-L-AT-002_TreeWindowRecord");
        assert_eq!(out.severity, Severity::High);
        assert!(matches!(out.action, ResponseAction::Log));
        for words in [
            "process 4242 (start 77), outside the tree",
            "generation 7",
            "was refused `unlink` (target 709",
            "Context: outsider-during-window.",
            "Window ring record 12 of CPU 1",
        ] {
            assert!(out.reasoning.contains(words), "{words}: {}", out.reasoning);
        }
        let exec = v(&window_record(
            WindowRecordKind::Eviction,
            WindowClass::ExecEvicted,
            EVICT_EXEC | (u64::from(CODE_UNSAFE_DIR) << 8),
        ));
        assert_eq!(exec.severity, Severity::High);
        assert!(
            exec.reasoning.contains("left the tree")
                && exec.reasoning.contains("fails the exec rule")
                && exec.reasoning.contains("writable by others or sticky")
                && exec.reasoning.contains("Context: exec-evicted."),
            "{}",
            exec.reasoning
        );
        let env = v(&window_record(
            WindowRecordKind::Eviction,
            WindowClass::ExecEvicted,
            EVICT_ENV,
        ));
        assert!(env.reasoning.contains("LD_PRELOAD"), "{}", env.reasoning);
        let traced = v(&window_record(
            WindowRecordKind::Eviction,
            WindowClass::ExecEvicted,
            EVICT_TRACED,
        ));
        assert!(traced.reasoning.contains("traced (ptrace)"));
        let full = v(&window_record(
            WindowRecordKind::Eviction,
            WindowClass::Outsider,
            EVICT_FULL,
        ));
        assert_eq!(full.severity, Severity::High);
        assert!(
            full.reasoning.contains("left outside the tree")
                && full.reasoning.contains("members' map is full"),
            "{}",
            full.reasoning
        );
        for (detail, words) in [
            (CLOSE_ROOT_EXIT, "its root, process 4242 (start 77), exited"),
            (
                CLOSE_ROOT_EVICTED,
                "its root, process 4242 (start 77), left the tree",
            ),
        ] {
            let c = v(&window_record(
                WindowRecordKind::Close,
                WindowClass::NoWindow,
                detail,
            ));
            assert_eq!(c.severity, Severity::Low);
            assert!(
                c.reasoning
                    .contains("The kernel closed the trusted-installer window")
                    && c.reasoning.contains(words),
                "{}",
                c.reasoning
            );
        }
        // a kept refusal stays High whatever its kind
        let kept = v(&window_record(
            WindowRecordKind::Close,
            WindowClass::Kept,
            CLOSE_ROOT_EXIT,
        ));
        assert_eq!(kept.severity, Severity::High);
        // each rule its own events
        assert!(rule.evaluate(&denial(FsProtectOperation::Unlink)).is_none());
        assert!(
            NnLAt001AntiTamperDenial
                .evaluate(&window_record(
                    WindowRecordKind::OutsiderRefused,
                    WindowClass::Outsider,
                    709
                ))
                .is_none()
        );
        assert!(!rule.attack().is_empty());
    }

    /// Lot 2.3a: the window never softens an outsider's record, a kept
    /// refusal or an eviction — High for every pairing of such a class or
    /// kind, and for a kind or class this build does not know; Low only for
    /// the lifecycle's records of the in-tree, PID-1-lease and no-window
    /// classes.
    #[test]
    fn a_window_record_of_a_never_softened_class_or_kind_is_never_below_high() {
        let kinds = [
            WindowRecordKind::Grant,
            WindowRecordKind::Renewal,
            WindowRecordKind::Close,
            WindowRecordKind::ControlledStop,
            WindowRecordKind::LeaseArmed,
            WindowRecordKind::LeaseUsed,
            WindowRecordKind::Eviction,
            WindowRecordKind::GraceClose,
            WindowRecordKind::OutsiderRefused,
            WindowRecordKind::MemberRefused,
            WindowRecordKind::Unknown(200),
        ];
        let classes = [
            WindowClass::NoWindow,
            WindowClass::Outsider,
            WindowClass::Kept,
            WindowClass::InTree,
            WindowClass::Pid1Lease,
            WindowClass::ExecEvicted,
            WindowClass::Unknown(200),
        ];
        for kind in kinds {
            for class in classes {
                let high = matches!(
                    class,
                    WindowClass::Outsider
                        | WindowClass::Kept
                        | WindowClass::ExecEvicted
                        | WindowClass::Unknown(_)
                ) || matches!(
                    kind,
                    WindowRecordKind::OutsiderRefused
                        | WindowRecordKind::MemberRefused
                        | WindowRecordKind::Eviction
                        | WindowRecordKind::Unknown(_)
                );
                let want = if high { Severity::High } else { Severity::Low };
                assert_eq!(window_record_severity(kind, class), want, "{kind} {class}");
                let v = NnLAt002TreeWindowRecord
                    .evaluate(&window_record(kind, class, 1))
                    .expect("verdict");
                assert_eq!(v.severity, want, "{kind} {class}");
            }
        }
    }

    /// Lot 2.8h: `ps -eLf` (procps 4), `fuser` or `needrestart` read the
    /// agent's process while a window is open — refused as outside one (no
    /// window lifts that read, for its own tree either), and signed Low as
    /// outside one, not as an outsider's High. The read's own NN-L-AT-001
    /// record is Low too, both kinds of it.
    #[test]
    fn an_outsider_s_read_of_the_agent_in_a_window_is_low_as_outside_one() {
        let mut e = window_record(
            WindowRecordKind::OutsiderRefused,
            WindowClass::Outsider,
            4972,
        );
        if let Event::WindowRecord { operation, .. } = &mut e {
            *operation = Some(FsProtectOperation::PtraceRead);
        }
        let v = NnLAt002TreeWindowRecord.evaluate(&e).expect("signed");
        assert_eq!(v.severity, Severity::Low, "{}", v.reasoning);
        assert!(v.reasoning.contains("no window lifts"), "{}", v.reasoning);
        for detail in [9, common::ptrace_read::VIEW_OPEN | 9] {
            let mut d = denial(FsProtectOperation::PtraceRead);
            if let Event::FsProtectDenial { target_dev, .. } = &mut d {
                *target_dev = detail;
            }
            let v = NnLAt001AntiTamperDenial.evaluate(&d).expect("signed");
            assert_eq!(v.severity, Severity::Low, "{detail}");
        }
    }

    /// The review of #687 (F1, named): `ps -eLf` outside the tree reads
    /// the window's MEMBERS too (the lab: the installer's root and its
    /// child, refused by the window's guard of its tree) — the same
    /// `ptrace_read` record as a read of the agent's. The record names its
    /// target as it knows it, a process the agent protects (the agent's
    /// family or a member, it does not tell which), never "the agent's
    /// process"; the member's case is decided Low, with its reason; the
    /// read is the hook's verdict, the kernel's outcome not observed.
    /// NN-L-AT-001's record of the same refusal names it the same way.
    #[test]
    fn an_outsider_s_read_of_a_window_member_is_named_as_the_record_knows_it() {
        let installer = 6580;
        let mut e = window_record(
            WindowRecordKind::OutsiderRefused,
            WindowClass::Outsider,
            installer,
        );
        if let Event::WindowRecord { operation, .. } = &mut e {
            *operation = Some(FsProtectOperation::PtraceRead);
        }
        let v = NnLAt002TreeWindowRecord.evaluate(&e).expect("signed");
        assert_eq!(v.severity, Severity::Low, "{}", v.reasoning);
        for words in [
            "was refused `ptrace_read` of process 6580 by the anti-tamper hook",
            "Process 6580 is one the agent protects",
            "a member of the window's tree",
            "does not tell which",
            "a member's read is refused only while its window is open",
            "process monitors",
            "attach-mode access of either",
            "outcome is not observed",
        ] {
            assert!(v.reasoning.contains(words), "{words}: {}", v.reasoning);
        }
        assert!(
            !v.reasoning.contains("6580: the agent's process"),
            "{}",
            v.reasoning
        );
        let mut d = denial(FsProtectOperation::PtraceRead);
        if let Event::FsProtectDenial {
            target_dev,
            target_ino,
            ..
        } = &mut d
        {
            *target_dev = 0x09;
            *target_ino = installer;
        }
        let v = NnLAt001AntiTamperDenial.evaluate(&d).expect("signed");
        assert_eq!(v.severity, Severity::Low);
        for words in [
            "to process 6580",
            "a member of its tree",
            "does not tell which",
        ] {
            assert!(v.reasoning.contains(words), "{words}: {}", v.reasoning);
        }
        assert!(
            !v.reasoning.contains("the agent's process 6580"),
            "{}",
            v.reasoning
        );
    }

    /// The review of #687 (F3): the read's Low is an outsider's record of
    /// the outsider's class only — the same read in a record of any other
    /// class, one this build does not know above all, is never below what
    /// it may be (High).
    #[test]
    fn a_read_in_a_record_of_another_class_is_never_below_high() {
        for class in [
            WindowClass::NoWindow,
            WindowClass::Kept,
            WindowClass::InTree,
            WindowClass::Pid1Lease,
            WindowClass::ExecEvicted,
            WindowClass::Unknown(200),
        ] {
            let mut e = window_record(WindowRecordKind::OutsiderRefused, class, 709);
            if let Event::WindowRecord { operation, .. } = &mut e {
                *operation = Some(FsProtectOperation::PtraceRead);
            }
            let v = NnLAt002TreeWindowRecord.evaluate(&e).expect("signed");
            assert_eq!(v.severity, Severity::High, "{class}: {}", v.reasoning);
            assert!(!v.reasoning.contains("process monitors"), "{class}");
        }
    }

    /// Lot 2.8h: the defence against an outsider holds — every other
    /// refusal of an outsider while a window is open, an attach-mode
    /// `ptrace` of the agent first, stays High; and a record of the read
    /// of another kind or class keeps its own severity.
    #[test]
    fn an_outsider_s_other_refusals_in_a_window_stay_high() {
        for op in [
            FsProtectOperation::Ptrace,
            FsProtectOperation::Signal,
            FsProtectOperation::Write,
            FsProtectOperation::Unlink,
            FsProtectOperation::CgroupLimit,
            FsProtectOperation::CgroupMove,
        ] {
            assert!(!read_mode_access(Some(op)), "{op}");
            let mut e = window_record(WindowRecordKind::OutsiderRefused, WindowClass::Outsider, 1);
            if let Event::WindowRecord { operation, .. } = &mut e {
                *operation = Some(op);
            }
            let v = NnLAt002TreeWindowRecord.evaluate(&e).expect("signed");
            assert_eq!(v.severity, Severity::High, "{op}");
        }
        assert!(!read_mode_access(None));
        // an eviction or a kept refusal naming the read is not the outsider's
        for (kind, class) in [
            (WindowRecordKind::Eviction, WindowClass::ExecEvicted),
            (WindowRecordKind::Close, WindowClass::Kept),
        ] {
            let mut e = window_record(kind, class, 1);
            if let Event::WindowRecord { operation, .. } = &mut e {
                *operation = Some(FsProtectOperation::PtraceRead);
            }
            let v = NnLAt002TreeWindowRecord.evaluate(&e).expect("signed");
            assert_eq!(v.severity, Severity::High, "{kind} {class}");
        }
    }

    /// Lot 386 (named, the rc12 soak's R18: networkd's monitor re-attached
    /// at a restart while the agent ran, signed High "an attempt on the
    /// sensor itself"): the re-attach the bus proved a known root program's
    /// is Low, refused by the coexistence policy, naming the program, its
    /// tag, the proof and what networkd loses until the next boot; the same
    /// refusal unproven (the kernel's attach type alone), or a mark naming
    /// no root entry, stays High with the tag the hook read.
    #[test]
    fn a_proven_networkd_monitor_reattach_is_low_and_any_other_high() {
        use common::bpf_prog_class::{ROOT_REATTACH_KNOWN_BIT, root_reattach_known_ino};
        let ev_tag = |tag, ino| Event::FsProtectDenial {
            pid: 1204,
            uid: 998,
            comm: "systemd-network".into(),
            target_dev: tag,
            target_ino: ino,
            operation: FsProtectOperation::SysctlRootAttach,
            timestamp_ns: 1,
        };
        let ev = |ino| ev_tag(0x342f_e7f3_4749_0662, ino);
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(root_reattach_known_ino(0)))
            .expect("verdict");
        assert_eq!(v.severity, Severity::Low);
        assert!(matches!(v.action, ResponseAction::Log));
        for part in [
            "Refused by the coexistence policy: systemd-networkd's sysctl monitor re-attached \
             after the agent started; networkd runs without it until the next boot",
            "`systemd-network` (pid 1204)",
            "`sysctl_monitor` (tag 342fe7f347490662)",
            "the packaged /usr/lib/systemd/systemd-networkd",
            "as `systemd-network`, forked by PID 1",
            "(systemd-networkd.service)",
            "The refusal stands",
            "raises no posture",
            "stays High",
        ] {
            assert!(v.reasoning.contains(part), "{part}: {}", v.reasoning);
        }
        for ino in [18, root_reattach_known_ino(1), ROOT_REATTACH_KNOWN_BIT | 17] {
            let v = NnLAt001AntiTamperDenial
                .evaluate(&ev(ino))
                .expect("verdict");
            assert_eq!(v.severity, Severity::High, "{ino:#x}");
            assert!(
                v.reasoning.contains(
                    "attempted to attach a cgroup/sysctl program (tag 342fe7f347490662) to the \
                     root cgroup"
                ),
                "{}",
                v.reasoning
            );
            assert!(
                v.reasoning.contains("clearest intent signal"),
                "{}",
                v.reasoning
            );
        }
        // no tag read: named as before
        let v = NnLAt001AntiTamperDenial.evaluate(&ev_tag(0, 18)).unwrap();
        assert!(
            v.reasoning
                .contains("attach a cgroup/sysctl program to the root cgroup (attach type 18)"),
            "{}",
            v.reasoning
        );
    }

    /// Lot 304 (named): a root program the kernel-state round proved a
    /// known system program is Low, named with its loader's proof — the
    /// program, the loader's pid, name and uid, the link, the packaged
    /// executable, when it was loaded; the same operation without the proof
    /// (0), or with a proof naming no entry of the table, stays High.
    #[test]
    fn a_known_root_program_is_low_with_its_proof_and_any_other_high() {
        use common::bpf_prog_class::{ROOT_PROG_KNOWN_BIT, root_prog_known_dev};
        let ev = |pid, uid, comm: &str, dev| Event::FsProtectDenial {
            pid,
            uid,
            comm: comm.into(),
            target_dev: dev,
            target_ino: 35,
            operation: FsProtectOperation::SysctlRootProg,
            timestamp_ns: 1,
        };
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(
                631,
                998,
                "systemd-network",
                root_prog_known_dev(0, false, 3),
            ))
            .unwrap();
        assert_eq!(v.severity, Severity::Low);
        assert_eq!(v.action, ResponseAction::Log);
        for want in [
            "known system program",
            "`sysctl_monitor` (id 35)",
            "systemd-networkd's sysctl monitor",
            "pid 631 (`systemd-network`, the record's principal)",
            "(link id 3)",
            "the packaged /usr/lib/systemd/systemd-networkd",
            "loaded before the agent started",
            "Not refused",
        ] {
            assert!(v.reasoning.contains(want), "{want}: {}", v.reasoning);
        }
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(
                2001,
                998,
                "systemd-network",
                root_prog_known_dev(0, true, 9),
            ))
            .unwrap();
        assert_eq!(v.severity, Severity::Low);
        assert!(
            v.reasoning.contains("saw that process load it")
                && v.reasoning.contains("inside a trusted-installer window")
                && v.reasoning.contains("(link id 9)"),
            "{}",
            v.reasoning
        );
        // no proof, or a proof of no entry: High, as a program not ours
        for dev in [0, ROOT_PROG_KNOWN_BIT | (7 << 32) | 3, 1 << 62] {
            let v = NnLAt001AntiTamperDenial
                .evaluate(&ev(631, 998, "systemd-network", dev))
                .unwrap();
            assert_eq!(v.severity, Severity::High, "{dev:#x}");
            assert!(
                v.reasoning.contains("not the agent's (id 35)"),
                "{}",
                v.reasoning
            );
        }
    }

    /// Lot 304 (named): a baseline LSM program proven a known system
    /// program (PID 1's `restrict_filesystems`) is Low with its loader's
    /// proof; without the bit, as an unseen program, as a link, or with
    /// traits that name no entry, it is weighed as before (High for an LSM
    /// program).
    #[test]
    fn a_known_baseline_program_is_low_and_any_other_weighed_as_before() {
        use common::bpf_prog_class::{CROSSVIEW_KNOWN_BIT, crossview_ino, object_comm};
        let ev = |op, pid, comm: &str, ino| Event::FsProtectDenial {
            pid,
            uid: 0,
            comm: comm.into(),
            target_dev: 0xe8932b6bae2b9745,
            target_ino: ino,
            operation: op,
            timestamp_ns: 1,
        };
        let rfs = object_comm("restrict_filesy", "bpf_lsm_file_open");
        let known = crossview_ino(false, false, 29, 21) | CROSSVIEW_KNOWN_BIT;
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(FsProtectOperation::BpfBaseline, 1, &rfs, known))
            .unwrap();
        assert_eq!(v.severity, Severity::Low);
        for want in [
            "A known system program: BPF program id 21 `restrict_filesy`",
            "tag e8932b6bae2b9745",
            "systemd's RestrictFileSystems=",
            "pid 1 (the record's principal) holds its link",
            "the packaged /usr/lib/systemd/systemd",
            "before the agent started",
        ] {
            assert!(v.reasoning.contains(want), "{want}: {}", v.reasoning);
        }
        // systemd-networkd's program, as a baseline record
        let mon = object_comm("sysctl_monitor", "cgroup");
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(
                FsProtectOperation::BpfBaseline,
                631,
                &mon,
                crossview_ino(false, false, 23, 35) | CROSSVIEW_KNOWN_BIT,
            ))
            .unwrap();
        assert!(
            v.reasoning.contains("systemd-networkd's sysctl monitor"),
            "{}",
            v.reasoning
        );
        let high = |op, comm: &str, ino| {
            let v = NnLAt001AntiTamperDenial
                .evaluate(&ev(op, 1, comm, ino))
                .unwrap();
            assert_eq!(
                v.severity,
                Severity::High,
                "{comm} {ino:#x}: {}",
                v.reasoning
            );
            assert!(
                !v.reasoning.contains("known system program"),
                "{}",
                v.reasoning
            );
        };
        // no bit
        high(
            FsProtectOperation::BpfBaseline,
            &rfs,
            crossview_ino(false, false, 29, 21),
        );
        // unseen, with the bit
        high(FsProtectOperation::BpfUnseen, &rfs, known);
        // another attach point, another name, another type
        high(
            FsProtectOperation::BpfBaseline,
            &object_comm("restrict_filesy", "bpf_lsm_bprm_check_security"),
            known,
        );
        high(
            FsProtectOperation::BpfBaseline,
            &object_comm("rootkit", "bpf_lsm_file_open"),
            known,
        );
        high(
            FsProtectOperation::BpfBaseline,
            &rfs,
            crossview_ino(false, false, 26, 21) | CROSSVIEW_KNOWN_BIT,
        );
        // a link record with the bit is no known program (a link of a
        // refused type stays as lot 290 weighs it: Low, never "known")
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(
                FsProtectOperation::BpfBaseline,
                1,
                &rfs,
                crossview_ino(true, false, 29, 21) | CROSSVIEW_KNOWN_BIT,
            ))
            .unwrap();
        assert!(
            !v.reasoning.contains("known system program"),
            "{}",
            v.reasoning
        );
    }

    /// Named test (lot 340, the alpha's daily false positives): on Ubuntu
    /// 26.04 the user manager's `tracepoint` probe at the first login and
    /// networkd's `kprobe` probe at its start were refused and signed High
    /// at every boot. A record the agent proved a known system probe's
    /// (`target_dev`: the bit and the entry) is Low, still a refusal; the
    /// kernel's record (0), a stray marker, the entry's marker on another
    /// program type, and any other loader keep High.
    #[test]
    fn a_proven_known_system_probe_is_low_and_every_other_load_keeps_high() {
        use common::bpf_prog_class::{
            KNOWN_PROBE_BIT, PROG_TYPE_KPROBE, PROG_TYPE_LSM, PROG_TYPE_TRACEPOINT, known_probe_dev,
        };
        let ev = |comm: &str, dev, ty: u32| Event::FsProtectDenial {
            pid: 868,
            uid: 998,
            comm: comm.into(),
            target_dev: dev,
            target_ino: u64::from(ty),
            operation: FsProtectOperation::BpfProgType,
            timestamp_ns: 1,
        };
        let v = |e| NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        for (comm, entry, ty, loader) in [
            (
                "systemd",
                0u16,
                PROG_TYPE_TRACEPOINT,
                "/usr/lib/systemd/systemd",
            ),
            (
                "systemd-network",
                1,
                PROG_TYPE_KPROBE,
                "/usr/lib/systemd/systemd-networkd",
            ),
        ] {
            let k = v(ev(comm, known_probe_dev(entry), ty));
            assert_eq!(
                (k.action.clone(), k.severity),
                (ResponseAction::Log, Severity::Low)
            );
            for part in ["BPF load, refused", loader, "device and inode"] {
                assert!(k.reasoning.contains(part), "{part}: {}", k.reasoning);
            }
            for dev in [0, KNOWN_PROBE_BIT | 9, known_probe_dev(entry) | (1 << 20)] {
                let h = v(ev(comm, dev, ty));
                assert_eq!(h.severity, Severity::High, "dev {dev:#x}");
                assert!(h.reasoning.contains("refused it"), "{}", h.reasoning);
            }
            let h = v(ev(comm, known_probe_dev(entry), PROG_TYPE_LSM));
            assert_eq!(h.severity, Severity::High);
        }
        let h = v(ev("python3", 0, PROG_TYPE_KPROBE));
        assert_eq!(h.severity, Severity::High);
    }

    /// Lot 345 (named; the re-check of #550, N2 and point 1 (ii)): a load
    /// the content refused — an fmod_ret, a forbidden helper's or kfunc's
    /// call, an unreadable program — is named for what it is, High, and
    /// says the opt-out does not cover it; the type's own refusal keeps its
    /// text.
    #[test]
    fn a_content_refusal_is_named_and_high() {
        use common::bpf_prog_class::{
            CONTENT_CALL, CONTENT_FMOD_RET, CONTENT_UNJUDGED, PROG_TYPE_KPROBE, PROG_TYPE_TRACING,
        };
        let ev = |dev: u8, ino: u32| Event::FsProtectDenial {
            pid: 4242,
            uid: 0,
            comm: "python3".into(),
            target_dev: dev as u64,
            target_ino: ino as u64,
            operation: FsProtectOperation::BpfProgType,
            timestamp_ns: 1,
        };
        let v = |e| NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        for (dev, ty, parts) in [
            (
                CONTENT_FMOD_RET,
                PROG_TYPE_TRACING,
                &["`tracing` BPF program", "fmod_ret", "security_file_open"][..],
            ),
            (
                CONTENT_CALL + 2,
                PROG_TYPE_KPROBE,
                &["`kprobe`", "calls bpf_send_signal:"][..],
            ),
            (
                CONTENT_CALL + 3,
                PROG_TYPE_KPROBE,
                &["calls bpf_send_signal_thread"][..],
            ),
            (
                CONTENT_CALL + 1,
                PROG_TYPE_KPROBE,
                &["calls bpf_override_return"][..],
            ),
            (
                CONTENT_CALL,
                0,
                &["load a BPF program that calls bpf_probe_write_user"][..],
            ),
            (
                CONTENT_CALL + 4,
                PROG_TYPE_TRACING,
                &["calls bpf_send_signal_task"][..],
            ),
            (
                CONTENT_UNJUDGED,
                PROG_TYPE_KPROBE,
                &["could not be read whole"][..],
            ),
        ] {
            let h = v(ev(dev, ty));
            assert_eq!(h.severity, Severity::High, "{dev}");
            for part in parts
                .iter()
                .chain(&["even one the signed per-rule policy's `bpf-loader-allow` names"])
            {
                assert!(h.reasoning.contains(part), "{part}: {}", h.reasoning);
            }
        }
        let t = v(ev(0, PROG_TYPE_KPROBE));
        assert!(
            t.reasoning.contains("a type that can rewrite"),
            "{}",
            t.reasoning
        );
    }

    /// Lot 349 (the review of #558, F1): a window's held load is High and
    /// not refused, naming the call and the id; each refused use names
    /// itself (the run, the perf attach, the tail-call slot) and the call;
    /// a load the full held set refuses says so.
    #[test]
    fn a_held_program_s_load_and_uses_are_named_and_high() {
        use common::bpf_prog_class::CONTENT_CALL;
        use common::wire::{BPF_HELD_FULL, BPF_HELD_SET_BPF, bpf_held_dev};
        let ev = |op, dev, ino| Event::FsProtectDenial {
            pid: 4242,
            uid: 0,
            comm: "loader".into(),
            target_dev: dev,
            target_ino: ino,
            operation: op,
            timestamp_ns: 1,
        };
        let v = |e| NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        // slot 2: bpf_send_signal; type 2: kprobe
        let verdict = (u64::from(CONTENT_CALL + 2) << 32) | 2;
        let l = v(ev(
            FsProtectOperation::BpfHeldLoad,
            bpf_held_dev(0, verdict),
            77,
        ));
        assert_eq!(l.severity, Severity::High);
        for n in [
            "inside a trusted-installer window",
            "program id 77",
            "`kprobe`",
            "bpf_send_signal",
            "held",
        ] {
            assert!(l.reasoning.contains(n), "{n}: {}", l.reasoning);
        }
        assert!(!l.reasoning.contains("refused it"), "{}", l.reasoning);
        for (how, named) in [
            (u32::from(10u8), "run (BPF_PROG_RUN)"),
            (BPF_HELD_SET_BPF, "PERF_EVENT_IOC_SET_BPF"),
            (28, "BPF_LINK_CREATE"),
            (2, "tail call"),
        ] {
            let u = v(ev(
                FsProtectOperation::BpfHeldUse,
                bpf_held_dev(how, verdict),
                77,
            ));
            assert_eq!(u.severity, Severity::High);
            for n in [
                named,
                "program id 77",
                "bpf_send_signal",
                "refused it",
                "pidfd_getfd",
            ] {
                assert!(u.reasoning.contains(n), "{how} {n}: {}", u.reasoning);
            }
        }
        let f = v(ev(
            FsProtectOperation::BpfHeldUse,
            bpf_held_dev(BPF_HELD_FULL, verdict),
            78,
        ));
        assert!(
            f.reasoning.contains("held set is full") && f.reasoning.contains("fail closed"),
            "{}",
            f.reasoning
        );
    }

    /// Lot 349 (the re-check of #558, N1): a tail call's slot whose value
    /// the hook could not read is refused — the record says so, names the
    /// prog array, is High, and does not name a program it never read.
    #[test]
    fn a_tail_call_slot_whose_value_cannot_be_read_is_a_refusal_named() {
        use common::wire::{BPF_HELD_SLOT_UNREAD, bpf_held_dev};
        let e = Event::FsProtectDenial {
            pid: 4242,
            uid: 0,
            comm: "loader".into(),
            target_dev: bpf_held_dev(BPF_HELD_SLOT_UNREAD, 0),
            target_ino: 31,
            operation: FsProtectOperation::BpfHeldUse,
            timestamp_ns: 1,
        };
        let u = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert_eq!(u.severity, Severity::High);
        for n in [
            "prog array map id 31",
            "neither the user nor the kernel path",
            "fail closed",
            "refused it",
        ] {
            assert!(u.reasoning.contains(n), "{n}: {}", u.reasoning);
        }
        assert!(!u.reasoning.contains("program id 31"), "{}", u.reasoning);
    }

    /// Lot 349 (the re-check of #558, item 2): a held program still loaded
    /// after the window is High, not a refusal, and names the program, its
    /// call and where to look.
    #[test]
    fn a_held_program_that_outlives_its_window_is_high_and_named() {
        use common::bpf_prog_class::CONTENT_CALL;
        use common::wire::{BPF_HELD_OUTLIVED, bpf_held_dev};
        let verdict = (u64::from(CONTENT_CALL + 2) << 32) | 2;
        let e = Event::FsProtectDenial {
            pid: 0,
            uid: 0,
            comm: "k349_sig on kprobe".into(),
            target_dev: bpf_held_dev(BPF_HELD_OUTLIVED, verdict),
            target_ino: 77,
            operation: FsProtectOperation::BpfHeldLoad,
            timestamp_ns: 1,
        };
        let l = NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        assert_eq!(l.severity, Severity::High);
        for n in [
            "still loaded after the window closed",
            "program id 77",
            "bpf_send_signal",
            "`kprobe`",
            "k349_sig on kprobe",
        ] {
            assert!(l.reasoning.contains(n), "{n}: {}", l.reasoning);
        }
        assert!(!l.reasoning.contains("refused it"), "{}", l.reasoning);
    }

    /// The review of #565 (F2): the round's summary of the findings its
    /// quota held back is signed with each kind's count, High (Medium when
    /// all are the start's baseline: a host with many BPF programs), not a
    /// refusal, and says where each is listed.
    #[test]
    fn the_round_s_summary_of_what_its_quota_held_back_is_counted_and_signed() {
        let ev = |s: common::wire::SoleTraceSummary| Event::FsProtectDenial {
            pid: 0,
            uid: 0,
            comm: "kernel".into(),
            target_dev: s.target_dev(),
            target_ino: s.target_ino(),
            operation: FsProtectOperation::SoleTraceSummary,
            timestamp_ns: 1,
        };
        let flood = common::wire::SoleTraceSummary {
            unseen: 11_968,
            baseline: 3,
            quota: 32,
            ..Default::default()
        };
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(flood))
            .expect("verdict");
        assert_eq!(v.severity, Severity::High);
        assert_eq!(v.action, ResponseAction::Log);
        for n in [
            "more than 32 of one kind",
            "11968 BPF objects the `bpf` hook never saw load (bpf_unseen)",
            "3 BPF objects present at the agent's start (bpf_baseline)",
            "11971 in all",
            "/run/northnarrow/bpf-foreign",
            "nn-admin status",
        ] {
            assert!(v.reasoning.contains(n), "{n}: {}", v.reasoning);
        }
        assert!(!v.reasoning.contains("refused it"), "{}", v.reasoning);
        assert!(
            !v.reasoning.contains("taint"),
            "a kind with none named: {}",
            v.reasoning
        );
        let start = common::wire::SoleTraceSummary {
            baseline: 4_000,
            quota: 32,
            ..Default::default()
        };
        let v = NnLAt001AntiTamperDenial
            .evaluate(&ev(start))
            .expect("verdict");
        assert_eq!(v.severity, Severity::Medium, "{}", v.reasoning);
        // the re-check of #565 (R2): the objects the record names, and the
        // carried among the counted
        let root = common::wire::SoleTraceSummary {
            root_prog: 5,
            carried: 2,
            quota: 32,
            ..Default::default()
        };
        let named = "sysctl_root_prog 5 top=prog:90:cgroup_sysctl first=prog:88:cgroup_sysctl \
                     last=prog:92:cgroup_sysctl";
        let v = NnLAt001AntiTamperDenial
            .evaluate(&Event::FsProtectDenial {
                pid: 0,
                uid: 0,
                comm: named.into(),
                target_dev: root.target_dev(),
                target_ino: root.target_ino(),
                operation: FsProtectOperation::SoleTraceSummary,
                timestamp_ns: 1,
            })
            .expect("verdict");
        assert_eq!(v.severity, Severity::High);
        for n in [
            "5 programs on the root cgroup's cgroup/sysctl slot",
            "5 in all, 2 of them carried",
            &format!("Held back: {named}."),
            "carried into the next round",
        ] {
            assert!(v.reasoning.contains(n), "{n}: {}", v.reasoning);
        }
    }

    /// Lot 290 (named): the foreign-BPF refusals are named and High; a load
    /// the signed opt-out let through is Low and not refused; the
    /// cross-view's unseen object is High with its type, name, tag and
    /// attach point; the start's baseline is Low, High for a refused type.
    #[test]
    fn foreign_bpf_is_named_and_weighed() {
        use common::bpf_prog_class::{crossview_ino, object_comm, tag_word};
        let ev = |op, comm: &str, dev, ino| Event::FsProtectDenial {
            pid: 4242,
            uid: 0,
            comm: comm.into(),
            target_dev: dev,
            target_ino: ino,
            operation: op,
            timestamp_ns: 1,
        };
        let v = |e| NnLAt001AntiTamperDenial.evaluate(&e).expect("verdict");
        let h = v(ev(FsProtectOperation::BpfHandle, "bpftool", 1, 31));
        assert_eq!(h.severity, Severity::High);
        assert!(
            h.reasoning.contains("map id 31") && h.reasoning.contains("refused it"),
            "{}",
            h.reasoning
        );
        let h = v(ev(FsProtectOperation::BpfHandle, "bpftool", 2, 32));
        assert!(h.reasoning.contains("program id 32"), "{}", h.reasoning);
        let h = v(ev(FsProtectOperation::BpfHandle, "bpftool", 0, 0));
        assert!(
            h.reasoning.contains("/sys/fs/bpf/northnarrow*"),
            "{}",
            h.reasoning
        );
        // lot 373: the packaged bpftool's listing, proven (the mark): Low,
        // still refused; a mark on a kind it never carries keeps High
        use common::bpf_prog_class::BPF_LISTING_BIT;
        for (kind, object) in [(1, "map id 31"), (2, "program id 31")] {
            let l = v(ev(
                FsProtectOperation::BpfHandle,
                "bpftool",
                kind | BPF_LISTING_BIT,
                31,
            ));
            assert_eq!(
                (l.severity, l.action.clone()),
                (Severity::Low, ResponseAction::Log),
                "{}",
                l.reasoning
            );
            assert!(
                l.reasoning.contains(object) && l.reasoning.contains("refusal stands"),
                "{}",
                l.reasoning
            );
        }
        let h = v(ev(
            FsProtectOperation::BpfHandle,
            "bpftool",
            BPF_LISTING_BIT,
            0,
        ));
        assert_eq!(h.severity, Severity::High);
        let t = v(ev(FsProtectOperation::BpfProgType, "bpftrace", 0, 2));
        assert_eq!(t.severity, Severity::High);
        assert!(
            t.reasoning.contains("`kprobe` BPF program")
                && t.reasoning.contains("bpf-loader-allow")
                && t.reasoning.contains("refused it"),
            "{}",
            t.reasoning
        );
        let o = v(ev(FsProtectOperation::BpfProgOptOut, "bpftrace", 0, 26));
        assert_eq!(o.severity, Severity::Low);
        assert!(
            o.reasoning.contains("`tracing`") && !o.reasoning.contains("refused it"),
            "{}",
            o.reasoning
        );
        let tag = tag_word([0xab, 0xcd, 0, 0, 0, 0, 0, 1]);
        let u = v(ev(
            FsProtectOperation::BpfUnseen,
            &object_comm("hide_me", "bpf_lsm_file_open"),
            tag,
            crossview_ino(false, false, 29, 812),
        ));
        assert_eq!(u.severity, Severity::High);
        for n in [
            "id 812",
            "`hide_me`",
            "type `lsm`",
            "tag abcd000000000001",
            "bpf_lsm_file_open",
            "never saw it load",
            "not refused",
        ] {
            assert!(u.reasoning.contains(n), "{n}: {}", u.reasoning);
        }
        let l = v(ev(
            FsProtectOperation::BpfUnseen,
            &object_comm("", "prog 900"),
            0,
            crossview_ino(true, false, 2, 41),
        ));
        assert_eq!(l.severity, Severity::High);
        assert!(
            l.reasoning.contains("BPF link id 41 (link type `tracing`"),
            "{}",
            l.reasoning
        );
        let b = |t, link| {
            v(ev(
                FsProtectOperation::BpfBaseline,
                &object_comm("sd_devices", "cgroup_device"),
                0,
                crossview_ino(link, false, t, 5),
            ))
        };
        assert_eq!(b(15, false).severity, Severity::Low);
        assert_eq!(b(2, false).severity, Severity::High);
        assert_eq!(b(29, false).severity, Severity::High);
        assert_eq!(
            b(2, true).severity,
            Severity::Low,
            "a link: its program is weighed"
        );
        assert!(
            b(15, false)
                .reasoning
                .contains("while the agent was not running")
        );
        assert!(
            b(29, false)
                .reasoning
                .contains("refuses outside a trusted-installer window")
        );
        assert_eq!(
            crossview_severity(FsProtectOperation::BpfUnseen, true, false, 0),
            Severity::High
        );
        // the kernel's own program (loaded before user space): Low, said so
        let k = v(ev(
            FsProtectOperation::BpfBaseline,
            &object_comm("hid_tail_call", "__hid_bpf_tail_call"),
            0,
            crossview_ino(false, true, 26, 2),
        ));
        assert_eq!(k.severity, Severity::Low);
        assert!(
            k.reasoning
                .contains("by the kernel itself before user space"),
            "{}",
            k.reasoning
        );
        assert_eq!(
            crossview_severity(FsProtectOperation::BpfUnseen, false, true, 26),
            Severity::High,
            "an unseen object stays High"
        );
    }
}
