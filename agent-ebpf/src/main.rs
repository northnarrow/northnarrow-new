//! NorthNarrow eBPF program: process exec sensor.
//!
//! Tappa 1: a tracepoint on `sched/sched_process_exec` builds a
//! [`ProcessSpawnRaw`] event for every exec on the system and pushes
//! it into a 256 KiB ringbuffer for the userland agent to consume.
//!
//! Constraints (verifier-friendly):
//! - `no_std`, no allocations, no panics in the hot path.
//! - All loops are bounded by compile-time constants.
//! - The event lives in ringbuffer-reserved memory; no extra copy.
//!
//! Layout MUST stay in sync with `northnarrow_common::wire`. The
//! struct is consumed by userland via `bytemuck::Pod`.
//!
//! ## Unsafe code (lot 396, edition 2024)
//!
//! Since edition 2024 the body of an `unsafe fn` is no longer an unsafe
//! context by itself (`unsafe_op_in_unsafe_fn`). Each `unsafe fn` of this
//! crate wraps its whole body in one explicit `unsafe {}` block: the
//! context the body had under 2021, so the migration moved no code. Every
//! such block's `// SAFETY:` line points here; the argument is the same
//! for all of them:
//! - the kernel's verifier checks every memory access of this object at
//!   load, and refuses a program that could fault or reach out of bounds;
//! - kernel and user memory is read through the `bpf_probe_read_*`
//!   helpers, which return an error instead of faulting;
//! - a map value is reached through aya's accessors, which check the
//!   lookup's pointer for null (as the verifier requires) before any use.
//!
//! The crate has no `static mut` (aya 0.2's maps are plain statics), so
//! the former crate-wide `allow(static_mut_refs)` is gone.
//!
//! ## Edition 2024 and the verifier (lot 396)
//!
//! Edition 2024 ends an `if let` scrutinee's temporaries in each arm, and
//! a block's tail temporaries before its locals. LLVM lays out the code it
//! gets from those scopes differently, and the verifier's count of some
//! small programs moved by up to 18 % against rc15's (the five lab
//! kernels). In the paths of the programs that grew by more than 1 % on one
//! of them (`census_links`, `census_progs`, `dns_nss_resolve`,
//! `epg_sys_exit`, `bpf_prog_guard` through `nn_calibrate` and
//! `nn_scan_chunk`, `fork_parent_record`, `fim_file_open_observe`,
//! `fim_file_open_sensor`) and of the FIM observers that share their
//! helpers, 22 `if let`s are `match`es, whose temporaries end once, after
//! the arms, as 2021's did, and two map keys are bound before their
//! lookup: those programs' instructions are 2021's again. Such a `match`
//! goes back to an `if let` only with `nn-lab.sh verifier-check` run on
//! the five kernels.

#![no_std]
#![no_main]

#[macro_use]
mod btf_offsets;
mod bpf_census;
mod bpf_defense;
mod cgroup_files;
mod cgroup_guard;
mod cgroup_join;
mod budget;
mod comm;
mod controller_change;
mod dns_answer;
mod dns_nss;
mod dns_query;
mod dns_skb;
mod drops;
mod epg;
mod epg_lite;
mod exec_check;
mod exec_lsm;
mod execpol;
mod execq;
mod fail_open;
mod file_open;
mod fim_watch;
mod fork_parent;
mod inbound;
mod inet_csk_listen;
mod inode_dev;
mod inode_protect;
mod loader_env;
mod io_uring;
mod module_load;
mod mount_guard;
mod mount_setattr;
mod opaque;
mod open_sensor;
mod ptrace_check;
mod read_repeat;
mod role_maps;
mod sensor_probe;
mod sigio_guard;
mod socket_connect;
mod stdio;
mod sysctl_guard;
mod task_kill;
mod task_scratch;
mod task_limits;
mod tcp_close;
mod tcp_connect;
mod tls_hello;
mod udp_sendmsg_outbound;
mod window_maps;
mod window_tree;
mod uiter;
mod zero;

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_kernel_buf,
        bpf_probe_read_user_buf,
    },
    macros::{map, tracepoint},
    maps::{RingBuf},
    programs::TracePointContext,
    EbpfContext,
};
use northnarrow_common::wire::{spawn_trunc, ProcessSpawnRaw, ARGV_LEN, FILENAME_LEN, TASK_COMM_LEN};

use crate::btf_offsets::{
    MM_STRUCT_ARG_END_OFFSET, MM_STRUCT_ARG_START_OFFSET, PF_KTHREAD, TASK_STRUCT_COMM_OFFSET,
    TASK_STRUCT_FLAGS_OFFSET, TASK_STRUCT_GROUP_LEADER_OFFSET, TASK_STRUCT_MM_OFFSET,
    TASK_STRUCT_REAL_PARENT_OFFSET, TASK_STRUCT_START_TIME_OFFSET, TASK_STRUCT_TGID_OFFSET,
    TP_SCHED_EXEC_FILENAME_OFFSET,
};

/// Ringbuffer carrying [`ProcessSpawnRaw`] events to userland.
/// 1 MiB: about 750 records of 1,392 bytes (Tappa 10.9 step 2 appended
/// the executed file's identity), sized to absorb short bursts.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);


// `sched_process_exec` event format (see
// /sys/kernel/debug/tracing/events/sched/sched_process_exec/format):
//
//   field:unsigned short common_type;        offset:0;  size:2;
//   field:unsigned char  common_flags;       offset:2;  size:1;
//   field:unsigned char  common_preempt_count;offset:3; size:1;
//   field:int            common_pid;         offset:4;  size:4;
//   field:__data_loc char[] filename;        offset:8;  size:4;
//   field:pid_t          pid;                offset:12; size:4;
//   field:pid_t          old_pid;            offset:16; size:4;
//
// That is the upstream layout. Vendor kernels extend the common header
// (RHEL 9: `common_preempt_lazy_count` at 8, filename at 12), so the
// data_loc offset is read through `off!(TP_SCHED_EXEC_FILENAME_OFFSET)` —
// resolved by userland from the tracefs `format` file at boot.
//
// The `__data_loc` is a u32: low 16 bits = byte offset to the string
// from the start of the event, high 16 bits = string length (incl NUL).

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    match try_sched_process_exec::<true>(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Lab PR 224: [`sched_process_exec`] without the standard-stream probes
/// (`crate::stdio`), for a kernel whose verifier refuses them. The agent
/// loads it only then, records R020's loss as a degradation, and keeps the
/// exec record — whose `stdio` and `parent_stdio` stay zero, "not read".
#[tracepoint]
pub fn sched_process_exec_nostdio(ctx: TracePointContext) -> u32 {
    match try_sched_process_exec::<false>(&ctx) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

#[inline(always)]
fn try_sched_process_exec<const STDIO: bool>(ctx: &TracePointContext) -> Result<(), i64> {
    let mut entry = match EVENTS.reserve::<ProcessSpawnRaw>(0) {
        Some(e) => e,
        None => {
            // Ringbuf full — bump the per-CPU drop counter and return
            // success so the verifier doesn't see this as an error path.
            crate::drops::bump(northnarrow_common::ring_drops::ring_slot::EXEC);
            return Ok(());
        }
    };

    // Initialise the reserved slot. `reserve` returns
    // `MaybeUninit<ProcessSpawnRaw>`; we must fully populate it before
    // calling `submit`. We zero first so any padding/short reads stay
    // deterministic.
    let raw_ptr: *mut ProcessSpawnRaw = entry.as_mut_ptr();
    unsafe {
        // SAFETY: ringbuf reservation gives us exclusive write access
        // to a properly aligned region of size_of::<ProcessSpawnRaw>.
        crate::zero::zero(raw_ptr);
    }

    let pid_tgid = bpf_get_current_pid_tgid();
    let uid_gid = bpf_get_current_uid_gid();

    // Fields are filled via direct pointer writes to keep the BPF
    // verifier happy (no large stack copies of MaybeUninit).
    unsafe {
        (*raw_ptr).pid = (pid_tgid >> 32) as u32;
        (*raw_ptr).ppid = 0; // populated below if cheap; left 0 otherwise
        (*raw_ptr).uid = (uid_gid & 0xFFFF_FFFF) as u32;
        (*raw_ptr).gid = (uid_gid >> 32) as u32;
        (*raw_ptr).timestamp_ns = bpf_ktime_get_ns();
    }

    // comm, straight into the record: no zeroed stack copy, whose `memset`
    // subprogram call would cost the precision marks the two stdio probes'
    // global calls below already cost (lab PR 224; KERNEL_COMPATIBILITY
    // "Older verifiers", rule 9).
    unsafe { crate::comm::comm_into(&mut (*raw_ptr).comm) };

    // filename (variable length via __data_loc)
    let data_loc: u32 = match unsafe { ctx.read_at::<u32>(off!(TP_SCHED_EXEC_FILENAME_OFFSET)) } {
        Ok(v) => v,
        Err(_) => 0,
    };
    let f_off = (data_loc & 0xFFFF) as usize;
    // Lot 1.2: the length goes through the stack, so the clamp below is a
    // test on the register the read's size is taken from. LLVM 22 tested
    // the whole `__data_loc` word instead (`data_loc > 0x100ffff`) and
    // shifted another copy for the size: the verifier saw a size of up to
    // 65,535 bytes and refused both exec programs on 5.15 and 6.12 (`R1
    // min value is outside of the allowed memory range`).
    let mut f_len = crate::opaque::opaque((data_loc >> 16) & 0xFFFF) as usize;
    if f_len > FILENAME_LEN {
        f_len = FILENAME_LEN;
        // External audit EBPF-021: the string (with its NUL) did not fit;
        // say so instead of handing userland a path that looks whole.
        unsafe { (*raw_ptr).trunc_flags |= spawn_trunc::FILENAME };
    }
    if f_off != 0 && f_len != 0 {
        // SAFETY: `f_len` is at most FILENAME_LEN (the clamp above, on the
        // register the size is taken from), the destination the record's
        // `filename` of FILENAME_LEN bytes; the source, at the tracepoint's
        // `__data_loc` offset, is read through bpf_probe_read_kernel_buf
        // (a fault reads nothing, the zeroed field stays).
        let base = ctx.as_ptr() as *const u8;
        let src = unsafe { base.add(f_off) };
        // Read straight into the (already zeroed) ring-buffer entry: a
        // stack temporary read with a *variable* length is "invalid
        // indirect read from stack" on verifiers before 5.17 (Ubuntu
        // 22.04 / 5.15); ring-buffer memory is a valid helper destination
        // on every supported kernel and the clamp above bounds `f_len`.
        let dst = unsafe {
            core::slice::from_raw_parts_mut((*raw_ptr).filename.as_mut_ptr(), FILENAME_LEN)
        };
        let _ = unsafe { bpf_probe_read_kernel_buf(src, &mut dst[..f_len]) };
    }

    // ── Tappa 10.6 D2 — parent context + argv ──────────────────────
    // All reads are best-effort: a failed probe leaves the field zero,
    // which D1 userland decodes as ppid 0 / empty parent_comm / no argv
    // (mixed-fleet-safe). Two-deref chains, each step a kernel probe;
    // the argv block is a single bounded user read (no loop).
    let task = unsafe { bpf_get_current_task() } as *const u8;
    if !task.is_null() {
        // External audit POS-003: the process's own start_time (its fork;
        // exec keeps it), the time the lineage tracker orders an
        // ancestor's exec against.
        if let Ok(start) = unsafe {
            bpf_probe_read_kernel::<u64>(task.add(off!(TASK_STRUCT_START_TIME_OFFSET)) as *const _)
        } {
            unsafe { (*raw_ptr).start_ns = start };
            // Lot 310 (the re-check of #539, N2): the process that forked
            // this one, for its first exec since the fork (never the parent
            // at exec time: an orphan's is its reaper). The re-check 4: the
            // file executed, as the LSM exec hook found it (pass 0), tells
            // a verified systemd-executor, whose exec leaves the record to
            // the unit's program; none in tracepoint mode.
            let (dev, ino) = match crate::exec_lsm::EXEC_HANDOFF.get_ptr(&(task as u64)) {
                Some(v) => unsafe { ((*v).dev, (*v).ino) },
                None => (0, 0),
            };
            let forker = crate::fork_parent::take(task, start, dev, ino);
            unsafe {
                (*raw_ptr).fork_ppid = forker.ppid;
                // lot 352: the forker's start and the anchor, for the
                // chains' ancestry across a forker that never executed
                (*raw_ptr).fork_parent_start = forker.parent_start;
                (*raw_ptr).fork_anchor = forker.anchor;
            }
        }
        // Parent: task->real_parent, then tgid (userspace ppid) +
        // the start of its thread-group leader (PID-reuse key) + comm.
        if let Ok(parent) = unsafe {
            bpf_probe_read_kernel::<*const u8>(
                task.add(off!(TASK_STRUCT_REAL_PARENT_OFFSET)) as *const _,
            )
        } {
            if !parent.is_null() {
                if let Ok(ptgid) = unsafe {
                    bpf_probe_read_kernel::<u32>(parent.add(off!(TASK_STRUCT_TGID_OFFSET)) as *const _)
                } {
                    unsafe { (*raw_ptr).ppid = ptgid };
                }
                // Lab PR 238 (lot 122): the parent PROCESS's start, read
                // off its group leader. `real_parent` is the thread that
                // forked: a child forked by a thread other than the
                // parent's main one would carry that thread's start, not
                // the one the parent's exec reported (its `start_ns`, the
                // lineage key). Unread, the field stays 0 ("unknown"),
                // never a thread's start. Two plain reads into the ring
                // record: no stack copy, no call (KERNEL_COMPATIBILITY
                // "Older verifiers").
                let leader = unsafe {
                    bpf_probe_read_kernel::<*const u8>(
                        parent.add(off!(TASK_STRUCT_GROUP_LEADER_OFFSET)) as *const _,
                    )
                }
                .unwrap_or(core::ptr::null());
                if !leader.is_null() {
                    if let Ok(pstart) = unsafe {
                        bpf_probe_read_kernel::<u64>(
                            leader.add(off!(TASK_STRUCT_START_TIME_OFFSET)) as *const _,
                        )
                    } {
                        unsafe { (*raw_ptr).parent_start_ns = pstart };
                    }
                }
                unsafe {
                    let dst = core::slice::from_raw_parts_mut(
                        (*raw_ptr).parent_comm.as_mut_ptr(),
                        TASK_COMM_LEN,
                    );
                    let _ = bpf_probe_read_kernel_buf(
                        parent.add(off!(TASK_STRUCT_COMM_OFFSET)) as *const u8,
                        dst,
                    );
                }

                // Cluster 15.3 / R011: read parent->flags and test
                // PF_KTHREAD. Non-forgeable from userspace — the
                // kernel sets PF_KTHREAD on kthread creation and no
                // unprivileged op (prctl, unshare, ns trick) can
                // toggle it. Replaces R011's prior userspace
                // /proc/<ppid>/exe absence check which raced against
                // kthread reaping and over-fired.
                //
                // Fail-secure on read error: a failed probe leaves
                // parent_is_kthread at 0 (false), which R011 treats
                // as "userspace parent → FIRE". An off-by-offset
                // BPF / older-BPF-newer-userland combination also
                // surfaces as zero → fire. The only path to
                // EXEMPTION is a successful read with the PF_KTHREAD
                // bit set.
                if let Ok(flags) = unsafe {
                    bpf_probe_read_kernel::<u32>(parent.add(off!(TASK_STRUCT_FLAGS_OFFSET)) as *const _)
                } {
                    if flags & PF_KTHREAD != 0 {
                        unsafe { (*raw_ptr).parent_is_kthread = 1 };
                    }
                }
            }
        }

        // argv: task->mm, then [mm->arg_start, mm->arg_end) — a
        // contiguous NUL-separated user block. One bounded read.
        if let Ok(mm) =
            unsafe { bpf_probe_read_kernel::<*const u8>(task.add(off!(TASK_STRUCT_MM_OFFSET)) as *const _) }
        {
            if !mm.is_null() {
                let arg_start = unsafe {
                    bpf_probe_read_kernel::<usize>(mm.add(off!(MM_STRUCT_ARG_START_OFFSET)) as *const _)
                }
                .unwrap_or(0);
                let arg_end = unsafe {
                    bpf_probe_read_kernel::<usize>(mm.add(off!(MM_STRUCT_ARG_END_OFFSET)) as *const _)
                }
                .unwrap_or(0);
                if arg_start != 0 && arg_end > arg_start {
                    // Clamp to ARGV_LEN-1, then mask, so the upper bound is
                    // provable to the verifier (ARGV_LEN is a power of two)
                    // and the slice index `[..len]` carries no panic branch.
                    // External audit EBPF-021: a longer block is cut, and
                    // the cut is marked — filler options pushed an argument
                    // past byte 511 and the argv looked complete. The
                    // review of #555 (F5): a block of exactly ARGV_LEN
                    // bytes too — it loses its last NUL, a whole argument
                    // when the last one is empty (`argv_read`).
                    let (mut len, cut) = northnarrow_common::wire::argv_read(arg_end - arg_start);
                    if cut {
                        unsafe { (*raw_ptr).trunc_flags |= spawn_trunc::ARGV };
                    }
                    len &= ARGV_LEN - 1;
                    unsafe {
                        let dst = core::slice::from_raw_parts_mut(
                            (*raw_ptr).argv.as_mut_ptr(),
                            ARGV_LEN,
                        );
                        if bpf_probe_read_user_buf(arg_start as *const u8, &mut dst[..len]).is_ok() {
                            (*raw_ptr).argv_len = len as u16;
                        } else {
                            // Unread: no argument is known, which is not
                            // an empty command line.
                            (*raw_ptr).trunc_flags |= spawn_trunc::ARGV;
                        }
                    }
                }
            }
        }

        // Lab PR 224 (CM-03): the new image's fds 0..2 and its real
        // parent's — which are inet sockets, connected out or accepted —
        // read by a global function into map memory, then copied over
        // (rule 1: no ring pointer crosses the call). Not in
        // `sched_process_exec_nostdio`.
        if STDIO {
            let _ = crate::stdio::nn_stdio_probe(task as u64, 0);
            let parent = unsafe {
                bpf_probe_read_kernel::<u64>(
                    task.add(off!(TASK_STRUCT_REAL_PARENT_OFFSET)) as *const _,
                )
            }
            .unwrap_or(0);
            let _ = crate::stdio::nn_stdio_probe(parent, 1);
            if let Some(s) = crate::stdio::STDIO_SCRATCH.get_ptr(0) {
                unsafe {
                    let _ = aya_ebpf::helpers::generated::bpf_probe_read_kernel(
                        &mut (*raw_ptr).stdio as *mut _ as *mut aya_ebpf::cty::c_void,
                        core::mem::size_of::<northnarrow_common::wire::StdioRaw>() as u32,
                        s as *const aya_ebpf::cty::c_void,
                    );
                }
            }
            if let Some(s) = crate::stdio::STDIO_SCRATCH.get_ptr(1) {
                unsafe {
                    let _ = aya_ebpf::helpers::generated::bpf_probe_read_kernel(
                        &mut (*raw_ptr).parent_stdio as *mut _ as *mut aya_ebpf::cty::c_void,
                        core::mem::size_of::<northnarrow_common::wire::StdioRaw>() as u32,
                        s as *const aya_ebpf::cty::c_void,
                    );
                }
            }
        }

        // Tappa 10.9 step 2: the file the caller named, as the LSM exec
        // sensor found it on pass 0 (`exec_lsm::EXEC_HANDOFF`, same task).
        // Absent in tracepoint mode: `exe` stays zero.
        let key = task as u64;
        if let Some(v) = crate::exec_lsm::EXEC_HANDOFF.get_ptr(&key) {
            unsafe {
                let _ = aya_ebpf::helpers::generated::bpf_probe_read_kernel(
                    &mut (*raw_ptr).exe as *mut _ as *mut aya_ebpf::cty::c_void,
                    core::mem::size_of::<northnarrow_common::wire::exe::ExeIdentityRaw>() as u32,
                    v as *const aya_ebpf::cty::c_void,
                );
            }
            // Lot 285: a package manager's `#!` script (dnf, yum) noted for
            // the module write history's lineage (read before the entry
            // goes). A global function.
            let (dev, ino) = unsafe { ((*v).dev, (*v).ino) };
            let _ = crate::exec_lsm::EXEC_HANDOFF.remove(&key);
            let _ = crate::module_load::nn_module_note_exec(task as u64, dev, ino);
        }

        // Lot 2.8j (the review of #690, F1/F2): the environment of an exec
        // of the dynamic loader (by its `comm`), read here, before the
        // loader's first instruction: `ldd`'s trace mode as the rules take
        // it (`loader_env`). A global function; its answer ORed into the
        // record's flags (after the identity's copy above).
        let comm4 = unsafe { core::ptr::read_volatile((*raw_ptr).comm.as_ptr() as *const u32) };
        if northnarrow_common::loader_env::is_loader_comm(comm4) {
            let f = crate::loader_env::nn_loader_env();
            unsafe { (*raw_ptr).exe.flags |= f as u32 };
        }
    }

    entry.submit(0);
    // Lab PR 223 (EXPERIMENTAL): the exec quarantine. The exec is past its
    // point of no return and the task is still in the kernel: a SIGSTOP
    // sent now holds the new image before its first instruction.
    let task = unsafe { bpf_get_current_task() } as *const u8;
    if !task.is_null() {
        unsafe { crate::execq::maybe_stop(task) };
    }
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Reachable only if the verifier accepts a panic path — which it
    // won't. This satisfies the `no_std` requirement for a panic_handler.
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
