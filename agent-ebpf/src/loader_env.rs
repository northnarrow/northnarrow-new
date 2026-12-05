//! Lot 2.8j (the review of #690, F1/F2): `ldd`'s trace mode as the kernel
//! reads it — the environment of an exec of the dynamic loader, at
//! `sched_process_exec` (laid out in the new image, before its first
//! instruction), classified by [`northnarrow_common::loader_env`]. The exec
//! program asks it for a process whose `comm` names a loader and ORs the
//! answer into the record's `exe.flags`.

use aya_ebpf::{
    cty::c_void,
    helpers::{bpf_get_current_task, generated},
    macros::map,
    maps::PerCpuArray,
};
use northnarrow_common::loader_env::{
    classify, LOADER_ENV_MAX_BYTES, LOADER_ENV_MAX_VARS, LOADER_ENV_VAR_MAX, VAR_FOREIGN, VAR_TRACE,
};
use northnarrow_common::wire::exe::exe_flags::{LOADER_ENV_FOREIGN, LOADER_ENV_READ, LOADER_ENV_TRACE};

use crate::btf_offsets::{
    MM_STRUCT_ENV_END_OFFSET, MM_STRUCT_ENV_START_OFFSET, TASK_STRUCT_MM_OFFSET, TASK_STRUCT_PTRACE_OFFSET,
};

/// One read of a variable (the classification reads its first 32 bytes),
/// the trace variable seen, and whether the last read was a piece of a
/// longer variable — in map memory, so the verifier's states of the loop
/// do not double with them.
#[repr(C)]
pub struct LoaderEnvScratch {
    pub trace: u64,
    pub cont: u64,
    pub var: [u8; LOADER_ENV_VAR_MAX as usize],
}

#[map]
static LOADER_ENV_SCRATCH: PerCpuArray<LoaderEnvScratch> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
unsafe fn peek_u64(src: *const u8) -> Option<u64> {
    // SAFETY: a kernel read through the helper; a fault reads nothing.
    unsafe {
        let mut v = core::mem::MaybeUninit::<u64>::uninit();
        if generated::bpf_probe_read_kernel(v.as_mut_ptr() as *mut c_void, 8, src as *const c_void) != 0 {
            return None;
        }
        Some(v.assume_init())
    }
}

#[inline(always)]
unsafe fn peek_u32(src: *const u8) -> Option<u32> {
    // SAFETY: a kernel read through the helper; a fault reads nothing.
    unsafe {
        let mut v = core::mem::MaybeUninit::<u32>::uninit();
        if generated::bpf_probe_read_kernel(v.as_mut_ptr() as *mut c_void, 4, src as *const c_void) != 0 {
            return None;
        }
        Some(v.assume_init())
    }
}

/// The current task's environment read for the loader: the
/// `exe_flags::LOADER_ENV_*` bits ([`northnarrow_common::loader_env`]); 0
/// when not read (an offset not known, a fault, past the bounds). A global
/// function: the verifier checks it once, on its own.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn nn_loader_env() -> u64 {
    // SAFETY: the task and its mm through the kernel helper, the
    // environment through the user one, into this program's map memory.
    unsafe { loader_env() }
}

#[inline(always)]
unsafe fn loader_env() -> u64 {
    // SAFETY: the body's 2021 unsafe context, made explicit (main.rs, "Unsafe code").
    unsafe {
        let task = bpf_get_current_task() as *const u8;
        if task.is_null() {
            return 0;
        }
        // a tracer can rewrite the environment after this read: not read
        // as a trace (an offset not known: not read at all)
        let Some(po) = off_opt!(TASK_STRUCT_PTRACE_OFFSET) else {
            return 0;
        };
        match peek_u32(task.add(po & 0xffff)) {
            Some(0) => {}
            Some(_) => return (LOADER_ENV_READ | LOADER_ENV_FOREIGN) as u64,
            None => return 0,
        }
        let (Some(os), Some(oe)) = (off_opt!(MM_STRUCT_ENV_START_OFFSET), off_opt!(MM_STRUCT_ENV_END_OFFSET)) else {
            return 0;
        };
        let mm = match peek_u64(task.add(off!(TASK_STRUCT_MM_OFFSET))) {
            Some(m) if m != 0 => m as *const u8,
            _ => return 0,
        };
        let (Some(start), Some(end)) = (peek_u64(mm.add(os)), peek_u64(mm.add(oe))) else {
            return 0;
        };
        if end < start || end - start > LOADER_ENV_MAX_BYTES {
            return 0;
        }
        let Some(s) = LOADER_ENV_SCRATCH.get_ptr_mut(0) else {
            return 0;
        };
        core::ptr::write_volatile(&mut (*s).trace, 0);
        core::ptr::write_volatile(&mut (*s).cont, 0);
        let var = (*s).var.as_mut_ptr();
        let mut p = start;
        let mut vars = 0u32;
        while vars <= LOADER_ENV_MAX_VARS {
            if p >= end {
                return LOADER_ENV_READ as u64 | core::ptr::read_volatile(&(*s).trace);
            }
            let len = generated::bpf_probe_read_user_str(var as *mut c_void, LOADER_ENV_VAR_MAX, p as *const c_void);
            if len <= 0 {
                return 0;
            }
            // a read as long as the buffer is a piece of a longer variable:
            // its NUL the helper's, the next read goes on from its last byte
            let piece = len as u32 >= LOADER_ENV_VAR_MAX;
            if core::ptr::read_volatile(&(*s).cont) == 0 {
                let head = [
                    core::ptr::read_volatile(var as *const u64),
                    core::ptr::read_volatile(var.add(8) as *const u64),
                    core::ptr::read_volatile(var.add(16) as *const u64),
                    core::ptr::read_volatile(var.add(24) as *const u64),
                ];
                match classify(&head) {
                    VAR_FOREIGN => return (LOADER_ENV_READ | LOADER_ENV_FOREIGN) as u64,
                    VAR_TRACE => core::ptr::write_volatile(&mut (*s).trace, LOADER_ENV_TRACE as u64),
                    _ => {}
                }
            }
            core::ptr::write_volatile(&mut (*s).cont, piece as u64);
            p += len as u64 - piece as u64;
            vars += 1;
        }
        0
    }
}
