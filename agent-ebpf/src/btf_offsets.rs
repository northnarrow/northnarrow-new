//! Kernel struct field offsets — re-exported from the single source.
//!
//! The constants (and the BUG-036 boot-time revalidation table) now
//! live in [`northnarrow_common::btf_offsets`] so the agent revalidates
//! the EXACT values these eBPF programs compile in — one source of
//! truth, no second copy to drift out of sync.
//!
//! aya-ebpf (0.1, 0.2) emits no CO-RE field relocations: each kernel
//! dereference in the LSM hooks / sensors still goes through one of
//! these byte offsets plus `bpf_probe_read_kernel`. Drift is caught at
//! the agent's boot (refuse-to-start), not here — these are the
//! fast-path values. This module preserves the `crate::btf_offsets::*`
//! import paths the hooks already use.

pub(crate) use northnarrow_common::btf_offsets::*;

use aya_ebpf::{macros::map, maps::Array};
use northnarrow_common::btf_offsets::{BTF_OFFSETS_ABSENT, BTF_OFFSETS_MAGIC, BTF_OFFSETS_SLOTS, HOOK_ARG_MAX};

/// Runtime offset table, written by the agent before any program is
/// attached (multi-kernel, level 1). Slot 0 carries
/// [`BTF_OFFSETS_MAGIC`] once every slot is valid; until then [`rt`]
/// returns the compiled-in constant, so an unarmed map behaves exactly
/// like the build before runtime offsets existed.
#[map]
pub static BTF_OFFSETS: Array<u32> = Array::with_max_entries(BTF_OFFSETS_SLOTS, 0);

/// Offset for `slot`, resolved from the running kernel's BTF by the
/// agent, or `default` (the compiled-in constant) when the map is not
/// armed. Always inlined: two bounded array reads per use.
#[inline(always)]
pub fn rt(slot: u32, default: usize) -> usize {
    match BTF_OFFSETS.get(0) {
        Some(magic) if *magic == BTF_OFFSETS_MAGIC => match BTF_OFFSETS.get(slot) {
            Some(v) => *v as usize,
            None => default,
        },
        _ => default,
    }
}

/// Like [`rt`] for `optional` entries: `None` when the agent marked the
/// slot [`BTF_OFFSETS_ABSENT`] (field missing on this kernel). Unarmed
/// map → `Some(default)`, as before.
#[inline(always)]
pub fn rt_opt(slot: u32, default: usize) -> Option<usize> {
    match BTF_OFFSETS.get(0) {
        Some(magic) if *magic == BTF_OFFSETS_MAGIC => match BTF_OFFSETS.get(slot) {
            Some(v) if *v == BTF_OFFSETS_ABSENT => None,
            Some(v) => Some(*v as usize),
            None => Some(default),
        },
        _ => Some(default),
    }
}

/// Lot 2.4b: like [`rt_opt`] with no compiled fallback — `None` also when
/// the map is not armed (a field read only where a guessed offset would
/// read another field: `inode.i_generation`, moved in 6.12).
#[inline(always)]
pub fn rt_armed(slot: u32) -> Option<usize> {
    match BTF_OFFSETS.get(0) {
        Some(magic) if *magic == BTF_OFFSETS_MAGIC => match BTF_OFFSETS.get(slot) {
            Some(v) if *v == BTF_OFFSETS_ABSENT => None,
            Some(v) => Some(*v as usize),
            None => None,
        },
        _ => None,
    }
}

/// Position of an LSM hook argument in the hook's context, resolved by
/// the agent from the running kernel's prototype (lab PR 164,
/// `HOOK_ARGS`). `None` when the map is not armed, when the agent marked
/// the slot absent (a prototype of another shape), or for a value out of
/// bounds: unlike the offsets there is no compiled fallback, because a
/// guessed position reads another argument (`inode_setattr`'s dentry is
/// argument 0 up to 6.8 and argument 1 from 6.9).
#[inline(always)]
pub fn hook_arg(slot: u32) -> Option<usize> {
    match BTF_OFFSETS.get(0) {
        Some(magic) if *magic == BTF_OFFSETS_MAGIC => match BTF_OFFSETS.get(slot) {
            Some(v) if *v < HOOK_ARG_MAX => Some(*v as usize),
            _ => None,
        },
        _ => None,
    }
}

/// `off_opt!(FOO_OFFSET)` → `Option<usize>` (see [`rt_opt`]).
macro_rules! off_opt {
    ($name:ident) => {
        $crate::btf_offsets::rt_opt($crate::btf_offsets::slot::$name, $name)
    };
}

/// `off!(FOO_OFFSET)` → the runtime value of that offset (see [`rt`]).
/// The constant stays referenced (it is the fallback), so the existing
/// `use crate::btf_offsets::FOO_OFFSET` imports remain in use.
macro_rules! off {
    ($name:ident) => {
        $crate::btf_offsets::rt($crate::btf_offsets::slot::$name, $name)
    };
}
