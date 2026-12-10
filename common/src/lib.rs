//! Shared types for the NorthNarrow EDR.
//!
//! Two layers live here:
//!
//! - [`wire`] holds Plain-Old-Data structs that cross the kernel↔userland
//!   boundary inside eBPF ringbuffers. It is `no_std`-compatible and used
//!   by the eBPF program (`agent-ebpf`) with `default-features = false`.
//! - The `std` feature (default) adds the userland helpers of those
//!   layouts (`wire::cstr_lossy`, the name tables of `wire::execpol` and
//!   `wire::execq`, the bytemuck derives). The richer
//!   userland representation (`Event`, `Verdict`, `ResponseAction`,
//!   `Severity`) is nn-model's since the Wave 4 restructure's R02 (lab PR
//!   240).
//!
//! Keep `common` dependency-light: it is consumed by the agent, the CLI,
//! the eBPF program, and (eventually) the C2 backend.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate alloc;

pub mod wire;

/// The uapi `bpf_cmd` numbers, one copy for the eBPF programs and the
/// agent (lab PR 215). NOT `std`-gated.
pub mod bpf_cmd;
/// Lot 290: the BPF program types refused to a foreign loader, the names
/// the records carry, the cross-view's iterator records. NOT `std`-gated
/// (the names are).
pub mod bpf_prog_class;
/// Hard-coded kernel struct field offsets + the boot-time revalidation
/// table (BUG-036). `no_std`-clean (consts + a `&'static str` table, no
/// alloc) so the eBPF crate compiles the SAME values the agent
/// revalidates against. NOT `std`-gated — the eBPF half needs it with
/// `default-features = false`.
pub mod btf_offsets;
/// Lot 277: the processes not started in the cgroup they run in (the
/// exemptions by cgroup or unit hold for none of them): the eBPF
/// programs' decision and the names they match, shared with the agent.
/// NOT `std`-gated.
pub mod cgroup_join;
/// Lot 273b: the resource files of the protected cgroups, their values as
/// stored and compared, shared by the eBPF programs and the agent. NOT
/// `std`-gated.
pub mod cgroup_limits;
/// Exploit post-condition guard (lab PR 219): the decision model the eBPF
/// programs run and the agent tests. `no_std`, like [`btf_offsets`].
pub mod epg;
/// Lot 2.1 (S2 scaffold): the per-inode marks of executable images — the
/// role mark (lot 2.2) and the bits reserved for S12's code origin. NOT
/// `std`-gated.
pub mod exec_marks;
/// Per-hook fail-open counter slots of the deny hooks, shared by the eBPF
/// programs and the agent (lab PR 215). NOT `std`-gated.
pub mod fail_open;
/// Lot 310 (the re-check 4 of #539): what an exec does with its process's
/// fork record — the eBPF exec program's decision, tested here.
pub mod fork_record;
/// Lot 280b: the kernel's taint flags, the ones that say foreign code
/// entered it, and how much a new one weighs. NOT `std`-gated (the
/// letters and meanings are).
pub mod kernel_taint;
/// Lot 2.8j (the review of #690): `ldd`'s trace mode as the eBPF exec
/// program reads the loader's environment at its exec, tested here. NOT
/// `std`-gated (the tests' model is).
pub mod loader_env;
pub mod module_judge;
pub mod mount_guard;
/// The re-check 2 of #567: when a refused read-mode ptrace access of the
/// agent's processes is recorded — the eBPF record's rule, tested here.
/// NOT `std`-gated.
pub mod ptrace_read;
/// Ring-buffer drop slots shared by eBPF producers and the agent.
pub mod ring_drops;
pub mod sysctl_judge;
/// Lot 2.3a (stage S2): the decisions of the trusted-installer window per
/// process tree as the eBPF programs take them (the lift test, the exec
/// and mapping rule, the block devices, the ancestors and the key files,
/// a refusal's class, the fatal signals), tested here. NOT `std`-gated.
pub mod window_tree;

// Wave 4 restructure, R03 (lab PR 240): the admin protocol
// (`wire::admin_protocol`), the signed payloads
// (`wire::admin_signed_payload`), the quorum, the shutdown marker and the
// watchdog hold are nn-proto's (`crates/nn-proto`); `atomic_file` and
// `sd_notify` are northnarrow-antitamper-bpf's. R02 (lab PR 240): the event
// model (`model`, re-exported here), `posture_types`, `netaddr`,
// `log_escape` and the std types of `wire` (`FimEvent`, `NetFlowEvent`,
// `NetListenerEvent`, `TlsFingerprint`, …) are nn-model's, `dns_qname`
// nn-parse's. No re-export here: those crates depend on this one. Lab PR
// 241: the exec quarantine's scanner protocol and hash list (`execq`) are
// nn-proto's too; the raw layouts of its kernel records stay
// (`wire::execq`).
