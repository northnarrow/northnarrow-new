//! The embedded eBPF object — single source of truth + boot preflight.
//!
//! nn-linux's `build.rs` (the agent's until R09b, lab PR 254) stages the
//! compiled `.o` into `OUT_DIR` and, when
//! it does, records two facts about it as compile-time env:
//!   * `NN_EBPF_EMBEDDED` — `"1"` if a real, **staleness-verified**
//!     object was embedded, `"0"` if only the empty placeholder is
//!     present (a userland-only `cargo build` with no eBPF toolchain).
//!   * `NN_EBPF_OBJECT_SHA` — SHA-256 of the exact embedded bytes.
//!   * `NN_EBPF_BUILD_HASH` — the eBPF source-closure provenance hash
//!     the object was built from (for the auditable boot log line).
//!
//! Embedding the object in ONE place (rather than the two historical
//! `include_bytes_aligned!` copies in `exec.rs` + `multiplexer.rs`)
//! removes the chance of the two loaders ever disagreeing about which
//! bytes they load.
//!
//! [`preflight`] is the runtime half of the staleness guard: the build
//! refuses to embed a *stale* object, and this refuses to *start* on an
//! *absent* (placeholder) or *corrupted* one. Either way the agent
//! never runs against a kernel half that does not match its userland.

use anyhow::{Result, bail};
use aya::include_bytes_aligned;
use sha2::{Digest, Sha256};
use tracing::info;

/// Compiled eBPF object, staged into `OUT_DIR` by nn-linux's `build.rs`.
///
/// `include_bytes_aligned!` wraps the bytes in a `#[repr(align(32))]`
/// struct: aya's ELF parser does pointer-aligned reads internally and
/// fails with "error parsing ELF data" if it gets a 1-byte-aligned
/// slice (which is what `core::include_bytes!` produces).
///
/// Wave 4 restructure, R11b (lab PR 262): this crate's alone. Its loaders
/// take the start's [`crate::boot::IntegrityVerified`]
/// ([`crate::sensors::SensorMultiplexer::start_with_net`],
/// [`crate::sensors::ExecSensor::start`]); the lab builds' one-shot modes
/// (`--sensor-feasibility`, `--verifier-check`) load it under a pin
/// directory of their own and exit before any start.
pub(crate) static EBPF_BYTES: &[u8] =
    include_bytes_aligned!(concat!(env!("OUT_DIR"), "/northnarrow-agent-ebpf"));

/// The loader every load of [`EBPF_BYTES`] starts from: aya's
/// `EbpfLoader` with no target BTF to relocate against.
///
/// Lot 400a (aya 0.16): aya 0.14's `btf(None)` is gone. 0.16 reads the
/// target BTF only for an object with CO-RE relocations or typed kernel
/// symbols, from `/sys/kernel/btf/vmlinux` by path unless told where; ours
/// has neither (`the_object_needs_no_target_btf`), and this source refuses
/// to read one, so the load is the one `btf(None)` made — no relocation,
/// no extern resolved against a kernel BTF — and aya never walks `/sys`
/// (a view the agent reads beneath its anchored roots only). An object
/// that one day needs a target BTF fails to load here, with this message,
/// instead of loading unrelocated. The kernel offsets the programs read
/// come from this kernel's BTF through `btf_revalidate`, as before.
///
/// Lot 2.8e (the second re-check of #685, R1): the object holds one map
/// aya 0.16 hands out only as `Map::Unsupported` — the mapping intents'
/// BPF task storage ([`TASK_STORAGE_MAPS`]: no capacity a process could
/// fill, freed with each thread), which only the programs use. aya refuses
/// the WHOLE object for such a map unless told to allow it (lab PR 219's
/// boot failure on Debian 12); `every_map_is_one_the_agents_aya_loads`
/// holds every other map of the object to the types aya hands out. Its
/// third re-check (NEW-2): pinned by name in the pin root like the
/// window's other maps — aya reuses the pin at the next start after
/// checking its type, sizes and flags against the object's.
pub(crate) fn object_loader<'a>() -> aya::EbpfLoader<'a> {
    let mut loader = aya::EbpfLoader::new();
    loader.btf_source(|_| {
        Err(aya::EbpfError::BtfSourceError(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the agent loads its eBPF object with no target BTF: the object has CO-RE \
             relocations or typed kernel symbols it is not built with",
        )))
    });
    loader.allow_unsupported_maps();
    loader
}

/// Lot 2.8e (the second re-check of #685, R1): the object's maps of a type
/// aya 0.16 hands out only as `Map::Unsupported` — BPF task storage
/// (`BPF_MAP_TYPE_TASK_STORAGE`), read and written by the programs alone:
/// no user-space code takes one from the object. Held by the tests: the
/// embedded object's every other map is a type aya 0.16 loads.
#[cfg(test)]
pub(crate) const TASK_STORAGE_MAPS: &[&str] = &["TREE_MMAP_INTENT"];

/// `"1"` iff `build.rs` embedded a real, staleness-verified object.
const EMBEDDED: &str = env!("NN_EBPF_EMBEDDED");
/// SHA-256 (hex) of the embedded object bytes, as recorded at build.
/// SHA-256 (hex) of the embedded eBPF object — compared with the install
/// manifest at boot (the agent's `install_manifest`).
pub const OBJECT_SHA: &str = env!("NN_EBPF_OBJECT_SHA");
/// eBPF source-closure provenance hash the object was built from.
const BUILD_HASH: &str = env!("NN_EBPF_BUILD_HASH");

/// Boot-time self-check proving the embedded eBPF half is real and
/// intact before any sensor tries to load it. Call this once, early in
/// `main`, and abort on error — running without a matching kernel half
/// would silently disable every sensor, the anti-tamper LSM hooks, and
/// R011's non-forgeable PF_KTHREAD signal.
///
/// Refuses (fail-secure) when:
///   1. no real object was embedded (`NN_EBPF_EMBEDDED != "1"` or empty
///      bytes) — i.e. the binary was built without `cargo xtask build`;
///   2. the embedded bytes do not match the SHA `build.rs` recorded for
///      them — i.e. the object was corrupted or swapped after the
///      build-time staleness guard verified it.
///
/// On success it logs the auditable binding (object SHA + source
/// provenance) so every boot records, in the journal, exactly which
/// kernel half this agent is running.
pub fn preflight() -> Result<()> {
    if EMBEDDED != "1" || EBPF_BYTES.is_empty() {
        bail!(
            "eBPF object not embedded (NN_EBPF_EMBEDDED={EMBEDDED}, {} bytes): this agent \
             binary was built WITHOUT a freshly-compiled eBPF object. Rebuild with \
             `cargo xtask build --release` and reinstall. Refusing to start — running \
             without the kernel half would silently disable every sensor, the anti-tamper \
             LSM hooks, and R011's PF_KTHREAD signal.",
            EBPF_BYTES.len()
        );
    }

    let actual = hex::encode(Sha256::digest(EBPF_BYTES));
    if actual != OBJECT_SHA {
        bail!(
            "embedded eBPF object failed integrity check: expected sha256 {OBJECT_SHA}, got \
             {actual} ({} bytes). The object was corrupted or replaced after the build-time \
             staleness guard verified it. Refusing to start (fail-secure).",
            EBPF_BYTES.len()
        );
    }

    info!(
        object_sha = %OBJECT_SHA,
        build_hash = %BUILD_HASH,
        bytes = EBPF_BYTES.len(),
        "eBPF object preflight OK — embedded kernel half verified against build provenance"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The preflight verdict must agree with what `build.rs` baked in.
    /// Works in both environments: a normal local build embeds a real
    /// (stamped) object → `EMBEDDED == "1"` → preflight passes and the
    /// recorded SHA must match the bytes; a userland-only CI/IDE build
    /// embeds the placeholder → `EMBEDDED == "0"` → preflight refuses.
    #[test]
    fn preflight_decision_matches_build_env() {
        let r = preflight();
        if EMBEDDED == "1" {
            assert!(r.is_ok(), "an embedded build must pass preflight: {r:?}");
            assert!(!OBJECT_SHA.is_empty(), "embedded build must record a SHA");
            assert_eq!(
                hex::encode(Sha256::digest(EBPF_BYTES)),
                OBJECT_SHA,
                "recorded SHA must match the embedded bytes"
            );
            assert!(!EBPF_BYTES.is_empty());
        } else {
            assert!(
                r.is_err(),
                "a placeholder build (NN_EBPF_EMBEDDED=0) must refuse to start"
            );
        }
    }

    /// Set where the eBPF object was built: [`every_map_is_one_the_agents_aya_loads`]
    /// fails on a build that embeds none.
    const REQUIRE_OBJECT_ENV: &str = "NN_REQUIRE_EBPF_OBJECT";

    /// The map types aya 0.16.0's loader turns into a `Map` it can hand
    /// out: `parse_map` in aya-0.16.0/src/bpf.rs (29 types, the same 29 as
    /// aya 0.14.0's; aya 0.13.1 had 20). Any other type — among them
    /// `BPF_MAP_TYPE_TASK_STORAGE` (29), still a `Map::Unsupported` in
    /// 0.16 — fails `EbpfLoader::load` for the WHOLE object ("Unsupported
    /// map type found N") after the kernel created the map, unless
    /// `allow_unsupported_maps` is set: lot 2.8e sets it for the task
    /// storage of [`super::TASK_STORAGE_MAPS`] alone (no user space takes
    /// it). Re-derive the list from that function when aya is upgraded
    /// ([`aya_is_the_version_the_list_was_read_from`]).
    const AYA_0_16_MAP_TYPES: &[aya_obj::generated::bpf_map_type] = {
        use aya_obj::generated::bpf_map_type::*;
        &[
            BPF_MAP_TYPE_ARRAY,
            BPF_MAP_TYPE_PERCPU_ARRAY,
            BPF_MAP_TYPE_PROG_ARRAY,
            BPF_MAP_TYPE_CGROUP_ARRAY,
            BPF_MAP_TYPE_CGROUP_STORAGE_DEPRECATED,
            BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE_DEPRECATED,
            BPF_MAP_TYPE_HASH,
            BPF_MAP_TYPE_LRU_HASH,
            BPF_MAP_TYPE_PERCPU_HASH,
            BPF_MAP_TYPE_LRU_PERCPU_HASH,
            BPF_MAP_TYPE_PERF_EVENT_ARRAY,
            BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
            BPF_MAP_TYPE_RINGBUF,
            BPF_MAP_TYPE_SOCKHASH,
            BPF_MAP_TYPE_SOCKMAP,
            BPF_MAP_TYPE_BLOOM_FILTER,
            BPF_MAP_TYPE_LPM_TRIE,
            BPF_MAP_TYPE_STACK,
            BPF_MAP_TYPE_STACK_TRACE,
            BPF_MAP_TYPE_QUEUE,
            BPF_MAP_TYPE_CPUMAP,
            BPF_MAP_TYPE_DEVMAP,
            BPF_MAP_TYPE_DEVMAP_HASH,
            BPF_MAP_TYPE_XSKMAP,
            BPF_MAP_TYPE_SK_STORAGE,
            BPF_MAP_TYPE_INODE_STORAGE,
            BPF_MAP_TYPE_CGRP_STORAGE,
            BPF_MAP_TYPE_ARRAY_OF_MAPS,
            BPF_MAP_TYPE_HASH_OF_MAPS,
        ]
    };

    /// The class of lab PR 219's boot failure (Debian 12: "loading eBPF
    /// object (BTF, maps, programs) / map error: Unsupported map type found
    /// 29", a hand-declared task-storage map): every map of the embedded
    /// object — `#[map]`, BTF `.maps`, global data — read by aya-obj 0.6.0,
    /// the parser aya 0.16.0 itself runs, must have a type aya 0.16 hands
    /// out. Parsing alone is not enough: aya-obj accepts any type the
    /// kernel knows.
    ///
    /// A userland-only build (CI's `test` job) embeds no object and skips;
    /// where the object is built (CI's `ebpf` job, after `cargo xtask
    /// build-ebpf`) [`REQUIRE_OBJECT_ENV`] is set and a build without it
    /// fails instead of passing as skipped.
    #[test]
    fn every_map_is_one_the_agents_aya_loads() {
        if EMBEDDED != "1" || EBPF_BYTES.is_empty() {
            assert!(
                std::env::var_os(REQUIRE_OBJECT_ENV).is_none(),
                "{REQUIRE_OBJECT_ENV} is set but this build embeds no eBPF object: \
                 run `cargo xtask build-ebpf` before the test"
            );
            eprintln!(
                "no embedded eBPF object in this build: skipped \
                 ({REQUIRE_OBJECT_ENV}=1 fails instead)"
            );
            return;
        }
        let obj = aya_obj::Object::parse(EBPF_BYTES).expect("the eBPF object parses");
        assert!(!obj.maps.is_empty(), "the object declares maps");
        let mut refused: Vec<String> = Vec::new();
        let mut task_storage: Vec<String> = Vec::new();
        for (name, map) in &obj.maps {
            let t = map.map_type();
            match aya_obj::generated::bpf_map_type::try_from(t) {
                Ok(ty) if AYA_0_16_MAP_TYPES.contains(&ty) => {}
                // lot 2.8e: the task storage the loader allows
                // (`object_loader`), named, as the kernel creates it: a
                // 32-bit key, no preallocation, no entry count
                Ok(aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_TASK_STORAGE)
                    if super::TASK_STORAGE_MAPS.contains(&name.as_str()) =>
                {
                    assert_eq!(map.key_size(), 4, "{name}: the key is the task's fd");
                    assert_eq!(map.max_entries(), 0, "{name}: no entry count");
                    assert_eq!(
                        map.map_flags(),
                        aya_obj::generated::BPF_F_NO_PREALLOC,
                        "{name}: local storage is never preallocated"
                    );
                    assert!(map.value_size() > 0, "{name}: a value");
                    // the third re-check of #685 (NEW-2): pinned with the
                    // window's other maps, so a call between its two hooks
                    // across an agent restart keeps its value
                    assert_eq!(
                        map.pinning(),
                        aya_obj::maps::PinningType::ByName,
                        "{name}: pinned by name"
                    );
                    task_storage.push(name.clone());
                }
                Ok(ty) => refused.push(format!("{name}: {ty:?} ({t})")),
                Err(_) => refused.push(format!("{name}: unknown map type {t}")),
            }
        }
        refused.sort();
        assert!(
            refused.is_empty(),
            "maps aya 0.16 cannot load — the agent would refuse to start on every kernel: {refused:?}"
        );
        task_storage.sort();
        let mut named: Vec<String> = super::TASK_STORAGE_MAPS
            .iter()
            .map(|n| (*n).to_string())
            .collect();
        named.sort();
        assert_eq!(
            task_storage, named,
            "the task storage maps the loader allows are the object's, each of them task storage"
        );
    }

    /// Lot 400a: [`object_loader`] gives aya no target BTF, as aya 0.14's
    /// `btf(None)` did — the same load only while the object carries no
    /// CO-RE relocation and no typed kernel symbol, the two things aya 0.16
    /// reads a target BTF for (`EbpfLoader::load`). An object that gained
    /// either would fail every load with the loader's refusal: this names
    /// the cause at build time instead.
    #[test]
    fn the_object_needs_no_target_btf() {
        if EMBEDDED != "1" || EBPF_BYTES.is_empty() {
            assert!(
                std::env::var_os(REQUIRE_OBJECT_ENV).is_none(),
                "{REQUIRE_OBJECT_ENV} is set but this build embeds no eBPF object"
            );
            return;
        }
        let obj = aya_obj::Object::parse(EBPF_BYTES).expect("the eBPF object parses");
        assert!(
            !obj.has_btf_relocations(),
            "the eBPF object carries CO-RE relocations: object_loader gives aya no target BTF"
        );
        assert!(
            !obj.has_typed_ksyms(),
            "the eBPF object carries typed kernel symbols: object_loader gives aya no target BTF"
        );
    }

    /// The 5.15 and 6.1 verifiers' `check_cfg` over one function's
    /// instructions: the back-edges whose edge is a fall-through — a
    /// non-jump instruction's or a call's next instruction (`loop_ok`
    /// false there; a jump's back-edge is a bounded loop, simulated) —
    /// which those kernels reject before verifying anything ("back-edge
    /// from insn … to …"). A call's callee is another function: not
    /// followed.
    fn fallthrough_back_edges(insns: &[aya_obj::generated::bpf_insn]) -> Vec<(usize, usize)> {
        const JMP: u8 = 0x05;
        const JMP32: u8 = 0x06;
        let n = insns.len();
        let edges = |t: usize| -> Vec<(usize, bool)> {
            let i = &insns[t];
            let class = i.code & 0x07;
            if class != JMP && class != JMP32 {
                return vec![(t + 1, false)];
            }
            match i.code & 0xf0 {
                0x90 => vec![],               // exit
                0x80 => vec![(t + 1, false)], // call: its next instruction
                0x00 if class == JMP => vec![((t as i64 + i.off as i64 + 1) as usize, true)],
                _ => vec![
                    (t + 1, true),
                    ((t as i64 + i.off as i64 + 1) as usize, true),
                ],
            }
        };
        let mut state = vec![0u8; n];
        let mut bad = Vec::new();
        // (instruction, its edges, the next edge to follow)
        type Frame = (usize, Vec<(usize, bool)>, usize);
        let mut stack: Vec<Frame> = vec![(0, edges(0), 0)];
        state[0] = 1;
        while let Some((t, es, k)) = stack.last_mut() {
            if *k == es.len() {
                state[*t] = 2;
                stack.pop();
                continue;
            }
            let (w, ok) = es[*k];
            *k += 1;
            let t = *t;
            if w >= n {
                continue;
            }
            match state[w] {
                1 if !ok => bad.push((t, w)),
                0 => {
                    state[w] = 1;
                    stack.push((w, edges(w), 0));
                }
                _ => {}
            }
        }
        bad
    }

    /// Lot 273d's lab (round 12): `protected_write_deny` did not load on
    /// 5.15 and 6.1 — "back-edge from insn 4460 to 4461", a loop LLVM laid
    /// out with a fall-through back-edge (`parse_i64`, now unrolled) — so
    /// the agent did not start there. Every function of the embedded object
    /// is checked as those kernels check it.
    #[test]
    fn no_function_has_a_back_edge_the_5_15_verifier_rejects() {
        if EMBEDDED != "1" || EBPF_BYTES.is_empty() {
            assert!(
                std::env::var_os(REQUIRE_OBJECT_ENV).is_none(),
                "{REQUIRE_OBJECT_ENV} is set but this build embeds no eBPF object"
            );
            return;
        }
        let obj = aya_obj::Object::parse(EBPF_BYTES).expect("the eBPF object parses");
        let mut bad: Vec<String> = Vec::new();
        for f in obj.functions.values() {
            for (t, w) in fallthrough_back_edges(&f.instructions) {
                bad.push(format!("{}: back-edge from insn {t} to {w}", f.name));
            }
        }
        assert!(
            !obj.functions.is_empty(),
            "the object's functions were parsed"
        );
        assert!(
            bad.is_empty(),
            "functions the 5.15 / 6.1 verifier refuses to load: {bad:?}"
        );
    }

    /// The re-check of #567 (N2): the mount guard's allow-list check
    /// (`common::mount_guard::allowed_kernel_mount`) is a function of its
    /// own in the object, which the programs judging a landing point call.
    /// Inlined into `decide`, the BPF back end specialised its loop by the
    /// point's depth and 5.15 matched no kernel mount any more (lot 357's
    /// fix round); xtask's `mount_guard_codegen` pins the source's
    /// `#[inline(never)]`, this what the compiler made of it.
    #[test]
    fn the_mount_guards_allow_list_check_is_a_function_of_the_object() {
        if EMBEDDED != "1" || EBPF_BYTES.is_empty() {
            assert!(
                std::env::var_os(REQUIRE_OBJECT_ENV).is_none(),
                "{REQUIRE_OBJECT_ENV} is set but this build embeds no eBPF object"
            );
            return;
        }
        let obj = aya_obj::Object::parse(EBPF_BYTES).expect("the eBPF object parses");
        let allow: Vec<&str> = obj
            .functions
            .values()
            .map(|f| f.name.as_str())
            .filter(|n| n.contains("allowed_kernel_mount"))
            .collect();
        assert_eq!(
            allow.len(),
            1,
            "allowed_kernel_mount is not one function of the object (inlined?): {allow:?}"
        );
        // BPF_JMP | BPF_CALL with src_reg BPF_PSEUDO_CALL: a call of a function
        const CALL: u8 = 0x85;
        for prog in ["mount_guard_sb_mount", "mount_guard_move_mount"] {
            let p = obj
                .programs
                .get(prog)
                .unwrap_or_else(|| panic!("{prog} missing"));
            let f = obj
                .functions
                .get(&p.function_key())
                .unwrap_or_else(|| panic!("{prog}'s function missing"));
            assert!(
                f.instructions
                    .iter()
                    .any(|i| i.code == CALL && i.src_reg() == 1),
                "{prog} calls no function: the allow-list check was inlined into it"
            );
        }
    }

    /// The re-check 2 of #567 (N3): the mount guard's subtree walk
    /// (`subtree_takes`) and its place look-up (`held_at`) are functions of
    /// their own in the object, which `sb_umount` calls. Inlined, each exit
    /// of the walk carried its own state into the rest of the hook and 5.15
    /// processed more than its million instructions (the round's first lab
    /// run); the place's name buffer zeroed by a `memset` call put the call
    /// chain past 512 bytes of stack. xtask's `mount_guard_codegen` pins the
    /// source.
    #[test]
    fn the_mount_guards_subtree_walk_is_a_function_of_the_object() {
        if EMBEDDED != "1" || EBPF_BYTES.is_empty() {
            assert!(
                std::env::var_os(REQUIRE_OBJECT_ENV).is_none(),
                "{REQUIRE_OBJECT_ENV} is set but this build embeds no eBPF object"
            );
            return;
        }
        let obj = aya_obj::Object::parse(EBPF_BYTES).expect("the eBPF object parses");
        for name in ["subtree_takes", "held_at"] {
            let found: Vec<&str> = obj
                .functions
                .values()
                .map(|f| f.name.as_str())
                .filter(|n| {
                    n.contains("mount_guard") && n.ends_with(&format!("{}{name}", name.len()))
                })
                .collect();
            assert_eq!(
                found.len(),
                1,
                "{name} is not one function of the object: {found:?}"
            );
        }
        const CALL: u8 = 0x85;
        let p = obj
            .programs
            .get("mount_guard_sb_umount")
            .expect("mount_guard_sb_umount missing");
        let f = obj
            .functions
            .get(&p.function_key())
            .expect("mount_guard_sb_umount's function missing");
        assert!(
            f.instructions
                .iter()
                .any(|i| i.code == CALL && i.src_reg() == 1),
            "mount_guard_sb_umount calls no function: the subtree walk was inlined into it"
        );
    }

    /// The emulation itself: a loop whose latch falls through to its
    /// header is caught, a jump loop and a DAG are not.
    #[test]
    fn the_back_edge_emulation_tells_a_fallthrough_from_a_jump() {
        let ins = |code: u8, off: i16| {
            // SAFETY: a plain C struct of integers; all-zero is a valid value
            let mut i: aya_obj::generated::bpf_insn = unsafe { std::mem::zeroed() };
            i.code = code;
            i.off = off;
            i
        };
        const MOV: u8 = 0xb7; // r0 = imm
        const JA: u8 = 0x05;
        const JEQ: u8 = 0x15; // if r0 == imm goto
        const EXIT: u8 = 0x95;
        // 0: goto +2 (to 3); 1: mov; 2: mov (falls through to 3, the
        // header, on the DFS stack via 3 -> 1); 3: if goto -3 (to 1); 4: exit
        let fall = [
            ins(JA, 2),
            ins(MOV, 0),
            ins(MOV, 0),
            ins(JEQ, -3),
            ins(EXIT, 0),
        ];
        assert_eq!(fallthrough_back_edges(&fall), vec![(2, 3)]);
        // a jump loop: 0: mov; 1: if goto -2 (to 0); 2: exit
        let jump = [ins(MOV, 0), ins(JEQ, -2), ins(EXIT, 0)];
        assert!(fallthrough_back_edges(&jump).is_empty());
        // a diamond
        let dag = [ins(JEQ, 1), ins(MOV, 0), ins(MOV, 0), ins(EXIT, 0)];
        assert!(fallthrough_back_edges(&dag).is_empty());
    }

    /// [`AYA_0_16_MAP_TYPES`] was read from aya 0.16.0: an upgrade of the
    /// agent's aya must re-read it (a newer aya may load more types).
    #[test]
    fn aya_is_the_version_the_list_was_read_from() {
        let lock =
            std::fs::read_to_string(std::path::Path::new(env!("NN_REPO_ROOT")).join("Cargo.lock"))
                .expect("the workspace Cargo.lock");
        let aya = lock
            .split("[[package]]")
            .find(|p| p.contains("\nname = \"aya\"\n"))
            .expect("aya in Cargo.lock");
        assert!(
            aya.contains("\nversion = \"0.16.0\"\n"),
            "aya changed: re-derive AYA_0_16_MAP_TYPES from its src/bpf.rs parse_map: {aya}"
        );
    }
}
