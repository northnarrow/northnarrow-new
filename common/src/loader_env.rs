//! Lot 2.8j (the review of #690, F1 and F2): whether an exec of the dynamic
//! loader runs in `ldd`'s trace mode, as the KERNEL reads the loader's
//! environment at its exec (`sched_process_exec`: the new image's
//! environment is laid out, and none of its code has run yet) — the eBPF
//! exec program's decision, tested here.
//!
//! glibc's loader lists its program and libraries, and runs none of their
//! code, when `LD_TRACE_LOADED_OBJECTS` is set (any value). The staging
//! rules recorded such a run instead of killing it, told by what userland
//! could read after the fact: the environment from `/proc` (the exec pump:
//! the program, already running, can write that memory — a forged trace),
//! the exec's parent or the kernel's anchor of its fork running the system
//! `ldd` script (any process can fork, then re-execute into `ldd`; the
//! script's own subshells run what its environment injects). The kernel's
//! read replaces them all: [`LOADER_ENV_READ`] with [`LOADER_ENV_TRACE`]
//! and without [`LOADER_ENV_FOREIGN`] is the one trace mode the rules take.
//!
//! What the read accepts beside the trace variable: `ldd`'s own variables
//! (`LD_WARN`, `LD_BIND_NOW` empty — with a value the loader relocates, and
//! a relocation calls the program's and its libraries' IFUNC resolvers;
//! `LD_LIBRARY_VERSION`, `LD_VERBOSE`) and any variable not the loader's.
//! Any other `LD_` variable (`LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`,
//! `LD_DEBUG`, `LD_PROFILE`, …), `GLIBC_TUNABLES` (the re-check 1 of #690,
//! R2: the loader parses it in every mode, and `glibc.cpu.hwcaps` changes
//! which libraries it loads), a traced process (its tracer can rewrite
//! the environment after the read) or an environment the bounded read
//! cannot cover is no trace mode the rules take.
//!
//! [`LOADER_ENV_READ`]: crate::wire::exe::exe_flags::LOADER_ENV_READ
//! [`LOADER_ENV_TRACE`]: crate::wire::exe::exe_flags::LOADER_ENV_TRACE
//! [`LOADER_ENV_FOREIGN`]: crate::wire::exe::exe_flags::LOADER_ENV_FOREIGN

use crate::wire::exe::exe_flags::{LOADER_ENV_FOREIGN, LOADER_ENV_READ, LOADER_ENV_TRACE};

/// The bounds of the read: an environment of more bytes, or of more reads
/// than [`LOADER_ENV_MAX_VARS`] — one per variable, and one more for each
/// [`LOADER_ENV_VAR_MAX`] − 1 bytes of a longer one (read in pieces, its
/// head classified, the rest skipped: a long `LS_COLORS`) — is not read.
/// 512 reads hold dracut's loader under `sudo -E` or `su` without `-` from
/// a desktop session; the loop is verified read by read (no `bpf_loop` on
/// 5.14/5.15), so the bound is its verifier cost.
pub const LOADER_ENV_MAX_VARS: u32 = 512;
pub const LOADER_ENV_MAX_BYTES: u64 = 128 * 1024;
pub const LOADER_ENV_VAR_MAX: u32 = 4096;
/// The bytes of a variable the classification reads (its first four
/// words; the bytes past the string's NUL are never compared, see
/// [`classify`]).
pub const LOADER_ENV_HEAD: usize = 32;

/// [`classify`]: not a variable of the loader's.
pub const VAR_OTHER: u8 = 0;
/// `LD_TRACE_LOADED_OBJECTS=`, any value.
pub const VAR_TRACE: u8 = 1;
/// One of `ldd`'s own: `LD_WARN=` and `LD_BIND_NOW=` empty,
/// `LD_LIBRARY_VERSION=`, `LD_VERBOSE=`.
pub const VAR_LDD: u8 = 2;
/// Any other `LD_` variable, or `LD_WARN` / `LD_BIND_NOW` with a value —
/// and (lot 2.8j, the re-check 1 of #690, R2) `GLIBC_TUNABLES=`.
pub const VAR_FOREIGN: u8 = 3;

/// The exec's process is the loader's by its `comm` (the basename the exec
/// named, cut at 15 bytes: `ld-linux-x86-64`, `ld-linux-aarch6`,
/// `ld-musl-x86_64.`): the read is made only then. `comm4` is the first
/// four bytes of `comm`, little-endian. A loader executed under another
/// name is not read — no trace mode is taken for it.
#[inline(always)]
pub const fn is_loader_comm(comm4: u32) -> bool {
    comm4 & 0x00ff_ffff == (b'l' as u32) | (b'd' as u32) << 8 | (b'-' as u32) << 16
}

/// A prefix as four little-endian words and their masks.
type Pattern = ([u64; 4], [u64; 4]);

const fn pattern(p: &[u8]) -> Pattern {
    let mut w = [0u64; 4];
    let mut m = [0u64; 4];
    let mut i = 0;
    while i < p.len() && i < LOADER_ENV_HEAD {
        w[i / 8] |= (p[i] as u64) << ((i % 8) * 8);
        m[i / 8] |= 0xffu64 << ((i % 8) * 8);
        i += 1;
    }
    (w, m)
}

const LD: Pattern = pattern(b"LD_");
// lot 2.8j (the re-check 1 of #690, R2): glibc's tunables, read by the
// loader at its start in every mode (`glibc.cpu.hwcaps` chooses the
// libraries' hwcaps directories; its parser is the loader's own code)
const TUNABLES: Pattern = pattern(b"GLIBC_TUNABLES=");
const TRACE: Pattern = pattern(b"LD_TRACE_LOADED_OBJECTS=");
// with the string's NUL: the empty value only
const WARN_EMPTY: Pattern = pattern(b"LD_WARN=\0");
const BIND_NOW_EMPTY: Pattern = pattern(b"LD_BIND_NOW=\0");
const LIBRARY_VERSION: Pattern = pattern(b"LD_LIBRARY_VERSION=");
const VERBOSE: Pattern = pattern(b"LD_VERBOSE=");

#[inline(always)]
const fn hit(w: &[u64; 4], p: &Pattern) -> bool {
    w[0] & p.1[0] == p.0[0]
        && w[1] & p.1[1] == p.0[1]
        && w[2] & p.1[2] == p.0[2]
        && w[3] & p.1[3] == p.0[3]
}

/// A variable whose first [`LOADER_ENV_HEAD`] bytes are `head` (four
/// little-endian words). The bytes after the string's NUL may be anything
/// (a buffer's earlier content): every pattern's bytes are not NUL but for
/// a last one, so a string shorter than a pattern differs from it at its
/// own NUL.
#[inline(always)]
pub const fn classify(head: &[u64; 4]) -> u8 {
    if hit(head, &TUNABLES) {
        VAR_FOREIGN
    } else if !hit(head, &LD) {
        VAR_OTHER
    } else if hit(head, &TRACE) {
        VAR_TRACE
    } else if hit(head, &WARN_EMPTY)
        || hit(head, &BIND_NOW_EMPTY)
        || hit(head, &LIBRARY_VERSION)
        || hit(head, &VERBOSE)
    {
        VAR_LDD
    } else {
        VAR_FOREIGN
    }
}

/// [`classify`] of a byte string (with its NUL or not; the tests', and
/// the agent's).
pub fn classify_var(var: &[u8]) -> u8 {
    let mut w = [0u64; 4];
    let mut i = 0;
    while i < var.len() && i < LOADER_ENV_HEAD {
        w[i / 8] |= (var[i] as u64) << ((i % 8) * 8);
        if var[i] == 0 {
            break;
        }
        i += 1;
    }
    classify(&w)
}

/// The flags the read gives an environment whose variables are `vars`
/// (each without its NUL), `traced` its process being traced: what the
/// eBPF scan computes, written whole (the tests' model of it).
pub fn read_flags<'a>(vars: impl IntoIterator<Item = &'a [u8]>, traced: bool) -> u32 {
    if traced {
        return LOADER_ENV_READ | LOADER_ENV_FOREIGN;
    }
    let (mut n, mut bytes, mut trace) = (0u32, 0u64, 0u32);
    let piece = u64::from(LOADER_ENV_VAR_MAX);
    for v in vars {
        bytes += v.len() as u64 + 1;
        // the reads of the variable: a piece of `piece` bytes (its NUL
        // the helper's) moves on `piece` - 1, the last one is shorter
        let mut left = v.len() as u64 + 1;
        while left >= piece {
            n += 1;
            left -= piece - 1;
        }
        n += 1;
        if n > LOADER_ENV_MAX_VARS || bytes > LOADER_ENV_MAX_BYTES {
            return 0;
        }
        match classify_var(v) {
            VAR_TRACE => trace = LOADER_ENV_TRACE,
            VAR_FOREIGN => return LOADER_ENV_READ | LOADER_ENV_FOREIGN,
            _ => {}
        }
    }
    LOADER_ENV_READ | trace
}

/// The loader's run is `ldd`'s trace mode by the kernel's read of its
/// environment at the exec: read whole, the trace variable set, nothing
/// foreign.
#[inline(always)]
pub const fn clean_trace(exe_flags: u32) -> bool {
    exe_flags & (LOADER_ENV_READ | LOADER_ENV_TRACE | LOADER_ENV_FOREIGN)
        == LOADER_ENV_READ | LOADER_ENV_TRACE
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The classes, and the near misses of each.
    #[test]
    fn the_loader_s_variables_are_classified_by_name_and_value() {
        for (var, class) in [
            (&b"LD_TRACE_LOADED_OBJECTS=1"[..], VAR_TRACE),
            (b"LD_TRACE_LOADED_OBJECTS=", VAR_TRACE),
            (b"LD_TRACE_LOADED_OBJECTS", VAR_FOREIGN),
            (b"LD_TRACE_LOADED_OBJECTSX=1", VAR_FOREIGN),
            (b"LD_WARN=", VAR_LDD),
            (b"LD_WARN=yes", VAR_FOREIGN),
            (b"LD_BIND_NOW=", VAR_LDD),
            (b"LD_BIND_NOW=yes", VAR_FOREIGN),
            (b"LD_LIBRARY_VERSION=2.34", VAR_LDD),
            (b"LD_VERBOSE=", VAR_LDD),
            (b"LD_VERBOSE=yes", VAR_LDD),
            (b"LD_PRELOAD=/tmp/x.so", VAR_FOREIGN),
            (b"LD_AUDIT=/tmp/x.so", VAR_FOREIGN),
            (b"LD_LIBRARY_PATH=/tmp", VAR_FOREIGN),
            (b"LD_DEBUG=unused", VAR_FOREIGN),
            (b"LD_PROFILE=x", VAR_FOREIGN),
            (b"LD_", VAR_FOREIGN),
            (b"LD", VAR_OTHER),
            (b"XLD_PRELOAD=/tmp/x.so", VAR_OTHER),
            // lot 2.8j (the re-check 1 of #690, R2): glibc's tunables
            (b"GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX2", VAR_FOREIGN),
            (b"GLIBC_TUNABLES=", VAR_FOREIGN),
            (b"GLIBC_TUNABLES", VAR_OTHER),
            (b"GLIBC_TUNABLESX=1", VAR_OTHER),
            (b"XGLIBC_TUNABLES=a", VAR_OTHER),
            (b"PATH=/usr/bin", VAR_OTHER),
            (b"", VAR_OTHER),
        ] {
            assert_eq!(classify_var(var), class, "{}", String::from_utf8_lossy(var));
        }
    }

    /// A buffer's earlier content past the string's NUL never makes a
    /// shorter variable match a longer pattern.
    #[test]
    fn bytes_past_the_nul_are_never_compared() {
        let mut buf = *b"LD_TRACE_LOADED_OBJECTS=1\0\0\0\0\0\0\0";
        buf[5] = 0; // "LD_TR"
        let w = |b: &[u8; 32]| {
            let mut w = [0u64; 4];
            for (i, c) in b.iter().enumerate() {
                w[i / 8] |= u64::from(*c) << ((i % 8) * 8);
            }
            w
        };
        assert_eq!(classify(&w(&buf)), VAR_FOREIGN);
        let mut warn = *b"LD_WARN=\0es_LOADED_OBJECTS=1\0\0\0\0";
        assert_eq!(classify(&w(&warn)), VAR_LDD);
        warn[8] = b'y';
        assert_eq!(classify(&w(&warn)), VAR_FOREIGN);
    }

    /// `ldd`'s environment: the trace; with a preload, a library path, a
    /// debug option, a relocation, a tracer, or past the bounds: no trace
    /// mode is taken.
    #[test]
    fn only_ldd_s_own_environment_is_a_clean_trace() {
        let ldd: Vec<&[u8]> = vec![
            b"PATH=/usr/sbin:/usr/bin",
            b"LD_TRACE_LOADED_OBJECTS=1",
            b"LD_WARN=",
            b"LD_BIND_NOW=",
            b"LD_LIBRARY_VERSION=",
            b"LD_VERBOSE=",
        ];
        assert!(clean_trace(read_flags(ldd.iter().copied(), false)));
        assert!(!clean_trace(read_flags(ldd.iter().copied(), true)));
        for extra in [
            &b"LD_PRELOAD=/tmp/x.so"[..],
            b"LD_AUDIT=/tmp/x.so",
            b"LD_LIBRARY_PATH=/tmp",
            b"LD_DEBUG=unused",
            b"LD_WARN=yes",
            // lot 2.8j (the re-check 1 of #690, R2)
            b"GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX2",
        ] {
            let mut env = ldd.clone();
            env.push(extra);
            assert!(
                !clean_trace(read_flags(env.iter().copied(), false)),
                "{}",
                String::from_utf8_lossy(extra)
            );
        }
        let no_trace: Vec<&[u8]> = vec![b"PATH=/usr/bin", b"LD_WARN="];
        assert_eq!(read_flags(no_trace.iter().copied(), false), LOADER_ENV_READ);
        let many: Vec<Vec<u8>> = (0..=LOADER_ENV_MAX_VARS)
            .map(|i| format!("V{i}=1").into_bytes())
            .collect();
        let mut env: Vec<&[u8]> = many.iter().map(|v| &v[..]).collect();
        env.push(b"LD_TRACE_LOADED_OBJECTS=1");
        assert_eq!(read_flags(env.iter().copied(), false), 0, "over the bound");
        // a variable longer than a read: its head classified, the rest
        // skipped, the trace after it still seen; its pieces count
        let trace = &b"LD_TRACE_LOADED_OBJECTS=1"[..];
        for len in [4094, 4095, 4096, 4097, 9000] {
            let long = vec![b'A'; len];
            assert_eq!(
                read_flags([&long[..], trace], false),
                LOADER_ENV_READ | LOADER_ENV_TRACE,
                "{len}"
            );
            let mut preload = b"LD_PRELOAD=".to_vec();
            preload.resize(len, b'a');
            assert_eq!(
                read_flags([&preload[..], trace], false),
                LOADER_ENV_READ | LOADER_ENV_FOREIGN,
                "{len}"
            );
        }
        // 4095 bytes and its NUL: one full read and an empty one
        let full = vec![b'A'; 4095];
        let mut env: Vec<&[u8]> = vec![&full[..]; 1];
        env.extend(std::iter::repeat_n(
            &b"V=1"[..],
            LOADER_ENV_MAX_VARS as usize - 3,
        ));
        env.push(trace);
        assert_eq!(
            read_flags(env.iter().copied(), false),
            LOADER_ENV_READ | LOADER_ENV_TRACE
        );
        env.insert(0, b"W=1");
        assert_eq!(read_flags(env.iter().copied(), false), 0, "past the reads");
        let big = vec![b'A'; LOADER_ENV_MAX_BYTES as usize];
        assert_eq!(read_flags([&big[..], trace], false), 0, "past the bytes");
    }

    /// Named test: dracut's loader under `sudo -E` (or `su` without `-`)
    /// from a desktop session
    /// — root's ~90 reads plus a caller's 150 variables and a long
    /// `LS_COLORS` — is read whole: the trace is taken (128 reads judged it
    /// a run). The read still reaches the last variable: an `LD_AUDIT` there,
    /// after 500 others, is seen; one read past the bound and nothing is
    /// taken (fail safe).
    #[test]
    fn a_desktop_session_s_environment_kept_by_sudo_is_read_whole() {
        let ldd: [&[u8]; 5] = [
            b"LD_TRACE_LOADED_OBJECTS=1",
            b"LD_WARN=",
            b"LD_BIND_NOW=",
            b"LD_LIBRARY_VERSION=",
            b"LD_VERBOSE=",
        ];
        let colors = [b"LS_COLORS=".to_vec(), vec![b'x'; 1600]].concat();
        let vars: Vec<Vec<u8>> = (0..240)
            .map(|i| format!("XDG_SESSION_VAR_{i}=/home/user/.local/share/{i}").into_bytes())
            .collect();
        let mut env: Vec<&[u8]> = vec![&colors[..]];
        env.extend(vars.iter().map(|v| &v[..]));
        env.extend(ldd);
        assert!(clean_trace(read_flags(env.iter().copied(), false)));
        // the last variable is read: a foreign one there is seen
        let many: Vec<Vec<u8>> = (0..500).map(|i| format!("V{i}=1").into_bytes()).collect();
        let mut env: Vec<&[u8]> = many.iter().map(|v| &v[..]).collect();
        env.extend(ldd);
        assert!(clean_trace(read_flags(env.iter().copied(), false)));
        env.push(b"LD_AUDIT=/tmp/a.so");
        assert_eq!(
            read_flags(env.iter().copied(), false),
            LOADER_ENV_READ | LOADER_ENV_FOREIGN
        );
        // exactly the bound the decision chose (512 reads): read; one
        // more: not read
        let fill: Vec<Vec<u8>> = (0..512 - ldd.len())
            .map(|i| format!("W{i}=1").into_bytes())
            .collect();
        let mut env: Vec<&[u8]> = fill.iter().map(|v| &v[..]).collect();
        env.extend(ldd);
        assert!(clean_trace(read_flags(env.iter().copied(), false)));
        env.insert(0, b"Y=1");
        assert_eq!(read_flags(env.iter().copied(), false), 0, "past the reads");
        // the bytes: 300 variables of 130 bytes (39 KiB, past 32 KiB) read
        let wide: Vec<Vec<u8>> = (0..300)
            .map(|i| format!("W{i:03}={}", "v".repeat(125)).into_bytes())
            .collect();
        let mut env: Vec<&[u8]> = wide.iter().map(|v| &v[..]).collect();
        env.extend(ldd);
        assert!(clean_trace(read_flags(env.iter().copied(), false)));
        // exactly the byte bound the decision chose (128 KiB, each
        // variable and its NUL): read; one byte more: not read
        let used: usize = ldd.iter().map(|v| v.len() + 1).sum();
        let long = vec![b'A'; 128 * 1024 - used - 1];
        let mut env: Vec<&[u8]> = vec![&long[..]];
        env.extend(ldd);
        assert!(clean_trace(read_flags(env.iter().copied(), false)));
        let longer = vec![b'A'; long.len() + 1];
        env[0] = &longer[..];
        assert_eq!(read_flags(env.iter().copied(), false), 0, "past the bytes");
    }

    #[test]
    fn the_read_is_made_for_a_loader_s_comm_only() {
        let c = |s: &[u8]| u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        assert!(is_loader_comm(c(b"ld-linux-x86-64")));
        assert!(is_loader_comm(c(b"ld-musl-x86_64.")));
        assert!(is_loader_comm(c(b"ld-2")));
        assert!(!is_loader_comm(c(b"ldd\0")));
        assert!(!is_loader_comm(c(b"ld.s")));
        assert!(!is_loader_comm(c(b"bash")));
    }
}
