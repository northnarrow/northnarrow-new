//! NorthNarrow agent daemon entrypoint.
//!
//! Tappa 4: the agent loads a single eBPF object exposing six
//! programs (process exec, file open, exec validation, TCP v4/v6
//! connect, UDP/DNS) via
//! [`SensorMultiplexer`](northnarrow_agent::sensors::SensorMultiplexer).
//!
//! Each event cascades through:
//!
//!   sensor → posture.observe → rule_engine → (match? execute)
//!
//! Sub-tappa 6.5: every event is also fed to the
//! [`PostureMachine`](northnarrow_agent::posture::PostureMachine), a
//! 4-tier defensive posture that persists across events and drives the
//! COMBAT ladder.
//!
//! Detection is deterministic. The on-host LLM advisor of Tappa 6 (the
//! ADE, which judged the execs no rule matched) was removed in Wave 4
//! (lab PR 214); its flags and variables are refused at start,
//! naming the removal ([`northnarrow_agent::removed_settings`]).
//!
//! Wave 4 restructure, R11a (lab PR 261): the start's code is the
//! library's, in typed phases (`northnarrow_agent::boot`), the event
//! pipeline (`pipeline`), the event loop (`run_loop`) and the stop
//! (`shutdown`); this binary runs it.
//!
//! Lot 2.6 (A13): the agent's heap. glibc gives a process up to eight
//! malloc arenas per CPU; each thread that meets a locked arena takes
//! another, and the free memory of each stays the agent's. The unit cannot
//! bound them (`MALLOC_ARENA_MAX=` in its environment is refused at the
//! start like every `MALLOC_*` variable, an injection route), so the code
//! does: [`ARENA_MAX`] before anything else. The free pages go back to the
//! kernel every five minutes from the integrity round
//! (`nn_linux::self_integrity::HeapTrim`), never from a thread started
//! here: this binary is also the sandboxed worker (`--worker`), which must
//! be its process's only thread to enter its sandbox, and the start's
//! first steps run on one thread. Its unit's `MemoryHigh=`/`MemoryMax=`
//! are sized on the RSS this leaves.

/// Lot 2.6 (A13): at most this many malloc arenas (glibc's `M_ARENA_MAX`).
pub const ARENA_MAX: i32 = 4;

/// Bound glibc's malloc arenas to [`ARENA_MAX`] (before any thread is
/// started). Whether glibc took it; `false` off glibc.
fn bound_arenas() -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: mallopt sets one of glibc's malloc parameters; no Rust
        // allocation or invariant is involved.
        unsafe { libc::mallopt(libc::M_ARENA_MAX, ARENA_MAX) == 1 }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        false
    }
}

fn main() -> anyhow::Result<()> {
    if !bound_arenas() {
        eprintln!("northnarrow-agent: glibc did not take M_ARENA_MAX={ARENA_MAX}");
    }
    northnarrow_agent::boot::main()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn the_agent_bounds_glibc_s_malloc_arenas_in_its_code() {
        assert!(bound_arenas());
        assert!((1..=8).contains(&ARENA_MAX));
    }

    /// Lot 2.6 (the CI's privileged worker suites): a thread started here
    /// made every worker (this binary, `--worker`) refuse its sandbox — a
    /// worker must be its process's only thread — and ran beside the
    /// start's one-thread steps. `main` starts none before the start.
    #[test]
    fn main_starts_no_thread_before_the_start() {
        let src = include_str!("main.rs");
        let at = src.find("fn main() -> anyhow::Result<()> {").unwrap();
        let body = &src[at..at + src[at..].find("\n}\n").unwrap()];
        assert!(body.contains("northnarrow_agent::boot::main()"), "{body}");
        for word in ["spawn", "thread", "Builder"] {
            assert!(!body.contains(word), "`{word}` in main: {body}");
        }
    }
}
