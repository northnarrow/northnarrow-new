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
//! does: [`ARENA_MAX`] before the first thread, and every [`TRIM_EVERY`]
//! the free pages of every arena back to the kernel (`malloc_trim(0)`, the
//! once-after-READY release of lab PR 231 made periodic). Its unit's
//! `MemoryHigh=`/`MemoryMax=` are sized on the RSS this leaves.

use std::time::Duration;

/// Lot 2.6 (A13): at most this many malloc arenas (glibc's `M_ARENA_MAX`).
pub const ARENA_MAX: i32 = 4;

/// Lot 2.6 (A13): how often the free heap goes back to the kernel.
pub const TRIM_EVERY: Duration = Duration::from_secs(300);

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

/// Every nap that `nap` takes (until it answers `false`), one `trim`.
/// Returns how many trims ran.
fn trim_every(mut nap: impl FnMut() -> bool, mut trim: impl FnMut() -> bool) -> u64 {
    let mut trims = 0;
    while nap() {
        trim();
        trims += 1;
    }
    trims
}

/// The thread that gives the free heap back every [`TRIM_EVERY`]. A thread
/// that cannot start is said and changes nothing else.
fn spawn_trim() {
    let started = std::thread::Builder::new()
        .name("nn-heap-trim".to_string())
        .spawn(|| {
            // the core's set, as every thread without a role holds it
            nn_linux::caps::restore_core();
            trim_every(
                || {
                    std::thread::sleep(TRIM_EVERY);
                    true
                },
                northnarrow_agent::boot::release_boot_heap,
            )
        });
    if let Err(e) = started {
        eprintln!("northnarrow-agent: the heap's periodic trim did not start: {e}");
    }
}

fn main() -> anyhow::Result<()> {
    if !bound_arenas() {
        eprintln!("northnarrow-agent: glibc did not take M_ARENA_MAX={ARENA_MAX}");
    }
    spawn_trim();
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

    #[test]
    fn the_free_heap_is_trimmed_after_every_nap() {
        let mut naps = 0;
        let mut trims = 0;
        let ran = trim_every(
            || {
                naps += 1;
                naps <= 3
            },
            || {
                trims += 1;
                true
            },
        );
        assert_eq!(ran, 3);
        assert_eq!(trims, 3);
    }

    #[test]
    fn the_trim_is_periodic_and_not_a_busy_loop() {
        assert!(TRIM_EVERY >= Duration::from_secs(60));
        assert!(TRIM_EVERY <= Duration::from_secs(900));
    }
}
