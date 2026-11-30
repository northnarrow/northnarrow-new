//! Lot 2.5 (A2, R9-1's binding gate): the watchdog arms the agent's vacated
//! role for every start it makes or waits for, and only then — a ratchet on
//! where `watchdog/src/main.rs` arms (`arm::arm_for_start`), declares and
//! withdraws, so a later change cannot drop an arm (the agent's start then
//! refused its pins) or add one around a start the watchdog did not judge.

mod support;

use std::fs;

fn code(rel: &str) -> String {
    fs::read_to_string(support::repo_root().join(rel)).expect(rel)
}

/// The body of `fn name` (to its matching brace).
fn body<'a>(code: &'a str, name: &str) -> &'a str {
    let start = code
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("fn {name} not found"));
    let open = start + code[start..].find('{').expect("a body");
    let len = support::matching_brace(&code[open..]);
    &code[open..open + len]
}

fn at(hay: &str, needle: &str) -> usize {
    hay.find(needle)
        .unwrap_or_else(|| panic!("`{needle}` not found in:\n{hay}"))
}

#[test]
fn the_watchdog_arms_each_start_it_makes_or_waits_for_and_no_other() {
    let m = code("watchdog/src/main.rs");
    // the arm, only in the three places that start or wait for an agent
    assert_eq!(m.matches("arm::arm_for_start(").count(), 3, "arms:\n{m}");
    // its own start: armed after the gate's judgement (the caller's), before
    // the start job, held to the end of the wait for the new agent
    let r = body(&m, "respawn_cycle");
    let armed = at(r, "let _armed = northnarrow_watchdog::arm::arm_for_start(");
    assert!(armed < at(r, "respawn_agent_off_runtime(backend)"), "{r}");
    assert!(!r.contains("drop(_armed)"), "held to the wait's end:\n{r}");
    // a hold: armed for the operator's start and the hold's own retries,
    // renewed in the same select, dropped after it
    let h = body(&m, "hold");
    let a = at(h, "let armed = northnarrow_watchdog::arm::arm_for_start(");
    let k = at(h, "never = keep_armed(armed.as_ref()) => match never {},");
    let d = at(h, "drop(armed);");
    assert!(a < k && k < d, "{h}");
    // an upgrade's stand-down: armed while it waits, dropped before the
    // successor is judged or the end is signed
    let s = body(&m, "stand_down");
    let a = at(s, "let armed = arm::arm_for_start(");
    let d = at(s, "drop(armed);");
    assert!(
        a < d && d < at(s, "let judged = judge_successor(old_pid, pid);"),
        "{s}"
    );
    assert!(s.contains("arm::watch(sd.generation, honoured.signed_until, unix_now(), window)"));
    // declared once it supervises its first agent; withdrawn at the teardown
    // while still a protected pid
    let run = body(&m, "run");
    let first = at(
        run,
        "open_agent_pidfd_with_retry(&cli.agent_pidfile, PIDFD_OPEN_RETRY_DEADLINE",
    );
    let declare = at(run, "northnarrow_watchdog::arm::declare(&cli.bpffs_root)");
    assert!(first < declare, "declared after the first agent is found");
    assert_eq!(run.matches("arm::declare(").count(), 1);
    let withdraw = at(run, "northnarrow_watchdog::arm::withdraw(&cli.bpffs_root)");
    assert!(withdraw < at(run, "unregister_self_pid(&cli.bpffs_root, own_pid)"));
    // the window's stand-down follows the kernel's window at the exit
    assert!(
        run.contains("northnarrow_watchdog::follow_window("),
        "{run}"
    );
    assert!(run.contains("ShutdownVerdict::Authorised(h) if h.keeps_watching() => {"));
    // nothing else writes the arm
    let lib = code("watchdog/src/lib.rs");
    assert!(!lib.contains("arm::arm(") && !lib.contains("arm::declare("));
}
