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
    let armed = at(r, "let armed = northnarrow_watchdog::arm::arm_for_start(");
    assert!(armed < at(r, "respawn_agent_off_runtime(backend)"), "{r}");
    assert!(!r.contains("drop(armed)"), "held to the wait's end:\n{r}");
    // the review of #669 (P3-5): renewed while the start and the wait run
    let k = at(
        r,
        "never = northnarrow_watchdog::arm::keep_armed(armed.as_ref()) => match never {},",
    );
    assert!(at(r, "r = started => r?,") < k, "{r}");
    // a hold: armed for the operator's start and the hold's own retries,
    // renewed in the same select, dropped after it
    let h = body(&m, "hold");
    let a = at(h, "let armed = northnarrow_watchdog::arm::arm_for_start(");
    let k = at(
        h,
        "never = northnarrow_watchdog::arm::keep_armed(armed.as_ref()) => match never {},",
    );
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
    // the review of #669 (P3-5): a failure `run` returns withdraws too, and
    // a panic (no teardown under `panic = "abort"`) once declared
    let main_fn = body(&m, "main");
    let failed = at(main_fn, "Err(failure) => {");
    assert!(failed < at(main_fn, "northnarrow_watchdog::arm::withdraw(&bpffs_root)"));
    let arm = code("watchdog/src/arm.rs");
    let declare = body(&arm, "declare");
    assert!(
        at(declare, "DECLARED.store(true") < at(declare, "withdraw_at_panic();"),
        "{declare}"
    );
    // nothing else writes the arm: only arm.rs, and main.rs through the
    // calls counted above (the review of #669, P3-7: every file of the
    // watchdog, every writer, any spelling of the path)
    for entry in fs::read_dir(support::repo_root().join("watchdog/src")).expect("watchdog/src") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !name.ends_with(".rs") || name == "arm.rs" {
            continue;
        }
        let text = fs::read_to_string(&path).expect("a source file");
        for writer in ["arm(", "declare(", "disarm(", "withdraw("] {
            let n = text.matches(&format!("arm::{writer}")).count();
            let allowed = match (name.as_str(), writer) {
                ("main.rs", "declare(") => 1,
                ("main.rs", "withdraw(") => 2,
                _ => 0,
            };
            assert_eq!(n, allowed, "{name}: arm::{writer}");
        }
        assert!(
            !text.contains("use northnarrow_watchdog::arm::{") && !text.contains("arm::arm as"),
            "{name}: the arm's writers by another name"
        );
    }
}

/// The review of #669 (P3-6): the agent's pidfile is removed only while it
/// names the agent whose exit the watchdog handles — never a new agent's
/// (`remove_exited_agent_pidfile`).
#[test]
fn the_watchdog_removes_only_the_exited_agent_s_pidfile() {
    let m = code("watchdog/src/main.rs");
    assert!(
        !m.contains("remove_file(&cli.agent_pidfile)"),
        "an unchecked removal of the agent's pidfile"
    );
    assert_eq!(
        m.matches("remove_exited_agent_pidfile(&cli.agent_pidfile, ")
            .count(),
        3
    );
    for (f, pid) in [("hold", "held.agent_pid"), ("stand_down", "old_pid")] {
        assert!(
            body(&m, f).contains(&format!(
                "northnarrow_watchdog::remove_exited_agent_pidfile(&cli.agent_pidfile, {pid});"
            )),
            "{f}"
        );
    }
}

/// The review of #669 (P2-2): the agent that ends a hold is signed against
/// the respawn gate's refusal the hold stands on, as its last retry judged.
#[test]
fn a_hold_signs_its_successor_against_the_gate_s_refusal() {
    let m = code("watchdog/src/main.rs");
    let h = body(&m, "hold");
    assert!(h.contains(
        "(why == nn_proto::watchdog_hold::REASON_RESPAWN_HELD).then(|| held.detail.clone());"
    ));
    assert!(h.contains("northnarrow_watchdog::witness::hold_successor_row("));
    assert!(!h.contains("witness::successor_kind("), "{h}");
    let s = body(&m, "hold_supervision");
    let r = at(s, "refused.clone_from(&host.hold);");
    assert!(r < at(s, "if let Some(why) = host.hold {"), "{s}");
}
