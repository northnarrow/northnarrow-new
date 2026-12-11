//! Lot 293 — the external bug hunt's self-defence bugs (editions 1.2/1.3):
//! the parts no host test runs. The eBPF programs run only in a kernel (the
//! lab's tamper cases C112–C112w and the privileged e2e show what they
//! refuse); here the code is read, as `cgroup_guard.rs` reads the cgroup
//! guard: each check a refusal rests on is there, in the order that makes
//! it hold.

mod support;

use std::fs;

use support::{repo_root, strip_comments};

fn code(rel: &str) -> String {
    strip_comments(
        &fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}")),
    )
}

/// `needles` all in `hay`, in this order.
fn in_order(hay: &str, needles: &[&str]) -> Result<(), String> {
    let mut at = 0;
    for n in needles {
        match hay[at..].find(n) {
            Some(i) => at += i + n.len(),
            None => return Err(format!("{n:?} not found after byte {at}")),
        }
    }
    Ok(())
}

/// The body of `fn name` (to its matching brace).
fn body<'a>(code: &'a str, name: &str) -> &'a str {
    let start = code
        .find(&format!("fn {name}("))
        .or_else(|| code.find(&format!("fn {name}<")))
        .unwrap_or_else(|| panic!("fn {name} not found"));
    let open = start + code[start..].find('{').expect("a body");
    let len = support::matching_brace(&code[open..]);
    &code[open..open + len]
}

/// The names that arm a file's owner to receive a signal at I/O: the owner
/// (`F_SETOWN`, `F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP`), the signal
/// (`F_SETSIG`), the asynchronous mode (`O_ASYNC`/`FASYNC`, `FIOASYNC`),
/// and the other owners' signals (a lease, `F_NOTIFY`).
const OWNER_SIGNAL_NAMES: [&str; 11] = [
    "O_ASYNC",
    "FASYNC",
    "F_SETOWN",
    "F_SETOWN_EX",
    "F_SETSIG",
    "FIOASYNC",
    "FIOSETOWN",
    "SIOCSPGRP",
    "F_SETLEASE",
    "F_NOTIFY",
    "F_OWNER_TID",
];

/// Where `name` is used as code in `code` (comments stripped): a path that
/// ends in it (`libc::O_ASYNC`, `OFlag::O_ASYNC`) or an import that names
/// it (`use libc::{F_SETOWN, …}`). A string or a doc that names it is no
/// use.
fn uses_of(code: &str, name: &str) -> Vec<usize> {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let mut at = Vec::new();
    for (i, _) in code.match_indices(name) {
        let after = code[i + name.len()..].chars().next();
        if word(after) {
            continue;
        }
        let before = &code[..i];
        let line_start = before.rfind('\n').map_or(0, |p| p + 1);
        let line = &code[line_start..];
        let qualified = before.ends_with("::");
        let imported = line.trim_start().starts_with("use ")
            && !word(before.chars().next_back())
            && !before[line_start..].contains('"');
        if qualified || imported {
            at.push(before.matches('\n').count() + 1);
        }
    }
    at
}

/// External bug hunt BUG14: the `file_send_sigiotask` hook refuses every
/// signal through a file's owner to a protected process, whoever raised
/// the I/O — it has no exemption for the target itself or for the
/// agent's family (an attacker's socket armed on the agent is fired by the
/// agent's own write). That holds only while the agent, the watchdog and
/// their workers never arm a file's owner themselves: none of the code
/// they run uses the calls that do. A crate of the tree that needs one
/// must come through this test (and the hook's policy) first.
#[test]
fn the_agent_and_the_watchdog_never_arm_a_file_s_owner() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in [
        "agent/src",
        "watchdog/src",
        "antitamper-bpf/src",
        "common/src",
        "crates/nn-linux/src",
        "crates/nn-core/src",
        "crates/nn-proto/src",
        "crates/nn-model/src",
        "crates/nn-parse/src",
        "crates/nn-evidence/src",
        "crates/nn-export/src",
    ] {
        let before = files.len();
        support::rs_files(&root.join(dir), &mut files);
        assert!(files.len() > before, "{dir}: no source read");
    }
    // Lot 302: the one exception — the deny self-test's child
    // (`northnarrow-agent --telemetry-probe`: neither the agent, nor the
    // watchdog, nor a worker) arms a pipe of its own, owned by the
    // self-test's target process, to be refused by this very hook; the pipe
    // is closed at once. Its uses are inside `fn sigio_step` only, which
    // only the child's attempts call (below).
    // Lot 2.4b (fix round 2 of #662, N1): the second — the staged
    // successor's writer probe (`successor::no_other_writer`): a read lease
    // taken and given back at once on the agent's own read-only descriptor,
    // only to read the kernel's count of the file's writers. Nothing of it
    // waits on a signal: a break's (set to `SIGURG`, ignored by default) is
    // refused to the agent by this very hook anyway.
    let child_rel = "crates/nn-linux/src/telemetry_probe/deny.rs";
    let probe_rel = "crates/nn-linux/src/anti_tamper/successor.rs";
    let mut child_uses = 0;
    let mut probe_uses = 0;
    let mut found = Vec::new();
    for f in &files {
        let rel = f.strip_prefix(&root).unwrap().display().to_string();
        let c = strip_comments(&fs::read_to_string(f).unwrap());
        if rel == probe_rel {
            let start = c
                .find("pub fn no_other_writer(")
                .expect("fn no_other_writer");
            let open = start + c[start..].find('{').unwrap();
            let end = open + support::matching_brace(&c[open..]);
            let (a, b) = (
                c[..start].matches('\n').count() + 1,
                c[..end].matches('\n').count() + 1,
            );
            for name in OWNER_SIGNAL_NAMES {
                for line in uses_of(&c, name) {
                    if (a..=b).contains(&line) && (name == "F_SETLEASE" || name == "F_SETSIG") {
                        probe_uses += 1;
                    } else {
                        found.push(format!("{rel}:{line}: {name}"));
                    }
                }
            }
            continue;
        }
        let excepted = if rel == child_rel {
            let start = c.find("fn sigio_step(").expect("fn sigio_step");
            let open = start + c[start..].find('{').unwrap();
            let end = open + support::matching_brace(&c[open..]);
            Some((
                c[..start].matches('\n').count() + 1,
                c[..end].matches('\n').count() + 1,
            ))
        } else {
            None
        };
        for name in OWNER_SIGNAL_NAMES {
            for line in uses_of(&c, name) {
                if excepted.is_some_and(|(a, b)| (a..=b).contains(&line)) {
                    child_uses += 1;
                    continue;
                }
                found.push(format!("{rel}:{line}: {name}"));
            }
        }
    }
    assert!(
        child_uses >= 2,
        "the deny self-test's owner step: {child_uses} uses"
    );
    assert!(probe_uses >= 2, "the writer probe: {probe_uses} uses");
    // the step is the child's: called by its attempts only, which only the
    // child's run calls, which only the probe child's entry point calls
    let d = code(child_rel);
    let callers = |hay: &str, callee: &str| -> Vec<String> {
        hay.match_indices(&format!("{callee}("))
            .filter(|(at, _)| !hay[..*at].ends_with("fn "))
            .map(|(at, _)| {
                let f = hay[..at].rfind("\nfn ").max(hay[..at].rfind("\npub fn "));
                let f = f.map_or("", |i| &hay[i + 1..]);
                f[..f.find('(').unwrap_or(0)].to_string()
            })
            .collect()
    };
    assert_eq!(callers(&d, "sigio_step"), ["fn attempt_one"]);
    assert_eq!(callers(&d, "attempt_one"), ["pub fn run_steps"]);
    let t = code("crates/nn-linux/src/telemetry_probe.rs");
    assert_eq!(callers(&t, "deny::run_steps"), ["pub fn run_child"]);
    assert!(
        found.is_empty(),
        "the agent's or the watchdog's code arms a file's owner — a signal the \
         file_send_sigiotask hook refuses to a protected process whoever raised it:\n{}",
        found.join("\n")
    );
    // the detector itself: a use is found, a string or a doc is not
    let probe = "use libc::{c_int, F_SETOWN};\nlet x = libc::O_ASYNC;\n\
                 let s = \"F_SETSIG and libc::FIOASYNC in a message\";\nlet y = O_ASYNC_X;\n";
    assert_eq!(uses_of(probe, "F_SETOWN"), [1]);
    assert_eq!(uses_of(probe, "O_ASYNC"), [2]);
    assert!(uses_of(probe, "F_SETSIG").is_empty());
}

/// External bug hunt BUG14: the hook — on `file_send_sigiotask`, reading
/// the target's tgid (a target it cannot tell is let through and counted),
/// refusing a protected one unless the window's signal grant lets the
/// delivered signal through (SIGIO for the plain one), signed — no test of
/// the caller, the target itself or the family on the way.
#[test]
fn the_sigio_hook_refuses_every_owner_signal_to_a_protected_process() {
    let g = code("agent-ebpf/src/sigio_guard.rs");
    assert!(g.contains("#[lsm(hook = \"file_send_sigiotask\")]\npub fn file_send_sigiotask_deny("));
    let b = body(&g, "try_file_send_sigiotask");
    in_order(
        b,
        &[
            "let task: *const c_void = ctx.arg(0);",
            "off!(TASK_STRUCT_TGID_OFFSET)",
            "crate::fail_open::bump(hook::FILE_SEND_SIGIOTASK);\n                return 0;",
            "if !crate::task_kill::is_protected_pid(tgid)\n            && crate::window_tree::opaque(crate::window_tree::nn_tree_member_target(crate::window_tree::raw_arg(ctx, 0))) == 0\n        {\n            return 0;\n        }",
            "let sig: c_int = ctx.arg(2);",
            "let delivered = sigio_signal(sig);",
            "crate::inode_protect::emit_task_denial(FS_OP_SIGIO, delivered as u32 as u64, tgid);",
            "-EPERM",
        ],
    )
    .unwrap();
    // lot 2.3a (the C112w critique): and no window's signal grant either —
    // this path has no sender a window per process tree could scope
    for absent in [
        "bpf_get_current_pid_tgid",
        "is_exempt_pid",
        "override_active",
        "caller",
        "kill_grant",
        "KILL_GRANT",
    ] {
        assert!(!b.contains(absent), "the hook asks `{absent}`: {b}");
    }
    assert!(code("agent-ebpf/src/main.rs").contains("mod sigio_guard;"));
    // the window's signal grant is task_kill's, for PID 1 only
    let t = code("agent-ebpf/src/task_kill.rs");
    in_order(
        body(&t, "kill_grant_allows"),
        &[
            "AGENT_SESSION.get(0)",
            "KILL_GRANT.get(0)",
            "g.allows(sig, unsafe { bpf_ktime_get_ns() }, session)",
        ],
    )
    .unwrap();
    assert!(body(&t, "pid1_granted").contains("kill_grant_allows(sig)"));
    // attached as a deny hook, counted
    let fs = code("crates/nn-linux/src/anti_tamper/filesystem.rs");
    assert!(fs.contains("(\"file_send_sigiotask_deny\", \"file_send_sigiotask\"),"));
    let m = code("crates/nn-linux/src/anti_tamper/mod.rs");
    assert!(m.contains("\"file_send_sigiotask\",\n];"));
}

/// External bug hunt BUG37: a refusal signed at every attempt — an inode
/// operation on a protected file, a write-open, a protected cgroup file's
/// open — goes behind a per-CPU budget of its own (no dedup by caller),
/// never the task denials' (a loop of `rm` must not take a refused `kill`'s
/// or ptrace's room); one held back is counted.
#[test]
fn the_attempt_refusals_have_a_budget_of_their_own() {
    let i = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&i, "attempt_budget"),
        &[
            "ATTEMPT_DENIAL_RATE.get_ptr_mut(0)",
            "if now.wrapping_sub((*rate)[0]) >= TASK_DENIAL_WINDOW_NS {",
            "if (*rate)[1] >= ATTEMPT_DENIAL_PER_SEC {",
            "ring_slot::DENIAL_RATE",
            "return false;",
            "(*rate)[1] += 1;",
            "true",
        ],
    )
    .unwrap();
    assert!(!body(&i, "attempt_budget").contains("TASK_DENIAL_RATE"));
    assert!(!body(&i, "attempt_budget").contains("TASK_DENIAL_SEEN"));
    in_order(
        body(&i, "emit_attempt"),
        &["if attempt_budget() {", "emit_denial(operation, key);"],
    )
    .unwrap();
    assert!(i.contains("static ATTEMPT_DENIAL_RATE: PerCpuArray<[u64; 2]>"));
    assert!(i.contains("const ATTEMPT_DENIAL_PER_SEC: u64 = 50;"));
    // the two inode refusals of the bug and the cgroup file's open
    in_order(
        body(&i, "deny_if_protected"),
        &["Some((op, key)) => {", "emit_attempt(op, key);", "true"],
    )
    .unwrap();
    assert!(!body(&i, "deny_if_protected").contains("emit_denial("));
    let open = body(&i, "try_protected_open_deny");
    in_order(
        open,
        &[
            "protected_verdict(FS_OP_WRITE, inode, hook::FILE_OPEN)",
            "emit_attempt(op, key);",
            "return -EPERM;",
        ],
    )
    .unwrap();
    assert!(!open.contains("emit_denial("));
    let c = code("agent-ebpf/src/cgroup_files.rs");
    assert!(
        body(&c, "sign")
            .contains("Phase::Open => crate::inode_protect::emit_attempt(operation, key),")
    );
    // no other inode refusal writes the ring without a budget (lot 356:
    // but the sole traces' writer, `emit_sole_trace` — a window's held load
    // alone, which `kernel_halves.rs` keeps to `hold`; the re-check 2 of
    // #567: the read-mode ptrace refusal's record, behind `limited_budget`
    // and its own dedup by image —
    // `a_read_mode_refusal_is_recorded_by_image_and_never_unrefused`)
    let mut callers: Vec<&str> = i
        .match_indices("emit_denial(")
        .map(|(at, _)| {
            let start = i[..at].rfind("fn ").unwrap_or(0);
            &i[start..i[start..].find('(').map_or(i.len(), |p| start + p)]
        })
        .collect();
    callers.sort_unstable();
    callers.dedup();
    assert_eq!(
        callers,
        [
            "fn emit_attempt",
            "fn emit_denial",
            "fn emit_limited",
            // lot 2.3a: a signal's record, behind the per-caller-and-signal
            // dedup and its operation's budget
            "fn emit_signal",
            "fn emit_sole_trace",
            "fn emit_task_read_denial"
        ],
        "emit_denial called from outside the budgets and the sole traces' writer"
    );
}

/// External bug hunt BUG54 (documentation): RANSOMWARE_DECISIVE.md
/// promised the rename counter "never counts the renames of an atomic
/// write"; an atomic save whose temporary carries its own extension
/// (`data.tmp` → `data.json`) is counted — the shape of an encryptor's
/// staging, which an exception would let through. The document says so
/// now, and names the test that shows such a burst gives no verdict.
#[test]
fn the_ransomware_design_says_which_atomic_saves_are_counted() {
    let d = fs::read_to_string(repo_root().join("docs/design/RANSOMWARE_DECISIVE.md")).unwrap();
    let flat = d.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !flat.contains("The rename counter never counts the renames of an atomic write"),
        "the promise the code does not keep is still there"
    );
    for needle in [
        "It does count an atomic save whose temporary carries its own extension in place of the \
         final one (`data.tmp → data.json`",
        "(`a.pdf.tmp → a.pdf.locked`)",
        "an_atomic_save_burst_replacing_the_extension_is_not_shaped",
    ] {
        assert!(flat.contains(needle), "missing: {needle}");
    }
}

/// Lot 302 (named: the self-test's denials never consume the denial rate
/// budget of lot 293): the kernel records the deny self-test's child's
/// refusals outside the attempt refusals' budget, the task refusals' budget
/// and the per-caller dedup — the child is named by a per-boot map the
/// agent writes around each round, read by the two emitters before either
/// budget, and by nothing that decides a verdict. The lab spends both
/// budgets on every CPU before a round (`debug-deny-budget-spent`) and the
/// round's refusals still arrive, none held back.
#[test]
fn the_deny_self_test_s_refusals_take_no_room_of_the_budgets() {
    let i = code("agent-ebpf/src/inode_protect.rs");
    assert!(
        i.contains("pub static SELFTEST_TGID: Array<u32> = Array::with_max_entries(1, 0);"),
        "per boot, never pinned"
    );
    in_order(
        body(&i, "caller_is_self_test"),
        &[
            "if tgid == 0 {",
            "return false;",
            "SELFTEST_TGID.get(0)",
            "*t == tgid",
        ],
    )
    .unwrap();
    in_order(
        body(&i, "emit_attempt"),
        &[
            "if caller_is_self_test() {",
            "emit_denial(operation, key);",
            "return;",
            "if attempt_budget() {",
        ],
    )
    .unwrap();
    in_order(
        body(&i, "emit_limited"),
        &[
            "if caller_is_self_test() {",
            "emit_denial(operation, key);",
            "return;",
            "TASK_DENIAL_SEEN",
            // lot 318 (the re-check of #545, R2): the task denials' budget,
            // or the non-decisive records' (`limited_budget`, pinned in
            // `kernel_halves.rs`), after the self-test's bypass
            "if !limited_budget(operation, now) {",
        ],
    )
    .unwrap();
    in_order(
        body(&i, "limited_budget"),
        &["return minor_budget();", "TASK_DENIAL_RATE"],
    )
    .unwrap();
    // the mark decides no verdict: read by the emitters only (the re-check
    // 2 of #567: the read-mode ptrace refusal's record is a third)
    let root = repo_root();
    let mut files = Vec::new();
    support::rs_files(&root.join("agent-ebpf/src"), &mut files);
    let mut uses = Vec::new();
    for f in &files {
        let c = strip_comments(&fs::read_to_string(f).unwrap());
        for (at, _) in c.match_indices("caller_is_self_test()") {
            let fun = c[..at].rfind("fn ").map_or("", |p| &c[p..]);
            uses.push(fun[..fun.find('(').unwrap_or(0)].to_string());
        }
        assert!(
            !c.contains("SELFTEST_TGID") || f.ends_with("inode_protect.rs"),
            "{}: reads the mark",
            f.display()
        );
    }
    uses.sort();
    assert_eq!(
        uses,
        [
            "fn caller_is_self_test",
            "fn emit_attempt",
            "fn emit_limited",
            "fn emit_signal",
            "fn emit_task_read_denial"
        ],
        "the self-test's mark read outside the emitters"
    );
    // the agent marks the child before it may begin, and clears the mark
    // once it is reaped
    let t = code("crates/nn-linux/src/telemetry_probe.rs");
    in_order(
        body(&t, "run_round"),
        &[
            "let pid = child.id();",
            "m.set(pid)",
            "stdin.write_all(&go)",
            "reap(pid, CHILD_TIMEOUT)",
            "m.set(0)",
        ],
    )
    .unwrap();
}

/// The re-check 2 of #567 (point 2): a refused read-mode ptrace access of
/// the agent's processes is recorded once an hour per caller IMAGE and
/// target (a dedup by process and minute gave journald alone about 2,880
/// Low records a day), never for the packaged journald in its unit's
/// cgroup — and refused whatever the record (`northnarrow_common::
/// ptrace_read`, whose host tests run the day).
#[test]
fn a_read_mode_refusal_is_recorded_by_image_and_never_unrefused() {
    let i = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&i, "emit_task_read_denial"),
        &[
            "if caller_is_self_test() {",
            "emit_denial(FS_OP_PTRACE_READ, key);",
            "return;",
            "crate::bpf_defense::caller_exe_key()",
            "bpf_get_current_cgroup_id()",
            "if ptrace_read::quiet(",
            "|k| unsafe { PTRACE_READ_QUIET.get(k).is_some() },",
            // lot 359 (the re-check 3 of #567, P3 a): journald's marks
            "crate::cgroup_join::caller_marks_clean,",
            "return;",
            // P3 b: the caller's cgroup in the key; the review of #574
            // (F3): and the refusal's kind, from the record's detail
            "ptrace_read::seen_key(exe.dev, exe.ino, target_tgid, detail, cgroup)",
            "PTRACE_READ_SEEN.get(&seen)",
            // P3 c: due, then the budget, and only then seen
            "if !ptrace_read::admit(last, now, || limited_budget(FS_OP_PTRACE_READ, now)) {",
            "return;",
            "PTRACE_READ_SEEN.insert(&seen, &now, 0)",
            "emit_denial(FS_OP_PTRACE_READ, key);",
        ],
    )
    .unwrap();
    // lot 359 (P3 c): the key is written once, after the budget — never
    // before it, never by a pointer into the map
    let b = body(&i, "emit_task_read_denial");
    assert_eq!(b.matches("PTRACE_READ_SEEN.insert(").count(), 1);
    assert!(!b.contains("PTRACE_READ_SEEN.get_ptr_mut("));
    assert!(b.find("limited_budget(").unwrap() < b.find("PTRACE_READ_SEEN.insert(").unwrap());
    // no dedup by the caller's process for it any more
    assert!(!body(&i, "emit_task_read_denial").contains("bpf_get_current_pid_tgid"));
    assert!(!body(&i, "emit_limited").contains("FS_OP_PTRACE_READ"));
    let r = code("common/src/ptrace_read.rs");
    assert!(r.contains("pub const DEDUP_NS: u64 = 3_600_000_000_000;"));
    // the refusal is the hook's, after the record, whatever it did
    let p = code("agent-ebpf/src/ptrace_check.rs");
    in_order(
        body(&p, "try_ptrace_access_check"),
        &[
            "if mode & PTRACE_MODE_NOAUDIT == 0 {",
            "crate::inode_protect::emit_task_read_denial(mode as u64, target_tgid);",
            "-EPERM",
        ],
    )
    .unwrap();
}

/// Lot 359 (the re-check 3 of #567, P3 e): every handle the watchdog takes
/// on the agent's pinned maps signs its failure (`pin_handle_failed`, a hold
/// record the agent signs as a degradation) — at each call site, none left
/// to a log line only.
#[test]
fn every_watchdog_pin_handle_failure_is_signed() {
    let m = code("watchdog/src/main.rs");
    for (call, name) in [
        ("register_self_pid(", "\"register_self_pid\""),
        ("reinsert_new_agent_pid(", "\"reinsert_new_agent_pid\""),
        ("evict_dead_agent(", "\"evict_dead_agent\""),
    ] {
        // (`unregister_self_pid(` at the stop is not a handle of the four)
        let calls = m.matches(call).count() - m.matches(&format!("un{call}")).count();
        let signed = m.matches(name).count();
        assert!(calls > 0, "{call}");
        assert_eq!(
            signed, calls,
            "{call}: {calls} calls, {signed} signed failures"
        );
    }
    // the role's claim, inside register_self_pid, is handed to the caller
    let l = code("watchdog/src/lib.rs");
    in_order(
        body(&l, "register_self_pid"),
        &["antitamper_bpf::claim_role(", "role_failed(&e);"],
    )
    .unwrap();
    assert_eq!(m.matches("\"claim_role\"").count(), 1);
    // its mini-hunt: the agent's own handles on the pinned maps for the
    // verified watchdog, a degradation of the same source
    let t = code("agent/src/boot/tasks.rs");
    in_order(
        &t,
        &[
            "anti_tamper::register_protected_pid(bpffs_root, p)",
            "self_integrity::PIN_HANDLE_FAILED,",
            "anti_tamper::claim_watchdog_role(bpffs_root, p)",
            "self_integrity::PIN_HANDLE_FAILED,",
        ],
    )
    .unwrap();
}

/// The review of #574 (F1): a memory view opened read-write or write-only
/// (root's `CAP_DAC_OVERRIDE` opens even a `0400` view so) takes the
/// process's memory as a read-only open does: `read()` works and the maps'
/// layout query answers. The view deny is called once, at every open,
/// before the access mode is read — never inside a branch of it — and
/// looks at no access mode itself.
#[test]
fn the_memory_views_are_refused_whatever_the_opens_access_mode() {
    let i = code("agent-ebpf/src/inode_protect.rs");
    let open = body(&i, "try_protected_open_deny");
    let call = "    if crate::cgroup_files::refuse_memory_view(file, inode) {\n            return -EPERM;\n        }";
    let at = open
        .find(call)
        .expect("the view deny, at the body's own level");
    assert_eq!(open.matches("refuse_memory_view(").count(), 1);
    let mode = open.find("FILE_F_MODE_OFFSET").unwrap();
    let split = open.find("if f_mode & FMODE_WRITE == 0 {").unwrap();
    assert!(at < mode && at < split, "before the access mode is read");
    // nothing before it decides on the access mode
    assert!(!open[..at].contains("f_mode"), "{}", &open[..at]);
    let c = code("agent-ebpf/src/cgroup_files.rs");
    let view = body(&c, "refuse_memory_view");
    assert!(!view.contains("f_mode") && !view.contains("FMODE"));
    assert!(!view.contains("FILE_F_MODE_OFFSET") && !view.contains("f_flags"));
}

/// Lot 367 (pre-alpha Phase 3-bis, F3b-1): on 7.0 root read the agent's
/// `environ`, `maps`, `smaps`, `pagemap` and `auxv` while the ptrace hook
/// refused them (from 6.16 `mm_access()` lets `CAP_PERFMON` through a
/// read-mode refusal), and the signed record said "denied in kernel".
/// - the open of those views is refused by the `file_open` deny, whatever
///   its access mode ([`the_memory_views_are_refused_whatever_the_opens_access_mode`]),
///   through `refuse_memory_view`, which takes the hook's
///   own two decisions (never a copy of them) and lets a process's access
///   to itself through, as the kernel does;
/// - its record carries `VIEW_OPEN`; the hook's read-mode record does not;
/// - the record's response is the shared module's, which says "denied"
///   only for the open (`common::ptrace_read::response`, host-tested).
#[test]
fn the_memory_views_are_refused_at_their_open_with_the_hooks_decisions() {
    let c = code("agent-ebpf/src/cgroup_files.rs");
    in_order(
        body(&c, "refuse_memory_view"),
        &[
            "if !matches!(special_fs(magic), Some(SpecialFs::Proc)) {\n            return false;\n        }",
            "if !northnarrow_common::ptrace_read::is_memory_view(len, words) {\n            return false;\n        }",
            "proc_file_task(inode)",
            "if caller == tgid {\n            return false;\n        }",
            "if !crate::ptrace_check::target_is_protected(tgid, task) {",
            "if crate::ptrace_check::caller_may_access(caller, false) {",
            "northnarrow_common::ptrace_read::VIEW_OPEN | MODE_READ_FSCREDS",
            "true",
        ],
    )
    .unwrap();
    // the decisions are the hook's: no role asked here directly
    let view = body(&c, "refuse_memory_view");
    assert!(!view.contains("is_protected_pid(") && !view.contains("is_exempt_pid("));
    assert!(!view.contains("PROTECTED_OBSERVERS") && !view.contains("PTRACE_OVERRIDE"));
    let p = code("agent-ebpf/src/ptrace_check.rs");
    let hook = body(&p, "try_ptrace_access_check");
    assert!(!hook.contains("VIEW_OPEN"));
    assert!(
        hook.contains("crate::inode_protect::emit_task_read_denial(mode as u64, target_tgid);")
    );
    // the record's words: the shared module's, for every read-mode record
    let e = code("agent/src/pipeline/process_event.rs");
    in_order(
        &e,
        &[
            "*operation == nn_model::FsProtectOperation::PtraceRead {",
            "common::ptrace_read::response(*target_dev).to_string()",
        ],
    )
    .unwrap();
}

// ── Lot 2.3a: the trusted-installer window per process tree, kernel side ──

/// The files of the eBPF object, comments stripped, by name.
fn ebpf_files() -> Vec<(String, String)> {
    let dir = repo_root().join("agent-ebpf/src");
    let mut out = Vec::new();
    for e in fs::read_dir(&dir).expect("agent-ebpf/src") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "rs") {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            out.push((name.clone(), code(&format!("agent-ebpf/src/{name}"))));
        }
    }
    out
}

/// Lot 2.3a: `override_active()` keeps its signature and answers for the
/// CALLING process — a tree grant in force asks the tree, and only without
/// one does the host-wide grant answer (the flows' window until lots 2.3b
/// and 2.4). No other function of the object reads either grant slot: a
/// hook that asked `FS_GRANT` itself would lift for every process of the
/// host while a tree window is open.
#[test]
fn the_window_lifts_for_the_caller_and_the_host_wide_grant_only_without_a_tree_grant() {
    let i = code("agent-ebpf/src/inode_protect.rs");
    let o = body(&i, "override_active");
    assert!(
        o.contains("crate::window_tree::opaque(crate::window_tree::nn_window_lift()) != 0"),
        "{o}"
    );
    assert!(!o.contains("FS_GRANT"), "{o}");
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "nn_window_lift"),
        &[
            "if s == 0 {\n        return 0;\n    }",
            "grant_now()",
            "if grant_in_force(g, unsafe { bpf_ktime_get_boot_ns() }, s) {\n            return u64::from(member_now() == MEMBER_LIFT);\n        }",
            "crate::inode_protect::FS_GRANT.get(0)",
        ],
    )
    .unwrap();
    for (name, src) in ebpf_files() {
        for (needle, home) in [
            ("FS_GRANT.get(", "window_tree.rs"),
            ("FS_GRANT_V2.get(", "window_tree.rs"),
            ("TREE_MEMBERS.insert(", "window_tree.rs"),
            ("TREE_CLOSED.get_ptr_mut(", "window_tree.rs"),
        ] {
            if src.contains(needle) {
                assert_eq!(name, home, "{name} reads `{needle}`");
            }
        }
    }
    // one writer of each: the fork program's insert, the kernel's close
    assert_eq!(w.matches("TREE_MEMBERS.insert(").count(), 1);
    assert_eq!(w.matches("TREE_CLOSED.get_ptr_mut(").count(), 1);
    assert!(body(&w, "try_fork").contains("TREE_MEMBERS.insert(&ctgid, &entry, 0)"));
    assert!(body(&w, "close").contains("TREE_CLOSED.get_ptr_mut(0)"));
}

/// Lot 2.3a (the design's section 1, "the kernel's own test"): the lift
/// test reads the caller's entry, the window open, the process's start
/// (its group leader's), whether it is an io_uring worker, and its own
/// state at this very call (traced, filtered, namespaced); a member that
/// fails the state leaves the tree, signed.
#[test]
fn the_lift_test_reads_the_caller_s_own_state_and_evicts() {
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "nn_tree_member_base"),
        &[
            "TREE_MEMBERS.get(&tgid)",
            "if closed(s, g.generation) {\n            return MEMBER_NONE;\n        }",
            "process_start(task)",
            "unwrap_or(PF_IO_WORKER)",
            "g.lifts_for(Some(m), start, flags & PF_IO_WORKER != 0, now, s)",
        ],
    )
    .unwrap();
    assert!(
        body(&w, "nn_tree_caller_state")
            .contains("caller_state_verdict(caller_facts(bpf_get_current_task() as *const u8))")
    );
    in_order(
        body(&w, "member_now"),
        &[
            "let base = nn_tree_member_base();",
            "if base != MEMBER_LIFT {\n        return base;\n    }",
            "let state = nn_tree_caller_state();",
            "if state >= EVICT_TRACED {\n        let _ = nn_tree_evict_current(state, 0);\n    }",
        ],
    )
    .unwrap();
    // a window the kernel closed (its root's end) is open no more, for the
    // members' guard and the records' class as for the lift
    assert!(
        body(&w, "tree_open")
            .contains("grant_in_force(g, now, session) && !closed(session, g.generation)")
    );
    assert!(body(&w, "closed").contains("Some(c) => window_closed(c, session, generation),"));
    // the three steps are called in turn, never nested (the deepest hook's
    // stack chain: `mount_guard`'s 320 bytes and the lift within 448)
    for f in [
        "nn_tree_member_base",
        "nn_tree_caller_state",
        "nn_tree_evict_current",
    ] {
        assert!(!body(&w, f).contains("nn_"), "{f} calls a global function");
    }
    // the `cgroup/sysctl` guard asks `override_active()`: no helper 5.15
    // denies that program type on the lift's path
    for f in [
        "nn_window_lift",
        "member_now",
        "nn_tree_member_base",
        "nn_tree_caller_state",
        "nn_tree_evict_current",
        "process_start",
        "caller_facts",
        "evict",
        "close",
        "record",
    ] {
        assert!(!body(&w, f).contains("bpf_get_current_pid_tgid"), "{f}");
    }
    // the start is the group leader's (a thread's exec keeps it: de_thread)
    in_order(
        body(&w, "process_start"),
        &[
            "off_opt!(TASK_STRUCT_START_BOOTTIME_OFFSET)",
            "TASK_STRUCT_GROUP_LEADER_OFFSET",
            "start_ticks(",
        ],
    )
    .unwrap();
    // a field the kernel does not have is no lift (and the member leaves)
    let f = body(&w, "caller_facts");
    for field in [
        "TASK_STRUCT_PTRACE_OFFSET",
        "TASK_STRUCT_SECCOMP_MODE_OFFSET",
        "CRED_USER_NS_OFFSET",
        "NSPROXY_PID_NS_FOR_CHILDREN_OFFSET",
    ] {
        assert!(f.contains(&format!("off_opt!({field})")), "{field}");
    }
    assert!(f.contains("return unread;"));
    // the root's eviction closes the window
    in_order(
        body(&w, "evict"),
        &[
            "TREE_MEMBERS.remove(&tgid)",
            "WINDOW_EVENT_EVICTION",
            "if is_root(g, tgid, start) {\n        close(g, CLOSE_ROOT_EVICTED, tgid, start);",
        ],
    )
    .unwrap();
}

/// Lot 2.3a: a member's child joins only from a lifted member and not as a
/// thread; an entry leaves with its own process (its start), at the thread
/// group's death and at the leader's free; the root's end closes the
/// window.
#[test]
fn the_members_follow_the_fork_and_leave_with_their_process() {
    let w = code("agent-ebpf/src/window_tree.rs");
    assert!(w.contains("#[btf_tracepoint(function = \"sched_process_fork\")]\npub fn tree_fork("));
    in_order(
        body(&w, "try_fork"),
        &[
            "let v = nn_tree_member_now();",
            "if v != MEMBER_LIFT {\n            return;\n        }",
            "if !child_joins(v, ctgid, ptgid) {\n            return;\n        }",
            "TREE_MEMBERS.insert(&ctgid, &entry, 0).is_err()",
            "EVICT_FULL",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "tree_exit"),
        &[
            "SIGNAL_STRUCT_LIVE_OFFSET",
            "if read_u32(sig.add(o_live)) != Some(0) {\n            return 0;\n        }",
            "forget(tgid, task);",
        ],
    )
    .unwrap();
    assert!(body(&w, "tree_task_free").contains("Some(l) if l == task => forget(tgid, task),"));
    in_order(
        body(&w, "forget"),
        &[
            "if !entry_is_process(&m, start) {\n            return;\n        }",
            "TREE_MEMBERS.remove(&tgid)",
            "is_root(&g, tgid, start)",
            "close(&g, CLOSE_ROOT_EXIT, tgid, start);",
        ],
    )
    .unwrap();
}

/// Lot 2.3a (D4, judged by D10's test): every pass of an exec, the final
/// file, the new environment and every executable mapping of a member are
/// judged; a file that is not trusted code evicts it. The trust test is the
/// role's (`role_maps::code_facts` + `window_tree::exec_verdict`).
#[test]
fn a_member_s_exec_and_mappings_are_judged_by_the_role_s_test() {
    let w = code("agent-ebpf/src/window_tree.rs");
    for (hook, f) in [
        ("bprm_check_security", "tree_bprm_check"),
        ("bprm_committed_creds", "tree_bprm_commit"),
        ("mmap_file", "tree_mmap_file"),
        ("file_mprotect", "tree_mprotect"),
    ] {
        assert!(
            w.contains(&format!("#[lsm(hook = \"{hook}\")]\npub fn {f}(")),
            "{f}"
        );
    }
    assert!(
        w.contains("#[btf_tracepoint(function = \"sched_process_exec\")]\npub fn tree_exec_env(")
    );
    in_order(
        body(&w, "nn_tree_judge_file"),
        &[
            "if nn_tree_member_now() != MEMBER_LIFT {\n            return 0;\n        }",
            "CODE_ANONYMOUS",
            "crate::role_maps::code_facts(file, inode)",
            "exec_verdict(&f, dir_mode(file))",
            "nn_tree_evict_current(reason, u64::from(code))",
        ],
    )
    .unwrap();
    assert!(body(&w, "judge_bprm").contains("nn_tree_judge_file(file, EVICT_EXEC)"));
    assert!(body(&w, "tree_mmap_file").contains("nn_tree_judge_file(raw_arg(&ctx, 0), EVICT_MAP)"));
    in_order(
        body(&w, "env_clean"),
        &[
            "end - start > ENV_MAX_BYTES",
            "while vars <= ENV_MAX_VARS",
            "env_head_dangerous(&head)",
            "false",
        ],
    )
    .unwrap();
    assert!(body(&w, "nn_tree_env").contains("nn_tree_evict_current(EVICT_ENV, 0)"));
    // the role's facts reader is shared, not copied
    assert!(code("agent-ebpf/src/role_maps.rs").contains("pub(crate) unsafe fn code_facts("));
}

/// Lot 2.3a: no window lifts the key files; while a tree window is
/// open each refusal's record carries its class, read before the ring's
/// reservation (an outsider's goes to the window ring too).
#[test]
fn a_key_file_is_kept_and_every_record_carries_its_class() {
    let i = code("agent-ebpf/src/inode_protect.rs");
    assert!(body(&i, "protected_verdict").contains(
        "if override_active() && !window_kept(&key) {\n            return None;\n        }"
    ));
    in_order(
        body(&i, "emit_denial"),
        &[
            "crate::window_tree::nn_window_class(u64::from(operation), key.ino, key.dev) as u8",
            "FS_PROTECT_EVENTS.reserve::<FsProtectDenialRaw>(0)",
            "(*raw_ptr).window = window;",
            "entry.submit(0);",
        ],
    )
    .unwrap();
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "nn_window_class"),
        &[
            "denial_class(true, caller_is_member(&g))",
            "if class == DENIAL_WINDOW_OUTSIDER {",
            "WINDOW_EVENT_OUTSIDER_REFUSED",
            // lot 2.8h: with the target's device (the self-test's take
            // compares it)
            "detail,",
            "dev as u32,",
        ],
    )
    .unwrap();
}

/// Lot 2.3a (the ancestors, the block devices): the rename of an ancestor, after the deny
/// checks of the four inodes, for both dentries; a block device's open
/// before the read-only branch (a read-open is judged too).
#[test]
fn the_ancestors_and_the_block_devices_are_judged() {
    let i = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&i, "try_inode_rename"),
        &[
            "deny_if_protected(FS_OP_RENAME, new_inode, hook::INODE_RENAME)",
            "let (old_s, new_s) = (crate::window_tree::raw_arg(ctx, 1), crate::window_tree::raw_arg(ctx, 3));",
            "if crate::window_tree::opaque(nn_ancestor_rename(old_s)) != 0\n            || crate::window_tree::opaque(nn_ancestor_rename(new_s)) != 0\n        {\n            return -EPERM;\n        }",
        ],
    )
    .unwrap();
    in_order(
        body(&i, "nn_ancestor_rename"),
        &[
            "INODE_EXT.get(&key)",
            "ancestor_rename_verdict(Some(ext), override_active(), family)",
            "emit_attempt(FS_OP_ANCESTOR_RENAME, key);",
        ],
    )
    .unwrap();
    in_order(
        body(&i, "try_protected_open_deny"),
        &[
            "refuse_memory_view(file, inode)",
            "let access = if f_mode & FMODE_WRITE != 0 {\n            northnarrow_common::window_tree::BDEV_ACCESS_WRITE",
            "if crate::window_tree::opaque(nn_bdev_raw(inode as u64, u64::from(access), 0)) != 0 {\n            return -EPERM;\n        }",
            "if f_mode & FMODE_WRITE == 0 {",
            // lot 2.3a (D7, the review of #647): a member's cgroup.kill/freeze
            "crate::cgroup_files::refuse_write(file, inode, hook::FILE_OPEN, crate::cgroup_files::Phase::Open)",
            "if crate::window_tree::opaque(crate::window_tree::nn_tree_cgroup_file(inode_s)) != 0 {\n            return -EPERM;\n        }",
        ],
    )
    .unwrap();
    // the review of #647: recorded by default, refused under the option —
    // one verdict for a block node and its disk's passthrough nodes
    in_order(
        body(&i, "nn_bdev_raw"),
        &[
            "Ok(m) if m & S_IFMT == S_IFBLK => true,",
            "Ok(m) if m & S_IFMT == S_IFCHR => false,",
            "if !block && access == u64::from(northnarrow_common::window_tree::BDEV_ACCESS_READ) {\n            return 0;\n        }",
            "off_opt!(INODE_I_RDEV_OFFSET)",
            "PROTECTED_BDEVS.get(&rdev)",
            "is_exempt_pid(",
            "KREAD_SLOT_MASK",
            "northnarrow_common::window_tree::bdev_verdict(",
            "northnarrow_common::window_tree::bdev_entry_bit(block),",
            "override_active(),",
            "emit_attempt(op, key);",
            "u64::from(northnarrow_common::window_tree::bdev_refuses(op))",
        ],
    )
    .unwrap();
    // a passthrough command judged before the chattr family's fast return
    in_order(
        body(&i, "try_file_ioctl"),
        &[
            "if northnarrow_common::window_tree::is_passthrough_ioctl(cmd) {",
            "nn_bdev_raw(inode, access, u64::from(cmd))",
            "return -EPERM;",
            "if cmd != FS_IOC_SETFLAGS && cmd != FS_IOC32_SETFLAGS && cmd != FS_IOC_FSSETXATTR {",
        ],
    )
    .unwrap();
    // our units' links, by name, in their directories: removed or renamed
    in_order(
        body(&i, "try_inode_unlink"),
        &[
            "nn_unit_link(dir_s, dentry_s, u64::from(FS_OP_UNLINK))",
            "return -EPERM;",
        ],
    )
    .unwrap();
    in_order(
        body(&i, "try_inode_rename"),
        &[
            "nn_unit_link(crate::window_tree::raw_arg(ctx, 0), old_s, rename)",
            "nn_unit_link(crate::window_tree::raw_arg(ctx, 2), new_s, rename)",
            "return -EPERM;",
            "nn_ancestor_rename(old_s)",
        ],
    )
    .unwrap();
    in_order(
        body(&i, "nn_unit_link"),
        &[
            "INODE_EXT.get(&key)",
            "Ok(i) if i != 0 => {}",
            "is_unit_link_name(&w)",
            "unit_link_verdict(Some(ext), ours, override_active(), family)",
            "emit_attempt(FS_OP_UNLINK, key);",
            "emit_attempt(FS_OP_RENAME, key);",
        ],
    )
    .unwrap();
}

/// Lot 2.3a: `task_kill` protects a new instance before it registers
/// (a process running our binary, not its role's live holder, in its first
/// seconds; the window lifts that one for its members, never a registered
/// one), guards a member of an open window
/// from outsiders (D7, `systemd-shutdown` aside), and records every
/// default-fatal signal it lets through to a protected process (330 a), a
/// refused one by caller and signal.
#[test]
fn task_kill_protects_a_new_instance_guards_the_members_and_records_fatal_signals() {
    let t = code("agent-ebpf/src/task_kill.rs");
    in_order(
        body(&t, "try_task_kill"),
        &[
            "let registered = is_protected_pid(target_tgid);",
            "registered || new_instance(target as *const u8, crate::window_tree::raw_arg(ctx, 0), target_tgid);",
            "if !is_protected {",
            "crate::window_tree::opaque(crate::window_tree::nn_tree_target_guarded(crate::window_tree::raw_arg(ctx, 0))) != 0",
            "&& !(caller_tgid == 1 && pid1_is_final_shutdown())",
            "crate::inode_protect::emit_signal(FS_OP_SIGNAL, sig as u32, target_tgid);\n                return -EPERM;",
            "observe_defender(target_tgid, sig);",
            "if caller_tgid == target_tgid || is_exempt_pid(caller_tgid) {\n            let_through(sig, target_tgid);\n            return 0;\n        }",
            "if !registered && crate::inode_protect::override_active() {\n            let_through(sig, target_tgid);\n            return 0;\n        }",
            "if caller_tgid == 1 && (pid1_granted(sig) || pid1_is_final_shutdown()) {\n            let_through(sig, target_tgid);\n            return 0;\n        }",
            "crate::inode_protect::emit_signal(FS_OP_SIGNAL, sig as u32, target_tgid);\n        -EPERM",
        ],
    )
    .unwrap();
    // a new instance: our binary's role, not its live holder, its age
    // (the fixtures' teardown of an evicted holder, a helper left behind)
    in_order(
        body(&t, "new_instance"),
        &[
            // lot 2.4b: the role through `exe_role` (our binaries, then an
            // upgrade's staged successors: tested below)
            "Some(k) => crate::bpf_defense::exe_role(&k, task),",
            "if role == 0 {\n            return false;\n        }",
            "let holder = crate::bpf_defense::ROLE_TGIDS.get(u32::from(role - 1)).copied();",
            "task.add(off!(TASK_STRUCT_START_TIME_OFFSET))",
            ".map(|start| bpf_ktime_get_ns().saturating_sub(start));",
            // the review of #647: systemd's start of the role's unit only
            "== Ok(1)",
            "let for_role = parent_is_init\n            && crate::window_tree::opaque(crate::bpf_defense::nn_in_role_unit(raw, u64::from(role - 1))) == 1;",
            "northnarrow_common::window_tree::new_instance_protected(role, holder, tgid, for_role, age)",
        ],
    )
    .unwrap();
    assert!(body(&t, "let_through").contains(
        "if fatal_or_stop_by_default(sig) {\n        crate::inode_protect::emit_signal(FS_OP_FATAL_SIGNAL, sig as u32, target_tgid);"
    ));
    // the record's dedup is by caller AND signal, then its budget
    let i = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&i, "emit_signal"),
        &[
            "if caller_is_self_test() {",
            "TASK_DENIAL_SEEN.get_ptr_mut(&seen)",
            "if !limited_budget(operation, now) {\n        return;\n    }",
            "emit_denial(operation, key);",
        ],
    )
    .unwrap();
    assert!(
        body(&i, "emit_signal")
            .contains("(caller << 16) | (u64::from(sig & 0xff) << 8) | u64::from(operation)")
    );
    // the members' guard: a member of the open window, its own process, the
    // caller outside the tree and the family
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "nn_tree_target_guarded"),
        &[
            "!tree_open(&g, bpf_ktime_get_boot_ns(), s)",
            "if caller == ttgid || crate::task_kill::is_exempt_pid(caller) {",
            // a member of this generation, its own process, or in the fork span
            "!holds_entry(ttgid, target, generation)",
            // the review of #647: the caller judged by the lift test
            "u64::from(member_now() != MEMBER_LIFT)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "holds_entry"),
        &[
            "TREE_MEMBERS.get(&tgid)",
            "m.generation == generation",
            "entry_is_process(m, st)",
        ],
    )
    .unwrap();
}

/// Lot 2.3a (D7): the members' ptrace guard refuses only a member of the
/// open window from outside its tree, records each mode as the agent's
/// own processes' are, and the descriptor guard closes the boundary while
/// the window is open, but for the agent's family.
#[test]
fn the_members_ptrace_and_descriptor_guards() {
    let w = code("agent-ebpf/src/window_tree.rs");
    assert!(w.contains("#[lsm(hook = \"ptrace_access_check\")]\npub fn tree_ptrace("));
    in_order(
        body(&w, "tree_ptrace"),
        &[
            "if opaque(nn_tree_target_guarded(target)) == 0 {\n            return 0;\n        }",
            "if mode & PTRACE_MODE_NOAUDIT == 0 {",
            "if mode & PTRACE_MODE_ATTACH != 0 {\n                crate::inode_protect::emit_task_denial(FS_OP_PTRACE, u64::from(mode), ttgid);",
            "crate::inode_protect::emit_task_read_denial(u64::from(mode), ttgid);",
            "-EPERM",
        ],
    )
    .unwrap();
    assert!(w.contains("#[lsm(hook = \"file_receive\")]\npub fn tree_fd_receive("));
    in_order(
        body(&w, "tree_fd_receive"),
        &[
            "if !tree_open(&g, bpf_ktime_get_boot_ns(), s) {\n            return 0;\n        }",
            "if crate::task_kill::is_exempt_pid(caller) {\n            return 0;\n        }",
            "crate::inode_protect::PROTECTED_INODES.get(&k).is_some()",
            "if !protected && !is_io_uring(file) {\n            return 0;\n        }",
            "emit_attempt(FS_OP_FD_RECEIVE",
            "-EPERM",
        ],
    )
    .unwrap();
    assert!(
        body(&w, "is_io_uring")
            .contains("w[0] == IO_URING_LO && w[1] & IO_URING_HI_MASK == IO_URING_HI")
    );
}

/// Lot 2.3a (the lab's verifier round, 5.15 to 7.0): a hook passes the
/// tree's global functions scalars only (`raw_arg`: a typed pointer is
/// refused, "R1 is not a scalar") and branches on their answers through
/// `opaque` (LLVM folded arithmetic on a raw 0-or-1 answer the verifier
/// could not bound). Each call site of the six from another file.
#[test]
fn the_tree_s_global_functions_are_called_with_scalars_and_read_opaque() {
    for (file, call) in [
        ("agent-ebpf/src/inode_protect.rs", "nn_window_lift("),
        ("agent-ebpf/src/inode_protect.rs", "nn_ancestor_rename("),
        ("agent-ebpf/src/inode_protect.rs", "nn_bdev_raw("),
        ("agent-ebpf/src/inode_protect.rs", "nn_unit_link("),
        ("agent-ebpf/src/inode_protect.rs", "nn_tree_cgroup_file("),
        ("agent-ebpf/src/task_kill.rs", "nn_tree_target_guarded("),
        ("agent-ebpf/src/task_kill.rs", "nn_in_role_unit("),
        ("agent-ebpf/src/task_limits.rs", "nn_tree_target_guarded("),
        ("agent-ebpf/src/cgroup_guard.rs", "nn_tree_target_guarded("),
        ("agent-ebpf/src/sigio_guard.rs", "nn_tree_member_target("),
    ] {
        let c = code(file);
        let mut at = 0;
        let mut n = 0;
        while let Some(i) = c[at..].find(call) {
            let pos = at + i;
            at = pos + call.len();
            // the definition itself
            if c[..pos].ends_with("fn ") {
                continue;
            }
            n += 1;
            let line_start = c[..pos].rfind('\n').map_or(0, |p| p + 1);
            let line = &c[line_start..c[pos..].find('\n').map_or(c.len(), |p| pos + p)];
            assert!(
                line.contains("opaque("),
                "{file}: `{call}` read raw: {line}"
            );
            assert!(
                !line.contains(" as u64)"),
                "{file}: `{call}` passed a pointer: {line}"
            );
        }
        assert!(n >= 1, "{file}: `{call}` not called");
    }
    // the answer read through the agent's one barrier (a volatile read of a
    // local, `ebpf_barriers` holds its body and that it is the only one)
    assert!(
        code("agent-ebpf/src/window_tree.rs")
            .contains("pub(crate) fn opaque(v: u64) -> u64 {\n    crate::opaque::opaque(v)\n}")
    );
}

/// Lot 2.3a: the tree's LSM programs are in the lab's list of ours, and
/// the module is the object's.
#[test]
fn the_tree_programs_are_listed() {
    let names =
        fs::read_to_string(repo_root().join("deploy/lab/lib/our-lsm-programs.txt")).unwrap();
    for p in [
        "tree_bprm_check",
        "tree_bprm_commit",
        "tree_fd_receive",
        "tree_mmap_file",
        "tree_mprotect",
        "tree_ptrace",
        "tree_task_free",
    ] {
        assert!(names.lines().any(|l| l == p), "{p}");
    }
    assert!(code("agent-ebpf/src/main.rs").contains("mod window_tree;"));
}

/// Lot 2.3a (the review of #647): the fork span — a member's child is a
/// member from `task_alloc` on (by its `task_struct`), confirmed at
/// `sched_process_fork`, its span dropped at the free; the guards also hold
/// a task in `TASK_NEW` and a member's child; the caller is judged by the
/// lift test (a traced member is an outsider); a record of what was let
/// through takes no window class; an executable SysV segment is judged.
#[test]
fn the_fork_span_and_a_traced_caller_are_guarded_and_let_throughs_take_no_class() {
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "tree_task_alloc"),
        &[
            "TREE_MEMBERS.get(&ptgid).is_none()",
            "nn_tree_pending(raw_arg(&ctx, 0), raw_arg(&ctx, 1))",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "nn_tree_pending"),
        &[
            "clone_flags & CLONE_THREAD != 0",
            "nn_tree_member_now() != MEMBER_LIFT",
            "TREE_PENDING.insert(&child, &g.generation, 0)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "try_fork"),
        &[
            "let _ = TREE_PENDING.remove(&(child as u64));",
            "let v = nn_tree_member_now();",
            "TREE_MEMBERS.insert(&ctgid, &entry, 0)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "tree_task_free"),
        &[
            "let _ = TREE_PENDING.remove(&(task as u64));",
            "read_u32(task.add(off!(TASK_STRUCT_TGID_OFFSET)))",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "target_in_span"),
        &[
            "TREE_PENDING.get(&(target as u64))",
            "off_opt!(TASK_STRUCT_STATE_OFFSET)",
            "TASK_STRUCT_REAL_PARENT_OFFSET",
            "holds_entry(ptgid, p, generation)",
            "in_tree_span(pending, state, parent_member)",
        ],
    )
    .unwrap();
    let g = body(&w, "nn_tree_target_guarded");
    in_order(
        g,
        &[
            "caller == ttgid || crate::task_kill::is_exempt_pid(caller)",
            "!holds_entry(ttgid, target, generation) && !target_in_span(target, generation, true)",
            "u64::from(member_now() != MEMBER_LIFT)",
        ],
    )
    .unwrap();
    assert!(
        !g.contains("caller_is_member"),
        "the caller is judged by the lift test"
    );
    assert!(
        body(&w, "nn_tree_member_target").contains("target_in_span(target, g.generation, false)")
    );
    in_order(
        body(&w, "tree_shmat"),
        &[
            "raw_arg(&ctx, 2) & SHM_EXEC != 0",
            "nn_tree_judge_file(0, EVICT_MAP)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "nn_tree_cgroup_file"),
        &[
            "TREE_CGROUP_FILES.get(&key)",
            "generation != g.generation || !tree_open(g, bpf_ktime_get_boot_ns(), session())",
            "crate::task_kill::is_exempt_pid(caller) || member_now() == MEMBER_LIFT",
            "emit_attempt(FS_OP_CGROUP_FREEZE, key);",
            "emit_attempt(FS_OP_CGROUP_KILL, key);",
        ],
    )
    .unwrap();
    let i = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&i, "emit_denial"),
        &[
            "if northnarrow_common::window_tree::window_classes(operation) {",
            "crate::window_tree::nn_window_class(u64::from(operation), key.ino, key.dev) as u8",
            "northnarrow_common::wire::DENIAL_WINDOW_NONE",
            "FS_PROTECT_EVENTS.reserve::<FsProtectDenialRaw>(0)",
        ],
    )
    .unwrap();
    // D7: a member's limits and its cgroup move, from outside its tree
    let l = code("agent-ebpf/src/task_limits.rs");
    in_order(
        body(&l, "task_setrlimit_deny"),
        &[
            "refuse_task_change(task, FS_OP_RLIMIT, resource as u64, hook::TASK_SETRLIMIT)",
            "nn_tree_target_guarded(crate::window_tree::raw_arg(&ctx, 0))",
            "emit_task_denial(FS_OP_RLIMIT, resource as u64, tgid);\n            return -EPERM;",
        ],
    )
    .unwrap();
    let c = code("agent-ebpf/src/cgroup_guard.rs");
    in_order(
        body(&c, "try_cgroup_move_stash"),
        &[
            "if crate::task_kill::is_protected_pid(tgid) {",
            "} else if crate::window_tree::opaque(crate::window_tree::nn_tree_target_guarded(task)) == 0 {",
            "CGROUP_MOVES.insert(&pid_tgid, &rec, 0)",
        ],
    )
    .unwrap();
    // the tree's programs and the manifest's fields, in the attach list
    let a = code("crates/nn-linux/src/anti_tamper/window_tree.rs");
    for p in [
        "(\"tree_task_alloc\", Kind::Lsm, \"task_alloc\")",
        "(\"tree_shmat\", Kind::Lsm, \"shm_shmat\")",
        "\"TASK_STRUCT_STATE_OFFSET\"",
        "\"VM_AREA_STRUCT_VM_FLAGS_OFFSET\"",
        "super::filesystem::key_files_not_kept(root)",
    ] {
        assert!(a.contains(p), "{p}");
    }
}

/// Lot 2.3b (D5, the freeze of the system code): every mutation hook of
/// `inode_protect` asks the freeze after its own refusals — the write-open,
/// the removals, the renames (both entries), the attribute changes, the
/// new entries (through one helper every creating program calls) and the
/// extended attributes — and two programs of the tree ask it for a mount
/// on or over a frozen object. The freeze judges only an outsider: the
/// agent's family and a member the window lifts for come first; then the
/// object's name in its directory and a bounded walk of its directories,
/// each mark of the window's generation.
#[test]
fn the_freeze_is_asked_at_every_mutation_hook_and_judges_outsiders_only() {
    let ip = code("agent-ebpf/src/inode_protect.rs");
    for (f, needle) in [
        (
            "try_inode_unlink",
            "frozen(dentry_s, FS_OP_UNLINK, 0, false)",
        ),
        (
            "try_inode_rmdir",
            "frozen(crate::window_tree::raw_arg(ctx, 1), FS_OP_RMDIR, 0, false)",
        ),
        // the fix round of #654: the rename's target judged as the inode moved
        (
            "try_inode_rename",
            "frozen(old_s, FS_OP_RENAME, 0, false) || frozen(new_s, FS_OP_RENAME, old_s, false)",
        ),
        (
            "try_inode_setattr",
            "frozen(dentry as u64, FS_OP_SETATTR, 0, setattr_makes_code(setattr_iattr(ctx)))",
        ),
        (
            "try_protected_open_deny",
            "frozen(dentry, FS_OP_WRITE, 0, false)",
        ),
        // the fix round of #654 (P2-2): the write itself, an old descriptor's too
        ("try_protected_write_deny", "frozen_write_now(dentry)"),
        // the fix round of #654 (decision 6): an outsider's handle-open
        (
            "try_protected_open_deny",
            "nn_tree_handle_open(inode as u64",
        ),
        ("deny_xattr", "frozen(dentry as u64, FS_OP_XATTR, 0, false)"),
        (
            "deny_new_frozen",
            "frozen(crate::window_tree::raw_arg(ctx, dentry_arg), operation, subject, force)",
        ),
        (
            "deny_new_frozen",
            "NewEntry::Mode(i) => (0, mode_makes_code(",
        ),
        (
            "deny_new_frozen",
            "NewEntry::Of(i) => (crate::window_tree::raw_arg(ctx, i), false)",
        ),
    ] {
        assert!(body(&ip, f).contains(needle), "{f}: {needle}");
    }
    // the handle-open is judged before the read-only return (a read too)
    in_order(
        body(&ip, "try_protected_open_deny"),
        &["nn_tree_handle_open(", "if f_mode & FMODE_WRITE == 0 {"],
    )
    .unwrap();
    for p in [
        "protected_create_deny",
        "protected_mkdir_deny",
        "protected_mknod_deny",
        "protected_symlink_deny",
        "protected_link_deny",
    ] {
        assert!(body(&ip, p).contains("deny_new_frozen(&ctx,"), "{p}");
    }
    for (p, shape) in [
        ("protected_create_deny", "NewEntry::Mode(2)"),
        ("protected_mknod_deny", "NewEntry::Mode(2)"),
        ("protected_link_deny", "NewEntry::Of(0)"),
    ] {
        assert!(body(&ip, p).contains(shape), "{p}: {shape}");
    }
    assert!(
        body(&ip, "protected_link_deny").contains(", 2, NewEntry::Of(0), hook::INODE_LINK"),
        "the new name"
    );
    assert!(
        body(&ip, "protected_link_deny")
            .contains("frozen(crate::window_tree::raw_arg(&ctx, 0), FS_OP_LINK, 0, false)"),
        "the linked object: no new name for a frozen file"
    );
    assert!(body(&ip, "frozen").contains("frozen_now("));
    assert!(
        body(&ip, "setattr_makes_code").contains("valid & ATTR_MODE != 0 && mode & 0o111 != 0")
    );
    assert!(body(&ip, "setattr_makes_code").contains("valid & ATTR_UID != 0 && uid == 0"));
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "outsider_in_window"),
        &[
            "tree_open(g,",
            "is_exempt_pid(",
            "member_now() == MEMBER_LIFT",
            "Some(generation)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "nn_tree_frozen"),
        &[
            // lot 2.8g's second re-check (P1-B): a lifted member's question
            // answered as an outsider's change would be, unsigned
            "let ask = operation & FREEZE_ASK != 0;",
            "let generation = if ask { member_in_window() } else { outsider_in_window() };",
            // the fix round of #654 (P2-3): binfmt_misc by its super block
            "magic0 == BINFMTFS_MAGIC",
            "if !ask {",
            "refuse_binfmt(inode0, op);",
            "name_frozen(d0, parent, generation, op, !ask)",
            // lot 2.8g's fix round: a rename over code replaces code,
            // whatever is moved there
            // lot 2.8g's re-check fix: the object's own name read once,
            // by the global function
            "let named0 = opaque(nn_tree_name_is_code(d0 as u64)) != 0;",
            "let named = named0 || (!subj.is_null() && opaque(nn_tree_name_is_code(subj as u64)) != 0);",
            "let replaced = !subj.is_null() && inode0.is_some() && code_object(mode0, uid0, named0);",
            "let code = force != 0 || code_object(smode, suid, named) || replaced;",
            "let code = code && operation & FREEZE_PLACE == 0;",
            "walk_request(generation, code)",
        ],
    )
    .unwrap();
    // lot 2.8g's second re-check (P1-B): the member's questions — a lifted
    // member of an open window only; nothing signed on its way (the name,
    // each step, an inconclusive walk), and the places only (no inode rule)
    in_order(
        body(&w, "member_in_window"),
        &[
            "tree_open(g,",
            "member_now() != MEMBER_LIFT",
            "Some(g.generation)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "name_frozen"),
        &[
            "nn_tree_name_frozen_at(",
            "if !sign {",
            "return 1;",
            "emit_attempt(",
        ],
    )
    .unwrap();
    let step = body(&w, "nn_tree_freeze_step");
    assert_eq!(step.matches("emit_attempt(").count(), 2, "{step}");
    assert_eq!(
        step.matches("if op & FREEZE_ASK == 0 {").count(),
        2,
        "{step}"
    );
    in_order(
        body(&w, "walk_body"),
        &[
            "let ask = operation & FREEZE_ASK != 0;",
            "if freeze_refuses(false, inconclusive, code) {",
            "if ask {",
            "return 1;",
            "emit_attempt(op, key0);",
            "if ask {",
            "return 0;",
            "nn_tree_inode_rule(",
        ],
    )
    .unwrap();
    // the rename's member: the destination asked for the moved object, then
    // the source's place for any object, then the move judged — after the
    // outsider's own refusal, in the rename hook
    in_order(
        body(&w, "member_moves_in"),
        &[
            "let ask = u64::from(op) | FREEZE_ASK;",
            "let moved = if subject == dest { 0 } else { subject };",
            "if !frozen_now(dest, ask, moved, u64::from(force)) {",
            "return false;",
            "if frozen_now(subject, ask | FREEZE_PLACE, 0, 0) {",
            "return false;",
            "opaque(nn_tree_moved_in(subject, dest, u64::from(op))) != 0",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "nn_tree_moved_in"),
        &[
            "tree_open(g,",
            // lot 2.8g's third re-check (N5): an unread inode refused as an
            // unread mapping is (a regular file, mapped), never let through
            "let inode = read_ptr(d.add(off!(DENTRY_D_INODE_OFFSET)));",
            "Some(i) => (inode_class(i).0, mapping_count(i)),",
            "None => (0, None),",
            "let verdict = moved_verdict(mode, true, false, mapped);",
            "if verdict == MOVED_LET {",
            "if verdict == MOVED_MARK && key.ino != 0 {",
            "let value = [generation, mark_word(0, igen)];",
            "marked = FROZEN_ALIASES.insert(&key, &value, 0).is_ok();",
            "if !moved_refuses(verdict, marked) {",
            // (N2) signed with the member's operation, and the window's
            // record by the place the file was put
            "FS_OP_FREEZE_MOVE,",
            "dev: freeze_move_word(key.dev, op),",
            "let place = match read_ptr(dd.add(off!(DENTRY_D_INODE_OFFSET))) {",
            "None => read_ptr(dd.add(off!(DENTRY_D_PARENT_OFFSET)))",
            "emit_window_event(",
            "WINDOW_EVENT_MEMBER_REFUSED,",
            "DENIAL_WINDOW_KEPT,",
            "pkey.ino,",
            "pkey.dev as u32,",
        ],
    )
    .unwrap();
    assert!(
        !body(&w, "nn_tree_moved_in")
            .contains("DENTRY_D_INODE_OFFSET))) else {\n            return 0;"),
        "an unread inode lets the move through"
    );
    in_order(
        body(&ip, "try_inode_rename"),
        &[
            "frozen(new_s, FS_OP_RENAME, old_s, false)",
            "return -EPERM;",
            "if crate::window_tree::member_moves_in(FS_OP_RENAME, old_s, new_s, false) {",
            "return -EPERM;",
        ],
    )
    .unwrap();
    // its mini-hunt: a member's new name in the code, and a mode or an owner
    // that makes a file code where it is, the same way
    in_order(
        body(&ip, "protected_link_deny"),
        &[
            "frozen(crate::window_tree::raw_arg(&ctx, 0), FS_OP_LINK, 0, false)",
            "return -EPERM;",
            // the call is the condition itself (a mutant `if false && …`
            // kept the call's text: E06 of the second re-check's round)
            "if crate::window_tree::member_moves_in(",
            "FS_OP_LINK,",
            "crate::window_tree::raw_arg(&ctx, 0),",
            "crate::window_tree::raw_arg(&ctx, 2),",
            "return -EPERM;",
        ],
    )
    .unwrap();
    in_order(
        body(&ip, "try_inode_setattr"),
        &[
            "if frozen(dentry as u64, FS_OP_SETATTR, 0, setattr_makes_code(setattr_iattr(ctx))) {",
            "return -EPERM;",
            "if setattr_makes_code(setattr_iattr(ctx))",
            "crate::window_tree::member_moves_in(FS_OP_SETATTR, dentry as u64, dentry as u64, true)",
            "return -EPERM;",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "nn_tree_frozen_write"),
        &[
            "outsider_in_window()",
            "magic0 == BINFMTFS_MAGIC",
            "code_object(mode0, uid0, opaque(nn_tree_name_is_code(d0 as u64)) != 0)",
            "walk_request(generation, code)",
        ],
    )
    .unwrap();
    // lot 2.8g's re-check fix (the 22.04 CI's restart ceiling): a name's
    // code class is one global function, verified once per program —
    // inlined, its byte loop was walked again for every state of its
    // caller's (the fix round's third copy: 5.15's verifier ~241,000 more
    // instructions in each freeze hook, the agent's start past the restart
    // ceiling's test). None of the agent's programs inlines it.
    assert!(w.contains(
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn nn_tree_name_is_code(dentry: u64) -> u64 {"
    ));
    assert!(
        body(&w, "nn_tree_name_is_code").contains("u64::from(name_is_code(dentry as *const u8))")
    );
    let inlined: Vec<usize> = w
        .match_indices("name_is_code(")
        .map(|(i, _)| i)
        .filter(|&i| !w[..i].ends_with("nn_tree_") && !w[..i].ends_with("fn "))
        .collect();
    assert_eq!(
        inlined.len(),
        1,
        "name_is_code( outside nn_tree_name_is_code (inlined again: its loop walked per caller state)"
    );
    assert!(body(&w, "nn_tree_name_is_code").contains("name_is_code(dentry"));
    assert!(
        body(&w, "census")
            .contains("region == CENSUS_CODE && opaque(nn_tree_name_is_code(dentry as u64)) != 0")
    );
    // lot 2.8g's third re-check (N1): a package manager's temporary of a
    // frozen name judged before the walk, a global function beside it
    assert!(
        body(&w, "frozen_now").contains("r == 1 || (r >= 2 && opaque(nn_tree_frozen_walk(dentry,")
    );
    assert!(
        body(&w, "frozen_write_now").contains("r == 1 || (r >= 2 && unsafe { walk_body(dentry,")
    );
    // lot 2.8g's third re-check (N1): the walk asks first whether the
    // object is a package manager's temporary of a frozen name, a global
    // function beside its steps, and tells its first step so
    in_order(
        body(&w, "walk_body"),
        &[
            "if d0.is_null() || request & 2 == 0 {",
            "let through = opaque(nn_tree_temp_frozen(dentry, operation, request)) != 0;",
            "let operation = if through { operation | FREEZE_THROUGH } else { operation };",
            "opaque(nn_tree_freeze_step(d, generation, u64::from(level), u64::from(code), operation))",
        ],
    )
    .unwrap();
    // the walk refuses such an object at its own level, signed with its key
    in_order(
        body(&w, "nn_tree_freeze_step"),
        &[
            "let through = op & FREEZE_THROUGH != 0 && opaque(u64::from(level)) == 0;",
            "if p as u64 != dentry && (through || name_frozen_at(d, p, generation, level)) {",
            "if op & FREEZE_ASK == 0 {",
            // lot 2.8i (the re-check of #688, P3-1): a name not there yet
            // signed with its directory's key, never 0:0 while it is read
            "let key = match read_ptr(d.add(off!(DENTRY_D_INODE_OFFSET)))",
            ".or_else(|| read_ptr(p.add(off!(DENTRY_D_INODE_OFFSET))))",
            ".and_then(|i| crate::inode_protect::read_inode_key(i as *const c_void))",
            "emit_attempt(operation, key);",
            "return STEP_FROZEN;",
        ],
    )
    .unwrap();
    assert!(w.contains(
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn nn_tree_temp_frozen(dentry: u64, operation: u64, request: u64) -> u64 {"
    ));
    in_order(
        body(&w, "nn_tree_temp_frozen"),
        &[
            // an outsider's change only, in an open window's walk request
            "if d.is_null() || operation & FREEZE_ASK != 0 || request & 2 == 0 {",
            "let generation = request >> 2;",
            "if len <= TEMP_SUFFIX || len > TEMP_SUFFIX + 31 {",
            "if temp_suffix_len(end_word(name, len), end_word(name, len - 8), len) == 0 {",
            "let size = (((len - TEMP_SUFFIX) & 31) + 1) as u32;",
            "bpf_probe_read_kernel_str(key.name.as_mut_ptr() as *mut c_void, size, name as *const c_void)",
            // the frozen name's own mark, for the directory it was written for
            "let value = FROZEN_NAMES.get(&key);",
            "u64::from(frozen_verdict(value, generation, 0, false) && mark_applies(value, pinode))",
        ],
    )
    .unwrap();
    // nothing signed there: the walk signs (one signing site per program)
    assert!(!body(&w, "nn_tree_temp_frozen").contains("emit_attempt("));
    // and its code class: a package manager's temporary by its stem's
    in_order(
        body(&w, "name_is_code"),
        &[
            "if temp_suffix_len(last, prev, len) != 0 {",
            "let n = len - TEMP_SUFFIX;",
            "return opaque(nn_tree_code_tail(end_word(name, n), stem_prev, n as u64)) != 0;",
            "opaque(nn_tree_code_tail(last, prev, len as u64)) != 0",
        ],
    )
    .unwrap();
    // the tail's rules a global function of their own, never inlined after
    // either end (the verifier walked their paths once for each)
    assert!(!body(&w, "name_is_code").contains("code_name_tail("));
    assert!(w.contains(
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn nn_tree_code_tail(last: u64, prev: u64, n: u64) -> u64 {"
    ));
    assert!(
        body(&w, "nn_tree_code_tail")
            .contains("u64::from(code_name_tail(last, prev, (n & 0xff) as usize))")
    );
    assert!(body(&w, "nn_tree_frozen_walk").contains("walk_body(dentry, operation, request)"));
    in_order(
        body(&w, "walk_body"),
        &[
            "while level < FREEZE_WALK",
            "nn_tree_freeze_step(d, generation, u64::from(level), u64::from(code), operation)",
            "if r == STEP_FROZEN {",
            "if r == STEP_UNREAD {",
            // a disconnected dentry: inconclusive, a pseudo file aside
            "inconclusive = level == 0 && disconnected_file(d0)",
            "freeze_refuses(false, inconclusive, code)",
        ],
    )
    .unwrap();
    assert!(
        body(&w, "disconnected_file")
            .contains("mode & S_IFMT_TREE == S_IFREG_TREE && !pseudo_file(magic)")
    );
    in_order(
        body(&w, "nn_tree_freeze_step"),
        &[
            // lot 2.8g's fix round: a mark of the inode it was written for
            "let value = FROZEN_INODES.get(&key);",
            "frozen_verdict(value, generation, level, code != 0) && mark_applies(value, inode)",
            "emit_attempt(operation, key)",
            "return STEP_FROZEN;",
            "let Some(p) = read_ptr(d.add(off!(DENTRY_D_PARENT_OFFSET))) else {",
            "return STEP_UNREAD;",
            // and the object at a frozen name, whatever its inode (a file a
            // member replaced in the window, a directory it made); lot 2.8g's
            // third re-check: or a package manager's temporary of one, at its
            // own level (the walk told so)
            "if p as u64 != dentry && (through || name_frozen_at(d, p, generation, level)) {",
            "emit_attempt(operation, key)",
            "return STEP_FROZEN;",
            "p as u64",
        ],
    )
    .unwrap();
    // lot 2.8g's fix round with lot 2.8h merged in: a name's own check is a
    // global function of its own (its key and its directory's generation in
    // its frame, off `nn_tree_frozen`'s: `protected_open_deny`'s chain was
    // 480 of the 448 bytes the gate allows), the same check
    assert!(w.contains(
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn nn_tree_name_frozen_at(dentry: u64, parent: u64, generation: u64) -> u64 {"
    ));
    assert!(body(&w, "nn_tree_name_frozen_at").contains(
        "u64::from(name_frozen_at(dentry as *const u8, parent as *const u8, generation, 0))"
    ));
    in_order(
        body(&w, "name_frozen_at"),
        &[
            "let value = FROZEN_NAMES.get(&key);",
            // lot 2.8g's fix round: of the directory it was written for
            "frozen_verdict(value, generation, level, false) && mark_applies(value, pinode)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "name_frozen"),
        &[
            "if opaque(nn_tree_name_frozen_at(dentry as u64, parent as u64, generation)) == 0 {",
            "return 0;",
            "emit_attempt(op, dir)",
            "1",
        ],
    )
    .unwrap();
    // lot 2.8g's fix round (a mark dies with its inode): the generation
    // read only for a mark that carries one, and compared by the pure rule
    in_order(
        body(&w, "mark_applies"),
        &[
            "if w & FROZEN_IGEN == 0 {",
            "return true;",
            "let igen = unsafe { crate::bpf_defense::inode_generation(inode) };",
            // and a defined word on every path, through the barrier (5.15's
            // verifier refused the register LLVM left unset with no
            // generation read)
            "let word = opaque(match igen {",
            "Some(g) => u64::from(g),",
            "None => IGEN_UNREAD,",
            "mark_is_this_inode(w, if word == IGEN_UNREAD { None } else { Some(word as u32) })",
            "None => false,",
        ],
    )
    .unwrap();
    assert!(w.contains("const IGEN_UNREAD: u64 = 1 << 32;"));
    in_order(
        body(&w, "nn_tree_generation_ioctl"),
        &[
            "outsider_in_window().is_none()",
            "emit_attempt(FS_OP_IOCTL, key)",
            "1",
        ],
    )
    .unwrap();
    {
        let ip = code("agent-ebpf/src/inode_protect.rs");
        in_order(
            body(&ip, "try_file_ioctl"),
            &[
                "content_ioctl(cmd)",
                "successor_refuses(FS_OP_IOCTL, &key, inode)",
                "northnarrow_common::window_tree::generation_ioctl(cmd)",
                "nn_tree_generation_ioctl(inode as u64)) != 0",
                "return -EPERM;",
            ],
        )
        .unwrap();
    }
    in_order(
        body(&w, "nn_tree_handle_open"),
        &["outsider_in_window()", "is_handle_open(nr)"],
    )
    .unwrap();
    for p in ["tree_frz_mount", "tree_frz_move"] {
        assert!(body(&w, p).contains("frozen_path(raw_arg(&ctx, 1))"), "{p}");
    }
    // the fix round of #654 (P1-1): judged where the members run only
    in_order(
        body(&w, "frozen_path"),
        &[
            "tree_open(g,",
            "tree_mount_reaches_members(path)",
            "frozen_now(dentry as u64, u64::from(FS_OP_FREEZE_MOUNT), 0, 0)",
        ],
    )
    .unwrap();
    let mg = code("agent-ebpf/src/mount_guard.rs");
    in_order(
        body(&mg, "tree_mount_reaches_members"),
        &[
            "if host == 0 {",
            "return 1;",
            "target_reach(&MembersView(Kernel(o)), real_mount(o, mnt))",
        ],
    )
    .unwrap();
    assert!(mg.contains("(self.0.guard(m) == GUARD_HOST) as u8"));
    // the fix round of #654 (P2-5): a traced candidate refused in enforce mode
    let q = code("agent-ebpf/src/execq.rs");
    in_order(
        body(&q, "note_pass"),
        &[
            "nn_execq_cand_put(task,",
            "if traced(task) {",
            "if m == mode::ENFORCE {",
            "nn_execq_refuse_traced(task)",
            "return -EPERM;",
            "stop_flags::TRACED",
        ],
    )
    .unwrap();
    let names =
        fs::read_to_string(repo_root().join("deploy/lab/lib/our-lsm-programs.txt")).unwrap();
    for p in ["tree_frz_mount", "tree_frz_move"] {
        assert!(names.lines().any(|l| l == p), "{p}");
    }
    let linux = code("crates/nn-linux/src/anti_tamper/window_tree.rs");
    assert!(linux.contains("(\"tree_frz_mount\", Kind::Lsm, \"sb_mount\")"));
    assert!(linux.contains("(\"tree_frz_move\", Kind::Lsm, \"move_mount\")"));
}

/// Lot 2.8e (D5's alias model): where the freeze's walk cannot place an
/// object (a handle's dentry, its own parent) or placed it by one of
/// several names (a hard link made before the window), the inode's own
/// rule judges it — at the end of both walks (the global one and
/// `file_permission`'s inline one), on the device marks of the window; an
/// outsider's shared mapping of the frozen code (at `mmap` and at an
/// `mprotect` adding `PROT_WRITE`) is judged before the members' own
/// judge; an outsider's unmount or move of a mount whose root holds a
/// mark is refused where the members run; and a mount on a stack judges
/// the mount points beneath its top.
#[test]
fn the_freeze_judges_the_inode_the_shared_mappings_and_the_mounts_that_hold_the_code() {
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "walk_body"),
        &[
            "inconclusive = level == 0 && disconnected_file(d0)",
            "disconnected = level == 0;",
            "freeze_refuses(false, inconclusive, code)",
            "emit_attempt(op, key0)",
            "opaque(nn_tree_inode_rule(dentry, generation, operation, u64::from(disconnected))) != 0",
            "return 1;",
        ],
    )
    .unwrap();
    // the review of #685 (F3): the other names are the census's exact set
    // (an alias mark by the inode), no count of names read in the kernel;
    // a handle's refusal signed as an impairment
    in_order(
        body(&w, "nn_tree_inode_rule"),
        &[
            "!inode_rule_judges(op, disc, true)",
            // lot 2.8g's fix round: the file's own inode only
            "let av = FROZEN_ALIASES.get(&key);",
            "alias_frozen(av, generation, igen)",
            "inode_class(inode)",
            "disc && device_frozen(FROZEN_INODES.get(&device_mark_key(key.dev)), generation)",
            "inode_rule_refuses(op, disc, alias, mode, uid, marked)",
            "let signed = inode_rule_signs(op, alias);",
            "emit_attempt(signed, key)",
        ],
    )
    .unwrap();
    assert!(!body(&w, "nn_tree_inode_rule").contains("NLINK"));
    // the shared mappings: an outsider's, before the members' judge
    in_order(
        body(&w, "tree_mmap_file"),
        &[
            "shared_mapping(raw_arg(&ctx, 3))",
            ".unwrap_or(FMODE_WRITE)",
            "frozen_now(dentry as u64, u64::from(FS_OP_SHARED_MAP), 0, 0)",
            "return -EPERM;",
            // the fourth re-check of #685 (NEW-B): followed only on a
            // device the freeze can judge
            "if intent_device_now(file) {",
            "intent = file;",
            // the re-check of #685 (N2): the call's number kept with it;
            // its second re-check (R1): in the thread's own storage, a
            // record not made refused and signed only where
            // `intent_unrecorded_refuses` says (inside a window); its third
            // (NEW-1): under the cap of live intents (`intent_record`), and
            // a call that records none ends what its thread kept; its
            // fourth (P3-1): the kernel's answer kept, its cause named
            // lot 2.8i (the fifth re-check of #685, R-1): an unprivileged
            // caller's call reserved in the users' share first, refused on
            // its own past it (never counted against a grant)
            "let user = intent_user_share(",
            "bpf_get_current_uid_gid() as u32,",
            "crate::task_kill::is_exempt_pid(tgid),",
            "TREE_MEMBERS.get(&tgid).is_some(),",
            "if let Some(rc) = intent_record(intent, user) {",
            "if intent_share_refuses(rc) {",
            "emit_attempt(FS_OP_SHARED_MAP_UNFOLLOWED, file_key(intent))",
            "return -EAGAIN;",
            "if intent_unrecorded_refuses(rc) {",
            "emit_attempt(FS_OP_SHARED_MAP_UNFOLLOWED, file_key(intent))",
            "return -EPERM;",
            "let _ = intent_end();",
            "TREE_MEMBERS.get(&tgid)",
        ],
    )
    .unwrap();
    assert!(!body(&w, "tree_mmap_file").contains("outsider_in_window().is_some()"));
    // no table any process can fill unbounded: the intent is the thread's
    // own storage, never a map keyed by a thread's id; the third re-check
    // of #685 (NEW-1): each held under a reservation of a capped map
    // (`TREE_MMAP_LIVE`), past whose cap a record is not made
    assert!(!w.contains("TREE_MMAP_INTENT.insert("));
    assert!(!w.contains("TREE_MMAP_INTENT.get("));
    in_order(
        body(&w, "intent_record"),
        &[
            "let task = bpf_get_current_task();",
            "TREE_MMAP_LIVE.insert(&task, &0u8, u64::from(BPF_NOEXIST))",
            "let reserved = intent_reserved(rc);",
            "if intent_unreserved(reserved) {",
            "return Some(rc);",
            "match TREE_MMAP_INTENT.current(true) {",
            "*p = [intent, syscall_nr()];",
            "None",
            "if reserved == INTENT_RESERVED_NEW {",
            "let _ = TREE_MMAP_LIVE.remove(&task);",
            "Some(0)",
        ],
    )
    .unwrap();
    // the end of an intent: its value deleted, and only a value deleted
    // now gives its reservation back (`-EBUSY` before 6.2 keeps both)
    in_order(
        body(&w, "intent_end"),
        &[
            "let rc = TREE_MMAP_INTENT.delete();",
            "if intent_end_releases(rc) {",
            "let task = unsafe { bpf_get_current_task() };",
            "let _ = TREE_MMAP_LIVE.remove(&task);",
            // lot 2.8i (R-1): its place in the users' share with it
            "let _ = TREE_MMAP_LIVE_USER.remove(&task);",
            "rc",
        ],
    )
    .unwrap();
    // lot 2.8i (the fifth re-check of #685, R-1): a user's place in the
    // share is reserved before its entry of the cap — refused there, the
    // call refused on its own — and given back on each failure after it
    in_order(
        body(&w, "intent_record"),
        &[
            "let task = bpf_get_current_task();",
            "if user {",
            "TREE_MMAP_LIVE_USER.insert(&task, &0u8, u64::from(BPF_NOEXIST))",
            "let ureserved = intent_reserved(urc);",
            "if intent_unreserved(ureserved) {",
            "return Some(INTENT_SHARE_REFUSED);",
            "placed = ureserved == INTENT_RESERVED_NEW;",
            "TREE_MMAP_LIVE.insert(&task, &0u8, u64::from(BPF_NOEXIST))",
            "if intent_unreserved(reserved) {",
            "if placed {",
            "let _ = TREE_MMAP_LIVE_USER.remove(&task);",
            "return Some(rc);",
            "None => {",
            "if reserved == INTENT_RESERVED_NEW {",
            "let _ = TREE_MMAP_LIVE.remove(&task);",
            "if placed {",
            "let _ = TREE_MMAP_LIVE_USER.remove(&task);",
            "Some(0)",
        ],
    )
    .unwrap();
    // nothing else reserves or gives back a place in the share
    assert_eq!(w.matches("TREE_MMAP_LIVE_USER.insert(").count(), 1);
    // at the end of every call that can record one, whatever its outcome
    // (`security_mmap_file`'s callers' returns), the 32-bit entry's too
    for (prog, function) in [
        ("tree_mmap_end", "vm_mmap_pgoff"),
        ("tree_vmmap_end", "vm_mmap"),
        ("tree_shmat_end", "do_shmat"),
        ("tree_remap_end", "__x64_sys_remap_file_pages"),
        ("tree_remap_ia32", "__ia32_sys_remap_file_pages"),
    ] {
        let end = format!(
            "#[fexit(function = \"{function}\")]\npub fn {prog}(_ctx: FExitContext) -> i32 {{\n    \
             let _ = intent_end();\n    0\n}}"
        );
        assert!(
            w.contains(&end),
            "{prog}: not the end of {function}'s intent"
        );
    }
    // the third re-check of #685 (NEW-2): whether the intents' map is
    // pinned already is read before the load pins a fresh one, and the
    // tree's attach counts what a start did not carry over
    in_order(
        &code("crates/nn-linux/src/sensors/multiplexer.rs"),
        &[
            "crate::anti_tamper::window_tree::note_intents_before_load(pin_root);",
            ".load(EBPF_BYTES)",
        ],
    )
    .unwrap();
    let wt = code("crates/nn-linux/src/anti_tamper/window_tree.rs");
    in_order(
        body(&wt, "attach"),
        &[
            // the fourth re-check of #685: the devices written once the
            // programs are attached, then only the calls still in flight
            // counted
            "let devices = start_code_devices(pin_root, &mut missing);",
            "match count_intents_not_carried(pin_root, INTENTS_BEFORE.get().copied(), devices.as_deref()) {",
            "Err(e) => missing.push(format!(",
        ],
    )
    .unwrap();
    // and a freed task's reservation given back (its value the kernel
    // frees right after `task_free`)
    in_order(
        body(&w, "tree_task_free"),
        &[
            "if TREE_MMAP_LIVE.get(&(task as u64)).is_some() {",
            "let _ = TREE_MMAP_LIVE.remove(&(task as u64));",
            // lot 2.8i (R-1)
            "if TREE_MMAP_LIVE_USER.get(&(task as u64)).is_some() {",
            "let _ = TREE_MMAP_LIVE_USER.remove(&(task as u64));",
        ],
    )
    .unwrap();
    // the second re-check of #685 (R1): a record not made is refused only
    // where the freeze judges the caller (an outsider in a window), counted
    // anywhere else but the agent's family (never refused there); the
    // count is made before the window is read again
    in_order(
        body(&w, "intent_unrecorded_refuses"),
        &[
            "let family = crate::task_kill::is_exempt_pid(tgid);",
            "let mut v = intent_unrecorded(family, outsider_in_window().is_some());",
            "if v == INTENT_UNRECORDED_COUNT {",
            "TREE_MMAP_LOST.get_ptr_mut(MMAP_LOST_COUNT)",
            "*p += 1",
            // the third re-check of #685 (NEW-1): those past the cap
            // counted apart (the grant's refusal names the cause); its
            // fourth (P3-1): and those the kernel refused with another
            // errno, apart again, the errno kept
            "let cause = lost_cause(rc);",
            "if cause == LOST_CAUSE_CAP {",
            "TREE_MMAP_LOST.get_ptr_mut(MMAP_LOST_CAP)",
            "*p += 1",
            "if cause == LOST_CAUSE_ERR {",
            "TREE_MMAP_LOST.get_ptr_mut(MMAP_LOST_ERR)",
            "*p += 1",
            "TREE_MMAP_LOST.get_ptr_mut(MMAP_LOST_ERRNO)",
            "*p = rc.unsigned_abs()",
            "v = intent_unrecorded(family, outsider_in_window().is_some());",
            "v == INTENT_UNRECORDED_REFUSE",
        ],
    )
    .unwrap();
    // the decisions whole, each its own line (a `&& false` or `|| true`
    // appended to one is no longer it)
    let line = |f: &str, l: &str| {
        assert!(
            body(&w, f).lines().any(|x| x.trim() == l),
            "{f}: no line `{l}`"
        );
    };
    for l in [
        "let family = crate::task_kill::is_exempt_pid(tgid);",
        "let mut v = intent_unrecorded(family, outsider_in_window().is_some());",
        "if v == INTENT_UNRECORDED_COUNT {",
        "unsafe { *p += 1 };",
        "let cause = lost_cause(rc);",
        "if cause == LOST_CAUSE_CAP {",
        "if cause == LOST_CAUSE_ERR {",
        "unsafe { *p = rc.unsigned_abs() };",
        "v = intent_unrecorded(family, outsider_in_window().is_some());",
        "v == INTENT_UNRECORDED_REFUSE",
    ] {
        line("intent_unrecorded_refuses", l);
    }
    for l in [
        "if intent_device_now(file) {",
        "if let Some(rc) = intent_record(intent, user) {",
        // lot 2.8i (R-1)
        "if intent_share_refuses(rc) {",
        "return -EAGAIN;",
        "if intent_unrecorded_refuses(rc) {",
        "} else {",
        "let _ = intent_end();",
    ] {
        line("tree_mmap_file", l);
    }
    for l in [
        "let reserved = intent_reserved(rc);",
        "if intent_unreserved(reserved) {",
        "return Some(rc);",
        "if reserved == INTENT_RESERVED_NEW {",
        // lot 2.8i (R-1)
        "if user {",
        "let ureserved = intent_reserved(urc);",
        "if intent_unreserved(ureserved) {",
        "return Some(INTENT_SHARE_REFUSED);",
        "placed = ureserved == INTENT_RESERVED_NEW;",
        "if placed {",
    ] {
        line("intent_record", l);
    }
    // the fourth re-check of #685 (NEW-B): a file's device and its file
    // system's both asked, an unread device or a set never written
    // recording (closed)
    in_order(
        body(&w, "intent_device_now"),
        &[
            "let written = TREE_CODE_DEVS.get(&CODE_DEVS_WRITTEN).is_some();",
            "if !written {",
            "return true;",
            ".and_then(|i| crate::inode_protect::read_inode_devs(i as *const c_void));",
            "let (dev, raw) = devs.unwrap_or((0, 0));",
            "intent_device_judged(written, dev, listed)",
        ],
    )
    .unwrap();
    for l in [
        "let written = TREE_CODE_DEVS.get(&CODE_DEVS_WRITTEN).is_some();",
        "let (dev, raw) = devs.unwrap_or((0, 0));",
        "let listed = (dev != 0 && TREE_CODE_DEVS.get(&dev).is_some())",
        "|| (raw != 0 && TREE_CODE_DEVS.get(&raw).is_some());",
        "intent_device_judged(written, dev, listed)",
    ] {
        line("intent_device_now", l);
    }
    in_order(
        body(&code("agent-ebpf/src/inode_protect.rs"), "read_inode_devs"),
        &[
            "off!(SUPER_BLOCK_S_DEV_OFFSET)",
            "let raw = bpf_probe_read_kernel::<u32>(dev_slot).ok()?;",
            "crate::inode_dev::stat_dev(inode as *const u8, sb_ptr as *const u8, raw)",
            "Some((dev as u64, raw as u64))",
        ],
    )
    .unwrap();
    line("intent_end", "if intent_end_releases(rc) {");
    for l in [
        "let nr = syscall_nr();",
        "let Some(p) = TREE_MMAP_INTENT.current(false) else {",
        "if intent_unreadable_refuses(nr) {",
        "if intent[0] == 0 {",
        "(*p)[0] = 0;",
        "if !intent_follows(intent[1], nr) {",
    ] {
        line("tree_mmap_addr", l);
    }
    // the call that may carry an intent (the third re-check of #685,
    // NEW-3: judged in its own ABI's table), the caller the freeze judges,
    // and the kernel's own answer that there is none — all three, in this
    // order (the delete only where the other two hold)
    line(
        "intent_unreadable_refuses",
        "let compat = unsafe { compat_now() };",
    );
    line(
        "intent_unreadable_refuses",
        "intent_may_follow(nr, compat) && outsider_in_window().is_some() && intent_end() != -ENOENT",
    );
    in_order(
        body(&w, "compat_now"),
        &[
            "let ti = off_opt!(TASK_STRUCT_TI_STATUS_OFFSET)?;",
            "let task = bpf_get_current_task() as *const u8;",
            "read_u32(task.add(ti)).map(|status| status & TS_COMPAT != 0)",
        ],
    )
    .unwrap();
    assert!(w.lines().any(|x| x == "const ENOENT: i64 = 2;"));
    let wm = code("agent-ebpf/src/window_maps.rs");
    for l in [
        "let flags = if create {",
        "u64::from(BPF_LOCAL_STORAGE_GET_F_CREATE)",
    ] {
        assert!(
            body(&wm, "current").lines().any(|x| x.trim() == l),
            "current: no line `{l}`"
        );
    }
    // none, told by the kernel's delete (`-ENOENT`); `-EBUSY` (before 6.2)
    // or a value found are not none
    assert!(
        body(&wm, "delete")
            .lines()
            .any(|x| x.trim() == "bpf_task_storage_delete("),
        "delete: not the kernel's delete"
    );
    in_order(
        &wm,
        &[
            "const LIBBPF_PIN_BY_NAME: usize = 1;",
            "pub struct TaskStorage<T> {",
            "r#type: *const [i32; BPF_MAP_TYPE_TASK_STORAGE as usize],",
            "key: *const i32,",
            "value: *const T,",
            "max_entries: *const [i32; 0],",
            "map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],",
            // the third re-check of #685 (NEW-2): pinned by name, so a
            // restart's load reuses it
            "pinning: *const [i32; LIBBPF_PIN_BY_NAME],",
            "u64::from(BPF_LOCAL_STORAGE_GET_F_CREATE)",
            "bpf_get_current_task_btf(),",
            "#[btf_map]\npub static TREE_MMAP_INTENT: TaskStorage<[u64; MMAP_INTENT_WORDS]> = TaskStorage::new();",
            // its NEW-1: the cap of live intents, a map the kernel bounds
            "#[map]\npub static TREE_MMAP_LIVE: HashMap<u64, u8> = HashMap::pinned(MMAP_INTENT_LIVE_MAX, BPF_F_NO_PREALLOC);",
            // lot 2.8i (R-1): the users' share of it, short of root's reserve
            "#[map]\npub static TREE_MMAP_LIVE_USER: HashMap<u64, u8> = HashMap::pinned(MMAP_INTENT_USER_MAX, BPF_F_NO_PREALLOC);",
            // its fourth re-check (NEW-B): the devices a file records on
            "#[map]\npub static TREE_CODE_DEVS: HashMap<u64, u64> = HashMap::pinned(TREE_CODE_DEVS_MAX, 0);",
            "#[map]\npub static TREE_MMAP_LOST: PerCpuArray<u64> = PerCpuArray::pinned(MMAP_LOST_SLOTS, 0);",
        ],
    )
    .unwrap();
    // its adversarial pass (B1): judged again where `do_mmap` links it,
    // under the mm's lock (one that waited for it past the window's start)
    in_order(
        body(&w, "tree_mmap_addr"),
        &[
            "let nr = syscall_nr();",
            "TREE_MMAP_INTENT.current(false)",
            // the second re-check of #685 (R1): a look-up that answered
            // nothing, where none and none readable (before 6.2) look the
            // same — refused, signed, where `intent_unreadable_refuses` says
            "if intent_unreadable_refuses(nr) {",
            "emit_attempt(FS_OP_SHARED_MAP_UNFOLLOWED, InodeKey { dev: 0, ino: 0 })",
            "return -EPERM;",
            "return 0;",
            "let intent = *p;",
            "if intent[0] == 0 {",
            "let _ = intent_end();",
            "return 0;",
            "(*p)[0] = 0;",
            // the fourth re-check of #685 (NEW-B): the second check ends
            // the intent, whatever it decides
            "let _ = intent_end();",
            // the re-check of #685 (N2): only in the call that set it
            "if !intent_follows(intent[1], nr) {",
            "return 0;",
            "let f = intent[0] as *const u8;",
            "frozen_now(dentry as u64, u64::from(FS_OP_SHARED_MAP), 0, 0)",
            "return -EPERM;",
        ],
    )
    .unwrap();
    // and dropped with its thread: the thread's own storage, freed with it
    // (the second re-check of #685, R1) — never a reused id's
    assert!(!body(&w, "tree_exit").contains("TREE_MMAP_INTENT"));
    in_order(
        body(&w, "syscall_nr"),
        &[
            "off_opt!(PT_REGS_ORIG_AX_OFFSET)",
            "return MMAP_INTENT_NR_UNKNOWN;",
            "bpf_task_pt_regs(generated::bpf_get_current_task_btf())",
            "read_u64(regs.add(ax)).unwrap_or(MMAP_INTENT_NR_UNKNOWN)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "tree_mprotect"),
        &[
            "& PROT_WRITE != 0 && shared_write_frozen(raw_arg(&ctx, 0))",
            "return -EPERM;",
            "TREE_MEMBERS.get(&tgid)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "shared_write_frozen"),
        &[
            ".unwrap_or(VM_SHARED) & VM_SHARED == 0",
            "frozen_now(dentry as u64, u64::from(FS_OP_SHARED_MAP), 0, 0)",
        ],
    )
    .unwrap();
    // the mounts that hold the code: an unmount (lazy or not), a move away
    // (a detached tree's aside); the review of #685 (F1): `/`'s hold only
    // for a lazy unmount, read by this judge alone — whatever submounts the
    // hook sees (its adversarial pass, A7: read before the namespace's lock)
    assert!(
        body(&w, "tree_frz_umount")
            .contains("held_mount(raw_arg(&ctx, 0), raw_arg(&ctx, 1) & MNT_DETACH != 0, false)")
    );
    in_order(
        body(&w, "tree_frz_move"),
        &[
            // the re-check of #685 (N1): a move of `MOVE_MOUNT_SET_GROUP`'s
            // shape, whatever the marks — first, signed decisive even from
            // `/` (whose hold of a move is an impairment)
            "regroup_refused(raw_arg(&ctx, 0), raw_arg(&ctx, 1))",
            "return -EPERM;",
            "held_mount(mnt as u64, false, true) != 0",
            "return -EPERM;",
            "frozen_path(raw_arg(&ctx, 1))",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "regroup_refused"),
        &[
            "if outsider_in_window().is_none() {",
            "return false;",
            "if opaque(crate::mount_guard::tree_move_regroups(from, to)) == 0 {",
            "return false;",
            // a regroup judged only where it reaches the members
            "if opaque(crate::mount_guard::tree_mount_reaches_members(from)) == 0",
            "&& opaque(crate::mount_guard::tree_mount_reaches_members(to)) == 0",
            "return false;",
            "emit_attempt(FS_OP_FREEZE_MOUNT, key)",
            "true",
        ],
    )
    .unwrap();
    // the re-check of #685 (N1, N5): an unmount judged by what it takes
    // too (whatever its root, wherever it is), signed by the pure sign
    in_order(
        body(&w, "held_mount"),
        &[
            "outsider_in_window()",
            "off!(VFSMOUNT_MNT_ROOT_OFFSET)",
            // lot 2.8g's fix round: the root's own inode's mark only
            "(Some(v), Some(i)) if mark_applies(Some(v), i) => Some(v),",
            "held_verdict(value, generation, true, false, false)",
            "moving && opaque(crate::mount_guard::tree_mount_detached(mnt)) != 0",
            "held_verdict(value, generation, lazy, moving, detached)",
            "tree_umount_reaches_members(mnt)",
            "root = held_sign(value);",
            "let sign = if moving {",
            "frozen_umount_sign(",
            "tree_umount_frozen(mnt, generation, lazy as u64)",
            "emit_attempt(sign, key)",
        ],
    )
    .unwrap();
    {
        let mg = code("agent-ebpf/src/mount_guard.rs");
        // a global function: verified once, not for every state of its
        // caller (6.8's verifier refused the static call's walk)
        assert!(mg.contains(
            "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn tree_umount_frozen("
        ));
        in_order(
            body(&mg, "tree_umount_frozen"),
            &[
                "return FROZEN_MOUNT_UNREAD;",
                "let t = FrozenSubtree { o, generation };",
                "t.below(real) & BELOW_TAKES != 0",
                "return FROZEN_MOUNT_TAKES;",
                "if lazy == 0 {",
                "let guarded = unsafe { guard_of(o, real) } != 0;",
                "frozen_below(umount_below(&t, real), guarded)",
            ],
        )
        .unwrap();
        let fz = &mg[mg
            .find("impl Tree for FrozenSubtree")
            .expect("FrozenSubtree")..];
        in_order(
            fz,
            &[
                "fn below(",
                "parent.is_null() || parent == m",
                "frozen_below_of(",
                "frozen_at(o, m, generation) != 0",
            ],
        )
        .unwrap();
        assert!(mg.contains("frozen_mount(FROZEN_MOUNTS.get(&InodeKey { dev, ino }), generation)"));
        in_order(
            body(&mg, "frozen_at"),
            &[
                "place_key(o, m, PLACE_ANY_GROUP)",
                "frozen_mount(FROZEN_MOUNTS.get(&InodeKey { dev, ino }), generation) as u64",
            ],
        )
        .unwrap();
        in_order(
            body(&mg, "tree_move_regroups"),
            &["return 1;", "regroup_shape("],
        )
        .unwrap();
        // every read that fails is a regroup (judged: fails closed)
        let regroups = body(&mg, "tree_move_regroups");
        assert!(!regroups.contains("return 0;"), "{regroups}");
        assert_eq!(regroups.matches("return 1;").count(), 3, "{regroups}");
        assert!(body(&mg, "tree_mount_detached").contains(
            "tree_detached(!parent.is_null() && parent == real, guard_of(o, real) != 0)"
        ));
    }
    // the review of #685 (F1): a change of propagation alone passes every
    // mark, before any walk (a fresh mount namespace's first call)
    in_order(
        body(&w, "tree_frz_mount"),
        &[
            "northnarrow_common::mount_guard::regroups(raw_arg(&ctx, 3))",
            "return 0;",
            "frozen_path(raw_arg(&ctx, 1))",
        ],
    )
    .unwrap();
    // a stack: the mount points beneath its top; signed as the freeze's
    in_order(
        body(&w, "frozen_path"),
        &[
            "frozen_now(dentry as u64, u64::from(FS_OP_FREEZE_MOUNT), 0, 0)",
            "while depth < MOUNT_STACK",
            "tree_mount_beneath(path, u64::from(depth))",
            "frozen_now(below, u64::from(FS_OP_FREEZE_MOUNT), 0, 0)",
        ],
    )
    .unwrap();
    // the review of #685 (F2): the census counts the census threads'
    // `stat`s by their region, reads each frozen file's own count of its
    // shared writable mappings (never at a guessed offset), never refuses;
    // the census's own file first, its count written as read (its
    // adversarial pass, B5)
    assert!(body(&w, "tree_census").contains("census(raw_arg(&ctx, 0))"));
    in_order(
        body(&w, "census"),
        &[
            "FROZEN_CENSUS.get_ptr_mut(0)",
            "bpf_get_current_pid_tgid() & 0xffff_ffff",
            "*words.add(CENSUS_CANARY as usize + 1)",
            "*words.add(CENSUS_CANARY_READ as usize) = canary_word(mapping_count(inode));",
            "census_counts(region, mode, uid, named)",
            "b[CENSUS_SEEN as usize] += 1;",
            "let Some(count) = mapping_count(inode) else {",
            "b[CENSUS_UNREAD as usize] += 1;",
            "if count as i32 <= 0 {",
            "b[CENSUS_HITS as usize] = n + 1;",
        ],
    )
    .unwrap();
    assert!(
        body(&w, "mapping_count")
            .contains("rt_armed(crate::btf_offsets::slot::INODE_I_MMAP_WRITABLE_OFFSET)")
    );
    let mg = code("agent-ebpf/src/mount_guard.rs");
    in_order(
        body(&mg, "tree_umount_reaches_members"),
        &[
            "if host == 0 {",
            "return 1;",
            "target_reach(&view, real).is_some()",
            "target_reach(&view, parent).is_some() as u64",
        ],
    )
    .unwrap();
    in_order(
        body(&mg, "tree_mount_beneath"),
        &[
            "while i < MAX_STACK",
            "d != root",
            "o.mnt_mountpoint as usize",
        ],
    )
    .unwrap();
    // the review of #685 (F9): a detached tree's read fails closed
    // (unread: attached, held); its re-check (N1): in no guarded namespace
    // (PID 1's `/` is its own parent too)
    in_order(
        body(&mg, "tree_mount_detached"),
        &[
            "let Some(o) = Offs::load() else {",
            "return 0;",
            "tree_detached(!parent.is_null() && parent == real, guard_of(o, real) != 0) as u64",
        ],
    )
    .unwrap();
    let names =
        fs::read_to_string(repo_root().join("deploy/lab/lib/our-lsm-programs.txt")).unwrap();
    assert!(names.lines().any(|l| l == "tree_frz_umount"));
    assert!(names.lines().any(|l| l == "tree_census"));
    assert!(names.lines().any(|l| l == "tree_mmap_addr"));
    let linux = code("crates/nn-linux/src/anti_tamper/window_tree.rs");
    assert!(linux.contains("(\"tree_frz_umount\", Kind::Lsm, \"sb_umount\")"));
    assert!(linux.contains("(\"tree_census\", Kind::Lsm, \"inode_getattr\")"));
    assert!(linux.contains("(\"tree_mmap_addr\", Kind::Lsm, \"mmap_addr\")"));
    // the census is taken on the host's reader, while the grant is pending
    // (after the pre-grant checks, before the lift), its slot emptied
    // whatever the pass answered
    let ti = code("crates/nn-linux/src/anti_tamper/trusted_installer.rs");
    in_order(
        &ti,
        &[
            "fn census(&self) -> Option<Arc<dyn super::census::CensusHost>> {\n        Some(Arc::new(super::census::HostCensus))",
        ],
    )
    .unwrap();
    // the other names marked before the grant is pending (its adversarial
    // pass, C1), the census while it is
    in_order(
        body(&ti, "arm_tree_locked"),
        &[
            "maps.mount_guard_host()",
            "Ok(0) => {",
            "reader.freeze_plan()",
            "maps.put_frozen_inode(key, [generation, reach])",
            "aliases_before(maps, reader, generation)",
            "Err(e) => return Err(withdrawn(maps, e)),",
            "maps.write_grant(pending)",
            "gate.while_pending(&mut hold)",
            "census_of(maps, &census)",
            "maps.write_grant(grant)",
        ],
    )
    .unwrap();
    in_order(
        body(&ti, "aliases_before"),
        &[
            "super::census::run(",
            "census_jobs(&host, &roots, deadline),",
            "None,",
            // lot 2.8g's fix round: with the file's own generation, read
            // again by its path (another object there: by number)
            "Ok(Some(l)) if l.key == *k => l.igen,",
            "maps.put_frozen_alias(*k, [generation, common::window_tree::mark_word(0, igen)])",
        ],
    )
    .unwrap();
    in_order(
        body(&ti, "census_of"),
        &[
            "census_pass(",
            "census_jobs(&census.host, &census.roots, deadline),",
            "!census.known.contains(k)",
            "gained another name while the window",
        ],
    )
    .unwrap();
    in_order(
        body(&ti, "census_pass"),
        &[
            "let canary = host.canary().map_err(Refusal::Other)?;",
            "let ran = super::census::run(",
            "canary.as_ref(),",
            "&mut |s| maps.write_census(s),",
            "let slot = maps.read_census();",
            "let emptied = maps.write_census([0; CENSUS_SLOT_WORDS]);",
            "let given = canary.is_some();",
            "super::census::judge([walked[0].files, walked[1].files], &slot, given)?;",
        ],
    )
    .unwrap();
    // the host's census: its own file always (its adversarial pass, B5);
    // a root unread refuses (B13); the canary judged before any count
    let cs = code("crates/nn-linux/src/anti_tamper/census.rs");
    // the lab of the review round: a census thread reads no file of its
    // own (its `stat` of `/proc/self/mountinfo` was counted, one more than
    // the walk): the mount points are read on the caller's thread
    assert!(body(&ti, "census_jobs").contains("let points = Arc::new(host.points());"));
    // nothing a census thread runs reads a file of its own (each `stat` it
    // makes is the kernel's count), and an entry is never read through a link
    let host_impl = &cs[cs.find("impl CensusHost for HostCensus {").expect("host")..];
    let free_walk = &cs[cs.find("pub(crate) fn walk(").expect("walk")..];
    for (what, b) in [
        ("HostCensus::walk", body(host_impl, "walk")),
        ("walk", body(free_walk, "walk")),
        ("visit", body(&cs, "visit")),
    ] {
        for read in [
            "mount_points(",
            "std::fs::",
            "File::open",
            "read_to_string",
            "canonicalize(",
            ".metadata(",
        ] {
            assert!(
                !b.contains(read),
                "{what} runs on a census thread and reads a file: {read}"
            );
        }
    }
    assert!(
        body(&cs, "visit").contains("statx_at(dir.as_raw_fd(), &name, libc::AT_SYMLINK_NOFOLLOW)")
    );
    in_order(
        &cs[cs.find("impl CensusHost for HostCensus {").expect("host")..],
        &[
            "walk(roots, region, skip, points, deadline, CENSUS_NAMES_MAX)",
            "fn points(&self) -> HashSet<PathBuf> {",
            "mount_points()",
            "Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),",
            "Err(e) => Err(format!(",
            "Canary::new().map(Some)",
            "impl CensusHost for NothingFrozen {",
        ],
    )
    .unwrap();
    in_order(
        body(&cs, "judge"),
        &[
            "if canary && read != canary_word(Some(CENSUS_CANARY_MAPS)) {",
            "if hits > 0 {",
        ],
    )
    .unwrap();
    // the device marks: one per device of a subtree's or a prefix's mark
    let ti = code("crates/nn-linux/src/anti_tamper/trusted_installer.rs");
    let plan = &ti[ti.find("pub fn freeze_plan(").expect("freeze_plan")..];
    in_order(
        plan,
        &[
            "f & (common::wire::FROZEN_SUBTREE | common::wire::FROZEN_CODE) != 0",
            "common::window_tree::device_mark_key(d)",
            "common::wire::FROZEN_DEVICE",
        ],
    )
    .unwrap();
}

/// The second re-check of #685 (R1): the agent reads the count of the
/// shared writable mappings whose second check the kernel could not record
/// once the grant's census has run and before the lift — the programs'
/// slot summed, the agent's answer read and written in its own slot — and
/// a count it cannot read refuses. `TreeMaps`' two methods have no
/// default: the pins' maps cannot miss them.
#[test]
fn the_grant_reads_the_lost_mappings_after_the_census_in_their_slots() {
    let t = code("crates/nn-linux/src/anti_tamper/trusted_installer.rs");
    in_order(
        body(&t, "arm_tree_locked"),
        &[
            // the fourth re-check of #685 (NEW-B): the devices written
            // before the grant is pending, one added counted (and refused
            // by this grant's own read below)
            "let devices = match reader.code_devices(&plan) {",
            "match maps.add_code_devices(&devices) {",
            "Ok(0) => {}",
            "maps.count_agent_lost(1, common::window_tree::LOST_BY_DEVICES)",
            "let pending = FsGrantV2 {",
            "maps.write_grant(pending)",
            "let pending_checks = checked.and_then(|n| census_of(maps, &census).map(|c| (n, c)));",
            "if let Some(why) = mmap_lost(maps) {",
            "let _ = maps.write_grant(FsGrantV2::default());",
            "return Err(withdrawn(maps, why));",
            "if let Err(e) = maps.write_grant(grant) {",
        ],
    )
    .unwrap();
    in_order(
        body(&t, "mmap_lost"),
        &[
            "match maps.mmap_lost() {",
            "Ok(v) => v,",
            "return Some(format!(",
            "if !common::window_tree::mmap_lost_refuses(lost.counted, lost.answered) {",
            "return None;",
            // the fourth re-check of #685 (NEW-A, b): the installer's words
            // first
            "\"{MMAP_LOST_REFUSAL_MARK} {} shared writable mapping(s)",
            "Some(match maps.answer_mmap_lost(&lost) {",
        ],
    )
    .unwrap();
    let pinned = &t[t
        .find("impl TreeMaps for PinnedTreeMaps")
        .expect("the pins' impl")..];
    let pinned = &pinned[..support::matching_brace(&pinned[pinned.find('{').unwrap()..])
        + pinned.find('{').unwrap()];
    for l in [
        "let sum = |slot| antitamper_bpf::per_cpu::sum(&m, slot).map_err(|e| e.to_string());",
        "antitamper_bpf::per_cpu::get(&m, slot)",
        "let counted = sum(MMAP_LOST_COUNT)?;",
        "answered: first(MMAP_LOST_ACK)?,",
        // the third re-check of #685: the causes counted, read with them;
        // its fourth (P3-1): each beside its count at the last answer
        "capped: sum(MMAP_LOST_CAP)?,",
        "capped_answered: first(MMAP_LOST_CAP_ACK)?,",
        "errs: sum(MMAP_LOST_ERR)?,",
        "errs_answered: first(MMAP_LOST_ERR_ACK)?,",
        "agent: first(MMAP_LOST_AGENT)?,",
        "agent_answered: first(MMAP_LOST_AGENT_ACK)?,",
        "agent_causes: first(MMAP_LOST_AGENT_CAUSES)?,",
        "(MMAP_LOST_ACK, read.counted),",
        "antitamper_bpf::per_cpu::set(&m, slot, v, 0).map_err(|e| e.to_string())?;",
    ] {
        assert!(
            pinned.lines().any(|x| x.trim() == l),
            "PinnedTreeMaps: no line `{l}`"
        );
    }
    // the fourth re-check of #685 (P3-1): the causes answered first, the
    // count last (an answer not written refuses the next grant too); the
    // agent's own count lowers the answer first, then names its causes
    in_order(
        pinned,
        &[
            "(MMAP_LOST_CAP_ACK, read.capped),",
            "(MMAP_LOST_AGENT_CAUSES, 0),",
            "(MMAP_LOST_ACK, read.counted),",
        ],
    )
    .unwrap();
    in_order(
        body(&t, "count_agent_lost"),
        &[
            "per_cpu::set(lost, MMAP_LOST_ACK, mmap_lost_lowered(answered, n), 0)",
            "per_cpu::set(lost, MMAP_LOST_AGENT, agent.wrapping_add(n), 0)",
            "per_cpu::set(lost, MMAP_LOST_AGENT_CAUSES, bits | causes, 0)",
        ],
    )
    .unwrap();
    let tr = &t[t.find("trait TreeMaps {").expect("the trait")..];
    let tr = &tr[..support::matching_brace(&tr[tr.find('{').unwrap()..]) + tr.find('{').unwrap()];
    for l in [
        "fn mmap_lost(&mut self) -> std::result::Result<MmapLost, String>;",
        "fn answer_mmap_lost(&mut self, read: &MmapLost) -> std::result::Result<(), String>;",
        "fn count_agent_lost(&mut self, n: u64, causes: u64) -> std::result::Result<(), String>;",
    ] {
        assert!(
            tr.lines().any(|x| x.trim() == l),
            "TreeMaps: `{l}` (no default)"
        );
    }
}

/// Lot 2.8c: the freeze leaves a kernel object's file system (pidfs, nsfs,
/// anonymous inodes, sockets, pipes, dma-bufs, aio rings, secret memory)
/// by its super block, right after `binfmt_misc`'s refusal and before any
/// class or walk — on a kernel that types a pidfs inode as a root-owned
/// 0700 regular file, every pidfd open by an outsider was refused and
/// signed High while a window was open. An outsider's handle-open of such
/// a file system's handle (a pidfd's, a namespace's) is no file's. And the
/// structural rule: every function of the eBPF crate that classes an
/// object as code asks for its file system first.
#[test]
fn a_kernel_object_fs_is_never_frozen_and_every_code_class_asks_it_first() {
    let w = code("agent-ebpf/src/window_tree.rs");
    for f in ["nn_tree_frozen", "nn_tree_frozen_write"] {
        in_order(
            body(&w, f),
            &[
                "outsider_in_window()",
                "magic0 == BINFMTFS_MAGIC",
                "return 1;",
                "if kernel_object_fs(magic0) {",
                "return 0;",
                "code_object(",
                "walk_request(generation, code)",
            ],
        )
        .unwrap_or_else(|e| panic!("{f}: {e}"));
    }
    // the review of #682 (F1): the early return is only as closed as its
    // inputs. A name about to be made (a negative dentry: `inode_create`,
    // `mknod`, `symlink`, `link`, a rename's target) has no inode, and a
    // super block that cannot be read has no magic: both read 0, which is
    // judged (`kernel_object_fs(0)` is false), never a kernel object's
    // magic that would let a frozen name or new code through unsigned
    in_order(
        body(&w, "nn_tree_frozen"),
        &[
            "let (mode0, uid0, magic0) = match inode0 {",
            "Some(i) => inode_class(i),",
            "None => (0, 0, 0),",
            "};",
            "magic0 == BINFMTFS_MAGIC",
            "if kernel_object_fs(magic0) {",
        ],
    )
    .unwrap_or_else(|e| panic!("nn_tree_frozen: the negative dentry's class: {e}"));
    in_order(
        body(&w, "nn_tree_handle_open"),
        &[
            "outsider_in_window()",
            "is_handle_open(nr)",
            "if kernel_object_fs(sb_magic(inode as *const u8)) {",
            "return 0;",
            "emit_attempt(FS_OP_WRITE, key)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "sb_magic"),
        &[
            "INODE_I_SB_OFFSET",
            "SUPER_BLOCK_S_MAGIC_OFFSET",
            "unwrap_or(0)",
            "None => 0,",
        ],
    )
    .unwrap_or_else(|e| panic!("sb_magic: an unread magic is 0: {e}"));
    assert!(body(&w, "inode_class").contains("sb_magic(inode)"));
    // the structural rule, over the whole eBPF crate: a function that
    // classes an object as code (`code_object(`) has asked for its file
    // system before (every `.rs` file below `agent-ebpf/src`, its
    // subdirectories included)
    let mut judges = 0;
    let mut files = Vec::new();
    support::rs_files(&repo_root().join("agent-ebpf/src"), &mut files);
    assert!(!files.is_empty(), "agent-ebpf/src has Rust files");
    for path in files {
        let c = strip_comments(&fs::read_to_string(&path).expect("readable"));
        for (at, _) in c.match_indices("fn ") {
            let rest = &c[at + 3..];
            let Some(name_len) = rest.find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            else {
                continue;
            };
            if name_len == 0 || !rest[name_len..].starts_with(['(', '<']) {
                continue;
            }
            let Some(open) = rest.find('{').map(|o| at + 3 + o) else {
                continue;
            };
            let b = &c[open..open + support::matching_brace(&c[open..])];
            if let Some(first) = b.find("code_object(") {
                judges += 1;
                assert!(
                    b[..first].contains("kernel_object_fs("),
                    "{}: fn {} classes an object as code before asking for its file system \
                     (window_tree::kernel_object_fs)",
                    path.display(),
                    &rest[..name_len]
                );
            }
        }
    }
    assert!(judges >= 2, "the freeze's two judges were found ({judges})");
}

/// Lot 2.8f (named): the inode flags are judged on every way the
/// kernel changes them — the chattr ioctls at `file_ioctl` and
/// `file_ioctl_compat`, unchanged (the same commands, the same decision),
/// and `file_setattr(2)` at `inode_file_setattr` (6.17+: by a path, no
/// open file, no ioctl), with the same decision and the same record
/// (`deny_if_protected`, `op=ioctl`) and a fail-open slot of its own.
#[test]
fn the_inode_flags_are_judged_on_every_kernel_path() {
    let ip = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&ip, "try_file_ioctl"),
        &[
            "if cmd != FS_IOC_SETFLAGS && cmd != FS_IOC32_SETFLAGS && cmd != FS_IOC_FSSETXATTR {",
            "return 0;",
            "if deny_if_protected(FS_OP_IOCTL, inode, hook) {",
            "return -EPERM;",
        ],
    )
    .unwrap_or_else(|e| panic!("the ioctl path: {e}"));
    assert!(body(&ip, "file_ioctl").contains("try_file_ioctl(&ctx, hook::FILE_IOCTL)"));
    assert!(
        body(&ip, "protected_ioctl_compat_deny")
            .contains("try_file_ioctl(&ctx, hook::FILE_IOCTL_COMPAT)")
    );
    assert!(ip.contains(
        "#[lsm(hook = \"inode_file_setattr\")]\npub fn protected_file_setattr_deny(ctx: LsmContext)"
    ));
    in_order(
        body(&ip, "protected_file_setattr_deny"),
        &[
            "inode_from_dentry(ctx.arg(0), hook::INODE_FILE_SETATTR)",
            "return 0;",
            "if deny_if_protected(FS_OP_IOCTL, inode, hook::INODE_FILE_SETATTR) {",
            "return -EPERM;",
        ],
    )
    .unwrap_or_else(|e| panic!("file_setattr(2): {e}"));
    assert_eq!(
        ip.matches("hook::INODE_FILE_SETATTR").count(),
        2,
        "its own fail-open slot, used by its program alone"
    );
}

/// Lot 2.8f (F4 of the review of #682, named): an outsider's
/// `open_by_handle_at` of a cgroup (a cgroup id is its handle: systemd's
/// `cg_cgroupid_open`) while a window per process tree is open is let
/// through by the handle rule — after the kernel-object check, before any
/// record — and a real file system's handle is still refused and signed.
/// Only the handle rule asks `cgroup_fs`: the freeze's two judges never do
/// (a cgroup2 object stays judged by its marks, the review of #682), nor
/// does any other function of the eBPF crate.
#[test]
fn a_cgroup_handle_is_let_through_by_the_handle_rule_only() {
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "nn_tree_handle_open"),
        &[
            "outsider_in_window()",
            "is_handle_open(nr)",
            "if kernel_object_fs(sb_magic(inode as *const u8)) {",
            "return 0;",
            "if northnarrow_common::window_tree::cgroup_fs(sb_magic(inode as *const u8)) {",
            "return 0;",
            "emit_attempt(FS_OP_WRITE, key)",
            "emit_attempt(FS_OP_READ, key)",
        ],
    )
    .unwrap();
    for f in ["nn_tree_frozen", "nn_tree_frozen_write"] {
        assert!(
            !body(&w, f).contains("cgroup_fs("),
            "{f}: the freeze never asks cgroup_fs"
        );
    }
    let mut asks = 0;
    let mut files = Vec::new();
    support::rs_files(&repo_root().join("agent-ebpf/src"), &mut files);
    assert!(!files.is_empty(), "agent-ebpf/src has Rust files");
    for path in files {
        let c = strip_comments(&fs::read_to_string(&path).expect("readable"));
        asks += c.matches("cgroup_fs(").count();
    }
    assert_eq!(asks, 1, "cgroup_fs is asked by nn_tree_handle_open alone");
}

/// Lot 2.3b (the single-use leases): a lease is consumed in the unlink hook
/// only, before its other refusals, for PID 1 only, in a directory of our
/// units' links and for one of their names; the slot is the window's,
/// unused, before its deadline, for that very link and the removal; it is
/// marked used and its use signed in the PID-1-lease class.
#[test]
fn a_lease_is_consumed_once_by_pid1_s_removal_of_our_link_only() {
    let ip = code("agent-ebpf/src/inode_protect.rs");
    // the typed arguments read before the raw ones (5.15's verifier refused
    // the typed load through the context pointer a raw read had moved)
    in_order(
        body(&ip, "try_inode_unlink"),
        &[
            "let parent: *const c_void = ctx.arg(0);",
            "let dentry: *const c_void = ctx.arg(1);",
            "raw_arg(ctx, 0), crate::window_tree::raw_arg(ctx, 1)",
            "nn_tree_lease(dir_s, dentry_s)",
            "return 0;",
            "deny_if_protected(FS_OP_UNLINK, parent",
        ],
    )
    .unwrap();
    let mut callers = 0;
    for (f, src) in ebpf_files() {
        callers += src.matches("nn_tree_lease(").count();
        if f != "inode_protect.rs" && f != "window_tree.rs" {
            assert!(!src.contains("nn_tree_lease("), "{f}");
        }
    }
    // its definition and its one call
    assert_eq!(callers, 2);
    let w = code("agent-ebpf/src/window_tree.rs");
    in_order(
        body(&w, "nn_tree_lease"),
        &[
            "if caller != 1",
            "tree_open(g, now, s)",
            "INODE_EXT.get(&key)",
            "lease_applies(caller, ext, &w)",
            "usable_for(g, key, hash, LEASE_REMOVE, now, s)",
            "(*l).used = 1;",
            "WINDOW_EVENT_LEASE_USED",
            "DENIAL_WINDOW_PID1_LEASE",
            "return 1;",
        ],
    )
    .unwrap();
}

/// Lot 2.3b (D2, D1): `window-run` starts its command with the sanitised
/// environment only (cleared, then the allowlist and the window's number)
/// and `/dev/null` as stdin unless `--interactive`; the tree grant's
/// handler arms the tree only, never the host-wide window nor PID 1's stop
/// grant; and a member's request is authenticated before it acts.
#[test]
fn window_run_sanitises_and_the_member_requests_are_authenticated_first() {
    let cli = code("crates/nn-admin/src/cli.rs");
    in_order(
        body(&cli, "run_window_run_cmd"),
        &[
            "tree_grant_reply(\"window-run\"",
            "window_run_env(",
            ".env_clear()",
            ".envs(env)",
            ".env(\"NN_WINDOW_GENERATION\"",
            "if !interactive",
            "Stdio::null()",
            // the fix round of #654 (decision 2): its own session, the
            // signals held, forwarded, the window renewed while it runs
            "sup.own_session(&mut cmd)",
            "cmd.spawn()",
            "child.try_wait()",
            "r.renew_generation = generation",
            "sup.wait_signal(",
            "sup.signal_group(child.id(), sig)",
        ],
    )
    .unwrap();
    in_order(
        body(&cli, "run_window_run_cmd"),
        &["sup.hold_signals();", "tree_grant_reply(\"window-run\""],
    )
    .unwrap();
    let host = code("agent/src/admin_host.rs");
    assert!(body(&host, "own_session").contains("libc::setsid()"));
    in_order(
        &host,
        &[
            "const HELD: [libc::c_int; 5] = [",
            "libc::SIGCHLD,",
            "libc::SIGTERM,",
            "libc::SIGINT,",
            "libc::SIGQUIT,",
            "libc::SIGHUP,",
        ],
    )
    .unwrap();
    assert!(body(&host, "own_session").contains("libc::SIG_UNBLOCK, &held"));
    let inst = code("agent/src/admin/handlers/installer.rs");
    let tg = body(&inst, "tree_grant");
    in_order(
        tg,
        &[
            "interactive_refusal(",
            "admit_line(",
            // the fix round of #654 (decision 7): a script root's script is
            // our packaged copy
            "(host.script_packaged)(",
            "ov.arm_tree(",
        ],
    )
    .unwrap();
    // the fix round of #654 (decisions 3 and 4): the package locks before
    // the freeze, the pre-grant check while the window is pending (inside
    // the arming), a configuration file an advisory only
    assert!(body(&inst, "before_freeze").contains("hold_package_locks(self.host.locks, &pids)"));
    in_order(
        body(&inst, "while_pending"),
        &[
            "(self.host.pregrant)(&mut holder)",
            "Kind::Hook if f.sha256 != [0; 32] && self.accepted_digests.contains(&f.sha256)",
            "Kind::Hook => refused.push(f)",
            "Kind::Config => self.advisory.push(f.clone())",
            "if !refused.is_empty()",
        ],
    )
    .unwrap();
    let ti0 = code("crates/nn-linux/src/anti_tamper/trusted_installer.rs");
    in_order(
        body(&ti0, "arm_tree_locked"),
        &[
            "gate.before_freeze(line)?",
            "maps.put_member(pid, member)",
            "pid1_env_retried(reader)",
            "first_grant_boot_ns: 0,",
            "maps.write_grant(pending)",
            "gate.while_pending(&mut hold)",
            "maps.write_grant(grant)",
        ],
    )
    .unwrap();
    for host_wide in [
        "arm_for(",
        "arm_by(",
        ".arm(",
        "write_kill_grant",
        "legacy_arming",
    ] {
        assert!(!tg.contains(host_wide), "the tree grant arms {host_wide}");
    }
    let win = code("agent/src/admin/handlers/window.rs");
    in_order(
        body(&win, "dispatch_window_control"),
        &[
            "ov.window_member(requester, peer, req.generation)",
            "ov.controlled_stop(",
            "write_marker(",
            ".fire()",
        ],
    )
    .unwrap();
    in_order(
        body(&win, "dispatch_window_lease"),
        &[
            "ov.window_member(requester, peer, req.generation)",
            "ov.arm_lease(",
        ],
    )
    .unwrap();
    // lot 2.4d (the review of #677, F1): the pending manifest is adopted
    // for a member of the window only
    in_order(
        body(&win, "dispatch_window_pending"),
        &[
            "ov.window_member(requester, peer, req.generation)",
            "adopt_pending_manifest(root, &req.sha256)",
            "ov.record_pending_manifest(",
        ],
    )
    .unwrap();
    let ti = code("crates/nn-linux/src/anti_tamper/trusted_installer.rs");
    in_order(
        body(&ti, "window_member_with"),
        &[
            "reader.pin(requester)",
            "reader.hop(requester)",
            "maps.member(requester)",
            "reader.guards(requester)",
            "reader.ns_initial(requester)",
            "pin.alive()",
        ],
    )
    .unwrap();
    // the admission pins each process before it reads it, and checks them after
    in_order(
        body(&ti, "walk_line"),
        &["pins.push((pid, reader.pin(pid)?))", "reader.hop(pid)?"],
    )
    .unwrap();
    assert!(body(&ti, "admit_line").contains("check_pins(&line, &pins)?"));
}

/// Lot 2.3b (scaffold+; an external audit's P1): `task_kill` refuses an
/// outsider's SIGCONT to a process the exec quarantine holds — looked up in
/// `EXECQ_STOPPED` by its tgid, compared on its group leader's start, the
/// agent's family let through — before the defender's observation, and
/// ("any resume") its SIGIO path's `F_SETSIG` SIGCONT and an outsider's
/// attach the same way; the admin socket joins the protected set at its bind
/// and at each rebind.
#[test]
fn a_held_process_is_resumed_by_the_agent_only_and_the_socket_is_protected() {
    let k = code("agent-ebpf/src/task_kill.rs");
    in_order(
        body(&k, "try_task_kill"),
        &[
            "execq_held_resume(target as *const u8, target_tgid, sig, caller_tgid)",
            "return -EPERM;",
            "observe_defender(target_tgid, sig);",
        ],
    )
    .unwrap();
    in_order(
        body(&k, "execq_held_resume"),
        &[
            "execq_held_of(target, tgid)",
            "execq_resume_refused(sig, Some(&held), start, is_exempt_pid(caller))",
        ],
    )
    .unwrap();
    in_order(
        body(&k, "execq_held_of"),
        &[
            "EXECQ_STOPPED.get(&tgid)?",
            "TASK_STRUCT_GROUP_LEADER_OFFSET",
            "TASK_STRUCT_START_TIME_OFFSET",
        ],
    )
    .unwrap();
    // "any resume": the SIGIO path's F_SETSIG SIGCONT, refused whoever raised
    // it, and a tracer's attach from anyone but the agent's family, each
    // before the hook's protected-target return
    in_order(
        body(&k, "execq_held_sigio"),
        &[
            "delivered != 18",
            "execq_held_of(task, tgid)",
            "execq_resume_refused(delivered, Some(&held), start, false)",
        ],
    )
    .unwrap();
    in_order(
        body(&k, "execq_held_attach"),
        &[
            "execq_held_of(target, tgid)",
            "execq_access_refused(attach, Some(&held), start, is_exempt_pid(caller))",
        ],
    )
    .unwrap();
    in_order(
        body(
            &code("agent-ebpf/src/sigio_guard.rs"),
            "try_file_send_sigiotask",
        ),
        &[
            "if crate::task_kill::execq_held_sigio(task as *const u8, tgid, sigio_signal(owner_sig)) {",
            "return -EPERM;",
            "is_protected_pid(tgid)",
        ],
    )
    .unwrap();
    in_order(
        body(
            &code("agent-ebpf/src/ptrace_check.rs"),
            "try_ptrace_access_check",
        ),
        &[
            "if crate::task_kill::execq_held_attach(",
            "mode & PTRACE_MODE_ATTACH != 0,",
            "return -EPERM;",
            "target_is_protected(target_tgid",
        ],
    )
    .unwrap();
    let t = code("agent/src/admin/transport.rs");
    assert_eq!(
        t.matches("protect(&socket_path);").count(),
        2,
        "at the bind and at each rebind"
    );
    let f = code("crates/nn-linux/src/anti_tamper/filesystem.rs");
    in_order(
        body(&f, "protect_admin_socket"),
        &[
            "if !admin_socket_protected_at(path) {",
            "release_runtime_inodes(&root, &[old])?;",
            "FS_PROTECT_MUTATE",
            "INODE_EXT_NO_RENAME",
        ],
    )
    .unwrap();
    // the privileged suites of #654: the key leaves the protected set before
    // the agent removes the socket (its shutdown's unlink, a crashed start's
    // socket at the bind), a socket's key only
    in_order(
        body(&t, "unlink_socket"),
        &[
            "release_admin_socket(None, path)",
            "socket_watch::clear(path)",
        ],
    )
    .unwrap();
    in_order(
        body(&t, "serve_with_marker_path"),
        &[
            "release_admin_socket(Some(root), &socket_path)",
            "socket_watch::bind_within(&socket_path",
            "protect(&socket_path);",
        ],
    )
    .unwrap();
    in_order(
        body(&f, "release_admin_socket"),
        &[
            "ADMIN_SOCKET.lock().take()",
            "is_socket(&m.file_type())",
            "release_runtime_inodes(&r, &keys)",
        ],
    )
    .unwrap();
    assert!(
        code("crates/nn-linux/src/anti_tamper/mount_guard.rs")
            .contains("\"/run/northnarrow\".to_string(),")
    );
}

/// Named test (lot 2.4b, the fix round of #662, F2): an upgrade's staged
/// successor is kept from what would change it after its digest check,
/// while its entry exists — a write-open and each write (`file_permission`:
/// a descriptor opened before too), a truncation or another mode or owner,
/// and a shared mapping of it, refused to every caller, before any family
/// or window exemption is read; its rename, removal and a new link to it to
/// every caller outside the trusted-installer window (the installer renames
/// it into place). The agent writes the entry FIRST (no role), then checks
/// for a shared mapping made before, then hashes through the same
/// descriptor, then gives the entry its role; it opens the staged file
/// without blocking.
#[test]
fn a_staged_successor_is_kept_from_every_write_after_its_check() {
    let ip = code("agent-ebpf/src/inode_protect.rs");
    let refuses = body(&ip, "successor_refuses");
    in_order(
        refuses,
        &[
            "if !crate::bpf_defense::successor_holds(key, inode as *const u8) {",
            "FS_OP_WRITE | FS_OP_SETATTR | FS_OP_IOCTL => true,",
            "FS_OP_RENAME | FS_OP_UNLINK | FS_OP_LINK => !override_active(),",
        ],
    )
    .unwrap();
    in_order(
        body(&ip, "protected_verdict"),
        &[
            "if successor_refuses(operation, &key, target) {\n            return Some((operation, key));\n        }",
            "let flags = match PROTECTED_INODES.get(&key) {",
            "if override_active() && !window_kept(&key) {",
            "crate::task_kill::is_exempt_pid(caller_tgid)",
        ],
    )
    .unwrap();
    assert!(body(&ip, "protected_link_deny").contains(
        "if let Some(old_inode) = inode_from_dentry(ctx.arg(0), hook::INODE_LINK) {\n            if deny_if_protected(FS_OP_LINK, old_inode, hook::INODE_LINK) {"
    ));
    assert!(
        body(&ip, "try_protected_write_deny")
            .contains("protected_verdict(FS_OP_WRITE, inode, hook::FILE_PERMISSION)")
    );
    let rm = code("agent-ebpf/src/role_maps.rs");
    in_order(
        body(&rm, "nn_shared_map_refused"),
        &[
            "if fmode & FMODE_WRITE == 0 {",
            "if crate::bpf_defense::successor_holds(&key, inode as *const u8) {\n            crate::inode_protect::emit_attempt(FS_OP_SHARED_MAP, key);\n            return 1;\n        }",
            "if crate::task_kill::is_exempt_pid(tgid) {",
        ],
    )
    .unwrap();
    let su = code("crates/nn-linux/src/anti_tamper/successor.rs");
    in_order(
        body(&su, "register_in"),
        &[
            "map.put(&o.successor.key, entry(o, 0))",
            "let by = shared(&o.successor.key);",
            "if let Err(why) = writers(&o.file) {",
            "digest_of(&mut o.file)",
            "held_to_manifest(what, &o.successor.path, &got, &o.want)",
            "map.put(&o.successor.key, entry(o, u32::from(o.successor.role)))",
        ],
    )
    .unwrap();
    assert!(body(&su, "open_staged").contains("libc::O_NONBLOCK"));
    assert!(
        body(&su, "stage_opened")
            .contains("&shared_mappings,\n            &no_other_writer,\n        )?")
    );
    let w = code("agent/src/admin/handlers/window.rs");
    assert!(w.contains("successor::stage_opened(ov.bpffs_root(), req.generation, out)"));
    // the tree's manifest, opened never blocking too (P3)
    assert!(
        body(&w, "installer_manifest")
            .contains("libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,")
    );
    assert!(
        !su.contains("pub fn stage("),
        "no registration outside that order"
    );
}

/// Named test (lot 2.4b, the fix round's lab: HPR and a refused stop ended
/// ROLLBACK INCOMPLETE, rc 4, on 6.8 and 5.14). The F2 refusals were keyed
/// by the inode's number alone: the rollback removed the staged successors
/// (a window member may), ext4 handed their numbers to its next copies, and
/// the old set refused the installer the write-open of `nn-admin` and
/// `northnarrow-scan` — for every caller, members included. Every F2
/// refusal now asks `successor_holds` (the entry, for the inode generation
/// it was named with: `SuccessorEntry::holds`); the map is read nowhere
/// else but the role's own test, which checks the generation too.
#[test]
fn the_successor_s_protection_ends_with_its_own_inode() {
    let bd = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&bd, "successor_holds"),
        &[
            "match SUCCESSOR_EXE_INODES.get(k).copied() {",
            "Some(e) => e.holds(inode_generation(inode)),",
            "None => false,",
        ],
    )
    .unwrap();
    assert!(
        body(&bd, "inode_generation")
            .contains("rt_armed(crate::btf_offsets::slot::INODE_I_GENERATION_OFFSET)?")
    );
    assert!(
        body(&bd, "exe_role").contains(
            "e.role_for(task_exe_generation(task), crate::window_tree::slot_generation())"
        )
    );
    // the map, read only there: never by number alone
    let dir = repo_root().join("agent-ebpf/src");
    let mut seen = Vec::new();
    for e in fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("rs") {
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let src = code(&format!("agent-ebpf/src/{name}"));
        for (i, _) in src.match_indices("SUCCESSOR_EXE_INODES.get(") {
            let f = src[..i].rfind("fn ").map(|j| &src[j..]).unwrap_or("");
            let f = f[3..].split('(').next().unwrap_or("").to_string();
            seen.push(format!("{name}:{f}"));
        }
    }
    seen.sort();
    assert_eq!(
        seen,
        ["bpf_defense.rs:exe_role", "bpf_defense.rs:successor_holds"],
        "SUCCESSOR_EXE_INODES read by number alone"
    );
    let ip = code("agent-ebpf/src/inode_protect.rs");
    assert!(body(&ip, "successor_refuses").contains("successor_holds(key, inode as *const u8)"));
    let rm = code("agent-ebpf/src/role_maps.rs");
    assert!(
        body(&rm, "nn_shared_map_refused").contains("successor_holds(&key, inode as *const u8)")
    );
}

/// Named test (lot 2.4b, fix round 2 of #662, N1 and N3): while a staged
/// successor is registered, the content-changing ioctls are refused in the
/// kernel — the ones naming the changed file inside their argument while
/// any successor exists (the argument is user memory: never judged by its
/// content), the others on the successor's own descriptor (`FS_OP_IOCTL`
/// among its refusals to every caller) — before the chattr family's
/// filter; and (fix round 3) a start with no pin root it can prove its own
/// is never refused for it, a set of the handover beside it made to admit
/// its watchdog. (Fix round 4 named it after what it asserts: the start is
/// NOT refused.)
#[test]
fn the_successor_s_content_ioctls_are_refused_and_an_unproven_root_never_refuses_the_start() {
    let ip = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&ip, "try_file_ioctl"),
        &[
            "let class = northnarrow_common::wire::content_ioctl(cmd);",
            "if class == northnarrow_common::wire::CONTENT_IOCTL_ANY_FILE {\n                crate::bpf_defense::successor_live()",
            "successor_refuses(FS_OP_IOCTL, &key, inode)",
            "emit_attempt(FS_OP_IOCTL, key);\n                return -EPERM;",
            "if cmd != FS_IOC_SETFLAGS && cmd != FS_IOC32_SETFLAGS && cmd != FS_IOC_FSSETXATTR {",
        ],
    )
    .unwrap();
    assert!(
        body(&ip, "successor_refuses")
            .contains("FS_OP_WRITE | FS_OP_SETATTR | FS_OP_IOCTL => true,")
    );
    let bd = code("agent-ebpf/src/bpf_defense.rs");
    assert!(body(&bd, "successor_live").contains("&SUCCESSOR_EXE_INODES as *const"));
    assert!(body(&bd, "successor_live").contains("visited > 0"));
    // fix round 3 of #662 (HGB, the coordinator's rule: an agent left
    // stopped is the worst outcome): an unproven root never refuses the
    // start — it never adopts the handover's set either (the take's own
    // test) — and a set of the handover attached beside this start's own is
    // made to admit the watchdog this set admits, once this set is attached
    let a = code("agent/src/boot/attach.rs");
    assert!(
        !body(&a, "load").contains("\"handover_root\""),
        "a refused start"
    );
    in_order(
        body(&a, "load"),
        &[
            "let (mut handover, leftover) = adopt_handover(refusals);",
            "northnarrow_agent::anti_tamper::prepare_pin_root()",
            "boot.done(BootStep::AntiTamper)?;",
            "if handover.is_some() || leftover.is_some() {",
            "handover::spawn_handover_family(",
        ],
    )
    .unwrap();
    assert!(body(&a, "adopt_handover").contains("ho::with_handover_set(&dir, |proof| {"));
    // the watchdog's side: its witness tried again while a set of the
    // handover is there (that set refuses its chain until the agent makes
    // it family), and only then
    let w = code("watchdog/src/main.rs");
    assert!(body(&w, "open_witness").contains("match open_noting_patient(cli, own_pid, note) {"));
    in_order(
        body(&w, "open_noting_patient"),
        &[
            "let mut last = open();",
            "antitamper_bpf::handover_dir(&cli.bpffs_root).is_some_and(|d| d.is_dir())",
            "if last.is_ok() || !handover {\n        return last;",
            "while last.is_err() && std::time::Instant::now() < until {",
            "last = open();",
        ],
    )
    .unwrap();
    // a refusal at the start is recorded at once outside a signed window;
    // inside one, each witness tick tries the witness again (off the
    // runtime's thread), and the first refusal there is recorded
    in_order(
        body(&w, "start_witness"),
        &[
            "let said = !(antitamper_bpf::window_open(&cli.bpffs_root).unwrap_or(false)\n        || northnarrow_watchdog::arm::tree_window(&cli.bpffs_root).is_ok_and(|w| w.open));",
            "(open_witness(cli, own_pid, note, said), said)",
        ],
    )
    .unwrap();
    in_order(
        body(&w, "run"),
        &[
            "let (mut witness, mut witness_said) = start_witness(&cli, own_pid, &baseline_note);",
            "SelectOutcome::WitnessTick => {",
            "reopen_witness(",
            "&mut witness_said,\n                )\n                .await;",
        ],
    )
    .unwrap();
    assert!(body(&w, "reopen_witness").contains(
        "tokio::task::spawn_blocking(move || open_witness(&cli, own_pid, &note, record))"
    ));
    // an autofs mount's root never opened (the open asks for the mount it
    // stands for): told by its type before the open
    let m = code("crates/nn-linux/src/mountinfo.rs");
    in_order(
        body(&m, "root_key"),
        &[
            "if is_fuse(&self.fstype) || self.fstype == \"autofs\" {\n            return None;",
            "open_crossing(",
        ],
    )
    .unwrap();
}

/// Named test (lot 2.4b, the fix round of #662, F3): the new agent never
/// reuses a pin root it did not get from its predecessor. The old agent
/// makes the next root itself before its stop — exclusively, registered in
/// its own set — and signs its device and inode, and the boot, in the
/// manifest; the start pins only into that directory (checked before any
/// adoption), sets any other aside and makes the name again; no state line
/// any root could write decides it any more; the installer gives the name
/// to the next root right after the move.
#[test]
fn the_successor_pins_only_into_the_root_its_predecessor_made() {
    let h = code("crates/nn-linux/src/anti_tamper/handover.rs");
    in_order(
        body(&h, "write_for_stop"),
        &[
            "pin_rings(root)?;",
            "let next_root = make_next_root(root)?;",
            "boot_id: boot_id()?,",
            "let text = m.signed_with(signer.as_ref())?;",
        ],
    )
    .unwrap();
    // lot 2.4e: the registration in the running set through the one helper
    // (the agent's directory, then the place of its successor's lock)
    let make = body(&h, "make_next_root");
    in_order(
        make,
        &[
            "protect_root_in(root, key)",
            "release_root_in(root, key)",
            "make_next_root_with(root, &protect, &release)",
        ],
    )
    .unwrap();
    in_order(
        body(&h, "protect_root_in"),
        &[
            "super::filesystem::register_runtime_inodes(",
            "super::filesystem::PROTECTED_DIR_FLAGS",
            ".map_err(|e| format!(\"{e:#}\"))?;",
            "super::mount_guard::successor_root(set, key, true)",
        ],
    )
    .unwrap();
    in_order(
        body(&h, "make_next_root_with"),
        &[
            "std::fs::remove_dir(&next)",
            "let key = make_proven_dir(&next, protect, release)",
        ],
    )
    .unwrap();
    // fix round 2 of #662 (N2, N3): made, protected, then proven empty on
    // its own descriptor
    let proven = body(&h, "make_proven_dir");
    in_order(
        proven,
        &[
            ".create(path)",
            "libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW",
            "protect(key)",
            "antitamper_bpf::kernel_roots::names_in(&dir, 8)",
            "if !names.is_empty() {",
            "release(key);",
        ],
    )
    .unwrap();
    assert!(!proven.contains("recursive(true)"), "created exclusively");
    in_order(
        body(&h, "take_with"),
        &[
            "if let Err(why) = this_boot(&manifest) {",
            "let root_taken = match the_next_root(root, &manifest) {",
            "Err(why) => match prove_root(root, proof) {",
            "match adopt(dir, &manifest.pins) {",
        ],
    )
    .unwrap();
    assert!(body(&h, "take_with").contains("prove_root(root, proof)"));
    assert!(body(&h, "prove_root").contains("take_back_root(root, proof)"));
    assert!(
        body(&h, "take_back_root").contains("make_proven_dir(root, proof.protect, proof.release)")
    );
    assert!(
        !h.contains("fn fresh_root("),
        "no one-time look at the root"
    );
    assert!(
        !body(&h, "take_with").contains("State::"),
        "no state line decides it"
    );
    assert!(body(&h, "the_next_root").contains("key != m.next_root"));
    let i = fs::read_to_string(repo_root().join("deploy/install.sh")).unwrap();
    let mv = &i[i.find("handover_move_root() {").unwrap()..];
    let mv = &mv[..mv.find("\n}\n").unwrap()];
    in_order(
        mv,
        &[
            "mv -T -- \"$BPFFS_ROOT\" \"$(handover_dir)\" || return 1",
            "handover_next_takes_name || return 1",
        ],
    )
    .unwrap();
    // the fix round's lab (HPR): the next root's rename, tried again with a
    // planted name set aside, never removed
    let nt = &i[i.find("handover_next_takes_name() {").unwrap()..];
    let nt = &nt[..nt.find("\n}\n").unwrap()];
    in_order(
        nt,
        &[
            "if mv -T -- \"$(handover_next_dir)\" \"$BPFFS_ROOT\" 2>/dev/null; then",
            "aside=\"${BPFFS_ROOT%/}-planted-",
            "mv -T -- \"$BPFFS_ROOT\" \"$aside\"",
        ],
    )
    .unwrap();
    assert!(!nt.contains("rm "), "a planted root is never removed");
}

/// Named test (lot 2.4b): the role of an executable is our binaries'
/// (`OWN_EXE_INODES`, frozen at the registration), then an upgrade's
/// staged successors' (`SUCCESSOR_EXE_INODES`) — in every place the hooks
/// ask it: the fresh-instance and own-binary tests, `task_kill`'s new
/// instance. The successors' map is never pinned (a restart loads it
/// empty) and never frozen (the agent writes it at a member's request).
/// The hardened design (items 3 and 4): a successor is the role's only for
/// the inode generation it was registered with, read from an armed offset
/// map (no compiled guess), and only while the window slot holds the
/// window it was named in; one per role.
#[test]
fn the_role_of_an_executable_is_ours_then_an_upgrades_successor() {
    let d = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&d, "exe_role"),
        &[
            // lot 2.4d: ours only for the inode generation registered
            "if let Some(e) = OWN_EXE_INODES.get(k) {\n            let r = e.role_for(task_exe_generation(task));\n            if r != 0 {\n                return r;\n            }\n        }",
            "let Some(e) = SUCCESSOR_EXE_INODES.get(k).copied() else {\n            return 0;\n        };",
            "e.role_for(task_exe_generation(task), crate::window_tree::slot_generation())",
        ],
    )
    .unwrap();
    in_order(
        body(&d, "task_exe_generation"),
        &[
            "off!(MM_STRUCT_EXE_FILE_OFFSET)",
            "off!(FILE_F_INODE_OFFSET)",
            "inode_generation(inode)",
        ],
    )
    .unwrap();
    // the fix round's lab (HPR): the generation's read shared with the F2
    // refusals' test (`successor_holds`)
    in_order(
        body(&d, "inode_generation"),
        &[
            "crate::btf_offsets::rt_armed(crate::btf_offsets::slot::INODE_I_GENERATION_OFFSET)?",
            "if inode.is_null() {",
            "bpf_probe_read_kernel::<u32>(inode.add(off) as *const u32).ok()",
        ],
    )
    .unwrap();
    let o = code("agent-ebpf/src/btf_offsets.rs");
    in_order(
        body(&o, "rt_armed"),
        &[
            "Some(v) if *v == BTF_OFFSETS_ABSENT => None,",
            "None => None,",
            "_ => None,",
        ],
    )
    .unwrap();
    // no compiled value of the offset exists to fall back on: `off!` and
    // `off_opt!` need a constant of the slot's name, and there is none
    let c = code("common/src/btf_offsets.rs");
    assert!(!c.contains("pub const INODE_I_GENERATION_OFFSET: usize"));
    assert!(c.contains("expected: INODE_I_GENERATION_EXPECTED,"));
    assert!(!d.contains("off!(INODE_I_GENERATION_OFFSET)"));
    assert!(!d.contains("off_opt!(INODE_I_GENERATION_OFFSET)"));
    assert_eq!(d.matches("slot::INODE_I_GENERATION_OFFSET").count(), 1);
    let w = code("agent-ebpf/src/window_tree.rs");
    assert!(body(&w, "slot_generation").contains("Some(g) => g.generation,"));
    assert!(d.contains(
        "pub static SUCCESSOR_EXE_INODES: HashMap<InodeKey, SuccessorEntry> = HashMap::with_max_entries(2, 0);"
    ));
    assert!(d.contains(
        "pub static OWN_EXE_INODES: HashMap<InodeKey, OwnExeEntry> = HashMap::with_max_entries(8, 0);"
    ));
    assert!(
        body(&d, "caller_role")
            .contains("Some(k) => exe_role(&k, unsafe { bpf_get_current_task() } as *const u8),")
    );
    assert!(body(&d, "task_runs_own_binary").contains("Some(k) => exe_role(&k, task) != 0,"));
    // no other lookup of the frozen map decides a role
    assert_eq!(d.matches("OWN_EXE_INODES.get(").count(), 1);
    let t = code("agent-ebpf/src/task_kill.rs");
    assert!(!t.contains("OWN_EXE_INODES.get("));
    let u = code("crates/nn-linux/src/anti_tamper/bpf_defense.rs");
    let frozen = &u[u
        .find("const FROZEN_AT_REGISTRATION")
        .expect("the frozen list")..];
    let frozen = &frozen[..frozen.find(';').unwrap()];
    assert!(!frozen.contains("SUCCESSOR_EXE_INODES"), "{frozen}");
}

/// The protected entries' clean-up at the inode's destruction: the kernel
/// reports (a ring with no room counts the loss and keeps the entry) and
/// writes neither map; the agent compares and removes under the lock every
/// registration of its process takes, and puts back a role's entry (the
/// watchdog's process registers it outside that lock). No wait for the
/// kernel anywhere. Every registration of an object on a disk, in any
/// product file, passes the generation of the object it read (`None` only
/// for bpffs pins, links, the runtime targets and kernfs cgroups), and the
/// entry and generation maps are named only where they always were.
#[test]
fn a_protected_entry_is_removed_by_its_one_writer() {
    let e = code("agent-ebpf/src/inode_protect.rs");
    in_order(
        body(&e, "protected_inode_free"),
        &[
            "PROTECTED_IGEN.get(&key)",
            "if !fs_protect_entry_dies(",
            "return 0;",
            "if PROTECTED_FREE_EVENTS\n            .output(&InodeFreed { key, generation, _pad: 0 }, 0)\n            .is_err()",
            "crate::drops::bump(northnarrow_common::ring_drops::ring_slot::PROTECTED_FREE);",
        ],
    )
    .unwrap();
    let fs = support::production(&code("crates/nn-linux/src/anti_tamper/filesystem.rs"));
    let w = body(&fs, "write_igen");
    in_order(
        w,
        &["map.insert(&k, &g, 0)", "igen_lost(key);", "map.remove(&k)"],
    )
    .unwrap();
    assert!(body(&fs, "igen_lost").contains("warn!("));
    in_order(
        body(&fs, "insert_inode"),
        &[
            "let _w = ENTRY_WRITES.lock();",
            "write_igen(",
            "map.insert(",
        ],
    )
    .unwrap();
    in_order(
        body(&fs, "register"),
        &[
            "let _w = ENTRY_WRITES.lock();",
            "Some(m) => write_igen(m, &key, igen),",
            "None if igen.is_some() => igen_lost(&key),",
            "self.map\n            .insert(",
        ],
    )
    .unwrap();
    in_order(
        body(&fs, "forget"),
        &[
            "let _w = ENTRY_WRITES.lock();",
            "if g.get(&k, 0).ok() != Some(freed.generation) {\n            return false;",
            "let _ = self.map.remove(&k);",
            "let _ = g.remove(&k);",
            "if roles.get(&k, 0).is_ok() {",
            "self.map.insert(&k, &antitamper_bpf::ROLE_ENTRY_FLAGS, 0)",
        ],
    )
    .unwrap();
    in_order(
        body(&fs, "clean_up_freed"),
        &[
            "take_map(\"PROTECTED_FREE_EVENTS\")",
            "entries.forget(f, &roles)",
        ],
    )
    .unwrap();
    assert!(
        body(&fs, "attach").contains(".and_then(|()| clean_up_freed(ebpf, pin_root))"),
        "the clean-up's thread with its program"
    );
    assert!(body(&fs, "take_protected_inodes_map").contains(".take_map(PROTECTED_IGEN_MAP)"));
    let a = code("antitamper-bpf/src/lib.rs");
    assert!(a.contains(
        "pub const ROLE_ENTRY_FLAGS: u8 = common::wire::FS_PROTECT_MUTATE | common::wire::FS_PROTECT_WRITE;"
    ));
    in_order(
        body(&a, "protect_for_role"),
        &[
            "let _ = g.remove(&PodInodeKey(key));",
            "open(cgroup_guard::PROTECTED_INODES_MAP_NAME)?\n        .insert(&PodInodeKey(key), &ROLE_ENTRY_FLAGS, 0)",
        ],
    )
    .unwrap();
    let m = code("crates/nn-linux/src/install_manifest.rs");
    in_order(
        body(&m, "adopt_pending"),
        &[
            "let igen = crate::anti_tamper::trusted_installer::generation_of(&copy);",
            "protect(key, igen.ok().flatten())?;",
        ],
    )
    .unwrap();
    for src in [&fs, &a] {
        assert!(!src.contains("quiesce") && !src.contains("membarrier"));
    }
    let product = support::product_code(&repo_root());
    for (rel, src) in product.iter().filter(|(r, _)| r.starts_with("agent-ebpf/")) {
        for w in ["PROTECTED_INODES.", "PROTECTED_IGEN."] {
            for op in ["insert(", "remove("] {
                assert!(
                    !src.contains(&format!("{w}{op}")),
                    "{rel}: the kernel writes {w}{op}"
                );
            }
        }
    }
    // the last top-level argument of the call whose `(` starts `s`
    let last_arg = |s: &str| -> String {
        let (mut depth, mut from) = (0, 1);
        for (i, c) in s.char_indices() {
            match c {
                '(' | '{' | '[' => depth += 1,
                ')' | '}' | ']' if depth == 1 => {
                    return s[from..i].trim().trim_end_matches(',').trim().to_string();
                }
                ')' | '}' | ']' => depth -= 1,
                ',' if depth == 1 && !s[i + 1..].trim_start().starts_with(')') => from = i + 1,
                _ => {}
            }
        }
        panic!("an unclosed call")
    };
    // the name of the function `src[..i]` ends in
    let fn_at = |src: &str, i: usize| -> String {
        let f = src[..i].rfind("fn ").unwrap();
        src[f + 3..][..src[f + 3..].find(['(', '<']).unwrap()].to_string()
    };
    let none_sites = [
        "register_bpffs_pins",
        "register_enablement_links",
        "register_cgroup_inode",
        "register_runtime_inodes",
    ];
    let mut sites = Vec::new();
    for (rel, src) in &product {
        if !["ProtectedInodesHandle", "InodeMap", "register_inode("]
            .iter()
            .any(|n| src.contains(n))
        {
            continue;
        }
        for call in ["register_inode(", ".register(", "::register("] {
            for (i, _) in src.match_indices(call) {
                if src[..i].ends_with("fn ") {
                    continue;
                }
                let name = fn_at(src, i);
                let arg = last_arg(&src[i + call.len() - 1..]);
                let before = &src[src[..i].rfind("fn ").unwrap()..i];
                let ok = match arg.as_str() {
                    "None" => none_sites.contains(&name.as_str()),
                    "igen" => {
                        before.contains("|k, igen|")
                            || before.contains("igen: Option<u32>,\n    ) -> anyhow::Result<()> {")
                            || before.rfind("let igen = ").is_some_and(|j| {
                                before[j..]
                                    .split(';')
                                    .next()
                                    .unwrap()
                                    .contains("generation_for(")
                            })
                    }
                    a => a.starts_with("generation_for("),
                };
                assert!(ok, "{rel}: {name} registers with {arg}");
                sites.push(name);
            }
        }
    }
    assert_eq!(sites.len(), 21, "a new registration point: {sites:?}");
    for n in none_sites {
        assert_eq!(sites.iter().filter(|s| *s == n).count(), 1, "{n}");
    }
    // where the entry and generation maps are named, however spelled (a
    // format string's `{NAME}` aside): no write past the registrations above
    let mut opened = Vec::new();
    for (rel, src) in &product {
        for needle in [
            "PROTECTED_INODES_MAP",
            "\"PROTECTED_INODES\"",
            "PROTECTED_IGEN_MAP",
            "\"PROTECTED_IGEN\"",
        ] {
            for (i, _) in src.match_indices(needle) {
                let end = i + src[i..]
                    .find(|c: char| !c.is_alphanumeric() && c != '_')
                    .unwrap_or(0);
                if src[..i].ends_with('{') && src[end..].starts_with('}') {
                    continue;
                }
                // a `const` or `use` line is an alias: listed as itself
                let line = src[src[..i].rfind('\n').map_or(0, |j| j + 1)..]
                    .split(['=', ';'])
                    .next();
                let item = line
                    .unwrap()
                    .trim()
                    .trim_start_matches("pub(crate) ")
                    .trim_start_matches("pub ");
                let at = if item.starts_with("const ") || item.starts_with("use ") {
                    item.to_string()
                } else {
                    fn_at(src, i)
                };
                opened.push(format!("{rel}: {at}"));
            }
        }
    }
    opened.sort();
    opened.dedup();
    assert_eq!(
        opened,
        [
            "antitamper-bpf/src/cgroup_guard.rs: const PROTECTED_INODES_MAP_NAME: &str",
            "antitamper-bpf/src/cgroup_guard.rs: protect_unit_cgroup",
            "antitamper-bpf/src/cgroup_guard.rs: release_keys",
            "antitamper-bpf/src/lib.rs: const PROTECTED_IGEN_MAP_NAME: &str",
            "antitamper-bpf/src/lib.rs: protect_for_role",
            "crates/nn-linux/src/anti_tamper/cgroup_guard.rs: preregister_own_cgroup",
            "crates/nn-linux/src/anti_tamper/filesystem.rs: const PROTECTED_IGEN_MAP: &str",
            "crates/nn-linux/src/anti_tamper/filesystem.rs: const PROTECTED_INODES_MAP: &str",
            "crates/nn-linux/src/anti_tamper/filesystem.rs: inode_flags",
            "crates/nn-linux/src/anti_tamper/filesystem.rs: insert_inode",
            "crates/nn-linux/src/anti_tamper/filesystem.rs: open",
            "crates/nn-linux/src/anti_tamper/filesystem.rs: prune_stale_inodes",
            "crates/nn-linux/src/anti_tamper/filesystem.rs: take_protected_inodes_map",
            "crates/nn-linux/src/boot/continuity.rs: previous_agent",
        ],
        "the entry or generation map named somewhere new"
    );
    let handle_inserts: Vec<String> = fs
        .match_indices("self.map.insert(")
        .chain(fs.match_indices("self.map\n            .insert("))
        .map(|(i, _)| fn_at(&fs, i))
        .collect();
    assert_eq!(handle_inserts.len(), 2, "{handle_inserts:?}");
    assert!(
        handle_inserts
            .iter()
            .all(|n| n == "register" || n == "forget"),
        "{handle_inserts:?}"
    );
}
