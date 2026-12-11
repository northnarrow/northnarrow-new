//! Lot 318 — the kernel halves of the external bug hunt's edition 1.4
//! (BUG37's residue, BUG101, BUG108 and N9): the parts no host test runs.
//! The eBPF programs run only in a kernel (the lab's rounds and the
//! privileged e2e show what they do); here the code is read, as
//! `self_defense.rs` and `cgroup_guard.rs` read theirs: each check a fix
//! rests on is there, in the order that makes it hold, and the fragile
//! pattern is gone from everywhere else.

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
        .unwrap_or_else(|| panic!("fn {name} not found"));
    let open = start + code[start..].find('{').expect("a body");
    let len = support::matching_brace(&code[open..]);
    &code[open..open + len]
}

/// The name of the function each match of `needle` in `code` is in.
fn callers(code: &str, needle: &str) -> Vec<String> {
    let mut out: Vec<String> = code
        .match_indices(needle)
        .map(|(at, _)| {
            let start = code[..at].rfind("fn ").unwrap_or(0);
            let end = code[start..].find('(').map_or(code.len(), |p| start + p);
            code[start..end].to_string()
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Lot 318 (the review of #545, F5): every use of the shared denial ring
/// in `code` (file `rel`): `the map` for its `#[map]` definition, else the
/// function it is in — whatever the method (`reserve`, `output`, a
/// reference taken to it): a writer that would bypass the budgets by
/// another call than `reserve` is caught too.
fn ring_users(rel: &str, code: &str) -> Vec<String> {
    let mut out: Vec<String> = code
        .match_indices("FS_PROTECT_EVENTS")
        .map(|(at, _)| {
            let line_start = code[..at].rfind('\n').map_or(0, |p| p + 1);
            if code[line_start..at].contains("static ") {
                return format!("{rel}: the map");
            }
            let start = code[..at].rfind("fn ").unwrap_or(0);
            let end = code[start..].find('(').map_or(code.len(), |p| start + p);
            format!("{rel}: {}", &code[start..end])
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Lot 318 (the review of #545, F5): the ring's users are found whatever
/// the call — a planted `output` writer and a reference passed on are
/// caught, as `reserve` is.
#[test]
fn a_planted_writer_of_the_denial_ring_is_caught_whatever_the_call() {
    let planted = "fn emit_denial_kind(operation: u8) {\n    let _ = crate::inode_protect::FS_PROTECT_EVENTS.output(&rec, 0);\n}\nfn sneaky() {\n    write_to(&FS_PROTECT_EVENTS);\n}\n";
    assert_eq!(
        ring_users("agent-ebpf/src/bpf_defense.rs", planted),
        [
            "agent-ebpf/src/bpf_defense.rs: fn emit_denial_kind",
            "agent-ebpf/src/bpf_defense.rs: fn sneaky",
        ]
    );
    let map =
        "#[map]\npub static FS_PROTECT_EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);\n";
    assert_eq!(
        ring_users("agent-ebpf/src/inode_protect.rs", map),
        ["agent-ebpf/src/inode_protect.rs: the map"]
    );
}

/// External bug hunt BUG37 (the residue lot 293 left, triage "parziale"):
/// every write of the shared denial ring goes behind a budget. The BPF
/// guard's refusals (`bpf_handle`, `bpf_map`, `bpf_link`, `bpf_prog_type`,
/// `bpf_prog_opt_out`, `sysctl_root_attach`) wrote the ring themselves: a
/// root loop of `BPF_MAP_GET_FD_BY_ID` on one of the agent's maps filled it
/// and the record of a refused `kill` was lost. Now the ring is reserved in
/// two places only — the unbudgeted writer, private to `inode_protect`
/// (called by the budgeted emitters only), and the sysctl record with its
/// own budget — and the BPF guard's writer is `emit_attempt`.
#[test]
fn every_write_of_the_denial_ring_is_behind_a_budget() {
    let root = repo_root();
    let mut files = Vec::new();
    support::rs_files(&root.join("agent-ebpf/src"), &mut files);
    let mut users = Vec::new();
    for f in &files {
        let c = strip_comments(&fs::read_to_string(f).unwrap());
        let rel = f.strip_prefix(&root).unwrap().display().to_string();
        users.extend(ring_users(&rel, &c));
    }
    users.sort();
    assert_eq!(
        users,
        [
            "agent-ebpf/src/inode_protect.rs: fn emit_denial",
            "agent-ebpf/src/inode_protect.rs: fn emit_sysctl_record",
            "agent-ebpf/src/inode_protect.rs: the map",
        ],
        "the denial ring used outside the map and the two budgeted writers"
    );
    let i = code("agent-ebpf/src/inode_protect.rs");
    // the unbudgeted writer is the module's own: the compiler keeps every
    // other module out of it
    assert!(
        i.contains("\nfn emit_denial(operation: u8, key: InodeKey) -> bool {"),
        "emit_denial is visible outside inode_protect"
    );
    // the BPF guard's refusals: behind the attempt budget
    let b = code("agent-ebpf/src/bpf_defense.rs");
    let k = body(&b, "emit_denial_kind");
    in_order(
        k,
        &[
            "crate::inode_protect::emit_attempt(",
            "operation,",
            "InodeKey {",
            "dev: kind as u64,",
            "ino: object_id as u64,",
        ],
    )
    .unwrap();
    assert!(!k.contains(".reserve"), "{k}");
    assert!(body(&b, "emit_denial").contains("emit_denial_kind(operation, 0, object_id)"));
    // and the attempt budget is the one lot 293 measured (no dedup by
    // caller, its own per-CPU counter, the self-test outside it)
    in_order(
        body(&i, "emit_attempt"),
        &[
            "if caller_is_self_test() {",
            "emit_denial(operation, key);",
            "return;",
            // lot 318 (the review of #545, F1): the non-decisive refusals
            // spend a budget of their own, before the decisive budget
            "if northnarrow_common::wire::is_minor_denial(operation) {",
            "if minor_budget() {",
            "emit_denial(operation, key);",
            "return;",
            "if attempt_budget() {",
            "emit_denial(operation, key);",
        ],
    )
    .unwrap();
    assert!(i.contains(
        "static MINOR_DENIAL_RATE: PerCpuArray<[u64; 2]> = PerCpuArray::with_max_entries(1, 0);"
    ));
    in_order(
        body(&i, "minor_budget"),
        &[
            "MINOR_DENIAL_RATE.get_ptr_mut(0)",
            "if (*rate)[1] >= MINOR_DENIAL_PER_SEC {",
            "ring_slot::MINOR_DENIAL_RATE",
            "return false;",
            "(*rate)[1] += 1;",
        ],
    )
    .unwrap();
    assert!(!body(&i, "minor_budget").contains("ATTEMPT_DENIAL_RATE"));
    assert!(!body(&i, "attempt_budget").contains("MINOR_DENIAL_RATE"));
    // the re-check of #545, R2: the rate-limited records (the task denials,
    // a write through a descriptor, a sysctl's refusal or opt-out) spend
    // the minor budget when not decisive, the task denials' when decisive
    in_order(
        body(&i, "limited_budget"),
        &[
            "if northnarrow_common::wire::is_minor_denial(operation) {",
            "return minor_budget();",
            "TASK_DENIAL_RATE.get_ptr_mut(0)",
            "if (*rate)[1] >= TASK_DENIAL_PER_SEC {",
            "ring_slot::TASK_DENIAL_RATE",
            "return false;",
        ],
    )
    .unwrap();
    for writer in ["emit_limited", "emit_sysctl_record"] {
        let w = body(&i, writer);
        assert!(
            w.contains("if !limited_budget(operation, now) {"),
            "{writer}: {w}"
        );
        assert!(
            !w.contains("TASK_DENIAL_RATE"),
            "{writer} spends a budget of its own"
        );
    }
    let w = code("common/src/wire/mod.rs");
    in_order(
        body(&w, "is_minor_denial"),
        &[
            "FS_OP_READ",
            "| FS_OP_BPF_HANDLE",
            "| FS_OP_BPF_PROG_TYPE",
            "| FS_OP_BPF_PROG_OPT_OUT",
            "| FS_OP_SYSCTL_ROOT_ATTACH",
            // the re-check, R1: the switches refused at the write-open
            "| FS_OP_KPROBES",
            "| FS_OP_LOCKDOWN",
            // R2: the task denials' budget, the decisive ones' alone
            "| FS_OP_SCHED",
            "| FS_OP_NICE",
            "| FS_OP_IOPRIO",
            "| FS_OP_SYSCTL",
            // lot 2.0: the SysRq trigger, refused at the write-open too, and
            // a window's write of it
            "| FS_OP_SYSRQ",
            "| FS_OP_SYSRQ_WINDOW",
            // lot 2.2: a cgroup BPF attach on our cgroups, the kernel-read
            // option's refusals
            "| FS_OP_BPF_CGROUP_ATTACH",
            "| FS_OP_KERNEL_READ",
            "| FS_OP_PERF_EVENT",
        ],
    )
    .unwrap();
    // their drops are no security loss (F7); a decisive drop is one at once
    let r = code("crates/nn-linux/src/sensors/ring_drops.rs");
    assert!(r.contains(
        "pub const DECISIVE_DENIAL_BUDGETS: [u32; 2] = [ring_slot::DENIAL_RATE, ring_slot::TASK_DENIAL_RATE];"
    ));
    let sec = &r[r.find("pub const SECURITY_RINGS").unwrap()..];
    let sec = &sec[..sec.find("];").unwrap()];
    assert!(!sec.contains("MINOR_DENIAL_RATE"), "{sec}");
}

/// `code` without its `use` statements (an import names a constant
/// without using it).
fn without_uses(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut rest = code;
    while let Some(at) = ["\nuse ", "\npub use ", "\npub(crate) use "]
        .iter()
        .filter_map(|u| rest.find(u))
        .min()
    {
        out.push_str(&rest[..at + 1]);
        rest = &rest[at + 1..];
        rest = &rest[rest.find(';').map_or(rest.len(), |p| p + 1)..];
    }
    out.push_str(rest);
    out
}

/// Lot 356 (pre-alpha F3-8): a trusted-installer window's held load was a
/// "minor" record: 50 refused uses of a held program on a CPU spent the
/// budget it shared with them, and the next window load's record there that
/// second was a count (`minor_denial_rate`) naming no program. The sole
/// traces (`wire::is_sole_trace`) spend no budget: in the kernel the held
/// load is written by `hold` alone, through the unbudgeted writer
/// `emit_sole_trace`, and a load whose record the ring cannot take is
/// refused (counted; the review of #565, F1: its id stays held). No other
/// function of the eBPF programs names a sole trace's operation, and no
/// other calls that writer.
#[test]
fn a_held_load_is_signed_through_no_budget_or_refused() {
    let root = repo_root();
    let mut files = Vec::new();
    support::rs_files(&root.join("agent-ebpf/src"), &mut files);
    let (mut named, mut writers) = (Vec::new(), Vec::new());
    for f in &files {
        let c = without_uses(&code(&f.strip_prefix(&root).unwrap().display().to_string()));
        let rel = f.strip_prefix(&root).unwrap().display().to_string();
        for op in [
            "FS_OP_BPF_HELD_LOAD",
            "FS_OP_KERNEL_TAINT",
            "FS_OP_SYSCTL_ROOT_PROG",
            "FS_OP_BPF_UNSEEN",
            "FS_OP_BPF_BASELINE",
            "FS_OP_CPU_CONFINED",
        ] {
            named.extend(
                callers(&c, op)
                    .into_iter()
                    .map(|f| format!("{rel}: {f} {op}")),
            );
        }
        writers.extend(
            callers(&c, "emit_sole_trace(")
                .into_iter()
                .map(|f| format!("{rel}: {f}")),
        );
    }
    named.sort();
    writers.sort();
    assert_eq!(
        named,
        ["agent-ebpf/src/bpf_defense.rs: fn hold FS_OP_BPF_HELD_LOAD"],
        "a sole trace's operation named outside `hold`"
    );
    assert_eq!(
        writers,
        [
            "agent-ebpf/src/bpf_defense.rs: fn hold",
            "agent-ebpf/src/inode_protect.rs: fn emit_sole_trace",
        ],
        "the unbudgeted writer called outside `hold`"
    );
    let b = code("agent-ebpf/src/bpf_defense.rs");
    in_order(
        body(&b, "hold"),
        &[
            "if PROG_CONTENT_HELD.insert(&id, &verdict, 0).is_err() {",
            "emit_held(FS_OP_BPF_HELD_USE, BPF_HELD_FULL, verdict, id);",
            "return false;",
            "let signed = crate::inode_protect::emit_sole_trace(",
            "FS_OP_BPF_HELD_LOAD,",
            "dev: bpf_held_dev(0, verdict),",
            "ino: id as u64,",
            "if !signed {",
            "crate::drops::bump(northnarrow_common::ring_drops::ring_slot::HELD_LOAD_UNSIGNED);",
            "return false;",
            "true",
        ],
    )
    .unwrap();
    // the refused uses keep the minor budget (a caller repeats them at will)
    in_order(
        body(&b, "emit_held"),
        &["crate::inode_protect::emit_attempt(", "operation,"],
    )
    .unwrap();
    let i = code("agent-ebpf/src/inode_protect.rs");
    let w = body(&i, "emit_sole_trace");
    assert!(w.contains("emit_denial(operation, key)"), "{w}");
    for budget in ["budget", "RATE", "caller_is_self_test", "SEEN"] {
        assert!(!w.contains(budget), "emit_sole_trace spends {budget}: {w}");
    }
    assert!(i.contains("pub(crate) fn emit_sole_trace(operation: u8, key: InodeKey) -> bool {"));
    // the wire: the sole traces are not minor
    let wire = code("common/src/wire/mod.rs");
    let minor = body(&wire, "is_minor_denial");
    let sole = body(&wire, "is_sole_trace");
    for op in [
        "FS_OP_BPF_HELD_LOAD",
        "FS_OP_KERNEL_TAINT",
        "FS_OP_SYSCTL_ROOT_PROG",
        "FS_OP_BPF_UNSEEN",
        "FS_OP_BPF_BASELINE",
        "FS_OP_CPU_CONFINED",
    ] {
        assert!(!minor.contains(op), "{op} still minor:\n{minor}");
        assert!(sole.contains(op), "{op} not a sole trace:\n{sole}");
    }
}

/// The review of #565 (F1): a window's held load whose record the ring had
/// no room for was refused AND its id removed from the held set. The kernel
/// gives a program its id before the `bpf_prog` hook runs, so a handle taken
/// by id in between kept the refused program alive, un-held: after the
/// window its runs and attaches were let through, and no `BPF_HELD_OUTLIVED`
/// named it (the round walks the held ids only). Now the id stays held: no
/// eBPF program removes a held id — the kernel-state round alone releases
/// the ids no longer loaded (`stale_held`).
#[test]
fn a_held_load_refused_for_want_of_room_keeps_its_id_held() {
    let root = repo_root();
    let mut files = Vec::new();
    support::rs_files(&root.join("agent-ebpf/src"), &mut files);
    let mut removers = Vec::new();
    for f in &files {
        let rel = f.strip_prefix(&root).unwrap().display().to_string();
        let c = code(&rel);
        for needle in ["PROG_CONTENT_HELD.remove", "PROG_CONTENT_HELD .remove"] {
            removers.extend(
                callers(&c, needle)
                    .into_iter()
                    .map(|f| format!("{rel}: {f}")),
            );
        }
    }
    assert!(
        removers.is_empty(),
        "an eBPF program removes a held id: {removers:?}"
    );
    let b = code("agent-ebpf/src/bpf_defense.rs");
    let h = body(&b, "hold");
    let refused = &h[h
        .find("if !signed {")
        .expect("the record not written: refused")..];
    let open = refused.find('{').unwrap();
    let refused = &refused[..open + support::matching_brace(&refused[open..])];
    in_order(
        refused,
        &[
            "crate::drops::bump(northnarrow_common::ring_drops::ring_slot::HELD_LOAD_UNSIGNED);",
            "return false;",
        ],
    )
    .unwrap();
    assert!(!refused.contains("PROG_CONTENT_HELD"), "{refused}");
    // the userland round still releases what is no longer loaded
    let x = code("crates/nn-linux/src/bpf_crossview.rs");
    in_order(
        body(&x, "round"),
        &[
            "let gone = stale_held(&ids, &en.progs);",
            "self.parts.release_held(&gone);",
        ],
    )
    .unwrap();
}

/// The review of #565 (F2): the kernel-state round sends its findings
/// only through its quota — the findings held back counted for `nn-admin
/// status`, marked `suppressed` for the cross-view's status file, which is
/// written after the quota — and the cross-view no longer writes the status
/// itself nor logs each finding before the quota. Its re-check (R2): the
/// quota is the one across rounds (what it held back carried into the
/// next), a carried finding is counted once, and the ones it names are no
/// longer `suppressed`; (R1) the cross-view marks a held program's findings
/// before the quota.
#[test]
fn the_kernel_state_round_signs_through_its_quota() {
    let k = code("crates/nn-linux/src/kernel_state.rs");
    let spawn = body(&k, "spawn");
    in_order(
        spawn,
        &[
            "let mut quota = Quota::default();",
            "loop {",
            "let w = quota.apply(found, ROUND_QUOTA);",
            "log_round(&w.signed, &w.held);",
            "count_held_back(&w.held[w.again..]);",
            "c.quota_round(objects(&w.signed), objects(&w.held));",
            "c.write_status();",
            "for f in w.signed {",
            "tx.send(event_of(&f, monotonic_ns()))",
        ],
    )
    .unwrap();
    assert_eq!(spawn.matches("tx.send(").count(), 1, "{spawn}");
    assert_eq!(spawn.matches("within_quota(").count(), 0, "{spawn}");
    let x = code("crates/nn-linux/src/bpf_crossview.rs");
    in_order(
        body(&x, "round"),
        &[
            "found.extend(outlived(",
            "mark_held(&mut found, &held);",
            "self.watch.last = Some(foreign);",
            "Ok(found)",
        ],
    )
    .unwrap();
    let cr = body(&k, "crossview_round");
    assert!(!cr.contains("warn!(finding"), "{cr}");
    let round = body(&x, "round");
    assert!(!round.contains("render_status"), "{round}");
    assert!(
        round.contains("self.watch.last = Some(foreign);"),
        "{round}"
    );
    // the status reply carries the counts
    let st = code("agent/src/admin/handlers/status.rs");
    assert!(
        st.contains("kernel_state_held_back: Some(nn_linux::kernel_state::held_back_counts()),")
    );
}

/// The names a `use` statement of `code` renames (`as`) that the ratchets
/// look for by name: an `FS_OP_*` constant, the denial ring, a writer of it
/// (the mini-hunt of #565, F3: an alias of `emit_sole_trace` or of the
/// ring hid a writer from the checks the same way).
fn renamed_ops(code: &str) -> Vec<String> {
    const WATCHED: [&str; 8] = [
        "FS_PROTECT_EVENTS",
        "emit_sole_trace",
        "emit_denial",
        "emit_denial_kind",
        "emit_attempt",
        "emit_limited",
        "emit_task_denial",
        "emit_held",
    ];
    let mut out = Vec::new();
    for (at, _) in code.match_indices("use ") {
        let line_start = code[..at].rfind('\n').map_or(0, |p| p + 1);
        let lead = code[line_start..at].trim();
        if !(lead.is_empty() || lead == "pub" || lead.starts_with("pub(")) {
            continue;
        }
        let end = code[at..].find(';').map_or(code.len(), |p| at + p);
        let flat = code[at..end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for (i, _) in flat.match_indices(" as ") {
            let name = flat[..i]
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            if name.starts_with("FS_OP_") || WATCHED.contains(&name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// The top-level arguments of the call whose `(` is at `open` in `code`.
fn call_args(code: &str, open: usize) -> Vec<String> {
    let (mut depth, mut args, mut cur) = (0i32, Vec::new(), String::new());
    for c in code[open + 1..].chars() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => break,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                args.push(cur.trim().to_string());
                cur.clear();
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        args.push(cur.trim().to_string());
    }
    args
}

/// The parameter names of `fn name` in `code`, if it defines one.
fn params(code: &str, name: &str) -> Option<Vec<String>> {
    let at = code.find(&format!("fn {name}("))?;
    let open = at + 3 + name.len();
    Some(
        call_args(code, open)
            .iter()
            .map(|p| p.split(':').next().unwrap_or("").trim().to_string())
            .collect(),
    )
}

/// Each call of `callee` in `code` (not its definition, not a method of
/// another type): the function it is in and its arguments.
fn calls(code: &str, callee: &str) -> Vec<(String, Vec<String>)> {
    let needle = format!("{callee}(");
    code.match_indices(&needle)
        .filter(|(at, _)| {
            let before = &code[..*at];
            !before.ends_with("fn ")
                && !before.ends_with('.')
                && !before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
        .map(|(at, _)| {
            let start = code[..at].rfind("fn ").unwrap_or(0);
            let name_end = code[start..]
                .find(['(', '<'])
                .map_or(code.len(), |p| start + p);
            (
                code[start + 3..name_end].trim().to_string(),
                call_args(code, at + needle.len() - 1),
            )
        })
        .collect()
}

/// The review of #565 (F3, its probe): the ratchet above was blind to an
/// alias — `use northnarrow_common::wire::FS_OP_BPF_HELD_LOAD as HELD_OP;`
/// then `emit_held(HELD_OP, …)` wrote a held load through the minor budget
/// again (`without_uses` strips the renaming `use`; a bare `46` passed too).
/// Now no `use` of the eBPF programs renames an `FS_OP_*` constant, no
/// constant of theirs is one, and the operation every budgeted writer is
/// called with is a named `FS_OP_*` that is not a sole trace, a local that
/// is no literal, or a parameter of the calling function — whose own
/// callers are then held to the same rule at that parameter (to the
/// fixpoint).
#[test]
fn no_alias_or_literal_carries_a_sole_trace_into_a_budget() {
    const SOLE: [&str; 7] = [
        "FS_OP_BPF_HELD_LOAD",
        "FS_OP_KERNEL_TAINT",
        "FS_OP_SYSCTL_ROOT_PROG",
        "FS_OP_BPF_UNSEEN",
        "FS_OP_BPF_BASELINE",
        "FS_OP_CPU_CONFINED",
        "FS_OP_SOLE_TRACE_SUMMARY",
    ];
    let root = repo_root();
    let mut files = Vec::new();
    support::rs_files(&root.join("agent-ebpf/src"), &mut files);
    let sources: Vec<(String, String)> = files
        .iter()
        .map(|f| {
            let rel = f.strip_prefix(&root).unwrap().display().to_string();
            let c = code(&rel);
            (rel, c)
        })
        .collect();
    let mut bad = Vec::new();
    for (rel, c) in &sources {
        for name in renamed_ops(c) {
            bad.push(format!("{rel}: `use … {name} as …`"));
        }
        // a constant of the eBPF programs that is an operation code
        for (at, _) in c.match_indices("= FS_OP_") {
            let line_start = c[..at].rfind('\n').map_or(0, |p| p + 1);
            let line = c[line_start..at].trim_start();
            if line.starts_with("const ") || line.starts_with("static ") || line.contains(" const ")
            {
                bad.push(format!(
                    "{rel}: {}",
                    c[line_start..].lines().next().unwrap_or("")
                ));
            }
        }
    }
    // the budgeted writers (the file defining each, its name, the index of
    // its operation), and every function passing a parameter to one there
    let ip = "agent-ebpf/src/inode_protect.rs".to_string();
    let bd = "agent-ebpf/src/bpf_defense.rs".to_string();
    let mut writers: Vec<(String, String, usize)> = vec![
        (ip.clone(), "emit_attempt".into(), 0),
        (ip.clone(), "emit_limited".into(), 0),
        (ip.clone(), "emit_task_denial".into(), 0),
        (ip.clone(), "emit_denial".into(), 0),
        (bd.clone(), "emit_held".into(), 0),
        (bd.clone(), "emit_denial_kind".into(), 0),
        (bd.clone(), "emit_denial".into(), 0),
    ];
    let mut i = 0;
    while i < writers.len() {
        let (def, w, idx) = writers[i].clone();
        for (rel, c) in &sources {
            // a file with a function of that name of its own calls its own
            if *rel != def && params(c, &w).is_some() {
                continue;
            }
            for (caller, args) in calls(c, &w) {
                let arg = args.get(idx).cloned().unwrap_or_default();
                let last = arg.rsplit("::").next().unwrap_or("");
                if last.starts_with("FS_OP_")
                    && last
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                {
                    if SOLE.contains(&last) {
                        bad.push(format!("{rel}: {caller} → {w}({arg}): a sole trace"));
                    }
                    continue;
                }
                if arg.is_empty() || !arg.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                    bad.push(format!(
                        "{rel}: {caller} → {w}({arg}): not a named operation"
                    ));
                    continue;
                }
                match params(c, &caller).and_then(|p| p.iter().position(|p| *p == arg)) {
                    // a parameter passed through: its callers are checked
                    // (the unbudgeted writer is the test above's)
                    Some(j) if caller != "emit_sole_trace" => {
                        let key = (rel.clone(), caller.clone(), j);
                        if !writers.contains(&key) {
                            writers.push(key);
                        }
                    }
                    Some(_) => {}
                    // a local: never a literal
                    None => {
                        let body = body(c, &caller);
                        for bind in [format!("let {arg} = "), format!("let {arg}: u8 = ")] {
                            if let Some(p) = body.find(&bind) {
                                let rhs = body[p + bind.len()..].trim_start();
                                if rhs.starts_with(|c: char| c.is_ascii_digit()) {
                                    bad.push(format!(
                                        "{rel}: {caller} → {w}({arg}): a literal operation"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(
        writers.len() > 7,
        "no pass-through writer found: {writers:?}"
    );
    // the probe of #565, and a bare number, as text: caught
    let probe = "use northnarrow_common::wire::FS_OP_BPF_HELD_LOAD as HELD_OP;\nfn f() {}\n";
    assert_eq!(renamed_ops(probe), ["FS_OP_BPF_HELD_LOAD"]);
    let probe = "    use northnarrow_common::wire::{\n    FS_OP_A, FS_OP_BPF_UNSEEN\n as U};\n";
    assert_eq!(renamed_ops(probe), ["FS_OP_BPF_UNSEEN"]);
    let probe = "use crate::inode_protect::{emit_sole_trace as w, FS_PROTECT_EVENTS as R};\n";
    assert_eq!(renamed_ops(probe), ["emit_sole_trace", "FS_PROTECT_EVENTS"]);
    assert!(renamed_ops("use northnarrow_common::fail_open::hook as fail_open_hook;\n").is_empty());
    let probe = "fn nn_held_use(fd: u64, how: u64) -> u64 {\n    emit_held(HELD_OP, how as u32, verdict, id);\n    emit_held(46, 0, 0, id);\n}\n";
    let got = calls(probe, "emit_held");
    assert_eq!(got.len(), 2);
    assert_eq!(
        (got[0].0.as_str(), got[0].1[0].as_str()),
        ("nn_held_use", "HELD_OP")
    );
    assert_eq!(got[1].1[0], "46");
    assert_eq!(
        params(
            "unsafe fn refuse(task: *const c_void, op: u8, d: u64) -> bool {}",
            "refuse"
        ),
        Some(vec!["task".to_string(), "op".to_string(), "d".to_string()])
    );
}

/// External bug hunt BUG101 (the kernel half; the record's is lot 315's):
/// the environment's deny does not depend on the target's set-id bits. It
/// was skipped for every set-id target ("the kernel sets AT_SECURE"): root
/// running a set-uid-root file (`su`) keeps its credentials and the loader
/// honours `LD_PRELOAD`, and so do a set-id file under `no_new_privs`, on a
/// `nosuid` mount, a set-id `#!` script and an owner a user namespace does
/// not map. The bits still decide what `GLIBC_TUNABLES` is reported at.
#[test]
fn a_set_id_target_does_not_escape_the_environment_deny() {
    let e = code("agent-ebpf/src/execpol.rs");
    // the re-check of #547 (G6): the environment's own program
    let p = body(&e, "try_exec_env_lsm");
    in_order(
        p,
        &[
            "let setid = mode_bits & 0o6000 != 0;",
            "let root = tv & tier_sig::ROOT != 0;",
            "let env_deny_rule = conf(conf_slot::ENV_DENY) & tb != 0",
            "|| (root && conf(conf_slot::ENV_DENY_ROOT) & tb != 0);",
            // lot 325 (R2; the review of #547, F1): the bits make an
            // environment the first pass cannot clear fail closed —
            // stricter, never an exemption
            "let unfinished = ef & env_flags::FIRST_PASS_FAIL_CLOSED != 0 && (env_deny_rule || setid);",
            "if (ef & env_flags::DENYABLE != 0 && env_deny_rule) || unfinished {",
            "env_act |= action::DENY;",
            "|| (setid && ef & env_flags::GLIBC_TUNABLES != 0);",
        ],
    )
    .unwrap();
    // the bits are read for the tunables' report and (lot 325) to refuse an
    // environment the scan could not finish, nothing else
    assert_eq!(
        p.matches("setid").count(),
        3,
        "the set-id bits decide something besides GLIBC_TUNABLES' report and lot 325's \
         fail-closed:\n{p}"
    );
    assert!(!p.contains("!setid"), "{p}");
    // the operator's document says so
    let d = fs::read_to_string(repo_root().join("docs/design/EXEC_POLICY.md")).unwrap();
    let flat = d.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !flat.contains("| the same at a **set-id target** | never denied |"),
        "EXEC_POLICY.md still says a set-id target is never denied"
    );
    for needle in [
        "a set-id target is denied as any other",
        "`setpriv --no-new-privs`",
    ] {
        assert!(flat.contains(needle), "EXEC_POLICY.md: missing {needle:?}");
    }
}

/// External bug hunt BUG108 (the kernel half; the published roots are lot
/// 311b's): a guarded mount is found by the identity of an ancestor — the
/// root of the mount at the guarded point — not by where the dentry walk
/// ends. On Fedora's and openSUSE's layout (`/home` a btrfs subvolume) the
/// walk ends on the top-level subvolume, and for a directory bound at
/// `/home` on its filesystem's root; neither is a key the agent publishes,
/// and the home had no class. The search reads each level's device as
/// `stat()` does (a btrfs subvolume's own) and runs whatever the walk
/// found. The re-check of #545 (R3): it stops at the task's own root — it
/// ignored it, and a container whose root is a directory in a home (an
/// unprivileged LXC container's `rootfs`, rootless podman's vfs or btrfs
/// storage) took that home's class above its root: every program of its
/// image, owned by its root (a host subuid), was `other_home`.
#[test]
fn a_guarded_mount_is_found_by_an_ancestor_s_identity() {
    let q = code("agent-ebpf/src/execq.rs");
    let c = body(&q, "classify");
    // after the names of the task's view, outside their branch
    in_order(
        c,
        &[
            "if flags & exe_flags::UNRESOLVED != 0 {",
            "} else if flags & exe_flags::TASK_ROOT != 0 {",
            "let g = nn_guarded_root(dentry as u64, task_root as u64);",
            "if g & GUARDED_ROOT_FOUND != 0 {",
            // a guarded point's own identity gives its path class only
            "if v & root_kind::GUARDED != 0 {",
            "c |= class::GUARDED_MOUNT;",
            "if v & root_kind::HOME != 0 {",
            "c |= class::HOME;",
            "if c & class::HOME != 0 {",
        ],
    )
    .unwrap();
    // the walk's end alone no longer decides
    assert!(!c.contains("root_dev"), "{c}");
    assert!(!c.contains("root_ino"), "{c}");
    // the map is read in `classify` only for a FUSE mount's device key
    assert_eq!(c.matches("EXECQ_ROOTS").count(), 1, "{c}");
    assert!(
        c.contains("if let Some(v) = EXECQ_ROOTS.get(&key) {"),
        "{c}"
    );
    assert!(q.contains(
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn nn_guarded_root(dentry: u64, task_root: u64) -> u64 {"
    ));
    assert!(c.contains(
        "let task_root =\n            crate::exec_lsm::task_root_of(aya_ebpf::helpers::bpf_get_current_task() as *const u8);"
    ));
    let g = body(&q, "guarded_root");
    in_order(
        g,
        &[
            "let sb = peek_u64(file_inode.add(off!(INODE_I_SB_OFFSET))) as *const u8;",
            "let devs = crate::inode_dev::SbDev::of(sb,",
            "let mut d = peek_u64(dentry.add(o_parent)) as *const u8;",
            "for _ in 0..EXE_WALK_DEPTH {",
            // R3: not past the task's root
            "if d.is_null() || d == task_root {",
            "break;",
            "dev: u64::from(devs.dev(inode)),",
            "ino: peek_u64(inode.add(o_ino)),",
            "if let Some(v) = EXECQ_ROOTS.get(&key) {",
            "return GUARDED_ROOT_FOUND | u64::from(*v);",
            "if up == d {",
            "break;",
            "d = up;",
        ],
    )
    .unwrap();
    // the task's root is the walk's and the search's one reading
    let l = code("agent-ebpf/src/exec_lsm.rs");
    in_order(
        body(&l, "task_root_of"),
        &[
            "off_opt!(TASK_STRUCT_FS_OFFSET)",
            "off_opt!(FS_STRUCT_ROOT_OFFSET)",
            "+ off!(PATH_DENTRY_OFFSET))) as *const u8;",
        ],
    )
    .unwrap();
    assert!(body(&l, "try_exec_check_lsm").contains("let task_root = task_root_of(task);"));
    let p = code("agent-ebpf/src/execpol.rs");
    assert!(body(&p, "map_classify").contains("crate::exec_lsm::task_root_of("));
    // a btrfs subvolume's device, read as stat() does: the flag, not an
    // offset of 0, says the three offsets resolved (btrfs_inode.root is at
    // byte 0)
    let d = code("agent-ebpf/src/inode_dev.rs");
    in_order(
        body(&d, "of"),
        &[
            "if magic != BTRFS_SUPER_MAGIC {",
            "return d;",
            "off_opt!(BTRFS_INODE_ROOT_OFFSET)",
            "off_opt!(BTRFS_INODE_VFS_INODE_OFFSET)",
            "off_opt!(BTRFS_ROOT_ANON_DEV_OFFSET)",
            "if have == 3 {",
            "d.btrfs = 1;",
        ],
    )
    .unwrap();
    in_order(
        body(&d, "dev"),
        &[
            "if self.btrfs == 0 {",
            "return self.s_dev;",
            "(inode as usize).wrapping_sub(self.vfs_off)",
            "bi.add(self.root_off)",
            "root.add(self.anon_off)",
        ],
    )
    .unwrap();
    // room for every guarded root a user can make: FUSE's `mount_max` is
    // 1000, and 64 filled up unseen (lot 318's mini-hunt)
    assert!(q.contains(
        "pub static EXECQ_ROOTS: HashMap<ExecqKey, u32> = HashMap::with_max_entries(EXECQ_ROOTS_CAPACITY, 0);"
    ));
    assert!(q.contains("pub const EXECQ_ROOTS_CAPACITY: u32 = 1024;"));
    // both classifications use it: the exec pass's and the mapping's
    let e = code("agent-ebpf/src/execpol.rs");
    assert!(body(&e, "map_classify").contains("crate::execq::classify(s, dentry, (*s).flags)"));
    assert!(
        body(&q, "nn_execq_classify").contains("classify(s, dentry as *const u8, flags as u32)")
    );
}

/// BUG108's variant found by lot 318's mini-hunt: a file whose walk finds
/// no root within its 64 levels had no path class — a user makes such a
/// path anywhere they write (65 `mkdir`s by relative paths), and a binary
/// there was neither held nor judged by a cell. Now it is classed where a
/// user writes: tmp, var_tmp and home (other_home by its owner).
#[test]
fn a_file_the_walk_cannot_place_is_classed_where_a_user_writes() {
    let q = code("agent-ebpf/src/execq.rs");
    let c = body(&q, "classify");
    in_order(
        c,
        &[
            "if flags & exe_flags::UNRESOLVED != 0 {",
            "c |= class::TMP | class::VAR_TMP | class::HOME;",
            "} else if flags & exe_flags::TASK_ROOT != 0 {",
            "if c & class::HOME != 0 {",
            "c |= class::OTHER_HOME;",
        ],
    )
    .unwrap();
    // no early return before the classes are complete
    let unresolved = c.find("if flags & exe_flags::UNRESOLVED != 0 {").unwrap();
    assert!(!c[..unresolved].contains("return"), "{c}");
}

/// External bug hunt N9 (the sensor's half of BUG83; the rule's is lot
/// 314's): the io_uring sensor's per-process state goes with the process.
/// `IOURING_STATE` was never removed, and a process that reused the pid
/// inherited the classes of the one before it. A `sched_process_exit`
/// program removes it when the thread group is dead (`signal->live` is 0;
/// the leader's exit without the offsets), attached with the submit
/// program; not attached, the start says so (signed degradation).
#[test]
fn the_io_uring_state_goes_with_the_process() {
    let u = code("agent-ebpf/src/io_uring.rs");
    assert!(u.contains("#[tracepoint]\npub fn io_uring_exit(_ctx: TracePointContext) -> u32 {"));
    in_order(
        body(&u, "try_exit"),
        &[
            "let tgid = (pid_tgid >> 32) as u32;",
            "if IOURING_STATE.get(&tgid).is_none() && IOURING_TASK_BUDGET.get(&tgid).is_none() {",
            "return;",
            "if group_dead().unwrap_or(tgid == pid_tgid as u32) {",
            "let _ = IOURING_STATE.remove(&tgid);",
            "let _ = IOURING_TASK_BUDGET.remove(&tgid);",
        ],
    )
    .unwrap();
    in_order(
        body(&u, "group_dead"),
        &[
            "let o_signal = off_opt!(TASK_STRUCT_SIGNAL_OFFSET)?",
            "let o_live = off_opt!(SIGNAL_STRUCT_LIVE_OFFSET)?",
            "if signal == 0 {",
            "return None;",
            "Some(live == 0)",
        ],
    )
    .unwrap();
    assert_eq!(
        callers(&u, "IOURING_STATE.remove("),
        ["fn try_exit"],
        "IOURING_STATE removed elsewhere"
    );
    let m = code("crates/nn-linux/src/sensors/multiplexer.rs");
    assert!(m.contains("pub const IO_URING_EXIT_PROGRAM: &str = \"io_uring_exit\";"));
    let flat = m.replace(char::is_whitespace, "");
    in_order(
        &flat,
        &[
            "attach_tracepoint(&mutebpf,\"io_uring_create\",\"io_uring\",\"io_uring_create\")",
            "&[\"io_uring_submit_req\",\"io_uring_submit_sqe\"],",
            "Ok(name)=>{",
            "attach_tracepoint(&mutebpf,IO_URING_EXIT_PROGRAM,\"sched\",\"sched_process_exit\",)",
            "crate::boot::degradation::report(\"io_uring_sensor\",",
        ],
    )
    .unwrap();
}

/// The review of #538, F1 and F3 (N8's kernel half, given to lot 318): a
/// file of a FUSE filesystem outside the task's own root is guarded by its
/// superblock's magic (fuse, fuseblk, virtiofs), whatever the published
/// roots say and whether or not the map had room. A user's FUSE daemon
/// answers every GETATTR, the root's included, and the kernel takes the
/// inode number it gives: no key by inode can name a FUSE root. The agent
/// (lot 311b) publishes a FUSE mount by its device alone, `(s_dev,
/// FUSE_BY_DEVICE)` with `FUSE_BY_DEVICE = 0` on both sides; found, the
/// point's kind applies, else the file is classed where a user writes.
/// Inside the task's root (a virtiofs root filesystem) the names decide.
#[test]
fn a_fuse_file_is_guarded_whatever_its_root_says() {
    let q = code("agent-ebpf/src/execq.rs");
    assert!(q.contains("const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;"));
    assert!(q.contains("const FUSE_BY_DEVICE: u64 = 0;"));
    in_order(
        body(&q, "fuse_dev"),
        &[
            "let inode = peek_u64(dentry.add(off!(DENTRY_D_INODE_OFFSET))) as *const u8;",
            "let sb = peek_u64(inode.add(off!(INODE_I_SB_OFFSET))) as *const u8;",
            "if peek_u64(sb.add(off!(SUPER_BLOCK_S_MAGIC_OFFSET))) != FUSE_SUPER_MAGIC {",
            "return 0;",
            "if fs_type_is_virtiofs(sb) {",
            "return 0;",
            "FUSE_DEV_FOUND | u64::from(peek_u32(sb.add(off!(SUPER_BLOCK_S_DEV_OFFSET))))",
        ],
    )
    .unwrap();
    // virtiofs (a VM's or a Kata container's shared directory) shares the
    // magic: told apart by `sb->s_type->name`, through the shared check the
    // host tests (`wire::execq::is_virtiofs_name`)
    in_order(
        body(&q, "fs_type_is_virtiofs"),
        &[
            "off_opt!(SUPER_BLOCK_S_TYPE_OFFSET)",
            "off_opt!(FILE_SYSTEM_TYPE_NAME_OFFSET)",
            "let ty = peek_u64(sb.add(o_type & 0xffff)) as *const u8;",
            "let name = peek_u64(ty.add(o_name & 0xffff)) as *const u8;",
            "generated::bpf_probe_read_kernel_str(wp as *mut c_void, 16, name as *const c_void)",
            "northnarrow_common::wire::execq::is_virtiofs_name(w[0], w[1])",
        ],
    )
    .unwrap();
    let w = code("common/src/wire/execq.rs");
    assert!(w.contains(
        "pub const fn is_virtiofs_name(w0: u64, w1: u64) -> bool {\n    w0 == u64::from_le_bytes(*b\"virtiofs\") && w1 & 0xff == 0\n}"
    ));
    let c = body(&q, "classify");
    in_order(
        c,
        &[
            "let g = nn_guarded_root(dentry as u64, task_root as u64);",
            "let fuse = if flags & exe_flags::TASK_ROOT == 0 {",
            "fuse_dev(dentry)",
            "if fuse != 0 {",
            "c |= class::GUARDED_MOUNT;",
            "dev: fuse & FUSE_DEV_MASK,",
            "ino: FUSE_BY_DEVICE,",
            "if let Some(v) = EXECQ_ROOTS.get(&key) {",
            "g = GUARDED_ROOT_FOUND | u64::from(*v);",
            "} else if g & GUARDED_ROOT_FOUND == 0 {",
            "c |= class::TMP | class::VAR_TMP | class::HOME;",
            "if g & GUARDED_ROOT_FOUND != 0 {",
            "if c & class::HOME != 0 {",
        ],
    )
    .unwrap();
    // the user-space half's constant (lot 311b), and its key: the device
    // alone, never a stat of the root (the review of #545, F3)
    let k = code("agent/src/execq/kernel.rs");
    assert!(
        k.contains("pub const FUSE_BY_DEVICE: u64 = 0;"),
        "the agent keys a FUSE mount with another inode than the kernel's"
    );
    in_order(
        body(&k, "guarded_roots"),
        &[
            "let key = if nn_linux::mountinfo::is_fuse(&m.fstype) {",
            "dev: m.kernel_dev(),",
            "ino: FUSE_BY_DEVICE,",
        ],
    )
    .unwrap();
}

/// The review of #545, F2 (BUG108 on openSUSE's and ostree's layouts): the
/// guarded points themselves are published by their identity — `stat()`,
/// the link followed, a btrfs subvolume's device — beside the guarded
/// mounts' roots, by both controllers; their kind carries no `GUARDED`
/// bit, and the kernel adds `guarded_mount` for a mount's root only.
#[test]
fn the_guarded_points_are_published_by_identity() {
    let k = code("agent/src/execq/kernel.rs");
    assert!(k.contains(
        "pub const GUARDED_POINTS: [&str; 5] = [\"/tmp\", \"/var/tmp\", \"/home\", \"/root\", \"/dev/shm\"];"
    ));
    in_order(
        body(&k, "point_roots<'a>"),
        &[
            "let kind = root_kind_of(point) & !root_kind::GUARDED;",
            "nn_linux::mountinfo::dir_identity(path, libc::O_PATH | libc::O_DIRECTORY)",
            "let key = ExecqKey { dev, ino };",
        ],
    )
    .unwrap();
    in_order(
        body(&k, "published_roots"),
        &[
            "let mut out = guarded_roots(table);",
            "point_roots(GUARDED_POINTS",
        ],
    )
    .unwrap();
    for ctl in [
        "agent/src/execq/controller.rs",
        "agent/src/execpol/controller.rs",
    ] {
        let c = code(ctl);
        assert!(c.contains("published_roots("), "{ctl}");
        assert!(
            !c.contains("guarded_roots("),
            "{ctl} publishes the mounts alone"
        );
    }
}

/// What reads a directory by its path and may wait on a file system on
/// the way (a revalidation, a lookup, the root's attributes asked).
const PATH_READERS: &[&str] = &[
    "open_crossing(",
    "metadata(",
    "kernel_roots::open(",
    "File::open(",
    "OpenOptions",
    "libc::open",
    "libc::stat",
];

fn path_reads(body: &str) -> Vec<&'static str> {
    PATH_READERS
        .iter()
        .copied()
        .filter(|m| body.contains(m))
        .collect()
}

/// The mount roots (the sensors' placing, the exec guards' roots) and the
/// guarded points are read through `dir_identity` alone: the kernel's path
/// cache, else a bounded helper — never a by-path read on the caller's
/// thread, which a file system that does not answer held.
#[test]
fn the_mount_roots_are_read_through_the_path_cache_alone() {
    for (file, f) in [
        ("crates/nn-linux/src/mountinfo.rs", "root_key"),
        ("crates/nn-linux/src/sensors/open_sensor.rs", "still_shows"),
        ("agent/src/execq/kernel.rs", "point_roots<'a>"),
    ] {
        let c = code(file);
        let b = body(&c, f);
        assert!(b.contains("dir_identity("), "{file}: {f}");
        assert!(path_reads(b).is_empty(), "{file}: {f} {:?}", path_reads(b));
    }
    // planted
    assert_eq!(
        path_reads("{ kernel_roots::open_crossing(mp, 0).and_then(|f| stat_cached(&f)) }"),
        ["open_crossing("]
    );
    assert_eq!(
        path_reads("{ antitamper_bpf::kernel_roots::metadata(path) }"),
        ["metadata("]
    );
}

/// The review of #556 (F1): a memfd's seals are the kernel's, read AT THE
/// EXEC — `exe_flags::MEMFD_SEALED` is set by the exec LSM program alone,
/// from its read of the memfd's shmem inode, and R004's runtime exemption
/// and the exec pump's compare only ask for it. No userland code sets it:
/// the pump's own `F_GET_SEALS` comes after the exec, when any holder of a
/// writable descriptor may have rewritten and sealed the copy.
#[test]
fn a_memfd_is_sealed_at_the_exec_by_the_kernel_alone() {
    let l = code("agent-ebpf/src/exec_lsm.rs");
    in_order(
        body(&l, "try_exec_check_lsm"),
        &[
            "flags |= exe_flags::MEMFD;",
            "if magic == TMPFS_MAGIC && memfd_sealed(inode) {",
            "flags |= exe_flags::MEMFD_SEALED;",
        ],
    )
    .unwrap();
    in_order(
        body(&l, "memfd_sealed"),
        &[
            "off_opt!(SHMEM_INODE_INFO_SEALS_OFFSET)",
            "off_opt!(SHMEM_INODE_INFO_VFS_INODE_OFFSET)",
            "wrapping_sub(vfs_off)",
            "& MEMFD_SEALS == MEMFD_SEALS",
        ],
    )
    .unwrap();
    let mut uses = Vec::new();
    for (rel, text) in support::product_code(&repo_root()) {
        for (at, _) in text.match_indices("MEMFD_SEALED") {
            let from = text[..at].rfind('\n').map_or(0, |i| i + 1);
            let to = text[at..].find('\n').map_or(text.len(), |i| at + i);
            uses.push(format!("{rel}: {}", text[from..to].trim()));
        }
    }
    for u in &uses {
        assert!(
            u.starts_with("common/src/wire/exe.rs: pub const MEMFD_SEALED")
                || u == "agent-ebpf/src/exec_lsm.rs: flags |= exe_flags::MEMFD_SEALED;"
                || u.contains(".has(MEMFD_SEALED)")
                || u.contains(": use common::wire::exe::exe_flags::"),
            "MEMFD_SEALED named outside the LSM program's set and the exemptions' reads: {u}"
        );
    }
    for user in [
        "crates/nn-linux/src/program_images.rs",
        "crates/nn-core/src/decision/rules/r004_exec_from_proc_self_fd.rs",
    ] {
        assert!(
            uses.iter()
                .any(|u| u.starts_with(user) && u.contains(".has(MEMFD_SEALED)")),
            "{user} no longer asks for the seals at the exec"
        );
    }
}

/// The re-check of #565: the review's F4 gave the ring-drop sampler's
/// budget and refused-load counters their own wording (records HELD BACK,
/// loads REFUSED), and the five privileged e2e tests that took the
/// sampler's lines by the loss message ("ring-buffer events DROPPED")
/// found none of them — red in the guests only. A test takes those lines
/// by the field the sampler logs on every one (`ring_drop_lines`:
/// `dropped_since_last_sample=`), never by one of `drop_warning`'s
/// messages.
#[test]
fn the_e2e_tests_take_the_ring_drop_lines_by_their_field() {
    let rd = code("crates/nn-linux/src/sensors/ring_drops.rs");
    in_order(
        body(&rd, "install"),
        &[
            "ring = RING_DROP_NAMES[i],",
            "dropped_since_last_sample = n - p,",
            "drop_warning(i)",
        ],
    )
    .unwrap();
    let e2e = code("agent/tests/privileged_e2e.rs");
    assert!(
        body(&e2e, "ring_drop_lines").contains(".contains(\"dropped_since_last_sample=\")"),
        "the helper takes the sampler's field"
    );
    assert!(e2e.matches("ring_drop_lines(&text)").count() >= 4);
    let mut files = Vec::new();
    for dir in ["agent/tests", "tests"] {
        support::rs_files(&repo_root().join(dir), &mut files);
    }
    assert!(!files.is_empty());
    for f in files {
        let src = strip_comments(&fs::read_to_string(&f).unwrap());
        for message in [
            "events DROPPED",
            "HELD BACK before the ring",
            "loads REFUSED —",
        ] {
            assert!(
                !src.contains(message),
                "{}: takes the ring-drop lines by a message of drop_warning ({message:?}); \
                 use their field, as ring_drop_lines does",
                f.display()
            );
        }
    }
}

/// Lot 2.8j (the review of #690, F1/F2): `ldd`'s trace mode is the
/// kernel's read of the loader's environment AT ITS EXEC — the
/// `exe_flags::LOADER_ENV_*` bits are set by the eBPF exec program alone
/// (`nn_loader_env`, asked for a loader's `comm`), and the staging rules
/// take the trace mode from them only (`loader_env::clean_trace`). No
/// userland code sets them, and no rule takes the exec pump's later read of
/// `/proc` (`LOADER_LISTS`: the program the loader ran can have written that
/// environment first) or a lineage (the parent's or the fork anchor's `ldd`
/// script: its environment injects into its subshells) for one.
#[test]
fn ldd_s_trace_mode_is_the_kernel_s_read_at_the_exec_alone() {
    let m = code("agent-ebpf/src/main.rs");
    let exec = &m[m
        .find("fn try_sched_process_exec<")
        .expect("the exec program")..];
    in_order(
        exec,
        &[
            "crate::exec_lsm::EXEC_HANDOFF.remove(&key);",
            "northnarrow_common::loader_env::is_loader_comm(comm4)",
            "let f = crate::loader_env::nn_loader_env();",
            "(*raw_ptr).exe.flags |= f as u32",
        ],
    )
    .unwrap();
    let l = code("agent-ebpf/src/loader_env.rs");
    in_order(
        body(&l, "loader_env"),
        &[
            "off_opt!(TASK_STRUCT_PTRACE_OFFSET)",
            "Some(_) => return (LOADER_ENV_READ | LOADER_ENV_FOREIGN) as u64",
            "end - start > LOADER_ENV_MAX_BYTES",
            "while vars <= LOADER_ENV_MAX_VARS",
            "bpf_probe_read_user_str",
            // a piece of a long variable is not classified as a new one
            "if core::ptr::read_volatile(&(*s).cont) == 0 {",
            "match classify(&head)",
            "core::ptr::write_volatile(&mut (*s).cont, piece as u64);",
            "p += len as u64 - piece as u64;",
            "vars += 1;",
        ],
    )
    .unwrap();
    let mut uses = Vec::new();
    for (rel, text) in support::product_code(&repo_root()) {
        for name in [
            "LOADER_ENV_READ",
            "LOADER_ENV_TRACE",
            "LOADER_ENV_FOREIGN",
            "LOADER_LISTS",
        ] {
            for (at, _) in text.match_indices(name) {
                let from = text[..at].rfind('\n').map_or(0, |i| i + 1);
                let to = text[at..].find('\n').map_or(text.len(), |i| at + i);
                uses.push((name, rel.clone(), text[from..to].trim().to_string()));
            }
        }
    }
    for (name, rel, line) in &uses {
        let allowed = match *name {
            "LOADER_LISTS" => {
                rel == "common/src/wire/exe.rs" && line.starts_with("pub const LOADER_LISTS")
                    || rel == "crates/nn-linux/src/sensors/loader_files.rs"
                        && line == "exe.flags |= exe_flags::LOADER_LISTS;"
            }
            _ => {
                rel == "common/src/wire/exe.rs"
                    || rel == "common/src/loader_env.rs"
                    || rel == "agent-ebpf/src/loader_env.rs"
            }
        };
        assert!(
            allowed,
            "{name} named outside the kernel's read and its decision: {rel}: {line}"
        );
    }
    let rules = code("crates/nn-core/src/decision/rules/mod.rs");
    in_order(
        body(&rules, "program_use"),
        &[
            "let traced =",
            "common::loader_env::clean_trace(exe.flags) && ldd.in_dracut_s_context(event);",
        ],
    )
    .unwrap();
    // the coordinator's defence in depth: the trace is taken in dracut's
    // context only — root, `ldd`'s own command line, a root-private dracut
    // staging tree — and the production rule set builds that check
    in_order(
        body(&rules, "in_dracut_s_context"),
        &[
            "let [_, file] = argv.as_slice() else",
            "*uid == 0",
            "!*argv_truncated",
            "(h.tree)(file)",
            // the traced file names no auditing library, as the agent read
            // it: an unread file (`None`) is no exemption
            "(h.names_an_auditor)(file) == Some(false)",
        ],
    )
    .unwrap();
    in_order(
        body(&rules, "spawn_rules<H: DecisionHost>"),
        &[
            "R001ExecFromTmp::default()",
            ".with_ldd_trace(ldd.clone())",
            "R003ExecFromVarTmp::default()",
            ".with_ldd_trace(ldd)",
        ],
    )
    .unwrap();
    in_order(
        &rules,
        &[
            "pub fn of<H: DecisionHost>(lineage: crate::posture::lineage::AuthSessionTracker<H>) -> Self {\n        let read = lineage.clone();\n        LddTrace(Some(LddTraceHost {",
            "crate::fim::rules::dracut_staging_dir(file)",
            ".is_some_and(|dir| lineage.is_root_private_host_dir(dir))",
            "names_an_auditor: Arc::new(move |file| read.host_file_names_an_auditor(file)),",
            "let ldd = lineage.clone().map(LddTrace::of).unwrap_or_default();",
        ],
    )
    .unwrap();
    for (rule, call) in [
        (
            "r001_exec_from_tmp.rs",
            "loader_staged(event, \"/tmp/\", &self.ldd)",
        ),
        (
            "r003_exec_from_var_tmp.rs",
            "loader_staged(event, \"/var/tmp/\", &self.ldd)",
        ),
    ] {
        assert!(
            code(&format!("crates/nn-core/src/decision/rules/{rule}")).contains(call),
            "{rule}: the staged file judged without the trace's context"
        );
    }
    assert!(
        !rules.contains("parent_identity") && !rules.contains("anchor_identity"),
        "a staging rule's trace mode told by a lineage"
    );
}
