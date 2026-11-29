//! Lot 353 (re-check 3 of #563, R3-4): a test that runs in a user and mount
//! namespace of its own never skips silently in CI.
//!
//! The harness of #563 (`agent/tests/fuse_stall.rs`) and the watchdog's
//! `by_path_bounds` "passed" in the CI test job in 0.00 s: Ubuntu's AppArmor
//! gives an unprivileged user namespace no capabilities there, the child's
//! mount was refused, and the test printed "skipped". So:
//!
//! 1. every file that calls an `in_userns(…)` hands each outcome to `ran(…)`
//!    (`nn_linux::fuse_testing::ran`, or the watchdog's copy): a skip on a
//!    developer's host, a FAILURE when `CI` is set — at least as many
//!    `ran(` calls as `in_userns(` calls, and no outcome matched by hand
//!    (`None | Some(99) =>`, `None => eprintln!`);
//! 2. ci.yml's test job enables unprivileged user namespaces before
//!    `cargo test`.
//!
//! 3. lot M13 (the CI test job held 5 h on #653: a namespace test's child
//!    waited forever on a lock another test's thread held at the fork, and
//!    its parent on it): every `in_userns` helper bounds its child with an
//!    `alarm(` before it runs anything, and so does every other forked child
//!    that unshares a namespace — a child held fails its test.
//!
//! Each rule is shown failing on a planted violation. Lexical, comments
//! blanked first.

mod support;

use support::{repo_root, rs_files, strip_comments};

/// The calls of `name(` in `code` that are not its definition (`fn name(`)
/// nor a method or a longer name ending in it.
fn calls(code: &str, name: &str) -> usize {
    let pat = format!("{name}(");
    code.match_indices(&pat)
        .filter(|&(i, _)| {
            let before = &code[..i];
            let prev = before.chars().last();
            let ident = prev.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.');
            !ident && !before.trim_end().ends_with("fn")
        })
        .count()
}

/// Rule 1's offences in one file's code (comments blanked).
fn offences(rel: &str, code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (spawns, judged) = (calls(code, "in_userns"), calls(code, "ran"));
    if spawns > judged {
        out.push(format!(
            "{rel}: {spawns} in_userns( call(s), {judged} ran( call(s): an outcome not judged by `ran`"
        ));
    }
    if spawns > 0 {
        for shape in [
            "None | Some(99) =>",
            "None | Some(98) =>",
            "None => eprintln!",
        ] {
            if code.contains(shape) {
                out.push(format!("{rel}: `{shape}` (a skip matched by hand)"));
            }
        }
    }
    out
}

/// Rule 3's offences: each `fn in_userns(` whose body (its braces
/// matched) does not reach an `alarm(` before its `body(` call.
fn unbounded_children(rel: &str, code: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in code.match_indices("fn in_userns(") {
        let rest = &code[at..];
        let Some(open) = rest.find('{') else {
            continue;
        };
        let mut depth = 0usize;
        let mut end = rest.len();
        for (i, c) in rest[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let def = &rest[open..end];
        let (alarm, runs) = (def.find("alarm("), def.find("body()"));
        if !matches!((alarm, runs), (Some(a), Some(b)) if a < b) {
            out.push(format!(
                "{rel}: an in_userns helper whose child is not bounded by alarm( before body()"
            ));
        }
    }
    out
}

/// The body of the braces that open at `open` in `code` (its `{`).
fn braced(code: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (i, c) in code[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[open..open + i];
                }
            }
            _ => {}
        }
    }
    &code[open..]
}

/// Whether the function `name` defined in `code` unshares a namespace.
fn helper_unshares(code: &str, name: &str) -> bool {
    let def = format!("fn {name}(");
    code.match_indices(&def).any(|(at, _)| {
        code[at..]
            .find('{')
            .is_some_and(|o| braced(code, at + o).contains("libc::unshare("))
    })
}

/// Where a forked child's block `child` first unshares: a
/// `libc::unshare(` in it, or a call of a function of the file that does
/// (lot M13, the review of #659: a helper defined above the fork).
fn first_unshare(code: &str, child: &str) -> Option<usize> {
    let mut first = child.find("libc::unshare(");
    for (i, _) in child.match_indices('(') {
        let name: String = child[..i]
            .chars()
            .rev()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let before = child[..i - name.len()].chars().last();
        if name.is_empty() || before == Some('.') || before == Some(':') {
            continue;
        }
        if helper_unshares(code, &name) {
            let at = i - name.len();
            first = Some(first.map_or(at, |f| f.min(at)));
            break;
        }
    }
    first
}

/// Rule 3, the hand-rolled shape (lot M13's mini-hunt: six such children
/// unbounded): each `libc::fork()` whose child unshares a namespace —
/// a `libc::unshare(` before the next fork, in the 2000 bytes after it, or
/// in a function of the file its `if pid == 0 {` block calls — reaches an
/// `alarm(` before that unshare.
fn unbounded_forks(rel: &str, code: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in code.match_indices("libc::fork()") {
        let rest = &code[at..];
        let mut end = rest.len().min(2000);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let mut window = &rest[..end];
        if let Some(next) = window[1..].find("libc::fork()") {
            window = &window[..next + 1];
        }
        let in_window = window
            .find("libc::unshare(")
            .is_some_and(|u| !window[..u].contains("alarm("));
        // the child's block, when the fork is followed by `if pid == 0 {`
        let in_child = window
            .find("if pid == 0 {")
            .filter(|&b| b < 300)
            .is_some_and(|b| {
                let child = braced(rest, b + "if pid == 0 ".len());
                first_unshare(code, child).is_some_and(|u| !child[..u].contains("alarm("))
            });
        if in_window || in_child {
            let line = code[..at].matches('\n').count() + 1;
            out.push(format!(
                "{rel}:{line}: a forked child that unshares with no alarm( before it"
            ));
        }
    }
    out
}

#[test]
fn the_fork_rule_finds_an_unbounded_namespace_child_planted_by_hand() {
    let bare =
        "let pid = unsafe { libc::fork() };\nif pid == 0 { libc::unshare(libc::CLONE_NEWNS); }";
    assert_eq!(unbounded_forks("p.rs", bare).len(), 1);
    let bounded =
        "let pid = unsafe { libc::fork() };\nif pid == 0 { libc::alarm(60); libc::unshare(0); }";
    assert!(unbounded_forks("p.rs", bounded).is_empty());
    // a fork whose child does not unshare is not this rule's; nor is the
    // next fork's unshare
    let other = "libc::fork(); body();\nlibc::fork(); libc::alarm(1); libc::unshare(0);";
    assert!(unbounded_forks("p.rs", other).is_empty());
    // the review of #659: the child's helper defined above the fork
    let above = "fn planted_child() -> i32 {\n    unsafe { libc::unshare(libc::CLONE_NEWNS) }\n}\n"
        .to_string()
        + &"// filler\n".repeat(300)
        + "fn planted() {\n    let pid = unsafe { libc::fork() };\n    if pid == 0 {\n        let rc = planted_child();\n    }\n}";
    assert_eq!(unbounded_forks("p.rs", &above).len(), 1, "a helper above");
    let bounded_above = above.replace(
        "        let rc = planted_child();",
        "        unsafe { libc::alarm(60) };\n        let rc = planted_child();",
    );
    assert!(unbounded_forks("p.rs", &bounded_above).is_empty());
}

#[test]
fn every_namespace_child_is_bounded() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in ["crates", "agent", "watchdog", "antitamper-bpf"] {
        rs_files(&root.join(dir), &mut files);
    }
    let mut bad = Vec::new();
    let mut helpers = 0;
    for f in &files {
        let code = strip_comments(&std::fs::read_to_string(f).unwrap());
        let rel = f.strip_prefix(&root).unwrap().display().to_string();
        helpers += code.matches("fn in_userns(").count();
        bad.extend(unbounded_children(&rel, &code));
        bad.extend(unbounded_forks(&rel, &code));
    }
    assert!(helpers >= 5, "the in_userns helpers were found ({helpers})");
    assert!(
        bad.is_empty(),
        "namespace children that may hold the run:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_bound_rule_finds_an_unbounded_child_planted_by_hand() {
    let unbounded = "fn in_userns(body: fn() -> i32) -> Option<i32> {\n    let pid = unsafe { libc::fork() };\n    if pid == 0 { let rc = body(); }\n    None\n}\nfn other() {}";
    assert_eq!(unbounded_children("p.rs", unbounded).len(), 1);
    let late = "fn in_userns(body: fn() -> i32) -> Option<i32> {\n    if pid == 0 { let rc = body(); unsafe { libc::alarm(60) }; }\n    None\n}";
    assert_eq!(unbounded_children("p.rs", late).len(), 1, "after the body");
    let bounded = "fn in_userns(body: fn() -> i32) -> Option<i32> {\n    if pid == 0 { unsafe { libc::alarm(60) }; let rc = body(); }\n    None\n}\nfn other() { alarm(1); }";
    assert!(unbounded_children("p.rs", bounded).is_empty());
    // the alarm of the next function does not bound this one
    let next = "fn in_userns(body: fn() -> i32) -> Option<i32> {\n    if pid == 0 { let rc = body(); }\n}\nfn other() { alarm(1); body(); }";
    assert_eq!(unbounded_children("p.rs", next).len(), 1);
}

#[test]
fn every_namespace_test_fails_instead_of_skipping_under_ci() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in ["crates", "agent", "watchdog", "antitamper-bpf"] {
        rs_files(&root.join(dir), &mut files);
    }
    let mut bad = Vec::new();
    let mut seen = 0;
    for f in &files {
        let code = strip_comments(&std::fs::read_to_string(f).unwrap());
        let rel = f.strip_prefix(&root).unwrap().display().to_string();
        if calls(&code, "in_userns") > 0 {
            seen += 1;
        }
        bad.extend(offences(&rel, &code));
    }
    assert!(seen >= 6, "the namespace tests were found ({seen} files)");
    assert!(
        bad.is_empty(),
        "namespace tests that may skip in CI:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_ci_test_job_enables_unprivileged_user_namespaces() {
    let ci = std::fs::read_to_string(repo_root().join(".github/workflows/ci.yml")).unwrap();
    let name = ci
        .find("- name: Unprivileged user namespaces")
        .expect("ci.yml's user namespaces step");
    let sysctl = ci[name..]
        .find("kernel.apparmor_restrict_unprivileged_userns=0")
        .map(|i| name + i)
        .expect("the step lifts AppArmor's restriction of unprivileged user namespaces");
    let test = ci
        .find("run: cargo test --workspace --exclude")
        .expect("ci.yml's workspace test step");
    assert!(
        sysctl < test,
        "the namespaces are enabled before the workspace tests"
    );
    assert!(
        ci[name..sysctl].contains("if: matrix.task == 'test'"),
        "the step is the test job's"
    );
}

/// Lot M13: the job that runs the workspace tests (the namespace tests
/// among them) has a bound well below the runner's 6 h: a hang fails it in
/// about three times its usual 12-16 min instead of holding the merges.
#[test]
fn the_ci_test_job_is_bounded() {
    let ci = std::fs::read_to_string(repo_root().join(".github/workflows/ci.yml")).unwrap();
    let job = ci.find("\n  userland:\n").expect("ci.yml's userland job");
    let steps = job + ci[job..].find("\n    steps:").expect("its steps");
    let head = &ci[job..steps];
    assert!(head.contains("task: [fmt, clippy, build, test]"), "{head}");
    let bound = head
        .lines()
        .find_map(|l| l.trim().strip_prefix("timeout-minutes: "))
        .expect("the userland job's timeout-minutes");
    assert_eq!(
        bound, "${{ matrix.task == 'test' && 45 || 30 }}",
        "the test task bounded at 45 min"
    );
}

#[test]
fn the_rule_finds_a_skip_planted_by_hand() {
    let plain = "fn t() { let rc = in_userns(|| 0); match rc { None => eprintln!(\"skipped\"), Some(rc) => assert_eq!(rc, 0) } }";
    assert_eq!(
        offences("p.rs", plain).len(),
        2,
        "{:?}",
        offences("p.rs", plain)
    );
    let by_99 = "fn t() { let rc = testing::in_userns(|| 0); if let Some(r) = ran(rc) {} match rc { None | Some(99) => {} _ => {} } }";
    assert_eq!(offences("p.rs", by_99).len(), 1);
    let ok = "pub fn in_userns() {} fn t() { if let Some(rc) = crate::fuse_testing::ran(in_userns(|| 0)) { assert_eq!(rc, 0) } }";
    assert!(
        offences("p.rs", ok).is_empty(),
        "{:?}",
        offences("p.rs", ok)
    );
    // a method or a longer name is not a call of either
    assert_eq!(calls("x.ran(1); were_ran(2); fn ran(rc: i32) {}", "ran"), 0);
}
