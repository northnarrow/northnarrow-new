//! Lot M18: the waits of the tests that a hang would hold for hours.
//!
//! 1. Every wait of a privileged test on a child process is bounded. The
//!    lab-vm job on Ubuntu 22.04 waited 3 h (the step's timeout) on a `cat`
//!    whose `Command::status` never returned: the canary response had moved
//!    it into its kill cgroup and frozen it, and the agent stopped, on
//!    purpose, before the kill. The files are the ones the lab's privileged
//!    steps run as root (`deploy/lab/nn-lab.sh`, `test-ignored`): the
//!    test files under a `test-privileged` cfg (any attribute, however it is
//!    written: over several lines, on an item), the agent tests' `common`
//!    helpers, and every file with an `#[ignore]` test in the workspace (the
//!    step runs them all) — an integration test file whole, a source file's
//!    test items. In them these are refused:
//!    - `Command::status`/`output` and `Child::wait`/`wait_with_output`, as
//!      a method, through the type's path or passed as a function, a
//!      macro's body included;
//!    - `waitpid`, `wait4`, `waitid` (`libc`, `nix`) without `WNOHANG` in
//!      their arguments, and `wait` itself — the review of #676 (F2): two
//!      `libc::waitpid(pid, &mut st, 0)` waited on the flooders of a
//!      privileged e2e;
//!    - a name of their own for `Command`, `Child` or those waits (`use …
//!      as`, `type … =`), which the rule would not see through;
//!    - a bound over [`MAX_BOUND`] given to the helper as a literal (the
//!      helper refuses one at run time too).
//!
//!    The bounded ones are `agent/tests/common/child_wait.rs`'s
//!    (`status_bounded`, `wait_within`, …): past the bound the child is
//!    killed and the test fails, naming what the child was doing.
//! 2. A unit test that holds a file lock (`F_OFD_SETLK`, `F_SETLK`,
//!    `F_SETLEASE`, `flock`, the package-lock probe) runs in a test process
//!    of its own (`fuse_testing::alone()`, lot M16): a lock of an open file
//!    description, or a lease, lives as long as ANY descriptor of it, and a
//!    child another test forks meanwhile keeps a copy until its exec — the
//!    lock outlived its `drop` in 463 of 3000 parallel runs.

mod support;

use support::{ast, repo_root, rs_files};
use syn::visit::Visit;

/// The waits that end only when the child does.
const UNBOUNDED: &[&str] = &["status", "output", "wait", "wait_with_output"];

/// The types whose waits [`UNBOUNDED`] names.
const WAITING_TYPES: &[&str] = &["Command", "Child"];

/// The C library's waits on a child: unbounded without `WNOHANG`.
const WAIT_CALLS: &[&str] = &["waitpid", "wait4", "waitid"];

/// The crates whose `wait` waits for any child, unbounded.
const WAIT_CRATES: &[&str] = &["libc", "nix", "wait"];

/// The helper's bounded waits that take a bound.
const WITHIN: &[&str] = &[
    "status_within",
    "output_within",
    "wait_within",
    "wait_with_output_within",
];

/// The longest bound a test may give the helper, in seconds (its
/// `MAX_CHILD_WAIT`).
const MAX_BOUND: u64 = 1800;

/// The helper that bounds them (it waits by `try_wait`).
const HELPER: &str = "agent/tests/common/child_wait.rs";

/// The same names on other types, by file and receiver: `(file, receiver,
/// method, what it is)`. A rule of text cannot see a type; each entry says
/// why it is not a wait on a process.
const NOT_A_CHILD: &[(&str, &str, &str, &str)] = &[
    (
        "agent/tests/privileged_worker_harness.rs",
        "w",
        "status",
        "nn_linux::worker::Workers::status: the workers' health, read at once",
    ),
    (
        "agent/tests/cow_privileged_e2e.rs",
        "guard",
        "status",
        "cow::guard::Runtime::status: the guard's state, read at once",
    ),
];

/// The review of #676 (F2): the unbounded waits the `#[ignore]` unit tests
/// of the source trees had when rule 1 reached them — product files whose
/// owners convert them (a later lot; `common::child_wait` is `include!`-able
/// by any crate's tests). Counted by file: a file may only go down (lower
/// its count with the fix; drop its row at zero), a file not listed may
/// have none, and every test file under a `tests/` tree has none.
const SOURCE_BASELINE: &[(&str, usize)] = &[
    ("agent/src/stop_deadline/tests.rs", 1),
    ("crates/nn-core/src/decision/correlation/ancestry.rs", 4),
    ("crates/nn-export/src/jsonl.rs", 1),
    ("crates/nn-export/src/worker.rs", 1),
    ("crates/nn-linux/src/boot/checks.rs", 4),
    ("crates/nn-linux/src/chain_host_linux.rs", 2),
    ("crates/nn-linux/src/fuse_testing.rs", 1),
    ("crates/nn-linux/src/response/block_outbound.rs", 11),
    ("crates/nn-linux/src/response/journal.rs", 1),
    ("crates/nn-linux/src/response/kill.rs", 20),
    ("crates/nn-linux/src/response/tests.rs", 5),
    ("crates/nn-linux/src/response/throttle.rs", 3),
    ("crates/nn-linux/src/sensors/exec/every_cpu/tests.rs", 1),
    ("crates/nn-linux/src/sensors/kmod_exec.rs", 11),
    ("crates/nn-linux/src/sensors/loader_files.rs", 8),
];

/// What `found` (`file:line: what`) holds past [`SOURCE_BASELINE`]: every
/// finding of a file under a `tests/` tree or of a file not listed, the
/// findings of a listed file over its count, and a listed file under its
/// count (the row to lower).
fn past_the_baseline(found: &[String], baseline: &[(&str, usize)]) -> Vec<String> {
    let mut by_file: std::collections::BTreeMap<&str, Vec<&String>> = Default::default();
    for f in found {
        let file = f.split(':').next().unwrap_or("");
        by_file.entry(file).or_default().push(f);
    }
    let mut out = Vec::new();
    for (file, list) in &by_file {
        let allowed = baseline
            .iter()
            .find(|(b, _)| b == file && !file.contains("/tests/"))
            .map_or(0, |(_, n)| *n);
        if list.len() > allowed {
            out.push(format!(
                "{file}: {} unbounded wait(s), {allowed} recorded:",
                list.len()
            ));
            out.extend(list.iter().map(|f| format!("  {f}")));
        }
    }
    for (file, n) in baseline {
        let now = by_file.get(file).map_or(0, Vec::len);
        if now < *n {
            out.push(format!(
                "{file}: {now} unbounded wait(s), {n} recorded — lower its row of \
                 SOURCE_BASELINE to {now} (a ratchet: it only goes down)"
            ));
        }
    }
    out
}

/// What of a file rule 1 reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    /// All of it (a test file, a test helper).
    Whole,
    /// Its test items only (a source file with `#[ignore]` tests).
    TestItems,
}

/// The trees of the workspace's members.
const TREES: &[&str] = &[
    "agent",
    "antitamper-bpf",
    "cli",
    "common",
    "crates",
    "ebpf-guard",
    "scan",
    "watchdog",
    "xtask",
];

/// Whether an attribute is a `cfg` (or `cfg_attr`) that names the
/// `test-privileged` feature, however it is spelled.
fn privileged_cfg(a: &syn::Attribute) -> bool {
    let p = ast::last(a.path());
    (p == "cfg" || p == "cfg_attr") && ast::compact(a).contains("\"test-privileged\"")
}

/// What rule 1 finds in a parsed file: whether it is gated by the
/// `test-privileged` feature (any attribute of it) and whether it has an
/// `#[ignore]` function.
fn gated_and_ignored(file: &syn::File) -> (bool, bool) {
    struct Find {
        gated: bool,
        ignored: bool,
    }
    impl<'ast> Visit<'ast> for Find {
        fn visit_attribute(&mut self, a: &'ast syn::Attribute) {
            self.gated |= privileged_cfg(a);
            self.ignored |= ast::last(a.path()) == "ignore";
        }
    }
    let mut f = Find {
        gated: false,
        ignored: false,
    };
    f.visit_file(file);
    (f.gated, f.ignored)
}

/// Rule 1's file of `rel` (`text`), if it is one: the privileged suites'
/// test files, the agent tests' helpers, every file with an `#[ignore]`
/// test.
fn lab_scope(rel: &str, text: &str) -> Option<Scope> {
    if rel == HELPER || !(text.contains("test-privileged") || text.contains("ignore")) {
        return (rel.starts_with("agent/tests/common/") && rel != HELPER).then_some(Scope::Whole);
    }
    let file = syn::parse_file(text).unwrap_or_else(|e| panic!("{rel}: does not parse: {e}"));
    let (gated, ignored) = gated_and_ignored(&file);
    let test_tree = rel.contains("/tests/");
    if rel.starts_with("agent/tests/common/") || (test_tree && (gated || ignored)) {
        Some(Scope::Whole)
    } else if gated || ignored {
        Some(Scope::TestItems)
    } else {
        None
    }
}

/// Rule 1's files.
fn lab_test_files() -> Vec<(String, String, Scope)> {
    let root = repo_root();
    let mut out = Vec::new();
    for dir in TREES {
        let mut files = Vec::new();
        rs_files(&root.join(dir), &mut files);
        for f in files {
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&f).unwrap();
            let scope = if support::test_only_file(&root, &rel) {
                lab_scope(&rel, &text).map(|_| Scope::Whole)
            } else {
                lab_scope(&rel, &text)
            };
            if let Some(scope) = scope {
                out.push((rel, text, scope));
            }
        }
    }
    out.sort();
    out
}

/// A `Duration` literal's seconds (`Duration::from_secs(10_000_000)`,
/// `from_millis`, `from_mins`…), `None` for any other expression.
fn literal_secs(e: &syn::Expr) -> Option<u64> {
    let syn::Expr::Call(c) = ast::peel(e) else {
        return None;
    };
    let syn::Expr::Path(f) = &*c.func else {
        return None;
    };
    let [arg] = c.args.iter().collect::<Vec<_>>()[..] else {
        return None;
    };
    let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Int(n),
        ..
    }) = ast::peel(arg)
    else {
        return None;
    };
    let n: u64 = n.base10_parse().ok()?;
    match ast::last(&f.path).as_str() {
        "from_secs" => Some(n),
        "from_millis" => Some(n / 1000),
        "from_micros" => Some(n / 1_000_000),
        "from_nanos" => Some(n / 1_000_000_000),
        "from_mins" => Some(n.saturating_mul(60)),
        "from_hours" => Some(n.saturating_mul(3600)),
        _ => None,
    }
}

/// The lines of a `use` tree that bring the C library's `wait` (`libc`'s,
/// `nix::sys::wait`'s) in as a bare name.
fn bare_wait_imports(t: &syn::UseTree, prefix: &mut Vec<String>, out: &mut Vec<usize>) {
    match t {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            bare_wait_imports(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(n)
            if n.ident == "wait"
                && (prefix.last().is_some_and(|k| k == "libc")
                    || ast::path_ends(prefix, &["sys", "wait"])) =>
        {
            out.push(ast::line(n.ident.span()));
        }
        syn::UseTree::Group(g) => {
            for t in &g.items {
                bare_wait_imports(t, prefix, out);
            }
        }
        _ => {}
    }
}

/// The unbounded waits in one file: `file:line: what`.
fn unbounded_waits(rel: &str, text: &str, scope: Scope) -> Vec<String> {
    struct Find<'a> {
        rel: &'a str,
        /// In a test item (or the whole file is read).
        in_test: bool,
        out: Vec<String>,
    }
    impl Find<'_> {
        fn push(&mut self, line: usize, what: String) {
            if self.in_test {
                self.out.push(format!("{}:{line}: {what}", self.rel));
            }
        }
        fn enter(&mut self, attrs: &[syn::Attribute]) -> bool {
            let was = self.in_test;
            self.in_test |= ast::test_only(attrs);
            was
        }
    }
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
            let was = self.enter(&m.attrs);
            syn::visit::visit_item_mod(self, m);
            self.in_test = was;
        }
        fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
            let was = self.enter(&f.attrs);
            syn::visit::visit_item_fn(self, f);
            self.in_test = was;
        }
        fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
            let was = self.enter(&i.attrs);
            syn::visit::visit_item_impl(self, i);
            self.in_test = was;
        }
        fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
            let name = m.method.to_string();
            let receiver = ast::compact(&*m.receiver);
            let excused = NOT_A_CHILD
                .iter()
                .any(|(f, r, n, _)| *f == self.rel && *r == receiver && *n == name);
            let line = ast::line(m.method.span());
            if m.args.is_empty() && UNBOUNDED.contains(&name.as_str()) && !excused {
                self.push(
                    line,
                    format!("`.{name}()` waits for as long as the child runs"),
                );
            }
            if WITHIN.contains(&name.as_str())
                && let Some(secs) = m.args.first().and_then(literal_secs)
                && secs > MAX_BOUND
            {
                self.push(
                    line,
                    format!("`.{name}(…)` bounds the wait at {secs} s, over {MAX_BOUND} s"),
                );
            }
            syn::visit::visit_expr_method_call(self, m);
        }
        fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
            if let syn::Expr::Path(p) = ast::peel(&c.func) {
                let segs = ast::segments(&p.path);
                let last = segs.last().map(String::as_str).unwrap_or("");
                let line = ast::line(p.path.segments[0].ident.span());
                if WAIT_CALLS.contains(&last) {
                    let nohang = c.args.iter().any(|a| ast::compact(a).contains("WNOHANG"));
                    if !nohang {
                        self.push(
                            line,
                            format!(
                                "`{}(…)` without WNOHANG waits for as long as the child runs",
                                segs.join("::")
                            ),
                        );
                    }
                    // its arguments are read, its path is not a value
                    for a in &c.args {
                        self.visit_expr(a);
                    }
                    return;
                }
            }
            syn::visit::visit_expr_call(self, c);
        }
        fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
            let segs = ast::segments(&p.path);
            let line = ast::line(p.path.segments[0].ident.span());
            if let [.., ty, f] = segs.as_slice()
                && WAITING_TYPES.contains(&ty.as_str())
                && UNBOUNDED.contains(&f.as_str())
            {
                self.push(
                    line,
                    format!("`{ty}::{f}` waits for as long as the child runs"),
                );
            }
            if let Some(f) = segs.last()
                && WAIT_CALLS.contains(&f.as_str())
            {
                self.push(
                    line,
                    format!("`{}` passed as a value: no WNOHANG seen", segs.join("::")),
                );
            }
            if let [.., krate, f] = segs.as_slice()
                && f == "wait"
                && WAIT_CRATES.contains(&krate.as_str())
            {
                self.push(
                    line,
                    format!("`{krate}::wait` waits for any child, unbounded"),
                );
            }
            syn::visit::visit_expr_path(self, p);
        }
        fn visit_use_tree(&mut self, t: &'ast syn::UseTree) {
            match t {
                syn::UseTree::Rename(r)
                    if WAITING_TYPES.contains(&r.ident.to_string().as_str())
                        || WAIT_CALLS.contains(&r.ident.to_string().as_str())
                        || r.ident == "wait" =>
                {
                    let line = ast::line(r.ident.span());
                    self.push(
                        line,
                        format!(
                            "`{} as {}`: a name of its own the wait rule does not see through",
                            r.ident, r.rename
                        ),
                    );
                }
                _ => {}
            }
            syn::visit::visit_use_tree(self, t);
        }
        fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
            // `use libc::wait;`: a bare `wait(…)` the rule would not see
            let mut at = Vec::new();
            bare_wait_imports(&u.tree, &mut Vec::new(), &mut at);
            for line in at {
                self.push(
                    line,
                    "`use …::wait`: a bare `wait` waits for any child, unbounded".to_string(),
                );
            }
            syn::visit::visit_item_use(self, u);
        }
        fn visit_item_type(&mut self, t: &'ast syn::ItemType) {
            let ty = ast::compact(&*t.ty);
            if WAITING_TYPES
                .iter()
                .any(|w| ty == *w || ty.ends_with(&format!("::{w}")))
            {
                self.push(
                    ast::line(t.ident.span()),
                    format!(
                        "`type {} = {ty}`: a name of its own the wait rule does not see through",
                        t.ident
                    ),
                );
            }
            syn::visit::visit_item_type(self, t);
        }
    }
    let file = ast::parse(rel, text);
    let mut find = Find {
        rel,
        in_test: scope == Scope::Whole,
        out: Vec::new(),
    };
    find.visit_file(&file);
    find.out
}

#[test]
fn every_wait_of_a_privileged_test_on_a_child_is_bounded() {
    let files = lab_test_files();
    let names: Vec<&str> = files.iter().map(|(r, _, _)| r.as_str()).collect();
    assert!(
        files.len() >= 40,
        "the privileged test files were not found: {names:?}"
    );
    for (want, scope) in [
        ("agent/tests/canary_privileged_e2e.rs", Scope::Whole),
        ("watchdog/tests/privileged_e2e.rs", Scope::Whole),
        ("agent/tests/common/mod.rs", Scope::Whole),
        // the review of #676 (F2): run by the same lab step
        ("agent/tests/exec_sensor_live.rs", Scope::Whole),
        ("agent/tests/fixture_selftest.rs", Scope::Whole),
        ("crates/nn-linux/src/response/kill.rs", Scope::TestItems),
        (
            "crates/nn-core/src/decision/correlation/ancestry.rs",
            Scope::TestItems,
        ),
    ] {
        assert!(
            files.iter().any(|(r, _, s)| r == want && *s == scope),
            "the scan misses {want} ({scope:?}): {names:?}"
        );
    }
    let found: Vec<String> = files
        .iter()
        .flat_map(|(rel, text, scope)| unbounded_waits(rel, text, *scope))
        .collect();
    let found = past_the_baseline(&found, SOURCE_BASELINE);
    assert!(
        found.is_empty(),
        "a privileged test waits on a child with no bound — a child that never ends (a frozen \
         or stopped process, a daemon) holds the suite until the CI step's timeout. Use \
         common::child_wait (status_bounded, output_bounded, wait_bounded, \
         wait_with_output_bounded, or the *_within(limit) forms; waitpid with WNOHANG under a \
         deadline):\n{}",
        found.join("\n")
    );
}

/// The helper's ceiling is the rule's.
#[test]
fn the_helper_refuses_a_bound_over_the_rule_s_ceiling() {
    let text = std::fs::read_to_string(repo_root().join(HELPER)).unwrap();
    assert!(
        text.contains(&format!(
            "pub const MAX_CHILD_WAIT: Duration = Duration::from_secs({MAX_BOUND});"
        )),
        "{HELPER}: MAX_CHILD_WAIT is not {MAX_BOUND} s"
    );
    assert!(
        text.contains("assert!(\n            limit <= MAX_CHILD_WAIT,"),
        "{HELPER}: wait_within does not refuse a bound over MAX_CHILD_WAIT"
    );
}

#[test]
fn the_wait_rule_finds_each_spelling_planted_by_hand() {
    let planted = r#"
fn f(mut c: Command, mut k: Child) {
    let _ = c.status();
    assert!(Command::new("cat").output().unwrap().status.success());
    let _ = k.wait();
    let _ = k.wait_with_output();
    let _ = Command::status(&mut c);
    let _ = Some(&mut c).map(Command::output);
    let _ = std::process::Child::wait(&mut k);
}
"#;
    let found = unbounded_waits("planted.rs", planted, Scope::Whole);
    assert_eq!(found.len(), 7, "{found:#?}");
    // an entry of NOT_A_CHILD excuses its receiver in its file only
    let other = "fn f() { let _ = w.status(); let _ = guard.status(); }";
    assert!(unbounded_waits(NOT_A_CHILD[0].0, other, Scope::Whole)[0].contains("`.status()`"));
    assert_eq!(
        unbounded_waits(NOT_A_CHILD[0].0, other, Scope::Whole).len(),
        1
    );
    assert_eq!(unbounded_waits("planted.rs", other, Scope::Whole).len(), 2);
    let bounded = r#"
fn f(mut c: Command, mut k: Child, b: std::sync::Barrier) {
    let _ = c.status_bounded();
    let _ = c.output_within(Duration::from_secs(5));
    let _ = k.wait_within(Duration::from_secs(1800));
    let _ = k.try_wait();
    let _ = cv.wait(guard);
    let status = out.status;
    let r = unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
    let r = waitpid(pid, Some(WaitPidFlag::WNOHANG));
    let r = unsafe { libc::waitid(libc::P_PIDFD, fd, &mut info, libc::WEXITED | libc::WNOHANG) };
}
"#;
    assert!(
        unbounded_waits("bounded.rs", bounded, Scope::Whole).is_empty(),
        "{:#?}",
        unbounded_waits("bounded.rs", bounded, Scope::Whole)
    );
}

/// The review of #676 (F2): each bypass the review planted — a C library
/// wait without `WNOHANG`, a name of its own for the type, a file gated over
/// several lines, a huge bound — and the files the same lab step runs.
#[test]
fn the_wait_rule_finds_the_review_s_planted_bypasses() {
    // a) the C library's waits, without WNOHANG
    let libc_waits = r#"
fn f() {
    let r = unsafe { libc::waitpid(pid, &mut st, 0) };
    let r = unsafe { waitpid(pid, std::ptr::null_mut(), 0) };
    let r = unsafe { libc::wait4(pid, &mut st, 0, std::ptr::null_mut()) };
    let r = unsafe { libc::waitid(libc::P_PID, pid as _, &mut info, libc::WEXITED) };
    let r = nix::sys::wait::waitpid(pid, None);
    let r = unsafe { libc::wait(&mut st) };
    let all: Vec<_> = pids.into_iter().map(nix::sys::wait::waitpid).collect();
}
"#;
    let found = unbounded_waits("planted.rs", libc_waits, Scope::Whole);
    assert_eq!(found.len(), 7, "{found:#?}");
    assert!(
        found[0].contains("libc::waitpid(…)` without WNOHANG"),
        "{found:#?}"
    );
    // b) an alias: of the type, of a wait, by `use … as` or `type`
    let aliases = r#"
use std::process::Command as Cmd;
use std::process::{Child as Kid, Stdio};
use libc::waitpid as reap;
use libc::wait;
use libc::{kill, wait};
type Proc = std::process::Command;
fn f(mut c: Cmd) {
    let _ = Cmd::status(&mut c);
}
"#;
    let found = unbounded_waits("planted.rs", aliases, Scope::Whole);
    assert_eq!(found.len(), 6, "{found:#?}");
    // c) a file gated over several lines, and an item-level gate: scanned
    let multi = "#![cfg(all(\n    target_os = \"linux\",\n    feature = \"test-privileged\"\n))]\n\
                 fn f(mut c: Command) { let _ = c.status(); }\n";
    assert_eq!(
        lab_scope("planted/tests/new_e2e.rs", multi),
        Some(Scope::Whole)
    );
    assert_eq!(
        unbounded_waits("planted/tests/new_e2e.rs", multi, Scope::Whole).len(),
        1
    );
    let item = "#[cfg(feature = \"test-privileged\")]\nmod m { fn f(mut c: Command) { let _ = c.output(); } }\n";
    assert_eq!(
        lab_scope("planted/tests/other.rs", item),
        Some(Scope::Whole)
    );
    // an `#[ignore]` test file the lab step runs, and a source file's
    // ignored unit tests: its test items, not its production code
    let ignored =
        "#[test]\n#[ignore]\nfn t() { let _ = std::process::Command::new(\"x\").status(); }\n";
    assert_eq!(
        lab_scope("planted/tests/exec_live.rs", ignored),
        Some(Scope::Whole)
    );
    let src = r#"
pub fn product(mut c: Command) -> bool { c.status().is_ok() }
#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "root"]
    fn t(mut c: Command) { let _ = c.output(); }
}
"#;
    assert_eq!(lab_scope("planted/src/y.rs", src), Some(Scope::TestItems));
    let found = unbounded_waits("planted/src/y.rs", src, Scope::TestItems);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].starts_with("planted/src/y.rs:7:"), "{found:#?}");
    assert_eq!(lab_scope("planted/src/z.rs", "pub fn f() {}"), None);
    assert_eq!(
        lab_scope("planted/tests/plain.rs", "#[test]\nfn t() {}\n"),
        None,
        "a test the lab step does not run as root"
    );
    // the source trees' baseline: down only, never up, nothing new
    let f = |l: &str| l.to_string();
    let base = [("planted/src/y.rs", 2)];
    assert!(
        past_the_baseline(
            &[f("planted/src/y.rs:1: a"), f("planted/src/y.rs:2: b")],
            &base
        )
        .is_empty()
    );
    assert_eq!(
        past_the_baseline(&[f("planted/src/y.rs:1: a")], &base).len(),
        1,
        "lower the row"
    );
    let three = [
        f("planted/src/y.rs:1: a"),
        f("planted/src/y.rs:2: b"),
        f("planted/src/y.rs:3: c"),
    ];
    assert_eq!(
        past_the_baseline(&three, &base).len(),
        4,
        "one over: the file and its three"
    );
    assert_eq!(
        past_the_baseline(&[f("planted/src/z.rs:1: a")], &[]).len(),
        2
    );
    let in_tests = [("planted/tests/x.rs", 1)];
    assert_eq!(
        past_the_baseline(&[f("planted/tests/x.rs:1: a")], &in_tests).len(),
        2,
        "a test file under tests/ has no baseline"
    );
    // d) a huge bound, as a literal
    let huge = r#"
fn f(mut c: Command, mut k: Child) {
    let _ = k.wait_within(Duration::from_secs(10_000_000));
    let _ = c.output_within(std::time::Duration::from_mins(60));
    let _ = c.status_within(Duration::from_millis(1_800_001));
}
"#;
    let found = unbounded_waits("planted.rs", huge, Scope::Whole);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].contains("10000000 s, over 1800 s"), "{found:#?}");
}

/// The words of a unit test that takes a file lock or a lease.
const LOCKS: &[&str] = &[
    "F_OFD_SETLK",
    "F_OFD_SETLKW",
    "F_SETLK",
    "F_SETLKW",
    "F_SETLEASE",
    "flock",
    "HostLocks",
];

/// The `#[test]` functions of `text` that take a file lock and do not run
/// alone first: `file:line: name`.
fn locking_tests_not_alone(rel: &str, text: &str) -> Vec<String> {
    struct Find<'a> {
        rel: &'a str,
        out: Vec<String>,
    }
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
            let is_test = f.attrs.iter().any(|a| ast::last(a.path()) == "test");
            if is_test {
                let words = ast::idents(quote::ToTokens::to_token_stream(&f.block));
                let locks = LOCKS.iter().any(|l| words.iter().any(|(w, _)| w == l));
                let body = ast::compact(&f.block);
                let alone = body.contains("!crate::fuse_testing::alone()")
                    || body.contains("!fuse_testing::alone()")
                    || body.contains("!alone()");
                if locks && !alone {
                    self.out.push(format!(
                        "{}:{}: {}",
                        self.rel,
                        ast::line(f.sig.ident.span()),
                        f.sig.ident
                    ));
                }
            }
            syn::visit::visit_item_fn(self, f);
        }
    }
    let Ok(file) = syn::parse_file(text) else {
        return vec![format!("{rel}: does not parse as Rust")];
    };
    let mut find = Find {
        rel,
        out: Vec::new(),
    };
    find.visit_file(&file);
    find.out
}

#[test]
fn a_unit_test_that_holds_a_file_lock_runs_in_a_process_of_its_own() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in [
        "crates",
        "agent/src",
        "watchdog/src",
        "antitamper-bpf/src",
        "cli/src",
    ] {
        rs_files(&root.join(dir), &mut files);
    }
    let mut found = Vec::new();
    let mut scanned = 0;
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        if !LOCKS.iter().any(|l| text.contains(l)) || !text.contains("#[test]") {
            continue;
        }
        scanned += 1;
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        found.extend(locking_tests_not_alone(&rel, &text));
    }
    assert!(
        scanned >= 2,
        "the package-lock and successor tests were not scanned"
    );
    assert!(
        found.is_empty(),
        "a unit test takes a file lock or a lease in the shared test process: a child another \
         test forks meanwhile keeps the lock until its exec. Start it with \
         `if !crate::fuse_testing::alone() {{ return; }}` (lot M16):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_lock_rule_finds_a_locking_test_planted_by_hand() {
    let planted = r#"
#[cfg(test)]
mod tests {
    #[test]
    fn holds() {
        let rc = unsafe { libc::fcntl(fd, libc::F_OFD_SETLK, &mut fl) };
    }
    #[test]
    fn probes() {
        let (state, fd) = HostLocks.probe(path);
    }
    #[test]
    fn alone_first() {
        if !crate::fuse_testing::alone() {
            return;
        }
        let rc = unsafe { libc::fcntl(fd, libc::F_SETLEASE, libc::F_RDLCK) };
    }
    #[test]
    fn no_lock() {
        let x = 1;
    }
}
"#;
    let found = locking_tests_not_alone("planted.rs", planted);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found[0].ends_with("holds") && found[1].ends_with("probes"),
        "{found:#?}"
    );
}
