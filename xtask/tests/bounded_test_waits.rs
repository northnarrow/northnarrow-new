//! Lot M18: the waits of the tests that a hang would hold for hours.
//!
//! 1. Every wait of a privileged test on a child process is bounded. The
//!    lab-vm job on Ubuntu 22.04 waited 3 h (the step's timeout) on a `cat`
//!    whose `Command::status` never returned: the canary response had moved
//!    it into its kill cgroup and frozen it, and the agent stopped, on
//!    purpose, before the kill. In the files compiled only for the
//!    privileged suites (`#![cfg(feature = "test-privileged")]`, in
//!    `agent/tests` and `watchdog/tests`) and in the agent tests' `common`
//!    helpers, `Command::status`/`output` and `Child::wait`/
//!    `wait_with_output` are refused — as a method, through the type's path
//!    or passed as a function, a macro's body included. The bounded ones are
//!    `agent/tests/common/child_wait.rs`'s (`status_bounded`,
//!    `wait_within`, …): past the bound the child is killed and the test
//!    fails, naming what the child was doing.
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

/// Rule 1's files: the privileged suites' test files and the agent tests'
/// helpers.
fn privileged_test_files() -> Vec<(String, String)> {
    let root = repo_root();
    let mut out = Vec::new();
    for dir in ["agent/tests", "watchdog/tests"] {
        let mut files = Vec::new();
        rs_files(&root.join(dir), &mut files);
        for f in files {
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&f).unwrap();
            let gated = text
                .lines()
                .any(|l| l.starts_with("#![cfg(") && l.contains("feature = \"test-privileged\""));
            let helper = rel.starts_with("agent/tests/common/");
            if (gated || helper) && rel != HELPER {
                out.push((rel, text));
            }
        }
    }
    out.sort();
    out
}

/// The unbounded waits in one file: `file:line: what`.
fn unbounded_waits(rel: &str, text: &str) -> Vec<String> {
    struct Find<'a> {
        rel: &'a str,
        out: Vec<String>,
    }
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
            let name = m.method.to_string();
            let receiver = ast::compact(&*m.receiver);
            let excused = NOT_A_CHILD
                .iter()
                .any(|(f, r, n, _)| *f == self.rel && *r == receiver && *n == name);
            if m.args.is_empty() && UNBOUNDED.contains(&name.as_str()) && !excused {
                self.out.push(format!(
                    "{}:{}: `.{name}()` waits for as long as the child runs",
                    self.rel,
                    ast::line(m.method.span())
                ));
            }
            syn::visit::visit_expr_method_call(self, m);
        }
        fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
            let segs = ast::segments(&p.path);
            if let [.., ty, f] = segs.as_slice()
                && (ty == "Command" || ty == "Child")
                && UNBOUNDED.contains(&f.as_str())
            {
                self.out.push(format!(
                    "{}:{}: `{ty}::{f}` waits for as long as the child runs",
                    self.rel,
                    ast::line(p.path.segments[0].ident.span())
                ));
            }
            syn::visit::visit_expr_path(self, p);
        }
    }
    let file = ast::parse(rel, text);
    let mut find = Find {
        rel,
        out: Vec::new(),
    };
    find.visit_file(&file);
    find.out
}

#[test]
fn every_wait_of_a_privileged_test_on_a_child_is_bounded() {
    let files = privileged_test_files();
    assert!(
        files.len() >= 17,
        "the privileged test files were not found: {:?}",
        files.iter().map(|(r, _)| r).collect::<Vec<_>>()
    );
    assert!(
        files
            .iter()
            .any(|(r, _)| r == "agent/tests/canary_privileged_e2e.rs")
            && files
                .iter()
                .any(|(r, _)| r == "watchdog/tests/privileged_e2e.rs")
            && files.iter().any(|(r, _)| r == "agent/tests/common/mod.rs"),
        "the scan misses the files it is about"
    );
    let found: Vec<String> = files
        .iter()
        .flat_map(|(rel, text)| unbounded_waits(rel, text))
        .collect();
    assert!(
        found.is_empty(),
        "a privileged test waits on a child with no bound — a child that never ends (a frozen \
         or stopped process, a daemon) holds the suite until the CI step's timeout. Use \
         common::child_wait (status_bounded, output_bounded, wait_bounded, \
         wait_with_output_bounded, or the *_within(limit) forms):\n{}",
        found.join("\n")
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
    let found = unbounded_waits("planted.rs", planted);
    assert_eq!(found.len(), 7, "{found:#?}");
    // an entry of NOT_A_CHILD excuses its receiver in its file only
    let other = "fn f() { let _ = w.status(); let _ = guard.status(); }";
    assert!(unbounded_waits(NOT_A_CHILD[0].0, other)[0].contains("`.status()`"));
    assert_eq!(unbounded_waits(NOT_A_CHILD[0].0, other).len(), 1);
    assert_eq!(unbounded_waits("planted.rs", other).len(), 2);
    let bounded = r#"
fn f(mut c: Command, mut k: Child, b: std::sync::Barrier) {
    let _ = c.status_bounded();
    let _ = c.output_within(Duration::from_secs(5));
    let _ = k.wait_within(Duration::from_secs(5));
    let _ = k.try_wait();
    let _ = cv.wait(guard);
    let status = out.status;
}
"#;
    assert!(
        unbounded_waits("bounded.rs", bounded).is_empty(),
        "{:#?}",
        unbounded_waits("bounded.rs", bounded)
    );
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
