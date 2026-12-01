//! Lot 2.5 (A9): systemd's private socket is asked only through
//! `antitamper_bpf::systemd_bus`, whose connect is bounded
//! (`connect_within`: non-blocking, on the kernel views' bounded helper
//! thread, a few unanswered at once). Every round and every reload
//! asked it by path with `UnixStream::connect`, unbounded: a listener whose
//! backlog is full, or a path component that does not answer, held the
//! caller's thread for good, and nothing alarmed.
//!
//! The rule, over every crate's production sources (comments blanked, test
//! items and test files left out): systemd's private socket path is named
//! only by `systemd_bus::PRIVATE_SOCKET`, and `systemd_bus` itself makes no
//! blocking `UnixStream::connect`; it is shown failing on planted
//! violations.

mod support;

use support::{is_test_file, production, repo_root, rs_files, strip_comments};

const ROOTS: &[&str] = &[
    "crates",
    "agent/src",
    "watchdog/src",
    "antitamper-bpf/src",
    "common",
    "cli",
    "scan",
];

const BUS: &str = "antitamper-bpf/src/systemd_bus.rs";
const PATH: &str = "/run/systemd/private";

/// What `rel`'s production `code` does against the rule.
fn violations(rel: &str, code: &str) -> Vec<String> {
    let code = production(&strip_comments(code));
    let mut out = Vec::new();
    for (n, line) in code.lines().enumerate() {
        let named = line.contains(PATH);
        let own_const = rel == BUS && line.contains("pub const PRIVATE_SOCKET: &str =");
        if named && !own_const {
            out.push(format!(
                "{rel}:{}: names {PATH} (use systemd_bus::PRIVATE_SOCKET)",
                n + 1
            ));
        }
        if rel == BUS && line.contains("UnixStream::connect(") {
            out.push(format!(
                "{rel}:{}: a blocking UnixStream::connect (use connect_within)",
                n + 1
            ));
        }
    }
    out
}

#[test]
fn systemd_s_private_socket_is_asked_only_through_the_bounded_bus() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in ROOTS {
        rs_files(&root.join(dir), &mut files);
    }
    let mut found = Vec::new();
    let mut bus_seen = false;
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if is_test_file(&rel)
            || rel.contains("/tests/")
            || rel.contains("/benches/")
            || rel.contains("/target/")
        {
            continue;
        }
        let Ok(code) = std::fs::read_to_string(&f) else {
            continue;
        };
        if rel == BUS {
            bus_seen = true;
            let p = production(&strip_comments(&code));
            assert!(
                p.contains("let mut s = connect_within(socket)?;")
                    && p.contains(
                        "crate::kernel_roots::bounded(socket, move || connect_nonblocking(&path))"
                    ),
                "the bus's connect is the bounded one"
            );
            assert!(
                p.contains("libc::SOCK_NONBLOCK"),
                "made without waiting on the listener"
            );
        }
        found.extend(violations(&rel, &code));
    }
    assert!(bus_seen, "{BUS} scanned");
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn the_rule_finds_a_planted_violation() {
    assert_eq!(
        violations(
            "crates/nn-linux/src/lib.rs",
            "fn f() { let p = \"/run/systemd/private\"; }"
        )
        .len(),
        1
    );
    assert_eq!(
        violations(BUS, "fn c(p: &Path) { let s = UnixStream::connect(p); }").len(),
        1
    );
    assert!(
        violations(
            BUS,
            "pub const PRIVATE_SOCKET: &str = \"/run/systemd/private\";"
        )
        .is_empty()
    );
    // a comment, and a test item, are not production code
    assert!(
        violations(
            "crates/nn-linux/src/lib.rs",
            "// \"/run/systemd/private\"\nfn f() {}"
        )
        .is_empty()
    );
    assert!(
        violations(
            BUS,
            "#[cfg(test)]\nmod tests { fn t() { let _ = UnixStream::connect(\"x\"); } }"
        )
        .is_empty()
    );
}
