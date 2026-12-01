//! Lot 2.7 (the review of #666): the judges of what the dynamic
//! loader and PID 1 read for our units — `antitamper-bpf`'s `preload`
//! (the preload list, `ld.so.cache`, `ld.so.conf` and its includes, the
//! next start's libraries) and `host_dropins` (the drop-ins, PID 1's
//! `system.conf`, the conditions a drop-in names) — run before the agent's
//! READY, every minute, and in the watchdog's respawn gate. One read of a
//! file system that never answers (a FUSE daemon that answers nothing, an
//! NFS hard mount, an automount) left the agent's start in an
//! uninterruptible sleep that even systemd's SIGKILL does not end: one
//! comma blocked everything. Every read there goes through the judged walk
//! (`preload::walk_asked` and its helpers: nothing asked of a file system
//! not asked), and this ratchet forbids the plain reads by path.
//!
//! The re-check of #666: the judge of our own units' drop-in directories
//! (`nn-linux`'s `own_dropins`: the integrity round, a window's close, the
//! installer's check) is one of them — its plain `read_dir` of a directory
//! on a FUSE that never answers held the pass for good.

mod support;

use support::repo_root;

/// The judges' files.
const JUDGES: &[&str] = &[
    "antitamper-bpf/src/preload.rs",
    "antitamper-bpf/src/host_dropins.rs",
    "crates/nn-linux/src/own_dropins.rs",
];

/// The reads by path a judge keeps, each exactly once: the kernel's own
/// files under the anchored `/proc` (never a file system that may not
/// answer) — the agent's own image, a knob.
const KEPT: &[(&str, &str)] = &[
    (
        "crates/nn-linux/src/own_dropins.rs",
        "antitamper_bpf::kernel_roots::metadata(\"/proc/self/exe\")",
    ),
    (
        "crates/nn-linux/src/own_dropins.rs",
        "antitamper_bpf::kernel_roots::read_to_string(\"/proc/sys/kernel/pid_max\")",
    ),
];

/// What a metadata's file type says (`std::fs::FileType`, no read): not a
/// path's `is_file()` / `is_dir()`.
const FILE_TYPE: &[&str] = &[
    "file_type().is_file()",
    "file_type().is_dir()",
    "file_type().is_symlink()",
];

/// The reads by path that may wait on any file system: never in a judge's
/// production code.
const FORBIDDEN: &[&str] = &[
    "read_dir(",
    "File::open",
    "fs::read(",
    "fs::read_to_string",
    "fs::metadata",
    "symlink_metadata",
    ".exists()",
    ".is_dir()",
    ".is_file()",
    "canonicalize",
    "read_link(",
    "kernel_roots::open(",
    "kernel_roots::metadata",
    "kernel_roots::exists",
    "kernel_roots::is_dir",
    "kernel_roots::read_text(",
    "kernel_roots::read_all(",
    "kernel_roots::read_to_string(",
];

/// `rel`'s production code (its tests aside), comment lines dropped.
fn production(rel: &str) -> String {
    let path = repo_root().join(rel);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{rel}: {e}"));
    let code = &text[..text.find("#[cfg(test)]").expect("its tests")];
    code.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .map(|l| format!("{l}\n"))
        .collect()
}

#[test]
fn the_loader_and_manager_judges_read_only_through_the_judged_walk() {
    for rel in JUDGES {
        let mut code = production(rel);
        for (_, kept) in KEPT.iter().filter(|(f, _)| f == rel) {
            assert_eq!(code.matches(kept).count(), 1, "{rel}: {kept}");
            code = code.replace(kept, "");
        }
        for t in FILE_TYPE {
            code = code.replace(t, "");
        }
        for f in FORBIDDEN {
            assert!(
                !code.contains(f),
                "{rel}: `{f}` reads by path and may wait on a file system that never answers — \
                 go through preload::walk_asked (read_judged, list_walked, found_walked, \
                 config_walked)"
            );
        }
    }
    let preload = production("antitamper-bpf/src/preload.rs");
    // its one open by path: where the judged walk starts (`/`, a test's tree)
    assert_eq!(preload.matches("OpenOptions::new()").count(), 1);
    assert!(preload.contains("fn walk_plain("));
    // a directory is listed through the walked descriptor only
    assert_eq!(preload.matches("dir_names_max(").count(), 1);
    let hd = production("antitamper-bpf/src/host_dropins.rs");
    // `config_read::read_config` (an open by path) only for the kernel's
    // own knobs (procfs, sysfs)
    assert_eq!(hd.matches("read_config(").count(), 1, "host_dropins.rs");
    assert!(hd.contains("let read = |p: &str| read_config(Path::new(p)).text()"));
    // the re-check of #666: our units' drop-in directories listed, their
    // entries taken as `lstat` takes them and read, through the judged walk
    // only — one pass, one mount table; the configuration reader by path
    // never
    let od = production("crates/nn-linux/src/own_dropins.rs");
    assert!(!od.contains("state_read::read_config"));
    assert!(!od.contains("config_read::read_config"));
    assert_eq!(
        od.matches("list_walked_with(").count(),
        2,
        "harmful, nn_settings"
    );
    for (f, via) in [
        ("fn lstat(", "entry_walked_with("),
        ("fn read_all(", "entry_walked_with("),
        ("fn read_all(", "read_entry(&e, DROPIN_MAX)"),
        (
            "fn read_config(",
            "antitamper_bpf::preload::config_walked(path)",
        ),
        (
            "fn link_target(",
            "antitamper_bpf::preload::resolved_walked(",
        ),
    ] {
        let at = od.find(f).unwrap_or_else(|| panic!("own_dropins.rs: {f}"));
        let end = at + od[at..].find("\n}\n").expect("its end");
        assert!(
            od[at..end].contains(via),
            "own_dropins.rs: {f} goes through {via}"
        );
    }
}
