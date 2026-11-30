//! Lot 2.7 (the review of #666, P1-1): the judges of what the dynamic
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

mod support;

use support::repo_root;

/// The judges' files.
const JUDGES: &[&str] = &[
    "antitamper-bpf/src/preload.rs",
    "antitamper-bpf/src/host_dropins.rs",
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
        let code = production(rel);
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
}
